use crate::{Result, StoreError};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use wovra_protocol::{hex, sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Fsyncs a directory entry update on Unix.
///
/// On Windows, opening a directory via `File::open` always fails with
/// `ERROR_ACCESS_DENIED` (os error 5), and NTFS metadata durability is handled
/// by file `sync_all()` + rename rather than a directory `fsync`.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Verifies that `dest` already exists as a regular file (never a directory or symlink)
/// whose streaming SHA-256 digest matches `expected_digest`, returning its verified byte length.
fn verify_existing_regular_object(dest: &Path, expected_digest: &str) -> Result<u64> {
    let meta = fs::symlink_metadata(dest)?;
    if !meta.file_type().is_file() {
        return Err(StoreError::Corrupt(format!(
            "object path {} is not a regular file",
            dest.display()
        )));
    }
    let mut f = File::open(dest)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total_len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        total_len += n as u64;
    }
    let actual = hex(ctx.finish().as_ref());
    if actual != expected_digest {
        return Err(StoreError::Corrupt(format!(
            "existing object {expected_digest} at {} failed digest verification (actual {actual})",
            dest.display()
        )));
    }
    Ok(total_len)
}

/// Content-addressed files. A file is complete before it becomes visible under
/// its digest; the database references it only after that.
pub struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn path(&self, digest: &str) -> PathBuf {
        self.root.join(&digest[..2.min(digest.len())]).join(digest)
    }

    pub fn put(&self, bytes: &[u8]) -> Result<String> {
        let digest = hex(&sha256(bytes));
        let dest = self.path(&digest);
        if fs::symlink_metadata(&dest).is_ok() {
            verify_existing_regular_object(&dest, &digest)?;
            return Ok(digest);
        }
        let dir = dest.parent().unwrap_or(&self.root).to_owned();
        fs::create_dir_all(&dir)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{digest}.{}.{seq}.tmp", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        match fs::rename(&tmp, &dest) {
            Ok(()) => {
                sync_dir(&dir)?;
                Ok(digest)
            }
            Err(err) => {
                if verify_existing_regular_object(&dest, &digest).is_ok() {
                    let _ = fs::remove_file(&tmp);
                    Ok(digest)
                } else {
                    let _ = fs::remove_file(&tmp);
                    Err(err.into())
                }
            }
        }
    }

    /// Commits a pre-staged, verified, fsynced temporary file atomically into the content-addressed store.
    ///
    /// Never deletes `staged_path` unless `dest` is verified to be an intact regular file matching `digest`.
    pub fn commit_staged_file(&self, digest: &str, staged_path: &Path) -> Result<u64> {
        let meta = fs::metadata(staged_path)?;
        let size = meta.len();
        let dest = self.path(digest);
        if fs::symlink_metadata(&dest).is_ok() {
            let verified_len = verify_existing_regular_object(&dest, digest)?;
            let _ = fs::remove_file(staged_path);
            return Ok(verified_len);
        }
        let dir = dest.parent().unwrap_or(&self.root).to_owned();
        fs::create_dir_all(&dir)?;
        match fs::rename(staged_path, &dest) {
            Ok(()) => {
                sync_dir(&dir)?;
                Ok(size)
            }
            Err(err) => {
                if let Ok(verified_len) = verify_existing_regular_object(&dest, digest) {
                    let _ = fs::remove_file(staged_path);
                    Ok(verified_len)
                } else {
                    Err(err.into())
                }
            }
        }
    }

    /// Verifies that `digest` already exists on disk as a regular file matching its SHA-256 digest,
    /// returning its verified byte length.
    pub fn verify_existing(&self, digest: &str) -> Result<u64> {
        verify_existing_regular_object(&self.path(digest), digest)
    }

    /// Returns the total byte length of an existing object without loading it into memory.
    pub fn len(&self, digest: &str) -> Result<u64> {
        Ok(fs::metadata(self.path(digest))?.len())
    }

    /// Streams a byte slice `[start, start + len)` directly from disk using `seek` + `take`.
    pub fn read_range(&self, digest: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        let mut f = File::open(self.path(digest))?;
        let total = f.metadata()?.len();
        if start > total {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "range start past EOF",
            )));
        }
        f.seek(SeekFrom::Start(start))?;
        let to_read = (len as u64).min(total - start) as usize;
        let mut buf = Vec::with_capacity(to_read);
        f.take(to_read as u64).read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// Reads and re-verifies an object.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>> {
        let mut bytes = vec![];
        File::open(self.path(digest))?.read_to_end(&mut bytes)?;
        if hex(&sha256(&bytes)) != digest {
            return Err(StoreError::Corrupt(format!("object {digest} does not match its digest")));
        }
        Ok(bytes)
    }

    pub fn copy_to(&self, digest: &str, other: &ObjectStore) -> Result<()> {
        other.put(&self.get(digest)?).map(|_| ())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}
