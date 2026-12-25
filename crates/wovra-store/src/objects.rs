use crate::{Result, StoreError};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use wovra_protocol::{hex, sha256};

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
        if !dest.exists() {
            let dir = dest.parent().unwrap_or(&self.root).to_owned();
            fs::create_dir_all(&dir)?;
            let tmp = dir.join(format!(".{digest}.{}.tmp", std::process::id()));
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, &dest)?;
            File::open(&dir)?.sync_all()?;
        }
        Ok(digest)
    }

    /// Commits a pre-staged, verified, fsynced temporary file atomically into the content-addressed store.
    pub fn commit_staged_file(&self, digest: &str, staged_path: &Path) -> Result<u64> {
        let meta = fs::metadata(staged_path)?;
        let size = meta.len();
        let dest = self.path(digest);
        if !dest.exists() {
            let dir = dest.parent().unwrap_or(&self.root).to_owned();
            fs::create_dir_all(&dir)?;
            fs::rename(staged_path, &dest)?;
            File::open(&dir)?.sync_all()?;
        } else {
            let _ = fs::remove_file(staged_path);
        }
        Ok(size)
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
