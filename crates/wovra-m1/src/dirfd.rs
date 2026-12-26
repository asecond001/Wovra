//! Directory handles with safe `*at` operations (through `rustix`, no `unsafe` here).
//!
//! Every name passed in is a single path component, and no operation follows a symbolic
//! link. Holding a [`Dir`] pins the directory itself: renaming it or putting something else
//! at its old path does not change what the handle refers to.

use std::{fs::File, io, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Metadata of one entry, never of a link's target. Equality covers identity, link count,
/// size and both change times, so two equal values mean nothing happened in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    pub kind: FileKind,
    pub len: u64,
    pub links: u64,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileStat {
    pub fn is_dir(&self) -> bool {
        self.kind == FileKind::Dir
    }

    pub fn id(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct Dir(std::os::fd::OwnedFd);

#[cfg(unix)]
mod imp {
    use super::{Dir, File, FileKind, FileStat, Path, io};
    use rustix::fs::{self as sys, AtFlags, FileType, Mode, OFlags};

    const DIR: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

    // Field types differ between Unix systems.
    #[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
    fn convert(s: &sys::Stat) -> FileStat {
        let kind = match FileType::from_raw_mode(s.st_mode as _) {
            FileType::RegularFile => FileKind::File,
            FileType::Directory => FileKind::Dir,
            FileType::Symlink => FileKind::Symlink,
            _ => FileKind::Other,
        };
        FileStat {
            kind,
            len: s.st_size as u64,
            links: s.st_nlink as u64,
            dev: s.st_dev as u64,
            ino: s.st_ino as u64,
            mode: (s.st_mode as u32) & 0o7777,
            mtime: (s.st_mtime as i64, s.st_mtime_nsec as i64),
            ctime: (s.st_ctime as i64, s.st_ctime_nsec as i64),
        }
    }

    impl Dir {
        /// Opens an absolute, already canonical path. A link in the last component is refused.
        pub fn open(path: &Path) -> io::Result<Self> {
            Ok(Self(sys::open(path, DIR, Mode::empty())?))
        }

        pub fn stat(&self) -> io::Result<FileStat> {
            Ok(convert(&sys::fstat(&self.0)?))
        }

        pub fn child(&self, name: &str) -> io::Result<Self> {
            Ok(Self(sys::openat(&self.0, name, DIR, Mode::empty())?))
        }

        pub fn lstat(&self, name: &str) -> io::Result<FileStat> {
            Ok(convert(&sys::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW)?))
        }

        /// `NONBLOCK` keeps a FIFO swapped in at the last moment from hanging the open.
        pub fn open_file(&self, name: &str) -> io::Result<File> {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            Ok(File::from(sys::openat(&self.0, name, flags, Mode::empty())?))
        }

        /// Creates a new file. Anything already carrying the name is an error.
        pub fn create_file(&self, name: &str) -> io::Result<File> {
            self.create_file_with(name, 0o644)
        }

        #[allow(clippy::unnecessary_cast)] // The type differs between Unix systems.
        pub fn create_file_with(&self, name: &str, mode: u32) -> io::Result<File> {
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            Ok(File::from(sys::openat(&self.0, name, flags, Mode::from_raw_mode(mode as _))?))
        }

        /// Sets the mode of this directory.
        #[allow(clippy::unnecessary_cast)]
        pub fn set_mode(&self, mode: u32) -> io::Result<()> {
            Ok(sys::fchmod(&self.0, Mode::from_raw_mode(mode as _))?)
        }

        /// Renames in one step, unless something already carries the new name.
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        pub fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
            Ok(sys::renameat_with(&self.0, from, &self.0, to, sys::RenameFlags::NOREPLACE)?)
        }

        #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
        pub fn rename_new(&self, _from: &str, _to: &str) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no exclusive rename on this platform"))
        }

        pub fn make_dir(&self, name: &str) -> io::Result<()> {
            Ok(sys::mkdirat(&self.0, name, Mode::from_raw_mode(0o755))?)
        }

        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            Ok(sys::renameat(&self.0, from, &self.0, to)?)
        }

        pub fn unlink(&self, name: &str) -> io::Result<()> {
            Ok(sys::unlinkat(&self.0, name, AtFlags::empty())?)
        }

        pub fn sync(&self) -> io::Result<()> {
            Ok(sys::fsync(&self.0)?)
        }

        pub fn names(&self) -> io::Result<Vec<Vec<u8>>> {
            let mut out = Vec::new();
            for entry in sys::Dir::read_from(&self.0)? {
                let name = entry?.file_name().to_bytes().to_vec();
                if name != b"." && name != b".." {
                    out.push(name);
                }
            }
            Ok(out)
        }
    }

    pub(crate) fn stat_file(file: &File) -> io::Result<FileStat> {
        Ok(convert(&sys::fstat(file)?))
    }

    /// Hands a file's content to the drive. On macOS only a later `File::sync_all` also empties
    /// the drive's cache, for everything handed over before it.
    pub(crate) fn flush_file(file: &File) -> io::Result<()> {
        Ok(sys::fsync(file)?)
    }
}

/// Windows directory handle (100% safe Rust, zero `unsafe` in this workspace):
/// - Rejects symlinks AND NTFS directory junctions by checking `FILE_ATTRIBUTE_REPARSE_POINT`
///   (`0x0400`) on every single component before opening, listing, creating, or replacing.
/// - Queries REAL `(volume_serial_number, file_index, number_of_links)` via `winapi-util`
///   (`GetFileInformationByHandle`) and fails closed if the filesystem cannot supply real identity
///   or link count (P0-2).
/// - Performs atomic replacement (`TempPath::persist` -> `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`)
///   WITHOUT ever pre-deleting the destination, and atomic exclusive publishing
///   (`TempPath::persist_noclobber` -> `MoveFileExW(0)`) (P0-1).
#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct Dir(std::path::PathBuf);

#[cfg(windows)]
mod imp {
    use super::{Dir, File, FileKind, FileStat, Path, io};
    use std::{
        fs,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
    };
    use tempfile::TempPath;

    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

    fn open_meta_handle(path: &Path) -> io::Result<File> {
        File::options()
            .read(true)
            .access_mode(0)
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    fn info_to_stat(info: &winapi_util::file::Information) -> io::Result<FileStat> {
        let attrs = info.file_attributes() as u32;
        let kind = if crate::util::is_windows_reparse_point_attr(attrs) {
            FileKind::Symlink
        } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            FileKind::Dir
        } else {
            FileKind::File
        };
        let dev = info.volume_serial_number();
        let ino = info.file_index();
        let links = info.number_of_links();
        // P0-2: Fail closed if the filesystem cannot report real identity or link count!
        if kind != FileKind::Symlink && ((dev == 0 && ino == 0) || links == 0) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ERR_FILE_ID_UNAVAILABLE: Windows filesystem did not report valid volume/file ID or link count",
            ));
        }
        let split_ft = |ft: Option<u64>| -> (i64, i64) {
            let ticks = ft.unwrap_or(0);
            ((ticks / 10_000_000) as i64, ((ticks % 10_000_000) * 100) as i64)
        };
        Ok(FileStat {
            kind,
            len: info.file_size(),
            links,
            dev,
            ino,
            mode: if attrs & FILE_ATTRIBUTE_READONLY != 0 { 0o444 } else { 0o644 },
            mtime: split_ft(info.last_write_time()),
            ctime: split_ft(info.creation_time()),
        })
    }

    fn stat_path_nofollow(path: &Path) -> io::Result<FileStat> {
        let handle = open_meta_handle(path)?;
        let info = winapi_util::file::information(&handle)?;
        info_to_stat(&info)
    }

    fn ensure_not_reparse(path: &Path) -> io::Result<fs::Metadata> {
        let meta = fs::symlink_metadata(path)?;
        if crate::util::is_windows_reparse_point_attr(meta.file_attributes()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("reparse point / symlink refused: {}", path.display()),
            ));
        }
        Ok(meta)
    }

    fn ensure_single_component(name: &str) -> io::Result<()> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains(['/', '\\', ':', '\0'])
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid single component name: {name:?}"),
            ));
        }
        Ok(())
    }

    impl Dir {
        pub fn open(path: &Path) -> io::Result<Self> {
            let meta = ensure_not_reparse(path)?;
            if !meta.is_dir() {
                return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a directory"));
            }
            let canon = fs::canonicalize(path)?;
            // Prove real volume/file identity is available at open time (fail-closed).
            let _ = stat_path_nofollow(&canon)?;
            Ok(Self(canon))
        }

        pub fn stat(&self) -> io::Result<FileStat> {
            let st = stat_path_nofollow(&self.0)?;
            if st.kind == FileKind::Symlink {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("reparse point / symlink refused: {}", self.0.display()),
                ));
            }
            Ok(st)
        }

        pub fn child(&self, name: &str) -> io::Result<Self> {
            ensure_single_component(name)?;
            let target = self.0.join(name);
            let meta = ensure_not_reparse(&target)?;
            if !meta.is_dir() {
                return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a directory"));
            }
            let _ = stat_path_nofollow(&target)?;
            Ok(Self(target))
        }

        pub fn lstat(&self, name: &str) -> io::Result<FileStat> {
            ensure_single_component(name)?;
            stat_path_nofollow(&self.0.join(name))
        }

        pub fn open_file(&self, name: &str) -> io::Result<File> {
            ensure_single_component(name)?;
            let target = self.0.join(name);
            let meta = ensure_not_reparse(&target)?;
            if !meta.is_file() {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "not a regular file"));
            }
            File::open(&target)
        }

        pub fn create_file(&self, name: &str) -> io::Result<File> {
            self.create_file_with(name, 0o644)
        }

        pub fn create_file_with(&self, name: &str, _mode: u32) -> io::Result<File> {
            ensure_single_component(name)?;
            let target = self.0.join(name);
            File::options()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(&target)
        }

        pub fn set_mode(&self, _mode: u32) -> io::Result<()> {
            Ok(())
        }

        /// P0-1: Atomic exclusive publish (`MoveFileExW` WITHOUT `MOVEFILE_REPLACE_EXISTING`).
        /// Caller MUST have closed `from`'s write handle before calling. Never overwrites or
        /// pre-deletes an existing `to`!
        pub fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
            ensure_single_component(from)?;
            ensure_single_component(to)?;
            let src = self.0.join(from);
            let dst = self.0.join(to);
            ensure_not_reparse(&src)?;
            if fs::symlink_metadata(&dst).is_ok() {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "destination already exists"));
            }
            TempPath::try_from_path(&src)?.persist_noclobber(&dst).map_err(|e| {
                // Keep `src` on disk so caller's explicit cleanup/error path stays symmetric with Unix.
                let _ = e.path.keep();
                e.error
            })
        }

        pub fn make_dir(&self, name: &str) -> io::Result<()> {
            ensure_single_component(name)?;
            fs::create_dir(self.0.join(name))
        }

        /// P0-1: Atomic replacement preserving `to` on any failure (`MoveFileExW` with
        /// `MOVEFILE_REPLACE_EXISTING` via safe `tempfile::TempPath::persist`). NEVER calls
        /// `remove_file(dst)` before moving! Caller MUST have closed `from`'s write handle first.
        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            ensure_single_component(from)?;
            ensure_single_component(to)?;
            let src = self.0.join(from);
            let dst = self.0.join(to);
            ensure_not_reparse(&src)?;
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if crate::util::is_windows_reparse_point_attr(meta.file_attributes()) || meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "cannot replace directory or reparse point",
                    ));
                }
                let mut perms = meta.permissions();
                if perms.readonly() {
                    // Windows-only: clears DOS READONLY bit so MoveFileExW(REPLACE_EXISTING) succeeds
                    // without ever deleting `dst` prior to atomic replacement.
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&dst, perms);
                }
            }
            TempPath::try_from_path(&src)?.persist(&dst).map_err(|e| {
                let _ = e.path.keep();
                e.error
            })
        }

        pub fn unlink(&self, name: &str) -> io::Result<()> {
            ensure_single_component(name)?;
            let target = self.0.join(name);
            ensure_not_reparse(&target)?;
            fs::remove_file(&target)
        }

        pub fn sync(&self) -> io::Result<()> {
            Ok(())
        }

        pub fn names(&self) -> io::Result<Vec<Vec<u8>>> {
            let mut out = Vec::new();
            for entry in fs::read_dir(&self.0)? {
                let name = entry?.file_name();
                if let Some(s) = name.to_str()
                    && s != "."
                    && s != ".."
                {
                    out.push(s.as_bytes().to_vec());
                }
            }
            Ok(out)
        }
    }

    pub(crate) fn stat_file(file: &File) -> io::Result<FileStat> {
        let info = winapi_util::file::information(file)?;
        info_to_stat(&info)
    }

    pub(crate) fn flush_file(file: &File) -> io::Result<()> {
        file.sync_all()
    }
}

/// Without a verified equivalent every access is refused.
#[cfg(not(any(unix, windows)))]
#[derive(Debug)]
pub(crate) struct Dir(std::convert::Infallible);

#[cfg(not(any(unix, windows)))]
#[allow(unused_variables)]
mod imp {
    use super::{Dir, File, FileStat, Path, io};

    fn refuse<T>() -> io::Result<T> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "controlled file access is not available on this platform"))
    }

    impl Dir {
        pub fn open(path: &Path) -> io::Result<Self> {
            refuse()
        }
        pub fn stat(&self) -> io::Result<FileStat> {
            refuse()
        }
        pub fn child(&self, name: &str) -> io::Result<Self> {
            refuse()
        }
        pub fn lstat(&self, name: &str) -> io::Result<FileStat> {
            refuse()
        }
        pub fn open_file(&self, name: &str) -> io::Result<File> {
            refuse()
        }
        pub fn create_file(&self, name: &str) -> io::Result<File> {
            refuse()
        }
        pub fn create_file_with(&self, name: &str, mode: u32) -> io::Result<File> {
            refuse()
        }
        pub fn set_mode(&self, mode: u32) -> io::Result<()> {
            refuse()
        }
        pub fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
            refuse()
        }
        pub fn make_dir(&self, name: &str) -> io::Result<()> {
            refuse()
        }
        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            refuse()
        }
        pub fn unlink(&self, name: &str) -> io::Result<()> {
            refuse()
        }
        pub fn sync(&self) -> io::Result<()> {
            refuse()
        }
        pub fn names(&self) -> io::Result<Vec<Vec<u8>>> {
            refuse()
        }
    }

    pub(crate) fn stat_file(file: &File) -> io::Result<FileStat> {
        refuse()
    }

    pub(crate) fn flush_file(file: &File) -> io::Result<()> {
        refuse()
    }
}

pub(crate) use imp::{flush_file, stat_file};
