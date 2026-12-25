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

/// Without a verified equivalent every access is refused.
#[cfg(not(unix))]
#[derive(Debug)]
pub(crate) struct Dir(std::convert::Infallible);

#[cfg(not(unix))]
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
