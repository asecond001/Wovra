//! Local transport: how clients reach the daemon and how it proves who they are.
//!
//! On Unix this is an owner-only socket plus a kernel-verified peer UID. The Windows half is
//! a skeleton that refuses to start; it has not been compiled or run on Windows yet.

use std::{io, path::Path};
use tokio::io::{AsyncRead, AsyncWrite};
use wovra_m1::UserSession;

#[cfg(unix)]
pub use unix::LocalListener;
#[cfg(windows)]
pub use windows::LocalListener;

/// One authenticated client connection.
pub struct LocalConnection {
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
    /// Identity derived from the operating system, never from a message.
    pub user: UserSession,
}

fn refused(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Creates missing parent directories as `0700`. An existing directory is only checked,
/// never modified: it may be shared with other programs.
fn prepare_parent(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else { return Ok(()) };
    if !parent.exists() {
        prepare_parent(parent)?;
        wovra_m1::util::create_private_dir(parent)?;
    }
    #[cfg(unix)]
    unix::check_parent(parent)?;
    Ok(())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::{
        fs::{self, File},
        os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        path::PathBuf,
    };
    use tokio::net::{UnixListener, UnixStream};

    pub(super) fn check_parent(parent: &Path) -> io::Result<()> {
        let meta = fs::metadata(parent)?;
        let me = rustix::process::geteuid().as_raw();
        // In a sticky directory such as /tmp nobody else can replace our socket.
        let shared = meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0;
        if !meta.is_dir() || shared || (meta.uid() != me && meta.uid() != 0) {
            return Err(refused(format!(
                "ERR_SOCKET_DIR_UNSAFE: other users could replace a socket in {}",
                parent.display()
            )));
        }
        Ok(())
    }

    /// Owner-only Unix socket. Removes its own file when dropped.
    pub struct LocalListener {
        inner: UnixListener,
        path: PathBuf,
        /// Device and inode of the socket this process created.
        id: (u64, u64),
        uid: u32,
        /// Held for the listener's lifetime so two daemons never race over one path.
        _lock: File,
    }

    impl LocalListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            prepare_parent(path)?;
            let mut lock_path = path.as_os_str().to_owned();
            lock_path.push(".lock");
            let lock = File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
                .open(lock_path)?;
            if !wovra_m1::lock_exclusive(&lock)? {
                return Err(in_use(path));
            }

            let uid = rustix::process::geteuid().as_raw();
            remove_stale(path, uid)?;
            let inner = UnixListener::bind(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            let meta = fs::symlink_metadata(path)?;
            Ok(Self { inner, path: path.to_path_buf(), id: (meta.dev(), meta.ino()), uid, _lock: lock })
        }

        /// Waits for a client and checks its UID with the kernel.
        pub async fn accept(&self) -> io::Result<LocalConnection> {
            let (stream, _) = self.inner.accept().await?;
            authenticate(stream, self.uid)
        }
    }

    impl Drop for LocalListener {
        fn drop(&mut self) {
            // Another process may have replaced the path since; that socket is not ours.
            if fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.id) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    pub(super) fn authenticate(stream: UnixStream, expected: u32) -> io::Result<LocalConnection> {
        let peer = stream.peer_cred()?.uid();
        if peer != expected {
            return Err(refused(format!("peer uid {peer} does not match daemon uid {expected}")));
        }
        let (reader, writer) = stream.into_split();
        Ok(LocalConnection {
            reader: Box::new(reader),
            writer: Box::new(writer),
            user: UserSession::from_verified_peer(peer),
        })
    }

    fn in_use(path: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("ERR_STATE_LOCKED: another daemon already serves {}", path.display()),
        )
    }

    /// Removes only a socket that is ours and that nobody listens on.
    fn remove_stale(path: &Path, uid: u32) -> io::Result<()> {
        let before = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if !before.file_type().is_socket() || before.uid() != uid {
            return Err(refused(format!("ERR_SOCKET_PATH_TAKEN: {} is not a socket of ours", path.display())));
        }
        match std::os::unix::net::UnixStream::connect(path) {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
            Ok(_) => return Err(in_use(path)),
            Err(e) => return Err(e),
        }
        let now = fs::symlink_metadata(path)?;
        if (now.dev(), now.ino()) != (before.dev(), before.ino()) {
            return Err(in_use(path));
        }
        fs::remove_file(path)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test]
        async fn a_peer_with_another_uid_is_refused() {
            let (a, _b) = UnixStream::pair().unwrap();
            let me = rustix::process::geteuid().as_raw();
            let err = authenticate(a, me + 1).err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }
}

/// Named-pipe skeleton.
///
/// A default pipe grants read access to Everyone, so it must be created with a security
/// descriptor limited to the current user, `D:P(A;;GA;;;<user SID>)`, together with
/// `first_pipe_instance(true)` (nobody else may own the name) and
/// `reject_remote_clients(true)`. The client's SID must then be compared with ours through
/// `GetNamedPipeClientProcessId`. Tokio only accepts a security descriptor through an
/// `unsafe` call, which this workspace forbids, so this needs a reviewed helper crate and a
/// Windows machine to test on. Until then the daemon fails closed.
#[cfg(windows)]
mod windows {
    use super::*;

    pub struct LocalListener {
        _private: (),
    }

    impl LocalListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            prepare_parent(path)?;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ERR_TRANSPORT_UNSUPPORTED: the Windows named-pipe transport is not verified yet",
            ))
        }

        pub async fn accept(&self) -> io::Result<LocalConnection> {
            Err(refused("the Windows named-pipe transport is not implemented".into()))
        }
    }
}
