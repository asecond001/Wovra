//! Local transport: how clients reach the daemon and how it proves who they are.
//!
//! - On Unix: owner-only Unix domain socket (`0600`) inside a `0700` directory plus
//!   kernel-verified peer UID (`SO_PEERCRED`).
//! - On Windows: `tokio::net::windows::named_pipe::ServerOptions` with
//!   `first_pipe_instance(true)` and `reject_remote_clients(true)` (100% safe Rust, zero
//!   `unsafe`) plus defense-in-depth current-user-only ACL (`icacls` fail-closed) on a private
//!   state directory holding a 256-bit CSPRNG `ipc.token` verified in constant time on every
//!   request (`LocalRequest.auth_token`, rejecting mismatches with `ERR_UNAUTHORIZED_IPC`).

use std::{
    io,
    path::{Path, PathBuf},
};
use tokio::io::{AsyncRead, AsyncWrite};
use wovra_m1::{UserSession, util::sha256_hex};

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
    /// When `Some`, every `LocalRequest` on this connection MUST carry an identical `auth_token`
    /// (verified in constant time; used on Windows Named Pipe connections).
    pub expected_auth_token: Option<String>,
}

/// Deterministic Windows Named Pipe name for `(account, workspace)`:
/// `\\.\pipe\wovra-<sha256_prefix_16(account + ":" + workspace)>`.
pub fn windows_default_pipe_name(account: &str, workspace: &str) -> String {
    let digest = sha256_hex(format!("{account}:{workspace}").as_bytes());
    format!(r"\\.\pipe\wovra-{}", &digest[..16])
}

/// Private per-workspace state directory on Windows holding `ipc.token` and `ipc.lock`:
/// `<local_app_data>\Wovra\state\<sha256_prefix_16(account + ":" + workspace)>`.
pub fn windows_token_state_dir(local_app_data: &Path, account: &str, workspace: &str) -> PathBuf {
    let digest = sha256_hex(format!("{account}:{workspace}").as_bytes());
    local_app_data.join("Wovra").join("state").join(&digest[..16])
}

/// Validates that `name` is a well-formed local Windows Named Pipe path (`\\.\pipe\<leaf>`).
pub fn is_valid_windows_pipe_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(r"\\.\pipe\") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 128
        && !rest.contains("..")
        && !rest.contains('\\')
        && !rest.contains('/')
        && !rest.chars().any(char::is_control)
}

/// Constant-time comparison of two non-empty IPC authentication tokens.
/// Returns `false` if either token is empty or lengths differ, always comparing all bytes
/// without short-circuiting on content mismatches.
pub fn constant_time_token_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.is_empty() || bb.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn refused(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Creates missing parent directories as `0700` (or user-only ACL on Windows). An existing
/// directory is only checked, never modified: it may be shared with other programs.
#[cfg(unix)]
fn prepare_parent(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else { return Ok(()) };
    if !parent.exists() {
        prepare_parent(parent)?;
        wovra_m1::util::create_private_dir(parent)?;
    }
    unix::check_parent(parent)?;
    Ok(())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::{
        fs::{self, File},
        os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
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

        /// Platform-uniform bind helper (on Unix, `token_dir` is unused because peer UID is kernel-verified).
        pub fn bind_with_token_dir(path: &Path, _token_dir: &Path) -> io::Result<Self> {
            Self::bind(path)
        }

        /// Path to the Windows IPC token file (`None` on Unix).
        pub fn token_path(&self) -> Option<&Path> {
            None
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
            expected_auth_token: None,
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

/// Windows Named Pipe local transport (100% safe Rust, zero `unsafe`):
/// - Uses `tokio::net::windows::named_pipe::ServerOptions` with `first_pipe_instance(true)`
///   and `reject_remote_clients(true)`.
/// - Creates/verifies a current-user-only private state directory via `icacls` (fail-closed)
///   and stores a 256-bit CSPRNG hex token in `ipc.token` (also ACL-restricted, cleaned on Drop).
/// - Every incoming `LocalRequest` must carry a matching `auth_token` (constant-time verified).
#[cfg(windows)]
mod windows {
    use super::*;
    use std::{
        env,
        fs::{self, File},
        io::Write as _,
        os::windows::fs::OpenOptionsExt,
    };
    use tokio::{
        net::windows::named_pipe::{NamedPipeServer, ServerOptions},
        sync::Mutex,
    };

    pub struct LocalListener {
        pipe_name: String,
        current: Mutex<NamedPipeServer>,
        token: String,
        token_path: PathBuf,
        /// Exclusive share_mode(0) lock file held for the listener's lifetime.
        _lock: File,
    }

    impl LocalListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            let raw = path.to_string_lossy();
            let hash = sha256_hex(raw.as_bytes());
            let base = env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| path.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from("."));
            let token_dir = base.join("Wovra").join("state").join(&hash[..16]);
            Self::bind_with_token_dir(path, &token_dir)
        }

        pub fn bind_with_token_dir(path: &Path, token_dir: &Path) -> io::Result<Self> {
            let raw = path.to_string_lossy();
            let pipe_name = if raw.starts_with(r"\\.\pipe\") {
                if !is_valid_windows_pipe_name(&raw) {
                    return Err(refused(format!(
                        "ERR_INVALID_PIPE_NAME: invalid Windows named pipe path {raw:?}"
                    )));
                }
                raw.into_owned()
            } else {
                let hash = sha256_hex(raw.as_bytes());
                format!(r"\\.\pipe\wovra-{}", &hash[..16])
            };

            // 1. Fail-closed private state directory with current-user-only ACL via `icacls`.
            let priv_dir = wovra_m1::util::ensure_private_dir(token_dir).map_err(|e| {
                refused(format!("ERR_STATE_DIR_UNSAFE: cannot secure {}: {e}", token_dir.display()))
            })?;

            // 2. Exclusive single-instance lock (`share_mode(0)` — 100% safe std Rust).
            let lock_path = priv_dir.join("ipc.lock");
            let lock = File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .share_mode(0)
                .open(&lock_path)
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("ERR_STATE_LOCKED: another daemon already holds {}: {e}", lock_path.display()),
                    )
                })?;

            // 3. Create first named pipe instance with `first_pipe_instance(true)` and
            //    `reject_remote_clients(true)` before writing the token so a conflicting daemon
            //    can never overwrite an active daemon's `ipc.token`.
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&pipe_name)?;

            // 4. Generate 256-bit CSPRNG hex IPC token and write exclusively with user-only ACL.
            let raw_bytes = wovra_net::pki::random_bytes(32).map_err(|e| {
                io::Error::other(format!("ERR_CSPRNG: cannot generate Windows IPC token: {e}"))
            })?;
            let token = wovra_protocol::hex(&raw_bytes);
            let token_path = priv_dir.join("ipc.token");
            let _ = fs::remove_file(&token_path);
            {
                let mut f = File::options()
                    .write(true)
                    .create_new(true)
                    .share_mode(0)
                    .open(&token_path)?;
                f.write_all(token.as_bytes())?;
                f.sync_all()?;
            }
            // Fail-closed: tighten file ACL explicitly; remove token and refuse startup on failure.
            if let Err(e) = wovra_m1::util::tighten_windows_acl(&token_path, false) {
                let _ = fs::remove_file(&token_path);
                return Err(refused(format!(
                    "ERR_IPC_TOKEN_ACL: failed to restrict {}: {e}",
                    token_path.display()
                )));
            }

            Ok(Self {
                pipe_name,
                current: Mutex::new(server),
                token,
                token_path,
                _lock: lock,
            })
        }

        /// Path to the private `ipc.token` file holding the 256-bit hex authentication token.
        pub fn token_path(&self) -> Option<&Path> {
            Some(&self.token_path)
        }

        /// Accepts the next local Named Pipe client and prepares the next pipe instance immediately.
        pub async fn accept(&self) -> io::Result<LocalConnection> {
            let mut guard = self.current.lock().await;
            guard.connect().await?;
            let next = ServerOptions::new()
                .first_pipe_instance(false)
                .reject_remote_clients(true)
                .create(&self.pipe_name)?;
            let connected = std::mem::replace(&mut *guard, next);
            drop(guard);
            let (reader, writer) = tokio::io::split(connected);
            Ok(LocalConnection {
                reader: Box::new(reader),
                writer: Box::new(writer),
                user: UserSession::from_verified_peer(0),
                expected_auth_token: Some(self.token.clone()),
            })
        }
    }

    impl Drop for LocalListener {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.token_path);
        }
    }
}

#[cfg(test)]
mod common_tests {
    use super::*;

    #[test]
    fn windows_pipe_name_and_token_state_dir_are_deterministic_and_valid() {
        let pipe = windows_default_pipe_name("acct-1", "ws-main");
        assert!(pipe.starts_with(r"\\.\pipe\wovra-"));
        assert_eq!(pipe.len(), r"\\.\pipe\wovra-".len() + 16);
        assert!(is_valid_windows_pipe_name(&pipe));
        assert_eq!(pipe, windows_default_pipe_name("acct-1", "ws-main"));
        assert_ne!(pipe, windows_default_pipe_name("acct-1", "ws-other"));
        assert_ne!(pipe, windows_default_pipe_name("acct-2", "ws-main"));

        let dir = windows_token_state_dir(Path::new("/tmp/LocalAppData"), "acct-1", "ws-main");
        assert!(dir.ends_with(&pipe[r"\\.\pipe\wovra-".len()..]));
    }

    #[test]
    fn windows_pipe_name_validator_rejects_traversal_and_remote_forms() {
        assert!(is_valid_windows_pipe_name(r"\\.\pipe\wovra-0123456789abcdef"));
        for bad in [
            "",
            r"\\.\pipe\",
            r"\\server\pipe\wovra-1",
            r"\\.\pipe\..\evil",
            r"\\.\pipe\sub\name",
            r"\\.\pipe\sub/name",
            "\\\\.\\pipe\\bad\0name",
            "/tmp/wovrad.sock",
        ] {
            assert!(!is_valid_windows_pipe_name(bad), "must reject {bad:?}");
        }
    }

    #[test]
    fn constant_time_token_eq_rejects_empty_wrong_length_and_single_bit_diff() {
        let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(constant_time_token_eq(tok, tok));
        assert!(!constant_time_token_eq("", ""));
        assert!(!constant_time_token_eq(tok, ""));
        assert!(!constant_time_token_eq("", tok));
        assert!(!constant_time_token_eq(tok, &tok[..63]));
        let mut flipped = tok.to_owned();
        flipped.replace_range(63..64, "e");
        assert!(!constant_time_token_eq(tok, &flipped));
    }
}
