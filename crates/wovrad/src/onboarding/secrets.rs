//! Secure storage of this computer: Keychain, Credential Manager or Secret Service.
//!
//! Keychain and Secret Service are reached through a program of the operating system. A secret
//! is written to its input and never appears in its arguments, which every user of the computer
//! could read. Credential Manager is called directly.
//!
//! "There is no such entry" is an answer only if the storage said so. If it does not answer or
//! refuses, that is an error, also when deleting: nobody is told that a token is gone while it
//! may still be there.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::fmt::Debug;
#[cfg(unix)]
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use wovra_m1::{ErrorCode, M1Error};

/// Keeps short secrets under a name. Methods may block.
pub trait SecretStore: Debug + Send + Sync {
    /// `key` was never used before. What fails half-way is removed by `delete`.
    fn put(&self, key: &str, secret: &str) -> Result<(), M1Error>;
    /// `None` only if the storage is certain that there is nothing.
    fn get(&self, key: &str) -> Result<Option<String>, M1Error>;
    /// Succeeds only if nothing is left, also of a `put` or `delete` that was interrupted.
    fn delete(&self, key: &str) -> Result<(), M1Error>;
}

const SERVICE: &str = "app.wovra.account";
/// `security -i` reads lines of at most 4 KiB and Windows keeps 2560 bytes, so a secret is kept
/// in parts.
const PART: usize = 2000;
const MAX_PARTS: usize = 32;

fn unavailable(why: &str) -> M1Error {
    M1Error::new(
        ErrorCode::Storage,
        format!("ERR_SECURE_STORAGE_UNAVAILABLE: {why}; signing in needs it, working offline does not"),
    )
}

fn denied(why: &str) -> M1Error {
    M1Error::new(
        ErrorCode::PolicyDenied,
        format!("ERR_SECURE_STORAGE_DENIED: {why}; unlock it and try again"),
    )
}

/// One item of the store. `key` consists of letters, digits, `.` and `-`.
trait Items: Debug + Send + Sync {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error>;
    fn read(&self, key: &str) -> Result<Option<String>, M1Error>;
    /// Also succeeds if there is no such item.
    fn remove(&self, key: &str) -> Result<(), M1Error>;
}

/// The storage of the operating system for the signed-in user.
#[derive(Debug)]
pub struct OsSecretStore {
    items: Box<dyn Items>,
}

impl Default for OsSecretStore {
    fn default() -> Self {
        #[cfg(target_os = "macos")]
        let items = Keychain::from_env();
        #[cfg(windows)]
        let items = CredentialManager;
        #[cfg(all(unix, not(target_os = "macos")))]
        let items = SecretTool { program: "secret-tool".into() };
        Self { items: Box::new(items) }
    }
}

impl SecretStore for OsSecretStore {
    fn put(&self, key: &str, secret: &str) -> Result<(), M1Error> {
        let text = STANDARD.encode(secret);
        let parts: Vec<&str> =
            text.as_bytes().chunks(PART).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
        if parts.is_empty() || parts.len() > MAX_PARTS {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "ERR_SECRET_SIZE: empty or too long"));
        }
        for (i, part) in parts.iter().enumerate() {
            self.items.write(&item(key, Some(i)), part)?;
        }
        // Says how many there are and is written last, so nobody reads an unfinished secret.
        self.items.write(&item(key, None), &parts.len().to_string())
    }

    fn get(&self, key: &str) -> Result<Option<String>, M1Error> {
        let damaged = || M1Error::new(ErrorCode::Storage, "ERR_ACCOUNT_SESSION_UNREADABLE: sign in again");
        let Some(count) = self.items.read(&item(key, None))? else { return Ok(None) };
        let count: usize = count.parse().ok().filter(|n| *n <= MAX_PARTS).ok_or_else(damaged)?;
        let mut text = String::new();
        for i in 0..count {
            text.push_str(&self.items.read(&item(key, Some(i)))?.ok_or_else(damaged)?);
        }
        let raw = STANDARD.decode(text).map_err(|_| damaged())?;
        String::from_utf8(raw).map(Some).map_err(|_| damaged())
    }

    fn delete(&self, key: &str) -> Result<(), M1Error> {
        self.items.remove(&item(key, None))?;
        let mut parts = 0;
        while parts < MAX_PARTS && self.items.read(&item(key, Some(parts)))?.is_some() {
            parts += 1;
        }
        // Backwards: if this is interrupted, the next attempt still finds what is left.
        (0..parts).rev().try_for_each(|i| self.items.remove(&item(key, Some(i))))
    }
}

fn item(key: &str, part: Option<usize>) -> String {
    part.map_or_else(|| key.to_owned(), |i| format!("{key}.{i}"))
}

// ----------------------------------------------------------------------------------- Programs

#[cfg(unix)]
struct Answer {
    code: Option<i32>,
    stdout: String,
    /// Only to tell errors apart. Never part of one.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    stderr: String,
}

/// Runs a program of the system with `input`. Its output is never part of an error.
#[cfg(unix)]
fn run(program: &str, args: &[&str], input: &str) -> Result<Answer, M1Error> {
    use crate::cli;
    const TIMEOUT: Duration = Duration::from_secs(20);
    let mut cmd = Command::new(program);
    cmd.args(args).env("LC_ALL", "C");
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child =
        cli::own_group(&mut cmd).spawn().map_err(|_| unavailable("its program could not be started"))?;
    let (out, err) = (child.stdout.take().map(cli::drain), child.stderr.take().map(cli::drain));
    if let Some(mut stdin) = child.stdin.take() {
        // A program that ends early is judged by its exit code.
        let _ = stdin.write_all(input.as_bytes());
    }
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let until = Instant::now() + Duration::from_secs(1);
                let stdout = out.map(|o| cli::collect(&o, until)).unwrap_or_default();
                let stderr = err.map(|o| cli::collect(&o, until)).unwrap_or_default();
                return Ok(Answer { code: status.code(), stdout, stderr });
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                cli::kill_group(&mut child);
                return Err(unavailable("it did not answer"));
            }
        }
    }
}

// -------------------------------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
const ENV_KEYCHAIN_FILE: &str = "WOVRA_KEYCHAIN_FILE";

#[cfg(target_os = "macos")]
#[derive(Debug)]
enum KeychainTarget {
    Default,
    Explicit(PathBuf),
    Invalid(&'static str),
}

#[cfg(target_os = "macos")]
fn validate_explicit_keychain_path(path: &std::path::Path) -> Result<&str, &'static str> {
    use std::os::unix::fs::MetadataExt;
    let raw = path.to_str().ok_or("explicit keychain path is not valid UTF-8")?;
    if raw.is_empty() || !path.is_absolute() {
        return Err("explicit keychain path must be absolute");
    }
    if raw.chars().any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\')) {
        return Err("explicit keychain path contains forbidden characters");
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !name.ends_with(".keychain-db") && !name.ends_with(".keychain") {
        return Err("explicit keychain path must end with .keychain-db or .keychain");
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "explicit keychain file is missing")?;
    if !meta.file_type().is_file() {
        return Err("explicit keychain path must be a regular file");
    }
    let uid = rustix::process::getuid().as_raw();
    if meta.uid() != uid {
        return Err("explicit keychain file is not owned by the current user");
    }
    let parent = path.parent().ok_or("explicit keychain path has no parent directory")?;
    let pmeta = std::fs::symlink_metadata(parent).map_err(|_| "explicit keychain parent is missing")?;
    if !pmeta.file_type().is_dir() || pmeta.uid() != uid || (pmeta.mode() & 0o022) != 0 {
        return Err("explicit keychain parent directory must be private to the current user");
    }
    Ok(raw)
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct Keychain {
    /// Another keychain than the default one.
    target: KeychainTarget,
}

#[cfg(target_os = "macos")]
impl Keychain {
    const PROGRAM: &str = "/usr/bin/security";

    fn from_env() -> Self {
        Self::from_env_value(std::env::var_os(ENV_KEYCHAIN_FILE))
    }

    fn from_env_value(raw: Option<std::ffi::OsString>) -> Self {
        match raw {
            None => Self { target: KeychainTarget::Default },
            // Any explicitly set value—including empty string—must validate; never fall back to Default!
            Some(v) => {
                let path = PathBuf::from(v);
                match validate_explicit_keychain_path(&path) {
                    Ok(_) => Self { target: KeychainTarget::Explicit(path) },
                    Err(why) => Self { target: KeychainTarget::Invalid(why) },
                }
            }
        }
    }

    fn explicit_path(&self) -> Result<Option<&str>, M1Error> {
        match &self.target {
            KeychainTarget::Default => Ok(None),
            KeychainTarget::Explicit(p) => validate_explicit_keychain_path(p).map(Some).map_err(unavailable),
            KeychainTarget::Invalid(why) => Err(unavailable(why)),
        }
    }

    fn ask(&self, args: &[&str]) -> Result<Option<String>, M1Error> {
        let file = self.explicit_path()?;
        let args: Vec<&str> = args.iter().copied().chain(file).collect();
        let a = run(Self::PROGRAM, &args, "")?;
        let found = Self::judge(a.code)?;
        // The same answer is given if there is no keychain at all.
        if !found && !self.exists()? {
            return Err(unavailable("there is no keychain"));
        }
        Ok(found.then(|| a.stdout.trim_end().to_owned()))
    }

    /// Looks for its file only, which never asks the user to unlock it.
    fn exists(&self) -> Result<bool, M1Error> {
        match &self.target {
            KeychainTarget::Explicit(f) => Ok(validate_explicit_keychain_path(f).is_ok()),
            KeychainTarget::Invalid(why) => Err(unavailable(why)),
            KeychainTarget::Default => {
                let file: PathBuf =
                    run(Self::PROGRAM, &["default-keychain"], "")?.stdout.trim().trim_matches('"').into();
                Ok(file.is_file())
            }
        }
    }

    /// Whether the entry was found. The program exits with the last byte of the error number.
    fn judge(code: Option<i32>) -> Result<bool, M1Error> {
        match code {
            Some(0) => Ok(true),
            // errSecItemNotFound
            Some(44) => Ok(false),
            // errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled
            Some(36 | 51 | 128) => Err(denied("the keychain is locked or refused access")),
            _ => Err(unavailable("the keychain could not be used")),
        }
    }
}

#[cfg(target_os = "macos")]
impl Items for Keychain {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error> {
        let file = self.explicit_path()?.map(|k| format!(" \"{k}\"")).unwrap_or_default();
        let line = format!("add-generic-password -U -a {key} -s {SERVICE} -w {value}{file}\n");
        run(Self::PROGRAM, &["-i"], &line)?;
        // In this mode the exit code says nothing about the command.
        match self.read(key)?.as_deref() == Some(value) {
            true => Ok(()),
            false => Err(unavailable("the keychain did not take the entry")),
        }
    }

    fn read(&self, key: &str) -> Result<Option<String>, M1Error> {
        self.ask(&["find-generic-password", "-a", key, "-s", SERVICE, "-w"])
    }

    fn remove(&self, key: &str) -> Result<(), M1Error> {
        self.ask(&["delete-generic-password", "-a", key, "-s", SERVICE]).map(|_| ())
    }
}

// ------------------------------------------------------------------------------------ Windows

/// Generic credentials of the signed-in user, called `<item>.app.wovra.account`.
#[cfg(windows)]
#[derive(Debug)]
struct CredentialManager;

#[cfg(windows)]
impl CredentialManager {
    fn entry(key: &str) -> Result<keyring::Entry, M1Error> {
        keyring::Entry::new(SERVICE, key).map_err(Self::failed)
    }

    /// What the library says could contain the entry, so it is not repeated.
    fn failed(e: keyring::Error) -> M1Error {
        match e {
            keyring::Error::NoStorageAccess(_) => denied("Windows refused access to its credentials"),
            _ => unavailable("Windows could not use its credentials"),
        }
    }
}

#[cfg(windows)]
impl Items for CredentialManager {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error> {
        Self::entry(key)?.set_secret(value.as_bytes()).map_err(Self::failed)
    }

    fn read(&self, key: &str) -> Result<Option<String>, M1Error> {
        match Self::entry(key)?.get_secret() {
            Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Self::failed(e)),
        }
    }

    fn remove(&self, key: &str) -> Result<(), M1Error> {
        match Self::entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(Self::failed(e)),
        }
    }
}

// -------------------------------------------------------------------------------------- Linux

/// The Secret Service (GNOME Keyring, KWallet) through `secret-tool` of libsecret.
#[cfg(all(unix, any(not(target_os = "macos"), test)))]
#[derive(Debug)]
struct SecretTool {
    program: PathBuf,
}

#[cfg(all(unix, any(not(target_os = "macos"), test)))]
impl SecretTool {
    fn ask(&self, args: &[&str], input: &str) -> Result<Option<String>, M1Error> {
        let a = run(&self.program.to_string_lossy(), args, input)?;
        Self::judge(a.code, &a.stderr).map(|found| found.then(|| a.stdout.trim_end().to_owned()))
    }

    /// Whether the entry was found. The program ends with 1 both if there is none and if the
    /// service failed, but only in the second case does it say something.
    fn judge(code: Option<i32>, stderr: &str) -> Result<bool, M1Error> {
        match code {
            Some(0) => Ok(true),
            Some(1) if stderr.trim().is_empty() => Ok(false),
            _ => {
                let said = stderr.to_ascii_lowercase();
                let refused = ["locked", "denied", "dismissed", "cancel", "not authorized"];
                Err(match refused.iter().any(|w| said.contains(w)) {
                    true => denied("the secret service is locked or refused access"),
                    false => unavailable("the secret service could not be used"),
                })
            }
        }
    }
}

#[cfg(all(unix, any(not(target_os = "macos"), test)))]
impl Items for SecretTool {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error> {
        let args = ["store", "--label=Wovra account", "service", SERVICE, "account", key];
        match self.ask(&args, value)? {
            Some(_) => Ok(()),
            None => Err(unavailable("the secret service did not take the entry")),
        }
    }

    fn read(&self, key: &str) -> Result<Option<String>, M1Error> {
        self.ask(&["lookup", "service", SERVICE, "account", key], "")
    }

    fn remove(&self, key: &str) -> Result<(), M1Error> {
        self.ask(&["clear", "service", SERVICE, "account", key], "")?;
        match self.read(key)? {
            None => Ok(()),
            Some(_) => Err(unavailable("the secret service did not remove the entry")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };

    fn code<T: Debug>(r: Result<T, M1Error>) -> String {
        r.unwrap_err().message().split(':').next().unwrap().to_owned()
    }

    /// Fails from the `n`th change on.
    #[derive(Debug, Clone, Default)]
    struct Flaky(Arc<Mutex<State>>);

    type State = (BTreeMap<String, String>, Option<usize>);

    impl Flaky {
        fn change(&self, f: impl FnOnce(&mut BTreeMap<String, String>)) -> Result<(), M1Error> {
            let mut s = self.0.lock().unwrap();
            match &mut s.1 {
                Some(0) => return Err(unavailable("test")),
                Some(n) => *n -= 1,
                None => {}
            }
            f(&mut s.0);
            Ok(())
        }
        fn fail_after(&self, n: Option<usize>) {
            self.0.lock().unwrap().1 = n;
        }
        fn left(&self) -> usize {
            self.0.lock().unwrap().0.len()
        }
    }

    impl Items for Flaky {
        fn write(&self, key: &str, value: &str) -> Result<(), M1Error> {
            self.change(|m| _ = m.insert(key.into(), value.into()))
        }
        fn read(&self, key: &str) -> Result<Option<String>, M1Error> {
            Ok(self.0.lock().unwrap().0.get(key).cloned())
        }
        fn remove(&self, key: &str) -> Result<(), M1Error> {
            self.change(|m| _ = m.remove(key))
        }
    }

    #[test]
    fn what_was_interrupted_is_never_read_and_can_be_removed() {
        let items = Flaky::default();
        let store = OsSecretStore { items: Box::new(items.clone()) };
        let long = "x".repeat(5000);
        store.put("old", "kept").unwrap();
        let old = items.left();
        for n in 0..5 {
            items.fail_after(Some(n));
            // Four parts and the item that counts them.
            assert!(store.put("new", &long).is_err(), "{n}");
            assert!(store.get("new").unwrap().is_none(), "half a secret was read");
            assert_eq!(store.get("old").unwrap().as_deref(), Some("kept"), "the old one is lost");
            items.fail_after(None);
            store.delete("new").unwrap();
            assert_eq!(items.left(), old, "something is left after {n}");
        }
        for n in 0..5 {
            store.put("new", &long).unwrap();
            items.fail_after(Some(n));
            assert_eq!(code(store.delete("new")), "ERR_SECURE_STORAGE_UNAVAILABLE");
            items.fail_after(None);
            store.delete("new").unwrap();
            assert_eq!(items.left(), old, "something is left after {n}");
        }
    }

    /// The program itself is not here, but what it does is known: this one does the same.
    #[cfg(unix)]
    #[test]
    fn the_secret_service_is_not_taken_for_empty_when_it_fails() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let program = tmp.path().join("secret-tool");
        fs::write(
            &program,
            r#"#!/bin/sh
dir="$(dirname "$0")"
if [ -f "$dir/fail" ]; then cat "$dir/fail" >&2; exit 1; fi
for last; do :; done
case "$1" in
  store) cat >"$dir/item-$last" ;;
  lookup) [ -f "$dir/item-$last" ] || exit 1; cat "$dir/item-$last" ;;
  clear) [ -f "$dir/stuck" ] || rm -f "$dir/item-$last" ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let store = OsSecretStore { items: Box::new(SecretTool { program }) };
        assert!(store.get("k").unwrap().is_none());
        store.delete("k").unwrap();
        store.put("k", "s3cret").unwrap();
        assert_eq!(store.get("k").unwrap().as_deref(), Some("s3cret"));

        for (says, expected) in [
            ("secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY", "ERR_SECURE_STORAGE_UNAVAILABLE"),
            ("secret-tool: Cannot get secret of a locked object", "ERR_SECURE_STORAGE_DENIED"),
            ("secret-tool: Prompt was dismissed", "ERR_SECURE_STORAGE_DENIED"),
        ] {
            fs::write(tmp.path().join("fail"), says).unwrap();
            assert_eq!(code(store.get("k")), expected);
            assert_eq!(code(store.delete("k")), expected);
            assert_eq!(code(store.put("other", "x")), expected);
        }
        fs::remove_file(tmp.path().join("fail")).unwrap();
        fs::write(tmp.path().join("stuck"), "").unwrap();
        assert_eq!(code(store.delete("k")), "ERR_SECURE_STORAGE_UNAVAILABLE");
        fs::remove_file(tmp.path().join("stuck")).unwrap();
        store.delete("k").unwrap();
        assert!(store.get("k").unwrap().is_none());

        let missing = OsSecretStore { items: Box::new(SecretTool { program: tmp.path().join("no") }) };
        assert_eq!(code(missing.get("k")), "ERR_SECURE_STORAGE_UNAVAILABLE");
        assert_eq!(code(missing.delete("k")), "ERR_SECURE_STORAGE_UNAVAILABLE");
    }

    /// A keychain of its own, which is not added to those of the user.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_keychain_keeps_and_forgets_and_says_when_it_cannot() {
        let before_default = run(Keychain::PROGRAM, &["default-keychain", "-d", "user"], "").unwrap().stdout;
        let before_list = run(Keychain::PROGRAM, &["list-keychains", "-d", "user"], "").unwrap().stdout;

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("test.keychain-db");
        let path = file.to_str().unwrap();
        let security = |args: &[&str]| run(Keychain::PROGRAM, args, "").unwrap().code;
        assert_eq!(security(&["create-keychain", "-p", "test", path]), Some(0));
        let store =
            OsSecretStore { items: Box::new(Keychain { target: KeychainTarget::Explicit(file.clone()) }) };
        assert!(store.get("k").unwrap().is_none());
        store.delete("k").unwrap();
        let long = "\"quoted\" $(x) ü\n".repeat(600);
        store.put("k", &long).unwrap();
        store.put("k2", "short").unwrap();
        assert_eq!(store.get("k").unwrap().as_deref(), Some(long.as_str()));
        store.delete("k").unwrap();
        assert!(store.get("k").unwrap().is_none());
        assert!(store.items.read("k.0").unwrap().is_none());
        assert_eq!(store.get("k2").unwrap().as_deref(), Some("short"));
        security(&["delete-keychain", path]);
        for r in [store.put("k", "x"), store.delete("k2"), store.get("k2").map(|_| ())] {
            assert_eq!(code(r), "ERR_SECURE_STORAGE_UNAVAILABLE");
        }

        // Reject unsafe explicit paths fail-closed (never fall back to user default keychain),
        // including an explicitly set empty `WOVRA_KEYCHAIN_FILE=""`.
        assert!(matches!(Keychain::from_env_value(None).target, KeychainTarget::Default));
        let empty_env_store =
            OsSecretStore { items: Box::new(Keychain::from_env_value(Some(std::ffi::OsString::from("")))) };
        assert_eq!(code(empty_env_store.put("k", "x")), "ERR_SECURE_STORAGE_UNAVAILABLE");
        assert_eq!(code(empty_env_store.get("k").map(|_| ())), "ERR_SECURE_STORAGE_UNAVAILABLE");
        assert_eq!(code(empty_env_store.delete("k")), "ERR_SECURE_STORAGE_UNAVAILABLE");

        assert!(validate_explicit_keychain_path(std::path::Path::new("rel.keychain-db")).is_err());
        assert!(validate_explicit_keychain_path(&tmp.path().join("bad\"quote.keychain-db")).is_err());
        assert!(validate_explicit_keychain_path(&tmp.path().join("wrong-ext.txt")).is_err());
        let invalid_store =
            OsSecretStore { items: Box::new(Keychain { target: KeychainTarget::Invalid("bad test path") }) };
        assert_eq!(code(invalid_store.put("k", "x")), "ERR_SECURE_STORAGE_UNAVAILABLE");
        assert_eq!(code(invalid_store.get("k").map(|_| ())), "ERR_SECURE_STORAGE_UNAVAILABLE");
        assert_eq!(code(invalid_store.delete("k")), "ERR_SECURE_STORAGE_UNAVAILABLE");

        assert!(Keychain { target: KeychainTarget::Default }.exists().is_ok());
        assert!(Keychain::judge(Some(0)).unwrap() && !Keychain::judge(Some(44)).unwrap());
        for refused in [36, 51, 128] {
            assert_eq!(code(Keychain::judge(Some(refused))), "ERR_SECURE_STORAGE_DENIED");
        }
        assert_eq!(code(Keychain::judge(None)), "ERR_SECURE_STORAGE_UNAVAILABLE");

        let after_default = run(Keychain::PROGRAM, &["default-keychain", "-d", "user"], "").unwrap().stdout;
        let after_list = run(Keychain::PROGRAM, &["list-keychains", "-d", "user"], "").unwrap().stdout;
        assert_eq!(before_default, after_default);
        assert_eq!(before_list, after_list);
    }
}
