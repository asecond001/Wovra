//! Secure storage of this computer: Keychain, Secret Service or DPAPI.
//!
//! Each is reached through a program of the operating system. A secret is written to its input
//! and never appears in its arguments, which every user of the computer could read.

use crate::cli;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fmt::Debug,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use wovra_m1::{ErrorCode, M1Error};

/// Keeps short secrets under a name. Methods may block.
pub trait SecretStore: Debug + Send + Sync {
    fn put(&self, key: &str, secret: &str) -> Result<(), M1Error>;
    fn get(&self, key: &str) -> Result<Option<String>, M1Error>;
    /// Also succeeds if there is nothing to delete.
    fn delete(&self, key: &str) -> Result<(), M1Error>;
}

#[cfg(not(windows))]
const SERVICE: &str = "app.wovra.account";
const TIMEOUT: Duration = Duration::from_secs(20);
/// `security -i` reads lines of at most 4 KiB, so a secret is kept in parts.
const PART: usize = 2000;
const MAX_PARTS: usize = 32;

#[derive(Debug, Clone)]
pub struct OsSecretStore {
    /// Where the encrypted file is kept on Windows.
    #[cfg_attr(not(windows), allow(dead_code))]
    dir: PathBuf,
    /// Another keychain than the default one.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    keychain: Option<PathBuf>,
}

impl OsSecretStore {
    pub fn new(dir: &Path) -> Self {
        Self { dir: dir.to_owned(), keychain: None }
    }
}

fn unavailable(why: &str) -> M1Error {
    M1Error::new(
        ErrorCode::Storage,
        format!("ERR_SECURE_STORAGE_UNAVAILABLE: {why}; signing in needs it, working offline does not"),
    )
}

struct Answer {
    code: Option<i32>,
    stdout: String,
}

/// Runs a program of the system with `input`. Its output is never part of an error.
fn run(program: &str, args: &[&str], input: &str) -> Result<Answer, M1Error> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    wovra_m1::util::hide_windows_console(&mut cmd);
    let mut child =
        cli::own_group(&mut cmd).spawn().map_err(|_| unavailable("its program could not be started"))?;
    let out = child.stdout.take().map(cli::drain);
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
                return Ok(Answer { code: status.code(), stdout });
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                cli::kill_group(&mut child);
                return Err(unavailable("it did not answer"));
            }
        }
    }
}

/// One item of the store. `key` consists of letters, digits, `.` and `-`.
trait Items {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error>;
    fn read(&self, key: &str) -> Result<Option<String>, M1Error>;
    fn remove(&self, key: &str) -> Result<(), M1Error>;
}

#[cfg(target_os = "macos")]
impl OsSecretStore {
    const PROGRAM: &str = "/usr/bin/security";
    const NOT_FOUND: i32 = 44;

    fn with_keychain<'a>(&'a self, args: &[&'a str]) -> Vec<&'a str> {
        let keychain = self.keychain.as_deref().and_then(Path::to_str);
        args.iter().copied().chain(keychain).collect()
    }
}

#[cfg(target_os = "macos")]
impl Items for OsSecretStore {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error> {
        let keychain = self.keychain.as_ref().map(|k| format!(" \"{}\"", k.display())).unwrap_or_default();
        let line = format!("add-generic-password -U -a {key} -s {SERVICE} -w {value}{keychain}\n");
        run(Self::PROGRAM, &["-i"], &line)?;
        // In this mode the exit code says nothing about the command.
        match self.read(key)?.as_deref() == Some(value) {
            true => Ok(()),
            false => Err(unavailable("the keychain did not take the entry")),
        }
    }

    fn read(&self, key: &str) -> Result<Option<String>, M1Error> {
        let args = self.with_keychain(&["find-generic-password", "-a", key, "-s", SERVICE, "-w"]);
        let a = run(Self::PROGRAM, &args, "")?;
        match a.code {
            Some(0) => Ok(Some(a.stdout.trim_end().to_owned())),
            Some(Self::NOT_FOUND) => Ok(None),
            _ => Err(unavailable("the keychain is locked or refused access")),
        }
    }

    fn remove(&self, key: &str) -> Result<(), M1Error> {
        let args = self.with_keychain(&["delete-generic-password", "-a", key, "-s", SERVICE]);
        match run(Self::PROGRAM, &args, "")?.code {
            Some(0 | Self::NOT_FOUND) => Ok(()),
            _ => Err(unavailable("the keychain is locked or refused access")),
        }
    }
}

#[cfg(windows)]
impl OsSecretStore {
    /// Encrypted for the signed-in user by the data protection API of Windows.
    fn protect(&self, how: &str, input: &str) -> Result<String, M1Error> {
        let script = format!(
            "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; \
             $b=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); \
             [Console]::Out.Write([Convert]::ToBase64String(\
             [Security.Cryptography.ProtectedData]::{how}($b,$null,'CurrentUser')))"
        );
        let a = run("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &script], input)?;
        match a.code {
            Some(0) if !a.stdout.trim().is_empty() => Ok(a.stdout.trim().to_owned()),
            _ => Err(unavailable("Windows did not encrypt or decrypt the entry")),
        }
    }

    fn file(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.dpapi"))
    }
}

#[cfg(windows)]
impl Items for OsSecretStore {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error> {
        let sealed = self.protect("Protect", value)?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
        tmp.write_all(sealed.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.file(key)).map_err(|e| M1Error::from(e.error))?;
        Ok(())
    }

    fn read(&self, key: &str) -> Result<Option<String>, M1Error> {
        match std::fs::read_to_string(self.file(key)) {
            Ok(sealed) => self.protect("Unprotect", &sealed).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn remove(&self, key: &str) -> Result<(), M1Error> {
        match std::fs::remove_file(self.file(key)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
impl Items for OsSecretStore {
    fn write(&self, key: &str, value: &str) -> Result<(), M1Error> {
        let args = ["store", "--label=Wovra account", "service", SERVICE, "account", key];
        match run("secret-tool", &args, value)?.code {
            Some(0) => Ok(()),
            _ => Err(unavailable("the secret service did not take the entry")),
        }
    }

    fn read(&self, key: &str) -> Result<Option<String>, M1Error> {
        let a = run("secret-tool", &["lookup", "service", SERVICE, "account", key], "")?;
        match a.code {
            Some(0) => Ok(Some(a.stdout.trim_end().to_owned())),
            // It does not tell a missing entry from a missing service. Writing does.
            _ => Ok(None),
        }
    }

    fn remove(&self, key: &str) -> Result<(), M1Error> {
        run("secret-tool", &["clear", "service", SERVICE, "account", key], "")?;
        match self.read(key)? {
            None => Ok(()),
            Some(_) => Err(unavailable("the secret service did not remove the entry")),
        }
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
        // One item holds how many follow, so nobody reads half of the old and half of the new.
        self.delete(key)?;
        for (i, part) in parts.iter().enumerate() {
            self.write(&item(key, Some(i)), part)?;
        }
        // Base64 as well, since Windows takes nothing else.
        self.write(&item(key, None), &STANDARD.encode(format!("{:03}", parts.len())))
    }

    fn get(&self, key: &str) -> Result<Option<String>, M1Error> {
        let damaged = || M1Error::new(ErrorCode::Storage, "ERR_ACCOUNT_SESSION_UNREADABLE: sign in again");
        let Some(count) = self.read(&item(key, None))? else { return Ok(None) };
        let count = STANDARD.decode(count).ok().and_then(|c| String::from_utf8(c).ok());
        let count: usize =
            count.and_then(|c| c.parse().ok()).filter(|n| *n <= MAX_PARTS).ok_or_else(damaged)?;
        let mut text = String::new();
        for i in 0..count {
            text.push_str(&self.read(&item(key, Some(i)))?.ok_or_else(damaged)?);
        }
        let raw = STANDARD.decode(text).map_err(|_| damaged())?;
        String::from_utf8(raw).map(Some).map_err(|_| damaged())
    }

    fn delete(&self, key: &str) -> Result<(), M1Error> {
        self.remove(&item(key, None))?;
        for i in 0..MAX_PARTS {
            if self.read(&item(key, Some(i)))?.is_none() {
                break;
            }
            self.remove(&item(key, Some(i)))?;
        }
        Ok(())
    }
}

fn item(key: &str, part: Option<usize>) -> String {
    part.map_or_else(|| key.to_owned(), |i| format!("{key}.{i}"))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// A keychain of its own, which is not added to those of the user.
    #[test]
    fn the_keychain_keeps_replaces_and_forgets() {
        let tmp = tempfile::tempdir().unwrap();
        let keychain = tmp.path().join("test.keychain-db");
        let path = keychain.to_str().unwrap();
        assert_eq!(
            run("/usr/bin/security", &["create-keychain", "-p", "test", path], "").unwrap().code,
            Some(0)
        );
        let store = OsSecretStore { dir: tmp.path().into(), keychain: Some(keychain.clone()) };
        assert!(store.get("k").unwrap().is_none());
        store.delete("k").unwrap();
        let long = "\"quoted\" $(x) ü\n".repeat(600);
        store.put("k", &long).unwrap();
        assert_eq!(store.get("k").unwrap().as_deref(), Some(long.as_str()));
        store.put("k", "short").unwrap();
        assert_eq!(store.get("k").unwrap().as_deref(), Some("short"));
        assert!(store.get("other").unwrap().is_none());
        store.delete("k").unwrap();
        assert!(store.get("k").unwrap().is_none());
        assert!(store.read("k.0").unwrap().is_none());
        run("/usr/bin/security", &["delete-keychain", path], "").unwrap();
        assert!(store.put("k", "x").unwrap_err().message().contains("ERR_SECURE_STORAGE_UNAVAILABLE"));
    }
}
