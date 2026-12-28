use prost::Message;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};
use wovrad::local_v1::{
    LocalRequest, LocalResponse, M1CallRequest, local_request::Body as Req, local_response::Body as Res,
};

pub struct Env {
    pub dir: PathBuf,
    pub repo: PathBuf,
    pub sock: PathBuf,
    pub db: PathBuf,
    _tmp: tempfile::TempDir,
}

impl Env {
    /// A workspace with one commit on `main` and a home that holds no login.
    pub fn new() -> Self {
        // Unix socket paths are short, so stay out of the long per-user temp directory.
        let tmp = tempfile::Builder::new().prefix("wovrad").tempdir_in("/tmp").unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        let repo = dir.join("repo");
        fs::create_dir(&repo).unwrap();
        fs::create_dir(dir.join("home")).unwrap();
        let env =
            Self { sock: dir.join("run/d.sock"), db: dir.join("data/replica.db"), repo, dir, _tmp: tmp };
        env.git(&["init", "-q", "-b", "main"]);
        fs::write(env.repo.join("a.txt"), "a\n").unwrap();
        env.git(&["add", "-A"]);
        env.git(&["commit", "-q", "-m", "initial"]);
        env
    }

    pub fn git(&self, args: &[&str]) -> String {
        git(&self.repo, args)
    }

    pub fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wovrad"));
        c.arg("--socket").arg(&self.sock).arg("--db").arg(&self.db).args(["--workspace", "ws1"]);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.dir.join("home"))
            .env("WOVRA_WORKSPACE_DIR", &self.repo)
            .env("WOVRA_CODEX_BIN", self.dir.join("codex"))
            .env("WOVRA_TEST_FAKE_CODEX_EGRESS", "1");
        c
    }

    pub fn start(&self) -> Daemon {
        Daemon::spawn(self.command())
    }

    /// Installs a fake Codex and a login for it.
    pub fn fake_codex(&self, body: &str) {
        let bin = self.dir.join("codex");
        fs::write(
            &bin,
            format!(
                "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo fake; exit 0; }}\ncat >/dev/null\n{body}\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(self.dir.join("home/.codex")).unwrap();
        fs::write(self.dir.join("home/.codex/auth.json"), r#"{"OPENAI_API_KEY":"sk-test-0123456789abcdef"}"#)
            .unwrap();
    }

    pub fn connect(&self) -> Client {
        Client { stream: UnixStream::connect(&self.sock).unwrap(), next: 1 }
    }
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=Test", "-c", "user.email=test@wovra.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
}

/// A running daemon, killed when dropped.
pub struct Daemon {
    pub child: Child,
    pub ready: Value,
}

impl Daemon {
    pub fn spawn(mut command: Command) -> Self {
        let mut child = command.stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "wovrad exited early: {:?}", child.wait());
        Self { ready: serde_json::from_str(&line).unwrap(), child }
    }

    /// `SIGKILL`: no handler runs and nothing is cleaned up.
    pub fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// `SIGTERM`: an orderly stop.
    pub fn stop(mut self) {
        let pid = self.child.id().to_string();
        assert!(Command::new("/bin/kill").args(["-TERM", &pid]).status().unwrap().success());
        let status = wait_for("wovrad to stop", || self.child.try_wait().unwrap());
        assert!(status.success(), "{status}");
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs a daemon that is expected to refuse to start and returns its message.
pub fn refused(mut command: Command) -> String {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    wait_for("wovrad to refuse", || child.try_wait().unwrap());
    let Output { status, stderr, .. } = child.wait_with_output().unwrap();
    assert!(!status.success());
    String::from_utf8(stderr).unwrap()
}

pub struct Client {
    pub stream: UnixStream,
    next: u64,
}

impl Client {
    pub fn send(&mut self, body: Req) -> u64 {
        let id = self.next;
        self.next += 1;
        self.stream
            .write_all(
                &wovrad::encode_frame(&LocalRequest {
                    request_id: id,
                    auth_token: String::new(),
                    body: Some(body),
                })
                .unwrap(),
            )
            .unwrap();
        id
    }

    pub fn send_m1(&mut self, method: &str, params: Value) -> u64 {
        self.send(Req::M1Call(M1CallRequest { method: method.into(), params_json: params.to_string() }))
    }

    pub fn receive(&mut self) -> (u64, Res) {
        self.stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let (mut len, mut shift) = (0usize, 0);
        loop {
            let mut b = [0u8];
            self.stream.read_exact(&mut b).unwrap();
            len |= usize::from(b[0] & 0x7f) << shift;
            shift += 7;
            if b[0] & 0x80 == 0 {
                break;
            }
        }
        let mut buf = vec![0; len];
        self.stream.read_exact(&mut buf).unwrap();
        let r = LocalResponse::decode(&buf[..]).unwrap();
        (r.request_id, r.body.unwrap())
    }

    pub fn request(&mut self, body: Req) -> Res {
        let id = self.send(body);
        let (got, res) = self.receive();
        assert_eq!(got, id);
        res
    }

    pub fn m1(&mut self, method: &str, params: Value) -> Result<Value, String> {
        m1_result(
            self.request(Req::M1Call(M1CallRequest {
                method: method.into(),
                params_json: params.to_string(),
            })),
        )
    }

    #[track_caller]
    pub fn ok(&mut self, method: &str, params: Value) -> Value {
        self.m1(method, params).unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// The stable code a rejected call starts with.
    #[track_caller]
    pub fn code(&mut self, method: &str, params: Value) -> String {
        let message = self.m1(method, params).expect_err(method);
        message.split(':').next().unwrap().to_owned()
    }

    pub fn wait_status(&mut self, graph: &str, status: &str) -> Value {
        wait_for(status, || {
            let g = self.ok("m1.graph.get", json!({ "graph_id": graph }));
            (g["status"] == status).then_some(g)
        })
    }
}

pub fn m1_result(res: Res) -> Result<Value, String> {
    match res {
        Res::M1Call(r) => Ok(serde_json::from_str(&r.result_json).unwrap()),
        Res::Error(e) => Err(e.message),
        other => panic!("unexpected reply: {other:?}"),
    }
}

pub fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if let Some(v) = probe() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(15));
    }
}

pub fn alive(pid: &str) -> bool {
    Command::new("/bin/ps").args(["-p", pid, "-o", "pid="]).output().unwrap().status.success()
}
