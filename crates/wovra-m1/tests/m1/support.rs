use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use wovra_m1::{
    ApprovalBinding, AuthenticatedSession, CodexConfig, EngineConfig, EngineSpec, ErrorCode, FileEdit,
    M1Engine, Result, RunLimits, TaskGraph, TaskGraphPlan, TaskNodeSpec, UserSession,
};

pub const PROJECT: &str = "proj-a";
/// Marker used by tests to prove that something never reached the disk or a process.
pub const MARKER: &str = "NON_SENSITIVE_MARKER";

pub struct Fixture {
    pub dir: PathBuf,
    pub repo: PathBuf,
    _tmp: tempfile::TempDir,
}

pub fn fixture(files: &[(&str, &str)]) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let repo = dir.join("repo");
    fs::create_dir(&repo).unwrap();
    let f = Fixture { dir, repo, _tmp: tmp };
    f.git(&["init", "-q", "-b", "main"]);
    for (path, content) in files {
        let path = f.repo.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    f.commit("initial");
    f
}

pub fn python_fixture() -> Fixture {
    fixture(&[
        ("lib.py", "def calc(x):\n    return x + 1\n"),
        ("caller.py", "from lib import calc\nassert calc(2) == 3\n"),
    ])
}

pub fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@wovra.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "-c",
            "maintenance.autoDetach=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "init.templateDir=",
        ])
        .args(args)
        .current_dir(dir)
        .env("HOME", "/var/empty")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
}

impl Fixture {
    pub fn git(&self, args: &[&str]) -> String {
        git_in(&self.repo, args)
    }

    pub fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    pub fn sha(&self, rev: &str) -> String {
        self.git(&["rev-parse", rev])
    }

    pub fn show(&self, rev: &str, path: &str) -> String {
        self.git(&["show", &format!("{rev}:{path}")])
    }

    pub fn config(&self) -> EngineConfig {
        EngineConfig {
            state_root: self.dir.join("state"),
            account_id: "local".into(),
            workspace_id: PROJECT.into(),
            replica_path: self.dir.join("replica.db"),
            workspace_dir: Some(self.repo.clone()),
            rebind: false,
            // Tests never discover or run an installed Codex.
            codex: CodexConfig {
                binary: Some(self.dir.join("no-codex")),
                auth_home: Some(self.dir.join("no-auth")),
            },
            limits: RunLimits {
                engine_timeout: Duration::from_secs(60),
                verify_timeout: Duration::from_secs(60),
                ..RunLimits::default()
            },
        }
    }

    pub fn open(&self) -> Arc<M1Engine> {
        open(self.config())
    }
}

pub fn open(config: EngineConfig) -> Arc<M1Engine> {
    Arc::new(M1Engine::open(config).unwrap())
}

/// Reopens the same store once background threads of a stopped engine have let go of it.
pub fn reopen(config: &EngineConfig) -> Arc<M1Engine> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match M1Engine::open(config.clone()) {
            Ok(e) => return Arc::new(e),
            Err(e) if e.code() == ErrorCode::StateLocked && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// Drops an engine once background threads have let go of it, so its lock is free afterwards.
pub fn close(e: Arc<M1Engine>) {
    let mut e = Some(e);
    wait_for("the engine to be unused", || match Arc::try_unwrap(e.take().unwrap()) {
        Ok(engine) => {
            drop(engine);
            Some(())
        }
        Err(shared) => {
            e = Some(shared);
            None
        }
    });
}

pub fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(v) = probe() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[track_caller]
pub fn code<T>(result: Result<T>) -> ErrorCode {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => {
            assert!(e.to_string().starts_with(e.code().as_str()), "{e}");
            e.code()
        }
    }
}

pub fn user() -> AuthenticatedSession {
    AuthenticatedSession::User(UserSession::from_verified_peer(501))
}

/// Session of a real attempt that stays busy until its node `w` is discarded.
pub fn worker(f: &Fixture, e: &Arc<M1Engine>, graph: &str) -> AuthenticatedSession {
    e.create_graph(plan(f, graph, vec![delayed(node("w", &[], &[("worker.txt", "x")]), 50_000)])).unwrap();
    e.start_graph(graph).unwrap();
    wait_for("a running attempt", || e.worker_session(graph, "w").ok())
}

/// Adds a combo test that always passes, which approval requires.
pub fn tested(mut p: TaskGraphPlan) -> TaskGraphPlan {
    p.combo_test_cmd = Some("true".into());
    p
}

/// A second repository with one commit, next to the workspace.
pub fn other_repo(f: &Fixture, name: &str) -> PathBuf {
    let dir = f.dir.join(name);
    fs::create_dir(&dir).unwrap();
    git_in(&dir, &["init", "-q", "-b", "main"]);
    fs::write(dir.join("a.txt"), format!("{name}\n")).unwrap();
    git_in(&dir, &["add", "-A"]);
    git_in(&dir, &["commit", "-q", "-m", name]);
    dir
}

pub fn node(id: &str, deps: &[&str], edits: &[(&str, &str)]) -> TaskNodeSpec {
    TaskNodeSpec {
        id: id.into(),
        title: id.into(),
        goal: format!("goal of {id}"),
        non_goals: vec![],
        deps: deps.iter().map(|d| (*d).into()).collect(),
        allowed_paths: edits.iter().map(|(p, _)| (*p).into()).collect(),
        allowed_read_paths: None,
        verify_cmd: None,
        budget_units: 10,
        engine: EngineSpec::Scripted {
            edits: edits.iter().map(|(p, c)| FileEdit { path: (*p).into(), content: (*c).into() }).collect(),
            delay_ms: 0,
        },
    }
}

pub fn delayed(mut n: TaskNodeSpec, ms: u64) -> TaskNodeSpec {
    if let EngineSpec::Scripted { delay_ms, .. } = &mut n.engine {
        *delay_ms = ms;
    }
    n
}

pub fn verified(mut n: TaskNodeSpec, command: &str) -> TaskNodeSpec {
    n.verify_cmd = Some(command.into());
    n
}

pub fn plan(f: &Fixture, id: &str, nodes: Vec<TaskNodeSpec>) -> TaskGraphPlan {
    TaskGraphPlan {
        id: id.into(),
        buddy_id: "buddy-lead".into(),
        title: id.into(),
        goal: "test".into(),
        repo_path: f.repo.display().to_string(),
        target_branch: None,
        budget_total: 100,
        max_concurrency: Some(3),
        max_depth: Some(4),
        combo_test_cmd: None,
        nodes,
    }
}

pub fn binding(g: &TaskGraph) -> ApprovalBinding {
    g.integration.as_ref().and_then(|r| r.pending_approval()).expect("a pending approval")
}

/// Path of the workspace's own database, for tests that inspect or damage it.
pub fn db(engine: &M1Engine) -> PathBuf {
    engine.store_dir().join("m1.db")
}

pub fn tree_contains(dir: &Path, needle: &str) -> bool {
    fs::read_dir(dir).unwrap().any(|e| {
        let e = e.unwrap();
        let kind = e.file_type().unwrap();
        if kind.is_dir() {
            tree_contains(&e.path(), needle)
        } else {
            kind.is_file()
                && fs::read(e.path()).unwrap().windows(needle.len()).any(|w| w == needle.as_bytes())
        }
    })
}
