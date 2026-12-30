use crate::support::*;
use serde_json::json;
use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixListener},
};
use wovrad::local_v1::{
    BubblesRequest, DraftRequest, OpenRequest, PingRequest, SaveDraftRequest, SendRequest,
    local_request::Body as Req, local_response::Body as Res,
};

#[test]
fn a_second_daemon_never_disturbs_the_first() {
    let env = Env::new();
    let first = env.start();
    let inode = |p| std::os::unix::fs::MetadataExt::ino(&fs::symlink_metadata(p).unwrap());
    let before = inode(&env.sock);
    assert!(refused(env.command()).contains("ERR_STATE_LOCKED"));

    // Another workspace database, same socket.
    let mut other = env.command();
    other.args(["--db", env.dir.join("other/replica.db").to_str().unwrap()]);
    assert!(refused(other).contains("ERR_STATE_LOCKED"));
    assert_eq!(inode(&env.sock), before);
    let Res::Ping(p) = env.connect().request(Req::Ping(PingRequest {})) else { panic!() };
    assert_eq!(p.pid, first.child.id());
    first.stop();
    assert!(!env.sock.exists());
}

#[test]
fn only_our_own_stale_socket_is_replaced() {
    let env = Env::new();
    let run = env.sock.parent().unwrap();
    env.start().kill();
    assert!(env.sock.exists(), "SIGKILL leaves the socket behind");
    let second = env.start();
    // Someone replaces the path; stopping must not delete what is not ours.
    fs::remove_file(&env.sock).unwrap();
    let foreign = UnixListener::bind(&env.sock).unwrap();
    second.stop();
    assert!(env.sock.exists());
    // A live listener without our lock, and files that are not sockets, are left alone.
    assert!(refused(env.command()).contains("ERR_STATE_LOCKED"));
    drop(foreign);
    fs::remove_file(&env.sock).unwrap();
    fs::write(&env.sock, "notes").unwrap();
    assert!(refused(env.command()).contains("ERR_SOCKET_PATH_TAKEN"));
    assert_eq!(fs::read_to_string(&env.sock).unwrap(), "notes");
    fs::remove_file(&env.sock).unwrap();

    // Ordinary directories keep their mode; unsafe ones are refused, not repaired.
    let mode = || fs::metadata(run).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(), 0o700);
    fs::set_permissions(run, fs::Permissions::from_mode(0o755)).unwrap();
    env.start().stop();
    assert_eq!(mode(), 0o755);
    fs::set_permissions(run, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(refused(env.command()).contains("ERR_SOCKET_DIR_UNSAFE"));
    assert_eq!(mode(), 0o777);
}

impl Env {
    fn roles(&self) -> Vec<std::path::PathBuf> {
        let dir = fs::read_dir(self.db.parent().unwrap().join("wovra-state/roles"));
        let all = dir.into_iter().flatten().flatten().map(|e| e.path());
        all.filter(|p| p.extension().is_some_and(|e| e == "json")).collect()
    }

    fn in_mode(&self, mode: &str) -> std::process::Command {
        let mut c = self.command();
        c.args(["--mode", mode]);
        c
    }
}

#[test]
fn a_launch_that_cannot_listen_does_not_decide_what_the_machine_is() {
    let env = Env::new();
    env.start().stop();
    fs::remove_dir_all(env.db.parent().unwrap()).unwrap();
    // A new one, also if nothing was named.
    fs::write(&env.sock, "notes").unwrap();
    for command in [env.command(), env.in_mode("embedded-home"), env.in_mode("standalone-home")] {
        assert!(refused(command).contains("ERR_SOCKET_PATH_TAKEN"));
        assert_eq!(env.roles(), Vec::<std::path::PathBuf>::new());
        fs::remove_dir_all(env.db.parent().unwrap()).unwrap();
    }
    assert!(refused(env.in_mode("embedded-home")).contains("ERR_SOCKET_PATH_TAKEN"));
    fs::remove_file(&env.sock).unwrap();
    let replica = Daemon::spawn(env.in_mode("paired-remote"));
    assert_eq!(replica.ready["daemon_role_mode"], "paired-remote");
    replica.stop();

    // One from before a Home had a name keeps its record as it was, until a launch succeeds.
    fs::remove_dir_all(env.db.parent().unwrap()).unwrap();
    env.start().stop();
    let record = env.roles().remove(0);
    let old = r#"{"schema_version":1,"daemon_role_mode":"embedded-home"}"#;
    fs::write(&record, old).unwrap();
    fs::write(&env.sock, "notes").unwrap();
    assert!(refused(env.command()).contains("ERR_SOCKET_PATH_TAKEN"));
    assert_eq!(fs::read_to_string(&record).unwrap(), old);
    fs::remove_file(&env.sock).unwrap();
    env.start().stop();
    let named = fs::read_to_string(&record).unwrap();
    assert!(named.contains(r#""home_id":"home-"#), "{named}");
    env.start().stop();
    assert_eq!(fs::read_to_string(&record).unwrap(), named);
}

/// A state directory from when all accounts shared one database of sessions.
struct Shared {
    env: Env,
    state: std::path::PathBuf,
    db: std::path::PathBuf,
}

const EARLY_ROLE: &str = r#"{"schema_version":1,"daemon_role_mode":"embedded-home"}"#;

impl Shared {
    /// The conversation in it is only in its log so far. `early`: Alice's role is from then.
    fn new(early: bool) -> Self {
        let env = Env::new();
        let state = env.db.parent().unwrap().join("wovra-state");
        let it = Self { db: state.join("workbench_v2.db"), state, env };
        Daemon::spawn(it.of("alice")).stop();
        let role = it.env.roles().remove(0);
        if early {
            fs::write(&role, EARLY_ROLE).unwrap();
        } else {
            fs::remove_file(&role).unwrap();
        }
        let made = it.workbenches().remove(0);
        let conn = rusqlite::Connection::open(&made).unwrap();
        conn.execute("VACUUM INTO ?1", [it.db.to_str().unwrap()]).unwrap();
        drop(conn);
        fs::remove_dir_all(it.state.join("workbench")).unwrap();

        let conn = rusqlite::Connection::open(&it.db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
             UPDATE v2_sessions SET title = 'of alice', runtime_version = 1;",
        )
        .unwrap();
        // As a program leaves it that was killed: closing it would move the log into it.
        let files = it.files();
        drop(conn);
        fs::write(&it.db, &files[0]).unwrap();
        fs::write(it.log(), &files[1]).unwrap();
        assert!(!files[1].is_empty());
        it
    }

    fn of(&self, account: &str) -> std::process::Command {
        let mut c = self.env.in_mode("embedded-home");
        c.args(["--account", account, "--db"]).arg(self.env.dir.join(format!("data/{account}.db")));
        c
    }

    fn log(&self) -> std::path::PathBuf {
        self.state.join("workbench_v2.db-wal")
    }

    fn files(&self) -> [Vec<u8>; 2] {
        [fs::read(&self.db).unwrap(), fs::read(self.log()).unwrap()]
    }

    fn workbenches(&self) -> Vec<std::path::PathBuf> {
        let all = fs::read_dir(self.state.join("workbench")).unwrap().flatten();
        all.map(|e| e.path().join("workbench_v2.db")).filter(|p| p.exists()).collect()
    }

    fn adopt(&self, account: &str) -> std::process::Output {
        self.of(account).arg("--adopt-shared-sessions").output().unwrap()
    }
}

fn titles(db: &std::path::Path) -> Vec<String> {
    let db = rusqlite::Connection::open(db).unwrap();
    let mut q = db.prepare("SELECT title FROM v2_sessions ORDER BY title").unwrap();
    q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
}

#[test]
fn a_launch_never_uses_or_changes_the_shared_database() {
    for early in [false, true] {
        let it = Shared::new(early);
        let before = it.files();
        fs::write(&it.env.sock, "notes").unwrap();
        assert!(refused(it.of("bob")).contains("ERR_SOCKET_PATH_TAKEN"));
        fs::remove_file(&it.env.sock).unwrap();
        for lost in ["nothing", "database", "directory"] {
            match (lost, it.workbenches()) {
                ("database", all) => fs::remove_file(&all[0]).unwrap(),
                ("directory", all) => fs::remove_dir_all(all[0].parent().unwrap()).unwrap(),
                _ => {}
            }
            Daemon::spawn(it.of("bob")).stop();
            assert_eq!(titles(&it.workbenches()[0]), ["主对话"], "{lost}");
            assert!(it.files() == before, "{lost}");
        }
        Daemon::spawn(it.of("alice")).stop();
        assert!(it.workbenches().iter().all(|p| titles(p) == ["主对话"]));
        assert!(it.files() == before);
    }
}

#[test]
fn the_shared_database_is_not_given_to_others_without_a_launch_before() {
    let it = Shared::new(true);
    let before = it.files();
    let out = it.adopt("bob");
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr).unwrap().contains("ERR_SHARED_SESSIONS"));
    assert!(it.files() == before);
    assert!(it.adopt("alice").status.success());
    assert_eq!(titles(&it.workbenches()[0]), ["of alice"]);
}

#[test]
fn whoever_confirms_it_gets_the_shared_database_whole() {
    let it = Shared::new(false);
    let before = it.files();
    let running = Daemon::spawn(it.of("alice"));
    let out = it.adopt("alice");
    assert!(!out.status.success(), "her daemon still runs");
    running.stop();
    assert!(it.files() == before);

    // She has signed in since, but not talked to anybody. Her daemon left a log of its own.
    let own = it.workbenches().remove(0);
    let conn = rusqlite::Connection::open(&own).unwrap();
    conn.execute_batch(
        "PRAGMA wal_autocheckpoint = 0;
         INSERT INTO v2_devices VALUES ('d1', '{}');
         INSERT INTO v2_model_aliases VALUES ('mine', 'codex', 'm', NULL, '', 0, 1);",
    )
    .unwrap();
    let log = |p: &std::path::Path| std::path::PathBuf::from(format!("{}-wal", p.display()));
    let (main, wal) = (fs::read(&own).unwrap(), fs::read(log(&own)).unwrap());
    drop(conn);
    fs::write(&own, main).unwrap();
    fs::write(log(&own), &wal).unwrap();
    assert!(!wal.is_empty());

    // Another directory is not what the sessions are about.
    let out = it.of("alice").args(["--adopt-shared-sessions", "--workspace-dir"]).arg(&it.state).output();
    assert!(String::from_utf8(out.unwrap().stderr).unwrap().contains("--workspace-dir"));

    let out = it.adopt("alice");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let done: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((&done["status"], &done["sessions"]), (&"adopted".into(), &1.into()));
    assert_eq!(done["original"], it.db.to_str().unwrap());
    assert_eq!(titles(&it.db), ["of alice"]);
    Daemon::spawn(it.of("alice")).stop();
    assert_eq!(titles(&own), ["of alice"]);
    let conn = rusqlite::Connection::open(&own).unwrap();
    let kept = "SELECT (SELECT COUNT(*) FROM v2_devices WHERE device_id = 'd1')
                     + (SELECT COUNT(*) FROM v2_model_aliases WHERE alias = 'mine')";
    assert_eq!(conn.query_row(kept, [], |r| r.get::<_, i64>(0)).unwrap(), 2);
    assert!(!it.adopt("alice").status.success(), "she has them already");
}

#[test]
fn a_refused_takeover_does_not_make_a_workspace_look_used() {
    let it = Shared::new(false);
    let adopt = |dir: &std::path::Path| {
        // Neither a role nor a mode is known.
        let mut c = it.env.command();
        c.args(["--account", "carol", "--adopt-shared-sessions", "--workspace-dir"]).arg(dir);
        c.arg("--db").arg(it.env.dir.join("data/carol.db"));
        c.output().unwrap()
    };
    let out = adopt(&it.state);
    assert!(String::from_utf8(out.stderr).unwrap().contains("--workspace-dir"));
    let project: String = rusqlite::Connection::open(&it.db)
        .unwrap()
        .query_row("SELECT repo_path FROM v2_projects", [], |r| r.get(0))
        .unwrap();
    let out = adopt(std::path::Path::new(&project));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn conversations_a_workspace_has_are_never_replaced() {
    let it = Shared::new(false);
    Daemon::spawn(it.of("alice")).stop();
    let own = it.workbenches().remove(0);
    let conn = rusqlite::Connection::open(&own).unwrap();
    conn.execute_batch(
        "INSERT INTO v2_sessions (session_id, project_id, title, created_at_ms, updated_at_ms)
         VALUES ('new', 'proj-default', 'new', 1, 1);",
    )
    .unwrap();
    drop(conn);
    let out = it.adopt("alice");
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr).unwrap().contains("ERR_SHARED_SESSIONS"));
    assert_eq!(titles(&own), ["new", "主对话"]);
    assert_eq!(titles(&it.db), ["of alice"]);
    // Said explicitly by moving them away, the shared ones are used. A log that was left behind
    // is not taken for theirs.
    let conn = rusqlite::Connection::open(&own).unwrap();
    conn.execute_batch("PRAGMA wal_autocheckpoint = 0; UPDATE v2_sessions SET title = 'left behind';")
        .unwrap();
    let log = own.with_file_name("workbench_v2.db-wal");
    let left = fs::read(&log).unwrap();
    drop(conn);
    assert!(!left.is_empty());
    fs::rename(&own, it.state.join("kept.db")).unwrap();
    fs::write(&log, left).unwrap();
    assert!(it.adopt("alice").status.success());
    assert_eq!(titles(&own), ["of alice"]);
}

#[test]
fn a_replica_that_never_met_its_home_does_not_become_one() {
    let env = Env::new();
    Daemon::spawn(env.in_mode("paired-remote")).stop();
    fs::remove_file(env.roles().remove(0)).unwrap();
    assert!(refused(env.command()).contains("ERR_ROLE_MODE_AMBIGUOUS"));
    assert_eq!(env.roles(), Vec::<std::path::PathBuf>::new());
    let state = env.db.parent().unwrap().join("wovra-state");
    let engines = fs::read_dir(&state).unwrap().flatten().filter(|e| e.path().join("m1.db").exists());
    assert_eq!(engines.count(), 0, "a Home was set up");
    let again = Daemon::spawn(env.in_mode("paired-remote"));
    assert_eq!(again.ready["daemon_role_mode"], "paired-remote");
    again.stop();
    assert_eq!(Daemon::spawn(env.command()).ready["daemon_role_mode"], "paired-remote");
}

#[test]
fn a_daemon_serves_one_workspace_for_life() {
    let env = Env::new();
    let daemon = env.start();
    let mut c = env.connect();
    let mut open = |path: &str, workspace: &str| {
        c.request(Req::Open(OpenRequest { path: path.into(), workspace: workspace.into() }))
    };
    let db = env.db.display().to_string();
    assert!(matches!(open(&db, "ws1"), Res::Ok(_)));
    let other = env.dir.join("data/other.db");
    for (path, workspace) in
        [(db.as_str(), "ws2"), (other.to_str().unwrap(), "ws1"), (db.as_str(), ""), ("", "ws1")]
    {
        let Res::Error(e) = open(path, workspace) else { panic!("{path} {workspace}") };
        assert!(e.message.starts_with("ERR_WORKSPACE_BINDING_MISMATCH"), "{}", e.message);
    }
    assert!(!other.exists(), "a refused open creates nothing");
    let ov = c.ok("m1.overview", json!({}));
    assert_eq!((ov["workspace_id"].as_str(), ov["db_path"].as_str()), (Some("ws1"), Some(db.as_str())));
    assert_eq!(ov["workspace_dir"], env.repo.display().to_string());
    let Res::Ping(p) = c.request(Req::Ping(PingRequest {})) else { panic!() };
    let handshake = [&p.account_id, &p.workspace, &p.workspace_dir, &p.db_path, &p.repo_identity];
    let fields = ["account_id", "workspace_id", "workspace_dir", "db_path", "repo_identity"];
    for (value, field) in handshake.into_iter().zip(fields) {
        assert!(!value.is_empty() && ov[field] == **value, "{field}: {value} {}", ov[field]);
    }
    for field in ["account_id", "workspace_id", "workspace_dir", "repo_identity"] {
        assert_eq!(daemon.ready[field], ov[field]);
    }
    let device = ov["local_device_id"].clone();
    assert!(!device.as_str().unwrap().contains(&daemon.child.id().to_string()));
    daemon.stop();
    let _again = env.start();
    assert_eq!(env.connect().ok("m1.overview", json!({}))["local_device_id"], device);
}

#[test]
fn a_changed_workspace_directory_needs_an_explicit_flag() {
    let env = Env::new();
    env.start().stop();
    let other = env.dir.join("other");
    fs::create_dir(&other).unwrap();
    git(&other, &["init", "-q", "-b", "main"]);
    git(&other, &["commit", "-q", "--allow-empty", "-m", "other"]);
    let moved = || {
        let mut c = env.command();
        c.env("WOVRA_WORKSPACE_DIR", &other);
        c
    };
    assert!(refused(moved()).contains("ERR_WORKSPACE_REBIND_REQUIRED"));
    let mut confirmed = moved();
    confirmed.arg("--rebind-workspace");
    let daemon = Daemon::spawn(confirmed);
    assert_eq!(daemon.ready["workspace_dir"], other.display().to_string());
    daemon.stop();
    Daemon::spawn(moved()).stop();
    assert!(refused(env.command()).contains("ERR_WORKSPACE_REBIND_REQUIRED"));
}

#[test]
fn work_survives_sigkill_and_completed_nodes_are_not_repeated() {
    let env = Env::new();
    let daemon = env.start();
    let mut c = env.connect();
    let g = c.ok("m1.demo.setup_dual_worker", json!({ "mode": "clean_merge", "delay_ms": 1500 }));
    let id = g["id"].as_str().unwrap().to_owned();
    let started = c.ok("m1.graph.start", json!({ "graph_id": id }));
    assert_eq!((started["started"].clone(), started["already_running"].clone()), (true.into(), false.into()));
    // Another graph finishes before the crash.
    let done = c.ok("m1.demo.setup_dual_worker", json!({ "mode": "clean_merge" }))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    c.ok("m1.graph.start", json!({ "graph_id": done }));
    c.wait_status(&done, "ready_to_integrate");
    // A third one was created but never started.
    let idle = c.ok("m1.demo.setup_dual_worker", json!({ "mode": "clean_merge" }))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(c.ok("m1.graph.get", json!({ "graph_id": id }))["running_count"], 2);
    daemon.kill();

    let daemon = env.start();
    assert_eq!(daemon.ready["resumed"], json!([id]));
    let mut c = env.connect();
    let g = c.wait_status(&id, "ready_to_integrate");
    for n in g["nodes"].as_array().unwrap() {
        assert_eq!((n["status"].as_str(), n["run_count"].as_u64()), (Some("completed"), Some(2)));
    }
    for n in c.ok("m1.graph.get", json!({ "graph_id": done }))["nodes"].as_array().unwrap() {
        assert_eq!(n["run_count"], 1);
    }
    assert_eq!(c.ok("m1.graph.get", json!({ "graph_id": idle }))["nodes"][0]["run_count"], 0);
}

#[test]
fn sigkill_during_a_codex_run_stops_the_orphan_and_asks_the_user() {
    let env = Env::new();
    let pids = env.dir.join("pids");
    env.fake_codex(&format!("sleep 300 &\necho \"$$ $!\" > '{}'\nwait", pids.display()));
    let daemon = env.start();
    let mut c = env.connect();
    let g = c.ok(
        "m1.graph.create",
        json!({ "title": "t", "prompt": "p", "allowed_paths": ["a.txt"], "engine": "codex" }),
    );
    let id = g["id"].as_str().unwrap().to_owned();
    c.ok("m1.graph.start", json!({ "graph_id": id }));
    let text = wait_for("the engine", || fs::read_to_string(&pids).ok().filter(|t| t.ends_with('\n')));
    daemon.kill();
    let pids: Vec<&str> = text.split_whitespace().collect();
    assert!(pids.iter().all(|p| alive(p)), "the engine outlives the daemon");

    let daemon = env.start();
    assert_eq!(daemon.ready["resumed"], json!([]));
    for p in &pids {
        wait_for("the orphan to end", || (!alive(p)).then_some(()));
    }
    let mut c = env.connect();
    let g = c.ok("m1.graph.get", json!({ "graph_id": id }));
    assert_eq!(
        (g["status"].as_str(), g["nodes"][0]["status"].as_str()),
        (Some("paused"), Some("reconciling"))
    );
    assert_eq!((g["budget_unknown"].as_u64(), g["nodes"][0]["run_count"].as_u64()), (Some(30), Some(1)));

    // The user decides to run it again; the engine now finishes.
    env.fake_codex("echo changed > a.txt\necho '{\"type\":\"turn.completed\"}'");
    c.ok("m1.graph.retry_node", json!({ "graph_id": id, "node_id": "worker-1" }));
    let g = c.wait_status(&id, "ready_to_integrate");
    assert_eq!(
        (g["nodes"][0]["run_count"].as_u64(), &g["nodes"][0]["changed_files"]),
        (Some(2), &json!(["a.txt"]))
    );
}

/// The combo test runs outside any node, so only its own record leads back to it.
#[test]
fn sigkill_during_a_combo_test_stops_the_orphan_and_allows_another_run() {
    let running = |name: &str| {
        let out = std::process::Command::new("/bin/ps").args(["-axo", "pid=,command="]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines().filter(|l| l.trim_end().ends_with(name)).count()
    };
    let env = Env::new();
    env.fake_codex("echo changed > a.txt\necho '{\"type\":\"turn.completed\"}'");
    // An unusual duration makes the process recognisable.
    let seconds = format!("sleep 9{}", std::process::id());
    let daemon = env.start();
    let mut c = env.connect();
    let g = c.ok(
        "m1.graph.create",
        json!({ "title": "t", "prompt": "p", "allowed_paths": ["a.txt"], "engine": "codex", "combo_test_cmd": seconds }),
    );
    c.ok("m1.graph.start", json!({ "graph_id": g["id"] }));
    let id = g["id"].as_str().unwrap();
    c.wait_status(id, "ready_to_integrate");
    c.send_m1("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
    wait_for("the combo test", || (running(&seconds) > 0).then_some(()));
    daemon.kill();
    assert!(running(&seconds) > 0, "the test outlives the daemon");

    let daemon = env.start();
    assert_eq!(running(&seconds), 0, "stopped before the daemon answers anyone");
    let mut c = env.connect();
    let g = c.ok("m1.graph.get", json!({ "graph_id": id }));
    assert_eq!((&g["status"], &g["last_error"]), (&"ready_to_integrate".into(), &json!(null)));
    assert_eq!(
        (&g["integration"]["status"], &g["integration"]["test_digest"]),
        (&"unverified".into(), &json!(null))
    );
    assert_eq!(
        (&g["integration_generation"], &g["verifying"], &g["pending_approval_candidate_sha"]),
        (&1.into(), &false.into(), &json!(null))
    );
    c.send_m1("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
    wait_for("the second combo test", || (running(&seconds) > 0).then_some(()));
    daemon.stop();
    wait_for("the second test to end", || (running(&seconds) == 0).then_some(()));
}

#[test]
fn sigterm_ends_running_workers() {
    let env = Env::new();
    let pids = env.dir.join("pids");
    env.fake_codex(&format!("sleep 300 &\necho \"$$ $!\" > '{}'\nwait", pids.display()));
    let daemon = env.start();
    let mut c = env.connect();
    let g = c.ok(
        "m1.graph.create",
        json!({ "title": "t", "prompt": "p", "allowed_paths": ["a.txt"], "engine": "codex" }),
    );
    c.ok("m1.graph.start", json!({ "graph_id": g["id"] }));
    let text = wait_for("the engine", || fs::read_to_string(&pids).ok().filter(|t| t.ends_with('\n')));
    daemon.stop();
    for p in text.split_whitespace() {
        wait_for("the worker to end", || (!alive(p)).then_some(()));
    }
}

#[test]
fn a_replica_is_refused_to_every_other_account_and_workspace() {
    let env = Env::new();
    let daemon = env.start();
    let mut c = env.connect();
    let save = |text: &str| {
        Req::SaveDraft(SaveDraftRequest {
            session: "main".into(),
            has_text: true,
            text: text.into(),
            expected_version: None,
            supersede_command_id: None,
        })
    };
    let queue = SendRequest {
        command_id: "c1".into(),
        session: "main".into(),
        task: "t1".into(),
        text: "a's command".into(),
        budget_units: 1,
        ..Default::default()
    };
    assert!(matches!(c.request(Req::Send(queue)), Res::Bubble(_)));
    assert!(matches!(c.request(save("a's draft")), Res::SaveDraft(_)));
    daemon.stop();

    let with = |args: &[&str]| {
        let mut command = env.command();
        command.args(args);
        command
    };
    let state = env.dir.join("data/wovra-state");
    let stores = || fs::read_dir(&state).unwrap().count();
    let before = stores();
    let others: [&[&str]; 4] = [
        &["--account", "b"],
        &["--workspace", "ws2"],
        &["--account", "b", "--claim-replica"],
        &["--account", "Local"],
    ];
    for args in others {
        let message = refused(with(args));
        assert!(message.contains("ERR_REPLICA_OWNERSHIP_MISMATCH"), "{args:?}: {message}");
        assert!(!message.contains("a's"), "{message}");
        assert!(!env.sock.exists(), "nobody can connect to a refused daemon");
    }
    assert_eq!(stores(), before, "a refused account leaves no state behind");

    // With a replica of its own the other account sees nothing of the first.
    let own = env.dir.join("other/replica.db");
    let daemon = Daemon::spawn(with(&["--account", "b", "--db", own.to_str().unwrap()]));
    let read = || {
        let mut c = env.connect();
        let Res::Draft(d) = c.request(Req::Draft(DraftRequest { session: "main".into() })) else { panic!() };
        let Res::Bubbles(b) = c.request(Req::Bubbles(BubblesRequest { session: "main".into() })) else {
            panic!()
        };
        (d.text, b.bubbles.into_iter().map(|b| b.text).collect::<Vec<_>>())
    };
    assert_eq!(read(), (String::new(), vec![]));
    daemon.stop();
    let _again = env.start();
    assert_eq!(read(), ("a's draft".into(), vec!["a's command".into()]));
}

#[test]
fn every_account_and_workspace_has_its_own_default_replica() {
    let env = Env::new();
    let launch = |args: &[&str]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_wovrad"));
        c.args(["--socket", env.sock.to_str().unwrap()]).args(args);
        c.env_clear().env("PATH", "/usr/bin:/bin").env("HOME", env.dir.join("home"));
        let daemon = Daemon::spawn(c);
        let device = env.connect().ok("m1.overview", json!({}))["local_device_id"].clone();
        let db = daemon.ready["db"].as_str().unwrap().to_owned();
        daemon.stop();
        assert!(db.starts_with(env.dir.join("home/.wovra/replicas").to_str().unwrap()), "{db}");
        (db, device)
    };
    let all: Vec<_> = [
        ["--account", "a", "--workspace", "w1"],
        ["--account", "b", "--workspace", "w1"],
        ["--account", "a", "--workspace", "w2"],
        ["--account", "A", "--workspace", "w1"],
    ]
    .iter()
    .map(|a| launch(a))
    .collect();
    let paths: std::collections::BTreeSet<_> = all.iter().map(|(db, _)| db.to_lowercase()).collect();
    assert_eq!(paths.len(), 4);
    assert!(all.iter().all(|(_, device)| *device == all[0].1), "one installation is one device");
    assert_eq!(launch(&["--account", "a", "--workspace", "w1"]), all[0]);
}
