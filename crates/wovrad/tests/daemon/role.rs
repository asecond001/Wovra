//! One role per account and workspace (ADR-002 §1.7): who decides never depends on who is reachable.

use crate::support::{Daemon, Env, refused};
use serde_json::json;
use std::{fs, path::PathBuf, process::Command};

/// A command for `env` in the given mode, with its own socket and replica.
fn in_mode(env: &Env, mode: &str, name: &str) -> Command {
    let mut c = env.command();
    c.args(["--mode", mode, "--state-dir"]).arg(env.dir.join("state"));
    c.arg("--socket").arg(env.dir.join(format!("run-{name}/d.sock")));
    c.arg("--db").arg(env.dir.join(format!("data-{name}/replica.db")));
    c
}

/// A remote Home and the file that identifies this device to it.
fn remote_home(rt: &tokio::runtime::Runtime, env: &Env) -> (wovra_net::HomeServer, PathBuf) {
    rt.block_on(async {
        let dir = env.dir.join("remote-home");
        let cfg = wovra_net::HomeServerConfig::vps_home(dir, "ws1", "127.0.0.1", "127.0.0.1");
        let srv = wovra_net::HomeServer::start(cfg).await.unwrap();
        let id = srv.runtime().issue_local_operator_identity().unwrap();
        let path = env.dir.join("remote.json");
        fs::write(&path, serde_json::to_string(&id).unwrap()).unwrap();
        (srv, path)
    })
}

fn local_homes(env: &Env) -> usize {
    let Ok(dirs) = fs::read_dir(env.dir.join("state/home")) else { return 0 };
    dirs.filter(|d| d.as_ref().unwrap().path().join("home.db").exists()).count()
}

#[test]
fn the_mode_is_reported_and_defaults_to_the_embedded_home() {
    let env = Env::new();
    let daemon = env.start();
    assert_eq!(daemon.ready["daemon_role_mode"], "embedded-home");
    let mut c = env.connect();
    assert_eq!(c.ok("m2.home.status", json!({}))["daemon_role_mode"], "embedded-home");
    assert_eq!(c.ok("m3.fleet.status", json!({}))["daemon_role_mode"], "embedded-home");
    use wovrad::local_v1::{PingRequest, local_request::Body as Req, local_response::Body as Res};
    let Res::Ping(pong) = c.request(Req::Ping(PingRequest::default())) else { panic!() };
    assert_eq!(pong.daemon_role_mode, "embedded-home");
}

#[test]
fn an_unknown_mode_is_refused_wherever_it_comes_from() {
    let env = Env::new();
    let mut c = env.command();
    c.env("WOVRA_DAEMON_MODE", "remote");
    assert!(refused(c).contains("ERR_ROLE_MODE_INVALID"));
    let mut c = env.command();
    c.args(["--mode", "Embedded"]);
    assert!(refused(c).contains("ERR_ROLE_MODE_INVALID"));

    // The option wins over the environment.
    let mut c = env.command();
    c.env("WOVRA_DAEMON_MODE", "paired-remote").args(["--mode", "standalone-home"]);
    assert_eq!(Daemon::spawn(c).ready["daemon_role_mode"], "standalone-home");
}

#[test]
fn a_workspace_keeps_its_role() {
    let modes = ["standalone-home", "embedded-home", "paired-remote"];
    for mode in modes {
        let env = Env::new();
        let daemon = Daemon::spawn(in_mode(&env, mode, "a"));
        assert_eq!(daemon.ready["daemon_role_mode"], mode);
        for other in modes.into_iter().filter(|m| *m != mode) {
            let message = refused(in_mode(&env, other, "b"));
            assert!(message.contains("ERR_ROLE_MODE_CONFLICT"), "{other} beside {mode}: {message}");
        }
        assert!(refused(in_mode(&env, mode, "b")).contains("ERR_STATE_LOCKED"), "one daemon per workspace");
        // The role outlives the daemon, even one that was killed.
        daemon.kill();
        for other in modes.into_iter().filter(|m| *m != mode) {
            let message = refused(in_mode(&env, other, "b"));
            assert!(message.contains("ERR_ROLE_MODE_CONFLICT"), "{other} after {mode}: {message}");
        }
        // Forgetting the option does not turn a replica into a Home.
        let mut unnamed = env.command();
        unnamed.arg("--state-dir").arg(env.dir.join("state"));
        assert_eq!(Daemon::spawn(unnamed).ready["daemon_role_mode"], mode);
    }
}

#[test]
fn workspaces_of_one_state_directory_have_their_own_roles() {
    let env = Env::new();
    let launch = |name: &str, account: &str, workspace: &str, mode: Option<&str>| {
        let mut c = env.command();
        c.arg("--state-dir").arg(env.dir.join("state"));
        c.arg("--socket").arg(env.dir.join(format!("run-{name}/d.sock")));
        c.arg("--db").arg(env.dir.join(format!("data-{name}/replica.db")));
        c.args(["--account", account, "--workspace", workspace]);
        mode.map(|m| c.args(["--mode", m]));
        Daemon::spawn(c)
    };
    let all = [
        ("a", "alice", "ws1", "embedded-home"),
        ("b", "alice", "ws2", "paired-remote"),
        ("c", "bob", "ws1", "standalone-home"),
    ];
    // At the same time, and again after a restart that names no mode.
    let live = all.map(|(name, account, workspace, mode)| launch(name, account, workspace, Some(mode)));
    drop(live);
    let live = all.map(|(name, account, workspace, _)| launch(name, account, workspace, None));
    for (daemon, (_, _, _, mode)) in live.iter().zip(all) {
        assert_eq!(daemon.ready["daemon_role_mode"], mode);
    }
    let records = fs::read_dir(env.dir.join("state/roles")).unwrap();
    let records = records.filter(|f| f.as_ref().unwrap().path().to_str().unwrap().ends_with(".role.json"));
    assert_eq!(records.count(), 3);
}

/// Removes the only role record of `env`.
fn lose_role(env: &Env) {
    let mut lost = 0;
    for file in fs::read_dir(env.dir.join("state/roles")).unwrap() {
        let path = file.unwrap().path();
        if path.to_str().unwrap().ends_with(".role.json") {
            fs::remove_file(path).unwrap();
            lost += 1;
        }
    }
    assert_eq!(lost, 1);
}

#[test]
fn a_lost_role_is_asked_for_instead_of_guessed() {
    let unnamed = |env: &Env| {
        let mut c = env.command();
        c.arg("--state-dir").arg(env.dir.join("state"));
        c
    };
    // A device paired with a remote Home.
    let env = Env::new();
    let remote = env.dir.join("remote.json");
    let mut c = in_mode(&env, "paired-remote", "a");
    c.env("WOVRA_REMOTE_HOME_IDENTITY", &remote);
    drop(Daemon::spawn(c));
    lose_role(&env);
    let mut c = unnamed(&env);
    c.env("WOVRA_REMOTE_HOME_IDENTITY", &remote);
    assert!(refused(c).contains("ERR_ROLE_MODE_AMBIGUOUS"));
    assert_eq!(engine_databases(&env), 0, "refused before anything was opened");

    // One that ran a Home itself.
    let env = Env::new();
    let daemon = Daemon::spawn(unnamed(&env));
    let start = json!({ "bind_host": "127.0.0.1", "advertise_host": "127.0.0.1" });
    env.connect().ok("m2.home.start", start);
    daemon.stop();
    assert_eq!(local_homes(&env), 1);
    lose_role(&env);
    assert!(refused(unnamed(&env)).contains("ERR_ROLE_MODE_AMBIGUOUS"));
    let mut c = unnamed(&env);
    c.args(["--mode", "paired-remote"]);
    assert!(refused(c).contains("ERR_ROLE_MODE_CONFLICT"));
    // Naming it once is enough.
    let mut c = unnamed(&env);
    c.args(["--mode", "embedded-home"]);
    drop(Daemon::spawn(c));
    assert_eq!(Daemon::spawn(unnamed(&env)).ready["daemon_role_mode"], "embedded-home");
}

/// Databases of the local authority over graphs, memory and policy.
fn engine_databases(env: &Env) -> usize {
    fn count(dir: &std::path::Path) -> usize {
        let Ok(entries) = fs::read_dir(dir) else { return 0 };
        entries
            .map(|e| e.unwrap().path())
            .map(|p| if p.is_dir() { count(&p) } else { usize::from(p.ends_with("m1.db")) })
            .sum()
    }
    count(&env.dir.join("state"))
}

#[test]
fn a_paired_replica_has_no_local_authority() {
    let env = Env::new();
    // The same workspace was used by an embedded daemon with accepted work before, in the
    // same state directory. A replica must not pick that up.
    let mut c = env.command();
    c.args(["--mode", "embedded-home", "--state-dir"]).arg(env.dir.join("state"));
    let daemon = Daemon::spawn(c);
    env.fake_codex("sleep 60");
    let mut client = env.connect();
    let plan = json!({ "title": "t", "prompt": "p", "allowed_paths": ["a.txt"], "engine": "codex" });
    let graph = client.ok("m1.graph.create", plan.clone());
    client.ok("m1.graph.start", json!({ "graph_id": graph["id"] }));
    daemon.kill();
    let contents = |env: &Env| -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(dir: &std::path::Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.file_name().unwrap().to_str().unwrap().starts_with("m1.db") {
                    out.push((p.clone(), fs::read(&p).unwrap()));
                }
            }
        }
        let mut out = vec![];
        walk(&env.dir.join("state"), &mut out);
        out.sort();
        out
    };
    let before = contents(&env);
    assert!(!before.is_empty());
    lose_role(&env);

    let mut c = in_mode(&env, "paired-remote", "a");
    c.arg("--socket").arg(&env.sock).env("WOVRA_REMOTE_HOME_IDENTITY", env.dir.join("offline.json"));
    let daemon = Daemon::spawn(c);
    assert!(daemon.ready["resumed"].as_array().is_none_or(Vec::is_empty), "{}", daemon.ready);
    let mut client = env.connect();
    for (method, params) in [
        ("m1.graph.create", plan),
        ("m1.graph.start", json!({ "graph_id": graph["id"] })),
        ("m1.graph.retry_node", json!({})),
        ("m1.graph.discard_node", json!({})),
        ("m1.graph.integrate", json!({})),
        ("m1.memory.propose", json!({})),
        ("m1.memory.approve", json!({})),
        ("m1.memory.reject", json!({})),
        ("m1.memory.delete", json!({})),
        ("m1.plugin.install", json!({})),
        ("m1.terminal.exec", json!({ "command": "touch ran" })),
        ("m1.demo.setup_dual_worker", json!({})),
        // Reads too: what they would show is not what the Home knows.
        ("m1.graph.list", json!({})),
        ("m1.memory.list", json!({})),
        ("m1.overview", json!({})),
    ] {
        let e = client.m1(method, params).unwrap_err();
        assert!(e.contains("ERR_ROLE_MODE_FORBIDDEN"), "{method}: {e}");
    }
    assert!(!env.repo.join("ran").exists());
    // The daemon itself works: it answers, reports its workspace and stops in order.
    use wovrad::local_v1::{PingRequest, local_request::Body as Req, local_response::Body as Res};
    let Res::Ping(pong) = client.request(Req::Ping(PingRequest::default())) else { panic!() };
    assert_eq!(
        (pong.account_id.as_str(), pong.workspace_dir.as_str()),
        ("local", env.repo.to_str().unwrap())
    );
    daemon.stop();
    assert_eq!(contents(&env), before, "nothing was recovered or written");

    // On a fresh machine there is not even a database for it.
    let env = Env::new();
    let daemon = Daemon::spawn(in_mode(&env, "paired-remote", "a"));
    assert_eq!(engine_databases(&env), 0);
    daemon.stop();
    assert_eq!(engine_databases(&env), 0);
}

#[test]
fn a_home_takes_no_remote_identity() {
    let env = Env::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    // One that works, so that nothing but the role speaks against it.
    let (srv, identity) = remote_home(&rt, &env);
    let state = env.dir.join("state");
    let launch = |mode: &str| {
        let mut c = env.command();
        c.args(["--mode", mode, "--state-dir"]).arg(&state).env("WOVRA_REMOTE_HOME_IDENTITY", &identity);
        c
    };
    for mode in ["standalone-home", "embedded-home"] {
        let e = refused(launch(mode));
        assert!(e.contains("ERR_ROLE_MODE_CONFLICT") && e.contains("WOVRA_REMOTE_HOME_IDENTITY"), "{e}");
        assert!(!env.db.exists() && !state.exists(), "{mode}: refused before anything was opened");
    }
    // Nor once the role is settled, whether or not it is named again.
    let mut c = env.command();
    c.args(["--mode", "embedded-home", "--state-dir"]).arg(&state);
    drop(Daemon::spawn(c));
    assert!(refused(launch("embedded-home")).contains("ERR_ROLE_MODE_CONFLICT"));
    let mut c = env.command();
    c.arg("--state-dir").arg(&state).env("WOVRA_REMOTE_HOME_IDENTITY", &identity);
    assert!(refused(c).contains("ERR_ROLE_MODE_CONFLICT"));
    rt.block_on(srv.stop());
}

#[test]
fn a_paired_replica_uses_only_an_identity_for_its_workspace() {
    let env = Env::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (srv, identity) = remote_home(&rt, &env); // for "ws1"
    let mut c = in_mode(&env, "paired-remote", "a");
    c.args(["--workspace", "ws2"]).env("WOVRA_REMOTE_HOME_IDENTITY", &identity);
    let e = refused(c);
    assert!(e.contains("ERR_REMOTE_HOME_WORKSPACE"), "{e}");
    assert!(!env.dir.join("data-a/replica.db").exists());

    // Exchanged under a running daemon.
    let mut c = in_mode(&env, "paired-remote", "a");
    c.arg("--socket").arg(&env.sock).env("WOVRA_REMOTE_HOME_IDENTITY", &identity);
    let _daemon = Daemon::spawn(c);
    let mut client = env.connect();
    client.ok("m3.fleet.status", json!({}));
    let mut other: serde_json::Value = serde_json::from_slice(&fs::read(&identity).unwrap()).unwrap();
    other["workspace"] = "ws2".into();
    fs::write(&identity, other.to_string()).unwrap();
    for method in ["m3.fleet.status", "m3.task.list"] {
        let e = client.m1(method, json!({})).unwrap_err();
        assert!(e.contains("ERR_REMOTE_HOME_WORKSPACE"), "{method}: {e}");
    }
    rt.block_on(srv.stop());
}

#[test]
fn a_standalone_home_runs_its_own_home() {
    let env = Env::new();
    let mut c = env.command();
    c.args(["--mode", "standalone-home"]);
    let _daemon = Daemon::spawn(c);
    let mut c = env.connect();
    let started = c.ok("m2.home.start", json!({ "bind_host": "127.0.0.1", "advertise_host": "127.0.0.1" }));
    assert_eq!(started["running"], true);
    assert_eq!(started["daemon_role_mode"], "standalone-home");
    c.ok("m2.home.stop", json!({}));
}

#[test]
fn a_paired_replica_never_becomes_a_home_not_even_while_its_own_is_offline() {
    let env = Env::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (srv, identity) = remote_home(&rt, &env);
    let mut command = in_mode(&env, "paired-remote", "a");
    command.arg("--socket").arg(&env.sock).env("WOVRA_REMOTE_HOME_IDENTITY", &identity);
    let _daemon = Daemon::spawn(command);
    let mut c = env.connect();

    let submit = |id: &str| {
        json!({
            "task_id": id, "session": "main", "prompt": "p", "engine": "scripted",
            "allowed_paths": ["a.txt"], "history_access": true,
        })
    };
    let fleet = c.ok("m3.fleet.status", json!({}));
    assert_eq!(
        (&fleet["home_scope"], &fleet["daemon_role_mode"]),
        (&json!("remote"), &json!("paired-remote"))
    );
    c.ok("m3.task.submit", submit("t1"));
    let status = c.ok("m2.home.status", json!({}));
    assert_eq!((&status["running"], &status["daemon_role_mode"]), (&json!(false), &json!("paired-remote")));

    let mut srv = Some(srv);
    for online in [true, false] {
        if !online {
            rt.block_on(srv.take().unwrap().stop());
            // An error, neither an empty list nor a task accepted on this machine.
            for (method, params) in [
                ("m3.fleet.status", json!({})),
                ("m3.runner.list", json!({})),
                ("m3.task.list", json!({})),
                ("m3.task.submit", submit("t2")),
            ] {
                assert!(c.m1(method, params).is_err(), "{method} while offline");
            }
        }
        for method in [
            "m2.home.start",
            "m2.home.stop",
            "m2.pairing.create_invite",
            "m2.pairing.approve",
            "m2.pairing.reject",
            "m2.device.revoke",
            "m2.device.set_sessions",
            "m2.approval.create_test",
            "m2.approval.decide",
            "m3.backup.create",
            "m3.backup.verify_restore",
        ] {
            let e = c.m1(method, json!({})).unwrap_err();
            assert!(e.contains("ERR_ROLE_MODE_FORBIDDEN"), "{method}, online: {online}: {e}");
        }
        assert_eq!(local_homes(&env), 0);
    }
}

#[test]
fn a_paired_replica_without_a_usable_identity_says_so() {
    let env = Env::new();
    let broken = env.dir.join("remote.json");
    fs::write(&broken, "{").unwrap();
    for identity in [None, Some(env.dir.join("missing.json")), Some(broken)] {
        let mut command = in_mode(&env, "paired-remote", "a");
        command.arg("--socket").arg(&env.sock);
        if let Some(path) = &identity {
            command.env("WOVRA_REMOTE_HOME_IDENTITY", path);
        }
        let _daemon = Daemon::spawn(command);
        let mut c = env.connect();
        for method in ["m3.fleet.status", "m3.runner.list", "m3.task.list"] {
            let e = c.m1(method, json!({})).unwrap_err();
            assert!(e.contains("ERR_REMOTE_HOME_IDENTITY"), "{method} {identity:?}: {e}");
        }
        assert!(c.m1("m2.home.start", json!({})).unwrap_err().contains("ERR_ROLE_MODE_FORBIDDEN"));
        assert_eq!(local_homes(&env), 0);
    }
}
