//! One role per state directory (ADR-002 §1.7): who decides never depends on who is reachable.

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
fn conflicting_roles_never_share_a_state_directory() {
    let modes = ["standalone-home", "embedded-home", "paired-remote"];
    for mode in modes {
        let env = Env::new();
        let daemon = Daemon::spawn(in_mode(&env, mode, "a"));
        assert_eq!(daemon.ready["daemon_role_mode"], mode);
        for other in modes.into_iter().filter(|m| *m != mode) {
            let message = refused(in_mode(&env, other, "b"));
            assert!(message.contains("ERR_ROLE_MODE_CONFLICT"), "{other} beside {mode}: {message}");
        }
        // A second workspace or account in the same role is fine.
        drop(Daemon::spawn(in_mode(&env, mode, "b")));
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
fn a_standalone_home_runs_its_own_home_and_takes_no_other() {
    let env = Env::new();
    let mut c = env.command();
    c.args(["--mode", "standalone-home"]).env("WOVRA_REMOTE_HOME_IDENTITY", env.dir.join("remote.json"));
    assert!(refused(c).contains("ERR_ROLE_MODE_CONFLICT"));
    // The refused launch did not claim the directory.
    let mut c = env.command();
    c.env("WOVRA_DAEMON_MODE", "embedded-home");
    drop(Daemon::spawn(c));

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
