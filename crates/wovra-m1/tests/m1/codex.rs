//! The Codex adapter against a scripted stand-in for the `codex` binary.

use crate::support::*;
use std::{fs, os::unix::fs::PermissionsExt, process::Command, sync::Arc};
use wovra_m1::{
    AdapterSettings, AgentEngineKind, CodexConfig, EgressLaunchConfig, EgressProfile, EngineConfig,
    EngineSpec, ErrorCode, GraphStatus, M1Engine, NewTask, NodeStatus, TaskGraph,
};

const KEY: &str = "sk-test-0123456789abcdefghijklmnop";
const OK: &str = r#"say '{"type":"turn.completed","usage":{"input_tokens":1}}'"#;

fn fake_codex_settings() -> AdapterSettings {
    AdapterSettings {
        codex_egress: Some(EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict }),
        ..Default::default()
    }
}

/// Installs a fake Codex whose behaviour is `body`, then returns an engine using it.
fn with_codex(f: &Fixture, body: &str) -> Arc<M1Engine> {
    let bin = f.dir.join("codex");
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo 'codex-cli 9.9.9-fake'; exit 0; }}\nargs=\"$*\"\n\
         while [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\nprompt=$(cat)\n\
         say() {{ printf '%s\\n' \"$1\"; }}\nsay '{{\"type\":\"thread.started\"}}'\n{body}\n"
    );
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let auth = f.dir.join("auth");
    fs::create_dir(&auth).unwrap();
    fs::write(auth.join("auth.json"), format!("{{\"OPENAI_API_KEY\":\"{KEY}\"}}")).unwrap();
    Arc::new(
        M1Engine::open_with(
            EngineConfig { codex: CodexConfig { binary: Some(bin), auth_home: Some(auth) }, ..f.config() },
            fake_codex_settings(),
        )
        .unwrap(),
    )
}

fn run(f: &Fixture, e: &M1Engine, verify: Option<&str>) -> TaskGraph {
    let mut n = node("w", &[], &[("a.txt", "")]);
    n.engine = EngineSpec::Codex {
        prompt: "PROMPT-TEXT-42".into(),
        model: None,
        effort: None,
        attachments: Vec::new(),
    };
    n.verify_cmd = verify.map(str::to_owned);
    e.create_graph(plan(f, "g", vec![n])).unwrap();
    e.run_graph("g").unwrap()
}

#[test]
fn the_child_gets_a_private_home_and_the_prompt_on_stdin_only() {
    let f = fixture(&[("a.txt", "a\n"), (".env", "SECRET=1\n"), ("src/b.txt", "b\n")]);
    let e = with_codex(
        &f,
        &format!(
            "echo \"[env] args=$args\" >&2; env >&2; ls -a >&2; echo \"key=$(cat \"$CODEX_HOME/auth.json\")\" >&2\n\
             [ \"$prompt\" = PROMPT-TEXT-42 ] && echo changed > a.txt\necho finished > \"$out\"\n{OK}"
        ),
    );
    let g = run(&f, &e, None);
    let log = e.node_log("g", "w").unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{} {log}", g.nodes[0].summary);
    assert_eq!(
        (g.nodes[0].summary.as_str(), &g.nodes[0].changed_files[..]),
        ("finished", &["a.txt".to_owned()][..])
    );

    let args = log.lines().find(|l| l.contains("[env] args=")).unwrap();
    assert!(!args.contains("PROMPT-TEXT-42") && args.ends_with(" -"), "{args}");
    let real_home = std::env::var("HOME").unwrap();
    for name in ["HOME", "CODEX_HOME", "TMPDIR"] {
        let line = log.lines().find(|l| l.starts_with(&format!("{name}="))).unwrap();
        assert!(
            line.contains(&*f.dir.join("state").to_string_lossy()) && !line.contains(&real_home),
            "{line}"
        );
    }
    assert!(!log.contains(KEY) && log.contains("key="), "credentials are redacted");
    assert!(!log.lines().any(|l| l == ".env" || l == ".git"), "protected files are withheld: {log}");
    assert!(!tree_contains(&f.dir.join("state"), KEY), "no credential copy or log survives");
    assert_eq!(f.git(&["status", "--porcelain"]), "", "the user's workspace is untouched");
    let c = e.codex_capabilities();
    assert_eq!(
        (c.version.as_deref(), c.supports_resume, c.supports_cancel),
        (Some("codex-cli 9.9.9-fake"), false, true)
    );
}

#[test]
fn only_a_clean_completed_turn_counts() {
    let cases = [
        ("exit 0".to_owned(), ErrorCode::CodexProtocol),
        (format!("say 'not json'\n{OK}"), ErrorCode::CodexProtocol),
        (
            r#"say '{"type":"turn.failed","error":{"message":"quota reached"}}'"#.into(),
            ErrorCode::CodexFailed,
        ),
        (format!("{OK}\nexit 3"), ErrorCode::CodexFailed),
        (format!("{OK}\nsay '{{\"type\":\"error\",\"message\":\"lost\"}}'"), ErrorCode::CodexFailed),
    ];
    for (body, expected) in cases {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_codex(&f, &format!("echo x > a.txt\n{body}"));
        let g = run(&f, &e, None);
        assert_eq!(g.status, GraphStatus::Failed);
        let n = &g.nodes[0];
        assert!(n.summary.starts_with(expected.as_str()), "{body}: {}", n.summary);
        assert!(n.candidate_commit.is_none());
        assert_eq!(
            g.budget.unknown, 10,
            "the engine ran without verified usage, so budget settles as unknown"
        );
    }
}

/// Something keeps the output open: neither its end nor that of the process is known.
#[test]
fn an_engine_that_leaves_a_process_behind_waits_for_the_user() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = with_codex(&f, &format!("echo x > a.txt\n{OK}\nperl -MPOSIX -e 'setsid(); sleep 4' & sleep 0.3"));
    let g = run(&f, &e, None);
    let n = &g.nodes[0];
    assert_eq!((g.status, n.status), (GraphStatus::Paused, NodeStatus::Reconciling));
    assert!(
        n.summary.starts_with("ERR_PROCESS_UNCONFIRMED") && n.candidate_commit.is_none(),
        "{}",
        n.summary
    );
    assert_eq!(g.budget.unknown, 10, "the engine ran without verified usage, so budget settles as unknown");
    assert!(
        e.store_dir().join("work").join(n.attempt_id.as_ref().unwrap()).exists(),
        "kept for the decision"
    );
}

#[test]
fn out_of_bounds_trees_are_rejected_before_any_check_runs() {
    let cases = [
        ("echo x > other.txt", "ERR_SANDBOX_WRITE_DENIED"),
        ("rm b.txt", "ERR_SANDBOX_WRITE_DENIED"),
        ("mkdir ignored; echo x > ignored/hidden.txt", "ERR_SANDBOX_WRITE_DENIED"),
        ("rm a.txt; ln -s /etc/passwd a.txt", "ERR_SANDBOX_LINK_DENIED"),
        ("rm a.txt; ln b.txt a.txt", "ERR_SANDBOX_LINK_DENIED"),
        ("rm a.txt; mkfifo a.txt", "ERR_SANDBOX_SPECIAL_FILE"),
        ("mkdir .git; echo x > .git/config", "ERR_SANDBOX_PATH_DENIED"),
        ("printf x > \"$(printf 'new\\nline.txt')\"", "ERR_SANDBOX_PATH_DENIED"),
    ];
    for (body, expected) in cases {
        let f = fixture(&[("a.txt", "a\n"), ("b.txt", "b\n"), (".gitignore", "ignored/\n")]);
        let e = with_codex(&f, &format!("{body}\n{OK}"));
        let g = run(&f, &e, Some("echo VERIFY-RAN"));
        let n = &g.nodes[0];
        assert!(n.summary.starts_with(expected), "{body}: {}", n.summary);
        assert!(!e.node_log("g", "w").unwrap().contains("VERIFY-RAN"), "{body}");
        assert_eq!(code(e.integrate_graph("g", false, None)), ErrorCode::GraphNotReady);
    }
}

fn alive(pid: &str) -> bool {
    Command::new("/bin/ps").args(["-p", pid, "-o", "pid="]).output().unwrap().status.success()
}

#[test]
fn discarding_kills_the_codex_process_tree() {
    let f = fixture(&[("a.txt", "a\n")]);
    let pids = f.dir.join("pids");
    let e = with_codex(&f, &format!("sleep 300 &\necho \"$$ $!\" > '{}'\nwait", pids.display()));
    let mut n = node("w", &[], &[("a.txt", "")]);
    n.engine = EngineSpec::Codex { prompt: "p".into(), model: None, effort: None, attachments: Vec::new() };
    e.create_graph(plan(&f, "g", vec![n])).unwrap();
    e.start_graph("g").unwrap();
    let text = wait_for("the child", || fs::read_to_string(&pids).ok().filter(|t| t.ends_with('\n')));
    let pids: Vec<&str> = text.split_whitespace().collect();
    assert!(pids.len() == 2 && pids.iter().all(|p| alive(p)));
    let g = e.discard_node("g", "w").unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Discarded);
    for p in pids {
        wait_for("the process to end", || (!alive(p)).then_some(()));
    }
}

#[test]
fn a_run_that_never_started_costs_nothing_and_can_be_repeated() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = with_codex(&f, &format!("echo x > a.txt\n{OK}"));
    let (bin, login) = (f.dir.join("codex"), f.dir.join("auth/auth.json"));
    let (bin_away, login_away) = (f.dir.join("codex-away"), f.dir.join("login-away"));
    let mode = |m| fs::set_permissions(&bin, fs::Permissions::from_mode(m)).unwrap();

    fs::rename(&bin, &bin_away).unwrap();
    let mut g = run(&f, &e, None);
    let expect = |g: &TaskGraph, code: &str, runs| {
        let n = &g.nodes[0];
        assert!(n.summary.starts_with(code), "{}", n.summary);
        assert_eq!((n.status, n.run_count), (NodeStatus::Failed, runs));
        assert_eq!((g.budget.consumed, g.budget.reserved, g.budget.unknown), (0, 0, 0), "{code}");
    };
    expect(&g, "ERR_CODEX_UNAVAILABLE", 1);
    let again = |e: &M1Engine| {
        assert_eq!(e.retry_node("g", "w").unwrap().budget.reserved, 10);
        e.run_graph("g").unwrap()
    };
    fs::rename(&bin_away, &bin).unwrap();
    fs::rename(&login, &login_away).unwrap();
    g = again(&e);
    expect(&g, "ERR_CODEX_AUTH", 2);
    fs::rename(&login_away, &login).unwrap();
    mode(0o600);
    g = again(&e);
    expect(&g, "ERR_CODEX_UNAVAILABLE", 3);
    mode(0o700);
    g = again(&e);
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{}", g.nodes[0].summary);
    assert_eq!((g.budget.consumed, g.budget.reserved, g.budget.unknown), (0, 0, 10));
}

/// The login has no recognisable shape, so only knowing its value can hide it.
#[test]
fn a_login_printed_in_any_form_reaches_neither_events_nor_the_store() {
    const FAKE: &str = "FakeLoginValueWithoutShape42";
    let show = "k=$(sed 's/.*:\"//;s/\".*//' \"$CODEX_HOME/auth.json\")";
    let cases = [
        ("say \"broken line $k\"", NodeStatus::Failed, "ERR_CODEX_PROTOCOL"),
        (
            "say \"{\\\"type\\\":\\\"turn.failed\\\",\\\"error\\\":{\\\"message\\\":\\\"bad $k\\\"}}\"",
            NodeStatus::Failed,
            "ERR_CODEX_FAILED",
        ),
        ("echo \"fatal: $k\" >&2; exit 4", NodeStatus::Failed, "ERR_CODEX_FAILED"),
        (
            "say \"{\\\"type\\\":\\\"item.completed\\\",\\\"item\\\":{\\\"type\\\":\\\"m\\\",\\\"text\\\":\\\"$k\\\"}}\"; echo \"done $k\" > \"$out\"; printf %s \"$k\" | tee a.txt >/dev/null; echo x > a.txt; OK",
            NodeStatus::Completed,
            "done [redacted]",
        ),
    ];
    for (body, status, summary) in cases {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_codex(&f, &format!("{show}\n{}", body.replace("OK", OK)));
        fs::write(f.dir.join("auth/auth.json"), format!("{{\"OPENAI_API_KEY\":\"{FAKE}\"}}")).unwrap();
        let mut n = node("w", &[], &[("a.txt", "")]);
        n.engine =
            EngineSpec::Codex { prompt: "p".into(), model: None, effort: None, attachments: Vec::new() };
        e.create_graph(plan(&f, "g", vec![n])).unwrap();
        let events = std::sync::Mutex::new(String::new());
        let g = e
            .run_graph_with_stream("g", |_, ev| events.lock().unwrap().push_str(&format!("{ev:?}")))
            .unwrap();
        let n = &g.nodes[0];
        assert_eq!(n.status, status, "{}", n.summary);
        assert!(n.summary.starts_with(summary), "{}", n.summary);
        let log = e.node_log("g", "w").unwrap();
        assert!(log.contains("[redacted]"), "{log}");
        for text in [&n.summary, &log, &*events.lock().unwrap()] {
            assert!(!text.contains(FAKE), "{text}");
        }
        assert!(!tree_contains(&f.dir.join("state"), FAKE), "{body}");
    }
}

#[test]
fn a_check_finds_nothing_of_the_engine() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = with_codex(&f, &format!("echo x > a.txt\necho left > \"$TMPDIR/left\"\n{OK}"));
    let look = "for p in ../../codex/home/auth.json ../../codex/tmp/left ../../git/HEAD ../../index; do \
                cat $p && echo FOUND; done; ls ../../codex ../.. && echo LISTED; \
                echo x > ../../codex-new && echo WROTE; pwd; echo CHECK-RAN";
    let g = run(&f, &e, Some(look));
    let log = e.node_log("g", "w").unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{} {log}", g.nodes[0].summary);
    let output = log.split_once("exit=0]").unwrap().1;
    assert!(output.contains("CHECK-RAN") && output.contains("/verify/work"), "{output}");
    for sign in ["FOUND", "LISTED", "WROTE"] {
        assert!(!output.contains(sign), "{output}");
    }
}

/// An immutable login copy cannot be deleted, so nothing else may run next to it.
#[cfg(target_os = "macos")]
#[test]
fn a_login_copy_that_cannot_be_removed_stops_the_attempt() {
    let f = fixture(&[("a.txt", "a\n")]);
    let lock = f.dir.join("lock");
    fs::write(&lock, "").unwrap();
    let e = with_codex(
        &f,
        &format!(
            "[ -e '{}' ] && /usr/bin/chflags uchg \"$CODEX_HOME/auth.json\"\necho x > a.txt\n{OK}",
            lock.display()
        ),
    );
    let g = run(&f, &e, Some("echo CHECK-RAN"));
    let n = &g.nodes[0];
    assert_eq!(n.status, NodeStatus::Reconciling);
    assert!(n.summary.starts_with("ERR_CREDENTIAL_CLEANUP_FAILED"), "{}", n.summary);
    assert!(n.candidate_commit.is_none() && !e.node_log("g", "w").unwrap().contains("CHECK-RAN"));
    assert_eq!((g.status, g.budget.unknown), (GraphStatus::Paused, 10));
    assert_eq!(
        e.list_graphs(None, None, true).unwrap()["graphs"][0]["id"],
        "g",
        "listed as waiting for the user"
    );
    let left = e.store_dir().join("work").join(n.attempt_id.as_ref().unwrap());
    assert!(left.join("codex/home/auth.json").exists());

    // The removal is a stored job: it succeeds once the reason is gone.
    let unlocked = Command::new("/usr/bin/chflags").arg("-R").arg("nouchg").arg(&left).status().unwrap();
    assert!(unlocked.success());
    fs::remove_file(&lock).unwrap();
    drop(e);
    let config = EngineConfig {
        codex: CodexConfig { binary: Some(f.dir.join("codex")), auth_home: Some(f.dir.join("auth")) },
        ..f.config()
    };
    let e = Arc::new(M1Engine::open_with(config, fake_codex_settings()).unwrap());
    assert!(!left.exists());
    e.retry_node("g", "w").unwrap();
    let g = e.run_graph("g").unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{}", g.nodes[0].summary);
    assert!(e.node_log("g", "w").unwrap().contains("CHECK-RAN"));
}

#[test]
fn scheduler_refuses_unbrokered_codex_launch_without_egress_config() {
    let f = fixture(&[("a.txt", "a\n")]);
    let bin = f.dir.join("codex");
    fs::write(&bin, "#!/bin/sh\necho SHOULD-NOT-RUN >&2\nexit 0\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let auth = f.dir.join("auth");
    fs::create_dir(&auth).unwrap();
    fs::write(auth.join("auth.json"), format!("{{\"OPENAI_API_KEY\":\"{KEY}\"}}")).unwrap();
    // Default M1Engine::open has codex_egress == None -> MUST fail-closed with ERR_POLICY_DENIED!
    let e =
        open(EngineConfig { codex: CodexConfig { binary: Some(bin), auth_home: Some(auth) }, ..f.config() });
    let g = run(&f, &e, None);
    assert_eq!(g.nodes[0].status, NodeStatus::Failed);
    assert!(
        g.nodes[0].summary.starts_with("ERR_POLICY_DENIED"),
        "expected ERR_POLICY_DENIED, got: {}",
        g.nodes[0].summary
    );
    assert_eq!(g.budget.consumed, 0, "unbrokered launch refused before spawn costs nothing");
}

/// The user's choice of project, model and effort reaches the agent, on the right repository.
#[test]
fn a_project_task_runs_on_its_own_repository_with_the_chosen_model_and_effort() {
    let f = fixture(&[("a.txt", "a\n")]);
    let other = other_repo(&f, "other");
    fs::write(other.join("b.txt"), "b\n").unwrap();
    git_in(&other, &["add", "."]);
    git_in(&other, &["commit", "-q", "-m", "b"]);
    let e = with_codex(
        &f,
        &format!(
            "echo \"[args] $args\" >&2; head -1 \"$CODEX_HOME/config.toml\" >&2; ls >&2\necho \"$prompt\" > b.txt\n{OK}"
        ),
    );
    let task = || NewTask {
        title: "t".into(),
        prompt: "CONTEXT-77".into(),
        allowed_paths: vec!["b.txt".into()],
        model: Some("gpt-chosen".into()),
        effort: Some("high".into()),
        buddy_id: None,
        target_branch: None,
        verify_cmd: None,
        combo_test_cmd: None,
        owner: None,
        attachments: Vec::new(),
    };
    // A plan cannot name a model on its own; only the user's choice for this task can.
    assert_eq!(code(e.create_task(task())), ErrorCode::PolicyDenied);

    let g = e.create_project_task(AgentEngineKind::Codex, &other, task()).unwrap();
    assert_eq!(g.repo_path, fs::canonicalize(&other).unwrap().display().to_string());
    assert_eq!(g.nodes[0].policy.models, ["gpt-chosen"]);
    let g = e.run_graph(&g.id).unwrap();
    let log = e.node_log(&g.id, "worker-1").unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{} {log}", g.nodes[0].summary);
    assert!(log.contains("-m gpt-chosen"), "{log}");
    assert!(log.contains("model_reasoning_effort = \"high\""), "{log}");
    assert!(log.lines().any(|l| l == "b.txt"), "{log}");
    assert!(e.attempt_turn_completed(g.nodes[0].attempt_id.as_deref().unwrap()));
    assert_eq!(git_in(&other, &["status", "--porcelain"]), "", "nothing is merged unasked");

    // Read-only commands look at the project they are asked for.
    assert_eq!(e.run_project_terminal(&other, "cat b.txt").unwrap().stdout, "b\n");
    assert_eq!(e.run_terminal("cat a.txt").unwrap().stdout, "a\n");
    assert_eq!(e.run_project_terminal(&other, "cat a.txt").unwrap().stdout, "other\n");

    // Another repository at the same path is not the project any more, until it is added anew.
    fs::remove_dir_all(&other).unwrap();
    assert_eq!(other_repo(&f, "other"), other);
    assert_eq!(
        code(e.create_project_task(AgentEngineKind::Codex, &other, task())),
        ErrorCode::RepoIdentityMismatch
    );
    e.forget_project(&fs::canonicalize(&other).unwrap()).unwrap();
    e.create_project_task(AgentEngineKind::Codex, &other, task()).unwrap();
}

#[test]
fn a_directory_below_a_repository_is_no_project() {
    let f = fixture(&[("src/a.txt", "a\n")]);
    let e = with_codex(&f, OK);
    let sub = f.repo.join("src");
    let task = NewTask {
        title: "t".into(),
        prompt: "p".into(),
        allowed_paths: vec!["a.txt".into()],
        model: None,
        effort: None,
        buddy_id: None,
        target_branch: None,
        verify_cmd: None,
        combo_test_cmd: None,
        owner: None,
        attachments: Vec::new(),
    };
    assert!(e.create_project_task(AgentEngineKind::Codex, &sub, task).is_err());
}
