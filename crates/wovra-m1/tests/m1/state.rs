//! State directory, device identity, workspace binding and the terminal.

use crate::support::*;
use rusqlite::Connection;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};
use wovra_m1::{
    DemoMode, EngineConfig, ErrorCode, GraphOwner, GraphStatus, IntegrationOutcome as Outcome, M1Engine,
    MemoryScope, MemorySource, NewProposal, NewTask, NodeStatus,
};

#[test]
fn device_id_is_random_persistent_and_shared_by_all_workspaces() {
    let f = fixture(&[("a.txt", "a")]);
    let first = f.open();
    let id = first.local_device_id().to_owned();
    assert!(id.starts_with("dev-") && id.len() == 36 && !id.contains(&std::process::id().to_string()));
    let mut other = f.config();
    other.workspace_id = "proj-b".into();
    assert_eq!(open(other).local_device_id(), id);
    drop(first);
    assert_eq!(f.open().local_device_id(), id, "a restart keeps the identity");

    // Losing the identity silently would orphan private memories, so damage is an error.
    fs::write(f.dir.join("state/device_id"), "dev-broken").unwrap();
    assert_eq!(code(M1Engine::open(f.config())), ErrorCode::StateDirUnsafe);
    let elsewhere = fixture(&[("a.txt", "a")]);
    assert_ne!(elsewhere.open().local_device_id(), id);
}

#[test]
fn one_engine_per_workspace_and_separate_stores_per_account_workspace_and_replica() {
    let f = fixture(&[("a.txt", "a")]);
    let engine = f.open();
    assert_eq!(code(M1Engine::open(f.config())), ErrorCode::StateLocked);

    let mut dirs = vec![engine.store_dir().to_path_buf()];
    let base = f.config();
    let variants = [
        EngineConfig { workspace_id: "proj-b".into(), ..base.clone() },
        EngineConfig { account_id: "work".into(), ..base.clone() },
        EngineConfig { replica_path: f.dir.join("other.db"), ..base },
    ];
    for config in variants {
        let e = open(config);
        assert!(!dirs.contains(&e.store_dir().to_path_buf()));
        dirs.push(e.store_dir().to_path_buf());
    }
    drop(engine);
    f.open();
}

#[test]
fn lax_state_directories_are_refused_and_never_repaired() {
    let f = fixture(&[("a.txt", "a")]);
    let state = f.dir.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code(M1Engine::open(f.config())), ErrorCode::StateDirUnsafe);
    assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o755);
    let link = f.dir.join("link");
    symlink(&f.repo, &link).unwrap();
    let config = EngineConfig { state_root: link, ..f.config() };
    assert_eq!(code(M1Engine::open(config)), ErrorCode::StateDirUnsafe);
}

#[test]
fn an_unknown_schema_is_refused_instead_of_guessed() {
    let f = fixture(&[("a.txt", "a")]);
    let path = db(&f.open());
    rusqlite::Connection::open(&path).unwrap().execute_batch("PRAGMA user_version = 99").unwrap();
    assert_eq!(code(M1Engine::open(f.config())), ErrorCode::SchemaUnsupported);
}

#[test]
fn terminal_and_tasks_need_a_configured_workspace() {
    let f = fixture(&[("a.txt", "a")]);
    let engine = open(EngineConfig { workspace_dir: None, ..f.config() });
    assert_eq!(code(engine.run_terminal("pwd")), ErrorCode::WorkspaceNotConfigured);
    let task = task();
    assert_eq!(code(engine.create_task(task)), ErrorCode::WorkspaceNotConfigured);
    drop(engine);
    let missing = EngineConfig { workspace_dir: Some(f.dir.join("missing")), ..f.config() };
    assert_eq!(code(M1Engine::open(missing)), ErrorCode::WorkspaceNotConfigured);
}

#[test]
fn terminal_is_confined_and_its_audit_rows_hold_no_command_text() {
    let f = fixture(&[("笔记.txt", "中文内容\n"), ("src/a.txt", "a\n")]);
    fs::write(f.dir.join("marker.txt"), MARKER).unwrap();
    let engine = f.open();
    assert_eq!(engine.run_terminal("cat 笔记.txt").unwrap().stdout, "中文内容\n");
    assert_eq!(engine.run_terminal("echo 终端中文正常").unwrap().stdout, "终端中文正常\n");
    assert!(engine.run_terminal("git status").unwrap().stdout.contains("main"));

    let outside = f.dir.join("marker.txt").display().to_string();
    for (line, expected) in [
        (format!("cat {outside}"), ErrorCode::PathDenied),
        ("cat ../marker.txt".into(), ErrorCode::PathDenied),
        (format!("cat $(cat {outside})"), ErrorCode::ShellDisabled),
        (format!("echo x > {outside}"), ErrorCode::ShellDisabled),
        (format!("python3 -c 'print(open(\"{outside}\").read())'"), ErrorCode::CommandDenied),
        ("python3 script.py".into(), ErrorCode::CommandDenied),
        ("git push origin main".into(), ErrorCode::CommandDenied),
    ] {
        assert_eq!(code(engine.run_terminal(&line)), expected, "{line}");
    }
    assert_eq!(fs::read_to_string(f.dir.join("marker.txt")).unwrap(), MARKER);

    engine.run_terminal("curl https://user:hunter2-token@example.invalid/").unwrap_err();
    let rows = engine.audit_log(50).unwrap();
    assert!(
        rows.iter()
            .any(|r| r.action == "terminal_exec" && !r.allowed && r.reason.starts_with("ERR_SANDBOX_"))
    );
    let text = serde_json::to_string(&rows).unwrap();
    assert!(!text.contains("hunter2") && !text.contains("marker.txt"), "{text}");
}

#[test]
fn overview_stays_small_with_a_lot_of_stored_text() {
    let f = fixture(&[("a.txt", "a")]);
    let engine = f.open();
    for i in 0..60 {
        engine
            .propose_memory(
                &user(),
                NewProposal {
                    id: format!("p{i}"),
                    scope: MemoryScope::Project { project_id: PROJECT.into() },
                    title: format!("第 {i} 条"),
                    content: format!("{i} {}", "长文本".repeat(800)),
                    source: MemorySource::UserDirect,
                    confidence: 1.0,
                    allowed_models: vec![],
                    expires_at_ms: None,
                },
            )
            .unwrap();
    }
    let big = "x".repeat(300_000);
    for i in 0..3 {
        let id = format!("g{i}");
        engine.create_graph(plan(&f, &id, vec![node("w", &[], &[("big.txt", &big)])])).unwrap();
        engine.run_graph(&id).unwrap();
    }
    let v = engine.overview(&user()).unwrap();
    let size = serde_json::to_vec(&v).unwrap().len();
    assert!(size <= 160 * 1024, "{size}");
    assert_eq!(v["workspace_id"], PROJECT);
    assert_eq!(v["graphs"].as_array().unwrap().len(), 3);
    assert!(v["graphs"][0].get("nodes").is_none());
    assert_eq!(v["proposals"][0]["content_truncated"], true);

    // The full text is still reachable, in chunks cut at character boundaries.
    let detail = engine.graph_detail("g0").unwrap();
    let n = &detail["nodes"][0];
    assert_eq!(n["diff_truncated"], true);
    assert!(n["diff_total_bytes"].as_u64().unwrap() > 300_000);
    let (mut offset, mut text) = (0, String::new());
    loop {
        let c = {
            let q =
                serde_json::json!({ "graph_id": "g0", "node_id": "w", "offset": offset, "limit": 100_000 });
            engine.diff_chunk(&serde_json::from_value(q).unwrap()).unwrap()
        };
        text.push_str(c["chunk"].as_str().unwrap());
        offset = c["next_offset"].as_u64().unwrap();
        if c["eof"] == true {
            break;
        }
    }
    assert_eq!(text.len() as u64, n["diff_total_bytes"].as_u64().unwrap());
    assert!(text.contains(&big));
    assert_eq!(code(engine.overview(&worker(&f, &engine, "busy"))), ErrorCode::UserSessionRequired);
    engine.discard_node("busy", "w").unwrap();
}

fn task() -> NewTask {
    NewTask {
        effort: None,
        title: "t".into(),
        prompt: "p".into(),
        allowed_paths: vec!["a.txt".into()],
        model: None,
        buddy_id: None,
        target_branch: None,
        verify_cmd: None,
        combo_test_cmd: None,
        owner: None,
        attachments: Vec::new(),
    }
}

/// Everything that would use the repository of graph `g`.
fn assert_closed(e: &std::sync::Arc<M1Engine>, expected: ErrorCode) {
    assert_eq!(code(e.start_graph("g")), expected);
    assert_eq!(code(e.run_graph("g")), expected);
    assert_eq!(code(e.integrate_graph("done", false, None)), expected);
    let b = binding(&e.get_graph("done").unwrap());
    assert_eq!(code(e.integrate_graph("done", true, Some(&b))), expected);
}

/// Graph `g` was not started yet, graph `done` waits for approval.
fn with_two_graphs(f: &Fixture) -> std::sync::Arc<M1Engine> {
    let e = f.open();
    for id in ["g", "done"] {
        e.create_graph(tested(plan(f, id, vec![node("w", &[], &[("a.txt", "x")])]))).unwrap();
    }
    e.run_graph("done").unwrap();
    e.integrate_graph("done", false, None).unwrap();
    e
}

#[test]
fn a_store_bound_to_one_directory_needs_confirmation_for_another() {
    let f = fixture(&[("a.txt", "a")]);
    let b = other_repo(&f, "b");
    let e = with_two_graphs(&f);
    let first = e.repo_identity().unwrap();
    close(e);
    let other = EngineConfig { workspace_dir: Some(b.clone()), ..f.config() };
    assert_eq!(code(M1Engine::open(other.clone())), ErrorCode::WorkspaceRebindRequired);
    assert_eq!(
        code(M1Engine::open(EngineConfig { workspace_dir: None, ..f.config() })),
        ErrorCode::WorkspaceRebindRequired
    );

    let e = open(EngineConfig { rebind: true, ..other.clone() });
    assert_eq!(e.workspace_dir().unwrap(), b);
    assert_ne!(e.repo_identity().unwrap(), first);
    let ov = e.overview(&user()).unwrap();
    assert_eq!((ov["account_id"].as_str(), ov["workspace_dir"].as_str()), (Some("local"), b.to_str()));
    assert_eq!(ov["repo_identity"].as_str(), e.repo_identity().as_deref());
    let old = ov["graphs"].as_array().unwrap().iter().find(|g| g["id"] == "g").unwrap();
    assert_eq!(
        (&old["workspace_bound"], old["repo_identity"].as_str()),
        (&false.into(), Some(first.as_str()))
    );
    // The first directory still exists and is intact, but it is not this workspace any more.
    assert_closed(&e, ErrorCode::WorkspaceBindingMismatch);
    assert!(e.resume_accepted_graphs().unwrap().is_empty());
    assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "");
    let mut new = plan(&f, "new", vec![node("w", &[], &[("a.txt", "x")])]);
    assert_eq!(code(e.create_graph(new.clone())), ErrorCode::WorkspaceBindingMismatch);
    new.repo_path = b.display().to_string();
    e.create_graph(new).unwrap();
    close(e);
    open(other); // Confirmed once, remembered from then on.

    // Going back is a change as well, and makes the first graphs usable again.
    assert_eq!(code(M1Engine::open(f.config())), ErrorCode::WorkspaceRebindRequired);
    let e = open(EngineConfig { rebind: true, ..f.config() });
    assert_eq!(e.repo_identity().unwrap(), first);
    assert_eq!(e.run_graph("g").unwrap().status, GraphStatus::ReadyToIntegrate);
    assert_eq!(code(e.run_graph("new")), ErrorCode::WorkspaceBindingMismatch);
}

/// After the workspace was given to B, no decision about a graph of A has any effect.
#[test]
fn decisions_about_graphs_of_the_earlier_directory_change_nothing() {
    let f = fixture(&[("a.txt", "a")]);
    let b = other_repo(&f, "b");
    let e = with_two_graphs(&f);
    // A failed node, and one whose check left a process behind: the user has to decide on both.
    let leaves = "perl -MPOSIX -e 'setsid(); sleep 4' & sleep 0.3";
    for (id, check) in [("failed", "exit 1"), ("stuck", leaves)] {
        e.create_graph(plan(&f, id, vec![verified(node("w", &[], &[("a.txt", "x")]), check)])).unwrap();
        e.run_graph(id).unwrap();
    }
    let stuck = e.get_graph("stuck").unwrap().nodes.remove(0);
    assert_eq!(stuck.status, NodeStatus::Reconciling, "{}", stuck.summary);
    assert!(e.store_dir().join("work").join(stuck.attempt_id.unwrap()).exists());
    close(e);

    let e = open(EngineConfig { workspace_dir: Some(b.clone()), rebind: true, ..f.config() });
    let path = db(&e);
    let everything = || {
        let raw = Connection::open(&path).unwrap();
        let mut all = Vec::new();
        for table in [
            "m1_graph",
            "m1_node",
            "m1_budget_ledger",
            "m1_attempt",
            "m1_artifact",
            "m1_workdir",
            "m1_process",
            "m1_merge_ledger",
        ] {
            let mut st = raw.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let columns = st.column_count();
            let rows = st
                .query_map([], |r| {
                    Ok((0..columns).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>())
                })
                .unwrap();
            all.extend(rows.map(|r| (table, r.unwrap())));
        }
        (all, files(&e.store_dir().join("work")), files(&f.repo), files(&b))
    };
    let before = everything();
    let done = binding(&e.get_graph("done").unwrap());
    for id in ["g", "done", "failed", "stuck"] {
        let refused = |what: &str, r: wovra_m1::Result<()>| {
            assert_eq!(code(r), ErrorCode::WorkspaceBindingMismatch, "{what} {id}");
        };
        refused("discard", e.discard_node(id, "w").map(|_| ()));
        refused("retry", e.retry_node(id, "w").map(|_| ()));
        refused("start", e.start_graph(id).map(|_| ()));
        refused("run", e.run_graph(id).map(|_| ()));
        refused("verify", e.integrate_graph(id, false, None).map(|_| ()));
        refused("approve", e.integrate_graph(id, true, Some(&done)).map(|_| ()));
    }
    assert!(everything() == before, "a refused decision left a trace");
    close(e);

    // Back at A, the same decisions count.
    let e = open(EngineConfig { rebind: true, ..f.config() });
    assert_eq!(e.discard_node("failed", "w").unwrap().nodes[0].status, NodeStatus::Discarded);
    assert_eq!(e.integrate_graph("done", false, None).unwrap().0.status, GraphStatus::ReadyToIntegrate);
}

/// Every file and directory below `root` with its size and time of change.
fn files(root: &std::path::Path) -> Vec<(std::path::PathBuf, u64, std::time::SystemTime)> {
    let mut all = Vec::new();
    let mut open = vec![root.to_path_buf()];
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let m = fs::symlink_metadata(&path).unwrap();
            if m.is_dir() {
                open.push(path.clone());
            }
            all.push((path, m.len(), m.modified().unwrap()));
        }
    }
    all.sort();
    all
}

#[test]
fn only_the_bound_repository_takes_new_graphs() {
    let f = fixture(&[("a.txt", "a")]);
    let outside = other_repo(&f, "outside");
    let e = f.open();
    let at = |path: &std::path::Path, id: &str| {
        let mut p = plan(&f, id, vec![node("w", &[], &[("a.txt", "x")])]);
        p.repo_path = path.display().to_string();
        e.create_graph(p)
    };
    fs::create_dir(f.repo.join("sub")).unwrap();
    symlink(&outside, f.dir.join("link")).unwrap();
    // Registered for its own graph only, not as a place for others.
    let demo = e.create_demo_graph(DemoMode::CleanMerge, 0).unwrap();
    for path in [
        &outside,
        &f.dir.join("link"),
        &f.repo.join("sub"),
        &f.dir.join("nowhere"),
        &demo.repo_path.clone().into(),
    ] {
        assert_eq!(code(at(path, "x")), ErrorCode::WorkspaceBindingMismatch, "{path:?}");
        assert_eq!(code(e.get_graph("x")), ErrorCode::NotFound);
    }
    at(&f.repo, "x").unwrap();
    e.run_graph(&demo.id).unwrap();

    // A graph stored for an outside repository by an earlier version does not run either.
    let raw = Connection::open(db(&e)).unwrap();
    raw.execute(
        "UPDATE m1_graph SET body = json_set(body, '$.repo_path', ?1) WHERE id = 'x'",
        [outside.to_str()],
    )
    .unwrap();
    assert_eq!(code(e.run_graph("x")), ErrorCode::WorkspaceBindingMismatch);
    assert_eq!(git_in(&outside, &["status", "--porcelain"]), "");
}

/// What runs decides, not how it is spelled.
#[test]
fn a_quoted_git_is_bound_to_the_repository_as_well() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let lines = ["git log", "\"git\" log", "'git' status", "g\"i\"t diff", "  'gi't log --oneline"];
    for line in lines {
        assert_eq!(e.run_terminal(line).unwrap().exit_code, 0, "{line}");
    }
    let impostor = other_repo(&f, "impostor");
    let git = f.repo.join(".git");
    fs::rename(&git, f.dir.join("own-git")).unwrap();
    fs::rename(impostor.join(".git"), &git).unwrap();
    for line in lines {
        assert_eq!(code(e.run_terminal(line)), ErrorCode::RepoIdentityMismatch, "{line}");
        let row = &e.audit_log(1).unwrap()[0];
        assert!(!row.allowed && format!("{row:?}").contains("git sha256:"), "{row:?}");
    }
    // Without any repository there is nothing to fall back to.
    fs::rename(&git, impostor.join(".git")).unwrap();
    assert_ne!(e.run_terminal("'git' log").unwrap_err().code(), ErrorCode::CommandDenied);
    let plain = f.dir.join("plain");
    fs::create_dir(&plain).unwrap();
    let config = EngineConfig { workspace_dir: Some(plain), workspace_id: "plain".into(), ..f.config() };
    assert_eq!(code(open(config).run_terminal("\"git\" status")), ErrorCode::Git);
}

/// Turns a store into what schema version 3 wrote: texts per node instead of per attempt, no
/// memory revision, and records that do not say which verification they belong to.
fn downgrade(path: &std::path::Path) -> Connection {
    let raw = Connection::open(path).unwrap();
    raw.execute_batch(
        "CREATE TABLE m1_blob (graph_id TEXT NOT NULL REFERENCES m1_graph(id), node_id TEXT NOT NULL, kind TEXT NOT NULL,
                               body TEXT NOT NULL, PRIMARY KEY (graph_id, node_id, kind)) WITHOUT ROWID;
         INSERT INTO m1_blob SELECT a.graph_id, n.node_id, 'diff', a.diff FROM m1_artifact a
           JOIN m1_node n ON n.graph_id = a.graph_id AND json_extract(n.body, '$.attempt_id') = a.owner;
         INSERT INTO m1_blob SELECT a.graph_id, n.node_id, 'log', a.log FROM m1_artifact a
           JOIN m1_node n ON n.graph_id = a.graph_id AND json_extract(n.body, '$.attempt_id') = a.owner;
         INSERT INTO m1_blob SELECT a.graph_id, '', 'diff', a.diff FROM m1_artifact a
           JOIN m1_graph g ON g.id = a.graph_id AND json_extract(g.body, '$.integration.candidate_sha') = a.owner;
         UPDATE m1_graph SET body = json_remove(body, '$.integration_generation', '$.integration.generation');
         DROP TABLE m1_artifact; DROP TABLE m1_memory_revision; PRAGMA user_version = 3;",
    )
    .unwrap();
    let triggers: Vec<String> = raw
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%revision%'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(triggers.len(), 9);
    triggers.iter().for_each(|t| raw.execute_batch(&format!("DROP TRIGGER {t}")).unwrap());
    raw
}

#[test]
fn an_older_store_keeps_its_texts_under_the_attempts_they_came_from() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let nodes = ["done", "failed", "busy", "waiting", "stopped", "forged"];
    let specs = nodes.map(|id| {
        let n = node(id, &[], &[(&format!("{id}.txt"), "text\n")]);
        if id == "failed" { verified(n, "echo first log; exit 1") } else { n }
    });
    e.create_graph(plan(&f, "g", specs.into())).unwrap();
    e.run_graph("g").unwrap();
    let before = e.graph_detail("g").unwrap();
    let log = |e: &M1Engine, id: &str| e.log_chunk("g", id, None, 0, 100_000).unwrap();
    let logs = nodes.map(|id| log(&e, id)["text"].clone());
    let path = db(&e);
    close(e);
    // Each of the other four began a second attempt, which left nothing: it still runs, was
    // queued again, waits for the user, or has the ID but not the number of a finished one.
    // Version 3 went on showing the first attempt's texts.
    let raw = downgrade(&path);
    for (id, node_status, attempt_status) in [
        ("busy", "running", "running"),
        ("waiting", "queued", "interrupted"),
        ("stopped", "reconciling", "interrupted"),
        ("forged", "reconciling", "completed"),
    ] {
        raw.execute(
            "INSERT INTO m1_attempt SELECT id || '-2', graph_id, node_id, token + 1 + 10 * (?1 = 'forged'), 'engine', 'codex', ?2, 1, 2, ''
             FROM m1_attempt WHERE node_id = ?1",
            [id, attempt_status],
        )
        .unwrap();
        raw.execute(
            "UPDATE m1_node SET body = json_set(body, '$.status', ?2, '$.attempt_id', json_extract(body, '$.attempt_id') || '-2',
                    '$.attempt_token', json_extract(body, '$.attempt_token') + 1) WHERE node_id = ?1",
            [id, node_status],
        )
        .unwrap();
    }
    raw.execute("UPDATE m1_graph SET status = 'paused', body = json_set(body, '$.status', 'paused')", [])
        .unwrap();
    drop(raw);

    let e = f.open();
    let after = e.graph_detail("g").unwrap();
    for (i, id) in nodes.iter().enumerate() {
        let (old, new, log) = (&before["nodes"][i], &after["nodes"][i], log(&e, id));
        assert_eq!(
            (&old["ready"], &old["changed_files"]),
            (&true.into(), &serde_json::json!([format!("{id}.txt")]))
        );
        if i < 2 {
            assert_eq!((new, &log["text"], &log["ready"]), (old, &logs[i], &true.into()), "{id}");
            continue;
        }
        let empty = (
            &new["ready"],
            &new["diff"],
            &new["changed_files"],
            &new["diff_total_bytes"],
            &new["log_total_bytes"],
        );
        assert_eq!(empty, (&false.into(), &"".into(), &serde_json::json!([]), &0.into(), &0.into()), "{id}");
        assert!(new["candidate_sha"].is_null(), "{id}");
        assert_eq!(
            (&log["ready"], &log["text"], &log["attempt_id"]),
            (&false.into(), &"".into(), &new["attempt_id"]),
            "{id}"
        );
        let query = serde_json::json!({ "graph_id": "g", "node_id": id });
        let diff = e.diff_chunk(&serde_json::from_value(query).unwrap()).unwrap();
        assert_eq!((&diff["ready"], &diff["chunk"]), (&false.into(), &"".into()), "{id}");
    }
    assert!(logs[1].as_str().unwrap().contains("first log"));
    assert_eq!(e.memory_revision().unwrap(), 1);

    // The uncertain ones can be decided as always, and a new attempt has results of its own.
    let g = e.discard_node("g", "stopped").unwrap();
    assert_eq!(g.node("stopped").unwrap().status, NodeStatus::Discarded);
    assert_eq!(log(&e, "stopped")["ready"], false);
    e.retry_node("g", "forged").unwrap();
    e.run_graph("g").unwrap();
    let forged = &e.graph_detail("g").unwrap()["nodes"][5];
    assert_eq!((&forged["status"], &forged["ready"]), (&"completed".into(), &true.into()));
}

/// Version 3 kept the approval of the first verification while a second one ran. If that was
/// interrupted, nothing in the store says so.
#[test]
fn an_approval_from_an_older_store_has_to_be_earned_again() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let ids = ["open", "conflict", "merging", "merged"];
    let mut bindings = Vec::new();
    for id in ids {
        bindings.push(binding(&f.candidate(&e, id, None, &format!("{id}.txt"))));
    }
    e.integrate_graph("merged", true, Some(&bindings[3])).unwrap();
    let key = e.get_graph("open").unwrap().repo.id();
    let shown = e.graph_detail("open").unwrap()["integration"].clone();
    let path = db(&e);
    close(e);
    let raw = downgrade(&path);
    for (table, field) in [("integration", "generation"), ("", "integration_generation")] {
        let at = [table, field].into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(".");
        let sql = format!("SELECT COUNT(*) FROM m1_graph WHERE json_type(body, '$.{at}') IS NOT NULL");
        assert_eq!(raw.query_row(&sql, [], |r| r.get::<_, i64>(0)).unwrap(), 0, "{at}");
    }
    // One was refused because of a worktree, one is between its ledger entry and the branch.
    raw.execute(
        "UPDATE m1_graph SET body = json_set(body, '$.integration.outcome',
                json_object('status', 'target_checked_out', 'branch', 'wovra/conflict', 'worktree', '/x')) WHERE id = 'conflict'",
        [],
    )
    .unwrap();
    raw.execute(
        "INSERT INTO m1_merge_ledger (graph_id, repo_key, target_ref, base_sha, expected_target_sha, candidate_sha,
                                      test_digest, status, created_at_ms)
         VALUES ('merging', ?1, 'refs/heads/wovra/merging', ?2, ?2, ?3, ?4, 'pending', 1)",
        [&key, &bindings[2].expected_target_sha, &bindings[2].candidate_sha, &bindings[2].test_digest],
    )
    .unwrap();
    raw.execute("UPDATE m1_graph SET status = 'merging', body = json_set(body, '$.status', 'merging') WHERE id = 'merging'", [])
        .unwrap();
    drop(raw);

    let e = f.open();
    assert_eq!(
        e.merge_history("merging").unwrap()[0].0,
        "failed",
        "settled from the branch, which does not exist"
    );
    let ov = e.overview(&user()).unwrap();
    assert!(ov["pending_graphs"].as_array().unwrap().is_empty(), "{}", ov["pending_graphs"]);
    for (id, old) in ids.iter().zip(&bindings).take(3) {
        let g = e.get_graph(id).unwrap();
        let r = g.integration.as_ref().unwrap();
        assert_eq!((g.status, r.pending_approval()), (GraphStatus::ReadyToIntegrate, None), "{id}");
        assert!(
            matches!(&r.outcome, Outcome::Unverified { candidate_sha, merged_nodes }
            if *candidate_sha == old.candidate_sha && merged_nodes.len() == 1),
            "{id}: {:?}",
            r.outcome
        );
        assert_eq!(code(e.integrate_graph(id, true, Some(old))), ErrorCode::ComboTestRequired, "{id}");
        assert_eq!(f.git(&["for-each-ref", &format!("refs/heads/wovra/{id}")]), "");
    }
    // What was built stays visible, and what is finished stays finished.
    let now = e.graph_detail("open").unwrap()["integration"].clone();
    assert_eq!(
        (&now["status"], &now["diff"], &now["candidate_sha"]),
        (&"unverified".into(), &shown["diff"], &shown["candidate_sha"])
    );
    assert!(now["test_digest"].is_null() && now["message"].as_str().unwrap().contains("verify it again"));
    assert_eq!(e.get_graph("merged").unwrap().status, GraphStatus::Merged);
    assert_eq!(e.merge_history("merged").unwrap()[0].0, "applied");

    // A new verification earns a new approval; the old one stays worthless.
    let g = e.integrate_graph("open", false, None).unwrap().0;
    let new = binding(&g);
    assert_ne!(new, bindings[0]);
    assert_eq!(code(e.integrate_graph("open", true, Some(&bindings[0]))), ErrorCode::ApprovalBindingMismatch);
    assert_eq!(e.integrate_graph("open", true, Some(&new)).unwrap().0.status, GraphStatus::Merged);
}

#[test]
fn another_repository_at_the_same_path_is_not_the_same_workspace() {
    // Replaced while the daemon was off: the whole directory, or only its repository.
    for whole in [true, false] {
        let f = fixture(&[("a.txt", "a")]);
        close(with_two_graphs(&f));
        if whole {
            fs::rename(&f.repo, f.dir.join("original")).unwrap();
            other_repo(&f, "repo");
        } else {
            fs::rename(f.repo.join(".git"), f.dir.join("original")).unwrap();
            f.git(&["init", "-q", "-b", "main"]);
            f.commit("unrelated");
        }
        assert_eq!(code(M1Engine::open(f.config())), ErrorCode::WorkspaceRebindRequired);
        let e = open(EngineConfig { rebind: true, ..f.config() });
        assert_closed(&e, ErrorCode::WorkspaceBindingMismatch);
    }

    // Replaced under a running daemon.
    let f = fixture(&[("a.txt", "a")]);
    let e = with_two_graphs(&f);
    let impostor = other_repo(&f, "impostor");
    let (git, own) = (f.repo.join(".git"), f.dir.join("own-git"));
    fs::rename(&git, &own).unwrap();
    fs::rename(impostor.join(".git"), &git).unwrap();
    assert_closed(&e, ErrorCode::RepoIdentityMismatch);
    assert_eq!(code(e.create_task(task())), ErrorCode::RepoIdentityMismatch);
    assert_eq!(code(e.run_terminal("git log")), ErrorCode::RepoIdentityMismatch);
    fs::rename(&git, impostor.join(".git")).unwrap();
    fs::rename(&own, &git).unwrap();

    fs::rename(&f.repo, f.dir.join("moved")).unwrap();
    symlink(&impostor, &f.repo).unwrap();
    assert_closed(&e, ErrorCode::WorkspaceBindingMismatch);
    for line in ["cat a.txt", "git diff", "ls"] {
        assert_eq!(code(e.run_terminal(line)), ErrorCode::WorkspaceBindingMismatch, "{line}");
    }
    assert_eq!(code(e.create_task(task())), ErrorCode::WorkspaceBindingMismatch);
    assert_eq!(git_in(&impostor, &["for-each-ref", "refs/heads/wovra"]), "");
    // Back in place, everything continues.
    fs::remove_file(&f.repo).unwrap();
    fs::rename(f.dir.join("moved"), &f.repo).unwrap();
    let b = binding(&e.get_graph("done").unwrap());
    assert_eq!(e.integrate_graph("done", true, Some(&b)).unwrap().0.status, GraphStatus::Merged);
}

#[test]
fn a_repository_created_later_in_the_same_directory_completes_the_binding() {
    let f = fixture(&[("a.txt", "a")]);
    let plain = f.dir.join("plain");
    fs::create_dir(&plain).unwrap();
    let config = EngineConfig { workspace_dir: Some(plain.clone()), ..f.config() };
    let e = open(config.clone());
    assert!(e.repo_identity().is_none() && e.overview(&user()).unwrap()["repo_identity"].is_null());
    assert_eq!(code(e.create_task(task())), ErrorCode::Git);
    git_in(&plain, &["init", "-q", "-b", "main"]);
    fs::write(plain.join("a.txt"), "a").unwrap();
    git_in(&plain, &["add", "-A"]);
    git_in(&plain, &["commit", "-q", "-m", "first"]);
    assert_eq!(e.create_task(task()).unwrap().repo.id(), e.repo_identity().unwrap());
    close(e);
    assert!(open(config).repo_identity().is_some());
}

#[test]
fn a_project_defines_its_own_checks() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let write = |body: &str| {
        fs::create_dir_all(f.repo.join(".wovra")).unwrap();
        fs::write(f.repo.join(".wovra/verify.json"), body).unwrap();
    };
    let commands = |t: NewTask| {
        let g = e.create_task(t).unwrap();
        (g.nodes[0].verify_cmd.clone(), g.combo_test_cmd)
    };
    assert_eq!(commands(task()), (None, None));
    write(r#"{ "verify_cmd": "make check", "combo_test_cmd": "make test" }"#);
    assert_eq!(commands(task()), (Some("make check".into()), Some("make test".into())));
    let own = NewTask { combo_test_cmd: Some("make all".into()), verify_cmd: Some(" ".into()), ..task() };
    assert_eq!(commands(own), (Some("make check".into()), Some("make all".into())));
    for bad in ["{", r#"{"combo_test": "typo"}"#, r#"{"combo_test_cmd": 1}"#] {
        write(bad);
        assert_eq!(code(e.create_task(task())), ErrorCode::VerifyConfigInvalid, "{bad}");
    }
    let target = f.dir.join("elsewhere.json");
    fs::write(&target, r#"{"combo_test_cmd": "true"}"#).unwrap();
    fs::remove_file(f.repo.join(".wovra/verify.json")).unwrap();
    symlink(&target, f.repo.join(".wovra/verify.json")).unwrap();
    assert_eq!(code(e.create_task(task())), ErrorCode::LinkDenied);
}

/// One graph waits for approval while many newer ones push it out of the recent list.
#[test]
fn waiting_graphs_stay_visible_behind_any_number_of_newer_ones() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    e.create_graph(tested(plan(&f, "waiting", vec![node("w", &[], &[("a.txt", "x")])]))).unwrap();
    e.run_graph("waiting").unwrap();
    e.integrate_graph("waiting", false, None).unwrap();
    e.create_graph(plan(&f, "copy", vec![node("w", &[], &[("a.txt", "x")])])).unwrap();
    let raw = Connection::open(db(&e)).unwrap();
    raw.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
         INSERT INTO m1_graph SELECT 'copy-' || i, 1, created_at_ms + 1 + i / 7, updated_at_ms + i, status, 0, 0,
                                     json_set(body, '$.id', 'copy-' || i, '$.created_at_ms', created_at_ms + 1 + i / 7)
         FROM m1_graph, n WHERE id = 'copy';
         INSERT INTO m1_budget_ledger (graph_id, node_id, reservation, kind, units, at_ms)
         SELECT id, '', 0, 'total', 100, 1 FROM m1_graph WHERE id LIKE 'copy-%';",
    )
    .unwrap();
    let ov = e.overview(&user()).unwrap();
    assert!(ov["graphs"].as_array().unwrap().iter().all(|g| g["id"] != "waiting"));
    let pending = ov["pending_graphs"].as_array().unwrap();
    assert_eq!(
        (pending.len(), &pending[0]["id"], &ov["pending_graph_total"]),
        (1, &"waiting".into(), &1.into())
    );
    assert_eq!(pending[0]["target_ref"], "refs/heads/wovra/waiting");

    let (mut ids, mut cursor) = (Vec::new(), None::<String>);
    loop {
        let v = e.list_graphs(cursor.as_deref(), Some(45), false).unwrap();
        ids.extend(v["graphs"].as_array().unwrap().iter().map(|g| g["id"].as_str().unwrap().to_owned()));
        cursor = v["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(ids.len(), 302);
    assert_eq!(ids.iter().collect::<std::collections::BTreeSet<_>>().len(), 302);
    let v = e.list_graphs(None, None, true).unwrap();
    assert_eq!((v["graphs"].as_array().unwrap().len(), v["next_cursor"].is_null()), (1, true));
}

#[test]
fn views_name_the_team_a_graph_belongs_to_also_after_it_ended_and_a_restart() {
    let f = fixture(&[("a.txt", "a")]);
    let engine = f.open();
    let owner = |team: Option<&str>| GraphOwner {
        project_id: "proj-a".into(),
        policy_version: 1,
        team_id: team.map(str::to_owned),
    };
    for (id, team) in [("own", None), ("team", Some("team-1"))] {
        engine.create_graph(plan(&f, id, vec![node("w", &[], &[("b.txt", "b")])])).unwrap();
        engine.set_graph_owner(id, &owner(team)).unwrap();
    }
    engine.create_graph(plan(&f, "unowned", vec![node("w", &[], &[("b.txt", "b")])])).unwrap();
    engine.discard_node("team", "w").unwrap();
    drop(engine);

    let engine = f.open();
    let v = engine.overview(&user()).unwrap();
    for (id, team) in [("own", None), ("team", Some("team-1")), ("unowned", None)] {
        let listed = v["graphs"].as_array().unwrap().iter().find(|g| g["id"] == id).unwrap();
        assert_eq!(listed["team_id"].as_str(), team, "{id}");
        assert_eq!(engine.graph_detail(id).unwrap()["team_id"].as_str(), team, "{id}");
    }
}
