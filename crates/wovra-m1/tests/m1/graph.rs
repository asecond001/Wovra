use crate::{integrate::Approve, support::*};
use rusqlite::Connection;
use std::{
    collections::BTreeSet,
    fs,
    sync::{Arc, Barrier},
};
use wovra_m1::{EngineSpec, ErrorCode, GraphStatus, NodeStatus};

#[test]
fn a_restart_requeues_free_work_and_never_reruns_completed_nodes() {
    let f = fixture(&[("a.txt", "a"), ("b.txt", "b")]);
    let config = f.config();
    let e = f.open();
    let slow = delayed(node("second", &["first"], &[("b.txt", "from-2\n")]), 1500);
    e.create_graph(plan(&f, "g", vec![node("first", &[], &[("a.txt", "from-1\n")]), slow])).unwrap();
    e.start_graph("g").unwrap();
    wait_for("the second node", || {
        (e.get_graph("g").unwrap().node("second").unwrap().status == NodeStatus::Running).then_some(())
    });
    e.shutdown();
    drop(e);

    let e = reopen(&config);
    let g = e.get_graph("g").unwrap();
    assert_eq!(g.node("first").unwrap().status, NodeStatus::Completed);
    assert_eq!(g.node("second").unwrap().status, NodeStatus::Queued);
    assert_eq!(e.resume_accepted_graphs().unwrap(), ["g"]);
    let g = wait_for("completion", || {
        Some(e.get_graph("g").unwrap()).filter(|g| g.status == GraphStatus::ReadyToIntegrate)
    });
    assert_eq!(g.node("first").unwrap().run_count, 1);
    assert_eq!(g.node("second").unwrap().run_count, 2);
    assert_eq!(
        (g.budget.consumed, g.budget.reserved, g.budget.unknown),
        (20, 0, 0),
        "nothing was charged twice"
    );
}

#[test]
fn a_graph_that_was_never_started_is_not_resumed() {
    let f = fixture(&[("a.txt", "a")]);
    let config = f.config();
    let e = f.open();
    e.create_graph(plan(&f, "g", vec![node("w", &[], &[("a.txt", "x")])])).unwrap();
    drop(e);
    let e = reopen(&config);
    assert!(e.resume_accepted_graphs().unwrap().is_empty());
    assert_eq!(e.get_graph("g").unwrap().node("w").unwrap().run_count, 0);
}

#[test]
fn racing_start_requests_run_every_node_once() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let nodes = ["a", "b", "c", "d"].map(|n| delayed(node(n, &[], &[(&format!("{n}.txt"), "x")]), 100));
    e.create_graph(plan(&f, "g", nodes.into())).unwrap();
    let barrier = Arc::new(Barrier::new(8));
    let fresh: usize = std::thread::scope(|s| {
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let (e, barrier) = (Arc::clone(&e), Arc::clone(&barrier));
                s.spawn(move || {
                    barrier.wait();
                    usize::from(!e.start_graph("g").unwrap().already_running)
                })
            })
            .collect();
        calls.into_iter().map(|c| c.join().unwrap()).sum()
    });
    assert_eq!(fresh, 1);
    let g = wait_for("completion", || {
        Some(e.get_graph("g").unwrap()).filter(|g| g.status != GraphStatus::Running)
    });
    assert!(g.nodes.iter().all(|n| n.status == NodeStatus::Completed && n.run_count == 1));
    // A request in the instant before the coordinator leaves still counts as "running".
    let late = wait_for("the coordinator to leave", || e.start_graph("g").err());
    assert_eq!(late.code(), ErrorCode::GraphNotStartable);
    assert_eq!(code(e.start_graph("missing")), ErrorCode::NotFound);
}

#[test]
fn a_graph_id_is_used_once() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    e.create_graph(plan(&f, "g", vec![node("w", &[], &[("a.txt", "one")])])).unwrap();
    e.run_graph("g").unwrap();
    let before = e.get_graph("g").unwrap();
    assert_eq!(
        code(e.create_graph(plan(&f, "g", vec![node("other", &[], &[("a.txt", "two")])]))),
        ErrorCode::GraphExists
    );
    assert_eq!(e.get_graph("g").unwrap(), before);
}

#[test]
fn plans_beyond_policy_are_refused_before_anything_is_stored() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let one = |n| plan(&f, "g", vec![n]);
    let base = || node("w", &[], &[("a.txt", "x")]);
    let codex = |model: &str| EngineSpec::Codex {
        prompt: "p".into(),
        model: Some(model.into()),
        effort: None,
        attachments: Vec::new(),
    };
    let cases = [
        (one(wovra_m1::TaskNodeSpec { budget_units: 31, ..base() }), ErrorCode::PolicyDenied),
        (one(wovra_m1::TaskNodeSpec { engine: codex("gpt-unlisted"), ..base() }), ErrorCode::PolicyDenied),
        (
            wovra_m1::TaskGraphPlan { buddy_id: "buddy-reviewer".into(), ..one(base()) },
            ErrorCode::PolicyDenied,
        ),
        (wovra_m1::TaskGraphPlan { buddy_id: "nobody".into(), ..one(base()) }, ErrorCode::NotFound),
        (wovra_m1::TaskGraphPlan { budget_total: 101, ..one(base()) }, ErrorCode::PolicyDenied),
        (wovra_m1::TaskGraphPlan { budget_total: 5, ..one(base()) }, ErrorCode::BudgetExceeded),
        (one(node("_integrator", &[], &[("a.txt", "x")])), ErrorCode::InvalidId),
        (one(node("../../escape", &[], &[("a.txt", "x")])), ErrorCode::InvalidId),
        (plan(&f, "a/b", vec![base()]), ErrorCode::InvalidId),
        (one(node("w", &[], &[("../out.txt", "x")])), ErrorCode::PatternInvalid),
        (one(node("w", &[], &[(".git/hooks", "x")])), ErrorCode::PatternInvalid),
        (
            wovra_m1::TaskGraphPlan { target_branch: Some("nope".into()), ..one(base()) },
            ErrorCode::TargetBranchInvalid,
        ),
        (
            wovra_m1::TaskGraphPlan { target_branch: Some("--force".into()), ..one(base()) },
            ErrorCode::TargetBranchInvalid,
        ),
        (
            wovra_m1::TaskGraphPlan {
                max_depth: Some(1),
                ..plan(&f, "g", vec![base(), node("x", &["w"], &[("b", "")])])
            },
            ErrorCode::DepthExceeded,
        ),
    ];
    for (i, (p, expected)) in cases.into_iter().enumerate() {
        assert_eq!(code(e.create_graph(p)), expected, "case {i}");
    }
    assert!(e.recent_graphs(100).unwrap().is_empty());
}

/// Nodes are listed child first, and each downstream check only works with the upstream code.
#[test]
fn downstream_nodes_build_on_upstream_results_in_any_listing_order() {
    let f = python_fixture();
    let e = f.open();
    let api = "def calc(x):\n    return x + 1\n\ndef triple(x):\n    return x * 3\n";
    let nodes = vec![
        verified(
            node("last", &["middle"], &[("top.py", "from mid import six\nassert six() == 6\n")]),
            "python3 top.py",
        ),
        verified(
            node(
                "middle",
                &["first"],
                &[("mid.py", "from lib import triple\ndef six():\n    return triple(2)\n")],
            ),
            "python3 -c 'import mid; assert mid.six() == 6'",
        ),
        verified(
            node("first", &[], &[("lib.py", api)]),
            "python3 -c 'import lib; assert lib.triple(1) == 3'",
        ),
    ];
    let mut p = plan(&f, "g", nodes);
    p.combo_test_cmd = Some("python3 top.py && python3 caller.py".into());
    e.create_graph(p).unwrap();
    let g = e.run_graph("g").unwrap();
    let summary: Vec<_> =
        g.nodes.iter().map(|n| (n.id.as_str(), n.depth, n.status, n.summary.as_str())).collect();
    assert_eq!(g.status, GraphStatus::ReadyToIntegrate, "{summary:?}");
    assert_eq!(g.nodes.iter().map(|n| n.depth).collect::<Vec<_>>(), [3, 2, 1]);
    // With a single upstream, the baseline is exactly the upstream commit.
    assert_eq!(g.node("middle").unwrap().baseline_commit, g.node("first").unwrap().candidate_commit);
    assert_eq!(g.node("last").unwrap().changed_files, ["top.py"]);

    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    assert_eq!(g.integration.as_ref().unwrap().merged_nodes, ["first", "middle", "last"]);
    e.integrate_graph_approved("g", &binding(&g));
    assert_eq!(f.show("wovra/g", "lib.py"), api.trim_end());
    assert!(f.show("wovra/g", "top.py").contains("six"));
}

#[test]
fn a_failing_check_keeps_its_log_and_can_be_retried_within_budget() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let bad = verified(node("w", &[], &[("a.txt", "x")]), "echo visible-reason; exit 7");
    let mut p = plan(&f, "g", vec![bad]);
    p.budget_total = 20;
    e.create_graph(p).unwrap();
    let g = e.run_graph("g").unwrap();
    assert_eq!((g.status, g.nodes[0].status), (GraphStatus::Failed, NodeStatus::Failed));
    assert!(g.nodes[0].summary.contains("ERR_VERIFY_FAILED"));
    assert!(g.nodes[0].candidate_commit.is_none());
    assert!(e.node_log("g", "w").unwrap().contains("visible-reason"));
    assert_eq!(code(e.integrate_graph("g", false, None)), ErrorCode::GraphNotReady);

    e.retry_node("g", "w").unwrap();
    let g = e.run_graph("g").unwrap();
    assert_eq!((g.nodes[0].run_count, g.budget.consumed), (2, 20));
    assert_eq!(code(e.retry_node("g", "w")), ErrorCode::BudgetExceeded);
}

#[test]
fn discarding_stops_the_worker_first_and_blocks_what_depended_on_it() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let nodes = vec![
        delayed(node("up", &[], &[("a.txt", "x")]), 30_000),
        node("down", &["up"], &[("b.txt", "y")]),
        node("free", &[], &[("c.txt", "z")]),
    ];
    e.create_graph(tested(plan(&f, "g", nodes))).unwrap();
    e.start_graph("g").unwrap();
    wait_for("the running node", || {
        let g = e.get_graph("g").unwrap();
        (g.node("up").unwrap().status == NodeStatus::Running
            && g.node("free").unwrap().status == NodeStatus::Completed)
            .then_some(())
    });
    assert_eq!(code(e.integrate_graph("g", false, None)), ErrorCode::GraphNotReady);
    let started = std::time::Instant::now();
    let g = e.discard_node("g", "up").unwrap();
    assert!(started.elapsed().as_secs() < 10);
    assert_eq!(g.node("up").unwrap().status, NodeStatus::Discarded);
    assert_eq!(g.node("down").unwrap().status, NodeStatus::Blocked);
    assert_eq!(g.status, GraphStatus::Paused);
    // Merging just the finished part is not offered.
    assert_eq!(code(e.integrate_graph("g", false, None)), ErrorCode::GraphNotReady);
    e.discard_node("g", "down").unwrap();
    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    assert_eq!(g.integration.as_ref().unwrap().merged_nodes, ["free"]);
    assert_eq!(g.node("up").unwrap().candidate_commit, None, "a late result never comes back");
    e.integrate_graph_approved("g", &binding(&g));
    assert_eq!(code(e.discard_node("g", "free")), ErrorCode::GraphMerged);
    assert_eq!(code(e.retry_node("g", "free")), ErrorCode::GraphMerged);
}

#[test]
fn overlapping_writers_never_run_together() {
    let f = fixture(&[("src/a.txt", "a")]);
    let e = f.open();
    let mut wide = delayed(node("wide", &[], &[("SRC/b.txt", "x")]), 150);
    wide.allowed_paths = vec!["src".into()];
    wide.engine = EngineSpec::Scripted { edits: vec![], delay_ms: 150 };
    let narrow = delayed(node("narrow", &[], &[("src/a.txt", "y")]), 150);
    e.create_graph(plan(&f, "g", vec![wide, narrow])).unwrap();
    e.start_graph("g").unwrap();
    let mut seen = BTreeSet::new();
    wait_for("completion", || {
        let g = e.get_graph("g").unwrap();
        seen.insert(g.nodes.iter().filter(|n| n.status == NodeStatus::Running).count());
        (g.status != GraphStatus::Running).then_some(())
    });
    assert!(seen.iter().all(|n| *n <= 1), "{seen:?}");
}

/// The files of a crashed attempt disappear only because the store says they are ours.
#[test]
fn only_registered_attempt_directories_are_reclaimed() {
    let f = fixture(&[("a.txt", "a")]);
    let config = f.config();
    let e = f.open();
    e.create_graph(plan(&f, "g", vec![node("w", &[], &[("a.txt", "x")])])).unwrap();
    let work = e.store_dir().join("work");
    let foreign = work.join("att-not-registered");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("keep.txt"), MARKER).unwrap();
    e.run_graph("g").unwrap();
    drop(e);
    let e = reopen(&config);
    assert_eq!(fs::read_to_string(foreign.join("keep.txt")).unwrap(), MARKER);
    let attempts = fs::read_dir(&work)
        .unwrap()
        .filter(|d| d.as_ref().unwrap().file_name().to_string_lossy().starts_with("att"))
        .count();
    assert_eq!(attempts, 1, "finished attempts are cleaned up");
    drop(e);
}

/// Recreates the rows a crash leaves behind while a paid engine was running.
#[test]
fn an_interrupted_paid_engine_waits_for_the_user() {
    for (phase, spent, unknown) in [("engine", 0, 10), ("verify", 10, 0)] {
        let f = fixture(&[("a.txt", "a")]);
        let config = f.config();
        let e = f.open();
        let mut n = node("w", &[], &[("a.txt", "x")]);
        n.engine =
            EngineSpec::Codex { prompt: "p".into(), model: None, effort: None, attachments: Vec::new() };
        e.create_graph(plan(&f, "g", vec![n, node("next", &["w"], &[("b.txt", "y")])])).unwrap();
        let raw = Connection::open(db(&e)).unwrap();
        raw.execute_batch(&format!(
            "UPDATE m1_node SET body = json_set(body, '$.status', 'running', '$.attempt_token', 1, '$.run_count', 1,
                                                '$.attempt_id', 'attempt-0000000000000000000000000000000a') WHERE node_id = 'w';
             UPDATE m1_graph SET started = 1, body = json_set(body, '$.started_at_ms', 5);
             INSERT INTO m1_attempt (id, graph_id, node_id, token, phase, engine, status, started_at_ms)
             VALUES ('attempt-0000000000000000000000000000000a', 'g', 'w', 1, '{phase}', 'codex', 'running', 1);"
        ))
        .unwrap();
        drop((raw, e));
        let e = reopen(&config);
        let g = e.get_graph("g").unwrap();
        assert_eq!(g.node("w").unwrap().status, NodeStatus::Reconciling);
        assert_eq!((g.budget.consumed, g.budget.unknown), (spent, unknown), "{phase}");
        assert_eq!(g.status, GraphStatus::Paused);
        assert!(e.resume_accepted_graphs().unwrap().is_empty(), "never billed twice on a guess");
        // ADR-002 P0 #3: Interrupted real engine with missing PID has unproven stop persisted
        // atomically in `m1_pending_stop`; retry & discard stay blocked until explicit isolation!
        assert_eq!(code(e.retry_node("g", "w")), ErrorCode::ProcessUnconfirmed);
        assert_eq!(code(e.discard_node("g", "w")), ErrorCode::ProcessUnconfirmed);
        e.resolve_pending_stop_isolated("attempt-0000000000000000000000000000000a").unwrap();
        assert_eq!(e.retry_node("g", "w").unwrap().node("w").unwrap().status, NodeStatus::Queued);
    }
}

/// What a finished graph leaves behind is removed by a stored job, not by luck.
#[test]
fn directories_of_finished_graphs_are_removed_in_every_ending() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let raw = Connection::open(db(&e)).unwrap();
    let left = |state: &str| -> Vec<String> {
        let mut st = raw.prepare("SELECT id FROM m1_workdir WHERE state = ?1 ORDER BY id").unwrap();
        st.query_map([state], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    let on_disk = || fs::read_dir(e.store_dir().join("work")).unwrap().count();

    // Everything discarded, on a demo repository that has its own retention.
    let g = e.create_demo_graph(wovra_m1::DemoMode::CleanMerge, 0).unwrap();
    e.run_graph(&g.id).unwrap();
    assert_eq!((left("active").len(), on_disk()), (2, 2));
    for n in &g.nodes {
        e.discard_node(&g.id, &n.id).unwrap();
    }
    assert_eq!(
        (left("active").len(), left("cleanup").len(), on_disk()),
        (0, 1, 1),
        "the demo repository waits"
    );
    e.maintain().unwrap();
    assert_eq!(on_disk(), 1);
    raw.execute("UPDATE m1_workdir SET due_at_ms = 0 WHERE state = 'cleanup'", []).unwrap();
    e.maintain().unwrap();
    assert_eq!((left("cleanup").len(), on_disk()), (0, 0));

    // A directory that could not be removed when its time came.
    let g = e.create_demo_graph(wovra_m1::DemoMode::CleanMerge, 0).unwrap();
    let repo = std::path::PathBuf::from(&g.repo_path);
    let aside = f.dir.join("aside");
    fs::rename(&repo, &aside).unwrap();
    for n in &g.nodes {
        e.discard_node(&g.id, &n.id).unwrap();
    }
    raw.execute("UPDATE m1_workdir SET due_at_ms = 0 WHERE state = 'cleanup'", []).unwrap();
    e.maintain().unwrap();
    assert_eq!(left("retained").len(), 1);
    fs::rename(&aside, &repo).unwrap();
    let path = e.store_dir().join("work");
    drop((e, raw));
    let _e = reopen(&f.config());
    assert_eq!(fs::read_dir(path).unwrap().count(), 0, "a restart tries again");
}
