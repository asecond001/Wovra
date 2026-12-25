use crate::support::*;
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Barrier, time::Instant};
use wovrad::local_v1::{
    BubblesRequest, CancelOutcome, CancelRequest, DraftRequest, FollowUpRequest, SaveDraftRequest, SendRequest,
    local_request::Body as Req, local_response::Body as Res,
};

fn demo(c: &mut Client, mode: &str) -> String {
    let id = c.ok("m1.demo.setup_dual_worker", json!({ "mode": mode }))["id"].as_str().unwrap().to_owned();
    c.ok("m1.graph.start", json!({ "graph_id": id }));
    c.wait_status(&id, "ready_to_integrate");
    id
}

fn binding(v: &Value) -> Value {
    json!({
        "candidate_sha": v["candidate_sha"],
        "expected_target_sha": v["expected_target_sha"],
        "test_digest": v["test_digest"],
    })
}

/// The repository of the only demo graph.
fn demo_repo(env: &Env) -> std::path::PathBuf {
    fn find(dir: &Path) -> Option<std::path::PathBuf> {
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).find_map(|p| {
            if p.join("caller.py").is_file() && p.join(".git").is_dir() {
                Some(p)
            } else {
                p.is_dir().then(|| find(&p)).flatten()
            }
        })
    }
    find(&env.dir.join("data/wovra-state")).unwrap()
}

#[test]
fn work_continues_after_the_window_closes_and_only_the_reviewed_result_merges() {
    let env = Env::new();
    let _daemon = env.start();
    let mut c = env.connect();
    let id = c.ok("m1.demo.setup_dual_worker", json!({ "mode": "semantic_conflict", "delay_ms": 200 }))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    c.ok("m1.graph.start", json!({ "graph_id": id }));
    drop(c);

    let mut c = env.connect();
    let g = c.wait_status(&id, "ready_to_integrate");
    assert_eq!((g["node_count"].as_u64(), g["completed_count"].as_u64()), (Some(2), Some(2)));
    let r = c.ok("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
    assert_eq!((r["status"].as_str(), r["graph_status"].as_str()), (Some("semantic_conflict"), Some("conflict")));
    assert!(r["output"].as_str().unwrap().contains("AssertionError"));
    let approve = |b: Value| json!({ "graph_id": id, "approve_merge": true, "approval_binding": b });
    assert_eq!(c.code("m1.graph.integrate", approve(binding(&r))), "ERR_APPROVAL_BINDING_MISMATCH");

    c.ok("m1.graph.discard_node", json!({ "graph_id": id, "node_id": "worker-lib" }));
    let r = c.ok("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
    assert_eq!(r["status"], "verified_candidate");
    let row = c.ok("m1.overview", json!({}))["graphs"][0].clone();
    assert_eq!(row["pending_approval_candidate_sha"], r["candidate_sha"]);
    assert_eq!(row["pending_approval_expected_target_sha"], r["expected_target_sha"]);
    assert_eq!(row["pending_approval_test_digest"], r["test_digest"]);

    let mut forged = binding(&r);
    forged["test_digest"] = json!("0".repeat(64));
    assert_eq!(c.code("m1.graph.integrate", approve(forged)), "ERR_APPROVAL_BINDING_MISMATCH");
    assert_eq!(
        c.code("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": true })),
        "ERR_APPROVAL_BINDING_MISMATCH"
    );
    let merged = c.ok("m1.graph.integrate", approve(binding(&r)));
    assert_eq!((merged["status"].as_str(), merged["graph_status"].as_str()), (Some("merged"), Some("merged")));
    let repo = demo_repo(&env);
    assert_eq!(git(&repo, &["rev-parse", &format!("wovra/{id}")]), r["candidate_sha"].as_str().unwrap());
    assert_ne!(git(&repo, &["rev-parse", "main"]), r["candidate_sha"].as_str().unwrap());
    assert_eq!(c.code("m1.graph.integrate", approve(binding(&r))), "ERR_GRAPH_MERGED");
}

#[test]
fn two_clients_starting_together_share_one_run() {
    let env = Env::new();
    let _daemon = env.start();
    let id = env.connect().ok("m1.demo.setup_dual_worker", json!({ "mode": "clean_merge", "delay_ms": 300 }))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let barrier = Barrier::new(2);
    let replies: Vec<Value> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    let mut c = env.connect();
                    barrier.wait();
                    c.ok("m1.graph.start", json!({ "graph_id": id }))
                })
            })
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    });
    assert!(replies.iter().all(|r| r["started"] == true));
    assert_eq!(replies.iter().filter(|r| r["already_running"] == true).count(), 1, "{replies:?}");
    let g = env.connect().wait_status(&id, "ready_to_integrate");
    assert!(g["nodes"].as_array().unwrap().iter().all(|n| n["run_count"] == 1));
}

/// A user task on the real workspace whose combo test takes a while.
#[test]
fn a_slow_integration_does_not_hold_up_drafts_or_reads() {
    let env = Env::new();
    env.fake_codex("echo changed > a.txt\necho '{\"type\":\"turn.completed\"}'");
    let _daemon = env.start();
    let mut c = env.connect();
    let g = c.ok(
        "m1.graph.create",
        json!({ "title": "t", "prompt": "p", "allowed_paths": ["a.txt"], "engine": { "kind": "codex" },
                "combo_test_cmd": "sleep 3" }),
    );
    let id = g["graph_id"].as_str().or(g["id"].as_str()).unwrap().to_owned();
    c.ok("m1.graph.start", json!({ "graph_id": id }));
    c.wait_status(&id, "ready_to_integrate");

    let started = Instant::now();
    let slow = c.send_m1("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
    std::thread::sleep(std::time::Duration::from_millis(500));
    let save = c.send(save_draft("草稿", None));
    let read = c.send(Req::Draft(DraftRequest { session: "main".into() }));
    let overview = c.send_m1("m1.overview", json!({}));
    let mut order = Vec::new();
    for _ in 0..3 {
        let (id, res) = c.receive();
        if let Res::Draft(d) = &res {
            assert_eq!(d.text, "草稿", "replica requests stay in order");
        }
        assert!(!matches!(res, Res::Error(_)), "{res:?}");
        order.push(id);
    }
    assert!(started.elapsed().as_millis() < 2500, "answered while the test was still running");
    assert!(order.contains(&save) && order.contains(&read) && order.contains(&overview));
    let (last, res) = c.receive();
    assert_eq!(last, slow);
    let r = m1_result(res).unwrap();
    assert_eq!(r["status"], "verified_candidate");

    // The default target is a new branch; the workspace itself is not touched.
    let head = env.git(&["rev-parse", "HEAD"]);
    let done = c.ok(
        "m1.graph.integrate",
        json!({ "graph_id": id, "approve_merge": true, "approval_binding": binding(&r) }),
    );
    assert_eq!(done["status"], "merged");
    assert_eq!(env.git(&["show", &format!("wovra/{id}:a.txt")]), "changed");
    assert_eq!((env.git(&["rev-parse", "HEAD"]), env.git(&["status", "--porcelain"])), (head, String::new()));
}

/// Without a combo test the client gets a result it can show, but nothing it can approve.
#[test]
fn a_task_without_a_combo_test_is_reported_as_unverified() {
    let env = Env::new();
    env.fake_codex("echo changed > a.txt\necho '{\"type\":\"turn.completed\"}'");
    let _daemon = env.start();
    let mut c = env.connect();
    let run = |c: &mut Client, extra: Value| {
        let mut p = json!({ "title": "t", "prompt": "p", "allowed_paths": ["a.txt"], "engine": "codex" });
        p.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let id = c.ok("m1.graph.create", p)["id"].clone();
        c.ok("m1.graph.start", json!({ "graph_id": id }));
        c.wait_status(id.as_str().unwrap(), "ready_to_integrate");
        let r = c.ok("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
        (id, r)
    };
    let (id, r) = run(&mut c, json!({}));
    assert_eq!((&r["status"], &r["tests_run"]), (&"unverified".into(), &false.into()));
    let mut b = binding(&r);
    b["test_digest"] = json!("0".repeat(64));
    let approve = json!({ "graph_id": id, "approve_merge": true, "approval_binding": b });
    assert_eq!(c.code("m1.graph.integrate", approve), "ERR_COMBO_TEST_REQUIRED");

    // The project's own configuration supplies the test; an existing target is handed off.
    fs::create_dir(env.repo.join(".wovra")).unwrap();
    fs::write(env.repo.join(".wovra/verify.json"), r#"{"combo_test_cmd": "grep changed a.txt"}"#).unwrap();
    let main = env.git(&["rev-parse", "main"]);
    let (id, r) = run(&mut c, json!({ "target_branch": "main" }));
    assert_eq!(r["status"], "verified_candidate");
    let done = c.ok(
        "m1.graph.integrate",
        json!({ "graph_id": id, "approve_merge": true, "approval_binding": binding(&r) }),
    );
    assert_eq!((&done["status"], &done["graph_status"]), (&"hand_off_required".into(), &"handed_off".into()));
    assert_eq!(env.git(&["rev-parse", "main"]), main);
    assert_eq!(env.git(&["show", &format!("wovra/{}:a.txt", id.as_str().unwrap())]), "changed");
}

#[test]
fn identities_and_loose_types_in_requests_are_refused() {
    let env = Env::new();
    let _daemon = env.start();
    let mut c = env.connect();
    let device = c.ok("m1.overview", json!({}))["local_device_id"].clone();
    let project = json!({ "kind": "project", "project_id": "ws1" });
    let foreign = json!({ "kind": "buddy_private", "buddy_id": "buddy-lead", "device_id": "dev-other" });
    let own = json!({ "kind": "buddy_private", "buddy_id": "buddy-lead", "device_id": device });
    let cases = [
        ("m1.memory.query", json!({ "scope": foreign }), "ERR_MEMORY_UNAUTHORIZED"),
        ("m1.memory.query", json!({ "scope": project, "caller": { "is_user": true } }), "ERR_INVALID_ARGUMENT"),
        ("m1.memory.query", json!({ "scope": project, "device_id": "x" }), "ERR_INVALID_ARGUMENT"),
        ("m1.memory.query", json!({ "scope": project, "now_ms": 1 }), "ERR_INVALID_ARGUMENT"),
        ("m1.memory.query", json!({ "scope": project, "project_id": "other" }), "ERR_INVALID_ARGUMENT"),
        (
            "m1.memory.propose",
            json!({ "id": "p", "scope": project, "title": "t", "content": "c", "source": "user_direct", "proposed_by": "lead" }),
            "ERR_MEMORY_UNAUTHORIZED",
        ),
        (
            "m1.memory.propose",
            json!({ "id": "p", "scope": project, "title": "t", "content": "c", "source": "admin" }),
            "ERR_INVALID_ARGUMENT",
        ),
        ("m1.memory.approve", json!({ "proposal_id": "p" }), "ERR_INVALID_ARGUMENT"),
        ("m1.graph.integrate", json!({ "graph_id": "g", "approve_merge": "true" }), "ERR_INVALID_ARGUMENT"),
        ("m1.graph.integrate", json!({ "graph_id": "g" }), "ERR_INVALID_ARGUMENT"),
        ("m1.graph.get", json!({ "graph_id": "missing" }), "ERR_NOT_FOUND"),
        (
            "m1.graph.create",
            json!({ "title": "t", "prompt": "p", "allowed_paths": ["a"], "engine": "codex", "repo_path": "/" }),
            "ERR_INVALID_ARGUMENT",
        ),
        (
            "m1.graph.create",
            json!({ "title": "t", "prompt": "p", "allowed_paths": ["../a"], "engine": "codex" }),
            "ERR_SANDBOX_PATTERN_INVALID",
        ),
        (
            "m1.graph.create",
            json!({ "title": "t", "prompt": "p", "allowed_paths": ["a"], "engine": "shell" }),
            "ERR_INVALID_ARGUMENT",
        ),
        ("m1.graph.run_sync", json!({ "graph_id": "g" }), "ERR_INVALID_ARGUMENT"),
        ("m1.terminal.exec", json!({ "command": "cat /etc/passwd" }), "ERR_SANDBOX_PATH_DENIED"),
        ("m1.terminal.exec", json!({ "command": "cat a.txt | sh" }), "ERR_SANDBOX_SHELL_DISABLED"),
        ("m1.layout.set", json!({ "preset_id": "nope" }), "ERR_INVALID_ARGUMENT"),
    ];
    for (method, params, expected) in cases {
        assert_eq!(c.code(method, params.clone()), expected, "{method} {params}");
    }
    assert_eq!(c.ok("m1.memory.query", json!({ "scope": own, "buddy_id": "buddy-lead" }))["memories"], json!([]));
    assert_eq!(c.ok("m1.terminal.exec", json!({ "command": "cat a.txt" }))["stdout"], "a\n");
}

#[test]
fn memory_review_and_deletion_round_trip() {
    let env = Env::new();
    let _daemon = env.start();
    let mut c = env.connect();
    let scope = json!({ "kind": "project", "project_id": "ws1" });
    let p = c.ok(
        "m1.memory.propose",
        json!({ "id": "p1", "scope": scope, "title": "约定", "content": "合入前跑组合测试", "source": "user_direct",
                "proposed_by": "user", "allowed_models": ["codex"] }),
    );
    assert_eq!((p["status"].as_str(), p["version"].as_u64()), (Some("pending"), Some(1)));
    let approve = |version: u64, digest: &Value| json!({ "proposal_id": "p1", "expected_version": version, "expected_digest": digest });
    assert_eq!(c.code("m1.memory.approve", approve(2, &p["content_digest"])), "ERR_PROPOSAL_VERSION_CONFLICT");
    assert_eq!(c.code("m1.memory.approve", approve(1, &json!("x"))), "ERR_PROPOSAL_DIGEST_MISMATCH");
    let m = c.ok("m1.memory.approve", approve(1, &p["content_digest"]))["memory"].clone();
    let found = c.ok("m1.memory.query", json!({ "scope": scope, "project_id": "ws1", "keyword": "组合" }))["memories"].take();
    assert_eq!((found[0]["id"].clone(), found[0]["deleted"].clone()), (m["id"].clone(), false.into()));
    let gone = c.ok("m1.memory.delete", json!({ "memory_id": m["id"] }));
    assert_eq!((gone["logical_deleted"].clone(), gone["wal_scrubbed"].clone()), (true.into(), true.into()));
    let ov = c.ok("m1.overview", json!({}));
    assert_eq!(ov["proposals"][0]["status"], "tombstoned");
    assert_eq!(ov["memories"][0]["logical_deleted"], true);
    let ov = ov.to_string();
    assert!(!ov.contains("合入前跑组合测试\"") && ov.len() < 256 * 1024);
}

/// One client deletes a memory. The other learns it from the revision, even when the audit
/// rows it can see are long about something else.
#[test]
fn a_second_client_notices_changes_behind_any_number_of_audit_rows() {
    let env = Env::new();
    let _daemon = env.start();
    let (mut one, mut two) = (env.connect(), env.connect());
    let scope = json!({ "kind": "project", "project_id": "ws1" });
    let p = one.ok(
        "m1.memory.propose",
        json!({ "id": "p1", "scope": scope, "title": "t", "content": "c", "source": "user_direct" }),
    );
    let approve = json!({ "proposal_id": "p1", "expected_version": 1, "expected_digest": p["content_digest"] });
    let m = one.ok("m1.memory.approve", approve)["memory"]["id"].clone();
    let seen = two.ok("m1.overview", json!({}))["memory_revision"].as_u64().unwrap();
    let everywhere = |c: &mut Client| {
        let query = json!({ "scope": scope });
        [
            c.ok("m1.overview", json!({}))["memory_revision"].as_u64().unwrap(),
            c.ok("m1.memory.list", json!({}))["memory_revision"].as_u64().unwrap(),
            c.ok("m1.memory.query", query)["memory_revision"].as_u64().unwrap(),
            c.ok("m1.memory.proposal", json!({ "proposal_id": "p1" }))["memory_revision"].as_u64().unwrap(),
        ]
    };
    assert_eq!(everywhere(&mut two), [seen; 4]);

    one.ok("m1.memory.delete", json!({ "memory_id": m }));
    let deleted = everywhere(&mut one)[0];
    assert!(deleted > seen);
    for _ in 0..60 {
        one.code("m1.terminal.exec", json!({ "command": "cat /etc/passwd" }));
    }
    let ov = two.ok("m1.overview", json!({}));
    assert!(ov["audit_log"].as_array().unwrap().len() >= 10 && !ov["audit_log"].to_string().contains("memory_delete"), "pushed out of the visible part");
    assert_eq!(everywhere(&mut two), [deleted; 4], "raised by the deletion and by nothing after it");
    assert_eq!(two.ok("m1.memory.query", json!({ "scope": scope }))["memories"], json!([]));
}

#[test]
fn logs_and_diffs_are_paged_and_settings_answer_as_documented() {
    let env = Env::new();
    let _daemon = env.start();
    let mut c = env.connect();
    let id = demo(&mut c, "clean_merge");
    let log = c.ok("m1.graph.node_log", json!({ "graph_id": id, "node_id": "worker-api", "offset": 0, "limit": 10 }));
    assert_eq!((log["eof"].clone(), log["next_offset"].as_u64()), (false.into(), Some(10)));
    assert_eq!((&log["ready"], &log["attempt_status"]), (&true.into(), &"completed".into()));
    assert_eq!(c.code("m1.graph.node_log", json!({ "graph_id": id, "node_id": "nope" })), "ERR_NOT_FOUND");
    let named = json!({ "graph_id": id, "node_id": "worker-api", "attempt_id": log["attempt_id"], "limit": 10 });
    assert_eq!(c.ok("m1.graph.node_log", named), log);
    let foreign = json!({ "graph_id": id, "node_id": "worker-lib", "attempt_id": log["attempt_id"] });
    assert_eq!(c.code("m1.graph.node_log", foreign), "ERR_NOT_FOUND");
    let detail = c.ok("m1.graph.get", json!({ "graph_id": id }));
    let attempt = detail["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "worker-api").unwrap()["attempt_id"].clone();
    let diff = c.ok("m1.graph.diff", json!({ "graph_id": id, "attempt_id": attempt, "offset": 0, "limit": 65536 }));
    assert!(diff["chunk"].as_str().unwrap().contains("+def double(x):"));
    assert_eq!((&diff["attempt_id"], &diff["complete"], &diff["next_offset"]), (&attempt, &true.into(), &diff["total_bytes"]));
    let r = c.ok("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
    let diff = c.ok("m1.graph.diff", json!({ "graph_id": id, "candidate_id": r["candidate_sha"] }));
    assert_eq!((&diff["candidate_id"], &diff["truncated"]), (&r["candidate_sha"], &false.into()));
    assert!(diff["version"].is_u64());
    assert_eq!(c.code("m1.graph.diff", json!({ "graph_id": id, "candidate_id": "0".repeat(40) })), "ERR_NOT_FOUND");
    assert_eq!(c.code("m1.graph.diff", json!({ "graph_id": id, "candidate": "x" })), "ERR_INVALID_ARGUMENT");

    // Lists are paged, and what waits for a decision can be asked for on its own.
    let second = c.ok("m1.demo.setup_dual_worker", json!({ "mode": "clean_merge" }))["id"].clone();
    let page = c.ok("m1.graph.list", json!({ "limit": 1 }));
    assert_eq!((&page["graphs"][0]["id"], page["graphs"].as_array().unwrap().len()), (&second, 1));
    let page = c.ok("m1.graph.list", json!({ "limit": 1, "cursor": page["next_cursor"] }));
    assert_eq!((&page["graphs"][0]["id"], &page["next_cursor"]), (&json!(id), &Value::Null));
    let waiting = c.ok("m1.graph.list", json!({ "pending_only": true }));
    assert_eq!((waiting["graphs"].as_array().unwrap().len(), &waiting["graphs"][0]["id"]), (1, &json!(id)));
    assert_eq!(c.ok("m1.overview", json!({}))["pending_graphs"][0]["id"], json!(id));
    let list = c.ok("m1.memory.list", json!({ "limit": 5 }));
    assert_eq!((&list["memories"], &list["next_cursor"]), (&json!([]), &Value::Null));
    assert_eq!(list["memory_revision"], c.ok("m1.overview", json!({}))["memory_revision"]);
    assert_eq!(c.code("m1.memory.list", json!({ "device_id": "x" })), "ERR_INVALID_ARGUMENT");

    let bad = c.ok("m1.theme.set", json!({ "theme_json": "{\"tokens\":{\"bg_base\":\"#é\"}}" }));
    assert_eq!(bad["fell_back"], true);
    assert_eq!(c.ok("m1.layout.set", json!({ "preset_id": "code-review" }))["preset_id"], "code-review");
    let mut layout = c.ok("m1.overview", json!({}))["layout"].clone();
    assert_eq!(c.ok("m1.layout.set", layout.clone()), layout);
    layout["root"] = json!({ "type": "nonsense" });
    c.m1("m1.layout.set", layout).unwrap_err();
    let plugin = c.ok("m1.overview", json!({}))["plugins"][0].clone();
    assert_eq!(plugin["trust"], "builtin");
    let sample = c.ok("m1.diff.sample_large", json!({ "lines": 4000 }));
    assert!(sample["lines"].as_u64().unwrap() >= 4000);
}

fn save_draft(text: &str, expected_version: Option<u64>) -> Req {
    let has_text = !text.is_empty();
    let text = text.into();
    Req::SaveDraft(SaveDraftRequest { session: "main".into(), has_text, text, expected_version, supersede_command_id: None })
}

/// Both windows talk to the same daemon over connections of their own.
#[test]
fn a_draft_of_the_second_window_survives_the_first_one_sending() {
    let env = Env::new();
    let _daemon = env.start();
    let (mut one, mut two) = (env.connect(), env.connect());
    let saved = |c: &mut Client, text: &str, expected: Option<u64>| match c.request(save_draft(text, expected)) {
        Res::SaveDraft(r) => (r.applied, r.version, r.has_draft, r.current_text),
        other => panic!("{other:?}"),
    };
    let draft = |c: &mut Client| match c.request(Req::Draft(DraftRequest { session: "main".into() })) {
        Res::Draft(d) => (d.version, d.has_draft, d.text),
        other => panic!("{other:?}"),
    };
    let send = |c: &mut Client, id: &str, text: &str, version: Option<u64>| {
        let body = Req::Send(SendRequest {
            command_id: id.into(),
            session: "main".into(),
            task: id.into(),
            text: text.into(),
            budget_units: 1,
            expected_draft_version: version,
            ..Default::default()
        });
        match c.request(body) {
            Res::Bubble(b) => (b.bubble.unwrap().text, b.draft_version, b.draft_cleared),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(draft(&mut one), (0, false, String::new()));
    assert_eq!(saved(&mut one, "A", Some(0)), (true, 1, true, "A".into()));
    assert_eq!(draft(&mut two), (1, true, "A".into()));
    assert_eq!(saved(&mut two, "B", Some(1)), (true, 2, true, "B".into()));

    // Window 1 sends the text it still shows. It is queued, and B stays.
    assert_eq!(send(&mut one, "c1", "A", Some(1)), ("A".into(), 2, false));
    assert_eq!(saved(&mut one, "", Some(1)), (false, 2, true, "B".into()));
    assert_eq!(draft(&mut two), (2, true, "B".into()));

    assert_eq!(send(&mut two, "c2", "B", Some(2)), ("B".into(), 3, true));
    // The other window's late autosave cannot bring the sent text back.
    assert_eq!(saved(&mut one, "B", Some(2)), (false, 3, false, String::new()));
    // A client that knows no versions works as before.
    assert_eq!(saved(&mut one, "D", None), (true, 4, true, "D".into()));
    assert_eq!(send(&mut one, "c3", "D", None), ("D".into(), 5, true));
}

/// The exact order a review found: window 1 stores its send and stalls, window 2 opens, takes
/// the text over, changes and sends it, and only then does the request of window 1 arrive.
#[test]
fn a_send_replaced_by_the_second_window_is_refused_when_it_arrives() {
    let env = Env::new();
    let _daemon = env.start();
    let (mut one, mut two) = (env.connect(), env.connect());
    let send = |id: &str, text: &str, old: Option<&str>| SendRequest {
        command_id: id.into(),
        session: "main".into(),
        task: id.into(),
        text: text.into(),
        budget_units: 1,
        expected_draft_version: Some(0),
        supersede_command_id: old.map(Into::into),
        ..Default::default()
    };
    let save = |text: &str, version: u64, old: &str| {
        let Req::SaveDraft(r) = save_draft(text, Some(version)) else { unreachable!() };
        Req::SaveDraft(SaveDraftRequest { supersede_command_id: Some(old.into()), ..r })
    };
    one.request(save_draft("生成日报", Some(0)));
    let Res::SaveDraft(taken) = two.request(save("生成日报，只含今天", 1, "a")) else { panic!("not saved") };
    assert_eq!((taken.applied, taken.already_queued), (true, false));
    let Res::Bubble(sent) = two.request(Req::Send(send("b", "生成日报，只含今天", None))) else { panic!("not sent") };
    assert!(!sent.already_queued);
    for request in [
        Req::Send(send("a", "生成日报", None)),
        Req::FollowUp(FollowUpRequest { command_id: "a".into(), session: "main".into(), task: "b".into(), text: "x".into(), ..Default::default() }),
    ] {
        match one.request(request) {
            Res::Error(e) => assert!(e.message.starts_with("ERR_COMMAND_SUPERSEDED"), "{e:?}"),
            other => panic!("{other:?}"),
        }
    }
    let Res::Bubbles(all) = one.request(Req::Bubbles(BubblesRequest { session: "main".into() })) else { panic!("no list") };
    assert_eq!(all.bubbles.iter().map(|b| b.command_id.as_str()).collect::<Vec<_>>(), ["b"]);

    // The other way round, the reply names the one that is queued, and a takeover draft save
    // refuses to overwrite the stored draft while "b" is still active in the outbox.
    let Res::Bubble(sent) = two.request(Req::Send(send("c", "again", Some("b")))) else { panic!("no reply") };
    assert_eq!((sent.already_queued, sent.bubble.unwrap().command_id), (true, "b".into()));
    let Res::SaveDraft(refused) = two.request(save("replacement-doc", 2, "b")) else { panic!("no reply") };
    assert_eq!(
        (refused.applied, refused.already_queued, refused.has_draft, refused.version, refused.current_text.as_str()),
        (false, true, true, 2, "生成日报，只含今天")
    );
    // Once "b" is withdrawn before delivery, a takeover draft save is accepted.
    let Res::Cancel(cancelled) = two.request(Req::Cancel(CancelRequest {
        submit_command_id: "b".into(),
        cancel_command_id: "cancel-b".into(),
    })) else {
        panic!("no cancel")
    };
    assert_eq!(cancelled.outcome, CancelOutcome::Withdrawn as i32);
    let Res::SaveDraft(accepted) = two.request(save("撤回后重发", 2, "b")) else { panic!("not saved") };
    assert_eq!(
        (accepted.applied, accepted.already_queued, accepted.has_draft, accepted.version, accepted.current_text.as_str()),
        (true, false, true, 3, "撤回后重发")
    );
    // An independent message of the other window is no replacement and goes out as always.
    let Res::Bubble(sent) = one.request(Req::Send(send("d", "other", None))) else { panic!("not sent") };
    assert_eq!((sent.already_queued, sent.bubble.unwrap().command_id), (false, "d".into()));
}
