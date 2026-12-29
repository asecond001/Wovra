use crate::support::*;
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Barrier, time::Instant};
use wovrad::local_v1::{
    BubblesRequest, CancelOutcome, CancelRequest, DraftRequest, FollowUpRequest, SaveDraftRequest,
    SendRequest, local_request::Body as Req, local_response::Body as Res,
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
    assert_eq!(
        (r["status"].as_str(), r["graph_status"].as_str()),
        (Some("semantic_conflict"), Some("conflict"))
    );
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
    assert_eq!(
        (merged["status"].as_str(), merged["graph_status"].as_str()),
        (Some("merged"), Some("merged"))
    );
    let repo = demo_repo(&env);
    assert_eq!(git(&repo, &["rev-parse", &format!("wovra/{id}")]), r["candidate_sha"].as_str().unwrap());
    assert_ne!(git(&repo, &["rev-parse", "main"]), r["candidate_sha"].as_str().unwrap());
    assert_eq!(c.code("m1.graph.integrate", approve(binding(&r))), "ERR_GRAPH_MERGED");
}

#[test]
fn two_clients_starting_together_share_one_run() {
    let env = Env::new();
    let _daemon = env.start();
    let id = env.connect().ok("m1.demo.setup_dual_worker", json!({ "mode": "clean_merge", "delay_ms": 300 }))
        ["id"]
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
        (
            "m1.memory.query",
            json!({ "scope": project, "caller": { "is_user": true } }),
            "ERR_INVALID_ARGUMENT",
        ),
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
    assert_eq!(
        c.ok("m1.memory.query", json!({ "scope": own, "buddy_id": "buddy-lead" }))["memories"],
        json!([])
    );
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
    assert_eq!(
        c.code("m1.memory.approve", approve(2, &p["content_digest"])),
        "ERR_PROPOSAL_VERSION_CONFLICT"
    );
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
    let approve =
        json!({ "proposal_id": "p1", "expected_version": 1, "expected_digest": p["content_digest"] });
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
    assert!(
        ov["audit_log"].as_array().unwrap().len() >= 10
            && !ov["audit_log"].to_string().contains("memory_delete"),
        "pushed out of the visible part"
    );
    assert_eq!(everywhere(&mut two), [deleted; 4], "raised by the deletion and by nothing after it");
    assert_eq!(two.ok("m1.memory.query", json!({ "scope": scope }))["memories"], json!([]));
}

#[test]
fn logs_and_diffs_are_paged_and_settings_answer_as_documented() {
    let env = Env::new();
    let _daemon = env.start();
    let mut c = env.connect();
    let id = demo(&mut c, "clean_merge");
    let log = c.ok(
        "m1.graph.node_log",
        json!({ "graph_id": id, "node_id": "worker-api", "offset": 0, "limit": 10 }),
    );
    assert_eq!((log["eof"].clone(), log["next_offset"].as_u64()), (false.into(), Some(10)));
    assert_eq!((&log["ready"], &log["attempt_status"]), (&true.into(), &"completed".into()));
    assert_eq!(c.code("m1.graph.node_log", json!({ "graph_id": id, "node_id": "nope" })), "ERR_NOT_FOUND");
    let named =
        json!({ "graph_id": id, "node_id": "worker-api", "attempt_id": log["attempt_id"], "limit": 10 });
    assert_eq!(c.ok("m1.graph.node_log", named), log);
    let foreign = json!({ "graph_id": id, "node_id": "worker-lib", "attempt_id": log["attempt_id"] });
    assert_eq!(c.code("m1.graph.node_log", foreign), "ERR_NOT_FOUND");
    let detail = c.ok("m1.graph.get", json!({ "graph_id": id }));
    let attempt =
        detail["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "worker-api").unwrap()["attempt_id"]
            .clone();
    let diff =
        c.ok("m1.graph.diff", json!({ "graph_id": id, "attempt_id": attempt, "offset": 0, "limit": 65536 }));
    assert!(diff["chunk"].as_str().unwrap().contains("+def double(x):"));
    assert_eq!(
        (&diff["attempt_id"], &diff["complete"], &diff["next_offset"]),
        (&attempt, &true.into(), &diff["total_bytes"])
    );
    let r = c.ok("m1.graph.integrate", json!({ "graph_id": id, "approve_merge": false }));
    let diff = c.ok("m1.graph.diff", json!({ "graph_id": id, "candidate_id": r["candidate_sha"] }));
    assert_eq!((&diff["candidate_id"], &diff["truncated"]), (&r["candidate_sha"], &false.into()));
    assert!(diff["version"].is_u64());
    assert_eq!(
        c.code("m1.graph.diff", json!({ "graph_id": id, "candidate_id": "0".repeat(40) })),
        "ERR_NOT_FOUND"
    );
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
    Req::SaveDraft(SaveDraftRequest {
        session: "main".into(),
        has_text,
        text,
        expected_version,
        supersede_command_id: None,
    })
}

/// Both windows talk to the same daemon over connections of their own.
#[test]
fn a_draft_of_the_second_window_survives_the_first_one_sending() {
    let env = Env::new();
    let _daemon = env.start();
    let (mut one, mut two) = (env.connect(), env.connect());
    let saved =
        |c: &mut Client, text: &str, expected: Option<u64>| match c.request(save_draft(text, expected)) {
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
    let Res::SaveDraft(taken) = two.request(save("生成日报，只含今天", 1, "a")) else {
        panic!("not saved")
    };
    assert_eq!((taken.applied, taken.already_queued), (true, false));
    let Res::Bubble(sent) = two.request(Req::Send(send("b", "生成日报，只含今天", None))) else {
        panic!("not sent")
    };
    assert!(!sent.already_queued);
    for request in [
        Req::Send(send("a", "生成日报", None)),
        Req::FollowUp(FollowUpRequest {
            command_id: "a".into(),
            session: "main".into(),
            task: "b".into(),
            text: "x".into(),
            ..Default::default()
        }),
    ] {
        match one.request(request) {
            Res::Error(e) => assert!(e.message.starts_with("ERR_COMMAND_SUPERSEDED"), "{e:?}"),
            other => panic!("{other:?}"),
        }
    }
    let Res::Bubbles(all) = one.request(Req::Bubbles(BubblesRequest { session: "main".into() })) else {
        panic!("no list")
    };
    assert_eq!(all.bubbles.iter().map(|b| b.command_id.as_str()).collect::<Vec<_>>(), ["b"]);

    // The other way round, the reply names the one that is queued, and a takeover draft save
    // refuses to overwrite the stored draft while "b" is still active in the outbox.
    let Res::Bubble(sent) = two.request(Req::Send(send("c", "again", Some("b")))) else { panic!("no reply") };
    assert_eq!((sent.already_queued, sent.bubble.unwrap().command_id), (true, "b".into()));
    let Res::SaveDraft(refused) = two.request(save("replacement-doc", 2, "b")) else { panic!("no reply") };
    assert_eq!(
        (
            refused.applied,
            refused.already_queued,
            refused.has_draft,
            refused.version,
            refused.current_text.as_str()
        ),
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
        (
            accepted.applied,
            accepted.already_queued,
            accepted.has_draft,
            accepted.version,
            accepted.current_text.as_str()
        ),
        (true, false, true, 3, "撤回后重发")
    );
    // An independent message of the other window is no replacement and goes out as always.
    let Res::Bubble(sent) = one.request(Req::Send(send("d", "other", None))) else { panic!("not sent") };
    assert_eq!((sent.already_queued, sent.bubble.unwrap().command_id), (false, "d".into()));
}

#[test]
fn m2_home_rpc_pairing_concurrent_approval_and_revocation() {
    let env = Env::new();
    fs::create_dir_all(env.repo.join(".wovra")).unwrap();
    fs::write(env.repo.join(".wovra/m3-policy.json"), r#"{"allowed_paths":["a.txt"]}"#).unwrap();
    let _daemon = env.start();
    let mut desk = env.connect();

    // 1. Stopped status before start.
    let st0 = desk.ok("m2.home.status", json!({}));
    assert_eq!(st0["running"], false);

    // 2. Start Home mTLS + pairing server on ephemeral localhost ports.
    let st1 =
        desk.ok("m2.home.start", json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }));
    assert_eq!(st1["running"], true);
    assert!(st1["pairing_addr"].as_str().unwrap().starts_with("127.0.0.1:"));
    assert!(st1["sync_addr"].as_str().unwrap().starts_with("127.0.0.1:"));
    assert_eq!(st1["home_cert_fp"].as_str().unwrap().len(), 64);

    // 3. Create QR invite and run real TLS 1.3 pair_begin -> desktop m2.pairing.approve -> pair_finish.
    // First verify ttl_secs > 120 is refused and home-local cannot be revoked.
    assert!(desk.m1("m2.pairing.create_invite", json!({ "ttl_secs": 121 })).is_err());
    assert!(desk.m1("m2.device.revoke", json!({ "device_id": "home-local" })).is_err());

    let inv = desk.ok("m2.pairing.create_invite", json!({ "ttl_secs": 120 }));
    let qr_payload = inv["qr_payload"].as_str().unwrap().to_owned();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let pair_sess = rt.block_on(wovra_net::pair_begin(&qr_payload, "iPhone 18 Pro Max")).unwrap();

    let approved = desk.ok(
        "m2.pairing.approve",
        json!({
            "pairing_id": pair_sess.pairing_id,
            "short_code": pair_sess.short_code,
            "device_id": "iphone-m2",
            "roles": ["read", "submit", "approve"],
            "session_access": { "mode": "all" }
        }),
    );
    assert_eq!(approved["device_id"], "iphone-m2");
    assert_eq!(approved["session_access"]["mode"], "all");
    let identity = rt.block_on(wovra_net::pair_finish(&pair_sess)).unwrap();
    assert_eq!(identity.device_id, "iphone-m2");

    // Verify empty legacy allowed_sessions: [] NEVER escalates to "all" (P0-2).
    let inv_empty = desk.ok("m2.pairing.create_invite", json!({ "ttl_secs": 120 }));
    let sess_empty =
        rt.block_on(wovra_net::pair_begin(inv_empty["qr_payload"].as_str().unwrap(), "Empty Scope")).unwrap();
    let approved_empty = desk.ok(
        "m2.pairing.approve",
        json!({
            "pairing_id": sess_empty.pairing_id,
            "short_code": sess_empty.short_code,
            "device_id": "iphone-empty",
            "roles": ["read"],
            "allowed_sessions": []
        }),
    );
    assert_eq!(approved_empty["session_access"]["mode"], "only");
    assert_eq!(approved_empty["session_access"]["sessions"], json!([]));

    // 4. Connect mobile SyncClient via mTLS 1.3 and verify production desktop <-> mobile timeline sync (P1-2)!
    let phone_dir = tempfile::tempdir().unwrap();
    let phone_client = std::sync::Arc::new(
        wovra_client::WovraClient::open_with(
            phone_dir.path().join("phone.db"),
            wovra_client::OpenConfig {
                workspace: identity.workspace.clone(),
                ..wovra_client::OpenConfig::default()
            },
        )
        .unwrap(),
    );
    let sync = rt
        .block_on(wovra_net::SyncClient::connect(
            std::sync::Arc::clone(&phone_client),
            identity.clone(),
            "main".into(),
        ))
        .unwrap();

    // Ordinary desktop IPC Send (NOT submit_as_operator!) must reach Home & be visible on mobile!
    let send_res = desk.request(Req::Send(SendRequest {
        command_id: "desk-live-cmd-1".into(),
        session: "main".into(),
        task: "desk-live-task-1".into(),
        text: "Hello from real desktop timeline".into(),
        budget_units: 1,
        pinned_runner: String::new(),
        retry_safe: true,
        expected_draft_version: None,
        supersede_command_id: None,
    }));
    assert!(matches!(send_res, Res::Bubble(_)));
    rt.block_on(sync.sync_once()).unwrap();
    let phone_blocks = phone_client.page("main", None, 20).unwrap().blocks;
    assert!(
        phone_blocks.iter().any(|b| b.text == "Hello from real desktop timeline"),
        "desktop IPC send must reach mobile mTLS client, got: {phone_blocks:?}"
    );
    // The desktop itself is told which of its commands a confirmed message came from.
    let until = Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let page = desk.request(Req::Page(wovrad::local_v1::PageRequest {
            session: "main".into(),
            has_before: false,
            before_ord: 0,
            limit: 20,
        }));
        let Res::Page(page) = page else { panic!("{page:?}") };
        if let Some(b) = page.blocks.iter().find(|b| b.text == "Hello from real desktop timeline") {
            assert_eq!(b.submit_command_id, "desk-live-cmd-1");
            break;
        }
        assert!(Instant::now() < until, "the desktop never sees its own message confirmed");
        std::thread::sleep(std::time::Duration::from_millis(30));
    }

    // Mobile follow_up must sync back into Home and appear in desktop's replica Page!
    phone_client
        .follow_up(wovra_client::FollowUpRequest {
            command_id: "mob-live-fu-1".into(),
            session: "main".into(),
            task: "desk-live-task-1".into(),
            expected_rev: Some(1),
            text: "Follow-up from iPhone".into(),
            expected_draft_version: None,
            supersede_command_id: None,
        })
        .unwrap();
    rt.block_on(sync.sync_once()).unwrap();

    let deadline_sync = Instant::now() + std::time::Duration::from_secs(5);
    let mut desktop_saw_mobile = false;
    while Instant::now() < deadline_sync {
        if let Res::Page(p) = desk.request(Req::Page(wovrad::local_v1::PageRequest {
            session: "main".into(),
            has_before: false,
            before_ord: 0,
            limit: 20,
        })) && p.blocks.iter().any(|b| b.text == "Follow-up from iPhone")
        {
            desktop_saw_mobile = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    assert!(desktop_saw_mobile, "mobile follow-up must project back into desktop replica");

    // Check real `connected` status, `is_local_operator`, and `desktop_sync_connected` (P1-5 & P2-1).
    let st_live = desk.ok("m2.home.status", json!({}));
    assert_eq!(st_live["desktop_sync_connected"], true);
    assert!(st_live["desktop_sync_error"].is_null());
    let devs = st_live["devices"].as_array().unwrap();
    let mob_dev = devs.iter().find(|d| d["device_id"] == "iphone-m2").unwrap();
    assert_eq!(mob_dev["connected"], true);
    let local_dev = devs.iter().find(|d| d["device_id"] == "home-local").unwrap();
    assert_eq!(local_dev["is_local_operator"], true);

    let ap = desk.ok(
        "m2.approval.create_test",
        json!({
            "task_id": "task-m2-1",
            "action_id": "act-m2-1",
            "title": "Merge release branch",
            "summary": "Apply verified candidate",
            "diff_preview": "--- a/x\n+++ b/x\n",
            "ttl_secs": 120
        }),
    );
    let ap_id = ap["approval_id"].as_str().unwrap().to_owned();
    let digest = ap["params_digest_hex"].as_str().unwrap().to_owned();
    let pg = ap["policy_generation"].as_u64().unwrap();

    // 5. Desktop approves via m2.approval.decide; mobile's subsequent Decide must get VersionConflict!
    let d_res = desk.ok(
        "m2.approval.decide",
        json!({
            "approval_id": ap_id,
            "action_id": "act-m2-1",
            "params_digest_hex": digest,
            "policy_generation": pg,
            "verdict": "approve"
        }),
    );
    assert_eq!(d_res["status"], "approved");
    let st_after_decide = desk.ok("m2.home.status", json!({}));
    assert!(st_after_decide["pending_approvals"].as_array().unwrap().is_empty());
    assert_eq!(st_after_decide["decided_approvals"].as_array().unwrap().len(), 1);
    let mob_err = rt.block_on(sync.decide_approval(&ap_id, "act-m2-1", &digest, pg, false)).unwrap_err();
    assert!(matches!(mob_err, wovra_net::NetError::VersionConflict { .. }));

    // 6. Session scope tightening & live revocation via desktop RPCs.
    let sess_res = desk.ok(
        "m2.device.set_sessions",
        json!({ "device_id": "iphone-m2", "session_access": { "mode": "only", "sessions": ["main"] } }),
    );
    assert_eq!(sess_res["session_access"]["mode"], "only");
    assert_eq!(sess_res["session_access"]["sessions"], json!(["main"]));
    let rev_res = desk.ok("m2.device.revoke", json!({ "device_id": "iphone-m2" }));
    assert_eq!(rev_res["revoked"], true);

    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while !sync.status().revoked && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(sync.status().revoked, "desktop m2.device.revoke must disconnect active mobile WSS");

    // 7. Stop Home cleanly.
    let stopped = desk.ok("m2.home.stop", json!({}));
    assert_eq!(stopped["running"], false);
}

#[test]
fn m3_all_nine_rpcs_fleet_backup_drills_and_adapters_contract() {
    let env = Env::new();
    env.fake_codex("");
    let _daemon = env.start();
    let mut c = env.connect();

    // Start M2/M3 Home.
    let started = c.ok("m2.home.start", json!({}));
    assert_eq!(started["running"], true);

    // 1. m3.fleet.status & m3.runner.list
    let fleet = c.ok("m3.fleet.status", json!({}));
    assert_eq!(fleet["home_mode"], "active");
    assert_eq!(fleet["execute_enabled"], true);
    assert!(fleet["runners"].is_array());
    assert!(fleet["tasks"].is_array());
    assert!(fleet["backups"].is_array());
    let runners = c.ok("m3.runner.list", json!({}));
    assert!(runners["runners"].is_array());

    // 2. m3.adapters.list — wired directly to wovra_m1::discover_all_adapters()
    let expected_adapters = wovra_m1::discover_all_adapters();
    let adapters = c.ok("m3.adapters.list", json!({}));
    let list = adapters["adapters"].as_array().unwrap();
    let ids: Vec<&str> = list.iter().filter_map(|a| a["id"].as_str()).collect();
    assert_eq!(ids, vec!["codex", "claude", "antigravity", "acp"]);
    // In Env's isolated environment with fake_codex installed, codex is available while claude/acp are not.
    assert_eq!(list[0]["available"], true);
    assert_eq!(list[1]["available"], false);
    assert_eq!(list[3]["available"], false);
    assert!(list[1]["error_code"].as_str().is_some());
    assert!(list[3]["error_code"].as_str().is_some());
    for (got, exp) in list.iter().zip(expected_adapters.iter()) {
        assert_eq!(got["id"].as_str(), Some(exp.engine.as_str()));
        assert_eq!(got["capabilities"]["resume"].as_bool(), Some(exp.capabilities.resume));
        assert_eq!(got["capabilities"]["cancel"].as_bool(), Some(exp.capabilities.cancel));
        assert_eq!(got["capabilities"]["steer"].as_bool(), Some(exp.capabilities.steer));
        assert_eq!(got["capabilities"]["streaming"].as_bool(), Some(exp.capabilities.streaming));
    }

    // 3. m3.task.submit & m3.task.list
    // P0-1: Without `.wovra/verify.json` or explicit `verify_cmd`, production local Home MUST refuse!
    let missing_v_err = c
        .m1(
            "m3.task.submit",
            json!({
                "session": "main",
                "prompt": "verify m3 routing contract",
                "needs": ["linux-isolated"],
                "allowed_paths": ["a.txt"],
                "engine": "codex",
                "budget_units": 1,
                "retry_safe": false
            }),
        )
        .unwrap_err();
    assert!(
        missing_v_err.contains("ERR_MISSING_VERIFY_CMD"),
        "production local Home must reject submit without frozen verify_cmd, got: {missing_v_err}"
    );

    // With explicit `verify_cmd`, `m3.task.submit` freezes workspace baseline & queues cleanly.
    let sub = c.ok(
        "m3.task.submit",
        json!({
            "session": "main",
            "prompt": "verify m3 routing contract",
            "needs": ["linux-isolated"],
            "allowed_paths": ["a.txt"],
            "engine": "codex",
            "verify_cmd": "true",
            "budget_units": 1,
            "retry_safe": false
        }),
    );
    let task_id = sub["task_id"].as_str().unwrap().to_owned();
    assert!(!task_id.is_empty());
    assert!(!sub["command_id"].as_str().unwrap().is_empty());
    assert!(sub["routing_reason"].as_str().unwrap().contains("waiting"));
    let tasks = c.ok("m3.task.list", json!({ "session": "main" }));
    assert!(
        tasks["tasks"].as_array().unwrap().iter().any(|t| t["task_id"] == task_id && t["engine"] == "codex")
    );

    // 3b. m3.task.merge MUST refuse merging an unverified task!
    let merge_err = c
        .m1(
            "m3.task.merge",
            json!({
                "task_id": task_id,
                "candidate_sha": "0".repeat(40),
                "expected_target_sha": "0".repeat(40),
                "bundle_sha256": "0".repeat(64)
            }),
        )
        .unwrap_err();
    assert!(
        merge_err.contains("ERR_APPROVAL_BINDING_MISMATCH"),
        "expected unverified merge rejection, got: {merge_err}"
    );

    // 4. m3.backup.create & m3.backup.verify_restore (passphrase MUST NEVER leak in JSON!)
    let passphrase = "M3-Secret-Passphrase-Never-Echo!";
    let bk = c.ok("m3.backup.create", json!({ "passphrase": passphrase }));
    let bk_str = bk.to_string();
    assert!(!bk_str.contains(passphrase), "passphrase leaked in m3.backup.create");
    let bk_path = bk["path"].as_str().unwrap().to_owned();
    assert!(!bk["backup_id"].as_str().unwrap().is_empty());
    assert_eq!(bk["sha256"].as_str().unwrap().len(), 64);

    let verified =
        c.ok("m3.backup.verify_restore", json!({ "backup_path": bk_path, "passphrase": passphrase }));
    assert!(!verified.to_string().contains(passphrase), "passphrase leaked in verify_restore");
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["home_mode"], "restored_read_only");
    assert_eq!(verified["can_confirm_isolation"], true);
    assert_eq!(verified["missing_objects"], 0);
    assert_eq!(verified["tampered_objects"], 0);

    // Wrong passphrase must be rejected.
    let bad = c
        .m1(
            "m3.backup.verify_restore",
            json!({ "backup_path": bk_path, "passphrase": "wrong-passphrase-123" }),
        )
        .unwrap_err();
    assert!(!bad.contains(passphrase));

    // 5. m3.home.confirm_isolation on an already-Active Home fails cleanly or returns Active
    let iso_reply =
        c.m1("m3.home.confirm_isolation", json!({ "old_home_id": "old-home-0", "old_home_epoch": 1 }));
    // Home is already Active so either Accepted(active) or clean error (never crashes).
    let _ = iso_reply;

    // 6. m3.drills.run (smoke 5 iterations in contract test; full 6x100 is verified in wovra-sim & CLI)
    let drills = c.ok("m3.drills.run", json!({ "iterations_per_drill": 5 }));
    assert_eq!(drills["ok"], true);
    assert_eq!(drills["total_iterations"], 30);
    assert_eq!(drills["drills"].as_array().unwrap().len(), 6);

    // Fleet status now surfaces both backups and drills_summary!
    let fleet2 = c.ok("m3.fleet.status", json!({}));
    assert!(!fleet2["backups"].as_array().unwrap().is_empty());
    assert_eq!(fleet2["drills_summary"]["ok"], true);

    let stopped = c.ok("m2.home.stop", json!({}));
    assert_eq!(stopped["running"], false);
}

#[test]
fn m3_remote_home_mode_refuses_local_backup_without_creating_home_db() {
    // P1-8: When `wovrad` connects to a remote Home (`WOVRA_REMOTE_HOME_IDENTITY`) and no local
    // Home is running, `m3.fleet.status` reports `home_scope: "remote"` + `backup_supported: false`,
    // and `m3.backup.create` / `m3.backup.verify_restore` return `ERR_ROLE_MODE_FORBIDDEN`
    // WITHOUT creating or touching any local `home.db`!
    let remote_dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (srv, remote_id_path) = rt.block_on(async {
        let cfg = wovra_net::HomeServerConfig::vps_home(
            remote_dir.path().join("remote-home"),
            "ws1",
            "127.0.0.1",
            "127.0.0.1",
        );
        let srv = wovra_net::HomeServer::start(cfg).await.unwrap();
        let id = srv.runtime().issue_local_operator_identity().unwrap();
        let id_path = remote_dir.path().join("remote-admin.json");
        std::fs::write(&id_path, serde_json::to_string_pretty(&id).unwrap()).unwrap();
        (srv, id_path)
    });

    let env = Env::new();
    let mut cmd = env.command();
    cmd.env("WOVRA_REMOTE_HOME_IDENTITY", &remote_id_path);
    cmd.args(["--mode", "paired-remote"]);
    let _daemon = Daemon::spawn(cmd);
    let mut c = env.connect();

    let fleet = c.ok("m3.fleet.status", json!({}));
    assert_eq!(fleet["home_scope"], "remote");
    assert_eq!(fleet["backup_supported"], false);
    assert_eq!(fleet["execute_enabled"], false);
    assert_eq!(fleet["home_mode"], "active");

    let create_err =
        c.m1("m3.backup.create", json!({ "passphrase": "Valid-Passphrase-12345!" })).unwrap_err();
    assert!(
        create_err.contains("ERR_ROLE_MODE_FORBIDDEN"),
        "expected ERR_ROLE_MODE_FORBIDDEN, got: {create_err}"
    );
    let verify_err = c
        .m1(
            "m3.backup.verify_restore",
            json!({
                "backup_path": "/nonexistent.wovrabk",
                "passphrase": "Valid-Passphrase-12345!"
            }),
        )
        .unwrap_err();
    assert!(
        verify_err.contains("ERR_ROLE_MODE_FORBIDDEN"),
        "expected ERR_ROLE_MODE_FORBIDDEN on verify_restore, got: {verify_err}"
    );

    // Crucial: local `data/m2-home/home.db` MUST NOT have been created!
    let local_home_db = env.dir.join("data").join("m2-home").join("home.db");
    assert!(
        !local_home_db.exists(),
        "remote Home backup refusal must NEVER create an empty local home.db at {}",
        local_home_db.display()
    );

    drop(c);
    drop(_daemon);
    rt.block_on(srv.stop());
}

#[test]
fn m3_restricted_snapshot_desktop_task_merge_publishes_atomically() {
    // P1-9: Full E2E `history_access: false` (RestrictedSnapshot) task executed by Runner #1,
    // independently verified by Runner #2, and merged by desktop daemon `wovrad` via
    // `m3.task.merge` using atomic `safe_cas_publish_restricted_snapshot` without disturbing
    // uncommitted edits on checked-out `main`!
    use std::{sync::Arc, time::Duration};
    use wovra_core::home::Role;
    use wovra_net::{
        HomeServer, HomeServerConfig, IsolationLevel, M3TaskSubmitSpec, RunnerCapabilities,
        SessionAccessSpec, pair_begin, pair_finish,
    };
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, Result as RunnerResult, RunnerAgent, RunnerConfig,
        TaskExecutionContext, TaskExecutionOutput, TaskExecutor, TaskVerificationContext,
        TaskVerificationOutput, TaskVerifier, create_restricted_snapshot, probe_platform_isolation,
        upload_artifact_bytes, verify_restricted_snapshot_in_workdir_async,
    };

    let env = Env::new();
    let baseline = env.git(&["rev-parse", "HEAD"]);
    let remote_dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();

    struct SnapExec;
    impl TaskExecutor for SnapExec {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<RunnerResult<TaskExecutionOutput>> {
            Box::pin(async move {
                let stage = ctx.work_dir.join("snap-exec");
                fs::create_dir_all(&stage)?;
                fs::write(stage.join("a.txt"), "a\nrestricted-snapshot-desktop-merge-ok\n")?;
                let snap = create_restricted_snapshot(&stage, &["a.txt".into()])?;
                let snap_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &snap.bytes).await?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"snap-ok\n").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: ctx.payload.and_then(|p| p.baseline_commit).unwrap_or_default(),
                        result_commit_or_patch: snap.sha256,
                        toolchain: "restricted-snapshot".into(),
                        test_cmd: "grep -q restricted-snapshot-desktop-merge-ok a.txt".into(),
                        test_exit_code: 0,
                        log_object: log_sha,
                        bundle_or_patch_object: snap_sha,
                        omitted_items: snap.omitted_items,
                        handoff_kind: HandoffKind::RestrictedSnapshot,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    struct SnapVer;
    impl TaskVerifier for SnapVer {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<RunnerResult<TaskVerificationOutput>> {
            Box::pin(async move {
                assert!(ctx.uses_job_objects);
                let bytes = wovra_net::fetch_verification_job_object(
                    &ctx.identity,
                    &ctx.assignment_id,
                    &ctx.manifest.bundle_or_patch_object,
                )
                .await?;
                let (_deadline, stop) = tokio::sync::watch::channel(None);
                let res = verify_restricted_snapshot_in_workdir_async(
                    &bytes,
                    &ctx.manifest.test_cmd,
                    &ctx.expected_allowed_paths,
                    &ctx.work_dir,
                    &ctx.isolation,
                    ctx.cancel_rx,
                    stop,
                )
                .await?;
                let log_sha =
                    wovra_net::upload_verification_job_log(&ctx.identity, &ctx.assignment_id, &res.log_bytes)
                        .await?;
                Ok(TaskVerificationOutput {
                    passed: res.passed,
                    exit_code: res.exit_code,
                    log_object: Some(log_sha),
                    result_commit_or_patch: res.result_commit,
                    summary: "restricted snapshot independently verified".into(),
                })
            })
        }
    }

    let (srv, r_exec, r_ver, remote_id_path, task_id, candidate_sha, bundle_sha) = rt.block_on(async {
        let cfg = HomeServerConfig::vps_home(remote_dir.path().join("home"), "ws1", "127.0.0.1", "127.0.0.1");
        let srv = HomeServer::start(cfg).await.unwrap();
        let admin = srv.runtime().issue_local_operator_identity().unwrap();
        let id_path = remote_dir.path().join("admin.json");
        fs::write(&id_path, serde_json::to_string_pretty(&admin).unwrap()).unwrap();

        let pair = |dev: &str| {
            let rt_srv = srv.runtime();
            let dev_s = dev.to_owned();
            async move {
                let inv = rt_srv.create_invite(Some(120)).unwrap();
                let sess = pair_begin(&inv.qr_payload, &dev_s).await.unwrap();
                rt_srv
                    .approve_pairing(
                        &sess.pairing_id,
                        &sess.short_code,
                        Some(&dev_s),
                        vec![Role::Read, Role::Execute],
                        SessionAccessSpec::All,
                    )
                    .unwrap();
                pair_finish(&sess).await.unwrap()
            }
        };
        let exec_id = pair("r-p19-exec").await;
        let ver_id = pair("r-p19-ver").await;
        let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

        let bind = |device: &str| {
            srv.runtime()
                .bind_runner_host(
                    device,
                    &wovra_store::host_fingerprint("ws1", "home-1", &iso.os, device),
                    &wovra_store::HostChoice::New {
                        label: format!("fixture {device}"),
                        os_family: iso.os.clone(),
                    },
                )
                .unwrap()
        };
        let exec_host = bind("r-p19-exec");
        let ver_host = bind("r-p19-ver");
        let r_exec = RunnerAgent::start(
            RunnerConfig::new(
                "r-p19-exec",
                exec_id,
                remote_dir.path().join("re.db"),
                remote_dir.path().join("re-w"),
                RunnerCapabilities {
                    os: iso.os.clone(),
                    arch: iso.arch.clone(),
                    toolchains: vec!["git".into()],
                    isolation_level: iso.isolation_level,
                    free_slots: 1,
                    on_ac_power: true,
                    verified_platform: iso.verified_platform,
                    arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
                    healthy: true,
                    can_execute: true,
                    can_verify: false,
                    supported_engines: vec!["codex".into()],
                    ..Default::default()
                },
                iso.clone(),
                Arc::new(SnapExec),
                Arc::new(wovra_runner::agent::DisabledVerifier),
            )
            .with_host_binding(exec_host.host_id, exec_host.binding_gen),
        )
        .await
        .unwrap();
        let r_ver = RunnerAgent::start(
            RunnerConfig::new(
                "r-p19-ver",
                ver_id,
                remote_dir.path().join("rv.db"),
                remote_dir.path().join("rv-w"),
                RunnerCapabilities {
                    os: iso.os.clone(),
                    arch: iso.arch.clone(),
                    toolchains: vec!["git".into()],
                    isolation_level: iso.isolation_level,
                    free_slots: 0,
                    on_ac_power: true,
                    verified_platform: iso.verified_platform,
                    arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
                    healthy: true,
                    can_execute: false,
                    can_verify: true,
                    supported_engines: vec![],
                    ..Default::default()
                },
                iso,
                Arc::new(SnapExec),
                Arc::new(SnapVer),
            )
            .with_host_binding(ver_host.host_id, ver_host.binding_gen),
        )
        .await
        .unwrap();

        for _ in 0..30 {
            if srv.runtime().list_runners().unwrap().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        let sub = srv
            .runtime()
            .submit_m3_task(M3TaskSubmitSpec {
                task_id: None,
                session: "main".into(),
                prompt: "p19 restricted snapshot desktop merge".into(),
                needs: vec![],
                pinned_runner: None,
                verifier_runner: Some("r-p19-ver".into()),
                engine: "codex".into(),
                required_model: None,
                residency: None,
                min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
                repo_baseline: Some(baseline.clone()),
                allowed_paths: vec!["a.txt".into()],
                verify_cmd: Some("grep -q restricted-snapshot-desktop-merge-ok a.txt".into()),
                budget_units: 1,
                retry_safe: false,
                history_access: false,
            })
            .unwrap();

        let mut verified = None;
        for _ in 0..80 {
            let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
            if let Some(t) = tasks.into_iter().find(|x| x.task_id == sub.task_id)
                && t.state == "succeeded"
                && t.verification_status == "verified"
            {
                verified = Some(t);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let view = verified.expect("restricted snapshot task must be independently verified");
        let manifest = view.artifact_manifest.unwrap();
        assert_eq!(manifest["handoff_kind"], "restricted_snapshot");
        let cand = manifest["result_commit_or_patch"].as_str().unwrap().to_owned();
        let bsha = manifest["bundle_or_patch_object"].as_str().unwrap().to_owned();
        (srv, r_exec, r_ver, id_path, sub.task_id, cand, bsha)
    });

    // Leave uncommitted user work on checked-out `main` in `env.repo`!
    fs::write(env.repo.join("wip.txt"), "do-not-clobber\n").unwrap();

    let mut cmd = env.command();
    cmd.env("WOVRA_REMOTE_HOME_IDENTITY", &remote_id_path);
    cmd.args(["--mode", "paired-remote"]);
    let _daemon = Daemon::spawn(cmd);
    let mut c = env.connect();

    let merged = c.ok(
        "m3.task.merge",
        json!({
            "task_id": task_id,
            "candidate_sha": candidate_sha,
            "expected_target_sha": baseline,
            "bundle_sha256": bundle_sha,
            "target_branch": "main"
        }),
    );
    assert_eq!(merged["merged"], true);
    let publish_ref = merged["publish_ref"].as_str().unwrap();
    assert_eq!(
        fs::read_to_string(env.repo.join("wip.txt")).unwrap(),
        "do-not-clobber\n",
        "m3.task.merge must NEVER disturb uncommitted edits on checked-out main"
    );
    let published_text = env.git(&["show", &format!("{publish_ref}:a.txt")]);
    assert!(
        published_text.contains("restricted-snapshot-desktop-merge-ok"),
        "published RestrictedSnapshot review branch must contain exact verified edit; got: {published_text:?}"
    );

    drop(c);
    drop(_daemon);
    rt.block_on(async {
        r_exec.stop().await;
        r_ver.stop().await;
        srv.stop().await;
    });
}

#[test]
fn m3_wovrad_local_home_freezes_workspace_baseline_and_verify_cmd_for_mobile_and_desktop() {
    // P0-1: Real `wovrad` starts its local production Home bound to `env.repo` + trusted
    // `<workspace>/.wovra/verify.json`. BOTH:
    //   1. Plain mobile WSS `Submit` (empty `input`, empty `base`, empty `needs`); AND
    //   2. Desktop `m3.task.submit` (omitting `repo_baseline` and `verify_cmd`)
    // automatically freeze the workspace's exact Git HEAD `baseline_commit` and trusted
    // `verify_cmd`, execute on Runner #1, and pass independent verification on Runner #2!
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };
    use wovra_client::{OpenConfig, SendRequest, WovraClient};
    use wovra_net::{IsolationLevel, RunnerCapabilities, SyncClient, pair_begin, pair_finish};
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, Result as RunnerResult, RunnerAgent, RunnerConfig,
        TaskExecutionContext, TaskExecutionOutput, TaskExecutor, TaskVerificationContext,
        TaskVerificationOutput, TaskVerifier, create_git_bundle_from_worktree_scoped,
        probe_platform_isolation, upload_artifact_bytes, verify_git_bundle_in_workdir_async,
    };

    let env = Env::new();
    env.fake_codex("echo 'm1-ok' >> a.txt");
    // P1-4: `.wovra/verify.json` strictly follows M1's `ProjectChecks` (`#[serde(deny_unknown_fields)]`),
    // while M3 extension fields (`allowed_paths`) live in `.wovra/m3-policy.json` (`deny_unknown_fields`)!
    fs::create_dir_all(env.repo.join(".wovra")).unwrap();
    fs::write(
        env.repo.join(".wovra/verify.json"),
        json!({
            "verify_cmd": "sh check_ws.sh",
            "combo_test_cmd": "sh check_ws.sh"
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        env.repo.join(".wovra/m3-policy.json"),
        json!({
            "allowed_paths": ["a.txt"]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(env.repo.join("check_ws.sh"), "#!/bin/sh\ngrep -q 'workspace-frozen-ok' a.txt\n").unwrap();
    env.git(&["add", "-A"]);
    env.git(&["commit", "-q", "-m", "add .wovra/verify.json + .wovra/m3-policy.json"]);
    let expected_baseline = env.git(&["rev-parse", "HEAD"]);

    let _daemon = env.start();
    let mut c = env.connect();

    // P1-4: Verify M1 `m1.graph.create` parses `.wovra/verify.json` cleanly with ZERO VerifyConfigInvalid!
    let m1_graph = c.ok(
        "m1.graph.create",
        json!({
            "title": "m1-shared-verify-config",
            "prompt": "m1 task on shared workspace",
            "allowed_paths": ["a.txt"],
            "engine": { "kind": "codex" }
        }),
    );
    assert!(
        m1_graph["id"].as_str().is_some_and(|s| !s.is_empty()),
        "M1 graph creation must succeed alongside M3 .wovra/m3-policy.json: {m1_graph}"
    );

    let started = c.ok("m2.home.start", json!({}));
    assert_eq!(started["running"], true);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let pair_via_wovrad = |c: &mut Client, name: &str, roles: Value| {
        let inv = c.ok("m2.pairing.create_invite", json!({ "ttl_secs": 120 }));
        let qr = inv["qr_payload"].as_str().unwrap().to_owned();
        let sess = rt.block_on(pair_begin(&qr, name)).unwrap();
        let _ = c.ok(
            "m2.pairing.approve",
            json!({
                "pairing_id": sess.pairing_id,
                "short_code": sess.short_code,
                "device_id": name,
                "roles": roles,
                "session_access": { "mode": "all" }
            }),
        );
        rt.block_on(pair_finish(&sess)).unwrap()
    };

    let mobile_id = pair_via_wovrad(&mut c, "mobile-p01", json!(["Read", "Submit"]));
    let exec_id = pair_via_wovrad(&mut c, "r-p01-exec", json!(["Read", "Execute"]));
    let ver_id = pair_via_wovrad(&mut c, "r-p01-ver", json!(["Read", "Execute"]));

    let bind = |c: &mut Client, device: &str| {
        let os = std::env::consts::OS;
        let binding = c.ok(
            "m3.runner.bind_host",
            json!({
                "device_id": device,
                "fingerprint": wovra_store::host_fingerprint("ws1", "home-1", os, device),
                "choice": { "New": { "label": format!("fixture {device}"), "os_family": os } },
            }),
        );
        serde_json::from_value::<wovra_store::DeviceHost>(binding).unwrap()
    };
    let exec_host = bind(&mut c, "r-p01-exec");
    let ver_host = bind(&mut c, "r-p01-ver");

    let seen_frozen = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
    struct FrozenCheckingExec {
        repo: std::path::PathBuf,
        seen: Arc<Mutex<Vec<(String, String, String)>>>,
    }
    impl TaskExecutor for FrozenCheckingExec {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<RunnerResult<TaskExecutionOutput>> {
            let repo = self.repo.clone();
            let seen = Arc::clone(&self.seen);
            Box::pin(async move {
                let pl = ctx.payload.expect("wovrad local Home MUST freeze M3TaskPayload");
                let base = pl
                    .baseline_commit
                    .clone()
                    .filter(|s| !s.is_empty())
                    .expect("frozen baseline_commit required");
                let vcmd =
                    pl.verify_cmd.clone().filter(|s| !s.is_empty()).expect("frozen verify_cmd required");
                seen.lock().unwrap().push((ctx.task_id.clone(), base.clone(), vcmd.clone()));
                let handoff = create_git_bundle_from_worktree_scoped(
                    &repo,
                    &base,
                    &ctx.attempt_id,
                    "feat: workspace frozen exec",
                    Some(&pl.allowed_paths),
                    |iso| {
                        fs::write(iso.join("a.txt"), "a\nworkspace-frozen-ok\n")?;
                        Ok(())
                    },
                )?;
                let bundle_sha =
                    upload_artifact_bytes(&ctx.identity, &ctx.session, &handoff.bundle_bytes).await?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"ok\n").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: base,
                        result_commit_or_patch: handoff.result_commit,
                        toolchain: "git+sandbox".into(),
                        test_cmd: vcmd,
                        test_exit_code: 0,
                        log_object: log_sha,
                        bundle_or_patch_object: bundle_sha,
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    struct WsBundleVer {
        repo: std::path::PathBuf,
    }
    impl TaskVerifier for WsBundleVer {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<RunnerResult<TaskVerificationOutput>> {
            let repo = self.repo.clone();
            Box::pin(async move {
                assert_eq!(ctx.expected_verify_cmd.as_deref(), Some("sh check_ws.sh"));
                assert!(ctx.uses_job_objects);
                let bytes = wovra_net::fetch_verification_job_object(
                    &ctx.identity,
                    &ctx.assignment_id,
                    &ctx.manifest.bundle_or_patch_object,
                )
                .await?;
                let (_deadline, stop) = tokio::sync::watch::channel(None);
                let res = verify_git_bundle_in_workdir_async(
                    &repo,
                    &ctx.manifest.baseline_commit,
                    &bytes,
                    &ctx.manifest.test_cmd,
                    &ctx.expected_allowed_paths,
                    &ctx.work_dir,
                    &ctx.isolation,
                    ctx.cancel_rx,
                    stop,
                )
                .await?;
                let log_sha =
                    wovra_net::upload_verification_job_log(&ctx.identity, &ctx.assignment_id, &res.log_bytes)
                        .await?;
                Ok(TaskVerificationOutput {
                    passed: res.passed,
                    exit_code: res.exit_code,
                    log_object: Some(log_sha),
                    result_commit_or_patch: res.result_commit,
                    summary: "workspace frozen verify ok".into(),
                })
            })
        }
    }

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let r_dir = tempfile::tempdir().unwrap();
    let (r_exec, r_ver) = rt.block_on(async {
        let re = RunnerAgent::start(
            RunnerConfig::new(
                "r-p01-exec",
                exec_id,
                r_dir.path().join("re.db"),
                r_dir.path().join("re-w"),
                RunnerCapabilities {
                    os: iso.os.clone(),
                    arch: iso.arch.clone(),
                    toolchains: vec!["git".into()],
                    repo_baselines: vec![expected_baseline.clone()],
                    isolation_level: iso.isolation_level,
                    free_slots: 2,
                    on_ac_power: true,
                    verified_platform: iso.verified_platform,
                    arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
                    healthy: true,
                    can_execute: true,
                    can_verify: false,
                    supported_engines: vec!["codex".into()],
                    ..Default::default()
                },
                iso.clone(),
                Arc::new(FrozenCheckingExec { repo: env.repo.clone(), seen: Arc::clone(&seen_frozen) }),
                Arc::new(wovra_runner::agent::DisabledVerifier),
            )
            .with_host_binding(exec_host.host_id, exec_host.binding_gen),
        )
        .await
        .unwrap();
        let rv = RunnerAgent::start(
            RunnerConfig::new(
                "r-p01-ver",
                ver_id,
                r_dir.path().join("rv.db"),
                r_dir.path().join("rv-w"),
                RunnerCapabilities {
                    os: iso.os.clone(),
                    arch: iso.arch.clone(),
                    toolchains: vec!["git".into()],
                    repo_baselines: vec![expected_baseline.clone()],
                    isolation_level: iso.isolation_level,
                    free_slots: 0,
                    on_ac_power: true,
                    verified_platform: iso.verified_platform,
                    arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
                    healthy: true,
                    can_execute: false,
                    can_verify: true,
                    supported_engines: vec![],
                    ..Default::default()
                },
                iso,
                Arc::new(FrozenCheckingExec { repo: env.repo.clone(), seen: Arc::clone(&seen_frozen) }),
                Arc::new(WsBundleVer { repo: env.repo.clone() }),
            )
            .with_host_binding(ver_host.host_id, ver_host.binding_gen),
        )
        .await
        .unwrap();
        (re, rv)
    });

    // Wait for both runners to register with wovrad's local Home.
    for _ in 0..40 {
        let rl = c.ok("m3.runner.list", json!({}));
        if rl["runners"].as_array().is_some_and(|a| a.len() >= 2) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // 1. Real mobile `WovraClient` + `SyncClient` submits a plain `Submit` (empty `base`, empty
    //    `input`, empty `needs`) to `wovrad`'s live local Home!
    let mob_dir = tempfile::tempdir().unwrap();
    let mob_client = Arc::new(
        WovraClient::open_with(
            mob_dir.path().join("mobile.db"),
            OpenConfig { workspace: mobile_id.workspace.clone(), ..OpenConfig::default() },
        )
        .unwrap(),
    );
    let mob_task_id = "t-mobile-p01";
    mob_client
        .send(SendRequest {
            session: "main".into(),
            task: mob_task_id.into(),
            text: "mobile plain submit".into(),
            command_id: "mob-p01-cmd".into(),
            expected_draft_version: None,
            supersede_command_id: None,
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: false,
        })
        .unwrap();
    rt.block_on(async {
        let sync =
            SyncClient::connect(Arc::clone(&mob_client), mobile_id.clone(), "main".into()).await.unwrap();
        let _ = sync.sync_once().await.unwrap();
        sync.shutdown().await;
    });

    // 2. Desktop calls `m3.task.submit` WITHOUT `repo_baseline` and WITHOUT `verify_cmd`!
    let desk_sub = c.ok(
        "m3.task.submit",
        json!({
            "session": "main",
            "prompt": "desktop workspace submit",
            "engine": "codex",
            "verifier_runner": "r-p01-ver",
            "budget_units": 1,
            "retry_safe": false
        }),
    );
    let desk_tid = desk_sub["task_id"].as_str().unwrap().to_owned();

    // Wait for BOTH mobile & desktop tasks to execute & pass independent verification!
    let mut both_verified = false;
    for _ in 0..100 {
        let tl = c.ok("m3.task.list", json!({ "session": "main" }));
        let arr = tl["tasks"].as_array().unwrap();
        let mob_ok = arr.iter().any(|t| {
            t["task_id"] == "t-mobile-p01"
                && t["state"] == "succeeded"
                && t["verification_status"] == "verified"
        });
        let desk_ok = arr.iter().any(|t| {
            t["task_id"] == desk_tid && t["state"] == "succeeded" && t["verification_status"] == "verified"
        });
        if mob_ok && desk_ok {
            both_verified = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    assert!(
        both_verified,
        "both mobile plain Submit and desktop m3.task.submit must execute with frozen workspace baseline & verify_cmd and pass independent verification!"
    );

    let recorded = seen_frozen.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|(tid, base, vcmd)| tid == "t-mobile-p01"
            && base == &expected_baseline
            && vcmd == "sh check_ws.sh"),
        "mobile task must freeze exact workspace baseline + verify_cmd; got: {recorded:?}"
    );
    assert!(
        recorded.iter().any(|(tid, base, vcmd)| tid == &desk_tid
            && base == &expected_baseline
            && vcmd == "sh check_ws.sh"),
        "desktop task must freeze exact workspace baseline + verify_cmd; got: {recorded:?}"
    );

    drop(c);
    drop(_daemon);
    rt.block_on(async {
        r_exec.stop().await;
        r_ver.stop().await;
    });
}
