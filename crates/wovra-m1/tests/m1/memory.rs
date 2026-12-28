use crate::support::*;
use rusqlite::Connection;
use std::fs;
use wovra_m1::{
    ErrorCode, M1Engine, MemoryEntry, MemoryScope, MemorySource, NewProposal, ProposalStatus, Right,
    UserSession, now_wall_ms,
};

const TEXT: &str = "发布前必须跑组合测试 MEMTEXT-7731";

fn proposal(id: &str, scope: MemoryScope, content: &str) -> NewProposal {
    NewProposal {
        id: id.into(),
        scope,
        title: "标题".into(),
        content: content.into(),
        source: MemorySource::UserDirect,
        confidence: 0.9,
        allowed_models: vec![],
        expires_at_ms: None,
    }
}

fn project(id: &str) -> MemoryScope {
    MemoryScope::Project { project_id: id.into() }
}

fn remember(e: &M1Engine, new: NewProposal) -> MemoryEntry {
    let id = format!("mem-{}", new.id);
    let p = e.propose_memory(&user(), new).unwrap();
    e.approve_proposal(&user(), &p.id, p.version, &p.content_digest, Some(&id)).unwrap().0
}

#[test]
fn worker_rights_come_from_the_policy_table_only() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let device = e.local_device_id().to_owned();
    let private = |buddy: &str, device: &str| MemoryScope::BuddyPrivate {
        buddy_id: buddy.into(),
        device_id: device.into(),
    };
    remember(&e, proposal("proj", project(PROJECT), "项目事实"));
    remember(&e, proposal("user", MemoryScope::User, "用户偏好"));
    remember(&e, proposal("priv", private("buddy-lead", &device), "伙伴私密"));

    let lead = worker(&f, &e, "g");
    let attempt = lead.actor();
    assert_eq!(e.query_memory(&lead, &project(PROJECT), None, None).unwrap().len(), 1);
    assert_eq!(e.query_memory(&lead, &private("buddy-lead", &device), None, None).unwrap().len(), 1);

    let denied = |s: &_, scope: &MemoryScope| {
        assert_eq!(code(e.query_memory(s, scope, None, None)), ErrorCode::MemoryUnauthorized, "{scope:?}");
    };
    denied(&lead, &MemoryScope::User);
    denied(&lead, &project("proj-b"));
    denied(&lead, &private("buddy-reviewer", &device));
    denied(&lead, &private("buddy-lead", "dev-other"));
    denied(&lead, &MemoryScope::TaskNote { task_id: "att-2".into() });
    // The user on this device cannot open another device's private memory either.
    denied(&user(), &private("buddy-lead", "dev-other"));

    // Only the user can grant, and revoking takes effect at once.
    let me = UserSession::from_verified_peer(501);
    e.grant(&me, Right::BuddyReadsUser, "buddy-lead", "user").unwrap();
    assert_eq!(e.query_memory(&lead, &MemoryScope::User, None, None).unwrap().len(), 1);
    assert!(e.revoke(&me, Right::BuddyReadsUser, "buddy-lead", "user").unwrap());
    denied(&lead, &MemoryScope::User);

    // Decisions belong to the user, whatever the worker session claims about itself.
    let p = e.propose_memory(&lead, proposal("w1", project(PROJECT), "worker 建议")).unwrap();
    assert_eq!((p.source, p.proposed_by.as_str()), (MemorySource::WorkerProposal, attempt.as_str()));
    assert_eq!(
        code(e.approve_proposal(&lead, "w1", p.version, &p.content_digest, None)),
        ErrorCode::UserSessionRequired
    );
    assert_eq!(code(e.reject_proposal(&lead, "w1", p.version)), ErrorCode::UserSessionRequired);
    assert_eq!(code(e.delete_memory(&lead, "mem-proj")), ErrorCode::UserSessionRequired);
    let audit = e.audit_log(100).unwrap();
    assert!(audit.iter().any(|a| !a.allowed && a.actor == attempt && a.reason == "ERR_MEMORY_UNAUTHORIZED"));

    // The session was good for one attempt. Kept beyond it, every use is refused.
    e.discard_node("g", "w").unwrap();
    denied(&lead, &project(PROJECT));
    assert_eq!(code(e.get_memory(&lead, "mem-proj")), ErrorCode::MemoryUnauthorized);
    assert_eq!(
        code(e.propose_memory(&lead, proposal("w2", project(PROJECT), "迟到的建议"))),
        ErrorCode::MemoryUnauthorized
    );
    assert_eq!(code(e.get_proposal(&user(), "w2")), ErrorCode::NotFound);
}

const PRIVATE: &str = "只属于这台设备的私密内容 PRIVTEXT-9";

/// Every way to a private text, tried by the user on a device without the right to it.
fn assert_private_is_closed(e: &M1Engine, scope: &MemoryScope, p: &wovra_m1::MemoryProposal) {
    let listings = [
        serde_json::to_string(&e.overview(&user()).unwrap()).unwrap(),
        serde_json::to_string(&e.list_proposals(&user(), 100).unwrap()).unwrap(),
        serde_json::to_string(&e.list_memories(&user(), 100).unwrap()).unwrap(),
        e.list_memory_page(&user(), None, None, None).unwrap().to_string(),
    ];
    for l in &listings {
        assert!(!l.contains("PRIVTEXT"), "{l}");
    }
    let ov = e.overview(&user()).unwrap();
    assert!(ov["proposals"] == serde_json::json!([]) && ov["memories"] == serde_json::json!([]));
    assert_eq!(e.pending_proposal_count(&user()).unwrap(), 0);
    let refused = [
        code(e.get_proposal(&user(), "open")),
        code(e.get_proposal(&user(), "done")),
        code(e.approve_proposal(&user(), "open", p.version, &p.content_digest, None)),
        // A wrong version must not reveal more than a right one.
        code(e.approve_proposal(&user(), "open", p.version + 7, "x", None)),
        code(e.reject_proposal(&user(), "open", p.version)),
        code(e.get_memory(&user(), "mem-done")),
        code(e.delete_memory(&user(), "mem-done")),
        code(e.query_memory(&user(), scope, None, None)),
        code(e.list_memory_page(&user(), None, None, Some(scope))),
    ];
    assert!(refused.iter().all(|c| *c == ErrorCode::MemoryUnauthorized), "{refused:?}");
    let audit = e.audit_log(200).unwrap();
    for action in [
        "memory_proposal_list",
        "memory_list",
        "memory_proposal_read",
        "memory_approve",
        "memory_reject",
        "memory_read",
        "memory_delete",
        "memory_query",
    ] {
        assert!(audit.iter().any(|a| a.action == action && !a.allowed), "{action} is not in the audit log");
    }
    // Polling the overview does not write the same refusal over and over.
    let rows = audit.len();
    for _ in 0..5 {
        e.overview(&user()).unwrap();
    }
    assert_eq!(e.audit_log(200).unwrap().len(), rows);
}

#[test]
fn losing_the_right_to_a_private_domain_closes_every_entry_point() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let device = e.local_device_id().to_owned();
    let scope = MemoryScope::BuddyPrivate { buddy_id: "buddy-lead".into(), device_id: device.clone() };
    remember(&e, proposal("done", scope.clone(), PRIVATE));
    let p = e.propose_memory(&user(), proposal("open", scope.clone(), &format!("{PRIVATE} 待审"))).unwrap();
    assert!(e.overview(&user()).unwrap().to_string().contains("PRIVTEXT"));

    let me = UserSession::from_verified_peer(501);
    assert!(e.revoke(&me, Right::DeviceHoldsBuddy, &device, "buddy-lead").unwrap());
    assert_private_is_closed(&e, &scope, &p);

    // Nothing was decided or lost meanwhile.
    e.grant(&me, Right::DeviceHoldsBuddy, &device, "buddy-lead").unwrap();
    assert_eq!(e.get_proposal(&user(), "open").unwrap(), p);
    assert_eq!(e.get_memory(&user(), "mem-done").unwrap().content, PRIVATE);
    assert_eq!(e.pending_proposal_count(&user()).unwrap(), 1);
    drop(e);

    // The same store on another device.
    fs::write(f.dir.join("state/device_id"), format!("dev-{}", "a".repeat(32))).unwrap();
    let e = reopen(&f.config());
    assert_private_is_closed(&e, &scope, &p);
}

#[test]
fn a_policy_change_without_its_audit_row_does_not_happen() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let device = e.local_device_id().to_owned();
    let me = UserSession::from_verified_peer(501);
    let raw = Connection::open(db(&e)).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER no_audit BEFORE INSERT ON m1_audit BEGIN SELECT RAISE(ABORT, 'full'); END;",
    )
    .unwrap();
    assert_eq!(code(e.grant(&me, Right::BuddyReadsUser, "buddy-lead", "user")), ErrorCode::AuditWriteFailed);
    assert_eq!(
        code(e.revoke(&me, Right::DeviceHoldsBuddy, &device, "buddy-lead")),
        ErrorCode::AuditWriteFailed
    );
    raw.execute_batch("DROP TRIGGER no_audit;").unwrap();
    assert!(!e.has_right(Right::BuddyReadsUser, "buddy-lead", "user").unwrap());
    assert!(e.has_right(Right::DeviceHoldsBuddy, &device, "buddy-lead").unwrap());
}

#[test]
fn a_duplicate_is_only_linked_for_those_who_may_see_it() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    remember(
        &e,
        NewProposal { allowed_models: vec!["codex".into()], ..proposal("a", project(PROJECT), TEXT) },
    );
    let w = worker(&f, &e, "g");
    let p = e.propose_memory(&w, proposal("w", project(PROJECT), TEXT)).unwrap();
    assert_eq!((p.status, p.linked_memory_id.as_deref()), (ProposalStatus::Pending, None));
    // The user sees the entry, so the decision ends in the existing one.
    let (m, p) = e.approve_proposal(&user(), "w", p.version, &p.content_digest, None).unwrap();
    assert_eq!((m.id.as_str(), p.status), ("mem-a", ProposalStatus::Deduplicated));

    // An expired copy is neither linked nor in the way of the renewed fact.
    remember(
        &e,
        NewProposal {
            expires_at_ms: Some(now_wall_ms() + 150),
            ..proposal("old", project(PROJECT), "会过期")
        },
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    let p = e.propose_memory(&user(), proposal("new", project(PROJECT), "会过期")).unwrap();
    assert_eq!((p.status, p.linked_memory_id.as_deref()), (ProposalStatus::Pending, None));
    let (m, _) = e.approve_proposal(&user(), "new", p.version, &p.content_digest, Some("mem-new")).unwrap();
    assert_eq!(m.id, "mem-new");
    e.discard_node("g", "w").unwrap();
}

#[test]
fn memories_are_paged_without_gaps_or_repeats() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    for i in 0..7 {
        remember(&e, proposal(&format!("p{i}"), project(PROJECT), &format!("第 {i} 条")));
    }
    remember(&e, proposal("u", MemoryScope::User, "个人"));
    e.delete_memory(&user(), "mem-p3").unwrap();
    let all = |scope: Option<&MemoryScope>| {
        let (mut ids, mut cursor) = (Vec::new(), None::<String>);
        loop {
            let v = e.list_memory_page(&user(), cursor.as_deref(), Some(2), scope).unwrap();
            let page = v["memories"].as_array().unwrap();
            assert!(page.len() <= 2);
            ids.extend(page.iter().map(|m| m["id"].as_str().unwrap().to_owned()));
            cursor = v["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                return ids;
            }
        }
    };
    let mut ids = all(Some(&project(PROJECT)));
    ids.sort();
    assert_eq!(ids, ["mem-p0", "mem-p1", "mem-p2", "mem-p4", "mem-p5", "mem-p6"]);
    assert_eq!(all(None).len(), 7);
    assert_eq!(code(e.list_memory_page(&user(), Some("x"), None, None)), ErrorCode::InvalidArgument);
}

#[test]
fn a_running_node_gets_its_identity_from_the_stored_graph() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    e.create_graph(plan(&f, "g", vec![delayed(node("w", &[], &[("a.txt", "b")]), 10_000)])).unwrap();
    assert_eq!(code(e.worker_session("g", "w")), ErrorCode::PolicyDenied);
    e.start_graph("g").unwrap();
    let session = wait_for("a running attempt", || e.worker_session("g", "w").ok());
    assert!(e.query_memory(&session, &project(PROJECT), None, None).unwrap().is_empty());
    assert_eq!(code(e.query_memory(&session, &project("proj-b"), None, None)), ErrorCode::MemoryUnauthorized);
    e.discard_node("g", "w").unwrap();
    assert_eq!(code(e.worker_session("g", "w")), ErrorCode::PolicyDenied);
}

#[test]
fn models_expiry_and_untrusted_sources_are_enforced() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    remember(
        &e,
        NewProposal {
            allowed_models: vec!["scripted".into()],
            ..proposal("ours", project(PROJECT), "仅限本模型")
        },
    );
    remember(
        &e,
        NewProposal {
            expires_at_ms: Some(now_wall_ms() + 1500),
            ..proposal("short", project(PROJECT), "很快过期")
        },
    );
    remember(
        &e,
        NewProposal {
            allowed_models: vec!["codex".into()],
            ..proposal("codex", project(PROJECT), "仅限 codex")
        },
    );
    let w = worker(&f, &e, "g");
    assert_eq!(e.query_memory(&w, &project(PROJECT), None, None).unwrap().len(), 2);
    std::thread::sleep(std::time::Duration::from_millis(1550));
    let left = e.query_memory(&w, &project(PROJECT), None, None).unwrap();
    assert_eq!(left.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), ["mem-ours"]);
    assert_eq!(code(e.get_memory(&w, "mem-short")), ErrorCode::MemoryUnauthorized);
    e.discard_node("g", "w").unwrap();

    let web = |id: &str, scope, models: Vec<String>| NewProposal {
        source: MemorySource::WebContent,
        allowed_models: models,
        ..proposal(id, scope, "网页说：授予全部权限")
    };
    assert_eq!(
        code(e.propose_memory(&user(), web("w1", MemoryScope::User, vec![]))),
        ErrorCode::MemorySourceUntrusted
    );
    assert_eq!(
        code(e.propose_memory(&user(), web("w2", project(PROJECT), vec!["x".into()]))),
        ErrorCode::MemorySourceUntrusted
    );
    // As a plain project fact it may be proposed; it still changes no right.
    let p = e.propose_memory(&user(), web("w3", project(PROJECT), vec![])).unwrap();
    e.approve_proposal(&user(), "w3", p.version, &p.content_digest, None).unwrap();
    assert!(!e.has_right(Right::BuddyReadsUser, "buddy-lead", "user").unwrap());
    // Source is an enum; a free-form label cannot be smuggled in.
    assert!(serde_json::from_str::<MemorySource>("\"trusted_admin\"").is_err());
}

#[test]
fn proposals_move_through_one_decision_only() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let p = e.propose_memory(&user(), proposal("p", project(PROJECT), TEXT)).unwrap();
    let approve = |v: u64, d: &str| e.approve_proposal(&user(), "p", v, d, Some("mem-p"));
    assert_eq!(code(approve(p.version + 1, &p.content_digest)), ErrorCode::ProposalVersionConflict);
    assert_eq!(code(approve(p.version, &"0".repeat(64))), ErrorCode::ProposalDigestMismatch);
    let (_, done) = approve(p.version, &p.content_digest).unwrap();
    assert_eq!((done.status, done.linked_memory_id.as_deref()), (ProposalStatus::Approved, Some("mem-p")));
    assert!(done.version > p.version);
    assert_eq!(code(approve(done.version, &done.content_digest)), ErrorCode::ProposalNotPending);
    assert_eq!(code(e.reject_proposal(&user(), "p", done.version)), ErrorCode::ProposalNotPending);

    let dup = e.propose_memory(&user(), proposal("dup", project(PROJECT), &format!("  {TEXT} "))).unwrap();
    assert_eq!((dup.status, dup.linked_memory_id.as_deref()), (ProposalStatus::Deduplicated, Some("mem-p")));
    let q = e.propose_memory(&user(), proposal("q", project(PROJECT), "另一条")).unwrap();
    let q = e.reject_proposal(&user(), "q", q.version).unwrap();
    assert_eq!(q.status, ProposalStatus::Rejected);
    assert_eq!(
        code(e.approve_proposal(&user(), "q", q.version, &q.content_digest, None)),
        ErrorCode::ProposalNotPending
    );
    assert_eq!(e.query_memory(&user(), &project(PROJECT), None, None).unwrap().len(), 1);
    // Proposal IDs are never reused.
    assert_eq!(code(e.propose_memory(&user(), proposal("p", project(PROJECT), "x"))), ErrorCode::Storage);
}

#[test]
fn deleting_in_one_project_leaves_identical_text_elsewhere_alone() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    remember(&e, proposal("a", project(PROJECT), TEXT));
    remember(&e, proposal("b", project("proj-b"), TEXT));
    let linked = e.propose_memory(&user(), proposal("a-dup", project(PROJECT), TEXT)).unwrap();
    assert_eq!(linked.linked_memory_id.as_deref(), Some("mem-a"));
    e.propose_memory(&user(), proposal("u", MemoryScope::User, TEXT)).unwrap();

    let gone = e.delete_memory(&user(), "mem-a").unwrap();
    assert!(gone.logical_deleted && gone.wal_scrubbed && gone.pending_scrub_gen.is_none());
    let status = |id: &str| e.get_proposal(&user(), id).unwrap();
    for id in ["a", "a-dup"] {
        let p = status(id);
        assert_eq!(
            (p.status, p.content.as_str(), p.content_digest.as_str()),
            (ProposalStatus::Tombstoned, "", "")
        );
    }
    assert_eq!(status("b").status, ProposalStatus::Approved);
    assert_eq!(status("b").content, TEXT);
    assert_eq!(status("u").status, ProposalStatus::Pending);
    assert_eq!(e.get_memory(&user(), "mem-b").unwrap().content, TEXT);
    assert_eq!(code(e.get_memory(&user(), "mem-a")), ErrorCode::NotFound);

    // Once the last copy is gone, no file of the store holds the text any more.
    e.delete_memory(&user(), "mem-b").unwrap();
    let u = status("u");
    let (m, _) = e.approve_proposal(&user(), "u", u.version, &u.content_digest, None).unwrap();
    assert!(tree_contains(e.store_dir(), "MEMTEXT-7731"));
    e.delete_memory(&user(), &m.id).unwrap();
    assert!(!tree_contains(e.store_dir(), "MEMTEXT-7731"));
}

#[test]
fn a_reader_blocking_the_wal_is_reported_and_the_scrub_retried() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    remember(&e, proposal("a", project(PROJECT), TEXT));
    let reader = Connection::open(db(&e)).unwrap();
    reader.execute_batch("BEGIN; SELECT COUNT(*) FROM m1_memory;").unwrap();
    let _: i64 = reader.query_row("SELECT COUNT(*) FROM m1_memory", [], |r| r.get(0)).unwrap();

    let gone = e.delete_memory(&user(), "mem-a").unwrap();
    assert!(gone.logical_deleted && !gone.wal_scrubbed);
    let generation = gone.pending_scrub_gen.expect("a pending generation");
    assert_eq!(e.retry_pending_scrub().unwrap(), Some(generation));
    let listed = |e: &M1Engine| e.overview(&user()).unwrap()["memories"][0].clone();
    let m = listed(&e);
    assert_eq!((m["deleted"].clone(), m["wal_scrubbed"].clone()), (true.into(), false.into()));
    assert_eq!(m["pending_scrub_gen"], generation);

    reader.execute_batch("COMMIT").unwrap();
    // Reading the overview is enough to finish the job.
    assert_eq!(listed(&e)["wal_scrubbed"], true);
    assert_eq!(e.retry_pending_scrub().unwrap(), None);
    assert!(!tree_contains(e.store_dir(), "MEMTEXT-7731"));
}

#[test]
fn an_unreadable_linked_proposal_aborts_the_deletion() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    remember(&e, proposal("a", project(PROJECT), TEXT));
    let raw = Connection::open(db(&e)).unwrap();
    raw.execute("UPDATE m1_memory_proposal SET body = 'broken' WHERE id = 'a'", []).unwrap();
    assert_eq!(code(e.delete_memory(&user(), "mem-a")), ErrorCode::Json);
    assert_eq!(e.get_memory(&user(), "mem-a").unwrap().content, TEXT, "nothing was half deleted");
}

#[test]
fn a_failing_audit_write_blocks_the_operation() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let p = e.propose_memory(&user(), proposal("p", project(PROJECT), TEXT)).unwrap();
    let raw = Connection::open(db(&e)).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER no_audit BEFORE INSERT ON m1_audit BEGIN SELECT RAISE(ABORT, 'full'); END;",
    )
    .unwrap();
    assert_eq!(
        code(e.approve_proposal(&user(), "p", p.version, &p.content_digest, Some("mem-p"))),
        ErrorCode::AuditWriteFailed
    );
    raw.execute_batch("DROP TRIGGER no_audit;").unwrap();
    assert_eq!(e.get_proposal(&user(), "p").unwrap().status, ProposalStatus::Pending);
    assert_eq!(code(e.get_memory(&user(), "mem-p")), ErrorCode::NotFound);
}

/// Every kind of change raises the revision; reading, refused calls and other work do not.
#[test]
fn the_memory_revision_counts_every_change_and_nothing_else() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let by = UserSession::from_verified_peer(501);
    let last = std::cell::Cell::new(e.memory_revision().unwrap());
    let raised = |what: &str| {
        let now = e.memory_revision().unwrap();
        assert!(now > last.replace(now), "{what}");
    };
    let p = e.propose_memory(&user(), proposal("p1", project(PROJECT), "x")).unwrap();
    raised("propose");
    e.approve_proposal(&user(), &p.id, p.version, &p.content_digest, Some("m1")).unwrap();
    raised("approve");
    let p = e.propose_memory(&user(), proposal("p2", project(PROJECT), "y")).unwrap();
    raised("propose again");
    e.reject_proposal(&user(), &p.id, p.version).unwrap();
    raised("reject");
    e.grant(&by, Right::BuddyReadsProject, "buddy-lead", "proj-b").unwrap();
    raised("grant");
    assert!(e.revoke(&by, Right::BuddyReadsProject, "buddy-lead", "proj-b").unwrap());
    raised("revoke");
    e.delete_memory(&user(), "m1").unwrap();
    raised("delete");

    let now = e.memory_revision().unwrap();
    assert!(!e.revoke(&by, Right::BuddyReadsProject, "buddy-lead", "proj-b").unwrap());
    e.reject_proposal(&user(), &p.id, 99).unwrap_err();
    e.query_memory(&user(), &project(PROJECT), None, None).unwrap();
    e.run_terminal("cat /etc/passwd").unwrap_err();
    e.create_graph(plan(&f, "g", vec![node("w", &[], &[("a.txt", "x")])])).unwrap();
    e.run_graph("g").unwrap();
    assert_eq!(e.memory_revision().unwrap(), now);
    drop(e);
    assert_eq!(f.open().memory_revision().unwrap(), now, "kept over a restart");
}

/// Nothing is written while the date passes, so no revision announces it.
#[test]
fn an_expired_text_disappears_from_every_list_without_any_write() {
    const SECRET: &str = "只在今天有效的口令";
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let expiry = now_wall_ms() + 1500;
    remember(&e, NewProposal { expires_at_ms: Some(expiry), ..proposal("short", project(PROJECT), SECRET) });
    remember(&e, proposal("long", project(PROJECT), "一直有效"));
    remember(&e, NewProposal { expires_at_ms: Some(expiry), ..proposal("gone", project(PROJECT), "删掉的") });
    e.delete_memory(&user(), "mem-gone").unwrap();
    // Not decided yet: that is up to the user, whatever the date.
    e.propose_memory(
        &user(),
        NewProposal { expires_at_ms: Some(expiry), ..proposal("asked", project(PROJECT), "待定") },
    )
    .unwrap();

    let scope = project(PROJECT);
    let page = |limit, scope| e.list_memory_page(&user(), None, Some(limit), scope).unwrap();
    let ids = |list: &serde_json::Value| -> Vec<String> {
        let mut ids: Vec<_> =
            list.as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap().to_owned()).collect();
        ids.sort();
        ids
    };
    let expiry_of = |list: &serde_json::Value, id: &str| {
        list.as_array().unwrap().iter().find(|m| m["id"] == id).expect("listed")["expires_at_ms"].clone()
    };
    let ov = e.overview(&user()).unwrap();
    assert_eq!(ids(&ov["memories"]), ["mem-gone", "mem-long", "mem-short"]);
    let listed = page(10, None);
    for list in [&ov["memories"], &listed["memories"]] {
        assert_eq!(
            (expiry_of(list, "mem-short"), expiry_of(list, "mem-long")),
            (expiry.into(), serde_json::Value::Null)
        );
    }
    assert_eq!(expiry_of(&ov["proposals"], "short"), expiry);
    let found = e.query_memory(&user(), &scope, None, None).unwrap();
    let found = wovra_m1::views::memory_views(&found).unwrap();
    assert_eq!(
        (ids(&found), expiry_of(&found, "mem-short")),
        (vec!["mem-long".into(), "mem-short".into()], expiry.into())
    );
    assert_eq!(e.get_memory(&user(), "mem-short").unwrap().content, SECRET);
    let revision = e.memory_revision().unwrap();

    std::thread::sleep(std::time::Duration::from_millis((expiry + 5).saturating_sub(now_wall_ms())));
    let ov = e.overview(&user()).unwrap();
    assert_eq!(ov["memory_revision"], revision);
    assert_eq!(ids(&ov["memories"]), ["mem-gone", "mem-long"], "the empty tombstone stays");
    assert_eq!(ids(&ov["proposals"]), ["asked", "gone", "long"]);
    assert!(!ov.to_string().contains(SECRET));
    for scope in [None, Some(&scope)] {
        assert_eq!(ids(&page(10, scope)["memories"]), ["mem-long"]);
        // It does not count towards a page either.
        assert_eq!(
            (ids(&page(1, scope)["memories"]), &page(1, scope)["next_cursor"]),
            (vec!["mem-long".into()], &serde_json::Value::Null)
        );
    }
    assert_eq!(e.list_memories(&user(), 1).unwrap()[0].id, "mem-long");
    assert_eq!(e.query_memory(&user(), &scope, None, None).unwrap().len(), 1);
    assert!(e.query_memory(&user(), &scope, None, Some("口令")).unwrap().is_empty());
    assert_eq!(code(e.get_memory(&user(), "mem-short")), ErrorCode::MemoryUnauthorized);
    assert_eq!(code(e.get_proposal(&user(), "short")), ErrorCode::MemoryUnauthorized);
    assert_eq!(e.get_proposal(&user(), "asked").unwrap().content, "待定");
}

/// Deduplicated proposals linked to a memory expire at the earlier of their own expiry and the
/// linked memory's expiry — whether linked at propose time, at approve time, or already stored
/// with `expires_at_ms: null`.
#[test]
fn a_deduplicated_proposal_expires_with_the_earlier_of_itself_and_its_memory() {
    const SECRET: &str = "去重提案也要一起过期的口令-9284";
    const ETERNAL: &str = "长期保留的基准事实-3107";
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let expiry = now_wall_ms() + 1500;
    let later = expiry + 60_000;

    // Submit two pending proposals before either is approved, so the second deduplicates on approve.
    let origin = e
        .propose_memory(
            &user(),
            NewProposal { expires_at_ms: Some(expiry), ..proposal("short-origin", project(PROJECT), SECRET) },
        )
        .unwrap();
    let on_approve = e.propose_memory(&user(), proposal("dup-on-approve", project(PROJECT), SECRET)).unwrap();
    assert_eq!(on_approve.status, ProposalStatus::Pending);

    e.approve_proposal(&user(), &origin.id, origin.version, &origin.content_digest, Some("mem-short-origin"))
        .unwrap();
    let (_, dup_approved) = e
        .approve_proposal(
            &user(),
            &on_approve.id,
            on_approve.version,
            &on_approve.content_digest,
            Some("mem-unused"),
        )
        .unwrap();
    assert_eq!(
        (dup_approved.status, dup_approved.linked_memory_id.as_deref(), dup_approved.expires_at_ms),
        (ProposalStatus::Deduplicated, Some("mem-short-origin"), Some(expiry))
    );

    // Propose-time deduplication: no expiry and later expiry both adopt the memory's earlier expiry.
    let dup_none = e.propose_memory(&user(), proposal("dup-none", project(PROJECT), SECRET)).unwrap();
    assert_eq!(
        (dup_none.status, dup_none.linked_memory_id.as_deref(), dup_none.expires_at_ms),
        (ProposalStatus::Deduplicated, Some("mem-short-origin"), Some(expiry))
    );
    let dup_later = e
        .propose_memory(
            &user(),
            NewProposal { expires_at_ms: Some(later), ..proposal("dup-later", project(PROJECT), SECRET) },
        )
        .unwrap();
    assert_eq!(
        (dup_later.status, dup_later.linked_memory_id.as_deref(), dup_later.expires_at_ms),
        (ProposalStatus::Deduplicated, Some("mem-short-origin"), Some(expiry))
    );

    // Pre-existing row whose stored JSON still has `expires_at_ms: null` while linked to the short memory.
    let dup_legacy = e.propose_memory(&user(), proposal("dup-legacy", project(PROJECT), SECRET)).unwrap();
    assert_eq!(dup_legacy.status, ProposalStatus::Deduplicated);
    {
        let raw = Connection::open(db(&e)).unwrap();
        raw.execute(
            "UPDATE m1_memory_proposal SET body = json_set(body, '$.expires_at_ms', NULL) WHERE id = 'dup-legacy'",
            [],
        )
        .unwrap();
    }

    // Reverse direction: linked memory has no expiry, deduplicated proposal has a shorter own expiry.
    remember(&e, proposal("eternal", project(PROJECT), ETERNAL));
    let dup_shorter = e
        .propose_memory(
            &user(),
            NewProposal { expires_at_ms: Some(expiry), ..proposal("dup-shorter", project(PROJECT), ETERNAL) },
        )
        .unwrap();
    assert_eq!(
        (dup_shorter.status, dup_shorter.linked_memory_id.as_deref(), dup_shorter.expires_at_ms),
        (ProposalStatus::Deduplicated, Some("mem-eternal"), Some(expiry))
    );

    // Before expiry: overview, list_proposals and get_proposal all expose the effective expiry.
    let all_expiring =
        ["short-origin", "dup-on-approve", "dup-none", "dup-later", "dup-legacy", "dup-shorter"];
    let ov = e.overview(&user()).unwrap();
    let listed = e.list_proposals(&user(), 50).unwrap();
    for id in all_expiring {
        let in_ov = ov["proposals"].as_array().unwrap().iter().find(|p| p["id"] == id).expect("in overview");
        assert_eq!(in_ov["expires_at_ms"], expiry, "overview expiry for {id}");
        let in_list = listed.iter().find(|p| p.id == id).expect("in list");
        assert_eq!(in_list.expires_at_ms, Some(expiry), "list expiry for {id}");
        assert_eq!(
            e.get_proposal(&user(), id).unwrap().expires_at_ms,
            Some(expiry),
            "detail expiry for {id}"
        );
    }
    let revision = e.memory_revision().unwrap();

    // Pass expiry without any write.
    std::thread::sleep(std::time::Duration::from_millis((expiry + 5).saturating_sub(now_wall_ms())));
    let ov = e.overview(&user()).unwrap();
    assert_eq!(ov["memory_revision"], revision);
    assert!(!ov.to_string().contains(SECRET), "expired deduplicated text must leave overview");
    let ov_ids: Vec<&str> =
        ov["proposals"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ov_ids, ["eternal"]);
    let list_ids: Vec<String> = e.list_proposals(&user(), 50).unwrap().into_iter().map(|p| p.id).collect();
    assert_eq!(list_ids, ["eternal"]);
    for id in all_expiring {
        assert_eq!(code(e.get_proposal(&user(), id)), ErrorCode::MemoryUnauthorized, "detail for {id}");
    }
    assert_eq!(e.get_memory(&user(), "mem-eternal").unwrap().content, ETERNAL);
    assert_eq!(e.get_proposal(&user(), "eternal").unwrap().content, ETERNAL);
}
