//! Comprehensive M4-3a persistence tests covering all 6 requirements:
//! 1. Split schema versions & v1 -> v2 Home migration (quarantining unprovable verification rows)
//! 2. Unified `verification_job` (all 4 kinds), strict `now_mono < expires_at_mono`, persistent
//!    `UnprovenStop`, host policy/monotonic trust, and `task_publish`/graph exclusion triggers
//! 3. Extended `ObjectKind`, recursive backup closure (non-leaf `M3TaskPayload`), cycle detection,
//!    GC pinning, and missing-object restore refusal
//! 4. 3-phase restore persistence (`record_isolation_proof_tx`, `reconcile_restored_state_tx`,
//!    `activate_restored_home_tx`), `open` allowance freeze, and disabled direct bypass activation
//! 5. Immutable `snapshot_id` pagination, H+1 retention, replica staging invariants, and FTS5
//!    `secure-delete` scrubbing
//! 6. Device-local encrypted `PrivateMemoryDb` (per-Buddy DEK crash-resumable destruction) and
//!    crash-resumable scope-first `m1.db` migration

use rusqlite::{Connection, params};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::Arc,
};
use tempfile::TempDir;
use wovra_core::{
    Now,
    home::{Access, Attempt, Device, Identity, Input, Limits, Phase, Role, Task, Workspace},
    replica::{ReplicaTx, apply_event, begin_subscription},
};
use wovra_protocol::{
    Feed, freeze_command, hex,
    v1::{self, HomeMode, TaskState, command::Kind as CmdKind, envelope::Body},
};
use wovra_store::{
    DirMasterKeyStore, DispatchRequest, Durability, HOME_SCHEMA_VERSION, HomeDb, HostChoice,
    IsolationProofRecord, JobRefusal, JobRenewOutcome, JobReport, M1MigrationBlocker, M1MigrationFault,
    M1MigrationOutcome, MemoryMasterKeyStore, NewVerificationJob, ObjectKind, OnlineVerifier, Owner,
    PRIVATE_SCHEMA_VERSION, PrivateDestroyFault, PrivateMemoryDb, PrivateMemoryInput, PrivateMemoryPayload,
    PrivateMemoryRefusal, PrivateProposalInput, PrivateProposalPayload, REPLICA_SCHEMA_VERSION,
    RUNNER_SCHEMA_VERSION, ReleaseEvidence, ReleaseOutcome, ReplicaDb, Resolution, RestoreReconcile,
    RestoreRefusal, RestoreResolution, RestoreStage, RunnerDb, SNAPSHOT_MAX_PAGE_BYTES, SnapshotRefusal,
    StageDiscard, StageOutcome, StoreError, TicketRelay, VerificationJobKind, VerificationJobState,
    VerificationTrust, VerifierFacts, collect_recursive_object_closure, compute_test_digest,
    create_encrypted_backup, host_fingerprint, job_result_digest, migrate_m1_db_scope_first,
    migrate_m1_db_scope_first_with_fault, restore_encrypted_backup, serve, verify_encrypted_backup,
};

fn run_git(dir: &Path, empty_cfg: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", empty_cfg)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Wovra Test")
        .env("GIT_AUTHOR_EMAIL", "test@wovra.local")
        .env("GIT_COMMITTER_NAME", "Wovra Test")
        .env("GIT_COMMITTER_EMAIL", "test@wovra.local")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .output()
        .expect("spawn git");
    assert!(out.status.success(), "git {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Builds a real self-contained git bundle with one commit in `object_format` (`"sha1"` or `"sha256"`)
/// and returns `(commit_sha, tree_sha, bytes)`.
fn make_single_commit_bundle_with_format(
    files: &[(&str, &str)],
    object_format: &str,
) -> (String, String, Vec<u8>) {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let cfg = tmp.path().join("empty.gitconfig");
    fs::write(&cfg, b"").unwrap();
    let fmt_flag = format!("--object-format={object_format}");
    run_git(&repo, &cfg, &["init", "--quiet", &fmt_flag]);
    for (rel, body) in files {
        let p = repo.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    }
    run_git(&repo, &cfg, &["add", "."]);
    run_git(&repo, &cfg, &["commit", "--quiet", "-m", "candidate"]);
    let commit = run_git(&repo, &cfg, &["rev-parse", "HEAD"]);
    let tree = run_git(&repo, &cfg, &["rev-parse", "HEAD^{tree}"]);
    let bundle_path = tmp.path().join("cand.bundle");
    run_git(&repo, &cfg, &["bundle", "create", bundle_path.to_str().unwrap(), "HEAD"]);
    let bytes = fs::read(&bundle_path).unwrap();
    (commit, tree, bytes)
}

/// Builds a real self-contained v2 sha1 git bundle with one commit and returns `(commit_sha, tree_sha, bytes)`.
fn make_single_commit_bundle(files: &[(&str, &str)]) -> (String, String, Vec<u8>) {
    make_single_commit_bundle_with_format(files, "sha1")
}

/// Builds a real 2-parent merge commit bundle and returns
/// `(base_sha, p1_sha, p2_sha, merge_sha, merge_tree_sha, bundle_bytes)`.
fn make_merge_commit_bundle() -> (String, String, String, String, String, Vec<u8>) {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let cfg = tmp.path().join("empty.gitconfig");
    fs::write(&cfg, b"").unwrap();
    run_git(&repo, &cfg, &["init", "--quiet"]);
    fs::write(repo.join("base.txt"), "base\n").unwrap();
    run_git(&repo, &cfg, &["add", "."]);
    run_git(&repo, &cfg, &["commit", "--quiet", "-m", "base"]);
    let base = run_git(&repo, &cfg, &["rev-parse", "HEAD"]);

    run_git(&repo, &cfg, &["checkout", "--quiet", "-b", "branch-a"]);
    fs::write(repo.join("a.txt"), "from-a\n").unwrap();
    run_git(&repo, &cfg, &["add", "."]);
    run_git(&repo, &cfg, &["commit", "--quiet", "-m", "p1"]);
    let p1 = run_git(&repo, &cfg, &["rev-parse", "HEAD"]);

    run_git(&repo, &cfg, &["checkout", "--quiet", "-b", "branch-b", &base]);
    fs::write(repo.join("b.txt"), "from-b\n").unwrap();
    run_git(&repo, &cfg, &["add", "."]);
    run_git(&repo, &cfg, &["commit", "--quiet", "-m", "p2"]);
    let p2 = run_git(&repo, &cfg, &["rev-parse", "HEAD"]);

    run_git(&repo, &cfg, &["checkout", "--quiet", "branch-a"]);
    run_git(&repo, &cfg, &["merge", "--quiet", "--no-ff", "branch-b", "-m", "compose"]);
    let merge_sha = run_git(&repo, &cfg, &["rev-parse", "HEAD"]);
    let merge_tree = run_git(&repo, &cfg, &["rev-parse", "HEAD^{tree}"]);
    let bundle_path = tmp.path().join("merge.bundle");
    run_git(&repo, &cfg, &["bundle", "create", bundle_path.to_str().unwrap(), "HEAD"]);
    let bytes = fs::read(&bundle_path).unwrap();
    (base, p1, p2, merge_sha, merge_tree, bytes)
}

fn now(ms: u64) -> Now {
    Now { mono_ms: ms, wall_ms: 1_700_000_000_000 + ms }
}

fn device(id: &str, roles: &[Role]) -> Device {
    Device {
        id: id.into(),
        user: "u-1".into(),
        roles: roles.iter().copied().collect(),
        access: Access::All,
        revoked: false,
    }
}

fn workspace(id: &str, home_id: &str) -> Workspace {
    Workspace {
        id: id.into(),
        home_id: home_id.into(),
        epoch: 1,
        mode: HomeMode::Active,
        policy_generation: 1,
        budget_total: 1000,
        budget_reserved: 0,
        budget_spent: 0,
        next_queue_no: 1,
        next_approval_no: 1,
        limits: Limits::default(),
    }
}

fn init_home(dir: &Path, ws_id: &str, home_id: &str, devices: Vec<Device>) -> HomeDb {
    let mut db = HomeDb::open(dir, Durability::Off).expect("open home");
    db.handle(&Input::Init { workspace: Box::new(workspace(ws_id, home_id)), devices }, now(10))
        .expect("init home");
    // Write minimal dummy PKI trust root so encrypted backups can run.
    let pki = dir.join("pki");
    fs::create_dir_all(&pki).unwrap();
    for name in ["ca.crt", "ca.key", "home.crt", "home.key"] {
        fs::write(pki.join(name), format!("dummy-{name}")).unwrap();
    }
    db
}

fn make_cmd(workspace_id: &str, device_id: &str, cmd_id: &str, kind: CmdKind) -> Input {
    let frame = freeze_command(cmd_id, kind).unwrap();
    Input::Message {
        from: Identity { workspace: workspace_id.into(), device: device_id.into() },
        body: Body::Command(frame),
    }
}

fn put_json_obj(db: &mut HomeDb, kind: ObjectKind, v: &serde_json::Value) -> String {
    let bytes = serde_json::to_vec(v).unwrap();
    let digest = db.objects.put(&bytes).unwrap();
    db.connection()
        .execute(
            "INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)",
            params![digest, bytes.len() as i64],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)",
            params![digest, kind.as_str()],
        )
        .unwrap();
    digest
}

fn put_raw_obj(db: &mut HomeDb, kind: ObjectKind, bytes: &[u8]) -> String {
    let digest = db.objects.put(bytes).unwrap();
    db.connection()
        .execute(
            "INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)",
            params![digest, bytes.len() as i64],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)",
            params![digest, kind.as_str()],
        )
        .unwrap();
    digest
}

fn make_task(
    task_id: &str,
    session: &str,
    rev: u64,
    state: TaskState,
    input: String,
    manifest: String,
    executor: &str,
) -> Task {
    Task {
        id: task_id.into(),
        rev,
        barrier: rev,
        state,
        reason: String::new(),
        session: session.into(),
        creator: executor.into(),
        submit_command: format!("cmd-{task_id}"),
        input,
        base: String::new(),
        needs: vec![],
        pinned_runner: Some(executor.into()),
        retry_safe: false,
        reserved: 0,
        fence: 1,
        active_attempt: None,
        last_attempt: Some(format!("att-{task_id}")),
        unproven: BTreeSet::new(),
        auto_retries: 0,
        cancel_requested: false,
        pause_requested: false,
        needs_review: false,
        checkpoint: String::new(),
        manifest,
        queue_no: 1,
        next_input: 1,
        inputs_read: 0,
    }
}

fn insert_verifying_task(db: &mut HomeDb, task_id: &str, session: &str, executor: &str) -> (String, String) {
    let (host_id, host_binding_gen) = db
        .device_host(executor)
        .unwrap()
        .map(|binding| (binding.host_id, binding.binding_gen))
        .unwrap_or_default();
    let input_obj = put_json_obj(
        db,
        ObjectKind::M3TaskPayload,
        &json!({ "verify_cmd": "cargo test", "allowed_paths": ["src/"], "history_access": true }),
    );
    let manifest_obj = put_json_obj(
        db,
        ObjectKind::ArtifactManifest,
        &json!({
            "handoff_kind": "git_bundle",
            "changed_files": ["src/lib.rs"],
            "result_commit": "0123456789abcdef0123456789abcdef01234567",
            "tree_sha": "fedcba9876543210fedcba9876543210fedcba98"
        }),
    );
    let task = make_task(
        task_id,
        session,
        3,
        TaskState::Verifying,
        input_obj.clone(),
        manifest_obj.clone(),
        executor,
    );
    db.connection()
        .execute(
            "INSERT INTO task (id, rev, state, body) VALUES (?1, ?2, ?3, ?4)",
            params![task_id, 3i64, TaskState::Verifying as i32, serde_json::to_string(&task).unwrap()],
        )
        .unwrap();
    let att = Attempt {
        id: format!("att-{task_id}"),
        task: task_id.into(),
        runner: executor.into(),
        epoch: 1,
        fence: 1,
        phase: Phase::Closed,
        closed: None,
        expires_at: 0,
        through_chunk: 0,
        evidence: v1::ProcessEvidence::Stopped,
        manifest: manifest_obj.clone(),
        started: true,
        operator_isolated: false,
        inputs: Default::default(),
        host_id,
        host_binding_gen,
    };
    db.connection()
        .execute(
            "INSERT INTO attempt (id, task, body) VALUES (?1, ?2, ?3)",
            params![att.id, task_id, serde_json::to_string(&att).unwrap()],
        )
        .unwrap();
    (input_obj, manifest_obj)
}

fn scan_bytes_for_needle(paths: &[std::path::PathBuf], needle: &[u8]) -> usize {
    let mut hits = 0;
    for p in paths {
        if let Ok(bytes) = fs::read(p) {
            hits += bytes.windows(needle.len()).filter(|w| *w == needle).count();
        }
    }
    hits
}

// ============================================================================
// 1. Split schema versions & v1 -> v2 migration
// ============================================================================

#[test]
fn split_schema_versions_and_v1_migration_quarantines_unprovable_rows() {
    assert_eq!(HOME_SCHEMA_VERSION, 3);
    assert_eq!(RUNNER_SCHEMA_VERSION, 2);
    assert_eq!(REPLICA_SCHEMA_VERSION, 10);
    assert_eq!(PRIVATE_SCHEMA_VERSION, 1);

    // Build a genuine v1 HomeDb directly with SQLite and user_version = 1.
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let objects = wovra_store::ObjectStore::open(dir.join("objects")).unwrap();

    let payload_bytes = serde_json::to_vec(&json!({
        "verify_cmd": "cargo test",
        "allowed_paths": ["src/app.rs"],
        "history_access": true
    }))
    .unwrap();
    let payload_sha = objects.put(&payload_bytes).unwrap();
    let manifest_bytes = serde_json::to_vec(&json!({ "changed_files": ["src/app.rs"] })).unwrap();
    let manifest_sha = objects.put(&manifest_bytes).unwrap();

    {
        let conn = Connection::open(dir.join("home.db")).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE workspace (id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL);
             CREATE TABLE device (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE feed (name TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE event (id INTEGER PRIMARY KEY, feed TEXT NOT NULL, seq INTEGER NOT NULL, at_ms INTEGER NOT NULL, body BLOB NOT NULL);
             CREATE UNIQUE INDEX event_pos ON event (feed, seq);
             CREATE TABLE item (feed TEXT NOT NULL, key TEXT NOT NULL, seq INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY (feed, key)) WITHOUT ROWID;
             CREATE TABLE block (id INTEGER PRIMARY KEY, session TEXT NOT NULL, ord INTEGER NOT NULL, block_id TEXT NOT NULL UNIQUE, rev INTEGER NOT NULL, author INTEGER NOT NULL, attempt TEXT, sealed INTEGER NOT NULL, deleted INTEGER NOT NULL, len INTEGER NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0, text TEXT NOT NULL DEFAULT '');
             CREATE TABLE task (id TEXT PRIMARY KEY, rev INTEGER NOT NULL, state INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE attempt (id TEXT PRIMARY KEY, task TEXT NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE approval (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE effect (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE cancel_mark (body TEXT PRIMARY KEY) WITHOUT ROWID;
             CREATE TABLE input (task TEXT NOT NULL, no INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (task, no)) WITHOUT ROWID;
             CREATE TABLE chunk (attempt TEXT NOT NULL, no INTEGER NOT NULL, digest BLOB NOT NULL, PRIMARY KEY (attempt, no)) WITHOUT ROWID;
             CREATE TABLE receipt (device TEXT NOT NULL, command_id TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (device, command_id)) WITHOUT ROWID;
             CREATE TABLE object (digest TEXT PRIMARY KEY, size INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE quarantine (attempt TEXT PRIMARY KEY, manifest TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE m3_verification_assignment (
               task_id TEXT PRIMARY KEY,
               attempt_id TEXT NOT NULL DEFAULT '',
               rev INTEGER NOT NULL,
               executor_device_id TEXT NOT NULL,
               manifest_digest TEXT NOT NULL,
               assigned_verifier_device_id TEXT,
               assignment_id TEXT NOT NULL DEFAULT '',
               dispatched_at_ms INTEGER NOT NULL DEFAULT 0,
               evidence_json TEXT NOT NULL DEFAULT '{}'
             ) WITHOUT ROWID;
             PRAGMA user_version = 1;",
        )
        .unwrap();

        let ws = workspace("ws-v1", "home-v1");
        conn.execute("INSERT INTO workspace VALUES (1, ?1)", [serde_json::to_string(&ws).unwrap()]).unwrap();
        // Two Execute devices -> an unassigned row with NULL verifier cannot be proved never-dispatched!
        for d in [
            device("exec-1", &[Role::Execute, Role::Read, Role::Submit, Role::Manage]),
            device("ver-2", &[Role::Execute, Role::Read]),
        ] {
            conn.execute(
                "INSERT INTO device VALUES (?1, ?2)",
                [d.id.clone(), serde_json::to_string(&d).unwrap()],
            )
            .unwrap();
        }

        for tid in ["task-dispatched", "task-reset-unprovable"] {
            let t = make_task(
                tid,
                "sess-1",
                2,
                TaskState::Verifying,
                payload_sha.clone(),
                manifest_sha.clone(),
                "exec-1",
            );
            conn.execute(
                "INSERT INTO task (id, rev, state, body) VALUES (?1, 2, ?2, ?3)",
                params![tid, TaskState::Verifying as i32, serde_json::to_string(&t).unwrap()],
            )
            .unwrap();
        }

        // Row A: dispatched with valid verifier + assignment_id -> must become stop_pending + slot + lock.
        conn.execute(
            "INSERT INTO m3_verification_assignment VALUES ('task-dispatched', 'att-task-dispatched', 2, 'exec-1', ?1, 'ver-2', 'asgn-v1-1', 1000, '{}')",
            [&manifest_sha],
        )
        .unwrap();
        // Row B: NULL verifier + empty assignment_id (unprovable reset row) -> must be quarantined!
        conn.execute(
            "INSERT INTO m3_verification_assignment VALUES ('task-reset-unprovable', 'att-task-reset-unprovable', 2, 'exec-1', ?1, NULL, '', 0, '{}')",
            [&manifest_sha],
        )
        .unwrap();
    }

    // Opening with HomeDb triggers forward v1 -> v2 migration!
    let db = HomeDb::open(dir, Durability::Off).expect("v1 -> v2 migration should succeed");
    assert!(dir.join("home.db.v1-copy").exists(), "pre-migration backup must exist");
    let ver: i64 = db.connection().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(ver, HOME_SCHEMA_VERSION);

    // Row A migrated to stop_pending with retained occupancy and path lock.
    let stops = db.unproven_stops().unwrap();
    assert_eq!(stops.len(), 1);
    assert_eq!(stops[0].assignment_id, "asgn-v1-1");
    assert_eq!(stops[0].verifier_device_id, "ver-2");
    assert_eq!(db.runner_occupancy("ver-2").unwrap(), 1);

    // Row B was quarantined (NOT assigned a fabricated verifier!), task moved to Reconciling, and holds lock.
    let quarantined = db.migration_quarantine().unwrap();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].0, "task-reset-unprovable");
    assert_eq!(quarantined[0].1, "dispatch_unprovable");
    assert_eq!(db.state().tasks["task-reset-unprovable"].state, TaskState::Reconciling);
    assert!(db.path_locks().unwrap().iter().any(|l| l.holder_id == "task-reset-unprovable"));

    // Newer schema version fails closed.
    drop(db);
    {
        let conn = Connection::open(dir.join("home.db")).unwrap();
        conn.pragma_update(None, "user_version", HOME_SCHEMA_VERSION + 1).unwrap();
    }
    let err = HomeDb::open(dir, Durability::Off).err().expect("newer schema must fail");
    assert!(matches!(
        err,
        StoreError::NewerSchema { found, supported }
            if found == HOME_SCHEMA_VERSION + 1 && supported == HOME_SCHEMA_VERSION
    ));
}

/// Whatever a backup is restored as, devices have to be able to connect to it.
#[test]
fn a_backup_is_only_restored_under_a_name_a_home_can_have() {
    let tmp = TempDir::new().unwrap();
    let backup = tmp.path().join("home.wovrabk");
    let db = init_home(&tmp.path().join("old"), "ws", "home-old", vec![device("mgr", &[Role::Manage])]);
    create_encrypted_backup(&db, &backup, "a passphrase").unwrap();
    let long = |n| "h".repeat(n);
    let bad = [
        "".into(),
        "  ".into(),
        "home\n1".into(),
        "home\u{7f}".into(),
        "Zuhause 2".into(),
        "家".into(),
        long(65),
        long(257),
    ];
    for id in bad {
        let target = tmp.path().join("bad");
        let e = restore_encrypted_backup(&backup, "a passphrase", &target, &id, now(1)).err().unwrap();
        assert!(e.to_string().contains("ERR_HOME_ID_INVALID"), "{id:?}: {e}");
        assert!(!target.exists(), "{id:?}");
    }
    for (i, id) in ["restored".into(), "Zuhause_2".into(), long(64)].into_iter().enumerate() {
        let target = tmp.path().join(format!("good-{i}"));
        drop(restore_encrypted_backup(&backup, "a passphrase", &target, &id, now(1)).unwrap());
        let lineage = wovra_store::home_lineage(&target.join("home.db")).unwrap().unwrap();
        assert_eq!(lineage.workspace_id.as_deref(), Some("ws"));
        assert_eq!(lineage.home_ids, [id, "home-old".to_owned()]);
    }
}

/// When a device was revoked is on record for good, also if an earlier build of the same schema
/// version revoked it, and whatever that build did not know about its relay ticket stays unknown.
#[test]
fn a_first_revocation_keeps_its_generation_across_other_revocations_and_an_upgrade() {
    let tmp = TempDir::new().unwrap();
    let devices = ["mgr", "phone", "tablet", "watch"].map(|id| device(id, &[Role::Read, Role::Manage]));
    let mut db = init_home(tmp.path(), "ws", "home", devices.to_vec());
    let revoke = |db: &mut HomeDb, id: &str| {
        let kind = CmdKind::RevokeDevice(v1::RevokeDevice { device: id.into() });
        db.handle(&make_cmd("ws", "mgr", &format!("revoke-{id}"), kind), now(20)).unwrap();
        db.state().ws().policy_generation
    };
    let phone = revoke(&mut db, "phone");
    let tablet = revoke(&mut db, "tablet");
    assert!(tablet > phone);
    let expected = |db: &HomeDb| {
        let all = db.device_records().unwrap();
        let of = |id: &str| all.iter().find(|d| d.device_id == id).unwrap().clone();
        let generations = ["mgr", "phone", "tablet", "watch"].map(|id| of(id).revoked_generation);
        assert_eq!(generations, [None, Some(phone), Some(tablet), None]);
        of("phone").relays
    };
    assert!(expected(&db).is_empty());

    // As an earlier build left it: a ticket, and nothing about relays or generations.
    db.connection()
        .execute_batch(
            "INSERT INTO home_relay_ticket VALUES ('home', 'ticket', 'phone', '{}'), ('home', 'offer', NULL, '{}');
             DROP TABLE home_ticket_relay; DROP TABLE home_device_revocation;",
        )
        .unwrap();
    drop(db);
    let unknown = vec![TicketRelay { relay_url: None, confirmed_generation: None }];
    let read = wovra_store::home_device_records(tmp.path()).unwrap().unwrap();
    assert_eq!(read.iter().find(|d| d.device_id == "phone").unwrap().relays, unknown);
    for _ in 0..2 {
        let mut db = HomeDb::open(tmp.path(), Durability::Off).unwrap();
        assert_eq!(expected(&db), unknown);
        // Nobody can confirm in the place of a relay that is not known.
        db.relay_confirmed_revoked("wss://other", &["ticket".into()], tablet).unwrap();
        assert_eq!(expected(&db), unknown);
        let markers: i64 =
            db.connection().query_row("SELECT count(*) FROM home_ticket_relay", [], |r| r.get(0)).unwrap();
        assert_eq!(markers, 1, "an offer nobody took is no ticket of a device");
    }

    // What a relay confirmed before the revocation is replaced, what it confirmed since is kept.
    let mut db = HomeDb::open(tmp.path(), Durability::Off).unwrap();
    db.connection()
        .execute("INSERT INTO home_ticket_relay VALUES ('home', 'ticket', 'wss://a', ?1)", [phone as i64 - 1])
        .unwrap();
    for generation in [phone, tablet] {
        db.relay_confirmed_revoked("wss://a", &["ticket".into()], generation).unwrap();
        assert_eq!(expected(&db)[1].confirmed_generation, Some(phone));
    }
}

#[test]
fn runner_db_v2_tombstones_and_reports_persist_across_restart() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("runner.db");
    {
        let mut rdb = RunnerDb::open(&path, "runner-1", Durability::Off).unwrap();
        assert!(!rdb.is_closed("asgn-1").unwrap());
        rdb.close_assignment("asgn-1", 100).unwrap();
        assert!(rdb.is_closed("asgn-1").unwrap());
        rdb.save_report("asgn-2", &[7u8; 32], r#"{"outcome":"passed"}"#).unwrap();
        assert_eq!(rdb.pending_reports().unwrap().len(), 1);
    }
    {
        let mut rdb = RunnerDb::open(&path, "runner-1", Durability::Off).unwrap();
        assert!(rdb.is_closed("asgn-1").unwrap());
        let reports = rdb.pending_reports().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].0, "asgn-2");
        rdb.report_answered("asgn-2").unwrap();
        assert!(rdb.pending_reports().unwrap().is_empty());
    }
}

// ============================================================================
// 2. Unified verification_job, strict expiry, persistent UnprovenStop, trust & triggers
// ============================================================================

#[test]
fn verification_job_all_four_kinds_strict_expiry_and_stop_pending() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        tmp.path(),
        "ws-1",
        "home-1",
        vec![
            device("exec-1", &[Role::Execute, Role::Read, Role::Submit, Role::Manage]),
            device("ver-1", &[Role::Execute, Role::Read]),
        ],
    );
    // Bind two distinct physical hosts (Home-issued host_ids).
    let fp1 = host_fingerprint("ws-1", "home-1", "macos", "machine-aaa");
    let fp2 = host_fingerprint("ws-1", "home-1", "macos", "machine-bbb");
    let h1 = db
        .bind_device_host(
            "exec-1",
            &fp1,
            &HostChoice::New { label: "mac-a".into(), os_family: "macos".into() },
            "op",
            now(10),
        )
        .unwrap()
        .expect("bind h1");
    let h2 = db
        .bind_device_host(
            "ver-1",
            &fp2,
            &HostChoice::New { label: "mac-b".into(), os_family: "macos".into() },
            "op",
            now(11),
        )
        .unwrap()
        .expect("bind h2");
    assert_ne!(h1.host_id, h2.host_id);
    assert!(!db.workspace_policy().unwrap().allow_single_host_self_verify);
    assert!(VerificationTrust::IndependentVerified > VerificationTrust::SelfVerifiedSingleHost);

    let (_in_obj, manifest_obj) = insert_verifying_task(&mut db, "task-1", "sess-1", "exec-1");
    let baseline_commit = "1111111111111111111111111111111111111111";
    let template_digest = "22".repeat(32);
    let baseline_obj =
        put_json_obj(&mut db, ObjectKind::BaselineManifest, &json!({ "baseline_commit": baseline_commit }));
    // Reload HomeDb so in-memory HomeState sees task-1 and att-task-1.
    drop(db);
    let mut db = HomeDb::open(tmp.path(), Durability::Off).unwrap();
    let job_input_json = json!({
        "artifact_manifest_sha256": manifest_obj,
        "baseline_manifest_sha256": baseline_obj,
        "baseline_commit": baseline_commit,
        "template_digest": template_digest
    });

    // Create NodeVerify job.
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-node-1".into(),
            job_kind: VerificationJobKind::NodeVerify,
            graph_id: None,
            graph_version: None,
            node_id: None,
            task_publish_key: None,
            task_id: Some("task-1".into()),
            attempt_id: Some("att-task-1".into()),
            task_rev: Some(3),
            manifest_digest: Some(manifest_obj.clone()),
            integration_gen: None,
            input: job_input_json.clone(),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["src/lib.rs".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(20),
    )
    .unwrap()
    .expect("create node_verify");

    // Also verify ComposeBaseline, BuildCandidate, and IntegrateGraph job creation works!
    let plan_obj = put_json_obj(&mut db, ObjectKind::GraphPlan, &json!({ "nodes": ["n1"] }));
    db.connection()
        .execute(
            "INSERT INTO task_graph (graph_id, session, graph_version, buddy_id, project_id, rev, state, parent_budget_id, repo_id, publisher_device_id, target_branch, expected_target_sha, integration_gen, trust, body)
             VALUES ('g-1', 'sess-1', 1, 'b-1', 'p-1', 1, 5, 'pb-1', 'repo-1', 'exec-1', 'main', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 2, '{}')",
            [],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO graph_plan (graph_id, graph_version, plan_digest, plan_object, created_at_ms)
             VALUES ('g-1', 1, zeroblob(32), ?1, 10)",
            [&plan_obj],
        )
        .unwrap();
    for (jid, kind, igen) in [
        ("job-compose-1", VerificationJobKind::ComposeBaseline, None),
        ("job-build-1", VerificationJobKind::BuildCandidate, Some(1)),
        ("job-integrate-1", VerificationJobKind::IntegrateGraph, Some(1)),
    ] {
        db.create_verification_job(
            &NewVerificationJob {
                job_id: jid.into(),
                job_kind: kind,
                graph_id: Some("g-1".into()),
                graph_version: Some(1),
                node_id: (kind == VerificationJobKind::ComposeBaseline).then(|| "n1".into()),
                task_publish_key: None,
                task_id: None,
                attempt_id: None,
                task_rev: None,
                manifest_digest: None,
                integration_gen: igen,
                input: job_input_json.clone(),
                repo_id: "repo-1".into(),
                allowed_paths: vec!["src/other.rs".into()],
                upstream_devices: vec!["exec-1".into()],
            },
            now(25),
        )
        .unwrap()
        .expect("create graph job");
    }

    // Attempting self-verify on exec-1 while allow_single_host_self_verify == false MUST be refused!
    let single_mac = vec![OnlineVerifier {
        device_id: "exec-1".into(),
        is_mac: true,
        can_verify: true,
        toolchain_ok: true,
    }];
    let self_refused = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-node-1".into(),
                verifier_device_id: "exec-1".into(),
                ttl_ms: 100,
                runner_slots: 4,
                online: single_mac,
                mac_toolchain_digest: Some("11".repeat(32)),
            },
            now(90),
        )
        .unwrap();
    assert!(matches!(
        self_refused,
        Err(JobRefusal::NoIndependentVerifier | JobRefusal::SelfVerifyForbidden(_))
    ));

    // Dispatch NodeVerify to independent verifier ver-1 with TTL 100ms (expires_at_mono = 200).
    let verifiers = vec![
        OnlineVerifier { device_id: "exec-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
        OnlineVerifier { device_id: "ver-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
    ];
    let lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-node-1".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 100,
                runner_slots: 4,
                online: verifiers.clone(),
                mac_toolchain_digest: None,
            },
            now(100),
        )
        .unwrap()
        .expect("dispatch");
    assert_eq!(lease.expires_at_mono, 200);
    assert_eq!(lease.trust, VerificationTrust::IndependentVerified);

    let id = lease.identity.clone();
    let facts = VerifierFacts {
        workdir_nonce: lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: verifiers.clone(),
    };

    // Claim before expiry (now = 120 < 200).
    db.claim_verification_job(&id, "ver-1", &facts, now(120)).unwrap().expect("claim");

    // Authorize object before expiry succeeds; unknown object is denied.
    assert_eq!(
        db.authorize_job_object(&id, "ver-1", &manifest_obj, now(150)).unwrap().unwrap(),
        ObjectKind::ArtifactManifest
    );
    assert!(matches!(
        db.authorize_job_object(&id, "ver-1", &"f".repeat(64), now(150)).unwrap(),
        Err(JobRefusal::PermissionDenied(_))
    ));

    // Renew strictly BEFORE expiry (199 < 200) extends deadline to 299.
    assert_eq!(
        db.renew_verification_job(&id, "ver-1", 100, now(199)).unwrap(),
        JobRenewOutcome::Renewed { expires_at_mono: 299 }
    );

    // Renew AT EXACT expiry boundary (now_mono == expires_at_mono == 299) MUST FAIL as AssignmentStale
    // and immediately seal into verification_job_stop_pending!
    let stale = db.renew_verification_job(&id, "ver-1", 100, now(299)).unwrap();
    assert!(matches!(stale, JobRenewOutcome::AssignmentStale { .. }));

    // Reopen HomeDb to verify UnprovenStop, runner_slot, and path_lock persist across Home restart!
    drop(db);
    let mut db = HomeDb::open(tmp.path(), Durability::Off).unwrap();
    assert_eq!(db.unproven_stops().unwrap().len(), 1);
    assert_eq!(db.runner_occupancy("ver-1").unwrap(), 1);
    assert!(db.path_locks().unwrap().iter().any(|l| l.holder_id == "job-node-1"));

    // SQL trigger blocks deleting runner_slot while stop is unproven!
    assert!(
        db.connection()
            .execute("DELETE FROM runner_slot WHERE instance_id = ?1", [&id.assignment_id])
            .is_err()
    );

    // Claimed assignment CANNOT release with NeverStarted; Indeterminate keeps it unproven.
    assert_eq!(
        db.release_verification_job(
            &id.assignment_id,
            id.job_gen,
            "ver-1",
            ReleaseEvidence::NeverStarted,
            now(310)
        )
        .unwrap(),
        ReleaseOutcome::StillUnproven
    );
    assert_eq!(
        db.release_verification_job(
            &id.assignment_id,
            id.job_gen,
            "ver-1",
            ReleaseEvidence::Indeterminate,
            now(315)
        )
        .unwrap(),
        ReleaseOutcome::StillUnproven
    );

    // Closed assignment releases cleanly with Stopped -> frees slot & locks, idempotent on replay!
    assert_eq!(
        db.release_verification_job(
            &id.assignment_id,
            id.job_gen,
            "ver-1",
            ReleaseEvidence::Stopped,
            now(320)
        )
        .unwrap(),
        ReleaseOutcome::Freed { settled: false }
    );
    assert_eq!(
        db.release_verification_job(
            &id.assignment_id,
            id.job_gen,
            "ver-1",
            ReleaseEvidence::Stopped,
            now(325)
        )
        .unwrap(),
        ReleaseOutcome::AlreadyFreed
    );
    assert!(db.unproven_stops().unwrap().is_empty());
    assert_eq!(db.runner_occupancy("ver-1").unwrap(), 0);

    // Separate redispatch cleanly bumps job_gen to 2!
    let next_gen = db.requeue_verification_job("job-node-1").unwrap().expect("requeue");
    assert_eq!(next_gen, 2);

    let lease2 = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-node-1".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: verifiers.clone(),
                mac_toolchain_digest: None,
            },
            now(400),
        )
        .unwrap()
        .expect("dispatch gen 2");
    assert_eq!(lease2.identity.job_gen, 2);
    let id2 = lease2.identity.clone();
    let facts2 = VerifierFacts {
        workdir_nonce: lease2.workdir_nonce.clone(),
        toolchain_digest: None,
        online: verifiers.clone(),
    };
    db.claim_verification_job(&id2, "ver-1", &facts2, now(410)).unwrap().expect("claim gen 2");

    // Upload verify log and submit first report.
    let log_sha = db
        .commit_job_upload(&id2, "ver-1", ObjectKind::VerifyLog, b"all tests passed", now(420))
        .unwrap()
        .expect("upload log");
    let res_val = json!({
        "passed": true,
        "exit_code": 0,
        "result_commit": "0123456789abcdef0123456789abcdef01234567",
        "tree_sha": "fedcba9876543210fedcba9876543210fedcba98",
        "baseline_commit": baseline_commit,
        "template_digest": template_digest,
        "log_object_sha256": log_sha
    });
    let res_digest = hex(&job_result_digest(&res_val).unwrap());
    let report = JobReport {
        result: res_val,
        result_digest: res_digest.clone(),
        exit_evidence: ReleaseEvidence::Stopped,
        facts: facts2,
    };
    let ack1 = db.report_verification_job(&id2, "ver-1", &report, now(430)).unwrap().expect("first report");
    assert!(!ack1.replayed);
    assert!(ack1.settled);
    assert_eq!(db.verification_job("job-node-1").unwrap().unwrap().state, VerificationJobState::Settled);
    assert_eq!(
        db.verification_receipt_trust(&id2.assignment_id).unwrap(),
        Some(VerificationTrust::IndependentVerified)
    );

    // Idempotent ReportAck replay even after expiry time (now = 999999) succeeds without altering state!
    let ack2 = db.report_verification_job(&id2, "ver-1", &report, now(999_999)).unwrap().expect("replay ack");
    assert!(ack2.replayed);
    assert_eq!(ack2.result_digest, res_digest);

    // Late submission from old expired gen-1 assignment is refused (isolated from gen-2 ack replay!).
    let late = db.report_verification_job(&id, "ver-1", &report, now(999_999)).unwrap();
    assert!(matches!(late, Err(JobRefusal::AssignmentStale { .. })));
}

#[test]
fn task_publish_immutability_and_graph_exclusion_triggers() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        tmp.path(),
        "ws-trig",
        "home-trig",
        vec![device("dev-1", &[Role::Execute, Role::Manage, Role::Read, Role::Submit])],
    );
    let _ = insert_verifying_task(&mut db, "t-standalone", "sess-1", "dev-1");
    let _ = insert_verifying_task(&mut db, "t-graph", "sess-1", "dev-1");
    let plan_obj = put_json_obj(&mut db, ObjectKind::GraphPlan, &json!({}));

    let conn = db.connection();
    conn.execute(
        "INSERT INTO task_graph VALUES ('g-1', 'sess-1', 1, 'b-1', 'p-1', 1, 1, 'pb-1', 'repo-1', 'dev-1', 'main', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 0, '{}')",
        [],
    )
    .unwrap();
    conn.execute("INSERT INTO graph_plan VALUES ('g-1', 1, zeroblob(32), ?1, 10)", [&plan_obj]).unwrap();

    // Register t-standalone in task_publish.
    conn.execute(
        "INSERT INTO task_publish (task_publish_key, task_id, repo_id, publisher_device_id, target_branch, expected_target_sha, integration_gen)
         VALUES ('tp-1', 't-standalone', 'repo-1', 'dev-1', 'main', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1)",
        [],
    )
    .unwrap();

    // BEFORE UPDATE trigger forbids changing subject identity columns!
    assert!(
        conn.execute("UPDATE task_publish SET target_branch = 'other' WHERE task_publish_key = 'tp-1'", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE task_publish SET repo_id = 'repo-2' WHERE task_publish_key = 'tp-1'", [])
            .is_err()
    );

    // Standalone task CANNOT join graph_node!
    assert!(
        conn.execute(
            "INSERT INTO graph_node (graph_id, graph_version, node_id, execution_generation, is_current, task_id, reused_from_task_id, node_spec_digest, upstream_digest, effective_policy_digest, trust, body)
             VALUES ('g-1', 1, 'n1', 1, 1, 't-standalone', NULL, zeroblob(32), zeroblob(32), zeroblob(32), 0, '{}')",
            [],
        )
        .is_err()
    );

    // Register t-graph in graph_node -> CANNOT insert into task_publish!
    conn.execute(
        "INSERT INTO graph_node (graph_id, graph_version, node_id, execution_generation, is_current, task_id, reused_from_task_id, node_spec_digest, upstream_digest, effective_policy_digest, trust, body)
         VALUES ('g-1', 1, 'n1', 1, 1, 't-graph', NULL, zeroblob(32), zeroblob(32), zeroblob(32), 0, '{}')",
        [],
    )
    .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO task_publish (task_publish_key, task_id, repo_id, publisher_device_id, target_branch, expected_target_sha, integration_gen)
             VALUES ('tp-2', 't-graph', 'repo-1', 'dev-1', 'main', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1)",
            [],
        )
        .is_err()
    );
}

// ============================================================================
// 3. Extended ObjectKind, recursive backup closure, cycle detection, GC pinning & restore refusal
// ============================================================================

#[test]
fn recursive_object_closure_traversal_gc_pinning_and_restore_refusal() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let mut db = init_home(
        &home_dir,
        "ws-obj",
        "home-obj",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Execute, Role::Submit])],
    );

    // Build a deep multi-hop graph where M3TaskPayload is NO LONGER a leaf!
    let leaf_raw = put_raw_obj(&mut db, ObjectKind::RawBlob, b"restricted-file-bytes");
    let restricted_manifest = put_json_obj(
        &mut db,
        ObjectKind::RestrictedSnapshotManifest,
        &json!({ "entries": [{ "path": "a.txt", "object_sha256": leaf_raw }] }),
    );
    let art_manifest = put_json_obj(
        &mut db,
        ObjectKind::ArtifactManifest,
        &json!({ "handoff_kind": "restricted_snapshot", "bundle_or_patch_object": restricted_manifest }),
    );
    let root_bundle = put_raw_obj(&mut db, ObjectKind::RootBundle, b"git-root-bundle-bytes");
    let baseline = put_json_obj(
        &mut db,
        ObjectKind::BaselineManifest,
        &json!({
            "root_bundle_sha256": root_bundle,
            "upstream_artifacts": [{ "artifact_manifest_sha256": art_manifest }]
        }),
    );
    let verify_log = put_raw_obj(&mut db, ObjectKind::VerifyLog, b"verify-log-output");
    let candidate = put_raw_obj(&mut db, ObjectKind::CandidateBundle, b"candidate-bundle");
    let int_diff = put_raw_obj(&mut db, ObjectKind::IntegrationDiff, b"integration-diff");
    let job_res = put_json_obj(
        &mut db,
        ObjectKind::VerificationJobResult,
        &json!({
            "log_object_sha256": verify_log,
            "candidate_bundle_sha256": candidate,
            "diff_object_sha256": int_diff
        }),
    );
    let m3_payload = put_json_obj(
        &mut db,
        ObjectKind::M3TaskPayload,
        &json!({
            "baseline_manifest_sha256": baseline,
            "input_objects": [{ "kind": "verification_job_result", "sha256": job_res }]
        }),
    );

    // Attach m3_payload as task.input root.
    let task =
        make_task("t-deep", "sess-1", 1, TaskState::Succeeded, m3_payload.clone(), String::new(), "mgr-1");
    db.connection()
        .execute(
            "INSERT INTO task (id, rev, state, body) VALUES ('t-deep', 1, 8, ?1)",
            [serde_json::to_string(&task).unwrap()],
        )
        .unwrap();

    // Verify closure discovers EVERY transitive object!
    let closure = collect_recursive_object_closure(db.connection(), &db.objects).unwrap();
    assert!(closure.missing.is_empty());
    assert!(closure.tampered.is_empty());
    for expected in [
        &m3_payload,
        &baseline,
        &root_bundle,
        &art_manifest,
        &restricted_manifest,
        &leaf_raw,
        &job_res,
        &verify_log,
        &candidate,
        &int_diff,
    ] {
        assert!(closure.referenced.contains(expected), "missing {expected} from recursive closure");
    }

    // Also pin a feed_object_ref and an orphan object, verify GC pins feed_object_ref & deletes orphan!
    let pinned_snap_obj = db.objects.put(b"pinned-snapshot-event").unwrap();
    let orphan_obj = db.objects.put(b"unreferenced-orphan").unwrap();
    db.connection()
        .execute(
            "INSERT INTO feed_object_grant (grant_id, source_kind, snapshot_id, device_id, feed, generation, from_seq, to_seq, projection_digest, policy_generation, home_epoch, expires_at_mono)
             VALUES ('g-batch-1', 'batch', NULL, 'mgr-1', 'directory', 1, 1, 2, zeroblob(32), 1, 1, 999999)",
            [],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO feed_object_ref (grant_id, sha256, kind, item_key, seq)
             VALUES ('g-batch-1', ?1, 'snapshot_event', 'task/1', 1)",
            [&pinned_snap_obj],
        )
        .unwrap();

    let far_future_ms = 4_000_000_000_000u64;
    let deleted = db.collect_garbage(far_future_ms, 1000).unwrap();
    assert!(deleted.contains(&orphan_obj), "orphan should be collected");
    assert!(!deleted.contains(&pinned_snap_obj), "feed_object_ref must be pinned during GC");
    assert!(!deleted.contains(&leaf_raw), "deep recursive leaf must be pinned during GC");

    // Create encrypted backup -> succeeds when closure is complete!
    let backup_path = tmp.path().join("backup.wbk");
    let summary = create_encrypted_backup(&db, &backup_path, "secret-pass").unwrap();
    assert!(summary.object_count >= 10);
    let verified = verify_encrypted_backup(&backup_path, "secret-pass").unwrap();
    assert!(verified.ok && verified.can_confirm_isolation);

    // Delete deep leaf object -> backup creation refuses (fail-closed) AND restore refuses activation!
    let leaf_path = db.objects.path(&leaf_raw);
    fs::remove_file(&leaf_path).unwrap();
    assert!(create_encrypted_backup(&db, tmp.path().join("bad.wbk"), "secret-pass").is_err());

    // Restore valid backup, then delete deep leaf in restored dir -> activation must refuse!
    let restored_dir = tmp.path().join("restored");
    let (mut rdb, _, _) =
        restore_encrypted_backup(&backup_path, "secret-pass", &restored_dir, "home-restored", now(100))
            .unwrap();
    fs::remove_file(rdb.objects.path(&leaf_raw)).unwrap();

    let inst = rdb.restore_instance_id().unwrap().expect("restore_instance_id");
    let proof = IsolationProofRecord {
        old_home_id: "home-obj".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": inst, "note": "old host powered off" }).to_string(),
        confirmed_at_ms: 1000,
    };
    rdb.record_isolation_proof_tx(&inst, &proof, false, now(200)).unwrap().expect("proof");
    let rec = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "op".into(), ..Default::default() },
            now(210),
        )
        .unwrap();
    assert!(matches!(rec, Err(RestoreRefusal::ObjectsMissing(missing)) if missing.contains(&leaf_raw)));
}

// ============================================================================
// 4. 3-phase restore persistence, open allowance freeze, and disabled bypass
// ============================================================================

#[test]
fn three_phase_restore_enforces_stages_open_allowance_freeze_and_blocks_bypass() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let mut db = init_home(
        &home_dir,
        "ws-res",
        "home-old",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Submit, Role::Execute])],
    );

    // Seed an open budget allowance (granted=100, settled=30, held=50 => unaccounted remainder=20)
    // and a SENDING effect_v2 so restore MUST freeze & require operator resolution before activation!
    let req_obj = put_json_obj(&mut db, ObjectKind::EffectRequest, &json!({}));
    {
        let conn = db.connection();
        conn.execute(
            "INSERT INTO budget_account (parent_budget_id, device, command_id, pricing_version, limit_units, reserved_units, used_units)
             VALUES ('pb-1', 'mgr-1', 'cmd-b1', 'v1', 100, 100, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO budget_allowance (sub_allowance_id, parent_budget_id, attempt_id, allowance_gen, granted_units, used_units, state)
             VALUES ('sa-1', 'pb-1', 'att-1', 1, 100, 0, 'open')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO budget_request (sub_allowance_id, request_id, held_units, final_units, state)
             VALUES ('sa-1', 'req-settled', 30, 30, 'settled'),
                    ('sa-1', 'req-held', 50, NULL, 'held')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO effect_v2 (effect_id, intent_key, session, task_id, kind, state, send_gen, last_send_gen, params_digest, request_object, rev)
             VALUES ('eff-1', 'ik-1', 'sess-1', NULL, 1, 3, 1, 1, zeroblob(32), ?1, 1)",
            [&req_obj],
        )
        .unwrap();
    }

    let backup_path = tmp.path().join("res.wbk");
    create_encrypted_backup(&db, &backup_path, "pass123").unwrap();
    let restored_dir = tmp.path().join("restored");
    let (mut rdb, _, verify) =
        restore_encrypted_backup(&backup_path, "pass123", &restored_dir, "home-new", now(100)).unwrap();
    assert!(verify.ok);
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);
    assert_eq!(rdb.restore_stage().unwrap(), Some(RestoreStage::RestoredReadOnly));

    let inst = rdb.restore_instance_id().unwrap().expect("restore_instance_id");

    // Direct bypass via HomeDb::handle(ConfirmIsolation) is REFUSED!
    let bypass_cmd = make_cmd(
        "ws-res",
        "mgr-1",
        "cmd-bypass",
        CmdKind::ConfirmIsolation(v1::ConfirmIsolation { evidence: "bypass".into() }),
    );
    let bypass_dec = rdb.handle(&bypass_cmd, now(110)).unwrap();
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);
    assert!(matches!(
        bypass_dec.send.first().map(|(_, b)| b),
        Some(Body::Error(e)) if e.code == v1::ErrorCode::Unsupported as i32
    ));

    // P0 #1: Legacy one-step confirm_isolation_tx is DISABLED on restored Homes (returns Unsupported)!
    let legacy_proof = IsolationProofRecord {
        old_home_id: "home-old".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": inst, "attested_by": "admin" }).to_string(),
        confirmed_at_ms: 112,
    };
    let legacy_cmd = make_cmd(
        "ws-res",
        "mgr-1",
        "cmd-legacy-one-step",
        CmdKind::ConfirmIsolation(v1::ConfirmIsolation {
            evidence: "old_home=home-old;epoch=1;proof=external_attestation:deadbeef".into(),
        }),
    );
    let legacy_dec = rdb.confirm_isolation_tx(&legacy_cmd, &legacy_proof, false, now(112)).unwrap();
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);
    assert!(matches!(
        legacy_dec.send.first().map(|(_, b)| b),
        Some(Body::Error(e)) if e.code == v1::ErrorCode::Unsupported as i32
    ));

    // Activating out of order before proof / reconcile is REFUSED!
    assert!(matches!(
        rdb.activate_restored_home_tx(&inst, "mgr-1", now(115)).unwrap(),
        Err(RestoreRefusal::OutOfOrder(RestoreStage::RestoredReadOnly))
    ));

    // Phase 1: record_isolation_proof_tx (RestoredReadOnly -> RestoredIsolated).
    let proof = IsolationProofRecord {
        old_home_id: "home-old".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": inst, "attested_by": "admin" }).to_string(),
        confirmed_at_ms: 120,
    };
    rdb.record_isolation_proof_tx(&inst, &proof, true, now(120)).unwrap().expect("phase 1 proof");
    assert_eq!(rdb.restore_stage().unwrap(), Some(RestoreStage::RestoredIsolated));
    // Wire mode stays RestoredReadOnly until Phase 3!
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);

    // Activation still refused before reconcile!
    assert!(matches!(
        rdb.activate_restored_home_tx(&inst, "mgr-1", now(125)).unwrap(),
        Err(RestoreRefusal::OutOfOrder(RestoreStage::RestoredIsolated))
    ));

    // Phase 2a: scan freezes open allowance -> cost_unknown & held request -> unknown WITHOUT double-counting!
    let scan = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(130),
        )
        .unwrap()
        .expect("phase 2 scan");
    assert!(!scan.committed);
    assert_eq!(scan.unresolved.len(), 3);
    let billing_req = scan.unresolved.iter().find(|i| i.item_kind == "billing").unwrap();
    assert_eq!(billing_req.max_units, Some(50));
    let billing_rem = scan.unresolved.iter().find(|i| i.item_kind == "billing_allowance").unwrap();
    // 100 - 30 (settled) - 50 (held) = 20! Zero double-charging!
    assert_eq!(billing_rem.max_units, Some(20));

    // Activation still blocked while unresolved items remain!
    assert!(matches!(
        rdb.activate_restored_home_tx(&inst, "mgr-1", now(135)).unwrap(),
        Err(RestoreRefusal::Unresolved(items)) if items.len() == 3
    ));

    // Phase 2b: resolve all blocking items and commit reconcile_stage_committed = 1!
    let mut resolutions = vec![];
    for item in &scan.unresolved {
        let (res, units) = match item.item_kind.as_str() {
            "billing" | "billing_allowance" => (Resolution::ChargedMax, None),
            _ => (Resolution::Absent, None),
        };
        resolutions.push(RestoreResolution {
            item_kind: item.item_kind.clone(),
            item_id: item.item_id.clone(),
            generation_key: item.generation_key.clone(),
            resolution: res,
            evidence: "verified against provider ledger".into(),
            charged_units: units,
        });
    }
    let reconciled = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), resolutions, ..Default::default() },
            now(140),
        )
        .unwrap()
        .expect("phase 2 commit");
    assert!(reconciled.committed);
    assert!(reconciled.unresolved.is_empty());
    assert_eq!(rdb.restore_stage().unwrap(), Some(RestoreStage::Reconciled));
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);

    // Phase 3: activate_restored_home_tx succeeds ONLY now!
    rdb.activate_restored_home_tx(&inst, "mgr-1", now(150)).unwrap().expect("phase 3 activate");
    assert_eq!(rdb.restore_stage().unwrap(), Some(RestoreStage::Active));
    assert_eq!(rdb.state().ws().mode, HomeMode::Active);
}

// ============================================================================
// 5. Immutable snapshot_id pagination, replica staging & FTS5 secure-delete
// ============================================================================

#[test]
fn immutable_snapshot_pagination_and_replica_staging_invariants() {
    let tmp = TempDir::new().unwrap();
    let home = init_home(
        &tmp.path().join("home"),
        "ws-snap",
        "home-snap",
        vec![device("dev-1", &[Role::Read, Role::Submit, Role::Manage])],
    );
    let who = Identity { workspace: "ws-snap".into(), device: "dev-1".into() };
    let feed = Feed::Directory;

    // Seed 300 items (> 256 per page) on Directory feed so snapshot spans 2 pages!
    {
        let conn = home.connection();
        for i in 1..=300u64 {
            let ev = v1::Event {
                feed: feed.to_string(),
                generation: 1,
                seq: i,
                cause: String::new(),
                kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
                    task: format!("task-{i:04}"),
                    rev: 1,
                    state: TaskState::Queued as i32,
                    session: "s1".into(),
                    reason: String::new(),
                    runner: String::new(),
                })),
            };
            let bytes = wovra_protocol::encode_event(&ev);
            let key = wovra_protocol::item_key(&ev).unwrap();
            conn.execute(
                "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), i as i64, (i * 10) as i64, &bytes],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO item (feed, key, seq, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), key, i as i64, &bytes],
            )
            .unwrap();
        }
        let f_body = serde_json::to_string(&wovra_core::home::FeedState {
            generation: 1,
            seq: 300,
            trimmed: 0,
            ..Default::default()
        })
        .unwrap();
        conn.execute("INSERT OR REPLACE INTO feed (name, body) VALUES (?1, ?2)", [feed.to_string(), f_body])
            .unwrap();
    }
    // Reopen Home so in-memory feed state matches seeded rows.
    let mut home = HomeDb::open(tmp.path().join("home"), Durability::Off).unwrap();

    // Open immutable snapshot with TTL 500ms (expires at mono=600).
    let manifest =
        home.open_feed_snapshot(&who, &feed, 1, 64, 500, now(100)).unwrap().expect("open snapshot");
    assert_eq!(manifest.page_count, 2);
    assert_eq!(manifest.total_items, 300);
    assert_eq!(manifest.watermark_h, 300);

    // Add event 301 after watermark H=300 and verify compaction retains H+1 while snapshot lives!
    let ev301 = v1::Event {
        feed: feed.to_string(),
        generation: 1,
        seq: 301,
        cause: String::new(),
        kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
            task: "task-0301".into(),
            rev: 1,
            state: TaskState::Queued as i32,
            session: "s1".into(),
            reason: String::new(),
            runner: String::new(),
        })),
    };
    home.connection()
        .execute(
            "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, 301, 3010, ?2)",
            params![feed.to_string(), wovra_protocol::encode_event(&ev301)],
        )
        .unwrap();
    home.handle(&Input::Compact { feed: feed.clone(), through: 301 }, now(200)).unwrap();
    // Event 301 (H+1) must NOT be trimmed while snapshot is active!
    let has_301: bool = home
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM event WHERE feed = ?1 AND seq = 301)",
            [feed.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(has_301, "H+1 event must be retained while snapshot is active");

    // Fetch page 1 and page 2 from Home; verify expired fetch fails!
    let p1 = home.feed_snapshot_page(&who, &manifest.snapshot_id, "", now(150)).unwrap().expect("page 1");
    assert_eq!(p1.page_no, 1);
    assert!(!p1.last);
    let p2 = home
        .feed_snapshot_page(&who, &manifest.snapshot_id, &p1.last_key, now(160))
        .unwrap()
        .expect("page 2");
    assert_eq!(p2.page_no, 2);
    assert!(p2.last);

    // Setup ReplicaDb with an existing stale item on Directory and another untouched feed (MemoryUser).
    let mut rep = ReplicaDb::open_for(
        tmp.path().join("replica.db"),
        Durability::Off,
        Some(&Owner { account_id: "acc".into(), workspace_id: "ws-snap".into() }),
        false,
    )
    .unwrap();
    rep.write(|tx| {
        tx.set_home("home-snap", 1)?;
        let _ = begin_subscription(tx, &feed.to_string())?;
        // Pre-populate another feed to verify snapshot swap replaces ONLY the target feed!
        let mem_ev = v1::Event {
            feed: Feed::MemoryUser.to_string(),
            generation: 1,
            seq: 1,
            cause: String::new(),
            kind: Some(v1::event::Kind::MemoryChanged(Box::new(v1::MemoryChanged {
                memory_id: "other-feed-mem".into(),
                version: 1,
                deleted: false,
                title: "keep me".into(),
                content: "untouched".into(),
                ..Default::default()
            }))),
        };
        tx.put_item(&Feed::MemoryUser.to_string(), "mem:other-feed-mem", &mem_ev)?;
        Ok::<_, StoreError>(())
    })
    .unwrap();

    // Begin staging + stage page 1 -> NOT visible yet, and re-calling begin_snapshot_stage does NOT restart!
    assert_eq!(
        rep.begin_snapshot_stage(&manifest, 1000).unwrap(),
        StageOutcome::Need {
            snapshot_id: manifest.snapshot_id.clone(),
            page_no: 1,
            after_key: String::new(),
        }
    );
    assert_eq!(
        rep.stage_snapshot_page(&p1, 1010).unwrap(),
        StageOutcome::Need {
            snapshot_id: manifest.snapshot_id.clone(),
            page_no: 2,
            after_key: p1.last_key.clone(),
        }
    );
    assert!(rep.items(&feed).unwrap().is_empty(), "staged pages must not be visible before final page");
    // Re-calling begin_snapshot_stage while in progress resumes at page 2 (does NOT restart)!
    assert_eq!(
        rep.begin_snapshot_stage(&manifest, 1020).unwrap(),
        StageOutcome::Need {
            snapshot_id: manifest.snapshot_id.clone(),
            page_no: 2,
            after_key: p1.last_key.clone(),
        }
    );

    // Tampered page 2 checksum discards staging cleanly without advancing ready/H!
    let mut bad_p2 = p2.clone();
    bad_p2.page_sha256[0] ^= 0xff;
    assert_eq!(
        rep.stage_snapshot_page(&bad_p2, 1030).unwrap(),
        StageOutcome::Discarded(StageDiscard::Invalid)
    );
    assert!(!rep.read(|tx| tx.pos(&feed.to_string())).unwrap().unwrap().ready);

    // Expiry discards staging without advancing ready/H!
    rep.begin_snapshot_stage(&manifest, 2000).unwrap();
    rep.stage_snapshot_page(&p1, 2010).unwrap();
    assert_eq!(rep.stage_snapshot_page(&p2, 2600).unwrap(), StageOutcome::Discarded(StageDiscard::Expired));
    assert!(!rep.read(|tx| tx.pos(&feed.to_string())).unwrap().unwrap().ready);

    // Clean full 2-page snapshot atomically replaces ONLY Directory feed!
    rep.begin_snapshot_stage(&manifest, 3000).unwrap();
    rep.stage_snapshot_page(&p1, 3010).unwrap();
    assert_eq!(rep.stage_snapshot_page(&p2, 3020).unwrap(), StageOutcome::Applied { watermark: 300 });
    assert_eq!(rep.items(&feed).unwrap().len(), 300);
    assert_eq!(rep.items(&Feed::MemoryUser).unwrap().len(), 1);
    let pos = rep.read(|tx| tx.pos(&feed.to_string())).unwrap().unwrap();
    assert!(pos.ready && pos.seq == 300 && pos.generation == 1);

    // Home refuses expired snapshot fetches after expires_at_mono (600).
    assert_eq!(
        home.feed_snapshot_page(&who, &manifest.snapshot_id, "", now(600)).unwrap(),
        Err(SnapshotRefusal::CursorExpired)
    );
}

#[test]
fn fts5_secure_delete_scrubs_erased_content_from_home_and_replica() {
    let tmp = TempDir::new().unwrap();
    let sentinel = "XYZZY_TOPSECRET_FTS5_TOKEN_987654321";

    // 1. HomeDb FTS5 secure-delete verification
    let home_dir = tmp.path().join("home");
    let mut home =
        init_home(&home_dir, "ws-fts", "home-fts", vec![device("dev-1", &[Role::Manage, Role::Read])]);
    home.connection()
        .execute(
            "INSERT INTO memory (memory_id, scope_kind, scope_id, dedup_key, version, tombstoned, body)
             VALUES ('mem-secret', 'user', '', 'dk1', 1, 0, ?1)",
            [json!({"title": "Secret Title", "content": sentinel}).to_string()],
        )
        .unwrap();
    home.connection()
        .execute(
            "INSERT INTO memory_fts (memory_id, title, content) VALUES ('mem-secret', 'Secret Title', ?1)",
            [sentinel],
        )
        .unwrap();
    assert_eq!(home.search_memory(sentinel, 10).unwrap(), vec!["mem-secret".to_owned()]);

    assert!(home.erase_shared_memory("mem-secret").unwrap());
    assert!(home.search_memory(sentinel, 10).unwrap().is_empty());
    home.rebuild_memory_index().unwrap();
    assert!(home.scrub().unwrap());
    drop(home);
    assert_eq!(
        scan_bytes_for_needle(&[home_dir.join("home.db"), home_dir.join("home.db-wal")], sentinel.as_bytes()),
        0,
        "erased FTS5 content must be completely scrubbed from HomeDb and WAL"
    );

    // 2. ReplicaDb FTS5 secure-delete verification
    let rep_path = tmp.path().join("replica.db");
    let mut rep = ReplicaDb::open_for(
        &rep_path,
        Durability::Off,
        Some(&Owner { account_id: "acc".into(), workspace_id: "ws-fts".into() }),
        false,
    )
    .unwrap();
    let feed = Feed::MemoryUser.to_string();
    rep.write(|tx| {
        tx.set_pos(
            &feed,
            &wovra_core::replica::FeedPos {
                generation: 1,
                seq: 0,
                subscription: 1,
                ready: true,
                locked: false,
            },
        )?;
        let e1 = v1::Event {
            feed: feed.clone(),
            generation: 1,
            seq: 1,
            cause: String::new(),
            kind: Some(v1::event::Kind::MemoryChanged(Box::new(v1::MemoryChanged {
                memory_id: "mem-rep-1".into(),
                version: 1,
                deleted: false,
                title: "Rep Secret".into(),
                content: sentinel.into(),
                ..Default::default()
            }))),
        };
        apply_event(tx, &e1)?;
        Ok::<_, StoreError>(())
    })
    .unwrap();
    assert_eq!(rep.search_memory(sentinel, 10).unwrap(), vec!["mem-rep-1".to_owned()]);

    rep.write(|tx| {
        let e2 = v1::Event {
            feed: feed.clone(),
            generation: 1,
            seq: 2,
            cause: String::new(),
            kind: Some(v1::event::Kind::MemoryChanged(Box::new(v1::MemoryChanged {
                memory_id: "mem-rep-1".into(),
                version: 2,
                deleted: true,
                ..Default::default()
            }))),
        };
        apply_event(tx, &e2)?;
        Ok::<_, StoreError>(())
    })
    .unwrap();
    assert!(rep.search_memory(sentinel, 10).unwrap().is_empty());
    rep.rebuild_memory_index().unwrap();
    assert!(rep.scrub().unwrap());
    drop(rep);
    assert_eq!(
        scan_bytes_for_needle(&[rep_path.clone(), tmp.path().join("replica.db-wal")], sentinel.as_bytes()),
        0,
        "erased FTS5 content must be completely scrubbed from ReplicaDb and WAL"
    );
}

// ============================================================================
// 6a. Device-local PrivateMemoryDb per-Buddy DEKs & crash-resumable destruction
// ============================================================================

#[test]
fn private_memory_db_per_buddy_deks_egress_gate_and_crash_resumable_destruction() {
    let tmp = TempDir::new().unwrap();
    let ks_dir = tmp.path().join("keystore");
    let keystore: Arc<dyn wovra_store::MasterKeyStore> = Arc::new(DirMasterKeyStore::open(&ks_dir).unwrap());
    let db_path = tmp.path().join("private.db");

    let secret_a = "BUDDY_A_ULTRA_PRIVATE_TEXT_111";
    let secret_b = "BUDDY_B_INTACT_PRIVATE_TEXT_222";

    {
        let mut pdb =
            PrivateMemoryDb::open(&db_path, "dev-mac-1", Durability::Off, keystore.clone()).unwrap();
        pdb.upsert_grant("buddy-a", "user:1", 100, 10_000, 1).unwrap();
        pdb.upsert_grant("buddy-b", "user:1", 100, 10_000, 1).unwrap();

        pdb.put_memory(&PrivateMemoryInput {
            memory_id: "pm-a1".into(),
            buddy_id: "buddy-a".into(),
            version: 1,
            expires_at_ms: None,
            payload: PrivateMemoryPayload {
                title: "A title".into(),
                content: secret_a.into(),
                tags: vec!["personal".into()],
                allowed_models: vec!["claude-opus".into()],
                source: "user_direct".into(),
                created_at_ms: 100,
                updated_at_ms: 100,
            },
        })
        .unwrap();
        pdb.put_proposal(&PrivateProposalInput {
            proposal_id: "pp-a1".into(),
            buddy_id: "buddy-a".into(),
            state: "pending".into(),
            version: 1,
            memory_id: None,
            payload: Some(PrivateProposalPayload {
                title: "A pending".into(),
                content: secret_a.into(),
                source: "worker_proposal".into(),
                proposed_by: "worker".into(),
                allowed_models: vec![],
                expires_at_ms: None,
                created_at_ms: 105,
            }),
        })
        .unwrap();
        pdb.put_memory(&PrivateMemoryInput {
            memory_id: "pm-b1".into(),
            buddy_id: "buddy-b".into(),
            version: 1,
            expires_at_ms: None,
            payload: PrivateMemoryPayload {
                title: "B title".into(),
                content: secret_b.into(),
                tags: vec![],
                allowed_models: vec![],
                source: "user_direct".into(),
                created_at_ms: 110,
                updated_at_ms: 110,
            },
        })
        .unwrap();

        // §5.5 policy enforcement: non-BrokeredStrict MUST return MemoryPolicyDenied!
        assert_eq!(
            pdb.list_memories_for_injection("buddy-a", 500, Some("claude-opus"), false).unwrap(),
            Err(PrivateMemoryRefusal::MemoryPolicyDenied)
        );
        // Expired lease returns MemoryPolicyDenied!
        assert_eq!(
            pdb.list_memories_for_injection("buddy-a", 20_000, Some("claude-opus"), true).unwrap(),
            Err(PrivateMemoryRefusal::MemoryPolicyDenied)
        );
        // BrokeredStrict + matching model succeeds!
        let recs = pdb
            .list_memories_for_injection("buddy-a", 500, Some("claude-opus"), true)
            .unwrap()
            .expect("allowed");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].payload.content, secret_a);
        // Disallowed model filtered out!
        let wrong_model = pdb
            .list_memories_for_injection("buddy-a", 500, Some("other-model"), true)
            .unwrap()
            .expect("allowed");
        assert!(wrong_model.is_empty());
    }

    // Raw DB bytes must NEVER contain plaintext of Buddy A or Buddy B!
    assert_eq!(
        scan_bytes_for_needle(&[db_path.clone(), tmp.path().join("private.db-wal")], secret_a.as_bytes()),
        0
    );
    assert_eq!(
        scan_bytes_for_needle(&[db_path.clone(), tmp.path().join("private.db-wal")], secret_b.as_bytes()),
        0
    );

    // Missing master key locks the DB (fails closed, never creates a new master key!).
    let empty_ks: Arc<dyn wovra_store::MasterKeyStore> = Arc::new(MemoryMasterKeyStore::new());
    assert!(PrivateMemoryDb::open(&db_path, "dev-mac-1", Durability::Off, empty_ks).is_err());

    // Test crash-resumable destruction at EVERY fault step!
    for fault in [
        PrivateDestroyFault::AfterStep1MarkDestroying,
        PrivateDestroyFault::DuringStep2BeforeCommit,
        PrivateDestroyFault::AfterStep2RewrapCommit,
        PrivateDestroyFault::AfterStep3Vacuum,
        PrivateDestroyFault::AfterStep4DeleteOldMaster,
    ] {
        let sub = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let p = sub.path().join("private.db");
        let old_mk_id;
        {
            let mut pdb = PrivateMemoryDb::open(&p, "dev-1", Durability::Off, ks.clone()).unwrap();
            old_mk_id = pdb.master_key_id().unwrap();
            pdb.upsert_grant("buddy-a", "user:1", 100, 10_000, 1).unwrap();
            pdb.upsert_grant("buddy-b", "user:1", 100, 10_000, 1).unwrap();
            pdb.put_memory(&PrivateMemoryInput {
                memory_id: "pm-a".into(),
                buddy_id: "buddy-a".into(),
                version: 1,
                expires_at_ms: None,
                payload: PrivateMemoryPayload {
                    title: "A".into(),
                    content: secret_a.into(),
                    tags: vec![],
                    allowed_models: vec![],
                    source: "user_direct".into(),
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
            })
            .unwrap();
            pdb.put_memory(&PrivateMemoryInput {
                memory_id: "pm-b".into(),
                buddy_id: "buddy-b".into(),
                version: 1,
                expires_at_ms: None,
                payload: PrivateMemoryPayload {
                    title: "B".into(),
                    content: secret_b.into(),
                    tags: vec![],
                    allowed_models: vec![],
                    source: "user_direct".into(),
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
            })
            .unwrap();

            pdb.inject_destroy_fault(Some(fault));
            let res = pdb.revoke_and_destroy_buddy_key("buddy-a", 2, 500);
            assert!(res.is_err(), "fault {fault:?} must abort mid-destruction");
            assert!(!pdb.can_confirm_erase("buddy-a").unwrap(), "cannot confirm before step 5 ({fault:?})");
        }

        // Reopening PrivateMemoryDb automatically resumes & completes destruction!
        let mut reopened = PrivateMemoryDb::open(&p, "dev-1", Durability::Off, ks.clone()).unwrap();
        assert!(reopened.can_confirm_erase("buddy-a").unwrap(), "erase must finish on reopen ({fault:?})");
        assert_ne!(reopened.master_key_id().unwrap(), old_mk_id, "master key must have rotated");
        assert!(
            wovra_store::MasterKeyStore::get(ks.as_ref(), &old_mk_id).unwrap().is_none(),
            "retiring master key must be deleted from keystore"
        );
        // Buddy A is gone; Buddy B is 100% readable and unaffected!
        assert!(reopened.list_memories_local("buddy-a").unwrap().is_empty());
        let b_recs = reopened
            .list_memories_for_injection("buddy-b", 600, None, true)
            .unwrap()
            .expect("buddy-b unaffected");
        assert_eq!(b_recs.len(), 1);
        assert_eq!(b_recs[0].payload.content, secret_b);

        // Re-granting Buddy A creates key_gen = 2 with a fresh DEK; old data never revives!
        assert_eq!(reopened.ensure_buddy_key("buddy-a").unwrap(), 2);
        assert!(reopened.list_memories_local("buddy-a").unwrap().is_empty());
    }
}

// ============================================================================
// 6b. Crash-resumable scope-first m1.db migration
// ============================================================================

fn create_sample_m1_db(path: &Path, valid_repo_dir: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE m1_memory (
           id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, dedup_key TEXT NOT NULL,
           allowed_models TEXT NOT NULL, expires_at_ms INTEGER, version INTEGER NOT NULL,
           tombstoned INTEGER NOT NULL DEFAULT 0, scrub_gen INTEGER,
           updated_at_ms INTEGER NOT NULL, body TEXT NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE m1_memory_proposal (
           id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, status TEXT NOT NULL, version INTEGER NOT NULL,
           linked_memory_id TEXT, created_at_ms INTEGER NOT NULL, body TEXT NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE m1_policy (
           grant_kind TEXT NOT NULL, subject TEXT NOT NULL, object TEXT NOT NULL,
           granted_by TEXT NOT NULL, granted_at_ms INTEGER NOT NULL,
           PRIMARY KEY (grant_kind, subject, object)
         ) WITHOUT ROWID;
         CREATE TABLE m1_audit (
           id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, actor TEXT NOT NULL,
           action TEXT NOT NULL, target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL
         );
         CREATE TABLE m1_scrub (id INTEGER PRIMARY KEY CHECK (id = 1), pending_gen INTEGER NOT NULL, done_gen INTEGER NOT NULL);
         CREATE TABLE m1_memory_revision (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL);
         CREATE TABLE m1_buddy (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
         CREATE TABLE m1_persona (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
         CREATE TABLE m1_binding (
           id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
           root TEXT NOT NULL, dev INTEGER NOT NULL, ino INTEGER NOT NULL, repo TEXT, current INTEGER NOT NULL,
           bound_at_ms INTEGER NOT NULL
         );
         CREATE TABLE m1_graph (
           id TEXT PRIMARY KEY, version INTEGER NOT NULL, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
           status TEXT NOT NULL, started INTEGER NOT NULL, attention INTEGER NOT NULL, body TEXT NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE m1_node (
           graph_id TEXT NOT NULL, node_id TEXT NOT NULL, position INTEGER NOT NULL,
           version INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (graph_id, node_id)
         ) WITHOUT ROWID;
         CREATE TABLE m1_attempt (
           id TEXT PRIMARY KEY, graph_id TEXT NOT NULL, node_id TEXT NOT NULL, token INTEGER NOT NULL,
           phase TEXT NOT NULL, engine TEXT NOT NULL, status TEXT NOT NULL,
           started_at_ms INTEGER NOT NULL, finished_at_ms INTEGER, detail TEXT NOT NULL DEFAULT ''
         ) WITHOUT ROWID;
         CREATE TABLE m1_process (
           owner TEXT NOT NULL, pid INTEGER NOT NULL, start TEXT NOT NULL, PRIMARY KEY (owner, pid)
         ) WITHOUT ROWID;
         CREATE TABLE m1_budget_ledger (
           id INTEGER PRIMARY KEY AUTOINCREMENT, graph_id TEXT NOT NULL, node_id TEXT NOT NULL,
           reservation INTEGER NOT NULL, kind TEXT NOT NULL, units INTEGER NOT NULL, at_ms INTEGER NOT NULL
         );
         CREATE TABLE m1_merge_ledger (
           id INTEGER PRIMARY KEY AUTOINCREMENT, graph_id TEXT NOT NULL, repo_key TEXT NOT NULL,
           target_ref TEXT NOT NULL, base_sha TEXT NOT NULL, expected_target_sha TEXT NOT NULL,
           candidate_sha TEXT NOT NULL, test_digest TEXT NOT NULL, status TEXT NOT NULL,
           detail TEXT NOT NULL DEFAULT '', created_at_ms INTEGER NOT NULL, finished_at_ms INTEGER
         );",
    )
    .unwrap();

    // Global counters inflated by private deletes (done_gen = 5, revision = 42), while project scope has 0 deletes!
    conn.execute("INSERT INTO m1_scrub VALUES (1, 5, 5)", []).unwrap();
    conn.execute("INSERT INTO m1_memory_revision VALUES (1, 42)", []).unwrap();

    // 1. BuddyPrivate live memory, tombstone, Pending proposal (no linked_memory_id), Pending proposal (with linked_memory_id), settled proposal.
    conn.execute(
        "INSERT INTO m1_memory VALUES ('priv-1', 'buddy_private/buddy-1/dev-local', 'dkp1', '[]', NULL, 2, 0, NULL, 100, ?1)",
        [json!({"title":"Private Secret","content":"NEVER_SEND_TO_HOME_PRIVATE_999","source":"user_direct"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory VALUES ('priv-del', 'buddy_private/buddy-1/dev-local', 'dkp2', '[]', NULL, 3, 1, 4, 110, '{}')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory_proposal VALUES ('pprop-pending', 'buddy_private/buddy-1/dev-local', 'pending', 1, NULL, 120, ?1)",
        [json!({"title":"Priv Pend","content":"NEVER_SEND_TO_HOME_PROP_888","source":"worker_proposal"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory_proposal VALUES ('pprop-approved', 'buddy_private/buddy-1/dev-local', 'approved', 2, 'priv-1', 125, ?1)",
        [json!({"title":"Priv Settled","content":"NEVER_SEND_TO_HOME_SETTLED_777","source":"worker_proposal"}).to_string()],
    )
    .unwrap();

    // 2. Shared User & Project memories + tombstones + proposals.
    conn.execute(
        "INSERT INTO m1_memory VALUES ('usr-1', 'user', 'dku1', '[\"claude\"]', NULL, 3, 0, NULL, 200, ?1)",
        [json!({"title":"User Pref","content":"Prefers concise diffs","source":"user_direct"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory VALUES ('usr-tomb', 'user', 'dku2', '[]', NULL, 4, 1, 2, 210, '{}')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory VALUES ('proj-1', 'project/proj-alpha', 'dkpr1', '[]', NULL, 1, 0, NULL, 220, ?1)",
        [json!({"title":"Arch Note","content":"Use SQLite WAL mode","source":"lead_proposal"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory_proposal VALUES ('sprop-pending', 'project/proj-alpha', 'pending', 2, NULL, 230, ?1)",
        [json!({"title":"New Fact","content":"Deploy on Fridays is forbidden","source":"worker_proposal"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory_proposal VALUES ('sprop-rejected', 'user', 'rejected', 1, NULL, 235, ?1)",
        [json!({"title":"Bad Fact","content":"Should not survive","source":"web_content"}).to_string()],
    )
    .unwrap();

    // 3. Policies: active grants + explicit revocation in m1_audit (missing from m1_policy -> must NOT be re-seeded!).
    conn.execute(
        "INSERT INTO m1_policy VALUES ('device_holds_buddy', 'dev-local', 'buddy-1', 'setup', 10)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_policy VALUES ('buddy_reads_project', 'buddy-1', 'proj-alpha', 'user:1', 20)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason) VALUES (30, 'user', 'policy_revoke', 'buddy-1->proj-revoked', 1, 'revoked')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason) VALUES (40, 'user', 'memory_delete', 'priv-del', 1, 'tombstoned')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason) VALUES (50, 'user', 'memory_delete', 'usr-tomb', 1, 'tombstoned')",
        [],
    )
    .unwrap();

    // 4. Buddy & Persona (with a private_memory_summary field that must be stripped!).
    conn.execute(
        "INSERT INTO m1_buddy VALUES ('buddy-1', ?1)",
        [json!({"id":"buddy-1","name":"Coder","private_memory_summary":"LEAK_STRIP_ME"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_persona VALUES ('persona-1', ?1)",
        [json!({"id":"persona-1","tools":["git"]}).to_string()],
    )
    .unwrap();

    // 5. Repo bindings: one valid on disk, one missing -> quarantined!
    let canon = fs::canonicalize(valid_repo_dir).unwrap();
    let canon_str = canon.to_string_lossy().to_string();
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(&canon).unwrap();
        (m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);

    let repo_json = json!({
        "root": canon_str,
        "root_dev": dev,
        "root_ino": ino,
        "common_dir": canon_str,
        "common_ino": ino,
        "initial_commit": "0123456789abcdef0123456789abcdef01234567"
    })
    .to_string();
    conn.execute(
        "INSERT INTO m1_binding (account_id, workspace_id, root, dev, ino, repo, current, bound_at_ms)
         VALUES ('acc', 'ws', ?1, ?2, ?3, ?4, 1, 500)",
        params![canon_str, dev as i64, ino as i64, repo_json],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_binding (account_id, workspace_id, root, dev, ino, repo, current, bound_at_ms)
         VALUES ('acc', 'ws', '/nonexistent/moved/repo', 1, 2, NULL, 0, 400)",
        [],
    )
    .unwrap();

    // 6. Graphs: one terminal ('merged') + one live-less non-terminal ('ready_to_integrate'), plus attempt for TaskNote mapping!
    conn.execute(
        "INSERT INTO m1_graph VALUES ('g-merged', 2, 100, 200, 'merged', 1, 0, ?1)",
        [json!({"id":"g-merged","buddy_id":"buddy-1","project_id":"proj-alpha"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_graph VALUES ('g-ready', 3, 150, 250, 'ready_to_integrate', 1, 1, ?1)",
        [json!({"id":"g-ready","buddy_id":"buddy-1","project_id":"proj-alpha"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_node VALUES ('g-merged', 'node-1', 0, 1, ?1)",
        [json!({"id":"node-1","buddy_id":"buddy-1","project_id":"proj-alpha"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_attempt VALUES ('att-valid', 'g-merged', 'node-1', 1, 'execute', 'codex', 'completed', 110, 190, '')",
        [],
    )
    .unwrap();
    // Valid TaskNote mapped via att-valid + orphan TaskNote!
    conn.execute(
        "INSERT INTO m1_memory VALUES ('tn-valid', 'task_note/att-valid', 'dktn1', '[]', NULL, 1, 0, NULL, 180, ?1)",
        [json!({"title":"Task Finding","content":"Found race in lock","source":"worker_proposal"}).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO m1_memory VALUES ('tn-orphan', 'task_note/att-does-not-exist', 'dktn2', '[]', NULL, 1, 0, NULL, 185, ?1)",
        [json!({"title":"Orphan","content":"Cannot map","source":"worker_proposal"}).to_string()],
    )
    .unwrap();
}

#[test]
fn m1_db_scope_first_migration_blockers_isolation_and_crash_resume() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let m1_path = tmp.path().join("m1.db");
    create_sample_m1_db(&m1_path, &repo_dir);

    let mut device_map = BTreeMap::new();
    device_map.insert("dev-local".into(), "dev-home-1".into());

    // 1. Verify blockers stop migration before touching target DBs!
    {
        let conn = Connection::open(&m1_path).unwrap();
        conn.execute("INSERT INTO m1_process VALUES ('att-live', 99999, '2026-01-01')", []).unwrap();
        conn.execute(
            "INSERT INTO m1_merge_ledger (graph_id, repo_key, target_ref, base_sha, expected_target_sha, candidate_sha, test_digest, status, created_at_ms)
             VALUES ('g-ready', 'rk', 'refs/heads/main', 'a', 'a', 'b', 't', 'pending', 10)",
            [],
        )
        .unwrap();
    }
    let ks_block = Arc::new(MemoryMasterKeyStore::new());
    let mut home_block = init_home(
        &tmp.path().join("home-block"),
        "ws-m1",
        "home-m1",
        vec![device("dev-home-1", &[Role::Manage, Role::Read])],
    );
    let mut priv_block =
        PrivateMemoryDb::open(tmp.path().join("priv-block.db"), "dev-home-1", Durability::Off, ks_block)
            .unwrap();
    let blocked =
        migrate_m1_db_scope_first(&m1_path, &mut home_block, &mut priv_block, &device_map, "bind-1").unwrap();
    match blocked {
        M1MigrationOutcome::Blocked(reasons) => {
            assert!(reasons.iter().any(|r| matches!(r, M1MigrationBlocker::LiveProcesses(1))));
            assert!(reasons.iter().any(|r| matches!(r, M1MigrationBlocker::PendingMergeLedger(1))));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }

    // Clear blockers (zero live processes, settle merge ledger).
    {
        let conn = Connection::open(&m1_path).unwrap();
        conn.execute("DELETE FROM m1_process", []).unwrap();
        conn.execute("UPDATE m1_merge_ledger SET status = 'merged'", []).unwrap();
    }

    // 2. Run full crash-resume cycle across EVERY fault point and verify identical counts/digests!
    let mut expected_digest = None;
    for fault in [
        M1MigrationFault::AfterFreeze,
        M1MigrationFault::AfterPrivateCopy,
        M1MigrationFault::AfterFirstHomeBatch,
        M1MigrationFault::AfterHomeCopyBeforeVerify,
        M1MigrationFault::AfterVerifyBeforeSwitch,
    ] {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            "ws-m1",
            "home-m1",
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();

        // First call crashes at `fault`.
        let err = migrate_m1_db_scope_first_with_fault(
            &m1_path,
            &mut home,
            &mut pdb,
            &device_map,
            "bind-m1-1",
            Some(fault),
        );
        assert!(err.is_err(), "expected crash at {fault:?}");

        // Second call resumes cleanly to completion!
        let outcome =
            migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-m1-1").unwrap();
        let report = match outcome {
            M1MigrationOutcome::Completed(r) => r,
            other => panic!("expected Completed on resume from {fault:?}, got {other:?}"),
        };
        assert_eq!(report.stage, "switched");
        if let Some(prev) = expected_digest {
            assert_eq!(report.shared_export_digest, prev);
        } else {
            expected_digest = Some(report.shared_export_digest);
        }

        // Calling a third time is 100% idempotent (no duplicate rows, no double-added watermarks!).
        let replay =
            migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-m1-1").unwrap();
        assert!(
            matches!(replay, M1MigrationOutcome::Completed(r) if r.shared_export_digest == report.shared_export_digest)
        );

        // Verify BuddyPrivate isolation: 100% in PrivateMemoryDb, ZERO in HomeDb!
        assert_eq!(report.private_memories_migrated, 2);
        assert_eq!(report.private_proposals_migrated, 2);
        assert_eq!(report.private_grants_migrated, 1);
        assert_eq!(pdb.list_memories_local("buddy-1").unwrap().len(), 1);
        assert_eq!(pdb.list_proposals_local("buddy-1").unwrap().len(), 2);
        assert_eq!(pdb.erased_through_gen().unwrap(), 5);

        // Scan HomeDb files for ANY BuddyPrivate plaintext or stripped Buddy summary -> MUST BE ZERO!
        let home_db_files = [run_dir.path().join("home/home.db"), run_dir.path().join("home/home.db-wal")];
        for forbidden in [
            "NEVER_SEND_TO_HOME_PRIVATE_999",
            "NEVER_SEND_TO_HOME_PROP_888",
            "NEVER_SEND_TO_HOME_SETTLED_777",
            "LEAK_STRIP_ME",
        ] {
            assert_eq!(
                scan_bytes_for_needle(&home_db_files, forbidden.as_bytes()),
                0,
                "private content '{forbidden}' leaked into HomeDb!"
            );
        }

        // Verify shared memories, tombstones, pending proposal (version+1!), settled proposal (no plaintext),
        // mapped TaskNote, and FTS search on HomeDb!
        assert_eq!(report.shared_memories_migrated, 3); // usr-1, proj-1, tn-valid
        assert_eq!(report.shared_tombstones_migrated, 1); // usr-tomb
        assert_eq!(report.shared_proposals_migrated, 2); // sprop-pending, sprop-rejected
        assert_eq!(report.task_notes_migrated, 1); // tn-valid (tn-orphan quarantined!)
        assert_eq!(home.search_memory("SQLite WAL", 10).unwrap(), vec!["proj-1".to_owned()]);
        assert_eq!(home.search_memory("race lock", 10).unwrap(), vec!["tn-valid".to_owned()]);

        let pending_ver: i64 = home
            .connection()
            .query_row("SELECT version FROM memory_proposal WHERE proposal_id = 'sprop-pending'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(pending_ver, 3, "pending proposal version must increment by 1");

        // Verify split deletion watermarks: user=1 (only usr-tomb), project/proj-alpha=0 (NEVER inflated by private deletes!).
        let user_wm: i64 = home
            .connection()
            .query_row(
                "SELECT deletion_watermark FROM memory_scope_state WHERE scope_kind = 'user' AND scope_id = ''",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let proj_wm: i64 = home
            .connection()
            .query_row(
                "SELECT deletion_watermark FROM memory_scope_state WHERE scope_kind = 'project' AND scope_id = 'proj-alpha'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(user_wm, 1);
        assert_eq!(proj_wm, 0);

        // Verify explicit policy revocation persisted & trigger blocks re-seeding it!
        assert_eq!(report.shared_grants_migrated, 1);
        assert_eq!(report.shared_revocations_recorded, 1);
        assert!(
            home.connection()
                .execute(
                    "INSERT INTO memory_grant VALUES ('buddy_reads_project', 'buddy-1', 'proj-revoked', 'default_seed', 999)",
                    [],
                )
                .is_err(),
            "revoked m1 grant must never be re-seeded"
        );

        // Verify graphs were archived read-only and NEVER injected into live task_graph!
        let live_graphs: i64 =
            home.connection().query_row("SELECT COUNT(*) FROM task_graph", [], |r| r.get(0)).unwrap();
        assert_eq!(live_graphs, 0, "legacy m1_graph rows must never enter live task_graph");
        assert_eq!(report.archived_graphs.len(), 2);
        assert!(report.archived_graphs.iter().any(|g| g.graph_id == "g-merged" && !g.requires_resubmission));
        assert!(report.archived_graphs.iter().any(|g| g.graph_id == "g-ready" && g.requires_resubmission));

        // Verify valid repo binding migrated & invalid binding + orphan TaskNote quarantined locally!
        assert_eq!(report.repo_bindings_migrated, 1);
        assert!(
            report
                .local_quarantine
                .iter()
                .any(|q| q.kind == "m1_task_note_orphan" && q.source_id == "tn-orphan")
        );
        assert!(report.local_quarantine.iter().any(|q| q.kind == "m1_binding_no_repo"));
    }
}

// ============================================================================
// Astra Review Regression Tests (P0 #1 - #6, P1 #7 - #11)
// ============================================================================

/// P0 #2: Restoring the same backup twice produces distinct `restore_instance_id`s I1 and I2;
/// I1's proof, reconciliation, resolutions, and activation are REJECTED on I2!
#[test]
fn restore_instance_id_isolation_rejects_cross_instance_proof_and_resolutions() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let mut db = init_home(
        &home_dir,
        "ws-inst",
        "home-src",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Submit, Role::Execute])],
    );
    let req_obj = put_json_obj(&mut db, ObjectKind::EffectRequest, &json!({}));
    db.connection()
        .execute(
            "INSERT INTO effect_v2 (effect_id, intent_key, session, task_id, kind, state, send_gen, last_send_gen, params_digest, request_object, rev)
             VALUES ('eff-cross', 'ik-cross', 'sess-1', NULL, 1, 3, 1, 1, zeroblob(32), ?1, 1)",
            [&req_obj],
        )
        .unwrap();

    let backup_path = tmp.path().join("same.wbk");
    create_encrypted_backup(&db, &backup_path, "pass").unwrap();

    let (r1, _, _) =
        restore_encrypted_backup(&backup_path, "pass", tmp.path().join("r1"), "home-r1", now(100)).unwrap();
    let (mut r2, _, _) =
        restore_encrypted_backup(&backup_path, "pass", tmp.path().join("r2"), "home-r2", now(101)).unwrap();

    let i1 = r1.restore_instance_id().unwrap().expect("I1");
    let i2 = r2.restore_instance_id().unwrap().expect("I2");
    assert_ne!(i1, i2, "restoring the same backup twice must yield distinct restore_instance_ids");

    let proof_i1 = IsolationProofRecord {
        old_home_id: "home-src".into(),
        old_home_epoch: 1,
        proof_kind: "sealed_receipt".into(),
        proof_json: json!({ "successor_restore_instance_id": i1, "sig": "ok" }).to_string(),
        confirmed_at_ms: 200,
    };
    let proof_i2 = IsolationProofRecord {
        old_home_id: "home-src".into(),
        old_home_epoch: 1,
        proof_kind: "sealed_receipt".into(),
        proof_json: json!({ "successor_restore_instance_id": i2, "sig": "ok" }).to_string(),
        confirmed_at_ms: 201,
    };

    // Proof bound to I1 MUST be rejected on I2 (even if caller passes expected = I2 or I1)!
    assert!(matches!(
        r2.record_isolation_proof_tx(&i1, &proof_i1, false, now(210)).unwrap(),
        Err(RestoreRefusal::InstanceMismatch { .. })
    ));
    assert!(matches!(
        r2.record_isolation_proof_tx(&i2, &proof_i1, false, now(211)).unwrap(),
        Err(RestoreRefusal::InstanceMismatch { .. })
    ));

    // Advance I2 with its own proof_i2, then verify I1's expected_restore_instance_id is rejected
    // on reconcile, single-item resolution, AND activation!
    r2.record_isolation_proof_tx(&i2, &proof_i2, false, now(220)).unwrap().expect("I2 proof");
    assert!(matches!(
        r2.reconcile_restored_state_tx(
            &i1,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(225)
        )
        .unwrap(),
        Err(RestoreRefusal::InstanceMismatch { .. })
    ));

    let scan = r2
        .reconcile_restored_state_tx(
            &i2,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(230),
        )
        .unwrap()
        .expect("I2 scan");
    assert_eq!(scan.unresolved.len(), 1);
    let res = RestoreResolution {
        item_kind: "effect".into(),
        item_id: "eff-cross".into(),
        generation_key: "send:1".into(),
        resolution: Resolution::Absent,
        evidence: "confirmed absent".into(),
        charged_units: None,
    };
    assert!(matches!(
        r2.record_restore_resolution_tx(&i1, "mgr-1", &res, now(235)).unwrap(),
        Err(RestoreRefusal::InstanceMismatch { .. })
    ));
    r2.record_restore_resolution_tx(&i2, "mgr-1", &res, now(240)).unwrap().expect("I2 resolution");

    let done = r2
        .reconcile_restored_state_tx(
            &i2,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(245),
        )
        .unwrap()
        .expect("I2 reconcile commit");
    assert!(done.committed);

    assert!(matches!(
        r2.activate_restored_home_tx(&i1, "mgr-1", now(250)).unwrap(),
        Err(RestoreRefusal::InstanceMismatch { .. })
    ));
    r2.activate_restored_home_tx(&i2, "mgr-1", now(255)).unwrap().expect("I2 activate");
    assert_eq!(r2.state().ws().mode, HomeMode::Active);
    // I1 remained untouched and read-only.
    assert_eq!(r1.state().ws().mode, HomeMode::RestoredReadOnly);
}

/// P0 #3: A restored project lacking a verified post-backup deletion watermark is truly isolated
/// from `search_memory`, injection, sync (`serve`), and snapshots after activation until explicitly cleared!
#[test]
fn missing_deletion_watermark_isolates_memory_from_search_sync_and_injection() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let db = init_home(
        &home_dir,
        "ws-iso",
        "home-iso",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Submit])],
    );
    let sentinel = "ISOLATED_PROJECT_MEMORY_SENTINEL_443322";
    // Insert a project memory WITHOUT a `memory_scope_state` row (missing deletion watermark!).
    db.connection()
        .execute(
            "INSERT INTO memory (memory_id, scope_kind, scope_id, dedup_key, version, tombstoned, body)
             VALUES ('mem-proj-iso', 'project', 'proj-unverified', 'dk1', 1, 0, ?1)",
            [json!({"title":"Unverified Proj","content":sentinel}).to_string()],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO memory_fts (memory_id, title, content) VALUES ('mem-proj-iso', 'Unverified Proj', ?1)",
            [sentinel],
        )
        .unwrap();
    assert_eq!(db.search_memory(sentinel, 10).unwrap(), vec!["mem-proj-iso".to_owned()]);

    let backup_path = tmp.path().join("iso.wbk");
    create_encrypted_backup(&db, &backup_path, "pass").unwrap();
    let (mut rdb, _, _) =
        restore_encrypted_backup(&backup_path, "pass", tmp.path().join("restored"), "home-iso-2", now(100))
            .unwrap();
    let inst = rdb.restore_instance_id().unwrap().expect("inst");
    let proof = IsolationProofRecord {
        old_home_id: "home-iso".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": inst, "ok": true }).to_string(),
        confirmed_at_ms: 110,
    };
    rdb.record_isolation_proof_tx(&inst, &proof, false, now(110)).unwrap().expect("proof");
    let rec = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(120),
        )
        .unwrap()
        .expect("reconcile");
    assert!(rec.committed);
    rdb.activate_restored_home_tx(&inst, "mgr-1", now(130)).unwrap().expect("activate");
    assert_eq!(rdb.state().ws().mode, HomeMode::Active);

    // After activation: scope is truly isolated from search_memory, injection, sync, AND snapshots!
    assert!(rdb.is_memory_scope_isolated("project", "proj-unverified").unwrap());
    assert!(
        rdb.search_memory(sentinel, 10).unwrap().is_empty(),
        "isolated scope MUST NOT appear in search_memory after activation"
    );
    assert!(
        rdb.list_injectable_shared_memories("project", "proj-unverified").unwrap().is_empty(),
        "isolated scope MUST NOT be injectable"
    );
    let who = Identity { workspace: "ws-iso".into(), device: "mgr-1".into() };
    let feed = Feed::MemoryProject("proj-unverified".into());
    let sync_reply = serve(
        rdb.connection(),
        &who,
        &Body::SnapshotRequest(v1::SnapshotRequest {
            feed: feed.to_string(),
            subscription: 1,
            tail_blocks: 16,
        }),
    )
    .unwrap();
    assert!(matches!(
        sync_reply.first(),
        Some(Body::Error(e)) if e.code == v1::ErrorCode::PermissionDenied as i32
    ));
    assert_eq!(
        rdb.open_feed_snapshot(&who, &feed, 1, 16, 1000, now(140)).unwrap(),
        Err(SnapshotRefusal::NotAuthorised)
    );

    // Explicitly clearing the isolated scope with a verified watermark restores search & injection!
    rdb.clear_isolated_memory_scope("project", "proj-unverified", 2, "mgr-1", now(150)).unwrap();
    assert!(!rdb.is_memory_scope_isolated("project", "proj-unverified").unwrap());
    assert_eq!(rdb.search_memory(sentinel, 10).unwrap(), vec!["mem-proj-iso".to_owned()]);
    assert_eq!(rdb.list_injectable_shared_memories("project", "proj-unverified").unwrap().len(), 1);
}

/// P0 #4: Rebinding a verifier onto the executor's host irreversibly downgrades `effective_trust`
/// from `IndependentVerified` -> `SelfVerifiedSingleHost`, propagates to derived receipts, stays
/// `SelfVerifiedSingleHost` even after rebinding away to a third host, and the publish gate sees `SelfVerifiedSingleHost`!
#[test]
fn monotonic_irreversible_trust_downgrade_across_host_rebindings_and_publish_gate() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        tmp.path(),
        "ws-trust",
        "home-trust",
        vec![
            device("exec-1", &[Role::Execute, Role::Read, Role::Submit, Role::Manage]),
            device("ver-1", &[Role::Execute, Role::Read]),
        ],
    );
    let fp1 = host_fingerprint("ws-trust", "home-trust", "macos", "host-aaa");
    let fp2 = host_fingerprint("ws-trust", "home-trust", "macos", "host-bbb");
    let fp3 = host_fingerprint("ws-trust", "home-trust", "macos", "host-ccc");
    let h1 = db
        .bind_device_host(
            "exec-1",
            &fp1,
            &HostChoice::New { label: "mac-1".into(), os_family: "macos".into() },
            "op",
            now(10),
        )
        .unwrap()
        .unwrap();
    let _h2 = db
        .bind_device_host(
            "ver-1",
            &fp2,
            &HostChoice::New { label: "mac-2".into(), os_family: "macos".into() },
            "op",
            now(11),
        )
        .unwrap()
        .unwrap();

    let (_in_obj, manifest_obj) = insert_verifying_task(&mut db, "task-t1", "sess-1", "exec-1");
    let baseline_commit = "1111111111111111111111111111111111111111";
    let template_digest = "33".repeat(32);
    let baseline_obj =
        put_json_obj(&mut db, ObjectKind::BaselineManifest, &json!({ "baseline_commit": baseline_commit }));
    drop(db);
    let mut db = HomeDb::open(tmp.path(), Durability::Off).unwrap();

    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-nv-trust".into(),
            job_kind: VerificationJobKind::NodeVerify,
            graph_id: None,
            graph_version: None,
            node_id: None,
            task_publish_key: None,
            task_id: Some("task-t1".into()),
            attempt_id: Some("att-task-t1".into()),
            task_rev: Some(3),
            manifest_digest: Some(manifest_obj.clone()),
            integration_gen: None,
            input: json!({
                "artifact_manifest_sha256": manifest_obj,
                "baseline_manifest_sha256": baseline_obj,
                "baseline_commit": baseline_commit,
                "template_digest": template_digest
            }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["src/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(20),
    )
    .unwrap()
    .expect("create job");

    let online = vec![
        OnlineVerifier { device_id: "exec-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
        OnlineVerifier { device_id: "ver-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
    ];
    let lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-nv-trust".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(30),
        )
        .unwrap()
        .expect("dispatch");
    let facts = VerifierFacts {
        workdir_nonce: lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&lease.identity, "ver-1", &facts, now(40)).unwrap().expect("claim");
    let log_sha = db
        .commit_job_upload(&lease.identity, "ver-1", ObjectKind::VerifyLog, b"ok", now(50))
        .unwrap()
        .expect("upload log");
    let res_val = json!({
        "passed": true,
        "exit_code": 0,
        "result_commit": "0123456789abcdef0123456789abcdef01234567",
        "tree_sha": "fedcba9876543210fedcba9876543210fedcba98",
        "baseline_commit": baseline_commit,
        "template_digest": template_digest,
        "log_object_sha256": log_sha
    });
    let report = JobReport {
        result_digest: hex(&job_result_digest(&res_val).unwrap()),
        result: res_val,
        exit_evidence: ReleaseEvidence::Stopped,
        facts,
    };
    db.report_verification_job(&lease.identity, "ver-1", &report, now(60)).unwrap().expect("report");
    assert_eq!(
        db.verification_receipt_trust(&lease.identity.assignment_id).unwrap(),
        Some(VerificationTrust::IndependentVerified)
    );

    // Register task_publish + a settled build_candidate receipt (originally IndependentVerified) for task-t1.
    let req_obj = put_json_obj(&mut db, ObjectKind::EffectRequest, &json!({}));
    db.connection()
        .execute(
            "INSERT INTO task_publish (task_publish_key, task_id, repo_id, publisher_device_id, target_branch, expected_target_sha, integration_gen)
             VALUES ('tp-t1', 'task-t1', 'repo-1', 'exec-1', 'main', '5555555555555555555555555555555555555555', 1)",
            [],
        )
        .unwrap();
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-bc-trust".into(),
            job_kind: VerificationJobKind::BuildCandidate,
            graph_id: None,
            graph_version: None,
            node_id: None,
            task_publish_key: Some("tp-t1".into()),
            task_id: Some("task-t1".into()),
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: Some(1),
            input: json!({ "artifact_manifest_sha256": manifest_obj }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["src/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(65),
    )
    .unwrap()
    .expect("create bc");
    let bc_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-bc-trust".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(70),
        )
        .unwrap()
        .expect("dispatch bc");
    let bc_facts = VerifierFacts {
        workdir_nonce: bc_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&bc_lease.identity, "ver-1", &bc_facts, now(75)).unwrap().expect("claim bc");
    let (cand_sha, cand_tree, cand_bundle_bytes) =
        make_single_commit_bundle(&[("src/lib.rs", "pub fn ok() -> bool { true }\n")]);
    let bc_log_bytes = b"bc ok";
    let bc_log = db
        .commit_job_upload(&bc_lease.identity, "ver-1", ObjectKind::VerifyLog, bc_log_bytes, now(80))
        .unwrap()
        .unwrap();
    let bc_bundle = db
        .commit_job_upload(
            &bc_lease.identity,
            "ver-1",
            ObjectKind::CandidateBundle,
            &cand_bundle_bytes,
            now(81),
        )
        .unwrap()
        .unwrap();
    let bc_diff = db
        .commit_job_upload(&bc_lease.identity, "ver-1", ObjectKind::IntegrationDiff, b"diff", now(82))
        .unwrap()
        .unwrap();
    let bc_res = json!({
        "candidate_sha": cand_sha,
        "tree_sha": cand_tree,
        "candidate_bundle_sha256": bc_bundle,
        "diff_object_sha256": bc_diff,
        "diff_complete": true,
        "test_digest": hex(&compute_test_digest(&cand_sha, 0, bc_log_bytes)),
        "exit_code": 0,
        "log_object_sha256": bc_log,
        "passed": true
    });
    let bc_report = JobReport {
        result_digest: hex(&job_result_digest(&bc_res).unwrap()),
        result: bc_res,
        exit_evidence: ReleaseEvidence::Stopped,
        facts: bc_facts,
    };
    db.report_verification_job(&bc_lease.identity, "ver-1", &bc_report, now(85)).unwrap().expect("report bc");
    assert_eq!(
        db.verification_receipt_trust(&bc_lease.identity.assignment_id).unwrap(),
        Some(VerificationTrust::IndependentVerified)
    );

    // Now rebind ver-1 ONTO exec-1's host (h1) -> trust MUST downgrade to SelfVerifiedSingleHost!
    db.bind_device_host("ver-1", &fp1, &HostChoice::Existing(h1.host_id.clone()), "op", now(100))
        .unwrap()
        .expect("rebind onto h1");
    assert_eq!(
        db.verification_receipt_trust(&lease.identity.assignment_id).unwrap(),
        Some(VerificationTrust::SelfVerifiedSingleHost)
    );
    assert_eq!(
        db.verification_receipt_trust(&bc_lease.identity.assignment_id).unwrap(),
        Some(VerificationTrust::SelfVerifiedSingleHost)
    );

    // Rebind ver-1 AWAY to a brand-new third host h3 -> trust MUST STAY SelfVerifiedSingleHost forever!
    db.bind_device_host(
        "ver-1",
        &fp3,
        &HostChoice::New { label: "mac-3".into(), os_family: "macos".into() },
        "op",
        now(110),
    )
    .unwrap()
    .expect("rebind away to h3");
    assert_eq!(
        db.verification_receipt_trust(&lease.identity.assignment_id).unwrap(),
        Some(VerificationTrust::SelfVerifiedSingleHost),
        "trust MUST NOT bounce back to IndependentVerified after rebinding away"
    );
    assert_eq!(
        db.verification_receipt_trust(&bc_lease.identity.assignment_id).unwrap(),
        Some(VerificationTrust::SelfVerifiedSingleHost)
    );

    // Verify SQL publish_authorization_ready trigger sees effective_trust = 1 (SelfVerifiedSingleHost):
    // publishing with verification_trust = 2 (IndependentVerified) MUST FAIL, while 1 succeeds!
    db.connection()
        .execute(
            "INSERT INTO effect_v2 (effect_id, intent_key, session, task_id, kind, state, send_gen, last_send_gen, params_digest, request_object, rev)
             VALUES ('eff-pub', 'ik-pub', 'sess-1', 'task-t1', 2, 3, 1, 1, zeroblob(32), ?1, 1)",
            [&req_obj],
        )
        .unwrap();
    let pub_indep = db.connection().execute(
        "INSERT INTO publish_authorization (effect_id, send_gen, subject_kind, subject_id, subject_version, integration_gen, repo_id, publisher_device_id, target_branch, expected_target_sha, new_ref, candidate_sha, candidate_bundle_sha256, diff_object_sha256, diff_complete, test_digest, test_log_object, verification_trust, policy_generation, expires_at_ms, binding_digest)
         VALUES ('eff-pub', 1, 'task', 'tp-t1', 1, 1, 'repo-1', 'exec-1', 'main', '5555555555555555555555555555555555555555', 'refs/heads/wovra/t1', ?1, ?2, ?3, 1, zeroblob(32), ?4, 2, 1, 999999, zeroblob(32))",
        params![cand_sha, bc_bundle, bc_diff, bc_log],
    );
    assert!(pub_indep.is_err(), "publish gate must reject IndependentVerified after monotonic downgrade");

    let pub_self = db.connection().execute(
        "INSERT INTO publish_authorization (effect_id, send_gen, subject_kind, subject_id, subject_version, integration_gen, repo_id, publisher_device_id, target_branch, expected_target_sha, new_ref, candidate_sha, candidate_bundle_sha256, diff_object_sha256, diff_complete, test_digest, test_log_object, verification_trust, policy_generation, expires_at_ms, binding_digest)
         VALUES ('eff-pub', 1, 'task', 'tp-t1', 1, 1, 'repo-1', 'exec-1', 'main', '5555555555555555555555555555555555555555', 'refs/heads/wovra/t1', ?1, ?2, ?3, 1, zeroblob(32), ?4, 1, 1, 999999, zeroblob(32))",
        params![cand_sha, bc_bundle, bc_diff, bc_log],
    );
    assert!(
        pub_self.is_ok(),
        "publish gate should allow SelfVerifiedSingleHost (trust=1) with online approval"
    );
}

/// P0 #5 & P1 #8: Reject missing/incomplete evidence (missing tree_sha / baseline_commit /
/// template_digest on NodeVerify, missing ordered_parents on ComposeBaseline, diff_complete=false
/// on BuildCandidate), AND verify advancing `task_graph.integration_gen` 1 -> 2 seals gen-1
/// `BuildCandidate` and returns `AssignmentStale` on renew/report!
#[test]
fn verification_job_evidence_checks_and_integration_gen_staleness() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        tmp.path(),
        "ws-ev",
        "home-ev",
        vec![
            device("exec-1", &[Role::Execute, Role::Read, Role::Submit, Role::Manage]),
            device("ver-1", &[Role::Execute, Role::Read]),
        ],
    );
    let fp1 = host_fingerprint("ws-ev", "home-ev", "macos", "ev-a");
    let fp2 = host_fingerprint("ws-ev", "home-ev", "macos", "ev-b");
    db.bind_device_host(
        "exec-1",
        &fp1,
        &HostChoice::New { label: "a".into(), os_family: "macos".into() },
        "op",
        now(10),
    )
    .unwrap()
    .unwrap();
    db.bind_device_host(
        "ver-1",
        &fp2,
        &HostChoice::New { label: "b".into(), os_family: "macos".into() },
        "op",
        now(11),
    )
    .unwrap()
    .unwrap();

    let (_in_obj, manifest_obj) = insert_verifying_task(&mut db, "task-ev", "sess-1", "exec-1");
    let baseline_commit = "1111111111111111111111111111111111111111";
    let template_digest = "22".repeat(32);
    let baseline_obj =
        put_json_obj(&mut db, ObjectKind::BaselineManifest, &json!({ "baseline_commit": baseline_commit }));
    let plan_obj = put_json_obj(&mut db, ObjectKind::GraphPlan, &json!({}));
    db.connection()
        .execute(
            "INSERT INTO task_graph VALUES ('g-ev', 'sess-1', 1, 'b-1', 'p-1', 1, 5, 'pb-1', 'repo-1', 'exec-1', 'main', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 2, '{}')",
            [],
        )
        .unwrap();
    db.connection()
        .execute("INSERT INTO graph_plan VALUES ('g-ev', 1, zeroblob(32), ?1, 10)", [&plan_obj])
        .unwrap();
    drop(db);
    let mut db = HomeDb::open(tmp.path(), Durability::Off).unwrap();

    let online = vec![
        OnlineVerifier { device_id: "exec-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
        OnlineVerifier { device_id: "ver-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
    ];

    // 1. NodeVerify missing tree_sha / baseline_commit / template_digest MUST be refused!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-nv-neg".into(),
            job_kind: VerificationJobKind::NodeVerify,
            graph_id: None,
            graph_version: None,
            node_id: None,
            task_publish_key: None,
            task_id: Some("task-ev".into()),
            attempt_id: Some("att-task-ev".into()),
            task_rev: Some(3),
            manifest_digest: Some(manifest_obj.clone()),
            integration_gen: None,
            input: json!({
                "artifact_manifest_sha256": manifest_obj,
                "baseline_manifest_sha256": baseline_obj,
                "baseline_commit": baseline_commit,
                "template_digest": template_digest
            }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["a/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(20),
    )
    .unwrap()
    .unwrap();
    let nv_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-nv-neg".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(30),
        )
        .unwrap()
        .unwrap();
    let nv_facts = VerifierFacts {
        workdir_nonce: nv_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&nv_lease.identity, "ver-1", &nv_facts, now(35)).unwrap().unwrap();
    let nv_log = db
        .commit_job_upload(&nv_lease.identity, "ver-1", ObjectKind::VerifyLog, b"log", now(40))
        .unwrap()
        .unwrap();
    for bad in [
        // missing tree_sha
        json!({ "passed": true, "exit_code": 0, "result_commit": "0123456789abcdef0123456789abcdef01234567", "baseline_commit": baseline_commit, "template_digest": template_digest, "log_object_sha256": nv_log }),
        // wrong baseline_commit
        json!({ "passed": true, "exit_code": 0, "result_commit": "0123456789abcdef0123456789abcdef01234567", "tree_sha": "fedcba9876543210fedcba9876543210fedcba98", "baseline_commit": "9999999999999999999999999999999999999999", "template_digest": template_digest, "log_object_sha256": nv_log }),
        // missing template_digest
        json!({ "passed": true, "exit_code": 0, "result_commit": "0123456789abcdef0123456789abcdef01234567", "tree_sha": "fedcba9876543210fedcba9876543210fedcba98", "baseline_commit": baseline_commit, "log_object_sha256": nv_log }),
    ] {
        let rep = JobReport {
            result_digest: hex(&job_result_digest(&bad).unwrap()),
            result: bad,
            exit_evidence: ReleaseEvidence::Stopped,
            facts: nv_facts.clone(),
        };
        assert!(matches!(
            db.report_verification_job(&nv_lease.identity, "ver-1", &rep, now(45)).unwrap(),
            Err(JobRefusal::InvalidMessage(_))
        ));
    }

    // 2. ComposeBaseline without ordered_parents MUST be refused!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-cb-neg".into(),
            job_kind: VerificationJobKind::ComposeBaseline,
            graph_id: Some("g-ev".into()),
            graph_version: Some(1),
            node_id: Some("n1".into()),
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: None,
            input: json!({ "ordered_parents": [] }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["b/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(50),
    )
    .unwrap()
    .unwrap();
    let cb_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-cb-neg".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(55),
        )
        .unwrap()
        .unwrap();
    let cb_facts = VerifierFacts {
        workdir_nonce: cb_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&cb_lease.identity, "ver-1", &cb_facts, now(56)).unwrap().unwrap();
    let comp_sha = "7777777777777777777777777777777777777777";
    let cb_bundle = db
        .commit_job_upload(
            &cb_lease.identity,
            "ver-1",
            ObjectKind::ComposedBundle,
            format!("# v2 git bundle\n{comp_sha} refs/heads/base\n\n").as_bytes(),
            now(57),
        )
        .unwrap()
        .unwrap();
    let cb_res = json!({
        "outcome": "composed",
        "composed_commit": comp_sha,
        "tree_sha": "fedcba9876543210fedcba9876543210fedcba98",
        "composed_bundle_sha256": cb_bundle
    });
    let cb_rep = JobReport {
        result_digest: hex(&job_result_digest(&cb_res).unwrap()),
        result: cb_res,
        exit_evidence: ReleaseEvidence::Stopped,
        facts: cb_facts,
    };
    assert!(matches!(
        db.report_verification_job(&cb_lease.identity, "ver-1", &cb_rep, now(58)).unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));

    // 3. BuildCandidate with diff_complete = false MUST be refused; AND advancing integration_gen
    //    1 -> 2 on task_graph MUST make gen-1 renew return AssignmentStale!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-bc-gen1".into(),
            job_kind: VerificationJobKind::BuildCandidate,
            graph_id: Some("g-ev".into()),
            graph_version: Some(1),
            node_id: None,
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: Some(1),
            input: json!({ "artifact_manifest_sha256": manifest_obj }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["c/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(60),
    )
    .unwrap()
    .unwrap();
    let bc_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-bc-gen1".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(65),
        )
        .unwrap()
        .unwrap();
    let bc_facts = VerifierFacts {
        workdir_nonce: bc_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&bc_lease.identity, "ver-1", &bc_facts, now(70)).unwrap().unwrap();
    let bc_log = db
        .commit_job_upload(&bc_lease.identity, "ver-1", ObjectKind::VerifyLog, b"log", now(71))
        .unwrap()
        .unwrap();
    let cand_sha = "8888888888888888888888888888888888888888";
    let bc_bundle = db
        .commit_job_upload(
            &bc_lease.identity,
            "ver-1",
            ObjectKind::CandidateBundle,
            format!("# v2 git bundle\n{cand_sha} refs/heads/cand\n\n").as_bytes(),
            now(72),
        )
        .unwrap()
        .unwrap();
    let bc_diff = db
        .commit_job_upload(&bc_lease.identity, "ver-1", ObjectKind::IntegrationDiff, b"diff", now(73))
        .unwrap()
        .unwrap();
    // diff_complete: false MUST fail!
    let bad_bc = json!({
        "candidate_sha": cand_sha,
        "tree_sha": "fedcba9876543210fedcba9876543210fedcba98",
        "candidate_bundle_sha256": bc_bundle,
        "diff_object_sha256": bc_diff,
        "diff_complete": false,
        "test_digest": "bb".repeat(32),
        "exit_code": 0,
        "log_object_sha256": bc_log,
        "passed": true
    });
    let bad_bc_rep = JobReport {
        result_digest: hex(&job_result_digest(&bad_bc).unwrap()),
        result: bad_bc,
        exit_evidence: ReleaseEvidence::Stopped,
        facts: bc_facts,
    };
    assert!(matches!(
        db.report_verification_job(&bc_lease.identity, "ver-1", &bad_bc_rep, now(74)).unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));

    // Advance task_graph.integration_gen 1 -> 2 directly (testing live authority check on renew)!
    db.connection().execute("UPDATE task_graph SET integration_gen = 2 WHERE graph_id = 'g-ev'", []).unwrap();
    let renew_stale = db.renew_verification_job(&bc_lease.identity, "ver-1", 500, now(80)).unwrap();
    assert!(
        matches!(renew_stale, JobRenewOutcome::AssignmentStale { cancel: Some(_) }),
        "advancing integration_gen 1 -> 2 must return AssignmentStale and seal gen-1 BuildCandidate"
    );
    assert!(db.unproven_stops().unwrap().iter().any(|s| s.assignment_id == bc_lease.identity.assignment_id));
}

/// P1 #7: Resolving an `UNCERTAIN` intent delivery in `reconcile` transitions BOTH
/// `input_delivery_attempt.state` and `logical_input.state` out of `UNCERTAIN` (6 -> 8 / 4).
#[test]
fn restore_intent_resolution_updates_logical_input_and_delivery_attempt() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let mut db = init_home(
        &home_dir,
        "ws-int",
        "home-int",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Submit, Role::Execute])],
    );
    let _ = insert_verifying_task(&mut db, "task-inp", "sess-1", "mgr-1");
    db.connection()
        .execute(
            "INSERT INTO logical_input (task_id, input_no, logical_input_id, command_id, state, carried_to_task, updated_at_ms)
             VALUES ('task-inp', 1, 'linp-1', 'cmd-i1', 6, NULL, 10)",
            [],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO input_delivery_attempt (task_id, logical_input_id, delivery_no, attempt_id, turn_id, steer_id, state, upstream_code, updated_at_ms)
             VALUES ('task-inp', 'linp-1', 1, 'att-task-inp', 'turn-1', 'steer-1', 6, NULL, 10)",
            [],
        )
        .unwrap();

    let backup_path = tmp.path().join("int.wbk");
    create_encrypted_backup(&db, &backup_path, "pass").unwrap();
    let (mut rdb, _, _) =
        restore_encrypted_backup(&backup_path, "pass", tmp.path().join("restored"), "home-int-2", now(100))
            .unwrap();
    let inst = rdb.restore_instance_id().unwrap().expect("inst");
    let proof = IsolationProofRecord {
        old_home_id: "home-int".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": inst, "ok": true }).to_string(),
        confirmed_at_ms: 110,
    };
    rdb.record_isolation_proof_tx(&inst, &proof, false, now(110)).unwrap().expect("proof");
    let scan = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(120),
        )
        .unwrap()
        .expect("scan");
    assert!(scan.unresolved.iter().any(|i| i.item_kind == "intent" && i.item_id == "linp-1"));

    // Resolve the uncertain delivery as Absent -> transitions both tables from UNCERTAIN (6) to USER_SKIPPED (8)!
    rdb.record_restore_resolution_tx(
        &inst,
        "mgr-1",
        &RestoreResolution {
            item_kind: "intent".into(),
            item_id: "linp-1".into(),
            generation_key: "delivery:task-inp:1".into(),
            resolution: Resolution::Absent,
            evidence: "engine logs show input never executed".into(),
            charged_units: None,
        },
        now(125),
    )
    .unwrap()
    .expect("resolve intent");

    let del_state: i64 = rdb
        .connection()
        .query_row(
            "SELECT state FROM input_delivery_attempt WHERE task_id = 'task-inp' AND logical_input_id = 'linp-1' AND delivery_no = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let inp_state: i64 = rdb
        .connection()
        .query_row(
            "SELECT state FROM logical_input WHERE task_id = 'task-inp' AND logical_input_id = 'linp-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(del_state, 8, "delivery attempt must leave UNCERTAIN -> USER_SKIPPED");
    assert_eq!(inp_state, 8, "logical_input must leave UNCERTAIN -> USER_SKIPPED");

    let done = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(130),
        )
        .unwrap()
        .expect("commit reconcile");
    assert!(done.committed);
    rdb.activate_restored_home_tx(&inst, "mgr-1", now(140)).unwrap().expect("activate");
}

/// P0 #6 & P1 #9: `BuddyPrivate` `memory_approve` audit IDs NEVER leak into `HomeDb`;
/// WAL-consistent frozen snapshot isolates resume from live `m1.db` edits; and mutating a
/// private row `v2 -> v3` (same row count!) after `AfterPrivateCopy` is caught before switch!
#[test]
fn m1_migration_private_audit_isolation_frozen_wal_and_per_row_version_verification() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let m1_path = tmp.path().join("m1.db");
    create_sample_m1_db(&m1_path, &repo_dir);

    // Put m1.db into WAL mode and add a BuddyPrivate `memory_approve` audit referencing `pprop-approved`!
    {
        let conn = Connection::open(&m1_path).unwrap();
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0)).unwrap();
        conn.execute(
            "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason)
             VALUES (60, 'user', 'memory_approve', 'pprop-approved', 1, 'approved private proposal')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason)
             VALUES (65, 'user', 'memory_reject', 'sprop-rejected', 1, 'rejected shared proposal')",
            [],
        )
        .unwrap();
    }

    let mut device_map = BTreeMap::new();
    device_map.insert("dev-local".into(), "dev-home-1".into());

    // 1. Test P0 #6: `pprop-approved` (BuddyPrivate) MUST NOT appear anywhere in HomeDb!
    {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            "ws-p6",
            "home-p6",
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();

        let M1MigrationOutcome::Completed(report) =
            migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-p6").unwrap()
        else {
            panic!("expected Completed");
        };
        assert_eq!(report.stage, "switched");

        // Zero Home audit rows or bytes may contain `pprop-approved`!
        let leaked_rows: i64 = home
            .connection()
            .query_row("SELECT COUNT(*) FROM audit WHERE target = 'pprop-approved'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(leaked_rows, 0, "BuddyPrivate memory_approve proposal ID leaked into HomeDb.audit!");
        assert_eq!(
            scan_bytes_for_needle(
                &[run_dir.path().join("home/home.db"), run_dir.path().join("home/home.db-wal")],
                b"pprop-approved"
            ),
            0,
            "BuddyPrivate proposal ID must not appear anywhere in HomeDb bytes!"
        );
        // Meanwhile it WAS preserved in device-local private_audit, and shared `sprop-rejected` went to HomeDb!
        assert!(
            pdb.audit_rows()
                .unwrap()
                .iter()
                .any(|a| a.action == "memory_approve" && a.target == "pprop-approved")
        );
        let shared_reject: i64 = home
            .connection()
            .query_row("SELECT COUNT(*) FROM audit WHERE target = 'sprop-rejected'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(shared_reject, 1);
    }

    // 2. Test P1 #9a: After `AfterPrivateCopy`, mutate a private row in `PrivateMemoryDb` v2 -> v3
    //    (SAME row count!) -> resume MUST detect the per-row version/hash mismatch and refuse switch!
    {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            "ws-p9",
            "home-p9",
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();

        let err = migrate_m1_db_scope_first_with_fault(
            &m1_path,
            &mut home,
            &mut pdb,
            &device_map,
            "bind-p9",
            Some(M1MigrationFault::AfterPrivateCopy),
        );
        assert!(err.is_err());

        // Mutate `priv-1` from version 2 -> version 3 (SAME row count!) inside PrivateMemoryDb!
        pdb.put_memory(&PrivateMemoryInput {
            memory_id: "priv-1".into(),
            buddy_id: "buddy-1".into(),
            version: 3,
            expires_at_ms: None,
            payload: PrivateMemoryPayload {
                title: "Tampered".into(),
                content: "MUTATED_AFTER_COPY".into(),
                tags: vec![],
                allowed_models: vec![],
                source: "user_direct".into(),
                created_at_ms: 100,
                updated_at_ms: 999,
            },
        })
        .unwrap();

        let resume = migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-p9");
        assert!(
            resume.is_err(),
            "resume MUST detect private row v2 -> v3 mutation even though row count is unchanged!"
        );
        let stage: String = home
            .connection()
            .query_row("SELECT stage FROM import_run WHERE source_binding_id = 'bind-p9'", [], |r| r.get(0))
            .unwrap();
        assert_ne!(stage, "switched", "migration must not switch when private per-row verification fails");
    }

    // 3. Test P1 #9b: Mutating the live `m1.db` AFTER `AfterFreeze` does NOT break or alter resume
    //    because resume reads from the frozen WAL-consistent snapshot!
    {
        let run_dir = TempDir::new().unwrap();
        let m1_copy = run_dir.path().join("m1-live.db");
        fs::copy(&m1_path, &m1_copy).unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            "ws-p9b",
            "home-p9b",
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();

        assert!(
            migrate_m1_db_scope_first_with_fault(
                &m1_copy,
                &mut home,
                &mut pdb,
                &device_map,
                "bind-p9b",
                Some(M1MigrationFault::AfterFreeze),
            )
            .is_err()
        );
        // Mutate the live m1_copy AFTER freeze; resume must cleanly finish from the frozen snapshot!
        {
            let conn = Connection::open(&m1_copy).unwrap();
            conn.execute("UPDATE m1_memory SET version = 99 WHERE id = 'priv-1'", []).unwrap();
        }
        let outcome =
            migrate_m1_db_scope_first(&m1_copy, &mut home, &mut pdb, &device_map, "bind-p9b").unwrap();
        assert!(matches!(outcome, M1MigrationOutcome::Completed(r) if r.stage == "switched"));
        let priv_mems = pdb.list_memories_local("buddy-1").unwrap();
        assert_eq!(priv_mems[0].version, 2, "must have migrated frozen version 2, not mutated 99");
    }
}

/// P1 #10 & P1 #11: Reopening a matching unexpired snapshot reuses it without breaking earlier
/// cursors, AND oversized entries (600 KiB) are externalized so every encoded snapshot page stays
/// `<= min(negotiated_max_frame, 512 KiB)` and must be retrieved & verified before projection swap!
#[test]
fn snapshot_reuses_matching_cursor_and_externalizes_oversized_600kib_item() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let home = init_home(
        &home_dir,
        "ws-big",
        "home-big",
        vec![device("dev-1", &[Role::Read, Role::Submit, Role::Manage])],
    );
    let who = Identity { workspace: "ws-big".into(), device: "dev-1".into() };
    let feed = Feed::Directory;

    // Seed 260 normal items (to span 2 pages) PLUS one oversized 600 KiB item!
    let huge_text = "A".repeat(600 * 1024);
    {
        let conn = home.connection();
        for i in 1..=260u64 {
            let ev = v1::Event {
                feed: feed.to_string(),
                generation: 1,
                seq: i,
                cause: String::new(),
                kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
                    task: format!("task-{i:04}"),
                    rev: 1,
                    state: TaskState::Queued as i32,
                    session: "s1".into(),
                    reason: format!("Normal {i}"),
                    runner: String::new(),
                })),
            };
            let bytes = wovra_protocol::encode_event(&ev);
            let key = wovra_protocol::item_key(&ev).unwrap();
            conn.execute(
                "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), i as i64, (i * 10) as i64, &bytes],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO item (feed, key, seq, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), key, i as i64, &bytes],
            )
            .unwrap();
        }
        let big_ev = v1::Event {
            feed: feed.to_string(),
            generation: 1,
            seq: 261,
            cause: String::new(),
            kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
                task: "task-huge".into(),
                rev: 1,
                state: TaskState::Queued as i32,
                session: "s1".into(),
                reason: huge_text.clone(),
                runner: String::new(),
            })),
        };
        let big_bytes = wovra_protocol::encode_event(&big_ev);
        let big_key = wovra_protocol::item_key(&big_ev).unwrap();
        conn.execute(
            "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, 261, 2610, ?2)",
            params![feed.to_string(), &big_bytes],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO item (feed, key, seq, body) VALUES (?1, ?2, 261, ?3)",
            params![feed.to_string(), big_key, &big_bytes],
        )
        .unwrap();
        let f_body = serde_json::to_string(&wovra_core::home::FeedState {
            generation: 1,
            seq: 261,
            trimmed: 0,
            ..Default::default()
        })
        .unwrap();
        conn.execute("INSERT OR REPLACE INTO feed (name, body) VALUES (?1, ?2)", [feed.to_string(), f_body])
            .unwrap();
    }
    let mut home = HomeDb::open(&home_dir, Durability::Off).unwrap();

    // Open snapshot with negotiated_max_frame = 1 MiB -> cap is min(1 MiB, 512 KiB) = 512 KiB!
    let m1 = home
        .open_feed_snapshot_with_max_frame(&who, &feed, 1, 64, 500, 1024 * 1024, now(100))
        .unwrap()
        .expect("open snapshot 1");
    assert_eq!(m1.total_items, 261);
    assert_eq!(m1.external_refs.len(), 1, "600 KiB item must be externalized");
    assert_eq!(m1.external_refs[0].kind, "snapshot_event");
    assert_eq!(m1.external_refs[0].item_key, "i/task/task-huge");
    assert_eq!(m1.external_refs[0].seq, 261);

    // Fetch page 1.
    let p1 = home.feed_snapshot_page(&who, &m1.snapshot_id, "", now(110)).unwrap().expect("page 1");
    assert!(p1.body.len() <= SNAPSHOT_MAX_PAGE_BYTES);

    // P1 #10: Opening a SECOND snapshot for the same (device, feed, gen, sub) while unexpired
    // MUST reuse m1 without breaking the first cursor!
    let m2 = home
        .open_feed_snapshot_with_max_frame(&who, &feed, 1, 64, 500, 1024 * 1024, now(120))
        .unwrap()
        .expect("open snapshot 2");
    assert_eq!(m2.snapshot_id, m1.snapshot_id, "valid matching snapshot must be reused");

    // Fetching page 2 with page 1's cursor STILL succeeds!
    let p2 = home
        .feed_snapshot_page(&who, &m1.snapshot_id, &p1.last_key, now(130))
        .unwrap()
        .expect("page 2 with earlier cursor");
    assert!(p2.last);
    assert!(p2.body.len() <= SNAPSHOT_MAX_PAGE_BYTES);

    // Stage on ReplicaDb: after last page, Replica MUST return NeedExternal (NOT swap early!).
    let mut rep = ReplicaDb::open_for(
        tmp.path().join("replica.db"),
        Durability::Off,
        Some(&Owner { account_id: "acc".into(), workspace_id: "ws-big".into() }),
        false,
    )
    .unwrap();
    rep.write(|tx| {
        tx.set_home("home-big", 1)?;
        let _ = begin_subscription(tx, &feed.to_string())?;
        Ok::<_, StoreError>(())
    })
    .unwrap();

    rep.begin_snapshot_stage(&m1, 1000).unwrap();
    rep.stage_snapshot_page(&p1, 1010).unwrap();
    let after_last = rep.stage_snapshot_page(&p2, 1020).unwrap();
    let missing = match after_last {
        StageOutcome::NeedExternal { snapshot_id, missing } => {
            assert_eq!(snapshot_id, m1.snapshot_id);
            missing
        }
        other => panic!("expected NeedExternal before retrieving 600 KiB object, got {other:?}"),
    };
    assert_eq!(missing.len(), 1);
    assert!(rep.items(&feed).unwrap().is_empty(), "projection must not swap before external object verified");

    // Fetch verified external object from Home via scoped feed_object_grant & stage into Replica!
    let ext_bytes = home
        .fetch_snapshot_external_object(&who, &m1.snapshot_id, &missing[0].sha256, now(140))
        .unwrap()
        .expect("fetch external object");
    assert!(ext_bytes.len() > SNAPSHOT_MAX_PAGE_BYTES);

    // Tampered external bytes MUST discard staging without advancing ready/H!
    let mut bad_bytes = ext_bytes.clone();
    bad_bytes[0] ^= 0xff;
    assert_eq!(
        rep.stage_snapshot_external_object(&m1.snapshot_id, &missing[0].sha256, &bad_bytes, 1030).unwrap(),
        StageOutcome::Discarded(StageDiscard::Invalid)
    );
    assert!(!rep.read(|tx| tx.pos(&feed.to_string())).unwrap().unwrap().ready);

    // Clean replay with valid external bytes atomically swaps the full 261-item projection!
    rep.begin_snapshot_stage(&m1, 1040).unwrap();
    rep.stage_snapshot_page(&p1, 1050).unwrap();
    assert!(matches!(rep.stage_snapshot_page(&p2, 1060).unwrap(), StageOutcome::NeedExternal { .. }));
    assert_eq!(
        rep.stage_snapshot_external_object(&m1.snapshot_id, &missing[0].sha256, &ext_bytes, 1070).unwrap(),
        StageOutcome::Applied { watermark: 261 }
    );
    let items = rep.items(&feed).unwrap();
    assert_eq!(items.len(), 261);
    assert!(items.iter().any(|e| match &e.kind {
        Some(v1::event::Kind::TaskChanged(t)) => t.task == "task-huge" && t.reason.len() == 600 * 1024,
        _ => false,
    }));
}

// =========================================================================
// Round-2 Astra Re-review Regression Tests (P0 #1, #2, #3, #5, #6; P1 #7, #9, #11)
// =========================================================================

/// Round-2 P0 #1: `HomeDb::backup` -> `HomeDb::open_restored` MUST upsert `home_restore_origin`
/// on first restore AND reject legacy one-step `ConfirmIsolation` unconditionally (even if
/// `home_restore_origin` were missing).
#[test]
fn open_restored_upserts_origin_and_refuses_legacy_confirm_isolation_unconditionally() {
    let tmp = TempDir::new().unwrap();
    let orig_dir = tmp.path().join("orig");
    let db = init_home(
        &orig_dir,
        "ws-r1",
        "home-orig",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Submit])],
    );
    let backup_dir = tmp.path().join("backup-dir");
    db.backup(&backup_dir).unwrap();

    // A name nobody could connect to changes nothing.
    let files = || {
        let all = fs::read_dir(&backup_dir).unwrap().map(|e| e.unwrap().path());
        let mut all: Vec<_> = all.map(|p| (p.clone(), fs::read(p).ok())).collect();
        all.sort();
        all
    };
    let before = files();
    for id in ["", " ", "家", "Zuhause 2", "home\n1", &"h".repeat(65)] {
        let e = HomeDb::open_restored(&backup_dir, Durability::Off, id, now(100)).err().unwrap();
        assert!(e.to_string().contains("ERR_HOME_ID_INVALID"), "{id:?}: {e}");
        assert_eq!(files(), before, "{id:?}");
    }

    let (mut rdb, _) =
        HomeDb::open_restored(&backup_dir, Durability::Off, "home-restored", now(100)).unwrap();
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);

    // First-time restore via HomeDb::open_restored MUST have upserted home_restore_origin!
    let origin = rdb.get_restore_origin().unwrap().expect("home_restore_origin must be upserted");
    assert_eq!(origin.old_home_id, "home-orig");
    assert_eq!(origin.old_home_epoch, 1);
    assert!(!origin.restore_instance_id.is_empty());

    let cmd = make_cmd(
        "ws-r1",
        "mgr-1",
        "cmd-legacy-1",
        CmdKind::ConfirmIsolation(v1::ConfirmIsolation {
            evidence: "old_home=home-orig;epoch=1;proof=external_attestation:abc".into(),
        }),
    );
    let dec = rdb.handle(&cmd, now(110)).unwrap();
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);
    assert!(matches!(
        dec.send.first().map(|(_, b)| b),
        Some(Body::Error(e)) if e.code == v1::ErrorCode::Unsupported as i32
    ));

    let proof = IsolationProofRecord {
        old_home_id: "home-orig".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": origin.restore_instance_id }).to_string(),
        confirmed_at_ms: 115,
    };
    let dec2 = rdb.confirm_isolation_tx(&cmd, &proof, false, now(115)).unwrap();
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);
    assert!(matches!(
        dec2.send.first().map(|(_, b)| b),
        Some(Body::Error(e)) if e.code == v1::ErrorCode::Unsupported as i32
    ));

    // Even if home_restore_origin were manually deleted, ConfirmIsolation is STILL refused unconditionally!
    rdb.connection().execute("DELETE FROM home_restore_origin", []).unwrap();
    let dec3 = rdb.handle(&cmd, now(120)).unwrap();
    assert_eq!(rdb.state().ws().mode, HomeMode::RestoredReadOnly);
    assert!(matches!(
        dec3.send.first().map(|(_, b)| b),
        Some(Body::Error(e)) if e.code == v1::ErrorCode::Unsupported as i32
    ));
}

/// Round-2 P0 #2: Proof parser MUST validate ALL typed instance fields — rejecting conflicting
/// `restore_instance_id` vs `successor_restore_instance_id` AND requiring
/// `successor_restore_instance_id` on `sealed_receipt`.
#[test]
fn restore_proof_rejects_conflicting_instance_ids_and_missing_successor_field() {
    let tmp = TempDir::new().unwrap();
    let db = init_home(
        &tmp.path().join("orig"),
        "ws-r2",
        "home-r2-old",
        vec![device("mgr-1", &[Role::Manage, Role::Read])],
    );
    let bak = tmp.path().join("r2.wbk");
    create_encrypted_backup(&db, &bak, "pw").unwrap();
    let (mut rdb, _, _) =
        restore_encrypted_backup(&bak, "pw", tmp.path().join("restored"), "home-r2-new", now(100)).unwrap();
    let inst = rdb.restore_instance_id().unwrap().expect("inst");

    // 1. Conflicting `restore_instance_id` (inst) vs `successor_restore_instance_id` ("other") on sealed_receipt -> REJECTED!
    let conflict_sealed = IsolationProofRecord {
        old_home_id: "home-r2-old".into(),
        old_home_epoch: 1,
        proof_kind: "sealed_receipt".into(),
        proof_json: json!({
            "restore_instance_id": inst,
            "successor_restore_instance_id": "inst-other"
        })
        .to_string(),
        confirmed_at_ms: 110,
    };
    assert!(matches!(
        rdb.record_isolation_proof_tx(&inst, &conflict_sealed, true, now(110)).unwrap(),
        Err(RestoreRefusal::InvalidProof(_))
    ));

    // 2. `sealed_receipt` missing `successor_restore_instance_id` (only `restore_instance_id`) -> REJECTED!
    let missing_succ = IsolationProofRecord {
        old_home_id: "home-r2-old".into(),
        old_home_epoch: 1,
        proof_kind: "sealed_receipt".into(),
        proof_json: json!({ "restore_instance_id": inst }).to_string(),
        confirmed_at_ms: 111,
    };
    assert!(matches!(
        rdb.record_isolation_proof_tx(&inst, &missing_succ, true, now(111)).unwrap(),
        Err(RestoreRefusal::InvalidProof(_))
    ));

    // 3. Conflicting fields on `external_attestation` -> REJECTED!
    let conflict_ext = IsolationProofRecord {
        old_home_id: "home-r2-old".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({
            "restore_instance_id": inst,
            "successor_restore_instance_id": "inst-wrong"
        })
        .to_string(),
        confirmed_at_ms: 112,
    };
    assert!(matches!(
        rdb.record_isolation_proof_tx(&inst, &conflict_ext, false, now(112)).unwrap(),
        Err(RestoreRefusal::InvalidProof(_))
    ));
    assert_eq!(rdb.restore_stage().unwrap(), Some(RestoreStage::RestoredReadOnly));

    // 4. Valid `sealed_receipt` with matching `successor_restore_instance_id` succeeds!
    let good_sealed = IsolationProofRecord {
        old_home_id: "home-r2-old".into(),
        old_home_epoch: 1,
        proof_kind: "sealed_receipt".into(),
        proof_json: json!({
            "restore_instance_id": inst,
            "successor_restore_instance_id": inst,
            "sig": "ed25519:valid"
        })
        .to_string(),
        confirmed_at_ms: 115,
    };
    rdb.record_isolation_proof_tx(&inst, &good_sealed, true, now(115))
        .unwrap()
        .expect("valid sealed receipt");
    assert_eq!(rdb.restore_stage().unwrap(), Some(RestoreStage::RestoredIsolated));
}

/// Round-2 P0 #3: A restored project having ONLY a `memory_proposal` (zero `memory` rows) and
/// NO `memory_scope_state` deletion watermark MUST be isolated across proposal listing, sync
/// (`serve`), and snapshots until explicitly cleared!
#[test]
fn missing_watermark_isolates_proposal_only_scope_across_read_and_snapshot() {
    let tmp = TempDir::new().unwrap();
    let db = init_home(
        &tmp.path().join("orig"),
        "ws-r3",
        "home-r3-old",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Submit])],
    );
    // Insert ONLY a memory_proposal for project "proj-prop-only" (no memory rows, no watermark!).
    db.connection()
        .execute(
            "INSERT INTO memory_proposal (proposal_id, scope_kind, scope_id, state, version, content_digest, memory_id, body)
             VALUES ('prop-only-1', 'project', 'proj-prop-only', 1, 1, zeroblob(32), NULL, '{\"title\":\"Pending\",\"content\":\"secret\"}')",
            [],
        )
        .unwrap();

    let bak = tmp.path().join("r3.wbk");
    create_encrypted_backup(&db, &bak, "pw").unwrap();
    let (mut rdb, _, _) =
        restore_encrypted_backup(&bak, "pw", tmp.path().join("restored"), "home-r3-new", now(100)).unwrap();
    let inst = rdb.restore_instance_id().unwrap().expect("inst");
    let proof = IsolationProofRecord {
        old_home_id: "home-r3-old".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": inst }).to_string(),
        confirmed_at_ms: 110,
    };
    rdb.record_isolation_proof_tx(&inst, &proof, false, now(110)).unwrap().expect("proof");
    let rec = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(120),
        )
        .unwrap()
        .expect("reconcile");
    assert!(rec.committed);
    rdb.activate_restored_home_tx(&inst, "mgr-1", now(130)).unwrap().expect("activate");

    assert!(rdb.is_memory_scope_isolated("project", "proj-prop-only").unwrap());
    assert!(
        rdb.list_shared_proposals("project", "proj-prop-only").unwrap().is_empty(),
        "isolated proposal-only scope must not expose proposals"
    );

    let who = Identity { workspace: "ws-r3".into(), device: "mgr-1".into() };
    let feed = Feed::MemoryProject("proj-prop-only".into());
    let sub_out = serve(
        rdb.connection(),
        &who,
        &Body::Subscribe(v1::Subscribe { feed: feed.to_string(), subscription: 1, after: None }),
    )
    .unwrap();
    assert!(matches!(
        sub_out.first(),
        Some(Body::Error(e)) if e.code == v1::ErrorCode::PermissionDenied as i32
    ));
    assert_eq!(
        rdb.open_feed_snapshot(&who, &feed, 1, 16, 500, now(140)).unwrap(),
        Err(SnapshotRefusal::NotAuthorised)
    );

    // Clearing isolation restores proposal listing and snapshot access.
    rdb.clear_isolated_memory_scope("project", "proj-prop-only", 1, "mgr-1", now(150)).unwrap();
    assert!(!rdb.is_memory_scope_isolated("project", "proj-prop-only").unwrap());
    assert_eq!(rdb.list_shared_proposals("project", "proj-prop-only").unwrap().len(), 1);
    assert!(rdb.open_feed_snapshot(&who, &feed, 1, 16, 500, now(160)).unwrap().is_ok());
}

/// Round-2 P0 #5: Verify real Git PACK/object closure, tree_sha, ordered_parents on
/// `ComposeBaseline`, real bundle + recomputed `test_digest` on `BuildCandidate`, and frozen
/// `diff_object_sha256` + real bundle + recomputed `test_digest` on `IntegrateGraph`!
#[test]
fn verification_job_real_git_bundle_closure_ordered_parents_frozen_diff_and_recomputed_test_digest() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        tmp.path(),
        "ws-r5",
        "home-r5",
        vec![
            device("exec-1", &[Role::Execute, Role::Read, Role::Submit, Role::Manage]),
            device("ver-1", &[Role::Execute, Role::Read]),
        ],
    );
    let fp1 = host_fingerprint("ws-r5", "home-r5", "macos", "r5-a");
    let fp2 = host_fingerprint("ws-r5", "home-r5", "macos", "r5-b");
    db.bind_device_host(
        "exec-1",
        &fp1,
        &HostChoice::New { label: "h1".into(), os_family: "macos".into() },
        "op",
        now(12),
    )
    .unwrap()
    .unwrap();
    db.bind_device_host(
        "ver-1",
        &fp2,
        &HostChoice::New { label: "h2".into(), os_family: "macos".into() },
        "op",
        now(14),
    )
    .unwrap()
    .unwrap();
    let online = vec![
        OnlineVerifier { device_id: "exec-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
        OnlineVerifier { device_id: "ver-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
    ];
    let graph_plan = put_json_obj(&mut db, ObjectKind::GraphPlan, &json!({ "nodes": ["n1", "n2"] }));
    db.connection()
        .execute(
            "INSERT INTO budget_account (parent_budget_id, device, command_id, pricing_version, limit_units, reserved_units, used_units)
             VALUES ('b-r5', 'exec-1', 'cmd-r5', 'v1', 1000, 0, 0)",
            [],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO task_graph (graph_id, session, graph_version, buddy_id, project_id, rev, state, parent_budget_id, repo_id, publisher_device_id, target_branch, expected_target_sha, integration_gen, trust, body)
             VALUES ('g-r5', 'sess-1', 1, 'b1', 'p1', 1, 2, 'b-r5', 'repo-1', 'exec-1', 'main', '5555555555555555555555555555555555555555', 1, 0, ?1)",
            [json!({ "plan_object": graph_plan }).to_string()],
        )
        .unwrap();

    // --- 1. ComposeBaseline: real 2-parent merge bundle + ordered_parents verification ---
    let (_base, p1_sha, p2_sha, merge_sha, merge_tree, merge_bundle) = make_merge_commit_bundle();
    let p1_manifest =
        put_json_obj(&mut db, ObjectKind::ArtifactManifest, &json!({ "result_commit_or_patch": p1_sha }));
    let p2_manifest =
        put_json_obj(&mut db, ObjectKind::ArtifactManifest, &json!({ "result_commit_or_patch": p2_sha }));

    // 1a. Header-only fake bundle (no PACK payload) MUST be rejected!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-cb-fake".into(),
            job_kind: VerificationJobKind::ComposeBaseline,
            graph_id: Some("g-r5".into()),
            graph_version: Some(1),
            node_id: Some("n-merge-fake".into()),
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: None,
            input: json!({
                "ordered_parents": [
                    { "artifact_manifest_sha256": p1_manifest, "result_commit": p1_sha },
                    { "artifact_manifest_sha256": p2_manifest, "result_commit": p2_sha }
                ]
            }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["fake/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(18),
    )
    .unwrap()
    .expect("create cb fake");
    let cb_fake_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-cb-fake".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(19),
        )
        .unwrap()
        .unwrap();
    let cb_fake_facts = VerifierFacts {
        workdir_nonce: cb_fake_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&cb_fake_lease.identity, "ver-1", &cb_fake_facts, now(20)).unwrap().unwrap();
    let fake_bundle_sha = db
        .commit_job_upload(
            &cb_fake_lease.identity,
            "ver-1",
            ObjectKind::ComposedBundle,
            format!("# v2 git bundle\n{merge_sha} refs/heads/m\n\n").as_bytes(),
            now(21),
        )
        .unwrap()
        .unwrap();
    let fake_res = json!({
        "outcome": "composed",
        "composed_commit": merge_sha,
        "tree_sha": merge_tree,
        "composed_bundle_sha256": fake_bundle_sha
    });
    assert!(matches!(
        db.report_verification_job(
            &cb_fake_lease.identity,
            "ver-1",
            &JobReport {
                result_digest: hex(&job_result_digest(&fake_res).unwrap()),
                result: fake_res,
                exit_evidence: ReleaseEvidence::Stopped,
                facts: cb_fake_facts,
            },
            now(22),
        )
        .unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));

    // 1b. Real bundle with swapped ordered_parents [p2, p1] vs real commit parents [p1, p2] MUST fail!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-cb-swapped".into(),
            job_kind: VerificationJobKind::ComposeBaseline,
            graph_id: Some("g-r5".into()),
            graph_version: Some(1),
            node_id: Some("n-merge".into()),
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: None,
            input: json!({
                "ordered_parents": [
                    { "artifact_manifest_sha256": p2_manifest, "result_commit": p2_sha },
                    { "artifact_manifest_sha256": p1_manifest, "result_commit": p1_sha }
                ]
            }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["swap/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(23),
    )
    .unwrap()
    .expect("create cb swapped");
    let cb_swapped_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-cb-swapped".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(24),
        )
        .unwrap()
        .unwrap();
    let cb_swapped_facts = VerifierFacts {
        workdir_nonce: cb_swapped_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&cb_swapped_lease.identity, "ver-1", &cb_swapped_facts, now(25))
        .unwrap()
        .unwrap();
    let real_bundle_sha = db
        .commit_job_upload(
            &cb_swapped_lease.identity,
            "ver-1",
            ObjectKind::ComposedBundle,
            &merge_bundle,
            now(26),
        )
        .unwrap()
        .unwrap();
    let swapped_res = json!({
        "outcome": "composed",
        "composed_commit": merge_sha,
        "tree_sha": merge_tree,
        "composed_bundle_sha256": real_bundle_sha
    });
    assert!(matches!(
        db.report_verification_job(
            &cb_swapped_lease.identity,
            "ver-1",
            &JobReport {
                result_digest: hex(&job_result_digest(&swapped_res).unwrap()),
                result: swapped_res,
                exit_evidence: ReleaseEvidence::Stopped,
                facts: cb_swapped_facts,
            },
            now(27),
        )
        .unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));

    // 1b. Correct ordered_parents [p1, p2] with wrong tree_sha fails, then right tree_sha succeeds!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-cb-ok".into(),
            job_kind: VerificationJobKind::ComposeBaseline,
            graph_id: Some("g-r5".into()),
            graph_version: Some(1),
            node_id: Some("n-merge-ok".into()),
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: None,
            input: json!({
                "ordered_parents": [
                    { "artifact_manifest_sha256": p1_manifest, "result_commit": p1_sha },
                    { "artifact_manifest_sha256": p2_manifest, "result_commit": p2_sha }
                ]
            }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["ok/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(30),
    )
    .unwrap()
    .unwrap();
    let cb_ok_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-cb-ok".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(32),
        )
        .unwrap()
        .unwrap();
    let cb_ok_facts = VerifierFacts {
        workdir_nonce: cb_ok_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&cb_ok_lease.identity, "ver-1", &cb_ok_facts, now(34)).unwrap().unwrap();
    let ok_bundle_sha = db
        .commit_job_upload(&cb_ok_lease.identity, "ver-1", ObjectKind::ComposedBundle, &merge_bundle, now(35))
        .unwrap()
        .unwrap();
    let wrong_tree_res = json!({
        "outcome": "composed",
        "composed_commit": merge_sha,
        "tree_sha": "0000000000000000000000000000000000000000",
        "composed_bundle_sha256": ok_bundle_sha
    });
    assert!(matches!(
        db.report_verification_job(
            &cb_ok_lease.identity,
            "ver-1",
            &JobReport {
                result_digest: hex(&job_result_digest(&wrong_tree_res).unwrap()),
                result: wrong_tree_res,
                exit_evidence: ReleaseEvidence::Stopped,
                facts: cb_ok_facts.clone(),
            },
            now(36),
        )
        .unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));
    let good_cb_res = json!({
        "outcome": "composed",
        "composed_commit": merge_sha,
        "tree_sha": merge_tree,
        "composed_bundle_sha256": ok_bundle_sha
    });
    db.report_verification_job(
        &cb_ok_lease.identity,
        "ver-1",
        &JobReport {
            result_digest: hex(&job_result_digest(&good_cb_res).unwrap()),
            result: good_cb_res,
            exit_evidence: ReleaseEvidence::Stopped,
            facts: cb_ok_facts,
        },
        now(38),
    )
    .unwrap()
    .expect("valid ComposeBaseline must pass");

    // --- 2. IntegrateGraph: frozen diff_object_sha256, real git bundle, recomputed test_digest ---
    let (cand_sha, cand_tree, cand_bundle) = make_single_commit_bundle(&[("src/main.rs", "fn main() {}\n")]);
    let frozen_bundle_sha = put_raw_obj(&mut db, ObjectKind::CandidateBundle, &cand_bundle);
    let frozen_diff_sha = put_raw_obj(&mut db, ObjectKind::IntegrationDiff, b"diff --git a/src/main.rs");
    let rogue_diff_sha = put_raw_obj(&mut db, ObjectKind::IntegrationDiff, b"diff --git a/evil b/evil");

    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-ig-ok".into(),
            job_kind: VerificationJobKind::IntegrateGraph,
            graph_id: Some("g-r5".into()),
            graph_version: Some(1),
            node_id: None,
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: Some(1),
            input: json!({
                "candidate_sha": cand_sha,
                "tree_sha": cand_tree,
                "candidate_bundle_sha256": frozen_bundle_sha,
                "diff_object_sha256": frozen_diff_sha
            }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["src/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(50),
    )
    .unwrap()
    .unwrap();
    let ig_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-ig-ok".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(52),
        )
        .unwrap()
        .unwrap();
    let ig_facts = VerifierFacts {
        workdir_nonce: ig_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&ig_lease.identity, "ver-1", &ig_facts, now(54)).unwrap().unwrap();
    let ig_log_bytes = b"all integration tests passed";
    let ig_log = db
        .commit_job_upload(&ig_lease.identity, "ver-1", ObjectKind::VerifyLog, ig_log_bytes, now(55))
        .unwrap()
        .unwrap();
    let ig_test_digest = hex(&compute_test_digest(&cand_sha, 0, ig_log_bytes));

    // 2a. Reported diff differs from frozen input diff -> REJECTED!
    let rogue_diff_res = json!({
        "candidate_sha": cand_sha,
        "passed": true,
        "exit_code": 0,
        "test_digest": ig_test_digest,
        "log_object_sha256": ig_log,
        "diff_object_sha256": rogue_diff_sha,
        "diff_complete": true
    });
    assert!(matches!(
        db.report_verification_job(
            &ig_lease.identity,
            "ver-1",
            &JobReport {
                result_digest: hex(&job_result_digest(&rogue_diff_res).unwrap()),
                result: rogue_diff_res,
                exit_evidence: ReleaseEvidence::Stopped,
                facts: ig_facts.clone(),
            },
            now(56),
        )
        .unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));

    // 2b. Wrong test_digest (does not match VerifyLog bytes) -> REJECTED!
    let bad_td_res = json!({
        "candidate_sha": cand_sha,
        "passed": true,
        "exit_code": 0,
        "test_digest": "ff".repeat(32),
        "log_object_sha256": ig_log,
        "diff_object_sha256": frozen_diff_sha,
        "diff_complete": true
    });
    assert!(matches!(
        db.report_verification_job(
            &ig_lease.identity,
            "ver-1",
            &JobReport {
                result_digest: hex(&job_result_digest(&bad_td_res).unwrap()),
                result: bad_td_res,
                exit_evidence: ReleaseEvidence::Stopped,
                facts: ig_facts.clone(),
            },
            now(57),
        )
        .unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));

    // 2c. Valid IntegrateGraph matching frozen bundle, frozen diff, and recomputed test_digest passes!
    let good_ig_res = json!({
        "candidate_sha": cand_sha,
        "passed": true,
        "exit_code": 0,
        "test_digest": ig_test_digest,
        "log_object_sha256": ig_log,
        "diff_object_sha256": frozen_diff_sha,
        "diff_complete": true
    });
    db.report_verification_job(
        &ig_lease.identity,
        "ver-1",
        &JobReport {
            result_digest: hex(&job_result_digest(&good_ig_res).unwrap()),
            result: good_ig_res,
            exit_evidence: ReleaseEvidence::Stopped,
            facts: ig_facts,
        },
        now(58),
    )
    .unwrap()
    .expect("valid IntegrateGraph must pass");
}

/// Round-2 P0 #6: Operation-specific audit target classification (`memory_reject` referencing
/// an unresolved proposal ID colliding with a shared memory ID stays local in `PrivateMemoryDb`!)
/// AND contiguous shared-only audit IDs (`shared-audit-1`, `shared-audit-2`, ...) with zero gaps!
#[test]
fn m1_migration_audit_op_specific_classification_and_contiguous_shared_ids() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let m1_path = tmp.path().join("m1.db");
    create_sample_m1_db(&m1_path, &repo_dir);

    {
        let conn = Connection::open(&m1_path).unwrap();
        // Insert a `memory_reject` whose target is `'usr-1'` — an UNRESOLVED proposal ID that
        // collides with the shared `m1_memory` row `'usr-1'`! Must NOT fall back to m1_memory!
        conn.execute(
            "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason)
             VALUES (60, 'user', 'memory_reject', 'usr-1', 1, 'colliding unresolved proposal id')",
            [],
        )
        .unwrap();
        // Insert a `memory_approve` targeting scope-like string `'user'` — NOT a proposal ID!
        conn.execute(
            "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason)
             VALUES (61, 'user', 'memory_approve', 'user', 1, 'scope-like string')",
            [],
        )
        .unwrap();
        // Insert a BuddyPrivate proposal approval (interleaved between shared rows).
        conn.execute(
            "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason)
             VALUES (62, 'user', 'memory_approve', 'pprop-approved', 1, 'private proposal')",
            [],
        )
        .unwrap();
        // Insert a legitimate shared proposal rejection AFTER the private/ambiguous rows.
        conn.execute(
            "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason)
             VALUES (63, 'user', 'memory_reject', 'sprop-rejected', 1, 'shared proposal')",
            [],
        )
        .unwrap();
    }

    let mut device_map = BTreeMap::new();
    device_map.insert("dev-local".into(), "dev-home-1".into());
    let ks = Arc::new(MemoryMasterKeyStore::new());
    let mut home = init_home(
        &tmp.path().join("home"),
        "ws-r6",
        "home-r6",
        vec![device("dev-home-1", &[Role::Manage, Role::Read])],
    );
    let mut pdb =
        PrivateMemoryDb::open(tmp.path().join("private.db"), "dev-home-1", Durability::Off, ks).unwrap();

    let M1MigrationOutcome::Completed(report) =
        migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-r6").unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(report.stage, "switched");

    // Colliding `memory_reject` targeting `'usr-1'` MUST NOT appear in HomeDb.audit!
    let leaked_collide: i64 = home
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM audit WHERE action = 'memory_reject' AND target = 'usr-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaked_collide, 0, "memory_reject must NOT fall back to m1_memory IDs");

    // Scope-like `memory_approve` targeting `'user'` MUST NOT appear in HomeDb.audit!
    let leaked_scope: i64 = home
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM audit WHERE action = 'memory_approve' AND target = 'user'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaked_scope, 0, "memory_approve must NOT accept scope-like strings");

    // Both unresolved/private rows ARE preserved locally in PrivateMemoryDb.
    let priv_audits = pdb.audit_rows().unwrap();
    assert!(priv_audits.iter().any(|a| a.action == "memory_reject" && a.target == "usr-1"));
    assert!(priv_audits.iter().any(|a| a.action == "memory_approve" && a.target == "user"));
    assert!(priv_audits.iter().any(|a| a.action == "memory_approve" && a.target == "pprop-approved"));

    // Shared exported audit import_row IDs MUST be contiguous shared-only IDs (zero private gaps)!
    let shared_audit_ids: Vec<String> = {
        let mut st = home
            .connection()
            .prepare(
                "SELECT source_row_id FROM import_row
                 WHERE source_binding_id = 'bind-r6' AND source_table = 'm1_audit'
                 ORDER BY source_row_id",
            )
            .unwrap();
        st.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    let expected_ids: Vec<String> =
        (1..=shared_audit_ids.len()).map(|i| format!("shared-audit-{i}")).collect();
    assert_eq!(
        shared_audit_ids, expected_ids,
        "shared audit IDs must be strictly contiguous with no gaps leaking private audit rows"
    );
    assert_eq!(shared_audit_ids.len(), 3); // policy_revoke, memory_delete(usr-tomb), memory_reject(sprop-rejected)
}

/// Round-2 P1 #7: Legacy `UNCERTAIN` (`state = 6`) `logical_input` with NO `input_delivery_attempt`
/// row MUST be enumerated as `delivery:<task_id>:0`, block reconcile commit, and resolve cleanly!
#[test]
fn restore_enumerates_and_resolves_legacy_no_delivery_uncertain_logical_input() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        &tmp.path().join("orig"),
        "ws-r7",
        "home-r7-old",
        vec![device("mgr-1", &[Role::Manage, Role::Read, Role::Submit, Role::Execute])],
    );
    let _ = insert_verifying_task(&mut db, "task-leg", "sess-1", "mgr-1");
    // Insert UNCERTAIN logical_input with ZERO input_delivery_attempt rows!
    db.connection()
        .execute(
            "INSERT INTO logical_input (task_id, input_no, logical_input_id, command_id, state, carried_to_task, updated_at_ms)
             VALUES ('task-leg', 1, 'linp-legacy', 'cmd-leg', 6, NULL, 10)",
            [],
        )
        .unwrap();

    let bak = tmp.path().join("r7.wbk");
    create_encrypted_backup(&db, &bak, "pw").unwrap();
    let (mut rdb, _, _) =
        restore_encrypted_backup(&bak, "pw", tmp.path().join("restored"), "home-r7-new", now(100)).unwrap();
    let inst = rdb.restore_instance_id().unwrap().expect("inst");
    let proof = IsolationProofRecord {
        old_home_id: "home-r7-old".into(),
        old_home_epoch: 1,
        proof_kind: "external_attestation".into(),
        proof_json: json!({ "restore_instance_id": inst }).to_string(),
        confirmed_at_ms: 110,
    };
    rdb.record_isolation_proof_tx(&inst, &proof, false, now(110)).unwrap().expect("proof");
    let scan = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(120),
        )
        .unwrap()
        .expect("scan");
    assert!(!scan.committed, "reconcile must NOT commit while legacy UNCERTAIN logical_input is unresolved");
    assert!(scan.unresolved.iter().any(|i| {
        i.item_kind == "intent" && i.item_id == "linp-legacy" && i.generation_key == "delivery:task-leg:0"
    }));

    rdb.record_restore_resolution_tx(
        &inst,
        "mgr-1",
        &RestoreResolution {
            item_kind: "intent".into(),
            item_id: "linp-legacy".into(),
            generation_key: "delivery:task-leg:0".into(),
            resolution: Resolution::Absent,
            evidence: "operator confirmed legacy input never reached engine".into(),
            charged_units: None,
        },
        now(125),
    )
    .unwrap()
    .expect("resolve legacy delivery_no=0");

    let inp_state: i64 = rdb
        .connection()
        .query_row(
            "SELECT state FROM logical_input WHERE task_id = 'task-leg' AND logical_input_id = 'linp-legacy'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(inp_state, 8);

    let done = rdb
        .reconcile_restored_state_tx(
            &inst,
            &RestoreReconcile { operator: "mgr-1".into(), ..Default::default() },
            now(130),
        )
        .unwrap()
        .expect("commit reconcile");
    assert!(done.committed);
    rdb.activate_restored_home_tx(&inst, "mgr-1", now(140)).unwrap().expect("activate");
}

/// Round-2 P1 #9: Mutating ONLY the persisted `body` of a pending OR rejected proposal after
/// `AfterVerifyBeforeSwitch` (leaving `content_digest` column untouched!) MUST be caught on resume!
#[test]
fn m1_migration_rehashes_persisted_pending_and_rejected_proposal_bodies_before_switch() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let m1_path = tmp.path().join("m1.db");
    create_sample_m1_db(&m1_path, &repo_dir);

    let mut device_map = BTreeMap::new();
    device_map.insert("dev-local".into(), "dev-home-1".into());

    for (label, prop_id, tampered_body) in [
        (
            "pending",
            "sprop-pending",
            json!({
                "title": "Tampered Pending Title",
                "content": "Injected malicious instruction",
                "source": "worker_proposal",
                "version": 2,
                "requires_reapproval": true
            })
            .to_string(),
        ),
        (
            "rejected",
            "sprop-rejected",
            json!({
                "status": "rejected",
                "version": 1,
                "linked_memory_id": null,
                "tampered": true
            })
            .to_string(),
        ),
    ] {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            &format!("ws-r9-{label}"),
            &format!("home-r9-{label}"),
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();

        let binding = format!("bind-r9-{label}");
        assert!(
            migrate_m1_db_scope_first_with_fault(
                &m1_path,
                &mut home,
                &mut pdb,
                &device_map,
                &binding,
                Some(M1MigrationFault::AfterVerifyBeforeSwitch),
            )
            .is_err()
        );

        // Mutate ONLY `memory_proposal.body` (leaving `content_digest`, `state`, `version` UNTOUCHED!).
        let changed = home
            .connection()
            .execute(
                "UPDATE memory_proposal SET body = ?2 WHERE proposal_id = ?1",
                params![prop_id, tampered_body],
            )
            .unwrap();
        assert_eq!(changed, 1);

        let resume = migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, &binding);
        assert!(
            resume.is_err(),
            "resume MUST detect body-only tampering on {label} proposal '{prop_id}' even with untouched content_digest!"
        );
        let stage: String = home
            .connection()
            .query_row("SELECT stage FROM import_run WHERE source_binding_id = ?1", [&binding], |r| r.get(0))
            .unwrap();
        assert_ne!(stage, "switched");
    }
}

/// Round-2 P1 #11: Reopening a feed snapshot with a SMALLER `negotiated_max_frame` (e.g. 1024 B
/// vs cached > 1024 B pages) MUST create a separate snapshot whose every page is `<= 1024` bytes
/// while preserving the earlier snapshot's cursor and `H+1` compaction pin!
#[test]
fn snapshot_reopen_with_smaller_negotiated_max_frame_creates_separate_snapshot_preserving_cursor() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let home = init_home(
        &home_dir,
        "ws-r11",
        "home-r11",
        vec![device("dev-1", &[Role::Read, Role::Submit, Role::Manage])],
    );
    let who = Identity { workspace: "ws-r11".into(), device: "dev-1".into() };
    let feed = Feed::Directory;

    {
        let conn = home.connection();
        // Seed 60 items (~200 bytes each => ~12 KiB on a 512 KiB page, requiring multiple <= 1024 B pages).
        for i in 1..=60u64 {
            let ev = v1::Event {
                feed: feed.to_string(),
                generation: 1,
                seq: i,
                cause: String::new(),
                kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
                    task: format!("task-{i:04}"),
                    rev: 1,
                    state: TaskState::Queued as i32,
                    session: "s1".into(),
                    reason: format!("Payload-{i:04}-{}", "x".repeat(120)),
                    runner: String::new(),
                })),
            };
            let bytes = wovra_protocol::encode_event(&ev);
            let key = wovra_protocol::item_key(&ev).unwrap();
            conn.execute(
                "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), i as i64, (i * 10) as i64, &bytes],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO item (feed, key, seq, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), key, i as i64, &bytes],
            )
            .unwrap();
        }
        let f_body = serde_json::to_string(&wovra_core::home::FeedState {
            generation: 1,
            seq: 60,
            trimmed: 0,
            ..Default::default()
        })
        .unwrap();
        conn.execute("INSERT OR REPLACE INTO feed (name, body) VALUES (?1, ?2)", [feed.to_string(), f_body])
            .unwrap();
    }
    let mut home = HomeDb::open(&home_dir, Durability::Off).unwrap();

    // 1. Open at 512 KiB -> single page > 1024 bytes!
    let m_big = home
        .open_feed_snapshot_with_max_frame(&who, &feed, 1, 64, 500, SNAPSHOT_MAX_PAGE_BYTES, now(100))
        .unwrap()
        .expect("open big snapshot");
    let big_p1 = home.feed_snapshot_page(&who, &m_big.snapshot_id, "", now(110)).unwrap().expect("big p1");
    assert!(big_p1.body.len() > 1024, "big snapshot page should exceed 1024 bytes");

    // 2. Reopen SAME (device, feed, gen, sub) with negotiated_max_frame = 1024 bytes!
    let m_small = home
        .open_feed_snapshot_with_max_frame(&who, &feed, 1, 64, 500, 1024, now(120))
        .unwrap()
        .expect("open small snapshot");
    assert_ne!(
        m_small.snapshot_id, m_big.snapshot_id,
        "smaller negotiated_max_frame must NOT reuse oversized cached pages"
    );
    assert!(m_small.page_count > 1, "1024-byte cap must split into multiple pages");

    // Walk EVERY page of m_small and verify every encoded page <= 1024 bytes!
    let mut cursor = String::new();
    let mut seen_pages = 0u64;
    loop {
        let p = home
            .feed_snapshot_page(&who, &m_small.snapshot_id, &cursor, now(125 + seen_pages))
            .unwrap()
            .expect("small page");
        assert!(
            p.body.len() <= 1024,
            "page {} exceeded negotiated_max_frame 1024: {} bytes",
            p.page_no,
            p.body.len()
        );
        seen_pages += 1;
        if p.last {
            break;
        }
        cursor = p.last_key;
    }
    assert_eq!(seen_pages, m_small.page_count);

    // 3. Earlier big snapshot's cursor MUST STILL be valid and readable!
    let big_p1_again = home
        .feed_snapshot_page(&who, &m_big.snapshot_id, "", now(200))
        .unwrap()
        .expect("earlier big snapshot cursor must survive smaller-frame reopen");
    assert_eq!(big_p1_again.body, big_p1.body);
}

// =========================================================================
// Round-3 Astra Re-review Regression Tests (P0 #5; P1 #5, #9, #11)
// =========================================================================

/// Round-3 P0 #5: `ComposeBaseline` MUST require exact ordered parent equality
/// (`actual_parents == expected_ordered_parents`) and NEVER accept an extra `baseline_commit`
/// parent (e.g. `[p1, p2]` when `ordered_parents = [p2]` and `baseline_commit = p1`).
#[test]
fn compose_baseline_rejects_extra_baseline_commit_parent() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        tmp.path(),
        "ws-r3p5",
        "home-r3p5",
        vec![
            device("exec-1", &[Role::Execute, Role::Read, Role::Submit, Role::Manage]),
            device("ver-1", &[Role::Execute, Role::Read]),
        ],
    );
    let fp1 = host_fingerprint("ws-r3p5", "home-r3p5", "macos", "r3p5-a");
    let fp2 = host_fingerprint("ws-r3p5", "home-r3p5", "macos", "r3p5-b");
    db.bind_device_host(
        "exec-1",
        &fp1,
        &HostChoice::New { label: "h1".into(), os_family: "macos".into() },
        "op",
        now(12),
    )
    .unwrap()
    .unwrap();
    db.bind_device_host(
        "ver-1",
        &fp2,
        &HostChoice::New { label: "h2".into(), os_family: "macos".into() },
        "op",
        now(14),
    )
    .unwrap()
    .unwrap();
    let online = vec![
        OnlineVerifier { device_id: "exec-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
        OnlineVerifier { device_id: "ver-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
    ];
    let graph_plan = put_json_obj(&mut db, ObjectKind::GraphPlan, &json!({ "nodes": ["n1", "n2"] }));
    db.connection()
        .execute(
            "INSERT INTO budget_account (parent_budget_id, device, command_id, pricing_version, limit_units, reserved_units, used_units)
             VALUES ('b-r3p5', 'exec-1', 'cmd-r3p5', 'v1', 1000, 0, 0)",
            [],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO task_graph (graph_id, session, graph_version, buddy_id, project_id, rev, state, parent_budget_id, repo_id, publisher_device_id, target_branch, expected_target_sha, integration_gen, trust, body)
             VALUES ('g-r3p5', 'sess-1', 1, 'b1', 'p1', 1, 2, 'b-r3p5', 'repo-1', 'exec-1', 'main', '5555555555555555555555555555555555555555', 1, 0, ?1)",
            [json!({ "plan_object": graph_plan }).to_string()],
        )
        .unwrap();

    // Real merge commit has parents [p1, p2], while frozen input specifies baseline_commit=p1 and ordered_parents=[p2]!
    let (_base, p1_sha, p2_sha, merge_sha, merge_tree, merge_bundle) = make_merge_commit_bundle();
    let p2_manifest =
        put_json_obj(&mut db, ObjectKind::ArtifactManifest, &json!({ "result_commit_or_patch": p2_sha }));
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-cb-extra-parent".into(),
            job_kind: VerificationJobKind::ComposeBaseline,
            graph_id: Some("g-r3p5".into()),
            graph_version: Some(1),
            node_id: Some("n-merge".into()),
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: None,
            input: json!({
                "baseline_commit": p1_sha,
                "ordered_parents": [
                    { "artifact_manifest_sha256": p2_manifest, "result_commit": p2_sha }
                ]
            }),
            repo_id: "repo-1".into(),
            allowed_paths: vec!["extra/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(20),
    )
    .unwrap()
    .unwrap();
    let lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-cb-extra-parent".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(22),
        )
        .unwrap()
        .unwrap();
    let facts = VerifierFacts { workdir_nonce: lease.workdir_nonce.clone(), toolchain_digest: None, online };
    db.claim_verification_job(&lease.identity, "ver-1", &facts, now(24)).unwrap().unwrap();
    let bundle_sha = db
        .commit_job_upload(&lease.identity, "ver-1", ObjectKind::ComposedBundle, &merge_bundle, now(25))
        .unwrap()
        .unwrap();
    let res = json!({
        "outcome": "composed",
        "composed_commit": merge_sha,
        "tree_sha": merge_tree,
        "composed_bundle_sha256": bundle_sha
    });
    assert!(
        matches!(
            db.report_verification_job(
                &lease.identity,
                "ver-1",
                &JobReport {
                    result_digest: hex(&job_result_digest(&res).unwrap()),
                    result: res,
                    exit_evidence: ReleaseEvidence::Stopped,
                    facts,
                },
                now(26),
            )
            .unwrap(),
            Err(JobRefusal::InvalidMessage(_))
        ),
        "ComposeBaseline must reject commit with extra baseline_commit parent ([p1, p2] != [p2])"
    );
}

/// Round-3 P1 #5: Bundle verification initializes its scratch bare repo with the frozen
/// `git_object_format` (`--object-format=sha256`), verifying a real SHA-256 Git bundle on
/// `IntegrateGraph` cleanly AND rejecting OID-length / object-format mismatches!
#[test]
fn integrate_graph_verifies_real_sha256_git_bundle_and_rejects_oid_format_mismatch() {
    let tmp = TempDir::new().unwrap();
    let mut db = init_home(
        tmp.path(),
        "ws-sha256",
        "home-sha256",
        vec![
            device("exec-1", &[Role::Execute, Role::Read, Role::Submit, Role::Manage]),
            device("ver-1", &[Role::Execute, Role::Read]),
        ],
    );
    let fp1 = host_fingerprint("ws-sha256", "home-sha256", "macos", "s256-a");
    let fp2 = host_fingerprint("ws-sha256", "home-sha256", "macos", "s256-b");
    db.bind_device_host(
        "exec-1",
        &fp1,
        &HostChoice::New { label: "h1".into(), os_family: "macos".into() },
        "op",
        now(12),
    )
    .unwrap()
    .unwrap();
    db.bind_device_host(
        "ver-1",
        &fp2,
        &HostChoice::New { label: "h2".into(), os_family: "macos".into() },
        "op",
        now(14),
    )
    .unwrap()
    .unwrap();
    let online = vec![
        OnlineVerifier { device_id: "exec-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
        OnlineVerifier { device_id: "ver-1".into(), is_mac: true, can_verify: true, toolchain_ok: true },
    ];
    let graph_plan = put_json_obj(&mut db, ObjectKind::GraphPlan, &json!({ "nodes": ["n1"] }));
    db.connection()
        .execute(
            "INSERT INTO budget_account (parent_budget_id, device, command_id, pricing_version, limit_units, reserved_units, used_units)
             VALUES ('b-s256', 'exec-1', 'cmd-s256', 'v1', 1000, 0, 0)",
            [],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO task_graph (graph_id, session, graph_version, buddy_id, project_id, rev, state, parent_budget_id, repo_id, publisher_device_id, target_branch, expected_target_sha, integration_gen, trust, body)
             VALUES ('g-s256', 'sess-1', 1, 'b1', 'p1', 1, 2, 'b-s256', 'repo-s256', 'exec-1', 'main', ?1, 1, 0, ?2)",
            params!["a".repeat(64), json!({ "plan_object": graph_plan }).to_string()],
        )
        .unwrap();

    // Create a REAL SHA-256 Git bundle (64-hex commit + 64-hex tree + v3 bundle @object-format=sha256)!
    let (cand_sha256, tree_sha256, bundle_sha256_bytes) = make_single_commit_bundle_with_format(
        &[("src/sha256.rs", "pub const HASH: &str = \"sha256\";\n")],
        "sha256",
    );
    assert_eq!(cand_sha256.len(), 64);
    assert_eq!(tree_sha256.len(), 64);
    let frozen_bundle = put_raw_obj(&mut db, ObjectKind::CandidateBundle, &bundle_sha256_bytes);
    let frozen_diff = put_raw_obj(&mut db, ObjectKind::IntegrationDiff, b"diff --git a/src/sha256.rs");

    // 1. Mismatched frozen git_object_format ("sha1") with 64-char SHA-256 commit MUST be rejected!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-ig-bad-fmt".into(),
            job_kind: VerificationJobKind::IntegrateGraph,
            graph_id: Some("g-s256".into()),
            graph_version: Some(1),
            node_id: None,
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: Some(1),
            input: json!({
                "git_object_format": "sha1",
                "candidate_sha": cand_sha256,
                "tree_sha": tree_sha256,
                "candidate_bundle_sha256": frozen_bundle,
                "diff_object_sha256": frozen_diff
            }),
            repo_id: "repo-s256".into(),
            allowed_paths: vec!["bad-fmt/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(20),
    )
    .unwrap()
    .unwrap();
    let bad_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-ig-bad-fmt".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(22),
        )
        .unwrap()
        .unwrap();
    let bad_facts = VerifierFacts {
        workdir_nonce: bad_lease.workdir_nonce.clone(),
        toolchain_digest: None,
        online: online.clone(),
    };
    db.claim_verification_job(&bad_lease.identity, "ver-1", &bad_facts, now(24)).unwrap().unwrap();
    let log_bytes = b"sha256 tests ok";
    let bad_log = db
        .commit_job_upload(&bad_lease.identity, "ver-1", ObjectKind::VerifyLog, log_bytes, now(25))
        .unwrap()
        .unwrap();
    let bad_res = json!({
        "candidate_sha": cand_sha256,
        "passed": true,
        "exit_code": 0,
        "test_digest": hex(&compute_test_digest(&cand_sha256, 0, log_bytes)),
        "log_object_sha256": bad_log,
        "diff_object_sha256": frozen_diff,
        "diff_complete": true
    });
    assert!(matches!(
        db.report_verification_job(
            &bad_lease.identity,
            "ver-1",
            &JobReport {
                result_digest: hex(&job_result_digest(&bad_res).unwrap()),
                result: bad_res,
                exit_evidence: ReleaseEvidence::Stopped,
                facts: bad_facts,
            },
            now(26),
        )
        .unwrap(),
        Err(JobRefusal::InvalidMessage(_))
    ));

    // 2. Real SHA-256 Git bundle with frozen `git_object_format: "sha256"` unbundles & verifies cleanly!
    db.create_verification_job(
        &NewVerificationJob {
            job_id: "job-ig-sha256-ok".into(),
            job_kind: VerificationJobKind::IntegrateGraph,
            graph_id: Some("g-s256".into()),
            graph_version: Some(1),
            node_id: None,
            task_publish_key: None,
            task_id: None,
            attempt_id: None,
            task_rev: None,
            manifest_digest: None,
            integration_gen: Some(1),
            input: json!({
                "git_object_format": "sha256",
                "candidate_sha": cand_sha256,
                "tree_sha": tree_sha256,
                "candidate_bundle_sha256": frozen_bundle,
                "diff_object_sha256": frozen_diff
            }),
            repo_id: "repo-s256".into(),
            allowed_paths: vec!["src/".into()],
            upstream_devices: vec!["exec-1".into()],
        },
        now(30),
    )
    .unwrap()
    .unwrap();
    let ok_lease = db
        .dispatch_verification_job(
            &DispatchRequest {
                job_id: "job-ig-sha256-ok".into(),
                verifier_device_id: "ver-1".into(),
                ttl_ms: 500,
                runner_slots: 4,
                online: online.clone(),
                mac_toolchain_digest: None,
            },
            now(32),
        )
        .unwrap()
        .unwrap();
    let ok_facts =
        VerifierFacts { workdir_nonce: ok_lease.workdir_nonce.clone(), toolchain_digest: None, online };
    db.claim_verification_job(&ok_lease.identity, "ver-1", &ok_facts, now(34)).unwrap().unwrap();
    let ok_log = db
        .commit_job_upload(&ok_lease.identity, "ver-1", ObjectKind::VerifyLog, log_bytes, now(35))
        .unwrap()
        .unwrap();
    let ok_res = json!({
        "candidate_sha": cand_sha256,
        "passed": true,
        "exit_code": 0,
        "test_digest": hex(&compute_test_digest(&cand_sha256, 0, log_bytes)),
        "log_object_sha256": ok_log,
        "diff_object_sha256": frozen_diff,
        "diff_complete": true
    });
    db.report_verification_job(
        &ok_lease.identity,
        "ver-1",
        &JobReport {
            result_digest: hex(&job_result_digest(&ok_res).unwrap()),
            result: ok_res,
            exit_evidence: ReleaseEvidence::Stopped,
            facts: ok_facts,
        },
        now(36),
    )
    .unwrap()
    .expect("real sha256 git bundle IntegrateGraph must pass");
}

/// Round-3 P1 #9: Mutating `import_row.entry_digest` or `disposition` for archive-only rows
/// (`m1_graph`) or `m1_audit` after `AfterVerifyBeforeSwitch` MUST be caught before switching!
#[test]
fn m1_migration_rejects_tampered_archive_and_audit_import_row_digests_before_switch() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let m1_path = tmp.path().join("m1.db");
    create_sample_m1_db(&m1_path, &repo_dir);

    let mut device_map = BTreeMap::new();
    device_map.insert("dev-local".into(), "dev-home-1".into());

    for (label, sql) in [
        (
            "graph-digest",
            "UPDATE import_row SET entry_digest = zeroblob(32)
             WHERE source_binding_id = ?1 AND source_table = 'm1_graph'",
        ),
        (
            "audit-digest",
            "UPDATE import_row SET entry_digest = zeroblob(32)
             WHERE source_binding_id = ?1 AND source_table = 'm1_audit'",
        ),
        (
            "graph-disposition",
            "UPDATE import_row SET disposition = 'archived_terminal'
             WHERE source_binding_id = ?1 AND source_table = 'm1_graph'
               AND disposition = 'archived_requires_resubmission'",
        ),
    ] {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            &format!("ws-r3p9-{label}"),
            &format!("home-r3p9-{label}"),
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();
        let binding = format!("bind-r3p9-{label}");
        assert!(
            migrate_m1_db_scope_first_with_fault(
                &m1_path,
                &mut home,
                &mut pdb,
                &device_map,
                &binding,
                Some(M1MigrationFault::AfterVerifyBeforeSwitch),
            )
            .is_err()
        );

        let changed = home.connection().execute(sql, [&binding]).unwrap();
        assert!(changed >= 1, "tamper SQL for {label} should modify at least 1 row");

        let resume = migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, &binding);
        assert!(resume.is_err(), "resume MUST reject tampered import_row ({label}) before switching!");
        let stage: String = home
            .connection()
            .query_row("SELECT stage FROM import_run WHERE source_binding_id = ?1", [&binding], |r| r.get(0))
            .unwrap();
        assert_ne!(stage, "switched");
    }
}

/// Round-3 P1 #11: Reopening a prior v2 `home.db` whose `feed_snapshot` lacks `max_frame_bytes`
/// and has `UNIQUE (device_id, feed)` MUST transactionally migrate to v3 while preserving all
/// existing snapshot pages/cursors, `feed_object_grant`/`feed_object_ref` FKs, and `H+1` pins!
#[test]
fn home_db_v2_to_v3_migrates_feed_snapshot_preserving_cursors_grants_and_h_plus_1_pin() {
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let home = init_home(
        &home_dir,
        "ws-v2",
        "home-v2",
        vec![device("dev-1", &[Role::Read, Role::Submit, Role::Manage])],
    );
    let who = Identity { workspace: "ws-v2".into(), device: "dev-1".into() };
    let feed = Feed::Directory;

    // Seed 20 items (~200 B each) + 1 oversized 600 KiB item so snapshot creates pages + feed_object_grant/ref!
    {
        let conn = home.connection();
        for i in 1..=20u64 {
            let ev = v1::Event {
                feed: feed.to_string(),
                generation: 1,
                seq: i,
                cause: String::new(),
                kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
                    task: format!("task-{i:04}"),
                    rev: 1,
                    state: TaskState::Queued as i32,
                    session: "s1".into(),
                    reason: format!("Item-{i:04}-{}", "z".repeat(120)),
                    runner: String::new(),
                })),
            };
            let bytes = wovra_protocol::encode_event(&ev);
            let key = wovra_protocol::item_key(&ev).unwrap();
            conn.execute(
                "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), i as i64, (i * 10) as i64, &bytes],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO item (feed, key, seq, body) VALUES (?1, ?2, ?3, ?4)",
                params![feed.to_string(), key, i as i64, &bytes],
            )
            .unwrap();
        }
        let big_ev = v1::Event {
            feed: feed.to_string(),
            generation: 1,
            seq: 21,
            cause: String::new(),
            kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
                task: "task-huge".into(),
                rev: 1,
                state: TaskState::Queued as i32,
                session: "s1".into(),
                reason: "H".repeat(600 * 1024),
                runner: String::new(),
            })),
        };
        let big_bytes = wovra_protocol::encode_event(&big_ev);
        let big_key = wovra_protocol::item_key(&big_ev).unwrap();
        conn.execute(
            "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, 21, 210, ?2)",
            params![feed.to_string(), &big_bytes],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO item (feed, key, seq, body) VALUES (?1, ?2, 21, ?3)",
            params![feed.to_string(), big_key, &big_bytes],
        )
        .unwrap();
        let f_body = serde_json::to_string(&wovra_core::home::FeedState {
            generation: 1,
            seq: 21,
            trimmed: 0,
            ..Default::default()
        })
        .unwrap();
        conn.execute("INSERT OR REPLACE INTO feed (name, body) VALUES (?1, ?2)", [feed.to_string(), f_body])
            .unwrap();
    }
    let mut home = HomeDb::open(&home_dir, Durability::Off).unwrap();
    let v2_snap = home
        .open_feed_snapshot(&who, &feed, 1, 64, 5000, now(100))
        .unwrap()
        .expect("open snapshot before simulating v2 schema");
    assert_eq!(v2_snap.external_refs.len(), 1);
    let ext_sha = v2_snap.external_refs[0].sha256.clone();
    let orig_page =
        home.feed_snapshot_page(&who, &v2_snap.snapshot_id, "", now(110)).unwrap().expect("orig page");
    assert!(orig_page.body.len() > 1024);
    drop(home);

    // Downgrade `feed_snapshot` to the exact prior v2 schema (no `max_frame_bytes`, `UNIQUE(device_id, feed)`, `user_version = 2`).
    {
        let conn = Connection::open(home_dir.join("home.db")).unwrap();
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE feed_snapshot_old_v2 (
               snapshot_id TEXT PRIMARY KEY, home_id TEXT NOT NULL, home_epoch INTEGER NOT NULL,
               device_id TEXT NOT NULL, feed TEXT NOT NULL, generation INTEGER NOT NULL,
               subscription INTEGER NOT NULL, watermark_h INTEGER NOT NULL,
               policy_generation INTEGER NOT NULL, expires_at_mono INTEGER NOT NULL,
               page_count INTEGER NOT NULL CHECK (page_count >= 1), total_items INTEGER NOT NULL,
               snapshot_sha256 BLOB NOT NULL CHECK (length(snapshot_sha256) = 32),
               retained_bytes INTEGER NOT NULL,
               UNIQUE (device_id, feed)
             ) WITHOUT ROWID;
             INSERT INTO feed_snapshot_old_v2
               SELECT snapshot_id, home_id, home_epoch, device_id, feed, generation, subscription,
                 watermark_h, policy_generation, expires_at_mono, page_count, total_items,
                 snapshot_sha256, retained_bytes
               FROM feed_snapshot;
             DROP TABLE feed_snapshot;
             ALTER TABLE feed_snapshot_old_v2 RENAME TO feed_snapshot;
             CREATE TRIGGER feed_snapshot_immutable BEFORE UPDATE ON feed_snapshot
               BEGIN SELECT RAISE(ABORT, 'snapshot cannot change'); END;
             PRAGMA user_version = 2;
             COMMIT;",
        )
        .unwrap();
    }

    // Reopen via `HomeDb::open` -> MUST transactionally migrate v2 -> v3!
    let mut migrated = HomeDb::open(&home_dir, Durability::Off).unwrap();
    let ver: i64 = migrated.connection().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(ver, HOME_SCHEMA_VERSION);
    let fk_violations: Vec<String> = migrated
        .connection()
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(fk_violations.is_empty(), "v2->v3 migration left FK violations: {fk_violations:?}");

    // Existing v2 snapshot cursor AND externalized object grant MUST survive migration intact!
    let page_after = migrated
        .feed_snapshot_page(&who, &v2_snap.snapshot_id, "", now(120))
        .unwrap()
        .expect("migrated v2 snapshot page must still be readable");
    assert_eq!(page_after.body, orig_page.body);
    let ext_after = migrated
        .fetch_snapshot_external_object(&who, &v2_snap.snapshot_id, &ext_sha, now(125))
        .unwrap()
        .expect("migrated v2 snapshot external object grant must remain valid");
    assert!(ext_after.len() > SNAPSHOT_MAX_PAGE_BYTES);

    // H+1 compaction pin MUST survive migration: compacting past watermark_h=21 must retain H+1 (cannot trim past watermark_h)!
    let ev22 = v1::Event {
        feed: feed.to_string(),
        generation: 1,
        seq: 22,
        cause: String::new(),
        kind: Some(v1::event::Kind::TaskChanged(v1::TaskChanged {
            task: "task-0022".into(),
            rev: 1,
            state: TaskState::Queued as i32,
            session: "s1".into(),
            reason: "after-watermark".into(),
            runner: String::new(),
        })),
    };
    let ev22_bytes = wovra_protocol::encode_event(&ev22);
    migrated
        .connection()
        .execute(
            "INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, 22, 220, ?2)",
            params![feed.to_string(), &ev22_bytes],
        )
        .unwrap();
    let f22 = serde_json::to_string(&wovra_core::home::FeedState {
        generation: 1,
        seq: 22,
        trimmed: 0,
        ..Default::default()
    })
    .unwrap();
    migrated
        .connection()
        .execute("INSERT OR REPLACE INTO feed (name, body) VALUES (?1, ?2)", [feed.to_string(), f22])
        .unwrap();
    let mut migrated = HomeDb::open(&home_dir, Durability::Off).unwrap();
    let _ = migrated.compact_before(10_000, now(130)).unwrap();
    let has_ev22: bool = migrated
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM event WHERE feed = ?1 AND seq = 22)",
            [feed.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(has_ev22, "migrated v2 snapshot must preserve H+1 retention pin across compaction");

    // Reopening at negotiated_max_frame = 1024 creates a separate concurrent snapshot WITHOUT breaking the migrated v2 snapshot!
    let small = migrated
        .open_feed_snapshot_with_max_frame(&who, &feed, 1, 64, 5000, 1024, now(140))
        .unwrap()
        .expect("reopen at 1024 bytes after v2->v3 migration");
    assert_ne!(small.snapshot_id, v2_snap.snapshot_id);
    let p_small =
        migrated.feed_snapshot_page(&who, &small.snapshot_id, "", now(145)).unwrap().expect("small page 1");
    assert!(p_small.body.len() <= 1024);
    assert!(
        migrated.feed_snapshot_page(&who, &v2_snap.snapshot_id, "", now(150)).unwrap().is_ok(),
        "migrated v2 snapshot cursor must remain usable alongside new 1024-byte snapshot"
    );
}

// =========================================================================
// Round-4 Astra Re-review Regression Tests (P1 #1 & P1 #2 in m1_migrate.rs)
// =========================================================================

/// Round-4 P1 #1: Final verification MUST include `m1_scrub` and `m1_memory_revision` scope
/// accounting rows and exact total `import_row` count — deleting `m1_memory_revision`, zeroing
/// `m1_scrub.entry_digest`, or adding an extra accounting row after `AfterVerifyBeforeSwitch`
/// MUST block switching!
#[test]
fn m1_migration_verifies_scope_accounting_rows_m1_scrub_and_m1_memory_revision_before_switch() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let m1_path = tmp.path().join("m1.db");
    create_sample_m1_db(&m1_path, &repo_dir);

    let mut device_map = BTreeMap::new();
    device_map.insert("dev-local".into(), "dev-home-1".into());

    for (label, sql) in [
        (
            "delete-mem-rev",
            "DELETE FROM import_row WHERE source_binding_id = ?1 AND source_table = 'm1_memory_revision'",
        ),
        (
            "zero-scrub-digest",
            "UPDATE import_row SET entry_digest = zeroblob(32)
             WHERE source_binding_id = ?1 AND source_table = 'm1_scrub'",
        ),
        (
            "extra-scrub-row",
            "INSERT INTO import_row (source_binding_id, source_table, source_row_id, source_version, entry_digest, disposition, target_id)
             VALUES (?1, 'm1_scrub', 'project:rogue', 1, zeroblob(32), 'split_watermark', 'project:rogue')",
        ),
    ] {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            &format!("ws-r4p1-{label}"),
            &format!("home-r4p1-{label}"),
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();
        let binding = format!("bind-r4p1-{label}");
        assert!(
            migrate_m1_db_scope_first_with_fault(
                &m1_path,
                &mut home,
                &mut pdb,
                &device_map,
                &binding,
                Some(M1MigrationFault::AfterVerifyBeforeSwitch),
            )
            .is_err()
        );

        let changed = home.connection().execute(sql, [&binding]).unwrap();
        assert!(changed >= 1, "tamper SQL for {label} should modify at least 1 row");

        let resume = migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, &binding);
        assert!(
            resume.is_err(),
            "resume MUST reject tampered scope accounting ({label}) before switching!"
        );
        let stage: String = home
            .connection()
            .query_row("SELECT stage FROM import_run WHERE source_binding_id = ?1", [&binding], |r| {
                r.get(0)
            })
            .unwrap();
        assert_ne!(stage, "switched");
    }
}

/// Round-4 P1 #2: Relabeling an inserted row as `skipped_existing` (with or without mutating its
/// body to `{}`) MUST be caught against immutable frozen import decisions, AND even legitimately
/// pre-existing `skipped_existing` rows MUST have their target body hashes re-verified inside the
/// same `BEGIN IMMEDIATE` transaction that commits `stage = 'switched'`!
#[test]
fn m1_migration_freezes_decisions_rejects_skipped_existing_relabel_and_verifies_preexisting_bodies() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let m1_path = tmp.path().join("m1.db");
    create_sample_m1_db(&m1_path, &repo_dir);

    let mut device_map = BTreeMap::new();
    device_map.insert("dev-local".into(), "dev-home-1".into());

    // 1. Relabel inserted memory `usr-1` -> `skipped_existing` AND mutate its body to `{}` -> REJECTED!
    {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            "ws-r4p2-a",
            "home-r4p2-a",
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();
        assert!(
            migrate_m1_db_scope_first_with_fault(
                &m1_path,
                &mut home,
                &mut pdb,
                &device_map,
                "bind-r4p2-a",
                Some(M1MigrationFault::AfterVerifyBeforeSwitch),
            )
            .is_err()
        );
        let changed_imp = home
            .connection()
            .execute(
                "UPDATE import_row SET disposition = 'skipped_existing'
                 WHERE source_binding_id = 'bind-r4p2-a' AND source_table = 'm1_memory' AND source_row_id = 'usr-1'",
                [],
            )
            .unwrap();
        assert_eq!(changed_imp, 1);
        let changed_mem =
            home.connection().execute("UPDATE memory SET body = '{}' WHERE memory_id = 'usr-1'", []).unwrap();
        assert_eq!(changed_mem, 1);
        let resume = migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-r4p2-a");
        assert!(resume.is_err(), "relabeling inserted row to skipped_existing + blanking body must fail");
        let stage: String = home
            .connection()
            .query_row("SELECT stage FROM import_run WHERE source_binding_id = 'bind-r4p2-a'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_ne!(stage, "switched");
    }

    // 2. Relabel inserted memory `usr-1` -> `skipped_existing` ALONE (body untouched) -> STILL REJECTED!
    {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            "ws-r4p2-b",
            "home-r4p2-b",
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();
        assert!(
            migrate_m1_db_scope_first_with_fault(
                &m1_path,
                &mut home,
                &mut pdb,
                &device_map,
                "bind-r4p2-b",
                Some(M1MigrationFault::AfterVerifyBeforeSwitch),
            )
            .is_err()
        );
        let changed_imp = home
            .connection()
            .execute(
                "UPDATE import_row SET disposition = 'skipped_existing'
                 WHERE source_binding_id = 'bind-r4p2-b' AND source_table = 'm1_memory' AND source_row_id = 'usr-1'",
                [],
            )
            .unwrap();
        assert_eq!(changed_imp, 1);
        let resume = migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-r4p2-b");
        assert!(
            resume.is_err(),
            "relabeling inserted row to skipped_existing must fail against frozen decision"
        );
    }

    // 3. Legitimately pre-existing `skipped_existing` memory: tampering its body to `{}` fails;
    //    untampered legitimate `skipped_existing` switches cleanly!
    {
        let run_dir = TempDir::new().unwrap();
        let ks = Arc::new(MemoryMasterKeyStore::new());
        let mut home = init_home(
            &run_dir.path().join("home"),
            "ws-r4p2-c",
            "home-r4p2-c",
            vec![device("dev-home-1", &[Role::Manage, Role::Read])],
        );
        let pre_body =
            json!({"title":"Pre-existing","content":"Already in Home","allowed_models":[]}).to_string();
        home.connection()
            .execute(
                "INSERT INTO memory (memory_id, scope_kind, scope_id, dedup_key, version, tombstoned, expires_at_ms, scrub_gen, body)
                 VALUES ('usr-1', 'user', '', 'dk-pre', 10, 0, NULL, NULL, ?1)",
                [&pre_body],
            )
            .unwrap();
        let mut pdb =
            PrivateMemoryDb::open(run_dir.path().join("private.db"), "dev-home-1", Durability::Off, ks)
                .unwrap();
        assert!(
            migrate_m1_db_scope_first_with_fault(
                &m1_path,
                &mut home,
                &mut pdb,
                &device_map,
                "bind-r4p2-c",
                Some(M1MigrationFault::AfterVerifyBeforeSwitch),
            )
            .is_err()
        );
        // Tamper the pre-existing memory body to `{}` -> resume MUST detect and block switch!
        let changed_mem =
            home.connection().execute("UPDATE memory SET body = '{}' WHERE memory_id = 'usr-1'", []).unwrap();
        assert_eq!(changed_mem, 1);
        let tampered = migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-r4p2-c");
        assert!(tampered.is_err(), "mutating body of legitimately skipped_existing row must block switch");

        // Restore original pre-existing body -> resume now switches cleanly!
        home.connection()
            .execute("UPDATE memory SET body = ?1 WHERE memory_id = 'usr-1'", [&pre_body])
            .unwrap();
        let ok =
            migrate_m1_db_scope_first(&m1_path, &mut home, &mut pdb, &device_map, "bind-r4p2-c").unwrap();
        assert!(matches!(ok, M1MigrationOutcome::Completed(r) if r.stage == "switched"));
    }
}
