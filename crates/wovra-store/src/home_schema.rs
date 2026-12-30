//! Schema of `home.db` and its migration.
//!
//! Version 2 adds the tables of the unified core. A database of version 1 is copied aside,
//! checked, and then converted in a single transaction: either all of it happened or nothing.
//! An older build refuses the new version; there is no way back except the copy.

use crate::{
    Durability, HOME_SCHEMA_VERSION, ObjectKind, ObjectStore, Result, StoreError, connect,
    home::{M2_EXTRA_SCHEMA, SCHEMA, ensure_device_history, ensure_m2_migrations, load, persist},
    schema_version,
    util::{canonical_json, framed_digest, immediate, is_object_digest, wall_ms},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::path::{Path, PathBuf};
use wovra_core::{
    Now,
    home::{Change, HomeState, Role, Task},
};
use wovra_protocol::{
    Feed, hex,
    v1::{self, TaskState, event::Kind},
};

/// Tables, triggers and views added by version 2.
const SCHEMA_2: &str = include_str!("home_v2.sql");

/// Column added to a table that exists outside of any version.
const PROOF_COLUMN: &str =
    "ALTER TABLE home_isolation_proof ADD COLUMN restore_instance_id TEXT NOT NULL DEFAULT '';";

/// Stands for a repository nobody could name. A lock on it covers every repository.
pub(crate) const ANY_REPO: &str = "*";
/// Path of a lock on the whole repository.
pub(crate) const WHOLE_REPO: &str = "";

/// Where the copy from before the migration is kept.
pub(crate) fn pre_migration_copy(dir: &Path) -> PathBuf {
    dir.join("home.db.v1-copy")
}

pub(crate) fn open_home(dir: &Path, durability: Durability) -> Result<Connection> {
    let conn = connect(&dir.join("home.db"), durability)?;
    match schema_version(&conn, HOME_SCHEMA_VERSION)? {
        HOME_SCHEMA_VERSION => {}
        0 => create(&conn)?,
        1 => migrate_v1(&conn, dir)?,
        2 => migrate_v2_to_v3(&conn)?,
        v => {
            return Err(StoreError::Corrupt(format!("unsupported home.db schema version {v}")));
        }
    }
    ensure_device_history(&conn)?;
    Ok(conn)
}

fn create(conn: &Connection) -> Result<()> {
    let tx = immediate(conn)?;
    // Someone else may have created it while this connection waited for the lock.
    if schema_version(&tx, HOME_SCHEMA_VERSION)? == 0 {
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(M2_EXTRA_SCHEMA)?;
        tx.execute_batch(PROOF_COLUMN)?;
        tx.execute_batch(SCHEMA_2)?;
        tx.pragma_update(None, "user_version", HOME_SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

fn migrate_v1(conn: &Connection, dir: &Path) -> Result<()> {
    let objects = ObjectStore::open(dir.join("objects"))?;
    let tx = immediate(conn)?;
    if schema_version(&tx, HOME_SCHEMA_VERSION)? == HOME_SCHEMA_VERSION {
        return Ok(());
    }
    // Nobody can write while the lock is held, so the copy is what gets converted.
    copy_aside(dir)?;
    tx.execute_batch(M2_EXTRA_SCHEMA)?;
    ensure_m2_migrations(&tx)?;
    tx.execute_batch(PROOF_COLUMN)?;
    tx.execute_batch(SCHEMA_2)?;
    let now = Now { mono_ms: 0, wall_ms: wall_ms() };
    let mut state = load(&tx)?;
    if let Some(ws) = &state.workspace {
        tx.execute(
            "INSERT INTO workspace_policy (id, policy_generation, body) VALUES (1, ?1, '{}')",
            [ws.policy_generation as i64],
        )?;
    }
    crate::restore::ensure_stage(&tx)?;
    convert_verifications(&tx, &mut state, &objects, now)?;
    if let Some(table) = tx.query_row("PRAGMA foreign_key_check", [], |r| r.get::<_, String>(0)).optional()? {
        return Err(StoreError::Corrupt(format!("migration left dangling references in {table}")));
    }
    tx.pragma_update(None, "user_version", HOME_SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

/// Transactionally migrates a v2 `home.db` to v3, rebuilding `feed_snapshot` to add
/// `max_frame_bytes` and widen the unique key from `(device_id, feed)` to
/// `(device_id, feed, max_frame_bytes)` while preserving all existing snapshot pages, cursors,
/// `feed_object_grant` / `feed_object_ref` FKs, and `H+1` compaction pins.
fn migrate_v2_to_v3(conn: &Connection) -> Result<()> {
    // SQLite requires disabling foreign_keys OUTSIDE the transaction so dropping the old
    // `feed_snapshot` table during rebuild does not cascade-delete `feed_snapshot_page` or
    // `feed_object_grant` rows. We always restore `foreign_keys = ON` before returning.
    conn.pragma_update(None, "foreign_keys", "OFF")?;
    let res = (|| -> Result<()> {
        let tx = immediate(conn)?;
        let ver = schema_version(&tx, HOME_SCHEMA_VERSION)?;
        if ver >= HOME_SCHEMA_VERSION {
            return Ok(());
        }
        let table_sql: Option<String> = tx
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'feed_snapshot'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let needs_rebuild = match table_sql.as_deref() {
            Some(sql) => !sql.contains("max_frame_bytes"),
            None => false,
        };
        if needs_rebuild {
            tx.execute_batch(
                "CREATE TABLE feed_snapshot_v3 (
                   snapshot_id TEXT PRIMARY KEY,
                   home_id TEXT NOT NULL,
                   home_epoch INTEGER NOT NULL,
                   device_id TEXT NOT NULL,
                   feed TEXT NOT NULL,
                   generation INTEGER NOT NULL,
                   subscription INTEGER NOT NULL,
                   watermark_h INTEGER NOT NULL,
                   policy_generation INTEGER NOT NULL,
                   expires_at_mono INTEGER NOT NULL,
                   page_count INTEGER NOT NULL CHECK (page_count >= 1),
                   total_items INTEGER NOT NULL,
                   snapshot_sha256 BLOB NOT NULL CHECK (length(snapshot_sha256) = 32),
                   retained_bytes INTEGER NOT NULL,
                   max_frame_bytes INTEGER NOT NULL DEFAULT 524288 CHECK (max_frame_bytes >= 1024),
                   UNIQUE (device_id, feed, max_frame_bytes)
                 ) WITHOUT ROWID;
                 INSERT INTO feed_snapshot_v3 (
                   snapshot_id, home_id, home_epoch, device_id, feed, generation, subscription, watermark_h,
                   policy_generation, expires_at_mono, page_count, total_items, snapshot_sha256, retained_bytes,
                   max_frame_bytes
                 )
                 SELECT
                   snapshot_id, home_id, home_epoch, device_id, feed, generation, subscription, watermark_h,
                   policy_generation, expires_at_mono, page_count, total_items, snapshot_sha256, retained_bytes,
                   max(524288, coalesce((SELECT max(length(p.body)) FROM feed_snapshot_page p WHERE p.snapshot_id = feed_snapshot.snapshot_id), 0))
                 FROM feed_snapshot;
                 DROP TABLE feed_snapshot;
                 ALTER TABLE feed_snapshot_v3 RENAME TO feed_snapshot;
                 CREATE TRIGGER feed_snapshot_immutable BEFORE UPDATE ON feed_snapshot
                   BEGIN SELECT RAISE(ABORT, 'snapshot cannot change'); END;",
            )?;
        }
        if let Some(table) =
            tx.query_row("PRAGMA foreign_key_check", [], |r| r.get::<_, String>(0)).optional()?
        {
            return Err(StoreError::Corrupt(format!("v2->v3 migration left dangling references in {table}")));
        }
        tx.pragma_update(None, "user_version", HOME_SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(())
    })();
    let fk_restore = conn.pragma_update(None, "foreign_keys", "ON");
    res?;
    fk_restore?;
    Ok(())
}

fn copy_aside(dir: &Path) -> Result<()> {
    let target = pre_migration_copy(dir);
    let tmp = dir.join("home.db.v1-copy.tmp");
    if tmp.try_exists()? {
        std::fs::remove_file(&tmp)?;
    }
    {
        // Private from its first byte on.
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&tmp)?;
    }
    let source = Connection::open_with_flags(
        dir.join("home.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    source.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
    source.backup("main", &tmp, None::<fn(rusqlite::backup::Progress)>)?;
    {
        let copy = Connection::open(&tmp)?;
        let ok: String = copy.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        let count = |c: &Connection| -> Result<i64> {
            Ok(c.query_row(
                "SELECT (SELECT count(*) FROM task) + (SELECT count(*) FROM event) + (SELECT count(*) FROM receipt)",
                [],
                |r| r.get(0),
            )?)
        };
        if ok != "ok" || count(&copy)? != count(&source)? {
            return Err(StoreError::Corrupt("the copy made before the migration is not usable".into()));
        }
    }
    std::fs::OpenOptions::new().read(true).write(true).open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

/// What a task froze, as far as version 1 recorded it.
struct FrozenJob {
    job_id: String,
    input_digest: [u8; 32],
    input_object: String,
    allowed_paths: Vec<String>,
}

fn allowed_paths(objects: &ObjectStore, task: &Task) -> Option<(serde_json::Value, Vec<String>)> {
    if !is_object_digest(&task.input) {
        return None;
    }
    let payload: serde_json::Value = serde_json::from_slice(&objects.get(&task.input).ok()?).ok()?;
    let paths = match payload.get("allowed_paths") {
        Some(p) => p.as_array()?.iter().map(|x| x.as_str().map(str::to_owned)).collect::<Option<_>>()?,
        None => vec![],
    };
    payload.is_object().then_some((payload, paths))
}

fn freeze_input(
    tx: &Transaction<'_>,
    objects: &ObjectStore,
    task: &Task,
    attempt: &str,
    rev: i64,
    manifest: &str,
) -> Result<Option<FrozenJob>> {
    let Some((payload, allowed_paths)) = allowed_paths(objects, task) else { return Ok(None) };
    if task.rev as i64 != rev || !is_object_digest(manifest) || objects.get(manifest).is_err() {
        return Ok(None);
    }
    let input = serde_json::json!({
        "job_kind": "node_verify",
        "artifact_manifest_sha256": manifest,
        // Version 1 froze a commit instead of a baseline object.
        "baseline_manifest_sha256": null,
        "verify_template": null,
        "verify_cmd": payload.get("verify_cmd").cloned().unwrap_or_default(),
        "allowed_paths": allowed_paths,
        "history_access": payload.get("history_access").cloned().unwrap_or(true.into()),
    });
    let body = canonical_json(&input)?;
    let input_object = objects.put(body.as_bytes())?;
    crate::home::register_object(tx, &input_object, body.len() as u64, ObjectKind::VerificationJobInput)?;
    let id = framed_digest("wovra/m3-job/v1", &[task.id.as_bytes(), attempt.as_bytes(), &rev.to_be_bytes()]);
    Ok(Some(FrozenJob {
        job_id: format!("m3-{}", &hex(&id)[..32]),
        input_digest: crate::jobs::input_digest(&body),
        input_object,
        allowed_paths,
    }))
}

/// Moves `m3_verification_assignment` over. A row without a verifier may be new or may have been
/// reset after a dispatch; the columns are the same. Only outside evidence tells them apart, and
/// everything unproven waits for a person instead of being handed out again.
fn convert_verifications(
    tx: &Transaction<'_>,
    state: &mut HomeState,
    objects: &ObjectStore,
    now: Now,
) -> Result<()> {
    tx.execute_batch(
        "CREATE TEMP TABLE m3_job_input (task_id TEXT PRIMARY KEY, job_id TEXT NOT NULL UNIQUE, input_digest BLOB NOT NULL,
           input_object TEXT NOT NULL, policy_generation INTEGER NOT NULL);
         CREATE TEMP TABLE m3_never_dispatched (task_id TEXT PRIMARY KEY, proof TEXT NOT NULL);",
    )?;
    let rows: Vec<(String, String, i64, String, String)> = tx
        .prepare("SELECT task_id, attempt_id, rev, executor_device_id, manifest_digest FROM m3_verification_assignment")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<std::result::Result<_, _>>()?;
    let policy_generation = state.workspace.as_ref().map_or(0, |w| w.policy_generation) as i64;
    let mut locks = std::collections::BTreeMap::new();
    for (task_id, attempt, rev, executor, manifest) in &rows {
        // The one proof there can be: no other device was ever able to verify anything.
        let alone = !executor.is_empty()
            && !state.devices.values().any(|d| d.id != *executor && d.roles.contains(&Role::Execute));
        if alone {
            tx.execute(
                "INSERT INTO m3_never_dispatched VALUES (?1, 'no other device ever held the Execute role')",
                [task_id],
            )?;
        }
        let Some(task) = state.tasks.get(task_id) else { continue };
        if let Some(frozen) = freeze_input(tx, objects, task, attempt, *rev, manifest)? {
            tx.execute(
                "INSERT INTO m3_job_input VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    task_id,
                    frozen.job_id,
                    &frozen.input_digest[..],
                    frozen.input_object,
                    policy_generation
                ],
            )?;
            locks.insert(task_id.clone(), frozen);
        }
    }
    tx.execute_batch(
        "CREATE TEMP TABLE m3_class AS SELECT a.*, CASE
             WHEN a.assigned_verifier_device_id <> '' AND a.assignment_id <> ''
               AND (SELECT count(*) FROM m3_verification_assignment o WHERE o.assignment_id = a.assignment_id) = 1 THEN 'dispatched'
             WHEN a.assigned_verifier_device_id IS NULL AND a.assignment_id = '' AND a.dispatched_at_ms = 0 AND a.attempt_id <> ''
               AND EXISTS (SELECT 1 FROM task t WHERE t.id = a.task_id AND t.state = 7 AND t.rev = a.rev)
               AND EXISTS (SELECT 1 FROM m3_never_dispatched p WHERE p.task_id = a.task_id)
               AND EXISTS (SELECT 1 FROM m3_job_input i WHERE i.task_id = a.task_id) THEN 'never_dispatched'
             ELSE 'quarantine' END AS class
           FROM m3_verification_assignment a;
         INSERT INTO verification_job (job_id, job_kind, job_gen, state, task_id, attempt_id, task_rev, manifest_digest, input_digest, input_object, policy_generation)
           SELECT i.job_id, 'node_verify', 1, 'queued', c.task_id, c.attempt_id, c.rev, c.manifest_digest, i.input_digest, i.input_object, i.policy_generation
           FROM m3_class c JOIN m3_job_input i USING (task_id) WHERE c.class = 'never_dispatched';
         INSERT INTO verification_job (job_id, job_kind, job_gen, state, task_id, attempt_id, task_rev, manifest_digest, input_digest, input_object, policy_generation,
             assignment_id, verifier_device_id)
           SELECT i.job_id, 'node_verify', 1, 'stop_pending', c.task_id, c.attempt_id, c.rev, c.manifest_digest, i.input_digest, i.input_object, i.policy_generation,
             c.assignment_id, c.assigned_verifier_device_id
           FROM m3_class c JOIN m3_job_input i USING (task_id) WHERE c.class = 'dispatched' AND c.attempt_id <> '';",
    )?;
    tx.execute(
        "INSERT INTO verification_job_stop_pending (assignment_id, job_id, job_gen, verifier_device_id, home_epoch, cause, sealed_at_ms)
           SELECT c.assignment_id, coalesce(j.job_id, 'legacy-' || c.assignment_id), 1, c.assigned_verifier_device_id, NULL, 'migrated_v1', ?1
           FROM m3_class c LEFT JOIN verification_job j ON j.assignment_id = c.assignment_id WHERE c.class = 'dispatched'",
        [now.wall_ms as i64],
    )?;
    tx.execute(
        "INSERT INTO runner_slot (instance_kind, instance_id, runner_device_id, state, since_ms)
           SELECT 'job', assignment_id, assigned_verifier_device_id, 'stop_pending', ?1 FROM m3_class WHERE class = 'dispatched'",
        [now.wall_ms as i64],
    )?;
    // The verifier is known, its assignment is not: it only occupies the slot.
    tx.execute(
        "INSERT INTO runner_slot (instance_kind, instance_id, runner_device_id, state, since_ms)
           SELECT 'job', 'quarantine:' || task_id, assigned_verifier_device_id, 'quarantined', ?1 FROM m3_class
           WHERE class = 'quarantine' AND assigned_verifier_device_id <> ''",
        [now.wall_ms as i64],
    )?;
    tx.execute(
        "INSERT INTO migration_quarantine (item_kind, source_key, reason, payload_json, created_at_ms)
           SELECT 'm3_verification_assignment', c.task_id, CASE WHEN c.class = 'dispatched' THEN 'input_unavailable' ELSE 'dispatch_unprovable' END,
             json_object('attempt_id', c.attempt_id, 'rev', c.rev, 'verifier', c.assigned_verifier_device_id, 'assignment_id', c.assignment_id,
               'manifest_digest', c.manifest_digest), ?1
           FROM m3_class c LEFT JOIN m3_job_input i USING (task_id)
           WHERE c.class = 'quarantine' OR (c.class = 'dispatched' AND (i.task_id IS NULL OR c.attempt_id = ''))",
        [now.wall_ms as i64],
    )?;

    // Occupancy: what a verifier may still be working on stays locked.
    let classed: Vec<(String, String, String, Option<String>)> = tx
        .prepare(
            "SELECT c.task_id, c.class, c.executor_device_id,
               (SELECT s.job_id FROM verification_job_stop_pending s WHERE s.assignment_id = c.assignment_id)
             FROM m3_class c",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<std::result::Result<_, _>>()?;
    for (task_id, class, executor, stop_job) in classed {
        let frozen = locks.get(&task_id);
        // Version 1 never recorded which repository a task works on.
        let paths = frozen.map(|f| f.allowed_paths.clone()).unwrap_or_default();
        let holder = match class.as_str() {
            "dispatched" => stop_job.map(|j| ("job", j)),
            "quarantine" => Some(("task", task_id.clone())),
            _ => None,
        };
        if let Some((kind, id)) = holder {
            crate::jobs::put_locks(tx, kind, &id, ANY_REPO, &paths)?;
        }
        if let Some(f) = frozen
            && tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM verification_job WHERE job_id = ?1)",
                [&f.job_id],
                |r| r.get::<_, bool>(0),
            )?
        {
            tx.execute(
                "INSERT INTO verification_job_scope VALUES (?1, ?2, ?3)",
                params![f.job_id, ANY_REPO, serde_json::to_string(&paths)?],
            )?;
            if !executor.is_empty() {
                tx.execute("INSERT INTO verification_job_upstream VALUES (?1, ?2)", [&f.job_id, &executor])?;
            }
        }
    }

    let quarantined: Vec<String> = tx
        .prepare(
            "SELECT source_key FROM migration_quarantine WHERE item_kind = 'm3_verification_assignment'",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for id in &quarantined {
        let Some(task) = state.tasks.get(id).filter(|t| t.state == TaskState::Verifying).cloned() else {
            continue;
        };
        hold_for_review(tx, state, task, now)?;
    }
    // The stop records hold what was assigned. What is left here can be assigned anew.
    tx.execute_batch(
        "DELETE FROM m3_verification_assignment WHERE task_id IN
             (SELECT source_key FROM migration_quarantine WHERE item_kind = 'm3_verification_assignment');
         UPDATE m3_verification_assignment SET assigned_verifier_device_id = NULL, assignment_id = '', dispatched_at_ms = 0;
         DROP TABLE m3_class; DROP TABLE m3_never_dispatched; DROP TABLE m3_job_input;",
    )?;
    Ok(())
}

/// Takes the task out of verification and tells every reader about it.
fn hold_for_review(tx: &Transaction<'_>, state: &mut HomeState, mut task: Task, now: Now) -> Result<()> {
    task.rev += 1;
    task.barrier = task.rev;
    task.state = TaskState::Reconciling;
    task.reason = "it is not known whether a verifier is still at work".into();
    let kind = Kind::TaskChanged(v1::TaskChanged {
        task: task.id.clone(),
        rev: task.rev,
        state: task.state as i32,
        session: task.session.clone(),
        reason: task.reason.clone(),
        runner: task.pinned_runner.clone().unwrap_or_default(),
    });
    let mut changes = vec![Change::Task(task.clone())];
    for feed in [Feed::session(&task.session), Feed::Directory] {
        let name = feed.to_string();
        let mut f = state
            .feeds
            .get(&name)
            .cloned()
            .unwrap_or(wovra_core::home::FeedState { generation: 1, ..Default::default() });
        f.seq += 1;
        let event = v1::Event {
            feed: name.clone(),
            generation: f.generation,
            seq: f.seq,
            cause: String::new(),
            kind: Some(kind.clone()),
        };
        changes.push(Change::Feed(name, f));
        changes.push(Change::Event(event));
    }
    for c in &changes {
        persist(tx, c, now)?;
        state.apply(c);
    }
    Ok(())
}
