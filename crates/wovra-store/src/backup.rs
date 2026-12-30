//! Encrypted online Home backup and atomic read-only restore drill (ADR §6.4 #5, §9.2).
//!
//! - Uses `rusqlite::backup` for an online consistent SQLite snapshot.
//! - Uses ONE unified fail-closed recursive object-closure collector (`collect_recursive_object_closure`)
//!   shared across backup creation, restore verification, and `ConfirmIsolation` activation gate (P1-9).
//! - Embeds the Workspace CA / PKI trust root (`<home_dir>/pki/*`) inside the same AES-256-GCM
//!   ciphertext so restored Homes automatically inherit workspace trust without manual file copies (P0-8).
//! - Restores atomically via a private `0o700` sibling staging directory that commits
//!   `HOME_MODE_RESTORED_READ_ONLY` + `home_restore_origin` + `fsync` BEFORE atomic `rename` into
//!   target (refusing existing directories and never exposing a half-restored or `Active` DB) (P0-7).

use crate::{
    Durability, HomeDb, ObjectKind, ObjectStore, Result, StoreError,
    objects::{Fetched, Walk, walk},
};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use wovra_core::{Now, home::Decision};
use wovra_protocol::{hex, sha256};

const BACKUP_MAGIC: &[u8; 8] = b"WOVRABK1";
const BACKUP_VERSION_V1: u32 = 1;
const BACKUP_VERSION_V2: u32 = 2;
const PBKDF2_ITERS: u32 = 100_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BackupEnvelopeHeader {
    backup_id: String,
    created_at_ms: u64,
    object_count: usize,
    db_bytes: usize,
    #[serde(default)]
    pki_file_count: usize,
}

/// Summary returned after creating an encrypted Home backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCreateSummary {
    pub backup_id: String,
    pub path: String,
    pub object_count: usize,
    pub total_bytes: u64,
    pub sha256: String,
    pub created_at_ms: u64,
}

/// Verification summary for a backup restore / dry-run restore drill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupVerifySummary {
    pub ok: bool,
    pub home_mode: String,
    pub verified_objects: usize,
    pub missing_objects: Vec<String>,
    pub tampered_objects: Vec<String>,
    pub can_confirm_isolation: bool,
    #[serde(default)]
    pub pki_restored: bool,
    #[serde(default)]
    pub old_home_id: Option<String>,
    #[serde(default)]
    pub old_home_epoch: Option<u64>,
    #[serde(default)]
    pub restore_instance_id: Option<String>,
}

/// Unified result of checking a Home SQLite DB's complete recursive object closure (P1-9).
#[derive(Debug, Clone, Default)]
pub struct RecursiveClosureCheck {
    pub referenced: BTreeSet<String>,
    pub loaded: BTreeMap<String, Vec<u8>>,
    pub missing: Vec<String>,
    /// Damaged objects, and objects whose references cannot be followed.
    pub tampered: Vec<String>,
    /// What is wrong with references, in words. Never empty without something in `tampered`.
    pub problems: Vec<String>,
}

/// Deterministic fault injection point for atomic restore testing (P0-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreFaultForTest {
    None,
    FailAfterDbWriteBeforeObjects,
}

type ObjectBytesMap = BTreeMap<String, Vec<u8>>;
type PkiFilesMap = BTreeMap<String, Vec<u8>>;
type DecodedArchive = (Vec<u8>, ObjectBytesMap, PkiFilesMap);

fn now_wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn derive_aead_key(passphrase: &str, salt: &[u8], iters: u32) -> Result<LessSafeKey> {
    if passphrase.is_empty() {
        return Err(StoreError::Corrupt("backup passphrase must not be empty".into()));
    }
    let Some(nz) = NonZeroU32::new(iters.max(1)) else {
        return Err(StoreError::Corrupt("invalid PBKDF2 iteration count".into()));
    };
    let mut raw_key = [0u8; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, nz, salt, passphrase.as_bytes(), &mut raw_key);
    let unbound = UnboundKey::new(&AES_256_GCM, &raw_key)
        .map_err(|_| StoreError::Corrupt("failed to construct AES-256-GCM key".into()))?;
    Ok(LessSafeKey::new(unbound))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |r| r.get(0),
    )?;
    Ok(exists > 0)
}

/// References that the database holds itself.
#[derive(Debug, Default)]
pub(crate) struct Roots {
    pub refs: BTreeSet<(String, ObjectKind)>,
    /// `(where, what is wrong)`
    pub problems: Vec<(String, String)>,
}

impl Roots {
    /// Columns of earlier versions hold other things than digests as well.
    fn legacy(&mut self, digest: &str, kind: ObjectKind) {
        let digest = digest.trim();
        if is_sha256_hex(digest) {
            self.refs.insert((digest.to_ascii_lowercase(), kind));
        }
    }

    fn strict(&mut self, digest: &str, kind: ObjectKind, whence: &str) {
        if crate::util::is_object_digest(digest) {
            self.refs.insert((digest.to_owned(), kind));
        } else {
            self.problems.push((digest.to_owned(), format!("{whence} is not an object digest")));
        }
    }

    fn field(&mut self, body: &str, field: &str, kind: ObjectKind, whence: &str) -> Result<()> {
        match serde_json::from_str::<serde_json::Value>(body)?.get(field) {
            None | Some(serde_json::Value::Null) => {}
            Some(v) => self.strict(v.as_str().unwrap_or_default(), kind, whence),
        }
        Ok(())
    }
}

type Texts = Vec<Option<String>>;

/// Rows of `sql` as text, or nothing if the table is not there: backups of version 1 are read too.
fn texts(conn: &Connection, table: &str, sql: &str) -> Result<Vec<Texts>> {
    if !table_exists(conn, table)? {
        return Ok(vec![]);
    }
    let mut st = conn.prepare(sql)?;
    let columns = st.column_count();
    let rows = st.query_map([], |r| (0..columns).map(|i| r.get(i)).collect())?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Collects object references from explicitly named columns and fields. Prompts, text and
/// arbitrary JSON are never searched.
///
/// `registered` adds what the `object` table lists. Garbage collection leaves that out: being
/// listed is not a reason to stay. `pin_feed_objects` includes `feed_object_ref` rows (pinned
/// during GC while their grant exists, excluded from backups/restores since feed objects are
/// regenerated on restore).
pub(crate) fn collect_roots(conn: &Connection, registered: bool, pin_feed_objects: bool) -> Result<Roots> {
    let mut out = Roots::default();
    let mut kinds: BTreeMap<String, ObjectKind> = BTreeMap::new();
    for row in texts(conn, "object_kind", "SELECT digest, kind FROM object_kind")? {
        let [Some(digest), Some(kind)] = &row[..] else { continue };
        match ObjectKind::parse_strict(kind) {
            Some(k) => {
                kinds.insert(digest.to_ascii_lowercase(), k);
            }
            None => out.problems.push((digest.clone(), format!("unknown kind {kind}"))),
        }
    }
    let kind_of = |d: &str| kinds.get(&d.to_ascii_lowercase()).copied().unwrap_or(ObjectKind::RawBlob);

    if registered {
        for d in texts(conn, "object", "SELECT digest FROM object")?.into_iter().flatten().flatten() {
            out.legacy(&d, kind_of(&d));
        }
    }
    let bound = "SELECT DISTINCT sha256 FROM object_session_ref";
    for d in texts(conn, "object_session_ref", bound)?.into_iter().flatten().flatten() {
        out.legacy(&d, kind_of(&d));
    }
    for d in
        texts(conn, "quarantine", "SELECT DISTINCT manifest FROM quarantine")?.into_iter().flatten().flatten()
    {
        out.legacy(&d, ObjectKind::ArtifactManifest);
    }
    for (table, fields) in [
        ("task", &[("manifest", ObjectKind::ArtifactManifest), ("input", ObjectKind::M3TaskPayload)][..]),
        ("attempt", &[("manifest", ObjectKind::ArtifactManifest)][..]),
    ] {
        for body in texts(conn, table, &format!("SELECT body FROM {table}"))?.into_iter().flatten().flatten()
        {
            let v: serde_json::Value = serde_json::from_str(&body)?;
            for (field, kind) in fields {
                if let Some(d) = v.get(field).and_then(|x| x.as_str()) {
                    out.legacy(d, *kind);
                }
            }
            if let Some(d) = v.get("checkpoint_object").and_then(|x| x.as_str()) {
                out.legacy(d, ObjectKind::Checkpoint);
            }
        }
    }
    // Of the evidence only these two fields name objects.
    let evidence = |out: &mut Roots, text: &str| {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            for (field, kind) in
                [("manifest_digest", ObjectKind::ArtifactManifest), ("log_object", ObjectKind::RawBlob)]
            {
                if let Some(d) = v.get(field).and_then(|x| x.as_str()) {
                    out.legacy(d, kind);
                }
            }
        }
    };
    for row in texts(
        conn,
        "m3_verification_assignment",
        "SELECT manifest_digest, evidence_json FROM m3_verification_assignment",
    )? {
        if let Some(d) = &row[0] {
            out.legacy(d, ObjectKind::ArtifactManifest);
        }
        evidence(&mut out, row[1].as_deref().unwrap_or_default());
    }
    let receipts = "SELECT evidence_json FROM m3_verify_receipt";
    for text in texts(conn, "m3_verify_receipt", receipts)?.into_iter().flatten().flatten() {
        evidence(&mut out, &text);
    }
    let held = "SELECT payload_json FROM migration_quarantine";
    for text in texts(conn, "migration_quarantine", held)?.into_iter().flatten().flatten() {
        evidence(&mut out, &text);
    }

    // Tables of version 2. Whatever a column of theirs holds has to be a digest.
    for (table, column, kind) in [
        ("graph_plan", "plan_object", ObjectKind::GraphPlan),
        ("verification_job", "input_object", ObjectKind::VerificationJobInput),
        ("verification_job_receipt", "result_object", ObjectKind::VerificationJobResult),
        ("effect_v2", "request_object", ObjectKind::EffectRequest),
        ("effect_v2", "diff_object_sha256", ObjectKind::EffectDiff),
        ("effect_v2", "test_log_object", ObjectKind::VerifyLog),
        ("publish_authorization", "candidate_bundle_sha256", ObjectKind::CandidateBundle),
        ("publish_authorization", "diff_object_sha256", ObjectKind::IntegrationDiff),
        ("publish_authorization", "test_log_object", ObjectKind::VerifyLog),
    ] {
        let sql = format!("SELECT DISTINCT {column} FROM {table}");
        for d in texts(conn, table, &sql)?.into_iter().flatten().flatten() {
            out.strict(&d, kind, &format!("{table}.{column}"));
        }
    }
    for body in texts(conn, "task_graph", "SELECT body FROM task_graph")?.into_iter().flatten().flatten() {
        out.field(&body, "baseline_manifest_sha256", ObjectKind::BaselineManifest, "task_graph.body")?;
    }
    for body in texts(conn, "approval_v2", "SELECT body FROM approval_v2")?.into_iter().flatten().flatten() {
        out.field(&body, "review_object", ObjectKind::EffectApproval, "approval_v2.body")?;
    }
    for row in texts(
        conn,
        "object_upload_slot",
        "SELECT sha256, slot_kind FROM object_upload_slot WHERE state IN ('committed', 'bound')",
    )? {
        let [Some(digest), Some(kind)] = &row[..] else { continue };
        match ObjectKind::parse_strict(kind) {
            Some(k) => out.strict(digest, k, "object_upload_slot.sha256"),
            None => out.problems.push((digest.clone(), format!("unknown kind {kind}"))),
        }
    }
    if pin_feed_objects {
        for row in texts(conn, "feed_object_ref", "SELECT DISTINCT sha256, kind FROM feed_object_ref")? {
            let [Some(digest), Some(kind)] = &row[..] else { continue };
            match ObjectKind::parse_strict(kind) {
                Some(k) => out.strict(digest, k, "feed_object_ref.sha256"),
                None => out.problems.push((digest.clone(), format!("unknown kind {kind}"))),
            }
        }
    }
    Ok(out)
}

fn check(conn: &Connection, fetch: impl FnMut(&str) -> Result<Fetched>) -> Result<Walk> {
    let roots = collect_roots(conn, true, false)?;
    let mut found = walk(roots.refs, fetch)?;
    found.problems.extend(roots.problems);
    // Callers that look at damage only must notice this as well.
    found.tampered.extend(found.problems.iter().map(|(d, _)| d.clone()));
    Ok(found)
}

/// The one check of every object that the database needs, shared by backup, restore,
/// [`HomeDb::missing_objects`] and activation. It follows named references only.
pub fn collect_recursive_object_closure(
    conn: &Connection,
    objects: &ObjectStore,
) -> Result<RecursiveClosureCheck> {
    let mut loaded = BTreeMap::new();
    let found = check(conn, |digest| {
        if let Some(bytes) = loaded.get(digest) {
            return Ok(Fetched::Found(Vec::clone(bytes)));
        }
        let fetched = objects.fetch(digest)?;
        if let Fetched::Found(bytes) = &fetched {
            loaded.insert(digest.to_owned(), bytes.clone());
        }
        Ok(fetched)
    })?;
    Ok(RecursiveClosureCheck {
        referenced: found.kinds.into_keys().collect(),
        loaded,
        missing: found.missing.into_iter().collect(),
        tampered: found.tampered.into_iter().collect(),
        problems: found.problems.into_iter().map(|(d, p)| format!("{d}: {p}")).collect(),
    })
}

/// The same check over a decrypted archive that was not written anywhere yet.
fn verify_closure_in_memory(
    conn: &Connection,
    objects: &ObjectBytesMap,
) -> Result<(usize, Vec<String>, Vec<String>)> {
    let intact: BTreeSet<&String> =
        objects.iter().filter(|(d, bytes)| hex(&sha256(bytes)) == **d).map(|(d, _)| d).collect();
    let mut found = check(conn, |digest| {
        Ok(match objects.get(digest) {
            None => Fetched::Missing,
            Some(_) if !intact.contains(&digest.to_owned()) => Fetched::Tampered,
            Some(bytes) => Fetched::Found(bytes.clone()),
        })
    })?;
    found.tampered.extend(objects.keys().filter(|d| !intact.contains(d)).cloned());
    Ok((intact.len(), found.missing.into_iter().collect(), found.tampered.into_iter().collect()))
}

/// How long an object stays although nothing refers to it. Covers the time between storing an
/// object and writing the reference.
pub const GC_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

impl HomeDb {
    /// Deletes objects that nothing has referred to for `grace_ms`, normally [`GC_GRACE_MS`].
    ///
    /// Deletes nothing at all if anything about the object graph is unclear: an unknown kind, a
    /// damaged or a missing object. Holds the write lock, so no reference can be added meanwhile.
    pub fn collect_garbage(&mut self, now_ms: u64, grace_ms: u64) -> Result<Vec<String>> {
        use wovra_protocol::v1::HomeMode;
        if self.state.workspace.as_ref().is_none_or(|w| w.mode != HomeMode::Active) {
            return Ok(vec![]);
        }
        let Some(before) =
            UNIX_EPOCH.checked_add(std::time::Duration::from_millis(now_ms.saturating_sub(grace_ms)))
        else {
            return Ok(vec![]);
        };
        let mark = |conn: &Connection, objects: &ObjectStore| -> Result<Option<Walk>> {
            let roots = collect_roots(conn, false, true)?;
            let found = walk(roots.refs, |d| objects.fetch(d))?;
            let clean = roots.problems.is_empty()
                && found.problems.is_empty()
                && found.missing.is_empty()
                && found.tampered.is_empty();
            Ok(clean.then_some(found))
        };
        let run_gen = self.run_gen;

        // First the rows, then the files: a crash in between leaves a file nobody lists, which
        // the next round finds on disk. The other way round it would leave a dangling row.
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        crate::home::verify_run_gen(&tx, run_gen)?;
        let Some(marked) = mark(&tx, &self.objects)? else { return Ok(vec![]) };
        let mut victims = vec![];
        for (digest, modified) in self.objects.list()? {
            if modified < before && !marked.kinds.contains_key(&digest) {
                tx.execute("DELETE FROM object WHERE digest = ?1", [&digest])?;
                tx.execute("DELETE FROM object_kind WHERE digest = ?1", [&digest])?;
                victims.push(digest);
            }
        }
        tx.commit()?;
        if victims.is_empty() {
            return Ok(victims);
        }
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(marked) = mark(&tx, &self.objects)? else { return Ok(vec![]) };
        let listed: BTreeSet<String> =
            texts(&tx, "object", "SELECT digest FROM object")?.into_iter().flatten().flatten().collect();
        victims.retain(|d| !marked.kinds.contains_key(d) && !listed.contains(d));
        for digest in &victims {
            self.objects.remove(digest)?;
        }
        Ok(victims)
    }
}

/// Validates that a Home DB has an initialized workspace identity AND complete Workspace CA/PKI
/// trust root files (`ca.crt`, `ca.key`, `home.crt`, `home.key`) so empty/uninitialized DBs are
/// never accepted as valid Home backups (P1-8).
fn validate_home_backup_prereqs(conn: &Connection, pki_files: &PkiFilesMap) -> Result<(String, u64)> {
    let Some((home_id, epoch)) = read_workspace_identity(conn)? else {
        return Err(StoreError::Corrupt(
            "uninitialized Home database (missing workspace identity); refusing invalid backup".into(),
        ));
    };
    if home_id.trim().is_empty() || epoch == 0 {
        return Err(StoreError::Corrupt(
            "Home workspace identity has empty home_id or zero epoch; refusing invalid backup".into(),
        ));
    }
    for required in ["ca.crt", "ca.key", "home.crt", "home.key"] {
        let ok = pki_files.get(required).is_some_and(|bytes| !bytes.is_empty());
        if !ok {
            return Err(StoreError::Corrupt(format!(
                "missing Workspace CA/PKI file '{required}'; refusing incomplete or uninitialized Home backup"
            )));
        }
    }
    Ok((home_id, epoch))
}

fn collect_pki_files(home_dir: &Path) -> Result<PkiFilesMap> {
    let pki_dir = home_dir.join("pki");
    let mut map = BTreeMap::new();
    if !pki_dir.is_dir() {
        return Ok(map);
    }
    for entry in fs::read_dir(&pki_dir)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.is_file() {
            continue;
        }
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| StoreError::Corrupt("non-utf8 file inside pki/".into()))?
            .to_owned();
        if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
            return Err(StoreError::Corrupt(format!("unsafe pki filename {name:?}")));
        }
        map.insert(name, fs::read(entry.path())?);
    }
    Ok(map)
}

fn encode_plaintext_archive_v2(
    db_bytes: &[u8],
    objects: &ObjectBytesMap,
    pki_files: &PkiFilesMap,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24 + db_bytes.len());
    buf.extend_from_slice(&(db_bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(db_bytes);
    buf.extend_from_slice(&(objects.len() as u32).to_le_bytes());
    for (digest, bytes) in objects {
        let db = digest.as_bytes();
        buf.extend_from_slice(&(db.len() as u16).to_le_bytes());
        buf.extend_from_slice(db);
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(bytes);
    }
    buf.extend_from_slice(&(pki_files.len() as u32).to_le_bytes());
    for (name, bytes) in pki_files {
        let nb = name.as_bytes();
        buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        buf.extend_from_slice(nb);
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(bytes);
    }
    buf
}

fn decode_plaintext_archive(version: u32, buf: &[u8]) -> Result<DecodedArchive> {
    let mut cur = 0usize;
    let take = |c: &mut usize, n: usize| -> Result<&[u8]> {
        let end = c.checked_add(n).ok_or_else(|| StoreError::Corrupt("backup archive overflow".into()))?;
        let slice = buf.get(*c..end).ok_or_else(|| StoreError::Corrupt("truncated backup archive".into()))?;
        *c = end;
        Ok(slice)
    };
    let db_len = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap()) as usize;
    let db_bytes = take(&mut cur, db_len)?.to_vec();
    let obj_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut objects = BTreeMap::new();
    for _ in 0..obj_count {
        let dlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let digest = std::str::from_utf8(take(&mut cur, dlen)?)
            .map_err(|_| StoreError::Corrupt("invalid object digest utf-8".into()))?
            .to_owned();
        let olen = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap()) as usize;
        let obytes = take(&mut cur, olen)?.to_vec();
        objects.insert(digest, obytes);
    }
    let mut pki_files = BTreeMap::new();
    if version >= BACKUP_VERSION_V2 {
        let pki_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
        for _ in 0..pki_count {
            let nlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let name = std::str::from_utf8(take(&mut cur, nlen)?)
                .map_err(|_| StoreError::Corrupt("invalid pki filename utf-8".into()))?
                .to_owned();
            if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
                return Err(StoreError::Corrupt(format!("unsafe pki filename {name:?}")));
            }
            let flen = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap()) as usize;
            let fbytes = take(&mut cur, flen)?.to_vec();
            pki_files.insert(name, fbytes);
        }
    }
    if cur != buf.len() {
        return Err(StoreError::Corrupt("trailing bytes in backup archive".into()));
    }
    Ok((db_bytes, objects, pki_files))
}

fn decrypt_envelope(raw: &[u8], passphrase: &str) -> Result<(u32, BackupEnvelopeHeader, Vec<u8>)> {
    if raw.len() < 48 || &raw[0..8] != BACKUP_MAGIC {
        return Err(StoreError::Corrupt("invalid backup file magic".into()));
    }
    let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    if version != BACKUP_VERSION_V1 && version != BACKUP_VERSION_V2 {
        return Err(StoreError::Corrupt(format!("unsupported backup version {version}")));
    }
    let iters = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    let salt = &raw[16..32];
    let nonce_bytes: [u8; NONCE_LEN] = raw[32..44].try_into().unwrap();
    let meta_len = u32::from_le_bytes(raw[44..48].try_into().unwrap()) as usize;
    let header_end = 48usize
        .checked_add(meta_len)
        .ok_or_else(|| StoreError::Corrupt("backup header length overflow".into()))?;
    if header_end >= raw.len() {
        return Err(StoreError::Corrupt("truncated backup header".into()));
    }
    let header_bytes = &raw[0..header_end];
    let header: BackupEnvelopeHeader = serde_json::from_slice(&raw[48..header_end])?;
    let key = derive_aead_key(passphrase, salt, iters)?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = raw[header_end..].to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(header_bytes), &mut in_out)
        .map_err(|_| StoreError::Corrupt("backup decryption or authentication failed".into()))?;
    Ok((version, header, plaintext.to_vec()))
}

fn read_workspace_identity(conn: &Connection) -> Result<Option<(String, u64)>> {
    let body: Option<String> =
        conn.query_row("SELECT body FROM workspace WHERE id = 1", [], |r| r.get(0)).ok();
    let Some(raw) = body else { return Ok(None) };
    let v: serde_json::Value = serde_json::from_str(&raw)?;
    let home_id = v.get("home_id").and_then(|x| x.as_str()).map(str::to_owned);
    let epoch = v.get("epoch").and_then(|x| x.as_u64());
    Ok(home_id.zip(epoch))
}

/// Creates an online consistent encrypted backup of `db`, its full recursive object closure,
/// and its Workspace CA / PKI trust root (`<home_dir>/pki/*`).
pub fn create_encrypted_backup(
    db: &HomeDb,
    out_path: impl AsRef<Path>,
    passphrase: &str,
) -> Result<BackupCreateSummary> {
    if passphrase.is_empty() {
        return Err(StoreError::Corrupt("backup passphrase must not be empty".into()));
    }
    let out_path = out_path.as_ref();
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }

    // 1. Online consistent SQLite snapshot via `rusqlite::backup`.
    let tmp_dir = tempfile::tempdir()?;
    let snap_db_path = tmp_dir.path().join("home.db");
    db.snapshot_sqlite_to(&snap_db_path)?;
    let snap_conn = Connection::open(&snap_db_path)?;
    let ok: String = snap_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if ok != "ok" {
        return Err(StoreError::Corrupt(format!("snapshot integrity_check failed: {ok}")));
    }

    // 2. Collect Workspace CA / PKI trust root and validate initialized Home DB + PKI (P1-8).
    let pki_files = collect_pki_files(db.home_dir())?;
    let _ = validate_home_backup_prereqs(&snap_conn, &pki_files)?;

    // 3. Collect FULL typed recursive object closure (fail-closed if any object is missing or tampered!).
    let closure = collect_recursive_object_closure(&snap_conn, &db.objects)?;
    if !closure.missing.is_empty() || !closure.tampered.is_empty() {
        return Err(StoreError::Corrupt(format!(
            "cannot create backup: {} missing and {} tampered objects in closure",
            closure.missing.len(),
            closure.tampered.len()
        )));
    }
    drop(snap_conn);
    let db_bytes = fs::read(&snap_db_path)?;

    // 4. Encrypt with random salt + random nonce + PBKDF2-HMAC-SHA256 + AES-256-GCM.
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut salt).map_err(|_| StoreError::Corrupt("CSPRNG salt failure".into()))?;
    rng.fill(&mut nonce_bytes).map_err(|_| StoreError::Corrupt("CSPRNG nonce failure".into()))?;
    let mut id_rand = [0u8; 8];
    rng.fill(&mut id_rand).map_err(|_| StoreError::Corrupt("CSPRNG id failure".into()))?;
    let created_at_ms = now_wall_ms();
    let backup_id = format!("bk-{created_at_ms}-{}", hex(&id_rand));
    let header = BackupEnvelopeHeader {
        backup_id: backup_id.clone(),
        created_at_ms,
        object_count: closure.loaded.len(),
        db_bytes: db_bytes.len(),
        pki_file_count: pki_files.len(),
    };
    let meta_bytes = serde_json::to_vec(&header)?;
    let mut envelope = Vec::with_capacity(48 + meta_bytes.len() + db_bytes.len() + 64);
    envelope.extend_from_slice(BACKUP_MAGIC);
    envelope.extend_from_slice(&BACKUP_VERSION_V2.to_le_bytes());
    envelope.extend_from_slice(&PBKDF2_ITERS.to_le_bytes());
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&nonce_bytes);
    envelope.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    envelope.extend_from_slice(&meta_bytes);

    let key = derive_aead_key(passphrase, &salt, PBKDF2_ITERS)?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut payload = encode_plaintext_archive_v2(&db_bytes, &closure.loaded, &pki_files);
    key.seal_in_place_append_tag(nonce, Aad::from(&envelope[..]), &mut payload)
        .map_err(|_| StoreError::Corrupt("backup AEAD encryption failed".into()))?;
    envelope.extend_from_slice(&payload);

    let archive_sha256 = hex(&sha256(&envelope));
    let total_bytes = envelope.len() as u64;
    let tmp_out = out_path.with_extension("wovrabk.tmp");
    {
        let mut f = File::create(&tmp_out)?;
        f.write_all(&envelope)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_out, out_path)?;
    #[cfg(unix)]
    if let Some(parent) = out_path.parent()
        && let Ok(dir_f) = File::open(parent)
    {
        let _ = dir_f.sync_all();
    }

    Ok(BackupCreateSummary {
        backup_id,
        path: out_path.display().to_string(),
        object_count: closure.loaded.len(),
        total_bytes,
        sha256: archive_sha256,
        created_at_ms,
    })
}

/// Dry-run verifies an encrypted backup archive without altering any live Home directory.
pub fn verify_encrypted_backup(
    backup_path: impl AsRef<Path>,
    passphrase: &str,
) -> Result<BackupVerifySummary> {
    let raw = fs::read(backup_path.as_ref())?;
    let (version, _header, plaintext) = decrypt_envelope(&raw, passphrase)?;
    let (db_bytes, objects, pki_files) = decode_plaintext_archive(version, &plaintext)?;
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("home.db");
    fs::write(&db_path, &db_bytes)?;
    let conn = Connection::open(&db_path)?;
    let ok: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if ok != "ok" {
        return Err(StoreError::Corrupt(format!("restored sqlite integrity_check failed: {ok}")));
    }
    let origin = validate_home_backup_prereqs(&conn, &pki_files)?;
    let (verified, missing, tampered) = verify_closure_in_memory(&conn, &objects)?;
    let can_confirm = missing.is_empty() && tampered.is_empty();
    Ok(BackupVerifySummary {
        ok: can_confirm,
        home_mode: "restored_read_only".into(),
        verified_objects: verified,
        missing_objects: missing,
        tampered_objects: tampered,
        can_confirm_isolation: can_confirm,
        pki_restored: true,
        old_home_id: Some(origin.0),
        old_home_epoch: Some(origin.1),
        restore_instance_id: None,
    })
}

struct StagingDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Atomically restores an encrypted backup into a brand-new `target_home_dir` under `new_home_id` (P0-7, P0-8):
/// 1. Refuses any existing target directory (never overwrites a live or in-use Home!).
/// 2. Stages inside a private `0o700` sibling directory, verifies SQLite integrity + FULL recursive
///    object closure + restores embedded Workspace CA/PKI trust root + records `home_restore_origin`
///    + commits `HOME_MODE_RESTORED_READ_ONLY` + `fsync` BEFORE publishing.
/// 3. Atomically `rename`s staging directory into `target_home_dir` (on any error/interruption,
///    `target_home_dir` never exists and zero `Active` DB is ever exposed!).
pub fn restore_encrypted_backup(
    backup_path: impl AsRef<Path>,
    passphrase: &str,
    target_home_dir: impl AsRef<Path>,
    new_home_id: &str,
    now: Now,
) -> Result<(HomeDb, Decision, BackupVerifySummary)> {
    restore_encrypted_backup_with_fault_for_test(
        backup_path,
        passphrase,
        target_home_dir,
        new_home_id,
        now,
        RestoreFaultForTest::None,
    )
}

/// Same as [`restore_encrypted_backup`] with an optional deterministic test fault injection point
/// for proving crash-atomicity (P0-7).
pub fn restore_encrypted_backup_with_fault_for_test(
    backup_path: impl AsRef<Path>,
    passphrase: &str,
    target_home_dir: impl AsRef<Path>,
    new_home_id: &str,
    now: Now,
    fault: RestoreFaultForTest,
) -> Result<(HomeDb, Decision, BackupVerifySummary)> {
    if !wovra_protocol::is_home_id(new_home_id) {
        return Err(StoreError::Corrupt(
            "ERR_HOME_ID_INVALID: no device can connect to a Home of that name; use 1 to 64 of the characters A-Z a-z 0-9 - _ . : / #".into(),
        ));
    }
    let target = target_home_dir.as_ref().to_path_buf();
    if target.exists() {
        return Err(StoreError::Corrupt(format!(
            "target home directory {} already exists; refusing to overwrite an existing or in-use Home",
            target.display()
        )));
    }
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let raw = fs::read(backup_path.as_ref())?;
    let (version, _header, plaintext) = decrypt_envelope(&raw, passphrase)?;
    let (db_bytes, objects, pki_files) = decode_plaintext_archive(version, &plaintext)?;

    // Create private sibling staging directory (`0o700`) so rename into `target` is atomic on the same FS.
    let rng = SystemRandom::new();
    let mut suffix = [0u8; 8];
    rng.fill(&mut suffix).map_err(|_| StoreError::Corrupt("CSPRNG staging suffix failure".into()))?;
    let staging_path = parent.join(format!(".wovra-restore-{}.staging", hex(&suffix)));
    fs::create_dir(&staging_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o700))?;
    }
    let mut guard = StagingDirGuard::new(staging_path.clone());

    // 1. Write raw backup SQLite snapshot into staging directory.
    let staged_db_path = staging_path.join("home.db");
    {
        let mut f = File::create(&staged_db_path)?;
        f.write_all(&db_bytes)?;
        f.sync_all()?;
    }

    // Deterministic P0-7 crash test hook: abort right after DB write, before objects & RestoredReadOnly!
    if fault == RestoreFaultForTest::FailAfterDbWriteBeforeObjects {
        return Err(StoreError::Corrupt("injected crash after DB write before object staging".into()));
    }

    // 2. Verify SQLite integrity & extract original `(old_home_id, old_home_epoch)` BEFORE switching to RestoredReadOnly.
    let (origin, verified, missing_mem, tampered_mem) = {
        let conn = Connection::open(&staged_db_path)?;
        let ok: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if ok != "ok" {
            return Err(StoreError::Corrupt(format!("restored sqlite integrity_check failed: {ok}")));
        }
        let origin = Some(validate_home_backup_prereqs(&conn, &pki_files)?);
        let (v, m, t) = verify_closure_in_memory(&conn, &objects)?;
        (origin, v, m, t)
    };

    // 3. Restore embedded Workspace CA / PKI trust root inside staging dir (`0o700` dir, `0o600` files).
    let pki_restored = !pki_files.is_empty();
    if pki_restored {
        let pki_dir = staging_path.join("pki");
        fs::create_dir_all(&pki_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pki_dir, fs::Permissions::from_mode(0o700))?;
        }
        for (name, bytes) in &pki_files {
            let fp = pki_dir.join(name);
            let mut f = File::create(&fp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&fp, fs::Permissions::from_mode(0o600))?;
            }
        }
    }

    // 4. Write all verified objects into staging `objects/`.
    let obj_store = ObjectStore::open(staging_path.join("objects"))?;
    for (digest, bytes) in &objects {
        if hex(&sha256(bytes)) == *digest {
            let _ = obj_store.put(bytes)?;
        }
    }

    // 5. Generate a unique per-restore 128-bit `restore_instance_id` (P0-2), transition staged
    //    HomeDb strictly into `HOME_MODE_RESTORED_READ_ONLY`, and record `home_restore_origin`
    //    BEFORE the directory is ever published at `target`!
    let mut inst_bytes = [0u8; 16];
    rng.fill(&mut inst_bytes)
        .map_err(|_| StoreError::Corrupt("CSPRNG restore_instance_id failure".into()))?;
    let restore_instance_id = hex(&inst_bytes);
    let (decision, db_missing) = {
        let (db, decision) = HomeDb::open_restored(&staging_path, Durability::Full, new_home_id, now)?;
        if let Some((ref old_id, old_epoch)) = origin {
            db.set_restore_origin(old_id, old_epoch, &restore_instance_id)?;
        }
        let db_missing = db.missing_objects()?;
        let _ = db.scrub();
        (decision, db_missing)
    };

    let mut all_missing: BTreeSet<String> = missing_mem.into_iter().collect();
    all_missing.extend(db_missing);
    let missing_vec: Vec<String> = all_missing.into_iter().collect();

    // 6. Atomically publish staged `RestoredReadOnly` directory to `target` + fsync parent dir.
    fs::rename(&staging_path, &target)?;
    guard.disarm();
    #[cfg(unix)]
    if let Ok(dir_f) = File::open(parent) {
        let _ = dir_f.sync_all();
    }

    // 7. Reopen published `RestoredReadOnly` HomeDb cleanly.
    let db = HomeDb::open(&target, Durability::Full)?;
    let can_confirm = missing_vec.is_empty() && tampered_mem.is_empty();
    let summary = BackupVerifySummary {
        ok: can_confirm,
        home_mode: "restored_read_only".into(),
        verified_objects: verified,
        missing_objects: missing_vec,
        tampered_objects: tampered_mem,
        can_confirm_isolation: can_confirm,
        pki_restored,
        old_home_id: origin.as_ref().map(|(id, _)| id.clone()),
        old_home_epoch: origin.as_ref().map(|(_, e)| *e),
        restore_instance_id: Some(restore_instance_id),
    };
    Ok((db, decision, summary))
}
