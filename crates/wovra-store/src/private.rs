//! Device-local encrypted private memory store (`private.db`).
//!
//! Each Buddy owns an independent AES-256-GCM data encryption key (DEK) wrapped by the
//! device master key (kept outside SQLite in a [`MasterKeyStore`]). No plaintext index or FTS
//! table exists here: searches decrypt in memory only, and this database is never synced to
//! Home, backed up with Home, or sent through an Outbox.
//!
//! Destroying a Buddy's key follows the crash-resumable 6-step protocol (contracts §5.3):
//! 1. Mark key `destroying`, clear `wrapped_dek`, tombstone & wipe all Buddy memories,
//!    proposals, and import rows.
//! 2. Rotate the device master key and re-wrap only the remaining active Buddy DEKs and the
//!    ledger key (other Buddies' ciphertexts are untouched).
//! 3. Under `secure_delete = ON`, run `wal_checkpoint(TRUNCATE)`, `VACUUM`, and `fsync`.
//! 4. Delete the retiring master key from the keystore and verify it is gone.
//! 5. Clear `retiring_master_key_id` and mark the Buddy key `destroyed`.
//! 6. Only after step 5 does [`PrivateMemoryDb::can_confirm_erase`] return `true`.

use crate::{
    Durability, Result, StoreError, connect, schema_version,
    util::{framed_digest, immediate, random, random_id, wall_ms},
};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering},
};

/// Schema version of `private.db`.
pub const PRIVATE_SCHEMA_VERSION: i64 = 1;

const SCHEMA_1: &str = "
CREATE TABLE private_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  device_id TEXT NOT NULL,
  master_key_id TEXT NOT NULL,
  retiring_master_key_id TEXT,
  wrapped_ledger_key BLOB NOT NULL,
  erased_through_gen INTEGER NOT NULL DEFAULT 0,
  CHECK (retiring_master_key_id <> master_key_id)
);
CREATE TABLE private_buddy_key (
  buddy_id TEXT NOT NULL CHECK (buddy_id <> ''),
  key_gen INTEGER NOT NULL CHECK (key_gen >= 1),
  state TEXT NOT NULL CHECK (state IN ('active', 'destroying', 'destroyed')),
  master_key_id TEXT,
  wrapped_dek BLOB,
  revoke_policy_generation INTEGER,
  destroyed_at_ms INTEGER,
  PRIMARY KEY (buddy_id, key_gen),
  CHECK ((state = 'active') = (wrapped_dek IS NOT NULL)),
  CHECK ((wrapped_dek IS NULL) = (master_key_id IS NULL)),
  CHECK (state = 'active' OR revoke_policy_generation IS NOT NULL),
  CHECK ((state = 'destroyed') = (destroyed_at_ms IS NOT NULL))
) WITHOUT ROWID;
CREATE UNIQUE INDEX private_buddy_key_live ON private_buddy_key (buddy_id) WHERE state <> 'destroyed';
CREATE TABLE private_memory (
  memory_id TEXT PRIMARY KEY,
  buddy_id TEXT NOT NULL,
  key_gen INTEGER NOT NULL,
  version INTEGER NOT NULL,
  tombstoned INTEGER NOT NULL DEFAULT 0,
  expires_at_ms INTEGER,
  dedup_mac BLOB,
  nonce BLOB,
  ciphertext BLOB,
  CHECK (tombstoned = 1 OR (dedup_mac IS NOT NULL AND length(nonce) = 12 AND ciphertext IS NOT NULL)),
  FOREIGN KEY (buddy_id, key_gen) REFERENCES private_buddy_key(buddy_id, key_gen)
) WITHOUT ROWID;
CREATE UNIQUE INDEX private_memory_live ON private_memory (buddy_id, dedup_mac) WHERE tombstoned = 0;
CREATE TABLE private_proposal (
  proposal_id TEXT PRIMARY KEY,
  buddy_id TEXT NOT NULL,
  key_gen INTEGER NOT NULL,
  state TEXT NOT NULL,
  version INTEGER NOT NULL,
  memory_id TEXT,
  nonce BLOB,
  ciphertext BLOB,
  FOREIGN KEY (buddy_id, key_gen) REFERENCES private_buddy_key(buddy_id, key_gen)
) WITHOUT ROWID;
CREATE TABLE private_grant (
  buddy_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  granted_by TEXT NOT NULL,
  granted_at_ms INTEGER NOT NULL,
  lease_expires_at_ms INTEGER NOT NULL,
  policy_generation INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  PRIMARY KEY (buddy_id, device_id)
) WITHOUT ROWID;
CREATE TABLE private_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms INTEGER NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  allowed INTEGER NOT NULL,
  reason TEXT NOT NULL
);
CREATE TABLE private_import_run (
  source_binding_id TEXT PRIMARY KEY,
  stage TEXT NOT NULL CHECK (stage IN ('frozen', 'copied', 'verified', 'erased')),
  nonce BLOB NOT NULL,
  ciphertext BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE private_import_row (
  source_binding_id TEXT NOT NULL REFERENCES private_import_run(source_binding_id),
  source_row_mac BLOB NOT NULL,
  buddy_id TEXT NOT NULL,
  key_gen INTEGER NOT NULL,
  nonce BLOB,
  ciphertext BLOB,
  PRIMARY KEY (source_binding_id, source_row_mac),
  FOREIGN KEY (buddy_id, key_gen) REFERENCES private_buddy_key(buddy_id, key_gen)
) WITHOUT ROWID;
";

/// Wrapper that clears 32-byte key material when dropped (without `unsafe`).
struct SecretKey([u8; 32]);

impl SecretKey {
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.fill(0);
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Platform keychain abstraction for storing device master keys outside SQLite.
///
/// Implementations must store keys only on this device (e.g. Keychain `ThisDeviceOnly` on
/// macOS/iOS, DPAPI-protected file on Windows).
pub trait MasterKeyStore: Send + Sync {
    fn get(&self, key_id: &str) -> Result<Option<[u8; 32]>>;
    fn create(&self, key_id: &str, key: &[u8; 32]) -> Result<()>;
    fn delete(&self, key_id: &str) -> Result<()>;
}

/// In-memory master key store for tests and embedded harnesses.
#[derive(Clone, Default)]
pub struct MemoryMasterKeyStore {
    keys: Arc<Mutex<BTreeMap<String, [u8; 32]>>>,
}

impl MemoryMasterKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn key_ids(&self) -> Vec<String> {
        self.keys.lock().map(|g| g.keys().cloned().collect()).unwrap_or_default()
    }
}

impl MasterKeyStore for MemoryMasterKeyStore {
    fn get(&self, key_id: &str) -> Result<Option<[u8; 32]>> {
        let guard = self.keys.lock().map_err(|_| StoreError::Corrupt("keystore lock poisoned".into()))?;
        Ok(guard.get(key_id).copied())
    }

    fn create(&self, key_id: &str, key: &[u8; 32]) -> Result<()> {
        let mut guard = self.keys.lock().map_err(|_| StoreError::Corrupt("keystore lock poisoned".into()))?;
        if guard.contains_key(key_id) {
            return Err(StoreError::Corrupt(format!("master key {key_id} already exists")));
        }
        guard.insert(key_id.to_owned(), *key);
        Ok(())
    }

    fn delete(&self, key_id: &str) -> Result<()> {
        let mut guard = self.keys.lock().map_err(|_| StoreError::Corrupt("keystore lock poisoned".into()))?;
        if let Some(mut old) = guard.remove(key_id) {
            old.fill(0);
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
        }
        Ok(())
    }
}

/// File-backed master key store (one `0o600` file per key ID in a dedicated directory).
#[derive(Clone)]
pub struct DirMasterKeyStore {
    root: PathBuf,
}

impl DirMasterKeyStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { root })
    }

    fn path_for(&self, key_id: &str) -> Result<PathBuf> {
        if key_id.is_empty() || !key_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(StoreError::Corrupt(format!("invalid master key id: {key_id}")));
        }
        Ok(self.root.join(format!("{key_id}.key")))
    }
}

impl MasterKeyStore for DirMasterKeyStore {
    fn get(&self, key_id: &str) -> Result<Option<[u8; 32]>> {
        let path = self.path_for(key_id)?;
        match File::open(&path) {
            Ok(mut f) => {
                let mut bytes = Vec::with_capacity(32);
                f.read_to_end(&mut bytes)?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| StoreError::Corrupt(format!("master key {key_id} has invalid length")))?;
                Ok(Some(arr))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn create(&self, key_id: &str, key: &[u8; 32]) -> Result<()> {
        let path = self.path_for(key_id)?;
        let tmp = self.root.join(format!(".{key_id}.{}.tmp", std::process::id()));
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(key)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn delete(&self, key_id: &str) -> Result<()> {
        let path = self.path_for(key_id)?;
        if path.try_exists()? {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&path) {
                let _ = f.write_all(&[0u8; 32]);
                let _ = f.sync_all();
            }
            fs::remove_file(&path)?;
        }
        Ok(())
    }
}

/// Fault injection points for testing crash-resumable Buddy key destruction (steps ①–⑤).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateDestroyFault {
    AfterStep1MarkDestroying,
    DuringStep2BeforeCommit,
    AfterStep2RewrapCommit,
    AfterStep3Vacuum,
    AfterStep4DeleteOldMaster,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateMemoryRefusal {
    /// Egress profile is not `BrokeredStrict`, or grant/lease/device check failed.
    MemoryPolicyDenied,
    /// Buddy has no active DEK (destroyed or never provisioned).
    KeyUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateMemoryPayload {
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    pub source: String,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMemoryInput {
    pub memory_id: String,
    pub buddy_id: String,
    pub version: u64,
    pub expires_at_ms: Option<u64>,
    pub payload: PrivateMemoryPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMemoryRecord {
    pub memory_id: String,
    pub buddy_id: String,
    pub key_gen: u64,
    pub version: u64,
    pub expires_at_ms: Option<u64>,
    pub payload: PrivateMemoryPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateProposalPayload {
    pub title: String,
    pub content: String,
    pub source: String,
    #[serde(default)]
    pub proposed_by: String,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateProposalInput {
    pub proposal_id: String,
    pub buddy_id: String,
    pub state: String,
    pub version: u64,
    pub memory_id: Option<String>,
    pub payload: Option<PrivateProposalPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateProposalRecord {
    pub proposal_id: String,
    pub buddy_id: String,
    pub key_gen: u64,
    pub state: String,
    pub version: u64,
    pub memory_id: Option<String>,
    pub payload: Option<PrivateProposalPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateGrantRecord {
    pub buddy_id: String,
    pub device_id: String,
    pub granted_by: String,
    pub granted_at_ms: u64,
    pub lease_expires_at_ms: u64,
    pub policy_generation: u64,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateAuditRow {
    pub id: i64,
    pub at_ms: u64,
    pub action: String,
    pub target: String,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateImportLedgerSummary {
    pub whole_db_digest: String,
    #[serde(default)]
    pub frozen_decisions_digest: String,
    pub private_memory_count: u64,
    pub private_proposal_count: u64,
    pub private_audit_count: u64,
    pub quarantined_count: u64,
    pub private_revision: u64,
    pub private_erased_through_gen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateImportRowEntry {
    pub source_table: String,
    pub source_row_id: String,
    pub source_version: u64,
    pub disposition: String,
    pub target_id: Option<String>,
}

/// Encrypted device-local private memory database.
pub struct PrivateMemoryDb {
    path: PathBuf,
    conn: Connection,
    device_id: String,
    keystore: Arc<dyn MasterKeyStore>,
    destroy_fault: Option<PrivateDestroyFault>,
}

impl PrivateMemoryDb {
    /// Opens or creates `private.db` bound to `device_id`.
    ///
    /// If the database already exists and its `master_key_id` cannot be read from `keystore`,
    /// this fails closed and never generates a replacement master key.
    /// Any Buddy key destruction left unfinished by an earlier crash is completed before this
    /// function returns.
    pub fn open(
        path: impl AsRef<Path>,
        device_id: &str,
        durability: Durability,
        keystore: Arc<dyn MasterKeyStore>,
    ) -> Result<Self> {
        if device_id.is_empty() {
            return Err(StoreError::Corrupt("private.db requires a non-empty device_id".into()));
        }
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = connect(&path, durability)?;
        let version = schema_version(&conn, PRIVATE_SCHEMA_VERSION)?;
        if version == 0 {
            let master_key_id = random_id("mk-")?;
            let master_key = SecretKey(random::<32>()?);
            let ledger_key = SecretKey(random::<32>()?);
            let wrapped_ledger = wrap_key(
                master_key.as_bytes(),
                &master_key_id,
                device_id,
                "ledger_key",
                "",
                0,
                ledger_key.as_bytes(),
            )?;
            keystore.create(&master_key_id, master_key.as_bytes())?;
            let tx = immediate(&conn)?;
            if schema_version(&tx, PRIVATE_SCHEMA_VERSION)? == 0 {
                tx.execute_batch(SCHEMA_1)?;
                tx.execute(
                    "INSERT INTO private_meta (id, device_id, master_key_id, retiring_master_key_id, wrapped_ledger_key, erased_through_gen)
                     VALUES (1, ?1, ?2, NULL, ?3, 0)",
                    params![device_id, master_key_id, wrapped_ledger],
                )?;
                tx.pragma_update(None, "user_version", PRIVATE_SCHEMA_VERSION)?;
                if let Err(e) = tx.commit() {
                    let _ = keystore.delete(&master_key_id);
                    return Err(e.into());
                }
            } else {
                drop(tx);
                let _ = keystore.delete(&master_key_id);
            }
        }

        let (stored_device, master_key_id): (String, String) = conn
            .query_row("SELECT device_id, master_key_id FROM private_meta WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| StoreError::Corrupt(format!("missing private_meta: {e}")))?;
        if stored_device != device_id {
            return Err(StoreError::OtherOwner);
        }
        // Fail closed if the current master key is missing from the device keystore.
        if keystore.get(&master_key_id)?.is_none() {
            return Err(StoreError::Corrupt(format!(
                "device master key '{master_key_id}' is unavailable; private.db is locked"
            )));
        }

        let mut db = Self { path, conn, device_id: stored_device, keystore, destroy_fault: None };
        // Resume any interrupted Buddy key destruction before exposing the handle.
        db.resume_pending_destructions(wall_ms())?;
        Ok(db)
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn db_path(&self) -> &Path {
        &self.path
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn inject_destroy_fault(&mut self, fault: Option<PrivateDestroyFault>) {
        self.destroy_fault = fault;
    }

    pub fn master_key_id(&self) -> Result<String> {
        Ok(self.conn.query_row("SELECT master_key_id FROM private_meta WHERE id = 1", [], |r| r.get(0))?)
    }

    pub fn erased_through_gen(&self) -> Result<u64> {
        Ok(self.conn.query_row("SELECT erased_through_gen FROM private_meta WHERE id = 1", [], |r| {
            r.get::<_, i64>(0)
        })? as u64)
    }

    pub fn set_erased_through_gen_at_least(&mut self, min_gen: u64) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE private_meta SET erased_through_gen = max(erased_through_gen, ?1) WHERE id = 1",
            [min_gen as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Ensures an active DEK exists for `buddy_id`, returning its `key_gen`.
    /// If a previous key was destroyed, provisions `max(key_gen) + 1` with a fresh DEK.
    pub fn ensure_buddy_key(&mut self, buddy_id: &str) -> Result<u64> {
        if buddy_id.is_empty() {
            return Err(StoreError::Corrupt("buddy_id cannot be empty".into()));
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key_gen = ensure_buddy_key_tx(&tx, &self.device_id, self.keystore.as_ref(), buddy_id)?.0;
        tx.commit()?;
        Ok(key_gen)
    }

    /// Records or refreshes a `DeviceHoldsBuddy` grant for this device.
    pub fn upsert_grant(
        &mut self,
        buddy_id: &str,
        granted_by: &str,
        granted_at_ms: u64,
        lease_expires_at_ms: u64,
        policy_generation: u64,
    ) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO private_grant (buddy_id, device_id, granted_by, granted_at_ms, lease_expires_at_ms, policy_generation, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)
             ON CONFLICT (buddy_id, device_id) DO UPDATE SET
               granted_by = excluded.granted_by,
               granted_at_ms = excluded.granted_at_ms,
               lease_expires_at_ms = excluded.lease_expires_at_ms,
               policy_generation = excluded.policy_generation,
               revoked_at_ms = NULL",
            params![
                buddy_id,
                self.device_id,
                granted_by,
                granted_at_ms as i64,
                lease_expires_at_ms as i64,
                policy_generation as i64,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn grant(&self, buddy_id: &str) -> Result<Option<PrivateGrantRecord>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT buddy_id, device_id, granted_by, granted_at_ms, lease_expires_at_ms, policy_generation, revoked_at_ms
                 FROM private_grant WHERE buddy_id = ?1 AND device_id = ?2",
            )?
            .query_row([buddy_id, &self.device_id], |r| {
                Ok(PrivateGrantRecord {
                    buddy_id: r.get(0)?,
                    device_id: r.get(1)?,
                    granted_by: r.get(2)?,
                    granted_at_ms: r.get::<_, i64>(3)? as u64,
                    lease_expires_at_ms: r.get::<_, i64>(4)? as u64,
                    policy_generation: r.get::<_, i64>(5)? as u64,
                    revoked_at_ms: r.get::<_, Option<i64>>(6)?.map(|v| v as u64),
                })
            })
            .optional()?)
    }

    /// Encrypts and inserts or updates a live private memory entry under the Buddy's active DEK.
    pub fn put_memory(&mut self, input: &PrivateMemoryInput) -> Result<PrivateMemoryRecord> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (key_gen, dek) =
            ensure_buddy_key_tx(&tx, &self.device_id, self.keystore.as_ref(), &input.buddy_id)?;
        let existing: Option<(i64, i64)> = tx
            .prepare_cached("SELECT version, tombstoned FROM private_memory WHERE memory_id = ?1")?
            .query_row([&input.memory_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some((ver, tomb)) = existing
            && (tomb != 0 || input.version <= ver as u64)
        {
            return Err(StoreError::Corrupt(format!(
                "private memory {} cannot be revived or downgraded",
                input.memory_id
            )));
        }
        let mac = dedup_mac(dek.as_bytes(), &input.payload.content);
        let plaintext = serde_json::to_vec(&input.payload)?;
        let aad = row_aad(
            "private_memory",
            &input.memory_id,
            &input.buddy_id,
            &self.device_id,
            input.version,
            key_gen,
        );
        let (nonce, ciphertext) = aead_seal(dek.as_bytes(), &aad, &plaintext)?;
        tx.execute(
            "INSERT INTO private_memory (memory_id, buddy_id, key_gen, version, tombstoned, expires_at_ms, dedup_mac, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8)
             ON CONFLICT (memory_id) DO UPDATE SET
               key_gen = excluded.key_gen,
               version = excluded.version,
               expires_at_ms = excluded.expires_at_ms,
               dedup_mac = excluded.dedup_mac,
               nonce = excluded.nonce,
               ciphertext = excluded.ciphertext",
            params![
                input.memory_id,
                input.buddy_id,
                key_gen as i64,
                input.version as i64,
                input.expires_at_ms.map(|v| v as i64),
                &mac[..],
                &nonce[..],
                ciphertext,
            ],
        )?;
        tx.commit()?;
        Ok(PrivateMemoryRecord {
            memory_id: input.memory_id.clone(),
            buddy_id: input.buddy_id.clone(),
            key_gen,
            version: input.version,
            expires_at_ms: input.expires_at_ms,
            payload: input.payload.clone(),
        })
    }

    /// Inserts or updates a tombstoned private memory watermark (never carries plaintext).
    pub fn put_memory_tombstone(
        &mut self,
        memory_id: &str,
        buddy_id: &str,
        version: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (key_gen, _dek) = ensure_buddy_key_tx(&tx, &self.device_id, self.keystore.as_ref(), buddy_id)?;
        tx.execute(
            "INSERT INTO private_memory (memory_id, buddy_id, key_gen, version, tombstoned, expires_at_ms, dedup_mac, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, NULL, NULL, NULL)
             ON CONFLICT (memory_id) DO UPDATE SET
               version = max(private_memory.version, excluded.version),
               tombstoned = 1,
               dedup_mac = NULL,
               nonce = NULL,
               ciphertext = NULL",
            params![memory_id, buddy_id, key_gen as i64, version as i64, expires_at_ms.map(|v| v as i64)],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Tombstones a single private memory, clears its ciphertext, increments `erased_through_gen`,
    /// and scrubs the WAL.
    pub fn delete_memory(&mut self, memory_id: &str, buddy_id: &str) -> Result<bool> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE private_memory
             SET tombstoned = 1, version = version + 1, dedup_mac = NULL, nonce = NULL, ciphertext = NULL
             WHERE memory_id = ?1 AND buddy_id = ?2 AND tombstoned = 0",
            [memory_id, buddy_id],
        )?;
        if changed > 0 {
            tx.execute(
                "UPDATE private_meta SET erased_through_gen = erased_through_gen + 1 WHERE id = 1",
                [],
            )?;
        }
        tx.commit()?;
        if changed > 0 {
            let _ = crate::scrub(&self.conn)?;
        }
        Ok(changed > 0)
    }

    /// Encrypts and persists a private proposal (both `pending` and settled states).
    pub fn put_proposal(&mut self, input: &PrivateProposalInput) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (key_gen, dek) =
            ensure_buddy_key_tx(&tx, &self.device_id, self.keystore.as_ref(), &input.buddy_id)?;
        let (nonce, ciphertext) = match &input.payload {
            Some(p) => {
                let bytes = serde_json::to_vec(p)?;
                let aad = row_aad(
                    "private_proposal",
                    &input.proposal_id,
                    &input.buddy_id,
                    &self.device_id,
                    input.version,
                    key_gen,
                );
                let (n, c) = aead_seal(dek.as_bytes(), &aad, &bytes)?;
                (Some(n.to_vec()), Some(c))
            }
            None => (None, None),
        };
        tx.execute(
            "INSERT INTO private_proposal (proposal_id, buddy_id, key_gen, state, version, memory_id, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (proposal_id) DO UPDATE SET
               key_gen = excluded.key_gen,
               state = excluded.state,
               version = excluded.version,
               memory_id = excluded.memory_id,
               nonce = excluded.nonce,
               ciphertext = excluded.ciphertext
             WHERE excluded.version >= private_proposal.version",
            params![
                input.proposal_id,
                input.buddy_id,
                key_gen as i64,
                input.state,
                input.version as i64,
                input.memory_id,
                nonce,
                ciphertext,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists live memories for `buddy_id` after enforcing §5.5 policy rules:
    /// - Egress profile MUST be `BrokeredStrict` (otherwise returns `MemoryPolicyDenied` with zero metadata).
    /// - Active non-revoked, non-expired `private_grant` for `(buddy_id, self.device_id)`.
    /// - Active Buddy DEK.
    pub fn list_memories_for_injection(
        &self,
        buddy_id: &str,
        now_ms: u64,
        model: Option<&str>,
        egress_brokered_strict: bool,
    ) -> Result<std::result::Result<Vec<PrivateMemoryRecord>, PrivateMemoryRefusal>> {
        if !egress_brokered_strict {
            return Ok(Err(PrivateMemoryRefusal::MemoryPolicyDenied));
        }
        let Some(grant) = self.grant(buddy_id)? else {
            return Ok(Err(PrivateMemoryRefusal::MemoryPolicyDenied));
        };
        if grant.revoked_at_ms.is_some() || now_ms >= grant.lease_expires_at_ms {
            return Ok(Err(PrivateMemoryRefusal::MemoryPolicyDenied));
        }
        let Some((key_gen, dek)) =
            load_active_buddy_key(&self.conn, &self.device_id, self.keystore.as_ref(), buddy_id)?
        else {
            return Ok(Err(PrivateMemoryRefusal::KeyUnavailable));
        };
        let mut st = self.conn.prepare_cached(
            "SELECT memory_id, version, expires_at_ms, nonce, ciphertext
             FROM private_memory
             WHERE buddy_id = ?1 AND key_gen = ?2 AND tombstoned = 0
             ORDER BY memory_id",
        )?;
        let rows = st.query_map(params![buddy_id, key_gen as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (memory_id, version, expires_at_ms, nonce, ciphertext) = row?;
            if expires_at_ms.is_some_and(|exp| exp > 0 && now_ms >= exp) {
                continue;
            }
            let aad = row_aad("private_memory", &memory_id, buddy_id, &self.device_id, version, key_gen);
            let plain = aead_open(dek.as_bytes(), &aad, &nonce, &ciphertext)?;
            let payload: PrivateMemoryPayload = serde_json::from_slice(&plain)?;
            if let Some(m) = model
                && !payload.allowed_models.is_empty()
                && !payload.allowed_models.iter().any(|allowed| allowed == m)
            {
                continue;
            }
            out.push(PrivateMemoryRecord {
                memory_id,
                buddy_id: buddy_id.to_owned(),
                key_gen,
                version,
                expires_at_ms,
                payload,
            });
        }
        Ok(Ok(out))
    }

    /// In-memory substring search over decrypted live memories (never persists an index).
    pub fn search_memories_for_injection(
        &self,
        buddy_id: &str,
        query: &str,
        now_ms: u64,
        model: Option<&str>,
        egress_brokered_strict: bool,
    ) -> Result<std::result::Result<Vec<PrivateMemoryRecord>, PrivateMemoryRefusal>> {
        let records =
            match self.list_memories_for_injection(buddy_id, now_ms, model, egress_brokered_strict)? {
                Ok(r) => r,
                Err(e) => return Ok(Err(e)),
            };
        let terms: Vec<String> = query.split_whitespace().map(|t| t.to_lowercase()).collect();
        if terms.is_empty() {
            return Ok(Ok(records));
        }
        Ok(Ok(records
            .into_iter()
            .filter(|rec| {
                let hay = format!("{} {}", rec.payload.title, rec.payload.content).to_lowercase();
                terms.iter().all(|t| hay.contains(t))
            })
            .collect()))
    }

    /// Decrypts all live memories for `buddy_id` for local device management (without grant check).
    pub fn list_memories_local(&self, buddy_id: &str) -> Result<Vec<PrivateMemoryRecord>> {
        let Some((key_gen, dek)) =
            load_active_buddy_key(&self.conn, &self.device_id, self.keystore.as_ref(), buddy_id)?
        else {
            return Ok(vec![]);
        };
        let mut st = self.conn.prepare_cached(
            "SELECT memory_id, version, expires_at_ms, nonce, ciphertext
             FROM private_memory
             WHERE buddy_id = ?1 AND key_gen = ?2 AND tombstoned = 0
             ORDER BY memory_id",
        )?;
        let rows = st.query_map(params![buddy_id, key_gen as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (memory_id, version, expires_at_ms, nonce, ciphertext) = row?;
            let aad = row_aad("private_memory", &memory_id, buddy_id, &self.device_id, version, key_gen);
            let plain = aead_open(dek.as_bytes(), &aad, &nonce, &ciphertext)?;
            let payload: PrivateMemoryPayload = serde_json::from_slice(&plain)?;
            out.push(PrivateMemoryRecord {
                memory_id,
                buddy_id: buddy_id.to_owned(),
                key_gen,
                version,
                expires_at_ms,
                payload,
            });
        }
        Ok(out)
    }

    /// Decrypts all proposals stored for `buddy_id` under its active DEK.
    pub fn list_proposals_local(&self, buddy_id: &str) -> Result<Vec<PrivateProposalRecord>> {
        let Some((key_gen, dek)) =
            load_active_buddy_key(&self.conn, &self.device_id, self.keystore.as_ref(), buddy_id)?
        else {
            return Ok(vec![]);
        };
        let mut st = self.conn.prepare_cached(
            "SELECT proposal_id, state, version, memory_id, nonce, ciphertext
             FROM private_proposal
             WHERE buddy_id = ?1 AND key_gen = ?2
             ORDER BY proposal_id",
        )?;
        let rows = st.query_map(params![buddy_id, key_gen as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (proposal_id, state, version, memory_id, nonce, ciphertext) = row?;
            let payload = match (nonce, ciphertext) {
                (Some(n), Some(c)) => {
                    let aad = row_aad(
                        "private_proposal",
                        &proposal_id,
                        buddy_id,
                        &self.device_id,
                        version,
                        key_gen,
                    );
                    let plain = aead_open(dek.as_bytes(), &aad, &n, &c)?;
                    Some(serde_json::from_slice(&plain)?)
                }
                _ => None,
            };
            out.push(PrivateProposalRecord {
                proposal_id,
                buddy_id: buddy_id.to_owned(),
                key_gen,
                state,
                version,
                memory_id,
                payload,
            });
        }
        Ok(out)
    }

    pub fn record_audit(
        &mut self,
        at_ms: u64,
        action: &str,
        target: &str,
        allowed: bool,
        reason: &str,
    ) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO private_audit (at_ms, action, target, allowed, reason) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![at_ms as i64, action, target, i64::from(allowed), reason],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn audit_rows(&self) -> Result<Vec<PrivateAuditRow>> {
        let mut st = self.conn.prepare_cached(
            "SELECT id, at_ms, action, target, allowed, reason FROM private_audit ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(PrivateAuditRow {
                id: r.get(0)?,
                at_ms: r.get::<_, i64>(1)? as u64,
                action: r.get(2)?,
                target: r.get(3)?,
                allowed: r.get::<_, i64>(4)? != 0,
                reason: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Saves or updates an encrypted `private_import_run` record using the ledger key.
    /// The encrypted payload contains only whole-DB digest and aggregate counts, never per-Buddy data.
    pub fn upsert_import_run(
        &mut self,
        source_binding_id: &str,
        stage: &str,
        summary: &PrivateImportLedgerSummary,
    ) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ledger_key = unwrap_ledger_key(&tx, &self.device_id, self.keystore.as_ref())?;
        let plain = serde_json::to_vec(summary)?;
        let aad = ledger_aad(source_binding_id, &self.device_id);
        let (nonce, ciphertext) = aead_seal(ledger_key.as_bytes(), &aad, &plain)?;
        tx.execute(
            "INSERT INTO private_import_run (source_binding_id, stage, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (source_binding_id) DO UPDATE SET
               stage = excluded.stage,
               nonce = excluded.nonce,
               ciphertext = excluded.ciphertext",
            params![source_binding_id, stage, &nonce[..], ciphertext],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_import_run(
        &self,
        source_binding_id: &str,
    ) -> Result<Option<(String, PrivateImportLedgerSummary)>> {
        let row: Option<(String, Vec<u8>, Vec<u8>)> = self
            .conn
            .prepare_cached(
                "SELECT stage, nonce, ciphertext FROM private_import_run WHERE source_binding_id = ?1",
            )?
            .query_row([source_binding_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((stage, nonce, ciphertext)) = row else {
            return Ok(None);
        };
        let ledger_key = unwrap_ledger_key(&self.conn, &self.device_id, self.keystore.as_ref())?;
        let aad = ledger_aad(source_binding_id, &self.device_id);
        let plain = aead_open(ledger_key.as_bytes(), &aad, &nonce, &ciphertext)?;
        Ok(Some((stage, serde_json::from_slice(&plain)?)))
    }

    /// Records an encrypted per-row import ledger entry under the owning Buddy's DEK.
    /// Idempotent on `(source_binding_id, source_row_mac)`.
    pub fn record_import_row(
        &mut self,
        source_binding_id: &str,
        buddy_id: &str,
        entry: &PrivateImportRowEntry,
    ) -> Result<bool> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (key_gen, dek) = ensure_buddy_key_tx(&tx, &self.device_id, self.keystore.as_ref(), buddy_id)?;
        let mac =
            import_row_mac(dek.as_bytes(), &entry.source_table, &entry.source_row_id, entry.source_version);
        let exists: bool = tx
            .prepare_cached(
                "SELECT 1 FROM private_import_row WHERE source_binding_id = ?1 AND source_row_mac = ?2",
            )?
            .exists(params![source_binding_id, &mac[..]])?;
        if exists {
            tx.commit()?;
            return Ok(false);
        }
        let plain = serde_json::to_vec(entry)?;
        let aad = row_aad(
            "private_import_row",
            &format!("{source_binding_id}:{}:{}", entry.source_table, entry.source_row_id),
            buddy_id,
            &self.device_id,
            entry.source_version,
            key_gen,
        );
        let (nonce, ciphertext) = aead_seal(dek.as_bytes(), &aad, &plain)?;
        tx.execute(
            "INSERT INTO private_import_row (source_binding_id, source_row_mac, buddy_id, key_gen, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![source_binding_id, &mac[..], buddy_id, key_gen as i64, &nonce[..], ciphertext],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Executes the crash-resumable 5-step local Buddy key destruction sequence (contracts §5.3 Rule 6).
    ///
    /// Other Buddies on this device keep their DEKs and ciphertexts completely intact; only their
    /// wrapped DEK envelopes are re-wrapped under the newly rotated master key.
    pub fn revoke_and_destroy_buddy_key(
        &mut self,
        buddy_id: &str,
        revoke_policy_generation: u64,
        now_ms: u64,
    ) -> Result<bool> {
        // Step ①: mark key destroying, clear wrapped_dek, tombstone/wipe Buddy rows.
        let started = {
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let active_gen: Option<i64> = tx
                .prepare_cached(
                    "SELECT key_gen FROM private_buddy_key WHERE buddy_id = ?1 AND state = 'active'",
                )?
                .query_row([buddy_id], |r| r.get(0))
                .optional()?;
            let Some(key_gen) = active_gen else {
                // Already destroying or destroyed or never existed.
                tx.commit()?;
                self.resume_pending_destructions(now_ms)?;
                return self.can_confirm_erase(buddy_id);
            };
            tx.execute(
                "UPDATE private_buddy_key
                 SET state = 'destroying', master_key_id = NULL, wrapped_dek = NULL, revoke_policy_generation = ?3
                 WHERE buddy_id = ?1 AND key_gen = ?2",
                params![buddy_id, key_gen, revoke_policy_generation as i64],
            )?;
            tx.execute(
                "UPDATE private_grant SET revoked_at_ms = COALESCE(revoked_at_ms, ?3)
                 WHERE buddy_id = ?1 AND device_id = ?2",
                params![buddy_id, self.device_id, now_ms as i64],
            )?;
            tx.execute(
                "UPDATE private_memory
                 SET tombstoned = 1, version = version + 1, dedup_mac = NULL, nonce = NULL, ciphertext = NULL
                 WHERE buddy_id = ?1 AND key_gen = ?2",
                params![buddy_id, key_gen],
            )?;
            tx.execute(
                "UPDATE private_proposal
                 SET state = 'tombstoned', version = version + 1, nonce = NULL, ciphertext = NULL
                 WHERE buddy_id = ?1 AND key_gen = ?2",
                params![buddy_id, key_gen],
            )?;
            tx.execute(
                "UPDATE private_import_row
                 SET nonce = NULL, ciphertext = NULL
                 WHERE buddy_id = ?1 AND key_gen = ?2",
                params![buddy_id, key_gen],
            )?;
            tx.execute(
                "UPDATE private_meta SET erased_through_gen = erased_through_gen + 1 WHERE id = 1",
                [],
            )?;
            tx.execute(
                "INSERT INTO private_audit (at_ms, action, target, allowed, reason)
                 VALUES (?1, 'buddy_key_destroying', ?2, 1, 'revoked')",
                params![now_ms as i64, buddy_id],
            )?;
            tx.commit()?;
            true
        };

        if started && self.destroy_fault == Some(PrivateDestroyFault::AfterStep1MarkDestroying) {
            return Err(StoreError::Crashed(crate::Fault::AfterCommit));
        }

        self.resume_pending_destructions(now_ms)?;
        self.can_confirm_erase(buddy_id)
    }

    /// Completes any unfinished Buddy key destruction (steps ② → ③ → ④ → ⑤).
    /// Idempotent and safe to call on every startup.
    pub fn resume_pending_destructions(&mut self, now_ms: u64) -> Result<()> {
        let has_destroying: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM private_buddy_key WHERE state = 'destroying')",
            [],
            |r| r.get(0),
        )?;
        let retiring: Option<String> =
            self.conn.query_row("SELECT retiring_master_key_id FROM private_meta WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        if !has_destroying && retiring.is_none() {
            return Ok(());
        }

        // Step ②: if no retiring master key is recorded yet, rotate the master key and re-wrap
        // all remaining active Buddy DEKs + the ledger key in a single transaction.
        let retiring_id = match retiring {
            Some(old) => old,
            None => self.rotate_master_key_step2()?,
        };
        if self.destroy_fault == Some(PrivateDestroyFault::AfterStep2RewrapCommit) {
            return Err(StoreError::Crashed(crate::Fault::AfterCommit));
        }

        // Step ③: under secure_delete = ON, truncate WAL, VACUUM, and fsync the DB file.
        let busy: i64 = self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy != 0 {
            return Err(StoreError::Corrupt(
                "wal_checkpoint(TRUNCATE) blocked by an open reader during key destruction".into(),
            ));
        }
        self.conn.execute_batch("VACUUM;")?;
        let busy_after: i64 = self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy_after != 0 {
            return Err(StoreError::Corrupt(
                "post-VACUUM wal_checkpoint(TRUNCATE) blocked during key destruction".into(),
            ));
        }
        // Windows refuses to flush a read-only handle (`ERROR_ACCESS_DENIED`).
        OpenOptions::new().read(true).write(true).open(&self.path)?.sync_all()?;
        if self.destroy_fault == Some(PrivateDestroyFault::AfterStep3Vacuum) {
            return Err(StoreError::Crashed(crate::Fault::AfterCommit));
        }

        // Step ④: remove old master key from keystore and verify it cannot be read back.
        self.keystore.delete(&retiring_id)?;
        if self.keystore.get(&retiring_id)?.is_some() {
            return Err(StoreError::Corrupt(format!(
                "retiring master key '{retiring_id}' still present after deletion"
            )));
        }
        if self.destroy_fault == Some(PrivateDestroyFault::AfterStep4DeleteOldMaster) {
            return Err(StoreError::Crashed(crate::Fault::AfterCommit));
        }

        // Step ⑤: clear retiring_master_key_id and mark destroying keys as destroyed.
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("UPDATE private_meta SET retiring_master_key_id = NULL WHERE id = 1", [])?;
        tx.execute(
            "UPDATE private_buddy_key
             SET state = 'destroyed', destroyed_at_ms = ?1
             WHERE state = 'destroying'",
            [now_ms as i64],
        )?;
        tx.execute(
            "INSERT INTO private_audit (at_ms, action, target, allowed, reason)
             VALUES (?1, 'buddy_key_destroyed', ?2, 1, 'master_key_rotated_and_scrubbed')",
            params![now_ms as i64, retiring_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn rotate_master_key_step2(&mut self) -> Result<String> {
        let new_master_id = random_id("mk-")?;
        let new_master = SecretKey(random::<32>()?);
        self.keystore.create(&new_master_id, new_master.as_bytes())?;

        let result: Result<String> = (|| {
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (old_master_id, wrapped_ledger): (String, Vec<u8>) = tx.query_row(
                "SELECT master_key_id, wrapped_ledger_key FROM private_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let old_master = SecretKey(self.keystore.get(&old_master_id)?.ok_or_else(|| {
                StoreError::Corrupt(format!("missing current master key '{old_master_id}'"))
            })?);
            let ledger_key = unwrap_key(
                old_master.as_bytes(),
                &old_master_id,
                &self.device_id,
                "ledger_key",
                "",
                0,
                &wrapped_ledger,
            )?;
            let new_wrapped_ledger = wrap_key(
                new_master.as_bytes(),
                &new_master_id,
                &self.device_id,
                "ledger_key",
                "",
                0,
                ledger_key.as_bytes(),
            )?;

            let active_buddies: Vec<(String, i64, String, Vec<u8>)> = tx
                .prepare(
                    "SELECT buddy_id, key_gen, master_key_id, wrapped_dek
                     FROM private_buddy_key WHERE state = 'active'",
                )?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<std::result::Result<_, _>>()?;

            for (buddy_id, key_gen, cur_mk_id, wrapped_dek) in active_buddies {
                let dek = unwrap_key(
                    old_master.as_bytes(),
                    &cur_mk_id,
                    &self.device_id,
                    "buddy_dek",
                    &buddy_id,
                    key_gen as u64,
                    &wrapped_dek,
                )?;
                let rewrapped = wrap_key(
                    new_master.as_bytes(),
                    &new_master_id,
                    &self.device_id,
                    "buddy_dek",
                    &buddy_id,
                    key_gen as u64,
                    dek.as_bytes(),
                )?;
                tx.execute(
                    "UPDATE private_buddy_key
                     SET master_key_id = ?3, wrapped_dek = ?4
                     WHERE buddy_id = ?1 AND key_gen = ?2",
                    params![buddy_id, key_gen, new_master_id, rewrapped],
                )?;
            }

            tx.execute(
                "UPDATE private_meta
                 SET master_key_id = ?1, retiring_master_key_id = ?2, wrapped_ledger_key = ?3
                 WHERE id = 1",
                params![new_master_id, old_master_id, new_wrapped_ledger],
            )?;

            if self.destroy_fault == Some(PrivateDestroyFault::DuringStep2BeforeCommit) {
                return Err(StoreError::Crashed(crate::Fault::BeforeCommit));
            }
            tx.commit()?;
            Ok(old_master_id)
        })();

        if result.is_err() {
            // Rollback orphan master key from keystore if step 2 transaction did not commit.
            let _ = self.keystore.delete(&new_master_id);
        }
        result
    }

    /// Step ⑥ gate: returns `true` ONLY when `buddy_id` has a `destroyed` key, no `active` or
    /// `destroying` key, and `retiring_master_key_id IS NULL`.
    pub fn can_confirm_erase(&self, buddy_id: &str) -> Result<bool> {
        let ready: bool = self.conn.query_row(
            "SELECT (SELECT retiring_master_key_id IS NULL FROM private_meta WHERE id = 1)
                AND NOT EXISTS(SELECT 1 FROM private_buddy_key WHERE buddy_id = ?1 AND state <> 'destroyed')
                AND EXISTS(SELECT 1 FROM private_buddy_key WHERE buddy_id = ?1 AND state = 'destroyed')",
            [buddy_id],
            |r| r.get(0),
        )?;
        Ok(ready)
    }

    /// Returns the state of the latest key generation for `buddy_id`, if any.
    pub fn buddy_key_state(&self, buddy_id: &str) -> Result<Option<(u64, String)>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT key_gen, state FROM private_buddy_key
                 WHERE buddy_id = ?1 ORDER BY key_gen DESC LIMIT 1",
            )?
            .query_row([buddy_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
            .optional()?)
    }
}

// ---------------------------------------------------------------- crypto helpers

fn load_active_buddy_key(
    conn: &Connection,
    device_id: &str,
    keystore: &dyn MasterKeyStore,
    buddy_id: &str,
) -> Result<Option<(u64, SecretKey)>> {
    let row: Option<(i64, String, Vec<u8>)> = conn
        .prepare_cached(
            "SELECT key_gen, master_key_id, wrapped_dek
             FROM private_buddy_key WHERE buddy_id = ?1 AND state = 'active'",
        )?
        .query_row([buddy_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((key_gen, master_key_id, wrapped_dek)) = row else {
        return Ok(None);
    };
    let master_key = SecretKey(
        keystore
            .get(&master_key_id)?
            .ok_or_else(|| StoreError::Corrupt(format!("master key '{master_key_id}' unavailable")))?,
    );
    let dek = unwrap_key(
        master_key.as_bytes(),
        &master_key_id,
        device_id,
        "buddy_dek",
        buddy_id,
        key_gen as u64,
        &wrapped_dek,
    )?;
    Ok(Some((key_gen as u64, dek)))
}

fn ensure_buddy_key_tx(
    tx: &Transaction<'_>,
    device_id: &str,
    keystore: &dyn MasterKeyStore,
    buddy_id: &str,
) -> Result<(u64, SecretKey)> {
    if let Some(found) = load_active_buddy_key(tx, device_id, keystore, buddy_id)? {
        return Ok(found);
    }
    let destroying: bool = tx
        .prepare_cached("SELECT 1 FROM private_buddy_key WHERE buddy_id = ?1 AND state = 'destroying'")?
        .exists([buddy_id])?;
    if destroying {
        return Err(StoreError::Corrupt(format!("buddy '{buddy_id}' key destruction is still in progress")));
    }
    let next_gen: u64 = tx.query_row(
        "SELECT COALESCE(MAX(key_gen), 0) + 1 FROM private_buddy_key WHERE buddy_id = ?1",
        [buddy_id],
        |r| Ok(r.get::<_, i64>(0)? as u64),
    )?;
    let master_key_id: String =
        tx.query_row("SELECT master_key_id FROM private_meta WHERE id = 1", [], |r| r.get(0))?;
    let master_key = SecretKey(
        keystore
            .get(&master_key_id)?
            .ok_or_else(|| StoreError::Corrupt(format!("master key '{master_key_id}' unavailable")))?,
    );
    let dek = SecretKey(random::<32>()?);
    let wrapped = wrap_key(
        master_key.as_bytes(),
        &master_key_id,
        device_id,
        "buddy_dek",
        buddy_id,
        next_gen,
        dek.as_bytes(),
    )?;
    tx.execute(
        "INSERT INTO private_buddy_key (buddy_id, key_gen, state, master_key_id, wrapped_dek)
         VALUES (?1, ?2, 'active', ?3, ?4)",
        params![buddy_id, next_gen as i64, master_key_id, wrapped],
    )?;
    Ok((next_gen, dek))
}

fn unwrap_ledger_key(conn: &Connection, device_id: &str, keystore: &dyn MasterKeyStore) -> Result<SecretKey> {
    let (master_key_id, wrapped): (String, Vec<u8>) =
        conn.query_row("SELECT master_key_id, wrapped_ledger_key FROM private_meta WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let master_key = SecretKey(
        keystore
            .get(&master_key_id)?
            .ok_or_else(|| StoreError::Corrupt(format!("master key '{master_key_id}' unavailable")))?,
    );
    unwrap_key(master_key.as_bytes(), &master_key_id, device_id, "ledger_key", "", 0, &wrapped)
}

fn wrap_aad(master_key_id: &str, device_id: &str, purpose: &str, buddy_id: &str, key_gen: u64) -> [u8; 32] {
    framed_digest(
        "wovra/private-wrap/v1",
        &[
            master_key_id.as_bytes(),
            device_id.as_bytes(),
            purpose.as_bytes(),
            buddy_id.as_bytes(),
            &key_gen.to_be_bytes(),
        ],
    )
}

fn wrap_key(
    master_key: &[u8; 32],
    master_key_id: &str,
    device_id: &str,
    purpose: &str,
    buddy_id: &str,
    key_gen: u64,
    dek: &[u8; 32],
) -> Result<Vec<u8>> {
    let aad = wrap_aad(master_key_id, device_id, purpose, buddy_id, key_gen);
    let (nonce, ct) = aead_seal(master_key, &aad, dek)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unwrap_key(
    master_key: &[u8; 32],
    master_key_id: &str,
    device_id: &str,
    purpose: &str,
    buddy_id: &str,
    key_gen: u64,
    wrapped: &[u8],
) -> Result<SecretKey> {
    if wrapped.len() < 12 + 16 {
        return Err(StoreError::Corrupt("wrapped key envelope truncated".into()));
    }
    let (nonce, ct) = wrapped.split_at(12);
    let aad = wrap_aad(master_key_id, device_id, purpose, buddy_id, key_gen);
    let plain = aead_open(master_key, &aad, nonce, ct)?;
    let arr: [u8; 32] =
        plain.try_into().map_err(|_| StoreError::Corrupt("unwrapped key has invalid length".into()))?;
    Ok(SecretKey(arr))
}

fn row_aad(
    table: &str,
    row_id: &str,
    buddy_id: &str,
    device_id: &str,
    version: u64,
    key_gen: u64,
) -> [u8; 32] {
    framed_digest(
        "wovra/private-row/v1",
        &[
            table.as_bytes(),
            row_id.as_bytes(),
            buddy_id.as_bytes(),
            device_id.as_bytes(),
            &version.to_be_bytes(),
            &key_gen.to_be_bytes(),
        ],
    )
}

fn ledger_aad(source_binding_id: &str, device_id: &str) -> [u8; 32] {
    framed_digest("wovra/private-ledger/v1", &[source_binding_id.as_bytes(), device_id.as_bytes()])
}

fn aead_seal(key_bytes: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>)> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| StoreError::Corrupt("failed to build AES-256-GCM key".into()))?;
    let key = LessSafeKey::new(unbound);
    let nonce_bytes = random::<12>()?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| StoreError::Corrupt("AES-256-GCM encryption failed".into()))?;
    Ok((nonce_bytes, buf))
}

fn aead_open(key_bytes: &[u8; 32], aad: &[u8], nonce_bytes: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| StoreError::Corrupt("AES-256-GCM nonce must be 12 bytes".into()))?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| StoreError::Corrupt("failed to build AES-256-GCM key".into()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let mut buf = ciphertext.to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| StoreError::Corrupt("AES-256-GCM decryption failed (wrong key or tampered)".into()))?;
    Ok(plain.to_vec())
}

fn dedup_mac(dek: &[u8; 32], content: &str) -> [u8; 32] {
    let subkey = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, dek), b"wovra/private-dedup-key/v1");
    let normalized = content.trim().to_lowercase();
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, subkey.as_ref()), normalized.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn import_row_mac(dek: &[u8; 32], table: &str, row_id: &str, version: u64) -> [u8; 32] {
    let subkey = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, dek), b"wovra/private-import-key/v1");
    let msg = framed_digest(
        "wovra/private-import-row-id/v1",
        &[table.as_bytes(), row_id.as_bytes(), &version.to_be_bytes()],
    );
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, subkey.as_ref()), &msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}
