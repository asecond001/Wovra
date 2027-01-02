//! File & picture attachment blob storage, validation, chunked uploads, and metadata queries.
//!
//! Blobs are content-addressed under `<data_dir>/attachments/<sha256>` with private permissions
//! (`0600` on Unix) and written atomically via temp-file + rename. Database rows live in
//! `v2_attachments` inside `workbench_v2.db`.

use crate::v2_store::V2Store;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wovra_m1::{
    AttachmentRef, ErrorCode, M1Error,
    util::{ensure_private_dir, sha256_hex, validate_id},
};

/// Maximum allowed size of one uploaded attachment (20 MiB).
pub const MAX_ATTACHMENT_BYTES: usize = 20 * 1024 * 1024;
/// Maximum raw size accepted in one direct `v2.attachment.upload` call (2 MiB; base64 fits well under 4 MiB `MAX_LOCAL_FRAME`).
pub const MAX_DIRECT_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
/// Chunk size advertised by `v2.attachment.upload_begin` and enforced in `upload_chunk` (1 MiB).
pub const UPLOAD_CHUNK_SIZE: usize = 1024 * 1024;
/// Maximum bytes returned per `v2.attachment.read` call (1 MiB; base64 is ~1.33 MiB).
pub const READ_CHUNK_LIMIT: usize = 1024 * 1024;
/// Maximum attachments staged for a session or bound to a single turn.
pub const MAX_ATTACHMENTS_PER_TURN: usize = 10;
/// Stale incomplete upload sessions are cleaned up after 30 minutes.
const UPLOAD_SESSION_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_FILENAME_CHARS: usize = 180;

pub const ATTACHMENTS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS v2_attachments (
    attachment_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES v2_projects(project_id) ON DELETE CASCADE,
    turn_id TEXT,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    is_image INTEGER NOT NULL DEFAULT 0,
    width INTEGER,
    height INTEGER,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_v2_attachments_session_turn
    ON v2_attachments(session_id, turn_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_v2_attachments_sha256
    ON v2_attachments(sha256);
"#;

const ATTACHMENT_COLUMNS: &str = "attachment_id, session_id, project_id, turn_id, filename, mime_type, \
                                  byte_size, sha256, is_image, width, height, created_at_ms";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V2Attachment {
    pub attachment_id: String,
    pub session_id: String,
    pub project_id: String,
    pub turn_id: Option<String>,
    pub filename: String,
    pub mime_type: String,
    pub byte_size: u64,
    pub sha256: String,
    pub is_image: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadBeginResult {
    pub upload_id: String,
    pub chunk_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadChunkResult {
    pub upload_id: String,
    pub received_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentReadChunk {
    pub attachment: V2Attachment,
    pub data_b64: String,
    pub offset: u64,
    pub next_offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
}

struct PendingUpload {
    session_id: String,
    project_id: String,
    filename: String,
    claimed_mime: Option<String>,
    total_bytes: u64,
    received_bytes: u64,
    hasher: Sha256,
    temp_path: PathBuf,
    created_at: Instant,
}

/// Manages content-addressed attachment blobs and chunked upload sessions for one `V2Store`.
pub struct AttachmentManager {
    blob_dir: PathBuf,
    uploads_dir: PathBuf,
    uploads: Mutex<HashMap<String, PendingUpload>>,
}

impl AttachmentManager {
    pub fn new(data_dir: &Path) -> Self {
        let blob_dir = data_dir.join("attachments");
        let uploads_dir = blob_dir.join(".uploads");
        Self { blob_dir, uploads_dir, uploads: Mutex::default() }
    }

    pub fn blob_path(&self, sha256: &str) -> PathBuf {
        self.blob_dir.join(sha256)
    }

    fn ensure_dirs(&self) -> Result<(), M1Error> {
        ensure_private_dir(&self.blob_dir)?;
        ensure_private_dir(&self.uploads_dir)?;
        Ok(())
    }

    /// Direct upload for small files (`<= 2 MiB` raw).
    pub fn upload_direct(
        &self,
        store: &V2Store,
        session_id: &str,
        filename: &str,
        mime_type: Option<&str>,
        data_b64: &str,
    ) -> Result<V2Attachment, M1Error> {
        validate_id("session_id", session_id)?;
        let safe_name = sanitize_filename(filename)?;
        // Reject obviously oversized base64 before decoding.
        let max_b64 = (MAX_DIRECT_UPLOAD_BYTES / 3 + 2) * 4 + 64;
        if data_b64.len() > max_b64 {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "ERR_ATTACHMENT_TOO_LARGE: direct upload exceeds {} bytes; use chunked upload",
                    MAX_DIRECT_UPLOAD_BYTES
                ),
            ));
        }
        let bytes = B64.decode(data_b64.trim()).map_err(|e| {
            M1Error::new(ErrorCode::InvalidArgument, format!("ERR_INVALID_BASE64: {e}"))
        })?;
        if bytes.is_empty() {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "ERR_ATTACHMENT_EMPTY: file is empty"));
        }
        if bytes.len() > MAX_DIRECT_UPLOAD_BYTES {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "ERR_ATTACHMENT_TOO_LARGE: direct upload exceeds {} bytes; use chunked upload",
                    MAX_DIRECT_UPLOAD_BYTES
                ),
            ));
        }
        let session = store.get_session(session_id)?;
        self.ensure_dirs()?;
        let sha256 = sha256_hex(&bytes);
        let inspected = inspect_bytes(&bytes, &safe_name, mime_type);
        self.write_blob_atomic(&sha256, &bytes)?;
        match insert_attachment_row(
            store,
            &session.session_id,
            &session.project_id,
            &safe_name,
            &inspected,
            bytes.len() as u64,
            &sha256,
        ) {
            Ok(att) => Ok(att),
            Err(e) => {
                let _ = self.cleanup_blob_if_unreferenced(store, &sha256);
                Err(e)
            }
        }
    }

    /// Starts a chunked upload session for files up to 20 MiB.
    pub fn upload_begin(
        &self,
        store: &V2Store,
        session_id: &str,
        filename: &str,
        mime_type: Option<&str>,
        total_bytes: u64,
    ) -> Result<UploadBeginResult, M1Error> {
        validate_id("session_id", session_id)?;
        let safe_name = sanitize_filename(filename)?;
        if total_bytes == 0 {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "ERR_ATTACHMENT_EMPTY: file is empty"));
        }
        if total_bytes > MAX_ATTACHMENT_BYTES as u64 {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_ATTACHMENT_TOO_LARGE: file exceeds limit of {MAX_ATTACHMENT_BYTES} bytes"),
            ));
        }
        let session = store.get_session(session_id)?;
        let staged = list_attachments(store, session_id, None, true)?;
        if staged.len() >= MAX_ATTACHMENTS_PER_TURN {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_TOO_MANY_ATTACHMENTS: at most {MAX_ATTACHMENTS_PER_TURN} attachments per message"),
            ));
        }
        self.ensure_dirs()?;
        self.sweep_stale_uploads();

        let upload_id = new_prefixed_id("up");
        let temp_path = self.uploads_dir.join(format!("{upload_id}.part"));
        let file = OpenOptions::new().create_new(true).write(true).open(&temp_path)?;
        set_private_file_permissions(&temp_path)?;
        drop(file);

        let mut guard = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            upload_id.clone(),
            PendingUpload {
                session_id: session.session_id,
                project_id: session.project_id,
                filename: safe_name,
                claimed_mime: mime_type.map(str::to_owned),
                total_bytes,
                received_bytes: 0,
                hasher: Sha256::new(),
                temp_path,
                created_at: Instant::now(),
            },
        );
        Ok(UploadBeginResult { upload_id, chunk_size: UPLOAD_CHUNK_SIZE })
    }

    /// Appends one validated sequential chunk to an active upload session.
    pub fn upload_chunk(
        &self,
        upload_id: &str,
        offset: u64,
        data_b64: &str,
    ) -> Result<UploadChunkResult, M1Error> {
        validate_id("upload_id", upload_id)?;
        let max_b64 = (UPLOAD_CHUNK_SIZE / 3 + 2) * 4 + 64;
        if data_b64.len() > max_b64 {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_CHUNK_TOO_LARGE: chunk exceeds {UPLOAD_CHUNK_SIZE} bytes"),
            ));
        }
        let bytes = B64.decode(data_b64.trim()).map_err(|e| {
            M1Error::new(ErrorCode::InvalidArgument, format!("ERR_INVALID_BASE64: {e}"))
        })?;
        if bytes.is_empty() || bytes.len() > UPLOAD_CHUNK_SIZE {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_INVALID_CHUNK_SIZE: chunk must be 1..={UPLOAD_CHUNK_SIZE} bytes"),
            ));
        }
        let mut guard = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
        let up = guard.get_mut(upload_id).ok_or_else(|| {
            M1Error::new(ErrorCode::NotFound, format!("ERR_UPLOAD_NOT_FOUND: upload {upload_id:?} not found"))
        })?;
        if offset != up.received_bytes {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "ERR_UPLOAD_OFFSET_MISMATCH: expected offset {}, got {offset}",
                    up.received_bytes
                ),
            ));
        }
        let next = up.received_bytes.checked_add(bytes.len() as u64).ok_or_else(|| {
            M1Error::new(ErrorCode::InvalidArgument, "ERR_ATTACHMENT_TOO_LARGE: size overflow")
        })?;
        if next > up.total_bytes || next > MAX_ATTACHMENT_BYTES as u64 {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_ATTACHMENT_TOO_LARGE: chunk exceeds declared total_bytes",
            ));
        }
        let mut f = OpenOptions::new().append(true).open(&up.temp_path)?;
        f.write_all(&bytes)?;
        up.hasher.update(&bytes);
        up.received_bytes = next;
        Ok(UploadChunkResult {
            upload_id: upload_id.to_owned(),
            received_bytes: up.received_bytes,
            total_bytes: up.total_bytes,
        })
    }

    /// Verifies total size & optional digest, moves the staged blob into content-addressed storage,
    /// and records the attachment row.
    pub fn upload_finish(
        &self,
        store: &V2Store,
        upload_id: &str,
        expected_sha256: Option<&str>,
    ) -> Result<V2Attachment, M1Error> {
        validate_id("upload_id", upload_id)?;
        let up = {
            let mut guard = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(upload_id).ok_or_else(|| {
                M1Error::new(
                    ErrorCode::NotFound,
                    format!("ERR_UPLOAD_NOT_FOUND: upload {upload_id:?} not found"),
                )
            })?
        };
        let cleanup_part = |path: &Path| {
            let _ = fs::remove_file(path);
        };
        if up.received_bytes != up.total_bytes {
            cleanup_part(&up.temp_path);
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "ERR_UPLOAD_INCOMPLETE: received {} of {} bytes",
                    up.received_bytes, up.total_bytes
                ),
            ));
        }
        let digest = up.hasher.finalize();
        let sha256 = hex_lower(&digest);
        if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty())
            && !exp.eq_ignore_ascii_case(&sha256)
        {
            cleanup_part(&up.temp_path);
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_UPLOAD_DIGEST_MISMATCH: uploaded content sha256 does not match expected_sha256",
            ));
        }
        // Read bytes for magic-byte & dimension inspection (capped at MAX_ATTACHMENT_BYTES).
        let inspected = match fs::read(&up.temp_path) {
            Ok(data) => inspect_bytes(&data, &up.filename, up.claimed_mime.as_deref()),
            Err(e) => {
                cleanup_part(&up.temp_path);
                return Err(e.into());
            }
        };
        if let Err(e) = self.commit_part_to_blob(&up.temp_path, &sha256) {
            cleanup_part(&up.temp_path);
            return Err(e);
        }
        match insert_attachment_row(
            store,
            &up.session_id,
            &up.project_id,
            &up.filename,
            &inspected,
            up.total_bytes,
            &sha256,
        ) {
            Ok(att) => Ok(att),
            Err(e) => {
                let _ = self.cleanup_blob_if_unreferenced(store, &sha256);
                Err(e)
            }
        }
    }

    /// Reads one chunk of an attachment blob (base64-encoded), safely bounded below `MAX_LOCAL_FRAME`.
    pub fn read_chunk(
        &self,
        store: &V2Store,
        attachment_id: &str,
        offset: Option<u64>,
        limit: Option<usize>,
    ) -> Result<AttachmentReadChunk, M1Error> {
        validate_id("attachment_id", attachment_id)?;
        let att = get_attachment(store, attachment_id)?;
        let path = self.blob_path(&att.sha256);
        let mut f = File::open(&path).map_err(|e| {
            M1Error::new(ErrorCode::NotFound, format!("ERR_ATTACHMENT_BLOB_MISSING: {e}"))
        })?;
        let total_bytes = f.metadata()?.len();
        let off = offset.unwrap_or(0).min(total_bytes);
        let cap = limit.unwrap_or(READ_CHUNK_LIMIT).clamp(1, READ_CHUNK_LIMIT);
        f.seek(SeekFrom::Start(off))?;
        let mut buf = vec![0u8; cap.min((total_bytes - off) as usize)];
        f.read_exact(&mut buf)?;
        let next_offset = off + buf.len() as u64;
        let eof = next_offset >= total_bytes;
        Ok(AttachmentReadChunk {
            attachment: att,
            data_b64: B64.encode(&buf),
            offset: off,
            next_offset,
            total_bytes,
            eof,
        })
    }

    /// Deletes a staged (`turn_id IS NULL`) attachment and removes its blob if no rows still reference it.
    pub fn delete_staged(&self, store: &V2Store, attachment_id: &str) -> Result<V2Attachment, M1Error> {
        validate_id("attachment_id", attachment_id)?;
        let deleted = store.write(|tx| {
            let att = attachment_in(tx, attachment_id)?;
            if att.turn_id.is_some() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_ATTACHMENT_BOUND: cannot delete an attachment already submitted in a turn",
                ));
            }
            tx.execute("DELETE FROM v2_attachments WHERE attachment_id = ?1", [attachment_id])?;
            Ok(att)
        })?;
        let _ = self.cleanup_blob_if_unreferenced(store, &deleted.sha256);
        Ok(deleted)
    }

    /// Removes blobs for `sha256s` that are no longer referenced by any row in `v2_attachments`.
    pub fn cleanup_blobs_if_unreferenced(&self, store: &V2Store, sha256s: &[String]) {
        let unique: HashSet<&str> = sha256s.iter().map(String::as_str).collect();
        for digest in unique {
            let _ = self.cleanup_blob_if_unreferenced(store, digest);
        }
    }

    fn cleanup_blob_if_unreferenced(&self, store: &V2Store, sha256: &str) -> Result<(), M1Error> {
        let count: i64 = store.db().query_row(
            "SELECT COUNT(*) FROM v2_attachments WHERE sha256 = ?1",
            [sha256],
            |r| r.get(0),
        )?;
        if count == 0 {
            let path = self.blob_path(sha256);
            if let Err(e) = fs::remove_file(&path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(e.into());
            }
        }
        Ok(())
    }

    /// Resolves bound turn attachments into [`AttachmentRef`]s pointing to on-disk content blobs.
    pub fn turn_attachment_refs(
        &self,
        store: &V2Store,
        session_id: &str,
        turn_id: &str,
    ) -> Result<Vec<AttachmentRef>, M1Error> {
        let rows = list_attachments(store, session_id, Some(turn_id), false)?;
        let mut refs = Vec::with_capacity(rows.len());
        for att in rows {
            let path = self.blob_path(&att.sha256);
            if !path.is_file() {
                return Err(M1Error::new(
                    ErrorCode::NotFound,
                    format!("ERR_ATTACHMENT_BLOB_MISSING: attachment {:?} blob is missing", att.filename),
                ));
            }
            refs.push(AttachmentRef {
                path,
                filename: att.filename,
                mime_type: att.mime_type,
                byte_size: att.byte_size,
                is_image: att.is_image,
            });
        }
        Ok(refs)
    }

    fn write_blob_atomic(&self, sha256: &str, bytes: &[u8]) -> Result<(), M1Error> {
        let dest = self.blob_path(sha256);
        if dest.is_file() && fs::metadata(&dest).is_ok_and(|m| m.len() == bytes.len() as u64) {
            return Ok(());
        }
        let tmp_name = format!(".tmp-{}", new_prefixed_id("b"));
        let tmp_path = self.blob_dir.join(tmp_name);
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp_path)?;
        set_private_file_permissions(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if let Err(e) = fs::rename(&tmp_path, &dest) {
            let _ = fs::remove_file(&tmp_path);
            if dest.is_file() {
                return Ok(());
            }
            return Err(e.into());
        }
        Ok(())
    }

    fn commit_part_to_blob(&self, part_path: &Path, sha256: &str) -> Result<(), M1Error> {
        let dest = self.blob_path(sha256);
        if dest.is_file() {
            let _ = fs::remove_file(part_path);
            return Ok(());
        }
        set_private_file_permissions(part_path)?;
        if let Err(e) = fs::rename(part_path, &dest) {
            if dest.is_file() {
                let _ = fs::remove_file(part_path);
                return Ok(());
            }
            return Err(e.into());
        }
        Ok(())
    }

    fn sweep_stale_uploads(&self) {
        let now = Instant::now();
        let mut guard = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, up| {
            let keep = now.saturating_duration_since(up.created_at) < UPLOAD_SESSION_TTL;
            if !keep {
                let _ = fs::remove_file(&up.temp_path);
            }
            keep
        });
    }
}

// ------------------------------------------------------------------ DB operations

pub fn get_attachment(store: &V2Store, attachment_id: &str) -> Result<V2Attachment, M1Error> {
    let conn = store.db();
    conn.query_row(
        &format!("SELECT {ATTACHMENT_COLUMNS} FROM v2_attachments WHERE attachment_id = ?1"),
        [attachment_id],
        map_attachment_row,
    )
    .optional()?
    .ok_or_else(|| {
        M1Error::new(
            ErrorCode::NotFound,
            format!("ERR_ATTACHMENT_NOT_FOUND: attachment {attachment_id:?} not found"),
        )
    })
}

fn attachment_in(tx: &Transaction<'_>, attachment_id: &str) -> Result<V2Attachment, M1Error> {
    tx.query_row(
        &format!("SELECT {ATTACHMENT_COLUMNS} FROM v2_attachments WHERE attachment_id = ?1"),
        [attachment_id],
        map_attachment_row,
    )
    .optional()?
    .ok_or_else(|| {
        M1Error::new(
            ErrorCode::NotFound,
            format!("ERR_ATTACHMENT_NOT_FOUND: attachment {attachment_id:?} not found"),
        )
    })
}

pub fn list_attachments(
    store: &V2Store,
    session_id: &str,
    turn_id: Option<&str>,
    staged_only: bool,
) -> Result<Vec<V2Attachment>, M1Error> {
    validate_id("session_id", session_id)?;
    let conn = store.db();
    if let Some(tid) = turn_id {
        let mut stmt = conn.prepare(&format!(
            "SELECT {ATTACHMENT_COLUMNS} FROM v2_attachments
             WHERE session_id = ?1 AND turn_id = ?2
             ORDER BY created_at_ms ASC, rowid ASC"
        ))?;
        let rows = stmt.query_map(params![session_id, tid], map_attachment_row)?;
        return Ok(rows.collect::<Result<_, _>>()?);
    }
    if staged_only {
        let mut stmt = conn.prepare(&format!(
            "SELECT {ATTACHMENT_COLUMNS} FROM v2_attachments
             WHERE session_id = ?1 AND turn_id IS NULL
             ORDER BY created_at_ms ASC, rowid ASC"
        ))?;
        let rows = stmt.query_map([session_id], map_attachment_row)?;
        return Ok(rows.collect::<Result<_, _>>()?);
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT {ATTACHMENT_COLUMNS} FROM v2_attachments
         WHERE session_id = ?1
         ORDER BY created_at_ms ASC, rowid ASC"
    ))?;
    let rows = stmt.query_map([session_id], map_attachment_row)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Batched lookup of attachments for a list of `turn_id`s (avoids N+1 queries in `v2.turn.list`).
pub fn list_attachments_for_turns(
    conn: &rusqlite::Connection,
    session_id: &str,
    turn_ids: &[String],
) -> Result<HashMap<String, Vec<V2Attachment>>, M1Error> {
    let mut by_turn: HashMap<String, Vec<V2Attachment>> = HashMap::new();
    if turn_ids.is_empty() {
        return Ok(by_turn);
    }
    let placeholders = (0..turn_ids.len()).map(|i| format!("?{}", i + 2)).collect::<Vec<_>>().join(", ");
    let sql = format!(
        "SELECT {ATTACHMENT_COLUMNS} FROM v2_attachments
         WHERE session_id = ?1 AND turn_id IN ({placeholders})
         ORDER BY created_at_ms ASC, rowid ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut bound: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(turn_ids.len() + 1);
    bound.push(&session_id);
    for id in turn_ids {
        bound.push(id);
    }
    let rows = stmt.query_map(bound.as_slice(), map_attachment_row)?;
    for row in rows {
        let att = row?;
        if let Some(tid) = att.turn_id.clone() {
            by_turn.entry(tid).or_default().push(att);
        }
    }
    Ok(by_turn)
}

/// Lists all `sha256` digests attached to a session (used before deleting a session to prune orphan blobs).
pub fn sha256s_for_session(store: &V2Store, session_id: &str) -> Result<Vec<String>, M1Error> {
    let conn = store.db();
    let mut stmt = conn.prepare("SELECT DISTINCT sha256 FROM v2_attachments WHERE session_id = ?1")?;
    let rows = stmt.query_map([session_id], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Lists all `sha256` digests attached to a project (used before removing a project to prune orphan blobs).
pub fn sha256s_for_project(store: &V2Store, project_id: &str) -> Result<Vec<String>, M1Error> {
    let conn = store.db();
    let mut stmt = conn.prepare("SELECT DISTINCT sha256 FROM v2_attachments WHERE project_id = ?1")?;
    let rows = stmt.query_map([project_id], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Atomically validates and binds `attachment_ids` to `turn_id` within `session_id`.
/// Idempotent when an attachment is already bound to the exact same `turn_id`.
pub fn bind_turn_attachments(
    store: &V2Store,
    session_id: &str,
    turn_id: &str,
    attachment_ids: &[String],
) -> Result<Vec<V2Attachment>, M1Error> {
    validate_id("session_id", session_id)?;
    validate_id("turn_id", turn_id)?;
    if attachment_ids.is_empty() {
        return Ok(Vec::new());
    }
    if attachment_ids.len() > MAX_ATTACHMENTS_PER_TURN {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_TOO_MANY_ATTACHMENTS: at most {MAX_ATTACHMENTS_PER_TURN} attachments per turn"),
        ));
    }
    let mut seen = HashSet::new();
    let mut unique_ids = Vec::with_capacity(attachment_ids.len());
    for raw in attachment_ids {
        validate_id("attachment_id", raw)?;
        if seen.insert(raw.as_str()) {
            unique_ids.push(raw.as_str());
        }
    }
    store.write(|tx| {
        // Ensure session exists.
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM v2_sessions WHERE session_id = ?1)",
            [session_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(M1Error::new(
                ErrorCode::NotFound,
                format!("ERR_SESSION_NOT_FOUND: session {session_id:?} not found"),
            ));
        }
        let already_bound: i64 = tx.query_row(
            "SELECT COUNT(*) FROM v2_attachments WHERE session_id = ?1 AND turn_id = ?2",
            params![session_id, turn_id],
            |r| r.get(0),
        )?;
        let mut to_bind = Vec::new();
        for att_id in &unique_ids {
            let att = attachment_in(tx, att_id)?;
            if att.session_id != session_id {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_ATTACHMENT_SESSION_MISMATCH: attachment {att_id:?} does not belong to session {session_id:?}"
                    ),
                ));
            }
            match att.turn_id.as_deref() {
                None => to_bind.push(*att_id),
                Some(existing) if existing == turn_id => {}
                Some(_) => {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!("ERR_ATTACHMENT_ALREADY_BOUND: attachment {att_id:?} is already bound to another turn"),
                    ));
                }
            }
        }
        if already_bound as usize + to_bind.len() > MAX_ATTACHMENTS_PER_TURN {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_TOO_MANY_ATTACHMENTS: at most {MAX_ATTACHMENTS_PER_TURN} attachments per turn"),
            ));
        }
        for att_id in to_bind {
            tx.execute(
                "UPDATE v2_attachments SET turn_id = ?1 WHERE attachment_id = ?2",
                params![turn_id, att_id],
            )?;
        }
        let mut out = Vec::with_capacity(unique_ids.len());
        for att_id in unique_ids {
            out.push(attachment_in(tx, att_id)?);
        }
        Ok(out)
    })
}

/// Releases attachments bound to a `turn_id` that was NEVER persisted in `v2_session_turns`
/// (e.g. if message submission failed before recording). Refuses if the turn already exists.
pub fn unbind_unsubmitted_turn_attachments(
    store: &V2Store,
    session_id: &str,
    turn_id: &str,
) -> Result<usize, M1Error> {
    validate_id("session_id", session_id)?;
    validate_id("turn_id", turn_id)?;
    store.write(|tx| {
        let committed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM v2_session_turns WHERE turn_id = ?1 AND status <> 'staging')",
            [turn_id],
            |r| r.get(0),
        )?;
        if committed {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_ATTACHMENT_BOUND: cannot unbind attachments of a submitted turn",
            ));
        }
        let n = tx.execute(
            "UPDATE v2_attachments SET turn_id = NULL WHERE session_id = ?1 AND turn_id = ?2",
            params![session_id, turn_id],
        )?;
        Ok(n)
    })
}

fn insert_attachment_row(
    store: &V2Store,
    session_id: &str,
    project_id: &str,
    filename: &str,
    inspected: &InspectedFile,
    byte_size: u64,
    sha256: &str,
) -> Result<V2Attachment, M1Error> {
    let attachment_id = new_prefixed_id("att");
    let now = now_wall_ms();
    store.write(|tx| {
        let staged_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM v2_attachments WHERE session_id = ?1 AND turn_id IS NULL",
            [session_id],
            |r| r.get(0),
        )?;
        if staged_count as usize >= MAX_ATTACHMENTS_PER_TURN {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_TOO_MANY_ATTACHMENTS: at most {MAX_ATTACHMENTS_PER_TURN} attachments per message"),
            ));
        }
        tx.execute(
            "INSERT INTO v2_attachments (
                attachment_id, session_id, project_id, turn_id, filename, mime_type,
                byte_size, sha256, is_image, width, height, created_at_ms
             ) VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                attachment_id,
                session_id,
                project_id,
                filename,
                inspected.mime_type,
                byte_size as i64,
                sha256,
                i64::from(inspected.is_image),
                inspected.width.map(i64::from),
                inspected.height.map(i64::from),
                now as i64,
            ],
        )?;
        attachment_in(tx, &attachment_id)
    })
}

fn map_attachment_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<V2Attachment> {
    let w: Option<i64> = r.get(9)?;
    let h: Option<i64> = r.get(10)?;
    Ok(V2Attachment {
        attachment_id: r.get(0)?,
        session_id: r.get(1)?,
        project_id: r.get(2)?,
        turn_id: r.get(3)?,
        filename: r.get(4)?,
        mime_type: r.get(5)?,
        byte_size: r.get::<_, i64>(6)? as u64,
        sha256: r.get(7)?,
        is_image: r.get::<_, i64>(8)? != 0,
        width: w.and_then(|v| u32::try_from(v).ok()),
        height: h.and_then(|v| u32::try_from(v).ok()),
        created_at_ms: r.get::<_, i64>(11)? as u64,
    })
}

// ------------------------------------------------------------------ Filename & MIME/Image inspection

/// Validates and sanitizes an uploaded filename.
/// Rejects path traversal (`..`, `/`, `\`, NUL), trims whitespace, replaces control chars,
/// and caps length at 180 chars while preserving any file extension.
pub fn sanitize_filename(raw: &str) -> Result<String, M1Error> {
    if raw.contains('\0') {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_INVALID_FILENAME: filename contains NUL byte",
        ));
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_INVALID_FILENAME: filename must not contain path separators",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_INVALID_FILENAME: filename is empty or contains path traversal",
        ));
    }
    let cleaned: String = trimmed
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return Err(M1Error::new(ErrorCode::InvalidArgument, "ERR_INVALID_FILENAME: filename is empty"));
    }
    if cleaned.chars().count() <= MAX_FILENAME_CHARS {
        return Ok(cleaned.to_owned());
    }
    // Truncate while preserving extension (up to 16 chars).
    if let Some(dot) = cleaned.rfind('.') {
        let ext = &cleaned[dot..];
        let ext_len = ext.chars().count();
        if dot > 0 && ext_len <= 16 && ext_len < MAX_FILENAME_CHARS {
            let stem_max = MAX_FILENAME_CHARS - ext_len;
            let stem: String = cleaned[..dot].chars().take(stem_max).collect();
            return Ok(format!("{stem}{ext}"));
        }
    }
    Ok(cleaned.chars().take(MAX_FILENAME_CHARS).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedFile {
    pub mime_type: String,
    pub is_image: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// Sniffs raster image magic bytes (PNG, JPEG, GIF, WebP) and parses dimensions in pure Rust.
/// Deceptive `image/*` MIME claims whose magic bytes do not match a safe raster format are
/// downgraded to `is_image = false` and `application/octet-stream`.
pub fn inspect_bytes(bytes: &[u8], filename: &str, claimed_mime: Option<&str>) -> InspectedFile {
    if let Some((mime, dims)) = sniff_image(bytes) {
        return InspectedFile {
            mime_type: mime.to_owned(),
            is_image: true,
            width: dims.map(|d| d.0),
            height: dims.map(|d| d.1),
        };
    }
    let normalized_claim = claimed_mime
        .map(|m| m.split(';').next().unwrap_or(m).trim().to_ascii_lowercase())
        .filter(|m| is_valid_mime_token(m));

    // Reject deceptive `image/*` claims (including SVG) when magic bytes don't match raster formats.
    let mime_type = match normalized_claim {
        Some(ref m) if m.starts_with("image/") => "application/octet-stream".to_owned(),
        Some(m) => m,
        None => guess_non_image_mime(filename, bytes).to_owned(),
    };
    InspectedFile { mime_type, is_image: false, width: None, height: None }
}

fn is_valid_mime_token(s: &str) -> bool {
    let Some((top, sub)) = s.split_once('/') else { return false };
    if top.is_empty() || sub.is_empty() || sub.contains('/') || s.len() > 128 {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'+' | b'_'))
}

fn guess_non_image_mime(filename: &str, bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    let ext = filename.rsplit('.').next().map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pdf") => "application/pdf",
        Some("json") => "application/json",
        Some("md" | "markdown") => "text/markdown",
        Some("csv") => "text/csv",
        Some("txt" | "log" | "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "java" | "c" | "h" | "cpp" | "toml" | "yaml" | "yml" | "sh" | "sql" | "css") => "text/plain",
        Some("xml") => "application/xml",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Returns `(canonical_mime, Option<(width, height)>)` for PNG, JPEG, GIF, and WebP.
pub fn sniff_image(bytes: &[u8]) -> Option<(&'static str, Option<(u32, u32)>)> {
    // PNG: 8-byte signature + IHDR chunk.
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let dims = parse_png_dims(bytes);
        return Some(("image/png", dims));
    }
    // JPEG: SOI marker FF D8 FF.
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        let dims = parse_jpeg_dims(bytes);
        return Some(("image/jpeg", dims));
    }
    // GIF: GIF87a / GIF89a.
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        let dims = parse_gif_dims(bytes);
        return Some(("image/gif", dims));
    }
    // WebP: RIFF....WEBP.
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let dims = parse_webp_dims(bytes);
        return Some(("image/webp", dims));
    }
    None
}

fn parse_png_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    (w > 0 && h > 0).then_some((w, h))
}

fn parse_gif_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 {
        return None;
    }
    let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
    let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
    (w > 0 && h > 0).then_some((w, h))
}

fn parse_jpeg_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2usize;
    while i + 3 < bytes.len() {
        // Skip fill 0xFF bytes.
        while i < bytes.len() && bytes[i] != 0xFF {
            i += 1;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        // Standalone markers without length: TEM, RST0..RST7, SOI, EOI.
        if marker == 0x01 || marker == 0xD8 || marker == 0xD9 || (0xD0..=0xD7).contains(&marker) {
            if marker == 0xD9 {
                break;
            }
            continue;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        let is_sof = matches!(
            marker,
            0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
        );
        if is_sof && seg_len >= 7 {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return (w > 0 && h > 0).then_some((w, h));
        }
        i += seg_len;
    }
    None
}

fn parse_webp_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 16 {
        return None;
    }
    match &bytes[12..16] {
        b"VP8X" if bytes.len() >= 30 => {
            let w = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
            let h = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
            Some((w, h))
        }
        b"VP8L" if bytes.len() >= 25 && bytes[20] == 0x2F => {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            Some((w, h))
        }
        b"VP8 " if bytes.len() >= 30 && bytes[23] == 0x9D && bytes[24] == 0x01 && bytes[25] == 0x2A => {
            let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
            let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
            (w > 0 && h > 0).then_some((w, h))
        }
        _ => None,
    }
}

fn set_private_file_permissions(path: &Path) -> Result<(), M1Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn now_wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn new_prefixed_id(prefix: &str) -> String {
    let bytes = wovra_net::pki::random_bytes(12).unwrap_or_else(|_| now_wall_ms().to_be_bytes().to_vec());
    format!("{prefix}-{}", hex_lower(&bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_store::{NewProjectInput, NewSessionInput};
    use wovra_proxy::WorkspaceSensitivity;

    fn make_png(width: u32, height: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        buf.extend_from_slice(&13u32.to_be_bytes());
        buf.extend_from_slice(b"IHDR");
        buf.extend_from_slice(&width.to_be_bytes());
        buf.extend_from_slice(&height.to_be_bytes());
        buf.extend_from_slice(&[8, 6, 0, 0, 0]);
        buf.extend_from_slice(&[0, 0, 0, 0]); // dummy crc
        buf
    }

    fn make_jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut buf = vec![0xFF, 0xD8]; // SOI
        // APP0 segment (length 6)
        buf.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x06, b'J', b'F', b'I', b'F']);
        // SOF0 segment (length 11): precision(1) + height(2) + width(2) + components(1) + 3 bytes
        buf.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        buf.extend_from_slice(&height.to_be_bytes());
        buf.extend_from_slice(&width.to_be_bytes());
        buf.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        buf.extend_from_slice(&[0xFF, 0xD9]); // EOI
        buf
    }

    fn make_gif(width: u16, height: u16) -> Vec<u8> {
        let mut buf = b"GIF89a".to_vec();
        buf.extend_from_slice(&width.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&[0, 0, 0]);
        buf
    }

    fn make_webp_vp8x(width: u32, height: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"RIFF");
        buf.extend_from_slice(&22u32.to_le_bytes());
        buf.extend_from_slice(b"WEBP");
        buf.extend_from_slice(b"VP8X");
        buf.extend_from_slice(&10u32.to_le_bytes());
        buf.extend_from_slice(&[0, 0, 0, 0]); // flags
        let w = (width - 1).to_le_bytes();
        let h = (height - 1).to_le_bytes();
        buf.extend_from_slice(&w[..3]);
        buf.extend_from_slice(&h[..3]);
        buf
    }

    fn setup_store() -> (tempfile::TempDir, V2Store, AttachmentManager, String) {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let data = tmp.path().join("data");
        let store = V2Store::open(&data, None).unwrap();
        let project = store
            .add_project(NewProjectInput {
                name: Some("Demo".into()),
                repo_path: repo,
                sensitivity: WorkspaceSensitivity::Standard,
                subscription_mode: None,
                default_harness: None,
                default_model: None,
                default_effort: None,
            })
            .unwrap();
        let session = store
            .create_session(NewSessionInput {
                session_id: Some("sess-1".into()),
                project_id: project.project_id,
                title: Some("Test".into()),
                harness: None,
                model: None,
                effort: None,
                branch_name: None,
                imported_from: None,
                external_session_id: None,
            })
            .unwrap();
        let mgr = AttachmentManager::new(store.data_dir());
        (tmp, store, mgr, session.session_id)
    }

    #[test]
    fn sanitize_filename_rejects_traversal_and_cleans_controls() {
        assert!(sanitize_filename("../secret.txt").is_err());
        assert!(sanitize_filename("a/b.png").is_err());
        assert!(sanitize_filename("a\\b.png").is_err());
        assert!(sanitize_filename("..").is_err());
        assert!(sanitize_filename(".").is_err());
        assert!(sanitize_filename("   ").is_err());
        assert!(sanitize_filename("bad\0name.png").is_err());

        assert_eq!(sanitize_filename("  photo (1).png  ").unwrap(), "photo (1).png");
        assert_eq!(sanitize_filename("line\nbreak.txt").unwrap(), "line_break.txt");
        let long = format!("{}.png", "a".repeat(250));
        let clean = sanitize_filename(&long).unwrap();
        assert_eq!(clean.chars().count(), MAX_FILENAME_CHARS);
        assert!(clean.ends_with(".png"));
    }

    #[test]
    fn magic_byte_sniffing_and_dimension_parsing_work_and_downgrade_spoofed_images() {
        let png = inspect_bytes(&make_png(1280, 720), "shot.png", Some("application/octet-stream"));
        assert!(png.is_image);
        assert_eq!(png.mime_type, "image/png");
        assert_eq!((png.width, png.height), (Some(1280), Some(720)));

        let jpg = inspect_bytes(&make_jpeg(640, 480), "pic.jpg", Some("image/jpeg"));
        assert!(jpg.is_image);
        assert_eq!(jpg.mime_type, "image/jpeg");
        assert_eq!((jpg.width, jpg.height), (Some(640), Some(480)));

        let gif = inspect_bytes(&make_gif(320, 240), "anim.gif", None);
        assert!(gif.is_image);
        assert_eq!(gif.mime_type, "image/gif");
        assert_eq!((gif.width, gif.height), (Some(320), Some(240)));

        let webp = inspect_bytes(&make_webp_vp8x(800, 600), "hero.webp", None);
        assert!(webp.is_image);
        assert_eq!(webp.mime_type, "image/webp");
        assert_eq!((webp.width, webp.height), (Some(800), Some(600)));

        // Deceptive image/* claim (e.g. HTML or SVG masquerading as image) MUST downgrade!
        let fake_png = inspect_bytes(b"<script>alert(1)</script>", "evil.png", Some("image/png"));
        assert!(!fake_png.is_image);
        assert_eq!(fake_png.mime_type, "application/octet-stream");
        assert_eq!((fake_png.width, fake_png.height), (None, None));

        let svg = inspect_bytes(b"<svg onload=alert(1)></svg>", "icon.svg", Some("image/svg+xml"));
        assert!(!svg.is_image);
        assert_eq!(svg.mime_type, "application/octet-stream");
    }

    #[test]
    fn direct_and_chunked_upload_read_bind_delete_and_orphan_cleanup() {
        let (_tmp, store, mgr, sid) = setup_store();

        // 1. Direct upload of PNG
        let png_bytes = make_png(300, 200);
        let att1 = mgr
            .upload_direct(&store, &sid, "screen.png", Some("image/png"), &B64.encode(&png_bytes))
            .unwrap();
        assert!(att1.is_image);
        assert_eq!((att1.width, att1.height), (Some(300), Some(200)));
        assert_eq!(att1.turn_id, None);
        assert!(mgr.blob_path(&att1.sha256).is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(mgr.blob_path(&att1.sha256)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Chunked upload (3 MiB > 2 MiB direct limit!)
        let big_payload = vec![b'A'; 3 * 1024 * 1024];
        let expected_sha = sha256_hex(&big_payload);
        let begin = mgr
            .upload_begin(&store, &sid, "large.txt", Some("text/plain"), big_payload.len() as u64)
            .unwrap();
        let mut offset = 0usize;
        while offset < big_payload.len() {
            let end = (offset + begin.chunk_size).min(big_payload.len());
            let res = mgr
                .upload_chunk(&begin.upload_id, offset as u64, &B64.encode(&big_payload[offset..end]))
                .unwrap();
            offset = end;
            assert_eq!(res.received_bytes, offset as u64);
        }
        let att2 = mgr.upload_finish(&store, &begin.upload_id, Some(&expected_sha)).unwrap();
        assert!(!att2.is_image);
        assert_eq!(att2.byte_size, big_payload.len() as u64);
        assert_eq!(att2.sha256, expected_sha);

        // 3. Chunked read back
        let mut reconstructed = Vec::new();
        let mut read_off = 0u64;
        loop {
            let chunk = mgr.read_chunk(&store, &att2.attachment_id, Some(read_off), Some(512 * 1024)).unwrap();
            reconstructed.extend_from_slice(&B64.decode(&chunk.data_b64).unwrap());
            read_off = chunk.next_offset;
            if chunk.eof {
                break;
            }
        }
        assert_eq!(reconstructed, big_payload);

        // 4. Size limit rejection (> 20 MiB)
        let too_big = mgr.upload_begin(
            &store,
            &sid,
            "huge.bin",
            None,
            (MAX_ATTACHMENT_BYTES + 1) as u64,
        );
        assert!(too_big.is_err());

        // 5. Bind att1 to turn-1; refuse deleting bound att1; allow deleting staged att2 with orphan cleanup.
        let bound = bind_turn_attachments(&store, &sid, "turn-1", std::slice::from_ref(&att1.attachment_id)).unwrap();
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].turn_id.as_deref(), Some("turn-1"));

        // Re-binding same attachment to same turn is idempotent; binding to another turn fails.
        assert!(bind_turn_attachments(&store, &sid, "turn-1", std::slice::from_ref(&att1.attachment_id)).is_ok());
        assert!(bind_turn_attachments(&store, &sid, "turn-2", std::slice::from_ref(&att1.attachment_id)).is_err());

        // Deleting bound attachment is refused!
        assert_eq!(mgr.delete_staged(&store, &att1.attachment_id).unwrap_err().code(), ErrorCode::PolicyDenied);
        assert!(mgr.blob_path(&att1.sha256).is_file());

        // Deleting staged attachment removes row AND unreferenced orphan blob!
        let att2_blob = mgr.blob_path(&att2.sha256);
        assert!(att2_blob.is_file());
        mgr.delete_staged(&store, &att2.attachment_id).unwrap();
        assert!(!att2_blob.exists(), "orphan blob must be cleaned up when refcount hits zero");

        // Reference-counted blob stays alive if two attachments share the same sha256!
        let dup = mgr
            .upload_direct(&store, &sid, "screen-copy.png", Some("image/png"), &B64.encode(&png_bytes))
            .unwrap();
        assert_eq!(dup.sha256, att1.sha256);
        mgr.delete_staged(&store, &dup.attachment_id).unwrap();
        assert!(mgr.blob_path(&att1.sha256).is_file(), "blob still referenced by att1 must stay");
    }

    #[test]
    fn list_turns_includes_bound_attachments_and_unbind_protects_submitted_turns() {
        let (_tmp, store, mgr, sid) = setup_store();
        let att_submitted = mgr
            .upload_direct(&store, &sid, "design.png", Some("image/png"), &B64.encode(make_png(100, 50)))
            .unwrap();
        let att_failed = mgr
            .upload_direct(&store, &sid, "notes.txt", Some("text/plain"), &B64.encode(b"hello notes"))
            .unwrap();

        // Bind att_submitted to turn-ok, stage + activate turn-ok so it is submitted.
        bind_turn_attachments(&store, &sid, "turn-ok", std::slice::from_ref(&att_submitted.attachment_id))
            .unwrap();
        store.stage_turn(&sid, "turn-ok", "review this").unwrap();
        store.activate_turn("turn-ok").unwrap();

        let turns = store.list_turns(&sid, None, 20).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].attachments.len(), 1);
        assert_eq!(turns[0].attachments[0].attachment_id, att_submitted.attachment_id);

        // Unbinding a submitted turn MUST fail.
        assert_eq!(
            unbind_unsubmitted_turn_attachments(&store, &sid, "turn-ok").unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // Unbinding an unsubmitted turn succeeds and returns attachment to staged state.
        bind_turn_attachments(&store, &sid, "turn-aborted", std::slice::from_ref(&att_failed.attachment_id))
            .unwrap();
        assert_eq!(unbind_unsubmitted_turn_attachments(&store, &sid, "turn-aborted").unwrap(), 1);
        let staged = list_attachments(&store, &sid, None, true).unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].attachment_id, att_failed.attachment_id);

        // Deleting the session cascades rows and cleans up unreferenced blobs.
        let shas = sha256s_for_session(&store, &sid).unwrap();
        assert!(store.delete_session(&sid).unwrap());
        mgr.cleanup_blobs_if_unreferenced(&store, &shas);
        assert!(!mgr.blob_path(&att_submitted.sha256).exists());
        assert!(!mgr.blob_path(&att_failed.sha256).exists());
    }
}
