use crate::{ObjectKind, Result, StoreError};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use wovra_protocol::{hex, sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Fsyncs a directory entry update on Unix.
///
/// On Windows, opening a directory via `File::open` always fails with
/// `ERROR_ACCESS_DENIED` (os error 5), and NTFS metadata durability is handled
/// by file `sync_all()` + rename rather than a directory `fsync`.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Verifies that `dest` already exists as a regular file (never a directory or symlink)
/// whose streaming SHA-256 digest matches `expected_digest`, returning its verified byte length.
fn verify_existing_regular_object(dest: &Path, expected_digest: &str) -> Result<u64> {
    let meta = fs::symlink_metadata(dest)?;
    if !meta.file_type().is_file() {
        return Err(StoreError::Corrupt(format!("object path {} is not a regular file", dest.display())));
    }
    let mut f = File::open(dest)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total_len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        total_len += n as u64;
    }
    let actual = hex(ctx.finish().as_ref());
    if actual != expected_digest {
        return Err(StoreError::Corrupt(format!(
            "existing object {expected_digest} at {} failed digest verification (actual {actual})",
            dest.display()
        )));
    }
    Ok(total_len)
}

/// Someone is about to refer to an object that was there already. Its age protects it until the
/// reference is written, so it starts anew.
fn keep_from_collection(path: &Path) -> Result<()> {
    File::options().write(true).open(path)?.set_modified(std::time::SystemTime::now())?;
    Ok(())
}

/// Content-addressed files. A file is complete before it becomes visible under
/// its digest; the database references it only after that.
pub struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn path(&self, digest: &str) -> PathBuf {
        self.root.join(&digest[..2.min(digest.len())]).join(digest)
    }

    pub fn put(&self, bytes: &[u8]) -> Result<String> {
        let digest = hex(&sha256(bytes));
        let dest = self.path(&digest);
        if fs::symlink_metadata(&dest).is_ok() {
            verify_existing_regular_object(&dest, &digest)?;
            keep_from_collection(&dest)?;
            return Ok(digest);
        }
        let dir = dest.parent().unwrap_or(&self.root).to_owned();
        fs::create_dir_all(&dir)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{digest}.{}.{seq}.tmp", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        match fs::rename(&tmp, &dest) {
            Ok(()) => {
                sync_dir(&dir)?;
                Ok(digest)
            }
            Err(err) => {
                if verify_existing_regular_object(&dest, &digest).is_ok() {
                    let _ = fs::remove_file(&tmp);
                    Ok(digest)
                } else {
                    let _ = fs::remove_file(&tmp);
                    Err(err.into())
                }
            }
        }
    }

    /// Commits a pre-staged, verified, fsynced temporary file atomically into the content-addressed store.
    ///
    /// Never deletes `staged_path` unless `dest` is verified to be an intact regular file matching `digest`.
    pub fn commit_staged_file(&self, digest: &str, staged_path: &Path) -> Result<u64> {
        let meta = fs::metadata(staged_path)?;
        let size = meta.len();
        let dest = self.path(digest);
        if fs::symlink_metadata(&dest).is_ok() {
            let verified_len = verify_existing_regular_object(&dest, digest)?;
            keep_from_collection(&dest)?;
            let _ = fs::remove_file(staged_path);
            return Ok(verified_len);
        }
        let dir = dest.parent().unwrap_or(&self.root).to_owned();
        fs::create_dir_all(&dir)?;
        match fs::rename(staged_path, &dest) {
            Ok(()) => {
                sync_dir(&dir)?;
                Ok(size)
            }
            Err(err) => {
                if let Ok(verified_len) = verify_existing_regular_object(&dest, digest) {
                    let _ = fs::remove_file(staged_path);
                    Ok(verified_len)
                } else {
                    Err(err.into())
                }
            }
        }
    }

    /// Verifies that `digest` already exists on disk as a regular file matching its SHA-256 digest,
    /// returning its verified byte length.
    pub fn verify_existing(&self, digest: &str) -> Result<u64> {
        verify_existing_regular_object(&self.path(digest), digest)
    }

    /// Returns the total byte length of an existing object without loading it into memory.
    pub fn len(&self, digest: &str) -> Result<u64> {
        Ok(fs::metadata(self.path(digest))?.len())
    }

    /// Streams a byte slice `[start, start + len)` directly from disk using `seek` + `take`.
    pub fn read_range(&self, digest: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        let mut f = File::open(self.path(digest))?;
        let total = f.metadata()?.len();
        if start > total {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "range start past EOF",
            )));
        }
        f.seek(SeekFrom::Start(start))?;
        let to_read = (len as u64).min(total - start) as usize;
        let mut buf = Vec::with_capacity(to_read);
        f.take(to_read as u64).read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// Reads and re-verifies an object.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>> {
        let mut bytes = vec![];
        File::open(self.path(digest))?.read_to_end(&mut bytes)?;
        if hex(&sha256(&bytes)) != digest {
            return Err(StoreError::Corrupt(format!("object {digest} does not match its digest")));
        }
        Ok(bytes)
    }

    pub fn copy_to(&self, digest: &str, other: &ObjectStore) -> Result<()> {
        other.put(&self.get(digest)?).map(|_| ())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

// ---------------------------------------------------------------- object graph

/// How far references may be nested.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct Children {
    pub refs: Vec<(String, ObjectKind)>,
    pub problems: Vec<String>,
}

impl Children {
    /// A field that holds a digest if it is there. Something else in it is damage.
    fn digest(&mut self, v: &Value, field: &str, kind: ObjectKind) {
        match v.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if crate::util::is_object_digest(s) => self.refs.push((s.clone(), kind)),
            Some(_) => self.problems.push(format!("{field} is not an object digest")),
        }
    }

    /// The same for objects written by earlier versions, which put other things there as well.
    fn legacy_digest(&mut self, v: &Value, field: &str, kind: ObjectKind) {
        if let Some(d) = v.get(field).and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase())
            && crate::util::is_object_digest(&d)
        {
            self.refs.push((d, kind));
        }
    }

    /// A list of digests, or of objects that hold one under the first of `fields` present.
    fn list(&mut self, v: &Value, field: &str, fields: &[&str], kind: ObjectKind) {
        let items = match v.get(field) {
            None | Some(Value::Null) => return,
            Some(Value::Array(items)) => items,
            Some(_) => return self.problems.push(format!("{field} is not a list")),
        };
        for item in items {
            let digest = item.as_str().or_else(|| fields.iter().find_map(|f| item.get(f)?.as_str()));
            match digest.filter(|d| crate::util::is_object_digest(d)) {
                Some(d) => self.refs.push((d.to_owned(), kind)),
                None => self.problems.push(format!("{field} has an entry without an object digest")),
            }
        }
    }
}

/// The objects that `bytes` names, by the named fields of its kind. Text, logs, and unnamed
/// fields are never searched for digests. Every kind has to be listed here, also those
/// without references.
pub(crate) fn child_refs(kind: ObjectKind, bytes: &[u8]) -> Children {
    let mut out = Children::default();
    let parsed = || serde_json::from_slice::<Value>(bytes).ok().filter(Value::is_object);
    macro_rules! strict {
        () => {
            match parsed() {
                Some(v) => v,
                None => {
                    out.problems.push(format!("not a readable {}", kind.as_str()));
                    return out;
                }
            }
        };
    }
    match kind {
        ObjectKind::RawBlob
        | ObjectKind::RootBundle
        | ObjectKind::ComposedBundle
        | ObjectKind::CandidateBundle
        | ObjectKind::ConflictManifest
        | ObjectKind::IntegrationDiff
        | ObjectKind::VerifyLog
        | ObjectKind::SnapshotEvent
        | ObjectKind::SnapshotBlock
        | ObjectKind::EffectParams
        | ObjectKind::EffectDiff
        | ObjectKind::Checkpoint => {}
        ObjectKind::GraphPlan => {
            // The plan itself names no objects; a plan written as JSON may name its baseline.
            if let Some(v) = parsed() {
                out.digest(&v, "baseline_manifest_sha256", ObjectKind::BaselineManifest);
            }
        }
        ObjectKind::M3TaskPayload => {
            // The first version had no such fields and was not always JSON.
            let Some(v) = parsed() else { return out };
            out.digest(&v, "baseline_manifest_sha256", ObjectKind::BaselineManifest);
            match v.get("input_objects") {
                None | Some(Value::Null) => {}
                Some(Value::Array(items)) => {
                    for item in items {
                        match item.get("kind").and_then(Value::as_str).and_then(ObjectKind::parse_strict) {
                            Some(k) if item.get("sha256").is_some_and(Value::is_string) => {
                                out.digest(item, "sha256", k)
                            }
                            _ => {
                                out.problems.push("input_objects has an entry without kind or digest".into())
                            }
                        }
                    }
                }
                Some(_) => out.problems.push("input_objects is not a list".into()),
            }
        }
        ObjectKind::BaselineManifest => {
            let v = strict!();
            out.digest(&v, "root_bundle_sha256", ObjectKind::RootBundle);
            out.digest(&v, "composed_bundle_sha256", ObjectKind::ComposedBundle);
            out.list(
                &v,
                "upstream_artifacts",
                &["artifact_manifest_sha256", "manifest_sha256", "sha256"],
                ObjectKind::ArtifactManifest,
            );
        }
        ObjectKind::ArtifactManifest => {
            let Some(v) = parsed() else { return out };
            let restricted = v.get("handoff_kind").and_then(Value::as_str) == Some("restricted_snapshot");
            let bundle =
                if restricted { ObjectKind::RestrictedSnapshotManifest } else { ObjectKind::RawBlob };
            out.legacy_digest(&v, "bundle_or_patch_object", bundle);
            for field in ["bundle_object", "patch_object", "log_object"] {
                out.legacy_digest(&v, field, ObjectKind::RawBlob);
            }
        }
        ObjectKind::RestrictedSnapshotManifest => {
            let Some(v) = parsed() else { return out };
            for entry in v.get("entries").and_then(Value::as_array).into_iter().flatten() {
                out.legacy_digest(entry, "object_sha256", ObjectKind::RawBlob);
                // Without the content in place, `sha256` is where it is.
                let inline = entry.get("content_b64").is_some_and(|x| !x.is_null());
                let symlink = entry.get("kind").and_then(Value::as_str) == Some("symlink");
                if !inline && !symlink {
                    out.legacy_digest(entry, "sha256", ObjectKind::RawBlob);
                }
            }
        }
        ObjectKind::VerificationJobInput => {
            let v = strict!();
            out.digest(&v, "artifact_manifest_sha256", ObjectKind::ArtifactManifest);
            out.digest(&v, "baseline_manifest_sha256", ObjectKind::BaselineManifest);
            out.digest(&v, "write_set_sha256", ObjectKind::RawBlob);
            out.digest(&v, "candidate_bundle_sha256", ObjectKind::CandidateBundle);
            out.list(&v, "ordered_parents", &["artifact_manifest_sha256"], ObjectKind::ArtifactManifest);
            out.list(
                &v,
                "upstream_receipts",
                &["result_object", "result_object_sha256"],
                ObjectKind::VerificationJobResult,
            );
        }
        ObjectKind::VerificationJobResult => {
            let v = strict!();
            out.digest(&v, "log_object_sha256", ObjectKind::VerifyLog);
            out.digest(&v, "candidate_bundle_sha256", ObjectKind::CandidateBundle);
            out.digest(&v, "diff_object_sha256", ObjectKind::IntegrationDiff);
            out.digest(&v, "composed_bundle_sha256", ObjectKind::ComposedBundle);
            out.digest(&v, "conflict_manifest_sha256", ObjectKind::ConflictManifest);
        }
        ObjectKind::EffectRequest => {
            let v = strict!();
            out.digest(&v, "params_object_sha256", ObjectKind::EffectParams);
            out.digest(&v, "diff_object_sha256", ObjectKind::EffectDiff);
        }
        ObjectKind::EffectApproval => {
            let v = strict!();
            out.digest(&v, "effect_request_sha256", ObjectKind::EffectRequest);
            out.digest(&v, "request_object", ObjectKind::EffectRequest);
            out.digest(&v, "integration_diff_sha256", ObjectKind::IntegrationDiff);
            out.digest(&v, "diff_object_sha256", ObjectKind::EffectDiff);
            out.digest(&v, "log_object_sha256", ObjectKind::VerifyLog);
            out.digest(&v, "candidate_bundle_sha256", ObjectKind::CandidateBundle);
        }
    }
    out
}

pub(crate) enum Fetched {
    Found(Vec<u8>),
    Missing,
    Tampered,
}

impl ObjectStore {
    /// Every complete object on disk and when it was last put.
    pub(crate) fn list(&self) -> Result<Vec<(String, std::time::SystemTime)>> {
        let mut out = vec![];
        for shard in fs::read_dir(&self.root)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(shard.path())? {
                let entry = entry?;
                if let Some(name) = entry.file_name().to_str()
                    && crate::util::is_object_digest(name)
                {
                    out.push((name.to_owned(), entry.metadata()?.modified()?));
                }
            }
        }
        Ok(out)
    }

    pub(crate) fn remove(&self, digest: &str) -> Result<()> {
        Ok(fs::remove_file(self.path(digest))?)
    }

    pub(crate) fn fetch(&self, digest: &str) -> Result<Fetched> {
        match self.get(digest) {
            Ok(bytes) => Ok(Fetched::Found(bytes)),
            Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(Fetched::Missing),
            Err(StoreError::Corrupt(_)) => Ok(Fetched::Tampered),
            Err(e) => Err(e),
        }
    }
}

/// Everything reachable from some roots.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    pub kinds: BTreeMap<String, BTreeSet<ObjectKind>>,
    pub missing: BTreeSet<String>,
    pub tampered: BTreeSet<String>,
    /// `(digest, what is wrong)`
    pub problems: Vec<(String, String)>,
}

/// The one traversal behind backup, restore, activation and garbage collection. An object that
/// is referred to under several kinds is followed under each of them.
///
/// Detects cycles along the active recursion path as well as nesting deeper than `MAX_DEPTH`,
/// while allowing diamond DAG sharing without false cycle reports.
pub(crate) fn walk(
    roots: impl IntoIterator<Item = (String, ObjectKind)>,
    mut fetch: impl FnMut(&str) -> Result<Fetched>,
) -> Result<Walk> {
    fn visit(
        digest: String,
        kind: ObjectKind,
        depth: usize,
        active: &mut BTreeSet<String>,
        out: &mut Walk,
        fetch: &mut impl FnMut(&str) -> Result<Fetched>,
    ) -> Result<()> {
        if active.contains(&digest) {
            out.problems.push((digest, "cycle detected in object reference graph".into()));
            return Ok(());
        }
        if !out.kinds.entry(digest.clone()).or_default().insert(kind) {
            return Ok(());
        }
        if depth > MAX_DEPTH {
            out.problems.push((digest, format!("nested deeper than {MAX_DEPTH}")));
            return Ok(());
        }
        match fetch(&digest)? {
            Fetched::Missing => {
                out.missing.insert(digest);
            }
            Fetched::Tampered => {
                out.tampered.insert(digest);
            }
            Fetched::Found(bytes) => {
                let children = child_refs(kind, &bytes);
                out.problems.extend(children.problems.into_iter().map(|p| (digest.clone(), p)));
                active.insert(digest.clone());
                for (child_digest, child_kind) in children.refs {
                    visit(child_digest, child_kind, depth + 1, active, out, fetch)?;
                }
                active.remove(&digest);
            }
        }
        Ok(())
    }

    let mut out = Walk::default();
    let mut active = BTreeSet::new();
    for (digest, kind) in roots {
        visit(digest, kind, 0, &mut active, &mut out, &mut fetch)?;
    }
    Ok(out)
}

/// What can be reached from one object, itself included, with the kind it is referred to as.
pub(crate) fn closure_of(
    objects: &ObjectStore,
    digest: &str,
    kind: ObjectKind,
) -> Result<BTreeMap<String, ObjectKind>> {
    let walk = walk([(digest.to_owned(), kind)], |d| objects.fetch(d))?;
    Ok(walk.kinds.into_iter().filter_map(|(d, k)| Some((d, *k.last()?))).collect())
}
