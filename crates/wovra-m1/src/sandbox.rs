//! Controlled file-access sandbox guard for Workers and desktop terminal tools (ADR §5.5).
//!
//! Denies:
//! - Any path outside the isolated worker/workspace root (including `..` traversal and escaping symlinks)
//! - Host home directories, `/etc`, `/var`, `/Users`, Docker/OrbStack/container sockets
//! - Credential files (`.env`, `*.pem`, `*.key`, `*.p12`, `.ssh`, `.aws`, `.tokenvane-signing`)
//! - Paths outside the node's `allowed_paths` allowlist when configured.

use crate::error::{M1Error, Result};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

const DENIED_SEGMENTS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".tokenvane-signing",
    "docker.sock",
    "orbstack.sock",
];

const DENIED_FILENAMES: &[&str] = &[".env", ".env.local", ".env.production", "id_rsa", "id_ed25519"];
const DENIED_EXTENSIONS: &[&str] = &["pem", "key", "p12", "p8", "mobileprovision", "keystore"];

#[derive(Debug, Clone)]
pub struct WorkspaceGuard {
    root: PathBuf,
    allowed_rel_prefixes: Vec<PathBuf>,
}

impl WorkspaceGuard {
    pub fn new(root: impl AsRef<Path>, allowed_paths: Vec<String>) -> Result<Self> {
        let canonical_root = fs::canonicalize(root.as_ref()).map_err(|e| {
            M1Error::SandboxViolation(format!("workspace root {:?} invalid: {e}", root.as_ref()))
        })?;
        let mut prefixes = Vec::new();
        for raw in allowed_paths {
            let trimmed = raw.trim().trim_start_matches("./");
            if trimmed.is_empty() || trimmed == "." {
                continue;
            }
            let rel = PathBuf::from(trimmed);
            if rel.is_absolute()
                || rel.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir))
            {
                return Err(M1Error::SandboxViolation(format!(
                    "allowed_path {raw:?} must be relative inside workspace"
                )));
            }
            prefixes.push(rel);
        }
        Ok(Self { root: canonical_root, allowed_rel_prefixes: prefixes })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves and strictly validates a path for reading.
    pub fn resolve_read(&self, requested: impl AsRef<Path>) -> Result<PathBuf> {
        let candidate = self.join_and_reject_obvious(requested.as_ref())?;
        let canonical = fs::canonicalize(&candidate).map_err(|e| {
            M1Error::SandboxViolation(format!(
                "cannot access {:?} inside {:?}: {e}",
                requested.as_ref(),
                self.root
            ))
        })?;
        self.assert_within_bounds(&canonical, false)?;
        Ok(canonical)
    }

    /// Resolves and strictly validates a path for writing (file may not exist yet).
    pub fn resolve_write(&self, requested: impl AsRef<Path>) -> Result<PathBuf> {
        let candidate = self.join_and_reject_obvious(requested.as_ref())?;
        // Walk up until an existing ancestor can be canonicalized to catch escaping symlinks.
        let mut cur = candidate.as_path();
        let mut tail = Vec::new();
        while !cur.exists() {
            let name = cur.file_name().ok_or_else(|| {
                M1Error::SandboxViolation(format!("invalid write target {:?}", requested.as_ref()))
            })?;
            tail.push(name.to_os_string());
            cur = cur.parent().ok_or_else(|| {
                M1Error::SandboxViolation(format!("no existing parent for {:?}", requested.as_ref()))
            })?;
        }
        let mut canonical = fs::canonicalize(cur).map_err(|e| {
            M1Error::SandboxViolation(format!("cannot resolve parent of {:?}: {e}", requested.as_ref()))
        })?;
        for seg in tail.into_iter().rev() {
            canonical.push(seg);
        }
        self.assert_within_bounds(&canonical, true)?;
        Ok(canonical)
    }

    pub fn read_to_string(&self, requested: impl AsRef<Path>) -> Result<String> {
        let p = self.resolve_read(requested)?;
        Ok(fs::read_to_string(p)?)
    }

    pub fn write_string(&self, requested: impl AsRef<Path>, content: &str) -> Result<PathBuf> {
        let p = self.resolve_write(requested)?;
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, content)?;
        Ok(p)
    }

    fn join_and_reject_obvious(&self, requested: &Path) -> Result<PathBuf> {
        if requested.as_os_str().is_empty() {
            return Err(M1Error::SandboxViolation("empty path rejected".into()));
        }
        let joined = if requested.is_absolute() {
            // Absolute path is only considered if it lexically starts inside root.
            if !requested.starts_with(&self.root) {
                return Err(M1Error::SandboxViolation(format!(
                    "host path {:?} outside workspace root {:?} rejected",
                    requested, self.root
                )));
            }
            requested.to_path_buf()
        } else {
            self.root.join(requested)
        };
        Ok(joined)
    }

    fn assert_within_bounds(&self, canonical: &Path, enforce_write_allowlist: bool) -> Result<()> {
        if !canonical.starts_with(&self.root) {
            return Err(M1Error::SandboxViolation(format!(
                "path {:?} escapes workspace root {:?}",
                canonical, self.root
            )));
        }
        let rel = canonical.strip_prefix(&self.root).map_err(|_| {
            M1Error::SandboxViolation(format!("path {:?} outside {:?}", canonical, self.root))
        })?;

        for comp in rel.components() {
            let s = comp.as_os_str().to_string_lossy();
            if DENIED_SEGMENTS.iter().any(|d| s.eq_ignore_ascii_case(d)) {
                return Err(M1Error::SandboxViolation(format!(
                    "sensitive path segment {s:?} denied"
                )));
            }
        }
        if let Some(fname) = canonical.file_name().and_then(|n| n.to_str())
            && (DENIED_FILENAMES.iter().any(|d| fname.eq_ignore_ascii_case(d))
                || fname.starts_with(".env."))
        {
            return Err(M1Error::SandboxViolation(format!("credential file {fname:?} denied")));
        }
        if let Some(ext) = canonical.extension().and_then(|e| e.to_str())
            && DENIED_EXTENSIONS.iter().any(|d| ext.eq_ignore_ascii_case(d))
        {
            return Err(M1Error::SandboxViolation(format!(
                "secret/certificate extension .{ext} denied"
            )));
        }
        // Never allow workers to rewrite .git internals.
        if enforce_write_allowlist
            && rel.components().next().is_some_and(|c| c.as_os_str() == ".git")
        {
            return Err(M1Error::SandboxViolation("direct writes to .git/ are forbidden".into()));
        }
        if enforce_write_allowlist && !self.allowed_rel_prefixes.is_empty() {
            let ok = self
                .allowed_rel_prefixes
                .iter()
                .any(|prefix| rel == prefix || rel.starts_with(prefix));
            if !ok {
                return Err(M1Error::SandboxViolation(format!(
                    "write to {:?} outside node allowed_paths {:?}",
                    rel, self.allowed_rel_prefixes
                )));
            }
        }
        Ok(())
    }
}
