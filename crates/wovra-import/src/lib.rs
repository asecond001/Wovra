//! Reads conversations other tools left on this computer (Claude Code, Codex, Lody, Cindy) into
//! one format (`ImportedSession`).
//!
//! - Nothing in a source directory is ever changed or created. Databases are opened read-only,
//!   and those still in use are copied to a private directory first: even a reader would create
//!   files next to them otherwise.
//! - Files that hold credentials are never opened.
//! - All text goes through [`redact`] while it is put together. There is no way to build an
//!   [`ImportedSession`] around that.
//! - What cannot be read is skipped and named in a warning. The rest is imported still.

mod build;
mod cindy;
mod claude;
mod codex;
mod document;
mod lody;
pub mod redact;
mod source;
mod tables;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    env, fmt, fs,
    path::{Path, PathBuf},
};

pub use build::clip;
pub use document::{DocumentReader, LimitedAllocator, READ_DOCUMENT, serve_document};
pub use source::Limits;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceApp {
    ClaudeCode,
    Codex,
    Lody,
    Cindy,
}

impl SourceApp {
    pub const ALL: [Self; 4] = [Self::ClaudeCode, Self::Codex, Self::Lody, Self::Cindy];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude_code",
            Self::Codex => "codex",
            Self::Lody => "lody",
            Self::Cindy => "cindy",
        }
    }
}

impl fmt::Display for SourceApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One piece of a turn. All texts are redacted and of limited length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImportedBlock {
    User { text: String },
    Assistant { text: String },
    Thinking { text: String },
    ToolCallSummary { tool: String, input: String, output: Option<String>, is_error: Option<bool> },
    DiffSummary { path: String, added: u64, removed: u64, excerpt: String },
}

/// A message of the user with everything that was done about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ImportedTurn {
    /// Position in the conversation, from 0.
    pub ordinal: u64,
    /// The source's own name for the message that began it, if it has one that never changes.
    pub external_id: Option<String>,
    pub created_at_ms: Option<u64>,
    pub model: Option<String>,
    pub blocks: Vec<ImportedBlock>,
    /// Of `blocks`.
    pub content_hash: String,
}

impl ImportedTurn {
    /// What a turn is recognized by when its conversation is imported again.
    pub fn key(&self) -> String {
        self.external_id.clone().unwrap_or_else(|| format!("#{}", self.ordinal))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ImportedSession {
    pub source_app: SourceApp,
    pub external_id: String,
    pub idempotency_key: String,
    /// Where it worked, for showing it and choosing by it. `None` if the source does not say.
    pub project_path: Option<String>,
    /// The same as it is on this computer. Never shown, stored or sent.
    #[serde(skip)]
    pub local_path: Option<LocalPath>,
    pub project_name: String,
    pub title: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    /// The engine it ran with, by the name Wovra has for it.
    pub origin_harness: String,
    pub origin_model: Option<String>,
    pub branch: Option<String>,
    pub turns: Vec<ImportedTurn>,
    /// How many credentials were taken out.
    pub redacted_secrets: u64,
    pub warnings: Vec<String>,
}

/// A path as a source has it. It may have anything in it, so it cannot be printed by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalPath(String);

impl LocalPath {
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }
}

impl fmt::Debug for LocalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", redact::scrub_path(&self.0).0)
    }
}

/// `sha256(source_app || "\0" || external_id)`
pub fn idempotency_key(app: SourceApp, external_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(app.as_str());
    h.update([0]);
    h.update(external_id);
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Which fields of the source were understood, by their names there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FieldMappingReport {
    /// The formats that were found.
    pub schemas: BTreeSet<String>,
    /// Field of the source to field of Wovra.
    pub mapped: BTreeMap<String, String>,
    /// Fields and kinds of records that are not taken over, and how often they occur.
    pub ignored: BTreeMap<String, u64>,
    /// Fields of Wovra the source has nothing for.
    pub missing: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    pub external_id: String,
    pub idempotency_key: String,
    pub title: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub origin_harness: String,
    pub origin_model: Option<String>,
    pub branch: Option<String>,
    pub turn_count: usize,
    pub estimated_bytes: u64,
    pub redacted_secrets: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportedProject {
    pub project_path: Option<String>,
    pub name: String,
    pub session_count: usize,
    pub first_activity_ms: u64,
    pub last_activity_ms: u64,
    pub estimated_bytes: u64,
    pub sessions: Vec<SessionSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportScanSummary {
    pub source_app: SourceApp,
    /// The places that were looked at and exist.
    pub roots: Vec<String>,
    pub detected: bool,
    pub session_count: usize,
    pub redacted_secrets: u64,
    pub projects: Vec<ImportedProject>,
    pub field_mapping: FieldMappingReport,
    pub warnings: Vec<String>,
}

/// Where the programs of this user keep their data.
#[derive(Debug, Clone, Default)]
pub struct HostEnv {
    pub home: Option<PathBuf>,
    pub claude_config_dir: Option<PathBuf>,
    pub codex_home: Option<PathBuf>,
    /// Where applications keep their data: `Application Support`, `%APPDATA%` or `~/.config`.
    pub app_data: Option<PathBuf>,
    pub limits: Limits,
    /// The program that unpacks documents of Lody. Without one they cannot be read.
    pub document_reader: Option<DocumentReader>,
}

impl HostEnv {
    pub fn from_process() -> Self {
        let dir = |name: &str| env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let home = env::home_dir();
        let app_data = if cfg!(windows) {
            dir("APPDATA")
        } else if cfg!(target_os = "macos") {
            home.as_ref().map(|h| h.join("Library/Application Support"))
        } else {
            dir("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")))
        };
        Self {
            claude_config_dir: dir("CLAUDE_CONFIG_DIR"),
            codex_home: dir("CODEX_HOME"),
            app_data,
            home,
            limits: Limits::default(),
            document_reader: DocumentReader::of_this_program(),
        }
    }

    fn roots(&self, app: SourceApp) -> Vec<PathBuf> {
        let in_home = |name: &str| self.home.as_ref().map(|h| h.join(name));
        let mut roots: Vec<PathBuf> = match app {
            SourceApp::ClaudeCode => {
                self.claude_config_dir.clone().or_else(|| in_home(".claude")).into_iter().collect()
            }
            SourceApp::Codex => self.codex_home.clone().or_else(|| in_home(".codex")).into_iter().collect(),
            SourceApp::Lody => {
                self.app_data.as_ref().map(|d| d.join("Lody")).into_iter().chain(in_home(".lody")).collect()
            }
            SourceApp::Cindy => {
                let entries = self.app_data.as_ref().and_then(|d| fs::read_dir(d).ok());
                entries
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("Cindy"))
                    .map(|e| e.path())
                    .collect()
            }
        };
        roots.retain(|r| r.is_dir());
        roots.sort();
        roots
    }
}

/// One source, at its usual places or at `path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRequest {
    pub app: SourceApp,
    pub path: Option<PathBuf>,
}

/// What of a source is wanted: everything, or the sessions every given condition is true for.
/// Whoever shows sessions and whoever imports them ask the same one.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    pub all: bool,
    pub external_ids: HashSet<String>,
    pub project_paths: HashSet<String>,
    /// The very sessions somebody has seen and agreed to.
    pub idempotency_keys: HashSet<String>,
}

impl Selection {
    pub fn everything() -> Self {
        Self { all: true, ..Self::default() }
    }

    fn has_conditions(&self) -> bool {
        !(self.external_ids.is_empty() && self.project_paths.is_empty() && self.idempotency_keys.is_empty())
    }

    /// Refuses what could be understood in two ways, or chooses nothing.
    pub fn check(&self) -> Result<(), &'static str> {
        match (self.all, self.has_conditions()) {
            (true, true) => {
                Err("`all` cannot be combined with external_ids, project_paths or idempotency_keys")
            }
            (false, false) => Err("a selection needs external_ids, project_paths, idempotency_keys or all"),
            _ => Ok(()),
        }
    }

    /// Whether a session is not wanted whatever it says.
    fn excludes(&self, app: SourceApp, external_id: &str) -> bool {
        let open = |set: &HashSet<String>, v: &str| set.is_empty() || set.contains(v);
        self.check().is_err()
            || !open(&self.external_ids, external_id)
            || !open(&self.idempotency_keys, &idempotency_key(app, external_id))
    }

    pub fn wants(&self, s: &ImportedSession) -> bool {
        !self.excludes(s.source_app, &s.external_id)
            && (self.project_paths.is_empty()
                || s.project_path.as_ref().is_some_and(|p| self.project_paths.contains(p)))
    }
}

/// What came of reading a source, besides its sessions.
#[derive(Debug, Clone, Default)]
pub struct SourceReport {
    pub roots: Vec<String>,
    pub field_mapping: FieldMappingReport,
    pub warnings: Vec<String>,
    more_warnings: u64,
}

const MAX_WARNINGS: usize = 100;
const MAX_FIELDS: usize = 300;
/// Places that are named, and characters of each.
const MAX_ROOTS: usize = 20;
const MAX_ROOT_CHARS: usize = 500;

impl SourceReport {
    fn warn(&mut self, what: impl AsRef<str>) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(clip(&redact::scrub(&clip(what.as_ref(), 4_000)).0, 400));
        } else {
            self.more_warnings += 1;
        }
    }

    fn mapped(&mut self, pairs: &[(&str, &str)]) {
        for (from, to) in pairs {
            self.field_mapping.mapped.insert((*from).into(), (*to).into());
        }
    }

    fn ignored(&mut self, what: &str) {
        let known = &mut self.field_mapping.ignored;
        let what = clip(&redact::scrub(what).0, 80);
        if known.len() < MAX_FIELDS || known.contains_key(&what) {
            *known.entry(what).or_default() += 1;
        }
    }
}

/// Goes through the wanted sessions of a source, one at a time. A session found in several
/// places is passed on once, as it is in the first of them.
pub fn read(
    request: &SourceRequest,
    env: &HostEnv,
    wanted: &Selection,
    each: &mut dyn FnMut(ImportedSession),
) -> SourceReport {
    let mut report = SourceReport::default();
    let roots = match &request.path {
        Some(p) if p.exists() => vec![p.clone()],
        Some(p) => {
            report.warn(format!("{} does not exist", p.display()));
            vec![]
        }
        None => env.roots(request.app),
    };
    let mut seen = HashSet::new();
    for root in roots {
        // The place itself may be a link. Links inside it are not followed.
        let root = fs::canonicalize(&root).unwrap_or(root);
        if source::is_private_file(&root) {
            report.warn(format!("{} may hold credentials and is not read", root.display()));
            continue;
        }
        if report.roots.len() < MAX_ROOTS {
            report.roots.push(clip(&redact::scrub_path(&root.display().to_string()).0, MAX_ROOT_CHARS));
        } else if report.roots.len() == MAX_ROOTS {
            report.roots.push("…".into());
        }
        let mut pass = |s: ImportedSession| {
            // Which of several copies counts does not depend on what is wanted.
            if !s.turns.is_empty() && seen.insert(s.external_id.clone()) && wanted.wants(&s) {
                each(s);
            }
        };
        let mut source = source::Root::new(&root, &env.limits);
        source.reader.clone_from(&env.document_reader);
        let read: fn(&source::Root, &Path, &Selection, &mut SourceReport, &mut dyn FnMut(ImportedSession)) =
            match request.app {
                SourceApp::ClaudeCode => claude::read,
                SourceApp::Codex => codex::read,
                SourceApp::Lody => lody::read,
                SourceApp::Cindy => cindy::read,
            };
        read(&source, &root, wanted, &mut report, &mut pass);
    }
    if report.more_warnings > 0 {
        report.warnings.push(format!("{} more warnings are not listed", report.more_warnings));
    }
    report
}

/// Lists what a source has. `each` sees every session in full before only its summary is kept.
pub fn scan(
    request: &SourceRequest,
    env: &HostEnv,
    each: &mut dyn FnMut(&ImportedSession),
) -> ImportScanSummary {
    let mut projects: BTreeMap<(Option<String>, String), Vec<SessionSummary>> = BTreeMap::new();
    let report = read(request, env, &Selection::everything(), &mut |s| {
        each(&s);
        // Only those without a path are told apart by name.
        let name = if s.project_path.is_some() { String::new() } else { s.project_name.clone() };
        projects.entry((s.project_path.clone(), name)).or_default().push(summary_of(&s));
    });
    let mut projects: Vec<ImportedProject> = projects
        .into_iter()
        .map(|((path, name), mut sessions)| {
            sessions
                .sort_by(|a, b| (b.updated_at_ms, &a.external_id).cmp(&(a.updated_at_ms, &b.external_id)));
            ImportedProject {
                name: path.as_deref().map_or(name, build::last_part),
                project_path: path,
                session_count: sessions.len(),
                first_activity_ms: sessions.iter().map(|s| s.created_at_ms).min().unwrap_or(0),
                last_activity_ms: sessions.iter().map(|s| s.updated_at_ms).max().unwrap_or(0),
                estimated_bytes: sessions.iter().map(|s| s.estimated_bytes).sum(),
                sessions,
            }
        })
        .collect();
    projects.sort_by_key(|p| std::cmp::Reverse(p.last_activity_ms));
    let all = || projects.iter().flat_map(|p| &p.sessions);
    ImportScanSummary {
        source_app: request.app,
        detected: !report.roots.is_empty(),
        roots: report.roots,
        session_count: all().count(),
        redacted_secrets: all().map(|s| s.redacted_secrets).sum(),
        projects,
        field_mapping: report.field_mapping,
        warnings: report.warnings,
    }
}

pub fn summary_of(s: &ImportedSession) -> SessionSummary {
    let size = |b: &ImportedBlock| match b {
        ImportedBlock::User { text }
        | ImportedBlock::Assistant { text }
        | ImportedBlock::Thinking { text } => text.len(),
        ImportedBlock::ToolCallSummary { tool, input, output, .. } => {
            tool.len() + input.len() + output.as_ref().map_or(0, String::len)
        }
        ImportedBlock::DiffSummary { path, excerpt, .. } => path.len() + excerpt.len(),
    };
    SessionSummary {
        external_id: s.external_id.clone(),
        idempotency_key: s.idempotency_key.clone(),
        title: s.title.clone(),
        created_at_ms: s.created_at_ms,
        updated_at_ms: s.updated_at_ms,
        origin_harness: s.origin_harness.clone(),
        origin_model: s.origin_model.clone(),
        branch: s.branch.clone(),
        turn_count: s.turns.len(),
        estimated_bytes: s.turns.iter().flat_map(|t| &t.blocks).map(size).sum::<usize>() as u64,
        redacted_secrets: s.redacted_secrets,
        warnings: s.warnings.clone(),
    }
}
