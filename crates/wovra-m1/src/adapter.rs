//! One interface for all coding agents, and what their adapters share (ADR §5.4).
//!
//! An adapter says what its agent can really do. Whatever is missing is refused with
//! [`ErrorCode::CapabilityUnsupported`]; nothing similar is done in its place.

use crate::{
    acp::{AcpAdapter, AcpConfig},
    claude::{ClaudeAdapter, ClaudeConfig},
    codex::{self, CodexAdapter, CodexConfig, EngineSpec, RunContext, StreamEvent},
    error::{ErrorCode, M1Error, Result, fail},
    util::clip,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

/// Longest message that can be put into a running turn.
const MAX_STEER: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentEngineKind {
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "claude", alias = "claude_code")]
    ClaudeCode,
    #[serde(rename = "acp", alias = "acp_stdio")]
    AcpStdio,
    #[serde(rename = "scripted")]
    Scripted,
}

impl AgentEngineKind {
    /// The name used in stored attempts, plans and listings.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::ClaudeCode => "claude",
            Self::AcpStdio => "acp",
            Self::Scripted => "scripted",
        }
    }
}

impl EngineSpec {
    pub fn kind(&self) -> AgentEngineKind {
        match self {
            Self::Codex { .. } => AgentEngineKind::Codex,
            Self::ClaudeCode { .. } => AgentEngineKind::ClaudeCode,
            Self::AcpStdio { .. } => AgentEngineKind::AcpStdio,
            Self::Scripted { .. } => AgentEngineKind::Scripted,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCapabilities {
    /// Continues an earlier session of the agent.
    pub resume: bool,
    /// Ends a running turn.
    pub cancel: bool,
    /// Accepts further messages while a turn is running.
    pub steer: bool,
    /// Reports progress while a turn is running.
    pub streaming: bool,
    pub protocol_version: String,
}

/// Progress of a turn. Credentials have been removed from every field.
pub type AgentStreamEvent = StreamEvent;

#[derive(Debug, Clone, Default)]
pub struct AgentTurnRequest {
    pub prompt: String,
    /// `None` leaves the choice to the agent.
    pub model: Option<String>,
    /// Session of an earlier turn that this one continues.
    pub resume_session: Option<String>,
    /// Keep a clone to reach the turn while it runs.
    pub control: TurnControl,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurnResult {
    pub summary: String,
    /// The agent's own name of the session, for [`AgentTurnRequest::resume_session`].
    pub session_id: Option<String>,
}

/// What is known about an agent without running a turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub engine: AgentEngineKind,
    /// Installed, logged in and confinable on this platform.
    pub available: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub capabilities: EngineCapabilities,
    /// `false` while only the agent itself could tell its capabilities, which it does when a
    /// turn starts. Until then none is claimed.
    pub capabilities_known: bool,
    pub sandbox_mode: String,
    /// Stable code and explanation of why the agent is not available.
    pub error_code: Option<String>,
    pub detail: Option<String>,
}

pub trait AgentAdapter: Send + Sync {
    fn kind(&self) -> AgentEngineKind;

    /// Neither runs a turn nor costs anything.
    fn info(&self) -> AdapterInfo;

    /// Runs one turn to its end and confirms that the agent reported it as completed.
    ///
    /// The caller creates `ctx.work` and `ctx.private`. Afterwards, whatever the result, it
    /// removes `ctx.private` with [`codex::remove_private`] and then compares the whole of
    /// `ctx.work` with the frozen baseline, before any command from the repository runs.
    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult>;
}

pub(crate) fn describe(
    engine: AgentEngineKind,
    binary: Option<&Path>,
    version: Option<String>,
    capabilities: EngineCapabilities,
    ready: Result<()>,
) -> AdapterInfo {
    let error = ready.err();
    AdapterInfo {
        engine,
        available: error.is_none(),
        binary_path: binary.map(|p| p.display().to_string()),
        version,
        capabilities,
        capabilities_known: true,
        sandbox_mode: "seatbelt:worktree-write".into(),
        error_code: error.as_ref().map(|e| e.code().to_string()),
        detail: error.map(|e| e.message().to_owned()),
    }
}

// ------------------------------------------------------------------- a running turn

/// Reaches a turn from other threads, or from its own event callback.
#[derive(Debug, Clone, Default)]
pub struct TurnControl(Arc<ControlState>);

#[derive(Debug, Default)]
struct ControlState {
    cancel: AtomicBool,
    turn: Mutex<Option<(EngineCapabilities, mpsc::Sender<String>)>>,
}

/// Exists while the agent works on a prompt.
pub(crate) struct ActiveTurn {
    control: TurnControl,
    pub messages: mpsc::Receiver<String>,
}

impl Drop for ActiveTurn {
    fn drop(&mut self) {
        *self.control.0.turn.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl TurnControl {
    pub(crate) fn begin(&self, capabilities: EngineCapabilities) -> ActiveTurn {
        let (tx, messages) = mpsc::channel();
        *self.0.turn.lock().unwrap_or_else(PoisonError::into_inner) = Some((capabilities, tx));
        ActiveTurn { control: self.clone(), messages }
    }

    pub(crate) fn cancel_requested(&self) -> bool {
        self.0.cancel.load(Ordering::SeqCst)
    }

    fn active<T>(
        &self,
        then: impl FnOnce(&EngineCapabilities, &mpsc::Sender<String>) -> Result<T>,
    ) -> Result<T> {
        match &*self.0.turn.lock().unwrap_or_else(PoisonError::into_inner) {
            Some((capabilities, tx)) => then(capabilities, tx),
            None => fail(ErrorCode::TurnNotActive, "the agent is not working on a prompt right now"),
        }
    }

    /// What the agent of the running turn declared.
    pub fn capabilities(&self) -> Result<EngineCapabilities> {
        self.active(|c, _| Ok(c.clone()))
    }

    /// Puts a message into the running turn. `Ok` means that it is on its way; whether the
    /// agent took it follows as a `steer.accepted`, `steer.rejected` or `steer.unconfirmed`
    /// event.
    pub fn steer(&self, text: &str) -> Result<()> {
        if text.trim().is_empty() || text.len() > MAX_STEER {
            return fail(ErrorCode::InvalidArgument, format!("a message must have 1..={MAX_STEER} bytes"));
        }
        self.active(|c, tx| {
            if !c.steer {
                return Err(M1Error::capability_unsupported("steer"));
            }
            tx.send(text.to_owned())
                .map_err(|_| M1Error::new(ErrorCode::TurnNotActive, "the turn just ended"))
        })
    }

    /// Asks the agent to end the running turn, which then fails with
    /// [`ErrorCode::ProcessCancelled`]. An agent without this ability can still be stopped
    /// through [`RunContext::cancel`], which ends its processes.
    pub fn cancel(&self) -> Result<()> {
        self.active(|c, _| {
            if !c.cancel {
                return Err(M1Error::capability_unsupported("cancel"));
            }
            self.0.cancel.store(true, Ordering::SeqCst);
            Ok(())
        })
    }
}

// ------------------------------------------------------------------------- Codex

impl CodexAdapter {
    fn engine_capabilities() -> EngineCapabilities {
        EngineCapabilities {
            resume: false,
            cancel: true,
            steer: false,
            streaming: true,
            protocol_version: "codex-exec-json".into(),
        }
    }
}

impl AgentAdapter for CodexAdapter {
    fn kind(&self) -> AgentEngineKind {
        AgentEngineKind::Codex
    }

    fn info(&self) -> AdapterInfo {
        let c = self.capabilities();
        AdapterInfo {
            sandbox_mode: c.sandbox_mode,
            ..describe(
                self.kind(),
                c.binary_path.as_deref().map(Path::new),
                c.version,
                Self::engine_capabilities(),
                self.ready(),
            )
        }
    }

    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult> {
        if request.resume_session.is_some() {
            return Err(M1Error::capability_unsupported("resume"));
        }
        let _turn = request.control.begin(Self::engine_capabilities());
        let summary = self.run_codex(&request.prompt, request.model.as_deref(), &request.control, ctx)?;
        Ok(AgentTurnResult { summary, session_id: None })
    }
}

// ----------------------------------------------------------------------- all adapters

/// Configuration of the adapters besides Codex, which has [`CodexConfig`].
#[derive(Debug, Clone, Default)]
pub struct AdapterSettings {
    pub claude: ClaudeConfig,
    pub acp: AcpConfig,
}

impl AdapterSettings {
    pub fn from_env() -> Self {
        let var = |name: &str| env::var_os(name).filter(|v| !v.is_empty());
        Self { claude: ClaudeConfig::from_vars(var), acp: AcpConfig::from_vars(var) }
    }
}

pub struct AdapterSet {
    pub codex: CodexAdapter,
    pub claude: ClaudeAdapter,
    pub acp: AcpAdapter,
}

impl AdapterSet {
    pub fn new(codex: CodexConfig, settings: AdapterSettings) -> Self {
        Self {
            codex: CodexAdapter::new(codex),
            claude: ClaudeAdapter::new(settings.claude),
            acp: AcpAdapter::new(settings.acp),
        }
    }

    pub fn from_env() -> Self {
        let binary = env::var_os("WOVRA_CODEX_BIN").filter(|v| !v.is_empty()).map(PathBuf::from);
        Self::new(CodexConfig { binary, auth_home: None }, AdapterSettings::from_env())
    }

    /// `None` for scripted edits, which need no agent.
    pub fn get(&self, kind: AgentEngineKind) -> Option<&dyn AgentAdapter> {
        match kind {
            AgentEngineKind::Codex => Some(&self.codex),
            AgentEngineKind::ClaudeCode => Some(&self.claude),
            AgentEngineKind::AcpStdio => Some(&self.acp),
            AgentEngineKind::Scripted => None,
        }
    }

    pub fn infos(&self) -> Vec<AdapterInfo> {
        [&self.codex as &dyn AgentAdapter, &self.claude, &self.acp].map(AgentAdapter::info).into()
    }

    /// Runs what a task node asks for and returns the summary.
    pub fn run(&self, spec: &EngineSpec, control: &TurnControl, ctx: &mut RunContext<'_>) -> Result<String> {
        let Some(adapter) = self.get(spec.kind()) else { return self.codex.run(spec, ctx) };
        let mut request = AgentTurnRequest { control: control.clone(), ..AgentTurnRequest::default() };
        match spec {
            EngineSpec::Codex { prompt, model } | EngineSpec::ClaudeCode { prompt, model } => {
                request.prompt.clone_from(prompt);
                request.model.clone_from(model);
            }
            EngineSpec::AcpStdio { prompt, resume_session } => {
                request.prompt.clone_from(prompt);
                request.resume_session.clone_from(resume_session);
            }
            EngineSpec::Scripted { .. } => {}
        }
        Ok(adapter.run_turn(&request, ctx)?.summary)
    }
}

/// Every agent this installation knows, whether it can be used or not, as configured by the
/// environment (`WOVRA_CODEX_BIN`, `WOVRA_CLAUDE_BIN`, `WOVRA_ACP_BIN`).
pub fn discover_all_adapters() -> Vec<AdapterInfo> {
    AdapterSet::from_env().infos()
}

// ------------------------------------------------------------------- shared by adapters

pub(crate) fn is_executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    meta.is_file()
}

/// Candidate executable paths on Windows for a CLI tool (`codex`, `claude`, `acp`) checking
/// `.exe`, `.cmd`, `.bat`, and bare names across `%LOCALAPPDATA%`, `%APPDATA%\npm`, and `PATH`.
pub fn windows_binary_candidates(
    name: &str,
    local_app_data: Option<&Path>,
    app_data: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> Vec<PathBuf> {
    let suffixes = [".exe", ".cmd", ".bat", ""];
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(lad) = local_app_data {
        dirs.push(lad.join("Programs").join(name));
        dirs.push(lad.join(name));
    }
    if let Some(ad) = app_data {
        dirs.push(ad.join("npm"));
    }
    if let Some(p) = path_env {
        dirs.extend(env::split_paths(p).filter(|d| !d.as_os_str().is_empty()));
    }
    let mut out = Vec::new();
    for d in dirs {
        for sfx in suffixes {
            out.push(d.join(format!("{name}{sfx}")));
        }
    }
    out
}

#[cfg(test)]
mod windows_discovery_tests {
    use super::*;

    #[test]
    fn windows_binary_candidates_cover_localappdata_appdata_npm_and_path_extensions() {
        let lad = Path::new("/tmp/LocalAppData");
        let ad = Path::new("/tmp/AppData");
        let path = std::ffi::OsStr::new("/tmp/custom-bin");
        let cands = windows_binary_candidates("codex", Some(lad), Some(ad), Some(path));
        assert!(cands.contains(&lad.join("Programs").join("codex").join("codex.exe")));
        assert!(cands.contains(&ad.join("npm").join("codex.cmd")));
        assert!(cands.contains(&Path::new("/tmp/custom-bin").join("codex.exe")));
        assert!(cands.contains(&Path::new("/tmp/custom-bin").join("codex.cmd")));
    }
}

/// Splits a byte stream into lines, however it was cut into reads.
#[derive(Default)]
pub(crate) struct Lines {
    partial: Vec<u8>,
    /// Bytes of `partial` that are known to hold no line end.
    scanned: usize,
}

impl Lines {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.partial.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(end) = self.partial[self.scanned..].iter().position(|b| *b == b'\n') {
            let rest = self.partial.split_off(self.scanned + end + 1);
            let mut line = std::mem::replace(&mut self.partial, rest);
            line.pop();
            out.push(line);
            self.scanned = 0;
        }
        self.scanned = self.partial.len();
        out
    }

    /// The unfinished last line.
    pub fn rest(&mut self) -> Vec<u8> {
        self.scanned = 0;
        std::mem::take(&mut self.partial)
    }

    pub fn pending(&self) -> usize {
        self.partial.len()
    }
}

/// The attempt's log. Everything is redacted on its way in.
pub(crate) struct Log<'a> {
    secrets: &'a [String],
    pub text: String,
    cut: bool,
}

impl<'a> Log<'a> {
    pub fn new(secrets: &'a [String]) -> Self {
        Self { secrets, text: String::new(), cut: false }
    }

    pub fn line(&mut self, text: &str) {
        if self.cut {
            return;
        }
        let text = codex::redact(text, self.secrets);
        if self.text.len() + text.len() < codex::MAX_LOG_BYTES {
            self.text.push_str(&text);
            self.text.push('\n');
        } else {
            self.cut = true;
            self.text.push_str("[log truncated]\n");
        }
    }
}

/// Why the agent's program did not run at all, if that is what happened. Asked only about a
/// process that printed nothing.
pub(crate) fn not_run(exit_code: Option<i32>, stderr: &str, unavailable: ErrorCode) -> Option<M1Error> {
    let reason = clip(stderr.trim(), 600);
    match exit_code {
        // What a shell reports when it cannot execute a program.
        Some(126 | 127) => {
            Some(M1Error::new(unavailable, format!("the program cannot be executed: {reason}")))
        }
        Some(c) if c != 0 && reason.starts_with("sandbox-exec:") => Some(M1Error::new(
            ErrorCode::IsolationUnavailable,
            format!("the sandbox could not be set up: {reason}"),
        )),
        _ => None,
    }
}

/// The user's proxy settings, which an agent needs to reach its model.
#[derive(Default)]
pub(crate) struct Proxies {
    vars: Vec<(&'static str, OsString)>,
    /// Ports of proxies on this machine.
    pub ports: Vec<u16>,
    /// Logins contained in the settings.
    pub secrets: Vec<String>,
}

impl Proxies {
    pub fn from_env() -> Self {
        let mut out = Self::default();
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"] {
            let Some(value) = env::var_os(key).or_else(|| env::var_os(key.to_ascii_lowercase())) else {
                continue;
            };
            if key != "NO_PROXY" {
                out.note(&value.to_string_lossy());
            }
            out.vars.push((key, value));
        }
        out
    }

    /// Takes the local port and the login out of an address the agent is going to use.
    pub fn note(&mut self, url: &str) {
        self.ports.extend(local_port(url));
        if let Some((login, _)) = authority(url).rsplit_once('@') {
            self.secrets.push(login.to_owned());
            self.secrets.extend(login.split_once(':').map(|(_, password)| password.to_owned()));
        }
    }

    pub fn apply(&self, cmd: &mut Command) {
        cmd.envs(self.vars.iter().map(|(k, v)| (k, v)));
    }
}

fn authority(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or("")
}

fn local_port(url: &str) -> Option<u16> {
    let place = authority(url).rsplit('@').next()?;
    let (host, port) = match place.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
        _ => (place, if url.starts_with("https:") { 443 } else { 80 }),
    };
    let local = host.eq_ignore_ascii_case("localhost") || host == "[::1]" || host.starts_with("127.");
    local.then_some(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_found_however_they_were_cut() {
        for size in [1, 2, 5, 100] {
            let mut lines = Lines::default();
            let found: Vec<Vec<u8>> =
                b"one\n\nthree\nrest".chunks(size).flat_map(|c| lines.push(c)).collect();
            assert_eq!(found, [&b"one"[..], b"", b"three"]);
            assert_eq!((lines.pending(), lines.rest()), (4, b"rest".to_vec()));
        }
    }

    #[test]
    fn only_local_addresses_open_a_local_port() {
        for (url, port) in [
            ("http://127.0.0.1:7890", Some(7890)),
            ("http://user:pw@localhost:8080/x", Some(8080)),
            ("socks5://[::1]:1080", Some(1080)),
            ("https://localhost/api", Some(443)),
            ("127.0.0.1:99", Some(99)),
            ("https://proxy.example:3128", None),
            ("http://127.0.0.1:1@proxy.example:3128", None),
            ("http://localhost:99999", None),
        ] {
            assert_eq!(local_port(url), port, "{url}");
        }
        let mut p = Proxies::default();
        p.note("http://user:hunter2hunter2@proxy.example:3128");
        assert_eq!(p.secrets, ["user:hunter2hunter2", "hunter2hunter2"]);
    }

    #[test]
    fn a_turn_offers_what_its_agent_declared_and_only_while_it_runs() {
        let control = TurnControl::default();
        let code = |r: Result<()>| r.unwrap_err().code();
        assert_eq!(code(control.steer("x")), ErrorCode::TurnNotActive);
        assert_eq!(code(control.cancel()), ErrorCode::TurnNotActive);

        let turn = control.begin(EngineCapabilities::default());
        assert_eq!(code(control.steer("x")), ErrorCode::CapabilityUnsupported);
        assert_eq!(code(control.cancel()), ErrorCode::CapabilityUnsupported);
        assert!(!control.cancel_requested());
        drop(turn);

        let turn = control.begin(EngineCapabilities { steer: true, cancel: true, ..Default::default() });
        assert_eq!(code(control.steer("  ")), ErrorCode::InvalidArgument);
        control.steer("go left").unwrap();
        assert_eq!(turn.messages.try_recv().unwrap(), "go left");
        control.cancel().unwrap();
        assert!(control.cancel_requested());
        drop(turn);
        assert_eq!(code(control.steer("x")), ErrorCode::TurnNotActive);
    }

    #[test]
    fn engine_names_are_the_same_everywhere() {
        for (json, kind) in [
            (r#"{"kind":"codex","prompt":"p"}"#, AgentEngineKind::Codex),
            (r#"{"kind":"claude","prompt":"p","model":"m"}"#, AgentEngineKind::ClaudeCode),
            (r#"{"kind":"claude_code","prompt":"p"}"#, AgentEngineKind::ClaudeCode),
            (r#"{"kind":"acp","prompt":"p","resume_session":"s"}"#, AgentEngineKind::AcpStdio),
            (r#"{"kind":"acp_stdio","prompt":"p"}"#, AgentEngineKind::AcpStdio),
            (r#"{"kind":"scripted","edits":[]}"#, AgentEngineKind::Scripted),
        ] {
            let spec: EngineSpec = serde_json::from_str(json).unwrap();
            assert_eq!(spec.kind(), kind);
            let stored = serde_json::to_value(&spec).unwrap();
            assert_eq!(
                (stored["kind"].as_str(), serde_json::to_value(kind).unwrap().as_str()),
                (Some(kind.as_str()), Some(kind.as_str()))
            );
        }
    }
}
