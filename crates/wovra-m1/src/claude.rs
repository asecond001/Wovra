//! Claude Code adapter (`claude --print --output-format stream-json`).
//!
//! Claude Code runs in [`AgentBox`] with a private `HOME`, `TMPDIR` and configuration
//! directory. It has file tools only: no shell, no web access and no agents of its own, so
//! nothing the model asks for can reach the login. Settings, hooks and MCP servers of the user
//! and of the repository are not loaded. Checks run later, in a sandbox without a login.
//!
//! The prompt travels over stdin and the login through the environment, so no copy of it is
//! written by us. A run counts only if every line is a valid event and the last thing reported
//! is a `result` that is not an error.

use crate::{
    adapter::{
        self, AdapterInfo, AgentAdapter, AgentEngineKind, AgentTurnRequest, AgentTurnResult, AttemptIdentity,
        CutoffGuard, EgressLaunchConfig, EngineCapabilities, Lines, Log, SanitizedToolEnv,
        append_attachments_manifest, attachments_dir_of,
    },
    codex::{RunContext, StreamEvent, redact, redact_values},
    error::{ErrorCode, M1Error, Result, fail},
    isolation::{self, AgentBox, AgentNetworkMode, minimal_path},
    process::{self, DescendantCoverage, ProcessExitProof},
    supervisor::{self, Hooks, Limits, Termination},
    util::{clip, now_wall_ms},
};
use serde_json::Value;
use std::{
    env,
    ffi::OsString,
    fmt, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{OnceLock, atomic::Ordering},
    time::{Duration, Instant},
};

const TOOLS: &str = "Read,Edit,Write,Glob,Grep";
const NEVER: &str = "Bash,Task,Agent,WebFetch,WebSearch";
/// Safety options that only newer versions know. They tighten what already holds.
const NEWER_OPTIONS: &[(&str, Option<&str>)] = &[
    ("--restricted", None),
    ("--permission-prompts", Some("none")),
    ("--disable-slash-commands", None),
    ("--no-chrome", None),
];
#[cfg(any(test, feature = "test-fixtures"))]
const MAX_LOGIN_FILE: u64 = 1024 * 1024;

#[derive(Clone, Default)]
pub struct ClaudeConfig {
    /// Overrides discovery (`WOVRA_CLAUDE_BIN`).
    pub binary: Option<PathBuf>,
    /// Directory with the user's `.credentials.json`. Default: `$CLAUDE_CONFIG_DIR` or
    /// `~/.claude`. Used if neither of the two values below is given.
    pub auth_home: Option<PathBuf>,
    /// `ANTHROPIC_API_KEY`.
    pub api_key: Option<String>,
    /// `CLAUDE_CODE_OAUTH_TOKEN`, as printed by `claude setup-token`.
    pub oauth_token: Option<String>,
    /// `ANTHROPIC_BASE_URL`, for a gateway.
    pub base_url: Option<String>,
}

impl fmt::Debug for ClaudeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeConfig")
            .field("binary", &self.binary)
            .field("auth_home", &self.auth_home)
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("oauth_token", &self.oauth_token.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

impl ClaudeConfig {
    pub(crate) fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Self {
        let text = |name: &str| var(name).and_then(|v| v.into_string().ok());
        Self {
            binary: var("WOVRA_CLAUDE_BIN").map(Into::into),
            auth_home: var("CLAUDE_CONFIG_DIR").map(Into::into),
            api_key: text("ANTHROPIC_API_KEY"),
            oauth_token: text("CLAUDE_CODE_OAUTH_TOKEN"),
            base_url: text("ANTHROPIC_BASE_URL"),
        }
    }
}

/// What the installed program says about itself.
#[derive(Default)]
struct Probe {
    version: Option<String>,
    help: String,
}

pub struct ClaudeAdapter {
    binary: Option<PathBuf>,
    #[cfg_attr(not(any(test, feature = "test-fixtures")), allow(dead_code))]
    config: ClaudeConfig,
    egress: Option<EgressLaunchConfig>,
    attempt_egress: bool,
    probe: OnceLock<Probe>,
}

/// Prepared environment & secret redaction set for a Claude launch.
#[derive(Clone)]
pub struct PreparedClaudeEnv {
    pub env_vars: Vec<(String, String)>,
    pub local_ports: Vec<u16>,
    pub secrets: Vec<String>,
}

impl fmt::Debug for PreparedClaudeEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        adapter::debug_prepared_env(f, "PreparedClaudeEnv", &self.env_vars, &self.local_ports, &self.secrets)
    }
}

/// One login, passed on through the variable `name` (test-fixture mode only).
#[cfg(any(test, feature = "test-fixtures"))]
struct Login {
    name: &'static str,
    value: String,
    /// Everything that must not be stored; includes what stays behind.
    secrets: Vec<String>,
}

impl ClaudeAdapter {
    /// An explicit binary always wins, even if it cannot be run: silently using another one
    /// would hide the mistake.
    pub fn new(mut config: ClaudeConfig) -> Self {
        let home = crate::util::user_home_dir();
        let binary = config.binary.clone().or_else(|| discover(home.as_deref()));
        config.auth_home = config.auth_home.or_else(|| home.map(|h| h.join(".claude")));
        Self { binary, config, egress: None, attempt_egress: false, probe: OnceLock::new() }
    }

    /// Creates a [`ClaudeAdapter`] bound to an ADR-002 §2.3 [`EgressLaunchConfig`].
    pub fn with_egress(config: ClaudeConfig, egress: EgressLaunchConfig) -> Self {
        let mut adapter = Self::new(config);
        adapter.egress = Some(egress);
        adapter
    }

    pub fn set_egress(&mut self, egress: Option<EgressLaunchConfig>) {
        self.egress = egress;
    }

    /// Every attempt will bring its own egress; none is needed to be ready.
    pub(crate) fn expect_attempt_egress(&mut self) {
        self.attempt_egress = true;
    }

    pub fn egress(&self) -> Option<&EgressLaunchConfig> {
        self.egress.as_ref()
    }

    /// Returns a [`SanitizedToolEnv`] for any child tool subprocess spawned inside a Claude
    /// attempt sandbox so tool subprocesses inherit ZERO proxy auth or API keys.
    pub fn sanitized_tool_env(home_dir: &Path, tmp_dir: &Path) -> SanitizedToolEnv {
        SanitizedToolEnv::new(home_dir, tmp_dir)
    }

    /// Prepares the credential-zero environment variables for Claude under an [`EgressLaunchConfig`].
    ///
    /// - `BrokeredStrict`: NEVER injects `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or
    ///   `CLAUDE_CODE_OAUTH_TOKEN`. Injects ONLY the per-attempt ephemeral channel token and
    ///   proxy endpoint (`ANTHROPIC_BASE_URL` / `WOVRA_PROXY_URL`).
    /// - `ScopedEgressSubscription`: live re-validates [`crate::adapter::VerifiedSubscriptionGrant`]
    ///   and U2xU3 `BuddyPrivate` ban, injects ONLY [`wovra_proxy::StrippedAccessToken`] +
    ///   `HTTPS_PROXY`/`HTTP_PROXY`.
    /// - `TestFake`: offline test-harness fixture only (`AgentNetworkMode::Disabled`).
    pub fn prepare_egress_env(
        &self,
        egress: &EgressLaunchConfig,
        attempt: Option<&AttemptIdentity>,
        requested_model: Option<&str>,
        accesses_buddy_private: bool,
    ) -> Result<PreparedClaudeEnv> {
        egress.validate_for_launch_bound(attempt, requested_model, accesses_buddy_private, now_wall_ms())?;
        match egress {
            EgressLaunchConfig::BrokeredStrict { proxy_endpoint, ephemeral_channel_token, .. } => {
                let url = EgressLaunchConfig::endpoint_url(proxy_endpoint);
                let token = ephemeral_channel_token.expose_channel_token().to_owned();
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut env_vars = vec![
                    ("ANTHROPIC_BASE_URL".into(), url.clone()),
                    ("WOVRA_PROXY_URL".into(), url),
                    ("WOVRA_ATTEMPT_TOKEN".into(), token.clone()),
                ];
                #[cfg(unix)]
                if let wovra_proxy::BrokerEndpoint::UnixSocket(sock) = proxy_endpoint {
                    env_vars.push(("WOVRA_PROXY_SOCKET".into(), sock.display().to_string()));
                }
                Ok(PreparedClaudeEnv { env_vars, local_ports: egress.local_ports(), secrets: vec![token] })
            }
            EgressLaunchConfig::ScopedEgressSubscription {
                connect_proxy_endpoint,
                stripped_access_token,
                ..
            } => {
                let url = EgressLaunchConfig::endpoint_url(connect_proxy_endpoint);
                let (env_var, token_val) = stripped_access_token.env_pair();
                Ok(PreparedClaudeEnv {
                    env_vars: vec![
                        (env_var.to_owned(), token_val.to_owned()),
                        ("HTTPS_PROXY".into(), url.clone()),
                        ("HTTP_PROXY".into(), url.clone()),
                        ("WOVRA_SUBSCRIPTION_CONNECT_PROXY".into(), url),
                    ],
                    local_ports: egress.local_ports(),
                    secrets: vec![token_val.to_owned()],
                })
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => {
                let login = self.login(Duration::from_secs(60))?;
                Ok(PreparedClaudeEnv {
                    env_vars: vec![(login.name.to_owned(), login.value)],
                    local_ports: Vec::new(),
                    secrets: login.secrets,
                })
            }
        }
    }

    fn usable_binary(&self) -> Result<&Path> {
        match self.binary.as_deref() {
            Some(b) if adapter::is_executable(b) => Ok(b),
            Some(b) => {
                fail(ErrorCode::ClaudeUnavailable, format!("{} is not an executable file", b.display()))
            }
            None => fail(
                ErrorCode::ClaudeUnavailable,
                "claude binary not found; set WOVRA_CLAUDE_BIN or install Claude Code",
            ),
        }
    }

    fn probe(&self) -> &Probe {
        self.probe.get_or_init(|| {
            let Ok(binary) = self.usable_binary() else { return Probe::default() };
            let ask = |option: &str| {
                let mut cmd = Command::new(binary);
                cmd.arg(option).env_clear().env("PATH", minimal_path()).env("HOME", "/var/empty");
                let limits = Limits::new(Duration::from_secs(10), 256 * 1024, 64 * 1024);
                let out = supervisor::run(cmd, limits, Hooks::default()).ok()?.completed("claude").ok()?;
                let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                (out.exit_code == Some(0) && !text.is_empty()).then_some(text)
            };
            let version = ask("--version").map(|v| clip(&v, 200).to_owned());
            Probe { help: version.as_ref().and_then(|_| ask("--help")).unwrap_or_default(), version }
        })
    }

    fn capabilities() -> EngineCapabilities {
        EngineCapabilities {
            // Sessions are not kept: they would hold the conversation outside of our store.
            resume: false,
            // Ends the process tree.
            cancel: true,
            steer: false,
            streaming: true,
            protocol_version: "claude-stream-json".into(),
        }
    }

    fn ready(&self) -> Result<()> {
        self.usable_binary()?;
        if !isolation::available() {
            return fail(
                ErrorCode::IsolationUnavailable,
                "no verified sandbox for Claude Code on this platform",
            );
        }
        match &self.egress {
            Some(egress) => {
                #[cfg(any(test, feature = "test-fixtures"))]
                if matches!(egress, EgressLaunchConfig::TestFake { .. }) {
                    return self.login(Duration::ZERO).map(drop);
                }
                egress.validate_static_readiness()
            }
            None if self.attempt_egress => Ok(()),
            None => {
                #[cfg(any(test, feature = "test-fixtures"))]
                {
                    self.login(Duration::ZERO).map(drop)
                }
                #[cfg(not(any(test, feature = "test-fixtures")))]
                {
                    fail(ErrorCode::PolicyDenied, "Claude requires an authorized EgressLaunchConfig")
                }
            }
        }
    }

    #[cfg(test)]
    fn args(&self, model: Option<&str>, effort: Option<&str>) -> Result<Vec<String>> {
        self.args_with_attachments(model, effort, None)
    }

    /// The command line, adding `--add-dir <attachments_dir>` when supported by the installed CLI.
    pub fn args_with_attachments(
        &self,
        model: Option<&str>,
        effort: Option<&str>,
        attachments_dir: Option<&Path>,
    ) -> Result<Vec<String>> {
        self.args_with_help(&self.probe().help, model, effort, attachments_dir)
    }

    pub(crate) fn args_with_help(
        &self,
        help: &str,
        model: Option<&str>,
        effort: Option<&str>,
        attachments_dir: Option<&Path>,
    ) -> Result<Vec<String>> {
        let mut args: Vec<String> = [
            "--print",
            "--output-format",
            "stream-json",
            "--verbose",
            "--permission-mode",
            "acceptEdits",
            "--no-session-persistence",
            "--strict-mcp-config",
            "--setting-sources=",
            "--tools",
            TOOLS,
            "--disallowedTools",
            NEVER,
        ]
        .map(String::from)
        .into();
        let has_flag = |flag: &str| help.split(|c: char| c.is_whitespace() || c == ',').any(|w| w == flag);
        for (option, value) in NEWER_OPTIONS {
            if has_flag(option) {
                args.push((*option).into());
                args.extend(value.map(String::from));
            }
        }
        if let Some(dir) = attachments_dir
            && has_flag("--add-dir")
        {
            args.push("--add-dir".into());
            args.push(dir.display().to_string());
        }
        if let Some(m) = model {
            args.push(format!("--model={m}"));
        }
        if let Some(e) = effort.map(str::trim).filter(|e| !e.is_empty()) {
            // Dropping the choice would run another effort than the one shown to the user.
            if !has_flag("--effort") {
                return Err(M1Error::capability_unsupported("effort"));
            }
            args.push(format!("--effort={e}"));
        }
        Ok(args)
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    fn login(&self, needed_for: Duration) -> Result<Login> {
        use std::time::{SystemTime, UNIX_EPOCH};

        let given = [
            ("ANTHROPIC_API_KEY", &self.config.api_key),
            ("CLAUDE_CODE_OAUTH_TOKEN", &self.config.oauth_token),
        ];
        for (name, value) in given {
            if let Some(value) = value.as_ref().filter(|v| !v.is_empty()) {
                return Ok(Login { name, value: value.clone(), secrets: vec![value.clone()] });
            }
        }
        let file =
            self.config.auth_home.as_ref().map(|h| h.join(".credentials.json")).filter(|f| f.is_file());
        let Some(file) = file else {
            return fail(
                ErrorCode::ClaudeAuth,
                "no Claude login found; set ANTHROPIC_API_KEY, or CLAUDE_CODE_OAUTH_TOKEN from `claude setup-token`",
            );
        };
        if file.metadata()?.len() > MAX_LOGIN_FILE {
            return fail(ErrorCode::ClaudeAuth, "Claude's .credentials.json is too large");
        }
        let stored: Value = serde_json::from_slice(&fs::read(&file)?).map_err(|_| {
            M1Error::new(ErrorCode::ClaudeAuth, "Claude's .credentials.json is not valid JSON")
        })?;
        let text =
            |key| stored.pointer(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
        let Some(access) = text("/claudeAiOauth/accessToken") else {
            return fail(ErrorCode::ClaudeAuth, "Claude's .credentials.json holds no usable login");
        };
        // Only the access token goes along. A run that renewed the login would log the user out.
        let expires = stored.pointer("/claudeAiOauth/expiresAt").and_then(Value::as_u64);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        if expires.is_some_and(|at| at <= now + needed_for.as_millis().min(3_600_000) as u64) {
            return fail(
                ErrorCode::ClaudeAuth,
                "the Claude login expires too soon; run any `claude` command to renew it",
            );
        }
        let secrets =
            [Some(access.clone()), text("/claudeAiOauth/refreshToken")].into_iter().flatten().collect();
        Ok(Login { name: "CLAUDE_CODE_OAUTH_TOKEN", value: access, secrets })
    }
}

impl AgentAdapter for ClaudeAdapter {
    fn kind(&self) -> AgentEngineKind {
        AgentEngineKind::ClaudeCode
    }

    fn info(&self) -> AdapterInfo {
        let version = self.probe().version.clone();
        let ready = self.ready().and_then(|()| match version {
            Some(_) => Ok(()),
            None => fail(ErrorCode::ClaudeUnavailable, "the claude program does not report a version"),
        });
        adapter::describe(self.kind(), self.binary.as_deref(), version, Self::capabilities(), ready)
    }

    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult> {
        if request.resume_session.is_some() {
            return Err(M1Error::capability_unsupported("resume"));
        }
        let started = Instant::now();
        // P0 #4: Enforce request.stop_deadline across start gate, execution, AND cleanup!
        let stop_deadline =
            request.stop_deadline.map_or(started + ctx.timeout, |dl| dl.min(started + ctx.timeout));
        if Instant::now() >= stop_deadline {
            return fail(ErrorCode::ProcessTimeout, "stop_deadline already expired before claude launch");
        }
        let binary = self.usable_binary()?;
        // ADR-002 §2.3 (P0 #2): Mandatory authorized EgressLaunchConfig; NEVER fall back to raw API key env!
        let Some(effective_egress) = request.egress.as_ref().or(self.egress.as_ref()) else {
            return fail(
                ErrorCode::PolicyDenied,
                "Claude launch refused: missing authorized EgressLaunchConfig",
            );
        };
        let prepared = self.prepare_egress_env(
            effective_egress,
            request.attempt.as_ref(),
            request.model.as_deref(),
            request.accesses_buddy_private,
        )?;
        let unix_sockets = effective_egress.unix_sockets();
        let network_mode = match effective_egress {
            EgressLaunchConfig::BrokeredStrict { .. } => AgentNetworkMode::BrokerOnly {
                local_ports: &prepared.local_ports,
                unix_sockets: &unix_sockets,
            },
            EgressLaunchConfig::ScopedEgressSubscription { .. } => AgentNetworkMode::ProxyOnly {
                local_ports: &prepared.local_ports,
                unix_sockets: &unix_sockets,
            },
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => AgentNetworkMode::Disabled,
        };
        let attachments_dir = attachments_dir_of(ctx.private, &request.attachments);
        let mut cmd = AgentBox {
            work: ctx.work,
            private: ctx.private,
            program: binary,
            runtime: &[],
            allowed_files: &[],
            pinned_launch: false,
            home_override: None,
            network: network_mode,
        }
        .command(self.args_with_attachments(
            request.model.as_deref(),
            request.effort.as_deref(),
            attachments_dir.as_deref(),
        )?)?;
        for (k, v) in &prepared.env_vars {
            cmd.env(k, v);
        }
        *ctx.secrets = prepared.secrets;
        let secrets = &*ctx.secrets;

        let private = fs::canonicalize(ctx.private)?;
        #[cfg(unix)]
        if matches!(effective_egress, EgressLaunchConfig::BrokeredStrict { .. }) {
            let wrapper = isolation::write_sanitized_tool_wrapper(
                &private,
                &private.join("home"),
                &private.join("tmp"),
            )?;
            cmd.env("WOVRA_SANITIZED_TOOL_WRAPPER", wrapper);
        }
        cmd.env("CLAUDE_CONFIG_DIR", private.join("home/.claude"))
            // It would use a directory shared by all runs below `/tmp` otherwise.
            .env("CLAUDE_CODE_TMPDIR", private.join("tmp"))
            .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
            .env("DISABLE_AUTOUPDATER", "1");

        let cutoff =
            request.cutoff_guard.clone().unwrap_or_else(|| CutoffGuard::from_egress(effective_egress));
        let mut reader = Reader::new(secrets, started);
        let on_event = &mut *ctx.on_event;
        let mut on_stdout = |bytes: &[u8]| reader.push(bytes, on_event);
        let ran = ctx.started;
        // P0 #4: Revalidate egress grant AND stop_deadline IMMEDIATELY BEFORE releasing the start gate!
        let mut pre_release = || {
            if Instant::now() >= stop_deadline {
                return fail(
                    ErrorCode::ProcessTimeout,
                    "stop_deadline reached before claude start gate release",
                );
            }
            effective_egress.validate_for_launch_bound(
                request.attempt.as_ref(),
                request.model.as_deref(),
                request.accesses_buddy_private,
                now_wall_ms(),
            )?;
            ran.set(true);
            Ok(())
        };
        let cutoff_teardown = cutoff.clone();
        let mut on_cutoff = || {
            // P0 #4: Initiate cutoff asynchronously BEFORE `guard.stop_bounded` so a delayed
            // cutoff hook NEVER delays child kill or overruns `stop_deadline`!
            cutoff_teardown.trigger_async();
            Ok(())
        };
        let _turn = request.control.begin(Self::capabilities());
        let cancel_flag = ctx.cancel;
        let cutoff_poll = cutoff.clone();
        let mut on_poll = || {
            if cancel_flag.load(Ordering::SeqCst) || request.control.cancel_requested() {
                // P0 #4: Initiate host proxy cutoff asynchronously AT stop initiation!
                cutoff_poll.trigger_async();
                return true;
            }
            false
        };
        let effective_prompt = append_attachments_manifest(&request.prompt, &request.attachments);
        let hooks = Hooks {
            stdin: Some(effective_prompt.into_bytes()),
            cancel: Some(ctx.cancel),
            on_spawn: Some(&mut *ctx.on_spawn),
            pre_release_check: Some(&mut pre_release),
            on_cutoff: Some(&mut on_cutoff),
            on_stdout: Some(&mut on_stdout),
            on_poll: Some(&mut on_poll),
            stop_deadline: Some(stop_deadline),
            ..Hooks::default()
        };
        // Compute effective timeout AFTER `self.args(...)` (which may run `probe()`).
        let effective_timeout = stop_deadline.saturating_duration_since(Instant::now()).min(ctx.timeout);
        let out = supervisor::run_with_proof(
            cmd,
            Limits::new(effective_timeout, 16 * 1024 * 1024, 1024 * 1024),
            hooks,
        );
        // P0 #4: Bound cutoff completion strictly within the absolute `stop_deadline`!
        let cutoff_result = cutoff.trigger_bounded(stop_deadline);
        reader.finish(&mut *ctx.on_event);
        ctx.log.push_str(&reader.log.text);
        let out = request.control.supervised_result(out, &cutoff_result)?;
        let stderr = redact(&String::from_utf8_lossy(&out.stderr), secrets);
        if !stderr.trim().is_empty() {
            ctx.log.push_str(&format!("[stderr]\n{stderr}\n"));
        }
        // P0 #3 & P0 #4: Honest ADR-002 §2.4 exit proof — missing PID after spawn or unproven reap
        // is ALWAYS Unproven!
        let owner = fs::canonicalize(ctx.work)
            .unwrap_or_else(|_| ctx.work.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let effective_cutoff = out.cutoff_error.clone().map(Err).unwrap_or(cutoff_result);
        let exit_proof = match effective_cutoff {
            Ok(()) if out.reap_unproven => ProcessExitProof::Indeterminate {
                reason: "child teardown did not finish before stop_deadline".into(),
            },
            Ok(()) => {
                let recorded = out.root_pid.as_slice();
                let coverage = if !out.spawned {
                    DescendantCoverage::NeverSpawned
                } else if recorded.is_empty() {
                    DescendantCoverage::Unproven
                } else if cfg!(target_os = "macos") {
                    DescendantCoverage::MacOsSeatbeltTreeVerified {
                        pipes_cleanly_drained: !matches!(
                            out.termination,
                            Termination::Undrained | Termination::ReadError
                        ),
                    }
                } else {
                    DescendantCoverage::ProcessGroupOnly
                };
                let tree_proof =
                    process::prove_descendant_tree_exit(&owner, recorded, &[], coverage, true, stop_deadline);
                ProcessExitProof::from_supervised_termination(out.termination, tree_proof)
            }
            Err(reason) => {
                let proof = ProcessExitProof::Indeterminate {
                    reason: format!("proxy stream cutoff unproven: {reason}"),
                };
                request.control.set_exit_proof(proof);
                return fail(
                    ErrorCode::ProcessUnconfirmed,
                    format!("proxy stream cutoff unproven: {reason}"),
                );
            }
        };
        request.control.set_exit_proof(exit_proof.clone());
        if let ProcessExitProof::Indeterminate { reason } = &exit_proof {
            return fail(ErrorCode::ProcessUnconfirmed, reason.clone());
        }
        let out = out.completed("claude")?;
        let silent = out.stdout.is_empty();
        if let Some(e) =
            adapter::not_run(out.exit_code, &stderr, ErrorCode::ClaudeUnavailable).filter(|_| silent)
        {
            ran.set(false);
            return Err(e);
        }
        if out.exit_code != Some(0) {
            let reason = match &reader.last {
                Some(Last::Failed(why)) => why,
                _ => stderr.trim(),
            };
            return fail(
                ErrorCode::ClaudeFailed,
                format!("claude exited with {:?}: {}", out.exit_code, clip(reason, 600)),
            );
        }
        let mut result = reader.verdict()?;
        result.exit_proof = exit_proof;
        Ok(result)
    }
}

fn discover(home: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = home.map(|h| h.join(".local/bin/claude")).into_iter().collect();
    candidates.extend(["/opt/homebrew/bin/claude", "/usr/local/bin/claude"].map(PathBuf::from));
    candidates.extend(home.map(|h| h.join(".claude/local/claude")));
    if cfg!(windows) {
        candidates.extend(crate::adapter::windows_binary_candidates(
            "claude",
            env::var_os("LOCALAPPDATA").as_deref().map(Path::new),
            env::var_os("APPDATA").as_deref().map(Path::new),
            env::var_os("PATH").as_deref(),
        ));
    } else if let Some(path) = env::var_os("PATH") {
        candidates.extend(env::split_paths(&path).filter(|d| d.is_absolute()).map(|d| d.join("claude")));
    }
    candidates.into_iter().find(|p| adapter::is_executable(p))
}

/// The last thing that was reported about the turn.
enum Last {
    /// More work followed after the last result, or there was none yet.
    Working,
    Completed(AgentTurnResult),
    Failed(String),
}

/// Strict reader of the event stream. Everything it keeps or hands out has been redacted.
struct Reader<'a> {
    secrets: &'a [String],
    started: Instant,
    lines: Lines,
    log: Log<'a>,
    malformed: Option<String>,
    last: Option<Last>,
}

impl<'a> Reader<'a> {
    fn new(secrets: &'a [String], started: Instant) -> Self {
        Self {
            secrets,
            started,
            lines: Lines::default(),
            log: Log::new(secrets),
            malformed: None,
            last: None,
        }
    }

    fn push(&mut self, bytes: &[u8], on_event: &mut dyn FnMut(&StreamEvent)) {
        for line in self.lines.push(bytes) {
            self.line(&line, on_event);
        }
    }

    fn finish(&mut self, on_event: &mut dyn FnMut(&StreamEvent)) {
        let rest = self.lines.rest();
        self.line(&rest, on_event);
    }

    fn line(&mut self, raw: &[u8], on_event: &mut dyn FnMut(&StreamEvent)) {
        if raw.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let event = serde_json::from_slice::<Value>(raw).ok();
        let session =
            event.as_ref().and_then(|e| e.get("session_id")).and_then(Value::as_str).map(str::to_owned);
        // One that had to be redacted could not name the session any more.
        let session = session.filter(|s| redact(s, self.secrets) == *s);
        let event = event.map(|mut e| {
            redact_values(&mut e, self.secrets);
            e
        });
        let text = event.as_ref().map_or_else(|| String::from_utf8_lossy(raw).into_owned(), Value::to_string);
        self.log.line(&text);
        let Some((event, kind)) =
            event.as_ref().and_then(|e| e.get("type").and_then(Value::as_str).map(|t| (e, t.to_owned())))
        else {
            let text = redact(&text, self.secrets);
            self.malformed.get_or_insert_with(|| clip(&text, 120).to_owned());
            return;
        };
        let subtype = event.get("subtype").and_then(Value::as_str);
        match kind.as_str() {
            "result" => match outcome(event, subtype, session) {
                Some(last) => self.last = Some(last),
                // Stays a violation of the protocol, whatever follows.
                None => {
                    let text = redact(&text, self.secrets);
                    self.malformed.get_or_insert_with(|| clip(&text, 120).to_owned());
                }
            },
            "assistant" | "user" => self.last = Some(Last::Working),
            _ => {}
        }
        let event_type = subtype.map_or_else(|| kind.clone(), |s| format!("{kind}.{s}"));
        on_event(&StreamEvent {
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            event_type: clip(&event_type, 80).to_owned(),
            preview: preview(event, self.secrets),
        });
    }

    fn verdict(self) -> Result<AgentTurnResult> {
        if let Some(line) = &self.malformed {
            return fail(
                ErrorCode::ClaudeProtocol,
                format!("claude printed a line that is not a valid event: {line:?}"),
            );
        }
        match self.last {
            Some(Last::Completed(result)) => Ok(result),
            Some(Last::Failed(why)) => fail(ErrorCode::ClaudeFailed, why),
            _ => fail(ErrorCode::ClaudeProtocol, "claude exited without a final result event"),
        }
    }
}

/// Success has to be stated in both ways and come with the result's text; a missing field is
/// not taken for one. `None` for a success whose `result` is missing or not a string.
fn outcome(event: &Value, subtype: Option<&str>, session_id: Option<String>) -> Option<Last> {
    let text = event.get("result").and_then(Value::as_str).map(str::trim);
    if subtype == Some("success") && event.get("is_error") == Some(&Value::Bool(false)) {
        let summary = clip(text?, 4000).to_owned();
        return Some(Last::Completed(AgentTurnResult {
            summary,
            session_id,
            usage: None,
            exit_proof: ProcessExitProof::Indeterminate { reason: "unverified in unit reader".into() },
        }));
    }
    let text = text.filter(|t| !t.is_empty());
    let errors =
        event.get("errors").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    let why = text.map_or_else(|| errors.collect::<Vec<_>>().join("; "), str::to_owned);
    Some(Last::Failed(format!("{}: {}", subtype.unwrap_or("no result type"), clip(&why, 600))))
}

/// `event` holds redacted values already; the joined text is checked once more as a whole.
fn preview(event: &Value, secrets: &[String]) -> String {
    let blocks = event.pointer("/message/content").and_then(Value::as_array).into_iter().flatten();
    let mut parts: Vec<String> = blocks
        .filter_map(|b| match b.get("type").and_then(Value::as_str)? {
            "text" => b.get("text").and_then(Value::as_str).map(str::to_owned),
            "tool_use" => {
                let target =
                    ["file_path", "pattern", "path"].iter().find_map(|k| b.pointer(&format!("/input/{k}")));
                let name = b.get("name").and_then(Value::as_str).unwrap_or("tool");
                Some(format!("{name} {}", target.and_then(Value::as_str).unwrap_or("")))
            }
            other => Some(other.to_owned()),
        })
        .collect();
    parts.extend(
        ["result", "message"].iter().filter_map(|k| event.get(k).and_then(Value::as_str)).map(str::to_owned),
    );
    let line = redact(&parts.join(" ").replace('\n', " "), secrets);
    clip(line.trim(), 160).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DONE: &str =
        r#"{"type":"result","subtype":"success","is_error":false,"result":"fixed it","session_id":"s1"}"#;

    fn read(lines: &str) -> Result<AgentTurnResult> {
        let mut r = Reader::new(&[], Instant::now());
        for chunk in lines.as_bytes().chunks(7) {
            r.push(chunk, &mut |_| {});
        }
        r.finish(&mut |_| {});
        r.verdict()
    }

    #[test]
    fn only_a_final_successful_result_counts() {
        let ok = read(&format!("{{\"type\":\"system\",\"subtype\":\"init\"}}\n{DONE}")).unwrap();
        assert_eq!((ok.summary.as_str(), ok.session_id.as_deref()), ("fixed it", Some("s1")));
        read(&format!("{DONE}\n{{\"type\":\"system\",\"subtype\":\"note\"}}\n")).unwrap();

        let code = |s: &str| read(s).unwrap_err().code();
        assert_eq!(code(""), ErrorCode::ClaudeProtocol);
        assert_eq!(code(r#"{"type":"assistant"}"#), ErrorCode::ClaudeProtocol);
        assert_eq!(code(&format!("warning: x\n{DONE}")), ErrorCode::ClaudeProtocol);
        assert_eq!(code(&format!("{DONE}\n{{\"type\":\"resu")), ErrorCode::ClaudeProtocol);
        assert_eq!(code(&format!("{DONE}\n{{\"type\":\"assistant\"}}")), ErrorCode::ClaudeProtocol);
        // A success without its text is none, and a proper result afterwards does not mend it.
        for field in [
            "",
            r#","result":null"#,
            r#","result":42"#,
            r#","result":true"#,
            r#","result":["x"]"#,
            r#","result":{"text":"x"}"#,
        ] {
            let bad = format!(r#"{{"type":"result","subtype":"success","is_error":false{field}}}"#);
            assert_eq!(code(&bad), ErrorCode::ClaudeProtocol, "{bad}");
            assert_eq!(code(&format!("{bad}\n{DONE}")), ErrorCode::ClaudeProtocol, "{bad}");
        }
        for bad in [
            r#"{"type":"result","subtype":"success","is_error":true,"result":"no credit"}"#,
            r#"{"type":"result","subtype":"error_max_turns","is_error":false}"#,
            r#"{"type":"result","subtype":"success"}"#,
            r#"{"type":"result","is_error":false}"#,
        ] {
            assert_eq!(code(bad), ErrorCode::ClaudeFailed, "{bad}");
            assert_eq!(code(&format!("{DONE}\n{bad}")), ErrorCode::ClaudeFailed, "{bad}");
        }
    }

    #[test]
    fn arguments_leave_out_the_prompt_the_shell_and_every_bypass() {
        let adapter = ClaudeAdapter::new(ClaudeConfig {
            binary: Some("/nonexistent/claude".into()),
            ..Default::default()
        });
        let args = adapter.args(Some("m1"), None).unwrap();
        assert!(args.windows(2).any(|w| w == ["--permission-mode", "acceptEdits"]), "{args:?}");
        assert!(
            args.windows(2).any(|w| w == ["--tools", TOOLS])
                && !TOOLS.contains("Bash")
                && !TOOLS.contains("Task")
        );
        assert!(args.contains(&"--setting-sources=".into()) && args.contains(&"--model=m1".into()));
        assert!(!args.iter().any(|a| a.contains("danger") || a.contains("bypass") || a == "--restricted"));
    }

    #[test]
    fn logins_are_found_checked_and_never_shown() {
        let dir = tempfile::tempdir().unwrap();
        let login = |body: Value| {
            fs::write(dir.path().join(".credentials.json"), body.to_string()).unwrap();
            ClaudeAdapter::new(ClaudeConfig { auth_home: Some(dir.path().into()), ..Default::default() })
                .login(Duration::from_secs(60))
        };
        let far = u64::MAX / 2;
        let l = login(
            json!({"claudeAiOauth": {"accessToken": "ACCESS-1", "refreshToken": "REFRESH-1", "expiresAt": far}}),
        );
        let l = l.unwrap();
        assert_eq!((l.name, l.value.as_str()), ("CLAUDE_CODE_OAUTH_TOKEN", "ACCESS-1"));
        assert_eq!(l.secrets, ["ACCESS-1", "REFRESH-1"]);
        for bad in [
            json!({}),
            json!({"claudeAiOauth": {"accessToken": ""}}),
            json!({"claudeAiOauth": {"accessToken": "A", "expiresAt": 5}}),
        ] {
            assert_eq!(login(bad).err().unwrap().code(), ErrorCode::ClaudeAuth);
        }
        let config = ClaudeConfig {
            api_key: Some("KEY-VALUE".into()),
            oauth_token: Some("TOKEN-VALUE".into()),
            ..Default::default()
        };
        let shown = format!("{config:?}");
        assert!(!shown.contains("KEY-VALUE") && !shown.contains("TOKEN-VALUE"));
        assert_eq!(ClaudeAdapter::new(config).login(Duration::ZERO).unwrap().name, "ANTHROPIC_API_KEY");
    }

    #[tokio::test]
    async fn claude_brokered_strict_injects_zero_api_key_and_sanitizes_tool_env() {
        use std::collections::BTreeSet;
        use wovra_proxy::{
            AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
            StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
        };

        let mut vault = CredentialVault::new();
        vault.insert(
            "anthropic",
            ProviderAuth::AnthropicApiKey(SecretString::new("sk-ant-REAL-SECRET-KEY-8888")),
        );
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "api.anthropic.com".into(),
        };
        let handle =
            StrictBrokerProxy::start_loopback(StrictBrokerConfig::new(vault, upstream)).await.unwrap();
        let allowed_models: BTreeSet<String> = ["claude-sonnet-4-5".to_owned()].into_iter().collect();
        let channel_token = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-claude-1".into(),
                workspace_id: "ws-1".into(),
                provider_id: "anthropic".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models: allowed_models.clone(),
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        let raw_channel = channel_token.expose_channel_token().to_owned();
        let egress = EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), channel_token);

        // Even if legacy ClaudeConfig carried api_key, BrokeredStrict MUST NEVER inject it!
        let adapter = ClaudeAdapter::with_egress(
            ClaudeConfig { api_key: Some("sk-ant-LEGACY-MUST-NOT-LEAK".into()), ..Default::default() },
            egress.clone(),
        );
        let attempt = AttemptIdentity {
            task_id: "task-claude-broker".into(),
            attempt_id: "att-claude-1".into(),
            fence: 1,
        };
        let prepared =
            adapter.prepare_egress_env(&egress, Some(&attempt), Some("claude-sonnet-4-5"), true).unwrap();
        assert!(!prepared.env_vars.iter().any(|(k, _)| {
            k == "ANTHROPIC_API_KEY" || k == "OPENAI_API_KEY" || k == "CLAUDE_CODE_OAUTH_TOKEN"
        }));
        assert!(!prepared.env_vars.iter().any(|(_, v)| v.contains("sk-ant-")));
        assert!(prepared.env_vars.iter().any(|(k, v)| k == "WOVRA_ATTEMPT_TOKEN" && v == &raw_channel));
        assert!(
            prepared
                .env_vars
                .iter()
                .any(|(k, v)| k == "ANTHROPIC_BASE_URL" && v.starts_with("http://127.0.0.1:"))
        );
        assert_eq!(prepared.secrets, vec![raw_channel]);

        // SanitizedToolEnv strips all proxy auth before any child tool process runs.
        let sanitized = SanitizedToolEnv::sanitize_map(prepared.env_vars);
        assert!(sanitized.is_empty(), "all proxy endpoint/token vars must be stripped: {sanitized:?}");
        handle.shutdown();
    }

    #[test]
    fn claude_scoped_egress_subscription_requires_non_forgeable_grant_and_bans_buddy_private() {
        use crate::adapter::VerifiedSubscriptionGrant;
        use std::sync::{
            Arc, RwLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        };
        use wovra_proxy::{
            BrokerEndpoint, MonotonicClock, PresenceLease, StrippedAccessToken, SubscriptionAuthGate,
            TaskOperatorConfirmation, WorkspaceSensitivity,
        };

        struct ManualClock(AtomicU64);
        impl MonotonicClock for ManualClock {
            fn now_mono_ms(&self) -> u64 {
                self.0.load(Ordering::SeqCst)
            }
        }

        let endpoint = BrokerEndpoint::Loopback("127.0.0.1:43211".parse().unwrap());
        let stripped = StrippedAccessToken::from_claude_credentials_json(
            r#"{"claudeAiOauth":{"accessToken":"claude-sub-access-777","refreshToken":"claude-refresh-NEVER","expiresAt":9999999999999}}"#,
            1_000,
        )
        .unwrap();

        let attempt = AttemptIdentity {
            task_id: "task-claude-1".into(),
            attempt_id: "att-claude-sub-1".into(),
            fence: 1,
        };
        let auth_private_flag = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(ManualClock(AtomicU64::new(1_000)));
        let mut gate = SubscriptionAuthGate::new("ws-std", "task-claude-1", WorkspaceSensitivity::Standard);
        gate.workspace_subscription_enabled = true;
        gate.confirmation = Some(TaskOperatorConfirmation::create("ws-std", "task-claude-1", "alice", 100));
        gate.presence_lease = Some(PresenceLease {
            lease_id: "lease-c1".into(),
            expires_at_mono_ms: 5_000,
            screen_locked: false,
            online: true,
        });
        let gate_arc = Arc::new(RwLock::new(gate));
        let grant = VerifiedSubscriptionGrant::mint(
            Arc::clone(&gate_arc),
            clock,
            &attempt,
            &stripped,
            1_000,
            Arc::clone(&auth_private_flag),
        )
        .unwrap();

        let adapter = ClaudeAdapter::new(ClaudeConfig::default());
        let verified = EgressLaunchConfig::ScopedEgressSubscription {
            connect_proxy_endpoint: endpoint,
            stripped_access_token: stripped,
            grant,
            cutoff_hook: None,
        };
        // U2xU3 ban on BuddyPrivate!
        assert_eq!(
            adapter.prepare_egress_env(&verified, Some(&attempt), None, true).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
        // Authoritative private-memory flag flip AFTER minting MUST fail-closed!
        auth_private_flag.store(true, Ordering::SeqCst);
        assert_eq!(
            adapter.prepare_egress_env(&verified, Some(&attempt), None, false).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
        auth_private_flag.store(false, Ordering::SeqCst);

        let prepared = adapter.prepare_egress_env(&verified, Some(&attempt), None, false).unwrap();
        assert!(!prepared.env_vars.iter().any(|(k, _)| k == "ANTHROPIC_API_KEY" || k == "OPENAI_API_KEY"));
        assert!(!prepared.env_vars.iter().any(|(_, v)| v.contains("claude-refresh-NEVER")));
        assert!(
            prepared
                .env_vars
                .iter()
                .any(|(k, v)| k == "CLAUDE_CODE_OAUTH_TOKEN" && v == "claude-sub-access-777")
        );
        assert!(prepared.env_vars.iter().any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:43211"));

        // Live revocation AFTER minting MUST fail-closed at launch!
        gate_arc.write().unwrap().revoked = true;
        assert_eq!(
            adapter.prepare_egress_env(&verified, Some(&attempt), None, false).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
    }
}
