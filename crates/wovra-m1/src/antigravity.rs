//! Google Antigravity CLI (`agy --print --output-format stream-json`) adapter.
//!
//! Runs `agy` inside [`AgentBox`] with an isolated private `HOME`/`TMPDIR`,
//! credential-zero [`EgressLaunchConfig`] (`BrokeredStrict` or `ScopedEgressSubscription`),
//! strict secret redaction, stop-line [`CutoffGuard`], and honest [`ProcessExitProof`].

use crate::{
    adapter::{
        self, AdapterInfo, AgentAdapter, AgentEngineKind, AgentTurnRequest, AgentTurnResult,
        AttachmentRef, AttemptIdentity, CutoffGuard, EgressLaunchConfig, EngineCapabilities, Lines, Log,
        NormalizedUsageRecord, NormalizedUsageSummary, SanitizedToolEnv, UpstreamUsageSource,
        UsageAccumulator, append_attachments_manifest, normalize_upstream_usage,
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

/// Optional safety flags supported by `agy` CLI versions that advertise them in `--help`.
const OPTIONAL_FLAGS: &[(&str, Option<&str>)] =
    &[("--no-server", None), ("--disable-slash-commands", None), ("--sandbox", None)];

/// Configuration for [`AntigravityAdapter`].
#[derive(Clone, Default)]
pub struct AntigravityConfig {
    /// Overrides discovery (`WOVRA_AGY_BIN`).
    pub binary: Option<PathBuf>,
    /// Directory holding CLI settings/state (`~/.gemini/antigravity-cli`).
    pub config_dir: Option<PathBuf>,
}

impl fmt::Debug for AntigravityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AntigravityConfig")
            .field("binary", &self.binary)
            .field("config_dir", &self.config_dir)
            .finish()
    }
}

impl AntigravityConfig {
    pub(crate) fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Self {
        Self {
            binary: var("WOVRA_AGY_BIN").map(Into::into),
            config_dir: var("ANTIGRAVITY_CONFIG_DIR").map(Into::into),
        }
    }
}

/// Prepared environment & secret redaction set for an `agy` launch.
#[derive(Clone)]
pub struct PreparedAntigravityEnv {
    pub env_vars: Vec<(String, String)>,
    pub local_ports: Vec<u16>,
    pub secrets: Vec<String>,
}

impl fmt::Debug for PreparedAntigravityEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        adapter::debug_prepared_env(
            f,
            "PreparedAntigravityEnv",
            &self.env_vars,
            &self.local_ports,
            &self.secrets,
        )
    }
}

#[derive(Default)]
struct Probe {
    version: Option<String>,
    help: String,
}

pub struct AntigravityAdapter {
    binary: Option<PathBuf>,
    #[allow(dead_code)]
    config: AntigravityConfig,
    egress: Option<EgressLaunchConfig>,
    attempt_egress: bool,
    probe: OnceLock<Probe>,
}

impl AntigravityAdapter {
    /// Explicit binary always wins; never silently falls back to another executable.
    pub fn new(mut config: AntigravityConfig) -> Self {
        let home = crate::util::user_home_dir();
        let binary = config.binary.clone().or_else(|| discover(home.as_deref()));
        config.config_dir =
            config.config_dir.or_else(|| home.map(|h| h.join(".gemini").join("antigravity-cli")));
        Self { binary, config, egress: None, attempt_egress: false, probe: OnceLock::new() }
    }

    pub fn with_egress(config: AntigravityConfig, egress: EgressLaunchConfig) -> Self {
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

    pub fn sanitized_tool_env(home_dir: &Path, tmp_dir: &Path) -> SanitizedToolEnv {
        SanitizedToolEnv::new(home_dir, tmp_dir)
    }

    /// Prepares the credential-zero environment variables for `agy` under an [`EgressLaunchConfig`].
    pub fn prepare_egress_env(
        &self,
        egress: &EgressLaunchConfig,
        attempt: Option<&AttemptIdentity>,
        requested_model: Option<&str>,
        accesses_buddy_private: bool,
    ) -> Result<PreparedAntigravityEnv> {
        egress.validate_for_launch_bound(attempt, requested_model, accesses_buddy_private, now_wall_ms())?;
        match egress {
            EgressLaunchConfig::BrokeredStrict { proxy_endpoint, ephemeral_channel_token, .. } => {
                let url = EgressLaunchConfig::endpoint_url(proxy_endpoint);
                let token = ephemeral_channel_token.expose_channel_token().to_owned();
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut env_vars =
                    vec![("WOVRA_PROXY_URL".into(), url), ("WOVRA_ATTEMPT_TOKEN".into(), token.clone())];
                #[cfg(unix)]
                if let wovra_proxy::BrokerEndpoint::UnixSocket(sock) = proxy_endpoint {
                    env_vars.push(("WOVRA_PROXY_SOCKET".into(), sock.display().to_string()));
                }
                Ok(PreparedAntigravityEnv {
                    env_vars,
                    local_ports: egress.local_ports(),
                    secrets: vec![token],
                })
            }
            EgressLaunchConfig::ScopedEgressSubscription {
                connect_proxy_endpoint,
                stripped_access_token,
                ..
            } => {
                let url = EgressLaunchConfig::endpoint_url(connect_proxy_endpoint);
                let (env_var, token_val) = stripped_access_token.env_pair();
                Ok(PreparedAntigravityEnv {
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
            EgressLaunchConfig::TestFake { .. } => Ok(PreparedAntigravityEnv {
                env_vars: vec![("WOVRA_TEST_FAKE_AGY".into(), "1".into())],
                local_ports: Vec::new(),
                secrets: Vec::new(),
            }),
        }
    }

    fn usable_binary(&self) -> Result<&Path> {
        match self.binary.as_deref() {
            Some(b) if adapter::is_executable(b) => Ok(b),
            Some(b) => {
                fail(ErrorCode::AntigravityUnavailable, format!("{} is not an executable file", b.display()))
            }
            None => fail(
                ErrorCode::AntigravityUnavailable,
                "agy binary not found; set WOVRA_AGY_BIN or install Google Antigravity CLI",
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
                let out = supervisor::run(cmd, limits, Hooks::default()).ok()?.completed("agy").ok()?;
                let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                (out.exit_code == Some(0) && !text.is_empty()).then_some(text)
            };
            let version = ask("--version").map(|v| clip(&v, 200).to_owned());
            Probe { help: version.as_ref().and_then(|_| ask("--help")).unwrap_or_default(), version }
        })
    }

    pub fn capabilities() -> EngineCapabilities {
        EngineCapabilities {
            resume: false,
            cancel: true,
            steer: false,
            streaming: true,
            protocol_version: "agy-stream-json".into(),
        }
    }

    fn ready(&self) -> Result<()> {
        self.usable_binary()?;
        if !isolation::available() {
            return fail(
                ErrorCode::IsolationUnavailable,
                "no verified sandbox for Antigravity CLI on this platform",
            );
        }
        match &self.egress {
            Some(egress) => {
                #[cfg(any(test, feature = "test-fixtures"))]
                if matches!(egress, EgressLaunchConfig::TestFake { .. }) {
                    return Ok(());
                }
                egress.validate_static_readiness()
            }
            None if self.attempt_egress => Ok(()),
            None => {
                #[cfg(any(test, feature = "test-fixtures"))]
                {
                    Ok(())
                }
                #[cfg(not(any(test, feature = "test-fixtures")))]
                {
                    fail(ErrorCode::PolicyDenied, "Antigravity requires an authorized EgressLaunchConfig")
                }
            }
        }
    }

    /// Builds `agy` non-interactive print arguments. Prompt travels via stdin.
    pub fn build_args(&self, model: Option<&str>, effort: Option<&str>) -> Vec<String> {
        self.build_args_with_attachments(model, effort, &[])
    }

    /// Builds `agy` non-interactive print arguments, passing `--image <path>` when supported.
    pub fn build_args_with_attachments(
        &self,
        model: Option<&str>,
        effort: Option<&str>,
        attachments: &[AttachmentRef],
    ) -> Vec<String> {
        self.build_args_with_help(&self.probe().help, model, effort, attachments)
    }

    pub(crate) fn build_args_with_help(
        &self,
        help: &str,
        model: Option<&str>,
        effort: Option<&str>,
        attachments: &[AttachmentRef],
    ) -> Vec<String> {
        let mut args: Vec<String> =
            ["--print", "--output-format", "stream-json", "--mode", "accept-edits"].map(String::from).into();

        let has_flag = |flag: &str| help.split(|c: char| c.is_whitespace() || c == ',').any(|w| w == flag);
        for (option, value) in OPTIONAL_FLAGS {
            if has_flag(option) {
                args.push((*option).into());
                args.extend(value.map(String::from));
            }
        }
        if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--model".into());
            args.push(m.into());
        }
        if let Some(e) = effort.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--effort".into());
            args.push(e.into());
        }
        if has_flag("--image") {
            for att in attachments {
                if att.is_image {
                    args.push("--image".into());
                    args.push(att.path.display().to_string());
                }
            }
        }
        args
    }
}

impl AgentAdapter for AntigravityAdapter {
    fn kind(&self) -> AgentEngineKind {
        AgentEngineKind::Antigravity
    }

    fn info(&self) -> AdapterInfo {
        let version = self.probe().version.clone();
        let ready = self.ready().and_then(|()| match version {
            Some(_) => Ok(()),
            None => fail(ErrorCode::AntigravityUnavailable, "the agy program does not report a version"),
        });
        adapter::describe(self.kind(), self.binary.as_deref(), version, Self::capabilities(), ready)
    }

    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult> {
        if request.resume_session.is_some() {
            return Err(M1Error::capability_unsupported("resume"));
        }
        let started = Instant::now();
        let stop_deadline =
            request.stop_deadline.map_or(started + ctx.timeout, |dl| dl.min(started + ctx.timeout));
        if Instant::now() >= stop_deadline {
            return fail(ErrorCode::ProcessTimeout, "stop_deadline already expired before agy launch");
        }
        let binary = self.usable_binary()?;
        let Some(effective_egress) = request.egress.as_ref().or(self.egress.as_ref()) else {
            return fail(
                ErrorCode::PolicyDenied,
                "Antigravity launch refused: missing authorized EgressLaunchConfig",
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
        .command(self.build_args_with_attachments(
            request.model.as_deref(),
            request.effort.as_deref(),
            &request.attachments,
        ))?;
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
        cmd.env("ANTIGRAVITY_CONFIG_DIR", private.join("home/.gemini/antigravity-cli"));

        let cutoff =
            request.cutoff_guard.clone().unwrap_or_else(|| CutoffGuard::from_egress(effective_egress));
        let mut reader = AgyReader::new(secrets, started);
        let on_event = &mut *ctx.on_event;
        let mut on_stdout = |bytes: &[u8]| reader.push(bytes, on_event);
        let ran = ctx.started;
        let mut pre_release = || {
            if Instant::now() >= stop_deadline {
                return fail(
                    ErrorCode::ProcessTimeout,
                    "stop_deadline reached before agy start gate release",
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
            cutoff_teardown.trigger_async();
            Ok(())
        };
        let _turn = request.control.begin(Self::capabilities());
        let cancel_flag = ctx.cancel;
        let cutoff_poll = cutoff.clone();
        let mut on_poll = || {
            if cancel_flag.load(Ordering::SeqCst) || request.control.cancel_requested() {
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
        let effective_timeout = stop_deadline.saturating_duration_since(Instant::now()).min(ctx.timeout);
        let out = supervisor::run_with_proof(
            cmd,
            Limits::new(effective_timeout, 16 * 1024 * 1024, 1024 * 1024),
            hooks,
        );
        let cutoff_result = cutoff.trigger_bounded(stop_deadline);
        reader.finish(&mut *ctx.on_event);
        ctx.log.push_str(&reader.log.text);
        // What was used counts whether the turn succeeds or not.
        request.control.set_usage_summary(reader.usage_summary());
        let out = request.control.supervised_result(out, &cutoff_result)?;
        let stderr = redact(&String::from_utf8_lossy(&out.stderr), secrets);
        if !stderr.trim().is_empty() {
            ctx.log.push_str(&format!("[stderr]\n{stderr}\n"));
        }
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
        let out = out.completed("agy")?;
        let silent = out.stdout.is_empty();
        if let Some(e) =
            adapter::not_run(out.exit_code, &stderr, ErrorCode::AntigravityUnavailable).filter(|_| silent)
        {
            ran.set(false);
            return Err(e);
        }
        if out.exit_code != Some(0) {
            let reason = match &reader.last {
                Some(AgyLast::Failed(why)) => why,
                _ => stderr.trim(),
            };
            return fail(
                ErrorCode::AntigravityFailed,
                format!("agy exited with {:?}: {}", out.exit_code, clip(reason, 600)),
            );
        }
        let mut result = reader.verdict()?;
        result.exit_proof = exit_proof;
        Ok(result)
    }
}

pub(crate) fn discover(home: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = home.map(|h| h.join(".local/bin/agy")).into_iter().collect();
    candidates.extend(["/opt/homebrew/bin/agy", "/usr/local/bin/agy"].map(PathBuf::from));
    if cfg!(windows) {
        candidates.extend(crate::adapter::windows_binary_candidates(
            "agy",
            env::var_os("LOCALAPPDATA").as_deref().map(Path::new),
            env::var_os("APPDATA").as_deref().map(Path::new),
            env::var_os("PATH").as_deref(),
        ));
    } else if let Some(path) = env::var_os("PATH") {
        candidates.extend(env::split_paths(&path).filter(|d| d.is_absolute()).map(|d| d.join("agy")));
    }
    candidates.into_iter().find(|p| adapter::is_executable(p))
}

enum AgyLast {
    Working,
    Completed { summary: String, session_id: Option<String>, usage: Option<NormalizedUsageSummary> },
    Failed(String),
}

/// Input and output tokens of one report.
type TokenCounts = (Option<u64>, Option<u64>);

/// Usage reports of one turn. Steps are added up. The closing report may be another step or
/// already the total of the turn: one that covers all steps so far replaces their sum, a
/// smaller one is added. Neither way undercounts, and the result never claims to be exact.
#[derive(Default)]
struct AgyUsage {
    steps: Vec<TokenCounts>,
    closing: Option<TokenCounts>,
    incomplete: bool,
    mixed: bool,
}

impl AgyUsage {
    fn record(&mut self, payload: &Value, closes_turn: bool) {
        let source = UpstreamUsageSource::AntigravityCli { session_id: String::new() };
        let r = NormalizedUsageRecord::from_acp_json(&source, Some(payload), false);
        if r.missing_report {
            self.incomplete = true;
        } else if closes_turn {
            self.closing = Some((r.input_tokens, r.output_tokens));
        } else {
            self.steps.push((r.input_tokens, r.output_tokens));
        }
    }

    fn summary(&self, conversation: &str) -> Option<NormalizedUsageSummary> {
        if self.steps.is_empty() && self.closing.is_none() && !self.incomplete {
            return None;
        }
        let mut total = UsageAccumulator::new(UpstreamUsageSource::AntigravityCli {
            session_id: conversation.to_owned(),
        });
        let sum = |pick: fn(&TokenCounts) -> Option<u64>| {
            self.steps
                .iter()
                .filter_map(pick)
                .fold(None, |acc: Option<u64>, n| Some(acc.unwrap_or(0).saturating_add(n)))
        };
        let settle = |steps: Option<u64>, closing: Option<u64>| match (steps, closing) {
            (Some(s), Some(c)) if c < s => Some(s.saturating_add(c)),
            (s, c) => c.or(s),
        };
        let (closing_in, closing_out) = self.closing.unwrap_or_default();
        let (input, output) = (settle(sum(|r| r.0), closing_in), settle(sum(|r| r.1), closing_out));
        total.record(normalize_upstream_usage(
            &UpstreamUsageSource::AntigravityCli { session_id: conversation.to_owned() },
            input,
            output,
            false,
            false,
        ));
        let mut out = total.finish();
        out.report_count =
            u32::try_from(self.steps.len() + usize::from(self.closing.is_some())).unwrap_or(u32::MAX);
        out.missing_report |= self.incomplete || self.mixed;
        Some(out)
    }
}

struct AgyReader<'a> {
    secrets: &'a [String],
    started: Instant,
    lines: Lines,
    log: Log<'a>,
    malformed: Option<String>,
    last: Option<AgyLast>,
    accumulated_text: String,
    session_id: Option<String>,
    usage: AgyUsage,
}

impl<'a> AgyReader<'a> {
    fn new(secrets: &'a [String], started: Instant) -> Self {
        Self {
            secrets,
            started,
            lines: Lines::default(),
            log: Log::new(secrets),
            malformed: None,
            last: None,
            accumulated_text: String::new(),
            session_id: None,
            usage: AgyUsage::default(),
        }
    }

    /// Every event repeats the conversation it belongs to. Only the first one names the scope;
    /// what was reported before and after it stays counted.
    fn bind_conversation(&mut self, conversation: &str) {
        match &self.session_id {
            None => self.session_id = Some(conversation.to_owned()),
            Some(known) if known == conversation => {}
            // One turn runs in one conversation. Its usage cannot be told apart from another's.
            Some(_) => self.usage.mixed = true,
        }
    }

    fn usage_summary(&self) -> Option<NormalizedUsageSummary> {
        self.usage.summary(self.session_id.as_deref().unwrap_or("pending"))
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
        let parsed = serde_json::from_slice::<Value>(raw).ok();
        let Some(mut event) = parsed else {
            let clean = redact(&String::from_utf8_lossy(raw), self.secrets);
            self.log.line(&clean);
            if self.malformed.is_none() {
                self.malformed = Some(clip(&clean, 200).to_owned());
            }
            return;
        };

        redact_values(&mut event, self.secrets);
        if let Some(conv) = event
            .get("conversation_id")
            .or_else(|| event.get("session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.bind_conversation(conv);
        }
        let status = event.get("status").and_then(Value::as_str).unwrap_or("").to_owned();
        let closes_turn = event.get("type").and_then(Value::as_str) == Some("result")
            || ["SUCCESS", "ERROR", "FAILED"].iter().any(|s| status.eq_ignore_ascii_case(s));
        if let Some(usage_val) = event.get("usage").filter(|u| u.is_object()) {
            self.usage.record(usage_val, closes_turn);
        }

        let serialized = event.to_string();
        self.log.line(&serialized);

        let kind = event
            .get("type")
            .and_then(Value::as_str)
            .or_else(|| event.get("status").and_then(Value::as_str))
            .unwrap_or("event");
        let text_chunk = event
            .get("response")
            .or_else(|| event.get("result"))
            .or_else(|| event.get("delta"))
            .or_else(|| event.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !text_chunk.is_empty() && !matches!(kind, "result" | "SUCCESS") {
            self.accumulated_text.push_str(text_chunk);
        }
        let preview = if !text_chunk.is_empty() {
            clip(text_chunk, 200).to_owned()
        } else {
            clip(&serialized, 200).to_owned()
        };
        on_event(&StreamEvent {
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            event_type: kind.to_owned(),
            preview,
        });

        let is_error = event.get("is_error").and_then(Value::as_bool).unwrap_or(false)
            || status.eq_ignore_ascii_case("ERROR")
            || status.eq_ignore_ascii_case("FAILED")
            || kind == "error";
        if is_error {
            let why = event
                .get("error")
                .and_then(Value::as_str)
                .or_else(|| event.get("message").and_then(Value::as_str))
                .or_else(|| event.get("result").and_then(Value::as_str))
                .unwrap_or("agy reported an error");
            self.last = Some(AgyLast::Failed(clip(why, 600).to_owned()));
            return;
        }

        if status.eq_ignore_ascii_case("SUCCESS") || kind == "result" {
            let summary =
                if !text_chunk.is_empty() { text_chunk.to_owned() } else { self.accumulated_text.clone() };
            let usage = self.usage_summary();
            self.last = Some(AgyLast::Completed { summary, session_id: self.session_id.clone(), usage });
        } else {
            self.last = Some(AgyLast::Working);
        }
    }

    fn verdict(&self) -> Result<AgentTurnResult> {
        if let Some(bad) = &self.malformed {
            return fail(ErrorCode::AntigravityProtocol, format!("malformed agy stream-json line: {bad}"));
        }
        match &self.last {
            Some(AgyLast::Completed { summary, session_id, usage }) => Ok(AgentTurnResult {
                summary: summary.clone(),
                session_id: session_id.clone(),
                usage: usage.clone(),
                exit_proof: ProcessExitProof::Stopped,
            }),
            Some(AgyLast::Failed(why)) => fail(ErrorCode::AntigravityFailed, why.clone()),
            Some(AgyLast::Working) | None => {
                fail(ErrorCode::ProcessStream, "agy stream ended without a completed result event")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{BrokerEndpoint, MonotonicClock, ProxyCutoffHook, StrippedAccessToken};
    use std::{
        collections::BTreeSet,
        sync::{Arc, RwLock, atomic::AtomicBool},
    };
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, PresenceLease, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, SubscriptionAuthGate, UpstreamTarget, WorkspaceSensitivity,
    };

    #[test]
    fn agy_reader_parses_stream_json_redacts_secrets_and_extracts_usage() {
        let secrets = vec!["super-secret-agy-token".to_owned()];
        let mut reader = AgyReader::new(&secrets, Instant::now());
        let mut events = Vec::new();
        let line1 = br#"{"type":"delta","delta":"Working with super-secret-agy-token...","conversation_id":"conv-1"}"#;
        let line2 = br#"{"conversation_id":"conv-1","status":"SUCCESS","response":"Done cleanly","usage":{"input_tokens":140,"output_tokens":35}}"#;
        reader.push(line1, &mut |e| events.push(e.clone()));
        reader.push(b"\n", &mut |e| events.push(e.clone()));
        reader.push(line2, &mut |e| events.push(e.clone()));
        reader.finish(&mut |e| events.push(e.clone()));

        let res = reader.verdict().unwrap();
        assert_eq!(res.summary, "Done cleanly");
        assert_eq!(res.session_id.as_deref(), Some("conv-1"));
        assert!(!reader.log.text.contains("super-secret-agy-token"));
        assert_eq!(events.len(), 2);
        let usage = res.usage.unwrap();
        assert_eq!(usage.total_input_tokens, Some(140));
        assert_eq!(usage.total_output_tokens, Some(35));
    }

    fn read(lines: &[&str]) -> (Option<NormalizedUsageSummary>, Result<AgentTurnResult>) {
        let mut reader = AgyReader::new(&[], Instant::now());
        for l in lines {
            reader.push(format!("{l}\n").as_bytes(), &mut |_| {});
        }
        reader.finish(&mut |_| {});
        (reader.usage_summary(), reader.verdict())
    }

    #[test]
    fn repeated_conversation_ids_keep_earlier_usage_and_never_claim_exactness() {
        // Steps before the conversation is known, and every event repeating its ID.
        let (usage, turn) = read(&[
            r#"{"type":"delta","delta":"a","usage":{"input_tokens":10,"output_tokens":2}}"#,
            r#"{"type":"delta","delta":"b","conversation_id":"c1","usage":{"input_tokens":20,"output_tokens":3}}"#,
            r#"{"type":"delta","delta":"c","conversation_id":"c1","usage":{"input_tokens":30,"output_tokens":4}}"#,
            r#"{"conversation_id":"c1","status":"SUCCESS","response":"ok","usage":{"input_tokens":5,"output_tokens":1}}"#,
        ]);
        let usage = usage.unwrap();
        assert_eq!((usage.total_input_tokens, usage.total_output_tokens), (Some(65), Some(10)));
        assert_eq!(usage.report_count, 4);
        assert_eq!(usage.usage_scope_id, "antigravity:session:c1");
        assert_eq!(usage.certainty, crate::adapter::BudgetCertainty::ApproximateNoHardBudget);
        assert!(usage.allows_unattended_hard_budget(crate::adapter::EgressProfile::BrokeredStrict).is_err());
        assert_eq!(turn.unwrap().usage, Some(usage));
    }

    #[test]
    fn a_closing_total_replaces_the_steps_it_covers() {
        let (usage, _) = read(&[
            r#"{"type":"delta","conversation_id":"c1","usage":{"input_tokens":100,"output_tokens":10}}"#,
            r#"{"type":"delta","conversation_id":"c1","usage":{"input_tokens":50,"output_tokens":5}}"#,
            r#"{"type":"result","conversation_id":"c1","status":"SUCCESS","result":"ok","usage":{"input_tokens":150,"output_tokens":15}}"#,
        ]);
        let usage = usage.unwrap();
        assert_eq!((usage.total_input_tokens, usage.total_output_tokens), (Some(150), Some(15)));
    }

    #[test]
    fn a_failed_or_cut_off_turn_still_reports_what_it_used() {
        let (usage, turn) = read(&[
            r#"{"type":"delta","conversation_id":"c1","usage":{"input_tokens":7,"output_tokens":1}}"#,
            r#"{"conversation_id":"c1","status":"ERROR","error":"quota","usage":{"input_tokens":9,"output_tokens":2}}"#,
        ]);
        assert_eq!(turn.unwrap_err().code(), ErrorCode::AntigravityFailed);
        let usage = usage.unwrap();
        assert_eq!((usage.total_input_tokens, usage.total_output_tokens), (Some(9), Some(2)));
        let (usage, turn) = read(&[
            r#"{"type":"delta","conversation_id":"c1","usage":{"input_tokens":7,"output_tokens":1}}"#,
        ]);
        assert!(turn.is_err());
        assert_eq!(usage.unwrap().total_input_tokens, Some(7));
        assert!(read(&[r#"{"type":"delta","conversation_id":"c1"}"#]).0.is_none());
    }

    #[test]
    fn debug_output_of_a_prepared_launch_names_variables_but_no_values() {
        let env = PreparedAntigravityEnv {
            env_vars: vec![("AGY_ACCESS_TOKEN".into(), "tok-very-secret".into())],
            local_ports: vec![4242],
            secrets: vec!["tok-very-secret".into()],
        };
        let shown = format!("{env:?} {env:#?}");
        assert!(shown.contains("AGY_ACCESS_TOKEN") && shown.contains("4242"));
        assert!(!shown.contains("tok-very-secret"), "{shown}");
    }

    #[test]
    fn agy_prepare_egress_env_enforces_brokered_and_u2xu3_private_memory_ban() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let adapter = AntigravityAdapter::new(AntigravityConfig::default());
        let attempt = AttemptIdentity { task_id: "t1".into(), attempt_id: "a1".into(), fence: 7 };

        let mut vault = CredentialVault::default();
        vault.insert("google", ProviderAuth::Bearer(SecretString::new("real-google-secret-9999")));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "antigravity.google".into(),
        };
        let handle =
            rt.block_on(StrictBrokerProxy::start_loopback(StrictBrokerConfig::new(vault, upstream))).unwrap();
        let allowed_models: BTreeSet<String> = ["gemini-4-neon-high".to_owned()].into_iter().collect();
        let chan = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "a1".into(),
                workspace_id: "ws-std".into(),
                provider_id: "google".into(),
                fence: 7,
                policy_generation: 1,
                allowed_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        let strict = EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), chan);
        let env =
            adapter.prepare_egress_env(&strict, Some(&attempt), Some("gemini-4-neon-high"), true).unwrap();
        assert!(env.env_vars.iter().any(|(k, _)| k == "WOVRA_PROXY_URL"));
        assert!(env.env_vars.iter().any(|(k, _)| k == "WOVRA_ATTEMPT_TOKEN"));
        assert!(!env.env_vars.iter().any(|(_, v)| v.contains("real-google-secret-9999")));
        handle.shutdown();

        // Subscription mode MUST refuse BuddyPrivate memory (U2xU3 hard ban).
        let now_wall = now_wall_ms();
        let clock: Arc<dyn MonotonicClock> = Arc::new(crate::adapter::SystemMonotonicClock::new());
        let now_mono = clock.now_mono_ms();
        let lease = PresenceLease {
            lease_id: "lease-1".into(),
            expires_at_mono_ms: now_mono + 60_000,
            screen_locked: false,
            online: true,
        };
        let gate = SubscriptionAuthGate::for_smooth_attended_task(
            "ws-std",
            "t1",
            "op-1",
            lease,
            now_wall,
            now_mono,
            WorkspaceSensitivity::Standard,
        )
        .unwrap();
        let token =
            StrippedAccessToken::from_antigravity_token("short-lived-agy-tok", now_wall + 60_000, now_wall)
                .unwrap();
        let grant = crate::adapter::VerifiedSubscriptionGrant::mint(
            Arc::new(RwLock::new(gate)),
            clock,
            &attempt,
            &token,
            now_wall,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let sub = EgressLaunchConfig::ScopedEgressSubscription {
            connect_proxy_endpoint: BrokerEndpoint::Loopback("127.0.0.1:43211".parse().unwrap()),
            stripped_access_token: token,
            grant,
            cutoff_hook: Some(ProxyCutoffHook::new(|| Ok(()))),
        };
        // Normal (non-private-memory) succeeds:
        let sub_env =
            adapter.prepare_egress_env(&sub, Some(&attempt), Some("gemini-4-neon-high"), false).unwrap();
        assert!(sub_env.env_vars.iter().any(|(k, _)| k == "AGY_ACCESS_TOKEN"));
        assert!(sub_env.env_vars.iter().any(|(k, _)| k == "HTTPS_PROXY"));
        // Accessing BuddyPrivate memory MUST be rejected:
        let err =
            adapter.prepare_egress_env(&sub, Some(&attempt), Some("gemini-4-neon-high"), true).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PolicyDenied);
    }

    #[test]
    fn agy_build_args_sets_model_and_effort() {
        let adapter = AntigravityAdapter::new(AntigravityConfig { binary: None, config_dir: None });
        let args = adapter.build_args(Some("gemini-4-neon-high"), Some("high"));
        assert!(args.contains(&"--print".to_owned()));
        assert!(args.contains(&"stream-json".to_owned()));
        assert!(args.contains(&"--model".to_owned()));
        assert!(args.contains(&"gemini-4-neon-high".to_owned()));
        assert!(args.contains(&"--effort".to_owned()));
        assert!(args.contains(&"high".to_owned()));
    }
}
