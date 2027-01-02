//! Codex CLI adapter (`codex exec --json`) and the deterministic scripted engine (ADR §5.4).
//!
//! Codex runs with a private `CODEX_HOME`/`HOME`/`TMPDIR`. Its tools are confined by a
//! generated permission profile: the snapshot is readable, only the node's `allowed_paths`
//! are writable, everything else including the user's home, `/tmp` and the network is denied.
//! The prompt travels over stdin. The run counts as successful only if every stdout line is a
//! valid event, both output streams were read to their end and the last thing reported about
//! the turn is `turn.completed`.
//!
//! Everything the process prints passes [`redact`] with the login's own values before it is
//! logged, previewed, stored or put into an error, whatever shape it has.

use crate::{
    adapter::{
        AttachmentRef, AttemptIdentity, CutoffGuard, EgressLaunchConfig, SanitizedToolEnv, TurnControl,
        append_attachments_manifest, attachments_dir_of,
    },
    error::{ErrorCode, M1Error, Result, fail},
    isolation::{self, AgentBox, AgentNetworkMode, minimal_path},
    process::{self, DescendantCoverage, ProcessExitProof},
    sandbox::WorkspaceGuard,
    supervisor::{self, Hooks, Limits, SpawnHook, Termination},
    util::{clip, now_wall_ms},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const PROFILE: &str = "wovra";
/// Log text kept per attempt.
pub const MAX_LOG_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterCapabilities {
    pub engine: String,
    pub available: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    /// Continuing an interrupted session is not implemented; retries start a new attempt.
    pub supports_resume: bool,
    /// Discarding a running node kills its process group and waits for it.
    pub supports_cancel: bool,
    pub supports_streaming_jsonl: bool,
    pub sandbox_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEdit {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EngineSpec {
    Codex {
        prompt: String,
        #[serde(default)]
        model: Option<String>,
        /// Reasoning effort, written to the attempt's private `config.toml`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effort: Option<String>,
        /// Read-only files or images attached to this turn.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
    },
    #[serde(rename = "claude", alias = "claude_code")]
    ClaudeCode {
        prompt: String,
        #[serde(default)]
        model: Option<String>,
        /// Reasoning effort, passed as `--effort`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effort: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
    },
    #[serde(rename = "antigravity", alias = "agy")]
    Antigravity {
        prompt: String,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        effort: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
    },
    /// The configured agent that speaks the Agent Client Protocol over stdio.
    #[serde(rename = "acp", alias = "acp_stdio")]
    AcpStdio {
        prompt: String,
        /// Continues this session of the agent ONLY when verified by host-owned
        /// [`crate::adapter::PersistedSessionRegistry`] and
        /// [`crate::adapter::AuthoritativeResumeLaunchState`].
        #[serde(default)]
        resume_session: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
    },
    /// Fixed edits applied through [`WorkspaceGuard`]; free of external effects and cost.
    Scripted {
        edits: Vec<FileEdit>,
        #[serde(default)]
        delay_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEvent {
    pub elapsed_ms: u64,
    pub event_type: String,
    pub preview: String,
}

/// Directories and controls of one attempt.
pub struct RunContext<'a> {
    pub work: &'a Path,
    /// The engine's own directory: login copy, configuration, temporary files, last message.
    /// The caller creates it and removes it with [`remove_private`] before anything else runs.
    pub private: &'a Path,
    pub allowed_write: &'a [String],
    pub timeout: Duration,
    pub cancel: &'a AtomicBool,
    /// Records the process before it may run anything.
    pub on_spawn: SpawnHook<'a>,
    /// Set once the engine really ran, so its cost counts. Stays `false` for every failure
    /// before that point.
    pub started: &'a Cell<bool>,
    pub on_event: &'a mut dyn FnMut(&StreamEvent),
    /// Receives the redacted output even when the run fails.
    pub log: &'a mut String,
    /// Receives the values that must never appear in anything stored.
    pub secrets: &'a mut Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CodexConfig {
    /// Overrides discovery. The daemon fills this from `WOVRA_CODEX_BIN`.
    pub binary: Option<PathBuf>,
    /// Directory holding the user's `auth.json`. Default: `$CODEX_HOME` or `~/.codex`.
    pub auth_home: Option<PathBuf>,
}

pub struct CodexAdapter {
    binary: Option<PathBuf>,
    auth_home: Option<PathBuf>,
    egress: Option<EgressLaunchConfig>,
    attempt_egress: bool,
    version: OnceLock<Option<String>>,
}

/// Input parameters for [`CodexAdapter::prepare_launch`].
pub struct CodexLaunchSpec<'a> {
    pub bin: &'a Path,
    pub work: &'a Path,
    pub private: &'a Path,
    pub allowed_write: &'a [String],
    pub model: Option<&'a str>,
    pub effort: Option<&'a str>,
    pub timeout: Duration,
    pub attempt: Option<&'a AttemptIdentity>,
    pub egress_override: Option<&'a EgressLaunchConfig>,
    pub accesses_buddy_private: bool,
}

impl CodexAdapter {
    /// An explicit binary always wins, even if it is missing: silently running a different
    /// Codex than the one requested would hide the mistake.
    pub fn new(config: CodexConfig) -> Self {
        let home = crate::util::user_home_dir();
        let binary = config.binary.or_else(|| discover(home.as_deref()));
        let auth_home = config
            .auth_home
            .or_else(|| env::var_os("CODEX_HOME").map(PathBuf::from))
            .or_else(|| home.map(|h| h.join(".codex")));
        Self { binary, auth_home, egress: None, attempt_egress: false, version: OnceLock::new() }
    }

    /// Creates a [`CodexAdapter`] bound to an ADR-002 §2.3 [`EgressLaunchConfig`].
    pub fn with_egress(config: CodexConfig, egress: EgressLaunchConfig) -> Self {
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

    /// Returns a [`SanitizedToolEnv`] for any child tool subprocess spawned inside a Codex
    /// attempt sandbox so tool subprocesses inherit ZERO proxy auth or API keys.
    pub fn sanitized_tool_env(home_dir: &Path, tmp_dir: &Path) -> SanitizedToolEnv {
        SanitizedToolEnv::new(home_dir, tmp_dir)
    }

    fn usable_binary(&self) -> Option<&Path> {
        self.binary.as_deref().filter(|b| b.is_file())
    }

    pub fn capabilities(&self) -> AdapterCapabilities {
        let binary = self.usable_binary();
        let version = self.version.get_or_init(|| {
            let mut cmd = Command::new(binary?);
            cmd.arg("--version").env_clear().env("PATH", minimal_path()).env("HOME", "/var/empty");
            let out = supervisor::run(cmd, Limits::new(Duration::from_secs(5), 4096, 4096), Hooks::default())
                .ok()?;
            let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            (out.exit_code == Some(0) && !text.is_empty()).then_some(text)
        });
        AdapterCapabilities {
            engine: "codex".into(),
            available: binary.is_some(),
            binary_path: self.binary.as_ref().map(|p| p.display().to_string()),
            version: version.clone(),
            supports_resume: false,
            supports_cancel: true,
            supports_streaming_jsonl: true,
            sandbox_mode: "permission-profile:allowed-paths-write".into(),
        }
    }

    /// Arguments of `codex exec`. The prompt is not among them.
    pub fn exec_args(work: &Path, last_message: &Path, model: Option<&str>) -> Vec<String> {
        Self::exec_args_with_attachments(work, last_message, model, &[])
    }

    /// Arguments of `codex exec`, passing `-i <path>` for image attachments.
    pub fn exec_args_with_attachments(
        work: &Path,
        last_message: &Path,
        model: Option<&str>,
        attachments: &[AttachmentRef],
    ) -> Vec<String> {
        let mut args: Vec<String> = [
            "exec",
            "--json",
            "--ephemeral",
            "--no-subagents",
            "--skip-git-repo-check",
            "--ignore-rules",
            "--color",
            "never",
            "-C",
        ]
        .map(String::from)
        .into();
        args.extend([work.display().to_string(), "-o".into(), last_message.display().to_string()]);
        if let Some(m) = model {
            args.extend(["-m".into(), m.to_owned()]);
        }
        for att in attachments {
            if att.is_image {
                args.extend(["-i".into(), att.path.display().to_string()]);
            }
        }
        args.push("-".into());
        args
    }

    /// The reasoning effort as Codex reads it from `config.toml`; empty without a choice.
    pub fn effort_config(effort: Option<&str>) -> Result<String> {
        match effort.map(str::trim).filter(|e| !e.is_empty()) {
            None => Ok(String::new()),
            Some(e) if e.bytes().all(|b| b.is_ascii_lowercase()) && e.len() <= 16 => {
                Ok(format!("model_reasoning_effort = \"{e}\"\n"))
            }
            Some(e) => {
                fail(ErrorCode::InvalidArgument, format!("invalid reasoning effort {:?}", clip(e, 40)))
            }
        }
    }

    /// Configuration written to the attempt's private `CODEX_HOME`.
    pub fn exec_config(work: &Path, tmp: &Path, allowed_write: &[String]) -> Result<String> {
        Self::exec_config_with_attachments(work, tmp, allowed_write, None)
    }

    /// Configuration written to the attempt's private `CODEX_HOME`, granting read-only access to
    /// staged attachments when present.
    pub fn exec_config_with_attachments(
        work: &Path,
        tmp: &Path,
        allowed_write: &[String],
        attachments_dir: Option<&Path>,
    ) -> Result<String> {
        let quote = |p: &Path| Ok::<_, M1Error>(serde_json::to_string(&p.display().to_string())?);
        let mut out = format!(
            "approval_policy = \"never\"\ndefault_permissions = \"{PROFILE}\"\nweb_search = \"disabled\"\n\n\
             [permissions.{PROFILE}.filesystem]\n\":minimal\" = \"read\"\n\":slash_tmp\" = \"deny\"\n\":tmpdir\" = \"deny\"\n"
        );
        let mut rules = vec![(work.to_path_buf(), "read"), (tmp.to_path_buf(), "write")];
        if let Some(dir) = attachments_dir {
            rules.push((dir.to_path_buf(), "read"));
        }
        for raw in allowed_write {
            let rel = crate::sandbox::RelPath::parse_pattern(raw)?;
            if rel.is_root() {
                rules[0].1 = "write";
            } else {
                rules.push((work.join(rel.display()), "write"));
            }
        }
        for (path, access) in rules {
            out.push_str(&format!("{} = \"{access}\"\n", quote(&path)?));
        }
        out.push_str(&format!(
            "\n[permissions.{PROFILE}.network]\nenabled = false\n\n\
             [shell_environment_policy]\ninherit = \"core\"\nignore_default_excludes = false\n\
             set = {{ PYTHONDONTWRITEBYTECODE = \"1\" }}\n"
        ));
        Ok(out)
    }

    /// Runs one engine to completion and returns its summary.
    pub fn run(&self, spec: &EngineSpec, ctx: &mut RunContext<'_>) -> Result<String> {
        match spec {
            EngineSpec::Scripted { edits, delay_ms } => run_scripted(edits, *delay_ms, ctx),
            EngineSpec::Codex { prompt, model, effort, attachments } => self.run_codex(
                prompt,
                model.as_deref(),
                effort.as_deref(),
                attachments,
                &TurnControl::default(),
                ctx,
            ),
            EngineSpec::ClaudeCode { .. } | EngineSpec::Antigravity { .. } | EngineSpec::AcpStdio { .. } => {
                fail(ErrorCode::InvalidArgument, "this adapter runs Codex only")
            }
        }
    }

    /// Whether a run could start now: a program that can be executed and a valid authorized egress.
    pub(crate) fn ready(&self) -> Result<()> {
        if self.binary.as_deref().is_none_or(|b| !crate::adapter::is_executable(b)) {
            return fail(
                ErrorCode::CodexUnavailable,
                "codex binary not found; set WOVRA_CODEX_BIN or install Codex",
            );
        }
        if let Some(egress) = &self.egress {
            return egress.validate_static_readiness();
        }
        if self.attempt_egress {
            return Ok(());
        }
        #[cfg(not(any(test, feature = "test-fixtures")))]
        {
            fail(ErrorCode::PolicyDenied, "Codex requires an authorized EgressLaunchConfig")
        }
        #[cfg(any(test, feature = "test-fixtures"))]
        {
            if !self.auth_home.as_ref().is_some_and(|h| h.join("auth.json").is_file()) {
                return fail(ErrorCode::CodexAuth, "no Codex login found; run `codex login` first");
            }
            Ok(())
        }
    }

    /// Prepares the private attempt directories, auth state, and sandboxed child [`Command`] for
    /// Codex, enforcing ADR-002 §2.3 credential-zero isolation under [`EgressLaunchConfig`].
    ///
    /// - In `BrokeredStrict` mode: NEVER writes `auth.json` and NEVER sets `OPENAI_API_KEY` or
    ///   `ANTHROPIC_API_KEY`. Confines Codex inside [`AgentBox`] with `AgentNetworkMode::BrokerOnly`
    ///   (ZERO general outbound TCP), injects ONLY the per-attempt ephemeral channel token + proxy
    ///   endpoint, and writes the sanitized tool wrapper for nested child tool commands.
    /// - In `ScopedEgressSubscription` mode: live re-validates [`crate::adapter::VerifiedSubscriptionGrant`]
    ///   against the launching `(task_id, attempt_id, stripped_token)` and U2xU3 `BuddyPrivate` ban,
    ///   confines Codex inside [`AgentBox`] with `AgentNetworkMode::ProxyOnly`, and injects ONLY
    ///   the stripped short-lived access token.
    pub fn prepare_launch(&self, spec: &CodexLaunchSpec<'_>) -> Result<(Command, Vec<String>, PathBuf)> {
        self.prepare_launch_with_attachments(spec, &[])
    }

    /// Like [`Self::prepare_launch`], forwarding read-only image/file attachments.
    pub fn prepare_launch_with_attachments(
        &self,
        spec: &CodexLaunchSpec<'_>,
        attachments: &[AttachmentRef],
    ) -> Result<(Command, Vec<String>, PathBuf)> {
        // ADR-002 §2.3 (P0 #2): Mandatory authorized EgressLaunchConfig; NEVER fall back to raw API keys!
        let Some(effective_egress) = spec.egress_override.or(self.egress.as_ref()) else {
            return fail(
                ErrorCode::PolicyDenied,
                "Codex launch refused: missing authorized EgressLaunchConfig",
            );
        };
        effective_egress.validate_for_launch_bound(
            spec.attempt,
            spec.model,
            spec.accesses_buddy_private,
            now_wall_ms(),
        )?;

        let (home, tmp) = (spec.private.join("home"), spec.private.join("tmp"));
        let last_message = spec.private.join("last-message.txt");
        let args = Self::exec_args_with_attachments(spec.work, &last_message, spec.model, attachments);
        let attachments_dir = attachments_dir_of(spec.private, attachments);
        let local_ports = effective_egress.local_ports();
        let unix_sockets = effective_egress.unix_sockets();
        let mut cmd = match effective_egress {
            EgressLaunchConfig::BrokeredStrict { .. } => {
                // P0 #3: Confine Codex strictly to the host broker UDS/loopback port (ZERO general TCP).
                if isolation::available() {
                    AgentBox {
                        work: spec.work,
                        private: spec.private,
                        program: spec.bin,
                        runtime: &[],
                        allowed_files: &[],
                        pinned_launch: false,
                        home_override: None,
                        network: AgentNetworkMode::BrokerOnly {
                            local_ports: &local_ports,
                            unix_sockets: &unix_sockets,
                        },
                    }
                    .command(&args)?
                } else {
                    return fail(
                        ErrorCode::IsolationUnavailable,
                        "no verified broker-only network sandbox for Codex on this platform",
                    );
                }
            }
            EgressLaunchConfig::ScopedEgressSubscription { .. } => {
                if isolation::available() {
                    AgentBox {
                        work: spec.work,
                        private: spec.private,
                        program: spec.bin,
                        runtime: &[],
                        allowed_files: &[],
                        pinned_launch: false,
                        home_override: None,
                        network: AgentNetworkMode::ProxyOnly {
                            local_ports: &local_ports,
                            unix_sockets: &unix_sockets,
                        },
                    }
                    .command(&args)?
                } else {
                    return fail(
                        ErrorCode::IsolationUnavailable,
                        "no verified proxy-only network sandbox for Codex on this platform",
                    );
                }
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => {
                for dir in [&home, &tmp] {
                    crate::util::create_private_dir(dir)?;
                }
                let mut c = Command::new(spec.bin);
                c.args(&args)
                    .current_dir(spec.work)
                    .env_clear()
                    .env("HOME", &home)
                    .env("TMPDIR", &tmp)
                    .env("PATH", minimal_path())
                    .env("LANG", "en_US.UTF-8")
                    .env("PYTHONDONTWRITEBYTECODE", "1");
                c
            }
        };
        // Top-level keys have to come before the first table.
        let mut config_toml = Self::effort_config(spec.effort)?;
        config_toml.push_str(&Self::exec_config_with_attachments(
            spec.work,
            &tmp,
            spec.allowed_write,
            attachments_dir.as_deref(),
        )?);
        config_toml.push_str(
            "exclude = [\"WOVRA_ATTEMPT_TOKEN\", \"WOVRA_PROXY_TOKEN\", \"WOVRA_PROXY_URL\", \
             \"WOVRA_PROXY_SOCKET\", \"WOVRA_SANITIZED_TOOL_WRAPPER\", \"OPENAI_API_KEY\", \
             \"OPENAI_BASE_URL\", \"ANTHROPIC_API_KEY\", \"ANTHROPIC_BASE_URL\", \
             \"HTTPS_PROXY\", \"HTTP_PROXY\", \"ALL_PROXY\"]\n",
        );
        fs::write(home.join("config.toml"), config_toml)?;

        let secrets =
            write_private_auth_for_egress(effective_egress, self.auth_home.as_deref(), &home, spec.timeout)?;
        let canonical_home = fs::canonicalize(&home).unwrap_or(home);
        cmd.env("CODEX_HOME", &canonical_home);

        match effective_egress {
            EgressLaunchConfig::BrokeredStrict { proxy_endpoint, ephemeral_channel_token, .. } => {
                // ADR-002 §2.3 #2: ZERO real API keys in files or env; ONLY ephemeral channel token + proxy endpoint.
                let url = EgressLaunchConfig::endpoint_url(proxy_endpoint);
                cmd.env("OPENAI_BASE_URL", &url)
                    .env("WOVRA_PROXY_URL", &url)
                    .env("WOVRA_ATTEMPT_TOKEN", ephemeral_channel_token.expose_channel_token());
                #[cfg(unix)]
                {
                    if let wovra_proxy::BrokerEndpoint::UnixSocket(sock) = proxy_endpoint {
                        cmd.env("WOVRA_PROXY_SOCKET", sock);
                    }
                    let canonical_private = fs::canonicalize(spec.private)?;
                    let wrapper = isolation::write_sanitized_tool_wrapper(
                        &canonical_private,
                        &canonical_private.join("home"),
                        &canonical_private.join("tmp"),
                    )?;
                    cmd.env("WOVRA_SANITIZED_TOOL_WRAPPER", wrapper);
                }
            }
            EgressLaunchConfig::ScopedEgressSubscription {
                connect_proxy_endpoint,
                stripped_access_token,
                ..
            } => {
                // ADR-002 §2.3 #3: ONLY stripped short-lived access token + verified CONNECT proxy.
                let url = EgressLaunchConfig::endpoint_url(connect_proxy_endpoint);
                let (env_var, token_val) = stripped_access_token.env_pair();
                cmd.env("HTTPS_PROXY", &url)
                    .env("HTTP_PROXY", &url)
                    .env("WOVRA_SUBSCRIPTION_CONNECT_PROXY", &url)
                    .env(env_var, token_val);
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => {
                // Offline scripted test fixture ONLY (network disabled in config.toml).
            }
        }
        Ok((cmd, secrets, last_message))
    }

    pub(crate) fn run_codex(
        &self,
        prompt: &str,
        model: Option<&str>,
        effort: Option<&str>,
        attachments: &[AttachmentRef],
        control: &TurnControl,
        ctx: &mut RunContext<'_>,
    ) -> Result<String> {
        Ok(self
            .run_codex_with_egress(
                prompt,
                model,
                effort,
                attachments,
                control,
                None,
                None,
                None,
                None,
                false,
                ctx,
            )?
            .0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_codex_with_egress(
        &self,
        prompt: &str,
        model: Option<&str>,
        effort: Option<&str>,
        attachments: &[AttachmentRef],
        control: &TurnControl,
        attempt: Option<&AttemptIdentity>,
        egress_override: Option<&EgressLaunchConfig>,
        cutoff_guard: Option<&CutoffGuard>,
        stop_deadline_override: Option<Instant>,
        accesses_buddy_private: bool,
        ctx: &mut RunContext<'_>,
    ) -> Result<(String, ProcessExitProof)> {
        let started = Instant::now();
        // P0 #4: Enforce request.stop_deadline across start gate, execution, AND cleanup!
        let stop_deadline =
            stop_deadline_override.map_or(started + ctx.timeout, |dl| dl.min(started + ctx.timeout));
        if Instant::now() >= stop_deadline {
            return fail(ErrorCode::ProcessTimeout, "stop_deadline already expired before codex launch");
        }
        let Some(bin) = self.usable_binary() else {
            return fail(
                ErrorCode::CodexUnavailable,
                "codex binary not found; set WOVRA_CODEX_BIN or install Codex",
            );
        };
        let Some(effective_egress) = egress_override.or(self.egress.as_ref()) else {
            return fail(
                ErrorCode::PolicyDenied,
                "Codex launch refused: missing authorized EgressLaunchConfig",
            );
        };
        let (cmd, prepared_secrets, last_message) = self.prepare_launch_with_attachments(
            &CodexLaunchSpec {
                bin,
                work: ctx.work,
                private: ctx.private,
                allowed_write: ctx.allowed_write,
                model,
                effort,
                timeout: stop_deadline.saturating_duration_since(Instant::now()).min(ctx.timeout),
                attempt,
                egress_override: Some(effective_egress),
                accesses_buddy_private,
            },
            attachments,
        )?;
        let effective_prompt = append_attachments_manifest(prompt, attachments);
        *ctx.secrets = prepared_secrets;
        let secrets = &*ctx.secrets;

        let cutoff = cutoff_guard.cloned().unwrap_or_else(|| CutoffGuard::from_egress(effective_egress));
        let mut events = EventReader::new(secrets);
        let on_event = &mut *ctx.on_event;
        let mut on_stdout = |bytes: &[u8]| events.push(bytes, started, on_event);
        let ran = ctx.started;
        // P0 #4: Revalidate egress grant AND stop_deadline IMMEDIATELY BEFORE releasing the start gate!
        let mut pre_release = || {
            if Instant::now() >= stop_deadline {
                return fail(
                    ErrorCode::ProcessTimeout,
                    "stop_deadline reached before codex start gate release",
                );
            }
            effective_egress.validate_for_launch_bound(
                attempt,
                model,
                accesses_buddy_private,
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
        let cancel_flag = ctx.cancel;
        let cutoff_poll = cutoff.clone();
        let mut on_poll = || {
            if cancel_flag.load(Ordering::SeqCst) || control.cancel_requested() {
                // P0 #4: Initiate host proxy cutoff asynchronously AT stop initiation!
                cutoff_poll.trigger_async();
                return true;
            }
            false
        };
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
        // P0 #4: Bound cutoff completion strictly within the absolute `stop_deadline`!
        let cutoff_result = cutoff.trigger_bounded(stop_deadline);
        events.finish(started, &mut *ctx.on_event);
        ctx.log.push_str(&events.log);
        let out = control.supervised_result(out, &cutoff_result)?;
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
                control.set_exit_proof(proof.clone());
                return fail(
                    ErrorCode::ProcessUnconfirmed,
                    format!("proxy stream cutoff unproven: {reason}"),
                );
            }
        };
        control.set_exit_proof(exit_proof.clone());
        if let ProcessExitProof::Indeterminate { reason } = &exit_proof {
            return fail(ErrorCode::ProcessUnconfirmed, reason.clone());
        }
        let out = out.completed("codex")?;
        // What a shell reports when it cannot execute the program at all.
        if matches!(out.exit_code, Some(126 | 127)) && out.stdout.is_empty() {
            ran.set(false);
            return fail(
                ErrorCode::CodexUnavailable,
                format!("codex cannot be executed: {}", clip(stderr.trim(), 600)),
            );
        }
        if out.exit_code != Some(0) {
            let reason = events.failure.as_deref().unwrap_or(stderr.trim());
            return fail(
                ErrorCode::CodexFailed,
                format!("codex exited with {:?}: {}", out.exit_code, clip(reason, 600)),
            );
        }
        events.verdict()?;
        let summary = fs::read_to_string(&last_message)
            .map(|s| redact(s.trim(), secrets))
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "codex completed".into());
        Ok((clip(&summary, 4000).to_owned(), exit_proof))
    }
}

/// Removes the engine's directory, login copy first, and checks that it is gone. Until this
/// succeeded no other command of the attempt may run.
pub fn remove_private(private: &Path) -> Result<()> {
    // Tried on its own so that nothing else in the directory can keep the login alive.
    for login in ["home/auth.json", "home/.claude/.credentials.json"] {
        let _ = fs::remove_file(private.join(login));
    }
    let removed = crate::workdir::remove_tree(private);
    match fs::symlink_metadata(private) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => fail(
            ErrorCode::CredentialCleanup,
            format!(
                "the engine's private directory could not be removed: {}",
                removed.err().map_or_else(|| "it is still there".into(), |e| e.to_string())
            ),
        ),
    }
}

fn discover(home: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = home.map(|h| h.join(".local/bin/codex")).into_iter().collect();
    candidates.push("/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex".into());
    candidates.push("/Applications/Codex.app/Contents/Resources/codex".into());
    if cfg!(windows) {
        candidates.extend(crate::adapter::windows_binary_candidates(
            "codex",
            env::var_os("LOCALAPPDATA").as_deref().map(Path::new),
            env::var_os("APPDATA").as_deref().map(Path::new),
            env::var_os("PATH").as_deref(),
        ));
    } else if let Some(path) = env::var_os("PATH") {
        candidates.extend(env::split_paths(&path).map(|d| d.join("codex")));
    }
    candidates.retain(|p| p.is_file());
    // Installations that ship `codex-code-mode-host` also support code-mode models.
    let complete = candidates
        .iter()
        .position(|p| p.parent().is_some_and(|d| d.join("codex-code-mode-host").is_file()))
        .unwrap_or(0);
    (!candidates.is_empty()).then(|| candidates.swap_remove(complete))
}

fn run_scripted(edits: &[FileEdit], delay_ms: u64, ctx: &mut RunContext<'_>) -> Result<String> {
    let deadline = Instant::now() + Duration::from_millis(delay_ms).min(ctx.timeout);
    loop {
        if ctx.cancel.load(Ordering::SeqCst) {
            return fail(ErrorCode::ProcessCancelled, "scripted worker was cancelled");
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(20)));
    }
    ctx.started.set(true);
    let guard = WorkspaceGuard::new(ctx.work, &[".".into()], ctx.allowed_write)?;
    for edit in edits {
        guard.write_string(&edit.path, &edit.content)?;
    }
    let names: Vec<&str> = edits.iter().map(|e| e.path.as_str()).collect();
    (ctx.on_event)(&StreamEvent {
        elapsed_ms: 0,
        event_type: "scripted.done".into(),
        preview: names.join(", "),
    });
    ctx.log.push_str(&format!("[scripted-worker] wrote {}\n", names.join(", ")));
    Ok(format!("updated {} file(s): {}", names.len(), names.join(", ")))
}

/// Incremental strict reader for the JSONL event stream. All text it keeps or hands out has
/// been redacted already.
#[derive(Default)]
struct EventReader<'a> {
    secrets: &'a [String],
    partial: Vec<u8>,
    log: String,
    log_cut: bool,
    malformed: Option<String>,
    /// What is known about the latest turn: its last `turn.*` event, or `error` if one came
    /// after the turn had already been reported as completed.
    last_turn: Option<String>,
    failure: Option<String>,
}

impl<'a> EventReader<'a> {
    fn new(secrets: &'a [String]) -> Self {
        Self { secrets, ..Self::default() }
    }

    fn push(&mut self, bytes: &[u8], started: Instant, on_event: &mut dyn FnMut(&StreamEvent)) {
        self.partial.extend_from_slice(bytes);
        while let Some(end) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            self.line(&line[..end], started, on_event);
        }
    }

    fn finish(&mut self, started: Instant, on_event: &mut dyn FnMut(&StreamEvent)) {
        let rest = std::mem::take(&mut self.partial);
        self.line(&rest, started, on_event);
    }

    fn line(&mut self, raw: &[u8], started: Instant, on_event: &mut dyn FnMut(&StreamEvent)) {
        if raw.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        // Values are cleaned one by one, where no JSON escape can hide a part of a secret.
        let event = serde_json::from_slice::<Value>(raw).ok().map(|mut e| {
            redact_values(&mut e, self.secrets);
            e
        });
        let text = event.as_ref().map_or_else(|| String::from_utf8_lossy(raw).into_owned(), Value::to_string);
        let text = redact(&text, self.secrets);
        if self.log.len() + text.len() < MAX_LOG_BYTES {
            self.log.push_str(&text);
            self.log.push('\n');
        } else if !self.log_cut {
            self.log_cut = true;
            self.log.push_str("[log truncated]\n");
        }
        let Some((event, kind)) =
            event.as_ref().and_then(|e| e.get("type").and_then(Value::as_str).map(|t| (e, t.to_owned())))
        else {
            self.malformed.get_or_insert_with(|| clip(&text, 120).to_owned());
            return;
        };
        // An error after the turn completed means that it was not the end after all.
        let undone = kind == "error" && self.last_turn.as_deref() == Some("turn.completed");
        if kind.starts_with("turn.") || undone {
            self.last_turn = Some(kind.clone());
        }
        if matches!(kind.as_str(), "turn.failed" | "error") {
            let message = event.pointer("/error/message").or_else(|| event.get("message"));
            self.failure = message.and_then(Value::as_str).map(str::to_owned);
        }
        on_event(&StreamEvent {
            elapsed_ms: started.elapsed().as_millis() as u64,
            preview: preview(event, self.secrets),
            event_type: clip(&kind, 80).to_owned(),
        });
    }

    fn verdict(&self) -> Result<()> {
        if let Some(line) = &self.malformed {
            return fail(
                ErrorCode::CodexProtocol,
                format!("codex printed a line that is not an event: {line:?}"),
            );
        }
        match self.last_turn.as_deref() {
            Some("turn.completed") => Ok(()),
            Some("turn.failed" | "error") => {
                fail(ErrorCode::CodexFailed, clip(self.failure.as_deref().unwrap_or("turn failed"), 600))
            }
            _ => fail(ErrorCode::CodexProtocol, "codex exited without a turn.completed event"),
        }
    }
}

pub(crate) fn redact_values(value: &mut Value, secrets: &[String]) {
    match value {
        Value::String(s) => *s = redact(s, secrets),
        Value::Array(items) => items.iter_mut().for_each(|v| redact_values(v, secrets)),
        Value::Object(fields) => {
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(k, mut v)| {
                    redact_values(&mut v, secrets);
                    (redact(&k, secrets), v)
                })
                .collect();
        }
        _ => {}
    }
}

/// `event` holds redacted values already; the joined text is checked once more as a whole.
fn preview(event: &Value, secrets: &[String]) -> String {
    let item = event.get("item");
    let kind = item.and_then(|i| i.get("type")).and_then(Value::as_str).unwrap_or("");
    let text = ["text", "command", "status"]
        .iter()
        .find_map(|k| item.and_then(|i| i.get(k)).and_then(Value::as_str))
        .map(str::to_owned)
        .or_else(|| event.get("usage").map(Value::to_string))
        .unwrap_or_default();
    let line = format!("{kind} {}", text.replace('\n', " "));
    clip(redact(line.trim(), secrets).as_str(), 160).to_owned()
}

// ----------------------------------------------------------------------- credentials

/// Egress-aware private auth preparation (ADR-002 §2.3):
/// - `BrokeredStrict`: NEVER writes `auth.json` into the sandbox (long-lived API keys remain
///   strictly outside the sandbox in the host proxy's `CredentialVault`).
/// - `ScopedEgressSubscription`: live grant is already re-validated; writes ONLY the stripped
///   short-lived access token (`{"tokens":{"access_token": ...}}`) with zero refresh tokens or
///   long-lived API keys.
/// - `TestFake`: offline test-harness mode only (delegates to [`write_private_auth`]).
pub(crate) fn write_private_auth_for_egress(
    egress: &EgressLaunchConfig,
    _auth_home: Option<&Path>,
    home: &Path,
    _needed_for: Duration,
) -> Result<Vec<String>> {
    match egress {
        EgressLaunchConfig::BrokeredStrict { ephemeral_channel_token, .. } => {
            // Strictly zero auth.json written into the sandbox!
            Ok(vec![ephemeral_channel_token.expose_channel_token().to_owned()])
        }
        EgressLaunchConfig::ScopedEgressSubscription { stripped_access_token, .. } => {
            let token_val = stripped_access_token.env_pair().1;
            let sanitized = json!({
                "tokens": {
                    "access_token": token_val,
                }
            });
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o400);
            }
            serde_json::to_writer(options.open(home.join("auth.json"))?, &sanitized)?;
            Ok(vec![token_val.to_owned()])
        }
        #[cfg(any(test, feature = "test-fixtures"))]
        EgressLaunchConfig::TestFake { .. } => write_private_auth(_auth_home, home, _needed_for),
    }
}

/// Copies the minimum login state into the attempt's private home and returns the values to
/// redact. Test-fixture only; production builds NEVER copy raw host `auth.json` into sandboxes!
#[cfg(any(test, feature = "test-fixtures"))]
fn write_private_auth(auth_home: Option<&Path>, home: &Path, needed_for: Duration) -> Result<Vec<String>> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let source = auth_home.map(|h| h.join("auth.json")).filter(|p| p.is_file());
    let Some(source) = source else {
        return fail(ErrorCode::CodexAuth, "no Codex login found; run `codex login` first");
    };
    let mut auth: Value = serde_json::from_slice(&fs::read(&source)?)
        .map_err(|_| M1Error::new(ErrorCode::CodexAuth, "Codex auth.json is not valid JSON"))?;
    let api_key =
        auth.get("OPENAI_API_KEY").and_then(Value::as_str).filter(|k| !k.is_empty()).map(str::to_owned);
    let mut secrets: Vec<String> = api_key.iter().cloned().collect();
    if let Some(tokens) = auth.get_mut("tokens").and_then(Value::as_object_mut) {
        for key in ["access_token", "id_token", "refresh_token"] {
            secrets
                .extend(tokens.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned));
        }
        tokens.insert("refresh_token".into(), json!(""));
        let access = tokens.get("access_token").and_then(Value::as_str).unwrap_or("");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        if api_key.is_none()
            && jwt_expiry(access).is_some_and(|exp| exp < now + needed_for.as_secs().min(3600))
        {
            return fail(
                ErrorCode::CodexAuth,
                "the Codex login expires too soon; run any `codex` command to renew it",
            );
        }
    } else if api_key.is_none() {
        return fail(ErrorCode::CodexAuth, "Codex auth.json holds no usable login");
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o400);
    }
    serde_json::to_writer(options.open(home.join("auth.json"))?, &auth)?;
    Ok(secrets)
}

#[cfg(any(test, feature = "test-fixtures"))]
fn jwt_expiry(token: &str) -> Option<u64> {
    let payload = token.split('.').nth(1)?;
    let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
    for c in payload.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
        }
    }
    serde_json::from_slice::<Value>(&bytes).ok()?.get("exp")?.as_u64()
}

/// The home directory of the user by all its names, the longest first: with `/tmp/me` also
/// `/private/tmp/me`, which has the other one in it.
pub fn home_dirs() -> Vec<String> {
    use std::sync::Mutex;
    static REAL: Mutex<Vec<(String, Option<String>)>> = Mutex::new(vec![]);
    let mut out = vec![];
    for home in ["HOME", "USERPROFILE"].iter().filter_map(|v| env::var(v).ok()).filter(|h| h.len() > 1) {
        let home = home.trim_end_matches(['/', '\\']).to_owned();
        let mut known = REAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let real = known.iter().find(|(h, _)| *h == home).map(|(_, r)| r.clone()).unwrap_or_else(|| {
            let real = std::fs::canonicalize(&home).ok().map(|p| p.display().to_string());
            known.push((home.clone(), real.clone()));
            real
        });
        out.extend(real);
        out.push(home);
    }
    out.retain(|h| h.len() > 1);
    out.sort_by_key(|h| std::cmp::Reverse(h.len()));
    out.dedup();
    out
}

/// `~` for a home directory where a path begins with it, but not for the same names further
/// inside of another path, nor for one that only begins alike.
fn shorten_home(text: &str, home: &str) -> String {
    let in_name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    let is_slash = |c: char| matches!(c, '/' | '\\');
    let (mut out, mut at) = (String::with_capacity(text.len()), 0);
    while let Some(found) = text[at..].find(home) {
        let (from, until) = (at + found, at + found + home.len());
        let mut path =
            text[..from].chars().rev().take_while(|c| in_name(*c) || is_slash(*c) || matches!(c, '.' | '~'));
        let is_inside = path.next().is_some_and(|c| !is_slash(c)) && path.any(is_slash);
        let goes_on = text[until..].chars().next().is_some_and(in_name);
        out.push_str(&text[at..from]);
        out.push_str(if is_inside || goes_on { home } else { "~" });
        at = until;
    }
    out.push_str(&text[at..]);
    out
}

/// Removes known secrets and anything shaped like a credential, plus the user's home path.
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut text = secrets.iter().filter(|s| s.len() >= 8).fold(text.to_owned(), |t, s| {
        // A line that is not valid JSON may still quote a value the way JSON would.
        let quoted = s.replace('/', "\\/");
        t.replace(s.as_str(), "[redacted]").replace(&quoted, "[redacted]")
    });
    for home in home_dirs() {
        text = shorten_home(&text, &home);
    }
    // PEM blocks; an unterminated one is removed to the end of the text.
    while let Some(start) = text.find("-----BEGIN ") {
        let end = text[start..]
            .find("-----END ")
            .and_then(|e| text[start + e + 9..].find("-----").map(|t| start + e + 9 + t + 5))
            .unwrap_or(text.len());
        text.replace_range(start..end, "[redacted key]");
    }
    let separator = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ',' | ':' | '\\');
    let mut out = String::with_capacity(text.len());
    let mut expects_secret = false;
    for token in text.split_inclusive(separator) {
        let word = token.trim_end_matches(separator);
        let tail = &token[word.len()..];
        // A credential may follow punctuation, as in `(sk-…)` or `?key=x&t=ghp_…`.
        let shaped = ["sk-", "ghp_", "gho_", "ghs_", "github_pat_", "xoxb-", "xoxp-", "AKIA", "eyJ"]
            .iter()
            .flat_map(|p| word.match_indices(p).map(|(at, _)| (at, p.len())))
            .filter(|(at, len)| {
                let joined = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_');
                word.len() >= at + len + 12 && !word[..*at].ends_with(joined)
            })
            .map(|(at, _)| at)
            .min();
        let shaped = if expects_secret && word.len() >= 6 { Some(0) } else { shaped };
        if let Some(at) = shaped {
            out.push_str(&word[..at]);
            out.push_str("[redacted]");
            out.push_str(tail);
        } else {
            out.push_str(token);
        }
        if !word.is_empty() {
            let lower = word.to_ascii_lowercase();
            let names_secret =
                ["password", "passwd", "secret", "token", "api_key", "apikey", "access_key", "authorization"]
                    .iter()
                    .any(|k| lower.ends_with(k));
            expects_secret = lower == "bearer" || (names_secret && tail.contains(['=', ':', '"']));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_home_is_shortened_only_where_a_path_begins_with_it() {
        for (text, out) in [
            ("/Users/me/x and /Users/me", "~/x and ~"),
            ("PATH=/Users/me/bin:/Users/me/go -I/Users/me/inc", "PATH=~/bin:~/go -I~/inc"),
            ("file:///Users/me/x \"/Users/me\". /Users/me.", "file://~/x \"~\". ~."),
            // Something else that has the same names in it.
            ("/private/Users/me/x", "/private/Users/me/x"),
            ("/mnt/old-disk/Users/me/x", "/mnt/old-disk/Users/me/x"),
            ("/Users/me2/x /Users/me-old", "/Users/me2/x /Users/me-old"),
        ] {
            assert_eq!(shorten_home(text, "/Users/me"), out);
        }
        // Both names of a directory behind a link are the same one, and the longer one goes first.
        if let Ok(home) = env::var("HOME")
            && let Ok(real) = std::fs::canonicalize(&home)
        {
            assert!(home_dirs().contains(&real.display().to_string()));
            assert_eq!(redact(&format!("{}/x", real.display()), &[]), "~/x");
        }
    }

    fn read(lines: &str) -> EventReader<'static> {
        let mut r = EventReader::default();
        let now = Instant::now();
        // Odd chunk sizes exercise lines split across reads.
        for chunk in lines.as_bytes().chunks(7) {
            r.push(chunk, now, &mut |_| {});
        }
        r.finish(now, &mut |_| {});
        r
    }

    #[test]
    fn only_a_completed_turn_with_clean_jsonl_is_success() {
        let done = r#"{"type":"turn.completed","usage":{"input_tokens":1}}"#;
        read(&format!("{{\"type\":\"turn.started\"}}\n{done}")).verdict().unwrap();
        // A transient error followed by completion is still a success.
        read(&format!("{{\"type\":\"error\",\"message\":\"reconnecting\"}}\n{done}\n")).verdict().unwrap();

        let code = |s: &str| read(s).verdict().unwrap_err().code();
        assert_eq!(code(""), ErrorCode::CodexProtocol);
        assert_eq!(code(r#"{"type":"turn.started"}"#), ErrorCode::CodexProtocol);
        assert_eq!(code(&format!("not json\n{done}")), ErrorCode::CodexProtocol);
        assert_eq!(code(&format!("{{\"no_type\":1}}\n{done}")), ErrorCode::CodexProtocol);
        assert_eq!(code(&format!("{done}\n{{\"type\":\"turn.sta")), ErrorCode::CodexProtocol);
        assert_eq!(code(r#"{"type":"turn.failed","error":{"message":"quota"}}"#), ErrorCode::CodexFailed);
        // An error after the completion is not swallowed, unless a later turn completes.
        let late = format!("{done}\n{{\"type\":\"error\",\"message\":\"stream lost\"}}\n");
        assert_eq!(code(&late), ErrorCode::CodexFailed);
        read(&format!("{late}{done}")).verdict().unwrap();
    }

    /// The made-up login value has no recognisable shape, so only the exact match can find it.
    #[test]
    fn no_event_malformed_line_or_error_carries_a_login_value() {
        const FAKE: &str = "FAKE/Login+Value==0123456789";
        let secrets = [FAKE.to_owned()];
        let escaped: String = FAKE.chars().map(|c| format!("\\u{:04x}", u32::from(c))).collect();
        let slashed = FAKE.replace('/', "\\/");
        for line in [
            format!("panic: login {FAKE} rejected"),
            format!("{{\"type\":\"item.completed\",\"broken\":\"{slashed}"),
            format!("{{\"no_type\":\"{escaped}\"}}"),
            format!("{{\"type\":\"turn.failed\",\"error\":{{\"message\":\"bad key {escaped}\"}}}}"),
            format!("{{\"type\":\"error\",\"message\":\"bad key {slashed}\"}}"),
            format!(
                "{{\"type\":\"item.completed\",\"item\":{{\"type\":\"x\",\"text\":\"{}{FAKE}\"}}}}",
                "a".repeat(150)
            ),
            format!("{{\"type\":\"{FAKE}\",\"{FAKE}\":1}}"),
        ] {
            let mut r = EventReader::new(&secrets);
            let mut seen = String::new();
            r.push(line.as_bytes(), Instant::now(), &mut |e| seen.push_str(&format!("{e:?}")));
            r.finish(Instant::now(), &mut |e| seen.push_str(&format!("{e:?}")));
            let error = r.verdict().unwrap_err().to_string();
            for text in [&seen, &r.log, &error] {
                // Not even a part that survived clipping.
                assert!(
                    !text.contains("FAKE") && !text.contains("0123456789") && !text.contains("\\u0046"),
                    "{line} -> {text}"
                );
            }
            assert!(!r.log.is_empty());
        }
    }

    #[test]
    fn arguments_and_profile_confine_the_worker() {
        let args = CodexAdapter::exec_args(Path::new("/w"), Path::new("/s/last"), Some("m1"));
        assert_eq!(args.last().unwrap(), "-", "prompt must come from stdin");
        assert!(args.contains(&"--ephemeral".into()) && args.contains(&"--no-subagents".into()));
        assert!(!args.iter().any(|a| a.contains("danger")));

        let cfg =
            CodexAdapter::exec_config(Path::new("/w"), Path::new("/s/t"), &["src/a b.rs".into()]).unwrap();
        let expected_write =
            serde_json::to_string(&Path::new("/w").join("src/a b.rs").display().to_string()).unwrap();
        assert!(
            cfg.contains("\"/w\" = \"read\"\n") && cfg.contains(&format!("{expected_write} = \"write\"\n")),
            "{cfg}"
        );
        assert!(cfg.contains("\":slash_tmp\" = \"deny\"") && cfg.contains("enabled = false"));
        let err = CodexAdapter::exec_config(Path::new("/w"), Path::new("/t"), &["../x".into()]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PatternInvalid);
    }

    #[test]
    fn auth_copy_leaves_the_refresh_token_behind() {
        let dir = tempfile::tempdir().unwrap();
        let (user, private) = (dir.path().join("user"), dir.path().join("private"));
        fs::create_dir(&user).unwrap();
        fs::create_dir(&private).unwrap();
        let copy = |auth: Value| {
            fs::write(user.join("auth.json"), auth.to_string()).unwrap();
            let _ = fs::remove_file(private.join("auth.json"));
            write_private_auth(Some(&user), &private, Duration::from_secs(60))
        };
        // {"exp":9999999999} and {"exp":1}
        let (fresh, stale) = ("h.eyJleHAiOjk5OTk5OTk5OTl9.s", "h.eyJleHAiOjF9.s");
        assert_eq!(jwt_expiry(fresh), Some(9_999_999_999));
        let secrets =
            copy(json!({"tokens": {"access_token": fresh, "refresh_token": "REFRESH-VALUE"}})).unwrap();
        assert!(secrets.contains(&"REFRESH-VALUE".to_owned()));
        let written = fs::read_to_string(private.join("auth.json")).unwrap();
        assert!(!written.contains("REFRESH-VALUE") && written.contains(fresh));

        let err = copy(json!({"tokens": {"access_token": stale, "refresh_token": "x"}})).unwrap_err();
        assert_eq!(err.code(), ErrorCode::CodexAuth);
        assert_eq!(copy(json!({})).unwrap_err().code(), ErrorCode::CodexAuth);
    }

    #[test]
    fn logs_lose_credentials_but_keep_meaning() {
        let text = "run ok Bearer abcdef123456 password=hunter22 \"api_key\": \"zzzzzzzz\" sk-abcdefghijklmnop \
                    -----BEGIN PRIVATE KEY-----\nMIIsecret\n-----END PRIVATE KEY----- tail input_tokens: 1234567";
        let out = redact(text, &["KNOWN-SECRET".into()]);
        for gone in ["abcdef123456", "hunter22", "zzzzzzzz", "sk-abc", "MIIsecret"] {
            assert!(!out.contains(gone), "{gone} in {out}");
        }
        assert!(out.starts_with("run ok ") && out.ends_with("tail input_tokens: 1234567"), "{out}");
        assert_eq!(
            redact("see (sk-ant-api03-abcdefgh) or /p?t=ghp_abcdefghijkl; task-abcdefghijklmnop stays", &[]),
            "see ([redacted] or /p?t=[redacted] task-abcdefghijklmnop stays"
        );
        assert_eq!(redact("x KNOWN-SECRET y", &["KNOWN-SECRET".into()]), "x [redacted] y");
    }

    #[test]
    fn an_explicit_binary_is_never_replaced_by_discovery() {
        let adapter =
            CodexAdapter::new(CodexConfig { binary: Some("/nonexistent/codex".into()), auth_home: None });
        let caps = adapter.capabilities();
        assert_eq!(caps.binary_path.as_deref(), Some("/nonexistent/codex"));
        assert!(!caps.available && caps.version.is_none() && !caps.supports_resume);
    }

    #[tokio::test]
    async fn brokered_strict_writes_zero_auth_json_and_zero_api_key_env_and_sanitizes_tool_env() {
        use std::collections::BTreeSet;
        use wovra_proxy::{
            AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
            StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
        };

        let mut vault = CredentialVault::new();
        vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-proj-REAL-SECRET-KEY-9999")));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "api.openai.com".into(),
        };
        let handle =
            StrictBrokerProxy::start_loopback(StrictBrokerConfig::new(vault, upstream)).await.unwrap();
        let allowed_models: BTreeSet<String> = ["gpt-5.4".to_owned()].into_iter().collect();
        let channel_token = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-1".into(),
                workspace_id: "ws-1".into(),
                provider_id: "openai".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models: allowed_models.clone(),
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        let raw_channel = channel_token.expose_channel_token().to_owned();

        let egress = EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), channel_token);
        let dir = tempfile::tempdir().unwrap();
        let (work, private, host_auth) =
            (dir.path().join("work"), dir.path().join("private"), dir.path().join("host-auth"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&private).unwrap();
        fs::create_dir_all(&host_auth).unwrap();
        let codex_bin = dir.path().join("codex");
        fs::write(&codex_bin, "#!/bin/sh\n").unwrap();
        fs::write(host_auth.join("auth.json"), r#"{"OPENAI_API_KEY":"sk-proj-HOST-SHOULD-NEVER-BE-COPIED"}"#)
            .unwrap();
        let good_attempt = AttemptIdentity { task_id: "t-1".into(), attempt_id: "att-1".into(), fence: 1 };
        let wrong_fence = AttemptIdentity { task_id: "t-1".into(), attempt_id: "att-1".into(), fence: 2 };

        // Missing EgressLaunchConfig MUST fail-closed (P0 #2) and write ZERO auth.json!
        let unbrokered = CodexAdapter::new(CodexConfig {
            binary: Some(codex_bin.clone()),
            auth_home: Some(host_auth.clone()),
        });
        let err = unbrokered
            .prepare_launch(&CodexLaunchSpec {
                bin: &codex_bin,
                work: &work,
                private: &private.join("unbrokered"),
                allowed_write: &["a.txt".into()],
                model: Some("gpt-5.4"),
                effort: None,
                timeout: Duration::from_secs(30),
                attempt: Some(&good_attempt),
                egress_override: None,
                accesses_buddy_private: false,
            })
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PolicyDenied);
        assert!(!private.join("unbrokered/home/auth.json").exists());

        let adapter = CodexAdapter::with_egress(
            CodexConfig { binary: Some(codex_bin.clone()), auth_home: Some(host_auth) },
            egress.clone(),
        );
        // Mismatched (attempt_id, fence) MUST fail-closed BEFORE launching!
        let fence_err = adapter
            .prepare_launch(&CodexLaunchSpec {
                bin: &codex_bin,
                work: &work,
                private: &private.join("bad-fence"),
                allowed_write: &["a.txt".into()],
                model: Some("gpt-5.4"),
                effort: None,
                timeout: Duration::from_secs(30),
                attempt: Some(&wrong_fence),
                egress_override: None,
                accesses_buddy_private: false,
            })
            .unwrap_err();
        assert_eq!(fence_err.code(), ErrorCode::PolicyDenied);

        let launch = adapter.prepare_launch(&CodexLaunchSpec {
            bin: &codex_bin,
            work: &work,
            private: &private,
            allowed_write: &["a.txt".into()],
            model: Some("gpt-5.4"),
            effort: None,
            timeout: Duration::from_secs(30),
            attempt: Some(&good_attempt),
            egress_override: None,
            accesses_buddy_private: true, // BrokeredStrict permits BuddyPrivate memory (U2)
        });
        // Without a verified OS sandbox (e.g. Windows) even an authorized launch MUST be refused.
        if !isolation::available() {
            assert_eq!(launch.unwrap_err().code(), ErrorCode::IsolationUnavailable);
            assert!(!private.join("home/auth.json").exists());
            handle.shutdown();
            return;
        }
        let (cmd, secrets, _last) = launch.unwrap();

        // P0 #3: Verify Codex is launched inside sandbox-exec with broker-only network (no general TCP)!
        assert_eq!(cmd.get_program(), std::ffi::OsStr::new("/usr/bin/sandbox-exec"));
        let args_joined: String = cmd.get_args().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ");
        assert!(args_joined.contains("(deny network-outbound)"), "{args_joined}");
        assert!(!args_joined.contains("(allow network-outbound (remote tcp))"), "{args_joined}");

        // ZERO auth.json in sandbox private home!
        assert!(!private.join("home/auth.json").exists(), "BrokeredStrict MUST NEVER write auth.json");
        let envs: Vec<(String, String)> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().into_owned(), v?.to_string_lossy().into_owned())))
            .collect();
        assert!(!envs.iter().any(|(k, _)| k == "OPENAI_API_KEY" || k == "ANTHROPIC_API_KEY"));
        assert!(!envs.iter().any(|(_, v)| v.contains("sk-proj-")));
        assert!(envs.iter().any(|(k, v)| k == "WOVRA_ATTEMPT_TOKEN" && v == &raw_channel));
        assert!(envs.iter().any(|(k, v)| k == "OPENAI_BASE_URL" && v.starts_with("http://127.0.0.1:")));
        assert_eq!(secrets, vec![raw_channel]);

        // Unlisted model is rejected before launch.
        let err = adapter
            .prepare_launch(&CodexLaunchSpec {
                bin: &codex_bin,
                work: &work,
                private: &private.join("p2"),
                allowed_write: &["a.txt".into()],
                model: Some("gpt-unlisted"),
                effort: None,
                timeout: Duration::from_secs(30),
                attempt: Some(&good_attempt),
                egress_override: None,
                accesses_buddy_private: false,
            })
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PolicyDenied);

        // Child tool subprocess env via SanitizedToolEnv inherits ZERO proxy auth or API keys!
        let tool_env = CodexAdapter::sanitized_tool_env(&private.join("home"), &private.join("tmp"));
        let sanitized_map = SanitizedToolEnv::sanitize_map(envs);
        assert!(!sanitized_map.contains_key("WOVRA_ATTEMPT_TOKEN"));
        assert!(!sanitized_map.contains_key("OPENAI_BASE_URL"));
        assert!(!sanitized_map.contains_key("OPENAI_API_KEY"));
        assert!(!tool_env.build_env_map().contains_key("WOVRA_ATTEMPT_TOKEN"));
        handle.shutdown();
    }

    #[test]
    fn scoped_egress_subscription_requires_non_forgeable_grant_live_revalidation_and_bans_buddy_private() {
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

        let endpoint = BrokerEndpoint::Loopback("127.0.0.1:43210".parse().unwrap());
        let (stripped, _) = StrippedAccessToken::from_codex_auth_json(
            r#"{"OPENAI_API_KEY":"sk-live-never","tokens":{"access_token":"sub-access-123","refresh_token":"sub-refresh-NEVER","expires_at_ms":9999999999999}}"#,
            1_000,
        )
        .unwrap();
        let (other_stripped, _) = StrippedAccessToken::from_codex_auth_json(
            r#"{"tokens":{"access_token":"sub-access-SWAPPED","expires_at_ms":9999999999999}}"#,
            1_000,
        )
        .unwrap();

        let attempt = AttemptIdentity { task_id: "task-1".into(), attempt_id: "att-sub-1".into(), fence: 1 };
        let other_attempt =
            AttemptIdentity { task_id: "task-1".into(), attempt_id: "att-sub-OTHER".into(), fence: 2 };
        let auth_private_flag = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(ManualClock(AtomicU64::new(1_000)));
        let mut gate = SubscriptionAuthGate::new("ws-std", "task-1", WorkspaceSensitivity::Standard);
        // Default OFF gate MUST refuse minting a VerifiedSubscriptionGrant!
        let gate_arc = Arc::new(RwLock::new(gate.clone()));
        assert_eq!(
            VerifiedSubscriptionGrant::mint(
                Arc::clone(&gate_arc),
                clock.clone(),
                &attempt,
                &stripped,
                1_000,
                Arc::clone(&auth_private_flag),
            )
            .unwrap_err()
            .code(),
            ErrorCode::PolicyDenied
        );

        // Full 3-layer SubscriptionAuthGate verification mints a non-forgeable grant.
        gate.workspace_subscription_enabled = true;
        gate.confirmation = Some(TaskOperatorConfirmation::create("ws-std", "task-1", "alice", 100));
        gate.presence_lease = Some(PresenceLease {
            lease_id: "lease-1".into(),
            expires_at_mono_ms: 5_000,
            screen_locked: false,
            online: true,
        });
        *gate_arc.write().unwrap() = gate;
        let grant = VerifiedSubscriptionGrant::mint(
            Arc::clone(&gate_arc),
            clock.clone(),
            &attempt,
            &stripped,
            1_000,
            Arc::clone(&auth_private_flag),
        )
        .unwrap();
        let verified = EgressLaunchConfig::ScopedEgressSubscription {
            connect_proxy_endpoint: endpoint.clone(),
            stripped_access_token: stripped,
            grant: grant.clone(),
            cutoff_hook: None,
        };
        // Swapping StrippedAccessToken on the same grant MUST fail-closed!
        let swapped = EgressLaunchConfig::ScopedEgressSubscription {
            connect_proxy_endpoint: endpoint,
            stripped_access_token: other_stripped,
            grant,
            cutoff_hook: None,
        };

        let dir = tempfile::tempdir().unwrap();
        let (work, private) = (dir.path().join("work"), dir.path().join("private"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&private).unwrap();
        let codex_bin = dir.path().join("codex");
        fs::write(&codex_bin, "#!/bin/sh\n").unwrap();
        let adapter = CodexAdapter::with_egress(
            CodexConfig { binary: Some(codex_bin.clone()), auth_home: None },
            verified,
        );

        // Swapped token MUST fail-closed!
        assert_eq!(
            adapter
                .prepare_launch(&CodexLaunchSpec {
                    bin: &codex_bin,
                    work: &work,
                    private: &private.join("swapped"),
                    allowed_write: &["a.txt".into()],
                    model: None,
                    effort: None,
                    timeout: Duration::from_secs(30),
                    attempt: Some(&attempt),
                    egress_override: Some(&swapped),
                    accesses_buddy_private: false,
                })
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );
        // Wrong launching attempt_id MUST fail-closed!
        assert_eq!(
            adapter
                .prepare_launch(&CodexLaunchSpec {
                    bin: &codex_bin,
                    work: &work,
                    private: &private.join("wrong-att"),
                    allowed_write: &["a.txt".into()],
                    model: None,
                    effort: None,
                    timeout: Duration::from_secs(30),
                    attempt: Some(&other_attempt),
                    egress_override: None,
                    accesses_buddy_private: false,
                })
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );

        // U2xU3: BuddyPrivate memory is HARD BANNED under ScopedEgressSubscription (both caller flag AND authoritative flag)!
        let err = adapter
            .prepare_launch(&CodexLaunchSpec {
                bin: &codex_bin,
                work: &work,
                private: &private,
                allowed_write: &["a.txt".into()],
                model: None,
                effort: None,
                timeout: Duration::from_secs(30),
                attempt: Some(&attempt),
                egress_override: None,
                accesses_buddy_private: true,
            })
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PolicyDenied);

        auth_private_flag.store(true, Ordering::SeqCst);
        assert_eq!(
            adapter
                .prepare_launch(&CodexLaunchSpec {
                    bin: &codex_bin,
                    work: &work,
                    private: &private.join("auth-priv"),
                    allowed_write: &["a.txt".into()],
                    model: None,
                    effort: None,
                    timeout: Duration::from_secs(30),
                    attempt: Some(&attempt),
                    egress_override: None,
                    accesses_buddy_private: false,
                })
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );
        auth_private_flag.store(false, Ordering::SeqCst);

        // Standard task without BuddyPrivate succeeds with stripped access token ONLY.
        let launch = adapter.prepare_launch(&CodexLaunchSpec {
            bin: &codex_bin,
            work: &work,
            private: &private,
            allowed_write: &["a.txt".into()],
            model: None,
            effort: None,
            timeout: Duration::from_secs(30),
            attempt: Some(&attempt),
            egress_override: None,
            accesses_buddy_private: false,
        });
        // Without a verified OS sandbox (e.g. Windows) even an authorized launch MUST be refused.
        if !isolation::available() {
            assert_eq!(launch.unwrap_err().code(), ErrorCode::IsolationUnavailable);
            assert!(!private.join("home/auth.json").exists());
            return;
        }
        let (cmd, secrets, _) = launch.unwrap();
        let written = fs::read_to_string(private.join("home/auth.json")).unwrap();
        assert!(written.contains("sub-access-123"));
        assert!(
            !written.contains("refresh_token")
                && !written.contains("OPENAI_API_KEY")
                && !written.contains("sk-live-never")
        );
        let envs: Vec<(String, String)> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().into_owned(), v?.to_string_lossy().into_owned())))
            .collect();
        assert!(!envs.iter().any(|(k, _)| k == "OPENAI_API_KEY" || k == "ANTHROPIC_API_KEY"));
        assert!(envs.iter().any(|(k, v)| k == "OPENAI_ACCESS_TOKEN" && v == "sub-access-123"));
        assert!(envs.iter().any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:43210"));
        assert_eq!(secrets, vec!["sub-access-123".to_owned()]);

        // Live launch re-validation (P0 #4): if screen locks OR lease expires AFTER minting,
        // subsequent launch MUST fail-closed!
        gate_arc.write().unwrap().presence_lease.as_mut().unwrap().screen_locked = true;
        let locked_err = adapter
            .prepare_launch(&CodexLaunchSpec {
                bin: &codex_bin,
                work: &work,
                private: &private.join("after-lock"),
                allowed_write: &["a.txt".into()],
                model: None,
                effort: None,
                timeout: Duration::from_secs(30),
                attempt: Some(&attempt),
                egress_override: None,
                accesses_buddy_private: false,
            })
            .unwrap_err();
        assert_eq!(locked_err.code(), ErrorCode::PolicyDenied);

        gate_arc.write().unwrap().presence_lease.as_mut().unwrap().screen_locked = false;
        clock.0.store(6_000, Ordering::SeqCst); // Past expires_at_mono_ms (5_000)
        let expired_err = adapter
            .prepare_launch(&CodexLaunchSpec {
                bin: &codex_bin,
                work: &work,
                private: &private.join("after-expiry"),
                allowed_write: &["a.txt".into()],
                model: None,
                effort: None,
                timeout: Duration::from_secs(30),
                attempt: Some(&attempt),
                egress_override: None,
                accesses_buddy_private: false,
            })
            .unwrap_err();
        assert_eq!(expired_err.code(), ErrorCode::PolicyDenied);
    }
}
