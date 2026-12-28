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
    adapter::TurnControl,
    error::{ErrorCode, M1Error, Result, fail},
    isolation::minimal_path,
    sandbox::WorkspaceGuard,
    supervisor::{self, Hooks, Limits},
    util::clip,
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
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
    },
    #[serde(rename = "claude", alias = "claude_code")]
    ClaudeCode {
        prompt: String,
        #[serde(default)]
        model: Option<String>,
    },
    /// The configured agent that speaks the Agent Client Protocol over stdio.
    #[serde(rename = "acp", alias = "acp_stdio")]
    AcpStdio {
        prompt: String,
        /// Continues this session of the agent. An agent that cannot do that refuses; a new
        /// session never takes its place.
        #[serde(default)]
        resume_session: Option<String>,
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
    pub on_spawn: &'a mut dyn FnMut(u32) -> Result<()>,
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
    version: OnceLock<Option<String>>,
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
        Self { binary, auth_home, version: OnceLock::new() }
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
        args.push("-".into());
        args
    }

    /// Configuration written to the attempt's private `CODEX_HOME`.
    pub fn exec_config(work: &Path, tmp: &Path, allowed_write: &[String]) -> Result<String> {
        let quote = |p: &Path| Ok::<_, M1Error>(serde_json::to_string(&p.display().to_string())?);
        let mut out = format!(
            "approval_policy = \"never\"\ndefault_permissions = \"{PROFILE}\"\nweb_search = \"disabled\"\n\n\
             [permissions.{PROFILE}.filesystem]\n\":minimal\" = \"read\"\n\":slash_tmp\" = \"deny\"\n\":tmpdir\" = \"deny\"\n"
        );
        let mut rules = vec![(work.to_path_buf(), "read"), (tmp.to_path_buf(), "write")];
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
            EngineSpec::Codex { prompt, model } => {
                self.run_codex(prompt, model.as_deref(), &TurnControl::default(), ctx)
            }
            EngineSpec::ClaudeCode { .. } | EngineSpec::AcpStdio { .. } => {
                fail(ErrorCode::InvalidArgument, "this adapter runs Codex only")
            }
        }
    }

    /// Whether a run could start now: a program that can be executed and a login.
    pub(crate) fn ready(&self) -> Result<()> {
        if self.binary.as_deref().is_none_or(|b| !crate::adapter::is_executable(b)) {
            return fail(
                ErrorCode::CodexUnavailable,
                "codex binary not found; set WOVRA_CODEX_BIN or install Codex",
            );
        }
        if !self.auth_home.as_ref().is_some_and(|h| h.join("auth.json").is_file()) {
            return fail(ErrorCode::CodexAuth, "no Codex login found; run `codex login` first");
        }
        Ok(())
    }

    pub(crate) fn run_codex(
        &self,
        prompt: &str,
        model: Option<&str>,
        control: &TurnControl,
        ctx: &mut RunContext<'_>,
    ) -> Result<String> {
        let Some(bin) = self.usable_binary() else {
            return fail(
                ErrorCode::CodexUnavailable,
                "codex binary not found; set WOVRA_CODEX_BIN or install Codex",
            );
        };
        let (home, tmp) = (ctx.private.join("home"), ctx.private.join("tmp"));
        for dir in [&home, &tmp] {
            crate::util::create_private_dir(dir)?;
        }
        fs::write(home.join("config.toml"), Self::exec_config(ctx.work, &tmp, ctx.allowed_write)?)?;
        *ctx.secrets = write_private_auth(self.auth_home.as_deref(), &home, ctx.timeout)?;
        let secrets = &*ctx.secrets;

        let last_message = ctx.private.join("last-message.txt");
        let mut cmd = Command::new(bin);
        cmd.args(Self::exec_args(ctx.work, &last_message, model))
            .current_dir(ctx.work)
            .env_clear()
            .env("HOME", &home)
            .env("CODEX_HOME", &home)
            .env("TMPDIR", &tmp)
            .env("PATH", minimal_path())
            .env("LANG", "en_US.UTF-8")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        // Needed to reach the API behind a proxy; the shell policy keeps them from tools.
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"] {
            if let Some(value) = env::var_os(key).or_else(|| env::var_os(key.to_ascii_lowercase())) {
                cmd.env(key, value);
            }
        }

        let started = Instant::now();
        let mut events = EventReader::new(secrets);
        let on_event = &mut *ctx.on_event;
        let mut on_stdout = |bytes: &[u8]| events.push(bytes, started, on_event);
        let (record, ran) = (&mut *ctx.on_spawn, ctx.started);
        let mut on_spawn = |pid| {
            record(pid)?;
            ran.set(true);
            Ok(())
        };
        let mut on_poll = || control.cancel_requested();
        let hooks = Hooks {
            stdin: Some(prompt.as_bytes().to_vec()),
            cancel: Some(ctx.cancel),
            on_spawn: Some(&mut on_spawn),
            on_stdout: Some(&mut on_stdout),
            on_poll: Some(&mut on_poll),
            ..Hooks::default()
        };
        let out = supervisor::run(cmd, Limits::new(ctx.timeout, 16 * 1024 * 1024, 1024 * 1024), hooks);
        events.finish(started, &mut *ctx.on_event);
        ctx.log.push_str(&events.log);
        let out = out?;
        let stderr = redact(&String::from_utf8_lossy(&out.stderr), secrets);
        if !stderr.trim().is_empty() {
            ctx.log.push_str(&format!("[stderr]\n{stderr}\n"));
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
        Ok(clip(&summary, 4000).to_owned())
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

/// Copies the minimum login state into the attempt's private home and returns the values to
/// redact. The refresh token stays behind: a copy that refreshed itself would rotate the
/// token and log the user out.
fn write_private_auth(auth_home: Option<&Path>, home: &Path, needed_for: Duration) -> Result<Vec<String>> {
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

/// Removes known secrets and anything shaped like a credential, plus the user's home path.
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut text = secrets.iter().filter(|s| s.len() >= 8).fold(text.to_owned(), |t, s| {
        // A line that is not valid JSON may still quote a value the way JSON would.
        let quoted = s.replace('/', "\\/");
        t.replace(s.as_str(), "[redacted]").replace(&quoted, "[redacted]")
    });
    for var in ["HOME", "USERPROFILE"] {
        if let Some(home) = env::var(var).ok().filter(|h| h.len() > 1) {
            text = text.replace(&home, "~");
        }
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
}
