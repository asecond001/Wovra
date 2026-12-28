//! Adapter for agents that speak the [Agent Client Protocol](https://agentclientprotocol.com)
//! version 1 over stdio: one JSON-RPC 2.0 message per line.
//!
//! The agent runs in [`AgentBox`]. A turn is `initialize`, then `session/new` or
//! `session/resume`, then one `session/prompt`. It counts only if every line is a valid message
//! and the prompt was answered with `end_turn`; the exit code alone proves nothing.
//!
//! What the agent can do is taken from its answer to `initialize`:
//!
//! * the standard `agentCapabilities`, where `sessionCapabilities.resume` stands for resuming,
//!   cancelling and streaming belong to every agent, and steering does not exist;
//! * Wovra's extension: an object `capabilities` with the booleans `resume`, `cancel`, `steer`
//!   and `streaming`. It replaces the above, and what it leaves out is not supported.
//!
//! A list `requiredCapabilities` names what the agent insists on; an unknown entry ends the run.
//!
//! Text arrives in small pieces, and a credential may be cut anywhere. Pieces are therefore put
//! together until redaction can see whole lines before anything is handed out or logged.

use crate::{
    adapter::{
        self, ActiveTurn, AdapterInfo, AgentAdapter, AgentEngineKind, AgentTurnRequest, AgentTurnResult,
        EngineCapabilities, Lines, Log, Proxies,
    },
    codex::{RunContext, StreamEvent, redact, redact_values},
    error::{ErrorCode, M1Error, Result, fail},
    isolation::{self, AgentBox},
    supervisor::{self, Hooks, Limits, Termination},
    util::clip,
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    env,
    ffi::OsString,
    fmt,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const PROTOCOL_VERSION: u64 = 1;
const CAPABILITIES: [&str; 4] = ["resume", "cancel", "steer", "streaming"];
/// Time for the agent to open a session.
const HANDSHAKE: Duration = Duration::from_secs(60);
/// Time for the agent to answer after `session/cancel`.
const CANCEL_GRACE: Duration = Duration::from_secs(2);
/// Time for the agent to exit once its input has ended.
const EXIT_GRACE: Duration = Duration::from_secs(2);
const MAX_OUTPUT: usize = 256 * 1024 * 1024;
const MAX_LINE: usize = 16 * 1024 * 1024;
/// Text without a safe place to cut it that is held back at most.
const MAX_HELD: usize = 64 * 1024;
const MAX_ANSWER: usize = 64 * 1024;
/// "Authentication required" in the protocol.
const AUTH_REQUIRED: i64 = -32000;
/// Variables of the sandbox that a configuration cannot replace.
const RESERVED: &[&str] = &["HOME", "TMPDIR", "PATH", "LANG", "PYTHONDONTWRITEBYTECODE"];

#[derive(Clone, Default)]
pub struct AcpConfig {
    /// `WOVRA_ACP_BIN`. There is no default agent.
    pub binary: Option<PathBuf>,
    /// `WOVRA_ACP_ARGS`, a JSON array of strings.
    pub args: Vec<String>,
    /// Variables for the agent, usually its login. Their values are redacted everywhere.
    /// `WOVRA_ACP_ENV` lists the names of variables to pass on, separated by commas.
    pub env: Vec<(String, String)>,
    /// Directories besides the program itself that it is loaded from (`WOVRA_ACP_RUNTIME_DIRS`).
    pub runtime_dirs: Vec<PathBuf>,
    /// Whether the agent may use the network, e.g. for its model (`WOVRA_ACP_NETWORK=1`).
    pub network: bool,
    /// Why the configuration cannot be used. Reported instead of running something else.
    pub invalid: Option<String>,
}

impl fmt::Debug for AcpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpConfig")
            .field("binary", &self.binary)
            .field("env", &self.env.iter().map(|(name, _)| name).collect::<Vec<_>>())
            .field("runtime_dirs", &self.runtime_dirs)
            .field("network", &self.network)
            .field("invalid", &self.invalid)
            .finish_non_exhaustive()
    }
}

impl AcpConfig {
    pub(crate) fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Self {
        let mut out = Self {
            binary: var("WOVRA_ACP_BIN").map(Into::into),
            runtime_dirs: var("WOVRA_ACP_RUNTIME_DIRS")
                .map(|v| env::split_paths(&v).collect())
                .unwrap_or_default(),
            network: var("WOVRA_ACP_NETWORK").is_some_and(|v| v == "1"),
            ..Self::default()
        };
        if let Some(args) = var("WOVRA_ACP_ARGS") {
            match args.to_str().and_then(|a| serde_json::from_str(a).ok()) {
                Some(args) => out.args = args,
                None => out.invalid = Some("WOVRA_ACP_ARGS is not a JSON array of strings".into()),
            }
        }
        for name in var("WOVRA_ACP_ENV").unwrap_or_default().to_string_lossy().split(',').map(str::trim) {
            match var(name).filter(|_| !name.is_empty()).map(OsString::into_string) {
                Some(Ok(value)) => out.env.push((name.into(), value)),
                Some(Err(_)) => out.invalid = Some(format!("{name} is not valid text")),
                None => {}
            }
        }
        out
    }
}

pub struct AcpAdapter {
    config: AcpConfig,
}

impl AcpAdapter {
    pub fn new(config: AcpConfig) -> Self {
        Self { config }
    }

    fn usable_binary(&self) -> Result<&Path> {
        let why = match (&self.config.invalid, self.config.binary.as_deref()) {
            (Some(why), _) => why.clone(),
            (None, Some(b)) if adapter::is_executable(b) => return Ok(b),
            (None, Some(b)) => format!("{} is not an executable file", b.display()),
            (None, None) => "no ACP agent is configured; set WOVRA_ACP_BIN".into(),
        };
        fail(ErrorCode::AcpUnavailable, why)
    }

    fn ready(&self) -> Result<()> {
        self.usable_binary()?;
        if !isolation::available() {
            return fail(
                ErrorCode::IsolationUnavailable,
                "no verified sandbox for ACP agents on this platform",
            );
        }
        Ok(())
    }
}

impl AgentAdapter for AcpAdapter {
    fn kind(&self) -> AgentEngineKind {
        AgentEngineKind::AcpStdio
    }

    fn info(&self) -> AdapterInfo {
        let unknown =
            EngineCapabilities { protocol_version: PROTOCOL_VERSION.to_string(), ..Default::default() };
        AdapterInfo {
            capabilities_known: false,
            ..adapter::describe(self.kind(), self.config.binary.as_deref(), None, unknown, self.ready())
        }
    }

    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult> {
        if request.model.is_some() {
            return Err(M1Error::capability_unsupported("model"));
        }
        let binary = self.usable_binary()?;
        let mut proxies = if self.config.network { Proxies::from_env() } else { Proxies::default() };
        *ctx.secrets = self.config.env.iter().map(|(_, value)| value.clone()).collect();
        ctx.secrets.append(&mut proxies.secrets);
        let secrets = &*ctx.secrets;

        let mut cmd = AgentBox {
            work: ctx.work,
            private: ctx.private,
            program: binary,
            runtime: &self.config.runtime_dirs,
            network: self.config.network,
            local_ports: &proxies.ports,
        }
        .command(&self.config.args)?;
        proxies.apply(&mut cmd);
        cmd.envs(
            self.config.env.iter().filter(|(k, _)| !RESERVED.contains(&k.as_str())).map(|(k, v)| (k, v)),
        );

        let (tx, input) = mpsc::channel();
        let client = RefCell::new(Client {
            request,
            secrets,
            work: std::fs::canonicalize(ctx.work)?,
            cancel: ctx.cancel,
            ran: ctx.started,
            on_event: &mut *ctx.on_event,
            timeout: ctx.timeout,
            started: Instant::now(),
            lines: Lines::default(),
            received: 0,
            log: Log::new(secrets),
            held: Held::default(),
            answer: String::new(),
            out: Some(tx),
            next_id: 0,
            pending: HashMap::new(),
            capabilities: EngineCapabilities::default(),
            session: None,
            turn: None,
            tools: HashMap::new(),
            cancel_sent: None,
            cancelled: false,
            outcome: None,
            leave_until: None,
        });
        client.borrow_mut().open();
        let mut on_stdout = |bytes: &[u8]| client.borrow_mut().receive(bytes);
        let mut on_poll = || client.borrow_mut().poll();
        let hooks = Hooks {
            input: Some(input),
            on_spawn: Some(&mut *ctx.on_spawn),
            on_stdout: Some(&mut on_stdout),
            on_poll: Some(&mut on_poll),
            stream_only: true,
            ..Hooks::default()
        };
        let out = supervisor::run(cmd, Limits::new(ctx.timeout, 0, 1024 * 1024), hooks);
        let mut client = client.into_inner();
        client.end();
        let Client { log, received, outcome, answer, session, cancelled, .. } = client;
        let cancelled = cancelled || ctx.cancel.load(Ordering::SeqCst);
        ctx.log.push_str(&log.text);
        let out = out?;
        let stderr = redact(&String::from_utf8_lossy(&out.stderr), secrets);
        if !stderr.trim().is_empty() {
            ctx.log.push_str(&format!("[stderr]\n{stderr}\n"));
        }
        // `Cancelled` means that the client ended the run and is explained by `outcome`.
        let exit_code = out.exit_code;
        let stopped = out.termination == Termination::Cancelled;
        if !stopped {
            out.completed("the ACP agent")?;
        }
        match outcome {
            Some(Err(e)) => Err(e),
            _ if cancelled => fail(ErrorCode::ProcessCancelled, "the turn was cancelled"),
            Some(Ok(())) if stopped || exit_code == Some(0) => {
                let summary = redact(answer.trim(), secrets);
                let summary = if summary.is_empty() { "the agent completed the turn" } else { &summary };
                Ok(AgentTurnResult {
                    summary: clip(summary, 4000).to_owned(),
                    session_id: session.filter(|s| redact(s, secrets) == *s),
                })
            }
            _ => {
                let not_run = adapter::not_run(exit_code, &stderr, ErrorCode::AcpUnavailable);
                if let Some(e) = not_run.filter(|_| received == 0) {
                    return Err(e);
                }
                if exit_code == Some(0) {
                    return fail(ErrorCode::AcpProtocol, "the agent exited without completing the prompt");
                }
                fail(
                    ErrorCode::AcpFailed,
                    format!("the agent exited with {exit_code:?}: {}", clip(stderr.trim(), 600)),
                )
            }
        }
    }
}

/// Reads the answer to `initialize`.
fn negotiate(answer: &Value) -> Result<EngineCapabilities> {
    let version = answer.get("protocolVersion").and_then(Value::as_u64);
    if version != Some(PROTOCOL_VERSION) {
        let given = answer.get("protocolVersion").unwrap_or(&Value::Null).to_string();
        return fail(
            ErrorCode::AcpProtocol,
            format!("the agent answered with protocol version {}, not {PROTOCOL_VERSION}", clip(&given, 40)),
        );
    }
    let object = |key: &str| match answer.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v @ Value::Object(_)) => Ok(Some(v)),
        Some(_) => fail(ErrorCode::AcpProtocol, format!("{key} is not an object")),
    };
    match answer.get("requiredCapabilities") {
        None | Some(Value::Null) => {}
        Some(Value::Array(names)) => {
            for name in names {
                match name.as_str() {
                    Some(known) if CAPABILITIES.contains(&known) => {}
                    Some(unknown) => return Err(M1Error::capability_unsupported(clip(unknown, 80))),
                    None => {
                        return fail(
                            ErrorCode::AcpProtocol,
                            "requiredCapabilities holds something else than names",
                        );
                    }
                }
            }
        }
        Some(_) => return fail(ErrorCode::AcpProtocol, "requiredCapabilities is not a list"),
    }
    let standard = object("agentCapabilities")?;
    let mut out = EngineCapabilities {
        resume: standard.and_then(|c| c.pointer("/sessionCapabilities/resume")).is_some_and(Value::is_object),
        cancel: true,
        steer: false,
        streaming: true,
        protocol_version: PROTOCOL_VERSION.to_string(),
    };
    if let Some(own) = object("capabilities")? {
        let [resume, cancel, steer, streaming] = CAPABILITIES.map(|name| match own.get(name) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => fail(ErrorCode::AcpProtocol, format!("capability {name:?} is not true or false")),
        });
        (out.resume, out.cancel, out.steer, out.streaming) = (resume?, cancel?, steer?, streaming?);
    }
    Ok(out)
}

/// What a request of ours was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Initialize,
    New,
    Resume,
    Prompt,
    Steer,
}

impl Call {
    fn method(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::New => "session/new",
            Self::Resume => "session/resume",
            Self::Prompt => "session/prompt",
            Self::Steer => "session/steer",
        }
    }
}

/// Pieces of one kind of text that have not been handed out yet.
#[derive(Default)]
struct Held {
    kind: String,
    text: String,
    /// The rest up to the next change of kind is dropped, because it cannot be checked.
    dropping: bool,
}

struct Client<'a> {
    request: &'a AgentTurnRequest,
    secrets: &'a [String],
    work: PathBuf,
    cancel: &'a AtomicBool,
    ran: &'a Cell<bool>,
    on_event: &'a mut dyn FnMut(&StreamEvent),
    timeout: Duration,
    started: Instant,
    lines: Lines,
    received: usize,
    log: Log<'a>,
    held: Held,
    /// The agent's words since its last tool call.
    answer: String,
    /// `None` once the conversation is over, which ends the agent's input.
    out: Option<mpsc::Sender<Vec<u8>>>,
    next_id: u64,
    pending: HashMap<u64, Call>,
    capabilities: EngineCapabilities,
    session: Option<String>,
    turn: Option<ActiveTurn>,
    /// Kind and affected paths of the tool calls announced so far.
    tools: HashMap<String, (String, Vec<String>)>,
    /// When `session/cancel` was sent.
    cancel_sent: Option<Instant>,
    /// The cancellation is somebody's decision, not the approaching end of the time.
    cancelled: bool,
    outcome: Option<Result<()>>,
    /// Until when the agent may exit by itself.
    leave_until: Option<Instant>,
}

impl Client<'_> {
    // ------------------------------------------------------------------ sending

    fn send(&mut self, message: Value) {
        if let Some(out) = &self.out {
            // Fails only when the agent is gone, which its exit will tell.
            let _ = out.send(format!("{message}\n").into_bytes());
        }
    }

    fn call(&mut self, call: Call, params: Value) {
        self.next_id += 1;
        self.pending.insert(self.next_id, call);
        self.send(json!({ "jsonrpc": "2.0", "id": self.next_id, "method": call.method(), "params": params }));
    }

    fn open(&mut self) {
        // The agent uses its own tools inside of the sandbox. Ours are not offered.
        let params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "clientCapabilities": { "fs": { "readTextFile": false, "writeTextFile": false }, "terminal": false },
            "clientInfo": { "name": "wovra", "version": env!("CARGO_PKG_VERSION") },
        });
        self.call(Call::Initialize, params);
    }

    // ------------------------------------------------------------------- ending

    fn fail(&mut self, code: ErrorCode, message: impl Into<String>) {
        self.finish(Err(M1Error::new(code, message)));
    }

    /// Ends the conversation. An error replaces an earlier success, never the reverse.
    fn finish(&mut self, outcome: Result<()>) {
        if !matches!(self.outcome, Some(Err(_))) {
            self.outcome = Some(outcome);
        }
        self.flush();
        if let Some(turn) = self.turn.take() {
            let unsent = turn.messages.try_iter().count();
            let unanswered = self.pending.values().filter(|c| **c == Call::Steer).count();
            for _ in 0..unsent + unanswered {
                self.event("steer.unconfirmed", "the turn ended first");
            }
        }
        self.out = None;
    }

    /// Ends the conversation with an agent that did nothing wrong, which may exit by itself.
    fn part(&mut self, outcome: Result<()>) {
        self.leave_until = Some(Instant::now() + EXIT_GRACE);
        self.finish(outcome);
    }

    /// The process has ended or was stopped.
    fn end(&mut self) {
        let rest = self.lines.rest();
        self.line(&rest);
        self.flush();
        self.turn = None;
        self.out = None;
    }

    /// Runs every few milliseconds; `true` stops the agent.
    fn poll(&mut self) -> bool {
        let stop = self.cancel.load(Ordering::SeqCst) || self.request.control.cancel_requested();
        self.cancelled |= stop && self.outcome.is_none();
        if self.outcome.is_some() {
            return self.leave_until.is_none_or(|until| Instant::now() >= until);
        }
        if self.session.is_none() && self.started.elapsed() >= HANDSHAKE {
            self.fail(ErrorCode::ProcessTimeout, "the agent did not open a session in time");
            return true;
        }
        // A turn that runs out of time is ended politely as well, within the same limit.
        let margin = CANCEL_GRACE.min(self.timeout / 10);
        if stop || self.started.elapsed() + margin >= self.timeout {
            match self.cancel_sent {
                None if self.turn.is_some() && self.capabilities.cancel => {
                    self.cancel_sent = Some(Instant::now());
                    self.send(json!({ "jsonrpc": "2.0", "method": "session/cancel", "params": { "sessionId": self.session } }));
                    self.event("cancel.sent", "");
                }
                None => return stop,
                Some(at) if stop && at.elapsed() >= CANCEL_GRACE => return true,
                Some(_) => {}
            }
        }
        while let Some(text) = self.turn.as_ref().and_then(|t| t.messages.try_recv().ok()) {
            let params = json!({ "sessionId": self.session, "prompt": [{ "type": "text", "text": text }] });
            self.call(Call::Steer, params);
        }
        false
    }

    // ---------------------------------------------------------------- receiving

    fn receive(&mut self, bytes: &[u8]) {
        self.received = self.received.saturating_add(bytes.len());
        for line in self.lines.push(bytes) {
            self.line(&line);
        }
        if self.received > MAX_OUTPUT || self.lines.pending() > MAX_LINE {
            self.fail(ErrorCode::ProcessOutputLimit, "the agent printed too much");
        }
    }

    fn line(&mut self, raw: &[u8]) {
        if matches!(self.outcome, Some(Err(_))) || raw.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let message = serde_json::from_slice::<Value>(raw).ok();
        let shown = message
            .as_ref()
            .map_or_else(|| String::from_utf8_lossy(raw).into_owned(), |m| self.clean(m).to_string());
        if !message.as_ref().is_some_and(is_text_piece) {
            self.flush();
            self.log.line(&shown);
        }
        let understood = match message.as_ref().filter(|m| m.get("jsonrpc").is_some_and(|v| v == "2.0")) {
            Some(m) => self.message(m),
            None => false,
        };
        if !understood {
            let shown = redact(&shown, self.secrets);
            self.fail(
                ErrorCode::AcpProtocol,
                format!("not a valid JSON-RPC 2.0 message: {:?}", clip(&shown, 160)),
            );
        }
    }

    fn clean(&self, value: &Value) -> Value {
        let mut value = value.clone();
        redact_values(&mut value, self.secrets);
        value
    }

    /// `false` for a message that JSON-RPC or the protocol does not allow.
    fn message(&mut self, m: &Value) -> bool {
        let id = m.get("id");
        if let Some(method) = m.get("method") {
            let Some(method) = method.as_str() else { return false };
            let params = m.get("params").unwrap_or(&Value::Null);
            return match id {
                Some(id @ (Value::String(_) | Value::Number(_))) => {
                    self.asked(id, method, params);
                    true
                }
                Some(_) => false,
                None if method == "session/update" => self.update(params),
                // Notifications nobody has to understand.
                None => true,
            };
        }
        let Some(call) = id.and_then(Value::as_u64).and_then(|id| self.pending.remove(&id)) else {
            return false;
        };
        match (m.get("result"), m.get("error")) {
            (Some(result), None) => self.answered(call, result),
            (None, Some(error)) => {
                let (Some(code), Some(why)) =
                    (error.get("code").and_then(Value::as_i64), error.get("message").and_then(Value::as_str))
                else {
                    return false;
                };
                let why = redact(why, self.secrets);
                let why = clip(&why, 600);
                match call {
                    Call::Steer => self.event("steer.rejected", why),
                    _ if code == AUTH_REQUIRED => {
                        self.fail(ErrorCode::AcpAuth, format!("the agent is not logged in: {why}"))
                    }
                    _ => self
                        .fail(ErrorCode::AcpFailed, format!("{} failed with {code}: {why}", call.method())),
                }
                true
            }
            _ => false,
        }
    }

    fn answered(&mut self, call: Call, result: &Value) -> bool {
        match call {
            Call::Initialize => match negotiate(result) {
                Ok(capabilities) => self.negotiated(capabilities),
                Err(e) => self.part(Err(e)),
            },
            Call::New => match result.get("sessionId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                Some(session) => self.prompt(session.to_owned()),
                None => return false,
            },
            Call::Resume => {
                let asked = self.request.resume_session.clone().unwrap_or_default();
                if result.get("sessionId").is_some_and(|s| s != asked.as_str()) {
                    self.fail(ErrorCode::AcpProtocol, "the agent resumed a different session");
                    return true;
                }
                self.prompt(asked);
            }
            Call::Prompt => return self.stopped(result),
            Call::Steer => self.event("steer.accepted", ""),
        }
        true
    }

    fn negotiated(&mut self, capabilities: EngineCapabilities) {
        let c = &capabilities;
        let shown =
            format!("resume={} cancel={} steer={} streaming={}", c.resume, c.cancel, c.steer, c.streaming);
        self.event("session.negotiated", &shown);
        let can_resume = capabilities.resume;
        self.capabilities = capabilities;
        let mut params = json!({ "cwd": self.work.display().to_string(), "mcpServers": [] });
        match &self.request.resume_session {
            None => self.call(Call::New, params),
            Some(_) if !can_resume => self.part(Err(M1Error::capability_unsupported("resume"))),
            Some(session) => {
                params["sessionId"] = json!(session);
                self.call(Call::Resume, params);
            }
        }
    }

    fn prompt(&mut self, session: String) {
        // From here on the turn may cost something.
        self.ran.set(true);
        let params =
            json!({ "sessionId": session, "prompt": [{ "type": "text", "text": self.request.prompt }] });
        self.event("session.ready", &session);
        self.session = Some(session);
        self.turn = Some(self.request.control.begin(self.capabilities.clone()));
        self.call(Call::Prompt, params);
    }

    /// The prompt was answered. This alone decides how the turn ended.
    fn stopped(&mut self, result: &Value) -> bool {
        let Some(reason) = result.get("stopReason").and_then(Value::as_str) else { return false };
        let outcome = match reason {
            "end_turn" => Ok(()),
            "cancelled" if self.cancelled => fail(ErrorCode::ProcessCancelled, "the turn was cancelled"),
            "cancelled" if self.cancel_sent.is_some() => {
                fail(ErrorCode::ProcessTimeout, "the turn ran out of time")
            }
            "cancelled" | "max_tokens" | "max_turn_requests" | "refusal" => {
                fail(ErrorCode::AcpFailed, format!("the agent stopped early: {reason}"))
            }
            _ => return false,
        };
        self.part(outcome);
        true
    }

    fn update(&mut self, params: &Value) -> bool {
        let (Some(session), Some(update)) =
            (params.get("sessionId").and_then(Value::as_str), params.get("update"))
        else {
            return false;
        };
        let Some(kind) = update.get("sessionUpdate").and_then(Value::as_str) else { return false };
        // Before the session is known, an update cannot belong to our prompt.
        if self.session.is_none() {
            return true;
        }
        if self.session.as_deref() != Some(session) {
            return false;
        }
        if let Some(text) = text_piece(update) {
            self.hold(kind, text);
            return true;
        }
        self.flush();
        if let Some(id) = update.get("toolCallId").and_then(Value::as_str) {
            if kind == "tool_call" {
                self.answer.clear();
            }
            self.note_tool(id, update);
        }
        let update = self.clean(update);
        let shown: Vec<&str> = ["title", "kind", "status"]
            .iter()
            .filter_map(|k| update.get(k).and_then(Value::as_str))
            .collect();
        self.event(kind, &shown.join(" "));
        true
    }

    // -------------------------------------------------------------- permissions

    fn note_tool(&mut self, id: &str, update: &Value) {
        let tool = self.tools.entry(id.to_owned()).or_default();
        if let Some(kind) = update.get("kind").and_then(Value::as_str) {
            kind.clone_into(&mut tool.0);
        }
        if let Some(places) = update.get("locations").and_then(Value::as_array) {
            tool.1 = places
                .iter()
                .map(|l| l.get("path").and_then(Value::as_str).unwrap_or("..").to_owned())
                .collect();
        }
    }

    fn asked(&mut self, id: &Value, method: &str, params: &Value) {
        let known = params.get("sessionId").and_then(Value::as_str) == self.session.as_deref();
        let answer = match method {
            "session/request_permission" if known => json!({ "outcome": self.permission(params) }),
            _ => {
                // Neither files nor terminals of ours were offered.
                let error = json!({ "code": -32601, "message": "method not found" });
                return self.send(json!({ "jsonrpc": "2.0", "id": id, "error": error }));
            }
        };
        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": answer }));
    }

    /// Nobody is there to ask, so work on files of the attempt is allowed, once at a time, and
    /// everything else is not. The sandbox and the check of the tree hold regardless.
    fn permission(&mut self, params: &Value) -> Value {
        let call = params.get("toolCall").unwrap_or(&Value::Null);
        let id = call.get("toolCallId").and_then(Value::as_str).unwrap_or_default().to_owned();
        self.note_tool(&id, call);
        let (kind, places) = self.tools[&id].clone();
        let inside = |p: &String| {
            let path = Path::new(p);
            (path.is_relative() || path.starts_with(&self.work))
                && !path.components().any(|c| c == Component::ParentDir)
        };
        let allowed = matches!(kind.as_str(), "read" | "edit" | "delete" | "move" | "search" | "think")
            && places.iter().all(inside);
        let wanted = if allowed { "allow_once" } else { "reject_once" };
        let shown = redact(&format!("{kind} {}", places.join(" ")), self.secrets);
        let options = params.get("options").and_then(Value::as_array).into_iter().flatten();
        let option = options
            .filter(|o| o.get("kind").is_some_and(|k| k == wanted))
            .find_map(|o| o.get("optionId").and_then(Value::as_str))
            .filter(|_| self.cancel_sent.is_none());
        self.event(
            if allowed && option.is_some() { "permission.allowed" } else { "permission.refused" },
            &shown,
        );
        match option {
            Some(option) => json!({ "outcome": "selected", "optionId": option }),
            None => json!({ "outcome": "cancelled" }),
        }
    }

    // --------------------------------------------------------- events and text

    /// `text` has been redacted, or is ours.
    fn event(&mut self, event_type: &str, text: &str) {
        let event_type = redact(event_type, self.secrets);
        let preview = redact(&text.replace('\n', " "), self.secrets);
        (self.on_event)(&StreamEvent {
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            event_type: clip(&event_type, 80).to_owned(),
            preview: clip(preview.trim(), 160).to_owned(),
        });
    }

    fn hold(&mut self, kind: &str, piece: &str) {
        if self.held.kind != kind {
            self.flush();
            kind.clone_into(&mut self.held.kind);
        }
        if self.held.dropping {
            return;
        }
        self.held.text.push_str(piece);
        if let Some(end) = safe_cut(&self.held.text, self.secrets) {
            let rest = self.held.text.split_off(end);
            let ready = std::mem::replace(&mut self.held.text, rest);
            self.hand_out(&ready);
        }
        if self.held.text.len() > MAX_HELD {
            self.held.text.clear();
            self.held.dropping = true;
            self.hand_out("[text omitted: too long to be checked for credentials]");
        }
    }

    fn flush(&mut self) {
        let text = std::mem::take(&mut self.held.text);
        self.hand_out(&text);
        self.held = Held::default();
    }

    fn hand_out(&mut self, text: &str) {
        if text.trim().is_empty() {
            return;
        }
        let text = redact(text, self.secrets);
        let kind = self.held.kind.clone();
        self.log.line(&json!({ "type": kind, "text": text }).to_string());
        if kind == "agent_message_chunk" && self.answer.len() < MAX_ANSWER {
            self.answer.push_str(&text);
        }
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            self.event(&kind, line);
        }
    }
}

/// Text of an update that belongs to a longer text.
fn text_piece(update: &Value) -> Option<&str> {
    let kind = update.get("sessionUpdate").and_then(Value::as_str)?;
    let text = update.get("content").filter(|c| c.get("type").is_some_and(|t| t == "text"))?;
    kind.ends_with("_chunk").then(|| text.get("text").and_then(Value::as_str))?
}

/// Such a message is logged as part of the whole text instead.
fn is_text_piece(message: &Value) -> bool {
    message.get("method").is_some_and(|m| m == "session/update")
        && message.pointer("/params/update").and_then(text_piece).is_some()
}

/// End of the last line in `text` after which redaction may start afresh. It may not if the
/// next word would be redacted because of what precedes it, or if a key block is still open.
fn safe_cut(text: &str, secrets: &[String]) -> Option<usize> {
    const NEXT: &str = "Zq7Zq7Zq7Zq7";
    let end = text.rfind('\n')? + 1;
    // A secret with several lines could be cut between them.
    let whole = !secrets.iter().any(|s| s.contains('\n'));
    (whole && redact(&format!("{}{NEXT}", &text[..end]), secrets).ends_with(NEXT)).then_some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_come_from_the_agent_and_unknown_demands_are_refused() {
        let flags = |v: Value| {
            let c = negotiate(&v).unwrap();
            [c.resume, c.cancel, c.steer, c.streaming]
        };
        // The standard: cancelling and streaming are part of every agent.
        assert_eq!(flags(json!({ "protocolVersion": 1 })), [false, true, false, true]);
        let standard = json!({ "sessionCapabilities": { "resume": {} } });
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": standard })),
            [true, true, false, true]
        );
        let without = json!({ "sessionCapabilities": { "resume": null } });
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": without })),
            [false, true, false, true]
        );
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": null, "capabilities": {} })),
            [false; 4]
        );
        // An explicit statement replaces the standard one.
        let own = json!({ "resume": false, "steer": true, "new-thing": 7 });
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": standard, "capabilities": own })),
            [false, false, true, false]
        );

        let code = |v: Value| negotiate(&v).unwrap_err().code();
        for bad in [
            json!({}),
            json!({ "protocolVersion": 2 }),
            json!({ "protocolVersion": "1" }),
            json!({ "protocolVersion": 1, "capabilities": { "resume": "yes" } }),
            json!({ "protocolVersion": 1, "capabilities": [] }),
            json!({ "protocolVersion": 1, "requiredCapabilities": "steer" }),
        ] {
            assert_eq!(code(bad.clone()), ErrorCode::AcpProtocol, "{bad}");
        }
        negotiate(&json!({ "protocolVersion": 1, "requiredCapabilities": ["steer", "resume"] })).unwrap();
        assert_eq!(
            code(json!({ "protocolVersion": 1, "requiredCapabilities": ["teleport"] })),
            ErrorCode::CapabilityUnsupported
        );
    }

    #[test]
    fn text_is_cut_only_where_redaction_can_start_afresh() {
        let cut = |t: &str| safe_cut(t, &[]);
        assert_eq!(cut("no line end"), None);
        assert_eq!(cut("one\ntwo\nthr"), Some(8));
        assert_eq!(cut("Authorization: Bearer\n"), None);
        assert_eq!(cut("password:\n"), None);
        assert_eq!(cut("-----BEGIN PRIVATE KEY-----\nMII\n"), None);
        assert_eq!(cut("-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n"), Some(58));
        assert_eq!(safe_cut("one\n", &["two\nlines-secret".into()]), None);
    }

    #[test]
    fn a_broken_setting_is_reported_instead_of_ignored() {
        let existing_bin = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let vars = |list: &[(&str, &str)]| {
            let owned: Vec<(String, String)> =
                list.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect();
            move |name: &str| owned.iter().find(|(n, _)| n == name).map(|(_, v)| OsString::from(v))
        };
        let c = AcpConfig::from_vars(vars(&[
            ("WOVRA_ACP_BIN", existing_bin.as_str()),
            ("WOVRA_ACP_ARGS", r#"["--stdio","a b"]"#),
            ("WOVRA_ACP_ENV", "AGENT_KEY, MISSING"),
            ("AGENT_KEY", "KEY-VALUE"),
            ("WOVRA_ACP_NETWORK", "1"),
        ]));
        assert_eq!((c.args.len(), c.network, c.env.len()), (2, true, 1));
        assert!(!format!("{c:?}").contains("KEY-VALUE"));
        assert!(AcpAdapter::new(c).usable_binary().is_ok());
        let c = AcpConfig::from_vars(vars(&[
            ("WOVRA_ACP_BIN", existing_bin.as_str()),
            ("WOVRA_ACP_ARGS", "--stdio"),
        ]));
        assert_eq!(AcpAdapter::new(c).info().error_code.as_deref(), Some("ERR_ACP_UNAVAILABLE"));
        assert!(!AcpAdapter::new(AcpConfig::default()).info().available);
    }
}
