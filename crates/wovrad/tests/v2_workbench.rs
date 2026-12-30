//! End-to-end local IPC integration tests for `wovrad` v2 workbench capabilities:
//! - Multi-project & multi-session persistence + HighSensitivity ban
//! - Cross-harness runtime switch + secret-redacted `HandoffContextPacket`
//! - The next message really runs with the chosen engine, model, effort, project and handoff
//! - Real-time `SubscribeEvents` server-push stream
//! - Provider auth status, catalog, alias registry & strict resolution
//! - Smooth subscription presence lease + lock-screen cutoff
//! - Cross-platform local interactive PTY (`portable-pty`) spawn/write/resize/stream/kill

#![cfg(unix)]

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};
use tokio::{net::UnixStream, sync::oneshot};
use wovra_m1::{AdapterSettings, CodexConfig, EgressLaunchConfig, EgressProfile};
use wovrad::{
    AgentHost, DaemonConfig, DaemonState, LocalListener,
    local_v1::{
        LocalRequest, LocalResponse, M1CallRequest, SendRequest, SubscribeEventsRequest,
        local_request::Body as ReqBody, local_response::Body as ResBody,
    },
    read_frame, serve_listener, write_frame,
};

async fn rpc(stream: &mut UnixStream, id: u64, method: &str, params: Value) -> Result<Value, String> {
    write_frame(
        stream,
        &LocalRequest {
            request_id: id,
            auth_token: String::new(),
            body: Some(ReqBody::M1Call(M1CallRequest {
                method: method.to_owned(),
                params_json: params.to_string(),
            })),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let resp: LocalResponse =
        read_frame(stream).await.map_err(|e| e.to_string())?.ok_or_else(|| "EOF".to_owned())?;
    assert_eq!(resp.request_id, id);
    match resp.body {
        Some(ResBody::M1Call(r)) => serde_json::from_str(&r.result_json).map_err(|e| e.to_string()),
        Some(ResBody::Error(e)) => Err(e.message),
        other => Err(format!("unexpected body: {other:?}")),
    }
}

/// Stand-in for all three agent programs. It answers their account questions, writes down how
/// it was started and what it was told, and replies in the format of the program it plays.
const AGENT: &str = r###"#!/bin/sh
me=$(basename "$0")
case "$me $1 ${2:-}" in
  *" --version "*) echo "9.9.9 (fake $me)"; exit 0 ;;
  *" --help "*) echo "  --effort <level>  Effort"; exit 0 ;;
  "agy login --status") [ -e "$(dirname "$0")/agy.out" ] && exit 1; echo "Signed in as me@example.com (Google OAuth)."; exit 0 ;;
  "agy models "*) [ -e "$(dirname "$0")/agy.slow" ] && { echo x >>"$(dirname "$0")/agy.probed"; sleep 3; }; printf 'gemini-4-neon-high   Gemini Neon (High)\n'; exit 0 ;;
  "agy usage "*) echo '{}'; exit 0 ;;
  "codex login status") echo "Logged in using ChatGPT"; exit 0 ;;
  "claude auth status") echo '{"loggedIn":false}'; exit 1 ;;
esac
args="$*"; last=
while [ $# -gt 0 ]; do [ "$1" = -o ] && last=$2; shift; done
prompt=$(cat)
printf '%s\n' "$args" >args.txt
[ "$me" = codex ] && grep effort "$CODEX_HOME/config.toml" >>args.txt
[ -n "$OPENAI_BASE_URL" ] && echo "base_url=$OPENAI_BASE_URL key=${OPENAI_API_KEY:-none}" >>args.txt
printf '%s\n' "$prompt" >prompt.txt
task=${prompt##*"## Message to answer now"}
case "$task" in *SLOW*) sleep 3 ;; esac
case "$task" in *FAILNOW*) echo "cannot reach the model" >&2; exit 7 ;; esac
said=$(printf '%s' "$task" | tr '\n"\\' '   ' | cut -c1-120)
if [ "$me" = codex ]; then
  echo '{"type":"turn.started"}'
  echo "$me answered:$said" >"$last"
  echo '{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}'
else
  echo "{\"type\":\"result\",\"status\":\"SUCCESS\",\"conversation_id\":\"c1\",\"response\":\"$me answered:$said\"}"
fi
"###;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

struct World {
    tmp: tempfile::TempDir,
    alpha: PathBuf,
    beta: PathBuf,
}

/// Runs SQL on one of the daemon's databases, to break something there or to look.
fn sql(w: &World, file: &str, sql: &str) {
    fn find(dir: &Path, name: &str) -> Option<PathBuf> {
        fs::read_dir(dir).ok()?.flatten().find_map(|e| {
            let p = e.path();
            if p.is_dir() { find(&p, name) } else { p.ends_with(name).then_some(p) }
        })
    }
    let db = rusqlite::Connection::open(find(&w.dir(), file).expect(file)).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(sql).unwrap();
}

struct Running {
    state: Arc<DaemonState>,
    client: UnixStream,
    stop: oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
    next: u64,
}

impl World {
    /// Two repositories, a workspace on the first one, and three agents that need no network.
    fn new() -> Self {
        let tmp = tempfile::Builder::new().prefix("wovra-v2").tempdir_in("/tmp").unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        let repo = |name: &str| {
            let dir = dir.join(name);
            fs::create_dir(&dir).unwrap();
            git(&dir, &["init", "-q", "-b", "main"]);
            fs::write(dir.join("where.txt"), name).unwrap();
            git(&dir, &["add", "."]);
            git(&dir, &["commit", "-q", "-m", "one"]);
            dir
        };
        let (alpha, beta) = (repo("alpha"), repo("beta"));
        for name in ["agy", "codex", "claude"] {
            let bin = dir.join(name);
            fs::write(&bin, AGENT).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir_all(dir.join("logins/codex")).unwrap();
        fs::write(dir.join("logins/codex/auth.json"), r#"{"OPENAI_API_KEY":"sk-test-0123456789abcdef"}"#)
            .unwrap();
        Self { tmp, alpha, beta }
    }

    fn dir(&self) -> PathBuf {
        fs::canonicalize(self.tmp.path()).unwrap()
    }

    async fn start(&self) -> Running {
        self.start_with(true).await
    }

    /// `offline`: agents need no provider. Otherwise they get to it the way they do in production.
    async fn start_with(&self, offline: bool) -> Running {
        let dir = self.dir();
        let sock = dir.join("d.sock");
        let _ = fs::remove_file(&sock);
        let mut cfg = DaemonConfig::new(dir.join("replica.db"), "w1", &sock);
        cfg.workspace_dir = Some(self.alpha.clone());
        cfg.state_dir = Some(dir.join("state"));
        cfg.codex =
            CodexConfig { binary: Some(dir.join("codex")), auth_home: Some(dir.join("logins/codex")) };
        let egress =
            || offline.then_some(EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict });
        let mut settings = AdapterSettings {
            codex_egress: egress(),
            claude_egress: egress(),
            antigravity_egress: egress(),
            ..AdapterSettings::default()
        };
        settings.antigravity.binary = Some(dir.join("agy"));
        settings.claude.binary = Some(dir.join("claude"));
        cfg.agents = Some(AgentHost {
            settings,
            binaries: vec![
                ("antigravity", dir.join("agy")),
                ("codex", dir.join("codex")),
                ("claude", dir.join("claude")),
            ],
            logins: dir.join("logins"),
        });
        let state = DaemonState::open(cfg).unwrap();
        state.engine().unwrap().resume_accepted_graphs().unwrap();
        state.resume_turns().unwrap();
        let listener = LocalListener::bind(&sock).unwrap();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), stopped));
        let client = UnixStream::connect(&sock).await.unwrap();
        Running { state, client, stop, server, next: 1 }
    }
}

impl Running {
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next += 1;
        rpc(&mut self.client, self.next, method, params).await
    }

    async fn ok(&mut self, method: &str, params: Value) -> Value {
        self.call(method, params).await.unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    async fn send(&mut self, session: &str, command: &str, text: &str) {
        let answer = self.try_send(session, command, text, None).await;
        assert!(!matches!(answer, Some(ResBody::Error(_))), "{answer:?}");
    }

    /// `instead_of`: the command this one is a new version of.
    async fn try_send(
        &mut self,
        session: &str,
        command: &str,
        text: &str,
        instead_of: Option<&str>,
    ) -> Option<ResBody> {
        self.next += 1;
        let request = SendRequest {
            command_id: command.into(),
            session: session.into(),
            task: format!("task-{command}"),
            text: text.into(),
            budget_units: 5,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: None,
            supersede_command_id: instead_of.map(str::to_owned),
        };
        let request = LocalRequest {
            request_id: self.next,
            auth_token: String::new(),
            body: Some(ReqBody::Send(request)),
        };
        write_frame(&mut self.client, &request).await.unwrap();
        read_frame::<_, LocalResponse>(&mut self.client).await.unwrap().unwrap().body
    }

    async fn reaches(&mut self, session: &str, command: &str, status: &str) -> Value {
        for _ in 0..400 {
            let t = self.turn(session, command).await;
            if t["status"] == status {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{command} is not {status}: {}", self.turn(session, command).await);
    }

    async fn switch(&mut self, session: &str, harness: &str, model: &str) -> Value {
        let to = json!({ "session_id": session, "harness": harness, "model": model });
        self.ok("v2.session.switch_runtime", to).await["switch"].clone()
    }

    async fn pending_approvals(&mut self) -> Vec<Value> {
        let all = self.ok("v2.approval.list", json!({ "pending_only": true })).await;
        all["approvals"].as_array().unwrap().clone()
    }

    /// Decides about exactly what `approval` says.
    async fn decide(&mut self, approval: &Value, approve: bool) -> Result<Value, String> {
        let params = json!({
            "approval_id": approval["approval_id"],
            "approve": approve,
            "policy_version": approval["policy_version"],
            "model": approval["model"],
            "budget_usd": approval["budget_usd"],
        });
        self.call("v2.approval.decide", params).await
    }

    async fn turn(&mut self, session: &str, command: &str) -> Value {
        let all = self.ok("v2.turn.list", json!({ "session_id": session })).await;
        let turns = all["turns"].as_array().unwrap();
        turns.iter().find(|t| t["turn_id"] == command).cloned().unwrap_or(Value::Null)
    }

    /// Waits until the turn is over and returns it.
    async fn settled(&mut self, session: &str, command: &str) -> Value {
        for _ in 0..400 {
            let t = self.turn(session, command).await;
            if !matches!(t["status"].as_str(), None | Some("queued" | "running")) {
                // Shown with a failing test: why an engine did not answer.
                println!("{command}: {} {}", t["status"], t["summary"]);
                return t;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{command} does not end");
    }

    /// What the agent of a turn wrote down: how it was started and what it was told.
    async fn heard(&mut self, turn: &Value) -> String {
        let params =
            json!({ "graph_id": turn["graph_id"], "node_id": "worker-1", "offset": 0, "limit": 65536 });
        self.ok("m1.graph.diff", params).await.to_string()
    }

    async fn stop(self) {
        let Self { state, client, stop, server, .. } = self;
        drop(client);
        state.shutdown_v2();
        let _ = stop.send(());
        let _ = server.await;
        if let Some(e) = state.engine().cloned() {
            tokio::task::spawn_blocking(move || e.shutdown()).await.unwrap();
        }
        // The state directory is locked for as long as anybody still holds the daemon.
        for _ in 0..100 {
            if Arc::strong_count(&state) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_message_runs_with_the_chosen_runtime_project_and_handoff() {
    let w = World::new();
    let mut d = w.start().await;
    let beta = d.ok("v2.project.add", json!({ "repo_path": w.beta, "name": "Beta" })).await;
    let beta = beta["project"]["project_id"].as_str().unwrap().to_owned();
    let s = d
        .ok(
            "v2.session.create",
            json!({ "project_id": beta, "harness": "antigravity", "model": "gemini-4-neon-high", "effort": "high" }),
        )
        .await;
    let s = s["session"]["session_id"].as_str().unwrap().to_owned();
    // A conversation nobody chose an engine for goes the way it always went.
    d.send("main", "cmd-main", "hello").await;
    assert_eq!(d.turn("main", "cmd-main").await, Value::Null);

    d.send(&s, "cmd-1", "remember GRANITE, key sk-ant-api03-abcdefghijklmnopqrst").await;
    let first = d.settled(&s, "cmd-1").await;
    assert_eq!(first["status"], "completed", "{first}");
    assert!(first["summary"].as_str().unwrap().starts_with("agy answered"), "{first}");
    let heard = d.heard(&first).await;
    assert!(heard.contains("--model gemini-4-neon-high --effort high"), "{heard}");
    let gate: Value = serde_json::from_str(first["resume_decision"].as_str().unwrap()).unwrap();
    assert_eq!(gate["decision"], "fresh_session");
    assert_eq!(gate["key"].as_object().unwrap().len(), 12);

    let switched = d
        .ok(
            "v2.session.switch_runtime",
            json!({ "session_id": s, "harness": "codex", "model": "gpt-6.3-astra", "effort": "medium" }),
        )
        .await;
    let handoff = switched["switch"]["handoff_id"].as_str().unwrap().to_owned();
    assert_eq!(switched["switch"]["handoff_state"], "pending");
    let packet = d.ok("v2.handoff.get", json!({ "handoff_id": handoff })).await;
    assert_eq!(packet["handoff"]["confirmed_messages"], 2);
    let raw = packet.to_string();
    assert!(raw.contains("GRANITE") && !raw.contains("abcdefghijklmnopqrst"), "{raw}");

    // The engine never got to read it: it still waits for the next message.
    d.send(&s, "cmd-2", "FAILNOW please").await;
    let failed = d.settled(&s, "cmd-2").await;
    assert_eq!((&failed["status"], &failed["handoff_id"]), (&json!("failed"), &json!(handoff)), "{failed}");
    assert_eq!(d.ok("v2.handoff.get", json!({ "handoff_id": handoff })).await["state"], "pending");

    d.send(&s, "cmd-3", "what should you remember?").await;
    let third = d.settled(&s, "cmd-3").await;
    assert_eq!((&third["status"], &third["handoff_id"]), (&json!("completed"), &json!(handoff)), "{third}");
    assert_eq!(third["harness"], "codex");
    let heard = d.heard(&third).await;
    for expected in [
        "Wovra Cross-Harness Handoff",
        "remember GRANITE",
        "what should you remember?",
        "gpt-6.3-astra",
        r#"model_reasoning_effort = \"medium"#,
    ] {
        assert!(heard.contains(expected), "{expected} is missing: {heard}");
    }
    assert!(!heard.contains("abcdefghijklmnopqrst"));
    let gate: Value = serde_json::from_str(third["resume_decision"].as_str().unwrap()).unwrap();
    assert!(gate["reason"].as_str().unwrap().contains("engine_identity"), "{gate}");
    let state = d.ok("v2.session.switches", json!({ "session_id": s })).await;
    assert_eq!(state["switches"][0]["handoff_state"], "consumed", "{state}");

    // Taken over once. The next process starts empty as well and gets the conversation itself.
    d.send(&s, "cmd-4", "and now?").await;
    let fourth = d.settled(&s, "cmd-4").await;
    assert_eq!((&fourth["status"], &fourth["handoff_id"]), (&json!("completed"), &Value::Null), "{fourth}");
    let heard = d.heard(&fourth).await;
    assert!(heard.contains("Conversation so far") && heard.contains("GRANITE"), "{heard}");
    assert!(!heard.contains("Cross-Harness"), "{heard}");

    // It worked in the project of its session; the workspace was not touched.
    let engine = d.state.engine().unwrap().clone();
    let g = engine.get_graph(fourth["graph_id"].as_str().unwrap()).unwrap();
    assert_eq!(g.repo_path, w.beta.display().to_string());
    // So do the read-only commands.
    let out = |id: &str| json!({ "project_id": id, "command": "cat where.txt" });
    assert!(d.ok("v2.terminal.exec", out(&beta)).await.to_string().contains("beta"));
    assert!(d.ok("v2.terminal.exec", out("proj-default")).await.to_string().contains("alpha"));
    let worker = d
        .ok(
            "v2.worker.create",
            json!({ "project_id": beta, "title": "t", "prompt": "p", "allowed_paths": ["."], "harness": "codex", "model": "gpt-6.3-astra" }),
        )
        .await;
    let g = engine.get_graph(worker["id"].as_str().or(worker["graph"]["id"].as_str()).unwrap()).unwrap();
    assert_eq!(g.repo_path, w.beta.display().to_string());
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_used_is_refused_and_changes_nothing() {
    let w = World::new();
    let mut d = w.start().await;
    let before = d.ok("v2.session.list", json!({})).await;
    for (params, code) in [
        (json!({ "harness": "claude" }), "ERR_PROVIDER_NOT_AUTHENTICATED"),
        (json!({ "harness": "codex", "model": "gpt-none" }), "ERR_MODEL_NOT_IN_CATALOG"),
        (
            json!({ "harness": "codex", "model": "gpt-6.3-astra", "effort": "extreme" }),
            "ERR_EFFORT_UNSUPPORTED",
        ),
        (json!({ "harness": "acp", "model": "x" }), "ERR_HARNESS_UNAVAILABLE"),
        (json!({ "alias": "opus" }), "ERR_PROVIDER_NOT_AUTHENTICATED"),
    ] {
        let mut params = params;
        params["session_id"] = json!("main");
        let e = d.call("v2.session.switch_runtime", params.clone()).await.unwrap_err();
        assert!(e.contains(code), "{params}: {e}");
    }
    // The old way around the check is no parameter any more.
    let forced = json!({ "session_id": "main", "harness": "claude", "allow_unauthenticated": true });
    assert!(d.call("v2.session.switch_runtime", forced).await.is_err());
    assert_eq!(d.ok("v2.session.list", json!({})).await, before);

    // Signed out between choosing and sending: the message fails with the reason.
    let to = json!({ "session_id": "main", "harness": "antigravity", "model": "gemini-4-neon-high" });
    d.ok("v2.session.switch_runtime", to).await;
    fs::write(w.dir().join("agy.out"), "").unwrap();
    d.ok("v2.provider.status_all", json!({ "refresh": true })).await;
    d.send("main", "cmd-1", "hi").await;
    let t = d.settled("main", "cmd-1").await;
    assert_eq!(t["status"], "failed");
    assert!(t["summary"].as_str().unwrap().contains("ERR_PROVIDER_NOT_AUTHENTICATED"), "{t}");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_conversation_is_condensed_and_survives_a_restart() {
    let w = World::new();
    let mut d = w.start().await;
    let to = |harness: &str, model: &str| json!({ "session_id": "main", "harness": harness, "model": model });
    d.ok("v2.session.switch_runtime", to("codex", "gpt-6.3-astra")).await;
    for i in 0..7 {
        d.send("main", &format!("cmd-{i}"), &format!("point number {i}: MARK{i}")).await;
    }
    for i in 0..7 {
        let t = d.settled("main", &format!("cmd-{i}")).await;
        assert_eq!(t["status"], "completed", "{t}");
    }
    // One message is being answered and one waits when the daemon stops.
    d.send("main", "cmd-slow", "SLOW one").await;
    d.send("main", "cmd-late", "the late one").await;
    d.send("main", "cmd-gone", "never mind").await;
    assert_eq!(d.ok("v2.turn.cancel", json!({ "turn_id": "cmd-gone" })).await["cancelled"], true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    d.stop().await;

    let mut d = w.start().await;
    let slow = d.settled("main", "cmd-slow").await;
    assert_ne!(slow["status"], "queued", "{slow}");
    let late = d.settled("main", "cmd-late").await;
    assert_eq!(late["status"], "completed", "{late}");
    assert_eq!(d.turn("main", "cmd-gone").await["status"], "cancelled");

    let switched = d.ok("v2.session.switch_runtime", to("antigravity", "gemini-4-neon-high")).await;
    let id = &switched["switch"]["handoff_id"];
    let packet = d.ok("v2.handoff.get", json!({ "handoff_id": id })).await["handoff"].clone();
    assert!(packet["confirmed_messages"].as_u64().unwrap() >= 16, "{packet}");
    assert_eq!(packet["recent_turns"].as_array().unwrap().len(), 8);
    // Nothing from the beginning is lost.
    let prompt = packet["rendered_prompt"].as_str().unwrap();
    for i in 0..7 {
        assert!(prompt.contains(&format!("MARK{i}")), "MARK{i}: {prompt}");
    }
    assert!(packet["rolling_summary"].as_str().unwrap().contains("MARK0"));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_projects_sessions_handoff_push_events_presence_and_pty_end_to_end() {
    let w = World::new();
    let ws_b = w.beta.clone();
    let Running { state, mut client, stop: stop_tx, server: srv, .. } = w.start().await;
    let sock = w.dir().join("d.sock");

    let mut sub = UnixStream::connect(&sock).await.unwrap();

    // 1. Subscribe to real-time push events on dedicated stream.
    write_frame(
        &mut sub,
        &LocalRequest {
            request_id: 1,
            auth_token: String::new(),
            body: Some(ReqBody::SubscribeEvents(SubscribeEventsRequest {
                since_seq: 0,
                instance_id: String::new(),
            })),
        },
    )
    .await
    .unwrap();
    let sub_ack: LocalResponse = read_frame(&mut sub).await.unwrap().unwrap();
    assert_eq!(sub_ack.request_id, 1);
    assert!(matches!(sub_ack.body, Some(ResBody::Ok(_))));

    // 2. Default project & "main" session are auto-seeded.
    let proj_list = rpc(&mut client, 10, "v2.project.list", json!({})).await.unwrap();
    assert_eq!(proj_list["projects"].as_array().unwrap().len(), 1);
    assert_eq!(proj_list["projects"][0]["project_id"], "proj-default");

    // 3. Add second project with HighSensitivity — SmoothAttended MUST be rejected!
    let err = rpc(
        &mut client,
        11,
        "v2.project.add",
        json!({
            "repo_path": ws_b.display().to_string(),
            "name": "Beta HighSec",
            "sensitivity": "high_sensitivity",
            "subscription_mode": "smooth_attended"
        }),
    )
    .await
    .unwrap_err();
    assert!(err.contains("ERR_POLICY_DENIED") || err.contains("ERR_HIGH_SENSITIVITY"));

    let added = rpc(
        &mut client,
        12,
        "v2.project.add",
        json!({
            "repo_path": ws_b.display().to_string(),
            "name": "Beta Standard"
        }),
    )
    .await
    .unwrap();
    let beta_id = added["project"]["project_id"].as_str().unwrap().to_owned();
    assert_eq!(added["project"]["subscription_mode"], "smooth_attended");

    // 4. Create a new concurrent session, send a message, and hot-switch across harnesses.
    let created_sess = rpc(
        &mut client,
        13,
        "v2.session.create",
        json!({
            "project_id": beta_id,
            "title": "Implement Login",
            "harness": "antigravity",
            "model": "gemini-4-neon-high",
            "effort": "high"
        }),
    )
    .await
    .unwrap();
    let sess_id = created_sess["session"]["session_id"].as_str().unwrap().to_owned();

    write_frame(
        &mut client,
        &LocalRequest {
            request_id: 14,
            auth_token: String::new(),
            body: Some(ReqBody::Send(SendRequest {
                command_id: "cmd-v2-1".into(),
                session: sess_id.clone(),
                task: "task-v2-1".into(),
                text: "Design OAuth flow safely without sk-ant-api03-abcdefghijklmnopqrst".into(),
                budget_units: 5,
                pinned_runner: String::new(),
                retry_safe: true,
                expected_draft_version: None,
                supersede_command_id: None,
            })),
        },
    )
    .await
    .unwrap();
    let _send_resp: LocalResponse = read_frame(&mut client).await.unwrap().unwrap();

    // Hot-switch from antigravity -> codex (cross-harness generates HandoffContextPacket!).
    let switched = rpc(
        &mut client,
        15,
        "v2.session.switch_runtime",
        json!({
            "session_id": sess_id,
            "harness": "codex",
            "model": "gpt-6.3-astra",
            "effort": "high"
        }),
    )
    .await
    .unwrap();
    assert_eq!(switched["session"]["harness"], "codex");
    assert_eq!(switched["switch"]["switch_kind"], "harness_handoff");
    assert_eq!(switched["switch"]["fresh_session_required"], true);
    let handoff_id = switched["switch"]["handoff_id"].as_str().unwrap().to_owned();
    let handoff = rpc(&mut client, 16, "v2.handoff.get", json!({ "handoff_id": handoff_id })).await.unwrap();
    let rendered = handoff["handoff"]["rendered_prompt"].as_str().unwrap();
    assert!(rendered.contains("Wovra Cross-Harness Handoff"));
    assert!(!rendered.contains("sk-ant-api03-abcdefgh"));

    // 5. Alias registry CRUD + resolution.
    let aliases = rpc(&mut client, 17, "v2.aliases.list", json!({})).await.unwrap();
    assert!(aliases["aliases"].as_array().unwrap().iter().any(|a| a["alias"] == "neon"));
    let _ = rpc(
        &mut client,
        18,
        "v2.aliases.set",
        json!({
            "alias": "fast-review",
            "harness": "codex",
            "model_id": "gpt-6.3-astra",
            "effort": "medium",
            "description": "Fast Astra reviewer"
        }),
    )
    .await
    .unwrap();
    let resolved =
        rpc(&mut client, 19, "v2.aliases.resolve", json!({ "query": "fast-review" })).await.unwrap();
    assert_eq!(resolved["harness"], "codex");
    assert_eq!(resolved["model_id"], "gpt-6.3-astra");

    // 6. Presence lock-screen cutoff.
    let locked = rpc(
        &mut client,
        20,
        "v2.presence.update",
        json!({ "screen_locked": true, "window_focused": false, "renew": false }),
    )
    .await
    .unwrap();
    assert_eq!(locked["active"], false);
    assert_eq!(locked["screen_locked"], true);

    // 7. Interactive local PTY spawn, write, resize, receive pushed output, kill.
    let pty = rpc(&mut client, 21, "v2.pty.spawn", json!({ "project_id": beta_id, "cols": 100, "rows": 30 }))
        .await
        .unwrap();
    let pty_id = pty["pty"]["pty_id"].as_str().unwrap().to_owned();
    let _ = rpc(
        &mut client,
        22,
        "v2.pty.resize",
        json!({ "pty_id": pty_id, "project_id": beta_id, "cols": 132, "rows": 40 }),
    )
    .await
    .unwrap();
    // Another project's window can neither type into it nor read along.
    for method in ["v2.pty.write", "v2.pty.attach", "v2.pty.kill"] {
        let mut params = json!({ "pty_id": pty_id, "project_id": "proj-default" });
        if method == "v2.pty.write" {
            params["data_b64"] = json!(B64.encode(b"x"));
        }
        let e = rpc(&mut client, 22, method, params).await.unwrap_err();
        assert!(e.contains("ERR_PTY_PROJECT_MISMATCH"), "{method}: {e}");
    }
    let _ = rpc(
        &mut client,
        23,
        "v2.pty.write",
        // The echo of what was typed is not yet what the command prints.
        json!({ "pty_id": pty_id, "project_id": beta_id,
                "data_b64": B64.encode(b"printf '%s%s\\n' WOVRA_V2_ IPC_PTY\n") }),
    )
    .await
    .unwrap();

    // A new connection vouches for nobody, and the one that did takes it back by going away.
    let mut other = UnixStream::connect(&sock).await.unwrap();
    let here = json!({ "online": true, "screen_locked": false, "window_focused": true, "renew": true });
    assert_eq!(rpc(&mut other, 1, "v2.presence.update", here).await.unwrap()["active"], true);
    drop(other);
    for _ in 0..100 {
        if rpc(&mut client, 24, "v2.presence.status", json!({})).await.unwrap()["active"] == false {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rpc(&mut client, 24, "v2.presence.status", json!({})).await.unwrap()["active"], false);

    // Drain pushed events and verify we saw project.changed, session.runtime_switched, presence.changed, and pty.output!
    let mut saw_project = false;
    let mut saw_switch = false;
    let mut saw_presence = false;
    let mut pty_text = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline
        && !(saw_project && saw_switch && saw_presence && pty_text.contains("WOVRA_V2_IPC_PTY"))
    {
        match tokio::time::timeout(Duration::from_secs(3), read_frame::<_, LocalResponse>(&mut sub)).await {
            Ok(Ok(Some(LocalResponse { request_id: 0, body: Some(ResBody::Event(ev)) }))) => {
                match ev.kind.as_str() {
                    "project.changed" => saw_project = true,
                    "session.runtime_switched" => saw_switch = true,
                    "presence.changed" => saw_presence = true,
                    "pty.output" => {
                        if let Ok(v) = serde_json::from_str::<Value>(&ev.payload_json)
                            && let Some(b64) = v["data_b64"].as_str()
                            && let Ok(raw) = B64.decode(b64)
                        {
                            pty_text.push_str(&String::from_utf8_lossy(&raw));
                        }
                    }
                    _ => {}
                }
            }
            _ => break,
        }
    }
    assert!(saw_project, "missing pushed project.changed event");
    assert!(saw_switch, "missing pushed session.runtime_switched event");
    assert!(saw_presence, "missing pushed presence.changed event");
    assert!(pty_text.contains("WOVRA_V2_IPC_PTY"), "missing pushed PTY output: {pty_text:?}");

    let _ = rpc(&mut client, 24, "v2.pty.kill", json!({ "pty_id": pty_id, "project_id": beta_id }))
        .await
        .unwrap();
    state.shutdown_v2();
    let _ = stop_tx.send(());
    let _ = srv.await;
}

const CODEX: &str = "gpt-6.3-astra";
const AGY: &str = "gemini-4-neon-high";

#[tokio::test(flavor = "multi_thread")]
async fn tasks_of_a_sensitive_project_run_only_with_approval_and_through_the_broker() {
    let w = World::new();
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    let key = w.dir().join("logins/api-keys/OPENAI_API_KEY");
    fs::write(&key, "sk-proj-0123456789abcdefghij").unwrap();
    let mut d = w.start_with(false).await;
    // An API key is no subscription: said when choosing, not when sending.
    let codex = json!({ "session_id": "main", "harness": "codex", "model": CODEX });
    let before = d.ok("v2.session.list", json!({})).await;
    let e = d.call("v2.session.switch_runtime", codex.clone()).await.unwrap_err();
    assert!(e.contains("ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE"), "{e}");
    assert_eq!(d.ok("v2.session.list", json!({})).await, before);

    let sensitive = json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" });
    d.ok("v2.project.update", sensitive).await;
    let e = d
        .call(
            "v2.session.switch_runtime",
            json!({ "session_id": "main", "harness": "antigravity", "model": AGY }),
        )
        .await
        .unwrap_err();
    assert!(e.contains("ERR_STRICT_UNSUPPORTED"), "{e}");
    d.ok("v2.session.switch_runtime", codex).await;

    d.send("main", "cmd-1", "count the files").await;
    d.send("main", "cmd-2", "and delete them").await;
    d.reaches("main", "cmd-1", "awaiting_approval").await;
    // Nothing of that depends on the daemon running.
    d.stop().await;
    let mut d = w.start_with(false).await;
    assert_eq!(d.turn("main", "cmd-1").await["status"], "awaiting_approval");
    assert_eq!(d.turn("main", "cmd-2").await["status"], "queued");
    let ask = d.pending_approvals().await.pop().unwrap();
    assert_eq!((&ask["turn_id"], &ask["model"]), (&json!("cmd-1"), &json!(CODEX)), "{ask}");
    let mut other = ask.clone();
    other["model"] = json!("gpt-5.4");
    assert!(d.decide(&other, true).await.unwrap_err().contains("ERR_APPROVAL_OUTDATED"));
    d.decide(&ask, true).await.unwrap();
    let t = d.reaches("main", "cmd-1", "completed").await;
    let heard = d.heard(&t).await;
    assert!(heard.contains("base_url=") && heard.contains("key=none"), "through the broker: {heard}");
    assert!(!heard.contains("sk-proj"), "{heard}");
    let all = d.ok("v2.approval.list", json!({})).await.to_string();
    assert!(all.contains(r#""state":"used""#), "{all}");

    d.reaches("main", "cmd-2", "awaiting_approval").await;
    let ask = d.pending_approvals().await.pop().unwrap();
    d.decide(&ask, false).await.unwrap();
    let t = d.reaches("main", "cmd-2", "cancelled").await;
    assert_eq!(t["graph_id"], Value::Null, "{t}");

    // A worker task is the same: it needs a model, then approval, then it runs.
    let mut form = json!({
        "project_id": "proj-default", "title": "t", "prompt": "p", "allowed_paths": ["."], "harness": "codex",
        "budget_usd": 3.0,
    });
    let e = d.call("v2.worker.create", form.clone()).await.unwrap_err();
    assert!(e.contains("ERR_MODEL_REQUIRED"), "{e}");
    form["model"] = json!("gpt-none");
    assert!(d.call("v2.worker.create", form.clone()).await.unwrap_err().contains("ERR_MODEL_NOT_IN_CATALOG"));
    form["model"] = json!(CODEX);
    let made = d.ok("v2.worker.create", form.clone()).await;
    let graph = made["approval"]["graph_id"].as_str().unwrap().to_owned();
    assert_eq!(
        (&made["approval"]["state"], &made["approval"]["budget_usd"]),
        (&json!("pending"), &json!(3.0))
    );
    let e = d.call("m1.graph.start", json!({ "graph_id": graph })).await.unwrap_err();
    assert!(e.contains("ERR_STRICT_APPROVAL_REQUIRED"), "{e}");
    assert_eq!(d.pending_approvals().await.len(), 1, "asked once");
    d.decide(&made["approval"], true).await.unwrap();
    let engine = d.state.engine().unwrap().clone();
    let done = || engine.get_graph(&graph).unwrap().node("worker-1").unwrap().status;
    for _ in 0..400 {
        if !matches!(
            done(),
            wovra_m1::NodeStatus::Pending | wovra_m1::NodeStatus::Queued | wovra_m1::NodeStatus::Running
        ) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let g = engine.get_graph(&graph).unwrap();
    assert!(matches!(done(), wovra_m1::NodeStatus::Completed), "{g:?}");

    drop(engine);

    // The policy changes while a task waits: the question is void, and so is a late answer.
    let made = d.ok("v2.worker.create", form.clone()).await;
    d.send("main", "cmd-3", "once more").await;
    d.reaches("main", "cmd-3", "awaiting_approval").await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "standard" })).await;
    let sensitive = json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" });
    d.ok("v2.project.update", sensitive).await;
    assert!(d.decide(&made["approval"], true).await.unwrap_err().contains("ERR_APPROVAL_OUTDATED"));
    // Without the key a message cannot run at all, so nobody is asked about it.
    fs::remove_file(&key).unwrap();
    assert!(d.call("v2.worker.create", form).await.unwrap_err().contains("ERR_STRICT_CREDENTIAL_MISSING"));
    d.stop().await;
    let mut d = w.start_with(false).await;
    d.send("main", "cmd-4", "without a key").await;
    if let Some(ask) = d.pending_approvals().await.into_iter().find(|a| a["turn_id"] == "cmd-3") {
        d.decide(&ask, false).await.unwrap();
    }
    let t = d.reaches("main", "cmd-4", "failed").await;
    assert!(t["summary"].as_str().unwrap().contains("ERR_STRICT_CREDENTIAL_MISSING"), "{t}");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_runs_exactly_once_however_recording_it_was_interrupted() {
    let w = World::new();
    let mut d = w.start().await;
    d.switch("main", "codex", CODEX).await;
    // The conversation cannot be written: nothing runs, and nothing is lost for good.
    sql(
        &w,
        "replica.db",
        "CREATE TRIGGER broken BEFORE INSERT ON intent BEGIN SELECT RAISE(ABORT, 'full'); END;",
    );
    let refused = d.try_send("main", "cmd-1", "first", None).await;
    assert!(matches!(refused, Some(ResBody::Error(_))), "{refused:?}");
    assert_eq!(d.turn("main", "cmd-1").await, Value::Null);
    sql(&w, "replica.db", "DROP TRIGGER broken;");
    d.send("main", "cmd-1", "first").await;
    let first = d.settled("main", "cmd-1").await;
    assert_eq!(first["status"], "completed", "{first}");
    // Sent once more by a client that did not hear the answer.
    d.send("main", "cmd-1", "first").await;
    assert_eq!(d.settled("main", "cmd-1").await, first);
    // An edited version that comes too late: the earlier command stands, the new one is none.
    let late = d.try_send("main", "cmd-1b", "first, edited", Some("cmd-1")).await;
    let Some(ResBody::Bubble(late)) = late else { panic!("{late:?}") };
    assert!(late.already_queued);
    assert_eq!((d.turn("main", "cmd-1b").await, d.turn("main", "cmd-1").await), (Value::Null, first));

    // Recorded, and then the daemon stops before it could queue the message.
    sql(
        &w,
        "workbench_v2.db",
        "CREATE TRIGGER broken BEFORE UPDATE ON v2_session_turns WHEN NEW.status = 'queued'
         BEGIN SELECT RAISE(ABORT, 'full'); END;",
    );
    let refused = d.try_send("main", "cmd-2", "second", None).await;
    assert!(matches!(refused, Some(ResBody::Error(_))), "{refused:?}");
    // And one that did not even get into the conversation.
    sql(
        &w,
        "replica.db",
        "CREATE TRIGGER broken BEFORE INSERT ON intent BEGIN SELECT RAISE(ABORT, 'full'); END;",
    );
    let refused = d.try_send("main", "cmd-3", "third", None).await;
    assert!(matches!(refused, Some(ResBody::Error(_))), "{refused:?}");
    d.stop().await;
    sql(&w, "workbench_v2.db", "DROP TRIGGER broken;");
    sql(&w, "replica.db", "DROP TRIGGER broken;");
    let mut d = w.start().await;
    assert_eq!(d.settled("main", "cmd-2").await["status"], "completed");
    assert_eq!(d.turn("main", "cmd-3").await, Value::Null);
    d.send("main", "cmd-3", "third").await;
    assert_eq!(d.settled("main", "cmd-3").await["status"], "completed");
    d.stop().await;
}

/// As after an interruption between recording a message and queueing it.
const NOT_QUEUED: &str = "CREATE TRIGGER broken BEFORE UPDATE ON v2_session_turns WHEN NEW.status = 'queued'
     BEGIN SELECT RAISE(ABORT, 'full'); END;";

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_command_keeps_the_engine_it_was_first_sent_to() {
    let w = World::new();
    let mut d = w.start().await;
    d.switch("main", "codex", CODEX).await;
    sql(&w, "workbench_v2.db", NOT_QUEUED);
    let refused = d.try_send("main", "cmd-1", "for codex", None).await;
    assert!(matches!(refused, Some(ResBody::Error(_))), "{refused:?}");
    sql(&w, "workbench_v2.db", "DROP TRIGGER broken;");
    d.switch("main", "antigravity", AGY).await;
    // It is in the conversation already, as a message to Codex.
    d.send("main", "cmd-1", "for codex").await;
    let t = d.settled("main", "cmd-1").await;
    assert_eq!(
        (&t["status"], &t["harness"], &t["model"], &t["runtime_version"]),
        (&json!("completed"), &json!("codex"), &json!(CODEX), &json!(1)),
        "{t}"
    );
    assert!(t["summary"].as_str().unwrap().starts_with("codex answered"), "{t}");

    // One that never got into the conversation is a new message to whoever answers now.
    d.switch("main", "codex", CODEX).await;
    let broken = "CREATE TRIGGER broken BEFORE INSERT ON intent BEGIN SELECT RAISE(ABORT, 'full'); END;";
    sql(&w, "replica.db", broken);
    let refused = d.try_send("main", "cmd-2", "for whoever", None).await;
    assert!(matches!(refused, Some(ResBody::Error(_))), "{refused:?}");
    sql(&w, "replica.db", "DROP TRIGGER broken;");
    d.switch("main", "antigravity", AGY).await;
    d.send("main", "cmd-2", "for whoever").await;
    assert_eq!(d.settled("main", "cmd-2").await["harness"], "antigravity");
    d.stop().await;
}

const SENSITIVE: &str = "high_sensitivity";

impl Running {
    /// Changes the security level of the workspace the way the desktop does.
    async fn set_level(&mut self, level: &str) -> Value {
        let mut params = json!({ "project_id": "proj-default", "sensitivity": level });
        if level == "standard" {
            params["subscription_mode"] = json!("smooth_attended");
        }
        self.ok("v2.project.update", params).await
    }

    fn graphs(&self) -> String {
        self.state.engine().unwrap().list_graphs(None, None, false).unwrap().to_string()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_engine_is_never_told_of_messages_that_were_not_approved() {
    let w = World::new();
    let mut d = w.start().await;
    d.set_level(SENSITIVE).await;
    d.switch("main", "codex", CODEX).await;
    for (id, text) in [("cmd-1", "first GRANITE"), ("cmd-2", "second BASALT"), ("cmd-3", "third OBSIDIAN")] {
        d.send("main", id, text).await;
    }
    d.reaches("main", "cmd-1", "awaiting_approval").await;
    let ask = d.pending_approvals().await.remove(0);
    d.decide(&ask, true).await.unwrap();
    let t = d.reaches("main", "cmd-1", "completed").await;
    let heard = d.heard(&t).await;
    assert!(heard.contains("GRANITE") && !heard.contains("BASALT") && !heard.contains("OBSIDIAN"), "{heard}");

    // The same for the next one, which gets the answered one as history, and for a handoff that
    // is written while messages wait. The user can still see them there.
    d.reaches("main", "cmd-2", "awaiting_approval").await;
    let id = d.switch("main", "antigravity", AGY).await["handoff_id"].clone();
    let packet = d.ok("v2.handoff.get", json!({ "handoff_id": id })).await["handoff"].clone();
    let told = packet["rendered_prompt"].as_str().unwrap();
    assert!(told.contains("GRANITE") && !told.contains("BASALT") && !told.contains("OBSIDIAN"), "{told}");
    assert!(packet["unconfirmed_inputs"].to_string().contains("BASALT"), "{packet}");
    d.send("main", "cmd-4", "fourth MARBLE").await;
    for id in ["cmd-2", "cmd-3"] {
        d.reaches("main", id, "awaiting_approval").await;
        let ask = d.pending_approvals().await.remove(0);
        d.decide(&ask, false).await.unwrap();
    }
    d.reaches("main", "cmd-4", "awaiting_approval").await;
    let ask = d.pending_approvals().await.remove(0);
    d.decide(&ask, true).await.unwrap();
    let t = d.reaches("main", "cmd-4", "completed").await;
    assert_eq!((&t["harness"], &t["handoff_id"]), (&json!("antigravity"), &id), "{t}");
    let heard = d.heard(&t).await;
    assert!(heard.contains("GRANITE") && heard.contains("MARBLE"), "{heard}");
    assert!(!heard.contains("BASALT") && !heard.contains("OBSIDIAN"), "{heard}");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_that_waited_for_approval_do_not_run_once_the_project_is_standard() {
    let w = World::new();
    let mut d = w.start().await;
    d.set_level(SENSITIVE).await;
    d.switch("main", "codex", CODEX).await;
    d.send("main", "cmd-1", "asked about").await;
    d.send("main", "cmd-2", "behind it").await;
    d.reaches("main", "cmd-1", "awaiting_approval").await;
    let before = d.graphs();
    let changed = d.set_level("standard").await;
    assert_eq!(changed["cancelled_messages"], 2, "{changed}");
    for id in ["cmd-1", "cmd-2"] {
        let t = d.turn("main", id).await;
        assert_eq!((&t["status"], &t["graph_id"]), (&json!("cancelled"), &Value::Null), "{t}");
        assert!(t["summary"].as_str().unwrap().contains("ERR_POLICY_CHANGED"), "{t}");
    }
    assert!(d.pending_approvals().await.is_empty());
    // Neither now nor after a restart.
    tokio::time::sleep(Duration::from_millis(300)).await;
    d.stop().await;
    let mut d = w.start().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.graphs(), before, "no engine was started");
    assert_eq!(d.turn("main", "cmd-1").await["status"], "cancelled");
    // The user sends it again, and that is a decision under the new policy.
    d.send("main", "cmd-3", "asked about").await;
    assert_eq!(d.settled("main", "cmd-3").await["status"], "completed");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_message_withdraws_its_question_for_everybody_who_listens() {
    let w = World::new();
    let mut d = w.start().await;
    d.set_level(SENSITIVE).await;
    d.switch("main", "codex", CODEX).await;
    d.send("main", "cmd-1", "asked about").await;
    d.reaches("main", "cmd-1", "awaiting_approval").await;
    let ask = d.pending_approvals().await.remove(0);
    let whole = d.ok("v2.approval.get", json!({ "approval_id": ask["approval_id"] })).await;
    assert_eq!((&whole["body"], &whole["approval"]), (&json!("asked about"), &ask));
    assert_eq!((&ask["work_dir"], &ask["allowed_paths"]), (&json!(w.alpha), &json!(["."])));

    let mut sub = UnixStream::connect(w.dir().join("d.sock")).await.unwrap();
    let all = SubscribeEventsRequest { since_seq: 0, instance_id: String::new() };
    let request =
        LocalRequest { request_id: 1, auth_token: String::new(), body: Some(ReqBody::SubscribeEvents(all)) };
    write_frame(&mut sub, &request).await.unwrap();
    assert_eq!(d.ok("v2.turn.cancel", json!({ "turn_id": "cmd-1" })).await["cancelled"], true);
    let told = async {
        loop {
            let e = read_frame::<_, LocalResponse>(&mut sub).await.unwrap().unwrap();
            let e = format!("{e:?}");
            if e.contains("approval.changed") && e.contains("invalidated") {
                return e;
            }
        }
    };
    let told = tokio::time::timeout(Duration::from_secs(5), told).await.expect("nobody was told");
    assert!(told.contains(ask["approval_id"].as_str().unwrap()), "{told}");
    assert!(d.pending_approvals().await.is_empty());
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sensitive_project_hands_nothing_to_the_home() {
    let w = World::new();
    let mut d = w.start().await;
    d.set_level(SENSITIVE).await;
    let before = d.graphs();
    let refused = async |d: &mut Running, id: &str| {
        let answer = d.try_send("main", id, "go", None).await;
        let Some(ResBody::Error(e)) = answer else { panic!("{answer:?}") };
        assert!(e.message.contains("ERR_STRICT_RUNTIME_REQUIRED"), "{e:?}");
    };
    // Nobody has chosen an engine for `main` yet; the Home would have it done by anyone.
    refused(&mut d, "cmd-1").await;
    let task = json!({ "task_id": "t1", "session": "main", "prompt": "go", "allowed_paths": ["."] });
    let e = d.call("m3.task.submit", task).await.unwrap_err();
    assert!(e.contains("ERR_STRICT_RUNTIME_REQUIRED"), "{e}");
    let page = d.ok("v2.turn.list", json!({ "session_id": "main" })).await;
    assert_eq!((&page["turns"], &page["runs_locally"]), (&json!([]), &json!(false)));
    assert!(d.pending_approvals().await.is_empty() && d.graphs() == before);
    // Nothing of it was recorded: the same command is a new message once an engine is chosen.
    d.switch("main", "codex", CODEX).await;
    d.send("main", "cmd-1", "go").await;
    d.reaches("main", "cmd-1", "awaiting_approval").await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_task_stays_with_the_project_it_was_made_for() {
    let w = World::new();
    let mut d = w.start().await;
    let tree = w.dir().join("tree");
    git(&w.alpha, &["worktree", "add", "-q", "-b", "side", tree.to_str().unwrap()]);
    d.set_level(SENSITIVE).await;
    d.switch("main", "codex", CODEX).await;
    let other = d.ok("v2.project.add", json!({ "repo_path": tree, "name": "Side" })).await;
    let other = other["project"]["project_id"].as_str().unwrap().to_owned();
    let form = |project: &str| {
        json!({
            "project_id": project, "title": "t", "prompt": "p", "allowed_paths": ["."], "harness": "codex",
            "model": CODEX,
        })
    };
    // One repository with two worktrees: each task has the policy of its own project.
    let strict = d.ok("v2.worker.create", form("proj-default")).await;
    assert_eq!(strict["approval"]["project_id"], "proj-default");
    assert_eq!(strict["approval"]["work_dir"], w.alpha.display().to_string());
    let standard = d.ok("v2.worker.create", form(&other)).await;
    assert_eq!(standard["approval"], Value::Null, "{standard}");
    let id = |v: &Value| v["id"].as_str().or(v["graph"]["id"].as_str()).unwrap().to_owned();
    let engine = d.state.engine().unwrap().clone();
    let owner = engine.get_graph(&id(&standard)).unwrap().owner.unwrap();
    assert_eq!((owner.project_id.as_str(), owner.policy_version), (other.as_str(), 1));

    // The sensitive conversation moves into the directory of the standard project.
    d.ok("v2.session.update", json!({ "session_id": "main", "worktree_path": tree })).await;
    let start = json!({ "graph_id": id(&standard) });
    for e in [
        d.call("m1.graph.start", start.clone()).await.unwrap_err(),
        d.call("v2.worker.create", form(&other)).await.unwrap_err(),
    ] {
        assert!(e.contains("ERR_PROJECT_AMBIGUOUS"), "{e}");
    }
    d.send("main", "cmd-1", "where am I?").await;
    let t = d.reaches("main", "cmd-1", "failed").await;
    assert!(t["summary"].as_str().unwrap().contains("ERR_PROJECT_AMBIGUOUS"), "{t}");
    assert!(d.pending_approvals().await.iter().all(|a| a["turn_id"] != "cmd-1"));
    // Moved back, everybody has a directory of their own again.
    d.ok("v2.session.update", json!({ "session_id": "main", "worktree_path": null })).await;
    d.ok("m1.graph.start", start).await;
    drop(engine);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_and_deleting_hold_while_the_engine_is_still_being_prepared() {
    let w = World::new();
    let mut d = w.start().await;
    d.switch("main", "antigravity", AGY).await;
    let other = json!({ "project_id": "proj-default", "harness": "antigravity", "model": AGY });
    let other = d.ok("v2.session.create", other).await["session"]["session_id"].as_str().unwrap().to_owned();
    d.stop().await;

    // The first look at the model list after a start takes a while now.
    fs::write(w.dir().join("agy.slow"), "").unwrap();
    let probed = w.dir().join("agy.probed");
    let probing = async || {
        for _ in 0..400 {
            if probed.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the models are never asked for");
    };
    let mut d = w.start().await;
    d.send("main", "cmd-1", "stop me").await;
    d.send("main", "cmd-2", "go on").await;
    probing().await;
    let t = d.reaches("main", "cmd-1", "running").await;
    assert_eq!(t["graph_id"], Value::Null, "{t}");
    assert_eq!(d.ok("v2.turn.cancel", json!({ "turn_id": "cmd-1" })).await["cancelled"], true);
    let t = d.settled("main", "cmd-1").await;
    assert_eq!((&t["status"], &t["graph_id"]), (&json!("cancelled"), &Value::Null), "{t}");
    assert_eq!(d.settled("main", "cmd-2").await["status"], "completed");
    d.stop().await;

    fs::remove_file(&probed).unwrap();
    let mut d = w.start().await;
    let engine = d.state.engine().unwrap().clone();
    let graphs = || engine.list_graphs(None, None, true).unwrap().to_string();
    let before = graphs();
    d.send(&other, "cmd-3", "delete me").await;
    probing().await;
    assert_eq!(d.ok("v2.session.delete", json!({ "session_id": other })).await["deleted"], true);
    assert_eq!(graphs(), before, "nothing was started for it");
    // Nothing takes its messages now, least of all another conversation.
    let refused = d.try_send(&other, "cmd-4", "hello?", None).await;
    let Some(ResBody::Error(e)) = refused else { panic!("{refused:?}") };
    assert!(e.message.contains("ERR_SESSION_DELETED"), "{e:?}");
    drop(engine);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_turn_whose_graph_was_never_started_is_started_after_a_crash() {
    let w = World::new();
    let mut d = w.start().await;
    d.switch("main", "codex", CODEX).await;
    let mut graphs = vec![];
    for title in ["one", "two"] {
        let form = json!({
            "project_id": "proj-default", "title": title, "prompt": "p", "allowed_paths": ["."], "harness": "codex",
            "model": CODEX,
        });
        let made = d.ok("v2.worker.create", form).await;
        graphs.push(made["id"].as_str().or(made["graph"]["id"].as_str()).unwrap().to_owned());
    }
    let other = json!({ "project_id": "proj-default", "harness": "codex", "model": CODEX });
    let other = d.ok("v2.session.create", other).await["session"]["session_id"].as_str().unwrap().to_owned();
    let sessions = ["main", other.as_str()];
    d.stop().await;
    // As after a crash between noting the graph and starting it; the second one was cancelled.
    for (i, (session, graph)) in sessions.iter().zip(&graphs).enumerate() {
        sql(
            &w,
            "workbench_v2.db",
            &format!(
                "INSERT INTO v2_session_turns
                   (turn_id, session_id, prompt, status, harness, model, runtime_version, graph_id,
                    cancel_requested, created_at_ms)
                 VALUES ('crashed-{i}', '{session}', 'p', 'running', 'codex', '{CODEX}', 1, '{graph}', {i}, 1);"
            ),
        );
    }
    let mut d = w.start().await;
    assert_eq!(d.settled("main", "crashed-0").await["status"], "completed");
    assert_eq!(d.settled(&other, "crashed-1").await["status"], "cancelled");
    for s in ["main".to_owned(), other] {
        let id = format!("next-{s}");
        d.send(&s, &id, "go on").await;
        assert_eq!(d.settled(&s, &id).await["status"], "completed");
    }
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_handoff_follows_the_model_the_worktree_and_the_notes() {
    let w = World::new();
    let mut d = w.start().await;
    d.switch("main", "antigravity", AGY).await;
    d.send("main", "cmd-1", "remember GRANITE").await;
    assert_eq!(d.settled("main", "cmd-1").await["status"], "completed");

    // Twice in a row to another model: the handoff still comes from the engine before.
    let first = d.switch("main", "codex", CODEX).await;
    let second = d.switch("main", "codex", "gpt-5.4").await;
    assert_ne!(first["handoff_id"], second["handoff_id"], "{second}");
    let get = |id: &Value| json!({ "handoff_id": id });
    assert_eq!(d.ok("v2.handoff.get", get(&first["handoff_id"])).await["state"], "superseded");
    let packet = d.ok("v2.handoff.get", get(&second["handoff_id"])).await["handoff"].clone();
    assert_eq!(
        (&packet["from_harness"], &packet["to_harness"], &packet["to_model"]),
        (&json!("antigravity"), &json!("codex"), &json!("gpt-5.4")),
        "{packet}"
    );

    // Another directory.
    let tree = w.dir().join("tree");
    git(&w.alpha, &["worktree", "add", "-q", "-b", "side", tree.to_str().unwrap()]);
    let moved = json!({ "session_id": "main", "worktree_path": tree });
    d.ok("v2.session.update", moved).await;
    let now = async |d: &mut Running| {
        let s = d.ok("v2.session.switches", json!({ "session_id": "main", "limit": 1 })).await;
        let id = s["switches"][0]["handoff_id"].clone();
        (id.clone(), d.ok("v2.handoff.get", get(&id)).await)
    };
    let (third, packet) = now(&mut d).await;
    assert_ne!(third, second["handoff_id"]);
    assert!(packet["state"] == "pending" && packet.to_string().contains(tree.to_str().unwrap()), "{packet}");

    // A note the user approves, and takes back again.
    let scope = json!({ "kind": "project", "project_id": "w1" });
    let note = json!({
        "id": "p1", "scope": scope, "title": "Rule", "content": "always BASALT", "source": "user_direct",
    });
    let p = d.ok("m1.memory.propose", note).await;
    let yes = json!({ "proposal_id": "p1", "expected_version": p["version"], "expected_digest": p["content_digest"] });
    let made = d.ok("m1.memory.approve", yes).await;
    let (fourth, packet) = now(&mut d).await;
    assert!(fourth != third && packet.to_string().contains("BASALT"), "{packet}");
    let id = made["memory"]["id"].as_str().unwrap();
    d.ok("m1.memory.delete", json!({ "memory_id": id })).await;
    let (_, packet) = now(&mut d).await;
    assert!(!packet.to_string().contains("BASALT") && packet.to_string().contains("GRANITE"), "{packet}");

    d.send("main", "cmd-2", "what was it?").await;
    let t = d.settled("main", "cmd-2").await;
    assert_eq!(t["status"], "completed", "{t}");
    let heard = d.heard(&t).await;
    assert!(heard.contains("GRANITE") && !heard.contains("BASALT") && heard.contains("gpt-5.4"), "{heard}");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_already_waiting_are_answered_by_the_engine_they_were_sent_to() {
    let w = World::new();
    let mut d = w.start().await;
    d.switch("main", "codex", CODEX).await;
    d.send("main", "cmd-1", "SLOW one").await;
    d.send("main", "cmd-2", "still for codex").await;
    d.send("main", "cmd-bad", "FAILNOW BASALT").await;
    d.send("main", "cmd-gone", "never mind OBSIDIAN").await;
    let id = d.switch("main", "antigravity", AGY).await["handoff_id"].clone();
    assert_eq!(d.ok("v2.turn.cancel", json!({ "turn_id": "cmd-gone" })).await["cancelled"], true);
    let packet = d.ok("v2.handoff.get", json!({ "handoff_id": id })).await["handoff"].clone();
    assert_eq!(packet["confirmed_messages"], 0, "nothing is answered yet: {packet}");
    d.send("main", "cmd-3", "for antigravity").await;
    for (id, engine) in [("cmd-1", "codex"), ("cmd-2", "codex"), ("cmd-3", "antigravity")] {
        let t = d.settled("main", id).await;
        assert_eq!((&t["status"], &t["harness"]), (&json!("completed"), &json!(engine)), "{t}");
    }
    // Both were answered after the switch. The next engine is told of them, in order and once.
    let t = d.turn("main", "cmd-3").await;
    let heard = d.heard(&t).await;
    let told = [
        "[user]: SLOW one",
        "[assistant]: codex answered: SLOW one",
        "[user]: still for codex",
        "[assistant]: codex answered: still for codex",
        "## Message to answer now",
    ];
    let places: Vec<usize> = told
        .iter()
        .map(|what| {
            assert_eq!(heard.matches(what).count(), 1, "{what}: {heard}");
            heard.find(what).unwrap()
        })
        .collect();
    assert!(places.is_sorted(), "{places:?}: {heard}");
    // One time as the question and one time in the answer of this fake.
    for text in ["SLOW one", "still for codex"] {
        assert_eq!(heard.matches(text).count(), 2, "{text}: {heard}");
    }
    assert!(!heard.contains("BASALT") && !heard.contains("OBSIDIAN"), "{heard}");
    // What is stored is what was told.
    let packet = d.ok("v2.handoff.get", json!({ "handoff_id": t["handoff_id"] })).await;
    assert_eq!((&packet["state"], &packet["handoff"]["confirmed_messages"]), (&json!("consumed"), &json!(4)));
    // Paged by position; the desktop goes back this way.
    let page = d.ok("v2.turn.list", json!({ "session_id": "main", "limit": 4 })).await;
    assert_eq!((&page["has_more"], page["turns"].as_array().unwrap().len()), (&json!(true), 4));
    let before = json!({ "session_id": "main", "limit": 4, "before_ord": page["turns"][0]["ord"] });
    let page = d.ok("v2.turn.list", before).await;
    assert_eq!((&page["has_more"], &page["turns"][0]["turn_id"]), (&json!(false), &json!("cmd-1")));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn more_sessions_than_fit_one_answer_are_listed_in_pages() {
    let w = World::new();
    let mut d = w.start().await;
    sql(
        &w,
        "workbench_v2.db",
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000)
         INSERT INTO v2_sessions (session_id, project_id, title, created_at_ms, updated_at_ms, archived)
         SELECT printf('many-%05d', i), 'proj-default', 'A conversation with a title of its own ' || i, i, i, i % 100 = 0 FROM n",
    );
    let e = d.call("v2.session.list", json!({})).await.unwrap_err();
    assert!(e.contains("ERR_RESPONSE_TOO_LARGE"), "{e}");

    let (mut after, mut ids, mut pages) = (Value::Null, vec![], 0);
    loop {
        let mut ask = json!({ "paged": true });
        if !after.is_null() {
            ask["after"] = after;
        }
        let v = d.ok("v2.session.list", ask).await;
        assert!(v.to_string().len() < 3 * 1024 * 1024);
        ids.extend(
            v["sessions"].as_array().unwrap().iter().map(|s| s["session_id"].as_str().unwrap().to_owned()),
        );
        pages += 1;
        after = v["next_after"].clone();
        if after.is_null() {
            break;
        }
        // What changes its place in time meanwhile is still listed once.
        let touch = json!({ "session_id": "many-11999", "title": format!("t{pages}"), "touch_turn": true });
        d.ok("v2.session.update", touch).await;
    }
    assert!(pages > 1);
    assert_eq!(ids.len(), 11_880 + 1);
    assert!(ids.is_sorted_by(|a, b| a < b));

    let some = json!({ "session_ids": ["main", "many-00100", "many-00101", "gone"] });
    let v = d.ok("v2.session.list", some.clone()).await;
    let named = |v: &Value| -> Vec<String> {
        v["sessions"].as_array().unwrap().iter().map(|s| s["session_id"].as_str().unwrap().into()).collect()
    };
    assert_eq!(named(&v), ["main", "many-00101"]);
    let mut all = some;
    all["include_archived"] = json!(true);
    assert_eq!(named(&d.ok("v2.session.list", all).await), ["main", "many-00100", "many-00101"]);
    let v = d.ok("v2.project.list", json!({ "paged": true })).await;
    assert_eq!((v["projects"].as_array().unwrap().len(), &v["next_after"]), (1, &Value::Null));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_imported_conversation_goes_on_with_any_engine() {
    let w = World::new();
    let mut d = w.start().await;
    let source = w.dir().join("old-claude");
    let log = source.join("projects/-beta/old-1.jsonl");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let row = |n: usize, kind: &str, content: Value| {
        json!({
            "type": kind, "uuid": format!("r{n}"), "parentUuid": n.checked_sub(1).map(|p| format!("r{p}")),
            "cwd": w.beta, "gitBranch": "main", "timestamp": "2026-12-30T05:09:01Z",
            "message": { "role": kind, "content": content, "model": "claude-opus-5-6" },
        })
        .to_string()
    };
    let secret = "sk-ant-api03-LEAKLEAKLEAKLEAKLEAK";
    let mut lines = vec![];
    for n in 0..8 {
        lines.push(row(2 * n, "user", json!(format!("OLDQUESTION{n} {secret}"))));
        lines.push(row(2 * n + 1, "assistant", json!([
            { "type": "thinking", "thinking": "PRIVATETHOUGHT" },
            { "type": "tool_use", "id": format!("t{n}"), "name": "Write", "input": { "file_path": "made.rs", "content": "x" } },
            { "type": "text", "text": format!("OLDANSWER{n} refresh_token=LEAKrefresh{n}") },
        ])));
        let result = json!({
            "type": "user", "uuid": format!("t{n}"), "parentUuid": format!("r{}", 2 * n + 1),
            "message": { "content": [{ "type": "tool_result", "tool_use_id": format!("t{n}"), "content": "ok" }] },
        });
        lines.push(result.to_string());
    }
    lines.push("{ damaged".into());
    fs::write(&log, lines.join("\n") + "\n").unwrap();
    let before = fs::read(&log).unwrap();

    let mut sub = UnixStream::connect(w.dir().join("d.sock")).await.unwrap();
    let all = SubscribeEventsRequest { since_seq: 0, instance_id: String::new() };
    let request =
        LocalRequest { request_id: 1, auth_token: String::new(), body: Some(ReqBody::SubscribeEvents(all)) };
    write_frame(&mut sub, &request).await.unwrap();

    let from = json!({ "source": "claude_code", "path": source });
    let scan = d.ok("v2.import.scan", json!({ "sources": [from] })).await;
    let found = &scan["sources"][0];
    assert_eq!((&found["detected"], &found["session_count"]), (&json!(true), &json!(1)), "{scan}");
    assert_eq!(found["projects"][0]["project_path"], json!(w.beta));
    let session = &found["projects"][0]["sessions"][0];
    assert_eq!((&session["turn_count"], &session["import_state"]["status"]), (&json!(8), &json!("new")));
    assert!(session["redacted_secrets"].as_u64().unwrap() >= 16, "{session}");
    assert!(found["warnings"][0].as_str().unwrap().contains("damaged"), "{found}");

    let one = json!({ "source": "claude_code", "path": source, "external_id": "old-1" });
    let preview = d.ok("v2.import.preview", one.clone()).await;
    let shown = &preview["sessions"][0];
    assert_eq!(shown["sample_turns"].as_array().unwrap().len(), 3);
    assert_eq!(shown["sample_turns"][0]["blocks"][0]["kind"], "user");
    assert_eq!(preview["field_mapping"]["mapped"]["cwd"], "project_path");
    assert!(![&scan, &preview].iter().any(|v| v.to_string().contains("LEAK")), "{preview}");
    // Until now nothing was written.
    assert_eq!(d.ok("v2.project.list", json!({})).await["projects"].as_array().unwrap().len(), 1);

    let chosen =
        json!({ "selections": [{ "source": "claude_code", "path": source, "external_ids": ["old-1"] }] });
    let counts = |v: &Value| {
        [
            "created_projects",
            "reused_projects",
            "created_sessions",
            "updated_sessions",
            "appended_turns",
            "skipped_turns",
        ]
        .map(|k| v[k].as_u64().unwrap())
    };
    let first = d.ok("v2.import.execute", chosen.clone()).await;
    assert_eq!(counts(&first), [1, 0, 1, 0, 8, 0], "{first}");
    let mut heard = String::new();
    while !heard.contains("session.changed") {
        let e: LocalResponse = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut sub))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        heard.push_str(&format!("{e:?}"));
    }
    assert!(heard.contains("project.changed") && heard.contains(r#"\"action\":\"imported\""#), "{heard}");
    assert_eq!(counts(&d.ok("v2.import.execute", chosen.clone()).await), [0, 1, 0, 0, 0, 8]);
    // The conversation went on in the source.
    let mut more = String::from_utf8(before.clone()).unwrap();
    more += &(row(16, "user", json!("OLDQUESTION8")) + "\n");
    more += &(row(17, "assistant", json!([{ "type": "text", "text": "OLDANSWER8" }])) + "\n");
    fs::write(&log, &more).unwrap();
    assert_eq!(d.ok("v2.import.preview", one).await["sessions"][0]["import_state"]["status"], "has_updates");
    assert_eq!(counts(&d.ok("v2.import.execute", chosen.clone()).await), [0, 1, 0, 1, 1, 8]);
    assert_eq!(fs::read_to_string(&log).unwrap(), more, "the source stays as it is");

    let id = first["sessions"][0]["session_id"].as_str().unwrap().to_owned();
    let project = first["sessions"][0]["project_id"].clone();
    let sessions = d.ok("v2.session.list", json!({ "project_id": project })).await;
    let sessions = sessions["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(
        (&sessions[0]["imported_from"], &sessions[0]["external_session_id"]),
        (&json!("claude_code"), &json!("old-1"))
    );
    assert_eq!(
        (&sessions[0]["harness"], &sessions[0]["model"]),
        (&json!("claude"), &json!("claude-opus-5-6"))
    );
    let turns = d.ok("v2.import.turns", json!({ "session_id": id })).await;
    assert_eq!((turns["turns"].as_array().unwrap().len(), &turns["has_more"]), (9, &json!(false)));

    // Another engine takes over and gets all of it, but no credential and no thoughts.
    let switched = d.switch(&id, "codex", "gpt-6.3-astra").await;
    let packet =
        d.ok("v2.handoff.get", json!({ "handoff_id": switched["handoff_id"] })).await["handoff"].clone();
    assert_eq!(packet["confirmed_messages"], 18, "{packet}");
    let prompt = packet["rendered_prompt"].as_str().unwrap();
    for n in 0..9 {
        assert!(
            prompt.contains(&format!("OLDQUESTION{n}")) && prompt.contains(&format!("OLDANSWER{n}")),
            "{prompt}"
        );
    }
    assert!(prompt.contains("files changed: made.rs"), "{prompt}");
    assert_eq!(packet["recent_turns"].as_array().unwrap().len(), 8);
    assert!(!packet.to_string().contains("LEAK") && !prompt.contains("PRIVATETHOUGHT"), "{packet}");
    d.send(&id, "cmd-1", "go on please").await;
    let turn = d.settled(&id, "cmd-1").await;
    assert_eq!(turn["status"], "completed", "{turn}");
    let heard = d.heard(&turn).await;
    assert!(
        heard.contains("OLDQUESTION0") && heard.contains("OLDANSWER8") && !heard.contains("LEAK"),
        "{heard}"
    );
    // What is said here comes after what was imported.
    let switched = d.switch(&id, "antigravity", "gemini-4-neon-high").await;
    let packet =
        d.ok("v2.handoff.get", json!({ "handoff_id": switched["handoff_id"] })).await["handoff"].clone();
    let recent = packet["recent_turns"].as_array().unwrap();
    assert_eq!((packet["confirmed_messages"].as_u64(), recent.len()), (Some(20), 8), "{packet}");
    assert!(recent[5]["text"].as_str().unwrap().contains("OLDANSWER8"), "{packet}");
    assert_eq!(recent[6]["text"], "go on please");

    // Nothing of it is anywhere in what the daemon stores.
    d.stop().await;
    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            if e.path().is_dir() { files(&e.path(), out) } else { out.push(e.path()) }
        }
    }
    let mut stored = vec![];
    files(&w.dir().join("state"), &mut stored);
    assert!(stored.iter().any(|f| f.ends_with("workbench_v2.db")));
    for f in stored {
        let raw = fs::read(&f).unwrap_or_default();
        assert!(!raw.windows(4).any(|x| x == b"LEAK"), "{}", f.display());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_engine_is_told_only_of_the_imported_history_that_was_approved() {
    let w = World::new();
    let mut d = w.start().await;
    d.set_level(SENSITIVE).await;
    let source = w.dir().join("old-claude");
    let log = source.join("projects/-alpha/old-1.jsonl");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    // A conversation in a directory below the sensitive one, up to the word `until`.
    let words = ["GRANITE", "BASALT", "OBSIDIAN", "MARBLE"];
    fs::create_dir(w.alpha.join("src")).unwrap();
    let write = |until: usize| {
        let rows = words[..until].iter().enumerate().map(|(n, word)| {
            json!({
                "type": if n % 2 == 0 { "user" } else { "assistant" }, "uuid": format!("r{n}"),
                "parentUuid": n.checked_sub(1).map(|p| format!("r{p}")), "cwd": w.alpha.join("src"),
                "message": { "content": word },
            })
            .to_string()
        });
        fs::write(&log, rows.collect::<Vec<_>>().join("\n")).unwrap();
    };
    let all = json!({ "selections": [{ "source": "claude_code", "path": source, "all": true }] });
    write(1);
    let out = d.ok("v2.import.execute", all.clone()).await;
    assert_eq!(out["sessions"][0]["project_id"], "proj-default", "{out}");
    let id = out["sessions"][0]["session_id"].as_str().unwrap().to_owned();
    d.switch(&id, "antigravity", AGY).await;
    d.send(&id, "cmd-1", "go on").await;
    d.reaches(&id, "cmd-1", "awaiting_approval").await;
    let old = d.pending_approvals().await.remove(0);

    // More of the same turn is imported while the user is being asked.
    write(2);
    assert_eq!(d.ok("v2.import.execute", all.clone()).await["extended_turns"], 1);
    assert!(d.decide(&old, true).await.unwrap_err().contains("ERR_APPROVAL_OUTDATED"));
    d.reaches(&id, "cmd-1", "awaiting_approval").await;
    let ask = d.pending_approvals().await.remove(0);
    assert_ne!(ask["approval_id"], old["approval_id"]);
    d.stop().await;

    // They approve, and another turn is imported while the engine is being prepared.
    sql(
        &w,
        "workbench_v2.db",
        "UPDATE v2_approvals SET state = 'approved' WHERE state = 'pending';
         UPDATE v2_session_turns SET status = 'queued' WHERE turn_id = 'cmd-1';",
    );
    fs::write(w.dir().join("agy.slow"), "").unwrap();
    let probed = w.dir().join("agy.probed");
    let _ = fs::remove_file(&probed);
    let mut d = w.start().await;
    let before = d.graphs();
    for _ in 0..400 {
        if probed.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let t = d.reaches(&id, "cmd-1", "running").await;
    assert_eq!(t["graph_id"], Value::Null, "{t}");
    write(3);
    assert_eq!(d.ok("v2.import.execute", all.clone()).await["appended_turns"], 1);
    d.reaches(&id, "cmd-1", "awaiting_approval").await;
    assert_eq!(d.graphs(), before, "no engine was started");
    let again = d.pending_approvals().await.remove(0);
    assert_ne!(again["approval_id"], ask["approval_id"]);

    d.decide(&again, true).await.unwrap();
    let t = d.reaches(&id, "cmd-1", "completed").await;
    let heard = d.heard(&t).await;
    for word in &words[..3] {
        assert!(heard.contains(word), "{word}: {heard}");
    }
    // What comes later is not for this one.
    write(4);
    d.ok("v2.import.execute", all).await;
    assert!(!d.heard(&t).await.contains("MARBLE"));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_question_from_before_an_upgrade_is_asked_again_and_can_be_answered() {
    let w = World::new();
    let mut d = w.start().await;
    d.set_level(SENSITIVE).await;
    let source = w.dir().join("old-claude");
    let log = source.join("projects/-alpha/old-1.jsonl");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let row = json!({ "type": "user", "uuid": "r0", "cwd": w.alpha, "message": { "content": "GRANITE" } });
    fs::write(&log, row.to_string()).unwrap();
    let all = json!({ "selections": [{ "source": "claude_code", "path": source, "all": true }] });
    let out = d.ok("v2.import.execute", all).await;
    let id = out["sessions"][0]["session_id"].as_str().unwrap().to_owned();
    d.switch(&id, "antigravity", AGY).await;
    d.send(&id, "cmd-1", "go on").await;
    d.reaches(&id, "cmd-1", "awaiting_approval").await;
    let old = d.pending_approvals().await.remove(0);
    d.stop().await;
    // The version before did not know how far a conversation went.
    sql(
        &w,
        "workbench_v2.db",
        "ALTER TABLE v2_sessions DROP COLUMN import_revision;
         ALTER TABLE v2_approvals DROP COLUMN import_revision;",
    );
    let mut d = w.start().await;
    d.reaches(&id, "cmd-1", "awaiting_approval").await;
    let new = d.pending_approvals().await.remove(0);
    assert_ne!(new["approval_id"], old["approval_id"]);
    d.decide(&new, true).await.unwrap();
    let t = d.reaches(&id, "cmd-1", "completed").await;
    assert!(d.heard(&t).await.contains("GRANITE"));
    d.stop().await;
}
