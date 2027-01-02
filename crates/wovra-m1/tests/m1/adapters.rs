//! The ACP and Claude Code adapters against real child processes. The ACP agent is a Python
//! script that speaks JSON-RPC over stdio; Claude Code is replaced by a shell script.

use crate::support::*;
use std::{
    cell::Cell,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};
use wovra_m1::{
    AcpAdapter, AcpConfig, AdapterInfo, AdapterSettings, AgentAdapter, AgentEngineKind, AgentTurnRequest,
    AgentTurnResult, AttemptIdentity, AuthoritativeResumeLaunchState, BinaryArtifactSpec, ClaudeAdapter,
    ClaudeConfig, CodexAdapter, CodexConfig, EgressLaunchConfig, EgressProfile, EngineConfig, EngineSpec,
    ErrorCode, GraphStatus, M1Engine, M1Error, NewTask, NodeStatus, PersistedSessionRecord,
    PersistedSessionRegistry, PinnedAdapterArtifact, ProxyCutoffHook, ResumeBoundaryKey, RunLimits,
    TaskGraph, TurnControl, codex::RunContext, discover_all_adapters, supervisor::SpawnHook,
};

const KEY: &str = "sk-ant-api03-0123456789abcdefghijkl";
/// A login without a recognisable shape: only knowing its value can hide it.
const PLAIN_KEY: &str = "FakeLoginValueWithoutShape42";
const ALL: &str = r#"{"resume": True, "cancel": True, "steer": True, "streaming": True}"#;
const NONE: &str = r#"{"resume": False, "cancel": False, "steer": False, "streaming": True}"#;

/// `prompt(ask)` is the body under test. It answers with `done()` or by itself.
const AGENT: &str = r#"#!/usr/bin/env python3
import json, os, subprocess, sys, time
SESSION = "sess-1"
def raw(text):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()
def send(**m):
    raw(json.dumps(dict(jsonrpc="2.0", **m)))
def reply(ask, result):
    send(id=ask["id"], result=result)
def update(what, **more):
    send(method="session/update", params={"sessionId": SESSION, "update": dict(sessionUpdate=what, **more)})
def say(text, kind="agent_message_chunk"):
    update(kind, content={"type": "text", "text": text})
def read():
    line = sys.stdin.readline()
    if not line:
        print("input ended", file=sys.stderr, flush=True)
        sys.exit(0)
    m = json.loads(line)
    print("got", m.get("method", "answer"), json.dumps(m.get("params", m.get("result"))), file=sys.stderr, flush=True)
    return m
def write(path, text):
    with open(path, "w") as f:
        f.write(text)
def prompt(ask):
    def done(reason="end_turn"):
        reply(ask, {"stopReason": reason})
@BODY@
while True:
    m = read()
    method = m.get("method")
    if method == "initialize":
        reply(m, @INIT@)
    elif method == "session/new":
        reply(m, {"sessionId": SESSION})
    elif method == "session/resume":
        SESSION = m["params"]["sessionId"]
        reply(m, {})
    elif method == "session/prompt":
        prompt(m)
"#;

fn script(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// Installs an agent whose answer to `initialize` is the Python expression `init`.
fn agent_with(f: &Fixture, init: &str, body: &str) -> AcpConfig {
    let bin = f.dir.join("agent.py");
    let body: String = body.lines().map(|l| format!("    {l}\n")).collect();
    script(&bin, &AGENT.replace("@BODY@", &body).replace("@INIT@", init));
    AcpConfig {
        binary: Some(bin),
        env: vec![("AGENT_KEY".into(), PLAIN_KEY.into())],
        egress: Some(EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict }),
        require_verified_pins: false,
        ..AcpConfig::default()
    }
}

fn agent(f: &Fixture, capabilities: &str, body: &str) -> AcpConfig {
    let resume_cap = if capabilities.contains("\"resume\": True") {
        r#", "agentCapabilities": {"sessionCapabilities": {"resume": {}}}"#
    } else {
        ""
    };
    agent_with(f, &format!("{{\"protocolVersion\": 1, \"capabilities\": {capabilities}{resume_cap}}}"), body)
}

fn no_claude(f: &Fixture) -> ClaudeConfig {
    ClaudeConfig {
        binary: Some(f.dir.join("no-claude")),
        auth_home: Some(f.dir.join("no-auth")),
        ..Default::default()
    }
}

fn with_acp(f: &Fixture, acp: AcpConfig) -> Arc<M1Engine> {
    Arc::new(
        M1Engine::open_with(f.config(), AdapterSettings { acp, claude: no_claude(f), ..Default::default() })
            .unwrap(),
    )
}

fn acp_spec(resume: Option<&str>) -> EngineSpec {
    EngineSpec::AcpStdio {
        prompt: "PROMPT-TEXT-42".into(),
        resume_session: resume.map(str::to_owned),
        attachments: Vec::new(),
    }
}

/// Durably persists a trusted prior session record in SQLite + `e.session_registry()` matching
/// the fixture's authoritative identity (with real model & provider) and pointing at a real
/// on-disk `home_dir`.
fn register_live_session(f: &Fixture, e: &M1Engine, session_id: &str, home_dir: &Path) {
    let device_id = e.device_id().to_owned();
    let base_commit = f.git(&["rev-parse", "HEAD"]);
    e.persist_resumable_session(
        session_id,
        PersistedSessionRecord {
            boundary_key: ResumeBoundaryKey {
                account_id: f.config().account_id,
                workspace_id: f.config().workspace_id,
                buddy_id: "buddy-lead".into(),
                session_id: session_id.into(),
                device_id,
                engine_identity: "acp".into(),
                provider_account_id: "prov-openai-1".into(),
                egress_profile: EgressProfile::BrokeredStrict,
                model: "gpt-5.4".into(),
                policy_generation: 1,
                memory_auth_version: e.memory_revision().unwrap(),
                baseline_digest: base_commit,
            },
            ephemeral_home_path: home_dir.to_path_buf(),
        },
    )
    .unwrap();
}

fn create(f: &Fixture, e: &M1Engine, engine: EngineSpec, verify: Option<&str>) {
    let mut n = node("w", &[], &[("a.txt", "")]);
    n.engine = engine;
    n.verify_cmd = verify.map(str::to_owned);
    e.create_graph(plan(f, "g", vec![n])).unwrap();
}

/// Runs the node and returns the graph, its log and everything the event callback saw.
fn run(f: &Fixture, e: &M1Engine, engine: EngineSpec, verify: Option<&str>) -> (TaskGraph, String, String) {
    create(f, e, engine, verify);
    let events = Mutex::new(String::new());
    let g = e
        .run_graph_with_stream("g", |_, ev| {
            events.lock().unwrap().push_str(&format!("{}: {}\n", ev.event_type, ev.preview));
        })
        .unwrap();
    (g, e.node_log("g", "w").unwrap(), events.into_inner().unwrap())
}

fn spent(g: &TaskGraph) -> (u64, u64, u64) {
    (g.budget.consumed, g.budget.reserved, g.budget.unknown)
}

/// Methods the agent received, in order.
fn received(log: &str) -> Vec<&str> {
    log.lines().filter_map(|l| l.strip_prefix("got ")?.split(' ').next()).collect()
}

/// One turn without the engine around it, for what only the adapter's interface can show.
fn turn(
    adapter: &dyn AgentAdapter,
    f: &Fixture,
    request: &AgentTurnRequest,
    on_event: impl FnMut(&str, &str),
) -> (Result<AgentTurnResult, M1Error>, bool, String) {
    turn_with_spawn(adapter, f, request, &mut |_| Ok(()), on_event)
}

fn turn_with_spawn(
    adapter: &dyn AgentAdapter,
    f: &Fixture,
    request: &AgentTurnRequest,
    on_spawn: SpawnHook<'_>,
    mut on_event: impl FnMut(&str, &str),
) -> (Result<AgentTurnResult, M1Error>, bool, String) {
    let dir = f.dir.join("turn");
    let (work, private) = (dir.join("work"), dir.join("private"));
    fs::create_dir_all(&work).unwrap();
    fs::create_dir(&private).unwrap();
    let (cancel, started) = (AtomicBool::new(false), Cell::new(false));
    let (mut log, mut secrets) = (String::new(), vec![]);
    let result = adapter.run_turn(
        request,
        &mut RunContext {
            work: &work,
            private: &private,
            allowed_write: &["a.txt".into()],
            timeout: Duration::from_secs(30),
            cancel: &cancel,
            on_spawn,
            started: &started,
            on_event: &mut |ev| on_event(&ev.event_type, &ev.preview),
            log: &mut log,
            secrets: &mut secrets,
        },
    );
    wovra_m1::codex::remove_private(&private).unwrap();
    (result, started.get(), log)
}

fn alive(pid: &str) -> bool {
    Command::new("/bin/ps").args(["-p", pid, "-o", "pid="]).output().unwrap().status.success()
}

// --------------------------------------------------------------------------- ACP

#[test]
fn an_acp_turn_streams_takes_a_message_and_is_checked() {
    let f = fixture(&[("a.txt", "a\n"), (".env", "SECRET=1\n")]);
    let body = "\
say('work'); say('ing\\nwaiting for ad'); say('vice\\n')
steer = read()
reply(steer, {'accepted': True})
update('tool_call', toolCallId='t1', title='Edit a.txt', kind='edit', status='in_progress')
write('a.txt', steer['params']['prompt'][0]['text'])
print('env', sorted(os.environ), os.environ['HOME'], os.getcwd(), os.listdir('.'), file=sys.stderr)
say('all '); say('done')
done()";
    let e = with_acp(&f, agent(&f, ALL, body));
    create(&f, &e, acp_spec(None), Some("grep -q 'use tabs' a.txt && echo CHECK-RAN"));
    let events = Mutex::new(vec![]);
    let g = e
        .run_graph_with_stream("g", |_, ev| {
            // The turn is still running, so this proves that events arrive as they happen.
            if ev.preview == "waiting for advice" {
                e.steer_node("g", "w", "use tabs").unwrap();
            }
            events.lock().unwrap().push((ev.event_type.clone(), ev.preview.clone()));
        })
        .unwrap();
    let (n, log) = (&g.nodes[0], e.node_log("g", "w").unwrap());
    assert_eq!(n.status, NodeStatus::Completed, "{} {log}", n.summary);
    assert_eq!((n.summary.as_str(), &n.changed_files[..]), ("all done", &["a.txt".to_owned()][..]));
    // P1 #6: Standard ACP turn without a verified usage report settles reserved budget as Unknown!
    assert_eq!((spent(&g), log.contains("CHECK-RAN")), ((0, 0, 10), true));
    assert_eq!(received(&log), ["initialize", "session/new", "session/prompt", "session/steer"]);
    assert!(log.contains("PROMPT-TEXT-42") && log.contains("input ended"), "{log}");

    let events = events.into_inner().unwrap();
    let find = |kind: &str, text: &str| events.iter().position(|(k, t)| k == kind && t.contains(text));
    let order = [
        find("session.negotiated", "resume=true cancel=true steer=true streaming=true"),
        find("session.ready", "sess-1"),
        find("agent_message_chunk", "working"),
        find("steer.accepted", ""),
        find("tool_call", "Edit a.txt"),
        find("agent_message_chunk", "all done"),
    ];
    assert!(order.iter().all(Option::is_some) && order.is_sorted(), "{order:?} {events:?}");

    // Nothing of the host's environment, the protected file or the login copy is there.
    let env = log.lines().find(|l| l.starts_with("env ")).unwrap();
    let names =
        "['AGENT_KEY', 'HOME', 'LANG', 'PATH', 'PWD', 'PYTHONDONTWRITEBYTECODE', 'SHLVL', 'TMPDIR', '_'";
    assert!(env.contains(names) && env.contains("/agent/home") && env.contains("['a.txt']"), "{env}");
    assert_eq!(f.git(&["status", "--porcelain"]), "", "the user's workspace is untouched");
    assert_eq!(code(e.steer_node("g", "w", "late")), ErrorCode::TurnNotActive);
}

#[test]
fn a_session_is_resumed_or_refused_but_never_replaced() {
    let f = fixture(&[("a.txt", "a\n")]);
    let persistent_home = f.dir.join("persisted-home-1");
    fs::create_dir_all(&persistent_home).unwrap();
    let canon_persistent_home = fs::canonicalize(&persistent_home).unwrap();
    let mut acp_cfg = agent(&f, ALL, "say('continued ' + SESSION + ' home=' + os.environ['HOME'])\ndone()");
    acp_cfg.resolved_model = Some("gpt-5.4".into());
    acp_cfg.provider_account_id = Some("prov-openai-1".into());
    acp_cfg.policy_generation = Some(1);
    acp_cfg.accesses_buddy_private = Some(false);
    let e = with_acp(&f, acp_cfg.clone());
    // Refuses persisting a session whose `$HOME` does not exist on disk!
    assert_eq!(
        code(e.persist_resumable_session(
            "sess-missing",
            PersistedSessionRecord {
                boundary_key: ResumeBoundaryKey {
                    account_id: f.config().account_id,
                    workspace_id: f.config().workspace_id,
                    buddy_id: "buddy-lead".into(),
                    session_id: "sess-missing".into(),
                    device_id: e.device_id().to_owned(),
                    engine_identity: "acp".into(),
                    provider_account_id: "prov-openai-1".into(),
                    egress_profile: EgressProfile::BrokeredStrict,
                    model: "gpt-5.4".into(),
                    policy_generation: 1,
                    memory_auth_version: e.memory_revision().unwrap(),
                    baseline_digest: f.git(&["rev-parse", "HEAD"]),
                },
                ephemeral_home_path: f.dir.join("does-not-exist"),
            },
        )),
        ErrorCode::PolicyDenied
    );
    register_live_session(&f, &e, "sess-old", &persistent_home);
    // Durable persistence check: close and reopen M1Engine -> session record reloads from SQLite!
    close(e);
    let e = with_acp(&f, acp_cfg.clone());
    let (g, log, _) = run(&f, &e, acp_spec(Some("sess-old")), None);
    let expected_resumed = format!("continued sess-old home={}", canon_persistent_home.display());
    assert_eq!(
        (g.nodes[0].status, g.nodes[0].summary.as_str()),
        (NodeStatus::Completed, expected_resumed.as_str())
    );
    assert_eq!(received(&log), ["initialize", "session/resume", "session/prompt"]);

    // Deleting the preserved `$HOME` on disk MUST force `session/new` LIVE!
    fs::remove_dir_all(&persistent_home).unwrap();
    let mut n2 = node("w", &[], &[("a.txt", "")]);
    n2.engine = acp_spec(Some("sess-old"));
    e.create_graph(plan(&f, "g-after-cleanup", vec![n2])).unwrap();
    let g2 = e.run_graph("g-after-cleanup").unwrap();
    let log2 = e.node_log("g-after-cleanup", "w").unwrap();
    assert_eq!(g2.nodes[0].status, NodeStatus::Completed);
    assert!(g2.nodes[0].summary.starts_with("continued sess-1 "), "{}", g2.nodes[0].summary);
    assert_eq!(received(&log2), ["initialize", "session/new", "session/prompt"]);
    close(e);

    // Without authoritative resolved_model / provider_account_id / policy_generation /
    // accesses_buddy_private (NO placeholders!), resume MUST force session/new!
    for (idx, bad_cfg) in [
        agent(&f, ALL, "say('continued ' + SESSION)\ndone()"),
        {
            let mut c = acp_cfg.clone();
            c.policy_generation = None;
            c
        },
        {
            let mut c = acp_cfg.clone();
            c.accesses_buddy_private = None;
            c
        },
    ]
    .into_iter()
    .enumerate()
    {
        let e_no_meta = with_acp(&f, bad_cfg);
        let home_dir2 = f.dir.join(format!("persisted-home-no-meta-{idx}"));
        fs::create_dir_all(&home_dir2).unwrap();
        register_live_session(&f, &e_no_meta, "sess-old", &home_dir2);
        let mut n3 = node("w", &[], &[("a.txt", "")]);
        n3.engine = acp_spec(Some("sess-old"));
        let gid = format!("g-no-meta-{idx}");
        e_no_meta.create_graph(plan(&f, &gid, vec![n3])).unwrap();
        let g3 = e_no_meta.run_graph(&gid).unwrap();
        let log3 = e_no_meta.node_log(&gid, "w").unwrap();
        assert_eq!(g3.nodes[0].status, NodeStatus::Completed);
        assert!(g3.nodes[0].summary.starts_with("continued sess-1"), "{}", g3.nodes[0].summary);
        assert_eq!(received(&log3), ["initialize", "session/new", "session/prompt"]);
        close(e_no_meta);
    }

    // Both the explicit and the standard way of not offering it.
    for init in [
        format!("{{'protocolVersion': 1, 'capabilities': {NONE}}}"),
        "{'protocolVersion': 1, 'agentCapabilities': {'loadSession': True}}".into(),
    ] {
        let f = fixture(&[("a.txt", "a\n")]);
        let mut cfg = agent_with(&f, &init, "write('a.txt', 'x')\ndone()");
        cfg.resolved_model = Some("gpt-5.4".into());
        cfg.provider_account_id = Some("prov-openai-1".into());
        cfg.policy_generation = Some(1);
        cfg.accesses_buddy_private = Some(false);
        let e = with_acp(&f, cfg);
        let home_dir = f.dir.join("persisted-home-noref");
        fs::create_dir_all(&home_dir).unwrap();
        register_live_session(&f, &e, "sess-old", &home_dir);
        let (g, log, _) = run(&f, &e, acp_spec(Some("sess-old")), Some("echo CHECK-RAN"));
        let n = &g.nodes[0];
        assert_eq!(n.status, NodeStatus::Failed);
        assert_eq!(n.summary, M1Error::capability_unsupported("resume").to_string());
        assert_eq!(received(&log), ["initialize"], "no new session took its place");
        assert_eq!(spent(&g), (0, 0, 0), "no prompt was sent, so nothing was spent");
        assert!(!log.contains("CHECK-RAN"));
    }

    // An agent that resumes something else is not believed.
    let f = fixture(&[("a.txt", "a\n")]);
    let mut acp = agent(&f, ALL, "done()");
    acp.resolved_model = Some("gpt-5.4".into());
    acp.provider_account_id = Some("prov-openai-1".into());
    acp.policy_generation = Some(1);
    acp.accesses_buddy_private = Some(false);
    let text = fs::read_to_string(acp.binary.as_ref().unwrap()).unwrap();
    let other = f.dir.join("other.py");
    script(&other, &text.replace("reply(m, {})", "reply(m, {'sessionId': 'sess-new'})"));
    acp.binary = Some(other);
    let e = with_acp(&f, acp);
    let home_dir = f.dir.join("persisted-home-other");
    fs::create_dir_all(&home_dir).unwrap();
    register_live_session(&f, &e, "sess-old", &home_dir);
    let (g, _, _) = run(&f, &e, acp_spec(Some("sess-old")), None);
    assert!(g.nodes[0].summary.starts_with("ERR_ACP_PROTOCOL"), "{}", g.nodes[0].summary);
}

#[test]
fn missing_abilities_are_refused_and_nothing_is_sent() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = with_acp(&f, agent(&f, NONE, "say('started\\n')\ntime.sleep(0.5)\nwrite('a.txt', 'x')\ndone()"));
    create(&f, &e, acp_spec(None), None);
    let refused = Mutex::new(vec![]);
    let g = e
        .run_graph_with_stream("g", |_, ev| {
            if ev.preview == "started" {
                refused.lock().unwrap().push(e.steer_node("g", "w", "hurry").unwrap_err());
            }
        })
        .unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{}", g.nodes[0].summary);
    let refused = refused.into_inner().unwrap();
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (refused[0].code(), refused[0].message()),
        (ErrorCode::CapabilityUnsupported, "the agent does not support \"steer\"")
    );
    assert_eq!(received(&e.node_log("g", "w").unwrap()), ["initialize", "session/new", "session/prompt"]);

    let f = fixture(&[]);
    let adapter = AcpAdapter::new(agent(&f, NONE, "say('started\\n')\ntime.sleep(0.5)\ndone()"));
    let control = TurnControl::default();
    let request = AgentTurnRequest { prompt: "p".into(), control: control.clone(), ..Default::default() };
    let mut answers = vec![];
    let (result, _, log) = turn(&adapter, &f, &request, |_, text| {
        if text == "started" {
            answers.push((control.cancel().unwrap_err().code(), control.capabilities().unwrap()));
        }
    });
    assert_eq!(result.unwrap().session_id.as_deref(), Some("sess-1"));
    assert_eq!(answers.len(), 1);
    assert!(
        answers[0].0 == ErrorCode::CapabilityUnsupported && !answers[0].1.cancel && answers[0].1.streaming
    );
    assert!(!log.contains("session/cancel"));

    let request = AgentTurnRequest { model: Some("m".into()), ..Default::default() };
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let (result, started, _) = turn(&adapter, &f, &request, |_, _| {});
    assert_eq!((code(result), started), (ErrorCode::CapabilityUnsupported, false));
}

#[test]
fn cancelling_lets_the_agent_finish_properly() {
    let f = fixture(&[]);
    let body = "\
say('started\\n')
while read().get('method') != 'session/cancel': pass
write('tidied-up', 'x')
done('cancelled')";
    let adapter = AcpAdapter::new(agent(&f, ALL, body));
    let control = TurnControl::default();
    let request = AgentTurnRequest { prompt: "p".into(), control: control.clone(), ..Default::default() };
    let begun = Instant::now();
    let (result, started, log) = turn(&adapter, &f, &request, |_, text| {
        if text == "started" {
            control.cancel().unwrap();
        }
    });
    assert_eq!(code(result), ErrorCode::ProcessCancelled);
    assert!(started && begun.elapsed() < Duration::from_secs(15));
    assert_eq!(received(&log).last(), Some(&"session/cancel"));
    assert!(log.contains("input ended"), "it left by itself: {log}");
    assert!(f.dir.join("turn/work/tidied-up").exists());
}

/// Discarding works with every agent: one that cannot cancel, or does not react, is killed
/// together with everything it started, even what left its process group.
#[test]
fn discarding_an_acp_node_ends_the_whole_process_tree() {
    for capabilities in [ALL, NONE] {
        let f = fixture(&[("a.txt", "a\n")]);
        let body = "\
inner = subprocess.Popen(['/bin/sleep', '300'])
away = subprocess.Popen(['/bin/sleep', '301'], start_new_session=True)
say('pids %d %d %d\\n' % (os.getpid(), inner.pid, away.pid))
time.sleep(300)";
        let e = with_acp(&f, agent(&f, capabilities, body));
        create(&f, &e, acp_spec(None), None);
        let pids = Mutex::new(String::new());
        std::thread::scope(|s| {
            let run = s.spawn(|| {
                e.run_graph_with_stream("g", |_, ev| {
                    if let Some(p) = ev.preview.strip_prefix("pids ") {
                        p.clone_into(&mut pids.lock().unwrap());
                    }
                })
            });
            let found =
                wait_for("the agent", || Some(pids.lock().unwrap().clone()).filter(|p| !p.is_empty()));
            assert!(found.split(' ').all(alive), "{found}");
            let g = e.discard_node("g", "w").unwrap();
            assert_eq!(g.nodes[0].status, NodeStatus::Discarded);
            assert!(!found.split(' ').any(alive), "{found}");
            run.join().unwrap().unwrap();
        });
        let log = e.node_log("g", "w").unwrap_or_default();
        assert!(!log.contains("session/steer"), "{log}");
    }
}

#[test]
fn an_agent_that_hangs_is_stopped_in_time() {
    let f = fixture(&[("a.txt", "a\n")]);
    let limits = RunLimits { engine_timeout: Duration::from_secs(8), ..f.config().limits };
    let settings = AdapterSettings {
        acp: agent(&f, ALL, "read()\ntime.sleep(300)"),
        claude: no_claude(&f),
        ..Default::default()
    };
    let e = Arc::new(M1Engine::open_with(EngineConfig { limits, ..f.config() }, settings).unwrap());
    let begun = Instant::now();
    let (g, log, _) = run(&f, &e, acp_spec(None), None);
    assert!(g.nodes[0].summary.starts_with("ERR_PROCESS_TIMEOUT"), "{}", g.nodes[0].summary);
    assert!(begun.elapsed() < Duration::from_secs(20), "{:?}", begun.elapsed());
    assert_eq!(received(&log).last(), Some(&"session/cancel"), "it was asked first: {log}");
    assert_eq!(spent(&g), (0, 0, 10));
}

#[test]
fn only_a_valid_final_answer_counts_whatever_the_exit_code() {
    let cases = [
        ("sys.exit(0)", "ERR_ACP_PROTOCOL"),
        ("say('all done')\nsys.exit(0)", "ERR_ACP_PROTOCOL"),
        ("raw('not json')\ndone()", "ERR_ACP_PROTOCOL"),
        ("raw(json.dumps({'id': ask['id'], 'result': {'stopReason': 'end_turn'}}))", "ERR_ACP_PROTOCOL"),
        ("raw('[]')\ndone()", "ERR_ACP_PROTOCOL"),
        (
            "send(id=ask['id'], result={'stopReason': 'end_turn'}, error={'code': 1, 'message': 'x'})",
            "ERR_ACP_PROTOCOL",
        ),
        ("send(id=99, result={'stopReason': 'end_turn'})", "ERR_ACP_PROTOCOL"),
        ("reply(ask, {})", "ERR_ACP_PROTOCOL"),
        ("done('something_new')", "ERR_ACP_PROTOCOL"),
        ("send(id=ask['id'], error={'message': 'no code'})", "ERR_ACP_PROTOCOL"),
        (
            "send(method='session/update', params={'sessionId': 'other', 'update': {'sessionUpdate': 'plan'}})\ndone()",
            "ERR_ACP_PROTOCOL",
        ),
        ("done()\ndone()", "ERR_ACP_PROTOCOL"),
        ("done()\nraw('trailing')", "ERR_ACP_PROTOCOL"),
        (
            "send(id=ask['id'], error={'code': -32603, 'message': 'model gone'})",
            "ERR_ACP_FAILED: session/prompt failed with -32603: model gone",
        ),
        ("done('refusal')", "ERR_ACP_FAILED: the agent stopped early: refusal"),
        ("done('cancelled')", "ERR_ACP_FAILED: the agent stopped early: cancelled"),
        ("done()\nsys.exit(3)", "ERR_ACP_FAILED: the agent exited with Some(3)"),
        ("print('boom', file=sys.stderr)\nos._exit(4)", "ERR_ACP_FAILED: the agent exited with Some(4)"),
    ];
    for (body, expected) in cases {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_acp(&f, agent(&f, ALL, &format!("write('a.txt', 'x')\n{body}")));
        let (g, log, _) = run(&f, &e, acp_spec(None), Some("echo CHECK-RAN"));
        let n = &g.nodes[0];
        assert!(n.summary.starts_with(expected), "{body}: {}", n.summary);
        assert!(n.candidate_commit.is_none() && !log.contains("CHECK-RAN"), "{body}");
        assert_eq!((g.status, spent(&g)), (GraphStatus::Failed, (0, 0, 10)), "{body}");
    }
}

#[test]
fn an_agent_that_does_not_leave_after_its_answer_is_stopped() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = with_acp(&f, agent(&f, ALL, "write('a.txt', 'x')\nsay('finished')\ndone()\ntime.sleep(300)"));
    let begun = Instant::now();
    let (g, _, _) = run(&f, &e, acp_spec(None), Some("grep -q x a.txt"));
    assert_eq!((g.nodes[0].status, g.nodes[0].summary.as_str()), (NodeStatus::Completed, "finished"));
    assert!(begun.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_run_that_never_reached_the_prompt_costs_nothing() {
    let ok = "{'protocolVersion': 1}";
    let cases = [
        (
            "{'protocolVersion': 1, 'requiredCapabilities': ['steer', 'teleport']}",
            "ERR_CAPABILITY_UNSUPPORTED: the agent does not support \"teleport\"",
        ),
        ("{'protocolVersion': 2}", "ERR_ACP_PROTOCOL"),
        ("sys.exit(0)", "ERR_ACP_PROTOCOL"),
        ("sys.exit(5)", "ERR_ACP_FAILED"),
    ];
    for (init, expected) in cases {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_acp(&f, agent_with(&f, init, "done()"));
        let (g, _, _) = run(&f, &e, acp_spec(None), None);
        assert!(g.nodes[0].summary.starts_with(expected), "{init}: {}", g.nodes[0].summary);
        assert_eq!(spent(&g), (0, 0, 0), "{init}");
    }

    let f = fixture(&[("a.txt", "a\n")]);
    let acp = agent_with(&f, ok, "done()");
    let bin = acp.binary.clone().unwrap();
    let text = fs::read_to_string(&bin).unwrap();
    script(
        &bin,
        &text.replace(
            r#"reply(m, {"sessionId": SESSION})"#,
            "send(id=m['id'], error={'code': -32000, 'message': 'log in'})",
        ),
    );
    let e = with_acp(&f, acp);
    let expect = |g: TaskGraph, code: &str| {
        assert!(g.nodes[0].summary.starts_with(code), "{}", g.nodes[0].summary);
        assert_eq!(spent(&g), (0, 0, 0), "{code}");
        assert_eq!(e.retry_node("g", "w").unwrap().budget.reserved, 10);
    };
    expect(run(&f, &e, acp_spec(None), None).0, "ERR_ACP_AUTH");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o600)).unwrap();
    expect(e.run_graph("g").unwrap(), "ERR_ACP_UNAVAILABLE");
    fs::remove_file(&bin).unwrap();
    expect(e.run_graph("g").unwrap(), "ERR_ACP_UNAVAILABLE");
    script(&bin, "#!/nonexistent/interpreter\n");
    expect(e.run_graph("g").unwrap(), "ERR_ACP_UNAVAILABLE");
    script(&bin, &text);
    let g = e.run_graph("g").unwrap();
    assert_eq!((g.nodes[0].status, spent(&g)), (NodeStatus::Completed, (0, 0, 10)), "{}", g.nodes[0].summary);
}

/// Every form in which a login could slip through, among them being cut into pieces.
#[test]
fn credentials_in_acp_messages_reach_neither_callbacks_nor_the_store() {
    let f = fixture(&[("a.txt", "a\n")]);
    let body = format!(
        "\
key, plain = '{KEY}', os.environ['AGENT_KEY']
for c in 'key ' + key + ' and ' + plain + ' end\\n': say(c)
say('Authorization: Bearer\\n'); say('abcdefgh'); say('12345678\\n')
say('-----BEGIN PRIVATE KEY-----\\n'); say('MIIprivate\\n'); say('MIImore\\n')
say('-----END PRIVATE KEY-----\\n')
for c in plain: say(c, 'agent_thought_chunk')
update('tool_call', toolCallId=plain, title='run ' + key, kind='edit', rawInput={{plain: [key]}})
update('note_' + plain)
print('stderr', key, plain, file=sys.stderr)
write('a.txt', 'x')
say('final ' + plain[:9]); say(plain[9:] + ' (' + key + ')')
done()"
    );
    let e = with_acp(&f, agent(&f, ALL, &body));
    let (g, log, events) = run(&f, &e, acp_spec(None), None);
    let n = &g.nodes[0];
    assert_eq!(
        (n.status, n.summary.as_str()),
        (NodeStatus::Completed, "final [redacted] ([redacted]"),
        "{log}"
    );
    assert!(
        events.contains("key [redacted] and [redacted] end") && events.contains("tool_call: run [redacted]"),
        "{events}"
    );
    for text in [&n.summary, &log, &events] {
        for gone in ["0123456789", "FakeLogin", "WithoutShape", "abcdefgh", "MII"] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
    }
    for (form, body) in [
        ("a line that is not JSON", "raw('oops ' + os.environ['AGENT_KEY'])"),
        ("an error", "send(id=ask['id'], error={'code': 1, 'message': 'bad ' + os.environ['AGENT_KEY']})"),
        ("a last breath", "sys.stderr.write(os.environ['AGENT_KEY'])\nsys.stderr.flush()\nos._exit(9)"),
    ] {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_acp(&f, agent(&f, ALL, body));
        let (g, log, events) = run(&f, &e, acp_spec(None), None);
        assert!(g.nodes[0].summary.contains("[redacted]"), "{form}: {}", g.nodes[0].summary);
        assert!(![&g.nodes[0].summary, &log, &events].iter().any(|t| t.contains(PLAIN_KEY)), "{form}");
        assert!(!tree_contains(&f.dir.join("state"), PLAIN_KEY), "{form}");
    }
    assert!(!tree_contains(&f.dir.join("state"), PLAIN_KEY) && !tree_contains(&f.dir.join("state"), KEY));
}

#[test]
fn an_acp_agent_cannot_change_anything_it_was_not_given() {
    let cases = [
        ("write('other.txt', 'x')", "ERR_SANDBOX_WRITE_DENIED"),
        ("os.remove('b.txt')", "ERR_SANDBOX_WRITE_DENIED"),
        ("os.mkdir('ignored')\nwrite('ignored/hidden.txt', 'x')", "ERR_SANDBOX_WRITE_DENIED"),
        ("os.remove('a.txt')\nos.symlink('/etc/passwd', 'a.txt')", "ERR_SANDBOX_LINK_DENIED"),
        ("os.mkdir('.git')\nwrite('.git/config', 'x')", "ERR_SANDBOX_PATH_DENIED"),
        ("write('new\\nline.txt', 'x')", "ERR_SANDBOX_PATH_DENIED"),
    ];
    for (body, expected) in cases {
        let f = fixture(&[("a.txt", "a\n"), ("b.txt", "b\n"), (".gitignore", "ignored/\n")]);
        let e = with_acp(&f, agent(&f, ALL, &format!("{body}\nsay('fine')\ndone()")));
        let (g, log, _) = run(&f, &e, acp_spec(None), Some("echo CHECK-RAN"));
        let n = &g.nodes[0];
        assert!(n.summary.starts_with(expected), "{body}: {}", n.summary);
        assert!(n.candidate_commit.is_none() && !log.contains("CHECK-RAN"), "{body}");
        assert_eq!(code(e.integrate_graph("g", false, None)), ErrorCode::GraphNotReady);
    }

    // Outside of its directory the operating system itself refuses, reading included.
    let f = fixture(&[("a.txt", "a\n")]);
    fs::write(f.dir.join("marker"), MARKER).unwrap();
    let outside = f.dir.display();
    let body = format!(
        "\
def attempt(what, action):
    try:
        print(what, 'WORKED', action(), file=sys.stderr)
    except OSError as e:
        print(what, 'refused', file=sys.stderr)
import socket
attempt('write', lambda: write('{outside}/escaped', 'x'))
attempt('repo', lambda: write('{outside}/repo/a.txt', 'x'))
attempt('read', lambda: open('{outside}/marker').read())
attempt('home', lambda: os.listdir('{}'))
attempt('net', lambda: socket.create_connection(('127.0.0.1', 9), 1))
write('a.txt', 'x')
done()",
        std::env::var("HOME").unwrap()
    );
    let e = with_acp(&f, agent(&f, ALL, &body));
    let (g, log, _) = run(&f, &e, acp_spec(None), Some("echo CHECK-RAN"));
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{}", g.nodes[0].summary);
    assert!(
        log.matches(" refused").count() == 5 && !log.contains("WORKED") && !log.contains(MARKER),
        "{log}"
    );
    assert!(!f.dir.join("escaped").exists() && fs::read_to_string(f.repo.join("a.txt")).unwrap() == "a\n");
}

#[test]
fn permissions_are_given_for_files_of_the_attempt_only() {
    let f = fixture(&[("a.txt", "a\n")]);
    let body = "\
def ask_for(call, **more):
    options = [dict(optionId=k + '-id', name=k, kind=k) for k in ('allow_always', 'allow_once', 'reject_once')]
    send(id='p-' + call, method='session/request_permission', params={'sessionId': SESSION, 'toolCall': dict(toolCallId=call, **more), 'options': options})
    answer = read()
    assert answer['id'] == 'p-' + call
    print('decision', call, answer['result']['outcome'].get('optionId'), file=sys.stderr)
update('tool_call', toolCallId='announced', title='e', kind='edit', locations=[{'path': os.getcwd() + '/a.txt'}])
ask_for('announced')
ask_for('shell', kind='execute')
ask_for('outside', kind='edit', locations=[{'path': '/etc/hosts'}])
ask_for('up', kind='edit', locations=[{'path': os.getcwd() + '/../../x'}])
ask_for('unknown')
send(id=7, method='fs/read_text_file', params={'sessionId': SESSION, 'path': '/etc/passwd'})
print('decision file', read()['error']['code'], file=sys.stderr)
done()";
    let (g, log, _) = run(&f, &with_acp(&f, agent(&f, ALL, body)), acp_spec(None), None);
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{} {log}", g.nodes[0].summary);
    let decisions: Vec<&str> = log.lines().filter_map(|l| l.strip_prefix("decision ")).collect();
    let refused = |c: &str| format!("{c} reject_once-id");
    assert_eq!(
        decisions,
        [
            "announced allow_once-id",
            &refused("shell"),
            &refused("outside"),
            &refused("up"),
            &refused("unknown"),
            "file -32601"
        ]
    );
}

// ------------------------------------------------------------------- Claude Code

const DONE: &str =
    r#"say '{"type":"result","subtype":"success","is_error":false,"result":"finished","session_id":"s1"}'"#;

/// A turn stopped under a sub-second `stop_deadline` ends as `expected`. A machine too busy to prove
/// the teardown in the few hundred milliseconds left must say so instead of claiming a clean stop.
fn assert_stopped_by_deadline<T: std::fmt::Debug>(result: Result<T, M1Error>, expected: ErrorCode) {
    let error = result.unwrap_err();
    if error.code() == ErrorCode::ProcessUnconfirmed {
        eprintln!("teardown was not proven before stop_deadline: {error}");
    } else {
        assert_eq!(error.code(), expected, "{error}");
    }
}

/// A fake Codex login, so that no test depends on whether this machine is logged in to Codex.
fn codex_login(f: &Fixture) -> PathBuf {
    let auth = f.dir.join("codex-auth");
    fs::create_dir_all(&auth).unwrap();
    fs::write(auth.join("auth.json"), format!(r#"{{"OPENAI_API_KEY":"{PLAIN_KEY}"}}"#)).unwrap();
    auth
}

/// Installs a fake Claude Code whose behaviour is `body`.
fn claude(f: &Fixture, body: &str) -> ClaudeConfig {
    let bin = f.dir.join("claude");
    script(
        &bin,
        &format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo '9.9.9 (Fake Claude)'; exit 0; }}\n\
             [ \"$1\" = --help ] && {{ echo '  --restricted  Restricted mode'; exit 0; }}\n\
             args=\"$*\"; prompt=$(cat)\nsay() {{ printf '%s\\n' \"$1\"; }}\n\
             say '{{\"type\":\"system\",\"subtype\":\"init\"}}'\n{body}\n"
        ),
    );
    let auth = f.dir.join("auth");
    fs::create_dir_all(&auth).unwrap();
    let login = format!(
        r#"{{"claudeAiOauth":{{"accessToken":"{PLAIN_KEY}","refreshToken":"RefreshValue-77","expiresAt":9999999999999}}}}"#
    );
    fs::write(auth.join(".credentials.json"), login).unwrap();
    ClaudeConfig { binary: Some(bin), auth_home: Some(auth), ..ClaudeConfig::default() }
}

fn with_claude(f: &Fixture, claude: ClaudeConfig) -> Arc<M1Engine> {
    Arc::new(
        M1Engine::open_with(
            f.config(),
            AdapterSettings {
                claude,
                acp: AcpConfig::default(),
                claude_egress: Some(EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict }),
                ..AdapterSettings::default()
            },
        )
        .unwrap(),
    )
}

fn claude_spec() -> EngineSpec {
    EngineSpec::ClaudeCode {
        prompt: "PROMPT-TEXT-42".into(),
        model: None,
        effort: None,
        attachments: Vec::new(),
    }
}

#[test]
fn claude_gets_a_private_home_and_the_prompt_on_stdin_only() {
    let f = fixture(&[("a.txt", "a\n"), (".env", "SECRET=1\n")]);
    let body = format!(
        "echo \"[env] args=$args\" >&2; env >&2; ls -a >&2\n\
         [ \"$prompt\" = PROMPT-TEXT-42 ] && echo changed > a.txt\n\
         say '{{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"type\":\"text\",\"text\":\"looking\"}},{{\"type\":\"tool_use\",\"name\":\"Edit\",\"input\":{{\"file_path\":\"a.txt\"}}}}]}}}}'\n{DONE}"
    );
    let e = with_claude(&f, claude(&f, &body));
    let (g, log, events) = run(&f, &e, claude_spec(), None);
    let n = &g.nodes[0];
    assert_eq!(n.status, NodeStatus::Completed, "{} {log}", n.summary);
    assert_eq!(
        (n.summary.as_str(), &n.changed_files[..], spent(&g)),
        ("finished", &["a.txt".to_owned()][..], (0, 0, 10))
    );
    assert_eq!(events, "system.init: \nassistant: looking Edit a.txt\nresult.success: finished\n");

    let args = log.lines().find(|l| l.contains("[env] args=")).unwrap();
    for wanted in [
        "--print",
        "--output-format stream-json",
        "--verbose",
        "--permission-mode acceptEdits",
        "--restricted",
        "--tools Read,Edit,Write,Glob,Grep",
    ] {
        assert!(args.contains(wanted), "{wanted} in {args}");
    }
    assert!(
        !args.contains("PROMPT-TEXT-42") && !args.contains("dangerously") && !args.contains("--no-chrome"),
        "{args}"
    );
    let real_home = std::env::var("HOME").unwrap();
    for name in ["HOME", "CLAUDE_CONFIG_DIR", "TMPDIR", "CLAUDE_CODE_TMPDIR"] {
        let line = log.lines().find(|l| l.starts_with(&format!("{name}="))).unwrap();
        assert!(line.contains("/agent/") && !line.contains(&real_home), "{line}");
    }
    assert!(log.contains("CLAUDE_CODE_OAUTH_TOKEN=[redacted]"), "{log}");
    assert!(!log.lines().any(|l| l == ".env" || l == ".git"), "protected files are withheld: {log}");
    assert!(!tree_contains(&f.dir.join("state"), PLAIN_KEY));
    assert_eq!(f.git(&["status", "--porcelain"]), "", "the user's workspace is untouched");
}

#[test]
fn claude_succeeds_only_with_a_final_result() {
    let cases = [
        ("exit 0".to_owned(), "ERR_CLAUDE_PROTOCOL"),
        (r#"say '{"type":"assistant","message":{"content":[]}}'"#.into(), "ERR_CLAUDE_PROTOCOL"),
        (format!("say 'not json'\n{DONE}"), "ERR_CLAUDE_PROTOCOL"),
        (format!("{DONE}\nsay '{{\"type\":\"user\"}}'"), "ERR_CLAUDE_PROTOCOL"),
        (
            r#"say '{"type":"result","subtype":"success","is_error":true,"result":"no credit left"}'"#.into(),
            "ERR_CLAUDE_FAILED: success: no credit left",
        ),
        (
            r#"say '{"type":"result","subtype":"error_during_execution","is_error":true,"errors":["lost"]}'"#
                .into(),
            "ERR_CLAUDE_FAILED: error_during_execution: lost",
        ),
        (format!("{DONE}\nexit 3"), "ERR_CLAUDE_FAILED: claude exited with Some(3)"),
    ];
    for (body, expected) in cases {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_claude(&f, claude(&f, &format!("echo x > a.txt\n{body}")));
        let (g, log, _) = run(&f, &e, claude_spec(), Some("echo CHECK-RAN"));
        let n = &g.nodes[0];
        assert!(n.summary.starts_with(expected), "{body}: {}", n.summary);
        assert!(n.candidate_commit.is_none() && !log.contains("CHECK-RAN"), "{body}");
        assert_eq!(
            (g.status, spent(&g)),
            (GraphStatus::Failed, (0, 0, 10)),
            "the engine ran without verified usage, so budget settles as unknown"
        );
    }
}

/// The success flags alone are not enough: the result itself has to be there, as text.
#[test]
fn a_claude_success_without_its_result_text_is_refused_before_any_check() {
    let run_with = |field: &str| {
        let f = fixture(&[("a.txt", "a\n")]);
        let event =
            format!(r#"{{"type":"result","subtype":"success","is_error":false,"session_id":"s1"{field}}}"#);
        let e = with_claude(&f, claude(&f, &format!("echo x > a.txt\nsay '{event}'")));
        let (g, log, _) = run(&f, &e, claude_spec(), Some("echo CHECK-RAN"));
        (g, log.contains("CHECK-RAN"))
    };
    for field in [
        "",
        r#","result":42"#,
        r#","result":{"text":"finished"}"#,
        r#","result":null"#,
        r#","result":["finished"]"#,
        r#","result":true"#,
    ] {
        let (g, checked) = run_with(field);
        let n = &g.nodes[0];
        assert!(n.summary.starts_with("ERR_CLAUDE_PROTOCOL"), "{field:?}: {}", n.summary);
        assert_eq!((g.status, n.status), (GraphStatus::Failed, NodeStatus::Failed), "{field:?}");
        assert!(n.candidate_commit.is_none() && !checked, "{field:?}");
    }
    // The same event with its text passes and is checked, so the field made the difference.
    let (g, checked) = run_with(r#","result":"finished""#);
    assert_eq!(
        (g.nodes[0].status, g.nodes[0].summary.as_str(), checked),
        (NodeStatus::Completed, "finished", true)
    );
}

#[test]
fn a_login_printed_by_claude_is_removed_everywhere() {
    let show = "k=$CLAUDE_CODE_OAUTH_TOKEN";
    let cases = [
        (format!("say \"broken $k {KEY}\""), NodeStatus::Failed, "ERR_CLAUDE_PROTOCOL"),
        (format!("echo \"fatal $k {KEY}\" >&2; exit 4"), NodeStatus::Failed, "ERR_CLAUDE_FAILED"),
        (
            format!(
                "say \"{{\\\"type\\\":\\\"assistant\\\",\\\"message\\\":{{\\\"content\\\":[{{\\\"type\\\":\\\"text\\\",\\\"text\\\":\\\"it is $k\\\"}}]}}}}\"\n\
                 say \"{{\\\"type\\\":\\\"result\\\",\\\"subtype\\\":\\\"success\\\",\\\"is_error\\\":false,\\\"session_id\\\":\\\"$k\\\",\\\"result\\\":\\\"used $k and {KEY}\\\"}}\""
            ),
            NodeStatus::Completed,
            "used [redacted] and [redacted]",
        ),
    ];
    for (body, status, summary) in cases {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_claude(&f, claude(&f, &format!("{show}\n{body}")));
        let (g, log, events) = run(&f, &e, claude_spec(), None);
        let n = &g.nodes[0];
        assert!(n.status == status && n.summary.starts_with(summary), "{}", n.summary);
        for text in [&n.summary, &log, &events] {
            assert!(!text.contains(PLAIN_KEY) && !text.contains(KEY), "{text}");
        }
        assert!(log.contains("[redacted]") && !tree_contains(&f.dir.join("state"), PLAIN_KEY), "{log}");
    }
}

#[test]
fn claude_cannot_change_anything_it_was_not_given() {
    let cases = [
        ("echo x > other.txt", "ERR_SANDBOX_WRITE_DENIED"),
        ("rm b.txt", "ERR_SANDBOX_WRITE_DENIED"),
        ("rm a.txt; ln -s /etc/passwd a.txt", "ERR_SANDBOX_LINK_DENIED"),
        ("mkdir .git; echo x > .git/config", "ERR_SANDBOX_PATH_DENIED"),
    ];
    for (body, expected) in cases {
        let f = fixture(&[("a.txt", "a\n"), ("b.txt", "b\n")]);
        let e = with_claude(&f, claude(&f, &format!("{body}\n{DONE}")));
        let (g, log, _) = run(&f, &e, claude_spec(), Some("echo CHECK-RAN"));
        assert!(g.nodes[0].summary.starts_with(expected), "{body}: {}", g.nodes[0].summary);
        assert!(g.nodes[0].candidate_commit.is_none() && !log.contains("CHECK-RAN"), "{body}");
    }
    let f = fixture(&[("a.txt", "a\n")]);
    let body = format!(
        "echo x > '{0}/escaped' || echo refused >&2\ncat '{0}/auth/.credentials.json' >&2 || echo refused >&2\necho x > a.txt\n{DONE}",
        f.dir.display()
    );
    let (g, log, _) = run(&f, &with_claude(&f, claude(&f, &body)), claude_spec(), None);
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{}", g.nodes[0].summary);
    assert_eq!(log.lines().filter(|l| *l == "refused").count(), 2, "{log}");
    assert!(!f.dir.join("escaped").exists() && !log.contains("claudeAiOauth"));
}

#[test]
fn a_check_finds_nothing_of_claude() {
    let f = fixture(&[("a.txt", "a\n")]);
    let body = format!(
        "mkdir -p \"$CLAUDE_CONFIG_DIR\"; echo \"$CLAUDE_CODE_OAUTH_TOKEN\" > \"$CLAUDE_CONFIG_DIR/.credentials.json\"\n\
         echo left > \"$TMPDIR/left\"; echo x > a.txt\n{DONE}"
    );
    let look = "for p in ../../agent/home/.claude/.credentials.json ../../agent/tmp/left ../../git/HEAD; do \
                cat $p && echo FOUND; done; ls ../../agent ../.. && echo LISTED; \
                echo x > ../../agent-new && echo WROTE; env | grep -i claude && echo FOUND; pwd; echo CHECK-RAN";
    let (g, log, _) = run(&f, &with_claude(&f, claude(&f, &body)), claude_spec(), Some(look));
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{} {log}", g.nodes[0].summary);
    let output = log.split_once("exit=0]").unwrap().1;
    assert!(output.contains("CHECK-RAN") && output.contains("/verify/work"), "{output}");
    for sign in ["FOUND", "LISTED", "WROTE"] {
        assert!(!output.contains(sign), "{output}");
    }
    assert!(!tree_contains(&f.dir.join("state"), PLAIN_KEY));
}

/// What Claude Code itself stored may be a login; while it cannot be removed, nothing runs.
#[cfg(target_os = "macos")]
#[test]
fn a_claude_home_that_cannot_be_removed_stops_the_attempt() {
    let f = fixture(&[("a.txt", "a\n")]);
    let body = format!(
        "mkdir -p \"$CLAUDE_CONFIG_DIR\"; echo \"$CLAUDE_CODE_OAUTH_TOKEN\" > \"$CLAUDE_CONFIG_DIR/.credentials.json\"\n\
         /usr/bin/chflags uchg \"$CLAUDE_CONFIG_DIR/.credentials.json\"\necho x > a.txt\n{DONE}"
    );
    let e = with_claude(&f, claude(&f, &body));
    let (g, log, _) = run(&f, &e, claude_spec(), Some("echo CHECK-RAN"));
    let n = &g.nodes[0];
    assert_eq!((n.status, g.status), (NodeStatus::Reconciling, GraphStatus::Paused));
    assert!(n.summary.starts_with("ERR_CREDENTIAL_CLEANUP_FAILED"), "{}", n.summary);
    assert!(n.candidate_commit.is_none() && !log.contains("CHECK-RAN"));
    let left = e.store_dir().join("work").join(n.attempt_id.as_ref().unwrap());
    assert!(left.join("agent/home/.claude/.credentials.json").exists());
    assert!(Command::new("/usr/bin/chflags").arg("-R").arg("nouchg").arg(&left).status().unwrap().success());
}

#[test]
fn claude_without_a_program_or_login_costs_nothing() {
    let f = fixture(&[("a.txt", "a\n")]);
    let config = claude(&f, &format!("echo x > a.txt\n{DONE}"));
    let (bin, login) =
        (config.binary.clone().unwrap(), config.auth_home.clone().unwrap().join(".credentials.json"));
    let away = f.dir.join("away");
    let e = with_claude(&f, config);
    create(&f, &e, claude_spec(), None);
    let failed = |code: &str| {
        let g = e.run_graph("g").unwrap();
        assert!(g.nodes[0].summary.starts_with(code), "{}", g.nodes[0].summary);
        assert_eq!((g.nodes[0].status, spent(&g)), (NodeStatus::Failed, (0, 0, 0)), "{code}");
        assert_eq!(e.retry_node("g", "w").unwrap().budget.reserved, 10);
    };
    let info = || e.adapters().into_iter().find(|a| a.engine == AgentEngineKind::ClaudeCode).unwrap();

    fs::rename(&bin, &away).unwrap();
    failed("ERR_CLAUDE_UNAVAILABLE");
    fs::rename(&away, &bin).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o600)).unwrap();
    failed("ERR_CLAUDE_UNAVAILABLE");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let text = fs::read_to_string(&bin).unwrap();
    script(&bin, "#!/nonexistent/interpreter\n");
    failed("ERR_CLAUDE_UNAVAILABLE");
    script(&bin, &text);

    fs::rename(&login, &away).unwrap();
    failed("ERR_CLAUDE_AUTH");
    assert_eq!((info().available, info().error_code.as_deref()), (false, Some("ERR_CLAUDE_AUTH")));
    fs::write(&login, r#"{"claudeAiOauth":{"accessToken":"old","expiresAt":1}}"#).unwrap();
    failed("ERR_CLAUDE_AUTH");
    fs::rename(&away, &login).unwrap();
    let g = e.run_graph("g").unwrap();
    assert_eq!((g.nodes[0].status, spent(&g)), (NodeStatus::Completed, (0, 0, 10)), "{}", g.nodes[0].summary);
}

#[test]
fn claude_and_codex_state_what_they_cannot_do() {
    let f = fixture(&[("a.txt", "a\n")]);
    let pids = "echo x > a.txt\nsleep 300 &\nsay \"{\\\"type\\\":\\\"note\\\",\\\"message\\\":\\\"pids $$ $!\\\"}\"\nwait";
    let e = with_claude(&f, claude(&f, pids));
    create(&f, &e, claude_spec(), None);
    let seen = Mutex::new(None);
    std::thread::scope(|s| {
        s.spawn(|| {
            e.run_graph_with_stream("g", |_, ev| {
                if let Some(p) = ev.preview.strip_prefix("pids ") {
                    *seen.lock().unwrap() =
                        Some((p.to_owned(), e.steer_node("g", "w", "hurry").unwrap_err().code()));
                }
            })
        });
        let (pids, steer) = wait_for("claude", || seen.lock().unwrap().clone());
        assert_eq!(steer, ErrorCode::CapabilityUnsupported);
        assert!(pids.split(' ').all(alive));
        assert_eq!(e.discard_node("g", "w").unwrap().nodes[0].status, NodeStatus::Discarded);
        assert!(!pids.split(' ').any(alive));
    });

    let resume = AgentTurnRequest { resume_session: Some("s".into()), ..Default::default() };
    let codex =
        CodexAdapter::new(CodexConfig { binary: Some(f.dir.join("no")), auth_home: Some(f.dir.join("no")) });
    let claude = ClaudeAdapter::new(claude(&f, DONE));
    for adapter in [&codex as &dyn AgentAdapter, &claude] {
        let _ = fs::remove_dir_all(f.dir.join("turn"));
        let (result, started, _) = turn(adapter, &f, &resume, |_, _| {});
        assert_eq!((code(result), started), (ErrorCode::CapabilityUnsupported, false));
        let c = adapter.info().capabilities;
        assert_eq!((c.resume, c.cancel, c.steer, c.streaming), (false, true, false, true));
    }
}

#[test]
fn a_task_can_be_given_to_any_agent() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = with_claude(&f, claude(&f, &format!("printf '%s' \"$prompt\" > a.txt\n{DONE}")));
    let task = |model: Option<&str>| NewTask {
        effort: None,
        title: "t".into(),
        prompt: "do it".into(),
        allowed_paths: vec!["a.txt".into()],
        model: model.map(str::to_owned),
        buddy_id: None,
        target_branch: None,
        verify_cmd: Some("grep -q 'do it' a.txt".into()),
        combo_test_cmd: None,
        owner: None,
        attachments: Vec::new(),
    };
    let g = e.create_task_for(AgentEngineKind::ClaudeCode, task(None)).unwrap();
    assert_eq!(g.nodes[0].policy.models, ["claude"]);
    assert_eq!(e.run_graph(&g.id).unwrap().nodes[0].status, NodeStatus::Completed);
    assert_eq!(
        e.create_task_for(AgentEngineKind::AcpStdio, task(None)).unwrap().nodes[0].policy.models,
        ["acp"]
    );
    assert_eq!(
        code(e.create_task_for(AgentEngineKind::AcpStdio, task(Some("m")))),
        ErrorCode::CapabilityUnsupported
    );
    assert_eq!(
        code(e.create_task_for(AgentEngineKind::ClaudeCode, task(Some("m")))),
        ErrorCode::PolicyDenied
    );
    assert_eq!(code(e.create_task_for(AgentEngineKind::Scripted, task(None))), ErrorCode::InvalidArgument);
}

// --------------------------------------------------------------------- discovery

/// Set in the copy of this test process that [`discover`] starts with a changed environment;
/// a process cannot safely change its own.
const CHILD: &str = "WOVRA_TEST_DISCOVERY";

fn discover(home: &Path, vars: &[(&str, &Path)]) -> Vec<AdapterInfo> {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "adapters::discovery_follows_the_environment", "--nocapture"])
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env(CHILD, "1")
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find_map(|l| l.strip_prefix("ADAPTERS=")).unwrap_or_else(|| panic!("{text}"));
    serde_json::from_str(line).unwrap()
}

#[test]
fn discovery_follows_the_environment() {
    if std::env::var_os(CHILD).is_some() {
        println!("\nADAPTERS={}", serde_json::to_string(&discover_all_adapters()).unwrap());
        return;
    }
    let f = fixture(&[]);
    let home = f.dir.join("home");
    let usual = home.join(".local/bin/claude");
    fs::create_dir_all(usual.parent().unwrap()).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    let explicit: PathBuf = claude(&f, "").binary.unwrap();
    fs::copy(f.dir.join("auth/.credentials.json"), home.join(".claude/.credentials.json")).unwrap();
    script(&usual, "#!/bin/sh\necho '1.0.0 (usual place)'\n");

    let found = discover(&home, &[]);
    let names: Vec<&str> = found.iter().map(|a| a.engine.as_str()).collect();
    assert_eq!(names, ["codex", "claude", "antigravity", "acp"]);
    assert_eq!(
        (found[1].available, found[1].version.as_deref()),
        (true, Some("1.0.0 (usual place)")),
        "{found:?}"
    );
    assert_eq!((found[3].available, found[3].error_code.as_deref()), (false, Some("ERR_ACP_UNAVAILABLE")));
    let acp = &found[3].capabilities;
    assert!(!found[3].capabilities_known && !acp.resume && !acp.cancel && !acp.steer && !acp.streaming);

    let fake_agy = f.dir.join("agy-fake");
    script(&fake_agy, "#!/bin/sh\necho '1.6.5 (Fake Agy)'\n");
    let agent = agent(&f, ALL, "done()").binary.unwrap();
    let found = discover(
        &home,
        &[("WOVRA_CLAUDE_BIN", &explicit), ("WOVRA_AGY_BIN", &fake_agy), ("WOVRA_ACP_BIN", &agent)],
    );
    assert_eq!(found[1].version.as_deref(), Some("9.9.9 (Fake Claude)"));
    assert_eq!(found[2].version.as_deref(), Some("1.6.5 (Fake Agy)"));
    assert_eq!((found[1].binary_path.as_deref(), found[3].available), (explicit.to_str(), true));

    // The explicit choice stays in place even if it cannot be used.
    fs::set_permissions(&explicit, fs::Permissions::from_mode(0o600)).unwrap();
    for bin in [explicit, f.dir.join("missing")] {
        let found = discover(&home, &[("WOVRA_CLAUDE_BIN", &bin)]);
        assert_eq!(
            (found[1].available, found[1].error_code.as_deref()),
            (false, Some("ERR_CLAUDE_UNAVAILABLE"))
        );
        assert_eq!((found[1].binary_path.as_deref(), &found[1].version), (bin.to_str(), &None));
    }
    fs::remove_file(home.join(".claude/.credentials.json")).unwrap();
    let found = discover(&home, &[]);
    assert_eq!((found[1].available, found[1].error_code.as_deref()), (false, Some("ERR_CLAUDE_AUTH")));
}

// ------------------------------------------------------------------- M5-1a Lody ACP & stop-line

#[test]
fn lody_meta_steer_applied_rejected_and_uncertain_over_real_acp_process() {
    let f = fixture(&[("a.txt", "a\n")]);
    let init = r#"{
        "protocolVersion": 1,
        "agentCapabilities": {
            "sessionCapabilities": {"resume": {}},
            "_meta": {
                "lody": {
                    "version": "0.4.0",
                    "transport": "stdio",
                    "steering": True,
                    "upstreamTurn": True,
                    "usage": True
                }
            }
        }
    }"#;
    let body = "\
say('ready\\n')
s1 = read()
assert s1['method'] == '_lody/session/steer', s1
reply(s1, {'accepted': True})
# Wrong steerId must NOT settle s1; exact (sessionId, steerId) settles s1 as Applied.
send(method='steer_applied', params={'sessionId': SESSION, 'steerId': 'wrong-id'})
send(method='steer_applied', params={'sessionId': SESSION, 'steerId': s1['params']['steerId']})
s2 = read()
assert s2['method'] == '_lody/session/steer', s2
send(id=s2['id'], error={'code': -32600, 'message': 'already finalizing'})
s3 = read()
assert s3['method'] == '_lody/session/steer', s3
reply(s3, {'accepted': True})
# Do NOT send steer_applied for s3 -> must settle as Uncertain when turn ends!
done()";
    let adapter = AcpAdapter::new(agent_with(&f, init, body));
    let control = TurnControl::default();
    let request = AgentTurnRequest { prompt: "p".into(), control: control.clone(), ..Default::default() };
    let mut sent = false;
    let (res, _, log) = turn(&adapter, &f, &request, |_, text| {
        if text == "ready" && !sent {
            sent = true;
            control.steer_lody("st-1", "in-1", "first").unwrap();
            control.steer_lody("st-2", "in-2", "second").unwrap();
            control.steer_lody("st-3", "in-3", "third").unwrap();
        }
    });
    assert!(res.is_ok(), "{res:?} {log}");
    assert!(received(&log).contains(&"_lody/session/steer"), "{log}");
    assert!(!received(&log).contains(&"session/steer"), "must use exact _lody/session/steer: {log}");

    let outcomes = control.steer_outcomes();
    assert_eq!(outcomes.len(), 3, "{outcomes:?}");
    assert!(matches!(
        &outcomes[0],
        wovra_m1::SteerOutcome::Applied { session_id, steer_id, logical_input_id }
            if session_id == "sess-1" && steer_id == "st-1" && logical_input_id == "in-1"
    ));
    assert!(matches!(
        &outcomes[1],
        wovra_m1::SteerOutcome::RejectedNotExecuted { steer_id, code: -32600, .. } if steer_id == "st-2"
    ));
    assert!(matches!(
        &outcomes[2],
        wovra_m1::SteerOutcome::Uncertain { steer_id, .. } if steer_id == "st-3"
    ));
    assert!(!outcomes[2].may_auto_retry());
}

#[test]
fn cross_mode_resume_guard_forces_session_new_instead_of_resume() {
    let f = fixture(&[("a.txt", "a\n")]);
    let init = r#"{"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"resume": {}}}}"#;
    let adapter = AcpAdapter::new(agent_with(&f, init, "say('fresh ' + SESSION)\ndone()"));

    let home_dir = f.dir.join("prior-ephemeral-home");
    fs::create_dir_all(&home_dir).unwrap();
    let prior = ResumeBoundaryKey {
        account_id: "acct-1".into(),
        workspace_id: "ws-1".into(),
        buddy_id: "buddy-1".into(),
        session_id: "sess-old".into(),
        device_id: "dev-1".into(),
        engine_identity: "codex-acp-1.12.0".into(),
        provider_account_id: "prov-1".into(),
        egress_profile: EgressProfile::BrokeredStrict,
        model: "gpt-5.4".into(),
        policy_generation: 1,
        memory_auth_version: 1,
        baseline_digest: "sha256:aaa".into(),
    };
    let registry = PersistedSessionRegistry::new();
    registry.insert(
        "sess-old",
        PersistedSessionRecord { boundary_key: prior.clone(), ephemeral_home_path: home_dir.clone() },
    );

    // 1. Cross-mode launch state (ScopedEgressSubscription vs prior BrokeredStrict) -> forces `session/new`!
    let cross_mode_launch = AuthoritativeResumeLaunchState {
        account_id: prior.account_id.clone(),
        workspace_id: prior.workspace_id.clone(),
        buddy_id: prior.buddy_id.clone(),
        device_id: prior.device_id.clone(),
        engine_identity: prior.engine_identity.clone(),
        provider_account_id: Some(prior.provider_account_id.clone()),
        egress_profile: EgressProfile::ScopedEgressSubscription,
        model: Some(prior.model.clone()),
        policy_generation: Some(prior.policy_generation),
        memory_auth_version: prior.memory_auth_version,
        baseline_digest: prior.baseline_digest.clone(),
        live_model_authorized: true,
        live_memory_authorized: true,
        accesses_buddy_private: Some(false),
    };
    let request = AgentTurnRequest {
        prompt: "p".into(),
        resume_session: Some("sess-old".into()),
        session_registry: Some(registry.clone()),
        resume_launch_state: Some(cross_mode_launch.clone()),
        ..Default::default()
    };
    let (res, _, log) = turn(&adapter, &f, &request, |_, _| {});
    assert_eq!(res.unwrap().summary, "fresh sess-1");
    assert_eq!(received(&log), ["initialize", "session/new", "session/prompt"]);

    // 2. Unguarded `resume_session` (missing registry/launch state) MUST ALWAYS force `session/new`!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let unguarded = AgentTurnRequest {
        prompt: "p".into(),
        resume_session: Some("sess-old".into()),
        ..Default::default()
    };
    let (res, _, log) = turn(&adapter, &f, &unguarded, |_, _| {});
    assert_eq!(res.unwrap().summary, "fresh sess-1");
    assert_eq!(received(&log), ["initialize", "session/new", "session/prompt"]);

    // 3. Matching authoritative launch state + intact `$HOME` on disk -> allows `session/resume`!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let matching_launch =
        AuthoritativeResumeLaunchState { egress_profile: EgressProfile::BrokeredStrict, ..cross_mode_launch };
    let matching_req = AgentTurnRequest {
        prompt: "p".into(),
        resume_session: Some("sess-old".into()),
        session_registry: Some(registry.clone()),
        resume_launch_state: Some(matching_launch.clone()),
        ..Default::default()
    };
    let (res, _, log) = turn(&adapter, &f, &matching_req, |_, _| {});
    assert_eq!(res.unwrap().summary, "fresh sess-old");
    assert_eq!(received(&log), ["initialize", "session/resume", "session/prompt"]);

    // 4. Deleting the prior session's `$HOME` on disk MUST force `session/new` LIVE!
    fs::remove_dir_all(&home_dir).unwrap();
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let (res, _, log) = turn(&adapter, &f, &matching_req, |_, _| {});
    assert_eq!(res.unwrap().summary, "fresh sess-1");
    assert_eq!(received(&log), ["initialize", "session/new", "session/prompt"]);
}

#[test]
fn session_cancel_grace_never_overruns_stop_deadline_and_pin_blocks_tampered_adapter() {
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    let f = fixture(&[]);
    let body = "say('started\\n')\nwhile True: time.sleep(10)";
    let acp_cfg = agent(&f, ALL, body);
    let bin = acp_cfg.binary.clone().unwrap();
    let pin_dir = f.dir.join("pinned-artifacts");
    fs::create_dir_all(&pin_dir).unwrap();
    let cli_bin = pin_dir.join("pinned-cli");
    let sdk_file = pin_dir.join("pinned-sdk.js");
    let sibling_secret = pin_dir.join("unpinned-sibling.txt");
    script(&cli_bin, "#!/bin/sh\necho CLI-EXEC-OK-777\n");
    fs::write(&sdk_file, b"sdk-bundle-bytes-v1").unwrap();
    fs::write(&sibling_secret, b"UNPINNED-SIBLING-DENIED").unwrap();

    // P1 #8: require_verified_pins == true with artifact_pin == None MUST refuse launch before spawn!
    let mut unpinned_strict = acp_cfg.clone();
    unpinned_strict.require_verified_pins = true;
    unpinned_strict.artifact_pin = None;
    let (res, started, _) = turn(
        &AcpAdapter::new(unpinned_strict),
        &f,
        &AgentTurnRequest { prompt: "p".into(), ..Default::default() },
        |_, _| {},
    );
    assert_eq!((code(res), started), (ErrorCode::PolicyDenied, false));
    fs::remove_dir_all(f.dir.join("turn")).unwrap();

    // Real cryptographic Ed25519 pin verifies adapter + resolved CLI + resolved SDK!
    let hex_sha = |p: &Path| -> String {
        let bytes = fs::read(p).unwrap();
        <sha2::Sha256 as sha2::Digest>::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
    };
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let trusted_pub: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();

    let host_platform = wovra_m1::current_artifact_platform();
    let mut valid_pin = wovra_m1::AdapterArtifactPin {
        adapter_name: "test-acp".into(),
        version: "0.4.0".into(),
        platform: host_platform.clone(),
        binary_sha256: hex_sha(&bin),
        cli_artifact: Some(BinaryArtifactSpec {
            name: "codex-cli".into(),
            version: "1.0.0".into(),
            sha256: hex_sha(&cli_bin),
        }),
        sdk_artifact: Some(BinaryArtifactSpec {
            name: "acp-extension-core".into(),
            version: "0.4.0".into(),
            sha256: hex_sha(&sdk_file),
        }),
        ed25519_signature_hex: String::new(),
    };
    let sig = key_pair.sign(&valid_pin.canonical_signing_bytes());
    valid_pin.ed25519_signature_hex = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let valid_pinned = PinnedAdapterArtifact {
        pin: valid_pin.clone(),
        trusted_ed25519_pubkey: trusted_pub,
        resolved_cli_binary: Some(cli_bin.clone()),
        resolved_sdk_artifact: Some(sdk_file.clone()),
    };
    let verified = wovra_m1::verify_pinned_adapter_artifact(&bin, &valid_pinned, &host_platform).unwrap();
    assert_eq!(verified.cli_binary.0, fs::canonicalize(&cli_bin).unwrap());
    assert_eq!(verified.sdk_artifact.0, fs::canonicalize(&sdk_file).unwrap());

    // P1 #5: Launching with a valid full-chain pin MUST bind verified canonical CLI/SDK paths &
    // allow ACTUAL execution of the pinned CLI + read of the pinned SDK, while Seatbelt DENIES
    // reading an unpinned sibling file in the exact same parent directory!
    let check_pin_body = format!(
        "\
assert os.environ['WOVRA_PINNED_ADAPTER_NAME'] == 'test-acp'
assert os.environ['WOVRA_PINNED_ADAPTER_VERSION'] == '0.4.0'
assert os.environ['WOVRA_PINNED_CLI_BIN'] == '{cli}'
assert os.environ['WOVRA_PINNED_CLI_VERSION'] == '1.0.0'
assert os.environ['WOVRA_PINNED_SDK_PATH'] == '{sdk}'
assert os.environ['WOVRA_PINNED_SDK_VERSION'] == '0.4.0'
cli_out = subprocess.check_output([os.environ['WOVRA_PINNED_CLI_BIN']], text=True).strip()
assert cli_out == 'CLI-EXEC-OK-777', cli_out
sdk_bytes = open(os.environ['WOVRA_PINNED_SDK_PATH']).read()
assert sdk_bytes == 'sdk-bundle-bytes-v1', sdk_bytes
try:
    open('{sibling}').read()
    raise RuntimeError('unpinned sibling file unexpectedly readable')
except PermissionError:
    pass
say('pinned-bound-ok')
done()",
        cli = fs::canonicalize(&cli_bin).unwrap().display(),
        sdk = fs::canonicalize(&sdk_file).unwrap().display(),
        sibling = fs::canonicalize(&sibling_secret).unwrap().display()
    );
    let mut bound_cfg = agent(&f, ALL, &check_pin_body);
    let bound_bin = bound_cfg.binary.clone().unwrap();
    let mut bound_pin = wovra_m1::AdapterArtifactPin {
        binary_sha256: hex_sha(&bound_bin),
        ed25519_signature_hex: String::new(),
        ..valid_pin.clone()
    };
    let sig_b = key_pair.sign(&bound_pin.canonical_signing_bytes());
    bound_pin.ed25519_signature_hex = sig_b.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    bound_cfg.require_verified_pins = true;
    bound_cfg.artifact_pin = Some(PinnedAdapterArtifact {
        pin: bound_pin,
        trusted_ed25519_pubkey: trusted_pub,
        resolved_cli_binary: Some(cli_bin.clone()),
        resolved_sdk_artifact: Some(sdk_file.clone()),
    });
    let (bound_res, _, bound_log) = turn(
        &AcpAdapter::new(bound_cfg),
        &f,
        &AgentTurnRequest { prompt: "p".into(), ..Default::default() },
        |_, _| {},
    );
    assert_eq!(bound_res.unwrap().summary, "pinned-bound-ok", "{bound_log}");
    fs::remove_dir_all(f.dir.join("turn")).unwrap();

    // Re-create the hanging agent script for tamper + stop_deadline checks.
    let acp_cfg = agent(&f, ALL, body);
    let bin = acp_cfg.binary.clone().unwrap();
    let mut valid_pin2 = wovra_m1::AdapterArtifactPin {
        binary_sha256: hex_sha(&bin),
        ed25519_signature_hex: String::new(),
        ..valid_pin
    };
    let sig2 = key_pair.sign(&valid_pin2.canonical_signing_bytes());
    valid_pin2.ed25519_signature_hex = sig2.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let valid_pinned = PinnedAdapterArtifact {
        pin: valid_pin2,
        trusted_ed25519_pubkey: trusted_pub,
        resolved_cli_binary: Some(cli_bin.clone()),
        resolved_sdk_artifact: Some(sdk_file.clone()),
    };

    // Tampered resolved CLI binary MUST refuse launch before spawn!
    fs::write(&cli_bin, b"tampered-cli").unwrap();
    let mut pinned_cfg = acp_cfg.clone();
    pinned_cfg.require_verified_pins = true;
    pinned_cfg.artifact_pin = Some(valid_pinned);
    let pinned_adapter = AcpAdapter::new(pinned_cfg);
    let (pin_res, started, _) =
        turn(&pinned_adapter, &f, &AgentTurnRequest { prompt: "p".into(), ..Default::default() }, |_, _| {});
    assert_eq!((code(pin_res), started), (ErrorCode::PolicyDenied, false));

    // Real stop_deadline: cancel triggered with ~900ms remaining MUST stop near stop_deadline (well under 2s!).
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let adapter = AcpAdapter::new(acp_cfg);
    let control = TurnControl::default();
    let stop_deadline = Instant::now() + Duration::from_millis(900);
    let request = AgentTurnRequest {
        prompt: "p".into(),
        control: control.clone(),
        stop_deadline: Some(stop_deadline),
        ..Default::default()
    };
    let begun = Instant::now();
    let (res, _, _) = turn(&adapter, &f, &request, |_, text| {
        if text == "started" {
            let _ = control.cancel();
        }
    });
    assert_stopped_by_deadline(res, ErrorCode::ProcessCancelled);
    assert!(begun.elapsed() < Duration::from_millis(1800), "overran stop_deadline: {:?}", begun.elapsed());
}

#[test]
fn typed_steer_refuses_legacy_peer_and_mixed_auto_and_explicit_steers_never_collide() {
    let f = fixture(&[]);
    let body = "say('ready\\n')\ntime.sleep(0.4)\ndone()";
    let adapter = AcpAdapter::new(agent(&f, ALL, body));
    let control = TurnControl::default();
    let request = AgentTurnRequest { prompt: "p".into(), control: control.clone(), ..Default::default() };
    let mut err_code = None;
    let (res, _, log) = turn(&adapter, &f, &request, |_, text| {
        if text == "ready" && err_code.is_none() {
            err_code = Some(control.steer_lody("st-1", "in-1", "typed").unwrap_err().code());
        }
    });
    assert!(res.is_ok(), "{res:?} {log}");
    assert_eq!(err_code, Some(ErrorCode::CapabilityUnsupported));
    assert!(!received(&log).contains(&"_lody/session/steer") && !received(&log).contains(&"session/steer"));

    // P1 #7 regression: mixing `control.steer(...)` AND `control.steer_lody("steer-1", "in-two", ...)`
    // reserves ALL IDs in ONE unified namespace so BOTH outcomes are recorded cleanly without collision!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let init = r#"{
        "protocolVersion": 1,
        "agentCapabilities": {
            "_meta": {"lody": {"version": "0.4.0", "transport": "stdio", "steering": True}}
        }
    }"#;
    let body = "\
say('ready\\n')
s1 = read()
reply(s1, {'accepted': True})
send(method='steer_applied', params={'sessionId': SESSION, 'steerId': s1['params']['steerId']})
s2 = read()
reply(s2, {'accepted': True})
send(method='steer_applied', params={'sessionId': SESSION, 'steerId': s2['params']['steerId']})
done()";
    let lody_adapter = AcpAdapter::new(agent_with(&f, init, body));
    let control2 = TurnControl::default();
    let req2 = AgentTurnRequest { prompt: "p".into(), control: control2.clone(), ..Default::default() };
    let mut dup_code = None;
    let (res2, _, log2) = turn(&lody_adapter, &f, &req2, |_, text| {
        if text == "ready" && dup_code.is_none() {
            control2.steer("auto steer msg").unwrap();
            control2.steer_lody("steer-1", "in-two", "explicit steer msg").unwrap();
            dup_code = Some(control2.steer_lody("steer-1", "in-dup", "duplicate").unwrap_err().code());
        }
    });
    assert!(res2.is_ok(), "{res2:?} {log2}");
    assert_eq!(dup_code, Some(ErrorCode::InvalidArgument));
    let outcomes = control2.steer_outcomes();
    assert_eq!(outcomes.len(), 2, "both auto and explicit steers must settle: {outcomes:?}");
    assert!(matches!(
        &outcomes[0],
        wovra_m1::SteerOutcome::Applied { steer_id, .. } if steer_id.starts_with("steer-auto-")
    ));
    assert!(matches!(
        &outcomes[1],
        wovra_m1::SteerOutcome::Applied { steer_id, logical_input_id, .. }
            if steer_id == "steer-1" && logical_input_id == "in-two"
    ));
}

#[test]
fn live_acp_usage_normalization_accumulates_deltas_and_propagates_to_scheduler() {
    let f = fixture(&[("a.txt", "a\n")]);
    let init = r#"{
        "protocolVersion": 1,
        "agentCapabilities": {
            "_meta": {"lody": {"version": "0.4.0", "transport": "stdio", "steering": True, "usage": True}}
        }
    }"#;

    // 1. Two live TurnDelta notifications `(20, 5)` and `(3, 1)` MUST accumulate to `(23, 6)`!
    let body_deltas = "\
send(method='_lody/session/usage', params={'usage': {'inputTokens': 20, 'outputTokens': 5}})
send(method='_lody/session/usage', params={'usage': {'inputTokens': 3, 'outputTokens': 1}})
done()";
    let mut cfg = agent_with(&f, init, body_deltas);
    cfg.default_usage_source = Some(wovra_m1::UpstreamUsageSource::ClaudeAcp {
        session_id: "sess-1".into(),
        scope_kind: wovra_m1::ClaudeUsageScope::TurnDelta,
    });
    let adapter = AcpAdapter::new(cfg.clone());
    let req = AgentTurnRequest { prompt: "p".into(), ..Default::default() };
    let (res, _, _) = turn(&adapter, &f, &req, |_, _| {});
    let usage = res.unwrap().usage.expect("live accumulated usage must be populated");
    assert_eq!(usage.usage_scope_id, "claude:turn:sess-1");
    assert_eq!(usage.mode, wovra_m1::UsageReportMode::Delta);
    assert_eq!(
        (usage.total_input_tokens, usage.total_output_tokens, usage.report_count),
        (Some(23), Some(6), 2)
    );
    assert!(!usage.missing_report && !usage.late_report);
    assert_eq!(usage.certainty, wovra_m1::BudgetCertainty::VerifiedExact);
    usage.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap();
    assert_eq!(
        usage.allows_unattended_hard_budget(EgressProfile::ScopedEgressSubscription).unwrap_err().code(),
        ErrorCode::PolicyDenied
    );

    // Also verify scheduler accounting receives and exposes the accumulated usage summary
    // AND enforces BudgetCertainty::VerifiedExact during actual budget settlement (P1 #9)!
    let e = with_acp(&f, cfg.clone());
    let (g, log, _) = run(&f, &e, acp_spec(None), None);
    assert_eq!(g.nodes[0].status, NodeStatus::Completed);
    assert_eq!(spent(&g), (10, 0, 0), "VerifiedExact under BrokeredStrict settles as Consumed");
    let sched_usage = e.last_node_usage("g", "w").expect("scheduler must record node usage summary");
    assert_eq!((sched_usage.total_input_tokens, sched_usage.total_output_tokens), (Some(23), Some(6)));
    assert_eq!(sched_usage.certainty, wovra_m1::BudgetCertainty::VerifiedExact);
    assert!(log.contains("[usage scope=claude:turn:sess-1"), "{log}");
    close(e);

    // P1 #9: Missing usage on a succeeded turn MUST settle budget as `unknown` (locked), NOT `consumed`!
    let e_missing = with_acp(&f, agent_with(&f, init, "done()"));
    let mut n_m = node("w", &[], &[("a.txt", "")]);
    n_m.engine = acp_spec(None);
    e_missing.create_graph(plan(&f, "g-missing-usage", vec![n_m])).unwrap();
    let g_missing = e_missing.run_graph("g-missing-usage").unwrap();
    assert_eq!(g_missing.nodes[0].status, NodeStatus::Completed);
    assert_eq!(
        spent(&g_missing),
        (0, 0, 10),
        "MissingUnknown usage MUST lock budget as unknown rather than blindly settling as consumed"
    );
    assert_eq!(
        e_missing.last_node_usage("g-missing-usage", "w").unwrap().certainty,
        wovra_m1::BudgetCertainty::MissingUnknown
    );
    close(e_missing);

    // P1 #6: Standard ACP turn (NO `_meta.lody.usage` capability, NO usage report) MUST settle as
    // `(consumed=0, reserved=0, unknown=10)` and track usage keyed by `attempt_id` across retries!
    let e_std_no_usage = with_acp(&f, agent(&f, ALL, "done()"));
    let mut n_std = node("w", &[], &[("a.txt", "")]);
    n_std.engine = acp_spec(None);
    e_std_no_usage.create_graph(plan(&f, "g-std-no-usage", vec![n_std])).unwrap();
    let g_std = e_std_no_usage.run_graph("g-std-no-usage").unwrap();
    assert_eq!(g_std.nodes[0].status, NodeStatus::Completed);
    assert_eq!(spent(&g_std), (0, 0, 10), "standard ACP without usage report MUST settle as Unknown");
    let aid_std = g_std.nodes[0].attempt_id.as_deref().unwrap();
    let u_std = e_std_no_usage.attempt_usage(aid_std).expect("usage must be keyed by attempt_id");
    assert_eq!(u_std.certainty, wovra_m1::BudgetCertainty::MissingUnknown);
    close(e_std_no_usage);

    // P1 #9: Error path (`max_tokens`) MUST STILL preserve per-attempt usage & settle by certainty!
    let body_err_missing = "done('max_tokens')";
    let e_err = with_acp(&f, agent_with(&f, init, body_err_missing));
    let mut n_err = node("w", &[], &[("a.txt", "")]);
    n_err.engine = acp_spec(None);
    e_err.create_graph(plan(&f, "g-err-usage", vec![n_err])).unwrap();
    let g_err = e_err.run_graph("g-err-usage").unwrap();
    assert_eq!(g_err.nodes[0].status, NodeStatus::Failed);
    assert_eq!(
        spent(&g_err),
        (0, 0, 10),
        "error turn with MissingUnknown usage MUST settle budget as unknown"
    );
    let err_usage = e_err.last_node_usage("g-err-usage", "w").expect("error path must preserve usage");
    assert_eq!(err_usage.certainty, wovra_m1::BudgetCertainty::MissingUnknown);
    close(e_err);

    let body_err_exact = "\
send(method='_lody/session/usage', params={'usage': {'inputTokens': 7, 'outputTokens': 2}})
done('max_tokens')";
    let mut cfg_err_exact = agent_with(&f, init, body_err_exact);
    cfg_err_exact.default_usage_source = cfg.default_usage_source.clone();
    let e_err_exact = with_acp(&f, cfg_err_exact);
    let mut n_ee = node("w", &[], &[("a.txt", "")]);
    n_ee.engine = acp_spec(None);
    e_err_exact.create_graph(plan(&f, "g-err-exact", vec![n_ee])).unwrap();
    let g_ee = e_err_exact.run_graph("g-err-exact").unwrap();
    assert_eq!(g_ee.nodes[0].status, NodeStatus::Failed);
    assert_eq!(spent(&g_ee), (10, 0, 0), "error turn with VerifiedExact usage settles as consumed");
    let ee_usage =
        e_err_exact.last_node_usage("g-err-exact", "w").expect("error path must preserve exact usage");
    assert_eq!((ee_usage.total_input_tokens, ee_usage.total_output_tokens), (Some(7), Some(2)));
    close(e_err_exact);

    // 2. Unspecified provider source NEVER guesses Claude/Codex -> GenericAcp + ApproximateNoHardBudget!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let generic_adapter = AcpAdapter::new(agent_with(&f, init, body_deltas));
    let (res, _, _) = turn(&generic_adapter, &f, &req, |_, _| {});
    let generic = res.unwrap().usage.expect("generic usage must be populated");
    assert_eq!(generic.certainty, wovra_m1::BudgetCertainty::ApproximateNoHardBudget);
    assert_eq!(
        generic.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap_err().code(),
        ErrorCode::PolicyDenied
    );

    // 3. Missing usage report -> MissingUnknown (prohibited for unattended hard budgets).
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let adapter_missing = AcpAdapter::new(agent_with(&f, init, "done()"));
    let (res, _, _) = turn(&adapter_missing, &f, &req, |_, _| {});
    let missing = res.unwrap().usage.expect("missing usage must be materialized");
    assert!(missing.missing_report);
    assert_eq!(missing.certainty, wovra_m1::BudgetCertainty::MissingUnknown);
    assert_eq!(
        missing.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap_err().code(),
        ErrorCode::PolicyDenied
    );

    // 4. Late usage notification arriving AFTER `end_turn` -> ApproximateNoHardBudget.
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let body_late = "\
done()
send(method='_lody/session/usage', params={'usage': {'inputTokens': 99, 'outputTokens': 11}})";
    let adapter_late = AcpAdapter::new(agent_with(&f, init, body_late));
    let req_claude = AgentTurnRequest {
        prompt: "p".into(),
        usage_source: Some(wovra_m1::UpstreamUsageSource::ClaudeAcp {
            session_id: "sess-1".into(),
            scope_kind: wovra_m1::ClaudeUsageScope::TurnDelta,
        }),
        ..Default::default()
    };
    let (res, _, _) = turn(&adapter_late, &f, &req_claude, |_, _| {});
    let late = res.unwrap().usage.expect("late usage must be captured");
    assert!(late.late_report);
    assert_eq!(late.certainty, wovra_m1::BudgetCertainty::ApproximateNoHardBudget);
    assert_eq!(
        late.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap_err().code(),
        ErrorCode::PolicyDenied
    );
}

#[test]
fn unbrokered_adapters_refuse_launch_fail_closed_without_egress_config() {
    let f = fixture(&[("a.txt", "a\n")]);
    let mut acp_cfg = agent(&f, ALL, "done()");
    acp_cfg.egress = None;
    let acp = AcpAdapter::new(acp_cfg);
    let (res, started, _) =
        turn(&acp, &f, &AgentTurnRequest { prompt: "p".into(), ..Default::default() }, |_, _| {});
    assert_eq!((code(res), started), (ErrorCode::PolicyDenied, false));

    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let claude = ClaudeAdapter::new(claude(&f, DONE));
    let (res, started, _) =
        turn(&claude, &f, &AgentTurnRequest { prompt: "p".into(), ..Default::default() }, |_, _| {});
    assert_eq!((code(res), started), (ErrorCode::PolicyDenied, false));
}

#[test]
fn proxy_cutoff_fires_at_stop_initiation_and_error_propagates_as_unconfirmed() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[]);
    let (handle, token) = rt.block_on(async {
        let mut vault = CredentialVault::new();
        vault.insert("anthropic", ProviderAuth::AnthropicApiKey(SecretString::new("sk-ant-test-cutoff-1")));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "api.anthropic.com".into(),
        };
        let handle =
            StrictBrokerProxy::start_loopback(StrictBrokerConfig::new(vault, upstream)).await.unwrap();
        let allowed_models: BTreeSet<String> = ["claude-sonnet-4-5".to_owned()].into_iter().collect();
        let token = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-cutoff-1".into(),
                workspace_id: "ws-cutoff".into(),
                provider_id: "anthropic".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        (handle, token)
    });

    // 1. Cutoff hook fires AT stop initiation (while child is still alive, before child exits!).
    let cutoff_calls = Arc::new(AtomicUsize::new(0));
    let cutoff_during_stop = Arc::new(AtomicBool::new(false));
    let calls_bg = Arc::clone(&cutoff_calls);
    let during_bg = Arc::clone(&cutoff_during_stop);
    let child_exited = Arc::new(AtomicBool::new(false));
    let exited_bg = Arc::clone(&child_exited);
    let hook = ProxyCutoffHook::new(move || {
        calls_bg.fetch_add(1, Ordering::SeqCst);
        if !exited_bg.load(Ordering::SeqCst) {
            during_bg.store(true, Ordering::SeqCst);
        }
        Ok(())
    });

    let body = "say('ready\\n')\nwhile True: time.sleep(10)";
    let mut cfg = agent(&f, ALL, body);
    cfg.egress = Some(EgressLaunchConfig::BrokeredStrict {
        proxy_endpoint: handle.endpoint().clone(),
        ephemeral_channel_token: token.clone(),
        allowed_models: token.allowed_models.clone(),
        cutoff_hook: Some(hook),
    });
    let adapter = AcpAdapter::new(cfg);
    let control = TurnControl::default();
    let req = AgentTurnRequest {
        prompt: "p".into(),
        control: control.clone(),
        attempt: Some(AttemptIdentity {
            task_id: "t-cut".into(),
            attempt_id: "att-cutoff-1".into(),
            fence: 1,
        }),
        stop_deadline: Some(Instant::now() + Duration::from_secs(10)),
        ..Default::default()
    };
    let (res, _, _) = turn(&adapter, &f, &req, |_, text| {
        if text == "ready" {
            let _ = control.cancel();
        }
    });
    child_exited.store(true, Ordering::SeqCst);
    assert_eq!(code(res), ErrorCode::ProcessCancelled);
    assert_eq!(cutoff_calls.load(Ordering::SeqCst), 1, "idempotent CutoffGuard fires exactly once");
    assert!(cutoff_during_stop.load(Ordering::SeqCst), "cutoff MUST fire BEFORE child exits!");

    // 2. Failing cutoff hook MUST propagate as ERR_PROCESS_UNCONFIRMED (Indeterminate)!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let mut bad_cfg = agent(&f, ALL, "done()");
    bad_cfg.egress = Some(EgressLaunchConfig::BrokeredStrict {
        proxy_endpoint: handle.endpoint().clone(),
        ephemeral_channel_token: token.clone(),
        allowed_models: token.allowed_models.clone(),
        cutoff_hook: Some(ProxyCutoffHook::new(|| Err("simulated broker cutoff failure".into()))),
    });
    let (res2, _, _) = turn(
        &AcpAdapter::new(bad_cfg),
        &f,
        &AgentTurnRequest {
            prompt: "p".into(),
            attempt: Some(AttemptIdentity {
                task_id: "t-cut".into(),
                attempt_id: "att-cutoff-1".into(),
                fence: 1,
            }),
            ..Default::default()
        },
        |_, _| {},
    );
    assert_eq!(code(res2), ErrorCode::ProcessUnconfirmed);
    handle.shutdown();
}

#[test]
fn brokered_strict_e2e_through_real_proxy_with_request_id_and_sanitized_nested_tool() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    const VAULT_SECRET: &str = "sk-ant-REAL-VAULT-SECRET-E2E-4242";
    const REQ_ID: &str = "req-m5-e2e-stable-001";

    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[("a.txt", "a\n")]);

    let (handle, token, upstream_captured, upstream_calls) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let captured_bg = Arc::clone(&captured);
        let calls_bg = Arc::clone(&calls);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                calls_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                *captured_bg.lock().unwrap() = req_text;
                let resp_body =
                    r#"{"id":"msg_1","type":"message","usage":{"input_tokens":12,"output_tokens":7}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut vault = CredentialVault::new();
        vault.insert("anthropic", ProviderAuth::AnthropicApiKey(SecretString::new(VAULT_SECRET)));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: upstream_addr,
            host_header: "api.anthropic.com".into(),
        };
        let sock_path = f.dir.join("broker.sock");
        let handle = StrictBrokerProxy::start_uds(&sock_path, StrictBrokerConfig::new(vault, upstream))
            .unwrap();
        let allowed_models: BTreeSet<String> = ["claude-sonnet-4-5".to_owned()].into_iter().collect();
        let token = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-e2e-1".into(),
                workspace_id: "ws-e2e".into(),
                provider_id: "anthropic".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        (handle, token, captured, calls)
    });

    let body = format!(
        "\
import socket
assert 'ANTHROPIC_API_KEY' not in os.environ and 'OPENAI_API_KEY' not in os.environ
assert '{VAULT_SECRET}' not in repr(dict(os.environ))
# General outbound TCP MUST be blocked by Seatbelt BrokerOnly confinement!
try:
    socket.create_connection(('1.1.1.1', 443), 1)
    raise RuntimeError('general outbound TCP unexpectedly succeeded')
except OSError:
    pass
# Call host StrictBrokerProxy over attempt-exclusive UDS with ephemeral token + stable X-Wovra-Request-Id!
sock_path = os.environ['WOVRA_PROXY_SOCKET']
tok = os.environ['WOVRA_ATTEMPT_TOKEN']
payload = json.dumps({{'model': 'claude-sonnet-4-5', 'max_tokens': 32, 'messages': [{{'role': 'user', 'content': 'hi'}}]}})
http_req = (
    'POST /v1/messages HTTP/1.1\\r\\n'
    'Host: api.anthropic.com\\r\\n'
    'Content-Type: application/json\\r\\n'
    'X-Wovra-Attempt-Token: ' + tok + '\\r\\n'
    'X-Wovra-Request-Id: {REQ_ID}\\r\\n'
    'Content-Length: ' + str(len(payload)) + '\\r\\n'
    'Connection: close\\r\\n\\r\\n' + payload
)
def send_once():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall(http_req.encode())
    resp = b''
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        resp += chunk
    s.close()
    return resp
resp1 = send_once()
assert b'200 OK' in resp1 and b'msg_1' in resp1, resp1
# P0 #3: Real retry with the EXACT SAME stable X-Wovra-Request-Id MUST be deduplicated by broker!
resp2 = send_once()
assert b'200 OK' not in resp2, f'expected duplicate request-id rejection, got {{resp2}}'
# P0 #3: Spawn a real nested child tool via the adapter's ORDINARY ACP `terminal/create` entry
# (enforced by host `SanitizedToolEnv`) — NOT a mock wrapper env var!
# First verify forbidden proxy/API env var injection via `terminal/create` is REJECTED!
send(id='t-bad', method='terminal/create', params={{
    'sessionId': SESSION,
    'command': '/usr/bin/env',
    'args': [],
    'env': [{{'name': 'WOVRA_ATTEMPT_TOKEN', 'value': 'sneaky'}}]
}})
bad_resp = read()
assert bad_resp.get('id') == 't-bad' and 'error' in bad_resp and bad_resp['error']['code'] == -32600, bad_resp

# Now run ordinary `terminal/create` -> `terminal/wait_for_exit` -> `terminal/output` -> `terminal/release`!
send(id='t-1', method='terminal/create', params={{'sessionId': SESSION, 'command': '/usr/bin/env', 'args': []}})
t_created = read()
assert t_created.get('id') == 't-1' and 'result' in t_created, t_created
tid = t_created['result']['terminalId']
send(id='t-w1', method='terminal/wait_for_exit', params={{'sessionId': SESSION, 'terminalId': tid}})
t_wait = read()
assert t_wait.get('id') == 't-w1' and t_wait.get('result', {{}}).get('exitCode') == 0, t_wait
send(id='t-2', method='terminal/output', params={{'sessionId': SESSION, 'terminalId': tid}})
t_out = read()
assert t_out.get('id') == 't-2' and 'result' in t_out, t_out
child_env = t_out['result']['output']
send(id='t-3', method='terminal/release', params={{'sessionId': SESSION, 'terminalId': tid}})
_ = read()
for forbidden in ['WOVRA_ATTEMPT_TOKEN', 'WOVRA_PROXY_URL', 'WOVRA_PROXY_SOCKET', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY']:
    assert forbidden not in child_env, f'{{forbidden}} leaked into ACP terminal child env: {{child_env}}'
assert tok not in child_env and '{VAULT_SECRET}' not in child_env

# P0 #2: Verify ACP `terminal/create` child is ALSO sandbox-confined (cannot dial outbound TCP,
# cannot dial the attempt's own broker UDS, and cannot read host $HOME)!
probe_code = '\\n'.join([
    'import os, socket',
    'ok = True',
    'try:',
    '    socket.create_connection((\"1.1.1.1\", 443), 1)',
    '    ok = False',
    'except OSError:',
    '    pass',
    'try:',
    '    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)',
    '    s.connect(\"{sock}\")',
    '    ok = False',
    'except OSError:',
    '    pass',
    'try:',
    '    os.listdir(\"{host_home}\")',
    '    ok = False',
    'except PermissionError:',
    '    pass',
    'print(\"CONFINED_OK\" if ok else \"ESCAPED\")',
])
send(id='t-conf', method='terminal/create', params={{
    'sessionId': SESSION,
    'command': 'python3',
    'args': ['-c', probe_code]
}})
t_conf_created = read()
assert t_conf_created.get('id') == 't-conf' and 'result' in t_conf_created, t_conf_created
tid_conf = t_conf_created['result']['terminalId']
send(id='t-conf-w', method='terminal/wait_for_exit', params={{'sessionId': SESSION, 'terminalId': tid_conf}})
t_conf_wait = read()
assert t_conf_wait.get('result', {{}}).get('exitCode') == 0, t_conf_wait
send(id='t-conf-o', method='terminal/output', params={{'sessionId': SESSION, 'terminalId': tid_conf}})
t_conf_out = read()
assert 'CONFINED_OK' in t_conf_out.get('result', {{}}).get('output', ''), t_conf_out
send(id='t-conf-r', method='terminal/release', params={{'sessionId': SESSION, 'terminalId': tid_conf}})
_ = read()
say('broker-e2e-ok')
done()"
    , sock = fs::canonicalize(f.dir.join("broker.sock")).unwrap().display(),
      host_home = std::env::var("HOME").unwrap()
    );
    let mut cfg = agent(&f, ALL, &body);
    cfg.egress = Some(EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), token));
    let adapter = AcpAdapter::new(cfg);

    let (res, _, log) = turn(
        &adapter,
        &f,
        &AgentTurnRequest {
            prompt: "p".into(),
            attempt: Some(AttemptIdentity {
                task_id: "t-e2e".into(),
                attempt_id: "att-e2e-1".into(),
                fence: 1,
            }),
            ..Default::default()
        },
        |_, _| {},
    );
    let turn_res = res.unwrap_or_else(|e| panic!("{e}\nLOG:\n{log}"));
    assert_eq!(turn_res.summary, "broker-e2e-ok", "{log}");
    // On macOS Seatbelt with proxy cutoff + clean pipe drain + verified tree exit -> Stopped!
    assert_eq!(turn_res.exit_proof, wovra_m1::ProcessExitProof::Stopped);
    assert!(!log.contains(VAULT_SECRET), "vault secret must never appear in adapter logs");

    // Verify upstream received EXACTLY 1 request (retry with same X-Wovra-Request-Id was deduplicated!)
    assert_eq!(
        upstream_calls.load(Ordering::SeqCst),
        1,
        "broker must deduplicate retry with same stable X-Wovra-Request-Id"
    );
    let upstream_req = upstream_captured.lock().unwrap().clone();
    assert!(
        upstream_req.contains(VAULT_SECRET),
        "host broker must inject vault key upstream: {upstream_req}"
    );
    assert!(!upstream_req.contains("WOVRA_ATTEMPT_TOKEN") && !upstream_req.contains("wovra_att_"));

    // Verify `StrictBrokerProxy` tracked and committed the exact stable `X-Wovra-Request-Id` in its budget ledger!
    let snapshot = handle.budget_snapshot("att-e2e-1").expect("attempt ledger must exist");
    assert!(
        matches!(snapshot.requests.get(REQ_ID), Some(wovra_proxy::RequestBudgetState::Committed { .. })),
        "expected Committed budget entry for stable X-Wovra-Request-Id {REQ_ID}: {:?}",
        snapshot.requests
    );

    handle.shutdown();
}

#[test]
fn codex_brokered_strict_enforces_broker_only_sandbox_network_and_sanitized_nested_tool() {
    use std::collections::BTreeSet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    const VAULT_SECRET: &str = "sk-proj-CODEX-REAL-VAULT-SECRET-9999";
    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[("a.txt", "a\n")]);

    let (handle, token) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"id":"resp_1","usage":{"input_tokens":5,"output_tokens":3}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let mut vault = CredentialVault::new();
        vault.insert("openai", ProviderAuth::Bearer(SecretString::new(VAULT_SECRET)));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: upstream_addr,
            host_header: "api.openai.com".into(),
        };
        let sock_path = f.dir.join("codex-broker.sock");
        let handle = StrictBrokerProxy::start_uds(&sock_path, StrictBrokerConfig::new(vault, upstream))
            .unwrap();
        let allowed_models: BTreeSet<String> = ["gpt-5.4".to_owned()].into_iter().collect();
        let token = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-codex-e2e-1".into(),
                workspace_id: "ws-codex".into(),
                provider_id: "openai".into(),
                fence: 3,
                policy_generation: 1,
                allowed_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        (handle, token)
    });

    let fake_codex = f.dir.join("fake-codex.py");
    let py = r#"#!/usr/bin/env python3
import json, os, socket, subprocess, sys
# 1. Zero auth.json and zero OPENAI_API_KEY in sandbox!
assert not os.path.exists(os.path.join(os.environ['CODEX_HOME'], 'auth.json'))
assert 'OPENAI_API_KEY' not in os.environ and 'ANTHROPIC_API_KEY' not in os.environ
# 2. General outbound TCP MUST be blocked by Seatbelt BrokerOnly confinement!
try:
    socket.create_connection(('1.1.1.1', 443), 1)
    raise RuntimeError('codex general outbound TCP unexpectedly succeeded')
except OSError:
    pass
# 3. Broker UDS IS reachable with attempt token!
sock_path = os.environ['WOVRA_PROXY_SOCKET']
tok = os.environ['WOVRA_ATTEMPT_TOKEN']
payload = json.dumps({'model': 'gpt-5.4', 'max_output_tokens': 32, 'input': 'hi'})
req = (
    'POST /v1/responses HTTP/1.1\r\n'
    'Host: api.openai.com\r\n'
    'Content-Type: application/json\r\n'
    'X-Wovra-Attempt-Token: ' + tok + '\r\n'
    'X-Wovra-Request-Id: req-codex-e2e-1\r\n'
    'Content-Length: ' + str(len(payload)) + '\r\n'
    'Connection: close\r\n\r\n' + payload
)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
s.sendall(req.encode())
resp = b''
while True:
    c = s.recv(4096)
    if not c:
        break
    resp += c
s.close()
assert b'200 OK' in resp, resp
# 4. Nested child tool via WOVRA_SANITIZED_TOOL_WRAPPER inherits ZERO proxy tokens!
wrapper = os.environ['WOVRA_SANITIZED_TOOL_WRAPPER']
child_env = subprocess.check_output([wrapper, '/usr/bin/env'], text=True)
for forbidden in ['WOVRA_ATTEMPT_TOKEN', 'WOVRA_PROXY_URL', 'WOVRA_PROXY_SOCKET', 'OPENAI_API_KEY', 'OPENAI_BASE_URL']:
    assert forbidden not in child_env, f'{forbidden} leaked into codex child tool env: {child_env}'
print(json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 5, 'output_tokens': 3}}), flush=True)
"#;
    script(&fake_codex, py);

    let egress = EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), token);
    let adapter = CodexAdapter::with_egress(
        CodexConfig { binary: Some(fake_codex), auth_home: Some(codex_login(&f)) },
        egress,
    );
    let (res, _, log) = turn(
        &adapter,
        &f,
        &AgentTurnRequest {
            prompt: "p".into(),
            model: Some("gpt-5.4".into()),
            attempt: Some(AttemptIdentity {
                task_id: "t-codex".into(),
                attempt_id: "att-codex-e2e-1".into(),
                fence: 3,
            }),
            ..Default::default()
        },
        |_, _| {},
    );
    assert!(res.is_ok(), "{res:?} {log}");
    assert!(!log.contains(VAULT_SECRET));
    handle.shutdown();
}

#[test]
fn subscription_grant_revoked_before_start_gate_release_aborts_before_exec() {
    use std::sync::{
        RwLock,
        atomic::{AtomicU64, Ordering},
    };
    use wovra_m1::VerifiedSubscriptionGrant;
    use wovra_proxy::{
        BrokerEndpoint, MonotonicClock, PresenceLease, StrippedAccessToken, SubscriptionAuthGate,
        TaskOperatorConfirmation, WorkspaceSensitivity,
    };

    struct FixedClock(AtomicU64);
    impl MonotonicClock for FixedClock {
        fn now_mono_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    let f = fixture(&[("a.txt", "a\n")]);
    let dir = f.dir.join("turn-gate");
    let (work, private) = (dir.join("work"), dir.join("private"));
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&private).unwrap();
    let marker = work.join("child-executed.txt");

    // Child script handles `--version`/`--help` probe cleanly, and writes `marker` on its VERY
    // FIRST line of actual turn execution if it ever gets past the start gate!
    let claude_bin = f.dir.join("fake-claude-gate.sh");
    script(
        &claude_bin,
        &format!(
            "#!/bin/sh\ncase \"$1\" in --version) echo '1.0.0'; exit 0;; --help) exit 0;; esac\necho executed > '{}'\necho '{DONE}'\n",
            marker.display()
        ),
    );

    let stripped = StrippedAccessToken::from_claude_credentials_json(
        r#"{"claudeAiOauth":{"accessToken":"sub-gate-tok-1","refreshToken":"never","expiresAt":9999999999999}}"#,
        1_000,
    )
    .unwrap();
    let attempt =
        AttemptIdentity { task_id: "task-gate-1".into(), attempt_id: "att-gate-1".into(), fence: 1 };
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let mut gate = SubscriptionAuthGate::new("ws-std", "task-gate-1", WorkspaceSensitivity::Standard);
    gate.workspace_subscription_enabled = true;
    gate.confirmation = Some(TaskOperatorConfirmation::create("ws-std", "task-gate-1", "alice", 100));
    gate.presence_lease = Some(PresenceLease {
        lease_id: "lease-gate-1".into(),
        expires_at_mono_ms: 5_000,
        screen_locked: false,
        online: true,
    });
    let gate_arc = Arc::new(RwLock::new(gate));
    let auth_priv = Arc::new(AtomicBool::new(false));
    let grant =
        VerifiedSubscriptionGrant::mint(Arc::clone(&gate_arc), clock, &attempt, &stripped, 1_000, auth_priv)
            .unwrap();

    let egress = EgressLaunchConfig::ScopedEgressSubscription {
        connect_proxy_endpoint: BrokerEndpoint::Loopback("127.0.0.1:43219".parse().unwrap()),
        stripped_access_token: stripped,
        grant,
        cutoff_hook: Some(ProxyCutoffHook::new(|| Ok(()))),
    };
    let adapter =
        ClaudeAdapter::with_egress(ClaudeConfig { binary: Some(claude_bin), ..Default::default() }, egress);
    let request = AgentTurnRequest { prompt: "p".into(), attempt: Some(attempt), ..Default::default() };
    let (cancel, started) = (AtomicBool::new(false), Cell::new(false));
    let (mut log, mut secrets) = (String::new(), vec![]);
    let gate_on_spawn = Arc::clone(&gate_arc);
    let res = adapter.run_turn(
        &request,
        &mut RunContext {
            work: &work,
            private: &private,
            allowed_write: &["a.txt".into()],
            timeout: Duration::from_secs(10),
            cancel: &cancel,
            // Simulate screen-lock arriving AFTER prepare_egress_env & PID registration,
            // right BEFORE supervisor releases the start gate!
            on_spawn: &mut |_pid| {
                gate_on_spawn.write().unwrap().presence_lease.as_mut().unwrap().screen_locked = true;
                Ok(())
            },
            started: &started,
            on_event: &mut |_| {},
            log: &mut log,
            secrets: &mut secrets,
        },
    );
    assert_eq!(code(res), ErrorCode::PolicyDenied);
    assert_eq!(request.control.exit_proof(), Some(wovra_m1::ProcessExitProof::Stopped));
    assert!(!started.get(), "turn must NOT be marked started when pre_release_check fails");
    std::thread::sleep(Duration::from_millis(100));
    assert!(!marker.exists(), "child binary MUST NEVER execute past the start gate after lock/revocation");
    wovra_m1::codex::remove_private(&private).unwrap();
}

#[test]
fn acp_confined_terminal_child_is_cancelled_promptly_when_turn_cancels() {
    use std::collections::BTreeSet;
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[("a.txt", "a\n")]);
    let (handle, token) = rt.block_on(async {
        let mut vault = CredentialVault::new();
        vault.insert("anthropic", ProviderAuth::AnthropicApiKey(SecretString::new("sk-ant-cancel-term")));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "api.anthropic.com".into(),
        };
        let sock_path = f.dir.join("term-cancel-broker.sock");
        let handle =
            StrictBrokerProxy::start_uds(&sock_path, StrictBrokerConfig::new(vault, upstream)).unwrap();
        let allowed_models: BTreeSet<String> = ["claude-sonnet-4-5".to_owned()].into_iter().collect();
        let token = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-term-cancel-1".into(),
                workspace_id: "ws-tc".into(),
                provider_id: "anthropic".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        (handle, token)
    });

    let body = "\
send(id='t-sleep', method='terminal/create', params={
    'sessionId': SESSION,
    'command': '/bin/sh',
    'args': ['-c', 'echo $$ > child.pid; exec /bin/sleep 30']
})
t_created = read()
tid = t_created['result']['terminalId']
for _ in range(50):
    if os.path.exists('child.pid'):
        break
    time.sleep(0.02)
say('term-started\\n')
send(id='t-wait', method='terminal/wait_for_exit', params={'sessionId': SESSION, 'terminalId': tid})
_ = read()
done()";
    let mut cfg = agent(&f, ALL, body);
    cfg.egress = Some(EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), token));
    let adapter = AcpAdapter::new(cfg);
    let control = TurnControl::default();
    let req = AgentTurnRequest {
        prompt: "p".into(),
        control: control.clone(),
        attempt: Some(AttemptIdentity {
            task_id: "t-tc".into(),
            attempt_id: "att-term-cancel-1".into(),
            fence: 1,
        }),
        stop_deadline: Some(Instant::now() + Duration::from_secs(10)),
        ..Default::default()
    };
    let begun = Instant::now();
    let (res, _, _) = turn(&adapter, &f, &req, |_, text| {
        if text == "term-started" {
            let _ = control.cancel();
        }
    });
    assert_eq!(code(res), ErrorCode::ProcessCancelled);
    assert!(
        begun.elapsed() < Duration::from_secs(3),
        "terminal/create child blocked turn cancel: {:?}",
        begun.elapsed()
    );
    let child_pid = fs::read_to_string(f.dir.join("turn/work/child.pid")).unwrap();
    assert!(!alive(child_pid.trim()), "sleeping terminal child PID {child_pid} must be killed on cancel");
    handle.shutdown();
}

#[test]
fn indeterminate_exit_proof_blocks_completed_preserves_process_and_blocks_retry() {
    use std::collections::BTreeSet;
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[("a.txt", "a\n"), ("b.txt", "b\n")]);
    let handle = rt.block_on(async {
        let mut vault = CredentialVault::new();
        vault.insert("anthropic", ProviderAuth::AnthropicApiKey(SecretString::new("sk-ant-indet-1")));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "api.anthropic.com".into(),
        };
        let sock_path = f.dir.join("indet-broker.sock");
        StrictBrokerProxy::start_uds(&sock_path, StrictBrokerConfig::new(vault, upstream)).unwrap()
    });
    let handle_prov = handle.clone();
    let provider: wovra_m1::EgressProvider = Arc::new(move |request| {
        let attempt = &request.attempt;
        let allowed_models: BTreeSet<String> = ["claude-sonnet-4-5".to_owned()].into_iter().collect();
        let token = handle_prov
            .register_attempt(AttemptRegistration {
                attempt_id: attempt.attempt_id.clone(),
                workspace_id: "ws-indet".into(),
                provider_id: "anthropic".into(),
                fence: attempt.fence,
                policy_generation: 1,
                allowed_models: allowed_models.clone(),
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        Ok(Some(EgressLaunchConfig::BrokeredStrict {
            proxy_endpoint: handle_prov.endpoint().clone(),
            ephemeral_channel_token: token,
            allowed_models,
            // Force proxy cutoff failure -> ProcessExitProof::Indeterminate!
            cutoff_hook: Some(ProxyCutoffHook::new(|| Err("broker tunnel still open".into()))),
        }))
    });

    let acp = agent(&f, ALL, "write('a.txt', 'changed')\nsay('all done')\ndone()");
    let open_engine = || {
        Arc::new(
            M1Engine::open_with(
                f.config(),
                AdapterSettings {
                    acp: acp.clone(),
                    claude: no_claude(&f),
                    egress_provider: Some(Arc::clone(&provider)),
                    ..Default::default()
                },
            )
            .unwrap(),
        )
    };
    let e = open_engine();
    // P0 #3: 1-slot graph with Task A (`a.txt`, ACP) and disjoint Task B (`b.txt`, Scripted).
    // When Task A enters `Reconciling` (Indeterminate), it MUST still occupy the 1 physical slot
    // so disjoint Task B stays `Pending` and NEVER runs!
    let mut na = node("w", &[], &[("a.txt", "")]);
    na.engine = acp_spec(None);
    let nb = node("b", &[], &[("b.txt", "b-changed\n")]);
    let mut p = plan(&f, "g", vec![na, nb]);
    p.max_concurrency = Some(1);
    e.create_graph(p).unwrap();
    let g = e.run_graph("g").unwrap();
    let n = g.node("w").unwrap();
    let nb_after = g.node("b").unwrap();
    // P0 #3: NEVER transition to Completed when exit_proof is Indeterminate, and block disjoint B!
    assert_eq!((g.status, n.status), (GraphStatus::Paused, NodeStatus::Reconciling));
    assert_eq!(
        nb_after.status,
        NodeStatus::Pending,
        "1-slot Reconciling node A MUST block disjoint-path node B from starting!"
    );
    assert!(n.summary.starts_with("ERR_PROCESS_UNCONFIRMED"), "{}", n.summary);
    assert!(n.candidate_commit.is_none());
    let aid = n.attempt_id.as_deref().unwrap().to_owned();
    assert!(matches!(e.attempt_exit_proof(&aid), Some(wovra_m1::ProcessExitProof::Indeterminate { .. })));
    let work_dir = e.store_dir().join("work").join(&aid);
    assert!(work_dir.exists(), "attempt slot/workdir must stay retained while exit proof is Indeterminate");
    let db_path = e.store_dir().join("m1.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let proc_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM m1_process WHERE owner = ?1", [&aid], |r| r.get(0)).unwrap();
        assert!(proc_count >= 1, "m1_process rows must stay preserved on Indeterminate exit proof");
        let pending_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM m1_pending_stop WHERE attempt_id = ?1", [&aid], |r| r.get(0))
            .unwrap();
        assert_eq!(pending_count, 1, "m1_pending_stop must durably record the unproven stop");
    }
    // Retry and discard MUST be blocked while Indeterminate remains unresolved!
    assert_eq!(code(e.retry_node("g", "w")), ErrorCode::ProcessUnconfirmed);
    assert_eq!(code(e.discard_node("g", "w")), ErrorCode::ProcessUnconfirmed);

    // P0 #3 restart regression: close engine, vanish the workdir AND empty `m1_process` (process count 0),
    // then restart! Recovery MUST NOT silently clear the durable pending stop or allow retry/B to run!
    close(e);
    fs::remove_dir_all(&work_dir).unwrap();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM m1_process WHERE owner = ?1", [&aid]).unwrap();
    }
    let e2 = open_engine();
    let g_reopened = e2.get_graph("g").unwrap();
    assert_eq!(g_reopened.node("w").unwrap().status, NodeStatus::Reconciling);
    assert_eq!(g_reopened.node("b").unwrap().status, NodeStatus::Pending);
    // Disjoint Task B is STILL blocked by the 1-slot Reconciling node after restart!
    assert_eq!(code(e2.run_graph("g")), ErrorCode::GraphNotStartable);
    assert!(e2.resume_accepted_graphs().unwrap().is_empty());
    assert_eq!(e2.get_graph("g").unwrap().node("b").unwrap().status, NodeStatus::Pending);
    // Retry & discard are STILL blocked even though workdir vanished and m1_process == 0!
    assert_eq!(code(e2.retry_node("g", "w")), ErrorCode::ProcessUnconfirmed);
    assert_eq!(code(e2.discard_node("g", "w")), ErrorCode::ProcessUnconfirmed);
    // Explicit operator isolation unblocks retry cleanly!
    e2.resolve_pending_stop_isolated(&aid).unwrap();
    assert_eq!(e2.retry_node("g", "w").unwrap().node("w").unwrap().status, NodeStatus::Queued);
    handle.shutdown();
}

#[test]
fn claude_and_codex_enforce_stop_deadline_across_start_gate_exec_and_cleanup() {
    let f = fixture(&[("a.txt", "a\n")]);

    // 1. Fake Claude sleeping 2.5s against a 600ms stop_deadline MUST abort promptly with ProcessTimeout!
    let claude_cfg = claude(&f, &format!("sleep 2.5\n{DONE}"));
    let claude_adapter = ClaudeAdapter::with_egress(
        claude_cfg,
        EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict },
    );
    // Warm up probe() before measuring execution deadline.
    let _ = claude_adapter.info();
    let begun = Instant::now();
    let (res, _, _) = turn(
        &claude_adapter,
        &f,
        &AgentTurnRequest {
            prompt: "p".into(),
            stop_deadline: Some(Instant::now() + Duration::from_millis(600)),
            ..Default::default()
        },
        |_, _| {},
    );
    assert_stopped_by_deadline(res, ErrorCode::ProcessTimeout);
    assert!(
        begun.elapsed() < Duration::from_millis(1600),
        "claude overran 600ms stop_deadline: {:?}",
        begun.elapsed()
    );

    // Already-expired stop_deadline MUST refuse Claude before start gate release!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let (res_exp, started_exp, _) = turn(
        &claude_adapter,
        &f,
        &AgentTurnRequest { prompt: "p".into(), stop_deadline: Some(Instant::now()), ..Default::default() },
        |_, _| {},
    );
    assert_eq!((code(res_exp), started_exp), (ErrorCode::ProcessTimeout, false));

    // 2. Fake Codex sleeping 2.5s against a 600ms stop_deadline MUST abort promptly with ProcessTimeout!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let codex_bin = f.dir.join("fake-codex-slow.sh");
    script(
        &codex_bin,
        "#!/bin/sh\nsleep 2.5\necho '{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}'\n",
    );
    let codex_adapter = CodexAdapter::with_egress(
        CodexConfig { binary: Some(codex_bin), auth_home: Some(codex_login(&f)) },
        EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict },
    );
    let begun_c = Instant::now();
    let (res_c, _, _) = turn(
        &codex_adapter,
        &f,
        &AgentTurnRequest {
            prompt: "p".into(),
            stop_deadline: Some(Instant::now() + Duration::from_millis(600)),
            ..Default::default()
        },
        |_, _| {},
    );
    assert_stopped_by_deadline(res_c, ErrorCode::ProcessTimeout);
    assert!(
        begun_c.elapsed() < Duration::from_millis(1600),
        "codex overran 600ms stop_deadline: {:?}",
        begun_c.elapsed()
    );

    // Already-expired stop_deadline MUST refuse Codex before start gate release!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let (res_cexp, started_cexp, _) = turn(
        &codex_adapter,
        &f,
        &AgentTurnRequest { prompt: "p".into(), stop_deadline: Some(Instant::now()), ..Default::default() },
        |_, _| {},
    );
    assert_eq!((code(res_cexp), started_cexp), (ErrorCode::ProcessTimeout, false));
}

#[test]
fn persona_model_restriction_denies_acp_resume_without_engine_name_fallback() {
    let f = fixture(&[("a.txt", "a\n")]);
    let persistent_home = f.dir.join("persisted-home-persona");
    fs::create_dir_all(&persistent_home).unwrap();
    let canon_home = fs::canonicalize(&persistent_home).unwrap();
    let mut acp_cfg = agent(&f, ALL, "say('res=' + SESSION + ' home=' + os.environ['HOME'])\ndone()");
    acp_cfg.resolved_model = Some("gpt-5.4".into());
    acp_cfg.provider_account_id = Some("prov-openai-1".into());
    acp_cfg.policy_generation = Some(1);
    acp_cfg.accesses_buddy_private = Some(false);
    let e = with_acp(&f, acp_cfg);
    register_live_session(&f, &e, "sess-old", &persistent_home);

    // P0 #1: Restrict live persona `allowed_models` to `["different-model"]` — MUST deny resuming
    // `"gpt-5.4"` even though `node.policy.models` carries `"acp"`!
    let db_path = e.store_dir().join("m1.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE m1_persona SET body = json_set(body, '$.allowed_models', json('[\"different-model\"]'))
             WHERE id = 'persona-worker-coder'",
            [],
        )
        .unwrap();
    }
    let (g1, log1, _) = run(&f, &e, acp_spec(Some("sess-old")), None);
    assert_eq!(g1.nodes[0].status, NodeStatus::Completed);
    assert!(
        g1.nodes[0].summary.starts_with("res=sess-1 ")
            && !g1.nodes[0].summary.contains(&canon_home.display().to_string()),
        "restricted persona MUST force session/new and fresh $HOME: {}",
        g1.nodes[0].summary
    );
    assert_eq!(received(&log1), ["initialize", "session/new", "session/prompt"]);

    // Updating live persona to explicitly allow `"gpt-5.4"` permits resume cleanly!
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE m1_persona SET body = json_set(body, '$.allowed_models', json('[\"gpt-5.4\"]'))
             WHERE id = 'persona-worker-coder'",
            [],
        )
        .unwrap();
    }
    let mut n2 = node("w", &[], &[("a.txt", "")]);
    n2.engine = acp_spec(Some("sess-old"));
    e.create_graph(plan(&f, "g-allowed", vec![n2])).unwrap();
    let g2 = e.run_graph("g-allowed").unwrap();
    let log2 = e.node_log("g-allowed", "w").unwrap();
    assert_eq!(g2.nodes[0].status, NodeStatus::Completed);
    assert_eq!(g2.nodes[0].summary, format!("res=sess-old home={}", canon_home.display()));
    assert_eq!(received(&log2), ["initialize", "session/resume", "session/prompt"]);
}

#[test]
fn acp_unproven_terminal_exit_propagates_indeterminate_to_turn() {
    use std::collections::BTreeSet;
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[("a.txt", "a\n")]);
    let (handle, token) = rt.block_on(async {
        let mut vault = CredentialVault::new();
        vault.insert("anthropic", ProviderAuth::AnthropicApiKey(SecretString::new("sk-ant-term-indet")));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "api.anthropic.com".into(),
        };
        let sock_path = f.dir.join("term-indet-broker.sock");
        let handle =
            StrictBrokerProxy::start_uds(&sock_path, StrictBrokerConfig::new(vault, upstream)).unwrap();
        let allowed_models: BTreeSet<String> = ["claude-sonnet-4-5".to_owned()].into_iter().collect();
        let token = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-term-indet-1".into(),
                workspace_id: "ws-ti".into(),
                provider_id: "anthropic".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        (handle, token)
    });

    // P0 #2: Terminal child forks a `setsid` survivor holding stdout open -> terminal supervisor
    // ends with `Termination::Undrained` -> MUST propagate as `ProcessExitProof::Indeterminate`
    // and fail the overall turn with `ErrorCode::ProcessUnconfirmed` (NEVER Ok/Stopped)!
    let body = "\
send(id='t-leak', method='terminal/create', params={
    'sessionId': SESSION,
    'command': '/bin/sh',
    'args': ['-c', \"perl -MPOSIX -e 'setsid(); sleep 4' & sleep 0.2; echo done\"]
})
t_created = read()
tid = t_created['result']['terminalId']
send(id='t-wait', method='terminal/wait_for_exit', params={'sessionId': SESSION, 'terminalId': tid})
_ = read()
send(id='t-rel', method='terminal/release', params={'sessionId': SESSION, 'terminalId': tid})
_ = read()
say('finished')
done()";
    let mut cfg = agent(&f, ALL, body);
    cfg.egress = Some(EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), token));
    let adapter = AcpAdapter::new(cfg);
    let control = TurnControl::default();
    let req = AgentTurnRequest {
        prompt: "p".into(),
        control: control.clone(),
        attempt: Some(AttemptIdentity {
            task_id: "t-ti".into(),
            attempt_id: "att-term-indet-1".into(),
            fence: 1,
        }),
        stop_deadline: Some(Instant::now() + Duration::from_secs(10)),
        ..Default::default()
    };
    let (res, _, _) = turn(&adapter, &f, &req, |_, _| {});
    assert_eq!(code(res), ErrorCode::ProcessUnconfirmed);
    assert!(
        matches!(control.exit_proof(), Some(wovra_m1::ProcessExitProof::Indeterminate { .. })),
        "unproven terminal exit MUST propagate Indeterminate: {:?}",
        control.exit_proof()
    );
    handle.shutdown();
}

#[test]
fn delayed_cutoff_hook_never_overruns_stop_deadline_for_claude_and_codex() {
    check_delayed_cutoff_for_claude_and_codex(false);
}

#[test]
fn delayed_cutoff_preserves_unconfirmed_exit_after_claude_and_codex_registration_errors() {
    check_delayed_cutoff_for_claude_and_codex(true);
}

fn check_delayed_cutoff_for_claude_and_codex(registration_fails: bool) {
    use std::collections::BTreeSet;
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[("a.txt", "a\n")]);
    let (handle, tok_claude, tok_codex) = rt.block_on(async {
        let mut vault = CredentialVault::new();
        vault.insert("anthropic", ProviderAuth::AnthropicApiKey(SecretString::new("sk-ant-delay-1")));
        vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-proj-delay-1")));
        let upstream = UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:1".parse().unwrap(),
            host_header: "api.anthropic.com".into(),
        };
        let sock_path = f.dir.join("delay-cutoff.sock");
        let handle =
            StrictBrokerProxy::start_uds(&sock_path, StrictBrokerConfig::new(vault, upstream)).unwrap();
        let claude_models: BTreeSet<String> = ["claude-sonnet-4-5".to_owned()].into_iter().collect();
        let codex_models: BTreeSet<String> = ["gpt-5.4".to_owned()].into_iter().collect();
        let tok_claude = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-delay-claude".into(),
                workspace_id: "ws-delay".into(),
                provider_id: "anthropic".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models: claude_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        let tok_codex = handle
            .register_attempt(AttemptRegistration {
                attempt_id: "att-delay-codex".into(),
                workspace_id: "ws-delay".into(),
                provider_id: "openai".into(),
                fence: 1,
                policy_generation: 1,
                allowed_models: codex_models,
                sub_allowance: BudgetSubAllowance::new(10_000, 2_000, "pricing-v1").unwrap(),
            })
            .unwrap();
        (handle, tok_claude, tok_codex)
    });

    let mut register = |child: wovra_m1::RecordedProcess| {
        assert!(child.pid > 0 && !child.start.is_empty());
        if registration_fails {
            Err(M1Error::new(ErrorCode::Io, "simulated registration IO failure"))
        } else {
            Ok(())
        }
    };
    let check = |engine,
                 result: Result<AgentTurnResult, M1Error>,
                 started,
                 control: &TurnControl,
                 begun: Instant| {
        let elapsed = begun.elapsed();
        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::ProcessUnconfirmed, "{engine}: {error}");
        // The cutoff hook takes 1.6 s and the engine 2.5 s, so waiting for either ends well past 1 s.
        // The 400 ms allowance is for a busy machine waking this thread late.
        assert!(elapsed < Duration::from_secs(1), "{engine} waited past the 600 ms deadline: {elapsed:?}");
        let Some(wovra_m1::ProcessExitProof::Indeterminate { reason }) = control.exit_proof() else {
            panic!("{engine} exit proof was {:?}", control.exit_proof());
        };
        assert!(reason.contains("proxy stream cutoff unproven"), "{engine}: {reason}");
        if registration_fails {
            assert!(!started, "{engine} ran after registration failed");
            assert!(error.message().contains("ERR_IO: simulated registration IO failure"), "{error}");
            assert!(reason.contains("simulated registration IO failure"), "{engine}: {reason}");
        }
    };
    let slow_hook = || {
        ProxyCutoffHook::new(|| {
            std::thread::sleep(Duration::from_millis(1600));
            Ok(())
        })
    };
    let claude_cfg = claude(&f, &format!("sleep 2.5\n{DONE}"));
    let claude_egress = EgressLaunchConfig::BrokeredStrict {
        proxy_endpoint: handle.endpoint().clone(),
        ephemeral_channel_token: tok_claude.clone(),
        allowed_models: tok_claude.allowed_models.clone(),
        cutoff_hook: Some(slow_hook()),
    };
    let claude_adapter = ClaudeAdapter::with_egress(claude_cfg, claude_egress);
    let _ = claude_adapter.info(); // warm up probe
    let claude_ctrl = TurnControl::default();
    let begun_claude = Instant::now();
    let (res_claude, started, _) = turn_with_spawn(
        &claude_adapter,
        &f,
        &AgentTurnRequest {
            prompt: "p".into(),
            model: Some("claude-sonnet-4-5".into()),
            control: claude_ctrl.clone(),
            attempt: Some(AttemptIdentity {
                task_id: "t-dc".into(),
                attempt_id: "att-delay-claude".into(),
                fence: 1,
            }),
            stop_deadline: Some(begun_claude + Duration::from_millis(600)),
            ..Default::default()
        },
        &mut register,
        |_, _| {},
    );
    check("Claude", res_claude, started, &claude_ctrl, begun_claude);

    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let codex_bin = f.dir.join("fake-codex-delay-cutoff.sh");
    script(
        &codex_bin,
        "#!/bin/sh\nsleep 2.5\necho '{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}'\n",
    );
    let codex_egress = EgressLaunchConfig::BrokeredStrict {
        proxy_endpoint: handle.endpoint().clone(),
        ephemeral_channel_token: tok_codex.clone(),
        allowed_models: tok_codex.allowed_models.clone(),
        cutoff_hook: Some(slow_hook()),
    };
    let codex_adapter = CodexAdapter::with_egress(
        CodexConfig { binary: Some(codex_bin), auth_home: Some(codex_login(&f)) },
        codex_egress,
    );
    let codex_ctrl = TurnControl::default();
    let begun_codex = Instant::now();
    let (res_codex, started, _) = turn_with_spawn(
        &codex_adapter,
        &f,
        &AgentTurnRequest {
            prompt: "p".into(),
            model: Some("gpt-5.4".into()),
            control: codex_ctrl.clone(),
            attempt: Some(AttemptIdentity {
                task_id: "t-dx".into(),
                attempt_id: "att-delay-codex".into(),
                fence: 1,
            }),
            stop_deadline: Some(begun_codex + Duration::from_millis(600)),
            ..Default::default()
        },
        &mut register,
        |_, _| {},
    );
    check("Codex", res_codex, started, &codex_ctrl, begun_codex);
    handle.shutdown();
}

#[test]
fn crash_before_pending_stop_persists_durable_pending_stop_and_blocks_retry_and_disjoint_slot() {
    let f = fixture(&[("a.txt", "a\n"), ("b.txt", "b\n")]);
    let config = f.config();
    let e = f.open();
    let mut na = node("w", &[], &[("a.txt", "")]);
    na.engine = acp_spec(None);
    let nb = node("b", &[], &[("b.txt", "b-ok\n")]);
    let mut p = plan(&f, "g", vec![na, nb]);
    p.max_concurrency = Some(1);
    e.create_graph(p).unwrap();

    // Simulate a hard crash during `engine` phase BEFORE `m1_pending_stop` was ever written and
    // with NO recorded PID in `m1_process`!
    let aid = "attempt-0000000000000000000000000000c4a5";
    let db_path = e.store_dir().join("m1.db");
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch(&format!(
            "UPDATE m1_node SET body = json_set(body, '$.status', 'running', '$.attempt_token', 1,
                                                '$.run_count', 1, '$.attempt_id', '{aid}')
             WHERE graph_id = 'g' AND node_id = 'w';
             UPDATE m1_graph SET started = 1, body = json_set(body, '$.started_at_ms', 5) WHERE id = 'g';
             INSERT INTO m1_attempt (id, graph_id, node_id, token, phase, engine, status, started_at_ms)
             VALUES ('{aid}', 'g', 'w', 1, 'engine', 'acp', 'running', 1);"
        ))
        .unwrap();
    }
    drop(e);

    // First restart: `recover_attempts` MUST atomically persist `m1_pending_stop`!
    let e1 = reopen(&config);
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let (cnt, req_iso): (i64, i64) = raw
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(requires_isolation), 0) FROM m1_pending_stop WHERE attempt_id = ?1",
                [aid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((cnt, req_iso), (1, 1), "recover_attempts must atomically persist pending_stop");
    }
    let g1 = e1.get_graph("g").unwrap();
    assert_eq!((g1.status, g1.node("w").unwrap().status), (GraphStatus::Paused, NodeStatus::Reconciling));
    assert_eq!(g1.node("b").unwrap().status, NodeStatus::Pending);
    assert_eq!(code(e1.run_graph("g")), ErrorCode::GraphNotStartable);
    assert_eq!(code(e1.retry_node("g", "w")), ErrorCode::ProcessUnconfirmed);
    assert_eq!(code(e1.discard_node("g", "w")), ErrorCode::ProcessUnconfirmed);

    // Second restart: durable `m1_pending_stop` stays blocked until explicit operator isolation!
    drop(e1);
    let e2 = reopen(&config);
    assert_eq!(code(e2.retry_node("g", "w")), ErrorCode::ProcessUnconfirmed);
    assert_eq!(code(e2.discard_node("g", "w")), ErrorCode::ProcessUnconfirmed);
    assert_eq!(code(e2.run_graph("g")), ErrorCode::GraphNotStartable);
    e2.resolve_pending_stop_isolated(aid).unwrap();
    assert_eq!(e2.retry_node("g", "w").unwrap().node("w").unwrap().status, NodeStatus::Queued);
}

#[test]
fn pinned_node_modules_layout_denies_unpinned_sibling_reads() {
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    let f = fixture(&[]);
    let nm_root = f.dir.join("pkg/node_modules");
    let pkg_dir = nm_root.join("@lody/acp-adapter");
    fs::create_dir_all(&pkg_dir).unwrap();
    let adapter_bin = pkg_dir.join("adapter.py");
    let cli_bin = pkg_dir.join("cli-bin");
    let sdk_file = pkg_dir.join("sdk.js");
    let nm_sibling = nm_root.join("unpinned-sibling.txt");
    let pkg_neighbor = pkg_dir.join("unpinned-neighbor.txt");
    script(&cli_bin, "#!/bin/sh\necho CLI-PKG-OK\n");
    fs::write(&sdk_file, b"sdk-pkg-v1").unwrap();
    fs::write(&nm_sibling, b"NODE-MODULES-SECRET").unwrap();
    fs::write(&pkg_neighbor, b"SAME-DIR-SECRET").unwrap();

    let body = format!(
        "\
cli_out = subprocess.check_output([os.environ['WOVRA_PINNED_CLI_BIN']], text=True).strip()
assert cli_out == 'CLI-PKG-OK', cli_out
assert open(os.environ['WOVRA_PINNED_SDK_PATH']).read() == 'sdk-pkg-v1'
for forbidden in ['{nm_sib}', '{pkg_nb}']:
    try:
        open(forbidden).read()
        raise RuntimeError('unpinned node_modules file unexpectedly readable: ' + forbidden)
    except PermissionError:
        pass
say('node-modules-pinned-ok')
done()",
        nm_sib = fs::canonicalize(&nm_sibling).unwrap().display(),
        pkg_nb = fs::canonicalize(&pkg_neighbor).unwrap().display(),
    );
    let body_indented: String = body.lines().map(|l| format!("    {l}\n")).collect();
    let init = format!("{{\"protocolVersion\": 1, \"capabilities\": {ALL}}}");
    script(&adapter_bin, &AGENT.replace("@BODY@", &body_indented).replace("@INIT@", &init));

    let hex_sha = |p: &Path| -> String {
        let bytes = fs::read(p).unwrap();
        <sha2::Sha256 as sha2::Digest>::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
    };
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let trusted_pub: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();
    let host_platform = wovra_m1::current_artifact_platform();

    let mut pin = wovra_m1::AdapterArtifactPin {
        adapter_name: "lody-pkg-acp".into(),
        version: "0.4.0".into(),
        platform: host_platform,
        binary_sha256: hex_sha(&adapter_bin),
        cli_artifact: Some(BinaryArtifactSpec {
            name: "lody-cli".into(),
            version: "1.0.0".into(),
            sha256: hex_sha(&cli_bin),
        }),
        sdk_artifact: Some(BinaryArtifactSpec {
            name: "acp-extension-core".into(),
            version: "0.4.0".into(),
            sha256: hex_sha(&sdk_file),
        }),
        ed25519_signature_hex: String::new(),
    };
    let sig = key_pair.sign(&pin.canonical_signing_bytes());
    pin.ed25519_signature_hex = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();

    let cfg = AcpConfig {
        binary: Some(adapter_bin),
        egress: Some(EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict }),
        require_verified_pins: true,
        artifact_pin: Some(PinnedAdapterArtifact {
            pin,
            trusted_ed25519_pubkey: trusted_pub,
            resolved_cli_binary: Some(cli_bin),
            resolved_sdk_artifact: Some(sdk_file),
        }),
        ..AcpConfig::default()
    };
    let (res, _, log) = turn(
        &AcpAdapter::new(cfg),
        &f,
        &AgentTurnRequest { prompt: "p".into(), ..Default::default() },
        |_, _| {},
    );
    assert_eq!(res.unwrap().summary, "node-modules-pinned-ok", "{log}");
}

#[test]
fn claude_gets_the_chosen_effort_or_says_that_it_cannot() {
    let f = fixture(&[("a.txt", "a\n")]);
    let task = || NewTask {
        title: "t".into(),
        prompt: "p".into(),
        allowed_paths: vec!["a.txt".into()],
        model: Some("m1".into()),
        effort: Some("high".into()),
        buddy_id: None,
        target_branch: None,
        verify_cmd: None,
        combo_test_cmd: None,
        owner: None,
        attachments: Vec::new(),
    };
    let config = claude(&f, &format!("echo \"[args] $args\" >&2\n{DONE}"));
    let e = with_claude(&f, config.clone());
    let g = e.create_project_task(AgentEngineKind::ClaudeCode, &f.repo, task()).unwrap();
    let g = e.run_graph(&g.id).unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Failed);
    assert!(g.nodes[0].summary.starts_with("ERR_CAPABILITY_UNSUPPORTED"), "{}", g.nodes[0].summary);
    close(e);

    let bin = config.binary.clone().unwrap();
    let newer = fs::read_to_string(&bin).unwrap().replace("--restricted ", "--effort <level> ");
    script(&bin, &newer);
    let e = with_claude(&f, config);
    let g = e.create_project_task(AgentEngineKind::ClaudeCode, &f.repo, task()).unwrap();
    let g = e.run_graph(&g.id).unwrap();
    let log = e.node_log(&g.id, "worker-1").unwrap();
    assert_eq!(g.nodes[0].status, NodeStatus::Completed, "{} {log}", g.nodes[0].summary);
    assert!(log.contains("--model=m1") && log.contains("--effort=high"), "{log}");
}
