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
    AgentTurnResult, ClaudeAdapter, ClaudeConfig, CodexAdapter, CodexConfig, EgressLaunchConfig,
    EgressProfile, EngineConfig, EngineSpec, ErrorCode, GraphStatus, M1Engine, M1Error, NewTask, NodeStatus,
    ResumeAuthRecheck, ResumeBoundaryKey, ResumeGuardContext, RunLimits, TaskGraph, TurnControl,
    codex::RunContext, discover_all_adapters,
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
        print("input ended", file=sys.stderr)
        sys.exit(0)
    m = json.loads(line)
    print("got", m.get("method", "answer"), json.dumps(m.get("params", m.get("result"))), file=sys.stderr)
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

fn valid_resume_guard(session_id: &str) -> ResumeGuardContext {
    let key = ResumeBoundaryKey {
        account_id: "acct-test".into(),
        workspace_id: "ws-test".into(),
        buddy_id: "buddy-test".into(),
        session_id: session_id.into(),
        device_id: "dev-test".into(),
        engine_identity: "acp-test-0.4.0".into(),
        provider_account_id: "prov-test".into(),
        egress_profile: EgressProfile::BrokeredStrict,
        model: "default".into(),
        policy_generation: 1,
        memory_auth_version: 1,
        baseline_digest: "sha256:test-baseline".into(),
    };
    ResumeGuardContext {
        prior: key.clone(),
        current: key,
        ephemeral_home_destroyed: false,
        auth_recheck: ResumeAuthRecheck::verified(false),
    }
}

fn acp_spec(resume: Option<&str>) -> EngineSpec {
    EngineSpec::AcpStdio {
        prompt: "PROMPT-TEXT-42".into(),
        resume_session: resume.map(str::to_owned),
        resume_guard: resume.map(|sid| Box::new(valid_resume_guard(sid))),
    }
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
            on_spawn: &mut |_| Ok(()),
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
    assert_eq!((spent(&g), log.contains("CHECK-RAN")), ((10, 0, 0), true));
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
    let e = with_acp(&f, agent(&f, ALL, "say('continued ' + SESSION)\ndone()"));
    let (g, log, _) = run(&f, &e, acp_spec(Some("sess-old")), None);
    assert_eq!(
        (g.nodes[0].status, g.nodes[0].summary.as_str()),
        (NodeStatus::Completed, "continued sess-old")
    );
    assert_eq!(received(&log), ["initialize", "session/resume", "session/prompt"]);

    // Both the explicit and the standard way of not offering it.
    for init in [
        format!("{{'protocolVersion': 1, 'capabilities': {NONE}}}"),
        "{'protocolVersion': 1, 'agentCapabilities': {'loadSession': True}}".into(),
    ] {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = with_acp(&f, agent_with(&f, &init, "write('a.txt', 'x')\ndone()"));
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
    let text = fs::read_to_string(acp.binary.as_ref().unwrap()).unwrap();
    let other = f.dir.join("other.py");
    script(&other, &text.replace("reply(m, {})", "reply(m, {'sessionId': 'sess-new'})"));
    acp.binary = Some(other);
    let (g, _, _) = run(&f, &with_acp(&f, acp), acp_spec(Some("sess-old")), None);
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
    let limits = RunLimits { engine_timeout: Duration::from_secs(4), ..f.config().limits };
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
    assert_eq!(spent(&g), (10, 0, 0));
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
        assert_eq!((g.status, spent(&g)), (GraphStatus::Failed, (10, 0, 0)), "{body}");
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
    assert_eq!((g.nodes[0].status, spent(&g)), (NodeStatus::Completed, (10, 0, 0)), "{}", g.nodes[0].summary);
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
                codex_egress: None,
            },
        )
        .unwrap(),
    )
}

fn claude_spec() -> EngineSpec {
    EngineSpec::ClaudeCode { prompt: "PROMPT-TEXT-42".into(), model: None }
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
        ("finished", &["a.txt".to_owned()][..], (10, 0, 0))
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
            (GraphStatus::Failed, (10, 0, 0)),
            "the engine ran, so it is charged"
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
    assert_eq!((g.nodes[0].status, spent(&g)), (NodeStatus::Completed, (10, 0, 0)), "{}", g.nodes[0].summary);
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
        title: "t".into(),
        prompt: "do it".into(),
        allowed_paths: vec!["a.txt".into()],
        model: model.map(str::to_owned),
        buddy_id: None,
        target_branch: None,
        verify_cmd: Some("grep -q 'do it' a.txt".into()),
        combo_test_cmd: None,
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
    assert_eq!(names, ["codex", "claude", "acp"]);
    assert_eq!(
        (found[1].available, found[1].version.as_deref()),
        (true, Some("1.0.0 (usual place)")),
        "{found:?}"
    );
    assert_eq!((found[2].available, found[2].error_code.as_deref()), (false, Some("ERR_ACP_UNAVAILABLE")));
    let acp = &found[2].capabilities;
    assert!(!found[2].capabilities_known && !acp.resume && !acp.cancel && !acp.steer && !acp.streaming);

    let agent = agent(&f, ALL, "done()").binary.unwrap();
    let found = discover(&home, &[("WOVRA_CLAUDE_BIN", &explicit), ("WOVRA_ACP_BIN", &agent)]);
    assert_eq!(found[1].version.as_deref(), Some("9.9.9 (Fake Claude)"));
    assert_eq!((found[1].binary_path.as_deref(), found[2].available), (explicit.to_str(), true));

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

    let prior = wovra_m1::ResumeBoundaryKey {
        account_id: "acct-1".into(),
        workspace_id: "ws-1".into(),
        buddy_id: "buddy-1".into(),
        session_id: "sess-old".into(),
        device_id: "dev-1".into(),
        engine_identity: "codex-acp-1.12.0".into(),
        provider_account_id: "prov-1".into(),
        egress_profile: wovra_m1::EgressProfile::BrokeredStrict,
        model: "gpt-5.4".into(),
        policy_generation: 1,
        memory_auth_version: 1,
        baseline_digest: "sha256:aaa".into(),
    };
    let mut current = prior.clone();
    current.egress_profile = wovra_m1::EgressProfile::ScopedEgressSubscription;

    let request = AgentTurnRequest {
        prompt: "p".into(),
        resume_session: Some("sess-old".into()),
        resume_guard: Some(wovra_m1::ResumeGuardContext {
            prior: prior.clone(),
            current,
            ephemeral_home_destroyed: false,
            auth_recheck: wovra_m1::ResumeAuthRecheck::verified(false),
        }),
        ..Default::default()
    };
    let (res, _, log) = turn(&adapter, &f, &request, |_, _| {});
    assert_eq!(res.unwrap().summary, "fresh sess-1");
    assert_eq!(received(&log), ["initialize", "session/new", "session/prompt"]);

    // P0 #1: Unguarded `resume_session` (resume_guard == None) MUST ALWAYS force `session/new`!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let unguarded = AgentTurnRequest {
        prompt: "p".into(),
        resume_session: Some("sess-old".into()),
        resume_guard: None,
        ..Default::default()
    };
    let (res, _, log) = turn(&adapter, &f, &unguarded, |_, _| {});
    assert_eq!(res.unwrap().summary, "fresh sess-1");
    assert_eq!(received(&log), ["initialize", "session/new", "session/prompt"]);

    // P0 #1: Guard whose current.egress_profile mismatches the actual launch egress MUST force `session/new`!
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let mut sub_key = prior;
    sub_key.egress_profile = wovra_m1::EgressProfile::ScopedEgressSubscription;
    let mismatched_actual = AgentTurnRequest {
        prompt: "p".into(),
        resume_session: Some("sess-old".into()),
        resume_guard: Some(wovra_m1::ResumeGuardContext {
            prior: sub_key.clone(),
            current: sub_key,
            ephemeral_home_destroyed: false,
            auth_recheck: wovra_m1::ResumeAuthRecheck::verified(false),
        }),
        ..Default::default()
    };
    let (res, _, log) = turn(&adapter, &f, &mismatched_actual, |_, _| {});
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

    // Real cryptographic Ed25519 pin passes for genuine binary and blocks tampered/forged pin before spawn!
    let bin_bytes = fs::read(&bin).unwrap();
    let digest = <sha2::Sha256 as sha2::Digest>::digest(&bin_bytes);
    let actual_sha: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let trusted_pub: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();

    let host_platform = wovra_m1::current_artifact_platform();
    let mut valid_pin = wovra_m1::AdapterArtifactPin {
        adapter_name: "test-acp".into(),
        version: "0.4.0".into(),
        platform: host_platform.clone(),
        binary_sha256: actual_sha,
        cli_version: Some("cli-1.0".into()),
        sdk_version: Some("0.4.0".into()),
        ed25519_signature_hex: String::new(),
    };
    let sig = key_pair.sign(&valid_pin.canonical_signing_bytes());
    valid_pin.ed25519_signature_hex = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    wovra_m1::verify_adapter_artifact_pin(&bin, &valid_pin, &trusted_pub, &host_platform).unwrap();

    let mut pinned_cfg = acp_cfg.clone();
    pinned_cfg.artifact_pin = Some(wovra_m1::PinnedAdapterArtifact {
        pin: wovra_m1::AdapterArtifactPin { binary_sha256: "0".repeat(64), ..valid_pin },
        trusted_ed25519_pubkey: trusted_pub,
    });
    let pinned_adapter = AcpAdapter::new(pinned_cfg);
    let (pin_res, started, _) =
        turn(&pinned_adapter, &f, &AgentTurnRequest { prompt: "p".into(), ..Default::default() }, |_, _| {});
    assert_eq!((code(pin_res), started), (ErrorCode::PolicyDenied, false));

    // Real stop_deadline: cancel triggered with ~400ms remaining MUST stop near stop_deadline (well under 2s!).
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
    assert_eq!(code(res), ErrorCode::ProcessCancelled);
    // Must complete well under the old unbounded 2s+ grace window.
    assert!(begun.elapsed() < Duration::from_millis(1800), "overran stop_deadline: {:?}", begun.elapsed());
}

#[test]
fn typed_steer_refuses_legacy_peer_and_rejects_duplicate_steer_id_before_wire() {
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

    // Duplicate steer_id on a Lody peer is rejected before hitting the wire.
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
done()";
    let lody_adapter = AcpAdapter::new(agent_with(&f, init, body));
    let control2 = TurnControl::default();
    let req2 = AgentTurnRequest { prompt: "p".into(), control: control2.clone(), ..Default::default() };
    let mut dup_code = None;
    let (res2, _, _) = turn(&lody_adapter, &f, &req2, |_, text| {
        if text == "ready" && dup_code.is_none() {
            control2.steer_lody("st-dup", "in-1", "first").unwrap();
            dup_code = Some(control2.steer_lody("st-dup", "in-2", "second").unwrap_err().code());
        }
    });
    assert!(res2.is_ok(), "{res2:?}");
    assert_eq!(dup_code, Some(ErrorCode::InvalidArgument));
}

#[test]
fn live_acp_usage_normalization_handles_exact_missing_and_late_reports() {
    let f = fixture(&[]);
    let init = r#"{
        "protocolVersion": 1,
        "agentCapabilities": {
            "_meta": {"lody": {"version": "0.4.0", "transport": "stdio", "steering": True, "usage": True}}
        }
    }"#;

    // 1. Live in-turn usage notification -> VerifiedExact.
    let body_exact = "\
send(method='_lody/session/usage', params={'usage': {'inputTokens': 210, 'outputTokens': 55}})
done()";
    let adapter = AcpAdapter::new(agent_with(&f, init, body_exact));
    let req = AgentTurnRequest {
        prompt: "p".into(),
        usage_source: Some(wovra_m1::UpstreamUsageSource::ClaudeAcp {
            session_id: "sess-1".into(),
            scope_kind: wovra_m1::ClaudeUsageScope::TurnDelta,
        }),
        ..Default::default()
    };
    let (res, _, _) = turn(&adapter, &f, &req, |_, _| {});
    let usage = res.unwrap().usage.expect("live usage must be populated");
    assert_eq!(usage.usage_scope_id, "claude:turn:sess-1");
    assert_eq!(usage.mode, wovra_m1::UsageReportMode::Delta);
    assert_eq!((usage.input_tokens, usage.output_tokens), (Some(210), Some(55)));
    assert!(!usage.missing_report && !usage.late_report);
    assert_eq!(usage.certainty, wovra_m1::BudgetCertainty::VerifiedExact);
    usage.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap();
    assert_eq!(
        usage.allows_unattended_hard_budget(EgressProfile::ScopedEgressSubscription).unwrap_err().code(),
        ErrorCode::PolicyDenied
    );

    // 2. Missing usage report -> MissingUnknown (prohibited for unattended hard budgets).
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

    // 3. Late usage notification arriving AFTER `end_turn` -> ApproximateNoHardBudget.
    fs::remove_dir_all(f.dir.join("turn")).unwrap();
    let body_late = "\
done()
send(method='_lody/session/usage', params={'usage': {'inputTokens': 99, 'outputTokens': 11}})";
    let adapter_late = AcpAdapter::new(agent_with(&f, init, body_late));
    let (res, _, _) = turn(&adapter_late, &f, &req, |_, _| {});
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
fn brokered_strict_e2e_through_real_proxy_with_request_id_and_sanitized_nested_tool() {
    use std::collections::BTreeSet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wovra_proxy::{
        AttemptRegistration, BudgetSubAllowance, CredentialVault, ProviderAuth, SecretString,
        StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    };

    const VAULT_SECRET: &str = "sk-ant-REAL-VAULT-SECRET-E2E-4242";
    const REQ_ID: &str = "req-m5-e2e-stable-001";

    let rt = tokio::runtime::Runtime::new().unwrap();
    let f = fixture(&[("a.txt", "a\n")]);

    let (handle, token, upstream_captured) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_bg = Arc::clone(&captured);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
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
        (handle, token, captured)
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
assert b'200 OK' in resp and b'msg_1' in resp, resp
say('broker-e2e-ok')
done()"
    );
    let mut cfg = agent(&f, ALL, &body);
    cfg.egress = Some(EgressLaunchConfig::brokered_strict_with_handle(handle.clone(), token));
    let adapter = AcpAdapter::new(cfg);

    let (res, _, log) =
        turn(&adapter, &f, &AgentTurnRequest { prompt: "p".into(), ..Default::default() }, |_, _| {});
    assert_eq!(res.unwrap().summary, "broker-e2e-ok", "{log}");
    assert!(!log.contains(VAULT_SECRET), "vault secret must never appear in adapter logs");

    // Verify upstream received the real vault key (injected ONLY by host proxy) and zero Wovra internal tokens!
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

    // Verify a nested child tool launched via `run_sanitized_tool` inherits ZERO proxy tokens/API keys!
    let tool_out = wovra_m1::isolation::run_sanitized_tool(
        &f.dir,
        &f.dir.join("tool-home"),
        &f.dir.join("tool-tmp"),
        Path::new("/usr/bin/env"),
        &[],
        &[],
        wovra_m1::supervisor::Limits::new(Duration::from_secs(5), 64 * 1024, 64 * 1024),
    )
    .unwrap();
    assert_eq!(tool_out.exit_code, 0);
    for forbidden in [
        "WOVRA_ATTEMPT_TOKEN",
        "WOVRA_PROXY_URL",
        "WOVRA_PROXY_SOCKET",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
    ] {
        assert!(
            !tool_out.stdout.contains(forbidden),
            "{forbidden} leaked into nested tool env: {}",
            tool_out.stdout
        );
    }

    handle.shutdown();
}
