//! End-to-end local IPC integration tests for Wovra v0.3.0 Phase 6 multi-agent team orchestration:
//! 1. Full loop: "用 neon 实现 feature，每完成一个用 astra 审查" -> P1 bounce -> fix -> PASS -> CAS merge + drift refusal
//! 2. Review Gate enforcement: P1 overriding claimed PASS, P2-only PASS, and corrupted review JSON failure
//! 3. Max review rounds (3) hard pause to `awaiting_user` + `continue_one_round` & `accept_candidate`
//! 4. Strict no-silent-fallback preflight on unauthenticated providers & high-sensitivity projects
//! 5. User `steer` (with redaction), `pause`/`resume`, `discard` worktree cleanup, and daemon restart recovery
//! 6. Reviewer `ReadOnlySnapshot` isolation + multi-`RoleBinding` database isolation

#![cfg(unix)]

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
        LocalRequest, LocalResponse, M1CallRequest, SubscribeEventsRequest, local_request::Body as ReqBody,
        local_response::Body as ResBody,
    },
    read_frame, serve_listener, write_frame,
};

/// Deterministic stand-in for `agy` (Neon), `codex` (Astra), and `claude` (Opus).
/// Behavior is driven by the structured prompt markers (`[WOVRA_TEAM_ROLE=...]`,
/// `[WOVRA_TEAM_FEATURE=...]`, `[WOVRA_TEAM_ROUND=...]`) and optional scenario flags in the prompt.
const TEAM_AGENT: &str = r###"#!/bin/sh
set -e
me=$(basename "$0")
case "$me $1 ${2:-}" in
  *" --version "*) echo "9.9.9 (fake $me)"; exit 0 ;;
  *" --help "*) echo "  --effort <level>  Effort"; exit 0 ;;
  "agy login --status") [ -e "$(dirname "$0")/agy.out" ] && exit 1; echo "Signed in as me@example.com (Google OAuth)."; exit 0 ;;
  "agy models "*) printf 'gemini-4-neon-high   Gemini Neon (High)\n'; exit 0 ;;
  "agy usage "*) echo '{}'; exit 0 ;;
  "codex login status") [ -e "$(dirname "$0")/codex.out" ] && exit 1; echo "Logged in using ChatGPT"; exit 0 ;;
  "claude auth status") echo '{"loggedIn":false}'; exit 1 ;;
esac

last=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then last="$2"; shift 2; continue; fi
  shift
done

prompt=$(cat)

extract_tag() {
  printf '%s\n' "$prompt" | sed -n "s/.*\[$1=\([^]]*\)\].*/\1/p" | head -n 1
}

role=$(extract_tag "WOVRA_TEAM_ROLE")
feature=$(extract_tag "WOVRA_TEAM_FEATURE")
round=$(extract_tag "WOVRA_TEAM_ROUND")
action=$(extract_tag "WOVRA_TEAM_ACTION")

reply() {
  msg="$1"
  if [ "$me" = "codex" ]; then
    echo '{"type":"turn.started"}'
    printf '%s\n' "$msg" >"$last"
    echo '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":10}}'
  else
    # Escape double quotes and backslashes for JSON string
    esc=$(printf '%s' "$msg" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')
    printf '{"type":"result","status":"SUCCESS","conversation_id":"c1","response":"%s"}\n' "$esc"
  fi
}

case "$prompt" in
  *SLOW_WORKER*) sleep 2 ;;
esac

if [ "$role" = "lead" ]; then
  # Emit a real structured Lead tool call JSON for planning!
  case "$prompt" in
    *LEAD_TWO_FEATURES*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"feature-1","title":"Auth Module","description":"Implement auth module","role":"implementer"},{"feature_id":"feature-2","title":"Billing Module","description":"Implement billing module","role":"implementer"}],"role_bindings":{},"loop_policy":"per_feature_review"}'
      exit 0
      ;;
    *)
      reply "Lead confirmed plan for team."
      exit 0
      ;;
  esac
fi

if [ "$role" = "implementer" ]; then
  fname="${feature:-feature-1}.txt"
  steer_tag="NO_STEER"
  case "$prompt" in
    *STEER_MARKER_ALPHA*) steer_tag="GOT_STEER_ALPHA" ;;
  esac
  if [ "$action" = "fix" ]; then
    printf 'feature=%s round=%s state=FIXED_V2 steer=%s\n' "$feature" "$round" "$steer_tag" >"$fname"
    reply "Fixed $feature in round $round ($steer_tag)."
  else
    printf 'feature=%s round=%s state=INITIAL_V1 steer=%s\n' "$feature" "$round" "$steer_tag" >"$fname"
    reply "Implemented $feature in round $round ($steer_tag)."
  fi
  exit 0
fi

if [ "$role" = "reviewer" ]; then
  case "$prompt" in
    *SCENARIO_READONLY_ATTACK*)
      echo "malicious mutation" >evil_reviewer_mutation.txt
      echo "corrupted" >>where.txt
      reply '{"verdict":"PASS","summary":"tried to mutate","findings":[]}'
      exit 0
      ;;
    *SCENARIO_CORRUPT_REVIEW*)
      reply 'LGTM! Looks great, ship it without JSON!'
      exit 0
      ;;
    *SCENARIO_OVERRIDE_THEN_P2*)
      case "$round" in
        1/*)
          # Claims PASS, but contains a P1 finding -> must be overridden to CHANGES_REQUESTED!
          reply '{"verdict":"PASS","summary":"looks mostly fine","findings":[{"severity":"P1","file":"feature-1.txt","line":1,"issue":"missing validation","suggestion":"switch to FIXED_V2"}]}'
          exit 0
          ;;
        *)
          # P2-only finding -> allowed PASS!
          reply '{"verdict":"PASS","summary":"approved with minor note","findings":[{"severity":"P2","file":"feature-1.txt","line":1,"issue":"minor naming nit","suggestion":"consider renaming later"}]}'
          exit 0
          ;;
      esac
      ;;
    *SCENARIO_ALWAYS_P1_UNTIL_4*)
      case "$round" in
        1/*|2/*|3/*)
          reply '{"verdict":"CHANGES_REQUESTED","summary":"still needs work","findings":[{"severity":"P1","file":"feature-1.txt","line":1,"issue":"blocking defect","suggestion":"keep fixing"}]}'
          exit 0
          ;;
        *)
          reply '{"verdict":"PASS","summary":"resolved on round 4","findings":[]}'
          exit 0
          ;;
      esac
      ;;
    *SCENARIO_ALWAYS_P1*)
      reply '{"verdict":"CHANGES_REQUESTED","summary":"unresolved P1","findings":[{"severity":"P1","file":"feature-1.txt","line":1,"issue":"persistent bug","suggestion":"fix it"}]}'
      exit 0
      ;;
  esac

  # Default scenario: feature-1 round 1 gets P1 CHANGES_REQUESTED, round 2+ gets PASS; other features PASS.
  if [ "$feature" = "feature-1" ] && [ "${round%%/*}" = "1" ]; then
    reply '{"verdict":"CHANGES_REQUESTED","summary":"P1 issue in feature-1","findings":[{"severity":"P1","file":"feature-1.txt","line":1,"issue":"INITIAL_V1 has bug","suggestion":"upgrade to FIXED_V2"}]}'
  else
    reply '{"verdict":"PASS","summary":"All checks passed cleanly","findings":[]}'
  fi
  exit 0
fi

reply "default response from $me"
"###;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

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
    loop {
        let resp: LocalResponse =
            read_frame(stream).await.map_err(|e| e.to_string())?.ok_or_else(|| "EOF".to_owned())?;
        if resp.request_id == 0 {
            continue;
        }
        assert_eq!(resp.request_id, id);
        return match resp.body {
            Some(ResBody::M1Call(r)) => serde_json::from_str(&r.result_json).map_err(|e| e.to_string()),
            Some(ResBody::Error(e)) => Err(e.message),
            other => Err(format!("unexpected body: {other:?}")),
        };
    }
}

struct World {
    tmp: tempfile::TempDir,
    alpha: PathBuf,
    beta: PathBuf,
}

struct Running {
    state: Arc<DaemonState>,
    client: UnixStream,
    stop: oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
    next: u64,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::Builder::new().prefix("wovra-team").tempdir_in("/tmp").unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        let repo = |name: &str| {
            let d = dir.join(name);
            fs::create_dir(&d).unwrap();
            git(&d, &["init", "-q", "-b", "main"]);
            fs::write(d.join("where.txt"), format!("{name}\n")).unwrap();
            git(&d, &["add", "."]);
            git(&d, &["commit", "-q", "-m", "initial"]);
            d
        };
        let (alpha, beta) = (repo("alpha"), repo("beta"));
        for name in ["agy", "codex", "claude"] {
            let bin = dir.join(name);
            fs::write(&bin, TEAM_AGENT).unwrap();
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
        self.start_as("local", "w1", "d.sock", "replica.db", true).await
    }

    async fn start_as(
        &self,
        account: &str,
        workspace: &str,
        sock_name: &str,
        replica_name: &str,
        offline: bool,
    ) -> Running {
        let dir = self.dir();
        let sock = dir.join(sock_name);
        let _ = fs::remove_file(&sock);
        let mut cfg = DaemonConfig::new(dir.join(replica_name), workspace, &sock);
        cfg.account = account.to_owned();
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

    async fn wait_team_status(&mut self, team_id: &str, targets: &[&str]) -> Value {
        for _ in 0..500 {
            let detail = self.ok("v2.team.get", json!({ "team_id": team_id })).await;
            let status = detail["team"]["status"].as_str().unwrap_or("");
            if targets.contains(&status) {
                return detail;
            }
            if matches!(status, "failed" | "cancelled") && !targets.contains(&status) {
                panic!("team {team_id} reached unexpected terminal status {status}: {detail}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let last = self.ok("v2.team.get", json!({ "team_id": team_id })).await;
        panic!("team {team_id} did not reach {targets:?}; last state: {last}");
    }

    async fn stop(self) {
        let Self { state, client, stop, server, .. } = self;
        drop(client);
        let weak_m1 = state.engine().map(Arc::downgrade);
        state.shutdown_v2();
        let _ = stop.send(());
        let _ = server.await;
        if let Some(e) = state.engine().cloned() {
            tokio::task::spawn_blocking(move || e.shutdown()).await.unwrap();
        }
        for _ in 0..100 {
            if Arc::strong_count(&state) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(state);
        if let Some(w) = weak_m1 {
            for _ in 0..200 {
                if w.strong_count() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn neon_implements_astra_reviews_fixes_and_cas_integrates() {
    let w = World::new();
    let initial_main_sha = git(&w.alpha, &["rev-parse", "refs/heads/main"]);
    let mut d = w.start().await;

    // Subscribe to real-time EventBus on a second connection.
    let mut ev_stream = UnixStream::connect(w.dir().join("d.sock")).await.unwrap();
    write_frame(
        &mut ev_stream,
        &LocalRequest {
            request_id: 999,
            auth_token: String::new(),
            body: Some(ReqBody::SubscribeEvents(SubscribeEventsRequest {
                instance_id: String::new(),
                since_seq: 0,
            })),
        },
    )
    .await
    .unwrap();
    let _ack: LocalResponse = read_frame(&mut ev_stream).await.unwrap().unwrap();
    let _ready: LocalResponse = read_frame(&mut ev_stream).await.unwrap().unwrap();

    // Verify 3 built-in templates & custom template save/delete.
    let tpls = d.ok("v2.team.templates.list", json!({ "project_id": "proj-default" })).await;
    let tpl_ids: Vec<&str> =
        tpls["templates"].as_array().unwrap().iter().map(|t| t["template_id"].as_str().unwrap()).collect();
    assert!(tpl_ids.contains(&"impl-and-review"));
    assert!(tpl_ids.contains(&"dual-model-compete"));
    assert!(tpl_ids.contains(&"parallel-fe-be"));

    let saved = d
        .ok(
            "v2.team.templates.save",
            json!({
                "project_id": "proj-default",
                "name": "Neon+Astra Custom",
                "description": "Custom team flow",
                "role_bindings": {
                    "implementer": { "alias": "neon" },
                    "reviewer": { "alias": "astra" }
                },
                "max_review_rounds": 3
            }),
        )
        .await;
    let custom_tpl_id = saved["template"]["template_id"].as_str().unwrap().to_owned();
    assert_eq!(
        d.ok(
            "v2.team.templates.delete",
            json!({ "template_id": custom_tpl_id, "project_id": "proj-default" })
        )
        .await["deleted"],
        true
    );

    // Preview plan parsing from natural language without starting execution.
    let goal = "用 neon 实现 2 个 feature，每完成一个用 astra 审查 (LEAD_TWO_FEATURES)";
    let parsed = d.ok("v2.team.plan.parse", json!({ "project_id": "proj-default", "goal": goal })).await;
    assert_eq!(parsed["preflight_ok"], true, "{parsed}");
    assert_eq!(parsed["role_bindings"]["implementer"]["harness"], "antigravity");
    assert_eq!(parsed["role_bindings"]["reviewer"]["harness"], "codex");
    assert_eq!(parsed["features"].as_array().unwrap().len(), 2);

    // Create and execute full team loop!
    let created = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
    assert_eq!(created["preflight_ok"], true, "{created}");
    let team_id = created["team"]["team_id"].as_str().unwrap().to_owned();

    let detail = d.wait_team_status(&team_id, &["awaiting_integration"]).await;
    let team = &detail["team"];
    let features = team["features"].as_array().unwrap();
    assert_eq!(features.len(), 2);
    // Feature 1 took 2 review rounds (round 1 P1 -> Neon fix -> round 2 PASS).
    assert_eq!(features[0]["feature_id"], "feature-1");
    assert_eq!(features[0]["status"], "passed");
    assert_eq!(features[0]["current_round"], 2);
    assert_eq!(features[0]["latest_review"]["verdict"], "PASS");
    // Feature 2 passed on round 1.
    assert_eq!(features[1]["feature_id"], "feature-2");
    assert_eq!(features[1]["status"], "passed");
    assert_eq!(features[1]["current_round"], 1);

    // Verify persisted Lead tool call journal has all 5 core tool contracts.
    let tool_names: Vec<&str> =
        detail["tool_calls"].as_array().unwrap().iter().map(|tc| tc["tool_name"].as_str().unwrap()).collect();
    for expected in
        ["create_team_plan", "spawn_worker", "send_to_worker", "read_worker_report", "propose_integration"]
    {
        assert!(tool_names.contains(&expected), "missing tool call {expected} in {tool_names:?}");
    }

    // Target branch MUST NOT have moved before explicit user CAS approval!
    assert_eq!(git(&w.alpha, &["rev-parse", "refs/heads/main"]), initial_main_sha);
    assert!(!w.alpha.join("feature-1.txt").exists());
    assert!(!w.alpha.join("feature-2.txt").exists());

    let proposal = &team["integration_proposal"];
    let candidate_sha = proposal["candidate_sha"].as_str().unwrap().to_owned();
    let expected_target_sha = proposal["expected_target_sha"].as_str().unwrap().to_owned();
    assert_eq!(expected_target_sha, initial_main_sha);
    assert!(!proposal["diff_stat"].as_str().unwrap().is_empty());

    // Wrong expected_target_sha MUST be refused!
    let bad_cas = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": "0000000000000000000000000000000000000000"
            }),
        )
        .await
        .unwrap_err();
    assert!(bad_cas.contains("ERR_TARGET_BRANCH_DRIFT"), "{bad_cas}");
    assert_eq!(git(&w.alpha, &["rev-parse", "refs/heads/main"]), initial_main_sha);

    // Valid CAS approval merges cleanly into target branch!
    let merged = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha
            }),
        )
        .await;
    assert_eq!(merged["team"]["status"], "completed");
    assert_eq!(merged["merged_sha"], candidate_sha);
    assert_eq!(git(&w.alpha, &["rev-parse", "refs/heads/main"]), candidate_sha);
    let f1_content = fs::read_to_string(w.alpha.join("feature-1.txt")).unwrap();
    assert!(f1_content.contains("FIXED_V2"), "{f1_content}");
    assert!(w.alpha.join("feature-2.txt").exists());

    // Verify real-time push events included team.updated, team.worker.updated, team.worker.message.
    let mut seen_kinds = std::collections::HashSet::new();
    while let Ok(Ok(Some(LocalResponse { body: Some(ResBody::Event(ev)), .. }))) =
        tokio::time::timeout(Duration::from_millis(100), read_frame(&mut ev_stream)).await
    {
        seen_kinds.insert(ev.kind);
    }
    assert!(seen_kinds.contains("team.updated"), "{seen_kinds:?}");
    assert!(seen_kinds.contains("team.worker.updated"), "{seen_kinds:?}");
    assert!(seen_kinds.contains("team.worker.message"), "{seen_kinds:?}");

    // Test live target branch drift rejection on a second team!
    let created2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 drift_feature，完成后用 astra 审查",
                "features": [{ "feature_id": "drift-f", "title": "Drift Feature" }]
            }),
        )
        .await;
    let team2_id = created2["team"]["team_id"].as_str().unwrap().to_owned();
    let detail2 = d.wait_team_status(&team2_id, &["awaiting_integration"]).await;
    let prop2 = &detail2["team"]["integration_proposal"];
    // Mutate main branch directly to simulate concurrent drift!
    fs::write(w.alpha.join("concurrent.txt"), "external commit\n").unwrap();
    git(&w.alpha, &["add", "concurrent.txt"]);
    git(&w.alpha, &["commit", "-q", "-m", "external drift"]);
    let drift_err = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": team2_id,
                "candidate_sha": prop2["candidate_sha"],
                "expected_target_sha": prop2["expected_target_sha"]
            }),
        )
        .await
        .unwrap_err();
    assert!(drift_err.contains("ERR_TARGET_BRANCH_DRIFT"), "{drift_err}");

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn review_gate_p1_override_p2_pass_and_corrupt_rejection() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. Model claims PASS on round 1 while emitting a P1 -> forced CHANGES_REQUESTED,
    //    Neon fixes it -> round 2 emits P2-only PASS -> passes with P2 preserved!
    let created = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SCENARIO_OVERRIDE_THEN_P2",
                "features": [{ "feature_id": "feature-1", "title": "Override Gate Test" }]
            }),
        )
        .await;
    let tid = created["team"]["team_id"].as_str().unwrap().to_owned();
    let detail = d.wait_team_status(&tid, &["awaiting_integration"]).await;
    let f = &detail["team"]["features"][0];
    assert_eq!(f["status"], "passed");
    assert_eq!(f["current_round"], 2, "P1 must have forced a second round despite claimed PASS: {f}");
    assert_eq!(f["latest_review"]["verdict"], "PASS");
    assert_eq!(f["latest_review"]["findings"][0]["severity"], "P2");

    // Check reviewer messages recorded the override on round 1.
    let rev_worker = detail["workers"].as_array().unwrap().iter().find(|w| w["role"] == "reviewer").unwrap();
    let msgs = d.ok("v2.team.worker.messages", json!({ "worker_id": rev_worker["worker_id"] })).await;
    let joined = msgs.to_string();
    assert!(joined.contains("OVERRIDDEN BY P0/P1 GATE"), "{joined}");

    // 2. Corrupted/non-JSON reviewer response MUST fail (never misclassified as PASS!).
    let bad = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SCENARIO_CORRUPT_REVIEW",
                "features": [{ "feature_id": "feature-bad", "title": "Corrupt Review Test" }]
            }),
        )
        .await;
    let bad_tid = bad["team"]["team_id"].as_str().unwrap().to_owned();
    let bad_detail = d.wait_team_status(&bad_tid, &["failed"]).await;
    assert_eq!(bad_detail["team"]["status"], "failed");
    assert!(
        bad_detail["team"]["error"].as_str().unwrap_or("").contains("ERR_INVALID_REVIEW_REPORT"),
        "{bad_detail}"
    );
    assert_eq!(bad_detail["team"]["features"][0]["status"], "failed");

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn max_review_rounds_cap_pauses_for_user_decision() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. Hits max_review_rounds = 3 -> pauses in awaiting_user -> user chooses continue_one_round -> round 4 passes!
    let created = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SCENARIO_ALWAYS_P1_UNTIL_4",
                "features": [{ "feature_id": "feature-1", "title": "Bounded Loop" }],
                "max_review_rounds": 3
            }),
        )
        .await;
    let tid = created["team"]["team_id"].as_str().unwrap().to_owned();
    let paused = d.wait_team_status(&tid, &["awaiting_user"]).await;
    assert_eq!(paused["team"]["features"][0]["status"], "awaiting_user");
    assert_eq!(paused["team"]["features"][0]["current_round"], 3);
    assert!(
        paused["team"]["error"].as_str().unwrap_or("").contains("ERR_MAX_REVIEW_ROUNDS_REACHED"),
        "{paused}"
    );

    d.ok(
        "v2.team.user_decision",
        json!({
            "team_id": tid,
            "decision": "continue_one_round",
            "note": "One last pass to fix the defect"
        }),
    )
    .await;
    let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
    assert_eq!(done["team"]["features"][0]["status"], "passed");
    assert_eq!(done["team"]["features"][0]["current_round"], 4);

    // 2. Hits max_review_rounds = 2 -> user chooses accept_candidate -> proceeds to awaiting_integration!
    let created2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SCENARIO_ALWAYS_P1",
                "features": [{ "feature_id": "feature-1", "title": "Accept Candidate" }],
                "max_review_rounds": 2
            }),
        )
        .await;
    let tid2 = created2["team"]["team_id"].as_str().unwrap().to_owned();
    d.wait_team_status(&tid2, &["awaiting_user"]).await;
    d.ok("v2.team.user_decision", json!({ "team_id": tid2, "decision": "accept_candidate" })).await;
    let done2 = d.wait_team_status(&tid2, &["awaiting_integration"]).await;
    assert_eq!(done2["team"]["features"][0]["status"], "passed");

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_silent_fallback_on_unauthenticated_and_high_sensitivity() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. Claude (`opus`) is NOT authenticated -> plan.parse & create MUST suspend in awaiting_auth
    //    and NEVER silently swap to neon/astra!
    let parse_unauth = d
        .ok(
            "v2.team.plan.parse",
            json!({
                "project_id": "proj-default",
                "goal": "用 opus 实现 feature，用 astra 审查"
            }),
        )
        .await;
    assert_eq!(parse_unauth["preflight_ok"], false, "{parse_unauth}");
    let missing = parse_unauth["missing_providers"].as_array().unwrap();
    assert!(
        missing.iter().any(|m| m["harness"] == "claude" && m["required_action"] == "login_claude"),
        "{missing:?}"
    );

    let created = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 opus 实现 feature，用 astra 审查"
            }),
        )
        .await;
    assert_eq!(created["preflight_ok"], false);
    assert_eq!(created["team"]["status"], "awaiting_auth");
    assert!(created["workers"].as_array().unwrap().is_empty());
    assert_eq!(created["team"]["role_bindings"]["implementer"]["harness"], "claude");

    // 2. High-sensitivity project requesting Antigravity (`neon`) -> MUST refuse / awaiting_auth
    //    with ERR_STRICT_UNSUPPORTED, NEVER silently downgrade!
    let beta = d
        .ok(
            "v2.project.add",
            json!({
                "repo_path": w.beta,
                "name": "Secret Repo",
                "sensitivity": "high_sensitivity"
            }),
        )
        .await;
    let beta_id = beta["project"]["project_id"].as_str().unwrap().to_owned();
    let strict_create = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": beta_id,
                "goal": "用 neon 实现 feature，用 astra 审查"
            }),
        )
        .await;
    assert_eq!(strict_create["preflight_ok"], false, "{strict_create}");
    assert_eq!(strict_create["team"]["status"], "awaiting_auth");
    let strict_missing = strict_create["team"]["missing_providers"].as_array().unwrap();
    assert!(
        strict_missing.iter().any(|m| m["harness"] == "antigravity"
            && m["reason"].as_str().unwrap_or("").contains("ERR_STRICT_UNSUPPORTED")),
        "{strict_missing:?}"
    );

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn steer_pause_discard_and_daemon_crash_restart_recovery() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. Start a team with a slow implementer so we can steer it mid-run, then see the steer
    //    injected in round 2 fix (with secret token redacted)!
    let created = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "feature-1", "title": "Steer Test" }]
            }),
        )
        .await;
    let tid = created["team"]["team_id"].as_str().unwrap().to_owned();

    // Wait for implementer worker to start running round 1 (`active_graph_id` set) so steer is
    // queued mid-run and deterministically injected into round 2 fix.
    let impl_worker_id = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid })).await;
            if let Some(w) = g["workers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["role"] == "implementer" && w["active_graph_id"].is_string())
            {
                found = Some(w["worker_id"].as_str().unwrap().to_owned());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        found.expect("implementer worker running round 1")
    };

    // Send user steer containing a secret token + marker.
    let steered = d
        .ok(
            "v2.team.worker.steer",
            json!({
                "worker_id": impl_worker_id,
                "message": "Apply STEER_MARKER_ALPHA and never leak sk-ant-api03-secretsecretsecret999"
            }),
        )
        .await;
    let steer_content = steered["message"]["content"].as_str().unwrap();
    assert!(steer_content.contains("STEER_MARKER_ALPHA"), "{steer_content}");
    assert!(!steer_content.contains("secretsecretsecret999"), "secret must be scrubbed: {steer_content}");

    // Wait for team to finish round 1 -> P1 -> round 2 fix (which consumes the steer!) -> PASS -> awaiting_integration.
    let ready = d.wait_team_status(&tid, &["awaiting_integration"]).await;
    let prop = &ready["team"]["integration_proposal"];
    d.ok(
        "v2.team.approve_integration",
        json!({
            "team_id": tid,
            "candidate_sha": prop["candidate_sha"],
            "expected_target_sha": prop["expected_target_sha"]
        }),
    )
    .await;
    let content = fs::read_to_string(w.alpha.join("feature-1.txt")).unwrap();
    assert!(content.contains("GOT_STEER_ALPHA"), "steer must be injected into fix round: {content}");

    // 2. Test pause + discard worktree cleanup (audit records preserved!).
    let created2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "feature-discard", "title": "Discard Test" }]
            }),
        )
        .await;
    let tid2 = created2["team"]["team_id"].as_str().unwrap().to_owned();
    let (wid2, wt_path) = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid2 })).await;
            if let Some(w) = g["workers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["role"] == "implementer" && w["worktree_path"].is_string())
            {
                found = Some((
                    w["worker_id"].as_str().unwrap().to_owned(),
                    PathBuf::from(w["worktree_path"].as_str().unwrap()),
                ));
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        found.expect("implementer with worktree")
    };
    assert!(wt_path.is_dir(), "isolated worktree should exist: {}", wt_path.display());

    let paused_w = d.ok("v2.team.worker.pause", json!({ "worker_id": wid2 })).await;
    assert_eq!(paused_w["worker"]["status"], "paused");

    let discarded =
        d.ok("v2.team.worker.discard", json!({ "worker_id": wid2, "reason": "not needed" })).await;
    assert_eq!(discarded["worker"]["status"], "discarded");
    assert_eq!(discarded["worktree_removed"], true);
    assert!(!wt_path.exists(), "worktree must be cleaned up on disk");
    // Audit messages remain readable after discard!
    let audit_msgs = d.ok("v2.team.worker.messages", json!({ "worker_id": wid2 })).await;
    assert!(!audit_msgs["messages"].as_array().unwrap().is_empty());
    d.ok("v2.team.cancel", json!({ "team_id": tid2 })).await;

    // 3. Test daemon crash & restart recovery from SQLite!
    //    Feature 1 finishes and passes while Feature 2 has SLOW_WORKER; we stop the daemon while
    //    Feature 2 is active/pending, restart a brand-new DaemonState on the same state_dir, and
    //    verify Feature 1 is NOT re-run and the team recovers cleanly!
    let created3 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 2 个 feature，用 astra 审查",
                "features": [
                    { "feature_id": "recover-1", "title": "Recover Feature 1" },
                    { "feature_id": "recover-2", "title": "Recover Feature 2 SLOW_WORKER" }
                ]
            }),
        )
        .await;
    let tid3 = created3["team"]["team_id"].as_str().unwrap().to_owned();
    // Wait until recover-1 has passed and recover-2 is in progress.
    let f1_commit_before_restart = {
        let mut sha = None;
        for _ in 0..300 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid3 })).await;
            let f1 = &g["team"]["features"][0];
            if f1["status"] == "passed" {
                sha = f1["commit_sha"].as_str().map(str::to_owned);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sha.expect("recover-1 passed before restart")
    };
    // Pause recover-2 worker if already spawned, then shut down daemon cleanly to simulate restart.
    {
        let g = d.ok("v2.team.get", json!({ "team_id": tid3 })).await;
        if let Some(w2) = g["workers"].as_array().unwrap().iter().find(|w| w["feature_id"] == "recover-2") {
            let _ = d.call("v2.team.worker.pause", json!({ "worker_id": w2["worker_id"] })).await;
        }
    }
    d.stop().await;

    // Restart daemon on the same state_dir & replica.db — team MUST recover from SQLite!
    let mut d = w.start().await;
    {
        let g = d.ok("v2.team.get", json!({ "team_id": tid3 })).await;
        if let Some(w2) = g["workers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["feature_id"] == "recover-2" && w["status"] == "paused")
        {
            d.ok("v2.team.worker.pause", json!({ "worker_id": w2["worker_id"], "resume": true })).await;
        }
    }
    let after_restart = d.wait_team_status(&tid3, &["awaiting_integration", "awaiting_user"]).await;
    let recovered = if after_restart["team"]["status"] == "awaiting_user" {
        assert!(
            after_restart["team"]["error"].as_str().unwrap_or("").contains("ERR_INTERRUPTED_RECONCILING"),
            "{after_restart}"
        );
        d.ok("v2.team.user_decision", json!({ "team_id": tid3, "decision": "continue_one_round" })).await;
        d.wait_team_status(&tid3, &["awaiting_integration"]).await
    } else {
        after_restart
    };
    assert_eq!(recovered["team"]["features"][0]["status"], "passed");
    assert_eq!(
        recovered["team"]["features"][0]["commit_sha"].as_str(),
        Some(f1_commit_before_restart.as_str()),
        "recover-1 must be preserved from SQLite without duplicate re-execution"
    );
    assert_eq!(recovered["team"]["features"][1]["status"], "passed");

    // 4. Test switching project sensitivity to high_sensitivity while a team is running freezes
    //    subscription workers immediately!
    let created4 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "policy-f", "title": "Policy Freeze" }]
            }),
        )
        .await;
    let tid4 = created4["team"]["team_id"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_millis(200)).await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    let frozen = d.wait_team_status(&tid4, &["paused"]).await;
    assert!(frozen["team"]["error"].as_str().unwrap_or("").contains("ERR_POLICY_CHANGED"), "{frozen}");

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reviewer_readonly_snapshot_and_multi_binding_isolation() {
    let w = World::new();
    let initial_sha = git(&w.alpha, &["rev-parse", "HEAD"]);
    let mut d1 = w.start_as("acct-alpha", "w1", "d1.sock", "rep1.db", true).await;

    // 1. Reviewer attempts to mutate files (`evil_reviewer_mutation.txt` & `where.txt`) ->
    //    M1Engine ReadOnlySnapshot rejects the write AND neither main repo nor implementer worktree is touched!
    let created = d1
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查 SCENARIO_READONLY_ATTACK",
                "features": [{ "feature_id": "feature-ro", "title": "ReadOnly Guard" }]
            }),
        )
        .await;
    let tid = created["team"]["team_id"].as_str().unwrap().to_owned();
    let detail = d1.wait_team_status(&tid, &["failed"]).await;
    assert_eq!(detail["team"]["status"], "failed");
    assert_eq!(git(&w.alpha, &["rev-parse", "HEAD"]), initial_sha);
    assert!(!w.alpha.join("evil_reviewer_mutation.txt").exists());
    assert_eq!(fs::read_to_string(w.alpha.join("where.txt")).unwrap(), "alpha\n");
    if let Some(impl_w) = detail["workers"].as_array().unwrap().iter().find(|w| w["role"] == "implementer")
        && let Some(wt) = impl_w["worktree_path"].as_str()
    {
        assert!(!Path::new(wt).join("evil_reviewer_mutation.txt").exists());
        assert_eq!(fs::read_to_string(Path::new(wt).join("where.txt")).unwrap(), "alpha\n");
    }

    // Save a custom template in binding 1.
    d1.ok(
        "v2.team.templates.save",
        json!({
            "project_id": "proj-default",
            "name": "Only In Account Alpha",
            "role_bindings": { "implementer": { "alias": "neon" } }
        }),
    )
    .await;

    // 2. Start a second daemon with a different RoleBinding under the SAME state_root!
    let mut d2 = w.start_as("acct-beta", "w1", "d2.sock", "rep2.db", true).await;
    let teams_b = d2.ok("v2.team.list", json!({})).await;
    assert_eq!(teams_b["teams"].as_array().unwrap().len(), 0, "binding B must not see binding A teams");
    let tpls_b = d2.ok("v2.team.templates.list", json!({ "project_id": "proj-default" })).await;
    assert!(
        !tpls_b["templates"].as_array().unwrap().iter().any(|t| t["name"] == "Only In Account Alpha"),
        "binding B must not see binding A custom templates"
    );

    d2.stop().await;
    d1.stop().await;
}
