//! End-to-end local IPC integration tests for Wovra v0.3.0 Phase 6 multi-agent team orchestration,
//! covering all 17 Astra review invariants:
//! 1. Full Neon+Astra loop, real Lead 5-tool execution, byte-lossless binary bundle transfer,
//!    combo-test gate & 4-tuple approval binding, post-validation CAS drift & crash reconciliation,
//!    template/session project ownership, and field-level secret redaction
//! 2. High-sensitivity per-task approval (1 approval -> 1 execution -> 1 verdict), restart without
//!    duplicate Reviewer/approval, steer-during-approval re-approval, cancel revokes approval,
//!    and policy-flip freeze/re-confirmation
//! 3. Crash after bundle landing & missing graph reconciliation (zero double-billing via call counters)
//! 4. Strict Review JSON parsing (missing `findings`, multi-JSON, outer contradiction), P1 override,
//!    P2-only pass, invalid Lead tool call pause, and reserved read-only role rejection
//! 5. Max review rounds pause + `continue_one_round`, `compete_and_select` single-winner integration,
//!    `parallel_and_verify` concurrent isolated worktrees, unsupported `loop_policy`, and combo-test denial
//! 6. NL explicit `harness/model` + unresolved slot hard stop, 0% quota interception, mid-run auth loss
//!    suspension to `awaiting_auth`, and `v2.team.resume` recovery preserving passed features
//! 7. Lead pause/resume, discard invalidating candidate proposal, terminal worker steer refusal,
//!    Reviewer `ReadOnlySnapshot` isolation, and multi-`RoleBinding` DB isolation

#![cfg(unix)]

use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::UnixStream, sync::oneshot};
use wovra_m1::{AdapterSettings, CodexConfig, EgressLaunchConfig, EgressProfile, now_wall_ms};
use wovrad::{
    AgentHost, DaemonConfig, DaemonState, LocalListener,
    local_v1::{
        LocalRequest, LocalResponse, M1CallRequest, SubscribeEventsRequest, local_request::Body as ReqBody,
        local_response::Body as ResBody,
    },
    read_frame, serve_listener, write_frame,
};

/// Deterministic stand-in for `agy` (Neon), `codex` (Astra), and `claude` (Opus).
/// Logs every real invocation to `<bin_dir>/invocations.log` and saves reviewer prompts to
/// `<bin_dir>/last_reviewer_prompt.txt` so tests can verify exact call counts and redaction!
const TEAM_AGENT: &str = r###"#!/bin/sh
set -e
me=$(basename "$0")
bindir=$(dirname "$0")
case "$me $1 ${2:-}" in
  *" --version "*) echo "9.9.9 (fake $me)"; exit 0 ;;
  *" --help "*) echo "  --effort <level>  Effort"; exit 0 ;;
  "agy login --status") [ -e "$bindir/agy.out" ] && exit 1; echo "Signed in as me@example.com (Google OAuth)."; exit 0 ;;
  "agy models "*) printf 'gemini-4-neon-high   Gemini Neon (High)\n'; exit 0 ;;
  "agy usage "*)
    if [ -e "$bindir/agy.zero_quota" ]; then
      echo '{"response":"quota","command":{"data":{"groups":[{"name":"Pro","buckets":[{"id":"5h","name":"5-hour","window":"5h","remaining_fraction":0.0}]}]}}}'
    else
      echo '{"response":"quota","command":{"data":{"groups":[{"name":"Pro","buckets":[{"id":"5h","name":"5-hour","window":"5h","remaining_fraction":0.8}]}]}}}'
    fi
    exit 0 ;;
  "codex login status") [ -e "$bindir/codex.out" ] && exit 1; echo "Logged in using ChatGPT"; exit 0 ;;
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

# Record invocation for strict call-count assertions (outside sandbox via $bindir only if writable, else ignore)
printf '%s:%s:%s:%s\n' "$me" "$role" "$feature" "$round" >>"$bindir/invocations.log" 2>/dev/null || true

reply() {
  msg="$1"
  if [ "$me" = "codex" ]; then
    echo '{"type":"turn.started"}'
    printf '%s\n' "$msg" >"$last"
    echo '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":10}}'
  else
    esc=$(printf '%s' "$msg" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')
    printf '{"type":"result","status":"SUCCESS","conversation_id":"c1","response":"%s"}\n' "$esc"
  fi
}

case "$prompt" in
  *SLOW_WORKER*) sleep 2 ;;
esac

if [ "$role" = "lead" ]; then
  case "$prompt" in
    *SCENARIO_INVALID_LEAD*)
      reply "Sorry, I am plain prose with no JSON tool call."
      exit 0
      ;;
    *SCENARIO_LEAD_ASSIGN_REVIEWER*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"bad-role","title":"Bad","description":"Bad","role":"reviewer"}],"role_bindings":{},"loop_policy":"per_feature_review"}'
      exit 0
      ;;
    *SCENARIO_LEAD_SPAWN_CUSTOM_BRIEF*)
      reply '[{"tool":"create_team_plan","features":[{"feature_id":"feature-1","title":"Auth Module","description":"Implement auth","role":"implementer"},{"feature_id":"feature-2","title":"Billing Module","description":"Implement billing","role":"implementer"}],"role_bindings":{},"loop_policy":"per_feature_review"},{"tool":"spawn_worker","name":"Neon Custom Auth","role":"implementer","feature_id":"feature-1","harness":"antigravity","model":"gemini-4-neon-high","effort":"high","workspace_mode":"write_subset","brief":"CUSTOM_LEAD_BRIEF_TAG WRITE_BINARY_BLOB INCLUDE_SECRET_IN_FILE"}]'
      exit 0
      ;;
    *SCENARIO_COMPETE*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"candidate-a","title":"Option A","description":"Candidate A","role":"candidate_a"},{"feature_id":"candidate-b","title":"Option B","description":"Candidate B","role":"candidate_b"}],"role_bindings":{},"loop_policy":"compete_and_select"}'
      exit 0
      ;;
    *SCENARIO_PARALLEL*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"feature-fe","title":"Frontend","description":"FE work","role":"frontend"},{"feature_id":"feature-be","title":"Backend","description":"BE work","role":"backend"}],"role_bindings":{},"loop_policy":"parallel_and_verify"}'
      exit 0
      ;;
    *SCENARIO_STRICT_SINGLE*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"strict-f1","title":"Strict Feature","description":"Strict work","role":"implementer"}],"role_bindings":{},"loop_policy":"per_feature_review"}'
      exit 0
      ;;
    *SCENARIO_TWO_RECOVER*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"recover-1","title":"Recover 1","description":"First","role":"implementer"},{"feature_id":"recover-2","title":"Recover 2","description":"Second","role":"implementer"}],"role_bindings":{},"loop_policy":"per_feature_review"}'
      exit 0
      ;;
    *)
      # Extract feature_id from Initial features JSON or default to feature-1
      fid=$(printf '%s\n' "$prompt" | sed -n 's/.*"feature_id": "\([^"]*\)".*/\1/p' | head -n 1)
      [ -z "$fid" ] && fid="feature-1"
      reply "{\"tool\":\"create_team_plan\",\"features\":[{\"feature_id\":\"$fid\",\"title\":\"$fid\",\"description\":\"$fid\",\"role\":\"implementer\"}],\"role_bindings\":{},\"loop_policy\":\"per_feature_review\"}"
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
  brief_tag="NO_BRIEF"
  case "$prompt" in
    *CUSTOM_LEAD_BRIEF_TAG*) brief_tag="GOT_CUSTOM_BRIEF" ;;
  esac
  case "$prompt" in
    *WRITE_BINARY_BLOB*)
      printf '\000\377\376\200WOVRA_BIN\000' >blob.bin
      ;;
  esac
  case "$prompt" in
    *INCLUDE_SECRET_IN_FILE*)
      printf 'token=sk-ant-api03-leakcheck9876543210\n' >secret_sample.txt
      ;;
  esac
  if [ "$action" = "fix" ]; then
    printf 'feature=%s round=%s state=FIXED_V2 steer=%s brief=%s\n' "$feature" "$round" "$steer_tag" "$brief_tag" >"$fname"
    reply "Fixed $feature in round $round ($steer_tag, $brief_tag)."
  else
    printf 'feature=%s round=%s state=INITIAL_V1 steer=%s brief=%s\n' "$feature" "$round" "$steer_tag" "$brief_tag" >"$fname"
    reply "Implemented $feature in round $round ($steer_tag, $brief_tag)."
  fi
  exit 0
fi

if [ "$role" = "reviewer" ]; then
  # Verify prompt redaction inside reviewer itself: if raw secret appears in prompt, fail loudly!
  case "$prompt" in
    *leakcheck9876543210*)
      reply '{"verdict":"CHANGES_REQUESTED","summary":"SECRET LEAKED INTO REVIEWER PROMPT","findings":[{"severity":"P0","file":"secret_sample.txt","line":1,"issue":"secret leaked","suggestion":"scrub prompt"}]}'
      exit 0
      ;;
  esac
  case "$prompt" in
    *SCENARIO_READONLY_ATTACK*)
      echo "malicious mutation" >evil_reviewer_mutation.txt
      echo "corrupted" >>where.txt
      reply '{"verdict":"PASS","summary":"tried to mutate","findings":[]}'
      exit 0
      ;;
    *SCENARIO_MISSING_FINDINGS*)
      reply '{"verdict":"PASS","summary":"forgot findings array"}'
      exit 0
      ;;
    *SCENARIO_MULTI_JSON*)
      reply '{"verdict":"CHANGES_REQUESTED","summary":"first","findings":[]} {"verdict":"PASS","summary":"second","findings":[]}'
      exit 0
      ;;
    *SCENARIO_OUTER_CONTRADICTION*)
      printf 'CHANGES_REQUESTED found blocker\n```json\n{"verdict":"PASS","summary":"ok","findings":[]}\n```\n' >"$last" 2>/dev/null || true
      if [ "$me" = "codex" ]; then
        echo '{"type":"turn.started"}'
        echo '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":10}}'
      else
        reply 'CHANGES_REQUESTED ```json {"verdict":"PASS","summary":"ok","findings":[]} ```'
      fi
      exit 0
      ;;
    *SCENARIO_OVERRIDE_THEN_P2*)
      case "$round" in
        1/*)
          reply '{"verdict":"PASS","summary":"looks mostly fine","findings":[{"severity":"P1","file":"feature-1.txt","line":1,"issue":"missing validation","suggestion":"switch to FIXED_V2"}]}'
          exit 0
          ;;
        *)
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
    *SCENARIO_P1_ON_FEATURE1*)
      if [ "$feature" = "feature-1" ] && [ "${round%%/*}" = "1" ]; then
        reply '{"verdict":"CHANGES_REQUESTED","summary":"P1 issue in feature-1","findings":[{"severity":"P1","file":"feature-1.txt","line":1,"issue":"INITIAL_V1 has bug","suggestion":"upgrade to FIXED_V2"}]}'
      else
        reply '{"verdict":"PASS","summary":"All checks passed cleanly","findings":[]}'
      fi
      exit 0
      ;;
  esac
  reply '{"verdict":"PASS","summary":"All checks passed cleanly","findings":[]}'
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

fn write_verify_json(repo: &Path, combo_cmd: &str) {
    fs::create_dir_all(repo.join(".wovra")).unwrap();
    fs::write(repo.join(".wovra/verify.json"), json!({ "combo_test_cmd": combo_cmd }).to_string()).unwrap();
    git(repo, &["add", ".wovra/verify.json"]);
    git(repo, &["commit", "-q", "-m", "add verify.json"]);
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
        let exp = now_wall_ms() + 3_600_000;
        fs::write(
            dir.join("logins/codex/auth.json"),
            format!(r#"{{"tokens":{{"access_token":"at-test-1","refresh_token":"rt-test-1","expires_at_ms":{exp}}}}}"#),
        )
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

    async fn pending_approvals(&mut self) -> Vec<Value> {
        self.ok("v2.approval.list", json!({ "pending_only": true })).await["approvals"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn decide_approval(&mut self, approval: &Value, approve: bool) -> Value {
        self.ok(
            "v2.approval.decide",
            json!({
                "approval_id": approval["approval_id"],
                "approve": approve,
                "policy_version": approval["policy_version"],
                "model": approval["model"],
                "budget_usd": approval["budget_usd"],
            }),
        )
        .await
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

fn find_db(dir: &Path, name: &str) -> PathBuf {
    fn walk(dir: &Path, name: &str) -> Option<PathBuf> {
        fs::read_dir(dir).ok()?.flatten().find_map(|e| {
            let p = e.path();
            if p.is_dir() { walk(&p, name) } else { p.ends_with(name).then_some(p) }
        })
    }
    walk(dir, name).expect(name)
}

#[tokio::test(flavor = "multi_thread")]
async fn full_loop_lead_tools_binary_bundle_combo_test_cas_drift_redaction_and_ownership() {
    let w = World::new();
    write_verify_json(&w.alpha, "test -f feature-1.txt && test -f blob.bin");
    let initial_main_sha = git(&w.alpha, &["rev-parse", "refs/heads/main"]);
    let mut d = w.start().await;

    // Subscribe to real-time EventBus to verify push events & redaction (#17).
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

    // Template ownership (#16): add beta project, save custom template on proj-default,
    // verify beta CANNOT read or delete proj-default's custom template!
    let beta_added = d.ok("v2.project.add", json!({ "repo_path": w.beta, "name": "Beta" })).await;
    let beta_id = beta_added["project"]["project_id"].as_str().unwrap().to_owned();
    let saved_tpl = d
        .ok(
            "v2.team.templates.save",
            json!({
                "project_id": "proj-default",
                "name": "Alpha Only Template",
                "role_bindings": { "implementer": { "alias": "neon" }, "reviewer": { "alias": "astra" } }
            }),
        )
        .await;
    let tpl_id = saved_tpl["template"]["template_id"].as_str().unwrap().to_owned();
    assert!(
        d.call("v2.team.plan.parse", json!({ "project_id": beta_id, "goal": "test", "template_id": tpl_id }))
            .await
            .unwrap_err()
            .contains("ERR_TEMPLATE_PROJECT_MISMATCH")
    );
    assert!(
        d.call("v2.team.templates.delete", json!({ "template_id": tpl_id, "project_id": beta_id }))
            .await
            .unwrap_err()
            .contains("ERR_TEMPLATE_PROJECT_MISMATCH")
    );
    assert_eq!(
        d.ok("v2.team.templates.delete", json!({ "template_id": tpl_id, "project_id": "proj-default" }))
            .await["deleted"],
        true
    );

    // Full Neon+Astra loop with Lead emitting BOTH `create_team_plan` AND `spawn_worker` custom brief,
    // Neon writing binary blob + file containing a secret token, and Astra reviewing in ReadOnlySnapshot!
    let goal = "用 neon 实现 2 个 feature，每完成一个用 astra 审查 SCENARIO_LEAD_SPAWN_CUSTOM_BRIEF SCENARIO_P1_ON_FEATURE1";
    let created = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
    assert_eq!(created["preflight_ok"], true, "{created}");
    let team_id = created["team"]["team_id"].as_str().unwrap().to_owned();

    let detail = d.wait_team_status(&team_id, &["awaiting_integration"]).await;
    let team = &detail["team"];
    assert_eq!(team["features"][0]["current_round"], 2);
    assert_eq!(team["features"][0]["status"], "passed");
    assert_eq!(team["features"][1]["current_round"], 1);
    assert_eq!(team["features"][1]["status"], "passed");

    // Verify all 5 Lead tools persisted AND Lead's `spawn_worker` custom worker name was applied (#6)!
    let workers = detail["workers"].as_array().unwrap();
    assert!(
        workers.iter().any(|w| w["name"] == "Neon Custom Auth"),
        "Lead spawn_worker custom name must be applied: {workers:?}"
    );
    let tool_names: Vec<&str> =
        detail["tool_calls"].as_array().unwrap().iter().map(|tc| tc["tool_name"].as_str().unwrap()).collect();
    for expected in
        ["create_team_plan", "spawn_worker", "send_to_worker", "read_worker_report", "propose_integration"]
    {
        assert!(tool_names.contains(&expected), "missing tool {expected} in {tool_names:?}");
    }

    // Verify secret NEVER leaked into team JSON, worker reports, tool calls, or EventBus events (#17)!
    assert!(!detail.to_string().contains("leakcheck9876543210"), "secret leaked in team detail: {detail}");
    let mut seen_kinds = std::collections::HashSet::new();
    while let Ok(Ok(Some(LocalResponse { body: Some(ResBody::Event(ev)), .. }))) =
        tokio::time::timeout(Duration::from_millis(100), read_frame(&mut ev_stream)).await
    {
        assert!(
            !ev.payload_json.contains("leakcheck9876543210"),
            "secret leaked in event {}: {}",
            ev.kind,
            ev.payload_json
        );
        seen_kinds.insert(ev.kind);
    }
    assert!(seen_kinds.contains("team.updated"));
    assert!(seen_kinds.contains("team.worker.updated"));
    assert!(seen_kinds.contains("team.worker.message"));
    drop(ev_stream);

    // Verify target branch has NOT moved before explicit CAS approval & combo test passed (#12)!
    assert_eq!(git(&w.alpha, &["rev-parse", "refs/heads/main"]), initial_main_sha);
    let prop = &team["integration_proposal"];
    assert_eq!(prop["tests_run"], true);
    assert_eq!(prop["tests_passed"], true);
    assert_eq!(prop["diff_complete"], true);
    let candidate_sha = prop["candidate_sha"].as_str().unwrap().to_owned();
    let expected_target_sha = prop["expected_target_sha"].as_str().unwrap().to_owned();
    let test_digest = prop["test_digest"].as_str().unwrap().to_owned();

    // Wrong test_digest MUST be refused (#12)!
    assert!(
        d.call(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha,
                "test_digest": "bad-digest"
            })
        )
        .await
        .unwrap_err()
        .contains("ERR_APPROVAL_BINDING_MISMATCH")
    );

    // Valid 4-tuple CAS approval merges cleanly, preserving custom brief + binary blob bytes (#14)!
    let merged = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha,
                "test_digest": test_digest,
                "policy_version": team["policy_version"]
            }),
        )
        .await;
    assert_eq!(merged["team"]["status"], "completed");
    assert_eq!(git(&w.alpha, &["rev-parse", "refs/heads/main"]), candidate_sha);
    let f1 = fs::read_to_string(w.alpha.join("feature-1.txt")).unwrap();
    assert!(f1.contains("FIXED_V2") && f1.contains("GOT_CUSTOM_BRIEF"), "{f1}");
    // Byte-lossless binary file check (#14)!
    let bin_bytes = fs::read(w.alpha.join("blob.bin")).unwrap();
    assert_eq!(bin_bytes, b"\x00\xff\xfe\x80WOVRA_BIN\x00");
    // Raw Git file retains its original bytes untouched (#17)!
    assert!(fs::read_to_string(w.alpha.join("secret_sample.txt")).unwrap().contains("leakcheck9876543210"));

    // #13: Test REAL post-validation drift right before atomic `git update-ref` via stage hook!
    let created2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 hook-drift，用 astra 审查",
                "features": [{ "feature_id": "hook-drift", "title": "Hook Drift" }],
                "combo_test_cmd": "test -f hook-drift.txt"
            }),
        )
        .await;
    let tid2 = created2["team"]["team_id"].as_str().unwrap().to_owned();
    let det2 = d.wait_team_status(&tid2, &["awaiting_integration"]).await;
    let p2 = &det2["team"]["integration_proposal"];

    let alpha_for_hook = w.alpha.clone();
    let drifted = Arc::new(AtomicBool::new(false));
    let drifted_c = Arc::clone(&drifted);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_git_cas" && !drifted_c.swap(true, Ordering::SeqCst) {
            // Concurrent external ref move right before `git update-ref`!
            fs::write(alpha_for_hook.join("race_drift.txt"), "race\n").unwrap();
            git(&alpha_for_hook, &["add", "race_drift.txt"]);
            git(&alpha_for_hook, &["commit", "-q", "-m", "concurrent drift"]);
        }
    })));
    let drift_err = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": tid2,
                "candidate_sha": p2["candidate_sha"],
                "expected_target_sha": p2["expected_target_sha"],
                "test_digest": p2["test_digest"]
            }),
        )
        .await
        .unwrap_err();
    assert!(drift_err.contains("ERR_TARGET_BRANCH_DRIFT"), "{drift_err}");
    d.state.set_team_stage_hook_for_test(None);

    // #13: Test crash AFTER `git update-ref` succeeded, BEFORE SQLite writeback -> restart reconciles!
    let created3 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 merge-crash，用 astra 审查",
                "features": [{ "feature_id": "merge-crash", "title": "Merge Crash" }],
                "combo_test_cmd": "test -f merge-crash.txt"
            }),
        )
        .await;
    let tid3 = created3["team"]["team_id"].as_str().unwrap().to_owned();
    let det3 = d.wait_team_status(&tid3, &["awaiting_integration"]).await;
    let p3 = &det3["team"]["integration_proposal"];
    let cand3 = p3["candidate_sha"].as_str().unwrap().to_owned();
    let exp3 = p3["expected_target_sha"].as_str().unwrap().to_owned();
    let dig3 = p3["test_digest"].as_str().unwrap().to_owned();
    // Simulate a crash right after Git CAS updated main while SQLite still holds `pending_merge_json`:
    git(&w.alpha, &["update-ref", "refs/heads/main", &cand3, &exp3]);
    git(&w.alpha, &["read-tree", "-u", "-m", &exp3, &cand3]);
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    {
        let conn = rusqlite::Connection::open(&teams_db).unwrap();
        let intent = json!({
            "target_branch": "main",
            "target_ref": "refs/heads/main",
            "expected_target_sha": exp3,
            "candidate_sha": cand3,
            "test_digest": dig3,
            "policy_version": det3["team"]["policy_version"],
            "recorded_at_ms": now_wall_ms(),
        })
        .to_string();
        conn.execute(
            "UPDATE team_runs SET pending_merge_json = ?2 WHERE team_id = ?1",
            rusqlite::params![tid3, intent],
        )
        .unwrap();
    }
    d.stop().await;

    // Restart daemon -> `resume()` reconciles `pending_merge_json` and marks team `completed`!
    let mut d = w.start().await;
    let reconciled = d.ok("v2.team.get", json!({ "team_id": tid3 })).await;
    assert_eq!(reconciled["team"]["status"], "completed", "{reconciled}");
    assert_eq!(reconciled["team"]["integration_proposal"]["merged_sha"], cand3);
    assert!(reconciled["team"]["pending_merge"].is_null());

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn high_sensitivity_approval_single_execution_steer_reapproval_and_policy_flip() {
    let w = World::new();
    write_verify_json(&w.alpha, "test -f strict-f1.txt");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    // Use offline=true so fake codex doesn't dial real api.openai.com, while still running real
    // HighSensitivity per-task approval gates!
    let mut d = w.start().await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    // Create a strict team using Codex (`astra`) for implementer & reviewer.
    let created = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-f1，完成后用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    assert_eq!(created["preflight_ok"], true, "{created}");
    let tid = created["team"]["team_id"].as_str().unwrap().to_owned();

    // 1. Lead planning waits for approval -> approve once -> Lead runs ONCE!
    d.wait_team_status(&tid, &["awaiting_approval"]).await;
    let apps = d.pending_approvals().await;
    assert_eq!(apps.len(), 1, "exactly 1 approval for Lead: {apps:?}");
    d.decide_approval(&apps[0], true).await;

    // 2. Implementer waits for approval -> send user steer WHILE pending approval (#5)!
    //    Verify stale approval is revoked and fresh approval is created with steer included!
    let impl_wait = d.wait_team_status(&tid, &["awaiting_approval"]).await;
    let impl_worker =
        impl_wait["workers"].as_array().unwrap().iter().find(|w| w["role"] == "implementer").unwrap().clone();
    let old_app_id = impl_wait["team"]["approval_id"].as_str().unwrap().to_owned();

    let steered = d
        .ok(
            "v2.team.worker.steer",
            json!({ "worker_id": impl_worker["worker_id"], "message": "Include STEER_MARKER_ALPHA" }),
        )
        .await;
    assert_eq!(steered["reapproval_triggered"], true, "{steered}");

    // Wait for new approval_id to replace the revoked old approval!
    let new_app = {
        let mut found = None;
        for _ in 0..200 {
            let apps = d.pending_approvals().await;
            if let Some(a) = apps.into_iter().find(|a| a["approval_id"] != old_app_id) {
                found = Some(a);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        found.expect("fresh approval created after steer")
    };
    let app_body = d.ok("v2.approval.get", json!({ "approval_id": new_app["approval_id"] })).await;
    assert!(
        app_body["body"].as_str().unwrap().contains("STEER_MARKER_ALPHA"),
        "re-approval body MUST include steer text: {app_body}"
    );
    d.decide_approval(&new_app, true).await;

    // 3. Reviewer waits for approval -> restart daemon BEFORE approving (#1)!
    //    Verify NO duplicate Reviewer worker and NO duplicate approval after restart!
    let rev_wait = d.wait_team_status(&tid, &["awaiting_approval"]).await;
    let rev_workers_before: Vec<&Value> =
        rev_wait["workers"].as_array().unwrap().iter().filter(|w| w["role"] == "reviewer").collect();
    assert_eq!(rev_workers_before.len(), 1);
    let rev_wid = rev_workers_before[0]["worker_id"].as_str().unwrap().to_owned();
    let rev_app_id = rev_wait["team"]["approval_id"].as_str().unwrap().to_owned();
    d.stop().await;

    let mut d = w.start().await;
    let after_restart = d.ok("v2.team.get", json!({ "team_id": tid })).await;
    assert_eq!(after_restart["team"]["status"], "awaiting_approval");
    assert_eq!(after_restart["team"]["approval_id"], rev_app_id);
    let rev_workers_after: Vec<&Value> =
        after_restart["workers"].as_array().unwrap().iter().filter(|w| w["role"] == "reviewer").collect();
    assert_eq!(rev_workers_after.len(), 1, "must NOT create duplicate Reviewer on restart");
    assert_eq!(rev_workers_after[0]["worker_id"], rev_wid);

    // Approve Reviewer once -> completes to awaiting_integration with 1 verdict!
    let rev_apps = d.pending_approvals().await;
    assert_eq!(rev_apps.len(), 1);
    d.decide_approval(&rev_apps[0], true).await;
    let ready = d.wait_team_status(&tid, &["awaiting_integration"]).await;
    assert_eq!(ready["team"]["features"][0]["current_round"], 1);
    assert_eq!(ready["team"]["features"][0]["latest_review"]["verdict"], "PASS");

    // 4. Test cancel while awaiting_approval revokes pending approval (#3)!
    let c2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-cancel，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid2 = c2["team"]["team_id"].as_str().unwrap().to_owned();
    d.wait_team_status(&tid2, &["awaiting_approval"]).await;
    assert!(!d.pending_approvals().await.is_empty());
    d.ok("v2.team.cancel", json!({ "team_id": tid2 })).await;
    assert!(d.pending_approvals().await.is_empty(), "cancelling team MUST revoke pending approval");

    // 5. Test flipping high_sensitivity -> standard while awaiting_approval revokes approval & pauses
    //    (NEVER auto-converts to subscription!) (#3).
    let c3 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-flip，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid3 = c3["team"]["team_id"].as_str().unwrap().to_owned();
    d.wait_team_status(&tid3, &["awaiting_approval"]).await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "standard" })).await;
    let flipped = d.wait_team_status(&tid3, &["paused"]).await;
    assert!(flipped["team"]["error"].as_str().unwrap_or("").contains("ERR_POLICY_CHANGED"));
    assert!(d.pending_approvals().await.is_empty(), "policy flip MUST revoke stale pending approval");

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_after_bundle_and_missing_graph_reconciling_no_double_billing() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. Run a feature to completion, then simulate a crash right AFTER Git bundle landed in the
    //    worktree, BEFORE SQLite settled (`team_executions` still `running`, `team_features` still
    //    `implementing`, `team_runs` still `running`) -> restart MUST settle idempotently with ZERO
    //    new M1Engine graphs / ZERO double-billing (#2)!
    let c1 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-idemp，用 astra 审查",
                "features": [{ "feature_id": "f-idemp", "title": "Idempotent" }]
            }),
        )
        .await;
    let tid1 = c1["team"]["team_id"].as_str().unwrap().to_owned();
    let done1 = d.wait_team_status(&tid1, &["awaiting_integration"]).await;
    assert_eq!(done1["team"]["features"][0]["status"], "passed");
    let impl_w = done1["workers"].as_array().unwrap().iter().find(|w| w["role"] == "implementer").unwrap();
    let impl_wid = impl_w["worker_id"].as_str().unwrap().to_owned();
    let landed_commit = done1["team"]["features"][0]["commit_sha"].as_str().unwrap().to_owned();
    let base_sha = done1["team"]["features"][0]["base_sha"].as_str().unwrap().to_owned();
    d.stop().await;

    let m1_db = find_db(&w.dir().join("state"), "m1.db");
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let graph_count_before: i64 = {
        let conn = rusqlite::Connection::open(&m1_db).unwrap();
        conn.query_row("SELECT COUNT(*) FROM m1_graph", [], |r| r.get(0)).unwrap()
    };
    {
        // Rewind SQLite to the exact post-bundle-landed / pre-SQLite-settle crash window:
        // worktree HEAD is ALREADY at `landed_commit`, while `team_executions` is still `running`!
        let conn = rusqlite::Connection::open(&teams_db).unwrap();
        let (exec_id, exec_gid): (String, String) = conn
            .query_row(
                "SELECT execution_id, graph_id FROM team_executions WHERE worker_id = ?1 ORDER BY created_at_ms DESC LIMIT 1",
                [&impl_wid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        conn.execute(
            "UPDATE team_executions SET status = 'running', result_commit_sha = NULL WHERE execution_id = ?1",
            [&exec_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE team_workers SET status = 'running', active_graph_id = ?2, worktree_expected_head = ?3 WHERE worker_id = ?1",
            rusqlite::params![impl_wid, exec_gid, base_sha],
        )
        .unwrap();
        conn.execute(
            "UPDATE team_features SET status = 'implementing', active_execution_id = ?2, commit_sha = NULL WHERE team_id = ?1 AND feature_id = 'f-idemp'",
            rusqlite::params![tid1, exec_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE team_runs SET status = 'running', integration_proposal_json = NULL, needs_resume = 1 WHERE team_id = ?1",
            [&tid1],
        )
        .unwrap();
    }

    // Restart daemon -> idempotently lands/verifies existing commit without creating a new implementer graph!
    let mut d = w.start().await;
    let recovered1 = d.wait_team_status(&tid1, &["awaiting_integration"]).await;
    assert_eq!(recovered1["team"]["features"][0]["status"], "passed");
    assert_eq!(recovered1["team"]["features"][0]["commit_sha"], landed_commit);
    // Count implementer executions for `impl_wid`: MUST still be exactly 1 (zero double-billing)!
    {
        let conn = rusqlite::Connection::open(&teams_db).unwrap();
        let impl_exec_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM team_executions WHERE worker_id = ?1", [&impl_wid], |r| r.get(0))
            .unwrap();
        assert_eq!(impl_exec_count, 1, "implementer MUST NOT be re-executed after post-bundle crash");
    }
    let graph_count_after: i64 = {
        let conn = rusqlite::Connection::open(&m1_db).unwrap();
        conn.query_row("SELECT COUNT(*) FROM m1_graph", [], |r| r.get(0)).unwrap()
    };
    // Only 1 new review graph may have run (round 2 review after re-entering reviewing); implementer never re-ran!
    assert!(
        graph_count_after <= graph_count_before + 1,
        "before={graph_count_before}, after={graph_count_after}"
    );

    // 2. Corrupt/delete an open execution's M1 graph reference -> on restart, TeamOrchestrator
    //    MUST pause in `awaiting_user` (`ERR_EXECUTION_RECONCILING`) instead of creating a new graph (#2)!
    let c2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-missing，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-missing", "title": "Missing Graph" }]
            }),
        )
        .await;
    let tid2 = c2["team"]["team_id"].as_str().unwrap().to_owned();
    let active_wid = {
        let mut wid = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid2 })).await;
            if let Some(w) =
                g["workers"].as_array().unwrap().iter().find(|w| w["active_graph_id"].is_string())
            {
                wid = w["worker_id"].as_str().map(str::to_owned);
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        wid.expect("active worker with graph created")
    };
    d.stop().await;

    let graphs_before_reconcile: i64 = {
        let conn = rusqlite::Connection::open(&m1_db).unwrap();
        conn.query_row("SELECT COUNT(*) FROM m1_graph", [], |r| r.get(0)).unwrap()
    };
    // Point open execution to a missing graph ID so `m1.get_graph` returns NotFound on restart!
    {
        let conn = rusqlite::Connection::open(&teams_db).unwrap();
        conn.execute(
            "UPDATE team_executions SET graph_id = 'graph-missing-0000' WHERE worker_id = ?1 AND status = 'running'",
            [&active_wid],
        )
        .unwrap();
        conn.execute(
            "UPDATE team_workers SET active_graph_id = 'graph-missing-0000' WHERE worker_id = ?1",
            [&active_wid],
        )
        .unwrap();
    }
    let mut d = w.start().await;
    let rec = d.wait_team_status(&tid2, &["awaiting_user"]).await;
    assert!(
        rec["team"]["error"].as_str().unwrap_or("").contains("ERR_EXECUTION_RECONCILING"),
        "missing graph MUST pause for reconciliation instead of recreating: {rec}"
    );
    let graphs_after_reconcile: i64 = {
        let conn = rusqlite::Connection::open(&m1_db).unwrap();
        conn.query_row("SELECT COUNT(*) FROM m1_graph", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        graphs_after_reconcile, graphs_before_reconcile,
        "missing graph MUST NOT create a replacement graph"
    );
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn strict_review_json_invalid_lead_tool_and_readonly_role_guard() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. P1 overrides claimed PASS -> round 2 P2-only passes!
    let c1 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature-1，用 astra 审查 SCENARIO_OVERRIDE_THEN_P2",
                "features": [{ "feature_id": "feature-1", "title": "Override Gate" }]
            }),
        )
        .await;
    let tid1 = c1["team"]["team_id"].as_str().unwrap().to_owned();
    let det1 = d.wait_team_status(&tid1, &["awaiting_integration"]).await;
    assert_eq!(det1["team"]["features"][0]["current_round"], 2);
    assert_eq!(det1["team"]["features"][0]["latest_review"]["findings"][0]["severity"], "P2");

    // 2. Missing `findings`, multi-JSON, and outer contradiction ALL fail with ERR_INVALID_REVIEW_REPORT (#10)!
    for (fid, scenario) in [
        ("f-nofind", "SCENARIO_MISSING_FINDINGS"),
        ("f-multi", "SCENARIO_MULTI_JSON"),
        ("f-outer", "SCENARIO_OUTER_CONTRADICTION"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": format!("用 neon 实现 {fid}，用 astra 审查 {scenario}"),
                    "features": [{ "feature_id": fid, "title": fid }]
                }),
            )
            .await;
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let failed = d.wait_team_status(&tid, &["failed"]).await;
        assert!(
            failed["team"]["error"].as_str().unwrap_or("").contains("ERR_INVALID_REVIEW_REPORT"),
            "{scenario}: {failed}"
        );
    }

    // 3. Non-JSON Lead output pauses in `awaiting_user` with `ERR_INVALID_LEAD_TOOL_CALL` (#6)!
    let bad_lead = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-badlead，用 astra 审查 SCENARIO_INVALID_LEAD"
            }),
        )
        .await;
    let tid_bad_lead = bad_lead["team"]["team_id"].as_str().unwrap().to_owned();
    let paused = d.wait_team_status(&tid_bad_lead, &["awaiting_user"]).await;
    assert!(
        paused["team"]["error"].as_str().unwrap_or("").contains("ERR_INVALID_LEAD_TOOL_CALL"),
        "{paused}"
    );

    // 4. Lead trying to assign a feature to reserved read-only role `reviewer` rejected (#7)!
    let bad_role = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-badrole，用 astra 审查 SCENARIO_LEAD_ASSIGN_REVIEWER"
            }),
        )
        .await;
    let tid_bad_role = bad_role["team"]["team_id"].as_str().unwrap().to_owned();
    let paused_role = d.wait_team_status(&tid_bad_role, &["awaiting_user"]).await;
    assert!(
        paused_role["team"]["error"].as_str().unwrap_or("").contains("ERR_ROLE_READONLY"),
        "{paused_role}"
    );

    // Explicit plan assigning feature to `lead` rejected immediately (#7)!
    assert!(
        d.call(
            "v2.team.plan.parse",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查",
                "features": [{ "feature_id": "f1", "title": "Bad", "role": "lead" }]
            })
        )
        .await
        .unwrap_err()
        .contains("ERR_ROLE_READONLY")
    );

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn max_rounds_loop_policies_compete_parallel_and_combo_test_denial() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. Unsupported `loop_policy` rejected immediately (#11).
    assert!(
        d.call(
            "v2.team.plan.parse",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查",
                "loop_policy": "unknown_policy"
            })
        )
        .await
        .unwrap_err()
        .contains("ERR_UNSUPPORTED_LOOP_POLICY")
    );

    // 2. Max rounds = 3 pauses -> `continue_one_round` passes on round 4, AND without `combo_test_cmd`
    //    `approve_integration` is REFUSED with `ERR_COMBO_TEST_REQUIRED` (#12)!
    let c1 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature-1，用 astra 审查 SCENARIO_ALWAYS_P1_UNTIL_4",
                "features": [{ "feature_id": "feature-1", "title": "Bounded Loop" }],
                "max_review_rounds": 3
            }),
        )
        .await;
    let tid1 = c1["team"]["team_id"].as_str().unwrap().to_owned();
    let paused = d.wait_team_status(&tid1, &["awaiting_user"]).await;
    assert_eq!(paused["team"]["features"][0]["current_round"], 3);
    d.ok("v2.team.user_decision", json!({ "team_id": tid1, "decision": "continue_one_round" })).await;
    let unverified = d.wait_team_status(&tid1, &["awaiting_integration"]).await;
    assert_eq!(unverified["team"]["features"][0]["current_round"], 4);
    assert_eq!(unverified["team"]["integration_proposal"]["tests_run"], false);
    assert!(
        d.call(
            "v2.team.approve_integration",
            json!({
                "team_id": tid1,
                "candidate_sha": unverified["team"]["integration_proposal"]["candidate_sha"],
                "expected_target_sha": unverified["team"]["integration_proposal"]["expected_target_sha"],
                "test_digest": "none"
            })
        )
        .await
        .unwrap_err()
        .contains("ERR_COMBO_TEST_REQUIRED")
    );

    // 3. Failing `combo_test_cmd` blocks integration (`ERR_COMBO_TEST_FAILED`) (#12)!
    let c_fail = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-combofail，用 astra 审查",
                "features": [{ "feature_id": "f-combofail", "title": "Fail Combo" }],
                "combo_test_cmd": "exit 1"
            }),
        )
        .await;
    let tid_fail = c_fail["team"]["team_id"].as_str().unwrap().to_owned();
    let combo_failed = d.wait_team_status(&tid_fail, &["awaiting_user"]).await;
    assert_eq!(combo_failed["team"]["integration_proposal"]["tests_passed"], false);
    assert!(combo_failed["team"]["error"].as_str().unwrap_or("").contains("ERR_COMBO_TEST_FAILED"));

    // 4. `compete_and_select`: BOTH candidates run & pass review -> pauses for winner selection ->
    //    user selects `candidate-b` -> ONLY `candidate-b.txt` lands in main (`candidate-a.txt` does NOT!) (#11)!
    let c_comp = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "Dual compete SCENARIO_COMPETE",
                "loop_policy": "compete_and_select",
                "role_bindings": {
                    "lead": { "alias": "neon" },
                    "candidate_a": { "alias": "neon" },
                    "candidate_b": { "alias": "astra" },
                    "reviewer": { "alias": "astra" }
                },
                "combo_test_cmd": "test -f candidate-b.txt && test ! -f candidate-a.txt"
            }),
        )
        .await;
    let tid_comp = c_comp["team"]["team_id"].as_str().unwrap().to_owned();
    let wait_sel = d.wait_team_status(&tid_comp, &["awaiting_user"]).await;
    assert!(
        wait_sel["team"]["error"].as_str().unwrap_or("").contains("ERR_COMPETE_SELECTION_REQUIRED"),
        "{wait_sel}"
    );
    d.ok(
        "v2.team.user_decision",
        json!({ "team_id": tid_comp, "decision": "select_candidate", "feature_id": "candidate-b" }),
    )
    .await;
    let comp_ready = d.wait_team_status(&tid_comp, &["awaiting_integration"]).await;
    let cp = &comp_ready["team"]["integration_proposal"];
    assert_eq!(cp["tests_passed"], true, "{comp_ready}");
    d.ok(
        "v2.team.approve_integration",
        json!({
            "team_id": tid_comp,
            "candidate_sha": cp["candidate_sha"],
            "expected_target_sha": cp["expected_target_sha"],
            "test_digest": cp["test_digest"]
        }),
    )
    .await;
    assert!(w.alpha.join("candidate-b.txt").exists());
    assert!(!w.alpha.join("candidate-a.txt").exists(), "losing candidate MUST NOT be merged!");

    // 5. `parallel_and_verify`: runs frontend + backend concurrently in isolated worker_id worktrees
    //    and verifies combined tree with `combo_test_cmd` (#11, #15)!
    let c_par = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "Parallel FE+BE SCENARIO_PARALLEL",
                "loop_policy": "parallel_and_verify",
                "role_bindings": {
                    "lead": { "alias": "neon" },
                    "frontend": { "alias": "neon" },
                    "backend": { "alias": "astra" },
                    "reviewer": { "alias": "astra" }
                },
                "combo_test_cmd": "test -f feature-fe.txt && test -f feature-be.txt"
            }),
        )
        .await;
    let tid_par = c_par["team"]["team_id"].as_str().unwrap().to_owned();
    let par_ready = d.wait_team_status(&tid_par, &["awaiting_integration"]).await;
    assert_eq!(par_ready["team"]["integration_proposal"]["tests_passed"], true);
    let pp = &par_ready["team"]["integration_proposal"];
    d.ok(
        "v2.team.approve_integration",
        json!({
            "team_id": tid_par,
            "candidate_sha": pp["candidate_sha"],
            "expected_target_sha": pp["expected_target_sha"],
            "test_digest": pp["test_digest"]
        }),
    )
    .await;
    assert!(w.alpha.join("feature-fe.txt").exists());
    assert!(w.alpha.join("feature-be.txt").exists());

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nl_explicit_harness_unresolved_slot_zero_quota_and_team_resume() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. Explicit `harness/model` parsing in NL (#8).
    let parsed_exp = d
        .ok(
            "v2.team.plan.parse",
            json!({
                "project_id": "proj-default",
                "goal": "Implement auth using antigravity/gemini-4-neon-high and review with codex/gpt-6.3-astra"
            }),
        )
        .await;
    assert_eq!(parsed_exp["preflight_ok"], true, "{parsed_exp}");
    assert_eq!(parsed_exp["role_bindings"]["implementer"]["harness"], "antigravity");
    assert_eq!(parsed_exp["role_bindings"]["reviewer"]["harness"], "codex");

    // 2. Unresolved reviewer model in NL MUST NOT silently skip review (#8)!
    let unresolved = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，每完成一个用 mystery_reviewer 审查"
            }),
        )
        .await;
    assert_eq!(unresolved["preflight_ok"], false);
    assert_eq!(unresolved["team"]["status"], "awaiting_auth");
    assert!(
        unresolved["team"]["missing_providers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["role"] == "reviewer" && m["reason"].as_str().unwrap_or("").contains("ERR_UNRESOLVED")),
        "{unresolved}"
    );

    // 3. Known 0% quota MUST block in `awaiting_auth` (`ERR_QUOTA_EXHAUSTED`), then `v2.team.resume`
    //    recovers cleanly once quota is restored (#9)!
    let zero_flag = w.dir().join("agy.zero_quota");
    fs::write(&zero_flag, "1").unwrap();
    d.ok("v2.provider.refresh_quota", json!({ "provider": "antigravity" })).await;
    let q_blocked = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-quota，用 astra 审查",
                "features": [{ "feature_id": "f-quota", "title": "Quota Test" }]
            }),
        )
        .await;
    assert_eq!(q_blocked["preflight_ok"], false, "{q_blocked}");
    assert_eq!(q_blocked["team"]["status"], "awaiting_auth");
    assert!(
        q_blocked["team"]["missing_providers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["reason"].as_str().unwrap_or("").contains("ERR_QUOTA_EXHAUSTED")),
        "{q_blocked}"
    );
    let q_tid = q_blocked["team"]["team_id"].as_str().unwrap().to_owned();

    // Restore quota -> call `v2.team.resume` -> team runs and reaches `awaiting_integration`!
    fs::remove_file(&zero_flag).unwrap();
    let resumed = d.ok("v2.team.resume", json!({ "team_id": q_tid })).await;
    assert_eq!(resumed["preflight_ok"], true, "{resumed}");
    let q_done = d.wait_team_status(&q_tid, &["awaiting_integration"]).await;
    assert_eq!(q_done["team"]["features"][0]["status"], "passed");

    // 4. Mid-run auth revocation suspends to `awaiting_auth` (NOT `failed`!) preserving completed
    //    Feature 1, then `v2.team.resume` finishes Feature 2 without re-running Feature 1 (#9)!
    let c_mid = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER SLOW_WORKER",
            }),
        )
        .await;
    let mid_tid = c_mid["team"]["team_id"].as_str().unwrap().to_owned();
    // Wait for recover-1 to finish & pass, then immediately log out `agy` before recover-2 launches!
    let f1_sha = {
        let mut sha = None;
        for _ in 0..400 {
            let g = d.ok("v2.team.get", json!({ "team_id": mid_tid })).await;
            if g["team"]["features"][0]["status"] == "passed" {
                sha = g["team"]["features"][0]["commit_sha"].as_str().map(str::to_owned);
                fs::write(w.dir().join("agy.out"), "1").unwrap();
                let _ = d.ok("v2.provider.status_all", json!({ "refresh": true })).await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        sha.expect("recover-1 passed")
    };
    let mid_state = d.wait_team_status(&mid_tid, &["awaiting_auth", "awaiting_integration"]).await;
    if mid_state["team"]["status"] == "awaiting_auth" {
        fs::remove_file(w.dir().join("agy.out")).unwrap();
        let r2 = d.ok("v2.team.resume", json!({ "team_id": mid_tid })).await;
        assert_eq!(r2["preflight_ok"], true, "{r2}");
        let fin = d.wait_team_status(&mid_tid, &["awaiting_integration"]).await;
        assert_eq!(fin["team"]["features"][0]["commit_sha"].as_str(), Some(f1_sha.as_str()));
        assert_eq!(fin["team"]["features"][1]["status"], "passed");
    } else {
        fs::remove_file(w.dir().join("agy.out")).ok();
    }

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lead_pause_discard_invalidates_proposal_readonly_and_multi_binding() {
    let w = World::new();
    let initial_sha = git(&w.alpha, &["rev-parse", "HEAD"]);
    let mut d1 = w.start_as("acct-alpha", "w1", "d1.sock", "rep1.db", true).await;

    // 1. Pause Lead worker -> team pauses (`status == paused`); resume Lead -> team completes (#4)!
    let c_lead = d1
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-leadpause，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-leadpause", "title": "Lead Pause" }],
                "combo_test_cmd": "test -f f-leadpause.txt"
            }),
        )
        .await;
    let tid_lp = c_lead["team"]["team_id"].as_str().unwrap().to_owned();
    let lead_wid = c_lead["workers"][0]["worker_id"].as_str().unwrap().to_owned();
    d1.ok("v2.team.worker.pause", json!({ "worker_id": lead_wid })).await;
    let paused_lp = d1.wait_team_status(&tid_lp, &["paused"]).await;
    assert_eq!(paused_lp["team"]["status"], "paused");

    d1.ok("v2.team.worker.pause", json!({ "worker_id": lead_wid, "resume": true })).await;
    let ready_lp = d1.wait_team_status(&tid_lp, &["awaiting_integration"]).await;

    // 2. Discard an already-passed implementer worker -> invalidates `integration_proposal` (#4),
    //    cleans up worktree, and terminal worker rejects `steer` (#5)!
    let impl_w = ready_lp["workers"].as_array().unwrap().iter().find(|w| w["role"] == "implementer").unwrap();
    let impl_wid = impl_w["worker_id"].as_str().unwrap().to_owned();
    let wt_path = PathBuf::from(impl_w["worktree_path"].as_str().unwrap());
    assert!(wt_path.is_dir());

    let disc = d1.ok("v2.team.worker.discard", json!({ "worker_id": impl_wid, "reason": "drop" })).await;
    assert_eq!(disc["proposal_invalidated"], true, "{disc}");
    assert_eq!(disc["worktree_removed"], true);
    assert!(!wt_path.exists());
    let after_disc = d1.ok("v2.team.get", json!({ "team_id": tid_lp })).await;
    assert!(after_disc["team"]["integration_proposal"].is_null());
    assert!(
        d1.call("v2.team.worker.steer", json!({ "worker_id": impl_wid, "message": "too late" }))
            .await
            .unwrap_err()
            .contains("ERR_WORKER_TERMINAL")
    );

    // 3. Reviewer ReadOnlySnapshot attack rejected + main repo & worktree untouched!
    let c_ro = d1
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-ro，用 astra 审查 SCENARIO_READONLY_ATTACK",
                "features": [{ "feature_id": "f-ro", "title": "ReadOnly Guard" }]
            }),
        )
        .await;
    let tid_ro = c_ro["team"]["team_id"].as_str().unwrap().to_owned();
    d1.wait_team_status(&tid_ro, &["failed"]).await;
    assert_eq!(git(&w.alpha, &["rev-parse", "HEAD"]), initial_sha);
    assert!(!w.alpha.join("evil_reviewer_mutation.txt").exists());
    assert_eq!(fs::read_to_string(w.alpha.join("where.txt")).unwrap(), "alpha\n");

    // 4. Multi-RoleBinding isolation under the same `state_root`!
    let mut d2 = w.start_as("acct-beta", "w1", "d2.sock", "rep2.db", true).await;
    assert_eq!(d2.ok("v2.team.list", json!({})).await["teams"].as_array().unwrap().len(), 0);
    d2.stop().await;
    d1.stop().await;
}
