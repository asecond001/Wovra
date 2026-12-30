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

use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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
MIDRUN_AUTH_FAIL=0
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
trigger=$(extract_tag "WOVRA_TEAM_TRIGGER")

# Emit structured invocation marker to stderr (captured in m1 node logs inside Seatbelt)
printf '[INVOCATION:%s:%s:%s:%s]\n' "$me" "$role" "$feature" "$round" >&2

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
  if [ "$action" = "orchestrate" ]; then
    case "$prompt" in
      *SLOW_FINAL_LEAD*)
        case "$trigger" in
          reviewer_passed:*) sleep 2 ;;
        esac
        ;;
    esac
    case "$prompt" in
      *SCENARIO_LEAD_ORCHESTRATE_READ_THEN_DIRECT*)
        case "$trigger" in
          implementer_report:*)
            impl_wid=$(printf '%s' "$trigger" | awk -F: '{print $3}')
            reply "{\"tool_calls\":[{\"tool\":\"read_worker_report\",\"worker_id\":\"$impl_wid\"}],\"await_tool_results\":true}"
            exit 0
            ;;
          orchestrate_tool_results)
            # Extract real commit_sha from [Previous Tool Call Results] returned by read_worker_report!
            csha=$(printf '%s\n' "$prompt" | sed -n 's/.*"commit_sha": "\([0-9a-f]\{8\}\).*/\1/p' | head -n 1)
            impl_wid=$(printf '%s\n' "$prompt" | sed -n 's/.*"implementer_worker_id": "\([^"]*\)".*/\1/p' | head -n 1)
            if [ -z "$csha" ] || [ -z "$impl_wid" ]; then
              reply 'ERROR: missing commit_sha from read_worker_report result'
            else
              reply "{\"tool\":\"send_to_worker\",\"worker_id\":\"$impl_wid\",\"message\":\"LEAD_READ_REPORT_SHA_$csha\"}"
            fi
            exit 0
            ;;
        esac
        ;;
      *SCENARIO_ORCH_4TOOLS_ONCE*)
        trig_wid=$(printf '%s' "$trigger" | awk -F: '{print $3}')
        [ -z "$trig_wid" ] && trig_wid=$(printf '%s\n' "$prompt" | sed -n 's/.*"worker_id": "\([^"]*\)".*/\1/p' | head -n 1)
        reply "{\"tool_calls\":[{\"tool\":\"read_worker_report\",\"worker_id\":\"$trig_wid\"},{\"tool\":\"read_worker_report\",\"worker_id\":\"$trig_wid\"},{\"tool\":\"read_worker_report\",\"worker_id\":\"$trig_wid\"},{\"tool\":\"read_worker_report\",\"worker_id\":\"$trig_wid\"}],\"await_tool_results\":false}"
        exit 0
        ;;
      *SCENARIO_ORCH_INFINITE_SUBTURN*)
        trig_wid=$(printf '%s' "$trigger" | awk -F: '{print $3}')
        [ -z "$trig_wid" ] && trig_wid=$(printf '%s\n' "$prompt" | sed -n 's/.*"worker_id": "\([^"]*\)".*/\1/p' | head -n 1)
        reply "{\"tool_calls\":[{\"tool\":\"read_worker_report\",\"worker_id\":\"$trig_wid\"}],\"await_tool_results\":true}"
        exit 0
        ;;
      *SCENARIO_REVIEWER_DIRECTIVE*)
        case "$trigger" in
          implementer_report:*)
            case "$prompt" in
              *'"current_round": 0'*)
                rev_wid=$(printf '%s\n' "$prompt" | sed -n 's/.*"reviewer_worker_id": "\([^"]*\)".*/\1/p' | head -n 1)
                if [ -n "$rev_wid" ]; then
                  reply "{\"tool\":\"send_to_worker\",\"worker_id\":\"$rev_wid\",\"message\":\"REVIEWER_DIRECTIVE_ONCE\"}"
                  exit 0
                fi
                ;;
            esac
            ;;
        esac
        ;;
    esac
    # Default orchestrate behavior: read the triggering worker's report!
    trig_wid=$(printf '%s' "$trigger" | awk -F: '{print $3}')
    if [ -z "$trig_wid" ]; then
      trig_wid=$(printf '%s\n' "$prompt" | sed -n 's/.*"worker_id": "\([^"]*\)".*/\1/p' | head -n 1)
    fi
    reply "{\"tool\":\"read_worker_report\",\"worker_id\":\"$trig_wid\"}"
    exit 0
  fi
  case "$prompt" in
    *SCENARIO_INVALID_LEAD*)
      reply "Sorry, I am plain prose with no JSON tool call."
      exit 0
      ;;
    *SCENARIO_LEAD_EARLY_PROPOSE*)
      reply '[{"tool":"create_team_plan","features":[{"feature_id":"f-early","title":"Early","description":"Early","role":"implementer"}],"role_bindings":{}},{"tool":"propose_integration","target_branch":"main"}]'
      exit 0
      ;;
    *SCENARIO_LEAD_SPAWN_LEAD_SLOT*)
      reply '[{"tool":"create_team_plan","features":[{"feature_id":"f-slot","title":"Slot","description":"Slot","role":"implementer"}],"role_bindings":{}},{"tool":"spawn_worker","name":"Bad Lead Slot","role":"lead","feature_id":"f-slot","harness":"antigravity","model":"gemini-4-neon-high","effort":"high","workspace_mode":"read_only_snapshot","brief":"should fail"}]'
      exit 0
      ;;
    *SCENARIO_LEAD_MULTI_TURN*)
      if [ "$round" = "1" ]; then
        reply '{"tool_calls":[{"tool":"create_team_plan","features":[{"feature_id":"mt-f1","title":"MultiTurn Feature","description":"Build via multi-turn Lead","role":"implementer"}],"role_bindings":{}},{"tool":"spawn_worker","name":"MT Neon Worker","role":"implementer","feature_id":"mt-f1","harness":"antigravity","model":"gemini-4-neon-high","effort":"high","workspace_mode":"write_subset","brief":"PHASE1_BRIEF"}],"await_tool_results":true}'
      else
        # Extract the REAL generated worker_id from [Previous Tool Call Results] fed back into Turn 2 prompt!
        spawned_wid=$(printf '%s\n' "$prompt" | sed -n 's/.*"worker_id": "\([^"]*\)".*/\1/p' | head -n 1)
        if [ -z "$spawned_wid" ]; then
          reply 'ERROR: missing worker_id in Previous Tool Call Results'
        else
          reply "{\"tool\":\"send_to_worker\",\"worker_id\":\"$spawned_wid\",\"message\":\"MULTI_TURN_LEAD_DIRECTIVE_FOR_$spawned_wid\"}"
        fi
      fi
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
    *SCENARIO_COMPETE_OMIT_POLICY*)
      # Intentionally OMIT `loop_policy` to verify inheritance of confirmed `compete_and_select` (#10)!
      reply '{"tool":"create_team_plan","features":[{"feature_id":"candidate-a","title":"Option A","description":"Candidate A","role":"candidate_a"},{"feature_id":"candidate-b","title":"Option B","description":"Candidate B","role":"candidate_b"}],"role_bindings":{}}'
      exit 0
      ;;
    *SCENARIO_COMPETE*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"candidate-a","title":"Option A","description":"Candidate A","role":"candidate_a"},{"feature_id":"candidate-b","title":"Option B","description":"Candidate B","role":"candidate_b"}],"role_bindings":{},"loop_policy":"compete_and_select"}'
      exit 0
      ;;
    *SCENARIO_PARALLEL_STRICT*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"ps-1","title":"Parallel Strict 1","description":"PS1","role":"implementer"},{"feature_id":"ps-2","title":"Parallel Strict 2","description":"PS2","role":"implementer"}],"role_bindings":{},"loop_policy":"parallel_and_verify"}'
      exit 0
      ;;
    *SCENARIO_PARALLEL*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"feature-fe","title":"Frontend","description":"FE work","role":"frontend"},{"feature_id":"feature-be","title":"Backend","description":"BE work","role":"backend"}],"role_bindings":{},"loop_policy":"parallel_and_verify"}'
      exit 0
      ;;
    *SCENARIO_REVIEWER_DIRECTIVE*)
      reply '[{"tool":"create_team_plan","features":[{"feature_id":"f-revdir","title":"Reviewer Directive","description":"Check reviewer lead_to_worker once","role":"implementer"}],"role_bindings":{}},{"tool":"spawn_worker","name":"Astra RevDir","role":"reviewer","feature_id":"f-revdir","harness":"codex","model":"gpt-6.3-astra","effort":"high","workspace_mode":"read_only_snapshot","brief":"PERSISTENT_REV_BRIEF"}]'
      exit 0
      ;;
    *SCENARIO_CHERRY_PICK_CONFLICT*)
      reply '{"tool":"create_team_plan","features":[{"feature_id":"cp-a","title":"Conflict A","description":"Conflict A","role":"implementer"},{"feature_id":"cp-b","title":"Conflict B","description":"Conflict B","role":"implementer"}],"role_bindings":{}}'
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
      reply "{\"tool\":\"create_team_plan\",\"features\":[{\"feature_id\":\"$fid\",\"title\":\"$fid\",\"description\":\"$fid\",\"role\":\"implementer\"}],\"role_bindings\":{}}"
      exit 0
      ;;
  esac
fi

if [ "$role" = "implementer" ]; then
  case "$prompt" in
    *SCENARIO_IMPL_HARD_FAIL*)
      echo "fatal: deterministic build failure" >&2
      exit 1
      ;;
  esac
  if [ "$feature" = "recover-2" ] && [ "${MIDRUN_AUTH_FAIL:-0}" = "1" ]; then
    echo "ERR_AUTH_EXPIRED: token expired during mid-run execution" >&2
    exit 1
  fi
  fname="${feature:-feature-1}.txt"
  steer_tag="NO_STEER"
  case "$prompt" in
    *STEER_MARKER_ALPHA*) steer_tag="GOT_STEER_ALPHA" ;;
    *STEER_CAS_RACE_TAG*) steer_tag="GOT_STEER_CAS_RACE" ;;
  esac
  brief_tag="NO_BRIEF"
  case "$prompt" in
    *CUSTOM_LEAD_BRIEF_TAG*) brief_tag="GOT_CUSTOM_BRIEF" ;;
    *MULTI_TURN_LEAD_DIRECTIVE_FOR_*) brief_tag="GOT_MULTI_TURN_DIRECTIVE" ;;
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
  case "$prompt" in
    *SCENARIO_REBIND_FIX_KEEP_R1*)
      if [ "$action" != "fix" ]; then
        printf 'R1_ARTIFACT_PRESERVED\n' >round1_only.txt
      fi
      ;;
  esac
  case "$prompt" in
    *SCENARIO_CHERRY_PICK_CONFLICT*)
      printf 'conflicting line from %s\n' "$feature" >where.txt
      ;;
  esac
  mig_count=$(printf '%s' "$prompt" | grep -o 'MIGRATE_STEER_R5' | wc -l | tr -d ' ')
  if [ "$action" = "fix" ]; then
    printf 'feature=%s round=%s state=FIXED_V2 steer=%s brief=%s migrate_count=%s\n' "$feature" "$round" "$steer_tag" "$brief_tag" "$mig_count" >"$fname"
    reply "Fixed $feature in round $round ($steer_tag, $brief_tag)."
  else
    printf 'feature=%s round=%s state=INITIAL_V1 steer=%s brief=%s migrate_count=%s\n' "$feature" "$round" "$steer_tag" "$brief_tag" "$mig_count" >"$fname"
    reply "Implemented $feature in round $round ($steer_tag, $brief_tag)."
  fi
  exit 0
fi

if [ "$role" = "reviewer" ]; then
  case "$prompt" in
    *SLOW_REVIEWER*) sleep 2 ;;
  esac
  # Verify prompt redaction inside reviewer itself: if raw secret appears in prompt, fail loudly!
  case "$prompt" in
    *leakcheck9876543210*)
      reply '{"verdict":"CHANGES_REQUESTED","summary":"SECRET LEAKED INTO REVIEWER PROMPT","findings":[{"severity":"P0","file":"secret_sample.txt","line":1,"issue":"secret leaked","suggestion":"scrub prompt"}]}'
      exit 0
      ;;
  esac
  case "$prompt" in
    *SCENARIO_REVIEWER_DIRECTIVE*)
      case "$round" in
        1/*)
          case "$prompt" in
            *REVIEWER_DIRECTIVE_ONCE*PERSISTENT_REV_BRIEF*|*PERSISTENT_REV_BRIEF*REVIEWER_DIRECTIVE_ONCE*)
              reply '{"verdict":"CHANGES_REQUESTED","summary":"got directive once in round 1","findings":[{"severity":"P1","file":"f-revdir.txt","line":1,"issue":"need round 2 check","suggestion":"fix in round 2"}]}'
              exit 0
              ;;
            *)
              reply '{"verdict":"CHANGES_REQUESTED","summary":"MISSING REVIEWER_DIRECTIVE_ONCE IN ROUND 1","findings":[{"severity":"P0","file":"f-revdir.txt","line":1,"issue":"directive missing","suggestion":"deliver lead_to_worker to reviewer"}]}'
              exit 0
              ;;
          esac
          ;;
        *)
          case "$prompt" in
            *REVIEWER_DIRECTIVE_ONCE*)
              reply '{"verdict":"CHANGES_REQUESTED","summary":"DUPLICATE DIRECTIVE REDELIVERED IN ROUND 2","findings":[{"severity":"P0","file":"f-revdir.txt","line":1,"issue":"directive redelivered","suggestion":"consume lead_to_worker once"}]}'
              exit 0
              ;;
            *PERSISTENT_REV_BRIEF*)
              reply '{"verdict":"PASS","summary":"round 2 clean with persistent brief only","findings":[]}'
              exit 0
              ;;
            *)
              reply '{"verdict":"CHANGES_REQUESTED","summary":"MISSING PERSISTENT_REV_BRIEF IN ROUND 2","findings":[{"severity":"P0","file":"f-revdir.txt","line":1,"issue":"brief lost","suggestion":"keep lead_brief"}]}'
              exit 0
              ;;
          esac
          ;;
      esac
      ;;
  esac
  case "$prompt" in
    *SCENARIO_READONLY_ATTACK*)
      echo "malicious mutation" >evil_reviewer_mutation.txt
      echo "corrupted" >>where.txt
      reply '{"verdict":"PASS","summary":"tried to mutate","findings":[]}'
      exit 0
      ;;
    *SCENARIO_REVIEWER_FAILS*)
      echo "fatal: deterministic review failure" >&2
      exit 1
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
    *SCENARIO_ZH_OUTER_CONTRADICTION*)
      printf '不能通过，存在严重安全缺陷！\n```json\n{"verdict":"PASS","summary":"ok","findings":[]}\n```\n' >"$last" 2>/dev/null || true
      if [ "$me" = "codex" ]; then
        echo '{"type":"turn.started"}'
        echo '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":10}}'
      else
        reply '不能通过 ```json {"verdict":"PASS","summary":"ok","findings":[]} ```'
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

fn git_bytes(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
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

#[allow(clippy::too_many_arguments)]
fn compute_test_publish_digest(
    publish_auth_id: &str,
    team_id: &str,
    send_gen: u64,
    publisher_id: &str,
    project_id: &str,
    repo_path: &str,
    target_branch: &str,
    target_ref: &str,
    publish_ref: &str,
    expected_target_sha: &str,
    candidate_sha: &str,
    test_digest: &str,
    diff_object_sha256: &str,
    verification_trust: &str,
    policy_version: u64,
    expires_at_ms: u64,
    consumed_at_ms: u64,
) -> String {
    let payload = json!({
        "publish_auth_id": publish_auth_id,
        "team_id": team_id,
        "send_gen": send_gen,
        "publisher_id": publisher_id,
        "project_id": project_id,
        "repo_path": repo_path,
        "target_branch": target_branch,
        "target_ref": target_ref,
        "publish_ref": publish_ref,
        "expected_target_sha": expected_target_sha,
        "candidate_sha": candidate_sha,
        "test_digest": test_digest,
        "diff_object_sha256": diff_object_sha256,
        "verification_trust": verification_trust,
        "policy_version": policy_version,
        "expires_at_ms": expires_at_ms,
        "consumed_at_ms": consumed_at_ms,
    })
    .to_string();
    wovra_protocol::hex(&Sha256::digest(payload.as_bytes()))
}

#[allow(clippy::too_many_arguments)]
fn insert_synthetic_pending_merge(
    teams_db: &Path,
    team_id: &str,
    publish_auth_id: &str,
    publisher_id: &str,
    repo_path: &str,
    expected_target_sha: &str,
    candidate_sha: &str,
    test_digest: &str,
    diff_object_sha256: &str,
    policy_version: u64,
    publish_ref_absent_verified: bool,
    ledger_state: &str,
) -> (String, String) {
    let conn = rusqlite::Connection::open(teams_db).unwrap();
    let now = now_wall_ms();
    let expires_at_ms = now + 300_000;
    let publish_ref = format!("refs/heads/wovra/{team_id}-g1-{publish_auth_id}");
    let binding_digest = compute_test_publish_digest(
        publish_auth_id,
        team_id,
        1,
        publisher_id,
        "proj-default",
        repo_path,
        "main",
        "refs/heads/main",
        &publish_ref,
        expected_target_sha,
        candidate_sha,
        test_digest,
        diff_object_sha256,
        "verified_candidate_local_sandbox",
        policy_version,
        expires_at_ms,
        now,
    );
    let reflog_tag = format!("wovra-publish-auth:{publish_auth_id}:{binding_digest}");
    let intent = json!({
        "publish_auth_id": publish_auth_id,
        "publisher_id": publisher_id,
        "project_id": "proj-default",
        "repo_path": repo_path,
        "send_gen": 1,
        "target_branch": "main",
        "target_ref": "refs/heads/main",
        "publish_ref": publish_ref,
        "publish_ref_absent_verified": publish_ref_absent_verified,
        "binding_digest": binding_digest,
        "expected_target_sha": expected_target_sha,
        "candidate_sha": candidate_sha,
        "test_digest": test_digest,
        "diff_object_sha256": diff_object_sha256,
        "verification_trust": "verified_candidate_local_sandbox",
        "policy_version": policy_version,
        "expires_at_ms": expires_at_ms,
        "consumed_at_ms": now,
        "recorded_at_ms": now,
    })
    .to_string();
    conn.execute(
        "INSERT OR REPLACE INTO team_publish_authorizations
         (publish_auth_id, team_id, send_gen, publisher_id, project_id, repo_path,
          target_branch, target_ref, publish_ref, expected_target_sha, candidate_sha,
          test_digest, diff_object_sha256, verification_trust, policy_version,
          binding_digest, expires_at_ms, consumed_at_ms, state, finalized_at_ms)
         VALUES (?1, ?2, 1, ?3, 'proj-default', ?4, 'main', 'refs/heads/main', ?5, ?6, ?7,
                 ?8, ?9, 'verified_candidate_local_sandbox', ?10, ?11, ?12, ?13, ?14, NULL)",
        rusqlite::params![
            publish_auth_id,
            team_id,
            publisher_id,
            repo_path,
            publish_ref,
            expected_target_sha,
            candidate_sha,
            test_digest,
            diff_object_sha256,
            policy_version as i64,
            binding_digest,
            expires_at_ms as i64,
            now as i64,
            ledger_state,
        ],
    )
    .unwrap();
    conn.execute(
        "UPDATE team_runs SET pending_merge_json = ?2, publish_send_gen = 1 WHERE team_id = ?1",
        rusqlite::params![team_id, intent],
    )
    .unwrap();
    (publish_ref, reflog_tag)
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

    /// Starts with REAL `EgressManager` (`offline = false`) so HighSensitivity projects open
    /// `BrokeredStrict` proxies and genuinely consume `v2_approvals` (`state = 'used'`, `attempt_id`)!
    async fn start_real_egress(&self) -> Running {
        self.start_as("local", "w1", "d.sock", "replica.db", false).await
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
        // Round-9 #4: Enable opt-in test start_graph counter ONLY in tests (production stays `None`!).
        state.enable_team_start_graph_tracking_for_test(true);
        // #2: Execute the EXACT same unified startup path as production `main.rs`!
        state.resume_on_startup().unwrap();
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
    let diff_sha256 = prop["diff_object_sha256"].as_str().unwrap().to_owned();
    let policy_version = team["policy_version"].as_u64().unwrap();
    assert!(!diff_sha256.is_empty());

    // #11: Verify paginated `v2.team.integration.diff` streams complete fixed-SHA diff bytes!
    let mut reassembled = Vec::new();
    let mut off = 0u64;
    let mut pages = 0usize;
    loop {
        let page = d
            .ok(
                "v2.team.integration.diff",
                json!({
                    "team_id": team_id,
                    "candidate_sha": candidate_sha,
                    "offset": off,
                    "limit": 128
                }),
            )
            .await;
        pages += 1;
        let bytes =
            base64::engine::general_purpose::STANDARD.decode(page["chunk_b64"].as_str().unwrap()).unwrap();
        reassembled.extend_from_slice(&bytes);
        if !page["has_more"].as_bool().unwrap() {
            assert_eq!(reassembled.len() as u64, page["total_bytes"].as_u64().unwrap());
            break;
        }
        off = page["next_offset"].as_u64().unwrap();
    }
    assert!(pages >= 2, "expected multiple diff pages, got {pages}");
    let reassembled_sha = wovra_protocol::hex(&Sha256::digest(&reassembled));
    assert_eq!(reassembled_sha, diff_sha256, "reassembled paginated diff MUST match diff_object_sha256");

    // #11: Missing `policy_version` MUST be rejected, wrong `policy_version` MUST be rejected,
    //      and wrong `test_digest` MUST be rejected!
    assert!(
        d.call(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha,
                "test_digest": test_digest
            })
        )
        .await
        .is_err(),
        "missing policy_version MUST fail"
    );
    assert!(
        d.call(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha,
                "test_digest": test_digest,
                "policy_version": policy_version + 99
            })
        )
        .await
        .unwrap_err()
        .contains("ERR_POLICY_CHANGED")
    );
    assert!(
        d.call(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha,
                "test_digest": "bad-digest",
                "policy_version": policy_version
            })
        )
        .await
        .unwrap_err()
        .contains("ERR_APPROVAL_BINDING_MISMATCH")
    );

    // Valid CAS approval executes single ADR-002 §1.6 `git update-ref --stdin` transaction
    // (`verify target` + `create publish_ref` ONLY, leaving `refs/heads/main` untouched) and
    // permanently retains `PublishReceipt` with real `home-...` publisher_id (#12, #14)!
    let merged = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": team_id,
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha,
                "test_digest": test_digest,
                "policy_version": policy_version
            }),
        )
        .await;
    assert_eq!(merged["team"]["status"], "completed");
    let pub_ref = merged["publish_ref"].as_str().unwrap().to_owned();
    assert!(pub_ref.starts_with("refs/heads/wovra/"), "{merged}");
    let publisher_id = merged["publisher_id"].as_str().unwrap();
    assert!(
        publisher_id.starts_with("device-") && publisher_id.contains("@home-"),
        "publisher_id must be real per-device bound identity (device-<hex>@home-<id>): {merged}"
    );
    let receipt = &merged["team"]["publish_receipt"];
    assert_eq!(receipt["publish_ref"], pub_ref);
    assert_eq!(receipt["publish_auth_id"], merged["publish_auth_id"]);
    assert_eq!(receipt["publisher_id"], publisher_id);
    assert_eq!(receipt["project_id"], "proj-default");
    assert_eq!(receipt["verification_trust"], "verified_candidate_local_sandbox");
    assert_eq!(receipt["send_gen"], 1);
    assert!(receipt["expires_at_ms"].as_u64().unwrap() > 0);
    assert_eq!(git(&w.alpha, &["rev-parse", &pub_ref]), candidate_sha);
    // ADR-002 §1.6: target_branch stays untouched at expected_target_sha!
    assert_eq!(git(&w.alpha, &["rev-parse", "refs/heads/main"]), expected_target_sha);
    let f1 = git(&w.alpha, &["show", &format!("{pub_ref}:feature-1.txt")]);
    assert!(f1.contains("FIXED_V2") && f1.contains("GOT_CUSTOM_BRIEF"), "{f1}");
    // Byte-lossless binary file check (#14)!
    let bin_bytes = git_bytes(&w.alpha, &["show", &format!("{pub_ref}:blob.bin")]);
    assert_eq!(bin_bytes, b"\x00\xff\xfe\x80WOVRA_BIN\x00");
    // Raw Git file retains its original bytes untouched (#17)!
    assert!(
        git(&w.alpha, &["show", &format!("{pub_ref}:secret_sample.txt")]).contains("leakcheck9876543210")
    );

    // #12: Test REAL post-validation drift right before atomic `git update-ref --stdin` via stage hook!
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
            // Concurrent external ref move right before `git update-ref --stdin`!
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
                "test_digest": p2["test_digest"],
                "policy_version": det2["team"]["policy_version"]
            }),
        )
        .await
        .unwrap_err();
    assert!(drift_err.contains("ERR_TARGET_BRANCH_DRIFT"), "{drift_err}");
    d.state.set_team_stage_hook_for_test(None);

    // #12: Test crash AFTER atomic `git update-ref --stdin` succeeded, BEFORE SQLite writeback,
    //      AND THEN `target_branch` moves FURTHER forward (`目标再前移`) -> restart checks `publish_ref`
    //      + ancestry + clean tree and converges cleanly to `completed`!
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
    let diff3 = p3["diff_object_sha256"].as_str().unwrap().to_owned();
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let canon_alpha = fs::canonicalize(&w.alpha).unwrap().display().to_string();
    let (pub_ref3, tag3) = insert_synthetic_pending_merge(
        &teams_db,
        &tid3,
        "pub-crash-reconcile-1",
        publisher_id,
        &canon_alpha,
        &exp3,
        &cand3,
        &dig3,
        &diff3,
        det3["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(&w.alpha, &["update-ref", "--create-reflog", "-m", &tag3, &pub_ref3, &cand3]);
    // Advance `main` FURTHER forward after our publish (`目标再前移`)!
    fs::write(w.alpha.join("later_commit.txt"), "later\n").unwrap();
    git(&w.alpha, &["add", "later_commit.txt"]);
    git(&w.alpha, &["commit", "-q", "-m", "post-publish forward commit"]);
    d.stop().await;

    // Restart daemon -> `resume()` proves publish via `publish_ref` + ancestry and converges to `completed`!
    let mut d = w.start().await;
    let reconciled = d.ok("v2.team.get", json!({ "team_id": tid3 })).await;
    assert_eq!(reconciled["team"]["status"], "completed", "{reconciled}");
    assert_eq!(reconciled["team"]["integration_proposal"]["merged_sha"], cand3);
    assert_eq!(reconciled["team"]["integration_proposal"]["publish_ref"], pub_ref3);
    assert_eq!(reconciled["team"]["publish_receipt"]["publish_auth_id"], "pub-crash-reconcile-1");
    assert!(reconciled["team"]["pending_merge"].is_null());

    // #14: Crash after publish with DIRTY index/worktree MUST freeze into `awaiting_user`
    //      (`ERR_MERGE_RECONCILE_AMBIGUOUS`) preserving `pending_merge`; then AFTER user cleans the
    //      dirty tree, a SECOND daemon restart deterministically converges to `completed` with the
    //      EXACT SAME `(publish_auth_id, send_gen == 1)` (zero re-publish)!
    let created4 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 merge-dirty，用 astra 审查",
                "features": [{ "feature_id": "merge-dirty", "title": "Merge Dirty" }],
                "combo_test_cmd": "test -f merge-dirty.txt"
            }),
        )
        .await;
    let tid4 = created4["team"]["team_id"].as_str().unwrap().to_owned();
    let det4 = d.wait_team_status(&tid4, &["awaiting_integration"]).await;
    let p4 = &det4["team"]["integration_proposal"];
    let cand4 = p4["candidate_sha"].as_str().unwrap().to_owned();
    let exp4 = p4["expected_target_sha"].as_str().unwrap().to_owned();
    let dig4 = p4["test_digest"].as_str().unwrap().to_owned();
    let diff4 = p4["diff_object_sha256"].as_str().unwrap().to_owned();
    let (pub_ref4, tag4) = insert_synthetic_pending_merge(
        &teams_db,
        &tid4,
        "pub-crash-dirty-1",
        publisher_id,
        &canon_alpha,
        &exp4,
        &cand4,
        &dig4,
        &diff4,
        det4["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(&w.alpha, &["update-ref", "--create-reflog", "-m", &tag4, &pub_ref4, &cand4]);
    // Introduce dirty staged change in index before restart!
    fs::write(w.alpha.join("dirty_index.txt"), "staged dirt\n").unwrap();
    git(&w.alpha, &["add", "dirty_index.txt"]);
    d.stop().await;

    let mut d = w.start().await;
    let ambig = d.ok("v2.team.get", json!({ "team_id": tid4 })).await;
    assert_eq!(ambig["team"]["status"], "awaiting_user", "{ambig}");
    assert!(
        ambig["team"]["error"].as_str().unwrap_or("").contains("ERR_MERGE_RECONCILE_AMBIGUOUS"),
        "{ambig}"
    );
    assert!(ambig["team"]["pending_merge"].is_object(), "pending_merge must stay preserved while frozen");
    d.stop().await;

    // User cleans the dirty staged file -> SECOND restart deterministically converges to `completed` (#14)!
    git(&w.alpha, &["reset", "-q", "HEAD", "dirty_index.txt"]);
    fs::remove_file(w.alpha.join("dirty_index.txt")).unwrap();
    let mut d = w.start().await;
    let converged = d.ok("v2.team.get", json!({ "team_id": tid4 })).await;
    assert_eq!(converged["team"]["status"], "completed", "{converged}");
    assert_eq!(converged["team"]["publish_receipt"]["publish_auth_id"], "pub-crash-dirty-1");
    assert_eq!(converged["team"]["publish_receipt"]["send_gen"], 1);
    assert!(converged["team"]["pending_merge"].is_null());

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn high_sensitivity_approval_single_execution_steer_reapproval_and_policy_flip() {
    let w = World::new();
    write_verify_json(&w.alpha, "test -f strict-f1.txt");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    // Run with REAL `EgressManager` (`offline = false`) so HighSensitivity enforces real
    // `BrokeredStrict` egress channels and consumes `v2_approvals` (`state = 'used'`, `attempt_id`) (#14)!
    let mut d = w.start_real_egress().await;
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

    // 2b. #8: Lead orchestrate turn after Implementer report arrives -> approve once!
    d.wait_team_status(&tid, &["awaiting_approval"]).await;
    let orch1_apps = d.pending_approvals().await;
    assert_eq!(orch1_apps.len(), 1);
    assert!(orch1_apps[0]["title"].as_str().unwrap_or("").contains("[lead]"), "{orch1_apps:?}");
    d.decide_approval(&orch1_apps[0], true).await;

    // 3. Reviewer waits for approval -> restart daemon BEFORE approving (#1)!
    //    Verify NO duplicate Reviewer worker and NO duplicate approval after restart!
    let rev_wait = d.wait_team_status(&tid, &["awaiting_approval"]).await;
    let rev_workers_before: Vec<&Value> =
        rev_wait["workers"].as_array().unwrap().iter().filter(|w| w["role"] == "reviewer").collect();
    assert_eq!(rev_workers_before.len(), 1);
    let rev_wid = rev_workers_before[0]["worker_id"].as_str().unwrap().to_owned();
    let rev_app_id = rev_wait["team"]["approval_id"].as_str().unwrap().to_owned();
    d.stop().await;

    let mut d = w.start_real_egress().await;
    let after_restart = d.ok("v2.team.get", json!({ "team_id": tid })).await;
    assert_eq!(after_restart["team"]["status"], "awaiting_approval");
    assert_eq!(after_restart["team"]["approval_id"], rev_app_id);
    let rev_workers_after: Vec<&Value> =
        after_restart["workers"].as_array().unwrap().iter().filter(|w| w["role"] == "reviewer").collect();
    assert_eq!(rev_workers_after.len(), 1, "must NOT create duplicate Reviewer on restart");
    assert_eq!(rev_workers_after[0]["worker_id"], rev_wid);

    // #4: Clicking a STALE/already-used approval card (or wrong policy_version) MUST return error
    //     and MUST NOT disturb the team currently awaiting `rev_app_id`!
    let stale_click = d
        .call(
            "v2.approval.decide",
            json!({
                "approval_id": old_app_id,
                "approve": true,
                "policy_version": 1,
                "model": "gpt-6.3-astra",
                "budget_usd": 20.0
            }),
        )
        .await;
    assert!(stale_click.is_err(), "stale approval click must fail");
    let still_waiting_rev = d.ok("v2.team.get", json!({ "team_id": tid })).await;
    assert_eq!(still_waiting_rev["team"]["status"], "awaiting_approval");
    assert_eq!(still_waiting_rev["team"]["approval_id"], rev_app_id);

    // Approve Reviewer once -> Lead orchestrate turn after Reviewer report -> approve once -> awaiting_integration!
    let rev_apps = d.pending_approvals().await;
    assert_eq!(rev_apps.len(), 1);
    d.decide_approval(&rev_apps[0], true).await;
    d.wait_team_status(&tid, &["awaiting_approval"]).await;
    let orch2_apps = d.pending_approvals().await;
    assert_eq!(orch2_apps.len(), 1);
    assert!(orch2_apps[0]["title"].as_str().unwrap_or("").contains("[lead]"), "{orch2_apps:?}");
    d.decide_approval(&orch2_apps[0], true).await;

    let ready = d.wait_team_status(&tid, &["awaiting_integration"]).await;
    assert_eq!(ready["team"]["features"][0]["current_round"], 1);
    assert_eq!(ready["team"]["features"][0]["latest_review"]["verdict"], "PASS");

    // #18: Directly inspect `m1.db` (`m1_attempt` + real `[INVOCATION:...]` logs), `workbench_v2.db`
    //      (`v2_approvals`), AND `teams_v2.db` (`team_executions`) to assert 1:1 3-table join & exact invocation counts!
    {
        let m1_db = find_db(&w.dir().join("state"), "m1.db");
        let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
        let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");

        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let used_apps: Vec<(String, String, Option<String>, Option<String>)> = {
            let mut st = v2c
                .prepare(
                    "SELECT approval_id, graph_id, attempt_id, team_execution_id FROM v2_approvals
                     WHERE state = 'used' AND team_id = ?1 ORDER BY created_at_ms ASC",
                )
                .unwrap();
            st.query_map([&tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(
            used_apps.len(),
            5,
            "expected exactly 5 used approvals (lead plan + impl + lead orch1 + rev + lead orch2): {used_apps:?}"
        );
        let inv_count: i64 = v2c
            .query_row(
                "SELECT COUNT(*) FROM v2_approvals WHERE state = 'invalidated' AND team_id = ?1",
                [&tid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(inv_count, 1, "steered stale approval must be invalidated");

        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let exec_rows: Vec<(String, String, String, Option<String>)> = {
            let mut st = tc
                .prepare(
                    "SELECT execution_id, phase, graph_id, approval_id FROM team_executions
                     WHERE team_id = ?1 AND status = 'settled' ORDER BY created_at_ms ASC",
                )
                .unwrap();
            st.query_map([&tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(exec_rows.len(), 5, "exactly 5 settled executions: {exec_rows:?}");
        let mut total_invocations = 0usize;
        for (eid, phase, gid, aid) in &exec_rows {
            // 3-table 1:1 join: team_executions <-> v2_approvals.attempt_id <-> m1_attempt.id!
            let matching_app = used_apps
                .iter()
                .find(|(a, g, _, teid)| {
                    Some(a.as_str()) == aid.as_deref() && g == gid && teid.as_deref() == Some(eid.as_str())
                })
                .unwrap_or_else(|| {
                    panic!("missing 1:1 v2_approvals row for exec={eid} phase={phase} gid={gid} aid={aid:?}")
                });
            let app_attempt_id =
                matching_app.2.as_deref().expect("used approval must carry non-empty attempt_id");
            let m1_attempts: Vec<String> = {
                let mut st = m1c.prepare("SELECT id FROM m1_attempt WHERE graph_id = ?1").unwrap();
                st.query_map([gid], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
            };
            assert_eq!(m1_attempts, vec![app_attempt_id.to_owned()], "phase {phase} 1:1 attempt_id mismatch");
            // Read real m1 node log and assert exact `[INVOCATION:...]` marker count == 1!
            let log = d.state.engine().unwrap().node_log(gid, "worker-1").unwrap();
            let inv_lines = log.lines().filter(|l| l.contains("[INVOCATION:")).count();
            assert_eq!(
                inv_lines, 1,
                "phase {phase} graph {gid} must have exactly 1 [INVOCATION:...] marker: {log}"
            );
            total_invocations += inv_lines;
        }
        assert_eq!(total_invocations, 5);
    }

    // 4. #3: Pause a NON-LEAD (Implementer) worker while team is in `awaiting_approval` ->
    //    approval MUST be dropped and team transitions to `paused` (never stranded in awaiting_approval),
    //    then resuming the worker finishes cleanly!
    let c_pause = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-f1，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_p = c_pause["team"]["team_id"].as_str().unwrap().to_owned();
    d.wait_team_status(&tid_p, &["awaiting_approval"]).await;
    let a_lead = d.pending_approvals().await;
    d.decide_approval(&a_lead[0], true).await;
    let wait_impl = d.wait_team_status(&tid_p, &["awaiting_approval"]).await;
    let p_impl_wid = wait_impl["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["role"] == "implementer")
        .unwrap()["worker_id"]
        .as_str()
        .unwrap()
        .to_owned();
    d.ok("v2.team.worker.pause", json!({ "worker_id": p_impl_wid })).await;
    let paused_non_lead = d.wait_team_status(&tid_p, &["paused"]).await;
    assert_eq!(paused_non_lead["team"]["status"], "paused");
    assert!(
        d.pending_approvals().await.is_empty(),
        "pausing non-lead during awaiting_approval must drop approval"
    );
    // Resume non-lead worker -> team re-enters awaiting_approval for a fresh approval!
    d.ok("v2.team.worker.pause", json!({ "worker_id": p_impl_wid, "resume": true })).await;
    d.wait_team_status(&tid_p, &["awaiting_approval"]).await;
    assert_eq!(d.pending_approvals().await.len(), 1);
    d.ok("v2.team.cancel", json!({ "team_id": tid_p })).await;
    assert!(d.pending_approvals().await.is_empty());

    // 5. #2: Cross-DB crash recovery for `intent` execution (approval created in V2Store before TeamStore bind)
    //    + approval start-failure callback (`on_approval_start_failed` leaves `awaiting_approval` cleanly)!
    let c_intent = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-f1，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_int = c_intent["team"]["team_id"].as_str().unwrap().to_owned();
    let wait_int = d.wait_team_status(&tid_int, &["awaiting_approval"]).await;
    let app_int_id = wait_int["team"]["approval_id"].as_str().unwrap().to_owned();
    d.stop().await;

    // Rewind `team_executions` back to `intent` and `team_runs` back to `planning` (simulating crash
    // right between `v2_store.request_approval` and `team_store.finalize_execution_intent`)!
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.execute(
            "UPDATE team_executions SET status = 'intent', approval_id = NULL WHERE team_id = ?1",
            [&tid_int],
        )
        .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'planning', approval_id = NULL, needs_resume = 1 WHERE team_id = ?1",
            [&tid_int],
        )
        .unwrap();
    }
    let mut d = w.start_real_egress().await;
    // Startup `resume()` MUST reconcile the `intent` row to the existing V2Store approval without creating a duplicate!
    let reconciled_int = d.wait_team_status(&tid_int, &["awaiting_approval"]).await;
    assert_eq!(reconciled_int["team"]["approval_id"], app_int_id);
    assert_eq!(d.pending_approvals().await.len(), 1);

    // Now test approval start-failure callback (#2): corrupt the graph_id on approval's graph so `start_graph`
    // fails inside `v2.approval.decide`, and assert the team IMMEDIATELY exits `awaiting_approval`!
    let app_fail = d.pending_approvals().await.remove(0);
    {
        let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        v2c.execute(
            "UPDATE v2_approvals SET graph_id = 'graph-nonexistent-999' WHERE approval_id = ?1",
            [app_fail["approval_id"].as_str().unwrap()],
        )
        .unwrap();
    }
    let start_err = d
        .call(
            "v2.approval.decide",
            json!({
                "approval_id": app_fail["approval_id"],
                "approve": true,
                "policy_version": app_fail["policy_version"],
                "model": app_fail["model"],
                "budget_usd": app_fail["budget_usd"],
            }),
        )
        .await
        .unwrap_err();
    assert!(!start_err.is_empty());
    let after_start_fail = d.ok("v2.team.get", json!({ "team_id": tid_int })).await;
    assert_ne!(
        after_start_fail["team"]["status"], "awaiting_approval",
        "team MUST NOT strand in awaiting_approval after start_graph fails: {after_start_fail}"
    );
    d.ok("v2.team.cancel", json!({ "team_id": tid_int })).await;

    // 6. Test cancel while awaiting_approval revokes pending approval (#3)!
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

    // 7. Test flipping high_sensitivity -> standard while awaiting_approval revokes approval & pauses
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
    // Only 1 new review graph + 2 orchestrate graphs may have run after re-entering reviewing; implementer never re-ran!
    assert!(
        graph_count_after <= graph_count_before + 3,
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

    // 3. #1: Model hard failure settles execution + feature + team atomically; restart NEVER recreates graph!
    let c3 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-hardfail，用 astra 审查 SCENARIO_IMPL_HARD_FAIL",
                "features": [{ "feature_id": "f-hardfail", "title": "Hard Fail" }]
            }),
        )
        .await;
    let tid3 = c3["team"]["team_id"].as_str().unwrap().to_owned();
    let failed3 = d.wait_team_status(&tid3, &["failed"]).await;
    assert_eq!(failed3["team"]["features"][0]["status"], "failed");
    let graphs_before_fail_restart: i64 = {
        let conn = rusqlite::Connection::open(&m1_db).unwrap();
        conn.query_row("SELECT COUNT(*) FROM m1_graph", [], |r| r.get(0)).unwrap()
    };
    {
        let conn = rusqlite::Connection::open(&teams_db).unwrap();
        let failed_exec_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM team_executions WHERE team_id = ?1 AND status = 'failed'",
                [&tid3],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(failed_exec_count, 1, "failed execution must be atomically recorded as failed");
    }
    d.stop().await;
    let d = w.start().await;
    let graphs_after_fail_restart: i64 = {
        let conn = rusqlite::Connection::open(&m1_db).unwrap();
        conn.query_row("SELECT COUNT(*) FROM m1_graph", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(graphs_after_fail_restart, graphs_before_fail_restart);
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

    // 2. Missing `findings`, multi-JSON, English outer contradiction, AND Chinese outer contradiction (#9, #10)
    //    ALL fail with ERR_INVALID_REVIEW_REPORT!
    for (fid, scenario) in [
        ("f-nofind", "SCENARIO_MISSING_FINDINGS"),
        ("f-multi", "SCENARIO_MULTI_JSON"),
        ("f-outer", "SCENARIO_OUTER_CONTRADICTION"),
        ("f-zh-outer", "SCENARIO_ZH_OUTER_CONTRADICTION"),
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

    // 3. #5: Real multi-turn Lead tool result feedback: Turn 1 spawns worker (`await_tool_results: true`),
    //    Turn 2 receives the REAL generated `wrk-...` ID in `[Previous Tool Call Results]` and calls
    //    `send_to_worker` with that exact `wrk-...` ID, and Implementer receives the directive!
    let c_mt = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 mt-f1，用 astra 审查 SCENARIO_LEAD_MULTI_TURN",
                "combo_test_cmd": "grep -q GOT_MULTI_TURN_DIRECTIVE mt-f1.txt"
            }),
        )
        .await;
    let tid_mt = c_mt["team"]["team_id"].as_str().unwrap().to_owned();
    let det_mt = d.wait_team_status(&tid_mt, &["awaiting_integration"]).await;
    assert_eq!(det_mt["team"]["integration_proposal"]["tests_passed"], true, "{det_mt}");
    let mt_impl = det_mt["workers"].as_array().unwrap().iter().find(|w| w["role"] == "implementer").unwrap();
    let mt_wid = mt_impl["worker_id"].as_str().unwrap();
    let lead_sent_to_spawned = det_mt["tool_calls"].as_array().unwrap().iter().any(|tc| {
        tc["tool_name"] == "send_to_worker"
            && tc["args_json"]["worker_id"] == mt_wid
            && tc["args_json"]["message"]
                .as_str()
                .is_some_and(|m| m.contains(&format!("MULTI_TURN_LEAD_DIRECTIVE_FOR_{mt_wid}")))
    });
    assert!(
        lead_sent_to_spawned,
        "Turn 2 Lead MUST have read real spawned worker_id {mt_wid} from tool feedback and sent directive: {det_mt}"
    );

    // 4. #5: Lead calling `propose_integration` during planning MUST be rejected (`ERR_INTEGRATION_PRECONDITION`)!
    let c_early = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-early，用 astra 审查 SCENARIO_LEAD_EARLY_PROPOSE"
            }),
        )
        .await;
    let tid_early = c_early["team"]["team_id"].as_str().unwrap().to_owned();
    let early_paused = d.wait_team_status(&tid_early, &["awaiting_user"]).await;
    assert!(
        early_paused["team"]["error"].as_str().unwrap_or("").contains("ERR_INTEGRATION_PRECONDITION"),
        "{early_paused}"
    );

    // 5. #6: Lead calling `spawn_worker(role="lead", feature_id=Some(...))` MUST be rejected (`ERR_ROLE_READONLY`)!
    let c_slot = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-slot，用 astra 审查 SCENARIO_LEAD_SPAWN_LEAD_SLOT"
            }),
        )
        .await;
    let tid_slot = c_slot["team"]["team_id"].as_str().unwrap().to_owned();
    let slot_paused = d.wait_team_status(&tid_slot, &["awaiting_user"]).await;
    assert!(
        slot_paused["team"]["error"].as_str().unwrap_or("").contains("ERR_ROLE_READONLY"),
        "{slot_paused}"
    );

    // 6. Non-JSON Lead output pauses in `awaiting_user` with `ERR_INVALID_LEAD_TOOL_CALL` (#6)!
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
                "test_digest": "none",
                "policy_version": unverified["team"]["policy_version"]
            })
        )
        .await
        .unwrap_err()
        .contains("ERR_COMBO_TEST_REQUIRED")
    );

    // #10: `select_candidate` on a `per_feature_review` team MUST be rejected (`ERR_INVALID_DECISION_FOR_POLICY`)!
    // (Use c_fail below which is in `awaiting_user` with `per_feature_review`!)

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
    assert!(
        d.call(
            "v2.team.user_decision",
            json!({ "team_id": tid_fail, "decision": "select_candidate", "feature_id": "f-combofail" })
        )
        .await
        .unwrap_err()
        .contains("ERR_INVALID_DECISION_FOR_POLICY"),
        "select_candidate MUST be refused on non-compete_and_select teams"
    );

    // 4. #10: `compete_and_select` where Lead OMITS `loop_policy` MUST inherit `compete_and_select`
    //    (NOT silently overwrite to `per_feature_review`!), pause for selection, and merge ONLY winner!
    let c_comp = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "Dual compete SCENARIO_COMPETE_OMIT_POLICY",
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
    assert_eq!(wait_sel["team"]["loop_policy"], "compete_and_select");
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
    let comp_pub = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_comp,
                "candidate_sha": cp["candidate_sha"],
                "expected_target_sha": cp["expected_target_sha"],
                "test_digest": cp["test_digest"],
                "policy_version": comp_ready["team"]["policy_version"]
            }),
        )
        .await;
    let comp_pub_ref = comp_pub["publish_ref"].as_str().unwrap();
    let comp_files = git(&w.alpha, &["ls-tree", "-r", "--name-only", comp_pub_ref]);
    assert!(comp_files.lines().any(|l| l == "candidate-b.txt"), "{comp_files}");
    assert!(
        !comp_files.lines().any(|l| l == "candidate-a.txt"),
        "losing candidate MUST NOT be published: {comp_files}"
    );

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
    let par_pub = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_par,
                "candidate_sha": pp["candidate_sha"],
                "expected_target_sha": pp["expected_target_sha"],
                "test_digest": pp["test_digest"],
                "policy_version": par_ready["team"]["policy_version"]
            }),
        )
        .await;
    let par_pub_ref = par_pub["publish_ref"].as_str().unwrap();
    let par_files = git(&w.alpha, &["ls-tree", "-r", "--name-only", par_pub_ref]);
    assert!(par_files.lines().any(|l| l == "feature-fe.txt"), "{par_files}");
    assert!(par_files.lines().any(|l| l == "feature-be.txt"), "{par_files}");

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

    // 2. #7: Unresolved reviewer model in NL MUST stay blocked EVEN IF `v2.team.resume` is called
    //    without supplying a reviewer — NEVER silently skip review to `Passed`!
    let unresolved = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature-revcheck，每完成一个用 mystery_reviewer 审查"
            }),
        )
        .await;
    assert_eq!(unresolved["preflight_ok"], false);
    assert_eq!(unresolved["team"]["status"], "awaiting_auth");
    let unres_tid = unresolved["team"]["team_id"].as_str().unwrap().to_owned();
    assert!(
        unresolved["team"]["missing_providers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["role"] == "reviewer" && m["reason"].as_str().unwrap_or("").contains("ERR_UNRESOLVED")),
        "{unresolved}"
    );
    // Calling `v2.team.resume` WITHOUT binding reviewer MUST STILL return `preflight_ok: false`!
    let still_blocked = d.ok("v2.team.resume", json!({ "team_id": unres_tid })).await;
    assert_eq!(
        still_blocked["preflight_ok"], false,
        "resume MUST NOT silently skip unresolved reviewer: {still_blocked}"
    );
    assert_eq!(still_blocked["team"]["status"], "awaiting_auth");
    // Now explicitly supply reviewer binding -> resumes, actually runs Reviewer, and passes!
    let fixed_resume = d
        .ok(
            "v2.team.resume",
            json!({
                "team_id": unres_tid,
                "role_bindings": { "reviewer": { "alias": "astra" } }
            }),
        )
        .await;
    assert_eq!(fixed_resume["preflight_ok"], true, "{fixed_resume}");
    let rev_done = d.wait_team_status(&unres_tid, &["awaiting_integration"]).await;
    assert_eq!(rev_done["team"]["features"][0]["latest_review"]["verdict"], "PASS");

    // #7: Ambiguous NL reviewer (two distinct models) MUST be blocked with ERR_AMBIGUOUS_ROLE_BINDING!
    let amb = d
        .ok(
            "v2.team.plan.parse",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-amb，用 astra 和 opus 审查"
            }),
        )
        .await;
    assert_eq!(amb["preflight_ok"], false, "{amb}");
    assert!(
        amb["missing_providers"].as_array().unwrap().iter().any(|m| m["role"] == "reviewer"
            && m["reason"].as_str().unwrap_or("").contains("ERR_AMBIGUOUS_ROLE_BINDING")),
        "{amb}"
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

    // 4. #8: Deterministic mid-run auth failure (`ERR_AUTH_EXPIRED` during recover-2 execution) MUST
    //    suspend the team to `awaiting_auth` (NEVER `failed`!), preserving Feature 1 `passed`, and then
    //    `v2.team.resume` finishes Feature 2 cleanly without re-running Feature 1!
    let agy_bin = w.dir().join("agy");
    let agy_tmp = w.dir().join("agy.tmp");
    fs::write(&agy_tmp, TEAM_AGENT.replace("MIDRUN_AUTH_FAIL=0", "MIDRUN_AUTH_FAIL=1")).unwrap();
    fs::set_permissions(&agy_tmp, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&agy_tmp, &agy_bin).unwrap();

    let c_mid = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER",
            }),
        )
        .await;
    let mid_tid = c_mid["team"]["team_id"].as_str().unwrap().to_owned();
    let mid_state = d.wait_team_status(&mid_tid, &["awaiting_auth"]).await;
    assert_eq!(mid_state["team"]["status"], "awaiting_auth", "{mid_state}");
    assert_eq!(mid_state["team"]["features"][0]["status"], "passed");
    let f1_sha = mid_state["team"]["features"][0]["commit_sha"].as_str().unwrap().to_owned();

    // Restore `agy` auth -> `v2.team.resume` finishes Feature 2 without re-running Feature 1!
    fs::write(&agy_tmp, TEAM_AGENT).unwrap();
    fs::set_permissions(&agy_tmp, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&agy_tmp, &agy_bin).unwrap();
    let r2 = d.ok("v2.team.resume", json!({ "team_id": mid_tid })).await;
    assert_eq!(r2["preflight_ok"], true, "{r2}");
    let fin = d.wait_team_status(&mid_tid, &["awaiting_integration"]).await;
    assert_eq!(fin["team"]["features"][0]["commit_sha"].as_str(), Some(f1_sha.as_str()));
    assert_eq!(fin["team"]["features"][1]["status"], "passed");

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

    // 2. #4: `steer_worker` on finished Lead (or any worker when team is in `awaiting_integration`)
    //    MUST be rejected with `ERR_WORKER_NO_NEXT_TURN` instead of silently queued!
    assert!(
        d1.call("v2.team.worker.steer", json!({ "worker_id": lead_wid, "message": "late lead steer" }))
            .await
            .unwrap_err()
            .contains("ERR_WORKER_NO_NEXT_TURN")
    );

    // 3. #13: Dirty worktree MUST refuse `discard_worker` (`ERR_WORKTREE_DIRTY`) and preserve directory!
    let impl_w = ready_lp["workers"].as_array().unwrap().iter().find(|w| w["role"] == "implementer").unwrap();
    let impl_wid = impl_w["worker_id"].as_str().unwrap().to_owned();
    let wt_path = PathBuf::from(impl_w["worktree_path"].as_str().unwrap());
    assert!(wt_path.is_dir());
    let dirty_file = wt_path.join("uncommitted_user_edit.txt");
    fs::write(&dirty_file, "preserve me\n").unwrap();
    let dirty_err = d1
        .call("v2.team.worker.discard", json!({ "worker_id": impl_wid, "reason": "drop dirty" }))
        .await
        .unwrap_err();
    assert!(dirty_err.contains("ERR_WORKTREE_DIRTY"), "{dirty_err}");
    assert!(dirty_file.exists(), "dirty worktree MUST be preserved on disk!");
    fs::remove_file(&dirty_file).unwrap();

    // Now clean worktree discard succeeds, invalidates `integration_proposal` (#4), cleans up worktree,
    // and terminal worker rejects `steer` (#5)!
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

    // 4. #15: Session title scrub-before-truncate + `combo_test_cmd` display redaction across
    //    `plan.parse`, `team.get`, `team.list`, and `integration_proposal` while sandbox runs real command!
    let beta_added = d1.ok("v2.project.add", json!({ "repo_path": w.beta, "name": "Beta Redact" })).await;
    let beta_pid = beta_added["project"]["project_id"].as_str().unwrap().to_owned();
    let goal_with_secret = "用 neon 实现 f-sec，用 astra 审查 key=sk-ant-api03-titlesecret7777777777";
    let combo_with_secret = "test -n \"sk-ant-api03-combosecret8888888888\" && test -f f-sec.txt";
    let parsed_sec = d1
        .ok(
            "v2.team.plan.parse",
            json!({
                "project_id": beta_pid,
                "goal": goal_with_secret,
                "features": [{ "feature_id": "f-sec", "title": "Sec" }],
                "combo_test_cmd": combo_with_secret
            }),
        )
        .await;
    assert!(!parsed_sec.to_string().contains("titlesecret7777777777"), "{parsed_sec}");
    assert!(!parsed_sec.to_string().contains("combosecret8888888888"), "{parsed_sec}");

    let c_sec = d1
        .ok(
            "v2.team.create",
            json!({
                "project_id": beta_pid,
                "goal": goal_with_secret,
                "features": [{ "feature_id": "f-sec", "title": "Sec" }],
                "combo_test_cmd": combo_with_secret
            }),
        )
        .await;
    let sec_tid = c_sec["team"]["team_id"].as_str().unwrap().to_owned();
    let sec_sid = c_sec["team"]["session_id"].as_str().unwrap().to_owned();
    let sec_sessions = d1.ok("v2.session.list", json!({ "project_id": beta_pid })).await;
    let sec_sess = sec_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["session_id"] == sec_sid)
        .expect("auto-created session must exist");
    assert!(
        !sec_sess.to_string().contains("titlesecret7777777777"),
        "session title leaked secret: {sec_sess}"
    );

    let sec_ready = d1.wait_team_status(&sec_tid, &["awaiting_integration"]).await;
    assert_eq!(sec_ready["team"]["integration_proposal"]["tests_passed"], true, "{sec_ready}");
    assert!(
        !sec_ready.to_string().contains("combosecret8888888888"),
        "team.get leaked combo secret: {sec_ready}"
    );
    let sec_list = d1.ok("v2.team.list", json!({ "project_id": beta_pid })).await;
    assert!(
        !sec_list.to_string().contains("combosecret8888888888"),
        "team.list leaked combo secret: {sec_list}"
    );

    // 5. #4: Steer sequence CAS race via `before_steer_bind` hook — steer arriving AFTER prompt snapshot
    //    and BEFORE execution bind triggers rebuild so the actual engine receives `STEER_CAS_RACE_TAG`!
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let injected = Arc::new(AtomicBool::new(false));
    let injected_c = Arc::clone(&injected);
    let teams_db_c = teams_db.clone();
    d1.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_steer_bind" && !injected_c.load(Ordering::SeqCst) {
            let conn = rusqlite::Connection::open(&teams_db_c).unwrap();
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT worker_id, team_id FROM team_workers WHERE role = 'implementer' AND feature_id = 'f-cas-steer' ORDER BY created_at_ms DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .ok();
            if let Some((wid, tid)) = row
                && !injected_c.swap(true, Ordering::SeqCst)
            {
                let _ = conn.execute(
                    "INSERT INTO team_worker_messages (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                     VALUES (?1, ?2, 'user_steer', 'user', 'STEER_CAS_RACE_TAG', 0, ?3)",
                    rusqlite::params![wid, tid, now_wall_ms() as i64],
                );
            }
        }
    })));
    let c_cas = d1
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-cas-steer，用 astra 审查",
                "features": [{ "feature_id": "f-cas-steer", "title": "Steer CAS Race" }],
                "combo_test_cmd": "grep -q GOT_STEER_CAS_RACE f-cas-steer.txt"
            }),
        )
        .await;
    let cas_tid = c_cas["team"]["team_id"].as_str().unwrap().to_owned();
    let cas_ready = d1.wait_team_status(&cas_tid, &["awaiting_integration"]).await;
    d1.state.set_team_stage_hook_for_test(None);
    assert!(injected.load(Ordering::SeqCst), "before_steer_bind hook must have fired");
    assert_eq!(
        cas_ready["team"]["integration_proposal"]["tests_passed"], true,
        "engine MUST have received STEER_CAS_RACE_TAG after CAS retry: {cas_ready}"
    );

    // 6. Reviewer ReadOnlySnapshot attack rejected + main repo & worktree untouched!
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

#[tokio::test(flavor = "multi_thread")]
async fn round3_stop_timeout_cross_pause_discard_wakes_and_used_approval_restart() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    // 1. #2: StopTimeout during discard freezes team in `awaiting_user`, preserves worktree &
    //    `active_graph_id`, refuses `pause(resume=true)`; and restart reconciles `stopping` worker!
    let mut d = w.start().await;
    let c_stop = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-stoptimeout，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-stoptimeout", "title": "Stop Timeout" }]
            }),
        )
        .await;
    let tid_st = c_stop["team"]["team_id"].as_str().unwrap().to_owned();
    let (impl_wid, impl_wt) = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid_st })).await;
            if let Some(w_row) = g["workers"].as_array().unwrap().iter().find(|x| {
                x["role"] == "implementer"
                    && x["active_graph_id"].is_string()
                    && x["worktree_path"].is_string()
            }) {
                found = Some((
                    w_row["worker_id"].as_str().unwrap().to_owned(),
                    PathBuf::from(w_row["worktree_path"].as_str().unwrap()),
                ));
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        found.expect("running implementer with graph and worktree")
    };
    d.state.inject_team_stop_timeout_once_for_test(true);
    let stop_err = d
        .call("v2.team.worker.discard", json!({ "worker_id": impl_wid, "reason": "timeout test" }))
        .await
        .unwrap_err();
    assert!(stop_err.contains("ERR_STOP_TIMEOUT"), "{stop_err}");
    let after_to = d.ok("v2.team.get", json!({ "team_id": tid_st })).await;
    assert_eq!(after_to["team"]["status"], "awaiting_user", "{after_to}");
    assert!(after_to["team"]["error"].as_str().unwrap_or("").contains("ERR_STOP_TIMEOUT_RECONCILING"));
    let st_worker =
        after_to["workers"].as_array().unwrap().iter().find(|x| x["worker_id"] == impl_wid).unwrap();
    assert_eq!(st_worker["status"], "stopping");
    assert!(st_worker["active_graph_id"].is_string(), "graph_id must be preserved on StopTimeout");
    assert!(impl_wt.is_dir(), "worktree MUST NOT be deleted on StopTimeout!");
    // Refuses resuming a `stopping` worker!
    let res_err =
        d.call("v2.team.worker.pause", json!({ "worker_id": impl_wid, "resume": true })).await.unwrap_err();
    assert!(res_err.contains("ERR_WORKER_NOT_RESUMABLE"), "{res_err}");
    d.stop().await;

    // Restart with `stopping` worker -> startup `resume()` keeps it frozen in `awaiting_user`,
    // and two-phase `cancel_team` (#1) REFUSES to cancel/delete worktree while process exit is unproven!
    let mut d = w.start().await;
    let after_restart = d.ok("v2.team.get", json!({ "team_id": tid_st })).await;
    assert_eq!(after_restart["team"]["status"], "awaiting_user", "{after_restart}");
    let cancel_unconfirmed = d.call("v2.team.cancel", json!({ "team_id": tid_st })).await.unwrap_err();
    assert!(
        cancel_unconfirmed.contains("ERR_PROCESS_UNCONFIRMED")
            || cancel_unconfirmed.contains("ERR_STOP_TIMEOUT"),
        "two-phase cancel MUST refuse unproven stop instead of deleting worktree: {cancel_unconfirmed}"
    );
    assert!(impl_wt.is_dir(), "worktree MUST remain preserved while stop is unconfirmed!");

    // 2. #5: Cross-pause idle Implementer while Reviewer is active MUST NOT clear Reviewer's `active_execution_id`!
    let c_xp = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-xpause，用 astra 审查 SLOW_REVIEWER",
                "features": [{ "feature_id": "f-xpause", "title": "Cross Pause" }]
            }),
        )
        .await;
    let tid_xp = c_xp["team"]["team_id"].as_str().unwrap().to_owned();
    let (xp_impl_wid, rev_exec_before) = {
        let mut found = None;
        for _ in 0..300 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid_xp })).await;
            let feat = &g["team"]["features"][0];
            if feat["status"] == "reviewing"
                && feat["active_execution_id"].is_string()
                && feat["implementer_worker_id"].is_string()
            {
                found = Some((
                    feat["implementer_worker_id"].as_str().unwrap().to_owned(),
                    feat["active_execution_id"].as_str().unwrap().to_owned(),
                ));
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        found.expect("feature in reviewing with active reviewer execution")
    };
    d.ok("v2.team.worker.pause", json!({ "worker_id": xp_impl_wid })).await;
    let after_xp = d.ok("v2.team.get", json!({ "team_id": tid_xp })).await;
    let feat_after = &after_xp["team"]["features"][0];
    if feat_after["status"] == "reviewing" {
        assert_eq!(
            feat_after["active_execution_id"].as_str(),
            Some(rev_exec_before.as_str()),
            "pausing idle implementer MUST NOT clear running reviewer's active_execution_id!"
        );
    }
    let xp_done = d.wait_team_status(&tid_xp, &["awaiting_integration"]).await;
    assert_eq!(xp_done["team"]["features"][0]["status"], "passed");
    d.stop().await;

    // 3. #3, #5, #18: HighSensitivity tests with real EgressManager:
    //    (a) Ordinary non-team `v2.worker.create` approval stays untouched by team startup sweep!
    //    (b) Discard worker during `awaiting_approval` drops approval & actively wakes driver WITHOUT restart!
    //    (c) `after_approval_created_before_bind` race with approve AND reject handled idempotently!
    //    (d) Approved `used` unsettled restart takeover (zero duplicate approval/execution)!
    let mut d = w.start_real_egress().await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    // (a) Create an ordinary non-team worker approval via `v2.worker.create`.
    let non_team = d
        .ok(
            "v2.worker.create",
            json!({
                "project_id": "proj-default",
                "title": "Ordinary Non-Team Task",
                "prompt": "do ordinary work",
                "allowed_paths": ["where.txt"],
                "harness": "codex",
                "model": "gpt-6.3-astra"
            }),
        )
        .await;
    let non_team_app_id = non_team["approval"]["approval_id"].as_str().unwrap().to_owned();
    d.stop().await;

    // Restart -> team startup orphan sweep MUST NOT touch ordinary non-team approval (#3)!
    let mut d = w.start_real_egress().await;
    let apps_after_sweep = d.pending_approvals().await;
    assert!(
        apps_after_sweep.iter().any(|a| a["approval_id"] == non_team_app_id),
        "team orphan sweep MUST NOT drop ordinary non-team approval: {apps_after_sweep:?}"
    );
    // Reject the non-team approval to keep pending list clean.
    let nt_app = apps_after_sweep.into_iter().find(|a| a["approval_id"] == non_team_app_id).unwrap();
    d.decide_approval(&nt_app, false).await;

    // (b) Discard worker during `awaiting_approval` on a 2-feature team -> wakes driver WITHOUT restart
    //     and advances directly to Feature 2's approval (#5)!
    let c_dw = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER"
            }),
        )
        .await;
    let tid_dw = c_dw["team"]["team_id"].as_str().unwrap().to_owned();
    d.wait_team_status(&tid_dw, &["awaiting_approval"]).await;
    let dw_lead_app = d.pending_approvals().await.remove(0);
    d.decide_approval(&dw_lead_app, true).await;

    let dw_f1_wait = d.wait_team_status(&tid_dw, &["awaiting_approval"]).await;
    let dw_f1_app_id = dw_f1_wait["team"]["approval_id"].as_str().unwrap().to_owned();
    let dw_f1_wid = dw_f1_wait["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["feature_id"] == "recover-1")
        .unwrap()["worker_id"]
        .as_str()
        .unwrap()
        .to_owned();
    d.ok("v2.team.worker.discard", json!({ "worker_id": dw_f1_wid, "reason": "skip f1" })).await;
    // WITHOUT restarting, driver MUST wake up and request approval for Feature 2 (`recover-2`)!
    let mut got_f2_app = false;
    for _ in 0..200 {
        let g = d.ok("v2.team.get", json!({ "team_id": tid_dw })).await;
        if g["team"]["status"] == "awaiting_approval"
            && g["team"]["approval_id"].as_str().is_some_and(|a| a != dw_f1_app_id)
        {
            got_f2_app = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_f2_app, "discarding awaiting_approval worker MUST actively wake driver without restart!");
    d.ok("v2.team.cancel", json!({ "team_id": tid_dw })).await;

    // (c) Deterministic interleaving during `after_approval_created_before_bind` (#3):
    //     Case 1: approval is REJECTED in V2Store before TeamStore finalize -> team cancels cleanly!
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let v2_db_rej = v2_db.clone();
    let fired_rej = Arc::new(AtomicBool::new(false));
    let fired_rej_c = Arc::clone(&fired_rej);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_approval_created_before_bind" && !fired_rej_c.swap(true, Ordering::SeqCst) {
            let conn = rusqlite::Connection::open(&v2_db_rej).unwrap();
            conn.execute("UPDATE v2_approvals SET state = 'rejected' WHERE state = 'pending'", []).unwrap();
        }
    })));
    let c_race_rej = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-f1，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_race_rej = c_race_rej["team"]["team_id"].as_str().unwrap().to_owned();
    let rej_res = d.wait_team_status(&tid_race_rej, &["cancelled"]).await;
    assert_eq!(rej_res["team"]["status"], "cancelled", "{rej_res}");
    assert!(fired_rej.load(Ordering::SeqCst));
    d.state.set_team_stage_hook_for_test(None);

    //     Case 2: approval is APPROVED in V2Store before TeamStore finalize -> idempotently starts & advances!
    let v2_db_app = v2_db.clone();
    let fired_app = Arc::new(AtomicBool::new(false));
    let fired_app_c = Arc::clone(&fired_app);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_approval_created_before_bind" && !fired_app_c.swap(true, Ordering::SeqCst) {
            let conn = rusqlite::Connection::open(&v2_db_app).unwrap();
            conn.execute("UPDATE v2_approvals SET state = 'approved' WHERE state = 'pending'", []).unwrap();
        }
    })));
    let c_race_app = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-f1，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_race_app = c_race_app["team"]["team_id"].as_str().unwrap().to_owned();
    // Lead approval was auto-approved during the hook window, so team MUST advance past Lead planning
    // straight to Implementer `awaiting_approval`!
    let race_app_state = d.wait_team_status(&tid_race_app, &["awaiting_approval"]).await;
    assert!(fired_app.load(Ordering::SeqCst));
    assert!(
        race_app_state["workers"].as_array().unwrap().iter().any(|x| x["role"] == "implementer"),
        "approval during bind window MUST advance cleanly to implementer: {race_app_state}"
    );
    d.state.set_team_stage_hook_for_test(None);

    // (d) #18: Approved `used` (with `attempt_id`) unsettled restart takeover!
    //     Approve Implementer -> wait for Lead orchestrate approval -> rewind Implementer's
    //     `team_executions` back to `pending_approval` while `v2_approvals.state` is ALREADY `'used'`!
    let impl_app = d.pending_approvals().await.remove(0);
    let impl_app_id = impl_app["approval_id"].as_str().unwrap().to_owned();
    d.decide_approval(&impl_app, true).await;
    d.wait_team_status(&tid_race_app, &["awaiting_approval"]).await;
    d.stop().await;

    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");
    let impl_exec_id: String = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let (eid, gid, wid): (String, String, String) = tc
            .query_row(
                "SELECT execution_id, graph_id, worker_id FROM team_executions
                 WHERE team_id = ?1 AND phase = 'implement' LIMIT 1",
                [&tid_race_app],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        // Cancel the newer lead orchestrate execution so we cleanly rewind to the `used`-but-unsettled implementer!
        tc.execute(
            "DELETE FROM team_executions WHERE team_id = ?1 AND phase = 'orchestrate'",
            [&tid_race_app],
        )
        .unwrap();
        tc.execute("UPDATE team_executions SET status = 'pending_approval' WHERE execution_id = ?1", [&eid])
            .unwrap();
        tc.execute(
            "UPDATE team_workers SET status = 'running', active_graph_id = ?2, active_approval_id = ?3 WHERE worker_id = ?1",
            rusqlite::params![wid, gid, impl_app_id],
        )
        .unwrap();
        tc.execute(
            "UPDATE team_features SET status = 'implementing', active_execution_id = ?2 WHERE team_id = ?1",
            rusqlite::params![tid_race_app, eid],
        )
        .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'awaiting_approval', approval_id = ?2, lead_step_pending = 0 WHERE team_id = ?1",
            rusqlite::params![tid_race_app, impl_app_id],
        )
        .unwrap();
        eid
    };
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let st: String = v2c
            .query_row("SELECT state FROM v2_approvals WHERE approval_id = ?1", [&impl_app_id], |r| r.get(0))
            .unwrap();
        assert_eq!(st, "used", "implementer approval must already be in `used` state");
        // Drop the newer pending lead orchestrate approval so only the used implementer approval is reconciled.
        v2c.execute("UPDATE v2_approvals SET state = 'invalidated' WHERE state = 'pending'", []).unwrap();
    }
    let impl_attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let gid: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE execution_id = ?1", [&impl_exec_id], |r| {
                r.get(0)
            })
            .unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&gid], |r| r.get(0)).unwrap()
    };

    // Restart -> `reconcile_awaiting_approval` sees `state == 'used'`, marks running, and settles
    // idempotently WITHOUT creating any duplicate approval or re-running the implementer graph!
    let mut d = w.start_real_egress().await;
    let took_over = d.wait_team_status(&tid_race_app, &["awaiting_approval"]).await;
    assert_eq!(took_over["team"]["features"][0]["status"], "reviewing", "{took_over}");
    let impl_attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let gid: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE execution_id = ?1", [&impl_exec_id], |r| {
                r.get(0)
            })
            .unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&gid], |r| r.get(0)).unwrap()
    };
    assert_eq!(impl_attempts_after, impl_attempts_before, "used-approval restart MUST NOT re-execute!");
    d.ok("v2.team.cancel", json!({ "team_id": tid_race_app })).await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round3_lead_orchestrate_multiturn_resume_nl_mixed_and_rebind_swap() {
    let w = World::new();
    let mut d = w.start().await;

    // 1. #17: `plan.parse` redaction on BOTH default-derived features (long goal with secret right
    //    across the 60-byte clip boundary!) AND explicit `FeatureInput` titles & descriptions!
    let boundary_goal =
        format!("用 neon 实现 {}key=sk-ant-api03-boundarysecret5555555555，用 astra 审查", "A".repeat(42));
    let parsed_def =
        d.ok("v2.team.plan.parse", json!({ "project_id": "proj-default", "goal": boundary_goal })).await;
    assert!(
        !parsed_def.to_string().contains("boundarysecret5555555555")
            && !parsed_def.to_string().contains("sk-ant-api03-"),
        "default-derived features MUST scrub BEFORE truncating: {parsed_def}"
    );
    let parsed_exp = d
        .ok(
            "v2.team.plan.parse",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 feature，用 astra 审查",
                "features": [{
                    "feature_id": "f-exp-sec",
                    "title": "Build token=sk-ant-api03-explicitTitle9999999999",
                    "description": "Use secret=sk-ant-api03-explicitDesc8888888888"
                }]
            }),
        )
        .await;
    assert!(!parsed_exp.to_string().contains("explicitTitle9999999999"), "{parsed_exp}");
    assert!(!parsed_exp.to_string().contains("explicitDesc8888888888"), "{parsed_exp}");

    // 2. #9: Mixed KNOWN + UNKNOWN reviewer models (`用 neon 实现，用 astra 审查，再用 unknown_model 复审`)
    //    MUST detect `unknown_model` and stay blocked on empty `v2.team.resume` until explicitly bound!
    let mixed = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-mix，用 astra 审查，再用 unknown_model 复审"
            }),
        )
        .await;
    assert_eq!(mixed["preflight_ok"], false, "{mixed}");
    assert_eq!(mixed["team"]["status"], "awaiting_auth");
    let mix_tid = mixed["team"]["team_id"].as_str().unwrap().to_owned();
    assert!(
        mixed["team"]["missing_providers"].as_array().unwrap().iter().any(|m| {
            m["role"] == "reviewer" && m["reason"].as_str().unwrap_or("").contains("unknown_model")
        }),
        "mixed known+unknown reviewer MUST capture unknown_model: {mixed}"
    );
    let mix_empty = d.ok("v2.team.resume", json!({ "team_id": mix_tid })).await;
    assert_eq!(mix_empty["preflight_ok"], false, "empty resume MUST stay blocked: {mix_empty}");
    let mix_fixed = d
        .ok(
            "v2.team.resume",
            json!({
                "team_id": mix_tid,
                "role_bindings": { "reviewer": { "alias": "astra" } }
            }),
        )
        .await;
    assert_eq!(mix_fixed["preflight_ok"], true, "{mix_fixed}");
    d.wait_team_status(&mix_tid, &["awaiting_integration"]).await;

    // 3. #8: Real Lead `phase = "orchestrate"` reads Implementer report via `read_worker_report`
    //    (`await_tool_results: true`), extracts real `commit_sha`, and sends directive to worker!
    let c_orch = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-orch，用 astra 审查 SCENARIO_LEAD_ORCHESTRATE_READ_THEN_DIRECT",
                "features": [{ "feature_id": "f-orch", "title": "Lead Orchestrate" }]
            }),
        )
        .await;
    let tid_orch = c_orch["team"]["team_id"].as_str().unwrap().to_owned();
    let orch_done = d.wait_team_status(&tid_orch, &["awaiting_integration"]).await;
    let real_sha8 = &orch_done["team"]["features"][0]["commit_sha"].as_str().unwrap()[..8];
    let lead_read_and_directed = orch_done["tool_calls"].as_array().unwrap().iter().any(|tc| {
        tc["tool_name"] == "send_to_worker"
            && tc["args_json"]["message"]
                .as_str()
                .is_some_and(|m| m.contains(&format!("LEAD_READ_REPORT_SHA_{real_sha8}")))
    });
    assert!(
        lead_read_and_directed,
        "Lead MUST read real commit_sha {real_sha8} in orchestrate phase and emit send_to_worker: {orch_done}"
    );

    // 4. #8: Multi-turn Lead planning paused right after turn 1 preserves `planning_completed = false`
    //    and `planning_round = 1`, resuming cleanly into turn 2!
    let c_mt_pause = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 mt-f1，用 astra 审查 SCENARIO_LEAD_MULTI_TURN SLOW_WORKER",
                "combo_test_cmd": "grep -q GOT_MULTI_TURN_DIRECTIVE mt-f1.txt"
            }),
        )
        .await;
    let tid_mtp = c_mt_pause["team"]["team_id"].as_str().unwrap().to_owned();
    let lead_wid_mtp = c_mt_pause["workers"][0]["worker_id"].as_str().unwrap().to_owned();
    // Wait until turn 1 completed (`planning_round == 1`, `planning_completed == false`), then pause Lead!
    let mut paused_on_turn2 = false;
    for _ in 0..300 {
        let g = d.ok("v2.team.get", json!({ "team_id": tid_mtp })).await;
        if g["team"]["planning_round"] == 1 && g["team"]["planning_completed"] == false {
            d.ok("v2.team.worker.pause", json!({ "worker_id": lead_wid_mtp })).await;
            paused_on_turn2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(paused_on_turn2, "should catch multi-turn planning between round 1 and round 2");
    let p_state = d.wait_team_status(&tid_mtp, &["paused"]).await;
    assert_eq!(p_state["team"]["planning_completed"], false);
    assert_eq!(p_state["team"]["planning_round"], 1);
    d.ok("v2.team.worker.pause", json!({ "worker_id": lead_wid_mtp, "resume": true })).await;
    let mtp_done = d.wait_team_status(&tid_mtp, &["awaiting_integration"]).await;
    assert_eq!(mtp_done["team"]["planning_completed"], true);
    assert_eq!(mtp_done["team"]["planning_round"], 2);
    assert_eq!(mtp_done["team"]["integration_proposal"]["tests_passed"], true);

    // 5. #6: Steer during Lead's FINAL running `orchestrate` turn (`SLOW_FINAL_LEAD`) MUST be rejected!
    let c_fl = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-finalsteer，用 astra 审查 SLOW_FINAL_LEAD",
                "features": [{ "feature_id": "f-finalsteer", "title": "Final Lead Steer" }]
            }),
        )
        .await;
    let tid_fl = c_fl["team"]["team_id"].as_str().unwrap().to_owned();
    let fl_lead_wid = c_fl["workers"][0]["worker_id"].as_str().unwrap().to_owned();
    let mut caught_final_running = false;
    for _ in 0..300 {
        let g = d.ok("v2.team.get", json!({ "team_id": tid_fl })).await;
        let lead_w = g["workers"].as_array().unwrap().iter().find(|x| x["worker_id"] == fl_lead_wid).unwrap();
        if g["team"]["features"][0]["status"] == "passed" && lead_w["status"] == "running" {
            let err = d
                .call(
                    "v2.team.worker.steer",
                    json!({ "worker_id": fl_lead_wid, "message": "too late steer" }),
                )
                .await
                .unwrap_err();
            assert!(err.contains("ERR_WORKER_NO_NEXT_TURN"), "{err}");
            caught_final_running = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(caught_final_running, "must test steer rejection during running final Lead turn");
    d.wait_team_status(&tid_fl, &["awaiting_integration"]).await;

    // 6. #10: Mid-run auth failure AFTER worker creation -> `v2.team.resume` swaps `implementer` to
    //    replacement model `astra` (`codex`) -> supersedes old worker cleanly without `ERR_WORKER_BINDING_MISMATCH`!
    let agy_bin = w.dir().join("agy");
    let agy_tmp = w.dir().join("agy.tmp");
    fs::write(&agy_tmp, TEAM_AGENT.replace("MIDRUN_AUTH_FAIL=0", "MIDRUN_AUTH_FAIL=1")).unwrap();
    fs::set_permissions(&agy_tmp, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&agy_tmp, &agy_bin).unwrap();

    let c_swap = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER"
            }),
        )
        .await;
    let swap_tid = c_swap["team"]["team_id"].as_str().unwrap().to_owned();
    let swap_auth = d.wait_team_status(&swap_tid, &["awaiting_auth"]).await;
    assert_eq!(swap_auth["team"]["features"][0]["status"], "passed");
    assert!(
        swap_auth["team"]["features"][1]["implementer_worker_id"].is_string(),
        "recover-2 worker was already created before auth failed!"
    );
    let old_r2_wid = swap_auth["team"]["features"][1]["implementer_worker_id"].as_str().unwrap().to_owned();

    // Swap `implementer` from broken `neon` to working `astra` (`codex`) WITHOUT fixing `agy`!
    let swapped = d
        .ok(
            "v2.team.resume",
            json!({
                "team_id": swap_tid,
                "role_bindings": { "implementer": { "alias": "astra" } }
            }),
        )
        .await;
    assert_eq!(swapped["preflight_ok"], true, "{swapped}");
    let swap_done = d.wait_team_status(&swap_tid, &["awaiting_integration"]).await;
    assert_eq!(swap_done["team"]["features"][1]["status"], "passed");
    let new_r2_wid = swap_done["team"]["features"][1]["implementer_worker_id"].as_str().unwrap();
    assert_ne!(new_r2_wid, old_r2_wid, "replacement model must spawn a fresh worker cleanly");
    let old_w =
        swap_done["workers"].as_array().unwrap().iter().find(|x| x["worker_id"] == old_r2_wid).unwrap();
    assert_eq!(old_w["status"], "cancelled", "superseded worker must be retired cleanly");

    // Restore `agy` script.
    fs::write(&agy_tmp, TEAM_AGENT).unwrap();
    fs::set_permissions(&agy_tmp, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&agy_tmp, &agy_bin).unwrap();

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round3_proposal_cas_concurrent_cancel_policy_and_branch_ownership() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    let mut d = w.start().await;

    // 1. #11: Worker discarded DURING `combo_test_cmd` -> `set_integration_proposal_cas` MUST reject
    //    with `ERR_PROPOSAL_STALE` (no stale proposal saved, candidate branch removed)!
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let teams_db_c = teams_db.clone();
    let discarded_mid_test = Arc::new(AtomicBool::new(false));
    let discarded_mid_test_c = Arc::clone(&discarded_mid_test);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "during_combo_test" && !discarded_mid_test_c.swap(true, Ordering::SeqCst) {
            // Simulate concurrent worker discard bumping `team_runs.version` & cancelling feature mid-test!
            let conn = rusqlite::Connection::open(&teams_db_c).unwrap();
            conn.execute(
                "UPDATE team_features SET status = 'cancelled' WHERE feature_id = 'f-comborace'",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE team_runs SET version = version + 1 WHERE team_id IN (SELECT team_id FROM team_features WHERE feature_id = 'f-comborace')",
                [],
            )
            .unwrap();
        }
    })));
    let c_cr = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-comborace，用 astra 审查",
                "features": [{ "feature_id": "f-comborace", "title": "Combo Race" }],
                "combo_test_cmd": "test -f f-comborace.txt"
            }),
        )
        .await;
    let tid_cr = c_cr["team"]["team_id"].as_str().unwrap().to_owned();
    let cr_done = d.wait_team_status(&tid_cr, &["failed"]).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(discarded_mid_test.load(Ordering::SeqCst));
    assert!(cr_done["team"]["integration_proposal"].is_null(), "stale proposal MUST NOT be saved: {cr_done}");
    assert!(
        git(&w.alpha, &["branch", "--list", &format!("wovra-team/{tid_cr}/candidate")]).is_empty(),
        "aborted candidate branch must be cleaned up"
    );

    // 2. #13: Concurrent `approve_integration` vs `cancel_team` & vs policy flip serialized!
    let c_ser = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-serial，用 astra 审查",
                "features": [{ "feature_id": "f-serial", "title": "Serial Publish" }],
                "combo_test_cmd": "test -f f-serial.txt"
            }),
        )
        .await;
    let tid_ser = c_ser["team"]["team_id"].as_str().unwrap().to_owned();
    let ser_ready = d.wait_team_status(&tid_ser, &["awaiting_integration"]).await;
    let sp = &ser_ready["team"]["integration_proposal"];
    // While `approve_integration` is in `before_git_cas` (holding `team_lock` and `pending_merge`!),
    // launch a concurrent `v2.team.cancel` over a second IPC connection -> MUST wait for `team_lock`
    // and then fail with `ERR_TEAM_TERMINAL` (NEVER marking a published team `cancelled`)!
    let sock_path = w.dir().join("d.sock");
    let tid_ser_c = tid_ser.clone();
    let cancel_result = Arc::new(std::sync::Mutex::new(None::<Result<Value, String>>));
    let cancel_result_c = Arc::clone(&cancel_result);
    let launched_cancel = Arc::new(AtomicBool::new(false));
    let launched_cancel_c = Arc::clone(&launched_cancel);
    let rt_handle = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_git_cas" && !launched_cancel_c.swap(true, Ordering::SeqCst) {
            let spath = sock_path.clone();
            let tid_inner = tid_ser_c.clone();
            let res_slot = Arc::clone(&cancel_result_c);
            rt_handle.spawn(async move {
                let mut s2 = UnixStream::connect(&spath).await.unwrap();
                let r = rpc(&mut s2, 500, "v2.team.cancel", json!({ "team_id": tid_inner })).await;
                *res_slot.lock().unwrap() = Some(r);
            });
            std::thread::sleep(Duration::from_millis(120));
        }
    })));
    let pub_ser = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_ser,
                "candidate_sha": sp["candidate_sha"],
                "expected_target_sha": sp["expected_target_sha"],
                "test_digest": sp["test_digest"],
                "policy_version": ser_ready["team"]["policy_version"]
            }),
        )
        .await;
    d.state.set_team_stage_hook_for_test(None);
    assert_eq!(pub_ser["team"]["status"], "completed");
    for _ in 0..100 {
        if cancel_result.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let cancel_err = cancel_result.lock().unwrap().take().expect("concurrent cancel completed").unwrap_err();
    assert!(
        cancel_err.contains("ERR_TEAM_TERMINAL") || cancel_err.contains("ERR_MERGE_IN_PROGRESS"),
        "concurrent cancel must fail cleanly after serialized publish: {cancel_err}"
    );
    assert_eq!(d.ok("v2.team.get", json!({ "team_id": tid_ser })).await["team"]["status"], "completed");

    // 3. #14: Dirty-tree freeze -> clean file -> explicit `user_decision(decision="reconcile_publish")`
    //    deterministically converges to `completed` with SAME `(publish_auth_id, send_gen == 1)`!
    let c_rec = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-reconcile，用 astra 审查",
                "features": [{ "feature_id": "f-reconcile", "title": "Reconcile Decision" }],
                "combo_test_cmd": "test -f f-reconcile.txt"
            }),
        )
        .await;
    let tid_rec = c_rec["team"]["team_id"].as_str().unwrap().to_owned();
    let rec_ready = d.wait_team_status(&tid_rec, &["awaiting_integration"]).await;
    let rp = &rec_ready["team"]["integration_proposal"];
    let canon_alpha = fs::canonicalize(&w.alpha).unwrap().display().to_string();
    let (pub_ref_rec, tag_rec) = insert_synthetic_pending_merge(
        &teams_db,
        &tid_rec,
        "pub-decision-conv-1",
        pub_ser["publisher_id"].as_str().unwrap(),
        &canon_alpha,
        rp["expected_target_sha"].as_str().unwrap(),
        rp["candidate_sha"].as_str().unwrap(),
        rp["test_digest"].as_str().unwrap(),
        rp["diff_object_sha256"].as_str().unwrap(),
        rec_ready["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(
        &w.alpha,
        &[
            "update-ref",
            "--create-reflog",
            "-m",
            &tag_rec,
            &pub_ref_rec,
            rp["candidate_sha"].as_str().unwrap(),
        ],
    );
    fs::write(w.alpha.join("dirty_reconcile.txt"), "dirty\n").unwrap();
    d.stop().await;

    let mut d = w.start().await;
    let frozen_rec = d.ok("v2.team.get", json!({ "team_id": tid_rec })).await;
    assert_eq!(frozen_rec["team"]["status"], "awaiting_user");
    // Clean dirty file, then converge via `v2.team.user_decision(reconcile_publish)` WITHOUT restart!
    fs::remove_file(w.alpha.join("dirty_reconcile.txt")).unwrap();
    let dec_conv =
        d.ok("v2.team.user_decision", json!({ "team_id": tid_rec, "decision": "reconcile_publish" })).await;
    assert_eq!(dec_conv["team"]["status"], "completed", "{dec_conv}");
    assert_eq!(dec_conv["team"]["publish_receipt"]["publish_auth_id"], "pub-decision-conv-1");
    assert_eq!(dec_conv["team"]["publish_receipt"]["send_gen"], 1);

    // 4. #15: Pre-existing unknown `wovra-team/<tid>/candidate` branch MUST fail with
    //    `ERR_BRANCH_OWNERSHIP_CONFLICT` and preserve the pre-existing branch untouched!
    let c_br = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-brconflict，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-brconflict", "title": "Branch Conflict" }]
            }),
        )
        .await;
    let tid_br = c_br["team"]["team_id"].as_str().unwrap().to_owned();
    let foreign_cand_branch = format!("wovra-team/{tid_br}/candidate");
    let head_before_br = git(&w.alpha, &["rev-parse", "HEAD"]);
    git(&w.alpha, &["branch", &foreign_cand_branch, &head_before_br]);
    let br_failed = d.wait_team_status(&tid_br, &["failed"]).await;
    assert!(
        br_failed["team"]["error"].as_str().unwrap_or("").contains("ERR_BRANCH_OWNERSHIP_CONFLICT"),
        "{br_failed}"
    );
    assert_eq!(
        git(&w.alpha, &["rev-parse", &format!("refs/heads/{foreign_cand_branch}")]),
        head_before_br,
        "pre-existing unknown candidate branch MUST be preserved!"
    );

    // 5. #15: Worker branch moved externally before cleanup MUST be preserved and rejected!
    let c_mv = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-movedbr，用 astra 审查",
                "features": [{ "feature_id": "f-movedbr", "title": "Moved Branch" }]
            }),
        )
        .await;
    let tid_mv = c_mv["team"]["team_id"].as_str().unwrap().to_owned();
    let mv_ready = d.wait_team_status(&tid_mv, &["awaiting_integration"]).await;
    let mv_w = mv_ready["workers"].as_array().unwrap().iter().find(|x| x["role"] == "implementer").unwrap();
    let mv_wid = mv_w["worker_id"].as_str().unwrap().to_owned();
    let mv_wt = PathBuf::from(mv_w["worktree_path"].as_str().unwrap());
    let mv_br = mv_w["branch_name"].as_str().unwrap().to_owned();
    // Make an external commit on the worker's branch so HEAD moves away from registered `expected_sha`!
    fs::write(mv_wt.join("external_commit.txt"), "keep my commit\n").unwrap();
    git(&mv_wt, &["add", "external_commit.txt"]);
    git(&mv_wt, &["commit", "-q", "-m", "external move"]);
    let moved_sha = git(&mv_wt, &["rev-parse", "HEAD"]);
    let mv_err = d
        .call("v2.team.worker.discard", json!({ "worker_id": mv_wid, "reason": "drop moved" }))
        .await
        .unwrap_err();
    assert!(
        mv_err.contains("ERR_WORKTREE_OWNERSHIP_MISMATCH")
            || mv_err.contains("ERR_BRANCH_MOVED_BEFORE_CLEANUP"),
        "{mv_err}"
    );
    assert_eq!(
        git(&w.alpha, &["rev-parse", &format!("refs/heads/{mv_br}")]),
        moved_sha,
        "externally moved worker branch MUST be preserved!"
    );

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round4_stop_timeout_policy_flip_intent_steer_and_single_round_reviewer() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    let mut d = w.start().await;

    // 1. #1: Two-phase `cancel_team` StopTimeout freezes team in `awaiting_user` preserving `stopping`
    //    worker & worktree; subsequent policy flip (`Standard -> HighSensitivity -> Standard`) MUST NOT
    //    reset that `stopping` worker back to `paused`!
    let c1 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r4stop，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-r4stop", "title": "R4 Cancel StopTimeout" }]
            }),
        )
        .await;
    let tid1 = c1["team"]["team_id"].as_str().unwrap().to_owned();
    let (wid1, wt1) = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid1 })).await;
            if let Some(wr) = g["workers"].as_array().unwrap().iter().find(|x| {
                x["role"] == "implementer"
                    && x["active_graph_id"].is_string()
                    && x["worktree_path"].is_string()
            }) {
                found = Some((
                    wr["worker_id"].as_str().unwrap().to_owned(),
                    PathBuf::from(wr["worktree_path"].as_str().unwrap()),
                ));
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        found.expect("running implementer with graph")
    };
    d.state.inject_team_stop_timeout_once_for_test(true);
    let cancel_err = d.call("v2.team.cancel", json!({ "team_id": tid1 })).await.unwrap_err();
    assert!(cancel_err.contains("ERR_STOP_TIMEOUT"), "{cancel_err}");
    let frozen1 = d.ok("v2.team.get", json!({ "team_id": tid1 })).await;
    assert_eq!(frozen1["team"]["status"], "awaiting_user", "{frozen1}");
    assert!(wt1.is_dir(), "worktree MUST NOT be deleted on cancel StopTimeout");
    let w1_after = frozen1["workers"].as_array().unwrap().iter().find(|x| x["worker_id"] == wid1).unwrap();
    assert_eq!(w1_after["status"], "stopping");

    // Flip policy Standard -> HighSensitivity -> Standard: MUST NEVER reset `stopping` worker to `paused`!
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    let after_flip = d.ok("v2.team.get", json!({ "team_id": tid1 })).await;
    assert_eq!(
        after_flip["team"]["status"], "awaiting_user",
        "policy flip must keep reconciling team in awaiting_user: {after_flip}"
    );
    let w1_flip = after_flip["workers"].as_array().unwrap().iter().find(|x| x["worker_id"] == wid1).unwrap();
    assert_eq!(
        w1_flip["status"], "stopping",
        "policy flip MUST NOT reset stopping/reconciling worker to paused: {w1_flip}"
    );

    // 2. #2 & Round-5 #13: Startup `resume()` reconciles `stopping` workers BEFORE `intent` executions!
    //    Use REAL startable M1 graphs (created by real HighSensitivity `v2.team.create`) with BOTH:
    //    - Positive control: non-stopping worker's real `intent` + `approved` approval starts >= 1 M1 attempt on restart!
    //    - Negative case: `stopping` worker's real `intent` + `approved` approval stays at 0 M1 attempts on restart!
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");
    d.stop().await;
    let mut d = w.start_real_egress().await;

    // Create two REAL HighSensitivity teams to obtain two real startable M1 graphs.
    let c_pos = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 pos-ctrl，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_pos = c_pos["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_pos, &["awaiting_approval"]).await;
    let (pos_exec_id, pos_graph_id, pos_app_id): (String, String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT execution_id, graph_id, approval_id FROM team_executions WHERE team_id = ?1 LIMIT 1",
            [&tid_pos],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };

    let c_neg = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 neg-stop，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_neg = c_neg["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_neg, &["awaiting_approval"]).await;
    let (neg_exec_id, neg_wid, neg_graph_id, neg_app_id): (String, String, String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT execution_id, worker_id, graph_id, approval_id FROM team_executions WHERE team_id = ?1 LIMIT 1",
            [&tid_neg],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
    };
    d.stop().await;

    // Simulate crash right after approval was marked `approved` while execution was still `intent`:
    // - Positive control (`tid_pos`): worker is active (`running`), team is `planning` -> restart MUST start graph!
    // - Negative case (`tid_neg`): worker is `stopping`, team is `awaiting_user` -> restart MUST NOT start graph!
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let now = now_wall_ms() as i64;
        tc.execute(
            "UPDATE team_executions SET status = 'intent', approval_id = NULL WHERE execution_id = ?1",
            [&pos_exec_id],
        )
        .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'planning', approval_id = NULL WHERE team_id = ?1",
            [&tid_pos],
        )
        .unwrap();
        v2c.execute(
            "UPDATE v2_approvals SET state = 'approved', decided_at_ms = ?2 WHERE approval_id = ?1",
            rusqlite::params![pos_app_id, now],
        )
        .unwrap();

        tc.execute(
            "UPDATE team_executions SET status = 'intent', approval_id = NULL WHERE execution_id = ?1",
            [&neg_exec_id],
        )
        .unwrap();
        tc.execute("UPDATE team_workers SET status = 'stopping' WHERE worker_id = ?1", [&neg_wid]).unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'awaiting_user', approval_id = NULL WHERE team_id = ?1",
            [&tid_neg],
        )
        .unwrap();
        v2c.execute(
            "UPDATE v2_approvals SET state = 'approved', decided_at_ms = ?2 WHERE approval_id = ?1",
            rusqlite::params![neg_app_id, now],
        )
        .unwrap();
    }

    let mut d = w.start_real_egress().await;
    // Positive control MUST launch its real M1 graph (>= 1 attempt)!
    let mut pos_attempts = 0i64;
    for _ in 0..100 {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        pos_attempts = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&pos_graph_id], |r| r.get(0))
            .unwrap();
        if pos_attempts >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        pos_attempts >= 1,
        "positive control: real startable M1 graph on non-stopping worker MUST launch on restart!"
    );

    // Negative case: stopping worker's real startable M1 graph MUST NEVER launch (0 attempts) and team stays `awaiting_user`!
    let after_stop_restart = d.ok("v2.team.get", json!({ "team_id": tid_neg })).await;
    assert_eq!(after_stop_restart["team"]["status"], "awaiting_user", "{after_stop_restart}");
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let neg_attempts: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&neg_graph_id], |r| r.get(0))
            .unwrap();
        assert_eq!(
            neg_attempts, 0,
            "stopping worker's real startable intent graph MUST NEVER be launched on restart!"
        );
    }
    // Also verify tid1 stays frozen in awaiting_user across restart.
    assert_eq!(d.ok("v2.team.get", json!({ "team_id": tid1 })).await["team"]["status"], "awaiting_user");
    let _ = d.call("v2.team.cancel", json!({ "team_id": tid_pos })).await;

    // 3. #3: Real `v2.team.worker.steer` RPC during `after_approval_created_before_bind` hook!
    //    Team MUST NOT fail — instead it retries cleanly and rebuilds the approval WITH the steer!
    let sock_path = w.dir().join("d.sock");
    let steered_in_bind = Arc::new(AtomicBool::new(false));
    let steered_in_bind_c = Arc::clone(&steered_in_bind);
    let teams_db_s = teams_db.clone();
    let rt_handle = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_approval_created_before_bind" && !steered_in_bind_c.swap(true, Ordering::SeqCst) {
            let lead_wid: String = {
                let conn = rusqlite::Connection::open(&teams_db_s).unwrap();
                conn.query_row(
                    "SELECT worker_id FROM team_executions WHERE status = 'intent' ORDER BY created_at_ms DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
            };
            let spath = sock_path.clone();
            let (tx, rx) = std::sync::mpsc::channel::<Result<Value, String>>();
            rt_handle.spawn(async move {
                let mut s2 = UnixStream::connect(&spath).await.unwrap();
                let r = rpc(
                    &mut s2,
                    901,
                    "v2.team.worker.steer",
                    json!({ "worker_id": lead_wid, "message": "STEER_IN_BIND_WINDOW_UNIQUE" }),
                )
                .await;
                let _ = tx.send(r);
            });
            let res = rx.recv_timeout(Duration::from_secs(5)).expect("steer rpc finished");
            assert!(res.is_ok(), "steer during intent bind window must succeed: {res:?}");
        }
    })));
    let c_bind_steer = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 strict-f1，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_bs = c_bind_steer["team"]["team_id"].as_str().unwrap().to_owned();
    let bs_wait = d.wait_team_status(&tid_bs, &["awaiting_approval"]).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(steered_in_bind.load(Ordering::SeqCst), "steer-in-bind hook must have fired");
    assert_eq!(bs_wait["team"]["status"], "awaiting_approval", "team must rebuild approval, not fail!");
    let bs_app_id = bs_wait["team"]["approval_id"].as_str().unwrap().to_owned();
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let body: String = v2c
            .query_row("SELECT body FROM v2_approvals WHERE approval_id = ?1", [&bs_app_id], |r| r.get(0))
            .unwrap();
        assert_eq!(
            body.matches("STEER_IN_BIND_WINDOW_UNIQUE").count(),
            1,
            "rebuilt approval prompt MUST include the steer exactly once: {body}"
        );
    }
    d.ok("v2.team.cancel", json!({ "team_id": tid_bs })).await;

    // Switch back to Standard for #4, #5, #6 tests (restart with `w.start()` so `neon` works cleanly).
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    d.stop().await;
    let mut d = w.start().await;

    // 4. #4: Single-round (`max_review_rounds = 1`) Reviewer running round 1 MUST reject `steer`!
    let c_rev1 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-rev1，用 astra 审查 SLOW_REVIEWER",
                "features": [{ "feature_id": "f-rev1", "title": "Single Round Reviewer" }],
                "max_review_rounds": 1
            }),
        )
        .await;
    let tid_rev1 = c_rev1["team"]["team_id"].as_str().unwrap().to_owned();
    let mut caught_rev1 = false;
    for _ in 0..300 {
        let g = d.ok("v2.team.get", json!({ "team_id": tid_rev1 })).await;
        if let Some(rw) = g["workers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["role"] == "reviewer" && x["status"] == "running")
        {
            let rwid = rw["worker_id"].as_str().unwrap();
            let err = d
                .call("v2.team.worker.steer", json!({ "worker_id": rwid, "message": "too late for rev1" }))
                .await
                .unwrap_err();
            assert!(err.contains("ERR_WORKER_NO_NEXT_TURN"), "{err}");
            caught_rev1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(caught_rev1, "must test steer refusal on running max_review_rounds=1 reviewer");
    d.wait_team_status(&tid_rev1, &["awaiting_integration"]).await;

    // 5. #5 & #6: Reviewer receives Lead `send_to_worker` (`lead_to_worker`) directive ONCE in round 1,
    //    consumes it so round 2 does NOT receive it again while persistent `lead_brief` stays!
    //    Also confirms atomic Reviewer bounce produces exactly 1 `send_to_worker` message on implementer!
    let c_rdir = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-revdir，用 astra 审查 SCENARIO_REVIEWER_DIRECTIVE"
            }),
        )
        .await;
    let tid_rdir = c_rdir["team"]["team_id"].as_str().unwrap().to_owned();
    let rdir_done = d.wait_team_status(&tid_rdir, &["awaiting_integration"]).await;
    assert_eq!(rdir_done["team"]["features"][0]["status"], "passed", "{rdir_done}");
    assert_eq!(rdir_done["team"]["features"][0]["current_round"], 2, "{rdir_done}");
    let bounce_calls: Vec<_> = rdir_done["tool_calls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|tc| {
            tc["tool_name"] == "send_to_worker"
                && tc["args_json"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("Review round 1 requested changes"))
        })
        .collect();
    assert_eq!(bounce_calls.len(), 1, "atomic Reviewer bounce must record exactly one send_to_worker");

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round4_orchestrate_subround_parallel_strict_and_rebind_preserve() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    let mut d = w.start().await;

    // 1. #7: Single orchestrate turn emitting 4 tools succeeds (does NOT falsely trip `ERR_LEAD_MAX_TURNS`),
    //    whereas 4 consecutive `await_tool_results: true` sub-turns hits `ERR_LEAD_MAX_TURNS`!
    let c_4t = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-4t，用 astra 审查 SCENARIO_ORCH_4TOOLS_ONCE",
                "features": [{ "feature_id": "f-4t", "title": "Four Tools Single Turn" }]
            }),
        )
        .await;
    let tid_4t = c_4t["team"]["team_id"].as_str().unwrap().to_owned();
    let done_4t = d.wait_team_status(&tid_4t, &["awaiting_integration"]).await;
    assert_eq!(done_4t["team"]["features"][0]["status"], "passed", "{done_4t}");

    let c_inf = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-inf，用 astra 审查 SCENARIO_ORCH_INFINITE_SUBTURN",
                "features": [{ "feature_id": "f-inf", "title": "Infinite Subturn Cap" }]
            }),
        )
        .await;
    let tid_inf = c_inf["team"]["team_id"].as_str().unwrap().to_owned();
    let capped_inf = d.wait_team_status(&tid_inf, &["awaiting_user"]).await;
    assert!(
        capped_inf["team"]["error"].as_str().unwrap_or("").contains("ERR_LEAD_MAX_TURNS"),
        "4 consecutive await_tool_results sub-turns MUST hit ERR_LEAD_MAX_TURNS: {capped_inf}"
    );
    assert_eq!(capped_inf["team"]["orchestrate_sub_round"], 4);

    // 2. #9: NL coordinated lists without repeated markers (Chinese + English) suspend in `awaiting_auth`
    //    and stay blocked on empty `v2.team.resume`!
    for goal in [
        "用 neon 实现 f-coord-zh，用 astra 和 unknown_model 共同审查",
        "implement f-coord-en with neon, review with astra and unknown_model",
    ] {
        let res = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(res["preflight_ok"], false, "goal={goal}: {res}");
        assert_eq!(res["team"]["status"], "awaiting_auth");
        let tid_c = res["team"]["team_id"].as_str().unwrap().to_owned();
        assert!(
            res["team"]["missing_providers"].as_array().unwrap().iter().any(|m| {
                m["role"] == "reviewer" && m["reason"].as_str().unwrap_or("").contains("unknown_model")
            }),
            "must capture unknown_model in coordinated list: {res}"
        );
        let empty_res = d.ok("v2.team.resume", json!({ "team_id": tid_c })).await;
        assert_eq!(empty_res["preflight_ok"], false, "empty resume must stay blocked: {empty_res}");
    }

    // 3. #10 & Round-5 #13: Deterministically pause right when Reviewer bounces `f-rebind-fix` to `Fixing`
    //    via `after_reviewer_bounced_to_fixing` hook (NO polling skip!), verify #5 pending-input guard,
    //    then rebind Implementer with `pending_input_action: "migrate"` so replacement starts from round 1's
    //    `commit_sha` preserving original `base_sha` and `round1_only.txt`!
    let sock_rf = w.dir().join("d.sock");
    let teams_db_rf = find_db(&w.dir().join("state"), "teams_v2.db");
    let paused_in_fixing_flag = Arc::new(AtomicBool::new(false));
    let paused_in_fixing_c = Arc::clone(&paused_in_fixing_flag);
    let rt_rf = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_reviewer_bounced_to_fixing" && !paused_in_fixing_c.swap(true, Ordering::SeqCst) {
            let lead_wid: String = {
                let conn = rusqlite::Connection::open(&teams_db_rf).unwrap();
                conn.query_row(
                    "SELECT w.worker_id FROM team_workers w
                     JOIN team_features f ON f.team_id = w.team_id
                     WHERE w.role = 'lead' AND f.feature_id = 'f-rebind-fix'
                     ORDER BY w.created_at_ms DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
            };
            let sp = sock_rf.clone();
            let (tx, rx) = std::sync::mpsc::channel::<Result<Value, String>>();
            rt_rf.spawn(async move {
                let mut s2 = UnixStream::connect(&sp).await.unwrap();
                let r = rpc(&mut s2, 920, "v2.team.worker.pause", json!({ "worker_id": lead_wid })).await;
                let _ = tx.send(r);
            });
            let res = rx.recv_timeout(Duration::from_secs(5)).expect("pause rpc in bounce hook");
            assert!(
                res.is_ok(),
                "deterministic pause in after_reviewer_bounced_to_fixing must succeed: {res:?}"
            );
        }
    })));
    let c_rf = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-rebind-fix，用 astra 审查 SCENARIO_OVERRIDE_THEN_P2 SCENARIO_REBIND_FIX_KEEP_R1",
                "features": [{ "feature_id": "f-rebind-fix", "title": "Rebind Keep R1" }],
                "combo_test_cmd": "test -f round1_only.txt && grep -q FIXED_V2 f-rebind-fix.txt"
            }),
        )
        .await;
    let tid_rf = c_rf["team"]["team_id"].as_str().unwrap().to_owned();
    let before_swap = d.wait_team_status(&tid_rf, &["paused"]).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(
        paused_in_fixing_flag.load(Ordering::SeqCst),
        "MUST hit deterministic after_reviewer_bounced_to_fixing pause sync point!"
    );
    assert_eq!(before_swap["team"]["features"][0]["status"], "fixing", "{before_swap}");
    let old_impl_wid =
        before_swap["team"]["features"][0]["implementer_worker_id"].as_str().unwrap().to_owned();
    let r1_base = before_swap["team"]["features"][0]["base_sha"].as_str().unwrap().to_owned();
    // Round-5 #5: Retiring implementer has unconsumed bounce `lead_to_worker` -> omitting `pending_input_action` MUST fail!
    let missing_action_err = d
        .call(
            "v2.team.resume",
            json!({
                "team_id": tid_rf,
                "role_bindings": { "implementer": { "alias": "astra" } }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        missing_action_err.contains("ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED"),
        "rebind with unconsumed bounce message MUST require pending_input_action: {missing_action_err}"
    );
    // Now explicitly migrate pending inputs -> replacement worker runs from round 1's `commit_sha`!
    let swapped = d
        .ok(
            "v2.team.resume",
            json!({
                "team_id": tid_rf,
                "role_bindings": { "implementer": { "alias": "astra" } },
                "pending_input_action": "migrate"
            }),
        )
        .await;
    assert_eq!(swapped["preflight_ok"], true, "{swapped}");
    let rf_done = d.wait_team_status(&tid_rf, &["awaiting_integration"]).await;
    assert_eq!(rf_done["team"]["features"][0]["status"], "passed", "{rf_done}");
    assert_eq!(
        rf_done["team"]["features"][0]["base_sha"].as_str().unwrap(),
        r1_base,
        "base_sha MUST stay preserved across replacement worker!"
    );
    assert_ne!(rf_done["team"]["features"][0]["implementer_worker_id"].as_str().unwrap(), old_impl_wid);
    assert_eq!(
        rf_done["team"]["integration_proposal"]["tests_passed"], true,
        "replacement worker MUST preserve round1_only.txt AND apply FIXED_V2: {rf_done}"
    );

    // Also test rebinding Implementer while feature is strictly in `reviewing`!
    let c_rr = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-rebind-rev，用 astra 审查",
                "features": [{ "feature_id": "f-rebind-rev", "title": "Rebind In Reviewing" }]
            }),
        )
        .await;
    let tid_rr = c_rr["team"]["team_id"].as_str().unwrap().to_owned();
    let rr_ready = d.wait_team_status(&tid_rr, &["awaiting_integration"]).await;
    let rr_impl_wid = rr_ready["team"]["features"][0]["implementer_worker_id"].as_str().unwrap().to_owned();
    // Rewind team cleanly to `paused` with feature in `reviewing` (no open executions) so we deterministically
    // test `v2.team.resume` rebinding `implementer` while `status == 'reviewing'`!
    {
        let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
        let conn = rusqlite::Connection::open(&teams_db).unwrap();
        conn.execute(
            "UPDATE team_features SET status = 'reviewing', current_round = 0, reviewer_worker_id = NULL, latest_review_json = NULL WHERE team_id = ?1",
            [&tid_rr],
        )
        .unwrap();
        conn.execute(
            "UPDATE team_runs SET status = 'paused', integration_proposal_json = NULL, lead_step_pending = 0 WHERE team_id = ?1",
            [&tid_rr],
        )
        .unwrap();
    }
    let rr_swapped = d
        .ok(
            "v2.team.resume",
            json!({
                "team_id": tid_rr,
                "role_bindings": { "implementer": { "alias": "astra" } }
            }),
        )
        .await;
    assert_eq!(rr_swapped["preflight_ok"], true, "{rr_swapped}");
    assert_eq!(
        rr_swapped["team"]["features"][0]["implementer_worker_id"].as_str(),
        Some(rr_impl_wid.as_str()),
        "rebinding implementer during reviewing MUST preserve implementer_worker_id for Reviewer snapshot!"
    );
    let rr_done = d.wait_team_status(&tid_rr, &["awaiting_integration"]).await;
    assert_eq!(rr_done["team"]["features"][0]["status"], "passed", "{rr_done}");

    // 4. #8: `parallel_and_verify` under `high_sensitivity` (serial mode!) converges cleanly with
    //    `parallel_implementers_done` trigger!
    d.stop().await;
    let mut d = w.start_real_egress().await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    let c_ps = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 2 个 feature，用 astra 审查 SCENARIO_PARALLEL_STRICT",
                "loop_policy": "parallel_and_verify"
            }),
        )
        .await;
    let tid_ps = c_ps["team"]["team_id"].as_str().unwrap().to_owned();
    let mut saw_parallel_converged = false;
    for _ in 0..20 {
        let g = d.wait_team_status(&tid_ps, &["awaiting_approval", "awaiting_integration", "failed"]).await;
        if g["team"]["lead_trigger"].as_str() == Some("parallel_implementers_done") {
            saw_parallel_converged = true;
        }
        if g["team"]["status"] == "awaiting_integration" {
            break;
        }
        assert_eq!(g["team"]["status"], "awaiting_approval", "{g}");
        let app = d.pending_approvals().await.remove(0);
        d.decide_approval(&app, true).await;
    }
    assert!(
        saw_parallel_converged,
        "parallel_and_verify under high_sensitivity serial mode MUST trigger parallel_implementers_done!"
    );

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round4_propose_precondition_publish_binding_project_lock_and_branch_cleanup() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");

    // 1. #11: All passed features cancelled right before `run_propose_integration` -> rejected with
    //    `ERR_INTEGRATION_PRECONDITION` and `combo_test_cmd` NEVER runs!
    let c_pre = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-precond，用 astra 审查",
                "features": [{ "feature_id": "f-precond", "title": "Precondition Check" }],
                "combo_test_cmd": "test -f f-precond.txt"
            }),
        )
        .await;
    let tid_pre = c_pre["team"]["team_id"].as_str().unwrap().to_owned();
    let pre_ready = d.wait_team_status(&tid_pre, &["awaiting_integration"]).await;
    assert_eq!(pre_ready["team"]["integration_proposal"]["tests_passed"], true);
    // Now test precondition rejection when the last feature is discarded right before propose_integration runs:
    let c_pre2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-pre2，用 astra 审查 SLOW_FINAL_LEAD",
                "features": [{ "feature_id": "f-pre2", "title": "Discard Before Propose" }],
                "combo_test_cmd": "test -f f-pre2.txt"
            }),
        )
        .await;
    let tid_pre2 = c_pre2["team"]["team_id"].as_str().unwrap().to_owned();
    // Wait for feature to pass and Lead's final orchestrate turn to run, then discard last feature right before propose!
    for _ in 0..300 {
        let g = d.ok("v2.team.get", json!({ "team_id": tid_pre2 })).await;
        if g["team"]["features"][0]["status"] == "passed" {
            let impl_wid = g["team"]["features"][0]["implementer_worker_id"].as_str().unwrap().to_owned();
            d.ok("v2.team.worker.discard", json!({ "worker_id": impl_wid, "reason": "drop last feature" }))
                .await;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let pre2_final = d.wait_team_status(&tid_pre2, &["failed"]).await;
    assert!(pre2_final["team"]["integration_proposal"].is_null());
    assert!(
        !pre2_final["tool_calls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tc| tc["tool_name"] == "propose_integration"),
        "propose_integration MUST NOT succeed or run combo test when 0 passed features remain: {pre2_final}"
    );

    // 2. #16: Cherry-pick conflict in `run_propose_integration` cleans up the newly created
    //    `wovra-team/<tid>/candidate` branch so no orphan candidate branch leaks!
    let c_cp = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_CHERRY_PICK_CONFLICT"
            }),
        )
        .await;
    let tid_cp = c_cp["team"]["team_id"].as_str().unwrap().to_owned();
    let cp_failed = d.wait_team_status(&tid_cp, &["failed"]).await;
    assert!(
        cp_failed["team"]["error"].as_str().unwrap_or("").contains("ERR_INTEGRATION_CONFLICT"),
        "{cp_failed}"
    );
    assert!(
        git(&w.alpha, &["branch", "--list", &format!("wovra-team/{tid_cp}/candidate")]).is_empty(),
        "failed cherry-pick MUST clean up candidate branch instead of leaking!"
    );

    // 3. #12 & #13: Bidirectional concurrency between `approve_integration` and `v2.project.update`
    //    serialized by `project_lock`! While `approve_integration` is in `before_git_cas`, launch
    //    concurrent `v2.project.update` over a second IPC connection -> MUST block on `project_lock`
    //    until publish completes cleanly!
    let prop1 = &pre_ready["team"]["integration_proposal"];
    let sock_path = w.dir().join("d.sock");
    let update_res = Arc::new(std::sync::Mutex::new(None::<Result<Value, String>>));
    let update_res_c = Arc::clone(&update_res);
    let fired_upd = Arc::new(AtomicBool::new(false));
    let fired_upd_c = Arc::clone(&fired_upd);
    let rt_handle = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_git_cas" && !fired_upd_c.swap(true, Ordering::SeqCst) {
            let spath = sock_path.clone();
            let slot = Arc::clone(&update_res_c);
            rt_handle.spawn(async move {
                let mut s2 = UnixStream::connect(&spath).await.unwrap();
                let r = rpc(
                    &mut s2,
                    950,
                    "v2.project.update",
                    json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }),
                )
                .await;
                *slot.lock().unwrap() = Some(r);
            });
            std::thread::sleep(Duration::from_millis(120));
        }
    })));
    let pub1 = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_pre,
                "candidate_sha": prop1["candidate_sha"],
                "expected_target_sha": prop1["expected_target_sha"],
                "test_digest": prop1["test_digest"],
                "policy_version": pre_ready["team"]["policy_version"]
            }),
        )
        .await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(fired_upd.load(Ordering::SeqCst));
    assert_eq!(pub1["team"]["status"], "completed", "serialized publish must succeed: {pub1}");
    let first_pub_id = pub1["publisher_id"].as_str().unwrap().to_owned();
    assert!(first_pub_id.starts_with("device-") && first_pub_id.contains("@home-"));
    for _ in 0..100 {
        if update_res.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(update_res.lock().unwrap().take().unwrap().is_ok());

    // Switch back to Standard so we can test #12 repo_path mismatch & #14 project.remove block.
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    let c_blk = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-blk，用 astra 审查",
                "features": [{ "feature_id": "f-blk", "title": "Block Remove & Binding Check" }],
                "combo_test_cmd": "test -f f-blk.txt"
            }),
        )
        .await;
    let tid_blk = c_blk["team"]["team_id"].as_str().unwrap().to_owned();
    let blk_ready = d.wait_team_status(&tid_blk, &["awaiting_integration"]).await;
    let bp = &blk_ready["team"]["integration_proposal"];
    // Insert a pending_merge with TAMPERED `repo_path` (#12)!
    let (pub_ref_blk, tag_blk_bad) = insert_synthetic_pending_merge(
        &teams_db,
        &tid_blk,
        "pub-tampered-repo-1",
        &first_pub_id,
        "/nonexistent/tampered/repo",
        bp["expected_target_sha"].as_str().unwrap(),
        bp["candidate_sha"].as_str().unwrap(),
        bp["test_digest"].as_str().unwrap(),
        bp["diff_object_sha256"].as_str().unwrap(),
        blk_ready["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(
        &w.alpha,
        &[
            "update-ref",
            "--create-reflog",
            "-m",
            &tag_blk_bad,
            &pub_ref_blk,
            bp["candidate_sha"].as_str().unwrap(),
        ],
    );
    d.stop().await;

    // Restart -> `reconcile_pending_merge` MUST freeze with `ERR_PUBLISH_BINDING_MISMATCH` (#12)!
    let mut d = w.start().await;
    let mismatch_frozen = d.ok("v2.team.get", json!({ "team_id": tid_blk })).await;
    assert_eq!(mismatch_frozen["team"]["status"], "awaiting_user");
    assert!(
        mismatch_frozen["team"]["error"].as_str().unwrap_or("").contains("ERR_PUBLISH_BINDING_MISMATCH"),
        "tampered repo_path MUST freeze with ERR_PUBLISH_BINDING_MISMATCH: {mismatch_frozen}"
    );

    // #14: `v2.project.remove` MUST refuse removing a project while a team holds `pending_merge`!
    let rm_err = d.call("v2.project.remove", json!({ "project_id": "proj-default" })).await.unwrap_err();
    assert!(
        rm_err.contains("ERR_PENDING_PUBLISH_BLOCKS_DELETE"),
        "v2.project.remove MUST be blocked while pending_merge exists: {rm_err}"
    );
    // Project is still intact!
    assert_eq!(d.ok("v2.project.list", json!({})).await["projects"].as_array().unwrap().len(), 1);

    // Fix `repo_path` back to canonical repo -> `reconcile_publish` succeeds AND verifies same persisted device publisher_id!
    let canon_alpha = fs::canonicalize(&w.alpha).unwrap().display().to_string();
    let (pub_ref_blk_ok, tag_blk_ok) = insert_synthetic_pending_merge(
        &teams_db,
        &tid_blk,
        "pub-tampered-repo-1",
        &first_pub_id,
        &canon_alpha,
        bp["expected_target_sha"].as_str().unwrap(),
        bp["candidate_sha"].as_str().unwrap(),
        bp["test_digest"].as_str().unwrap(),
        bp["diff_object_sha256"].as_str().unwrap(),
        blk_ready["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(&w.alpha, &["update-ref", "-d", &pub_ref_blk_ok]);
    git(
        &w.alpha,
        &[
            "update-ref",
            "--create-reflog",
            "-m",
            &tag_blk_ok,
            &pub_ref_blk_ok,
            bp["candidate_sha"].as_str().unwrap(),
        ],
    );
    let rec_ok =
        d.ok("v2.team.user_decision", json!({ "team_id": tid_blk, "decision": "reconcile_publish" })).await;
    assert_eq!(rec_ok["team"]["status"], "completed", "{rec_ok}");
    assert_eq!(
        rec_ok["team"]["publish_receipt"]["publisher_id"].as_str(),
        Some(first_pub_id.as_str()),
        "persisted device publisher_id must remain stable across restarts!"
    );

    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round5_stopping_fence_policy_drift_claim_race_and_rebind_flows() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    // 1. #1: Team-wide `stopping` fence during `cancel_team` Phase 1 rejects concurrent mutations with `ERR_TEAM_STOPPING`!
    let c1 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r5stop，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-r5stop", "title": "R5 Cancel Stopping Fence" }]
            }),
        )
        .await;
    let tid1 = c1["team"]["team_id"].as_str().unwrap().to_owned();
    let wid1 = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid1 })).await;
            if let Some(wr) = g["workers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["role"] == "implementer" && x["active_graph_id"].is_string())
            {
                found = Some(wr["worker_id"].as_str().unwrap().to_owned());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found.expect("running implementer")
    };

    let sock_path = w.dir().join("d.sock");
    let saw_stopping_fence = Arc::new(AtomicBool::new(false));
    let saw_stopping_fence_c = Arc::clone(&saw_stopping_fence);
    let wid1_c = wid1.clone();
    let sp1 = sock_path.clone();
    let rt = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_begin_cancel_stop" && !saw_stopping_fence_c.swap(true, Ordering::SeqCst) {
            let sp = sp1.clone();
            let w_id = wid1_c.clone();
            let (tx, rx) = std::sync::mpsc::channel::<Result<Value, String>>();
            rt.spawn(async move {
                let mut s2 = UnixStream::connect(&sp).await.unwrap();
                let r = rpc(
                    &mut s2,
                    951,
                    "v2.team.worker.steer",
                    json!({ "worker_id": w_id, "message": "should fail during team stopping" }),
                )
                .await;
                let _ = tx.send(r);
            });
            let res = rx.recv_timeout(Duration::from_secs(5)).expect("steer rpc during cancel phase 1");
            let err = res.expect_err("steer MUST be rejected while team is stopping");
            assert!(
                err.contains("ERR_TEAM_STOPPING") || err.contains("status Stopping"),
                "expected team/worker stopping fence error, got: {err}"
            );
        }
    })));
    let cancelled1 = d.ok("v2.team.cancel", json!({ "team_id": tid1 })).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(saw_stopping_fence.load(Ordering::SeqCst), "after_begin_cancel_stop hook must fire");
    assert_eq!(cancelled1["team"]["status"], "cancelled", "{cancelled1}");

    // 2. #2: Polling thread detects policy drift BEFORE `on_project_policy_changed` + `StopTimeout`:
    //    MUST freeze team into `awaiting_user` (`ERR_STOP_TIMEOUT_RECONCILING`), keep worker `stopping`,
    //    and preserve `active_graph_id` & `active_execution_id` (NEVER wipe via `cancel_execution`!).
    let c2 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r5drift，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-r5drift", "title": "R5 Polling Policy Drift StopTimeout" }]
            }),
        )
        .await;
    let tid2 = c2["team"]["team_id"].as_str().unwrap().to_owned();
    let (wid2, gid2) = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid2 })).await;
            if let Some(wr) = g["workers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["role"] == "implementer" && x["active_graph_id"].is_string())
            {
                found = Some((
                    wr["worker_id"].as_str().unwrap().to_owned(),
                    wr["active_graph_id"].as_str().unwrap().to_owned(),
                ));
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found.expect("running implementer for drift test")
    };
    d.state.inject_team_stop_timeout_once_for_test(true);
    {
        // Bump `policy_version` directly in `workbench_v2.db` so the polling thread detects drift FIRST!
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        v2c.execute(
            "UPDATE v2_projects SET policy_version = policy_version + 1 WHERE project_id = 'proj-default'",
            [],
        )
        .unwrap();
    }
    let frozen2 = d.wait_team_status(&tid2, &["awaiting_user"]).await;
    assert!(
        frozen2["team"]["error"].as_str().unwrap_or("").contains("ERR_STOP_TIMEOUT_RECONCILING"),
        "polling policy drift StopTimeout MUST freeze awaiting_user: {frozen2}"
    );
    let w2_after = frozen2["workers"].as_array().unwrap().iter().find(|x| x["worker_id"] == wid2).unwrap();
    assert_eq!(w2_after["status"], "stopping", "{w2_after}");
    assert_eq!(
        w2_after["active_graph_id"].as_str(),
        Some(gid2.as_str()),
        "StopTimeout MUST preserve active_graph_id on stopping worker: {w2_after}"
    );
    assert!(
        frozen2["team"]["features"][0]["active_execution_id"].is_string(),
        "StopTimeout MUST preserve active_execution_id on feature: {frozen2}"
    );

    // 3. #4: Full E2E `Reviewing` rebind (old implementer ALREADY has non-null `report_json`!)
    //    -> Reviewer bounces `CHANGES_REQUESTED` -> `Fixing` clears old `implementer_worker_id`
    //    via `superseded_by_rebind = 1` and spawns replacement `astra` implementer cleanly from round 1 `commit_sha`!
    let c4 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r5revrebind，用 astra 审查 SCENARIO_OVERRIDE_THEN_P2 SCENARIO_REBIND_FIX_KEEP_R1",
                "features": [{ "feature_id": "f-r5revrebind", "title": "R5 Reviewing Rebind Then Bounce" }],
                "combo_test_cmd": "test -f round1_only.txt && grep -q FIXED_V2 f-r5revrebind.txt"
            }),
        )
        .await;
    let tid4 = c4["team"]["team_id"].as_str().unwrap().to_owned();
    let r4_init = d.wait_team_status(&tid4, &["awaiting_integration"]).await;
    let old_impl4 = r4_init["team"]["features"][0]["implementer_worker_id"].as_str().unwrap().to_owned();
    // Rewind cleanly to `paused` with feature in `reviewing` (note: old_impl4 STILL has non-null `report_json`!)
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let has_report: bool = tc
            .query_row(
                "SELECT report_json IS NOT NULL FROM team_workers WHERE worker_id = ?1",
                [&old_impl4],
                |r| r.get(0),
            )
            .unwrap();
        assert!(has_report, "precondition: old implementer MUST have non-null report_json!");
        tc.execute(
            "UPDATE team_features SET status = 'reviewing', current_round = 0, reviewer_worker_id = NULL, latest_review_json = NULL WHERE team_id = ?1",
            [&tid4],
        )
        .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'paused', integration_proposal_json = NULL, lead_step_pending = 0 WHERE team_id = ?1",
            [&tid4],
        )
        .unwrap();
    }
    let rebind4 = d
        .ok(
            "v2.team.resume",
            json!({
                "team_id": tid4,
                "role_bindings": { "implementer": { "alias": "astra" } }
            }),
        )
        .await;
    assert_eq!(rebind4["preflight_ok"], true, "{rebind4}");
    assert_eq!(
        rebind4["team"]["features"][0]["implementer_worker_id"].as_str(),
        Some(old_impl4.as_str()),
        "reviewing feature keeps old implementer snapshot for Reviewer"
    );
    let done4 = d.wait_team_status(&tid4, &["awaiting_integration"]).await;
    assert_eq!(done4["team"]["features"][0]["status"], "passed", "{done4}");
    assert_eq!(done4["team"]["features"][0]["current_round"], 2, "{done4}");
    let new_impl4 = done4["team"]["features"][0]["implementer_worker_id"].as_str().unwrap().to_owned();
    assert_ne!(
        new_impl4, old_impl4,
        "Reviewer bounce to Fixing MUST clear superseded implementer (even with non-null report_json) and spawn replacement!"
    );
    assert_eq!(done4["team"]["integration_proposal"]["tests_passed"], true, "{done4}");

    // 4. #5: Explicit `pending_input_action` (`migrate` vs `discard`) on role rebind with undelivered `user_steer`:
    //    - `migrate` delivers `MIGRATE_STEER_R5` EXACTLY ONCE (`migrate_count=1`) to replacement worker!
    //    - `discard` drops `MIGRATE_STEER_R5` (`migrate_count=0`) so it NEVER leaks to new provider!
    for (action_mode, expected_count, fid_tag) in [("migrate", "1", "f-r5mig"), ("discard", "0", "f-r5disc")]
    {
        let c5 = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": format!("用 neon 实现 {fid_tag}，用 astra 审查 SCENARIO_OVERRIDE_THEN_P2"),
                    "features": [{ "feature_id": fid_tag, "title": fid_tag }],
                    "combo_test_cmd": format!("grep -q 'migrate_count={expected_count}' {fid_tag}.txt")
                }),
            )
            .await;
        let tid5 = c5["team"]["team_id"].as_str().unwrap().to_owned();
        let lead5 = c5["workers"][0]["worker_id"].as_str().unwrap().to_owned();
        // Wait until finished once (initial run before steer has migrate_count=0 so may land in awaiting_user or awaiting_integration),
        // then rewind to paused `fixing` and inject an unconsumed `user_steer` on old implementer!
        let ready5 = d.wait_team_status(&tid5, &["awaiting_integration", "awaiting_user"]).await;
        let old_w5 = ready5["team"]["features"][0]["implementer_worker_id"].as_str().unwrap().to_owned();
        {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            let now = now_wall_ms() as i64;
            tc.execute(
                "UPDATE team_features SET status = 'fixing', current_round = 1 WHERE team_id = ?1",
                [&tid5],
            )
            .unwrap();
            tc.execute("UPDATE team_workers SET status = 'waiting' WHERE worker_id = ?1", [&old_w5]).unwrap();
            tc.execute("UPDATE team_workers SET status = 'paused' WHERE worker_id = ?1", [&lead5]).unwrap();
            tc.execute(
                "UPDATE team_runs SET status = 'paused', integration_proposal_json = NULL, lead_step_pending = 0 WHERE team_id = ?1",
                [&tid5],
            )
            .unwrap();
            tc.execute(
                "INSERT INTO team_worker_messages (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                 VALUES (?1, ?2, 'user_steer', 'user', 'MIGRATE_STEER_R5', 0, ?3)",
                rusqlite::params![old_w5, tid5, now],
            )
            .unwrap();
        }
        // Without `pending_input_action` -> MUST fail!
        let err5 = d
            .call(
                "v2.team.resume",
                json!({
                    "team_id": tid5,
                    "role_bindings": { "implementer": { "alias": "astra" } }
                }),
            )
            .await
            .unwrap_err();
        assert!(err5.contains("ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED"), "{err5}");

        // With explicit `pending_input_action` -> succeeds and replacement worker gets exact expected count!
        let ok5 = d
            .ok(
                "v2.team.resume",
                json!({
                    "team_id": tid5,
                    "role_bindings": { "implementer": { "alias": "astra" } },
                    "pending_input_action": action_mode
                }),
            )
            .await;
        assert_eq!(ok5["preflight_ok"], true, "{ok5}");
        let done5 = d.wait_team_status(&tid5, &["awaiting_integration"]).await;
        assert_eq!(
            done5["team"]["integration_proposal"]["tests_passed"], true,
            "mode={action_mode} must yield migrate_count={expected_count}: {done5}"
        );
    }

    // 5. #3: Single-tx `pending_approval -> starting` claim closes the steer/double-start race window!
    //    Switch to HighSensitivity, trigger `after_claim_before_start_graph` hook on approval decide,
    //    fire a concurrent `v2.team.worker.steer` right inside that window, and assert:
    //    - `steer` does NOT revoke the `starting` execution or set `reapproval_triggered = true`!
    //    - `m1_attempt` count for the approved graph is STRICTLY 1 (zero double-start)!
    d.stop().await;
    let mut d = w.start_real_egress().await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    let c3 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 f-r5claim，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid3 = c3["team"]["team_id"].as_str().unwrap().to_owned();
    let w3 = d.wait_team_status(&tid3, &["awaiting_approval"]).await;
    let app3 = w3["team"]["approval_id"].as_str().unwrap().to_owned();
    let (lead3_wid, claim_gid): (String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row("SELECT worker_id, graph_id FROM team_executions WHERE approval_id = ?1", [&app3], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap()
    };

    let fired_claim_hook = Arc::new(AtomicBool::new(false));
    let fired_claim_hook_c = Arc::clone(&fired_claim_hook);
    let sp3 = sock_path.clone();
    let rt3 = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_claim_before_start_graph" && !fired_claim_hook_c.swap(true, Ordering::SeqCst) {
            let sp = sp3.clone();
            let lwid = lead3_wid.clone();
            let (tx, rx) = std::sync::mpsc::channel::<Result<Value, String>>();
            rt3.spawn(async move {
                let mut s2 = UnixStream::connect(&sp).await.unwrap();
                let r = rpc(
                    &mut s2,
                    952,
                    "v2.team.worker.steer",
                    json!({ "worker_id": lwid, "message": "STEER_DURING_STARTING_WINDOW" }),
                )
                .await;
                let _ = tx.send(r);
            });
            let res = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("steer rpc during after_claim_before_start_graph")
                .expect("steer on Lead in starting window should queue for next turn, not revoke!");
            assert_eq!(
                res["reapproval_triggered"], false,
                "steer during `starting` window MUST NOT revoke claimed execution or trigger reapproval: {res}"
            );
        }
    })));
    let app3_val = d
        .pending_approvals()
        .await
        .into_iter()
        .find(|a| a["approval_id"].as_str() == Some(app3.as_str()))
        .expect("pending approval for app3");
    d.decide_approval(&app3_val, true).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(fired_claim_hook.load(Ordering::SeqCst), "after_claim_before_start_graph hook must fire");
    // Wait for next approval (implementer) so Lead planning graph has definitely run!
    let _ = d.wait_team_status(&tid3, &["awaiting_approval"]).await;
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let attempts: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&claim_gid], |r| r.get(0))
            .unwrap();
        assert_eq!(attempts, 1, "claimed approved graph MUST execute strictly once (zero double-start)");
    }
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid3 })).await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round5_subround_unlock_parallel_strict_compete_and_publish_guards() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");

    // 1. #6: `ERR_LEAD_MAX_TURNS` (orchestrate_sub_round == 4) stays suspended across daemon restart,
    //    `user_decision(continue_one_round)` extends cap to 5 and executes 1 more subturn,
    //    and `user_decision(finish_orchestration)` exits orchestration cleanly to `awaiting_integration`!
    let c6 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r5cap，用 astra 审查 SCENARIO_ORCH_INFINITE_SUBTURN",
                "features": [{ "feature_id": "f-r5cap", "title": "R5 Subround Unlock" }]
            }),
        )
        .await;
    let tid6 = c6["team"]["team_id"].as_str().unwrap().to_owned();
    let cap4 = d.wait_team_status(&tid6, &["awaiting_user"]).await;
    assert_eq!(cap4["team"]["orchestrate_sub_round"], 4);
    assert_eq!(cap4["team"]["orchestrate_sub_round_cap"], 4);
    d.stop().await;

    // Restart -> MUST stay suspended in `awaiting_user` with `orchestrate_sub_round == 4` (NOT reset!)
    let mut d = w.start().await;
    let cap4_re = d.ok("v2.team.get", json!({ "team_id": tid6 })).await;
    assert_eq!(cap4_re["team"]["status"], "awaiting_user", "{cap4_re}");
    assert_eq!(cap4_re["team"]["orchestrate_sub_round"], 4, "{cap4_re}");

    // `continue_one_round` -> raises cap to 5, runs 1 more subturn, stops cleanly at 5!
    let cont6 =
        d.ok("v2.team.user_decision", json!({ "team_id": tid6, "decision": "continue_one_round" })).await;
    assert_eq!(cont6["team"]["orchestrate_sub_round_cap"], 5, "{cont6}");
    let cap5 = d.wait_team_status(&tid6, &["awaiting_user"]).await;
    assert_eq!(cap5["team"]["orchestrate_sub_round"], 5, "{cap5}");

    // `finish_orchestration` -> exits orchestration cleanly, advances to Reviewer & `awaiting_integration`!
    // (First remove `SCENARIO_ORCH_INFINITE_SUBTURN` from goal so the NEXT trigger after Reviewer completes cleanly!)
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.execute(
            "UPDATE team_runs SET goal = '用 neon 实现 f-r5cap，用 astra 审查' WHERE team_id = ?1",
            [&tid6],
        )
        .unwrap();
    }
    let _ =
        d.ok("v2.team.user_decision", json!({ "team_id": tid6, "decision": "finish_orchestration" })).await;
    let done6 = d.wait_team_status(&tid6, &["awaiting_integration"]).await;
    assert_eq!(done6["team"]["features"][0]["status"], "passed", "{done6}");

    // 2. #8: E2E comma-separated 3-item NL list captures BOTH `unknown_model` and `other_model` under `reviewer`,
    //    and empty `v2.team.resume` stays blocked!
    let c8 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "implement with neon, review with astra, unknown_model and other_model"
            }),
        )
        .await;
    assert_eq!(c8["preflight_ok"], false, "{c8}");
    assert_eq!(c8["team"]["status"], "awaiting_auth", "{c8}");
    let mp8 = c8["team"]["missing_providers"].as_array().unwrap();
    assert!(
        mp8.iter()
            .any(|m| m["role"] == "reviewer" && m["reason"].as_str().unwrap_or("").contains("unknown_model")),
        "missing unknown_model: {c8}"
    );
    assert!(
        mp8.iter()
            .any(|m| m["role"] == "reviewer" && m["reason"].as_str().unwrap_or("").contains("other_model")),
        "missing other_model: {c8}"
    );
    let tid8 = c8["team"]["team_id"].as_str().unwrap().to_owned();
    let res8 = d.ok("v2.team.resume", json!({ "team_id": tid8 })).await;
    assert_eq!(res8["preflight_ok"], false, "empty resume MUST stay blocked: {res8}");

    // 3. #9: `compete_and_select` with 2 candidates where 1 is discarded (leaving 1 Passed candidate)
    //    MUST STILL require explicit `select_candidate` in `awaiting_user` (`ERR_COMPETE_SELECTION_REQUIRED`)!
    let c9 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现竞写方案，用 astra 审查 SCENARIO_COMPETE",
                "loop_policy": "compete_and_select",
                "role_bindings": {
                    "candidate_a": { "alias": "neon" },
                    "candidate_b": { "alias": "neon" }
                }
            }),
        )
        .await;
    let tid9 = c9["team"]["team_id"].as_str().unwrap().to_owned();
    let wait9 = d.wait_team_status(&tid9, &["awaiting_user"]).await;
    // Discard candidate-b while in awaiting_user -> leaves only 1 Passed candidate (candidate-a) ->
    // STILL requires explicit `select_candidate` (NEVER silently auto-integrates)!
    let wb_id = wait9["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["feature_id"] == "candidate-b" && x["role"] == "candidate_b")
        .unwrap()["worker_id"]
        .as_str()
        .unwrap()
        .to_owned();
    d.ok("v2.team.worker.discard", json!({ "worker_id": wb_id })).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let still_select = d.ok("v2.team.get", json!({ "team_id": tid9 })).await;
    assert_eq!(
        still_select["team"]["status"], "awaiting_user",
        "single remaining compete_and_select candidate MUST still require explicit selection: {still_select}"
    );
    let sel9 = d
        .ok(
            "v2.team.user_decision",
            json!({ "team_id": tid9, "decision": "select_candidate", "feature_id": "candidate-a" }),
        )
        .await;
    assert_eq!(sel9["team"]["selected_feature_id"], "candidate-a", "{sel9}");
    let prop9 = d.wait_team_status(&tid9, &["awaiting_integration"]).await;
    assert_eq!(prop9["team"]["integration_proposal"]["tests_passed"], true, "{prop9}");

    // 4. #10: Pre-existing `refs/heads/wovra/<tid>-g1` at same `candidate_sha` MUST cause `approve_integration`
    //    to fail with `ERR_PUBLISH_REF_ALREADY_EXISTS` (NEVER records `pending_merge`!); AND tampered
    //    `publish_ref_absent_verified = false` freezes reconciliation with `ERR_PUBLISH_BINDING_MISMATCH`!
    let c10 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r5pubref，用 astra 审查",
                "features": [{ "feature_id": "f-r5pubref", "title": "R5 Publish Ref Preexist" }]
            }),
        )
        .await;
    let tid10 = c10["team"]["team_id"].as_str().unwrap().to_owned();
    let ready10 = d.wait_team_status(&tid10, &["awaiting_integration"]).await;
    let p10 = &ready10["team"]["integration_proposal"];
    let cand10 = p10["candidate_sha"].as_str().unwrap().to_owned();
    let pre_pub_ref = format!("refs/heads/wovra/{tid10}-g1");
    git(&w.alpha, &["update-ref", &pre_pub_ref, &cand10]);
    let pre_err = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": tid10,
                "candidate_sha": p10["candidate_sha"],
                "expected_target_sha": p10["expected_target_sha"],
                "test_digest": p10["test_digest"],
                "policy_version": p10["policy_version"]
            }),
        )
        .await
        .unwrap_err();
    assert!(
        pre_err.contains("ERR_PUBLISH_REF_ALREADY_EXISTS"),
        "pre-existing publish_ref MUST be rejected before recording pending_merge: {pre_err}"
    );
    let after_pre = d.ok("v2.team.get", json!({ "team_id": tid10 })).await;
    assert!(after_pre["team"]["pending_merge"].is_null(), "pending_merge MUST NOT be recorded!");
    // Clean pre-existing ref so we can now test tampered `publish_ref_absent_verified: false` AND #11!
    git(&w.alpha, &["update-ref", "-d", &pre_pub_ref, &cand10]);

    // 5. #11: Dirty-tree frozen team holding `pending_merge` BLOCKS `v2.project.update` sensitivity change
    //    with `ERR_PENDING_PUBLISH_BLOCKS_POLICY_CHANGE`; after cleaning dirty file and converging via
    //    `user_decision(reconcile_publish)`, `v2.project.update` succeeds cleanly!
    let p6 = &done6["team"]["integration_proposal"];
    let pub6 = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": tid6,
                "candidate_sha": p6["candidate_sha"],
                "expected_target_sha": p6["expected_target_sha"],
                "test_digest": p6["test_digest"],
                "policy_version": p6["policy_version"]
            }),
        )
        .await;
    let pub_id = pub6["publisher_id"].as_str().unwrap().to_owned();
    let canon_alpha = fs::canonicalize(&w.alpha).unwrap().display().to_string();
    let (pub_ref10, tag10) = insert_synthetic_pending_merge(
        &teams_db,
        &tid10,
        "pub-r5-unverified-1",
        &pub_id,
        &canon_alpha,
        p10["expected_target_sha"].as_str().unwrap(),
        &cand10,
        p10["test_digest"].as_str().unwrap(),
        p10["diff_object_sha256"].as_str().unwrap(),
        ready10["team"]["policy_version"].as_u64().unwrap(),
        false,
        "tx_attempted",
    );
    git(&w.alpha, &["update-ref", "--create-reflog", "-m", &tag10, &pub_ref10, &cand10]);
    fs::write(w.alpha.join("r5_dirty_policy.txt"), "dirty\n").unwrap();
    d.stop().await;

    let mut d = w.start().await;
    let frozen10 = d.ok("v2.team.get", json!({ "team_id": tid10 })).await;
    assert_eq!(frozen10["team"]["status"], "awaiting_user", "{frozen10}");
    assert!(
        frozen10["team"]["error"].as_str().unwrap_or("").contains("ERR_PUBLISH_BINDING_MISMATCH"),
        "publish_ref_absent_verified=false MUST freeze with ERR_PUBLISH_BINDING_MISMATCH: {frozen10}"
    );
    // #11: Policy change MUST be blocked while `pending_merge` is held!
    let pol_blk = d
        .call("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await
        .unwrap_err();
    assert!(
        pol_blk.contains("ERR_PENDING_PUBLISH_BLOCKS_POLICY_CHANGE"),
        "v2.project.update MUST be blocked while pending_merge exists: {pol_blk}"
    );
    // Restore `publish_ref_absent_verified: true`, clean dirty file -> converge -> policy update now succeeds!
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let raw: String = tc
            .query_row("SELECT pending_merge_json FROM team_runs WHERE team_id = ?1", [&tid10], |r| r.get(0))
            .unwrap();
        let mut v: Value = serde_json::from_str(&raw).unwrap();
        v["publish_ref_absent_verified"] = json!(true);
        tc.execute(
            "UPDATE team_runs SET pending_merge_json = ?2 WHERE team_id = ?1",
            rusqlite::params![tid10, v.to_string()],
        )
        .unwrap();
    }
    fs::remove_file(w.alpha.join("r5_dirty_policy.txt")).unwrap();
    let conv10 =
        d.ok("v2.team.user_decision", json!({ "team_id": tid10, "decision": "reconcile_publish" })).await;
    assert_eq!(conv10["team"]["status"], "completed", "{conv10}");

    // 6. #12: Corrupted `.wovra/verify.json` (when team has no explicit `combo_test_cmd`) MUST fail in
    //    `run_propose_integration` BEFORE creating `wovra-team/<tid>/candidate` (zero leaked candidate branches)!
    let verify_path = w.alpha.join(".wovra/verify.json");
    fs::remove_file(&verify_path).unwrap();
    let c12 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r5badverify，用 astra 审查 SLOW_FINAL_LEAD",
                "features": [{ "feature_id": "f-r5badverify", "title": "R5 Bad Verify Precheck" }]
            }),
        )
        .await;
    let tid12 = c12["team"]["team_id"].as_str().unwrap().to_owned();
    // Wait until feature reaches `passed` (Reviewer finished; Lead is sleeping in `SLOW_FINAL_LEAD`),
    // then write invalid `.wovra/verify.json` BEFORE `run_propose_integration` executes!
    for _ in 0..200 {
        let g = d.ok("v2.team.get", json!({ "team_id": tid12 })).await;
        if g["team"]["features"][0]["status"] == "passed" {
            fs::write(&verify_path, "{ invalid json").unwrap();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let fail12 = d.wait_team_status(&tid12, &["awaiting_user", "failed"]).await;
    assert!(
        fail12["team"]["error"].as_str().unwrap_or("").contains("ERR_VERIFY_CONFIG_INVALID"),
        "expected ERR_VERIFY_CONFIG_INVALID: {fail12}"
    );
    let cand_ref12 = format!("refs/heads/wovra-team/{tid12}/candidate");
    let ref_check = Command::new("git")
        .args(["for-each-ref", "--format=%(objectname)", &cand_ref12])
        .current_dir(&w.alpha)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&ref_check.stdout).trim().is_empty(),
        "corrupted verify.json MUST fail BEFORE creating candidate branch {cand_ref12}!"
    );
    git(&w.alpha, &["checkout", "--", ".wovra/verify.json"]);

    // 7. #7: `parallel_and_verify` under `high_sensitivity` (serial mode):
    //    - Verify BOTH `ps-1` and `ps-2` finish `implement` BEFORE ANY `review` execution starts!
    //    - Also verify discarding the last pending implementer while `awaiting_approval` triggers
    //      `parallel_implementers_done` convergence cleanly without restart!
    d.stop().await;
    let mut d = w.start_real_egress().await;
    // Policy update now succeeds because `pending_merge` converged (#11)!
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    let c7 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 2 个 feature，用 astra 审查 SCENARIO_PARALLEL_STRICT",
                "loop_policy": "parallel_and_verify"
            }),
        )
        .await;
    let tid7 = c7["team"]["team_id"].as_str().unwrap().to_owned();
    for _ in 0..25 {
        let g = d.wait_team_status(&tid7, &["awaiting_approval", "awaiting_integration", "failed"]).await;
        if g["team"]["status"] == "awaiting_integration" {
            break;
        }
        assert_eq!(g["team"]["status"], "awaiting_approval", "{g}");
        let app = d.pending_approvals().await.remove(0);
        d.decide_approval(&app, true).await;
    }
    let phases: Vec<(String, Option<String>)> = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let mut st = tc
            .prepare(
                "SELECT phase, feature_id FROM team_executions WHERE team_id = ?1 ORDER BY created_at_ms ASC",
            )
            .unwrap();
        st.query_map([&tid7], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap()
    };
    let max_impl_idx = phases.iter().rposition(|(p, _)| p == "implement").expect("implement executions");
    let min_rev_idx = phases.iter().position(|(p, _)| p == "review").expect("review executions");
    assert!(
        max_impl_idx < min_rev_idx,
        "parallel_and_verify MUST finish ALL implementers before ANY reviewer starts! phases={phases:?}"
    );

    // Discard last pending implementer while `awaiting_approval` on it -> MUST trigger `parallel_implementers_done`!
    let c7d = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 2 个 feature，用 astra 审查 SCENARIO_PARALLEL_STRICT",
                "loop_policy": "parallel_and_verify"
            }),
        )
        .await;
    let tid7d = c7d["team"]["team_id"].as_str().unwrap().to_owned();
    // Approve Lead planning -> ps-1 implement -> Lead orchestrate -> stop when ps-2 implement is `awaiting_approval`!
    let mut ps2_wid = None;
    for _ in 0..10 {
        let g = d.wait_team_status(&tid7d, &["awaiting_approval", "failed"]).await;
        assert_eq!(g["team"]["status"], "awaiting_approval", "{g}");
        if let Some(w_ps2) = g["workers"].as_array().unwrap().iter().find(|x| {
            x["feature_id"] == "ps-2" && x["role"] == "implementer" && x["active_approval_id"].is_string()
        }) {
            ps2_wid = Some(w_ps2["worker_id"].as_str().unwrap().to_owned());
            break;
        }
        let app = d.pending_approvals().await.remove(0);
        d.decide_approval(&app, true).await;
    }
    let ps2_wid = ps2_wid.expect("ps-2 implementer waiting for approval");
    d.ok("v2.team.worker.discard", json!({ "worker_id": ps2_wid })).await;
    let after_disc = d.wait_team_status(&tid7d, &["awaiting_approval", "failed"]).await;
    assert_eq!(
        after_disc["team"]["lead_trigger"].as_str(),
        Some("parallel_implementers_done"),
        "discarding last pending implementer while awaiting_approval MUST converge parallel_implementers_done: {after_disc}"
    );
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid7d })).await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round6_stopping_lock_startup_isolation_parallel_freeze_and_claim_single_start() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");
    let sock_path = w.dir().join("d.sock");

    // 1. #1: Interleave BOTH `v2.team.worker.pause` AND `v2.team.worker.discard` inside
    //    `after_begin_cancel_stop` AND `after_begin_policy_freeze_stop`:
    //    - Both single-worker RPCs MUST be rejected with `ERR_TEAM_STOPPING` without bumping `team.version`!
    //    - Cancel settles cleanly to `cancelled`; policy freeze settles cleanly to `paused` (NEVER stuck in `stopping`!).
    let c1a = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r6stop-c，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-r6stop-c", "title": "R6 Cancel Interleave" }]
            }),
        )
        .await;
    let tid1a = c1a["team"]["team_id"].as_str().unwrap().to_owned();
    let wid1a = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid1a })).await;
            if let Some(wr) = g["workers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["role"] == "implementer" && x["active_graph_id"].is_string())
            {
                found = Some(wr["worker_id"].as_str().unwrap().to_owned());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found.expect("running implementer for cancel interleave")
    };
    let cancel_hook_fired = Arc::new(AtomicBool::new(false));
    let cancel_hook_c = Arc::clone(&cancel_hook_fired);
    let sp1a = sock_path.clone();
    let w1a_c = wid1a.clone();
    let rt1 = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_begin_cancel_stop" && !cancel_hook_c.swap(true, Ordering::SeqCst) {
            let sp = sp1a.clone();
            let wid = w1a_c.clone();
            let (tx, rx) = std::sync::mpsc::channel::<(Result<Value, String>, Result<Value, String>)>();
            rt1.spawn(async move {
                let mut s2 = UnixStream::connect(&sp).await.unwrap();
                let r_pause = rpc(&mut s2, 961, "v2.team.worker.pause", json!({ "worker_id": wid })).await;
                let r_disc = rpc(&mut s2, 962, "v2.team.worker.discard", json!({ "worker_id": wid })).await;
                let _ = tx.send((r_pause, r_disc));
            });
            let (rp, rd) = rx.recv_timeout(Duration::from_secs(5)).expect("interleaved pause/discard");
            let ep = rp.expect_err("pause during cancel phase 1 MUST fail");
            let ed = rd.expect_err("discard during cancel phase 1 MUST fail");
            assert!(ep.contains("ERR_TEAM_STOPPING"), "pause err={ep}");
            assert!(ed.contains("ERR_TEAM_STOPPING"), "discard err={ed}");
        }
    })));
    let cancelled1a = d.ok("v2.team.cancel", json!({ "team_id": tid1a })).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(cancel_hook_fired.load(Ordering::SeqCst), "after_begin_cancel_stop hook must fire");
    assert_eq!(cancelled1a["team"]["status"], "cancelled", "{cancelled1a}");

    // Same interleave during `after_begin_policy_freeze_stop` (Standard -> HighSensitivity)!
    let c1b = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r6stop-p，用 astra 审查 SLOW_WORKER",
                "features": [{ "feature_id": "f-r6stop-p", "title": "R6 Policy Freeze Interleave" }]
            }),
        )
        .await;
    let tid1b = c1b["team"]["team_id"].as_str().unwrap().to_owned();
    let wid1b = {
        let mut found = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid1b })).await;
            if let Some(wr) = g["workers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["role"] == "implementer" && x["active_graph_id"].is_string())
            {
                found = Some(wr["worker_id"].as_str().unwrap().to_owned());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found.expect("running implementer for policy freeze interleave")
    };
    let freeze_hook_fired = Arc::new(AtomicBool::new(false));
    let freeze_hook_c = Arc::clone(&freeze_hook_fired);
    let sp1b = sock_path.clone();
    let w1b_c = wid1b.clone();
    let rt1b = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_begin_policy_freeze_stop" && !freeze_hook_c.swap(true, Ordering::SeqCst) {
            let sp = sp1b.clone();
            let wid = w1b_c.clone();
            let (tx, rx) = std::sync::mpsc::channel::<(Result<Value, String>, Result<Value, String>)>();
            rt1b.spawn(async move {
                let mut s2 = UnixStream::connect(&sp).await.unwrap();
                let r_pause = rpc(&mut s2, 963, "v2.team.worker.pause", json!({ "worker_id": wid })).await;
                let r_disc = rpc(&mut s2, 964, "v2.team.worker.discard", json!({ "worker_id": wid })).await;
                let _ = tx.send((r_pause, r_disc));
            });
            let (rp, rd) =
                rx.recv_timeout(Duration::from_secs(5)).expect("interleaved pause/discard on freeze");
            let ep = rp.expect_err("pause during policy freeze phase 1 MUST fail");
            let ed = rd.expect_err("discard during policy freeze phase 1 MUST fail");
            assert!(ep.contains("ERR_TEAM_STOPPING"), "freeze pause err={ep}");
            assert!(ed.contains("ERR_TEAM_STOPPING"), "freeze discard err={ed}");
        }
    })));
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(freeze_hook_fired.load(Ordering::SeqCst), "after_begin_policy_freeze_stop hook must fire");
    let frozen1b = d.ok("v2.team.get", json!({ "team_id": tid1b })).await;
    assert_eq!(
        frozen1b["team"]["status"], "paused",
        "policy freeze MUST settle cleanly to paused, NEVER stranded in stopping: {frozen1b}"
    );
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid1b })).await;

    // 2. #3: Delayed parallel thread held across an ENTIRE `Standard -> HighSensitivity` policy freeze
    //    MUST NOT create any new Pending worker, execution, or M1 attempt after release!
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    let par_entered = Arc::new(AtomicBool::new(false));
    let par_entered_c = Arc::clone(&par_entered);
    let par_release = Arc::new(AtomicBool::new(false));
    let par_release_c = Arc::clone(&par_release);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_parallel_worker_dispatch" {
            par_entered_c.store(true, Ordering::SeqCst);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !par_release_c.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    })));
    let c3 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 2 个并行模块，用 astra 审查 SCENARIO_PARALLEL",
                "loop_policy": "parallel_and_verify",
                "role_bindings": {
                    "frontend": { "alias": "neon" },
                    "backend": { "alias": "neon" }
                }
            }),
        )
        .await;
    let tid3 = c3["team"]["team_id"].as_str().unwrap().to_owned();
    for _ in 0..200 {
        if par_entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        par_entered.load(Ordering::SeqCst),
        "parallel threads must enter before_parallel_worker_dispatch"
    );
    // Complete an ENTIRE Standard -> HighSensitivity policy freeze while parallel threads are queued!
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    let paused3 = d.ok("v2.team.get", json!({ "team_id": tid3 })).await;
    assert_eq!(paused3["team"]["status"], "paused", "{paused3}");
    let workers_before_rel = paused3["workers"].as_array().unwrap().len();
    let execs_before_rel: i64 = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid3], |r| r.get(0))
            .unwrap()
    };
    // Release the delayed parallel threads and verify ZERO workers/executions created!
    par_release.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(400)).await;
    d.state.set_team_stage_hook_for_test(None);
    let after_rel3 = d.ok("v2.team.get", json!({ "team_id": tid3 })).await;
    assert_eq!(after_rel3["team"]["status"], "paused", "{after_rel3}");
    assert_eq!(
        after_rel3["workers"].as_array().unwrap().len(),
        workers_before_rel,
        "delayed parallel threads MUST NOT create any new worker after policy freeze!"
    );
    let execs_after_rel: i64 = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid3], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        execs_after_rel, execs_before_rel,
        "delayed parallel threads MUST NOT create any new execution after policy freeze!"
    );
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid3 })).await;

    // 3. #2: Real `started = 1`, 0 attempts, same `policy_version`, `used` approval M1 graphs verified
    //    in real production startup order (`DaemonState::resume_on_startup`):
    //    - Positive control: active team & worker (`running`) -> `resume_on_startup()` launches graph (`m1_attempt >= 1`)!
    //    - Negative case: `stopping` team & worker -> `resume_on_startup()` isolates team graph from generic
    //      `resume_accepted_graphs`, freezes team into `awaiting_user`, and `m1_attempt == 0`!
    d.stop().await;
    let mut d = w.start_real_egress().await;

    let c_pos = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r6-pos，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_pos = c_pos["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_pos, &["awaiting_approval"]).await;
    let (pos_exec, pos_gid, pos_app): (String, String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT execution_id, graph_id, approval_id FROM team_executions WHERE team_id = ?1 LIMIT 1",
            [&tid_pos],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };

    let c_neg = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r6-neg，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_neg = c_neg["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_neg, &["awaiting_approval"]).await;
    let (neg_exec, neg_wid, neg_gid, neg_app): (String, String, String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT execution_id, worker_id, graph_id, approval_id FROM team_executions WHERE team_id = ?1 LIMIT 1",
            [&tid_neg],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
    };
    d.stop().await;

    // Set BOTH M1 graphs to `started = 1` (status='running', 0 attempts) + REAL unconsumed `state = 'approved'`
    // (the actual state when `m1.start_graph` accepted the graph before egress consumed the approval, Round-7 #1!):
    // - `tid_pos` is active (`planning`, `exec='running'`) -> MUST launch ONCE on `resume_on_startup()`!
    // - `tid_neg` is `stopping` (team=`stopping`, worker=`stopping`, `exec='running'`) -> MUST stay 0 attempts!
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let now = now_wall_ms() as i64;
        for (gid, app) in [(&pos_gid, &pos_app), (&neg_gid, &neg_app)] {
            // Patch `started = 1` and `started_at_ms` inside `m1_graph.body` JSON so M1 sees an accepted graph!
            let raw_body: String =
                m1c.query_row("SELECT body FROM m1_graph WHERE id = ?1", [gid], |r| r.get(0)).unwrap();
            let mut body: Value = serde_json::from_str(&raw_body).unwrap();
            body["started_at_ms"] = json!(now);
            body["status"] = json!("running");
            m1c.execute(
                "UPDATE m1_graph SET status = 'running', started = 1, body = ?2 WHERE id = ?1",
                rusqlite::params![gid, body.to_string()],
            )
            .unwrap();
            v2c.execute(
                "UPDATE v2_approvals SET state = 'approved', decided_at_ms = ?2 WHERE approval_id = ?1",
                rusqlite::params![app, now],
            )
            .unwrap();
        }
        tc.execute("UPDATE team_executions SET status = 'running' WHERE execution_id = ?1", [&pos_exec])
            .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'planning', approval_id = NULL WHERE team_id = ?1",
            [&tid_pos],
        )
        .unwrap();

        tc.execute("UPDATE team_executions SET status = 'running' WHERE execution_id = ?1", [&neg_exec])
            .unwrap();
        tc.execute("UPDATE team_workers SET status = 'stopping' WHERE worker_id = ?1", [&neg_wid]).unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'stopping', approval_id = NULL WHERE team_id = ?1",
            [&tid_neg],
        )
        .unwrap();
    }

    let mut d = w.start_real_egress().await;
    // Positive control MUST launch (>= 1 attempt)!
    let mut pos_att = 0i64;
    for _ in 0..100 {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        pos_att = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&pos_gid], |r| r.get(0))
            .unwrap();
        if pos_att >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(pos_att >= 1, "positive control: active accepted team graph MUST launch on startup!");

    // Negative case: `stopping` team's accepted `started=1` graph MUST NOT be launched by M1 generic resume!
    let neg_after = d.ok("v2.team.get", json!({ "team_id": tid_neg })).await;
    assert_eq!(neg_after["team"]["status"], "awaiting_user", "{neg_after}");
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let neg_att: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&neg_gid], |r| r.get(0))
            .unwrap();
        assert_eq!(
            neg_att, 0,
            "stopping team's started=1 graph MUST NEVER launch before team reconciliation!"
        );
    }
    let _ = d.call("v2.team.cancel", json!({ "team_id": tid_pos })).await;

    // 4. #5: Hold `after_claim_before_start_graph`:
    //    - Calling `v2.team.worker.pause(resume=true)` on running Lead MUST fail with `ERR_WORKER_NOT_PAUSED`!
    //    - `team_start_graph_count_for_test(gid) == 0` BEFORE hook release!
    //    - After release & completion, `team_start_graph_count_for_test(gid) == 1` (strictly single launch)!
    let c5 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r6-claim，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid5 = c5["team"]["team_id"].as_str().unwrap().to_owned();
    let w5 = d.wait_team_status(&tid5, &["awaiting_approval"]).await;
    let app5_id = w5["team"]["approval_id"].as_str().unwrap().to_owned();
    let (lead5_wid, gid5): (String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT worker_id, graph_id FROM team_executions WHERE approval_id = ?1",
            [&app5_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    let claim_checked = Arc::new(AtomicBool::new(false));
    let claim_checked_c = Arc::clone(&claim_checked);
    let state5 = Arc::clone(&d.state);
    let gid5_c = gid5.clone();
    let sp5 = sock_path.clone();
    let rt5 = tokio::runtime::Handle::current();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_claim_before_start_graph" && !claim_checked_c.swap(true, Ordering::SeqCst) {
            let sp = sp5.clone();
            let lwid = lead5_wid.clone();
            let (tx, rx) = std::sync::mpsc::channel::<Result<Value, String>>();
            rt5.spawn(async move {
                let mut s2 = UnixStream::connect(&sp).await.unwrap();
                let r =
                    rpc(&mut s2, 965, "v2.team.worker.pause", json!({ "worker_id": lwid, "resume": true }))
                        .await;
                let _ = tx.send(r);
            });
            let res = rx.recv_timeout(Duration::from_secs(5)).expect("resume rpc in claim hook");
            let err = res.expect_err("resume=true on running Lead MUST fail!");
            assert!(err.contains("ERR_WORKER_NOT_PAUSED"), "expected ERR_WORKER_NOT_PAUSED, got: {err}");
            assert_eq!(
                state5.team_start_graph_count_for_test(&gid5_c),
                0,
                "ZERO start_graph calls allowed before claim hook releases!"
            );
        }
    })));
    let app5_val = d
        .pending_approvals()
        .await
        .into_iter()
        .find(|a| a["approval_id"].as_str() == Some(app5_id.as_str()))
        .expect("app5");
    d.decide_approval(&app5_val, true).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(claim_checked.load(Ordering::SeqCst));
    let _ = d.wait_team_status(&tid5, &["awaiting_approval"]).await;
    assert_eq!(
        d.state.team_start_graph_count_for_test(&gid5),
        1,
        "claimed graph MUST invoke m1.start_graph STRICTLY ONCE across entire lifecycle!"
    );
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid5 })).await;

    // 5. #4: Post-bind re-read sees `used` approval + concurrent project `policy_version` bump + `StopTimeout`:
    //    MUST route through `freeze_team_for_policy_change`, freeze `awaiting_user` (`ERR_STOP_TIMEOUT_RECONCILING`),
    //    keep worker `stopping`, and preserve `active_graph_id` (NEVER wipe via `cancel_execution`!).
    let reread_fired = Arc::new(AtomicBool::new(false));
    let reread_fired_c = Arc::clone(&reread_fired);
    let v2_db_4 = v2_db.clone();
    let state4 = Arc::clone(&d.state);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_finalize_before_reread" && !reread_fired_c.swap(true, Ordering::SeqCst) {
            let v2c = rusqlite::Connection::open(&v2_db_4).unwrap();
            let now = now_wall_ms() as i64;
            // Mark latest pending approval `used` AND bump project `policy_version` AND inject StopTimeout!
            v2c.execute(
                "UPDATE v2_approvals SET state = 'used', decided_at_ms = ?1
                 WHERE approval_id = (SELECT approval_id FROM v2_approvals WHERE state = 'pending' ORDER BY created_at_ms DESC LIMIT 1)",
                [now],
            )
            .unwrap();
            v2c.execute(
                "UPDATE v2_projects SET policy_version = policy_version + 1 WHERE project_id = 'proj-default'",
                [],
            )
            .unwrap();
            state4.inject_team_stop_timeout_once_for_test(true);
        }
    })));
    let c4 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r6-reread，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid4 = c4["team"]["team_id"].as_str().unwrap().to_owned();
    let frozen4 = d.wait_team_status(&tid4, &["awaiting_user"]).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(reread_fired.load(Ordering::SeqCst), "after_finalize_before_reread hook must fire");
    assert!(
        frozen4["team"]["error"].as_str().unwrap_or("").contains("ERR_STOP_TIMEOUT_RECONCILING"),
        "post-bind used policy drift + StopTimeout MUST freeze awaiting_user: {frozen4}"
    );
    let lead4 = frozen4["workers"].as_array().unwrap().iter().find(|x| x["role"] == "lead").unwrap();
    assert_eq!(lead4["status"], "stopping", "{lead4}");
    assert!(
        lead4["active_graph_id"].is_string(),
        "post-bind used policy drift StopTimeout MUST preserve active_graph_id: {lead4}"
    );
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round6_double_rebind_parallel_discard_oxford_winner_publish_and_late_bind() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-0123456789abcdefghij").unwrap();

    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");

    // 1. #8: E2E Oxford comma + conjunction lists (`astra, and unknown_model` and `astra, unknown_model, and other_model`)
    //    MUST suspend in `awaiting_auth` with all unknown models captured, and empty `v2.team.resume` stays blocked!
    for (goal, expected_tokens) in [
        ("implement with neon, review with astra, and unknown_model", vec!["unknown_model"]),
        (
            "implement with neon, review with astra, unknown_model, and other_model",
            vec!["unknown_model", "other_model"],
        ),
    ] {
        let res = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(res["preflight_ok"], false, "goal={goal}: {res}");
        assert_eq!(res["team"]["status"], "awaiting_auth", "goal={goal}: {res}");
        let mp = res["team"]["missing_providers"].as_array().unwrap();
        for tok in expected_tokens {
            assert!(
                mp.iter()
                    .any(|m| m["role"] == "reviewer" && m["reason"].as_str().unwrap_or("").contains(tok)),
                "goal={goal} missing {tok}: {res}"
            );
        }
        let tid = res["team"]["team_id"].as_str().unwrap().to_owned();
        let empty_r = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(empty_r["preflight_ok"], false, "empty resume MUST stay blocked: {empty_r}");
    }

    // 2. #9: `compete_and_select` select winner A -> reaches `awaiting_integration` -> discard A's worker ->
    //    MUST clear `selected_feature_id` and transition to `awaiting_user` (`ERR_COMPETE_SELECTION_REQUIRED`),
    //    allowing clean re-selection of candidate B -> `awaiting_integration` with B!
    let c9 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现竞写方案，用 astra 审查 SCENARIO_COMPETE",
                "loop_policy": "compete_and_select",
                "role_bindings": {
                    "candidate_a": { "alias": "neon" },
                    "candidate_b": { "alias": "neon" }
                }
            }),
        )
        .await;
    let tid9 = c9["team"]["team_id"].as_str().unwrap().to_owned();
    let wait9 = d.wait_team_status(&tid9, &["awaiting_user"]).await;
    let wa_id = wait9["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["feature_id"] == "candidate-a" && x["role"] == "candidate_a")
        .unwrap()["worker_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Select candidate-a first -> reaches `awaiting_integration`!
    d.ok(
        "v2.team.user_decision",
        json!({ "team_id": tid9, "decision": "select_candidate", "feature_id": "candidate-a" }),
    )
    .await;
    let prop_a = d.wait_team_status(&tid9, &["awaiting_integration"]).await;
    assert_eq!(prop_a["team"]["selected_feature_id"], "candidate-a");
    // Now discard selected winner candidate-a while in `awaiting_integration`!
    d.ok("v2.team.worker.discard", json!({ "worker_id": wa_id })).await;
    let after_disc_a = d.ok("v2.team.get", json!({ "team_id": tid9 })).await;
    assert!(
        after_disc_a["team"]["selected_feature_id"].is_null(),
        "discarding selected winner MUST clear selected_feature_id: {after_disc_a}"
    );
    assert!(after_disc_a["team"]["integration_proposal"].is_null());
    assert_eq!(
        after_disc_a["team"]["status"], "awaiting_user",
        "discarding selected winner with candidate-b still passed MUST enter awaiting_user: {after_disc_a}"
    );
    assert!(
        after_disc_a["team"]["error"].as_str().unwrap_or("").contains("ERR_COMPETE_SELECTION_REQUIRED"),
        "{after_disc_a}"
    );
    // Re-select candidate-b cleanly -> reaches `awaiting_integration` with candidate-b!
    let sel_b = d
        .ok(
            "v2.team.user_decision",
            json!({ "team_id": tid9, "decision": "select_candidate", "feature_id": "candidate-b" }),
        )
        .await;
    assert_eq!(sel_b["team"]["selected_feature_id"], "candidate-b", "{sel_b}");
    let prop_b = d.wait_team_status(&tid9, &["awaiting_integration"]).await;
    assert_eq!(prop_b["team"]["integration_proposal"]["tests_passed"], true, "{prop_b}");
    let pb = &prop_b["team"]["integration_proposal"];
    let pub_ok = d
        .ok(
            "v2.team.approve_integration",
            json!({
                "team_id": tid9,
                "candidate_sha": pb["candidate_sha"],
                "expected_target_sha": pb["expected_target_sha"],
                "test_digest": pb["test_digest"],
                "policy_version": pb["policy_version"]
            }),
        )
        .await;
    let pub_id = pub_ok["publisher_id"].as_str().unwrap().to_owned();
    let real_pub_ref = pub_ok["publish_ref"].as_str().unwrap();
    let real_auth_id = pub_ok["publish_auth_id"].as_str().unwrap();
    assert!(
        real_pub_ref.ends_with(real_auth_id),
        "publish_ref MUST embed unique publish_auth_id: ref={real_pub_ref}, auth={real_auth_id}"
    );

    // 3. #10: ADR-002 §1.6 independent ledger & external-ref conflict protection:
    //    (a) Crash at `before_git_cas` (`ledger_state = 'issued'`) + external creation of exact `publish_ref`
    //        at `candidate_sha` -> restart MUST freeze `ERR_PUBLISH_REF_EXTERNAL_CONFLICT` (NEVER fabricate PublishReceipt!).
    //    (b) Tampering ONLY `publish_auth_id` in `pending_merge_json` -> restart MUST freeze `ERR_PUBLISH_BINDING_MISMATCH`!
    let c10a = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r6pubext，用 astra 审查",
                "features": [{ "feature_id": "f-r6pubext", "title": "R6 External Ref Before Tx" }]
            }),
        )
        .await;
    let tid10a = c10a["team"]["team_id"].as_str().unwrap().to_owned();
    let r10a = d.wait_team_status(&tid10a, &["awaiting_integration"]).await;
    let p10a = &r10a["team"]["integration_proposal"];
    let canon_alpha = fs::canonicalize(&w.alpha).unwrap().display().to_string();
    let (ext_pub_ref, _) = insert_synthetic_pending_merge(
        &teams_db,
        &tid10a,
        "pub-r6-issued-crash-1",
        &pub_id,
        &canon_alpha,
        p10a["expected_target_sha"].as_str().unwrap(),
        p10a["candidate_sha"].as_str().unwrap(),
        p10a["test_digest"].as_str().unwrap(),
        p10a["diff_object_sha256"].as_str().unwrap(),
        r10a["team"]["policy_version"].as_u64().unwrap(),
        true,
        "issued", // Crashed BEFORE `mark_publish_tx_attempted` / `git update-ref --stdin`!
    );
    // External Git actor creates that exact `publish_ref` pointing to `candidate_sha`!
    git(&w.alpha, &["update-ref", &ext_pub_ref, p10a["candidate_sha"].as_str().unwrap()]);

    let c10b = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r6pubid，用 astra 审查",
                "features": [{ "feature_id": "f-r6pubid", "title": "R6 Tampered Auth ID" }]
            }),
        )
        .await;
    let tid10b = c10b["team"]["team_id"].as_str().unwrap().to_owned();
    let r10b = d.wait_team_status(&tid10b, &["awaiting_integration"]).await;
    let p10b = &r10b["team"]["integration_proposal"];
    let (tamper_pub_ref, _) = insert_synthetic_pending_merge(
        &teams_db,
        &tid10b,
        "pub-r6-real-auth-1",
        &pub_id,
        &canon_alpha,
        p10b["expected_target_sha"].as_str().unwrap(),
        p10b["candidate_sha"].as_str().unwrap(),
        p10b["test_digest"].as_str().unwrap(),
        p10b["diff_object_sha256"].as_str().unwrap(),
        r10b["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(&w.alpha, &["update-ref", &tamper_pub_ref, p10b["candidate_sha"].as_str().unwrap()]);
    // Tamper ONLY `publish_auth_id` inside `pending_merge_json` while independent `team_publish_authorizations` holds the real ID!
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let raw: String = tc
            .query_row("SELECT pending_merge_json FROM team_runs WHERE team_id = ?1", [&tid10b], |r| r.get(0))
            .unwrap();
        let mut v: Value = serde_json::from_str(&raw).unwrap();
        v["publish_auth_id"] = json!("pub-r6-forged-id");
        tc.execute(
            "UPDATE team_runs SET pending_merge_json = ?2 WHERE team_id = ?1",
            rusqlite::params![tid10b, v.to_string()],
        )
        .unwrap();
    }
    d.stop().await;

    let mut d = w.start().await;
    let g10a = d.ok("v2.team.get", json!({ "team_id": tid10a })).await;
    assert_eq!(g10a["team"]["status"], "awaiting_user", "{g10a}");
    assert!(
        g10a["team"]["error"].as_str().unwrap_or("").contains("ERR_PUBLISH_REF_EXTERNAL_CONFLICT"),
        "external ref with state=issued MUST freeze ERR_PUBLISH_REF_EXTERNAL_CONFLICT: {g10a}"
    );
    assert!(g10a["team"]["publish_receipt"].is_null(), "MUST NEVER fabricate PublishReceipt!");

    let g10b = d.ok("v2.team.get", json!({ "team_id": tid10b })).await;
    assert_eq!(g10b["team"]["status"], "awaiting_user", "{g10b}");
    assert!(
        g10b["team"]["error"].as_str().unwrap_or("").contains("ERR_PUBLISH_BINDING_MISMATCH"),
        "tampered publish_auth_id MUST freeze ERR_PUBLISH_BINDING_MISMATCH via independent ledger: {g10b}"
    );
    assert!(g10b["team"]["publish_receipt"].is_null(), "MUST NEVER finalize with tampered publish_auth_id!");
    // Clear both frozen intents so we can switch project sensitivity cleanly for #6 & #7 tests below.
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.execute(
            "UPDATE team_runs SET pending_merge_json = NULL, status = 'cancelled' WHERE team_id IN (?1, ?2)",
            rusqlite::params![tid10a, tid10b],
        )
        .unwrap();
    }

    // 4. #6: Second rebind `A -> B (migrate)` while in `Reviewing` (B has NOT spawned yet!),
    //    then pause again and rebind `B -> C`:
    //    - Omitting `pending_input_action` MUST fail `ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED`!
    //    - Passing `"discard"` MUST drop A->B's staged `MIGRATE_STEER_R5` so C's approval body AND model input
    //      contain ZERO occurrences (`migrate_count=0`)!
    //    - Passing `"migrate"` MUST re-authorize for C so C's approval body AND model input contain EXACTLY ONE!
    d.stop().await;
    let mut d = w.start_real_egress().await;
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    for (second_action, expected_cnt, fid_tag) in
        [("discard", 0usize, "f-r6reb-d"), ("migrate", 1usize, "f-r6reb-m")]
    {
        let c6 = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": format!("用 astra 实现 {fid_tag}，用 astra 审查 SCENARIO_OVERRIDE_THEN_P2"),
                    "features": [{ "feature_id": fid_tag, "title": fid_tag }],
                    "role_bindings": {
                        "lead": { "alias": "astra" },
                        "implementer": { "harness": "codex", "model": "gpt-6.3-astra", "effort": "low" },
                        "reviewer": { "alias": "astra" }
                    },
                    "combo_test_cmd": format!("grep -q 'migrate_count={expected_cnt}' {fid_tag}.txt")
                }),
            )
            .await;
        let tid6 = c6["team"]["team_id"].as_str().unwrap().to_owned();
        // Approve Lead planning + Implementer A (effort=low) -> stop once feature enters `reviewing`!
        for _ in 0..8 {
            let g = d.wait_team_status(&tid6, &["awaiting_approval", "failed"]).await;
            assert_eq!(g["team"]["status"], "awaiting_approval", "{g}");
            if g["team"]["features"][0]["status"] == "reviewing" {
                break;
            }
            let app = d.pending_approvals().await.remove(0);
            d.decide_approval(&app, true).await;
        }
        // Pause Lead cleanly while feature is in `reviewing` (no open executions), inject unconsumed `MIGRATE_STEER_R5`
        // onto implementer A, then rebind A(low) -> B(medium) with `migrate`!
        let g_rev = d.ok("v2.team.get", json!({ "team_id": tid6 })).await;
        let lead6_wid =
            g_rev["workers"].as_array().unwrap().iter().find(|x| x["role"] == "lead").unwrap()["worker_id"]
                .as_str()
                .unwrap()
                .to_owned();
        let impl_a_wid = g_rev["team"]["features"][0]["implementer_worker_id"].as_str().unwrap().to_owned();
        d.ok("v2.team.worker.pause", json!({ "worker_id": lead6_wid })).await;
        {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            let now = now_wall_ms() as i64;
            tc.execute(
                "INSERT INTO team_worker_messages (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                 VALUES (?1, ?2, 'user_steer', 'user', 'MIGRATE_STEER_R5', 0, ?3)",
                rusqlite::params![impl_a_wid, tid6, now],
            )
            .unwrap();
        }
        // Rebind 1: A(low) -> B(medium) with `pending_input_action: "migrate"` (stages into `team_role_pending_inputs` for B!)
        let r1 = d
            .ok(
                "v2.team.resume",
                json!({
                    "team_id": tid6,
                    "role_bindings": { "implementer": { "harness": "codex", "model": "gpt-6.3-astra", "effort": "medium" } },
                    "pending_input_action": "migrate"
                }),
            )
            .await;
        assert_eq!(r1["preflight_ok"], true, "{r1}");
        // Wait for next approval (Lead orchestrate or Reviewer — B has NOT spawned yet!), then pause Lead again!
        let _ = d.wait_team_status(&tid6, &["awaiting_approval"]).await;
        d.ok("v2.team.worker.pause", json!({ "worker_id": lead6_wid })).await;

        // Rebind 2: B(medium) -> C(high) WITHOUT `pending_input_action` MUST fail!
        let unconfirmed = d
            .call(
                "v2.team.resume",
                json!({
                    "team_id": tid6,
                    "role_bindings": { "implementer": { "harness": "codex", "model": "gpt-6.3-astra", "effort": "high" } }
                }),
            )
            .await
            .unwrap_err();
        assert!(
            unconfirmed.contains("ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED"),
            "second rebind B->C MUST require explicit pending_input_action for staged A->B inputs: {unconfirmed}"
        );

        // Now execute Rebind 2 with `second_action` ("discard" or "migrate")!
        let r2 = d
            .ok(
                "v2.team.resume",
                json!({
                    "team_id": tid6,
                    "role_bindings": { "implementer": { "harness": "codex", "model": "gpt-6.3-astra", "effort": "high" } },
                    "pending_input_action": second_action
                }),
            )
            .await;
        assert_eq!(r2["preflight_ok"], true, "{r2}");

        // Drive through Reviewer bounce -> replacement C(high) fix -> round 2 pass -> `awaiting_integration`,
        // capturing C(high)'s ACTUAL approval body from `v2_approvals`!
        let mut saw_c_approval_body: Option<String> = None;
        for _ in 0..20 {
            let g = d.wait_team_status(&tid6, &["awaiting_approval", "awaiting_integration", "failed"]).await;
            if g["team"]["status"] == "awaiting_integration" {
                break;
            }
            assert_eq!(g["team"]["status"], "awaiting_approval", "{g}");
            let app = d.pending_approvals().await.remove(0);
            let app_id = app["approval_id"].as_str().unwrap().to_owned();
            if app["effort"].as_str() == Some("high")
                && app["title"].as_str().unwrap_or("").contains("[implementer]")
            {
                let v2c = rusqlite::Connection::open(&v2_db).unwrap();
                let body: String = v2c
                    .query_row("SELECT body FROM v2_approvals WHERE approval_id = ?1", [&app_id], |r| {
                        r.get(0)
                    })
                    .unwrap();
                saw_c_approval_body = Some(body);
            }
            d.decide_approval(&app, true).await;
        }
        let c_body = saw_c_approval_body.expect("must capture replacement C(high) approval body");
        assert_eq!(
            c_body.matches("MIGRATE_STEER_R5").count(),
            expected_cnt,
            "second_action={second_action}: C's actual approval body MUST have {expected_cnt} occurrences of MIGRATE_STEER_R5"
        );
        let done6 = d.ok("v2.team.get", json!({ "team_id": tid6 })).await;
        assert_eq!(
            done6["team"]["integration_proposal"]["tests_passed"], true,
            "second_action={second_action}: C's actual model input MUST yield migrate_count={expected_cnt}: {done6}"
        );
        let _ = d.ok("v2.team.cancel", json!({ "team_id": tid6 })).await;
    }

    // 5. #7: `parallel_and_verify` under HighSensitivity: AFTER both `ps-1` and `ps-2` finish implement
    //    and `parallel_implementers_done` has already run ONCE, discarding Reviewer 1 while `awaiting_approval`
    //    MUST NOT re-trigger `parallel_implementers_done`!
    let c7 = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 2 个 feature，用 astra 审查 SCENARIO_PARALLEL_STRICT",
                "loop_policy": "parallel_and_verify"
            }),
        )
        .await;
    let tid7 = c7["team"]["team_id"].as_str().unwrap().to_owned();
    let mut rev1_wid: Option<String> = None;
    for _ in 0..15 {
        let g = d.wait_team_status(&tid7, &["awaiting_approval", "failed"]).await;
        assert_eq!(g["team"]["status"], "awaiting_approval", "{g}");
        if let Some(rw) = g["workers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["role"] == "reviewer" && x["active_approval_id"].is_string())
        {
            rev1_wid = Some(rw["worker_id"].as_str().unwrap().to_owned());
            break;
        }
        let app = d.pending_approvals().await.remove(0);
        d.decide_approval(&app, true).await;
    }
    let rev1_wid = rev1_wid.expect("first reviewer awaiting approval after parallel_implementers_done");
    d.ok("v2.team.worker.discard", json!({ "worker_id": rev1_wid })).await;
    // Next approval MUST be Reviewer 2 — NOT a duplicate `parallel_implementers_done` Lead turn!
    let next7 = d.wait_team_status(&tid7, &["awaiting_approval", "failed"]).await;
    assert_eq!(next7["team"]["status"], "awaiting_approval", "{next7}");
    assert_ne!(
        next7["team"]["lead_trigger"].as_str(),
        Some("parallel_implementers_done"),
        "discarding Reviewer after convergence MUST NOT re-queue parallel_implementers_done: {next7}"
    );
    let active_rev = next7["workers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["role"] == "reviewer" && x["active_approval_id"].is_string());
    assert!(
        active_rev,
        "after discarding Reviewer 1, next approval MUST proceed directly to Reviewer 2 (not duplicate Lead convergence): {next7}"
    );
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid7 })).await;
    d.stop().await;
}

/// Round-7 end-to-end verification covering all 9 Astra Round-7 items:
/// 1. (#1) Accepted (`started=1`, 0 attempts) HighSensitivity `approved` (unconsumed) approval resumes
///    on startup, flips `approved -> used`, and completes; `used` approval NEVER re-launches (0 attempts,
///    freezes `ERR_APPROVAL_ALREADY_USED_RECONCILING`).
/// 2. (#2) ALL direct `m1.graph.*` write RPCs (`start`, `retry_node`, `discard_node`, `integrate`)
///    rejected with `ERR_TEAM_GRAPH_MANAGED` on team-owned graphs during `after_claim_before_start_graph`
///    while read-only `m1.graph.get` still succeeds and premature attempts stay 0.
/// 3. (#9) Ordinary non-team M1 graph titled `"team: manual user task"` with `started=1` DOES resume
///    on `resume_on_startup()` (no fragile title-prefix filtering).
/// 4. (#3) Reverse interleaving: delayed single-worker `discard` (`after_begin_discard_stop`) AND
///    delayed single-worker `pause` (`after_begin_pause_stop`) superseded by `policy_freeze` + `resume`
///    are rejected with `ERR_WORKER_STOP_SUPERSEDED` and NEVER cancel the new execution.
/// 5. (#4) Approval ownership mismatch + `StopTimeout` preserves `active_graph_id` & `stopping`, and
///    retry `v2.team.cancel` STILL collects and stops the reconciling graph.
/// 6. (#5) Dotted unknown alias (`astra.next`) and 1-char unknown alias (`q`) block in `awaiting_auth`
///    and stay blocked across empty `v2.team.resume`.
/// 7. (#6) ADR-002 §1.6 publish outcome proof:
///    - Crash right after `mark_publish_tx_attempted` + external ref (no matching daemon reflog tag)
///      freezes `ERR_PUBLISH_EVIDENCE_INSUFFICIENT` with zero `PublishReceipt`.
///    - Crash right after `after_git_cas` + deleted `publish_ref` freezes `ERR_PUBLISH_OUTCOME_UNKNOWN`,
///      preserves `pending_merge`, and blocks re-publish!
/// 8. (#8) Dirty/unremovable worktree rollback preserves `v2_team_worktrees` and `team_owned_branches`.
#[tokio::test(flavor = "multi_thread")]
async fn round7_accepted_approved_m1_write_gate_reverse_stop_reconcile_dotted_and_publish_evidence() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-r7-0123456789abcdefghij").unwrap();
    let mut d = w.start_real_egress().await;

    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    // Switch project to HighSensitivity for #1, #2, #4!
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    // ------------------------------------------------------------------ #1: Accepted `approved` vs `used`
    let c_app = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r7-app，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_app = c_app["team"]["team_id"].as_str().unwrap().to_owned();
    let w_app = d.wait_team_status(&tid_app, &["awaiting_approval"]).await;
    let app_id_ok = w_app["team"]["approval_id"].as_str().unwrap().to_owned();

    let c_used = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r7-used，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_used = c_used["team"]["team_id"].as_str().unwrap().to_owned();
    let w_used = d.wait_team_status(&tid_used, &["awaiting_approval"]).await;
    let app_id_used = w_used["team"]["approval_id"].as_str().unwrap().to_owned();

    let (exec_ok, gid_ok): (String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT execution_id, graph_id FROM team_executions WHERE approval_id = ?1",
            [&app_id_ok],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    let (exec_used, gid_used): (String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT execution_id, graph_id FROM team_executions WHERE approval_id = ?1",
            [&app_id_used],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    d.stop().await;

    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let now = now_wall_ms() as i64;
        for gid in [&gid_ok, &gid_used] {
            let raw_body: String =
                m1c.query_row("SELECT body FROM m1_graph WHERE id = ?1", [gid], |r| r.get(0)).unwrap();
            let mut body: Value = serde_json::from_str(&raw_body).unwrap();
            body["started_at_ms"] = json!(now);
            body["status"] = json!("running");
            m1c.execute(
                "UPDATE m1_graph SET status = 'running', started = 1, body = ?2 WHERE id = ?1",
                rusqlite::params![gid, body.to_string()],
            )
            .unwrap();
        }
        // `tid_app`: REAL unconsumed `approved` state after M1 accepted `started=1` before egress flipped it!
        v2c.execute(
            "UPDATE v2_approvals SET state = 'approved', decided_at_ms = ?2 WHERE approval_id = ?1",
            rusqlite::params![&app_id_ok, now],
        )
        .unwrap();
        tc.execute("UPDATE team_executions SET status = 'running' WHERE execution_id = ?1", [&exec_ok])
            .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'planning', approval_id = NULL WHERE team_id = ?1",
            [&tid_app],
        )
        .unwrap();

        // `tid_used`: ALREADY consumed `used` approval with unstarted node -> MUST NEVER re-launch!
        v2c.execute(
            "UPDATE v2_approvals SET state = 'used', decided_at_ms = ?2 WHERE approval_id = ?1",
            rusqlite::params![&app_id_used, now],
        )
        .unwrap();
        tc.execute("UPDATE team_executions SET status = 'running' WHERE execution_id = ?1", [&exec_used])
            .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'planning', approval_id = NULL WHERE team_id = ?1",
            [&tid_used],
        )
        .unwrap();
    }

    let mut d = w.start_real_egress().await;

    // #1 positive assertion: accepted `approved` HighSensitivity execution MUST launch ONCE, flip to `used`
    // with non-null `attempt_id`, and complete!
    let mut ok_exec_done = false;
    for _ in 0..120 {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let st: String = tc
            .query_row("SELECT status FROM team_executions WHERE execution_id = ?1", [&exec_ok], |r| r.get(0))
            .unwrap();
        if st == "settled" {
            ok_exec_done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !ok_exec_done {
        let diag_team = d.ok("v2.team.get", json!({ "team_id": tid_app })).await;
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let ex_st: String = tc
            .query_row("SELECT status FROM team_executions WHERE execution_id = ?1", [&exec_ok], |r| r.get(0))
            .unwrap();
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let m1_att: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&gid_ok], |r| r.get(0))
            .unwrap();
        let m1_body: String =
            m1c.query_row("SELECT body FROM m1_graph WHERE id = ?1", [&gid_ok], |r| r.get(0)).unwrap();
        panic!(
            "#1: accepted `approved` execution MUST resume and complete! exec_st={ex_st}, m1_att={m1_att}, team={diag_team}, m1_body={m1_body}"
        );
    }
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let att_cnt: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&gid_ok], |r| r.get(0))
            .unwrap();
        assert_eq!(att_cnt, 1, "#1: accepted `approved` execution must run strictly ONCE");
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let (app_st, att_id): (String, Option<String>) = v2c
            .query_row(
                "SELECT state, attempt_id FROM v2_approvals WHERE approval_id = ?1",
                [&app_id_ok],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(app_st, "used", "#1: resumed `approved` approval must be consumed to `used`");
        assert!(att_id.is_some(), "#1: consumed `used` approval must bind attempt_id");
    }

    // #1 negative assertion: `used` approval MUST NOT re-launch (0 attempts, frozen reconciling)!
    let used_after = d.ok("v2.team.get", json!({ "team_id": tid_used })).await;
    assert_eq!(used_after["team"]["status"], "awaiting_user", "{used_after}");
    assert!(
        used_after["team"]["error"].as_str().unwrap_or("").contains("ERR_APPROVAL_ALREADY_USED_RECONCILING"),
        "#1: `used` approval must freeze ERR_APPROVAL_ALREADY_USED_RECONCILING: {used_after}"
    );
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let used_att: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&gid_used], |r| r.get(0))
            .unwrap();
        assert_eq!(used_att, 0, "#1: `used` approval MUST NEVER re-launch on startup!");
    }
    let _ = d.call("v2.team.cancel", json!({ "team_id": tid_app })).await;
    let _ = d.call("v2.team.cancel", json!({ "team_id": tid_used })).await;

    // ------------------------------------------------------------------ #2: Direct `m1.graph.*` write gate
    let c_gate = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r7-m1gate，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_gate = c_gate["team"]["team_id"].as_str().unwrap().to_owned();
    let w_gate = d.wait_team_status(&tid_gate, &["awaiting_approval"]).await;
    let app_gate_id = w_gate["team"]["approval_id"].as_str().unwrap().to_owned();
    let gid_gate: String = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&app_gate_id], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let app_gate_obj =
        d.pending_approvals().await.into_iter().find(|a| a["approval_id"] == app_gate_id).unwrap();

    let entered_claim = Arc::new(AtomicBool::new(false));
    let release_claim = Arc::new(AtomicBool::new(false));
    let ec2 = Arc::clone(&entered_claim);
    let rc2 = Arc::clone(&release_claim);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_claim_before_start_graph" {
            ec2.store(true, Ordering::SeqCst);
            for _ in 0..300 {
                if rc2.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    })));

    let sock_path = w.dir().join("d.sock");
    let app_gate_bg = app_gate_obj.clone();
    let sp_bg = sock_path.clone();
    let decide_handle = tokio::spawn(async move {
        let mut s = UnixStream::connect(&sp_bg).await.unwrap();
        let res = rpc(
            &mut s,
            901,
            "v2.approval.decide",
            json!({
                "approval_id": app_gate_bg["approval_id"],
                "approve": true,
                "policy_version": app_gate_bg["policy_version"],
                "model": app_gate_bg["model"],
                "budget_usd": app_gate_bg["budget_usd"]
            }),
        )
        .await;
        assert!(res.is_ok(), "v2.approval.decide failed: {res:?}");
    });
    for _ in 0..150 {
        if entered_claim.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(entered_claim.load(Ordering::SeqCst), "hook must enter after_claim_before_start_graph");

    // ALL four direct `m1.graph.*` write RPCs MUST be rejected with `ERR_TEAM_GRAPH_MANAGED`!
    for (method, params) in [
        ("m1.graph.start", json!({ "graph_id": gid_gate })),
        ("m1.graph.retry_node", json!({ "graph_id": gid_gate, "node_id": "worker-1" })),
        ("m1.graph.discard_node", json!({ "graph_id": gid_gate, "node_id": "worker-1" })),
        ("m1.graph.integrate", json!({ "graph_id": gid_gate, "approve_merge": true })),
    ] {
        let err = d.call(method, params).await.unwrap_err();
        assert!(
            err.contains("ERR_TEAM_GRAPH_MANAGED"),
            "#2: {method} MUST be rejected on team-owned graph: {err}"
        );
    }
    // Read-only `m1.graph.get` MUST remain allowed!
    let ro = d.ok("m1.graph.get", json!({ "graph_id": gid_gate })).await;
    assert_eq!(ro["id"], gid_gate);
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let pre_att: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&gid_gate], |r| r.get(0))
            .unwrap();
        assert_eq!(pre_att, 0, "#2: direct m1 writes must leave 0 premature attempts");
    }
    release_claim.store(true, Ordering::SeqCst);
    decide_handle.await.unwrap();
    d.state.set_team_stage_hook_for_test(None);
    assert_eq!(d.state.team_start_graph_count_for_test(&gid_gate), 1);
    let _ = d.call("v2.team.cancel", json!({ "team_id": tid_gate })).await;

    // ------------------------------------------------------------------ #4: Ownership mismatch + StopTimeout
    let v2_for_own = v2_db.clone();
    let state_for_own = Arc::clone(&d.state);
    let injected_own = Arc::new(AtomicBool::new(false));
    let inj_own2 = Arc::clone(&injected_own);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_finalize_before_reread" && !inj_own2.swap(true, Ordering::SeqCst) {
            let v2c = rusqlite::Connection::open(&v2_for_own).unwrap();
            let now = now_wall_ms() as i64;
            v2c.execute(
                "UPDATE v2_approvals SET state = 'approved', team_execution_id = 'exec-foreign', decided_at_ms = ?1
                 WHERE state = 'pending' AND team_id IS NOT NULL",
                [now],
            )
            .unwrap();
            state_for_own.inject_team_stop_timeout_once_for_test(true);
        }
    })));
    let c_own = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 r7-own，用 astra 审查 SCENARIO_STRICT_SINGLE"
            }),
        )
        .await;
    let tid_own = c_own["team"]["team_id"].as_str().unwrap().to_owned();
    let frozen_own = d.wait_team_status(&tid_own, &["awaiting_user"]).await;
    d.state.set_team_stage_hook_for_test(None);
    assert!(
        frozen_own["team"]["error"].as_str().unwrap_or("").contains("ERR_STOP_TIMEOUT_RECONCILING"),
        "#4: ownership mismatch + StopTimeout must freeze reconciling: {frozen_own}"
    );
    let lead_own = frozen_own["workers"].as_array().unwrap().iter().find(|x| x["role"] == "lead").unwrap();
    assert_eq!(lead_own["status"], "stopping", "#4: worker must stay stopping on reconciling freeze");
    let gid_own = lead_own["active_graph_id"]
        .as_str()
        .expect("#4: active_graph_id MUST be preserved on mark_execution_reconciling!")
        .to_owned();
    assert!(!gid_own.is_empty());

    // Retry `v2.team.cancel` with injected StopTimeout -> MUST still include `gid_own` and fail ERR_STOP_TIMEOUT!
    d.state.inject_team_stop_timeout_once_for_test(true);
    let retry_cancel_err = d.call("v2.team.cancel", json!({ "team_id": tid_own })).await.unwrap_err();
    assert!(
        retry_cancel_err.contains("ERR_STOP_TIMEOUT"),
        "#4: retry cancel MUST include reconciling graph in stop handles: {retry_cancel_err}"
    );
    // Now retry `v2.team.cancel` cleanly -> stops `gid_own` and cancels team + reconciling execution!
    let cancelled_own = d.ok("v2.team.cancel", json!({ "team_id": tid_own })).await;
    assert_eq!(cancelled_own["team"]["status"], "cancelled", "{cancelled_own}");

    // Switch back to Standard and restart with standard test harness (`w.start()`) for #5, #3, #8, #6, #9!
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    d.stop().await;
    let mut d = w.start().await;

    // ------------------------------------------------------------------ #5: Dotted (`astra.next`) & 1-char (`q`)
    for (goal_str, expected_tok) in [
        ("implement with neon, review with astra, and astra.next", "astra.next"),
        ("implement with neon, review with astra and q", "q"),
    ] {
        let cu = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal_str })).await;
        assert_eq!(cu["team"]["status"], "awaiting_auth", "{cu}");
        let unresolved = cu["team"]["unresolved_roles"].as_array().unwrap();
        assert!(
            unresolved.iter().any(|u| {
                u["role"] == "reviewer" && u["token"].as_str().unwrap_or("").contains(expected_tok)
            }),
            "#5: expected unresolved token {expected_tok:?} in {unresolved:?}"
        );
        let tid_u = cu["team"]["team_id"].as_str().unwrap().to_owned();
        let res_u = d.ok("v2.team.resume", json!({ "team_id": tid_u })).await;
        assert_eq!(res_u["preflight_ok"], false, "#5: empty resume must stay blocked for {expected_tok}");
        assert_eq!(res_u["team"]["status"], "awaiting_auth");
        let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_u })).await;
    }

    // ------------------------------------------------------------------ #3: Reverse interleaving (discard & pause)
    for (mode, hook_name, rpc_method) in [
        ("discard", "after_begin_discard_stop", "v2.team.worker.discard"),
        ("pause", "after_begin_pause_stop", "v2.team.worker.pause"),
    ] {
        let c_rev = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": format!("用 astra 实现 f-rev-{mode}，用 astra 审查 SLOW_WORKER"),
                    "features": [{ "feature_id": format!("f-rev-{mode}"), "title": format!("Reverse {mode}") }]
                }),
            )
            .await;
        let tid_rev = c_rev["team"]["team_id"].as_str().unwrap().to_owned();
        let (impl_wid, old_gid) = {
            let mut found = None;
            for _ in 0..200 {
                let g = d.ok("v2.team.get", json!({ "team_id": tid_rev })).await;
                if let Some(wr) = g["workers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|x| x["role"] == "implementer" && x["active_graph_id"].is_string())
                {
                    found = Some((
                        wr["worker_id"].as_str().unwrap().to_owned(),
                        wr["active_graph_id"].as_str().unwrap().to_owned(),
                    ));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            match found {
                Some(pair) => pair,
                None => {
                    let final_g = d.ok("v2.team.get", json!({ "team_id": tid_rev })).await;
                    panic!("running implementer for reverse stop test; create={c_rev}; final={final_g}");
                }
            }
        };

        let entered_stop = Arc::new(AtomicBool::new(false));
        let release_stop = Arc::new(AtomicBool::new(false));
        let es2 = Arc::clone(&entered_stop);
        let rs2 = Arc::clone(&release_stop);
        let target_hook = hook_name.to_owned();
        d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
            if stage == target_hook {
                es2.store(true, Ordering::SeqCst);
                for _ in 0..400 {
                    if rs2.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        })));

        let sp_bg = sock_path.clone();
        let wid_bg = impl_wid.clone();
        let rpc_bg = rpc_method.to_owned();
        let delayed_handle = tokio::spawn(async move {
            let mut s = UnixStream::connect(&sp_bg).await.unwrap();
            rpc(&mut s, 902, &rpc_bg, json!({ "worker_id": wid_bg })).await
        });
        for _ in 0..150 {
            if entered_stop.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(entered_stop.load(Ordering::SeqCst), "#3 ({mode}): hook must enter {hook_name}");

        // Policy freeze supersedes single-worker stop, then policy returns to Standard & resumes,
        // launching a NEW execution on the same worker!
        d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
            .await;
        d.ok(
            "v2.project.update",
            json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
        )
        .await;
        let res_rev = d.ok("v2.team.resume", json!({ "team_id": tid_rev })).await;
        assert_eq!(res_rev["preflight_ok"], true, "{res_rev}");

        let mut new_gid = None;
        for _ in 0..200 {
            let g = d.ok("v2.team.get", json!({ "team_id": tid_rev })).await;
            if let Some(wr) = g["workers"].as_array().unwrap().iter().find(|x| x["worker_id"] == impl_wid)
                && let Some(gid) = wr["active_graph_id"].as_str()
                && gid != old_gid
            {
                new_gid = Some(gid.to_owned());
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(new_gid.is_some(), "#3 ({mode}): resume must launch a NEW execution graph");

        // Now release delayed single-worker stop -> MUST fail ERR_WORKER_STOP_SUPERSEDED!
        release_stop.store(true, Ordering::SeqCst);
        let delayed_err = delayed_handle.await.unwrap().unwrap_err();
        d.state.set_team_stage_hook_for_test(None);
        assert!(
            delayed_err.contains("ERR_WORKER_STOP_SUPERSEDED"),
            "#3 ({mode}): delayed {rpc_method} MUST be rejected with ERR_WORKER_STOP_SUPERSEDED, got: {delayed_err}"
        );
        // New execution MUST NOT be cancelled and MUST complete cleanly to `awaiting_integration`!
        let done_rev = d.wait_team_status(&tid_rev, &["awaiting_integration"]).await;
        assert_eq!(done_rev["team"]["status"], "awaiting_integration", "{done_rev}");
        let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_rev })).await;
    }

    // ------------------------------------------------------------------ #8: Dirty worktree rollback preserves ownership
    let v2_for_rb = v2_db.clone();
    let tdb_for_rb = teams_db.clone();
    let dirty_wt_path: Arc<std::sync::Mutex<Option<PathBuf>>> = Arc::new(std::sync::Mutex::new(None));
    let dirty_wt_cb = Arc::clone(&dirty_wt_path);
    let rb_fired = Arc::new(AtomicBool::new(false));
    let rb_fired2 = Arc::clone(&rb_fired);
    let rolled_back = Signal::default();
    let rb_done = rolled_back.clone();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_driver_exit" && rb_fired2.load(Ordering::SeqCst) {
            rb_done.set();
        }
        if stage == "before_bind_worker_worktree" && !rb_fired2.swap(true, Ordering::SeqCst) {
            // Find the newly registered worktree path, dirty it so non-destructive `git worktree remove`
            // refuses to remove it, AND bump project policy_version so `bind_worker_worktree` fails!
            let v2c = rusqlite::Connection::open(&v2_for_rb).unwrap();
            let wt: String = v2c
                .query_row(
                    "SELECT worktree_path FROM v2_team_worktrees ORDER BY created_at_ms DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let wt_pb = PathBuf::from(&wt);
            fs::write(wt_pb.join("dirty_uncommitted.txt"), "do not lose me\n").unwrap();
            *dirty_wt_cb.lock().unwrap() = Some(wt_pb);
            let tc = rusqlite::Connection::open(&tdb_for_rb).unwrap();
            tc.execute("UPDATE team_runs SET status = 'paused' WHERE status IN ('planning','running')", [])
                .unwrap();
        }
    })));
    let c_rb = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 f-r7rb，用 astra 审查",
                "features": [{ "feature_id": "f-r7rb", "title": "Rollback Ownership Test" }]
            }),
        )
        .await;
    let tid_rb = c_rb["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_rb, &["awaiting_user", "paused", "failed"]).await;
    // The hook has paused the team itself, so that says nothing about the rollback.
    rolled_back.wait("the end of the rollback").await;
    d.state.set_team_stage_hook_for_test(None);
    let wt_rb = dirty_wt_path.lock().unwrap().clone().expect("#8: hook must have captured dirty worktree");
    assert!(wt_rb.is_dir(), "#8: dirty worktree MUST NOT be force-destroyed on rollback!");
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let wt_cnt: i64 = v2c
            .query_row(
                "SELECT COUNT(*) FROM v2_team_worktrees WHERE team_id = ?1 AND worktree_path = ?2",
                rusqlite::params![&tid_rb, wt_rb.display().to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(wt_cnt, 1, "#8: failed rollback MUST preserve v2_team_worktrees ownership row!");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let br_cnt: i64 = tc
            .query_row("SELECT COUNT(*) FROM team_owned_branches WHERE team_id = ?1", [&tid_rb], |r| r.get(0))
            .unwrap();
        assert!(br_cnt >= 1, "#8: failed rollback MUST preserve team_owned_branches ownership row!");
    }
    // Round-8 #7: Clean dirty file -> explicit `v2.team.cancel` MUST succeed AND reclaim the unbound
    // worktree directory, Git branch, `v2_team_worktrees` row, and `team_owned_branches` row!
    let rb_branch_ref: String = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT branch_ref FROM team_owned_branches WHERE team_id = ?1 LIMIT 1",
            [&tid_rb],
            |r| r.get(0),
        )
        .unwrap()
    };
    fs::remove_file(wt_rb.join("dirty_uncommitted.txt")).unwrap();
    let rb_cancel = d.ok("v2.team.cancel", json!({ "team_id": tid_rb })).await;
    assert_eq!(rb_cancel["team"]["status"], "cancelled", "{rb_cancel}");
    assert!(
        !wt_rb.try_exists().unwrap(),
        "#8 / Round-8 #7: unbound worktree directory MUST be removed on cancel after cleaning dirt!"
    );
    let ref_after = std::process::Command::new("git")
        .current_dir(&w.alpha)
        .args(["for-each-ref", "--format=%(refname)", &rb_branch_ref])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&ref_after.stdout).trim().is_empty(),
        "#8 / Round-8 #7: unbound owned branch {rb_branch_ref:?} MUST be deleted on cancel!"
    );
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let wt_after: i64 = v2c
            .query_row("SELECT COUNT(*) FROM v2_team_worktrees WHERE team_id = ?1", [&tid_rb], |r| r.get(0))
            .unwrap();
        assert_eq!(wt_after, 0, "#8 / Round-8 #7: v2_team_worktrees MUST converge to 0 after cancel!");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let br_after: i64 = tc
            .query_row("SELECT COUNT(*) FROM team_owned_branches WHERE team_id = ?1", [&tid_rb], |r| r.get(0))
            .unwrap();
        assert_eq!(br_after, 0, "#8 / Round-8 #7: team_owned_branches MUST converge to 0 after cancel!");
    }

    // ------------------------------------------------------------------ #6: Publish evidence (forward & reverse)
    // 6a. Reverse: REAL `approve_integration` -> `after_git_cas` hook deletes `publish_ref` right after
    //     atomic `git update-ref --create-reflog --stdin` committed -> restart MUST freeze
    //     `ERR_PUBLISH_OUTCOME_UNKNOWN`, preserve `pending_merge`, and BLOCK re-publish!
    let c_p6b = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 f-r7pubdel，用 astra 审查",
                "features": [{ "feature_id": "f-r7pubdel", "title": "R7 Deleted Publish Ref" }]
            }),
        )
        .await;
    let tid_p6b = c_p6b["team"]["team_id"].as_str().unwrap().to_owned();
    let ready_p6b = d.wait_team_status(&tid_p6b, &["awaiting_integration"]).await;
    let prop_p6b = &ready_p6b["team"]["integration_proposal"];

    let alpha_del = w.alpha.clone();
    let tdb_del = teams_db.clone();
    let tid_del = tid_p6b.clone();
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_git_cas" {
            let tc = rusqlite::Connection::open(&tdb_del).unwrap();
            let pub_ref: String = tc
                .query_row(
                    "SELECT publish_ref FROM team_publish_authorizations WHERE team_id = ?1 AND send_gen = 1",
                    [&tid_del],
                    |r| r.get(0),
                )
                .unwrap();
            git(&alpha_del, &["update-ref", "-d", &pub_ref]);
        }
    })));
    let del_err = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_p6b,
                "candidate_sha": prop_p6b["candidate_sha"],
                "expected_target_sha": prop_p6b["expected_target_sha"],
                "test_digest": prop_p6b["test_digest"],
                "policy_version": ready_p6b["team"]["policy_version"]
            }),
        )
        .await
        .unwrap_err();
    d.state.set_team_stage_hook_for_test(None);
    assert!(del_err.contains("ambiguous"), "#6b: post-publish missing ref must freeze: {del_err}");

    // 6a. Forward: Crash right after `mark_publish_tx_attempted` BEFORE Git update-ref + external
    //     `git update-ref <publish_ref> <cand>` (WITHOUT daemon reflog tag) -> restart MUST freeze
    //     `ERR_PUBLISH_EVIDENCE_INSUFFICIENT`, ZERO `PublishReceipt`!
    let c_p6a = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 f-r7pubext，用 astra 审查",
                "features": [{ "feature_id": "f-r7pubext", "title": "R7 External Ref After TxAttempted" }]
            }),
        )
        .await;
    let tid_p6a = c_p6a["team"]["team_id"].as_str().unwrap().to_owned();
    let ready_p6a = d.wait_team_status(&tid_p6a, &["awaiting_integration"]).await;
    let prop_p6a = &ready_p6a["team"]["integration_proposal"];
    let pub_id_6: String = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT publisher_id FROM team_publish_authorizations WHERE team_id = ?1 AND send_gen = 1",
            [&tid_p6b],
            |r| r.get(0),
        )
        .unwrap()
    };
    let canon_alpha = fs::canonicalize(&w.alpha).unwrap().display().to_string();
    let (ext_ref_6a, _) = insert_synthetic_pending_merge(
        &teams_db,
        &tid_p6a,
        "pub-r7-tx-attempted-ext-1",
        &pub_id_6,
        &canon_alpha,
        prop_p6a["expected_target_sha"].as_str().unwrap(),
        prop_p6a["candidate_sha"].as_str().unwrap(),
        prop_p6a["test_digest"].as_str().unwrap(),
        prop_p6a["diff_object_sha256"].as_str().unwrap(),
        ready_p6a["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    // External actor creates `ext_ref_6a` at `candidate_sha` WITHOUT daemon's authorization-bound reflog tag!
    git(&w.alpha, &["update-ref", &ext_ref_6a, prop_p6a["candidate_sha"].as_str().unwrap()]);

    // ------------------------------------------------------------------ #9: Ordinary non-team graph titled "team: ..."
    let ord = d
        .ok(
            "m1.graph.create",
            json!({
                "title": "team: manual user task",
                "prompt": "Role: implementer\nFeature ID: f-manual\nRound: 1/3\nAction: implement",
                "allowed_paths": ["."],
                "engine": "codex"
            }),
        )
        .await;
    let ord_gid = ord["id"].as_str().unwrap().to_owned();
    d.stop().await;

    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let now = now_wall_ms() as i64;
        let raw_body: String =
            m1c.query_row("SELECT body FROM m1_graph WHERE id = ?1", [&ord_gid], |r| r.get(0)).unwrap();
        let mut body: Value = serde_json::from_str(&raw_body).unwrap();
        body["started_at_ms"] = json!(now);
        body["status"] = json!("running");
        m1c.execute(
            "UPDATE m1_graph SET status = 'running', started = 1, body = ?2 WHERE id = ?1",
            rusqlite::params![&ord_gid, body.to_string()],
        )
        .unwrap();
    }

    // Restart daemon -> verify #9 ordinary "team: ..." graph resumes AND BOTH #6a/#6b freeze!
    let mut d = w.start().await;
    let mut ord_att = 0i64;
    for _ in 0..100 {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        ord_att = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&ord_gid], |r| r.get(0))
            .unwrap();
        if ord_att >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(ord_att >= 1, "#9: ordinary non-team graph titled 'team: ...' MUST resume on startup!");
    let g_p6a = d.ok("v2.team.get", json!({ "team_id": tid_p6a })).await;
    assert_eq!(g_p6a["team"]["status"], "awaiting_user", "{g_p6a}");
    assert!(
        g_p6a["team"]["error"].as_str().unwrap_or("").contains("ERR_PUBLISH_EVIDENCE_INSUFFICIENT"),
        "#6a: external ref without matching reflog proof MUST freeze ERR_PUBLISH_EVIDENCE_INSUFFICIENT: {g_p6a}"
    );
    assert!(g_p6a["team"]["publish_receipt"].is_null());
    assert!(g_p6a["team"]["pending_merge"].is_object());

    let g_p6b = d.ok("v2.team.get", json!({ "team_id": tid_p6b })).await;
    assert_eq!(g_p6b["team"]["status"], "awaiting_user", "{g_p6b}");
    assert!(
        g_p6b["team"]["error"].as_str().unwrap_or("").contains("ERR_PUBLISH_OUTCOME_UNKNOWN"),
        "#6b: tx_attempted + deleted publish_ref MUST freeze ERR_PUBLISH_OUTCOME_UNKNOWN: {g_p6b}"
    );
    assert!(g_p6b["team"]["publish_receipt"].is_null());
    assert!(g_p6b["team"]["pending_merge"].is_object(), "#6b: pending_merge MUST stay preserved!");
    // Re-publishing MUST remain blocked!
    let repub_err = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_p6b,
                "candidate_sha": prop_p6b["candidate_sha"],
                "expected_target_sha": prop_p6b["expected_target_sha"],
                "test_digest": prop_p6b["test_digest"],
                "policy_version": ready_p6b["team"]["policy_version"]
            }),
        )
        .await
        .unwrap_err();
    assert!(
        repub_err.contains("ERR_MERGE_IN_PROGRESS")
            || repub_err.contains("awaiting_user")
            || repub_err.contains("not awaiting_integration"),
        "#6b: re-publish after deleted ref MUST remain blocked: {repub_err}"
    );
    d.stop().await;
}

/// Round-8 end-to-end verification covering all 5 P1 + 2 P2 Astra Round-8 findings:
/// 1. (P1 #1) `awaiting_approval` startup recovery checks ALL ownership fields (`team_id`, `execution_id`,
///    `graph_id`, `approval_id`, `project_id`, `policy_version`): BOTH `team_id`-only mismatch AND
///    `execution_id`-only mismatch freeze reconciling preserving handles, with 0 M1 attempts and 0 approval consumption!
/// 2. (P2 #6) Startup recovery deduplicates `execution_id` across `starting` and `running` scans:
///    even when a `starting` execution launches into `running` before its coordinator runs, `start_graph`
///    is invoked strictly ONCE!
/// 3. (P1 #2) Zero-window M1 ownership (`GraphOwner.team_id` stamped inside M1 insert tx):
///    pausing right at `before_register_team_graph` AND restarting with no `team_graphs`/`team_executions`
///    rows STILL rejects all 4 direct `m1.graph.*` write RPCs with `ERR_TEAM_GRAPH_MANAGED` and 0 attempts!
/// 4. (P1 #4) Valid alias-syntax tail tokens (`astra..next`, `review.v2`, `a`, `77`, `_1`) all block in
///    `awaiting_auth` and stay blocked across empty `v2.team.resume`!
/// 5. (P1 #5) Abnormal Git signal exit (`code=None`) during live `approve_integration` with `publish_ref`
///    Missing and `target_ref` unchanged freezes `ERR_PUBLISH_OUTCOME_UNKNOWN`, preserves `pending_merge`,
///    leaves `publish_receipt=null`, blocks re-publish, and remains frozen across restart!
/// 6. (P1 #3) Database read failure in `is_team_graph` on a standard graph (without `owner.team_id` or
///    `v2_approvals`) propagates the error (fail-closed) across all 4 `m1.graph.*` write RPCs with 0 node/attempt change!
#[tokio::test(flavor = "multi_thread")]
async fn round8_approval_team_mismatch_m1_zero_window_db_error_tail_aliases_git_signal_and_resume_dedup() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-r8-0123456789abcdefghij").unwrap();

    let mut d = w.start_real_egress().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");
    let sock_path = w.dir().join("d.sock");

    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    // ------------------------------------------------------------------ P1 #1 & P2 #6: Setup 3 HighSensitivity teams
    let c_tm = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r8-tm，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_tm = c_tm["team"]["team_id"].as_str().unwrap().to_owned();
    let app_tm = d.wait_team_status(&tid_tm, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let c_ex = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r8-ex，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_ex = c_ex["team"]["team_id"].as_str().unwrap().to_owned();
    let app_ex = d.wait_team_status(&tid_ex, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let c_dedup = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r8-dedup，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_dedup = c_dedup["team"]["team_id"].as_str().unwrap().to_owned();
    let app_dedup = d.wait_team_status(&tid_dedup, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (gid_tm, gid_ex, exec_dedup, gid_dedup): (String, String, String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let g1: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&app_tm], |r| r.get(0))
            .unwrap();
        let g2: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&app_ex], |r| r.get(0))
            .unwrap();
        let (e3, g3): (String, String) = tc
            .query_row(
                "SELECT execution_id, graph_id FROM team_executions WHERE approval_id = ?1",
                [&app_dedup],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        (g1, g2, e3, g3)
    };
    d.stop().await;

    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let now = now_wall_ms() as i64;
        // #1a: Tamper ONLY `team_id` (keep `graph_id`, `team_execution_id`, `approval_id` intact) + `state = 'approved'`!
        v2c.execute(
            "UPDATE v2_approvals SET state = 'approved', team_id = 'team-foreign', decided_at_ms = ?2 WHERE approval_id = ?1",
            rusqlite::params![&app_tm, now],
        )
        .unwrap();
        // #1b: Tamper ONLY `team_execution_id` (keep `team_id`, `graph_id`, `approval_id` intact) + `state = 'approved'`!
        v2c.execute(
            "UPDATE v2_approvals SET state = 'approved', team_execution_id = 'exec-foreign', decided_at_ms = ?2 WHERE approval_id = ?1",
            rusqlite::params![&app_ex, now],
        )
        .unwrap();
        // #6: Put `tid_dedup` in `starting` + `planning` + `state = 'approved'` (0 attempts) so Step 1a-bis
        //     launches it & flips to `running`, then Step 4 immediately scans `list_running_executions`!
        v2c.execute(
            "UPDATE v2_approvals SET state = 'approved', decided_at_ms = ?2 WHERE approval_id = ?1",
            rusqlite::params![&app_dedup, now],
        )
        .unwrap();
        tc.execute("UPDATE team_executions SET status = 'starting' WHERE execution_id = ?1", [&exec_dedup])
            .unwrap();
        tc.execute(
            "UPDATE team_runs SET status = 'planning', approval_id = NULL WHERE team_id = ?1",
            [&tid_dedup],
        )
        .unwrap();
    }

    let mut d = w.start_real_egress().await;

    // #1 assertions: BOTH `team_id`-only mismatch AND `execution_id`-only mismatch MUST freeze reconciling
    // preserving handles, with 0 M1 attempts and 0 approval consumption!
    for (label, tid, gid, app_id) in [
        ("team_id mismatch", &tid_tm, &gid_tm, &app_tm),
        ("execution_id mismatch", &tid_ex, &gid_ex, &app_ex),
    ] {
        let g = d.ok("v2.team.get", json!({ "team_id": tid })).await;
        assert_eq!(g["team"]["status"], "awaiting_user", "#1 ({label}): must freeze awaiting_user: {g}");
        assert!(
            g["team"]["error"].as_str().unwrap_or("").contains("ERR_APPROVAL_BINDING_MISMATCH"),
            "#1 ({label}): expected ERR_APPROVAL_BINDING_MISMATCH: {g}"
        );
        let lead = g["workers"].as_array().unwrap().iter().find(|x| x["role"] == "lead").unwrap();
        assert_eq!(lead["status"], "stopping", "#1 ({label}): worker must stay stopping");
        assert_eq!(
            lead["active_graph_id"].as_str(),
            Some(gid.as_str()),
            "#1 ({label}): active_graph_id preserved"
        );
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let att_cnt: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [gid], |r| r.get(0))
            .unwrap();
        assert_eq!(att_cnt, 0, "#1 ({label}): MUST have 0 M1 attempts!");
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let (st, att_id): (String, Option<String>) = v2c
            .query_row("SELECT state, attempt_id FROM v2_approvals WHERE approval_id = ?1", [app_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(st, "approved", "#1 ({label}): approval MUST NOT be consumed!");
        assert!(att_id.is_none(), "#1 ({label}): attempt_id MUST stay NULL!");
        let _ = d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // #6 & Round-9 #5 assertion: `starting` execution launched during Step 1a-bis MUST NOT be
    // launched again in Step 4 AND MUST actually reach `settled` (never silently pass on timeout)!
    assert_eq!(
        d.state.team_start_graph_count_for_test(&gid_dedup),
        1,
        "#6: startup resume MUST invoke start_graph strictly ONCE per execution_id!"
    );
    let mut dedup_settled = false;
    for _ in 0..150 {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let st: String = tc
            .query_row("SELECT status FROM team_executions WHERE execution_id = ?1", [&exec_dedup], |r| {
                r.get(0)
            })
            .unwrap();
        if st == "settled" {
            dedup_settled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    if !dedup_settled {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let st: String = tc
            .query_row("SELECT status FROM team_executions WHERE execution_id = ?1", [&exec_dedup], |r| {
                r.get(0)
            })
            .unwrap();
        let diag = d.ok("v2.team.get", json!({ "team_id": tid_dedup })).await;
        panic!("#6 / Round-9 #5: dedup execution MUST reach `settled` (got status={st}, team={diag})");
    }
    assert_eq!(d.state.team_start_graph_count_for_test(&gid_dedup), 1);
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_dedup })).await;

    // Switch back to Standard + `w.start()` for #2, #4, #5, #3!
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    d.stop().await;
    let mut d = w.start().await;

    // ------------------------------------------------------------------ P1 #4: Valid alias-syntax tail tokens
    for bad_tail in ["astra..next", "review.v2", "a", "77", "_1"] {
        let goal = format!("implement with neon, review with astra, and {bad_tail}");
        let cu = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(cu["team"]["status"], "awaiting_auth", "#4 ({bad_tail}): must block awaiting_auth: {cu}");
        let unresolved = cu["team"]["unresolved_roles"].as_array().unwrap();
        assert!(
            unresolved
                .iter()
                .any(|u| { u["role"] == "reviewer" && u["token"].as_str().unwrap_or("").contains(bad_tail) }),
            "#4 ({bad_tail}): expected unresolved token under reviewer: {unresolved:?}"
        );
        let tid_u = cu["team"]["team_id"].as_str().unwrap().to_owned();
        let res_u = d.ok("v2.team.resume", json!({ "team_id": tid_u })).await;
        assert_eq!(res_u["preflight_ok"], false, "#4 ({bad_tail}): empty resume MUST stay blocked");
        assert_eq!(res_u["team"]["status"], "awaiting_auth");
        let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_u })).await;
    }

    // ------------------------------------------------------------------ P1 #2: Zero-window before `register_team_graph`
    let entered_reg = Arc::new(AtomicBool::new(false));
    let release_reg = Arc::new(AtomicBool::new(false));
    let er2 = Arc::clone(&entered_reg);
    let rr2 = Arc::clone(&release_reg);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_register_team_graph" && !er2.swap(true, Ordering::SeqCst) {
            for _ in 0..300 {
                if rr2.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    })));
    let c_zw = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r8zw，用 astra 审查",
                "features": [{ "feature_id": "f-r8zw", "title": "Zero Window Gate" }]
            }),
        )
        .await;
    let tid_zw = c_zw["team"]["team_id"].as_str().unwrap().to_owned();
    for _ in 0..150 {
        if entered_reg.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(entered_reg.load(Ordering::SeqCst), "#2: hook must pause BEFORE register_team_graph");
    // Locate the newly inserted M1 graph (not yet in `team_graphs` or `team_executions`!)
    let zw_gid: String = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT id FROM m1_graph ORDER BY updated_at_ms DESC LIMIT 1", [], |r| r.get(0))
            .unwrap()
    };
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let in_tg: i64 = tc
            .query_row("SELECT COUNT(*) FROM team_graphs WHERE graph_id = ?1", [&zw_gid], |r| r.get(0))
            .unwrap();
        assert_eq!(in_tg, 0, "#2: test must verify window BEFORE team_graphs registration");
    }
    // ALL 4 direct `m1.graph.*` write RPCs MUST ALREADY be rejected via atomic `GraphOwner.team_id`!
    for (method, params) in [
        ("m1.graph.start", json!({ "graph_id": zw_gid })),
        ("m1.graph.retry_node", json!({ "graph_id": zw_gid, "node_id": "worker-1" })),
        ("m1.graph.discard_node", json!({ "graph_id": zw_gid, "node_id": "worker-1" })),
        ("m1.graph.integrate", json!({ "graph_id": zw_gid, "approve_merge": true })),
    ] {
        let err = d.call(method, params).await.unwrap_err();
        assert!(
            err.contains("ERR_TEAM_GRAPH_MANAGED"),
            "#2 (pre-register pause): {method} MUST be rejected: {err}"
        );
    }
    // Release hook, cancel team, and ALSO test restart with `team_graphs`/`team_executions` deleted (simulating crash right before register)!
    release_reg.store(true, Ordering::SeqCst);
    d.state.set_team_stage_hook_for_test(None);
    let _ = d.wait_team_status(&tid_zw, &["awaiting_integration"]).await;
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_zw })).await;

    // ------------------------------------------------------------------ P1 #5: Git signal exit (`code=None`) + Missing + Target unchanged
    let c_sig = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r8sig，用 astra 审查",
                "features": [{ "feature_id": "f-r8sig", "title": "Git Signal Unknown" }]
            }),
        )
        .await;
    let tid_sig = c_sig["team"]["team_id"].as_str().unwrap().to_owned();
    let ready_sig = d.wait_team_status(&tid_sig, &["awaiting_integration"]).await;
    let prop_sig = &ready_sig["team"]["integration_proposal"];
    d.state.inject_team_publish_git_signal_once_for_test(true);
    let sig_err = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_sig,
                "candidate_sha": prop_sig["candidate_sha"],
                "expected_target_sha": prop_sig["expected_target_sha"],
                "test_digest": prop_sig["test_digest"],
                "policy_version": ready_sig["team"]["policy_version"]
            }),
        )
        .await
        .unwrap_err();
    assert!(
        sig_err.contains("ERR_PUBLISH_OUTCOME_UNKNOWN"),
        "#5: Git signal exit + Missing + unchanged target MUST return ERR_PUBLISH_OUTCOME_UNKNOWN: {sig_err}"
    );
    let after_sig = d.ok("v2.team.get", json!({ "team_id": tid_sig })).await;
    assert_eq!(after_sig["team"]["status"], "awaiting_user", "{after_sig}");
    assert!(after_sig["team"]["pending_merge"].is_object(), "#5: pending_merge MUST stay preserved!");
    assert!(after_sig["team"]["publish_receipt"].is_null(), "#5: publish_receipt MUST be null!");
    let retry_sig = d
        .call(
            "v2.team.approve_integration",
            json!({
                "team_id": tid_sig,
                "candidate_sha": prop_sig["candidate_sha"],
                "expected_target_sha": prop_sig["expected_target_sha"],
                "test_digest": prop_sig["test_digest"],
                "policy_version": ready_sig["team"]["policy_version"]
            }),
        )
        .await
        .unwrap_err();
    assert!(
        retry_sig.contains("ERR_MERGE_IN_PROGRESS")
            || retry_sig.contains("awaiting_user")
            || retry_sig.contains("not awaiting_integration"),
        "#5: re-publish after signal exit MUST remain blocked: {retry_sig}"
    );

    // Prepare #2 crash-before-register orphan graph (strip `team_graphs` + `team_executions` rows, reset M1 graph
    // to Pending/started=1 with atomic `owner.team_id` still set!) before restarting daemon!
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.execute("DELETE FROM team_graphs WHERE graph_id = ?1", [&zw_gid]).unwrap();
        tc.execute("DELETE FROM team_executions WHERE graph_id = ?1", [&zw_gid]).unwrap();
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let raw_body: String =
            m1c.query_row("SELECT body FROM m1_graph WHERE id = ?1", [&zw_gid], |r| r.get(0)).unwrap();
        let mut body: Value = serde_json::from_str(&raw_body).unwrap();
        body["status"] = json!("running");
        body["started_at_ms"] = json!(now_wall_ms());
        let raw_node: String = m1c
            .query_row(
                "SELECT body FROM m1_node WHERE graph_id = ?1 AND node_id = 'worker-1'",
                [&zw_gid],
                |r| r.get(0),
            )
            .unwrap();
        let mut node: Value = serde_json::from_str(&raw_node).unwrap();
        node["status"] = json!("pending");
        node["run_count"] = json!(0);
        node["attempt_token"] = json!(0);
        node["attempt_id"] = Value::Null;
        m1c.execute("DELETE FROM m1_attempt WHERE graph_id = ?1", [&zw_gid]).unwrap();
        m1c.execute(
            "UPDATE m1_node SET body = ?2 WHERE graph_id = ?1 AND node_id = 'worker-1'",
            rusqlite::params![&zw_gid, node.to_string()],
        )
        .unwrap();
        m1c.execute(
            "UPDATE m1_graph SET status = 'running', started = 1, body = ?2 WHERE id = ?1",
            rusqlite::params![&zw_gid, body.to_string()],
        )
        .unwrap();
    }
    d.stop().await;

    // Restart daemon -> verify BOTH #2 post-restart orphan gate AND #5 persistent Unknown freeze!
    let mut d = w.start().await;
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let att_cnt: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&zw_gid], |r| r.get(0))
            .unwrap();
        assert_eq!(att_cnt, 0, "#2 (restart): pre-register orphan team graph MUST NOT auto-resume!");
    }
    for (method, params) in [
        ("m1.graph.start", json!({ "graph_id": zw_gid })),
        ("m1.graph.retry_node", json!({ "graph_id": zw_gid, "node_id": "worker-1" })),
        ("m1.graph.discard_node", json!({ "graph_id": zw_gid, "node_id": "worker-1" })),
        ("m1.graph.integrate", json!({ "graph_id": zw_gid, "approve_merge": true })),
    ] {
        let err = d.call(method, params).await.unwrap_err();
        assert!(
            err.contains("ERR_TEAM_GRAPH_MANAGED"),
            "#2 (post-restart): {method} MUST stay rejected: {err}"
        );
    }
    let sig_restarted = d.ok("v2.team.get", json!({ "team_id": tid_sig })).await;
    assert_eq!(sig_restarted["team"]["status"], "awaiting_user", "{sig_restarted}");
    assert!(
        sig_restarted["team"]["error"].as_str().unwrap_or("").contains("ERR_PUBLISH_OUTCOME_UNKNOWN"),
        "#5 (post-restart): MUST remain frozen ERR_PUBLISH_OUTCOME_UNKNOWN: {sig_restarted}"
    );
    assert!(sig_restarted["team"]["pending_merge"].is_object());
    assert!(sig_restarted["team"]["publish_receipt"].is_null());

    // ------------------------------------------------------------------ P1 #3: Fail-closed on `is_team_graph` DB read error
    // Strip `owner.team_id` from `zw_gid` (simulating a pre-v8 standard team graph with no `v2_approvals`),
    // then drop `team_graphs` in `teams_v2.db` so `is_team_graph()` returns a SQLite read error!
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let raw_body: String =
            m1c.query_row("SELECT body FROM m1_graph WHERE id = ?1", [&zw_gid], |r| r.get(0)).unwrap();
        let mut body: Value = serde_json::from_str(&raw_body).unwrap();
        body["owner"].as_object_mut().unwrap().remove("team_id");
        m1c.execute(
            "UPDATE m1_graph SET body = ?2 WHERE id = ?1",
            rusqlite::params![&zw_gid, body.to_string()],
        )
        .unwrap();
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.execute("DROP TABLE team_graphs", []).unwrap();
    }
    for (method, params) in [
        ("m1.graph.start", json!({ "graph_id": zw_gid })),
        ("m1.graph.retry_node", json!({ "graph_id": zw_gid, "node_id": "worker-1" })),
        ("m1.graph.discard_node", json!({ "graph_id": zw_gid, "node_id": "worker-1" })),
        ("m1.graph.integrate", json!({ "graph_id": zw_gid, "approve_merge": true })),
    ] {
        let err = d.call(method, params).await.unwrap_err();
        assert!(
            !err.is_empty(),
            "#3: {method} MUST fail closed when TeamStore::is_team_graph fails to query!"
        );
    }
    {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let att_cnt: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [&zw_gid], |r| r.get(0))
            .unwrap();
        assert_eq!(att_cnt, 0, "#3: DB read failure MUST leave 0 attempts!");
        let raw_node: String = m1c
            .query_row(
                "SELECT body FROM m1_node WHERE graph_id = ?1 AND node_id = 'worker-1'",
                [&zw_gid],
                |r| r.get(0),
            )
            .unwrap();
        let node: Value = serde_json::from_str(&raw_node).unwrap();
        assert_eq!(node["status"], "pending", "#3: DB read failure MUST NOT mutate node status!");
    }
    let _ = sock_path;
    d.stop().await;
}

/// Round-9 end-to-end verification covering all 3 P1 findings + P2 #4 opt-in observer check:
/// 1. (P1 #1) Tampered `pending` team approval (`team_id = NULL`, keeping `team_execution_id`):
///    - Restart invalidates the mismatched `pending` approval (keeping audit row) AND freezes team.
///    - Even if forced back to `pending`, BOTH `v2.approval.decide(approve=true)` AND `(approve=false)`
///      fail with `ERR_APPROVAL_BINDING_MISMATCH` without falling through to ordinary `start_graph`/`discard_node`
///      (0 attempts, node stays `pending`, 0 consumption)!
///    - Live online mismatch (non-null tampered `team_id` / `team_execution_id`) is rejected BEFORE
///      `decide_approval` with `ERR_APPROVAL_BINDING_MISMATCH` (NOT silent `Ok`, state stays `pending`)!
/// 2. (P1 #2) Registered trailing-dot alias `astra.` vs `astra` (`用neon实现，用astra.和astra审查`) AND
///    `@`-prefixed unknown model (`implement with neon, review with astra, and @missing`) BOTH block
///    in `awaiting_auth` and stay blocked across empty `v2.team.resume`!
/// 3. (P1 #3) Unbound/bound worktree & branch cleanup safety:
///    - Keeping a dirty unbound worktree across `v2.team.cancel` AND daemon restart preserves directory,
///      intact `git rev-parse --verify HEAD`, Git branch, `v2_team_worktrees`, and `team_owned_branches`!
///    - Removing the dirty file and restarting cleanly reclaims directory, Git branch, and BOTH tables!
///    - HEAD drift on BOTH an unbound worktree AND a bound worktree preserves directory, branch at drifted
///      HEAD, `v2_team_worktrees`, and `team_owned_branches` across `v2.team.cancel` AND restart!
#[tokio::test(flavor = "multi_thread")]
async fn round9_pending_mismatch_decide_guard_trailing_dot_at_prefix_and_checked_out_branch_cleanup() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-r9-0123456789abcdefghij").unwrap();

    let mut d = w.start_real_egress().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    // ------------------------------------------------------------------ P1 #1a: Restart pending `team_id=NULL`
    let c_pa = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r9-pa，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_pa = c_pa["team"]["team_id"].as_str().unwrap().to_owned();
    let app_pa_id = d.wait_team_status(&tid_pa, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let c_pr = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r9-pr，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_pr = c_pr["team"]["team_id"].as_str().unwrap().to_owned();
    let app_pr_id = d.wait_team_status(&tid_pr, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let all_apps = d.pending_approvals().await;
    let app_pa_obj = all_apps.iter().find(|a| a["approval_id"] == app_pa_id).unwrap().clone();
    let app_pr_obj = all_apps.iter().find(|a| a["approval_id"] == app_pr_id).unwrap().clone();
    let (gid_pa, gid_pr): (String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let g1: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&app_pa_id], |r| {
                r.get(0)
            })
            .unwrap();
        let g2: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&app_pr_id], |r| {
                r.get(0)
            })
            .unwrap();
        (g1, g2)
    };
    d.stop().await;

    // Clear ONLY `team_id` to NULL (keeping `state = 'pending'` and `team_execution_id` intact)!
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        for aid in [&app_pa_id, &app_pr_id] {
            v2c.execute("UPDATE v2_approvals SET team_id = NULL WHERE approval_id = ?1", [aid]).unwrap();
        }
    }

    let mut d = w.start_real_egress().await;

    // Restart MUST freeze BOTH teams AND invalidate BOTH mismatched `pending` approvals (keeping audit rows)!
    for (tid, aid) in [(&tid_pa, &app_pa_id), (&tid_pr, &app_pr_id)] {
        let g = d.ok("v2.team.get", json!({ "team_id": tid })).await;
        assert_eq!(g["team"]["status"], "awaiting_user", "#1a: must freeze awaiting_user: {g}");
        assert!(
            g["team"]["error"].as_str().unwrap_or("").contains("ERR_APPROVAL_BINDING_MISMATCH"),
            "#1a: expected ERR_APPROVAL_BINDING_MISMATCH: {g}"
        );
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let st: String = v2c
            .query_row("SELECT state FROM v2_approvals WHERE approval_id = ?1", [aid], |r| r.get(0))
            .unwrap();
        assert_eq!(st, "invalidated", "#1a: mismatched pending approval MUST be invalidated on freeze!");
    }
    assert!(
        d.pending_approvals().await.is_empty(),
        "#1a: invalidated mismatched pending approvals must not remain listable"
    );

    // Even if forced back to `state = 'pending'` with `team_id = NULL`, BOTH approve=true AND approve=false
    // MUST be rejected with `ERR_APPROVAL_BINDING_MISMATCH` without touching M1 (`start_graph`/`discard_node`)!
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        for aid in [&app_pa_id, &app_pr_id] {
            v2c.execute(
                "UPDATE v2_approvals SET state = 'pending', decided_at_ms = NULL WHERE approval_id = ?1",
                [aid],
            )
            .unwrap();
        }
    }
    for (app_obj, approve, gid) in [(&app_pa_obj, true, &gid_pa), (&app_pr_obj, false, &gid_pr)] {
        let err = d
            .call(
                "v2.approval.decide",
                json!({
                    "approval_id": app_obj["approval_id"],
                    "approve": approve,
                    "policy_version": app_obj["policy_version"],
                    "model": app_obj["model"],
                    "budget_usd": app_obj["budget_usd"]
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("ERR_APPROVAL_BINDING_MISMATCH"),
            "#1a (approve={approve}): MUST reject mismatched team_id=NULL approval: {err}"
        );
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let att_cnt: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [gid], |r| r.get(0))
            .unwrap();
        assert_eq!(att_cnt, 0, "#1a (approve={approve}): graph MUST NOT be started!");
        let raw_node: String = m1c
            .query_row("SELECT body FROM m1_node WHERE graph_id = ?1 AND node_id = 'worker-1'", [gid], |r| {
                r.get(0)
            })
            .unwrap();
        let node: Value = serde_json::from_str(&raw_node).unwrap();
        assert_eq!(
            node["status"], "pending",
            "#1a (approve={approve}): graph MUST NOT be discarded or started!"
        );
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let (st, att_id): (String, Option<String>) = v2c
            .query_row(
                "SELECT state, attempt_id FROM v2_approvals WHERE approval_id = ?1",
                [app_obj["approval_id"].as_str().unwrap()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            st, "invalidated",
            "#1a (approve={approve}): mismatched pending approval must be invalidated (never approved/used)!"
        );
        assert!(att_id.is_none(), "#1a (approve={approve}): zero consumption!");
    }
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_pa })).await;
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_pr })).await;

    // ------------------------------------------------------------------ P1 #1b: Live online non-null ID mismatch
    let c_lt = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r9-lt，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_lt = c_lt["team"]["team_id"].as_str().unwrap().to_owned();
    let app_lt_id = d.wait_team_status(&tid_lt, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let c_le = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r9-le，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_le = c_le["team"]["team_id"].as_str().unwrap().to_owned();
    let app_le_id = d.wait_team_status(&tid_le, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let live_apps = d.pending_approvals().await;
    let app_lt_obj = live_apps.iter().find(|a| a["approval_id"] == app_lt_id).unwrap().clone();
    let app_le_obj = live_apps.iter().find(|a| a["approval_id"] == app_le_id).unwrap().clone();
    let (gid_lt, gid_le): (String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let g1: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&app_lt_id], |r| {
                r.get(0)
            })
            .unwrap();
        let g2: String = tc
            .query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&app_le_id], |r| {
                r.get(0)
            })
            .unwrap();
        (g1, g2)
    };
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        v2c.execute("UPDATE v2_approvals SET team_id = 'team-foreign' WHERE approval_id = ?1", [&app_lt_id])
            .unwrap();
        v2c.execute(
            "UPDATE v2_approvals SET team_execution_id = 'exec-foreign' WHERE approval_id = ?1",
            [&app_le_id],
        )
        .unwrap();
    }
    for (label, tid, app_obj, gid) in [
        ("live team_id mismatch", &tid_lt, &app_lt_obj, &gid_lt),
        ("live execution_id mismatch", &tid_le, &app_le_obj, &gid_le),
    ] {
        let err = d
            .call(
                "v2.approval.decide",
                json!({
                    "approval_id": app_obj["approval_id"],
                    "approve": true,
                    "policy_version": app_obj["policy_version"],
                    "model": app_obj["model"],
                    "budget_usd": app_obj["budget_usd"]
                }),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("ERR_APPROVAL_BINDING_MISMATCH"),
            "#1b ({label}): MUST return ERR_APPROVAL_BINDING_MISMATCH (never silent Ok): {err}"
        );
        let frozen_live = d.ok("v2.team.get", json!({ "team_id": tid })).await;
        assert_eq!(
            frozen_live["team"]["status"], "awaiting_user",
            "#1b ({label}): live team must freeze into awaiting_user (never strand in awaiting_approval): {frozen_live}"
        );
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let (st, att_id): (String, Option<String>) = v2c
            .query_row(
                "SELECT state, attempt_id FROM v2_approvals WHERE approval_id = ?1",
                [app_obj["approval_id"].as_str().unwrap()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            st, "invalidated",
            "#1b ({label}): mismatched pending approval must be invalidated (never approved/used)!"
        );
        assert!(att_id.is_none(), "#1b ({label}): zero consumption!");
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        let att_cnt: i64 = m1c
            .query_row("SELECT COUNT(*) FROM m1_attempt WHERE graph_id = ?1", [gid], |r| r.get(0))
            .unwrap();
        assert_eq!(att_cnt, 0, "#1b ({label}): zero attempts!");
    }
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_lt })).await;
    let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_le })).await;

    // Switch back to Standard + `w.start()` for P1 #2 and P1 #3!
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    d.stop().await;
    let mut d = w.start().await;

    // P2 #4 check: disabling start_graph observer returns 0 without inserting entries!
    d.state.enable_team_start_graph_tracking_for_test(false);
    assert_eq!(d.state.team_start_graph_count_for_test("nonexistent-graph"), 0);
    d.state.enable_team_start_graph_tracking_for_test(true);

    // ------------------------------------------------------------------ P1 #2: Trailing-dot alias `astra.` & `@missing`
    d.ok(
        "v2.aliases.set",
        json!({
            "alias": "astra.",
            "harness": "codex",
            "model_id": "gpt-6.3-astra",
            "effort": "high"
        }),
    )
    .await;

    for (goal, expected_err, expected_tok) in [
        ("用neon实现，用astra.和astra审查", "ERR_AMBIGUOUS_ROLE_BINDING", "astra."),
        ("implement with neon, review with astra, and @missing", "ERR_UNRESOLVED_ROLE_BINDING", "@missing"),
    ] {
        let cu = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(cu["team"]["status"], "awaiting_auth", "#2 ({goal}): must block awaiting_auth: {cu}");
        let unresolved = cu["team"]["unresolved_roles"].as_array().unwrap();
        assert!(
            unresolved.iter().any(|u| {
                u["role"] == "reviewer"
                    && u["token"].as_str().unwrap_or("").contains(expected_tok)
                    && u["reason"].as_str().unwrap_or("").contains(expected_err)
            }),
            "#2 ({goal}): expected ({expected_err}, {expected_tok}) in {unresolved:?}"
        );
        let tid_u = cu["team"]["team_id"].as_str().unwrap().to_owned();
        let res_u = d.ok("v2.team.resume", json!({ "team_id": tid_u })).await;
        assert_eq!(res_u["preflight_ok"], false, "#2 ({goal}): empty resume MUST stay blocked");
        assert_eq!(res_u["team"]["status"], "awaiting_auth");
        let _ = d.ok("v2.team.cancel", json!({ "team_id": tid_u })).await;
    }

    // ------------------------------------------------------------------ P1 #3a & #3b: Dirty unbound worktree kept across cancel+restart, then reclaimed after cleaning
    let v2_for_dirty = v2_db.clone();
    let tdb_for_dirty = teams_db.clone();
    let dirty_wt: Arc<std::sync::Mutex<Option<PathBuf>>> = Arc::new(std::sync::Mutex::new(None));
    let dirty_wt_cb = Arc::clone(&dirty_wt);
    let fired_dirty = Arc::new(AtomicBool::new(false));
    let fired_dirty2 = Arc::clone(&fired_dirty);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_bind_worker_worktree" && !fired_dirty2.swap(true, Ordering::SeqCst) {
            let v2c = rusqlite::Connection::open(&v2_for_dirty).unwrap();
            let wt: String = v2c
                .query_row(
                    "SELECT worktree_path FROM v2_team_worktrees ORDER BY created_at_ms DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let pb = PathBuf::from(&wt);
            fs::write(pb.join("dirty_keep.txt"), "precious untracked work\n").unwrap();
            *dirty_wt_cb.lock().unwrap() = Some(pb);
            let tc = rusqlite::Connection::open(&tdb_for_dirty).unwrap();
            tc.execute("UPDATE team_runs SET status = 'paused' WHERE status IN ('planning','running')", [])
                .unwrap();
        }
    })));
    let c_dirty = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r9dirty，用 astra 审查",
                "features": [{ "feature_id": "f-r9dirty", "title": "Dirty Keep Test" }]
            }),
        )
        .await;
    let tid_dirty = c_dirty["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_dirty, &["paused"]).await;
    d.state.set_team_stage_hook_for_test(None);
    let wt_dirty = dirty_wt.lock().unwrap().clone().expect("#3a: captured dirty worktree");
    let (br_dirty, exp_sha_dirty): (String, String) = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT branch_ref, expected_sha FROM team_owned_branches WHERE team_id = ?1 LIMIT 1",
            [&tid_dirty],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };

    // Keep `dirty_keep.txt` in place, cancel team, AND restart daemon!
    let dirty_cancel = d.ok("v2.team.cancel", json!({ "team_id": tid_dirty })).await;
    assert_eq!(dirty_cancel["team"]["status"], "cancelled");
    d.stop().await;
    let d = w.start().await;

    // #3a assertions: dirty worktree, its checked-out HEAD, Git branch, and BOTH tables MUST remain 100% intact!
    assert!(wt_dirty.join("dirty_keep.txt").is_file(), "#3a: dirty file MUST survive cancel + restart!");
    let head_check = std::process::Command::new("git")
        .current_dir(&wt_dirty)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .unwrap();
    assert!(
        head_check.status.success(),
        "#3a: checked-out worktree HEAD MUST NOT become unborn after cancel+restart: {}",
        String::from_utf8_lossy(&head_check.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&head_check.stdout).trim(),
        exp_sha_dirty,
        "#3a: worktree HEAD must still match expected_sha!"
    );
    let ref_still = std::process::Command::new("git")
        .current_dir(&w.alpha)
        .args(["for-each-ref", "--format=%(objectname)", &br_dirty])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&ref_still.stdout).trim(),
        exp_sha_dirty,
        "#3a: checked-out branch MUST NOT be deleted while dirty worktree exists!"
    );
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let wt_cnt: i64 = v2c
            .query_row("SELECT COUNT(*) FROM v2_team_worktrees WHERE team_id = ?1", [&tid_dirty], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(wt_cnt, 1, "#3a: v2_team_worktrees must be preserved while dirty");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let br_cnt: i64 = tc
            .query_row("SELECT COUNT(*) FROM team_owned_branches WHERE team_id = ?1", [&tid_dirty], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(br_cnt, 1, "#3a: team_owned_branches must be preserved while dirty");
    }

    // #3b: Now remove `dirty_keep.txt` and restart -> startup reclamation MUST cleanly converge everything to 0!
    fs::remove_file(wt_dirty.join("dirty_keep.txt")).unwrap();
    d.stop().await;
    let mut d = w.start().await;
    assert!(!wt_dirty.try_exists().unwrap(), "#3b: cleaned unbound worktree MUST be reclaimed on retry!");
    let ref_gone = std::process::Command::new("git")
        .current_dir(&w.alpha)
        .args(["for-each-ref", "--format=%(refname)", &br_dirty])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&ref_gone.stdout).trim().is_empty(),
        "#3b: branch MUST be deleted after clean worktree removal!"
    );
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let wt_cnt: i64 = v2c
            .query_row("SELECT COUNT(*) FROM v2_team_worktrees WHERE team_id = ?1", [&tid_dirty], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(wt_cnt, 0, "#3b: v2_team_worktrees MUST converge to 0!");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let br_cnt: i64 = tc
            .query_row("SELECT COUNT(*) FROM team_owned_branches WHERE team_id = ?1", [&tid_dirty], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(br_cnt, 0, "#3b: team_owned_branches MUST converge to 0!");
    }

    // ------------------------------------------------------------------ P1 #3c: HEAD drift on BOTH unbound AND bound worktrees!
    // Unbound HEAD drift: clean worktree, commit extra commit moving HEAD != expected_sha!
    let v2_for_drift = v2_db.clone();
    let tdb_for_drift = teams_db.clone();
    let drift_wt: Arc<std::sync::Mutex<Option<PathBuf>>> = Arc::new(std::sync::Mutex::new(None));
    let drift_wt_cb = Arc::clone(&drift_wt);
    let fired_drift = Arc::new(AtomicBool::new(false));
    let fired_drift2 = Arc::clone(&fired_drift);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "before_bind_worker_worktree" && !fired_drift2.swap(true, Ordering::SeqCst) {
            let v2c = rusqlite::Connection::open(&v2_for_drift).unwrap();
            let wt: String = v2c
                .query_row(
                    "SELECT worktree_path FROM v2_team_worktrees ORDER BY created_at_ms DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let pb = PathBuf::from(&wt);
            // Make a clean external commit moving HEAD away from registered `expected_sha`!
            // Keep the worktree 100% CLEAN to specifically test HEAD drift protection across
            // rollback, cancel, AND daemon restart reclaim!
            fs::write(pb.join("external_commit.txt"), "user commit\n").unwrap();
            git(&pb, &["add", "external_commit.txt"]);
            git(&pb, &["commit", "-q", "-m", "external HEAD drift"]);
            *drift_wt_cb.lock().unwrap() = Some(pb);
            let tc = rusqlite::Connection::open(&tdb_for_drift).unwrap();
            tc.execute("UPDATE team_runs SET status = 'paused' WHERE status IN ('planning','running')", [])
                .unwrap();
        }
    })));
    let c_udrift = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r9udrift，用 astra 审查",
                "features": [{ "feature_id": "f-r9udrift", "title": "Unbound HEAD Drift" }]
            }),
        )
        .await;
    let tid_udrift = c_udrift["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_udrift, &["paused"]).await;
    d.state.set_team_stage_hook_for_test(None);
    let wt_udrift = drift_wt.lock().unwrap().clone().expect("#3c: captured unbound drifted worktree");
    let drifted_head_u = git(&wt_udrift, &["rev-parse", "HEAD"]);
    let br_udrift: String = {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.query_row(
            "SELECT branch_ref FROM team_owned_branches WHERE team_id = ?1 LIMIT 1",
            [&tid_udrift],
            |r| r.get(0),
        )
        .unwrap()
    };
    d.ok("v2.team.cancel", json!({ "team_id": tid_udrift })).await;

    // Bound HEAD drift: let a normal team reach `awaiting_integration` (bound implementer worktree),
    // make a clean external commit moving its HEAD away from `worktree_expected_head`, then cancel!
    let c_bdrift = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 neon 实现 f-r9bdrift，用 astra 审查",
                "features": [{ "feature_id": "f-r9bdrift", "title": "Bound HEAD Drift" }]
            }),
        )
        .await;
    let tid_bdrift = c_bdrift["team"]["team_id"].as_str().unwrap().to_owned();
    let bdrift_ready = d.wait_team_status(&tid_bdrift, &["awaiting_integration"]).await;
    let impl_b =
        bdrift_ready["workers"].as_array().unwrap().iter().find(|x| x["role"] == "implementer").unwrap();
    let wt_bdrift = PathBuf::from(impl_b["worktree_path"].as_str().unwrap());
    let br_bdrift = format!("refs/heads/{}", impl_b["branch_name"].as_str().unwrap());
    fs::write(wt_bdrift.join("bound_external_commit.txt"), "bound user commit\n").unwrap();
    git(&wt_bdrift, &["add", "bound_external_commit.txt"]);
    git(&wt_bdrift, &["commit", "-q", "-m", "external bound HEAD drift"]);
    let drifted_head_b = git(&wt_bdrift, &["rev-parse", "HEAD"]);
    d.ok("v2.team.cancel", json!({ "team_id": tid_bdrift })).await;

    // Restart daemon too so `reclaim_terminal_team_unbound_resources()` runs on both!
    d.stop().await;
    let d = w.start().await;

    for (label, tid, wt, br, drifted_sha) in [
        ("unbound HEAD drift", &tid_udrift, &wt_udrift, &br_udrift, &drifted_head_u),
        ("bound HEAD drift", &tid_bdrift, &wt_bdrift, &br_bdrift, &drifted_head_b),
    ] {
        assert!(wt.is_dir(), "#3c ({label}): clean worktree with drifted HEAD MUST be preserved!");
        assert_eq!(
            git(wt, &["rev-parse", "HEAD"]),
            *drifted_sha,
            "#3c ({label}): worktree HEAD must stay intact at drifted commit!"
        );
        let ref_out = std::process::Command::new("git")
            .current_dir(&w.alpha)
            .args(["for-each-ref", "--format=%(objectname)", br])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&ref_out.stdout).trim(),
            *drifted_sha,
            "#3c ({label}): branch at drifted HEAD MUST NOT be deleted!"
        );
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let wt_cnt: i64 = v2c
            .query_row("SELECT COUNT(*) FROM v2_team_worktrees WHERE team_id = ?1", [tid], |r| r.get(0))
            .unwrap();
        assert_eq!(wt_cnt, 1, "#3c ({label}): v2_team_worktrees MUST be preserved!");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let br_cnt: i64 = tc
            .query_row(
                "SELECT COUNT(*) FROM team_owned_branches WHERE team_id = ?1 AND branch_ref = ?2",
                rusqlite::params![tid, br],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(br_cnt, 1, "#3c ({label}): team_owned_branches MUST be preserved!");
    }

    d.stop().await;
}

/// Round-10 regression test covering ALL remaining 2 P1 + 1 P2 items:
/// - P1 #1a: Dual-request concurrent `v2.approval.decide` where B pauses right after reading `pending`
///   (`after_approval_read_before_validate`), A approves + claims (`approved`/`starting`/`running`)
///   and pauses at `after_claim_before_start_graph`, then B resumes -> B MUST ONLY return
///   `ERR_APPROVAL_OUTDATED` (NEVER invalidating A's `approved` row or freezing `starting` ->
///   `reconciling` / `awaiting_user`), and A starts the graph ONCE and settles normally!
/// - P1 #1b: Same dual-request race when B already passed the first `fresh.state == "pending"` read
///   and pauses at `before_validate_load_exec_and_team` while A claims `starting` -> B STILL returns
///   `ERR_APPROVAL_OUTDATED` with zero clobber and A starts ONCE and settles cleanly!
/// - P1 #1c: Legitimate binding cross-handoff (`intent -> pending_approval`): single-tx read never
///   misclassifies a valid `finalize_execution_intent` transition!
/// - P1 #2: Preposition-less `@` mentions (`用neon实现，@astra和@missing审查`, `@missing实现，@astra审查`)
///   keep `awaiting_auth` with ZERO dispatch across both `create` AND empty `v2.team.resume`, while
///   ordinary file references (`@src/lib.rs`, `@Cargo.toml`) are NOT misclassified as models!
/// - P2 #2: Explicit `harness/model` with sentence-final period (`...review with codex/gpt-6.3-astra.`)
///   strips the sentence period cleanly in `v2.team.create`!
#[tokio::test(flavor = "multi_thread")]
async fn round10_concurrent_decide_handoff_at_mentions_and_explicit_period() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-r10-0123456789abcdefghij").unwrap();

    let mut d = w.start_real_egress().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");
    let sock_path = w.dir().join("d.sock");

    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    // ------------------------------------------------------------------ P1 #1a & #1b: Concurrent duplicate decide
    for (label, b_pause_stage) in [
        ("outer_after_read", "after_approval_read_before_validate"),
        ("inner_before_load", "before_validate_load_exec_and_team"),
    ] {
        let feat_id = format!("f-r10-{label}");
        let created = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": format!("用 astra 实现 {feat_id}，用 astra 审查 SCENARIO_STRICT_SINGLE"),
                    "features": [{ "feature_id": feat_id, "title": format!("Concurrent decide {label}") }]
                }),
            )
            .await;
        let tid = created["team"]["team_id"].as_str().unwrap().to_owned();
        let waiting = d.wait_team_status(&tid, &["awaiting_approval"]).await;
        let aid = waiting["team"]["approval_id"].as_str().unwrap().to_owned();
        let app_obj = d
            .pending_approvals()
            .await
            .into_iter()
            .find(|a| a["approval_id"] == aid)
            .expect("pending approval for concurrent decide test");
        let gid: String = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT graph_id FROM team_executions WHERE approval_id = ?1", [&aid], |r| r.get(0))
                .unwrap()
        };

        let b_entered = Arc::new(AtomicBool::new(false));
        let b_release = Arc::new(AtomicBool::new(false));
        let a_entered = Arc::new(AtomicBool::new(false));
        let a_release = Arc::new(AtomicBool::new(false));
        let b_entered_cb = Arc::clone(&b_entered);
        let b_release_cb = Arc::clone(&b_release);
        let a_entered_cb = Arc::clone(&a_entered);
        let a_release_cb = Arc::clone(&a_release);
        let pause_stage_owned = b_pause_stage.to_owned();

        d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
            if stage == pause_stage_owned && !b_entered_cb.swap(true, Ordering::SeqCst) {
                while !b_release_cb.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            } else if stage == "after_claim_before_start_graph" && !a_entered_cb.swap(true, Ordering::SeqCst)
            {
                while !a_release_cb.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        })));

        let decide_args = json!({
            "approval_id": app_obj["approval_id"],
            "approve": true,
            "policy_version": app_obj["policy_version"],
            "model": app_obj["model"],
            "budget_usd": app_obj["budget_usd"],
        });

        // 1. Spawn Request B -> pauses at `b_pause_stage` with stale `pending` view!
        let sp_b = sock_path.clone();
        let args_b = decide_args.clone();
        let handle_b = tokio::spawn(async move {
            let mut s = UnixStream::connect(&sp_b).await.unwrap();
            rpc(&mut s, 910, "v2.approval.decide", args_b).await
        });
        for _ in 0..200 {
            if b_entered.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(b_entered.load(Ordering::SeqCst), "#1 ({label}): Request B must pause at {b_pause_stage}");

        // 2. Spawn Request A -> approves, wins `claim_approval_for_start_cas`, pauses at `after_claim_before_start_graph`!
        let sp_a = sock_path.clone();
        let args_a = decide_args.clone();
        let handle_a = tokio::spawn(async move {
            let mut s = UnixStream::connect(&sp_a).await.unwrap();
            rpc(&mut s, 911, "v2.approval.decide", args_a).await
        });
        for _ in 0..200 {
            if a_entered.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            a_entered.load(Ordering::SeqCst),
            "#1 ({label}): Request A must pause at after_claim_before_start_graph"
        );

        // Verify exact pre-resume state: (approved, starting, running)
        {
            let v2c = rusqlite::Connection::open(&v2_db).unwrap();
            let app_st: String = v2c
                .query_row("SELECT state FROM v2_approvals WHERE approval_id = ?1", [&aid], |r| r.get(0))
                .unwrap();
            assert_eq!(app_st, "approved", "#1 ({label}): A must have committed approved");
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            let exec_st: String = tc
                .query_row("SELECT status FROM team_executions WHERE approval_id = ?1", [&aid], |r| r.get(0))
                .unwrap();
            assert_eq!(exec_st, "starting", "#1 ({label}): A must have claimed starting");
        }

        // 3. Resume B while A is STILL paused at `after_claim_before_start_graph`!
        b_release.store(true, Ordering::SeqCst);
        let b_res = handle_b.await.unwrap();
        let b_err = b_res.expect_err(&format!("#1 ({label}): duplicate decide B must fail"));
        assert!(
            b_err.contains("ERR_APPROVAL_OUTDATED"),
            "#1 ({label}): duplicate decide B MUST fail with ERR_APPROVAL_OUTDATED (NOT mismatch), got: {b_err}"
        );

        // CRITICAL INVARIANT: B MUST NOT have invalidated A's `approved` row or frozen `starting`/`running`!
        {
            let v2c = rusqlite::Connection::open(&v2_db).unwrap();
            let app_st: String = v2c
                .query_row("SELECT state FROM v2_approvals WHERE approval_id = ?1", [&aid], |r| r.get(0))
                .unwrap();
            assert_eq!(app_st, "approved", "#1 ({label}): B MUST NOT invalidate A's approved row!");
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            let exec_st: String = tc
                .query_row("SELECT status FROM team_executions WHERE approval_id = ?1", [&aid], |r| r.get(0))
                .unwrap();
            assert_eq!(
                exec_st, "starting",
                "#1 ({label}): B MUST NOT overwrite A's starting execution to reconciling!"
            );
            let team_st: String = tc
                .query_row("SELECT status FROM team_runs WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap();
            assert!(
                matches!(team_st.as_str(), "planning" | "running"),
                "#1 ({label}): B MUST NOT freeze A's active team to awaiting_user, got: {team_st:?}"
            );
        }

        // 4. Release A -> A MUST succeed, start graph EXACTLY ONCE, and settle normally (advancing to
        //    next approval for reviewer or awaiting_integration)!
        a_release.store(true, Ordering::SeqCst);
        let a_res = handle_a.await.unwrap();
        d.state.set_team_stage_hook_for_test(None);
        assert!(a_res.is_ok(), "#1 ({label}): Request A must succeed cleanly: {a_res:?}");

        let settled_next = d.wait_team_status(&tid, &["awaiting_approval", "awaiting_integration"]).await;
        assert_ne!(
            settled_next["team"]["status"], "awaiting_user",
            "#1 ({label}): team must advance normally, never freeze awaiting_user: {settled_next}"
        );
        assert_eq!(
            d.state.team_start_graph_count_for_test(&gid),
            1,
            "#1 ({label}): graph {gid} MUST be started EXACTLY ONCE!"
        );
        let exec_final: String = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT status FROM team_executions WHERE graph_id = ?1", [&gid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_final, "settled", "#1 ({label}): execution MUST settle cleanly!");

        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // ------------------------------------------------------------------ P1 #1c: Legitimate intent -> pending_approval cross-handoff
    let bind_entered = Arc::new(AtomicBool::new(false));
    let bind_release = Arc::new(AtomicBool::new(false));
    let val_entered = Arc::new(AtomicBool::new(false));
    let bind_entered_cb = Arc::clone(&bind_entered);
    let bind_release_cb = Arc::clone(&bind_release);
    let val_entered_cb = Arc::clone(&val_entered);
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
        if stage == "after_approval_created_before_bind" && !bind_entered_cb.swap(true, Ordering::SeqCst) {
            while !bind_release_cb.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        } else if stage == "before_validate_load_exec_and_team"
            && !val_entered_cb.swap(true, Ordering::SeqCst)
        {
            // Release driver right as decide is about to load `(exec, team)` so `finalize_execution_intent`
            // races directly across `load_execution_and_team_by_graph_id`!
            bind_release_cb.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(30));
        }
    })));
    let created_ho = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用 astra 实现 f-r10-handoff，用 astra 审查 SCENARIO_STRICT_SINGLE",
                "features": [{ "feature_id": "f-r10-handoff", "title": "Cross-handoff" }]
            }),
        )
        .await;
    let tid_ho = created_ho["team"]["team_id"].as_str().unwrap().to_owned();
    for _ in 0..200 {
        if bind_entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        bind_entered.load(Ordering::SeqCst),
        "#1c: driver must pause at after_approval_created_before_bind"
    );
    let app_ho = d
        .pending_approvals()
        .await
        .into_iter()
        .find(|a| a["team_id"] == tid_ho)
        .expect("#1c: pending approval created before bind");
    let gid_ho = app_ho["graph_id"].as_str().unwrap().to_owned();
    let decide_ho = d
        .ok(
            "v2.approval.decide",
            json!({
                "approval_id": app_ho["approval_id"],
                "approve": true,
                "policy_version": app_ho["policy_version"],
                "model": app_ho["model"],
                "budget_usd": app_ho["budget_usd"],
            }),
        )
        .await;
    bind_release.store(true, Ordering::SeqCst);
    d.state.set_team_stage_hook_for_test(None);
    assert_eq!(decide_ho["approval"]["state"], "approved", "#1c: handoff decide must succeed: {decide_ho}");
    let ho_next = d.wait_team_status(&tid_ho, &["awaiting_approval", "awaiting_integration"]).await;
    assert_ne!(
        ho_next["team"]["status"], "awaiting_user",
        "#1c: legitimate intent->pending_approval handoff MUST NOT false-freeze: {ho_next}"
    );
    assert_eq!(
        d.state.team_start_graph_count_for_test(&gid_ho),
        1,
        "#1c: graph MUST start EXACTLY ONCE across handoff!"
    );
    d.ok("v2.team.cancel", json!({ "team_id": tid_ho })).await;

    // Switch back to Standard smooth mode (`w.start()`) for P1 #2 and P2 #2 E2E tests.
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    d.stop().await;
    let mut d = w.start().await;

    // ------------------------------------------------------------------ P1 #2: Preposition-less `@` mentions & file refs
    let attempts_before_at: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal, expected_role) in [
        ("at_rev_missing", "用neon实现，@astra和@missing审查", "reviewer"),
        ("at_impl_missing", "@missing实现，@astra审查", "implementer"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], false, "#2 ({label}): create MUST block preflight: {c}");
        assert_eq!(c["team"]["status"], "awaiting_auth", "#2 ({label}): MUST enter awaiting_auth: {c}");
        assert!(
            c["workers"].as_array().is_some_and(|w| w.is_empty()),
            "#2 ({label}): MUST dispatch zero workers: {c}"
        );
        assert!(
            c["team"]["unresolved_roles"]
                .as_array()
                .is_some_and(|u| u.iter().any(|slot| slot["role"] == expected_role
                    && slot["token"].as_str().is_some_and(|t| t.contains("@missing")))),
            "#2 ({label}): unresolved_roles must record ({expected_role}, @missing): {c}"
        );
        if expected_role == "implementer" {
            assert!(
                c["team"]["role_bindings"].get("implementer").is_none(),
                "#2 ({label}): MUST NOT silently inject project default implementer: {c}"
            );
        }

        // Empty-args `v2.team.resume` MUST keep `awaiting_auth` with ZERO dispatch!
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(res["preflight_ok"], false, "#2 ({label}): empty resume MUST stay blocked: {res}");
        assert_eq!(
            res["team"]["status"], "awaiting_auth",
            "#2 ({label}): empty resume MUST stay awaiting_auth: {res}"
        );
        let g = d.ok("v2.team.get", json!({ "team_id": tid })).await;
        assert!(
            g["workers"].as_array().is_some_and(|w| w.is_empty()),
            "#2 ({label}): empty resume MUST still have ZERO workers: {g}"
        );
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "#2 ({label}): ZERO executions may be created for unresolved @missing!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after_at: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after_at, attempts_before_at,
        "#2: unresolved `@missing` create + empty resume MUST cause ZERO M1 engine attempts!"
    );

    // Ordinary file references MUST NOT trigger false unresolved errors!
    let c_files = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用neon实现 @src/lib.rs 和 @Cargo.toml，用astra审查",
                "features": [{ "feature_id": "f-r10-files", "title": "File refs" }]
            }),
        )
        .await;
    assert_eq!(c_files["preflight_ok"], true, "#2: ordinary file refs must not block preflight: {c_files}");
    let tid_files = c_files["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_files, &["awaiting_integration"]).await;
    d.ok("v2.team.cancel", json!({ "team_id": tid_files })).await;

    // ------------------------------------------------------------------ P2 #2: Explicit `harness/model` with sentence-final `.`
    let c_dot = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "Implement feature using antigravity/gemini-4-neon-high and review with codex/gpt-6.3-astra.",
                "features": [{ "feature_id": "f-r10-dot", "title": "Explicit period" }]
            }),
        )
        .await;
    assert_eq!(
        c_dot["preflight_ok"], true,
        "P2 #2: sentence-final explicit model must pass preflight: {c_dot}"
    );
    assert_eq!(
        c_dot["team"]["role_bindings"]["reviewer"]["model"], "gpt-6.3-astra",
        "P2 #2: sentence-final period MUST be stripped from reviewer model ID: {c_dot}"
    );
    let tid_dot = c_dot["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_dot, &["awaiting_integration"]).await;
    d.ok("v2.team.cancel", json!({ "team_id": tid_dot })).await;

    d.stop().await;
}

/// Round-11 regression test covering ALL remaining 2 P1 + 1 P2 items:
/// - P1 #1: When invalidating a mismatched `pending` approval hits a SQLite write error,
///   `validate_team_approval_before_decide` MUST propagate the error instead of falling through to
///   `turns.decide_detailed` — NEVER committing `approved`, NEVER committing `rejected`, and NEVER
///   cancelling the team! Once the transient write failure clears, retrying cleanly invalidates the
///   mismatched approval and freezes the team into `awaiting_user` with zero M1 launches/discards.
/// - P1 #2: Role-label-before `@missing` without colon (`实现者 @missing，审查者 @astra`,
///   `指定实现模型 @missing，审查模型 @astra`, `实现模型=@missing，审查模型=@astra`,
///   `implementer @missing, reviewer @astra`) MUST block in `awaiting_auth` with ZERO dispatch on
///   BOTH `v2.team.create` AND empty `v2.team.resume` (NEVER injecting project default implementer!).
/// - P2 #3: Adding an unrelated alias `unused -> codex/gpt-6.3-astra.` MUST NOT interfere with
///   stripping the sentence-final `.` on `...review with codex/gpt-6.3-astra.`.
#[tokio::test(flavor = "multi_thread")]
async fn round11_invalidate_write_failure_role_label_at_and_unused_alias_dot() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-r11-0123456789abcdefghij").unwrap();

    let mut d = w.start_real_egress().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    // ------------------------------------------------------------------ P1 #1: SQLite write failure during `invalidated`
    let c_app = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r11-app，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_app = c_app["team"]["team_id"].as_str().unwrap().to_owned();
    let aid_app = d.wait_team_status(&tid_app, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let c_rej = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r11-rej，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_rej = c_rej["team"]["team_id"].as_str().unwrap().to_owned();
    let aid_rej = d.wait_team_status(&tid_rej, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let pending = d.pending_approvals().await;
    let app_obj_a = pending.iter().find(|a| a["approval_id"] == aid_app).unwrap().clone();
    let app_obj_r = pending.iter().find(|a| a["approval_id"] == aid_rej).unwrap().clone();
    let gid_a = app_obj_a["graph_id"].as_str().unwrap().to_owned();
    let gid_r = app_obj_r["graph_id"].as_str().unwrap().to_owned();

    // Tamper `team_id` on tid_app's approval and `team_execution_id` on tid_rej's approval, AND
    // inject a SQLite trigger that fails ONLY `state = 'invalidated'` updates!
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        v2c.execute("UPDATE v2_approvals SET team_id = 'team-wrong-r11' WHERE approval_id = ?1", [&aid_app])
            .unwrap();
        v2c.execute(
            "UPDATE v2_approvals SET team_execution_id = 'exec-wrong-r11' WHERE approval_id = ?1",
            [&aid_rej],
        )
        .unwrap();
        v2c.execute(
            "CREATE TRIGGER fail_invalidate_r11
             BEFORE UPDATE ON v2_approvals
             WHEN NEW.state = 'invalidated'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated_invalidate_write_failure');
             END;",
            [],
        )
        .unwrap();
    }

    // 1a. Mismatched `approve=true` when `invalidated` write fails: MUST fail WITHOUT writing `approved`!
    let err_a = d
        .call(
            "v2.approval.decide",
            json!({
                "approval_id": app_obj_a["approval_id"],
                "approve": true,
                "policy_version": app_obj_a["policy_version"],
                "model": app_obj_a["model"],
                "budget_usd": app_obj_a["budget_usd"],
            }),
        )
        .await
        .expect_err("#1a: write failure during mismatch invalidation MUST fail RPC");
    assert!(
        err_a.contains("simulated_invalidate_write_failure"),
        "#1a: expected propagated DB write error, got: {err_a}"
    );

    // 1b. Mismatched `approve=false` when `invalidated` write fails: MUST fail WITHOUT writing `rejected`
    //     and WITHOUT cancelling the team!
    let err_r = d
        .call(
            "v2.approval.decide",
            json!({
                "approval_id": app_obj_r["approval_id"],
                "approve": false,
                "policy_version": app_obj_r["policy_version"],
                "model": app_obj_r["model"],
                "budget_usd": app_obj_r["budget_usd"],
            }),
        )
        .await
        .expect_err("#1b: write failure during mismatch reject MUST fail RPC (never Ok!)");
    assert!(
        err_r.contains("simulated_invalidate_write_failure"),
        "#1b: expected propagated DB write error, got: {err_r}"
    );

    // Verify NEITHER approval was flipped to `approved`/`rejected`, NEITHER team was cancelled, and ZERO starts!
    for (label, tid, aid, gid) in
        [("approve", &tid_app, &aid_app, &gid_a), ("reject", &tid_rej, &aid_rej, &gid_r)]
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let st: String = v2c
            .query_row("SELECT state FROM v2_approvals WHERE approval_id = ?1", [aid], |r| r.get(0))
            .unwrap();
        assert_eq!(st, "pending", "#1 ({label}): approval MUST stay pending after write failure!");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let tst: String =
            tc.query_row("SELECT status FROM team_runs WHERE team_id = ?1", [tid], |r| r.get(0)).unwrap();
        assert_eq!(
            tst, "awaiting_approval",
            "#1 ({label}): team MUST NOT be cancelled or corrupted after write failure!"
        );
        assert_eq!(
            d.state.team_start_graph_count_for_test(gid),
            0,
            "#1 ({label}): graph MUST NOT be started!"
        );
    }

    // Clear the transient SQLite failure and RETRY -> MUST cleanly invalidate & freeze BOTH teams!
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        v2c.execute("DROP TRIGGER fail_invalidate_r11", []).unwrap();
    }
    for (label, tid, aid, app_obj, approve, gid) in [
        ("retry_approve", &tid_app, &aid_app, &app_obj_a, true, &gid_a),
        ("retry_reject", &tid_rej, &aid_rej, &app_obj_r, false, &gid_r),
    ] {
        let retry_err = d
            .call(
                "v2.approval.decide",
                json!({
                    "approval_id": app_obj["approval_id"],
                    "approve": approve,
                    "policy_version": app_obj["policy_version"],
                    "model": app_obj["model"],
                    "budget_usd": app_obj["budget_usd"],
                }),
            )
            .await
            .expect_err(&format!("#1 ({label}): retry must reject mismatched approval"));
        assert!(
            retry_err.contains("ERR_APPROVAL_BINDING_MISMATCH"),
            "#1 ({label}): retry must report ERR_APPROVAL_BINDING_MISMATCH, got: {retry_err}"
        );
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let st: String = v2c
            .query_row("SELECT state FROM v2_approvals WHERE approval_id = ?1", [aid], |r| r.get(0))
            .unwrap();
        assert_eq!(st, "invalidated", "#1 ({label}): retry must invalidate mismatched pending approval!");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let tst: String =
            tc.query_row("SELECT status FROM team_runs WHERE team_id = ?1", [tid], |r| r.get(0)).unwrap();
        assert_eq!(tst, "awaiting_user", "#1 ({label}): retry must freeze team to awaiting_user!");
        assert_eq!(d.state.team_start_graph_count_for_test(gid), 0);
    }
    d.ok("v2.team.cancel", json!({ "team_id": tid_app })).await;
    d.ok("v2.team.cancel", json!({ "team_id": tid_rej })).await;

    // Switch to Standard smooth mode (`w.start()`) for P1 #2 and P2 #3 E2E tests!
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    d.stop().await;
    let mut d = w.start().await;

    // ------------------------------------------------------------------ P1 #2: Role-label-before `@missing` without colon
    let attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal) in [
        ("zh_role_noun", "实现者 @missing，审查者 @astra"),
        ("zh_model_label", "指定实现模型 @missing，审查模型 @astra"),
        ("zh_model_eq", "实现模型=@missing，审查模型=@astra"),
        ("en_role_noun", "implementer @missing, reviewer @astra"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], false, "#2 ({label}): create MUST block preflight: {c}");
        assert_eq!(c["team"]["status"], "awaiting_auth", "#2 ({label}): MUST enter awaiting_auth: {c}");
        assert!(
            c["workers"].as_array().is_some_and(|w| w.is_empty()),
            "#2 ({label}): MUST dispatch zero workers: {c}"
        );
        assert!(
            c["team"]["role_bindings"].get("implementer").is_none(),
            "#2 ({label}): MUST NOT silently inject project default implementer: {c}"
        );
        assert!(
            c["team"]["unresolved_roles"]
                .as_array()
                .is_some_and(|u| u.iter().any(|slot| slot["role"] == "implementer"
                    && slot["token"].as_str().is_some_and(|t| t.contains("@missing")))),
            "#2 ({label}): unresolved_roles must record (implementer, @missing): {c}"
        );

        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(res["preflight_ok"], false, "#2 ({label}): empty resume MUST stay blocked: {res}");
        assert_eq!(
            res["team"]["status"], "awaiting_auth",
            "#2 ({label}): empty resume MUST stay awaiting_auth: {res}"
        );
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "#2 ({label}): ZERO executions may be created!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after, attempts_before,
        "#2: role-label `@missing` create + empty resume MUST cause ZERO M1 engine attempts!"
    );

    // ------------------------------------------------------------------ P2 #3: Unrelated alias targeting `codex/gpt-6.3-astra.`
    d.ok(
        "v2.aliases.set",
        json!({
            "alias": "unused",
            "harness": "codex",
            "model_id": "gpt-6.3-astra.",
            "effort": "high"
        }),
    )
    .await;
    let c_unused = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "Implement feature using antigravity/gemini-4-neon-high and review with codex/gpt-6.3-astra.",
                "features": [{ "feature_id": "f-r11-dot", "title": "Unused dotted alias target" }]
            }),
        )
        .await;
    assert_eq!(
        c_unused["preflight_ok"], true,
        "P2 #3: unrelated dotted alias target MUST NOT break sentence-final explicit model: {c_unused}"
    );
    assert_eq!(
        c_unused["team"]["role_bindings"]["reviewer"]["model"], "gpt-6.3-astra",
        "P2 #3: sentence-final period MUST still be stripped to gpt-6.3-astra: {c_unused}"
    );
    let tid_unused = c_unused["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_unused, &["awaiting_integration"]).await;
    d.ok("v2.team.cancel", json!({ "team_id": tid_unused })).await;

    d.stop().await;
}

/// Round-12 regression test covering the final 1 P1 + 1 P2 items:
/// - P1: Unified `ROLE_CUES` lexicon drives clause splitting, `review_requested`, known/unknown
///   role-label parsing across space/`:`/`=` separators:
///   ① `"编码模型=@missing，审查模型=@astra"` blocks `awaiting_auth` with ZERO dispatch across
///      both `v2.team.create` and empty `v2.team.resume` (NEVER injecting default implementer!).
///   ② `"implementer @neon, verifier @astra"` binds `reviewer = gpt-6.3-astra` and actually runs
///      a `reviewer` worker (NEVER skipping review!).
///   ③ `"impl @astra; reviewer @neon"` binds `implementer = gpt-6.3-astra` (Astra, NOT default
///      Neon!) and `reviewer = gemini-4-neon-high`, verified on final spawned workers!
/// - P2: When Stage-1 `v2_approvals -> invalidated` succeeds and Stage-2 `team_executions ->
///   reconciling` hits a SQLite write error, both approve/reject propagate `ERR_STORAGE` with
///   zero starts; once the fault clears, online retry (`v2.approval.decide` OR `v2.team.resume`)
///   converges WITHOUT daemon restart to `(invalidated, reconciling, awaiting_user)`!
#[tokio::test(flavor = "multi_thread")]
async fn round12_unified_role_labels_and_stage2_freeze_online_reconcile() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    fs::create_dir_all(w.dir().join("logins/api-keys")).unwrap();
    fs::write(w.dir().join("logins/api-keys/OPENAI_API_KEY"), "sk-proj-r12-0123456789abcdefghij").unwrap();

    // ------------------------------------------------------------------ P2: Stage-2 freeze write failure -> online convergence WITHOUT restart
    let mut d = w.start_real_egress().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let v2_db = find_db(&w.dir().join("state"), "workbench_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;

    let c1 = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r12-s2-dec，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_dec = c1["team"]["team_id"].as_str().unwrap().to_owned();
    let aid_dec = d.wait_team_status(&tid_dec, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let c2 = d
        .ok(
            "v2.team.create",
            json!({ "project_id": "proj-default", "goal": "用 astra 实现 r12-s2-res，用 astra 审查 SCENARIO_STRICT_SINGLE" }),
        )
        .await;
    let tid_res = c2["team"]["team_id"].as_str().unwrap().to_owned();
    let aid_res = d.wait_team_status(&tid_res, &["awaiting_approval"]).await["team"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let pending = d.pending_approvals().await;
    let app_dec = pending.iter().find(|a| a["approval_id"] == aid_dec).unwrap().clone();
    let app_res = pending.iter().find(|a| a["approval_id"] == aid_res).unwrap().clone();
    let gid_dec = app_dec["graph_id"].as_str().unwrap().to_owned();
    let gid_res = app_res["graph_id"].as_str().unwrap().to_owned();

    // Tamper ownership on BOTH approvals AND inject a Stage-2 SQLite write failure ONLY on
    // `team_executions -> reconciling` (so Stage-1 `v2_approvals -> invalidated` succeeds first)!
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        v2c.execute("UPDATE v2_approvals SET team_id = 'team-wrong-r12' WHERE approval_id = ?1", [&aid_dec])
            .unwrap();
        v2c.execute(
            "UPDATE v2_approvals SET team_execution_id = 'exec-wrong-r12' WHERE approval_id = ?1",
            [&aid_res],
        )
        .unwrap();
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.execute(
            "CREATE TRIGGER fail_stage2_freeze_r12
             BEFORE UPDATE ON team_executions
             WHEN NEW.status = 'reconciling'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated_stage2_freeze_failure');
             END;",
            [],
        )
        .unwrap();
    }

    // Trigger Stage-2 freeze failure on BOTH approve=true and approve=false!
    for (label, app_obj, approve) in [("approve", &app_dec, true), ("reject", &app_res, false)] {
        let err = d
            .call(
                "v2.approval.decide",
                json!({
                    "approval_id": app_obj["approval_id"],
                    "approve": approve,
                    "policy_version": app_obj["policy_version"],
                    "model": app_obj["model"],
                    "budget_usd": app_obj["budget_usd"],
                }),
            )
            .await
            .expect_err(&format!("P2 ({label}): Stage-2 freeze write failure MUST fail RPC"));
        assert!(
            err.contains("simulated_stage2_freeze_failure"),
            "P2 ({label}): expected propagated Stage-2 DB error, got: {err}"
        );
    }

    // Verify exact split cross-DB state: (invalidated, pending_approval, awaiting_approval) and 0 starts!
    for (label, tid, aid, gid) in
        [("dec", &tid_dec, &aid_dec, &gid_dec), ("res", &tid_res, &aid_res, &gid_res)]
    {
        let v2c = rusqlite::Connection::open(&v2_db).unwrap();
        let ast: String = v2c
            .query_row("SELECT state FROM v2_approvals WHERE approval_id = ?1", [aid], |r| r.get(0))
            .unwrap();
        assert_eq!(ast, "invalidated", "P2 ({label}): Stage-1 must have invalidated approval");
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let est: String = tc
            .query_row("SELECT status FROM team_executions WHERE approval_id = ?1", [aid], |r| r.get(0))
            .unwrap();
        let tst: String =
            tc.query_row("SELECT status FROM team_runs WHERE team_id = ?1", [tid], |r| r.get(0)).unwrap();
        assert_eq!(est, "pending_approval", "P2 ({label}): execution still pending_approval before retry");
        assert_eq!(tst, "awaiting_approval", "P2 ({label}): team still awaiting_approval before retry");
        assert_eq!(d.state.team_start_graph_count_for_test(gid), 0);
    }

    // Clear Stage-2 transient fault — DO NOT RESTART DAEMON!
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        tc.execute("DROP TRIGGER fail_stage2_freeze_r12", []).unwrap();
    }

    // Path A: Online retry via `v2.approval.decide` converges WITHOUT restart!
    let retry_dec = d
        .call(
            "v2.approval.decide",
            json!({
                "approval_id": app_dec["approval_id"],
                "approve": true,
                "policy_version": app_dec["policy_version"],
                "model": app_dec["model"],
                "budget_usd": app_dec["budget_usd"],
            }),
        )
        .await
        .expect_err("P2 (decide retry): must report ERR_APPROVAL_BINDING_MISMATCH");
    assert!(
        retry_dec.contains("ERR_APPROVAL_BINDING_MISMATCH"),
        "P2 (decide retry): expected ERR_APPROVAL_BINDING_MISMATCH, got: {retry_dec}"
    );

    // Path B: Online recovery via `v2.team.resume` ALSO converges WITHOUT restart!
    let retry_res = d
        .call("v2.team.resume", json!({ "team_id": tid_res }))
        .await
        .expect_err("P2 (resume retry): must reconcile stranded invalidated approval");
    assert!(
        retry_res.contains("ERR_APPROVAL_BINDING_MISMATCH"),
        "P2 (resume retry): expected ERR_APPROVAL_BINDING_MISMATCH, got: {retry_res}"
    );

    // Assert BOTH teams converged ONLINE to (invalidated, reconciling, awaiting_user) with 0 starts!
    for (label, tid, aid, gid) in
        [("decide_online", &tid_dec, &aid_dec, &gid_dec), ("resume_online", &tid_res, &aid_res, &gid_res)]
    {
        let tc = rusqlite::Connection::open(&teams_db).unwrap();
        let est: String = tc
            .query_row("SELECT status FROM team_executions WHERE approval_id = ?1", [aid], |r| r.get(0))
            .unwrap();
        let tst: String =
            tc.query_row("SELECT status FROM team_runs WHERE team_id = ?1", [tid], |r| r.get(0)).unwrap();
        assert_eq!(est, "reconciling", "P2 ({label}): execution MUST converge online to reconciling!");
        assert_eq!(tst, "awaiting_user", "P2 ({label}): team MUST converge online to awaiting_user!");
        assert_eq!(d.state.team_start_graph_count_for_test(gid), 0);
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // Switch to Standard smooth mode (`w.start()`) for P1 E2E role-label assertions!
    d.ok(
        "v2.project.update",
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    )
    .await;
    d.stop().await;
    let mut d = w.start().await;

    // ------------------------------------------------------------------ P1 ①: `编码模型=@missing，审查模型=@astra`
    let attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal, blocked_role) in [
        ("code_model_eq", "编码模型=@missing，审查模型=@astra", "implementer"),
        ("code_model_colon", "编码模型:@missing，审查模型:@astra", "implementer"),
        ("impl_eq", "impl=@missing; verifier=@astra", "implementer"),
        ("verifier_missing", "impl @neon, verifier @missing", "reviewer"),
    ] {
        let c = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(c["preflight_ok"], false, "P1 ({label}): create MUST block preflight: {c}");
        assert_eq!(c["team"]["status"], "awaiting_auth", "P1 ({label}): MUST enter awaiting_auth: {c}");
        assert!(
            c["workers"].as_array().is_some_and(|w| w.is_empty()),
            "P1 ({label}): MUST dispatch zero workers: {c}"
        );
        assert!(
            c["team"]["role_bindings"].get(blocked_role).is_none(),
            "P1 ({label}): MUST NOT silently bind default {blocked_role}: {c}"
        );
        assert!(
            c["team"]["unresolved_roles"]
                .as_array()
                .is_some_and(|u| u.iter().any(|slot| slot["role"] == blocked_role
                    && slot["token"].as_str().is_some_and(|t| t.contains("@missing")))),
            "P1 ({label}): unresolved_roles must contain ({blocked_role}, @missing): {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(res["preflight_ok"], false, "P1 ({label}): empty resume MUST stay blocked: {res}");
        assert_eq!(
            res["team"]["status"], "awaiting_auth",
            "P1 ({label}): empty resume MUST stay awaiting_auth"
        );
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "P1 ({label}): ZERO executions allowed!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after, attempts_before,
        "P1 ①: unresolved role-label goals MUST cause ZERO M1 engine attempts!"
    );

    // ------------------------------------------------------------------ P1 ②: `implementer @neon, verifier @astra`
    let c_ver = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "implementer @neon, verifier @astra",
                "features": [{ "feature_id": "f-r12-ver", "title": "Verifier role" }]
            }),
        )
        .await;
    assert_eq!(c_ver["preflight_ok"], true, "P1 ②: must pass preflight: {c_ver}");
    assert_eq!(c_ver["team"]["role_bindings"]["implementer"]["model"], "gemini-4-neon-high");
    assert_eq!(c_ver["team"]["role_bindings"]["reviewer"]["model"], "gpt-6.3-astra");
    let tid_ver = c_ver["team"]["team_id"].as_str().unwrap().to_owned();
    let done_ver = d.wait_team_status(&tid_ver, &["awaiting_integration"]).await;
    let workers_ver = done_ver["workers"].as_array().unwrap();
    assert!(
        workers_ver.iter().any(|wk| wk["role"] == "reviewer" && wk["model"] == "gpt-6.3-astra"),
        "P1 ②: MUST actually spawn and run reviewer worker (gpt-6.3-astra), got: {workers_ver:?}"
    );
    d.ok("v2.team.cancel", json!({ "team_id": tid_ver })).await;

    // ------------------------------------------------------------------ P1 ③: `impl @astra; reviewer @neon`
    let c_impl = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "impl @astra; reviewer @neon",
                "features": [{ "feature_id": "f-r12-impl", "title": "Impl Astra" }]
            }),
        )
        .await;
    assert_eq!(c_impl["preflight_ok"], true, "P1 ③: must pass preflight: {c_impl}");
    assert_eq!(
        c_impl["team"]["role_bindings"]["implementer"]["model"], "gpt-6.3-astra",
        "P1 ③: `impl @astra` MUST bind implementer to Astra (NEVER default Neon!): {c_impl}"
    );
    assert_eq!(c_impl["team"]["role_bindings"]["reviewer"]["model"], "gemini-4-neon-high");
    let tid_impl = c_impl["team"]["team_id"].as_str().unwrap().to_owned();
    let done_impl = d.wait_team_status(&tid_impl, &["awaiting_integration"]).await;
    let workers_impl = done_impl["workers"].as_array().unwrap();
    assert!(
        workers_impl.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == "gpt-6.3-astra"),
        "P1 ③: implementer worker MUST run with Astra, got: {workers_impl:?}"
    );
    assert!(
        workers_impl.iter().any(|wk| wk["role"] == "reviewer" && wk["model"] == "gemini-4-neon-high"),
        "P1 ③: reviewer worker MUST run with Neon, got: {workers_impl:?}"
    );
    d.ok("v2.team.cancel", json!({ "team_id": tid_impl })).await;

    d.stop().await;
}

/// Round-13 regression test covering BOTH remaining NL parser P1s end-to-end via real RPC + Workers:
/// - P1 #1: English role verbs followed by a sentence-final period (`review.`, `implement.`) MUST
///   behave identically to the unpunctuated forms for BOTH known and unknown models, while keeping
///   `review.v2`, paths, and dotted custom aliases protected.
/// - P1 #2: Symmetric known/unknown slot extraction across bare role assignments
///   (`编码模型=missing，审查模型=astra`), dotted explicit model slots
///   (`编码模型=@missing.go，审查模型=@astra`), and `as <Label>` phrases
///   (`use @missing as implementer, verifier @astra`), verified on `create`, empty `v2.team.resume`,
///   zero M1 attempts, AND final spawned `workers`!
#[tokio::test(flavor = "multi_thread")]
async fn round13_sentence_period_role_verbs_and_symmetric_slot_parsing() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    // ------------------------------------------------------------------ P1 #1 & #2: Known pairs (with & without period)
    for (label, goal, exp_impl_model, exp_rev_model) in [
        (
            "to_review_no_dot",
            "implementer @neon; use @astra to review",
            "gemini-4-neon-high",
            Some("gpt-6.3-astra"),
        ),
        (
            "to_review_with_dot",
            "implementer @neon; use @astra to review.",
            "gemini-4-neon-high",
            Some("gpt-6.3-astra"),
        ),
        ("to_impl_no_dot", "use @astra to implement", "gpt-6.3-astra", None),
        ("to_impl_with_dot", "use @astra to implement.", "gpt-6.3-astra", None),
        (
            "as_impl_known",
            "use @astra as implementer, verifier @neon",
            "gpt-6.3-astra",
            Some("gemini-4-neon-high"),
        ),
        ("zh_eq_known", "编码模型=astra，审查模型=neon", "gpt-6.3-astra", Some("gemini-4-neon-high")),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r13-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "known ({label}): must pass preflight: {c}");
        assert_eq!(
            c["team"]["role_bindings"]["implementer"]["model"], exp_impl_model,
            "known ({label}): implementer binding mismatch: {c}"
        );
        if let Some(rm) = exp_rev_model {
            assert_eq!(
                c["team"]["role_bindings"]["reviewer"]["model"], rm,
                "known ({label}): reviewer binding mismatch: {c}"
            );
        }
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        let workers = done["workers"].as_array().unwrap();
        assert!(
            workers.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == exp_impl_model),
            "known ({label}): actual implementer worker MUST use {exp_impl_model}, got: {workers:?}"
        );
        if let Some(rm) = exp_rev_model {
            assert!(
                workers.iter().any(|wk| wk["role"] == "reviewer" && wk["model"] == rm),
                "known ({label}): actual reviewer worker MUST be spawned with {rm}, got: {workers:?}"
            );
        }
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // ------------------------------------------------------------------ P1 #1 & #2: Unknown slots MUST block (create + empty resume, 0 attempts!)
    let attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal, blocked_role, expected_tok) in [
        ("to_review_missing_no_dot", "implementer @neon; use @missing to review", "reviewer", "@missing"),
        ("to_review_missing_dot", "implementer @neon; use @missing to review.", "reviewer", "@missing"),
        ("to_impl_missing_no_dot", "use @missing to implement", "implementer", "@missing"),
        ("to_impl_missing_dot", "use @missing to implement.", "implementer", "@missing"),
        ("zh_eq_bare_missing", "编码模型=missing，审查模型=astra", "implementer", "missing"),
        ("zh_eq_dot_go_missing", "编码模型=@missing.go，审查模型=@astra", "implementer", "@missing.go"),
        ("as_impl_missing", "use @missing as implementer, verifier @astra", "implementer", "@missing"),
        ("as_impl_missing_dot", "use @missing as implementer, verifier @astra.", "implementer", "@missing"),
        ("bare_as_impl_missing", "@missing as implementer, verifier @astra", "implementer", "@missing"),
    ] {
        let c = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(c["preflight_ok"], false, "unknown ({label}): create MUST block preflight: {c}");
        assert_eq!(c["team"]["status"], "awaiting_auth", "unknown ({label}): MUST enter awaiting_auth: {c}");
        assert!(
            c["workers"].as_array().is_some_and(|w| w.is_empty()),
            "unknown ({label}): MUST dispatch ZERO workers: {c}"
        );
        assert!(
            c["team"]["role_bindings"].get(blocked_role).is_none(),
            "unknown ({label}): MUST NOT silently bind default {blocked_role}: {c}"
        );
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.iter().any(|slot| {
                slot["role"] == blocked_role
                    && slot["token"].as_str().is_some_and(|t| t.contains(expected_tok))
            })),
            "unknown ({label}): unresolved_roles must contain ({blocked_role}, {expected_tok}): {c}"
        );

        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(res["preflight_ok"], false, "unknown ({label}): empty resume MUST stay blocked: {res}");
        assert_eq!(
            res["team"]["status"], "awaiting_auth",
            "unknown ({label}): empty resume MUST stay awaiting_auth: {res}"
        );
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "unknown ({label}): ZERO executions allowed!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after, attempts_before,
        "Round-13 unknown slots MUST cause ZERO M1 engine attempts across create + empty resume!"
    );

    // Ordinary prose file references (`@src/lib.rs`, `@main.go`) MUST still pass cleanly!
    let c_files = d
        .ok(
            "v2.team.create",
            json!({
                "project_id": "proj-default",
                "goal": "用neon实现 @src/lib.rs 和 @main.go，用astra审查",
                "features": [{ "feature_id": "f-r13-files", "title": "Prose file refs" }]
            }),
        )
        .await;
    assert_eq!(c_files["preflight_ok"], true, "prose file refs must not trigger unresolved: {c_files}");
    let tid_files = c_files["team"]["team_id"].as_str().unwrap().to_owned();
    let _ = d.wait_team_status(&tid_files, &["awaiting_integration"]).await;
    d.ok("v2.team.cancel", json!({ "team_id": tid_files })).await;

    d.stop().await;
}

/// Round-14 regression test covering BOTH remaining P1s + P2 end-to-end via real RPC + Workers:
/// - P1 #1: Bare post-positioned `as <Role>` without `use` or `@` (`missing as implementer, verifier astra`,
///   `missing.go as implementer, verifier astra`) MUST block in `awaiting_auth` with ZERO workers /
///   ZERO M1 attempts across both `create` AND empty `v2.team.resume`, symmetric with known
///   `astra as implementer, verifier neon`.
/// - P1 #2: Explicit assignment RHS (`编码模型=code，审查模型=astra`, `编码模型=build，审查模型=astra`,
///   `implementer: code, reviewer: astra`, `编码模型=，审查模型=astra`) MUST NEVER drop stop-word /
///   role-verb collisions or empty RHS — MUST block in `awaiting_auth` with ZERO workers / ZERO M1 attempts!
/// - P2: Ordinary technical prose `use <file/library>` (`use @astra to implement a parser that can
///   use @main.go as input`, `use @astra to implement a parser that can use SQLite`,
///   `...that can use config.toml`) MUST pass preflight cleanly with `implementer = gpt-6.3-astra`
///   and ZERO false unresolved slots, while `use @missing.go as implementer, verifier @astra` STILL blocks!
#[tokio::test(flavor = "multi_thread")]
async fn round14_bare_post_as_explicit_rhs_and_prose_use_guard() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    // ------------------------------------------------------------------ P1 #1 & #2: Blocked unknown/empty slots (ZERO workers & attempts!)
    let attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal, expected_tok) in [
        ("bare_as_missing", "missing as implementer, verifier astra", "missing"),
        ("bare_as_missing_go", "missing.go as implementer, verifier astra", "missing.go"),
        ("eq_code", "编码模型=code，审查模型=astra", "code"),
        ("eq_build", "编码模型=build，审查模型=astra", "build"),
        ("colon_code", "implementer: code, reviewer: astra", "code"),
        ("eq_empty_rhs", "编码模型=，审查模型=astra", "<missing>"),
        ("use_missing_go_as_impl", "use @missing.go as implementer, verifier @astra", "@missing.go"),
    ] {
        let c = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(c["preflight_ok"], false, "R14 blocked ({label}): create MUST block preflight: {c}");
        assert_eq!(
            c["team"]["status"], "awaiting_auth",
            "R14 blocked ({label}): MUST enter awaiting_auth: {c}"
        );
        assert!(
            c["workers"].as_array().is_some_and(|w| w.is_empty()),
            "R14 blocked ({label}): MUST dispatch ZERO workers: {c}"
        );
        assert!(
            c["team"]["role_bindings"].get("implementer").is_none(),
            "R14 blocked ({label}): MUST NOT silently inject default implementer: {c}"
        );
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.iter().any(|slot| {
                slot["role"] == "implementer"
                    && slot["token"].as_str().is_some_and(|t| t.contains(expected_tok))
            })),
            "R14 blocked ({label}): unresolved_roles must contain (implementer, {expected_tok}): {c}"
        );

        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(
            res["preflight_ok"], false,
            "R14 blocked ({label}): empty resume MUST stay blocked: {res}"
        );
        assert_eq!(
            res["team"]["status"], "awaiting_auth",
            "R14 blocked ({label}): empty resume MUST stay awaiting_auth: {res}"
        );
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "R14 blocked ({label}): ZERO executions allowed!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after, attempts_before,
        "R14 blocked cases MUST cause ZERO M1 engine attempts across create + empty resume!"
    );

    // ------------------------------------------------------------------ Positive contrasts (P1 #1 known + P2 prose `use`)
    for (label, goal, exp_impl, exp_rev) in [
        ("bare_as_known", "astra as implementer, verifier neon", "gpt-6.3-astra", Some("gemini-4-neon-high")),
        (
            "prose_use_main_go_input",
            "use @astra to implement a parser that can use @main.go as input",
            "gpt-6.3-astra",
            None,
        ),
        ("prose_use_sqlite", "use @astra to implement a parser that can use SQLite", "gpt-6.3-astra", None),
        (
            "prose_use_config_toml",
            "use @astra to implement a CLI that can use config.toml",
            "gpt-6.3-astra",
            None,
        ),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r14-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "R14 positive ({label}): MUST pass preflight: {c}");
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.is_empty()),
            "R14 positive ({label}): MUST have zero unresolved roles: {c}"
        );
        assert_eq!(
            c["team"]["role_bindings"]["implementer"]["model"], exp_impl,
            "R14 positive ({label}): implementer must bind to {exp_impl}: {c}"
        );
        if let Some(rm) = exp_rev {
            assert_eq!(c["team"]["role_bindings"]["reviewer"]["model"], rm);
        }
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        let workers = done["workers"].as_array().unwrap();
        assert!(
            workers.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == exp_impl),
            "R14 positive ({label}): actual implementer worker MUST use {exp_impl}, got: {workers:?}"
        );
        if let Some(rm) = exp_rev {
            assert!(
                workers.iter().any(|wk| wk["role"] == "reviewer" && wk["model"] == rm),
                "R14 positive ({label}): actual reviewer worker MUST use {rm}, got: {workers:?}"
            );
        }
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    d.stop().await;
}

/// Round-15 regression test covering the unified single-pass slot-first parser end-to-end:
/// - P1 #1: `use @astra for implementation, use @neon for review` AND single-role
///   `use @astra for implementation` bind Astra (NEVER default Neon!) on actual spawned workers,
///   symmetric with unregistered `@missing` blocking in `awaiting_auth`.
/// - P1 #2: `build as implementer, verifier astra`, `use build as implementer, verifier astra`,
///   `@build as implementer, verifier astra`, `use @build as implementer, verifier astra` block
///   with ZERO workers/attempts BEFORE registering `build` (create + empty resume), and bind Astra
///   on actual workers AFTER registering `build -> Astra`!
/// - P2: Registering `sqlite -> Astra` and `main.go -> Astra` MUST NOT cause false
///   `ERR_AMBIGUOUS_ROLE_BINDING` or hijack `use @neon to implement a parser that can use SQLite`,
///   `use @neon to implement a parser that can use @main.go as input`, or
///   `implement a parser that can use SQLite`!
#[tokio::test(flavor = "multi_thread")]
async fn round15_for_implementation_build_as_role_and_registered_prose_use() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    // ------------------------------------------------------------------ P1 #1: `for implementation` (registered dual + single)
    for (label, goal, exp_impl, exp_rev) in [
        (
            "for_impl_dual",
            "use @astra for implementation, use @neon for review",
            "gpt-6.3-astra",
            Some("gemini-4-neon-high"),
        ),
        ("for_impl_single", "use @astra for implementation", "gpt-6.3-astra", None),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r15-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "P1 #1 ({label}): must pass preflight: {c}");
        assert_eq!(c["team"]["role_bindings"]["implementer"]["model"], exp_impl);
        if let Some(rm) = exp_rev {
            assert_eq!(c["team"]["role_bindings"]["reviewer"]["model"], rm);
        }
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        let workers = done["workers"].as_array().unwrap();
        assert!(
            workers.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == exp_impl),
            "P1 #1 ({label}): actual implementer worker MUST use {exp_impl}, got: {workers:?}"
        );
        if let Some(rm) = exp_rev {
            assert!(
                workers.iter().any(|wk| wk["role"] == "reviewer" && wk["model"] == rm),
                "P1 #1 ({label}): actual reviewer worker MUST use {rm}, got: {workers:?}"
            );
        }
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // ------------------------------------------------------------------ P1 #1/#2: Unregistered `for implementation` & `build as implementer`
    let attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal, expected_tok) in [
        ("for_impl_missing", "use @missing for implementation, use @astra for review", "@missing"),
        ("build_bare_as", "build as implementer, verifier astra", "build"),
        ("build_use_bare_as", "use build as implementer, verifier astra", "build"),
        ("build_at_as", "@build as implementer, verifier astra", "@build"),
        ("build_use_at_as", "use @build as implementer, verifier astra", "@build"),
    ] {
        let c = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(c["preflight_ok"], false, "R15 blocked ({label}): create MUST block: {c}");
        assert_eq!(c["team"]["status"], "awaiting_auth", "R15 blocked ({label}): MUST await auth: {c}");
        assert!(c["workers"].as_array().is_some_and(|w| w.is_empty()));
        assert!(c["team"]["role_bindings"].get("implementer").is_none());
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.iter().any(|slot| {
                slot["role"] == "implementer"
                    && slot["token"].as_str().is_some_and(|t| t.contains(expected_tok))
            })),
            "R15 blocked ({label}): expected (implementer, {expected_tok}) in {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(res["preflight_ok"], false, "R15 blocked ({label}): empty resume MUST stay blocked");
        assert_eq!(res["team"]["status"], "awaiting_auth");
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "R15 blocked ({label}): ZERO executions allowed!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after, attempts_before,
        "R15 unregistered slots MUST cause ZERO M1 attempts across create + empty resume!"
    );

    // Register `build -> Astra` and verify ALL 4 `build` variants now bind Astra cleanly!
    d.ok(
        "v2.aliases.set",
        json!({ "alias": "build", "harness": "codex", "model_id": "gpt-6.3-astra", "effort": "high" }),
    )
    .await;
    for (label, goal) in [
        ("build_reg_bare", "build as implementer, verifier neon"),
        ("build_reg_use_bare", "use build as implementer, verifier neon"),
        ("build_reg_at", "@build as implementer, verifier neon"),
        ("build_reg_use_at", "use @build as implementer, verifier neon"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r15-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "R15 build reg ({label}): must pass: {c}");
        assert_eq!(c["team"]["role_bindings"]["implementer"]["model"], "gpt-6.3-astra");
        assert_eq!(c["team"]["role_bindings"]["reviewer"]["model"], "gemini-4-neon-high");
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        let workers = done["workers"].as_array().unwrap();
        assert!(
            workers.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == "gpt-6.3-astra"),
            "R15 build reg ({label}): actual implementer worker must be Astra, got: {workers:?}"
        );
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // ------------------------------------------------------------------ P2: Registered `sqlite` & `main.go` aliases MUST NOT hijack prose `use`!
    d.ok(
        "v2.aliases.set",
        json!({ "alias": "sqlite", "harness": "codex", "model_id": "gpt-6.3-astra", "effort": "high" }),
    )
    .await;
    d.ok(
        "v2.aliases.set",
        json!({ "alias": "main.go", "harness": "codex", "model_id": "gpt-6.3-astra", "effort": "high" }),
    )
    .await;
    for (label, goal) in [
        ("reg_sqlite_with_neon", "use @neon to implement a parser that can use SQLite"),
        ("reg_maingo_with_neon", "use @neon to implement a parser that can use @main.go as input"),
        ("reg_sqlite_default_impl", "implement a parser that can use SQLite"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r15-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "R15 P2 ({label}): prose use MUST NOT fail/ambiguity: {c}");
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.is_empty()),
            "R15 P2 ({label}): must have zero unresolved roles: {c}"
        );
        assert_eq!(
            c["team"]["role_bindings"]["implementer"]["model"], "gemini-4-neon-high",
            "R15 P2 ({label}): registered sqlite/main.go alias MUST NOT hijack implementer to Astra: {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        let workers = done["workers"].as_array().unwrap();
        assert!(
            workers.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == "gemini-4-neon-high"),
            "R15 P2 ({label}): actual implementer worker MUST be Neon, got: {workers:?}"
        );
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    d.stop().await;
}

/// Round-16 regression test covering subject-position agents with auxiliaries & modifiers:
/// - P1: `"@astra will implement the feature; verifier @neon"` and `"@astra独立实现，@neon审查"`
///   MUST bind Astra as actual implementer worker (NEVER default Neon!), while
///   `"@missing will implement the feature; verifier @neon"`, `"@missing独立实现，@neon审查"`, and
///   `"@missing handles the feature; verifier @neon"` MUST block in `awaiting_auth` with ZERO
///   workers / ZERO executions / ZERO M1 attempts on BOTH `v2.team.create` AND empty `v2.team.resume`!
/// - P2: Exact doc phrase `"Neon 实现 + Astra 逐项审查"` (`docs/dev-plan-v0.2.md:31`) MUST resolve
///   `implementer = gemini-4-neon-high` AND `reviewer = gpt-6.3-astra` and actually run Astra as
///   Reviewer worker!
#[tokio::test(flavor = "multi_thread")]
async fn round16_subject_auxiliaries_modifiers_and_doc_standard_phrase() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    // ------------------------------------------------------------------ P1 (known) & P2 (doc phrase)
    for (label, goal, exp_impl, exp_rev) in [
        (
            "en_will_impl",
            "@astra will implement the feature; verifier @neon",
            "gpt-6.3-astra",
            "gemini-4-neon-high",
        ),
        ("zh_mod_impl", "@astra独立实现，@neon审查", "gpt-6.3-astra", "gemini-4-neon-high"),
        ("doc_phrase", "Neon 实现 + Astra 逐项审查", "gemini-4-neon-high", "gpt-6.3-astra"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r16-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "R16 known ({label}): must pass preflight: {c}");
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.is_empty()),
            "R16 known ({label}): must have zero unresolved roles: {c}"
        );
        assert_eq!(
            c["team"]["role_bindings"]["implementer"]["model"], exp_impl,
            "R16 known ({label}): implementer binding mismatch: {c}"
        );
        assert_eq!(
            c["team"]["role_bindings"]["reviewer"]["model"], exp_rev,
            "R16 known ({label}): reviewer binding mismatch: {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        let workers = done["workers"].as_array().unwrap();
        assert!(
            workers.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == exp_impl),
            "R16 known ({label}): actual implementer worker MUST be {exp_impl}, got: {workers:?}"
        );
        assert!(
            workers.iter().any(|wk| wk["role"] == "reviewer" && wk["model"] == exp_rev),
            "R16 known ({label}): actual reviewer worker MUST be {exp_rev}, got: {workers:?}"
        );
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // ------------------------------------------------------------------ P1 (unknown subject with auxiliary/modifier -> ZERO dispatch!)
    let attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal) in [
        ("en_will_missing", "@missing will implement the feature; verifier @neon"),
        ("zh_mod_missing", "@missing独立实现，@neon审查"),
        ("en_unmapped_verb_missing", "@missing handles the feature; verifier @neon"),
    ] {
        let c = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(c["preflight_ok"], false, "R16 unknown ({label}): create MUST block preflight: {c}");
        assert_eq!(c["team"]["status"], "awaiting_auth", "R16 unknown ({label}): MUST await auth: {c}");
        assert!(c["workers"].as_array().is_some_and(|w| w.is_empty()));
        assert!(
            c["team"]["role_bindings"].get("implementer").is_none(),
            "R16 unknown ({label}): MUST NOT silently inject default implementer: {c}"
        );
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.iter().any(|slot| {
                slot["role"] == "implementer"
                    && slot["token"].as_str().is_some_and(|t| t.contains("@missing"))
            })),
            "R16 unknown ({label}): expected (implementer, @missing) in {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(res["preflight_ok"], false, "R16 unknown ({label}): empty resume MUST stay blocked");
        assert_eq!(res["team"]["status"], "awaiting_auth");
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "R16 unknown ({label}): ZERO executions allowed!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after, attempts_before,
        "R16 unknown subject slots MUST cause ZERO M1 attempts across create + empty resume!"
    );

    d.stop().await;
}

/// Round-17 regression test covering `use <X>` with English adverbs, mixed-language verbs,
/// bare vs `@` symmetry, before/after alias registration, and prose `use SQLite`/`use @main.go` guards:
/// - Known bare & `@` (`use astra to independently implement...`, `use @astra to independently implement...`,
///   `use astra 实现，@neon审查`, `use @astra 实现，@neon审查`) MUST dispatch actual Astra Implementer!
/// - Unknown bare & `@` (`use @missing to independently implement...`, `use missing to independently implement...`,
///   `use @missing 实现，@neon审查`, `use missing 实现，@neon审查`, plus unregistered `build` variants)
///   MUST block in `awaiting_auth` with ZERO workers / ZERO executions / ZERO M1 attempts on BOTH
///   `v2.team.create` AND empty `v2.team.resume`!
/// - Registering `build -> Astra` makes BOTH `use build to independently implement...` and
///   `use @build 实现，@neon审查` dispatch actual Astra Implementer!
/// - Registering `sqlite -> Astra` and `main.go -> Astra` MUST NEVER hijack prose `use SQLite` /
///   `use @main.go as input` / `use SQLite to store data`!
#[tokio::test(flavor = "multi_thread")]
async fn round17_use_adverbs_mixed_language_registration_and_prose_guard() {
    let w = World::new();
    write_verify_json(&w.alpha, "true");
    let mut d = w.start().await;
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let m1_db = find_db(&w.dir().join("state"), "m1.db");

    // ------------------------------------------------------------------ 1. Known bare & `@` -> actual Astra!
    for (label, goal) in [
        ("en_adv_bare_astra", "use astra to independently implement the feature; verifier @neon"),
        ("en_adv_at_astra", "use @astra to independently implement the feature; verifier @neon"),
        ("mixed_bare_astra", "use astra 实现，@neon审查"),
        ("mixed_at_astra", "use @astra 实现，@neon审查"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r17-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "R17 known ({label}): must pass preflight: {c}");
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.is_empty()),
            "R17 known ({label}): zero unresolved expected: {c}"
        );
        assert_eq!(
            c["team"]["role_bindings"]["implementer"]["model"], "gpt-6.3-astra",
            "R17 known ({label}): implementer MUST be Astra: {c}"
        );
        assert_eq!(
            c["team"]["role_bindings"]["reviewer"]["model"], "gemini-4-neon-high",
            "R17 known ({label}): reviewer MUST be Neon: {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        let workers = done["workers"].as_array().unwrap();
        assert!(
            workers.iter().any(|wk| wk["role"] == "implementer" && wk["model"] == "gpt-6.3-astra"),
            "R17 known ({label}): actual implementer worker MUST be Astra, got: {workers:?}"
        );
        assert!(
            workers.iter().any(|wk| wk["role"] == "reviewer" && wk["model"] == "gemini-4-neon-high"),
            "R17 known ({label}): actual reviewer worker MUST be Neon, got: {workers:?}"
        );
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // ------------------------------------------------------------------ 2. Unknown bare & `@` + unreg `build` -> ZERO dispatch!
    let attempts_before: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    for (label, goal, expected_tok) in [
        (
            "en_adv_at_missing",
            "use @missing to independently implement the feature; verifier @neon",
            "@missing",
        ),
        (
            "en_adv_bare_missing",
            "use missing to independently implement the feature; verifier @neon",
            "missing",
        ),
        ("mixed_at_missing", "use @missing 实现，@neon审查", "@missing"),
        ("mixed_bare_missing", "use missing 实现，@neon审查", "missing"),
        ("mixed_mod_at_missing", "use @missing 独立实现，@neon 逐项审查", "@missing"),
        ("en_adv_unreg_build", "use build to independently implement the feature; verifier @neon", "build"),
        ("mixed_unreg_at_build", "use @build 实现，@neon审查", "@build"),
    ] {
        let c = d.ok("v2.team.create", json!({ "project_id": "proj-default", "goal": goal })).await;
        assert_eq!(c["preflight_ok"], false, "R17 unknown ({label}): create MUST block: {c}");
        assert_eq!(c["team"]["status"], "awaiting_auth", "R17 unknown ({label}): MUST await auth: {c}");
        assert!(c["workers"].as_array().is_some_and(|w| w.is_empty()));
        assert!(
            c["team"]["role_bindings"].get("implementer").is_none(),
            "R17 unknown ({label}): MUST NOT silently inject default implementer: {c}"
        );
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.iter().any(|slot| {
                slot["role"] == "implementer" && slot["token"].as_str() == Some(expected_tok)
            })),
            "R17 unknown ({label}): expected (implementer, {expected_tok}) in {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let res = d.ok("v2.team.resume", json!({ "team_id": tid })).await;
        assert_eq!(res["preflight_ok"], false, "R17 unknown ({label}): empty resume MUST stay blocked");
        assert_eq!(res["team"]["status"], "awaiting_auth");
        let exec_cnt: i64 = {
            let tc = rusqlite::Connection::open(&teams_db).unwrap();
            tc.query_row("SELECT COUNT(*) FROM team_executions WHERE team_id = ?1", [&tid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(exec_cnt, 0, "R17 unknown ({label}): ZERO executions allowed!");
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }
    let attempts_after: i64 = {
        let m1c = rusqlite::Connection::open(&m1_db).unwrap();
        m1c.query_row("SELECT COUNT(*) FROM m1_attempt", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(
        attempts_after, attempts_before,
        "R17 unknown `use` adverb/mixed-language slots MUST cause ZERO M1 attempts!"
    );

    // ------------------------------------------------------------------ 3. Register `build -> Astra` -> actual Astra!
    d.ok(
        "v2.aliases.set",
        json!({ "alias": "build", "harness": "codex", "model_id": "gpt-6.3-astra", "effort": "high" }),
    )
    .await;
    for (label, goal) in [
        ("en_adv_reg_build", "use build to independently implement the feature; verifier @neon"),
        ("mixed_reg_at_build", "use @build 实现，@neon审查"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r17-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "R17 reg ({label}): must pass preflight: {c}");
        assert_eq!(c["team"]["role_bindings"]["implementer"]["model"], "gpt-6.3-astra");
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        let done = d.wait_team_status(&tid, &["awaiting_integration"]).await;
        assert!(
            done["workers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|wk| wk["role"] == "implementer" && wk["model"] == "gpt-6.3-astra"),
            "R17 reg ({label}): actual implementer worker MUST be Astra: {done}"
        );
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    // ------------------------------------------------------------------ 4. Prose `use SQLite` / `use @main.go` guard!
    for alias in ["sqlite", "main.go"] {
        d.ok(
            "v2.aliases.set",
            json!({ "alias": alias, "harness": "codex", "model_id": "gpt-6.3-astra", "effort": "high" }),
        )
        .await;
    }
    for (label, goal) in [
        ("prose_use_sqlite", "use @neon to implement a parser that can use SQLite"),
        ("prose_use_maingo_input", "use @neon to implement a parser that can use @main.go as input"),
        ("prose_use_maingo_store", "use @neon to implement a parser that can use @main.go to store data"),
        ("prose_default_sqlite_store", "implement a parser that can use SQLite to store data"),
    ] {
        let c = d
            .ok(
                "v2.team.create",
                json!({
                    "project_id": "proj-default",
                    "goal": goal,
                    "features": [{ "feature_id": format!("f-r17-{label}"), "title": label }]
                }),
            )
            .await;
        assert_eq!(c["preflight_ok"], true, "R17 prose ({label}): MUST NOT falsely block: {c}");
        assert!(
            c["team"]["unresolved_roles"].as_array().is_some_and(|u| u.is_empty()),
            "R17 prose ({label}): zero unresolved expected: {c}"
        );
        assert_eq!(
            c["team"]["role_bindings"]["implementer"]["model"], "gemini-4-neon-high",
            "R17 prose ({label}): registered sqlite/main.go MUST NOT hijack implementer: {c}"
        );
        let tid = c["team"]["team_id"].as_str().unwrap().to_owned();
        d.ok("v2.team.cancel", json!({ "team_id": tid })).await;
    }

    d.stop().await;
}

/// On Windows a directory has a second spelling, which earlier versions have stored. These give
/// one to those here.
fn two_spellings(path: &Path) -> [String; 2] {
    let path = path.display().to_string();
    let now = path.strip_prefix(r"\\?\").unwrap_or(&path);
    [now.to_owned(), format!(r"\\?\{now}")]
}

/// Registers `branch_ref` for another team as well, under the other spelling of its repository.
fn register_twice(teams_db: &Path, branch_ref: &str, other_first: bool) {
    let conn = rusqlite::Connection::open(teams_db).unwrap();
    // There is no such team.
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF; CREATE TEMP TABLE own AS SELECT * FROM team_owned_branches",
    )
    .unwrap();
    let other = r"INSERT INTO team_owned_branches
          (repo_path, branch_ref, project_id, team_id, worker_id, expected_sha, created_at_ms)
        SELECT '\\?\' || repo_path, branch_ref, project_id, 'team-other', NULL, expected_sha, created_at_ms
        FROM own WHERE branch_ref = ?1";
    if other_first {
        conn.execute("DELETE FROM team_owned_branches WHERE branch_ref = ?1", [branch_ref]).unwrap();
        assert_eq!(conn.execute(other, [branch_ref]).unwrap(), 1);
        let own = "INSERT INTO team_owned_branches SELECT * FROM own WHERE branch_ref = ?1";
        assert_eq!(conn.execute(own, [branch_ref]).unwrap(), 1);
    } else {
        assert_eq!(conn.execute(other, [branch_ref]).unwrap(), 1);
    }
}

fn registered(teams_db: &Path, branch_ref: &str) -> Vec<String> {
    let conn = rusqlite::Connection::open(teams_db).unwrap();
    let mut found =
        conn.prepare("SELECT expected_sha FROM team_owned_branches WHERE branch_ref = ?1").unwrap();
    found.query_map([branch_ref], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
}

/// The worktree that was made last, and its branch.
fn last_worktree(state: &Path) -> Option<(PathBuf, String)> {
    let v2 = rusqlite::Connection::open(find_db(state, "workbench_v2.db")).unwrap();
    let sql = "SELECT worktree_path, team_id, worker_id FROM v2_team_worktrees ORDER BY rowid DESC LIMIT 1";
    v2.query_row(sql, [], |r| {
        let (path, team, worker): (String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        Ok((path.into(), format!("refs/heads/wovra-team/{team}/{worker}")))
    })
    .ok()
}

/// Nobody can say whose a branch is that is registered for two. Git is not to change anything
/// about it, and nothing is to be reported as done.
#[tokio::test(flavor = "multi_thread")]
async fn a_branch_registered_in_two_spellings_is_never_moved_or_removed() {
    const CONFLICT: &str = "ERR_BRANCH_OWNERSHIP_CONFLICT";
    let w = World::new();
    let state = w.dir().join("state");
    let main = git(&w.alpha, &["rev-parse", "main"]);
    for other_first in [false, true] {
        let mut d = w.start().await;
        d.state.set_team_spellings_for_test(two_spellings);
        let teams_db = find_db(&state, "teams_v2.db");
        let create = |id: &str, more: &str| {
            json!({
                "project_id": "proj-default",
                "goal": format!("用 neon 实现 {id}，用 astra 审查 {more}"),
                "features": [{ "feature_id": id, "title": id }],
                "combo_test_cmd": "true"
            })
        };
        // At this stage, as soon as there is a new worktree. Says which it was, and its branch.
        let twice_at = |d: &Running, at: &'static str, pause: bool| {
            let seen: Arc<std::sync::Mutex<Option<(PathBuf, String)>>> = Arc::default();
            let (state, teams_db, out) = (state.clone(), teams_db.clone(), Arc::clone(&seen));
            let before = last_worktree(&state);
            d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
                let mut out = out.lock().unwrap();
                if stage == at
                    && out.is_none()
                    && let Some(found) = last_worktree(&state).filter(|now| Some(now) != before.as_ref())
                {
                    register_twice(&teams_db, &found.1, other_first);
                    if pause {
                        let conn = rusqlite::Connection::open(&teams_db).unwrap();
                        conn.execute("UPDATE team_runs SET status = 'paused' WHERE status = 'running'", [])
                            .unwrap();
                    }
                    *out = Some(found);
                }
            })));
            seen
        };
        let unchanged = |(tree, branch): &(PathBuf, String), at: &str| {
            assert_eq!(git(&w.alpha, &["rev-parse", branch]), at);
            assert_eq!(git(tree, &["rev-parse", "HEAD"]), at);
            assert_eq!(git(tree, &["symbolic-ref", "HEAD"]), *branch);
            assert_eq!(git(tree, &["status", "--porcelain"]), "");
            assert_eq!(registered(&teams_db, branch), [at, at]);
        };

        // Before the result of a worker lands in its worktree.
        let seen = twice_at(&d, "after_model_completed", false);
        let team = d.ok("v2.team.create", create("land", "")).await;
        let id = team["team"]["team_id"].as_str().unwrap().to_owned();
        let failed = d.wait_team_status(&id, &["failed"]).await;
        assert!(failed["team"]["error"].as_str().unwrap().contains(CONFLICT), "{failed}");
        assert_eq!(failed["team"]["features"][0]["commit_sha"], Value::Null, "{failed}");
        unchanged(seen.lock().unwrap().as_ref().unwrap(), &main);

        // Before a worktree is used again, for what the reviewer has found.
        let seen = twice_at(&d, "after_bundle_landed", false);
        let team = d.ok("v2.team.create", create("feature-1", "SCENARIO_P1_ON_FEATURE1")).await;
        let id = team["team"]["team_id"].as_str().unwrap().to_owned();
        let failed = d.wait_team_status(&id, &["failed"]).await;
        assert!(failed["team"]["error"].as_str().unwrap().contains(CONFLICT), "{failed}");
        let first = failed["team"]["features"][0]["commit_sha"].as_str().unwrap();
        assert_ne!(first, main);
        unchanged(seen.lock().unwrap().as_ref().unwrap(), first);

        // While a worktree is made: neither undoing that nor the sweep for those without a worker
        // removes it.
        let seen = twice_at(&d, "before_bind_worker_worktree", true);
        let team = d.ok("v2.team.create", create("unbound", "")).await;
        let id = team["team"]["team_id"].as_str().unwrap().to_owned();
        d.wait_team_status(&id, &["paused"]).await;
        // It is paused before the driver is through with it.
        tokio::time::sleep(Duration::from_millis(500)).await;
        d.state.set_team_stage_hook_for_test(None);
        let unbound = seen.lock().unwrap().clone().unwrap();
        unchanged(&unbound, &main);
        d.ok("v2.team.cancel", json!({ "team_id": id })).await;
        unchanged(&unbound, &main);

        // Before it is all published, or thrown away.
        let team = d.ok("v2.team.create", create("done", "")).await;
        let id = team["team"]["team_id"].as_str().unwrap().to_owned();
        let ready = d.wait_team_status(&id, &["awaiting_integration"]).await;
        let proposal = &ready["team"]["integration_proposal"];
        let candidate = format!("refs/heads/{}", proposal["candidate_branch"].as_str().unwrap());
        register_twice(&teams_db, &candidate, other_first);
        let done = last_worktree(&state).unwrap();
        register_twice(&teams_db, &done.1, other_first);
        let head = ready["team"]["features"][0]["commit_sha"].as_str().unwrap();
        let approve = json!({
            "team_id": id,
            "candidate_sha": proposal["candidate_sha"],
            "expected_target_sha": proposal["expected_target_sha"],
            "policy_version": proposal["policy_version"],
            "test_digest": proposal["test_digest"],
        });
        let e = d.call("v2.team.approve_integration", approve).await.unwrap_err();
        assert!(e.contains(CONFLICT), "{e}");
        assert_eq!(git(&w.alpha, &["for-each-ref", "refs/heads/wovra/"]), "");
        let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
        assert_eq!(now["team"]["status"], "awaiting_integration");
        assert!(now["team"]["pending_merge"].is_null() && now["team"]["publish_receipt"].is_null());

        let implementer = |v: &Value| {
            v["workers"].as_array().unwrap().iter().find(|x| x["role"] == "implementer").unwrap().clone()
        };
        let worker = implementer(&ready)["worker_id"].clone();
        let e = d.call("v2.team.worker.discard", json!({ "worker_id": worker })).await.unwrap_err();
        assert!(e.contains(CONFLICT), "{e}");
        assert_eq!(implementer(&d.ok("v2.team.get", json!({ "team_id": id })).await), implementer(&ready));
        d.ok("v2.team.cancel", json!({ "team_id": id })).await;
        unchanged(&done, head);
        assert_eq!(git(&w.alpha, &["rev-parse", &candidate]), proposal["candidate_sha"].as_str().unwrap());
        let after = implementer(&d.ok("v2.team.get", json!({ "team_id": id })).await);
        assert_eq!(after["worktree_path"].as_str().map(PathBuf::from), Some(done.0.clone()));

        // Once it is clear whose they are, they are cleaned up as ever.
        let conn = rusqlite::Connection::open(&teams_db).unwrap();
        conn.execute("DELETE FROM team_owned_branches WHERE team_id = 'team-other'", []).unwrap();
        d.stop().await;
        let d = w.start().await;
        assert!(!unbound.0.exists());
        assert_eq!(registered(&teams_db, &unbound.1), Vec::<String>::new());
        assert_eq!(registered(&teams_db, &candidate), Vec::<String>::new());
        d.stop().await;
    }
    assert_eq!(git(&w.alpha, &["rev-parse", "main"]), main);
}

/// That Git can read a repository does not say that it is the one the user has agreed to.
#[tokio::test(flavor = "multi_thread")]
async fn a_publication_waits_until_its_repository_is_certainly_the_same_directory() {
    let w = World::new();
    let mut d = w.start().await;
    let mut ready = vec![];
    for feature in ["one", "two", "three"] {
        let create = json!({
            "project_id": "proj-default",
            "goal": format!("用 neon 实现 {feature}，用 astra 审查"),
            "features": [{ "feature_id": feature, "title": feature }],
            "combo_test_cmd": "true"
        });
        let team = d.ok("v2.team.create", create).await;
        ready.push(
            d.wait_team_status(team["team"]["team_id"].as_str().unwrap(), &["awaiting_integration"]).await,
        );
    }
    let approve = |ready: &Value| {
        let proposal = &ready["team"]["integration_proposal"];
        json!({
            "team_id": ready["team"]["team_id"],
            "candidate_sha": proposal["candidate_sha"],
            "expected_target_sha": proposal["expected_target_sha"],
            "policy_version": proposal["policy_version"],
            "test_digest": proposal["test_digest"],
        })
    };
    let first = d.ok("v2.team.approve_integration", approve(&ready[0])).await;
    let publisher = first["publisher_id"].as_str().unwrap();
    let all = ready;
    let ready = &all[1];
    let id = ready["team"]["team_id"].as_str().unwrap().to_owned();
    let proposal = &ready["team"]["integration_proposal"];
    let text = |key: &str| proposal[key].as_str().unwrap();

    // Nothing is begun.
    d.state.fail_team_repo_identity_for_test(true);
    let e = d.call("v2.team.approve_integration", approve(ready)).await.unwrap_err();
    assert!(e.contains("ERR_REPOSITORY_IDENTITY_UNPROVEN"), "{e}");
    assert!(d.ok("v2.team.get", json!({ "team_id": id })).await["team"]["pending_merge"].is_null());

    // One that Git has carried out, but that was not written down before a crash.
    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let (published, tag) = insert_synthetic_pending_merge(
        &teams_db,
        &id,
        "pub-identity-1",
        publisher,
        &fs::canonicalize(&w.alpha).unwrap().display().to_string(),
        text("expected_target_sha"),
        text("candidate_sha"),
        text("test_digest"),
        text("diff_object_sha256"),
        ready["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(&w.alpha, &["update-ref", "--create-reflog", "-m", &tag, &published, text("candidate_sha")]);
    let conn = rusqlite::Connection::open(&teams_db).unwrap();
    conn.execute("UPDATE team_runs SET status = 'awaiting_user' WHERE team_id = ?1", [&id]).unwrap();
    let reconcile = json!({ "team_id": id, "decision": "reconcile_publish" });
    for _ in 0..2 {
        let _ = d.call("v2.team.user_decision", reconcile.clone()).await;
        let frozen = d.ok("v2.team.get", json!({ "team_id": id })).await;
        assert_eq!(frozen["team"]["status"], "awaiting_user", "{frozen}");
        let why = frozen["team"]["error"].as_str().unwrap();
        assert!(why.contains("ERR_PUBLISH_BINDING_MISMATCH"), "{why}");
        assert_eq!(frozen["team"]["pending_merge"]["publish_auth_id"], "pub-identity-1");
        assert!(frozen["team"]["publish_receipt"].is_null(), "{frozen}");
        // Git has no trouble at all with it.
        assert_eq!(git(&w.alpha, &["rev-parse", &published]), text("candidate_sha"));
    }

    // It is the same one after all.
    d.state.fail_team_repo_identity_for_test(false);
    let done = d.ok("v2.team.user_decision", reconcile).await;
    assert_eq!(done["team"]["status"], "completed", "{done}");
    assert_eq!(done["team"]["publish_receipt"]["publish_auth_id"], "pub-identity-1");

    // Git cannot say whether the main worktree is clean when the daemon starts again. That can be
    // tried again without another start.
    let ready = &all[2];
    let id = ready["team"]["team_id"].as_str().unwrap().to_owned();
    let proposal = &ready["team"]["integration_proposal"];
    let text = |key: &str| proposal[key].as_str().unwrap();
    let (published, tag) = insert_synthetic_pending_merge(
        &teams_db,
        &id,
        "pub-index-1",
        publisher,
        &fs::canonicalize(&w.alpha).unwrap().display().to_string(),
        text("expected_target_sha"),
        text("candidate_sha"),
        text("test_digest"),
        text("diff_object_sha256"),
        ready["team"]["policy_version"].as_u64().unwrap(),
        true,
        "tx_attempted",
    );
    git(&w.alpha, &["update-ref", "--create-reflog", "-m", &tag, &published, text("candidate_sha")]);
    d.stop().await;
    let index = w.alpha.join(".git/index");
    let healthy = fs::read(&index).unwrap();
    fs::write(&index, "broken").unwrap();
    let mut d = w.start().await;
    let reconcile = json!({ "team_id": id, "decision": "reconcile_publish" });
    for _ in 0..2 {
        let frozen = d.ok("v2.team.get", json!({ "team_id": id })).await;
        assert_eq!(frozen["team"]["status"], "awaiting_user", "{frozen}");
        assert!(frozen["team"]["error"].as_str().unwrap().contains("ERR_GIT_READ_FAILED"), "{frozen}");
        assert_eq!(frozen["team"]["pending_merge"]["publish_auth_id"], "pub-index-1");
        assert!(frozen["team"]["publish_receipt"].is_null(), "{frozen}");
        let _ = d.call("v2.team.user_decision", reconcile.clone()).await;
    }
    fs::write(&index, healthy).unwrap();
    let done = d.ok("v2.team.user_decision", reconcile).await;
    assert_eq!(done["team"]["status"], "completed", "{done}");
    assert_eq!(done["team"]["publish_receipt"]["publish_auth_id"], "pub-index-1");
    d.stop().await;
}

/// The worktrees of `repo` whose directory begins with `prefix`.
fn worktrees(repo: &Path, prefix: &str) -> Vec<PathBuf> {
    let list = git(repo, &["worktree", "list", "--porcelain"]);
    let all = list.lines().filter_map(|l| l.strip_prefix("worktree ")).map(PathBuf::from);
    all.filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(prefix)).collect()
}

/// Being at the expected commit does not make it the expected branch.
#[tokio::test(flavor = "multi_thread")]
async fn a_worktree_that_was_changed_meanwhile_is_left_alone() {
    type Change = fn(&Path);
    const SWITCH: Change = |tree| {
        git(tree, &["switch", "-q", "-c", &format!("mine-{}", now_wall_ms())]);
    };
    const COMMIT: Change = |tree| {
        git(tree, &["commit", "-q", "--allow-empty", "-m", "mine"]);
    };
    const BREAK: Change = |tree| {
        let index = git(tree, &["rev-parse", "--path-format=absolute", "--git-path", "index"]);
        fs::write(index, "broken").unwrap();
    };
    const EDIT: Change = |tree| fs::write(tree.join("where.txt"), "mine\n").unwrap();
    const STAGE: Change = |tree| {
        fs::write(tree.join("where.txt"), "mine\n").unwrap();
        git(tree, &["add", "where.txt"]);
        fs::write(tree.join("where.txt"), "alpha\n").unwrap();
    };
    // Then Git does not remove it.
    const LOCK: Change = |tree| {
        git(tree, &["worktree", "lock", tree.to_str().unwrap()]);
    };
    let w = World::new();
    let mut d = w.start().await;
    let main = git(&w.alpha, &["rev-parse", "main"]);
    for (stage, prefix, change, error) in [
        ("after_model_completed", "wrk-", SWITCH, "ERR_WORKTREE_OWNERSHIP_MISMATCH"),
        ("after_model_completed", "wrk-", BREAK, "ERR_GIT_READ_FAILED"),
        ("before_candidate_pick", "candidate-", SWITCH, "ERR_WORKTREE_OWNERSHIP_MISMATCH"),
        ("before_candidate_pick", "candidate-", COMMIT, "ERR_WORKTREE_OWNERSHIP_MISMATCH"),
        ("before_candidate_pick", "candidate-", BREAK, "ERR_GIT_READ_FAILED"),
        ("before_candidate_removal", "candidate-", SWITCH, "ERR_WORKTREE_OWNERSHIP_MISMATCH"),
        ("before_candidate_removal", "candidate-", COMMIT, "ERR_WORKTREE_OWNERSHIP_MISMATCH"),
        ("before_candidate_removal", "candidate-", BREAK, "ERR_GIT_READ_FAILED"),
        ("before_candidate_removal", "candidate-", EDIT, "ERR_WORKTREE_DIRTY"),
        ("before_candidate_removal", "candidate-", STAGE, "ERR_WORKTREE_DIRTY"),
        ("before_candidate_removal", "candidate-", LOCK, "ERR_WORKTREE_CLEANUP_FAILED"),
        ("before_candidate_registration", "candidate-", LOCK, "not registered"),
        ("before_candidate_registration", "candidate-", EDIT, "not registered"),
    ] {
        let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
        teams.execute_batch("DROP TRIGGER IF EXISTS refuse").unwrap();
        if stage == "before_candidate_registration" {
            let refuse = "CREATE TRIGGER refuse BEFORE INSERT ON team_owned_branches
                WHEN NEW.worker_id IS NULL BEGIN SELECT RAISE(ABORT, 'not registered'); END";
            teams.execute_batch(refuse).unwrap();
        }
        type Seen = (PathBuf, String, String, String);
        let seen: Arc<std::sync::Mutex<Option<Seen>>> = Arc::default();
        let (out, repo, before) = (Arc::clone(&seen), w.alpha.clone(), worktrees(&w.alpha, prefix));
        d.state.set_team_stage_hook_for_test(Some(Arc::new(move |at: &str| {
            let mut out = out.lock().unwrap();
            let new = || worktrees(&repo, prefix).into_iter().find(|t| !before.contains(t));
            if at == stage
                && out.is_none()
                && let Some(tree) = new()
            {
                let branch = git(&tree, &["symbolic-ref", "HEAD"]);
                change(&tree);
                let refs = git(&repo, &["for-each-ref", "refs/heads"]);
                let text = fs::read_to_string(tree.join("where.txt")).unwrap();
                *out = Some((tree, branch, refs, text));
            }
        })));
        let create = json!({
            "project_id": "proj-default",
            "goal": "用 neon 实现 one，用 astra 审查",
            "features": [{ "feature_id": "one", "title": "One" }],
            "combo_test_cmd": "true"
        });
        let team = d.ok("v2.team.create", create).await;
        let id = team["team"]["team_id"].as_str().unwrap().to_owned();
        let failed = d.wait_team_status(&id, &["failed", "awaiting_integration"]).await;
        assert_eq!(failed["team"]["status"], "failed", "{stage}: {failed}");
        assert!(failed["team"]["error"].as_str().unwrap().contains(error), "{stage}: {failed}");
        assert!(failed["team"]["integration_proposal"].is_null(), "{stage}: {failed}");
        let (tree, branch, refs, text) = seen.lock().unwrap().clone().unwrap();
        // Nothing has moved since, neither the branch nor what is checked out instead of it.
        assert_eq!(fs::read_to_string(tree.join("where.txt")).unwrap(), text, "{stage}");
        assert_eq!(git(&w.alpha, &["for-each-ref", "refs/heads"]), refs, "{stage}");
        assert!(refs.contains(&branch), "{stage}");
        if error == "ERR_WORKTREE_OWNERSHIP_MISMATCH" {
            assert_eq!(git(&tree, &["status", "--porcelain"]), "", "{stage}");
        }
        if prefix == "wrk-" {
            assert_eq!(failed["team"]["features"][0]["commit_sha"], Value::Null, "{failed}");
            assert_eq!(git(&w.alpha, &["rev-parse", &branch]), main);
            assert!(!tree.join("one.txt").exists());
        }
    }
    // What a test leaves behind is no change of the candidate, unless it is to what was tested.
    // And what nobody has changed is removed if it cannot be registered, as it still is here.
    d.state.set_team_stage_hook_for_test(None);
    for (test, status, kept) in [
        ("true", "failed", 0),
        ("touch left", "awaiting_integration", 0),
        ("echo left >where.txt", "failed", 1),
    ] {
        let before = worktrees(&w.alpha, "candidate-").len();
        let create = json!({
            "project_id": "proj-default",
            "goal": "用 neon 实现 one，用 astra 审查",
            "features": [{ "feature_id": "one", "title": "One" }],
            "combo_test_cmd": test
        });
        let team = d.ok("v2.team.create", create).await;
        let id = team["team"]["team_id"].as_str().unwrap().to_owned();
        let now = d.wait_team_status(&id, &["failed", "awaiting_integration"]).await;
        assert_eq!(now["team"]["status"], status, "{now}");
        assert_eq!(worktrees(&w.alpha, "candidate-").len(), before + kept, "{test}");
        let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
        teams.execute_batch("DROP TRIGGER IF EXISTS refuse").unwrap();
    }
    d.stop().await;
}

/// An entry says that a branch is of a team. It is believed only if the team, its project and the
/// repository of that say the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_for_the_branch_of_another_project_does_not_delete_it() {
    let w = World::new();
    let mut d = w.start().await;
    let beta = d.ok("v2.project.add", json!({ "repo_path": w.beta, "name": "Beta" })).await;
    let beta = beta["project"]["project_id"].as_str().unwrap().to_owned();
    let create = json!({
        "project_id": "proj-default",
        "goal": "用 neon 实现 one，用 astra 审查",
        "features": [{ "feature_id": "one", "title": "One" }],
        "combo_test_cmd": "true"
    });
    let team = d.ok("v2.team.create", create).await;
    let id = team["team"]["team_id"].as_str().unwrap().to_owned();
    let ready = d.wait_team_status(&id, &["awaiting_integration"]).await;
    let workers = ready["workers"].as_array().unwrap();
    let reviewer = workers.iter().find(|x| x["role"] == "reviewer").unwrap()["worker_id"].as_str().unwrap();
    let implementer =
        workers.iter().find(|x| x["role"] == "implementer").unwrap()["worker_id"].as_str().unwrap();

    let teams_db = find_db(&w.dir().join("state"), "teams_v2.db");
    let of_worker = format!("refs/heads/wovra-team/{id}/{reviewer}");
    let candidate = format!("refs/heads/wovra-team/{id}/candidate");
    let entries: [(&Path, &str, &str, Option<&str>); 6] = [
        (&w.beta, &of_worker, &beta, Some(reviewer)),
        (&w.beta, &candidate, "proj-default", None),
        (&w.beta, "refs/heads/precious", &beta, None),
        (&w.alpha, "refs/heads/precious", "proj-default", None),
        (&w.alpha, "refs/heads/wovra-team/precious", "proj-default", Some(reviewer)),
        (&w.alpha, &of_worker, &beta, Some(reviewer)),
    ];
    let conn = rusqlite::Connection::open(&teams_db).unwrap();
    for (repo, branch, project, worker) in &entries {
        let sha = git(repo, &["rev-parse", "main"]);
        git(repo, &["update-ref", branch, &sha]);
        let sql = "INSERT INTO team_owned_branches
              (repo_path, branch_ref, project_id, team_id, worker_id, expected_sha, created_at_ms)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)";
        let repo = repo.display().to_string();
        conn.execute(sql, rusqlite::params![repo, branch, project, id, worker, sha]).unwrap();
    }
    let all_kept = || {
        for (repo, branch, project, _) in &entries {
            assert_eq!(git(repo, &["rev-parse", branch]), git(repo, &["rev-parse", "main"]), "{branch}");
            let sql = "SELECT project_id FROM team_owned_branches WHERE repo_path = ?1 AND branch_ref = ?2";
            let of: String =
                conn.query_row(sql, [&repo.display().to_string(), *branch], |r| r.get(0)).unwrap();
            assert_eq!(of, *project);
        }
    };
    d.ok("v2.team.cancel", json!({ "team_id": id })).await;
    all_kept();
    // What is its own has gone all the same.
    assert_eq!(git(&w.alpha, &["for-each-ref", &candidate]), "");
    assert_eq!(registered(&teams_db, &format!("refs/heads/wovra-team/{id}/{implementer}")).len(), 0);
    d.stop().await;
    for _ in 0..2 {
        w.start().await.stop().await;
        all_kept();
    }
}

/// Something that has happened, or may go on, in another thread. Nobody waits for it forever, and
/// nobody at all once the test is over, however it ended.
#[derive(Clone, Default)]
struct Signal(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl Signal {
    const LIMIT: Duration = Duration::from_secs(20);

    fn set(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }

    fn is_set(&self) -> bool {
        *self.0.0.lock().unwrap()
    }

    /// For the threads of the daemon. Whether it happened in time.
    fn hold(&self) -> bool {
        let guard = self.0.0.lock().unwrap();
        *self.0.1.wait_timeout_while(guard, Self::LIMIT, |set| !*set).unwrap().0
    }

    async fn wait(&self, what: &str) {
        let this = self.clone();
        assert!(tokio::task::spawn_blocking(move || this.hold()).await.unwrap(), "{what} did not happen");
    }
}

/// Sets a signal at the end, also of a test that fails.
struct SetOnDrop(Signal);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.set();
    }
}

/// Holds the driver when it is at `stage` for the `nth` time after `after` has been reached.
/// `exited` is when a driver has ended since it went on.
struct Held {
    there: Signal,
    go_on: SetOnDrop,
    exited: Signal,
}

fn hold_driver(d: &Running, after: Option<&'static str>, stage: &'static str, nth: usize) -> Held {
    let (there, go_on, exited) = (Signal::default(), Signal::default(), Signal::default());
    let held = Held { there: there.clone(), go_on: SetOnDrop(go_on.clone()), exited: exited.clone() };
    let count = std::sync::Mutex::new((after.is_none(), 0));
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |at: &str| {
        let is_it = {
            let mut c = count.lock().unwrap();
            if c.0 && at == stage {
                c.1 += 1;
            }
            c.0 |= Some(at) == after;
            at == stage && c.1 == nth && !there.is_set()
        };
        if is_it {
            there.set();
            go_on.hold();
        } else if at == "after_driver_exit" && go_on.is_set() {
            exited.set();
        }
    })));
    held
}

async fn create_team(d: &mut Running, goal: &str, features: &[&str], policy: &str) -> String {
    let features: Vec<Value> = features.iter().map(|f| json!({ "feature_id": f, "title": f })).collect();
    let create = json!({
        "project_id": "proj-default", "goal": goal, "features": features, "loop_policy": policy
    });
    d.ok("v2.team.create", create).await["team"]["team_id"].as_str().unwrap().to_owned()
}

async fn change_policy_twice(d: &mut Running) {
    for change in [
        json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }),
        json!({ "project_id": "proj-default", "sensitivity": "standard", "subscription_mode": "smooth_attended" }),
    ] {
        d.ok("v2.project.update", change).await;
    }
}

fn find<'a>(team: &'a Value, list: &str, key: &str, value: &str) -> &'a Value {
    let list = if list == "workers" { &team["workers"] } else { &team["team"][list] };
    list.as_array().unwrap().iter().find(|x| x[key] == value).unwrap_or_else(|| panic!("{value}: {team}"))
}

const PLAIN_GOAL: &str = "用 neon 实现 one，用 astra 审查";

/// Whoever drives a team may have been at its worktree while the policy of the project changed
/// twice. What it writes then is not to reach the team that waits for the user, nor is the older
/// policy to come back.
#[tokio::test(flavor = "multi_thread")]
async fn a_driver_that_comes_late_does_not_change_a_paused_team() {
    let w = World::new();
    let mut d = w.start().await;
    let held = hold_driver(&d, None, "after_worktree_ready", 1);
    let id = create_team(&mut d, PLAIN_GOAL, &["one"], "per_feature_review").await;
    held.there.wait("the worktree").await;
    change_policy_twice(&mut d).await;
    let paused = d.ok("v2.team.get", json!({ "team_id": id })).await;
    assert_eq!(paused["team"]["status"], "paused", "{paused}");
    held.go_on.0.set();
    held.exited.wait("the end of the driver").await;
    let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
    assert_eq!(now["team"], paused["team"]);
    let resumed = d.ok("v2.team.resume", json!({ "team_id": id })).await;
    assert_eq!(resumed["preflight_ok"], true, "{resumed}");
    d.wait_team_status(&id, &["awaiting_integration"]).await;
    d.stop().await;
}

/// The same if the team has been resumed before the driver goes on: what goes wrong for it then
/// says nothing about the team as it is now, wherever it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_driver_that_comes_late_does_not_fail_a_resumed_team() {
    let w = World::new();
    let mut d = w.start().await;
    d.state.enable_team_start_graph_tracking_for_test(true);
    for (after, stage, nth) in [
        // Of the lead and of the implementer, before a graph is claimed; before one is chosen.
        (None, "before_steer_bind", 1),
        (Some("after_worktree_ready"), "before_steer_bind", 1),
        (None, "after_worktree_ready", 1),
        (None, "before_bind_worker_worktree", 1),
        (None, "before_driver_step", 2),
    ] {
        let held = hold_driver(&d, after, stage, nth);
        let id = create_team(&mut d, PLAIN_GOAL, &["one"], "per_feature_review").await;
        held.there.wait(stage).await;
        let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
        let sql = "SELECT graph_id FROM team_graphs WHERE team_id = ?1 AND graph_id NOT IN
                     (SELECT graph_id FROM team_executions)";
        let unclaimed: Vec<String> = {
            let mut st = teams.prepare(sql).unwrap();
            st.query_map([&id], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
        };
        assert_eq!(unclaimed.len(), usize::from(stage == "before_steer_bind"), "{stage}");
        change_policy_twice(&mut d).await;
        let resumed = d.ok("v2.team.resume", json!({ "team_id": id })).await;
        assert_eq!(resumed["preflight_ok"], true, "{stage}: {resumed}");
        held.go_on.0.set();
        let done = d.wait_team_status(&id, &["awaiting_integration"]).await;
        assert_eq!(done["team"]["features"][0]["status"], "passed", "{stage}: {done}");
        for graph in unclaimed {
            assert_eq!(d.state.team_start_graph_count_for_test(&graph), 0, "{stage}");
        }
        d.ok("v2.team.cancel", json!({ "team_id": id })).await;
    }
    d.stop().await;
}

/// A worker is paused or discarded while the driver is about to give it something. It does not get
/// that, its feature stays as it was left, and the others go on.
#[tokio::test(flavor = "multi_thread")]
async fn a_worker_stopped_before_it_starts_does_not_come_back() {
    let w = World::new();
    let mut d = w.start().await;
    let two = "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER";
    let parallel = "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_PARALLEL_STRICT";
    d.state.enable_team_start_graph_tracking_for_test(true);
    for (after, stage) in [
        (None, "before_bind_worker_worktree"),
        (None, "after_worktree_ready"),
        (Some("after_worktree_ready"), "before_steer_bind"),
    ] {
        for how in ["discard", "pause", "pause and resume"] {
            let context = format!("{how} at {stage}");
            let held = hold_driver(&d, after, stage, 1);
            let id = create_team(&mut d, two, &["recover-1", "recover-2"], "per_feature_review").await;
            held.there.wait(&context).await;
            let before = d.ok("v2.team.get", json!({ "team_id": id })).await;
            let worker = find(&before, "workers", "role", "implementer")["worker_id"].clone();
            let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
            let last = "SELECT graph_id FROM team_graphs WHERE team_id = ?1 ORDER BY rowid DESC LIMIT 1";
            let graph: String = teams.query_row(last, [&id], |r| r.get(0)).unwrap();
            let method = if how == "discard" { "v2.team.worker.discard" } else { "v2.team.worker.pause" };
            d.ok(method, json!({ "worker_id": worker })).await;
            let resume = json!({ "worker_id": worker, "resume": true });
            if how == "pause and resume" {
                d.ok("v2.team.worker.pause", resume.clone()).await;
            }
            let stopped = d.ok("v2.team.get", json!({ "team_id": id })).await;
            held.go_on.0.set();
            if how == "pause" {
                held.exited.wait(&context).await;
                let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
                assert_eq!(now["team"]["status"], "running", "{context}: {now}");
                assert_eq!(now["team"]["features"], stopped["team"]["features"], "{context}");
                assert_eq!(find(&now, "workers", "role", "implementer")["status"], "paused", "{context}");
                d.ok("v2.team.worker.pause", resume).await;
            }
            let done = d.wait_team_status(&id, &["awaiting_integration"]).await;
            let one = find(&done, "features", "feature_id", "recover-1");
            assert_eq!(
                find(&done, "features", "feature_id", "recover-2")["status"],
                "passed",
                "{context}: {done}"
            );
            if how == "discard" {
                assert_eq!(one, find(&stopped, "features", "feature_id", "recover-1"), "{context}");
                assert_eq!(one["status"], "cancelled", "{context}");
                assert!(one["error"].as_str().unwrap().contains("discarded"), "{context}: {one}");
            } else {
                assert_eq!(one["status"], "passed", "{context}: {one}");
            }
            if stage == "before_steer_bind" {
                assert_eq!(d.state.team_start_graph_count_for_test(&graph), 0, "{context}");
            }
            d.ok("v2.team.cancel", json!({ "team_id": id })).await;
        }
    }

    // Those that are worked on at the same time do not even wait for it.
    let held = hold_driver(&d, None, "after_worktree_ready", 1);
    let id = create_team(&mut d, parallel, &["ps-1", "ps-2"], "parallel_and_verify").await;
    held.there.wait("a parallel worker").await;
    let team = d.ok("v2.team.get", json!({ "team_id": id })).await;
    let features = team["team"]["features"].as_array().unwrap();
    // Only the one that is held is not further than that.
    let mut other = None;
    for _ in 0..200 {
        let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
        let done = |f: &&Value| f["status"] == "reviewing";
        if let Some(f) = now["team"]["features"].as_array().unwrap().iter().find(done) {
            other = Some(f["feature_id"].clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let other = other.expect("the other feature went on");
    let one = features.iter().find(|f| f["feature_id"] != other).unwrap()["feature_id"].as_str().unwrap();
    let worker = find(&team, "workers", "feature_id", one)["worker_id"].clone();
    d.ok("v2.team.worker.discard", json!({ "worker_id": worker })).await;
    held.go_on.0.set();
    let done = d.wait_team_status(&id, &["awaiting_integration"]).await;
    assert_eq!(find(&done, "features", "feature_id", one)["status"], "cancelled", "{done}");
    d.stop().await;
}

/// A worker that is being stopped is not given anything to do, however long that takes, although
/// its team is still running and driven.
#[tokio::test(flavor = "multi_thread")]
async fn a_worker_that_is_being_stopped_is_not_dispatched_again() {
    let w = World::new();
    let mut d = w.start().await;
    for (role, slow, skipped) in [
        ("implementer", "SLOW_WORKER", "implementer_not_dispatched"),
        ("reviewer", "SLOW_REVIEWER", "reviewer_not_dispatched"),
    ] {
        // The team has something else to do when the first one is discarded.
        let goal = format!("用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER {slow}");
        for (method, stopping, then) in [
            ("v2.team.worker.pause", "after_begin_pause_stop", "paused"),
            ("v2.team.worker.discard", "after_begin_discard_stop", "discarded"),
        ] {
            let id = create_team(&mut d, &goal, &["recover-1", "recover-2"], "per_feature_review").await;
            let mut worker = None;
            for _ in 0..1000 {
                let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
                let running = |x: &&Value| x["role"] == role && x["status"] == "running";
                if let Some(x) = now["workers"].as_array().unwrap().iter().find(running) {
                    worker = Some(x["worker_id"].as_str().unwrap().to_owned());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let worker = worker.unwrap_or_else(|| panic!("no {role} is running"));
            // It stays in the middle of being stopped until the driver has been there and gone.
            let (was_skipped, in_time, dispatched) =
                (Signal::default(), Signal::default(), Signal::default());
            let (skip, ok, again) = (was_skipped.clone(), in_time.clone(), dispatched.clone());
            d.state.set_team_stage_hook_for_test(Some(Arc::new(move |stage: &str| {
                if stage == stopping && skip.hold() {
                    ok.set();
                } else if stage == skipped {
                    skip.set();
                } else if !ok.is_set()
                    && matches!(stage, "after_worktree_ready" | "before_register_team_graph")
                {
                    again.set();
                }
            })));
            d.ok(method, json!({ "worker_id": worker })).await;
            let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
            assert!(in_time.is_set(), "{method} {role}: the driver did not come: {now}");
            assert!(!dispatched.is_set(), "{method} {role}: {now}");
            assert_eq!(find(&now, "workers", "worker_id", &worker)["status"], then, "{now}");
            assert_ne!(now["team"]["status"], "failed", "{now}");
            d.state.set_team_stage_hook_for_test(None);
            let _ = d.call("v2.team.cancel", json!({ "team_id": id })).await;
        }
    }
    d.stop().await;
}

/// What is to be reviewed was discarded, or its worker paused, before the reviewer gets it. That is
/// the end of this review, but not of the team.
#[tokio::test(flavor = "multi_thread")]
async fn a_review_of_a_stopped_implementer_ends_without_the_team() {
    let w = World::new();
    let mut d = w.start().await;
    d.state.enable_team_start_graph_tracking_for_test(true);
    let goal = "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER";
    for (after, stage, nth) in [
        // After planning, implementing and the turn of the lead.
        (None, "before_driver_step", 4),
        (None, "before_reviewer_admitted", 1),
        (Some("before_reviewer_admitted"), "before_steer_bind", 1),
        (Some("before_reviewer_admitted"), "before_standard_graph_start", 1),
    ] {
        for how in ["discard", "pause", "nothing"] {
            let context = format!("{how} at {stage}");
            let held = hold_driver(&d, after, stage, nth);
            let id = create_team(&mut d, goal, &["recover-1", "recover-2"], "per_feature_review").await;
            held.there.wait(&context).await;
            let before = d.ok("v2.team.get", json!({ "team_id": id })).await;
            let one = find(&before, "features", "feature_id", "recover-1");
            assert_eq!(one["status"], "reviewing", "{context}: {before}");
            assert_eq!(before["team"]["lead_step_pending"], false, "{context}");
            let worker = one["implementer_worker_id"].clone();
            let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
            let last = "SELECT graph_id FROM team_graphs WHERE team_id = ?1 ORDER BY rowid DESC LIMIT 1";
            let graph: String = teams.query_row(last, [&id], |r| r.get(0)).unwrap();
            let has_graph = matches!(stage, "before_steer_bind" | "before_standard_graph_start");
            match how {
                "discard" => {
                    let gone = d.ok("v2.team.worker.discard", json!({ "worker_id": worker })).await;
                    assert_eq!(gone["worktree_removed"], true, "{context}: {gone}");
                }
                "pause" => {
                    d.ok("v2.team.worker.pause", json!({ "worker_id": worker })).await;
                }
                _ => {}
            }
            held.go_on.0.set();
            // Nobody has it reviewed while its worker is paused, unless that has been given already.
            if how == "pause" && stage != "before_standard_graph_start" {
                held.exited.wait(&context).await;
                let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
                assert_eq!(now["team"]["status"], "running", "{context}: {now}");
                assert_eq!(find(&now, "features", "feature_id", "recover-1")["status"], "reviewing");
                d.ok("v2.team.worker.pause", json!({ "worker_id": worker, "resume": true })).await;
            }
            let done = d.wait_team_status(&id, &["awaiting_integration"]).await;
            let one = &find(&done, "features", "feature_id", "recover-1")["status"];
            assert_eq!(one, if how == "discard" { "cancelled" } else { "passed" }, "{context}: {done}");
            assert_eq!(find(&done, "features", "feature_id", "recover-2")["status"], "passed", "{context}");
            if how == "discard" {
                let sql = "SELECT graph_id FROM team_executions
                           WHERE team_id = ?1 AND feature_id = 'recover-1' AND phase = 'review'";
                let mut st = teams.prepare(sql).unwrap();
                let reviews: Vec<String> =
                    st.query_map([&id], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
                assert_eq!(reviews.len(), usize::from(stage == "before_standard_graph_start"), "{context}");
                for graph in reviews {
                    assert_eq!(d.state.team_start_graph_count_for_test(&graph), 0, "{context}");
                }
            }
            if has_graph && (how == "discard" || (how == "pause" && stage == "before_steer_bind")) {
                assert_eq!(d.state.team_start_graph_count_for_test(&graph), 0, "{context}");
            }
            d.ok("v2.team.cancel", json!({ "team_id": id })).await;
        }
    }

    // But if nobody has stopped it, something is wrong with the team.
    let held = hold_driver(&d, None, "before_driver_step", 4);
    let id = create_team(&mut d, goal, &["recover-1", "recover-2"], "per_feature_review").await;
    held.there.wait("the review").await;
    let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
    let lose = "UPDATE team_workers SET worktree_path = NULL WHERE team_id = ?1 AND role = 'implementer'";
    assert_eq!(teams.execute(lose, [&id]).unwrap(), 1);
    held.go_on.0.set();
    let failed = d.wait_team_status(&id, &["failed", "awaiting_integration"]).await;
    let error = failed["team"]["error"].as_str().unwrap_or_default();
    assert!(error.contains("implementer worker has no worktree_path"), "{failed}");
    d.stop().await;
}

/// As long as it cannot be read whether something still holds, it is not assumed: no graph is
/// started and nothing is settled. When it can, it goes on by what is so then.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_decided_while_the_state_of_a_team_cannot_be_read() {
    let w = World::new();
    let mut d = w.start().await;
    d.state.enable_team_start_graph_tracking_for_test(true);
    for (stage, nth, how) in [
        // The graph of the implementer, after that of the lead.
        ("before_standard_graph_start", 2, "nothing"),
        ("before_standard_graph_start", 2, "pause"),
        // Whatever it does with what it has read then fails.
        ("before_driver_step", 2, "resume"),
    ] {
        let context = format!("{how} at {stage}");
        let unknown = Signal::default();
        let held = hold_driver(&d, None, stage, nth);
        let id = create_team(&mut d, PLAIN_GOAL, &["one"], "per_feature_review").await;
        held.there.wait(&context).await;
        let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
        let worker = |team: &Value| find(team, "workers", "role", "implementer")["worker_id"].clone();
        match how {
            "pause" => {
                d.ok("v2.team.worker.pause", json!({ "worker_id": worker(&now) })).await;
            }
            "resume" => {
                change_policy_twice(&mut d).await;
                d.ok("v2.team.resume", json!({ "team_id": id })).await;
            }
            _ => {}
        }
        let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
        teams.busy_timeout(Duration::from_secs(5)).unwrap();
        let state = |c: &rusqlite::Connection| -> (String, i64) {
            let sql = "SELECT status, version FROM team_runs WHERE team_id = ?1";
            c.query_row(sql, [&id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
        };
        let last = "SELECT graph_id FROM team_graphs WHERE team_id = ?1 ORDER BY rowid DESC LIMIT 1";
        let graph: String = teams.query_row(last, [&id], |r| r.get(0)).unwrap();
        let starts = d.state.team_start_graph_count_for_test(&graph);
        let before = state(&teams);
        teams.execute_batch("ALTER TABLE team_workers RENAME COLUMN stop_gen TO unreadable").unwrap();
        let (saw, exited) = (unknown.clone(), held.exited.clone());
        d.state.set_team_stage_hook_for_test(Some(Arc::new(move |at: &str| match at {
            "team_state_unknown" => saw.set(),
            "after_driver_exit" => exited.set(),
            _ => {}
        })));
        held.go_on.0.set();
        unknown.wait(&context).await;
        let (after, exited) = (state(&teams), held.exited.is_set());
        let started = d.state.team_start_graph_count_for_test(&graph);
        teams.execute_batch("ALTER TABLE team_workers RENAME COLUMN unreadable TO stop_gen").unwrap();
        assert_eq!(after, before, "{context}");
        assert_eq!((started, exited), (starts, false), "{context}");
        if how == "pause" {
            held.exited.wait(&context).await;
            assert_eq!(d.state.team_start_graph_count_for_test(&graph), 0, "{context}");
            let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
            assert_eq!(now["team"]["status"], "running", "{context}: {now}");
            d.ok("v2.team.worker.pause", json!({ "worker_id": worker(&now), "resume": true })).await;
        }
        d.wait_team_status(&id, &["awaiting_integration"]).await;
        if how == "nothing" {
            assert_eq!(d.state.team_start_graph_count_for_test(&graph), 1, "{context}");
        }
        d.state.set_team_stage_hook_for_test(None);
        d.ok("v2.team.cancel", json!({ "team_id": id })).await;
    }
    d.stop().await;
}

/// An implementer that was replaced, as its role is bound to another model, still is reviewed. But
/// not if it is being discarded when the reviewer gets its graph.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_implementer_that_is_being_discarded_is_not_reviewed() {
    let w = World::new();
    let mut d = w.start().await;
    d.state.enable_team_start_graph_tracking_for_test(true);
    let goal = "用 neon 实现 2 个 feature，用 astra 审查 SCENARIO_TWO_RECOVER";
    let held = hold_driver(&d, None, "before_driver_step", 4);
    let id = create_team(&mut d, goal, &["recover-1", "recover-2"], "per_feature_review").await;
    held.there.wait("the review").await;
    let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
    assert_eq!(find(&now, "features", "feature_id", "recover-1")["status"], "reviewing", "{now}");
    let old = find(&now, "features", "feature_id", "recover-1")["implementer_worker_id"].clone();
    let lead = find(&now, "workers", "role", "lead")["worker_id"].clone();
    d.ok("v2.team.worker.pause", json!({ "worker_id": lead })).await;
    held.go_on.0.set();
    held.exited.wait("the end of the driver").await;

    let held = hold_driver(&d, None, "before_steer_bind", 1);
    let rebind = json!({ "team_id": id, "role_bindings": { "implementer": { "alias": "astra" } } });
    let resumed = d.ok("v2.team.resume", rebind).await;
    assert_eq!(resumed["preflight_ok"], true, "{resumed}");
    held.there.wait("the graph of the review").await;
    let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
    assert_eq!(find(&now, "features", "feature_id", "recover-1")["implementer_worker_id"], old);
    assert_eq!(find(&now, "workers", "worker_id", old.as_str().unwrap())["status"], "cancelled");
    let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
    let last = "SELECT graph_id FROM team_graphs WHERE team_id = ?1 ORDER BY rowid DESC LIMIT 1";
    let graph: String = teams.query_row(last, [&id], |r| r.get(0)).unwrap();

    // The reviewer goes on in the middle of the discard, which waits until the driver is done with it.
    // It would not wait for a graph that is started, only then to fail.
    let (go_on, exited, in_time) = (held.go_on.0.clone(), Signal::default(), Signal::default());
    let (exit, ok, done) = (exited.clone(), in_time.clone(), Signal::default());
    d.state.set_team_stage_hook_for_test(Some(Arc::new(move |at: &str| match at {
        "after_begin_discard_stop" => {
            go_on.set();
            if done.hold() && exit.is_set() {
                ok.set();
            }
        }
        "after_driver_exit" => {
            exit.set();
            done.set();
        }
        "before_standard_graph_start" => done.set(),
        _ => {}
    })));
    let gone = d.ok("v2.team.worker.discard", json!({ "worker_id": old })).await;
    assert!(in_time.is_set(), "the driver was not done before the discard went on: {gone}");
    assert_eq!(gone["worktree_removed"], true, "{gone}");
    d.state.set_team_stage_hook_for_test(None);
    let done = d.wait_team_status(&id, &["awaiting_integration"]).await;
    assert_eq!(find(&done, "workers", "worker_id", old.as_str().unwrap())["status"], "discarded");
    assert_eq!(find(&done, "features", "feature_id", "recover-1")["status"], "cancelled", "{done}");
    assert_eq!(find(&done, "features", "feature_id", "recover-2")["status"], "passed", "{done}");
    assert_eq!(d.state.team_start_graph_count_for_test(&graph), 0);
    let reviews = "SELECT COUNT(*) FROM team_executions
                   WHERE team_id = ?1 AND feature_id = 'recover-1' AND phase = 'review'";
    assert_eq!(teams.query_row(reviews, [&id], |r| r.get::<_, i64>(0)).unwrap(), 0);
    d.stop().await;
}

/// A strict team whose review waits for its approval, and whose driver has ended.
async fn strict_review(d: &mut Running, how: &str) -> (String, Value, Value) {
    d.ok("v2.project.update", json!({ "project_id": "proj-default", "sensitivity": "high_sensitivity" }))
        .await;
    let goal = format!("用 astra 实现 strict-f1，用 astra 审查 SCENARIO_STRICT_SINGLE {how}");
    let id = create_team(d, &goal, &["strict-f1"], "per_feature_review").await;
    // The plan, the implementer and the turn of the lead.
    let exited = Signal::default();
    for turn in 0..3 {
        d.wait_team_status(&id, &["awaiting_approval"]).await;
        if turn == 2 {
            // The next approval is that of the review, after which the driver ends.
            let (asked, exited) = (Signal::default(), exited.clone());
            d.state.set_team_stage_hook_for_test(Some(Arc::new(move |at: &str| match at {
                "after_approval_created_before_bind" => asked.set(),
                "after_driver_exit" if asked.is_set() => exited.set(),
                _ => {}
            })));
        }
        let approval = d.pending_approvals().await.remove(0);
        d.decide_approval(&approval, true).await;
    }
    exited.wait("the end of the driver").await;
    d.state.set_team_stage_hook_for_test(None);
    let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
    assert_eq!(now["team"]["status"], "awaiting_approval", "{now}");
    assert_eq!(find(&now, "features", "feature_id", "strict-f1")["status"], "reviewing", "{now}");
    let approval = d.pending_approvals().await.remove(0);
    assert!(approval["title"].as_str().unwrap().contains("[reviewer]"), "{approval}");
    (id, now, approval)
}

/// A review that waits for its approval may be approved while the implementer is paused. Then it is
/// started, and so it is settled too, without waiting for the implementer.
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_review_is_settled_while_its_implementer_is_paused() {
    let w = World::new();
    let mut d = w.start().await;
    d.state.enable_team_start_graph_tracking_for_test(true);
    let (id, now, approval) = strict_review(&mut d, "").await;
    let worker = find(&now, "workers", "role", "implementer")["worker_id"].clone();
    d.ok("v2.team.worker.pause", json!({ "worker_id": worker })).await;
    d.decide_approval(&approval, true).await;

    let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
    let mut now = Value::Null;
    for _ in 0..400 {
        now = d.ok("v2.team.get", json!({ "team_id": id })).await;
        if find(&now, "features", "feature_id", "strict-f1")["status"] != "reviewing" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(find(&now, "features", "feature_id", "strict-f1")["status"], "passed", "{now}");
    assert_eq!(find(&now, "workers", "worker_id", worker.as_str().unwrap())["status"], "paused", "{now}");
    let sql = "SELECT graph_id, status FROM team_executions WHERE team_id = ?1 AND phase = 'review'";
    let mut st = teams.prepare(sql).unwrap();
    let reviews: Vec<(String, String)> =
        st.query_map([&id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert_eq!(reviews[0].1, "settled", "{reviews:?}");
    assert_eq!(d.state.team_start_graph_count_for_test(&reviews[0].0), 1);
    // The team goes on as well.
    d.wait_team_status(&id, &["awaiting_approval"]).await;
    let approval = d.pending_approvals().await.remove(0);
    assert!(approval["title"].as_str().unwrap().contains("[lead]"), "{approval}");
    d.stop().await;
}

/// A review that does not belong to its feature, or whose graph does not to the team, is not taken
/// for none, which would start another one, nor settled. It is left for the user.
#[tokio::test(flavor = "multi_thread")]
async fn a_review_that_belongs_to_something_else_is_left_to_the_user() {
    let w = World::new();
    let mut d = w.start().await;
    d.state.enable_team_start_graph_tracking_for_test(true);
    for (stage, how) in [
        ("before_reviewer_admitted", ""),
        ("after_review_turn", ""),
        ("after_review_turn", "SCENARIO_REVIEWER_FAILS"),
    ] {
        for wrong in [
            "UPDATE team_executions SET feature_id = 'f2' WHERE team_id = ?1 AND phase = 'review'",
            "UPDATE team_executions SET phase = 'implement' WHERE team_id = ?1 AND phase = 'review'",
            "UPDATE team_features SET active_execution_id = NULL WHERE team_id = ?1",
            "DELETE FROM team_graphs WHERE graph_id IN
               (SELECT graph_id FROM team_executions WHERE team_id = ?1 AND phase = 'review')",
            "UPDATE team_workers SET active_graph_id = 'g-other' WHERE team_id = ?1 AND role = 'reviewer'",
            "UPDATE team_executions SET status = 'reconciling' WHERE team_id = ?1 AND phase = 'review'",
            "DELETE FROM team_executions WHERE team_id = ?1 AND phase = 'review'",
        ] {
            let context = format!("{stage} {how}: {wrong}");
            let (id, _, approval) = strict_review(&mut d, how).await;
            let teams = rusqlite::Connection::open(find_db(&w.dir().join("state"), "teams_v2.db")).unwrap();
            teams.busy_timeout(Duration::from_secs(5)).unwrap();
            let review =
                "SELECT execution_id, graph_id FROM team_executions WHERE team_id = ?1 AND phase = 'review'";
            let (exec, graph): (String, String) =
                teams.query_row(review, [&id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            let count = |table: &str| -> i64 {
                let sql = format!("SELECT COUNT(*) FROM {table} WHERE team_id = ?1");
                teams.query_row(&sql, [&id], |r| r.get(0)).unwrap()
            };
            let held = hold_driver(&d, None, stage, 1);
            d.decide_approval(&approval, true).await;
            held.there.wait(&context).await;
            assert_eq!(teams.execute(wrong, [&id]).unwrap(), 1, "{context}");
            let before = (count("team_executions"), count("team_graphs"));
            held.go_on.0.set();
            held.exited.wait(&context).await;
            let now = d.ok("v2.team.get", json!({ "team_id": id })).await;
            assert_eq!(now["team"]["status"], "awaiting_user", "{context}: {now}");
            let error = now["team"]["error"].as_str().unwrap_or_default();
            assert!(error.contains("ERR_EXECUTION_OWNERSHIP_MISMATCH"), "{context}: {now}");
            let feature = find(&now, "features", "feature_id", "strict-f1");
            assert_eq!(feature["status"], "awaiting_user", "{context}: {now}");
            assert!(feature["latest_review"].is_null(), "{context}: {now}");
            let status = "SELECT status FROM team_executions WHERE execution_id = ?1";
            let status: Vec<String> = teams
                .prepare(status)
                .unwrap()
                .query_map([&exec], |r| r.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            let left =
                if wrong.starts_with("DELETE FROM team_executions") { vec![] } else { vec!["reconciling"] };
            assert_eq!(status, left, "{context}");
            assert_eq!((count("team_executions"), count("team_graphs")), before, "{context}");
            assert_eq!(d.state.team_start_graph_count_for_test(&graph), 1, "{context}");
            assert!(d.pending_approvals().await.is_empty(), "{context}");
            d.state.set_team_stage_hook_for_test(None);
            // The user can end it.
            let ended = d.ok("v2.team.cancel", json!({ "team_id": id })).await;
            assert_eq!(ended["team"]["status"], "cancelled", "{context}: {ended}");
        }
    }
    d.stop().await;
}
