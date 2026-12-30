#!/bin/sh
# Stand-in for the Antigravity CLI, used only by verify-desktop.sh (as WOVRA_AGY_BIN). It is
# signed in, has one model and a known quota. A chat message is answered with how it was
# started and what it was told.
set -eu

case "${1:-} ${2:-}" in
  "--version "*) echo "0.0.0-e2e"; exit 0 ;;
  "--help "*) echo "  --model <id>  --effort <level>"; exit 0 ;;
  "login --status") echo "Signed in as agy-e2e@wovra.invalid (Google OAuth)."; exit 0 ;;
  "models "*) echo "gemini-4-neon-high   Gemini Neon (High)"; exit 0 ;;
  "usage --json")
    echo '{"command":{"data":{"groups":[{"name":"Gemini","buckets":[{"id":"5h","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":0.67},{"id":"weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.91}]}]}}}'
    exit 0 ;;
esac

model=default
effort=default
print=
while [ $# -gt 0 ]; do
  case "$1" in
    --print) print=1 ;;
    --model) model=$2; shift ;;
    --effort) effort=$2; shift ;;
  esac
  shift
done
[ -n "$print" ] || { echo "e2e-agy: unexpected command" >&2; exit 2; }
prompt=$(cat)
case "$prompt" in
  *"[WOVRA_TEAM_ROLE="*)
    role=$(printf '%s\n' "$prompt" | sed -n 's/.*\[WOVRA_TEAM_ROLE=\([^]]*\)\].*/\1/p' | head -n 1)
    action=$(printf '%s\n' "$prompt" | sed -n 's/.*\[WOVRA_TEAM_ACTION=\([^]]*\)\].*/\1/p' | head -n 1)
    trigger=$(printf '%s\n' "$prompt" | sed -n 's/.*\[WOVRA_TEAM_TRIGGER=\([^]]*\)\].*/\1/p' | head -n 1)
    round=$(printf '%s\n' "$prompt" | sed -n 's/.*\[WOVRA_TEAM_ROUND=\([^]]*\)\].*/\1/p' | head -n 1)
    reply_agy() {
      esc=$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')
      printf '{"type":"result","status":"SUCCESS","conversation_id":"e2e-team","response":"%s"}\n' "$esc"
    }
    if [ "$role" = "lead" ]; then
      if [ "$action" = "orchestrate" ]; then
        trig_wid=$(printf '%s' "$trigger" | awk -F: '{print $3}')
        if [ -z "$trig_wid" ]; then
          trig_wid=$(printf '%s\n' "$prompt" | sed -n 's/.*"worker_id": "\([^"]*\)".*/\1/p' | head -n 1)
        fi
        reply_agy "{\"tool\":\"read_worker_report\",\"worker_id\":\"$trig_wid\"}"
        exit 0
      fi
      case "$prompt" in *E2E_TEAM_SLOW_CANCEL*) sleep 2 ;; esac
      reply_agy '{"tool":"create_team_plan","features":[{"feature_id":"feat-phase6","title":"Phase 6 协同演示功能","description":"新增 team_demo.py 并通过审查与组合测试","role":"implementer"}],"role_bindings":{},"loop_policy":"per_feature_review"}'
      exit 0
    fi
    case "$prompt" in *E2E_TEAM_SLOW_STEER*) [ "${round:-1}" = "1" ] && sleep 1 ;; esac
    steer_note="no-steer"
    case "$prompt" in *E2E_STEER_MARKER*) steer_note="with-steer" ;; esac
    cat >team_demo.py <<PYEOF
"""Phase 6 Multi-Agent Team Demo (round=${round:-1}, ${steer_note})."""

def greet(name: str) -> str:
    if not name:
        return "hello, wovra"
    return f"hello, {name}"
PYEOF
    reply_agy "Implemented feat-phase6 in team_demo.py (round=${round:-1}, ${steer_note})."
    exit 0
    ;;
esac
handoff=
case "$prompt" in *"Cross-Harness Handoff"*) handoff=" with-handoff" ;; esac
echo "{\"type\":\"result\",\"status\":\"SUCCESS\",\"conversation_id\":\"e2e\",\"response\":\"agy $model $effort$handoff\"}"
