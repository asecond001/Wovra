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
handoff=
case "$prompt" in *"Cross-Harness Handoff"*) handoff=" with-handoff" ;; esac
echo "{\"type\":\"result\",\"status\":\"SUCCESS\",\"conversation_id\":\"e2e\",\"response\":\"agy $model $effort$handoff\"}"
