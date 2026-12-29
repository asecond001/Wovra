#!/bin/sh
# Stand-in for the Codex CLI, used only by verify-desktop.sh (as WOVRA_CODEX_BIN).
# It takes the arguments wovrad passes to the real one and reports as JSONL, so a task runs
# through the whole daemon without a model, a login or the network. It can do one fixed edit,
# and answer a chat message by saying how it was started and what it was told.
set -eu

if [ "${1:-}" = "--version" ]; then
  echo "codex-cli 0.0.0-e2e"
  exit 0
fi
if [ "${1:-} ${2:-}" = "login status" ]; then
  echo "Logged in using ChatGPT"
  exit 0
fi
[ "${1:-}" = "exec" ] || { echo "e2e-codex: unexpected command: $*" >&2; exit 2; }

work=
last_message=
model=default
while [ $# -gt 0 ]; do
  case "$1" in
    -C) work=$2; shift ;;
    -o) last_message=$2; shift ;;
    -m) model=$2; shift ;;
  esac
  shift
done
prompt=$(cat)
case "$prompt" in
  *"## Message to answer now"*)
    effort=$(sed -n 's/^model_reasoning_effort = "\(.*\)"$/\1/p' "$CODEX_HOME/config.toml")
    handoff=
    case "$prompt" in *"Cross-Harness Handoff"*) handoff=" with-handoff" ;; esac
    echo '{"type":"turn.started"}'
    echo "codex $model ${effort:-default}$handoff" >"$last_message"
    echo '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}'
    exit 0
    ;;
  *double*lib.py*) ;;
  *) echo "e2e-codex: this is not the task it can do" >&2; exit 3 ;;
esac

# Leaves time to look at an attempt that has produced nothing yet.
case "$prompt" in *慢速*) sleep 4 ;; esac

echo '{"type":"thread.started","thread_id":"e2e"}'
echo '{"type":"turn.started"}'
printf '\ndef double(x):\n    return x * 2\n' >>"$work/lib.py"
echo '{"type":"item.completed","item":{"type":"file_change","status":"completed","text":"lib.py"}}'
printf 'added double(x) to lib.py\n' >"$last_message"
echo '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}'
