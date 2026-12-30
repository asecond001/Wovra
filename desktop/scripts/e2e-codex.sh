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
  *"[WOVRA_TEAM_ROLE="*)
    role=$(printf '%s\n' "$prompt" | sed -n 's/.*\[WOVRA_TEAM_ROLE=\([^]]*\)\].*/\1/p' | head -n 1)
    round=$(printf '%s\n' "$prompt" | sed -n 's/.*\[WOVRA_TEAM_ROUND=\([^]]*\)\].*/\1/p' | head -n 1)
    echo '{"type":"turn.started"}'
    if [ "$role" = "reviewer" ]; then
      case "${round:-1}" in
        1|1/*)
          cat >"$last_message" <<'REV1'
{"verdict":"CHANGES_REQUESTED","summary":"第 1 轮审查发现 1 项 P1 阻断项与 1 项 P2 建议，需修复后复审。","findings":[{"severity":"P1","file":"team_demo.py","line":3,"issue":"缺少空输入边界保护与回归说明","suggestion":"补充空字符串保护分支并重跑验证"},{"severity":"P2","file":"team_demo.py","line":1,"issue":"可补充模块注释说明适用场景","suggestion":"完善文件头 docstring"}]}
REV1
          ;;
        *)
          cat >"$last_message" <<'REV2'
{"verdict":"PASS","summary":"第 2 轮复审通过：P1 问题已闭环，仅余 1 条 P2 优化建议。","findings":[{"severity":"P2","file":"team_demo.py","line":6,"issue":"后续可按需增加国际化文案支持","suggestion":"保持接口兼容，后续迭代补充"}]}
REV2
          ;;
      esac
    else
      echo "codex team worker $role round=${round:-1}" >"$last_message"
    fi
    echo '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":10}}'
    exit 0
    ;;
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
