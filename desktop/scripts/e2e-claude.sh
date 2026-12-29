#!/bin/sh
# Stand-in for the Claude Code CLI, used only by verify-desktop.sh (as WOVRA_CLAUDE_BIN).
# It starts signed out. `auth login` shows a page and waits until the file `approve` appears
# next to its login, as the real one waits for the browser. A chat message is answered with how
# it was started and what it was told.
set -eu

case "${1:-} ${2:-}" in
  "--version "*) echo "0.0.0-e2e (Claude Code)"; exit 0 ;;
  "--help "*) echo "  --effort <level>  Effort level"; exit 0 ;;
  "auth status")
    if [ -f "$CLAUDE_CONFIG_DIR/.credentials.json" ]; then
      echo '{"loggedIn":true,"authMethod":"claude.ai","email":"claude-e2e@wovra.invalid"}'
      exit 0
    fi
    echo '{"loggedIn":false,"authMethod":"none"}'
    exit 1 ;;
  "auth logout") rm -f "$CLAUDE_CONFIG_DIR/.credentials.json"; exit 0 ;;
  "auth login")
    echo "Open this page: https://claude.ai/oauth/authorize?state=e2e-login-state"
    n=0
    while [ ! -f "$CLAUDE_CONFIG_DIR/approve" ]; do
      n=$((n + 1))
      [ "$n" -lt 600 ] || exit 1
      sleep 0.1
    done
    rm -f "$CLAUDE_CONFIG_DIR/approve"
    echo '{"claudeAiOauth":{"accessToken":"e2e-not-a-credential"}}' >"$CLAUDE_CONFIG_DIR/.credentials.json"
    exit 0 ;;
esac

model=default
effort=default
print=
for arg in "$@"; do
  case "$arg" in
    --print) print=1 ;;
    --model=*) model=${arg#--model=} ;;
    --effort=*) effort=${arg#--effort=} ;;
  esac
done
[ -n "$print" ] || { echo "e2e-claude: unexpected command" >&2; exit 2; }
prompt=$(cat)
handoff=
case "$prompt" in *"Cross-Harness Handoff"*) handoff=" with-handoff" ;; esac
echo '{"type":"system","subtype":"init","session_id":"e2e"}'
echo "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"claude $model $effort$handoff\",\"session_id\":\"e2e\"}"
