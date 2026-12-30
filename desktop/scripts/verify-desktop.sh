#!/bin/sh
# End-to-end verification of wovrad + Electron + React against the 100k-block Replica DB.
# The checks themselves live in desktop/src/main/e2e.ts. This script owns the environment:
# a private directory, a scratch Git workspace, and every wovrad started from it.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
sample="${WOVRA_DESKTOP_E2E_SAMPLE:-$root/ios/WovraApp/Resources/wovra-sample-100k.db}"
wovrad="${WOVRA_DAEMON_BIN:-$root/target/release/wovrad}"
time_limit=450

tmp_dir=$(mktemp -d /tmp/wovra-desktop-e2e.XXXXXX)
pids="$tmp_dir/wovrad.pids"
main_pids="$tmp_dir/wovrad-main.pids"
sock="$tmp_dir/run/wovrad.sock"
keychain_file=
keychain_default_before=
keychain_list_before=
electron_pid=
watchdog_pid=

# True only while the PID still belongs to a wovrad serving our private socket.
is_ours() {
  ps -p "$1" -o command= 2>/dev/null | grep -qF -- "$sock"
}

cleanup() {
  status=$?
  trap - EXIT INT TERM HUP
  for pid in $watchdog_pid $electron_pid; do
    kill "$pid" 2>/dev/null || true
  done
  if [ -f "$pids" ]; then
    while read -r pid; do
      is_ours "$pid" || continue
      kill -TERM "$pid" 2>/dev/null || true
      n=0
      while is_ours "$pid" && [ "$n" -lt 50 ]; do
        sleep 0.1
        n=$((n + 1))
      done
      if is_ours "$pid"; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
    done <"$pids"
  fi
  if [ -n "$keychain_file" ]; then
    if [ "$(uname -s)" = "Darwin" ] && [ -f "$keychain_file" ]; then
      security delete-keychain "$keychain_file" 2>/dev/null || true
    fi
    rm -f "$keychain_file"
  fi
  rm -rf "$tmp_dir"
  if [ "$(uname -s)" = "Darwin" ] && [ -n "$keychain_file" ]; then
    if ! after_default=$(security default-keychain -d user 2>/dev/null) \
       || ! after_list=$(security list-keychains -d user 2>/dev/null) \
       || [ -z "$after_default" ] || [ -z "$after_list" ]; then
      echo "verify-desktop: ERROR failed to read back host macOS keychain settings during cleanup!" >&2
      status=1
    elif [ "$after_default" != "$keychain_default_before" ] || [ "$after_list" != "$keychain_list_before" ]; then
      echo "verify-desktop: ERROR host macOS keychain settings changed during E2E!" >&2
      status=1
    fi
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

if [ ! -x "$wovrad" ]; then
  echo "wovrad not found at $wovrad; build it with: scripts/cargo build --release -p wovrad" >&2
  exit 1
fi
if [ ! -f "$sample" ]; then
  "$root/scripts/cargo" run --release -p wovra-sim -- export-replica \
    --output "$sample" --blocks 100000 --gap 99851-99880
fi
mkdir -p "$tmp_dir/data" "$tmp_dir/workspace" "$tmp_dir/home"
cp "$sample" "$tmp_dir/data/replica-100k.db"

# On macOS, strictly require `security` and a standalone ephemeral Keychain file inside `$tmp_dir`
# without ever modifying the host user's default-keychain or search list (`WOVRA_KEYCHAIN_FILE`).
if [ "$(uname -s)" = "Darwin" ]; then
  if ! command -v security >/dev/null 2>&1; then
    echo "verify-desktop: macOS 'security' binary is required for isolated E2E keychain" >&2
    exit 1
  fi
  if ! keychain_default_before=$(security default-keychain -d user) \
     || ! keychain_list_before=$(security list-keychains -d user) \
     || [ -z "$keychain_default_before" ] || [ -z "$keychain_list_before" ]; then
    echo "verify-desktop: failed to snapshot host macOS keychain settings; aborting" >&2
    exit 1
  fi
  mkdir -p "$tmp_dir/keychain"
  chmod 700 "$tmp_dir/keychain"
  keychain_file="$tmp_dir/keychain/wovra-e2e.keychain-db"
  security create-keychain -p "wovra-e2e" "$keychain_file"
  security set-keychain-settings "$keychain_file"
  if ! after_create_default=$(security default-keychain -d user) \
     || ! after_create_list=$(security list-keychains -d user) \
     || [ -z "$after_create_default" ] || [ -z "$after_create_list" ] \
     || [ "$after_create_default" != "$keychain_default_before" ] \
     || [ "$after_create_list" != "$keychain_list_before" ]; then
    echo "verify-desktop: refusing to continue because create-keychain altered or could not verify user keychain settings" >&2
    exit 1
  fi
fi

# Scratch workspace: the terminal and task checks never touch a real repository.
# Includes trusted `.wovra/verify.json` (verify_cmd only, no combo_test_cmd) and
# `.wovra/m3-policy.json` (explicit non-empty write subset) so local production Home
# satisfies P0-1/P0-3 while M1 untested-combo-test checks remain unverified.
(
  cd "$tmp_dir/workspace"
  git init -q -b main
  printf 'def calc(x):\n    return x + 1\n' >lib.py
  mkdir -p .wovra
  printf '{"verify_cmd":"true"}\n' >.wovra/verify.json
  printf '{"allowed_paths":["lib.py"]}\n' >.wovra/m3-policy.json
  git add lib.py .wovra/verify.json .wovra/m3-policy.json
  git -c user.name=wovra-e2e -c user.email=e2e@wovra.invalid -c commit.gpgsign=false \
    commit -q -m "e2e workspace"
)

# Electron launches the daemon detached, so record the PID before wovrad even starts:
# `exec` keeps it, and cleanup works no matter how early anything else fails.
launcher="$tmp_dir/launch-wovrad"
cat >"$launcher" <<LAUNCHER
#!/bin/sh
echo "\$\$" >>"$pids"
case " \$* " in
  *" $sock "*)
    echo "\$\$" >>"$main_pids"
    case " \$* " in
      *" --mode embedded-home "*) ;;
      *) echo "verify-desktop: expected an explicit --mode embedded-home" >&2; exit 1 ;;
    esac ;;
  *" $sock.paired "*)
    case " \$* " in
      *" --mode paired-remote "*) ;;
      *) echo "verify-desktop: expected an explicit --mode paired-remote" >&2; exit 1 ;;
    esac ;;
  *" --mode embedded-home "*) ;;
  *) echo "verify-desktop: expected an explicit --mode embedded-home" >&2; exit 1 ;;
esac
# Histories of other tools are looked for in the home directory: never in that of the user.
export HOME="$tmp_dir/home"
unset XDG_CONFIG_HOME
if [ "\$(uname -s)" = "Darwin" ]; then
  if [ -z "$keychain_file" ]; then
    echo "verify-desktop: missing isolated WOVRA_KEYCHAIN_FILE on macOS" >&2
    exit 1
  fi
  export WOVRA_KEYCHAIN_FILE="$keychain_file"
fi
exec "$wovrad" "\$@"
LAUNCHER
chmod 700 "$launcher"

# Tasks and chats run through the real daemon with scripted engines and logins that are none.
# Without these settings the programs and accounts of whoever runs this would be used.
mkdir -p "$tmp_dir/codex-login" "$tmp_dir/claude-login"
# Names an account and holds nothing else: the middle part is {"email":"e2e@wovra.invalid"}.
printf '{"tokens":{"id_token":"e2e.eyJlbWFpbCI6ImUyZUB3b3ZyYS5pbnZhbGlkIn0.e2e"}}\n' >"$tmp_dir/codex-login/auth.json"
# What Codex keeps of the models of an account; the menus must offer exactly these. It is written
# before the daemon first sees who is signed in, so at first nobody can say whose list it is.
cat >"$tmp_dir/codex-login/models_cache.json" <<MODELS
{"identity":"e2e-account","fetched_at":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","models":[{"slug":"gpt-e2e-listed","display_name":"GPT Listed","visibility":"list","context_window":1000,
 "default_reasoning_level":"medium","supported_reasoning_levels":[{"effort":"low"},{"effort":"medium"}]}]}
MODELS
export WOVRA_CODEX_BIN="$root/desktop/scripts/e2e-codex.sh"
export CODEX_HOME="$tmp_dir/codex-login"
export WOVRA_CLAUDE_BIN="$root/desktop/scripts/e2e-claude.sh"
export CLAUDE_CONFIG_DIR="$tmp_dir/claude-login"
export WOVRA_AGY_BIN="$root/desktop/scripts/e2e-agy.sh"
# Only a daemon built with `test-fixtures` listens to these. Such engines get no network at all.
export WOVRA_TEST_FAKE_CODEX_EGRESS=1 WOVRA_TEST_FAKE_CLAUDE_EGRESS=1 WOVRA_TEST_FAKE_AGY_EGRESS=1
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN OPENAI_API_KEY

export PATH="$root/.tools/node/bin:$PATH"
export WOVRA_E2E_VERIFY=1
export WOVRA_DB="$tmp_dir/data/replica-100k.db"
export WOVRA_SOCKET="$sock"
export WOVRA_WORKSPACE=e2e
export WOVRA_ACCOUNT=e2e-account
export WOVRA_WORKSPACE_DIR="$tmp_dir/workspace"
export WOVRA_DAEMON_BIN="$launcher"
unset WOVRA_DAEMON_MODE WOVRA_REMOTE_HOME_IDENTITY WOVRA_EXTERNAL_DAEMON WOVRA_SOCKET_PATH

"$root/desktop/node_modules/.bin/electron" "$root/desktop" --user-data-dir="$tmp_dir/electron" \
  >"$tmp_dir/out.log" 2>&1 &
electron_pid=$!
(
  # Take the sleep down with us, or it would keep the caller's output pipe open.
  sleep "$time_limit" &
  trap 'kill $! 2>/dev/null; exit 0' TERM
  wait $!
  echo "verify-desktop: no result after ${time_limit}s, stopping Electron" >&2
  kill "$electron_pid" 2>/dev/null
) &
watchdog_pid=$!

result=0
wait "$electron_pid" || result=$?
electron_pid=
cat "$tmp_dir/out.log"

if [ "$result" -ne 0 ]; then
  echo "verify-desktop: failed (exit $result)" >&2
  exit 1
fi
if ! grep -q '^WOVRA_DESKTOP_E2E={"ok":true,' "$tmp_dir/out.log"; then
  echo "verify-desktop: no passing WOVRA_DESKTOP_E2E result line" >&2
  exit 1
fi
# The checks on replica ownership start further daemons, each on a socket of its own.
if [ "$(wc -l <"$main_pids")" -ne 1 ]; then
  echo "verify-desktop: expected one wovrad on $sock, got: $(tr '\n' ' ' <"$main_pids")" >&2
  exit 1
fi
echo "verify-desktop: passed; stopping test wovrad $(cat "$main_pids")"
