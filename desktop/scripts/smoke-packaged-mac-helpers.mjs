/**
 * Pure, testable isolation, process-ownership, lifecycle/signal, PTY-verification, and screenshot
 * helpers for `desktop/scripts/smoke-packaged-mac.mjs`.
 */
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const MINIMAL_SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/**
 * Builds a strict allowlist environment for isolated scratch Git commands.
 * Never inherits host `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, global/system git configs,
 * hooks, or user PATH/shell customizations.
 */
export function buildIsolatedGitEnv({ homeDir, tmpDir, baseEnv = process.env }) {
  const env = {
    HOME: homeDir,
    TMPDIR: tmpDir,
    PATH: MINIMAL_SYSTEM_PATH,
    SHELL: "/bin/sh",
    LANG: "en_US.UTF-8",
    LC_ALL: "en_US.UTF-8",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
    XDG_CONFIG_HOME: path.join(homeDir, ".config"),
  };
  if (typeof baseEnv.USER === "string" && baseEnv.USER) env.USER = baseEnv.USER;
  if (typeof baseEnv.LOGNAME === "string" && baseEnv.LOGNAME) env.LOGNAME = baseEnv.LOGNAME;
  return env;
}

/**
 * Builds a strict allowlist environment for the packaged `Wovra.app` and bundled `wovra`/`wovrad`.
 * - Strips all host Git vars, API keys, host PATH (Homebrew/user bins), and dev overrides.
 * - Explicitly overrides `WOVRA_CODEX_BIN`, `WOVRA_CLAUDE_BIN`, `WOVRA_AGY_BIN`, `WOVRA_ACP_BIN`
 *   to non-existent paths inside a private empty directory (`<home>/.disabled-providers/`) so
 *   adapters NEVER fall back to absolute-path discovery (`/Applications/ChatGPT.app/...`,
 *   `/opt/homebrew/bin/...`) and NEVER spawn real host provider CLIs!
 */
export function buildIsolatedAppEnv({
  homeDir,
  tmpDir,
  workspaceDir,
  kcFile,
  account = "packaged-smoke",
  workspace = "smoke-w1",
  baseEnv = process.env,
}) {
  const disabledBinDir = path.join(homeDir, ".disabled-providers");
  const env = {
    ...buildIsolatedGitEnv({ homeDir, tmpDir, baseEnv }),
    XDG_DATA_HOME: path.join(homeDir, ".local", "share"),
    XDG_CACHE_HOME: path.join(homeDir, ".cache"),
    CODEX_HOME: path.join(homeDir, ".codex-empty"),
    CLAUDE_CONFIG_DIR: path.join(homeDir, ".claude-empty"),
    GEMINI_CONFIG_DIR: path.join(homeDir, ".gemini-empty"),
    ANTIGRAVITY_CONFIG_DIR: path.join(homeDir, ".antigravity-empty"),
    WOVRA_CODEX_BIN: path.join(disabledBinDir, "codex-disabled"),
    WOVRA_CLAUDE_BIN: path.join(disabledBinDir, "claude-disabled"),
    WOVRA_AGY_BIN: path.join(disabledBinDir, "agy-disabled"),
    WOVRA_ACP_BIN: path.join(disabledBinDir, "acp-disabled"),
    WOVRA_KEYCHAIN_FILE: kcFile,
    WOVRA_WORKSPACE_DIR: workspaceDir,
    WOVRA_ACCOUNT: account,
    WOVRA_WORKSPACE: workspace,
  };
  for (const k of ["__CF_USER_TEXT_ENCODING", "DISPLAY"]) {
    if (typeof baseEnv[k] === "string" && baseEnv[k]) env[k] = baseEnv[k];
  }
  return env;
}

export function readHostKeychainSnapshot(runCmd = spawnSync) {
  const defRes = runCmd("/usr/bin/security", ["default-keychain", "-d", "user"], {
    encoding: "utf8",
    timeout: 10_000,
  });
  const listRes = runCmd("/usr/bin/security", ["list-keychains", "-d", "user"], {
    encoding: "utf8",
    timeout: 10_000,
  });
  if (defRes.error || defRes.status !== 0) {
    throw new Error(
      `failed to read host default-keychain: status=${String(defRes.status)} err=${defRes.error?.message || defRes.stderr || ""}`
    );
  }
  if (listRes.error || listRes.status !== 0) {
    throw new Error(
      `failed to read host list-keychains: status=${String(listRes.status)} err=${listRes.error?.message || listRes.stderr || ""}`
    );
  }
  const def = (defRes.stdout || "").trim();
  const list = (listRes.stdout || "").trim();
  if (!def || !list) {
    throw new Error("failed to snapshot host macOS keychain settings: empty output");
  }
  return { def, list };
}

/**
 * Strictly enumerates running processes via `/bin/ps` including `lstart` (start timestamp) so PID
 * identity can be verified across reparenting and against PID reuse before signaling.
 * NEVER masks `ps` failure (`error`, `status !== 0`, or `status === null`) as an empty list!
 */
export function listProcessesStrict(runCmd = spawnSync) {
  const res = runCmd("/bin/ps", ["-axo", "pid=,ppid=,lstart=,command="], {
    encoding: "utf8",
    timeout: 10_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) {
    throw new Error(`ps enumeration failed: ${res.error.message}`);
  }
  if (res.status !== 0) {
    throw new Error(
      `ps enumeration exited abnormally: status=${String(res.status)} signal=${String(res.signal)} stderr=${(res.stderr || "").trim()}`
    );
  }
  const out = [];
  for (const line of (res.stdout || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // macOS `lstart` is always 5 whitespace-delimited fields: e.g. `Tue Dec 30 21:17:00 2026`.
    const m = /^(\d+)\s+(\d+)\s+(\S+\s+\S+\s+\d+\s+\d+:\d+:\d+\s+\d{4})\s+([\s\S]+)$/.exec(trimmed);
    if (!m) continue;
    out.push({ pid: Number(m[1]), ppid: Number(m[2]), lstart: m[3], command: m[4] });
  }
  return out;
}

function pathVariants(p) {
  const set = new Set([p]);
  try {
    set.add(fs.realpathSync(p));
  } catch {
    // ignore non-existent path
  }
  return [...set];
}

function commandStartsWithExec(command, execPath) {
  for (const variant of pathVariants(execPath)) {
    if (command === variant || command.startsWith(`${variant} `)) {
      return true;
    }
  }
  return false;
}

function commandStartsWithPrefix(command, prefix) {
  for (const variant of pathVariants(prefix)) {
    if (command.startsWith(variant)) {
      return true;
    }
  }
  return false;
}

function commandHasExactFlagValue(command, flag, value) {
  const variants = pathVariants(value);
  for (const v of variants) {
    // Match `<flag> <value>` (delimited by whitespace or EOL) or `<flag>=<value>` (whitespace or EOL).
    const sepPair = ` ${flag} ${v}`;
    const eqPair = ` ${flag}=${v}`;
    for (const needle of [sepPair, eqPair]) {
      let idx = 0;
      while ((idx = command.indexOf(needle, idx)) !== -1) {
        const after = idx + needle.length;
        if (after === command.length || /\s/.test(command[after])) {
          return true;
        }
        idx += 1;
      }
    }
  }
  return false;
}

/**
 * Selects ONLY processes strictly verified as owned by this smoke run, and updates `registry`
 * (`Map<number, { pid, lstart, role, command }>`) continuously so reparented children (moved to
 * `ppid=1` after parent exit) remain tracked by their verified `(pid, lstart)` identity AND
 * replacement daemon instances serving our private `sockPath` are always discovered!
 *
 * Strictly rejects unrelated processes (e.g. `grep ... Wovra.app --user-data-dir=...` or
 * `tail -f .../wovrad.log .../wovrad.sock.log`) by checking exact executable prefixes and exact
 * whitespace-delimited CLI arguments rather than loose full-line substring matching.
 */
export function filterOwnedProcesses(
  allProcs,
  { appPid, appBundle, userDataDir, bundledWovrad, sockPath, registry = null }
) {
  const byPid = new Map();
  for (const p of allProcs) byPid.set(p.pid, p);

  const appExec = path.join(appBundle, "Contents", "MacOS", "Wovra");
  const frameworksPrefix = path.join(appBundle, "Contents", "Frameworks") + path.sep;

  const isDescendantOf = (pid, ancestorPid) => {
    if (!ancestorPid || pid === ancestorPid) return false;
    const seen = new Set([pid]);
    let cur = byPid.get(pid);
    while (cur && cur.ppid > 1) {
      if (cur.ppid === ancestorPid) return true;
      if (seen.has(cur.ppid)) return false;
      seen.add(cur.ppid);
      cur = byPid.get(cur.ppid);
    }
    return false;
  };

  // 1) Match ALL bundled `wovrad` processes whose executable IS `bundledWovrad` AND whose exact
  // `--socket` argument IS `sockPath` (discovers both original and any replacement daemon PID!).
  const ownedWovradPids = new Set();
  for (const p of allProcs) {
    if (
      commandStartsWithExec(p.command, bundledWovrad) &&
      commandHasExactFlagValue(p.command, "--socket", sockPath)
    ) {
      ownedWovradPids.add(p.pid);
    }
  }

  // 2) Match main `Wovra` process, `Wovra Helper` processes (strictly executable inside
  // `<appBundle>/Contents/Frameworks/` with exact `--user-data-dir=<userDataDir>` OR descendant of
  // `appPid`), owned `wovrad` processes, descendants of owned `wovrad`, AND any previously verified
  // process in `registry` whose `(pid, lstart)` STILL matches (catches reparented children under
  // PID 1 without ever matching a reused PID!).
  const owned = [];
  for (const p of allProcs) {
    const isAppMain = Boolean(appPid && p.pid === appPid && commandStartsWithExec(p.command, appExec));
    const isAppHelper =
      commandStartsWithPrefix(p.command, frameworksPrefix) &&
      (commandHasExactFlagValue(p.command, "--user-data-dir", userDataDir) ||
        isDescendantOf(p.pid, appPid));
    const isOwnedDaemon = ownedWovradPids.has(p.pid);

    let isDaemonChild = false;
    for (const dpid of ownedWovradPids) {
      if (isDescendantOf(p.pid, dpid)) {
        isDaemonChild = true;
        break;
      }
    }

    const prevReg = registry?.get(p.pid) ?? null;
    const matchesRegistryIdentity = Boolean(
      prevReg && p.lstart && prevReg.lstart && p.lstart === prevReg.lstart
    );

    if (isAppMain || isAppHelper || isOwnedDaemon || isDaemonChild || matchesRegistryIdentity) {
      const role = isOwnedDaemon
        ? "wovrad"
        : isDaemonChild
          ? "wovrad_child"
          : isAppMain
            ? "app_main"
            : isAppHelper
              ? "app_helper"
              : prevReg.role;
      const entry = { ...p, role };
      owned.push(entry);
      if (registry && p.lstart) {
        registry.set(p.pid, { pid: p.pid, lstart: p.lstart, role, command: p.command });
      }
    }
  }
  return owned;
}

/**
 * Re-verifies process identity (`pid` + `lstart` + ownership) immediately before sending a signal,
 * refusing to signal if the process already exited or its identity changed (PID reuse protection).
 */
export function signalVerifiedOwnedProcess(
  target,
  signal,
  { ownership, listProcs = listProcessesStrict, killFn = process.kill }
) {
  const fresh = filterOwnedProcesses(listProcs(), ownership);
  const matched = fresh.find(
    (p) => p.pid === target.pid && p.lstart && target.lstart && p.lstart === target.lstart
  );
  if (!matched) {
    return { signaled: false, reason: "exited_or_identity_changed" };
  }
  try {
    killFn(matched.pid, signal);
    return { signaled: true, reason: "sent" };
  } catch (err) {
    if (err && err.code === "ESRCH") {
      return { signaled: false, reason: "already_exited" };
    }
    throw err;
  }
}

/**
 * Strips ANSI CSI/OSC/control escape sequences while preserving line breaks, then verifies that
 * `expectedToken` appears as a STANDALONE output line (rejecting pure input echoes like
 * `printf '%s%s\n' 'PARTA' 'PARTB'` or `echo TOKEN`).
 */
export function hasStandalonePtyOutputLine(rawOutput, expectedToken) {
  if (!expectedToken || typeof rawOutput !== "string") return false;
  const stripped = rawOutput
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[@-Z\\-_]/g, "");
  const lines = stripped.split(/\r\n|\n|\r/);
  return lines.some((line) => line.trim() === expectedToken);
}

/**
 * Finds the project matching `expectedWorkspaceDir` strictly by canonical `realpath`.
 * NEVER falls back to `projects[0]`!
 */
export function matchCanonicalProject(projects, expectedWorkspaceDir, realpathFn = fs.realpathSync) {
  const expectedReal = realpathFn(expectedWorkspaceDir);
  for (const proj of projects || []) {
    if (!proj || typeof proj.repo_path !== "string") continue;
    try {
      if (realpathFn(proj.repo_path) === expectedReal) {
        return proj;
      }
    } catch {
      // ignore non-existent repo_path entries
    }
  }
  throw new Error(
    `no project matched canonical workspace ${expectedReal} (saw: ${JSON.stringify(
      (projects || []).map((p) => p?.repo_path)
    )})`
  );
}

/**
 * Looks up an on-screen Layer-0 macOS window for `pid`, strictly distinguishing Swift tool errors
 * from cleanly finding no window.
 */
export function findWindowIdForPid(pid, runCmd = spawnSync) {
  const swiftCode = `
import CoreGraphics
import Foundation
let pid = Int32(${pid})
if let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] {
  for w in list {
    let ownerPid = (w[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value ?? -1
    let layer = (w[kCGWindowLayer as String] as? NSNumber)?.intValue ?? -1
    let bounds = w[kCGWindowBounds as String] as? [String: Any]
    let width = (bounds?["Width"] as? NSNumber)?.doubleValue ?? 0
    let height = (bounds?["Height"] as? NSNumber)?.doubleValue ?? 0
    if ownerPid == pid && layer == 0 && width >= 200 && height >= 200 {
      if let wid = (w[kCGWindowNumber as String] as? NSNumber)?.intValue {
        print("WINDOW \\(wid) \\(Int(width))x\\(Int(height))")
        exit(0)
      }
    }
  }
  print("NO_WINDOW")
  exit(0)
}
fputs("CGWindowListCopyWindowInfo returned nil\\n", stderr)
exit(2)
`;
  const res = runCmd("/usr/bin/swift", ["-e", swiftCode], {
    encoding: "utf8",
    timeout: 15_000,
  });
  if (res.error) {
    return {
      status: "tool_error",
      error: res.error.message,
      exitCode: res.status ?? null,
      stderr: (res.stderr || "").trim(),
    };
  }
  if (res.status !== 0) {
    return {
      status: "tool_error",
      exitCode: res.status,
      signal: res.signal ?? null,
      stderr: (res.stderr || "").trim(),
    };
  }
  const line = (res.stdout || "").trim();
  const m = /^WINDOW\s+(\d+)\s+(\d+x\d+)$/.exec(line);
  if (m) {
    return { status: "found", windowId: Number(m[1]), size: m[2] };
  }
  if (line === "NO_WINDOW") {
    return { status: "no_onscreen_window", pid };
  }
  return {
    status: "tool_error",
    exitCode: res.status,
    stderr: `unexpected swift output: ${line}`,
  };
}

function isPngValid(filePath, minBytes = 4096) {
  if (!fs.existsSync(filePath)) return { ok: false, reason: "missing_file", bytes: 0 };
  const st = fs.statSync(filePath);
  if (st.size < minBytes) return { ok: false, reason: "too_small", bytes: st.size };
  const fd = fs.openSync(filePath, "r");
  try {
    const header = Buffer.alloc(8);
    const n = fs.readSync(fd, header, 0, 8, 0);
    if (n < 8 || !header.equals(PNG_MAGIC)) {
      return { ok: false, reason: "invalid_png_magic", bytes: st.size };
    }
    return { ok: true, bytes: st.size };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Safely captures a macOS window screenshot into a unique private temporary file first, validates
 * PNG integrity, and delivers to `targetPath` ONLY via non-clobbering `COPYFILE_EXCL`.
 * NEVER deletes or overwrites a pre-existing file at `targetPath` on either failure or success!
 * Classifies as `permission_denied` ONLY when stderr contains explicit permission-denial wording;
 * generic failures such as `could not create image from window` are classified as `capture_failed`
 * with raw `exitCode`/`signal`/`stderr` preserved.
 */
export function captureWindowScreenshot({
  pid,
  targetPath,
  tmpDir,
  runCmd = spawnSync,
  minBytes = 4096,
}) {
  const lookup = findWindowIdForPid(pid, runCmd);
  if (lookup.status === "tool_error") {
    return {
      attempted: true,
      status: "window_lookup_tool_error",
      exitCode: lookup.exitCode ?? null,
      error: lookup.error ?? null,
      stderr: lookup.stderr || "",
    };
  }
  if (lookup.status === "no_onscreen_window") {
    return {
      attempted: true,
      status: "no_onscreen_window_found",
      detail: "CGWindowListCopyWindowInfo exited 0 with no visible layer-0 window >=200x200",
    };
  }

  const tempCapture = path.join(
    tmpDir,
    `window-capture-${crypto.randomBytes(6).toString("hex")}.png`
  );
  try {
    const cap = runCmd(
      "/usr/sbin/screencapture",
      ["-x", "-o", "-l", String(lookup.windowId), tempCapture],
      { encoding: "utf8", timeout: 10_000 }
    );
    const rawStderr = (cap.stderr || "").trim();
    if (cap.error) {
      return {
        attempted: true,
        status: "capture_failed",
        windowId: lookup.windowId,
        windowSize: lookup.size,
        exitCode: cap.status ?? null,
        error: cap.error.message,
        stderr: rawStderr,
      };
    }
    if (cap.status !== 0) {
      const lower = rawStderr.toLowerCase();
      const explicitPerm =
        lower.includes("screen recording") ||
        lower.includes("not permitted") ||
        lower.includes("permission denied") ||
        lower.includes("denied by tcc");
      return {
        attempted: true,
        status: explicitPerm ? "permission_denied" : "capture_failed",
        windowId: lookup.windowId,
        windowSize: lookup.size,
        exitCode: cap.status,
        signal: cap.signal ?? null,
        stderr: rawStderr,
      };
    }

    const check = isPngValid(tempCapture, minBytes);
    if (!check.ok) {
      return {
        attempted: true,
        status: "capture_failed",
        windowId: lookup.windowId,
        windowSize: lookup.size,
        exitCode: 0,
        stderr: `invalid captured image: ${check.reason} (${check.bytes} bytes)`,
      };
    }

    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    try {
      fs.copyFileSync(tempCapture, targetPath, fs.constants.COPYFILE_EXCL);
    } catch (copyErr) {
      if (copyErr && copyErr.code === "EEXIST") {
        return {
          attempted: true,
          status: "target_already_exists",
          path: targetPath,
          windowId: lookup.windowId,
          windowSize: lookup.size,
          bytes: check.bytes,
        };
      }
      throw copyErr;
    }
    return {
      attempted: true,
      status: "captured",
      path: targetPath,
      windowId: lookup.windowId,
      windowSize: lookup.size,
      bytes: check.bytes,
    };
  } finally {
    try {
      if (fs.existsSync(tempCapture)) fs.unlinkSync(tempCapture);
    } catch {
      // ignore temp cleanup errors
    }
  }
}

/**
 * Manages process-level signal protection across the main flow AND the entire async teardown:
 * - Uses persistent `.on` listeners (NOT `.once`) so repeated SIGINT/SIGTERM/SIGHUP signals during
 *   cleanup are absorbed instead of abruptly killing the process mid-teardown!
 * - Stops the main flow immediately via `isAborted()` / `assertNotAborted()` on first signal.
 * - Keeps signal listeners armed UNTIL teardown has completely finished, only unregistering them
 *   after `runTeardown()` settles!
 */
export function createLifecycleController({
  teardown,
  onSignalExit,
  target = process,
}) {
  const signalCodes = { SIGINT: 130, SIGTERM: 143, SIGHUP: 129 };
  let teardownPromise = null;
  let abortedSignal = null;
  let signalCount = 0;
  let armed = false;
  let signalExitScheduled = false;
  const listeners = new Map();

  const runTeardown = () => {
    if (!teardownPromise) {
      try {
        teardownPromise = Promise.resolve(teardown());
      } catch (err) {
        teardownPromise = Promise.reject(err);
      }
    }
    return teardownPromise;
  };

  const disarm = () => {
    if (!armed) return;
    armed = false;
    for (const [sig, fn] of listeners.entries()) {
      target.removeListener(sig, fn);
    }
    listeners.clear();
  };

  const arm = () => {
    if (armed) return;
    armed = true;
    for (const [sig, code] of Object.entries(signalCodes)) {
      const handler = () => {
        signalCount += 1;
        if (!abortedSignal) abortedSignal = sig;
        if (signalExitScheduled) {
          // Repeated signal while teardown is already in flight: absorb so cleanup completes!
          return;
        }
        signalExitScheduled = true;
        void runTeardown()
          .catch(() => {
            // Teardown error is still reported by the caller or signal exit handler.
          })
          .finally(() => {
            disarm();
            onSignalExit(sig, code);
          });
      };
      listeners.set(sig, handler);
      target.on(sig, handler);
    }
  };

  return {
    arm,
    disarm,
    runTeardown,
    isAborted: () => abortedSignal !== null,
    getAbortedSignal: () => abortedSignal,
    getSignalCount: () => signalCount,
    isArmed: () => armed,
    assertNotAborted: (step) => {
      if (abortedSignal) {
        throw new Error(`aborted by ${abortedSignal} before ${step}`);
      }
    },
  };
}
