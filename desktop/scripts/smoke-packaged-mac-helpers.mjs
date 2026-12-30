/**
 * Pure, testable isolation, process-ownership, lifecycle/signal, provider-isolation,
 * PTY-verification, and screenshot helpers for `desktop/scripts/smoke-packaged-mac.mjs`.
 */
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const MINIMAL_SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const REQUIRED_PROVIDERS = ["antigravity", "codex", "claude"];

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
    env: { PATH: MINIMAL_SYSTEM_PATH, LC_ALL: "C", LANG: "C" },
  });
  const listRes = runCmd("/usr/bin/security", ["list-keychains", "-d", "user"], {
    encoding: "utf8",
    timeout: 10_000,
    env: { PATH: MINIMAL_SYSTEM_PATH, LC_ALL: "C", LANG: "C" },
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
 * Strictly enumerates running processes via `/bin/ps` with `LC_ALL=C` and `LANG=C` so `lstart`
 * format is always deterministic ASCII regardless of caller locale (`zh_CN.UTF-8`, `de_DE.UTF-8`,
 * `ja_JP.UTF-8`, etc.).
 *
 * Fail-closed guarantees:
 * - Throws if `ps` fails (`error`, `status !== 0`, or `status === null`).
 * - Throws if stdout is empty or ANY non-empty line fails to parse (never silently skips rows!).
 * - Throws if `expectPid` (defaults to `process.pid`, pass `null` to skip in synthetic mocks) is
 *   not present in the parsed process table!
 */
export function listProcessesStrict(runCmd = spawnSync, opts = {}) {
  const expectPid = opts.expectPid === undefined ? process.pid : opts.expectPid;
  const res = runCmd("/bin/ps", ["-axo", "pid=,ppid=,lstart=,command="], {
    encoding: "utf8",
    timeout: 10_000,
    maxBuffer: 16 * 1024 * 1024,
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C", LANG: "C" },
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
  let nonEmptyLines = 0;
  let unparsedLines = 0;
  let firstUnparsed = null;
  for (const line of (res.stdout || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    nonEmptyLines += 1;
    // Under `LC_ALL=C`, macOS `lstart` is strictly `Day Mon DD HH:MM:SS YYYY` (ASCII).
    const m =
      /^(\d+)\s+(\d+)\s+([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+([\s\S]+)$/.exec(
        trimmed
      );
    if (!m) {
      unparsedLines += 1;
      if (firstUnparsed === null) firstUnparsed = trimmed.slice(0, 120);
      continue;
    }
    out.push({ pid: Number(m[1]), ppid: Number(m[2]), lstart: m[3], command: m[4] });
  }
  if (nonEmptyLines === 0 || out.length === 0) {
    throw new Error(
      `ps enumeration produced empty or unparseable output (nonEmpty=${nonEmptyLines}, parsed=${out.length}, sample=${JSON.stringify(firstUnparsed)})`
    );
  }
  if (unparsedLines > 0) {
    throw new Error(
      `ps enumeration failed to parse ${unparsedLines}/${nonEmptyLines} lines (sample=${JSON.stringify(firstUnparsed)})`
    );
  }
  if (expectPid !== null && !out.some((p) => p.pid === expectPid)) {
    throw new Error(
      `ps enumeration sanity check failed: expected self pid ${expectPid} missing from ${out.length} rows`
    );
  }
  return out;
}

function pathVariants(p) {
  const set = new Set([p]);
  try {
    set.add(fs.realpathSync(p));
  } catch {
    // Also resolve parent dir when leaf file does not exist (e.g. /var -> /private/var on macOS).
    try {
      const parentReal = fs.realpathSync(path.dirname(p));
      set.add(path.join(parentReal, path.basename(p)));
    } catch {
      // ignore non-existent parent
    }
  }
  return [...set];
}

function pathsMatchCanonical(actual, expected) {
  if (typeof actual !== "string" || !actual) return false;
  const expectedSet = new Set(pathVariants(expected));
  for (const v of pathVariants(actual)) {
    if (expectedSet.has(v)) return true;
  }
  return false;
}

/**
 * Strictly verifies provider & ACP isolation using real `v2.provider.status_all` and `m1.overview`
 * adapter payloads:
 * - `providers` must contain ALL 3 providers (`antigravity`, `codex`, `claude`) each EXACTLY once.
 * - Each provider must have `authenticated === false`, `version == null`, and `binary_path`
 *   strictly equal to its private disabled override path (rejecting missing/empty `binary_path` or
 *   any host CLI path such as `/Applications/...` or `/opt/homebrew/...`).
 * - `adapters` must contain the `acp` adapter with `available === false`, `version == null`, and
 *   `binary_path` strictly equal to `expectedBins.acp`.
 */
export function verifyProviderIsolation({ providers, adapters, expectedBins }) {
  if (!Array.isArray(providers)) {
    throw new Error(`v2.provider.status_all did not return providers array: ${JSON.stringify(providers)}`);
  }
  const seen = new Set();
  for (const p of providers) {
    if (!p || typeof p.provider !== "string") {
      throw new Error(`invalid provider status entry: ${JSON.stringify(p)}`);
    }
    if (!REQUIRED_PROVIDERS.includes(p.provider)) {
      throw new Error(`unexpected provider in status_all: ${p.provider}`);
    }
    if (seen.has(p.provider)) {
      throw new Error(`duplicate provider entry in status_all: ${p.provider}`);
    }
    seen.add(p.provider);
    if (p.authenticated !== false) {
      throw new Error(`isolated smoke must never authenticate provider ${p.provider}: ${JSON.stringify(p)}`);
    }
    if (p.version !== null && p.version !== undefined) {
      throw new Error(
        `isolated smoke provider ${p.provider} unexpectedly reported a probed version: ${JSON.stringify(p)}`
      );
    }
    const expectedPath = expectedBins[p.provider];
    if (!expectedPath || !pathsMatchCanonical(p.binary_path, expectedPath)) {
      throw new Error(
        `provider ${p.provider} binary_path mismatch: got=${JSON.stringify(p.binary_path)} expected=${JSON.stringify(expectedPath)}`
      );
    }
  }
  for (const req of REQUIRED_PROVIDERS) {
    if (!seen.has(req)) {
      throw new Error(
        `v2.provider.status_all missing required provider ${req} (saw: ${JSON.stringify([...seen])})`
      );
    }
  }

  if (!Array.isArray(adapters)) {
    throw new Error(`m3.adapters.list did not return adapters array: ${JSON.stringify(adapters)}`);
  }
  const requiredAdapters = ["antigravity", "codex", "claude", "acp"];
  const seenAdapters = new Set();
  for (const a of adapters) {
    if (!a || typeof a.id !== "string") {
      continue;
    }
    if (!requiredAdapters.includes(a.id)) {
      continue;
    }
    if (seenAdapters.has(a.id)) {
      throw new Error(`duplicate adapter entry in m3.adapters.list: ${a.id}`);
    }
    seenAdapters.add(a.id);
    if (a.available !== false) {
      throw new Error(`isolated smoke adapter ${a.id} must not be available: ${JSON.stringify(a)}`);
    }
    if (a.version !== null && a.version !== undefined) {
      throw new Error(
        `isolated smoke adapter ${a.id} unexpectedly reported version: ${JSON.stringify(a)}`
      );
    }
    const expectedPath = expectedBins[a.id];
    if (!expectedPath || !pathsMatchCanonical(a.binary_path, expectedPath)) {
      throw new Error(
        `adapter ${a.id} binary_path mismatch: got=${JSON.stringify(a.binary_path)} expected=${JSON.stringify(expectedPath)}`
      );
    }
  }
  for (const req of requiredAdapters) {
    if (!seenAdapters.has(req)) {
      throw new Error(
        `m3.adapters.list missing required adapter ${req} (saw: ${JSON.stringify([...seenAdapters])})`
      );
    }
  }
  return {
    verifiedProviders: [...seen].sort(),
    verifiedAdapters: [...seenAdapters].sort(),
  };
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

  const ownedWovradPids = new Set();
  for (const p of allProcs) {
    if (
      commandStartsWithExec(p.command, bundledWovrad) &&
      commandHasExactFlagValue(p.command, "--socket", sockPath)
    ) {
      ownedWovradPids.add(p.pid);
    }
  }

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
 * Computes `daemonExitMode` independently of whether unrelated Electron helper processes lingered
 * into the SIGTERM/SIGKILL phase (fixing helper-only straggler misreporting).
 */
export function settleDaemonExitMode({
  daemonEverSeen,
  daemonShutdownRpcStatus,
  daemonExitedInGrace,
  daemonTermSignaled,
  daemonKillSignaled,
  daemonStillRunning,
  psVerified,
}) {
  if (!psVerified) return "unverified";
  if (!daemonEverSeen) return "not_started";
  if (daemonStillRunning) return "still_running";
  if (daemonKillSignaled) return "sigkill";
  if (daemonTermSignaled) return "sigterm";
  if (daemonExitedInGrace) {
    if (daemonShutdownRpcStatus === "confirmed") return "ipc_shutdown_confirmed";
    if (daemonShutdownRpcStatus === "socket_closed") return "ipc_shutdown_disconnect";
    return "exited_without_ipc_shutdown";
  }
  return "exited_without_ipc_shutdown";
}

/**
 * Strips ANSI CSI/OSC/control escape sequences while preserving line breaks, then verifies that
 * `expectedToken` appears as a STANDALONE output line (rejecting pure input echoes).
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
 * Manages process-level signal protection and unified exit determination across main flow + teardown:
 * - Uses persistent `.on` listeners (NOT `.once`) so repeated signals during teardown are absorbed.
 * - Keeps listeners armed UNTIL teardown settles, and captures any `teardownError` without ever
 *   swallowing it.
 * - Single outcome resolver (`resolveExit`) guarantees `ok:true` is NEVER emitted if a signal
 *   arrived (even while `finally` was already waiting on teardown!) and preserves teardown errors!
 */
export function createLifecycleController({
  teardown,
  onSignalFallbackExit = null,
  target = process,
}) {
  const signalCodes = { SIGINT: 130, SIGTERM: 143, SIGHUP: 129 };
  let teardownPromise = null;
  let teardownError = null;
  let abortedSignal = null;
  let abortedExitCode = null;
  let signalCount = 0;
  let armed = false;
  let finalized = false;
  const listeners = new Map();

  const runTeardown = () => {
    if (!teardownPromise) {
      teardownPromise = (async () => {
        try {
          await teardown();
        } catch (err) {
          teardownError = err instanceof Error ? err : new Error(String(err));
          throw teardownError;
        }
      })();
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
        if (!abortedSignal) {
          abortedSignal = sig;
          abortedExitCode = code;
        }
        if (signalCount > 1) {
          // Repeated signal while teardown is already in flight: absorb so cleanup completes!
          return;
        }
        // Kick off teardown immediately on first signal. Keep listeners armed until teardown settles.
        void runTeardown()
          .catch(() => {
            // Captured in `teardownError` and surfaced by finalize / fallback exit!
          })
          .finally(() => {
            // Give main()'s `finally` one microtask/tick to run unified finalize(); if main() is
            // still blocked on an uncancellable handle, invoke onSignalFallbackExit with teardownError!
            setImmediate(() => {
              if (!finalized) {
                finalized = true;
                disarm();
                onSignalFallbackExit?.(abortedSignal, abortedExitCode, teardownError);
              }
            });
          });
      };
      listeners.set(sig, handler);
      target.on(sig, handler);
    }
  };

  /**
   * Unified single exit resolver called from `main()`'s `finally` block:
   * awaits teardown, disarms signal listeners ONLY after teardown settles, and returns an
   * unambiguous exit decision (`ok` | `aborted` | `error`) preserving all errors!
   */
  const finalize = async (mainError = null) => {
    try {
      await runTeardown();
    } catch {
      // Captured in `teardownError`
    } finally {
      finalized = true;
      disarm();
    }

    if (abortedSignal) {
      return {
        kind: "aborted",
        signal: abortedSignal,
        exitCode: abortedExitCode,
        teardownError,
        mainError,
      };
    }
    if (mainError || teardownError) {
      return {
        kind: "error",
        exitCode: 1,
        teardownError,
        mainError,
      };
    }
    return {
      kind: "ok",
      exitCode: 0,
      teardownError: null,
      mainError: null,
    };
  };

  return {
    arm,
    disarm,
    runTeardown,
    finalize,
    isAborted: () => abortedSignal !== null,
    getAbortedSignal: () => abortedSignal,
    getSignalCount: () => signalCount,
    getTeardownError: () => teardownError,
    isArmed: () => armed,
    assertNotAborted: (step) => {
      if (abortedSignal) {
        throw new Error(`aborted by ${abortedSignal} before ${step}`);
      }
    },
  };
}
