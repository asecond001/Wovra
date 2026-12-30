/**
 * Pure, testable isolation, process-ownership, PTY-verification, screenshot, and cleanup helpers
 * for `desktop/scripts/smoke-packaged-mac.mjs`.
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
 * Prevents inheritance of host provider credentials/configs (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`,
 * `GEMINI_CONFIG_DIR`, API keys, CLI overrides, Homebrew PATH, host Git vars, or dev E2E overrides).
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
  const env = {
    ...buildIsolatedGitEnv({ homeDir, tmpDir, baseEnv }),
    XDG_DATA_HOME: path.join(homeDir, ".local", "share"),
    XDG_CACHE_HOME: path.join(homeDir, ".cache"),
    CODEX_HOME: path.join(homeDir, ".codex-empty"),
    CLAUDE_CONFIG_DIR: path.join(homeDir, ".claude-empty"),
    GEMINI_CONFIG_DIR: path.join(homeDir, ".gemini-empty"),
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
 * Strictly enumerates running processes via `/bin/ps`.
 * NEVER masks `ps` failure (`error`, `status !== 0`, or `status === null`) as an empty list!
 */
export function listProcessesStrict(runCmd = spawnSync) {
  const res = runCmd("/bin/ps", ["-axo", "pid=,ppid=,command="], {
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
    const m = /^(\d+)\s+(\d+)\s+([\s\S]+)$/.exec(trimmed);
    if (!m) continue;
    out.push({ pid: Number(m[1]), ppid: Number(m[2]), command: m[3] });
  }
  return out;
}

/**
 * Selects ONLY processes strictly owned by this smoke run:
 * - Main packaged `Wovra` process (`pid === appPid` and command references `appBundle`)
 * - Packaged Electron helpers under `appBundle` bound to our exact `--user-data-dir=` OR direct/
 *   transitive descendants of `appPid` whose command runs from `appBundle`
 * - Bundled `wovrad` running `bundledWovrad` on our exact `sockPath` (and matching `wovradPid`
 *   when recorded)
 * - Direct/transitive child shells spawned by our owned `wovradPid`
 * NEVER matches unrelated processes merely mentioning a temp directory substring!
 */
export function filterOwnedProcesses(
  allProcs,
  { appPid, appBundle, userDataDir, bundledWovrad, sockPath, wovradPid }
) {
  const byPid = new Map();
  for (const p of allProcs) byPid.set(p.pid, p);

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

  const userDataFlag = `--user-data-dir=${userDataDir}`;
  const realUserDataFlag = (() => {
    try {
      return `--user-data-dir=${fs.realpathSync(userDataDir)}`;
    } catch {
      return userDataFlag;
    }
  })();

  const owned = [];
  const ownedWovradPids = new Set();

  for (const p of allProcs) {
    const matchesBundledDaemon =
      p.command.includes(bundledWovrad) &&
      p.command.includes(sockPath) &&
      (!wovradPid || p.pid === wovradPid);
    if (matchesBundledDaemon) {
      ownedWovradPids.add(p.pid);
    }
  }
  if (wovradPid && byPid.has(wovradPid)) {
    const wp = byPid.get(wovradPid);
    if (wp.command.includes(bundledWovrad) && wp.command.includes(sockPath)) {
      ownedWovradPids.add(wovradPid);
    }
  }

  for (const p of allProcs) {
    const isAppMain = Boolean(appPid && p.pid === appPid && p.command.includes(appBundle));
    const isAppHelper =
      p.command.includes(appBundle) &&
      (p.command.includes(userDataFlag) ||
        p.command.includes(realUserDataFlag) ||
        isDescendantOf(p.pid, appPid));
    const isOwnedDaemon = ownedWovradPids.has(p.pid);
    let isDaemonChild = false;
    for (const dpid of ownedWovradPids) {
      if (isDescendantOf(p.pid, dpid)) {
        isDaemonChild = true;
        break;
      }
    }
    if (isAppMain || isAppHelper || isOwnedDaemon || isDaemonChild) {
      owned.push({
        ...p,
        role: isOwnedDaemon
          ? "wovrad"
          : isDaemonChild
            ? "wovrad_child"
            : isAppMain
              ? "app_main"
              : "app_helper",
      });
    }
  }
  return owned;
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
        lower.includes("could not create image from window") ||
        lower.includes("screen recording") ||
        lower.includes("not permitted") ||
        lower.includes("permission") ||
        lower.includes("denied");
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
 * Wraps an async cleanup procedure so multiple callers (normal exit, catch block, SIGINT/SIGTERM)
 * share a single idempotent execution promise.
 */
export function createCleanupController(fn) {
  let promise = null;
  return {
    run: (...args) => {
      if (!promise) {
        promise = Promise.resolve().then(() => fn(...args));
      }
      return promise;
    },
    hasStarted: () => promise !== null,
  };
}
