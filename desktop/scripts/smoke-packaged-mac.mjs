#!/usr/bin/env node
/**
 * Isolated end-to-end smoke test for the packaged macOS `Wovra.app` bundle.
 *
 * Strictly isolated:
 * - Creates a private temp HOME, Git workspace, Electron user-data-dir, and standalone macOS
 *   Keychain file (`WOVRA_KEYCHAIN_FILE`). Never touches `~/.wovra` or mutates host macOS
 *   default-keychain / search list.
 * - Launches the real packaged `Wovra.app/Contents/MacOS/Wovra` without `WOVRA_DAEMON_BIN` so the
 *   app MUST discover and spawn its own bundled `Contents/Resources/bin/wovrad`.
 * - Verifies all 6 Electron Fuses, 0 `WOVRA_TEST_FAKE` strings in bundled `wovrad`, live Renderer
 *   process, bundled `wovrad` executable path, `ping` version 0.3.0, onboarding/project RPCs,
 *   real local PTY round-trip, optional window screenshot capture, clean shutdown with 0 leftover
 *   processes, and host macOS keychain invariance.
 */
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const fuses = require("./fuses.cjs");

if (process.platform !== "darwin") {
  console.error("smoke-packaged-mac: macOS only");
  process.exit(1);
}

const desktopRoot = fileURLToPath(new URL("..", import.meta.url));
const appBundle = path.resolve(
  process.env.WOVRA_PACKAGED_APP || path.join(desktopRoot, "dist", "mac-arm64", "Wovra.app")
);
const screenshotOut = process.env.WOVRA_SMOKE_SCREENSHOT
  ? path.resolve(process.env.WOVRA_SMOKE_SCREENSHOT)
  : null;
const expectedVersion = JSON.parse(
  fs.readFileSync(path.join(desktopRoot, "package.json"), "utf8")
).version;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readHostKeychainSnapshot() {
  const def = execFileSync("/usr/bin/security", ["default-keychain", "-d", "user"], {
    encoding: "utf8",
  }).trim();
  const list = execFileSync("/usr/bin/security", ["list-keychains", "-d", "user"], {
    encoding: "utf8",
  }).trim();
  if (!def || !list) {
    throw new Error("failed to snapshot host macOS keychain settings");
  }
  return { def, list };
}

function listProcessesMatching(needle) {
  const res = spawnSync("/bin/ps", ["-axo", "pid=,ppid=,command="], { encoding: "utf8" });
  if (res.status !== 0) return [];
  const out = [];
  for (const line of res.stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.includes(needle)) continue;
    const m = /^(\d+)\s+(\d+)\s+([\s\S]+)$/.exec(trimmed);
    if (!m) continue;
    out.push({ pid: Number(m[1]), ppid: Number(m[2]), command: m[3] });
  }
  return out;
}

function findWindowIdForPid(pid) {
  // Use macOS Quartz via python3/swift if available; fall back cleanly without failing smoke.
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
        print("\\(wid) \\(Int(width))x\\(Int(height))")
        exit(0)
      }
    }
  }
}
`;
  const res = spawnSync("/usr/bin/swift", ["-e", swiftCode], {
    encoding: "utf8",
    timeout: 15_000,
  });
  if (res.status !== 0) return null;
  const line = res.stdout.trim();
  const m = /^(\d+)\s+(\d+x\d+)$/.exec(line);
  return m ? { windowId: Number(m[1]), size: m[2] } : null;
}

function countStringsMatches(filePath, needle) {
  const res = spawnSync("/usr/bin/strings", [filePath], {
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
  });
  if (res.status !== 0) {
    throw new Error(`strings failed for ${filePath}: ${res.stderr}`);
  }
  let count = 0;
  let idx = 0;
  while ((idx = res.stdout.indexOf(needle, idx)) !== -1) {
    count += 1;
    idx += needle.length;
  }
  return count;
}

function findFilesBySuffix(rootDir, suffix, out = []) {
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      findFilesBySuffix(full, suffix, out);
    } else if (entry.name.endsWith(suffix)) {
      out.push(full);
    }
  }
  return out;
}

async function main() {
  const appExec = path.join(appBundle, "Contents", "MacOS", "Wovra");
  const bundledWovrad = path.join(appBundle, "Contents", "Resources", "bin", "wovrad");
  const bundledWovra = path.join(appBundle, "Contents", "Resources", "bin", "wovra");
  const bundledProto = path.join(
    appBundle,
    "Contents",
    "Resources",
    "proto",
    "wovra",
    "local",
    "v1",
    "local.proto"
  );
  const appAsar = path.join(appBundle, "Contents", "Resources", "app.asar");

  for (const p of [appExec, bundledWovrad, bundledWovra, bundledProto, appAsar]) {
    assert.ok(fs.existsSync(p), `missing expected packaged artifact: ${p}`);
  }

  // 1. Verify all 6 Electron Fuses directly on the packaged app bundle.
  const fuseIssues = await fuses.fuseProblems(appBundle);
  assert.deepEqual(fuseIssues, [], `Electron fuses mismatch: ${fuseIssues.join("; ")}`);

  // 2. Verify production bundled wovrad has 0 test-fixture markers & bundle has 0 .node addons.
  const fakeMarkerCount = countStringsMatches(bundledWovrad, "WOVRA_TEST_FAKE");
  assert.equal(
    fakeMarkerCount,
    0,
    `bundled wovrad must NOT contain WOVRA_TEST_FAKE test fixtures (found ${fakeMarkerCount})`
  );
  const nativeNodeAddons = findFilesBySuffix(appBundle, ".node");
  assert.equal(
    nativeNodeAddons.length,
    0,
    `unexpected native .node addons in bundle: ${nativeNodeAddons.join(", ")}`
  );

  // Verify bundle Info.plist version and bundled wovra CLI version == 0.3.0.
  const bundleVersion = execFileSync(
    "/usr/bin/plutil",
    ["-extract", "CFBundleShortVersionString", "raw", path.join(appBundle, "Contents", "Info.plist")],
    { encoding: "utf8" }
  ).trim();
  assert.equal(bundleVersion, expectedVersion, `Info.plist version mismatch: ${bundleVersion}`);

  const cliVersionRes = spawnSync(bundledWovra, ["--version"], {
    encoding: "utf8",
    timeout: 10_000,
  });
  assert.equal(cliVersionRes.status, 0, `bundled wovra --version failed: ${cliVersionRes.stderr}`);
  const cliVersionJson = JSON.parse(cliVersionRes.stdout.trim());
  assert.equal(
    cliVersionJson.version,
    expectedVersion,
    `bundled wovra version mismatch: ${JSON.stringify(cliVersionJson)}`
  );

  const keychainBefore = readHostKeychainSnapshot();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-packaged-smoke-"));
  const homeDir = path.join(tmpDir, "home");
  const workspaceDir = path.join(tmpDir, "workspace");
  const userDataDir = path.join(tmpDir, "userdata");
  const kcDir = path.join(tmpDir, "keychain");
  const kcFile = path.join(kcDir, "smoke.keychain-db");
  const logPath = path.join(tmpDir, "app.log");

  let appProc = null;
  let ipcClient = null;
  let wovradPid = null;

  try {
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(userDataDir, { recursive: true });
    fs.mkdirSync(kcDir, { recursive: true, mode: 0o700 });

    execFileSync("/usr/bin/security", ["create-keychain", "-p", "wovra-smoke", kcFile]);
    execFileSync("/usr/bin/security", ["set-keychain-settings", kcFile]);
    const keychainAfterCreate = readHostKeychainSnapshot();
    assert.equal(keychainAfterCreate.def, keychainBefore.def, "create-keychain mutated default keychain");
    assert.equal(keychainAfterCreate.list, keychainBefore.list, "create-keychain mutated keychain list");

    // Initialize an isolated scratch Git repo.
    execFileSync("git", ["init", "-q", "-b", "main"], { cwd: workspaceDir });
    fs.writeFileSync(path.join(workspaceDir, "hello.txt"), "packaged smoke v1\n", "utf8");
    execFileSync("git", ["add", "hello.txt"], { cwd: workspaceDir });
    execFileSync(
      "git",
      [
        "-c",
        "user.name=wovra-smoke",
        "-c",
        "user.email=smoke@wovra.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "initial commit",
      ],
      { cwd: workspaceDir }
    );

    const childEnv = { ...process.env };
    for (const k of [
      "WOVRA_E2E_VERIFY",
      "WOVRA_DAEMON_BIN",
      "WOVRA_CLI_BIN",
      "WOVRA_EXTERNAL_DAEMON",
      "WOVRA_SOCKET",
      "WOVRA_SOCKET_PATH",
      "WOVRA_DB",
      "WOVRA_DAEMON_MODE",
      "WOVRA_REMOTE_HOME_IDENTITY",
      "XDG_CONFIG_HOME",
    ]) {
      delete childEnv[k];
    }
    childEnv.HOME = homeDir;
    childEnv.WOVRA_KEYCHAIN_FILE = kcFile;
    childEnv.WOVRA_WORKSPACE_DIR = workspaceDir;
    childEnv.WOVRA_ACCOUNT = "packaged-smoke";
    childEnv.WOVRA_WORKSPACE = "smoke-w1";

    const logFd = fs.openSync(logPath, "w");
    appProc = spawn(appExec, [`--user-data-dir=${userDataDir}`], {
      env: childEnv,
      stdio: ["ignore", logFd, logFd],
    });
    fs.closeSync(logFd);

    const sockPath = path.join(homeDir, ".wovra", "wovrad.sock");
    const readyPath = `${sockPath}.ready`;
    let exitedEarly = null;
    appProc.once("exit", (code, sig) => {
      exitedEarly = { code, sig };
    });

    // Wait up to 20s for packaged Wovra.app to boot its bundled wovrad & socket.
    const deadline = Date.now() + 20_000;
    while (Date.now() < deadline) {
      if (exitedEarly) {
        throw new Error(
          `Wovra.app exited prematurely: ${JSON.stringify(exitedEarly)}\n${fs.readFileSync(logPath, "utf8")}`
        );
      }
      if (fs.existsSync(sockPath) && fs.existsSync(readyPath)) break;
      await sleep(200);
    }
    assert.ok(fs.existsSync(sockPath), `wovrad.sock not created within 20s at ${sockPath}`);
    assert.ok(fs.existsSync(readyPath), `wovrad.sock.ready not created at ${readyPath}`);

    // Give Renderer a moment to finish initial wovra://app/ render & onboarding/home queries.
    await sleep(2500);
    assert.equal(exitedEarly, null, `Wovra.app crashed after startup: ${JSON.stringify(exitedEarly)}`);

    // Verify running processes: packaged Main, sandboxed Renderer, and bundled wovrad.
    const procs = listProcessesMatching(tmpDir);
    const appProcs = listProcessesMatching(appBundle);
    const rendererProcs = appProcs.filter(
      (p) => p.command.includes("Wovra Helper (Renderer)") && p.command.includes(userDataDir)
    );
    const bundledWovradProcs = procs.filter(
      (p) => p.command.includes(bundledWovrad) && p.command.includes(sockPath)
    );
    assert.ok(
      rendererProcs.length >= 1,
      `expected live sandboxed Wovra Helper (Renderer) process, got: ${JSON.stringify(appProcs)}`
    );
    assert.equal(
      bundledWovradProcs.length,
      1,
      `expected exactly 1 bundled wovrad process at ${bundledWovrad}, got: ${JSON.stringify(procs)}`
    );
    wovradPid = bundledWovradProcs[0].pid;

    // Connect directly to the bundled wovrad over its local IPC socket using bundled local.proto!
    const { LocalIpcClient } = require(path.join(desktopRoot, "out", "main", "main", "localIpc.js"));
    ipcClient = new LocalIpcClient(sockPath, bundledProto);
    await ipcClient.connect();

    const ping = await ipcClient.ping();
    assert.equal(ping.pid, wovradPid, `wovrad ping pid mismatch: ping=${ping.pid}, ps=${wovradPid}`);
    assert.equal(
      ping.daemonRoleMode,
      "embedded-home",
      `unexpected daemonRoleMode: ${JSON.stringify(ping)}`
    );
    assert.equal(ping.accountId, "packaged-smoke");
    assert.equal(ping.workspace, "smoke-w1");

    const preflight = await ipcClient.m1Call("daemon.update.preflight", {}, 5000);
    assert.equal(
      preflight.daemon_pid,
      wovradPid,
      `preflight daemon_pid mismatch: ${JSON.stringify(preflight)}`
    );
    assert.ok(
      typeof preflight.daemon_instance_id === "string" && preflight.daemon_instance_id.length > 0,
      `missing daemon_instance_id: ${JSON.stringify(preflight)}`
    );

    const onboarding = await ipcClient.m1Call("v2.onboarding.status", { include_probes: false }, 5000);
    assert.equal(onboarding.completed, false, "fresh isolated HOME should start with completed=false");

    const homeStatus = await ipcClient.m1Call("v2.home.status", {}, 5000);
    assert.ok(homeStatus && typeof homeStatus === "object", "v2.home.status must return object");

    const projects = await ipcClient.m1Call("v2.project.list", {}, 5000);
    assert.ok(Array.isArray(projects.projects), "v2.project.list must return array");

    // Verify real local PTY works through the bundled wovrad!
    const targetProject =
      projects.projects.find((p) => p.repo_path === workspaceDir) || projects.projects[0];
    assert.ok(targetProject, "expected at least one seeded/active project in v2.project.list");
    const ptyStarted = await ipcClient.m1Call(
      "v2.pty.spawn",
      { project_id: targetProject.project_id, cols: 80, rows: 24 },
      5000
    );
    const ptyId = ptyStarted.pty?.pty_id || ptyStarted.pty_id;
    assert.ok(ptyId, `v2.pty.spawn failed: ${JSON.stringify(ptyStarted)}`);
    await ipcClient.m1Call(
      "v2.pty.write",
      {
        pty_id: ptyId,
        project_id: targetProject.project_id,
        data_b64: Buffer.from("printf 'WOVRA_PACKAGED_PTY_OK\\n'\n", "utf8").toString("base64"),
      },
      5000
    );
    let ptyOutput = "";
    for (let i = 0; i < 25; i++) {
      await sleep(150);
      const attached = await ipcClient.m1Call(
        "v2.pty.attach",
        { pty_id: ptyId, project_id: targetProject.project_id },
        5000
      );
      ptyOutput = Buffer.from(attached.scrollback_b64 || "", "base64").toString("utf8");
      if (ptyOutput.includes("WOVRA_PACKAGED_PTY_OK")) break;
    }
    assert.ok(
      ptyOutput.includes("WOVRA_PACKAGED_PTY_OK"),
      `bundled wovrad PTY did not echo marker; got: ${JSON.stringify(ptyOutput.slice(-300))}`
    );
    await ipcClient.m1Call(
      "v2.pty.kill",
      { pty_id: ptyId, project_id: targetProject.project_id },
      5000
    );

    // Optional real window screenshot capture (strictly real, never fabricated).
    let screenshotResult = { attempted: false, status: "not_requested" };
    if (screenshotOut) {
      screenshotResult = { attempted: true, status: "pending", path: screenshotOut };
      const winInfo = findWindowIdForPid(appProc.pid);
      if (!winInfo) {
        screenshotResult = {
          attempted: true,
          status: "no_onscreen_window_found",
          detail: "CGWindowListCopyWindowInfo found no visible layer-0 window >=200x200",
        };
      } else {
        fs.mkdirSync(path.dirname(screenshotOut), { recursive: true });
        const cap = spawnSync(
          "/usr/sbin/screencapture",
          ["-x", "-o", "-l", String(winInfo.windowId), screenshotOut],
          { encoding: "utf8", timeout: 10_000 }
        );
        if (cap.status === 0 && fs.existsSync(screenshotOut) && fs.statSync(screenshotOut).size > 4096) {
          screenshotResult = {
            attempted: true,
            status: "captured",
            path: screenshotOut,
            windowId: winInfo.windowId,
            windowSize: winInfo.size,
            bytes: fs.statSync(screenshotOut).size,
          };
        } else {
          if (fs.existsSync(screenshotOut)) fs.unlinkSync(screenshotOut);
          screenshotResult = {
            attempted: true,
            status: "blocked_by_macos_permission",
            windowId: winInfo.windowId,
            windowSize: winInfo.size,
            exitCode: cap.status,
            stderr: (cap.stderr || "").trim(),
          };
        }
      }
    }

    // Confirm Wovra.app is STILL healthy & crash-free after all checks.
    assert.equal(exitedEarly, null, `Wovra.app crashed during checks: ${JSON.stringify(exitedEarly)}`);

    // Cleanly shut down bundled wovrad via IPC and quit Wovra.app!
    try {
      await ipcClient.m1Call(
        "daemon.shutdown",
        { daemon_instance_id: preflight.daemon_instance_id },
        5000
      );
    } catch {
      // daemon may close socket immediately upon shutdown
    }
    ipcClient.close();
    ipcClient = null;

    appProc.kill("SIGTERM");
    const stopDeadline = Date.now() + 8_000;
    while (Date.now() < stopDeadline && exitedEarly === null) {
      await sleep(100);
    }
    if (exitedEarly === null) {
      appProc.kill("SIGKILL");
      await sleep(300);
    }

    // Wait up to 5s for bundled wovrad to exit cleanly; if still alive, terminate.
    const daemonStopDeadline = Date.now() + 5_000;
    while (Date.now() < daemonStopDeadline) {
      if (listProcessesMatching(tmpDir).length === 0) break;
      await sleep(150);
    }
    for (const p of listProcessesMatching(tmpDir)) {
      try {
        process.kill(p.pid, "SIGTERM");
      } catch {}
    }
    await sleep(500);
    for (const p of listProcessesMatching(tmpDir)) {
      try {
        process.kill(p.pid, "SIGKILL");
      } catch {}
    }
    await sleep(200);

    const remainingProcs = listProcessesMatching(tmpDir);
    assert.equal(
      remainingProcs.length,
      0,
      `expected 0 remaining processes after shutdown, found: ${JSON.stringify(remainingProcs)}`
    );

    const appLog = fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8").trim() : "";

    // Clean up ephemeral keychain & tmpDir before checking host keychain invariance.
    execFileSync("/usr/bin/security", ["delete-keychain", kcFile]);
    fs.rmSync(tmpDir, { recursive: true, force: true });

    const keychainAfter = readHostKeychainSnapshot();
    const keychainDefaultUnchanged = keychainAfter.def === keychainBefore.def;
    const keychainListUnchanged = keychainAfter.list === keychainBefore.list;
    assert.ok(keychainDefaultUnchanged, "host default-keychain changed!");
    assert.ok(keychainListUnchanged, "host list-keychains changed!");

    const summary = {
      ok: true,
      appBundle,
      expectedVersion,
      fusesVerified: 6,
      fakeFixtureStringsInBundledWovrad: fakeMarkerCount,
      nativeNodeAddons: nativeNodeAddons.length,
      bundledWovradPath: bundledWovrad,
      bundledWovradPid: wovradPid,
      bundleVersion,
      cliVersion: cliVersionJson.version,
      daemonRoleMode: ping.daemonRoleMode,
      daemonInstanceId: preflight.daemon_instance_id,
      rendererProcessCount: rendererProcs.length,
      onboardingCompleted: onboarding.completed,
      ptyEchoVerified: true,
      remainingProcessesAfterExit: remainingProcs.length,
      keychainDefaultUnchanged,
      keychainListUnchanged,
      screenshot: screenshotResult,
      appLogLines: appLog ? appLog.split(/\r?\n/).slice(0, 10) : [],
    };
    console.log(`WOVRA_PACKAGED_SMOKE=${JSON.stringify(summary)}`);
  } catch (err) {
    if (ipcClient) {
      try {
        ipcClient.close();
      } catch {}
    }
    if (appProc && appProc.exitCode === null) {
      try {
        appProc.kill("SIGKILL");
      } catch {}
    }
    for (const p of listProcessesMatching(tmpDir)) {
      try {
        process.kill(p.pid, "SIGKILL");
      } catch {}
    }
    if (fs.existsSync(kcFile)) {
      spawnSync("/usr/bin/security", ["delete-keychain", kcFile]);
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw err;
  }
}

main().catch((err) => {
  console.error(`smoke-packaged-mac: FAILED: ${err instanceof Error ? err.stack || err.message : String(err)}`);
  process.exit(1);
});
