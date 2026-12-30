#!/usr/bin/env node
/**
 * Isolated end-to-end smoke test for the packaged macOS `Wovra.app` bundle.
 *
 * Isolation & verification scope:
 * - Uses a strict minimal environment allowlist from the very first Git/CLI/App subprocess:
 *   private temp HOME, TMPDIR, fixed `/bin/sh`, minimal system PATH (`/usr/bin:/bin:/usr/sbin:/sbin`
 *   so host provider CLIs are not discovered), disabled host Git config/hooks (`GIT_CONFIG_NOSYSTEM=1`,
 *   `GIT_CONFIG_GLOBAL=/dev/null`, `core.hooksPath=/dev/null`, zero `GIT_DIR`/`GIT_WORK_TREE`/
 *   `GIT_INDEX_FILE`), empty private `CODEX_HOME`/`CLAUDE_CONFIG_DIR`/`GEMINI_CONFIG_DIR`/`XDG_*`,
 *   and a standalone ephemeral Keychain file (`WOVRA_KEYCHAIN_FILE`) that scopes Wovra's own
 *   credential backend and verifies host `default-keychain` / `list-keychains` invariance
 *   (note: absolute OS-wide zero-keychain-write isolation requires a separate macOS user account).
 * - Launches the real packaged `Wovra.app/Contents/MacOS/Wovra` without `WOVRA_DAEMON_BIN` so the
 *   app MUST discover and spawn its own bundled `Contents/Resources/bin/wovrad`.
 * - Verifies all 6 Electron Fuses, 0 `WOVRA_TEST_FAKE` strings in bundled `wovrad`, 0 `.node`
 *   native addons, `Info.plist` `CFBundleShortVersionString` & bundled `wovra --version` == expected
 *   version, live sandboxed Renderer process, bundled `wovrad` executable path, `ping` PID/account/
 *   workspace/role-mode + `daemon.update.preflight` `daemon_pid`/`daemon_instance_id`, onboarding &
 *   project RPCs, canonical repo_path/PTY cwd match + split-token standalone PTY output verification,
 *   safe non-destructive optional window screenshot capture, unified idempotent shutdown/signal
 *   cleanup with strict `ps` ownership verification and 0 leftover owned processes.
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import {
  buildIsolatedAppEnv,
  buildIsolatedGitEnv,
  captureWindowScreenshot,
  createCleanupController,
  filterOwnedProcesses,
  hasStandalonePtyOutputLine,
  listProcessesStrict,
  matchCanonicalProject,
  readHostKeychainSnapshot,
} from "./smoke-packaged-mac-helpers.mjs";

const require = createRequire(import.meta.url);
const fuses = require("./fuses.cjs");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function countStringsMatches(filePath, needle) {
  const res = spawnSync("/usr/bin/strings", [filePath], {
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
  });
  if (res.error || res.status !== 0) {
    throw new Error(`strings failed for ${filePath}: ${res.error?.message || res.stderr}`);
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

  // 3. Verify bundle Info.plist version == expectedVersion.
  const bundleVersion = execFileSync(
    "/usr/bin/plutil",
    ["-extract", "CFBundleShortVersionString", "raw", path.join(appBundle, "Contents", "Info.plist")],
    { encoding: "utf8" }
  ).trim();
  assert.equal(bundleVersion, expectedVersion, `Info.plist version mismatch: ${bundleVersion}`);

  const keychainBefore = readHostKeychainSnapshot();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-packaged-smoke-"));
  const homeDir = path.join(tmpDir, "home");
  const privateTmpDir = path.join(tmpDir, "tmp");
  const workspaceDir = path.join(tmpDir, "workspace");
  const userDataDir = path.join(tmpDir, "userdata");
  const kcDir = path.join(tmpDir, "keychain");
  const kcFile = path.join(kcDir, "smoke.keychain-db");
  const logPath = path.join(tmpDir, "app.log");
  const sockPath = path.join(homeDir, ".wovra", "wovrad.sock");

  let appProc = null;
  let appExited = null;
  let appSpawnError = null;
  let ipcClient = null;
  let wovradPid = null;
  let daemonInstanceId = null;
  let activePty = null;
  let appLogText = "";

  const teardownState = {
    appExitMode: "not_started",
    daemonExitMode: "not_started",
    forceKilledPids: [],
    remainingOwnedProcesses: 0,
    keychainDefaultUnchanged: false,
    keychainListUnchanged: false,
  };

  const cleanupCtrl = createCleanupController(async () => {
    const errors = [];

    if (ipcClient && activePty) {
      try {
        await ipcClient.m1Call("v2.pty.kill", activePty, 3_000);
      } catch {
        // best-effort PTY teardown
      }
      activePty = null;
    }

    let ipcShutdownRequested = false;
    if (ipcClient && daemonInstanceId) {
      try {
        await ipcClient.m1Call("daemon.shutdown", { daemon_instance_id: daemonInstanceId }, 5_000);
        ipcShutdownRequested = true;
      } catch {
        ipcShutdownRequested = true;
      }
    }
    if (ipcClient) {
      try {
        ipcClient.close();
      } catch {}
      ipcClient = null;
    }

    if (appProc) {
      if (appExited !== null || appSpawnError !== null) {
        teardownState.appExitMode = "already_exited";
      } else {
        try {
          appProc.kill("SIGTERM");
        } catch {}
        const stopDeadline = Date.now() + 8_000;
        while (Date.now() < stopDeadline && appExited === null) {
          await sleep(100);
        }
        if (appExited !== null) {
          teardownState.appExitMode = "graceful";
        } else {
          teardownState.appExitMode = "force_killed";
          if (appProc.pid) teardownState.forceKilledPids.push(appProc.pid);
          try {
            appProc.kill("SIGKILL");
          } catch {}
          const killDeadline = Date.now() + 3_000;
          while (Date.now() < killDeadline && appExited === null) {
            await sleep(100);
          }
        }
      }
    }

    const ownedFilter = () =>
      filterOwnedProcesses(listProcessesStrict(), {
        appPid: appProc?.pid ?? null,
        appBundle,
        userDataDir,
        bundledWovrad,
        sockPath,
        wovradPid,
      });

    try {
      const graceDeadline = Date.now() + 5_000;
      let remaining = ownedFilter();
      while (remaining.length > 0 && Date.now() < graceDeadline) {
        await sleep(150);
        remaining = ownedFilter();
      }
      if (remaining.length === 0) {
        if (wovradPid) {
          teardownState.daemonExitMode = ipcShutdownRequested ? "ipc_shutdown" : "graceful";
        }
      } else {
        let sentTermToDaemon = false;
        for (const p of remaining) {
          if (p.role === "wovrad") sentTermToDaemon = true;
          try {
            process.kill(p.pid, "SIGTERM");
          } catch {}
        }
        const termDeadline = Date.now() + 4_000;
        while (remaining.length > 0 && Date.now() < termDeadline) {
          await sleep(150);
          remaining = ownedFilter();
        }
        if (remaining.length === 0 && wovradPid && sentTermToDaemon) {
          teardownState.daemonExitMode = "sigterm";
        } else if (remaining.length > 0) {
          for (const p of remaining) {
            if (p.role === "wovrad") teardownState.daemonExitMode = "sigkill";
            teardownState.forceKilledPids.push(p.pid);
            try {
              process.kill(p.pid, "SIGKILL");
            } catch {}
          }
          const killDeadline = Date.now() + 2_000;
          while (remaining.length > 0 && Date.now() < killDeadline) {
            await sleep(100);
            remaining = ownedFilter();
          }
        }
      }
      const finalOwned = ownedFilter();
      teardownState.remainingOwnedProcesses = finalOwned.length;
      if (finalOwned.length > 0) {
        errors.push(`owned processes still alive after cleanup: ${JSON.stringify(finalOwned)}`);
      }
    } catch (psErr) {
      errors.push(`process verification during cleanup failed: ${psErr.message}`);
    }

    try {
      if (fs.existsSync(logPath)) {
        appLogText = fs.readFileSync(logPath, "utf8").trim();
      }
    } catch {}

    if (fs.existsSync(kcFile)) {
      const del = spawnSync("/usr/bin/security", ["delete-keychain", kcFile], { encoding: "utf8" });
      if (del.error || del.status !== 0) {
        errors.push(
          `failed to delete ephemeral keychain: status=${String(del.status)} ${del.stderr || ""}`
        );
      }
    }
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch (rmErr) {
      errors.push(`failed to remove temp dir ${tmpDir}: ${rmErr.message}`);
    }

    try {
      const keychainAfter = readHostKeychainSnapshot();
      teardownState.keychainDefaultUnchanged = keychainAfter.def === keychainBefore.def;
      teardownState.keychainListUnchanged = keychainAfter.list === keychainBefore.list;
      if (!teardownState.keychainDefaultUnchanged) {
        errors.push("host default-keychain changed during packaged smoke test!");
      }
      if (!teardownState.keychainListUnchanged) {
        errors.push("host list-keychains changed during packaged smoke test!");
      }
    } catch (kcErr) {
      errors.push(`host keychain invariance check failed: ${kcErr.message}`);
    }

    if (errors.length > 0) {
      throw new Error(errors.join("; "));
    }
  });

  const onSignal = (sig, exitCode) => {
    void cleanupCtrl
      .run()
      .catch((err) => {
        console.error(`smoke-packaged-mac: cleanup error on ${sig}: ${err.message}`);
      })
      .finally(() => {
        process.exit(exitCode);
      });
  };
  const onSigInt = () => onSignal("SIGINT", 130);
  const onSigTerm = () => onSignal("SIGTERM", 143);
  const onSigHup = () => onSignal("SIGHUP", 129);
  process.once("SIGINT", onSigInt);
  process.once("SIGTERM", onSigTerm);
  process.once("SIGHUP", onSigHup);

  let mainErr = null;
  let summary = null;
  try {
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(privateTmpDir, { recursive: true });
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(userDataDir, { recursive: true });
    fs.mkdirSync(kcDir, { recursive: true, mode: 0o700 });
    for (const sub of [".config", ".local/share", ".cache", ".codex-empty", ".claude-empty", ".gemini-empty"]) {
      fs.mkdirSync(path.join(homeDir, sub), { recursive: true });
    }

    const gitEnv = buildIsolatedGitEnv({ homeDir, tmpDir: privateTmpDir });
    const appEnv = buildIsolatedAppEnv({
      homeDir,
      tmpDir: privateTmpDir,
      workspaceDir,
      kcFile,
      account: "packaged-smoke",
      workspace: "smoke-w1",
    });

    // Verify bundled wovra CLI version under the same minimal allowlist env.
    const cliVersionRes = spawnSync(bundledWovra, ["--version"], {
      env: appEnv,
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

    execFileSync("/usr/bin/security", ["create-keychain", "-p", "wovra-smoke", kcFile], { env: gitEnv });
    execFileSync("/usr/bin/security", ["set-keychain-settings", kcFile], { env: gitEnv });
    const keychainAfterCreate = readHostKeychainSnapshot();
    assert.equal(keychainAfterCreate.def, keychainBefore.def, "create-keychain mutated default keychain");
    assert.equal(keychainAfterCreate.list, keychainBefore.list, "create-keychain mutated keychain list");

    // Initialize an isolated scratch Git repo using minimal env & core.hooksPath=/dev/null.
    execFileSync("git", ["-c", "core.hooksPath=/dev/null", "init", "-q", "-b", "main"], {
      cwd: workspaceDir,
      env: gitEnv,
    });
    fs.writeFileSync(path.join(workspaceDir, "hello.txt"), "packaged smoke v1\n", "utf8");
    execFileSync("git", ["-c", "core.hooksPath=/dev/null", "add", "hello.txt"], {
      cwd: workspaceDir,
      env: gitEnv,
    });
    execFileSync(
      "git",
      [
        "-c",
        "core.hooksPath=/dev/null",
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
      { cwd: workspaceDir, env: gitEnv }
    );

    const logFd = fs.openSync(logPath, "w");
    appProc = spawn(appExec, [`--user-data-dir=${userDataDir}`], {
      env: appEnv,
      stdio: ["ignore", logFd, logFd],
    });
    fs.closeSync(logFd);
    appProc.once("error", (err) => {
      appSpawnError = err;
    });
    appProc.once("exit", (code, sig) => {
      appExited = { code, sig };
    });

    const readyPath = `${sockPath}.ready`;
    const deadline = Date.now() + 20_000;
    while (Date.now() < deadline) {
      if (appSpawnError) {
        throw new Error(`failed to spawn Wovra.app: ${appSpawnError.message}`);
      }
      if (appExited) {
        throw new Error(
          `Wovra.app exited prematurely: ${JSON.stringify(appExited)}\n${fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8") : ""}`
        );
      }
      if (fs.existsSync(sockPath) && fs.existsSync(readyPath)) break;
      await sleep(200);
    }
    assert.ok(fs.existsSync(sockPath), `wovrad.sock not created within 20s at ${sockPath}`);
    assert.ok(fs.existsSync(readyPath), `wovrad.sock.ready not created at ${readyPath}`);

    await sleep(2500);
    assert.equal(appSpawnError, null, `Wovra.app spawn error: ${appSpawnError?.message}`);
    assert.equal(appExited, null, `Wovra.app crashed after startup: ${JSON.stringify(appExited)}`);

    const allProcs = listProcessesStrict();
    const ownedProcs = filterOwnedProcesses(allProcs, {
      appPid: appProc.pid,
      appBundle,
      userDataDir,
      bundledWovrad,
      sockPath,
      wovradPid: null,
    });
    const rendererProcs = ownedProcs.filter(
      (p) => p.role === "app_helper" && p.command.includes("Wovra Helper (Renderer)")
    );
    const bundledWovradProcs = ownedProcs.filter((p) => p.role === "wovrad");
    assert.ok(
      rendererProcs.length >= 1,
      `expected live sandboxed Wovra Helper (Renderer) process, got: ${JSON.stringify(ownedProcs)}`
    );
    assert.equal(
      bundledWovradProcs.length,
      1,
      `expected exactly 1 bundled wovrad process at ${bundledWovrad}, got: ${JSON.stringify(ownedProcs)}`
    );
    wovradPid = bundledWovradProcs[0].pid;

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
    daemonInstanceId = preflight.daemon_instance_id;

    const onboarding = await ipcClient.m1Call("v2.onboarding.status", { include_probes: false }, 5000);
    assert.equal(onboarding.completed, false, "fresh isolated HOME should start with completed=false");

    const homeStatus = await ipcClient.m1Call("v2.home.status", {}, 5000);
    assert.ok(homeStatus && typeof homeStatus === "object", "v2.home.status must return object");

    const projects = await ipcClient.m1Call("v2.project.list", {}, 5000);
    assert.ok(Array.isArray(projects.projects), "v2.project.list must return array");

    const targetProject = matchCanonicalProject(projects.projects, workspaceDir);
    const expectedRepoReal = fs.realpathSync(workspaceDir);

    const ptyStarted = await ipcClient.m1Call(
      "v2.pty.spawn",
      { project_id: targetProject.project_id, cols: 80, rows: 24 },
      5000
    );
    const ptyInfo = ptyStarted.pty || ptyStarted;
    const ptyId = ptyInfo.pty_id;
    assert.ok(ptyId, `v2.pty.spawn failed: ${JSON.stringify(ptyStarted)}`);
    activePty = { pty_id: ptyId, project_id: targetProject.project_id };

    assert.ok(
      typeof ptyInfo.cwd === "string" && ptyInfo.cwd.length > 0,
      `v2.pty.spawn must report cwd: ${JSON.stringify(ptyStarted)}`
    );
    assert.equal(
      fs.realpathSync(ptyInfo.cwd),
      expectedRepoReal,
      `PTY cwd ${ptyInfo.cwd} does not match canonical workspace ${expectedRepoReal}`
    );

    const tokenA = `WOVRA_PTY_${crypto.randomBytes(4).toString("hex")}`;
    const tokenB = `_${crypto.randomBytes(4).toString("hex")}`;
    const expectedToken = `${tokenA}${tokenB}`;
    const ptyCmd = `printf '%s%s\\n' '${tokenA}' '${tokenB}'\n`;
    await ipcClient.m1Call(
      "v2.pty.write",
      {
        pty_id: ptyId,
        project_id: targetProject.project_id,
        data_b64: Buffer.from(ptyCmd, "utf8").toString("base64"),
      },
      5000
    );
    let ptyOutput = "";
    let ptyExecuted = false;
    for (let i = 0; i < 30; i++) {
      await sleep(150);
      const attached = await ipcClient.m1Call(
        "v2.pty.attach",
        { pty_id: ptyId, project_id: targetProject.project_id },
        5000
      );
      ptyOutput = Buffer.from(attached.scrollback_b64 || "", "base64").toString("utf8");
      if (hasStandalonePtyOutputLine(ptyOutput, expectedToken)) {
        ptyExecuted = true;
        break;
      }
    }
    assert.ok(
      ptyExecuted,
      `bundled wovrad PTY did not execute split printf for ${expectedToken}; tail: ${JSON.stringify(ptyOutput.slice(-300))}`
    );
    await ipcClient.m1Call(
      "v2.pty.kill",
      { pty_id: ptyId, project_id: targetProject.project_id },
      5000
    );
    activePty = null;

    const screenshotResult = screenshotOut
      ? captureWindowScreenshot({
          pid: appProc.pid,
          targetPath: screenshotOut,
          tmpDir: privateTmpDir,
        })
      : { attempted: false, status: "not_requested" };

    assert.equal(appExited, null, `Wovra.app crashed during checks: ${JSON.stringify(appExited)}`);

    summary = {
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
      daemonInstanceId,
      rendererProcessCount: rendererProcs.length,
      onboardingCompleted: onboarding.completed,
      ptyCwdVerified: true,
      ptySplitExecVerified: true,
      screenshot: screenshotResult,
    };
  } catch (err) {
    mainErr = err;
  } finally {
    process.removeListener("SIGINT", onSigInt);
    process.removeListener("SIGTERM", onSigTerm);
    process.removeListener("SIGHUP", onSigHup);
    let cleanupErr = null;
    try {
      await cleanupCtrl.run();
    } catch (err) {
      cleanupErr = err;
    }
    if (mainErr) {
      if (cleanupErr) {
        mainErr.message = `${mainErr.message} (cleanup error: ${cleanupErr.message})`;
      }
      throw mainErr;
    }
    if (cleanupErr) {
      throw cleanupErr;
    }
  }

  summary.appExitMode = teardownState.appExitMode;
  summary.daemonExitMode = teardownState.daemonExitMode;
  summary.forceKilledPids = teardownState.forceKilledPids;
  summary.remainingProcessesAfterExit = teardownState.remainingOwnedProcesses;
  summary.keychainDefaultUnchanged = teardownState.keychainDefaultUnchanged;
  summary.keychainListUnchanged = teardownState.keychainListUnchanged;
  summary.appLogLines = appLogText ? appLogText.split(/\r?\n/).slice(0, 10) : [];

  console.log(`WOVRA_PACKAGED_SMOKE=${JSON.stringify(summary)}`);
}

main().catch((err) => {
  console.error(
    `smoke-packaged-mac: FAILED: ${err instanceof Error ? err.stack || err.message : String(err)}`
  );
  process.exit(1);
});
