#!/usr/bin/env node
/**
 * Isolated end-to-end smoke test for the packaged macOS `Wovra.app` bundle.
 *
 * Isolation & verification scope:
 * - Uses a strict minimal environment allowlist from the very first Git/CLI/App subprocess:
 *   private temp HOME, TMPDIR, fixed `/bin/sh`, minimal system PATH (`/usr/bin:/bin:/usr/sbin:/sbin`),
 *   disabled host Git config/hooks (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
 *   `core.hooksPath=/dev/null`, zero `GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE`), empty private
 *   `CODEX_HOME`/`CLAUDE_CONFIG_DIR`/`GEMINI_CONFIG_DIR`/`ANTIGRAVITY_CONFIG_DIR`/`XDG_*`, and
 *   explicit non-existent overrides for `WOVRA_CODEX_BIN`/`WOVRA_CLAUDE_BIN`/`WOVRA_AGY_BIN`/
 *   `WOVRA_ACP_BIN` inside a private read-only directory so adapters NEVER fall back to absolute-
 *   path host CLI discovery (`/Applications/...`, `/opt/homebrew/bin/...`)!
 * - Uses a standalone ephemeral Keychain file (`WOVRA_KEYCHAIN_FILE`) that scopes Wovra's own
 *   credential backend and verifies host `default-keychain` / `list-keychains` invariance
 *   (note: absolute OS-wide zero-keychain-write isolation requires a separate macOS user account).
 * - Launches the real packaged `Wovra.app/Contents/MacOS/Wovra` without `WOVRA_DAEMON_BIN` so the
 *   app MUST discover and spawn its own bundled `Contents/Resources/bin/wovrad`.
 * - Verifies all 6 Electron Fuses, 0 `WOVRA_TEST_FAKE` strings in bundled `wovrad`, 0 `.node`
 *   native addons, `Info.plist` `CFBundleShortVersionString` & bundled `wovra --version` == expected
 *   version, live sandboxed Renderer process, bundled `wovrad` executable path, `ping` PID/account/
 *   workspace/role-mode + `daemon.update.preflight` `daemon_pid`/`daemon_instance_id`, strict
 *   provider isolation via `v2.provider.status_all` (all 3 providers unauthenticated with exact
 *   private disabled `binary_path`) + `m1.overview` ACP adapter check, canonical repo_path/PTY cwd
 *   match + split-token standalone PTY output verification, safe non-destructive optional window
 *   screenshot capture, and signal-protected unified exit/teardown with `LC_ALL=C` `ps` tracking
 *   (preserving temp artifacts if process cleanup cannot be verified).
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
  createLifecycleController,
  filterOwnedProcesses,
  hasStandalonePtyOutputLine,
  listProcessesStrict,
  matchCanonicalProject,
  readHostKeychainSnapshot,
  settleDaemonExitMode,
  signalVerifiedOwnedProcess,
  verifyProviderIsolation,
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

  const ownedRegistry = new Map();

  let appProc = null;
  let appExited = null;
  let appSpawnError = null;
  let ipcClient = null;
  let wovradPid = null;
  let daemonInstanceId = null;
  let activePty = null;
  let appLogText = "";

  const ownershipCtx = () => ({
    appPid: appProc?.pid ?? null,
    appBundle,
    userDataDir,
    bundledWovrad,
    sockPath,
    registry: ownedRegistry,
  });

  const teardownState = {
    appExit: { mode: "not_started", code: null, signal: null },
    daemonShutdownRpc: { status: "not_requested", error: null },
    daemonExitMode: "not_started",
    forceKilledPids: [],
    remainingOwnedProcesses: null,
    processCleanupVerified: false,
    preservedTempDir: null,
    keychainDefaultUnchanged: false,
    keychainListUnchanged: false,
  };

  const formatAbortLine = (sig, teardownErr) =>
    `smoke-packaged-mac: aborted by ${sig}` +
    (teardownErr ? `; cleanup error: ${teardownErr.message}` : "") +
    (teardownState.preservedTempDir ? `; preserved temp dir: ${teardownState.preservedTempDir}` : "");

  const lifecycle = createLifecycleController({
    onSignalFallbackExit: (sig, exitCode, teardownErr) => {
      console.error(formatAbortLine(sig, teardownErr));
      process.exit(exitCode);
    },
    teardown: async () => {
      const errors = [];

      if (ipcClient && activePty) {
        try {
          await ipcClient.m1Call("v2.pty.kill", activePty, 3_000);
        } catch {
          // best-effort PTY teardown
        }
        activePty = null;
      }

      // Snapshot owned processes BEFORE shutdown so any children are registered with `(pid, lstart)`
      // before daemon exit could reparent them under PID 1.
      try {
        filterOwnedProcesses(listProcessesStrict(), ownershipCtx());
      } catch {
        // strictly re-checked below
      }

      if (ipcClient && daemonInstanceId) {
        try {
          await ipcClient.m1Call("daemon.shutdown", { daemon_instance_id: daemonInstanceId }, 5_000);
          teardownState.daemonShutdownRpc = { status: "confirmed", error: null };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const isDisconnect = /closed|ECONNRESET|EPIPE|EOF|end of stream|disconnect/i.test(msg);
          teardownState.daemonShutdownRpc = {
            status: isDisconnect ? "socket_closed" : "failed",
            error: msg,
          };
        }
      }
      if (ipcClient) {
        try {
          ipcClient.close();
        } catch {}
        ipcClient = null;
      }

      if (appProc) {
        if (appSpawnError !== null) {
          teardownState.appExit = { mode: "spawn_error", code: null, signal: null };
        } else if (appExited !== null) {
          teardownState.appExit = {
            mode: "exited_before_teardown",
            code: appExited.code,
            signal: appExited.sig,
          };
        } else {
          try {
            appProc.kill("SIGTERM");
          } catch {}
          const stopDeadline = Date.now() + 8_000;
          while (Date.now() < stopDeadline && appExited === null) {
            await sleep(100);
          }
          if (appExited !== null) {
            const expectedClean = appExited.code === 0 || appExited.sig === "SIGTERM";
            teardownState.appExit = {
              mode: expectedClean ? "graceful_sigterm" : "unexpected_exit",
              code: appExited.code,
              signal: appExited.sig,
            };
          } else {
            if (appProc.pid) teardownState.forceKilledPids.push(appProc.pid);
            try {
              appProc.kill("SIGKILL");
            } catch {}
            const killDeadline = Date.now() + 3_000;
            while (Date.now() < killDeadline && appExited === null) {
              await sleep(100);
            }
            teardownState.appExit = {
              mode: "force_killed",
              code: appExited?.code ?? null,
              signal: appExited?.sig ?? "SIGKILL",
            };
          }
        }
      }

      // Wait for ALL verified owned processes; track daemon exit independently of helper stragglers!
      let verifiedZeroRemaining = false;
      let daemonExitedInGrace = false;
      let daemonTermSignaled = false;
      let daemonKillSignaled = false;
      let daemonStillRunning = false;
      let psVerified = false;
      try {
        const ownership = ownershipCtx();
        const graceDeadline = Date.now() + 5_000;
        let remaining = filterOwnedProcesses(listProcessesStrict(), ownership);
        while (remaining.length > 0 && Date.now() < graceDeadline) {
          await sleep(150);
          remaining = filterOwnedProcesses(listProcessesStrict(), ownership);
        }

        const daemonAliveAfterGrace = remaining.some((p) => p.role === "wovrad");
        daemonExitedInGrace = !daemonAliveAfterGrace;

        if (remaining.length > 0) {
          for (const p of remaining) {
            const res = signalVerifiedOwnedProcess(p, "SIGTERM", { ownership });
            if (res.signaled && p.role === "wovrad") daemonTermSignaled = true;
          }
          const termDeadline = Date.now() + 4_000;
          remaining = filterOwnedProcesses(listProcessesStrict(), ownership);
          while (remaining.length > 0 && Date.now() < termDeadline) {
            await sleep(150);
            remaining = filterOwnedProcesses(listProcessesStrict(), ownership);
          }
          if (remaining.length > 0) {
            for (const p of remaining) {
              const res = signalVerifiedOwnedProcess(p, "SIGKILL", { ownership });
              if (res.signaled) {
                teardownState.forceKilledPids.push(p.pid);
                if (p.role === "wovrad") daemonKillSignaled = true;
              }
            }
            const killDeadline = Date.now() + 2_000;
            remaining = filterOwnedProcesses(listProcessesStrict(), ownership);
            while (remaining.length > 0 && Date.now() < killDeadline) {
              await sleep(100);
              remaining = filterOwnedProcesses(listProcessesStrict(), ownership);
            }
          }
        }

        const finalOwned = filterOwnedProcesses(listProcessesStrict(), ownership);
        psVerified = true;
        daemonStillRunning = finalOwned.some((p) => p.role === "wovrad");
        teardownState.remainingOwnedProcesses = finalOwned.length;
        if (finalOwned.length > 0) {
          errors.push(`owned processes still alive after cleanup: ${JSON.stringify(finalOwned)}`);
        } else {
          verifiedZeroRemaining = true;
          teardownState.processCleanupVerified = true;
        }
      } catch (psErr) {
        psVerified = false;
        teardownState.remainingOwnedProcesses = null;
        errors.push(`process verification during cleanup failed: ${psErr.message}`);
      }

      const daemonEverSeen =
        Boolean(wovradPid) || [...ownedRegistry.values()].some((entry) => entry.role === "wovrad");
      teardownState.daemonExitMode = settleDaemonExitMode({
        daemonEverSeen,
        daemonShutdownRpcStatus: teardownState.daemonShutdownRpc.status,
        daemonExitedInGrace,
        daemonTermSignaled,
        daemonKillSignaled,
        daemonStillRunning,
        psVerified,
      });

      try {
        if (fs.existsSync(logPath)) {
          appLogText = fs.readFileSync(logPath, "utf8").trim();
        }
      } catch {}

      if (verifiedZeroRemaining) {
        if (fs.existsSync(kcFile)) {
          const del = spawnSync("/usr/bin/security", ["delete-keychain", kcFile], {
            encoding: "utf8",
            env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL: "C", LANG: "C" },
          });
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
      } else {
        teardownState.preservedTempDir = tmpDir;
        errors.push(`preserved ${tmpDir} because process cleanup was not verified zero-remaining`);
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
    },
  });

  lifecycle.arm();

  let mainErr = null;
  let summary = null;
  try {
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(privateTmpDir, { recursive: true });
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(userDataDir, { recursive: true });
    fs.mkdirSync(kcDir, { recursive: true, mode: 0o700 });
    for (const sub of [
      ".config",
      ".local/share",
      ".cache",
      ".codex-empty",
      ".claude-empty",
      ".gemini-empty",
      ".antigravity-empty",
    ]) {
      fs.mkdirSync(path.join(homeDir, sub), { recursive: true });
    }
    const disabledBinDir = path.join(homeDir, ".disabled-providers");
    fs.mkdirSync(disabledBinDir, { recursive: true, mode: 0o500 });

    const gitEnv = buildIsolatedGitEnv({ homeDir, tmpDir: privateTmpDir });
    const appEnv = buildIsolatedAppEnv({
      homeDir,
      tmpDir: privateTmpDir,
      workspaceDir,
      kcFile,
      account: "packaged-smoke",
      workspace: "smoke-w1",
    });

    lifecycle.assertNotAborted("bundled CLI version check");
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

    lifecycle.assertNotAborted("ephemeral keychain creation");
    execFileSync("/usr/bin/security", ["create-keychain", "-p", "wovra-smoke", kcFile], { env: gitEnv });
    execFileSync("/usr/bin/security", ["set-keychain-settings", kcFile], { env: gitEnv });
    const keychainAfterCreate = readHostKeychainSnapshot();
    assert.equal(keychainAfterCreate.def, keychainBefore.def, "create-keychain mutated default keychain");
    assert.equal(keychainAfterCreate.list, keychainBefore.list, "create-keychain mutated keychain list");

    lifecycle.assertNotAborted("scratch git repo init");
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

    lifecycle.assertNotAborted("packaged app spawn");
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
      lifecycle.assertNotAborted("waiting for wovrad.sock");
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
    lifecycle.assertNotAborted("post-startup verification");
    assert.equal(appSpawnError, null, `Wovra.app spawn error: ${appSpawnError?.message}`);
    assert.equal(appExited, null, `Wovra.app crashed after startup: ${JSON.stringify(appExited)}`);

    const ownedProcs = filterOwnedProcesses(listProcessesStrict(), ownershipCtx());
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

    lifecycle.assertNotAborted("IPC ping");
    const ping = await ipcClient.ping();
    assert.equal(ping.pid, wovradPid, `wovrad ping pid mismatch: ping=${ping.pid}, ps=${wovradPid}`);
    assert.equal(
      ping.daemonRoleMode,
      "embedded-home",
      `unexpected daemonRoleMode: ${JSON.stringify(ping)}`
    );
    assert.equal(ping.accountId, "packaged-smoke");
    assert.equal(ping.workspace, "smoke-w1");

    lifecycle.assertNotAborted("daemon.update.preflight");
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

    lifecycle.assertNotAborted("v2.onboarding.status");
    const onboarding = await ipcClient.m1Call("v2.onboarding.status", { include_probes: false }, 5000);
    assert.equal(onboarding.completed, false, "fresh isolated HOME should start with completed=false");

    // Strictly verify all 3 provider CLIs (`v2.provider.status_all`) AND all 4 external CLI
    // adapters including ACP (`m3.adapters.list`) are pinned to our private non-existent disabled
    // override paths, unavailable/unauthenticated, and never probed from host paths!
    lifecycle.assertNotAborted("v2.provider.status_all");
    const providerStatusRes = await ipcClient.m1Call(
      "v2.provider.status_all",
      { refresh: true, include_quota: false },
      10_000
    );
    lifecycle.assertNotAborted("m3.adapters.list");
    const adaptersRes = await ipcClient.m1Call("m3.adapters.list", {}, 5000);
    const providerIsolation = verifyProviderIsolation({
      providers: providerStatusRes?.providers,
      adapters: adaptersRes?.adapters,
      expectedBins: {
        antigravity: appEnv.WOVRA_AGY_BIN,
        codex: appEnv.WOVRA_CODEX_BIN,
        claude: appEnv.WOVRA_CLAUDE_BIN,
        acp: appEnv.WOVRA_ACP_BIN,
      },
    });

    lifecycle.assertNotAborted("v2.home.status");
    const homeStatus = await ipcClient.m1Call("v2.home.status", {}, 5000);
    assert.ok(homeStatus && typeof homeStatus === "object", "v2.home.status must return object");

    lifecycle.assertNotAborted("v2.project.list");
    const projects = await ipcClient.m1Call("v2.project.list", {}, 5000);
    assert.ok(Array.isArray(projects.projects), "v2.project.list must return array");

    const targetProject = matchCanonicalProject(projects.projects, workspaceDir);
    const expectedRepoReal = fs.realpathSync(workspaceDir);

    lifecycle.assertNotAborted("v2.pty.spawn");
    const ptyStarted = await ipcClient.m1Call(
      "v2.pty.spawn",
      { project_id: targetProject.project_id, cols: 80, rows: 24 },
      5000
    );
    const ptyInfo = ptyStarted.pty || ptyStarted;
    const ptyId = ptyInfo.pty_id;
    assert.ok(ptyId, `v2.pty.spawn failed: ${JSON.stringify(ptyStarted)}`);
    activePty = { pty_id: ptyId, project_id: targetProject.project_id };

    // Snapshot owned process tree while PTY child is alive so `(pid, lstart)` is recorded in registry.
    filterOwnedProcesses(listProcessesStrict(), ownershipCtx());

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

    lifecycle.assertNotAborted("v2.pty.write");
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
      lifecycle.assertNotAborted("waiting for PTY output");
      await sleep(150);
      lifecycle.assertNotAborted("v2.pty.attach");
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
    lifecycle.assertNotAborted("v2.pty.kill");
    await ipcClient.m1Call(
      "v2.pty.kill",
      { pty_id: ptyId, project_id: targetProject.project_id },
      5000
    );
    activePty = null;

    lifecycle.assertNotAborted("optional screenshot capture");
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
      hostProviderClisIsolated: true,
      verifiedProviders: providerIsolation.verifiedProviders,
      verifiedAdapters: providerIsolation.verifiedAdapters,
      ptyCwdVerified: true,
      ptySplitExecVerified: true,
      screenshot: screenshotResult,
    };
  } catch (err) {
    mainErr = err;
  }

  // Single unified exit gate: awaits teardown while keeping signals armed, then disarms, and
  // NEVER emits `ok:true` if a signal aborted the run (even during teardown)!
  const outcome = await lifecycle.finalize(mainErr);
  if (outcome.kind === "aborted") {
    console.error(formatAbortLine(outcome.signal, outcome.teardownError));
    process.exit(outcome.exitCode);
  }
  if (outcome.kind === "error") {
    const parts = [];
    if (outcome.mainError) parts.push(outcome.mainError.stack || outcome.mainError.message);
    if (outcome.teardownError) parts.push(`cleanup error: ${outcome.teardownError.message}`);
    if (teardownState.preservedTempDir) {
      parts.push(`preserved temp dir: ${teardownState.preservedTempDir}`);
    }
    throw new Error(parts.join("\n"));
  }

  summary.appExit = teardownState.appExit;
  summary.daemonShutdownRpc = teardownState.daemonShutdownRpc;
  summary.daemonExitMode = teardownState.daemonExitMode;
  summary.forceKilledPids = teardownState.forceKilledPids;
  summary.remainingProcessesAfterExit = teardownState.remainingOwnedProcesses;
  summary.processCleanupVerified = teardownState.processCleanupVerified;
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
