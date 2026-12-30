import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  buildIsolatedAppEnv,
  buildIsolatedGitEnv,
  captureWindowScreenshot,
  createLifecycleController,
  filterOwnedProcesses,
  findWindowIdForPid,
  hasStandalonePtyOutputLine,
  listProcessesStrict,
  matchCanonicalProject,
  settleDaemonExitMode,
  signalVerifiedOwnedProcess,
  verifyProviderIsolation,
} from "../scripts/smoke-packaged-mac-helpers.mjs";

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

test("P1 #1 (env & provider isolation): allowlist env blocks host overrides AND verifyProviderIsolation strictly enforces all 3 providers + ACP", () => {
  const pollutedHostEnv = {
    USER: "hostuser",
    LOGNAME: "hostuser",
    HOME: "/Users/hostuser",
    PATH: "/opt/homebrew/bin:/Users/hostuser/.local/bin:/usr/bin:/bin",
    SHELL: "/opt/homebrew/bin/zsh",
    GIT_DIR: "/Users/hostuser/real-repo/.git",
    GIT_WORK_TREE: "/Users/hostuser/real-repo",
    GIT_INDEX_FILE: "/Users/hostuser/real-repo/.git/index",
    GIT_CONFIG_PARAMETERS: "'core.hooksPath=/evil'",
    CODEX_HOME: "/Users/hostuser/.codex",
    CLAUDE_CONFIG_DIR: "/Users/hostuser/.claude",
    GEMINI_CONFIG_DIR: "/Users/hostuser/.gemini",
    ANTIGRAVITY_CONFIG_DIR: "/Users/hostuser/.gemini/antigravity-cli",
    ANTHROPIC_API_KEY: "sk-ant-secret",
    OPENAI_API_KEY: "sk-openai-secret",
    WOVRA_CODEX_BIN: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex",
    WOVRA_CLAUDE_BIN: "/opt/homebrew/bin/claude",
    WOVRA_AGY_BIN: "/opt/homebrew/bin/agy",
    WOVRA_ACP_BIN: "/opt/homebrew/bin/acp",
    WOVRA_DAEMON_BIN: "/custom/wovrad",
    WOVRA_E2E_VERIFY: "1",
    WOVRA_DB: "/Users/hostuser/.wovra/real.db",
    WOVRA_SOCKET: "/Users/hostuser/.wovra/wovrad.sock",
  };

  const gitEnv = buildIsolatedGitEnv({
    homeDir: "/tmp/smoke/home",
    tmpDir: "/tmp/smoke/tmp",
    baseEnv: pollutedHostEnv,
  });
  assert.equal(gitEnv.HOME, "/tmp/smoke/home");
  assert.equal(gitEnv.PATH, "/usr/bin:/bin:/usr/sbin:/sbin");
  assert.equal(gitEnv.SHELL, "/bin/sh");
  assert.equal(gitEnv.GIT_CONFIG_NOSYSTEM, "1");
  assert.equal(gitEnv.GIT_CONFIG_GLOBAL, "/dev/null");
  assert.equal(gitEnv.GIT_DIR, undefined);

  const appEnv = buildIsolatedAppEnv({
    homeDir: "/tmp/smoke/home",
    tmpDir: "/tmp/smoke/tmp",
    workspaceDir: "/tmp/smoke/ws",
    kcFile: "/tmp/smoke/kc/smoke.keychain-db",
    baseEnv: pollutedHostEnv,
  });
  const expectedBins = {
    antigravity: appEnv.WOVRA_AGY_BIN,
    codex: appEnv.WOVRA_CODEX_BIN,
    claude: appEnv.WOVRA_CLAUDE_BIN,
    acp: appEnv.WOVRA_ACP_BIN,
  };
  assert.equal(expectedBins.codex, "/tmp/smoke/home/.disabled-providers/codex-disabled");
  assert.equal(expectedBins.claude, "/tmp/smoke/home/.disabled-providers/claude-disabled");
  assert.equal(expectedBins.antigravity, "/tmp/smoke/home/.disabled-providers/agy-disabled");
  assert.equal(expectedBins.acp, "/tmp/smoke/home/.disabled-providers/acp-disabled");
  for (const forbidden of [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "WOVRA_DAEMON_BIN",
    "WOVRA_E2E_VERIFY",
  ]) {
    assert.equal(appEnv[forbidden], undefined, `must not inherit ${forbidden}`);
  }

  const validProviders = [
    { provider: "antigravity", installed: true, authenticated: false, binary_path: expectedBins.antigravity, version: null },
    { provider: "codex", installed: true, authenticated: false, binary_path: expectedBins.codex, version: null },
    { provider: "claude", installed: true, authenticated: false, binary_path: expectedBins.claude, version: null },
  ];
  const validAdapters = [
    { id: "codex", available: false, binary_path: expectedBins.codex, version: null },
    { id: "claude", available: false, binary_path: expectedBins.claude, version: null },
    { id: "antigravity", available: false, binary_path: expectedBins.antigravity, version: null },
    { id: "acp", available: false, binary_path: expectedBins.acp, version: null },
  ];
  assert.deepEqual(
    verifyProviderIsolation({ providers: validProviders, adapters: validAdapters, expectedBins }),
    {
      verifiedProviders: ["antigravity", "claude", "codex"],
      verifiedAdapters: ["acp", "antigravity", "claude", "codex"],
    }
  );

  // Negative cases: missing/empty providers, missing claude, duplicate provider, real host CLI path, null binary_path, or real ACP!
  assert.throws(
    () => verifyProviderIsolation({ providers: undefined, adapters: validAdapters, expectedBins }),
    /did not return providers array/
  );
  assert.throws(
    () => verifyProviderIsolation({ providers: [], adapters: validAdapters, expectedBins }),
    /missing required provider/
  );
  assert.throws(
    () => verifyProviderIsolation({ providers: validProviders.slice(0, 2), adapters: validAdapters, expectedBins }),
    /missing required provider claude/
  );
  assert.throws(
    () =>
      verifyProviderIsolation({
        providers: [validProviders[0], validProviders[0], validProviders[1]],
        adapters: validAdapters,
        expectedBins,
      }),
    /duplicate provider/
  );
  assert.throws(
    () =>
      verifyProviderIsolation({
        providers: [
          validProviders[0],
          {
            provider: "codex",
            installed: true,
            authenticated: false,
            binary_path: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex",
            version: null,
          },
          validProviders[2],
        ],
        adapters: validAdapters,
        expectedBins,
      }),
    /binary_path mismatch/
  );
  assert.throws(
    () =>
      verifyProviderIsolation({
        providers: [
          validProviders[0],
          { provider: "codex", installed: false, authenticated: false, binary_path: null, version: null },
          validProviders[2],
        ],
        adapters: validAdapters,
        expectedBins,
      }),
    /binary_path mismatch/
  );
  assert.throws(
    () =>
      verifyProviderIsolation({
        providers: validProviders,
        adapters: undefined,
        expectedBins,
      }),
    /m3\.adapters\.list did not return adapters array/
  );
  assert.throws(
    () =>
      verifyProviderIsolation({
        providers: validProviders,
        adapters: validAdapters.slice(0, 3),
        expectedBins,
      }),
    /missing required adapter acp/
  );
  assert.throws(
    () =>
      verifyProviderIsolation({
        providers: validProviders,
        adapters: [
          ...validAdapters.slice(0, 3),
          { id: "acp", available: false, binary_path: "/opt/homebrew/bin/acp", version: null },
        ],
        expectedBins,
      }),
    /adapter acp binary_path mismatch/
  );
  assert.throws(
    () =>
      verifyProviderIsolation({
        providers: validProviders,
        adapters: [
          ...validAdapters.slice(0, 3),
          { id: "acp", available: true, binary_path: expectedBins.acp, version: null },
        ],
        expectedBins,
      }),
    /must not be available/
  );
});

test("P1 #1 (ps LC_ALL=C): forces C locale, rejects non-English lstart / empty / missing self PID, and parses real macOS ps", () => {
  // 1) Verify LC_ALL=C and LANG=C are passed explicitly to /bin/ps
  let capturedEnv: Record<string, string> | undefined;
  const rows = listProcessesStrict(
    (_cmd, _args, opts) => {
      capturedEnv = opts?.env;
      return {
        status: 0,
        stdout: `${process.pid} 1 Tue Dec 30 21:20:00 2026 /usr/local/bin/node test\n`,
        stderr: "",
      };
    }
  );
  assert.equal(capturedEnv?.LC_ALL, "C");
  assert.equal(capturedEnv?.LANG, "C");
  assert.equal(rows.length, 1);

  // 2) Non-English locale lstart output with status=0 MUST THROW (never return []!)
  for (const sample of [
    "123 1 二 12 30 21:20:00 2026 /bin/sh\n", // zh_CN.UTF-8
    "123 1 Di 30 Dez 21:20:00 2026 /bin/sh\n", // de_DE.UTF-8
    "123 1 火 12 30 21:20:00 2026 /bin/sh\n", // ja_JP.UTF-8
  ]) {
    assert.throws(
      () => listProcessesStrict(() => ({ status: 0, stdout: sample, stderr: "" }), { expectPid: null }),
      /unparseable|failed to parse/
    );
  }

  // 3) Empty stdout or missing self PID with status=0 MUST THROW
  assert.throws(
    () => listProcessesStrict(() => ({ status: 0, stdout: "\n", stderr: "" }), { expectPid: null }),
    /empty or unparseable/
  );
  assert.throws(
    () =>
      listProcessesStrict(
        () => ({
          status: 0,
          stdout: "999999 1 Tue Dec 30 21:20:00 2026 /bin/sh\n",
          stderr: "",
        }),
        { expectPid: 42 }
      ),
    /expected self pid 42 missing/
  );

  // 4) Non-zero / null status MUST THROW
  assert.throws(
    () => listProcessesStrict(() => ({ status: null, signal: "SIGTERM", stdout: "", stderr: "" })),
    /ps enumeration exited abnormally/
  );

  // 5) Real /bin/ps on darwin parses cleanly including process.pid even if caller env has zh_CN.UTF-8
  if (process.platform === "darwin") {
    const prevLc = process.env.LC_ALL;
    process.env.LC_ALL = "zh_CN.UTF-8";
    try {
      const live = listProcessesStrict();
      assert.ok(live.length > 0);
      assert.ok(live.some((p) => p.pid === process.pid));
    } finally {
      if (prevLc === undefined) delete process.env.LC_ALL;
      else process.env.LC_ALL = prevLc;
    }
  }
});

test("P2 #3: lifecycle controller never emits ok after signal (even mid-finally), preserves teardown error, and absorbs repeated signals", async () => {
  // Case A: Signal arrives while main flow is running, repeated signals mid-teardown, teardown fails
  const fakeProcA = new EventEmitter();
  let teardownCallsA = 0;
  let releaseA!: () => void;
  const gateA = new Promise<void>((r) => {
    releaseA = r;
  });

  const lcA = createLifecycleController({
    target: fakeProcA,
    teardown: async () => {
      teardownCallsA += 1;
      await gateA;
      throw new Error("preserved /tmp/smoke-err because daemon still alive");
    },
  });
  lcA.arm();
  fakeProcA.emit("SIGTERM");
  assert.equal(lcA.isAborted(), true);
  assert.equal(teardownCallsA, 1);
  assert.throws(() => lcA.assertNotAborted("v2.pty.write"), /aborted by SIGTERM/);
  // Repeated signals absorbed while armed
  fakeProcA.emit("SIGTERM");
  fakeProcA.emit("SIGINT");
  assert.equal(lcA.getSignalCount(), 3);
  assert.equal(lcA.isArmed(), true);

  const finalizePromiseA = lcA.finalize(new Error("aborted by SIGTERM before v2.pty.write"));
  releaseA();
  const outcomeA = await finalizePromiseA;
  assert.equal(teardownCallsA, 1);
  assert.equal(lcA.isArmed(), false);
  assert.equal(outcomeA.kind, "aborted");
  assert.equal(outcomeA.exitCode, 143);
  assert.match(outcomeA.teardownError?.message ?? "", /preserved \/tmp\/smoke-err/);

  // Case B: Normal main flow finishes, enters finalize(), and SIGINT arrives WHILE teardown is awaiting!
  // Outcome MUST be `aborted` (exit 130), NEVER `ok`!
  const fakeProcB = new EventEmitter();
  let releaseB!: () => void;
  const gateB = new Promise<void>((r) => {
    releaseB = r;
  });
  const lcB = createLifecycleController({
    target: fakeProcB,
    teardown: async () => {
      await gateB;
    },
  });
  lcB.arm();
  const finalizePromiseB = lcB.finalize(null);
  // Signal arrives mid-teardown!
  fakeProcB.emit("SIGINT");
  assert.equal(lcB.isArmed(), true, "listeners must stay armed while teardown awaits");
  releaseB();
  const outcomeB = await finalizePromiseB;
  assert.equal(outcomeB.kind, "aborted", "SIGINT during finalize MUST NOT return ok");
  assert.equal(outcomeB.exitCode, 130);
  assert.equal(lcB.isArmed(), false);
});

test("P1 #3, #4 & P2 #4: strict exec/arg process filtering, replacement daemon + PID-1 reparent tracking, PID reuse guard, and helper-only straggler daemonExitMode", () => {
  const ownership = {
    appPid: 100,
    appBundle: "/tmp/app/Wovra.app",
    userDataDir: "/tmp/run/userdata",
    bundledWovrad: "/tmp/app/Wovra.app/Contents/Resources/bin/wovrad",
    sockPath: "/tmp/run/home/.wovra/wovrad.sock",
    registry: new Map(),
  };

  const snap1 = [
    {
      pid: 100,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:00 2026",
      command: "/tmp/app/Wovra.app/Contents/MacOS/Wovra --user-data-dir=/tmp/run/userdata",
    },
    {
      pid: 101,
      ppid: 100,
      lstart: "Tue Dec 30 21:17:01 2026",
      command:
        "/tmp/app/Wovra.app/Contents/Frameworks/Wovra Helper (Renderer).app/Contents/MacOS/Wovra Helper (Renderer) --user-data-dir=/tmp/run/userdata",
    },
    {
      pid: 200,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:02 2026",
      command:
        "/tmp/app/Wovra.app/Contents/Resources/bin/wovrad --socket /tmp/run/home/.wovra/wovrad.sock --mode embedded-home",
    },
    { pid: 201, ppid: 200, lstart: "Tue Dec 30 21:17:03 2026", command: "/bin/sh" },
    {
      pid: 901,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:04 2026",
      command: "grep /tmp/app/Wovra.app --user-data-dir=/tmp/run/userdata /var/log/test.log",
    },
    {
      pid: 902,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:04 2026",
      command:
        "tail -f /tmp/app/Wovra.app/Contents/Resources/bin/wovrad.log /tmp/run/home/.wovra/wovrad.sock.log",
    },
    {
      pid: 903,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:04 2026",
      command:
        "/tmp/app/Wovra.app/Contents/Frameworks/Wovra Helper.app/Contents/MacOS/Wovra Helper --user-data-dir=/tmp/run/userdata2",
    },
  ];
  assert.deepEqual(
    filterOwnedProcesses(snap1, ownership).map((p) => [p.pid, p.role]),
    [
      [100, "app_main"],
      [101, "app_helper"],
      [200, "wovrad"],
      [201, "wovrad_child"],
    ]
  );

  // Replacement daemon PID 300 + reparented PID 201 under PID 1 + reused PID 200
  const snap2 = [
    { pid: 201, ppid: 1, lstart: "Tue Dec 30 21:17:03 2026", command: "/bin/sh" },
    {
      pid: 300,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:10 2026",
      command:
        "/tmp/app/Wovra.app/Contents/Resources/bin/wovrad --socket /tmp/run/home/.wovra/wovrad.sock --mode embedded-home",
    },
    { pid: 200, ppid: 1, lstart: "Tue Dec 30 21:17:12 2026", command: "/usr/bin/sleep 60" },
  ];
  assert.deepEqual(
    filterOwnedProcesses(snap2, ownership).map((p) => [p.pid, p.role]),
    [
      [201, "wovrad_child"],
      [300, "wovrad"],
    ]
  );

  // Reused PID 200 is refused before signaling
  const killed: Array<[number, string]> = [];
  const reusedCheck = signalVerifiedOwnedProcess(
    { pid: 200, lstart: "Tue Dec 30 21:17:02 2026" },
    "SIGTERM",
    {
      ownership,
      listProcs: () => snap2,
      killFn: (pid, sig) => {
        killed.push([pid, String(sig)]);
      },
    }
  );
  assert.equal(reusedCheck.signaled, false);
  assert.deepEqual(killed, []);

  // P2 #4: Helper-only straggler case — daemon already exited cleanly during grace after
  // `daemon.shutdown` confirmed, while an Electron Helper lingered into SIGTERM!
  // `daemonExitMode` MUST settle as `ipc_shutdown_confirmed` (NEVER `not_started`!).
  assert.equal(
    settleDaemonExitMode({
      daemonEverSeen: true,
      daemonShutdownRpcStatus: "confirmed",
      daemonExitedInGrace: true,
      daemonTermSignaled: false,
      daemonKillSignaled: false,
      daemonStillRunning: false,
      psVerified: true,
    }),
    "ipc_shutdown_confirmed"
  );
  assert.equal(
    settleDaemonExitMode({
      daemonEverSeen: true,
      daemonShutdownRpcStatus: "failed",
      daemonExitedInGrace: false,
      daemonTermSignaled: true,
      daemonKillSignaled: false,
      daemonStillRunning: false,
      psVerified: true,
    }),
    "sigterm"
  );
  assert.equal(
    settleDaemonExitMode({
      daemonEverSeen: true,
      daemonShutdownRpcStatus: "confirmed",
      daemonExitedInGrace: false,
      daemonTermSignaled: false,
      daemonKillSignaled: false,
      daemonStillRunning: true,
      psVerified: true,
    }),
    "still_running"
  );
  assert.equal(
    settleDaemonExitMode({
      daemonEverSeen: true,
      daemonShutdownRpcStatus: "confirmed",
      daemonExitedInGrace: true,
      daemonTermSignaled: false,
      daemonKillSignaled: false,
      daemonStillRunning: false,
      psVerified: false,
    }),
    "unverified"
  );
});

test("PTY standalone output proof, canonical project match, and non-destructive screenshot capture", () => {
  const token = "WOVRA_PTY_1a2b3c4d_9e8f7a6b";
  assert.equal(
    hasStandalonePtyOutputLine("$ printf '%s%s\\n' 'WOVRA_PTY_1a2b3c4d' '_9e8f7a6b'\r\n", token),
    false
  );
  assert.equal(
    hasStandalonePtyOutputLine("$ echo WOVRA_PTY_1a2b3c4d_9e8f7a6b\r\n", token),
    false
  );
  assert.equal(
    hasStandalonePtyOutputLine(
      "$ printf '%s%s\\n' 'WOVRA_PTY_1a2b3c4d' '_9e8f7a6b'\r\n\x1b[32mWOVRA_PTY_1a2b3c4d_9e8f7a6b\x1b[0m\r\n$ ",
      token
    ),
    true
  );

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-smoke-misc-"));
  try {
    const repoA = path.join(dir, "repo-a");
    const repoB = path.join(dir, "repo-b");
    fs.mkdirSync(repoA);
    fs.mkdirSync(repoB);
    assert.throws(
      () => matchCanonicalProject([{ project_id: "p1", repo_path: repoA }], repoB),
      /no project matched canonical workspace/
    );
    assert.equal(
      matchCanonicalProject(
        [
          { project_id: "p1", repo_path: repoA },
          { project_id: "p2", repo_path: repoB },
        ],
        repoB
      ).project_id,
      "p2"
    );

    const tmpCapDir = path.join(dir, "tmp");
    fs.mkdirSync(tmpCapDir);
    const existingTarget = path.join(dir, "existing.png");
    fs.writeFileSync(existingTarget, "DO_NOT_DELETE_OR_OVERWRITE", "utf8");

    assert.equal(
      captureWindowScreenshot({
        pid: 123,
        targetPath: existingTarget,
        tmpDir: tmpCapDir,
        runCmd: () => ({ status: 1, stdout: "", stderr: "xcrun: unable to find swift" }),
      }).status,
      "window_lookup_tool_error"
    );
    assert.equal(
      findWindowIdForPid(123, () => ({ status: 0, stdout: "NO_WINDOW\n", stderr: "" })).status,
      "no_onscreen_window"
    );
    assert.equal(
      captureWindowScreenshot({
        pid: 123,
        targetPath: existingTarget,
        tmpDir: tmpCapDir,
        runCmd: (cmd) =>
          cmd.includes("swift")
            ? { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" }
            : { status: 1, stdout: "", stderr: "could not create image from window" },
      }).status,
      "capture_failed"
    );
    assert.equal(
      captureWindowScreenshot({
        pid: 123,
        targetPath: existingTarget,
        tmpDir: tmpCapDir,
        runCmd: (cmd) =>
          cmd.includes("swift")
            ? { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" }
            : { status: 1, stdout: "", stderr: "Screen Recording permission denied by TCC" },
      }).status,
      "permission_denied"
    );
    const fakePng = Buffer.concat([PNG_MAGIC, Buffer.alloc(5000, 0x42)]);
    assert.equal(
      captureWindowScreenshot({
        pid: 123,
        targetPath: existingTarget,
        tmpDir: tmpCapDir,
        runCmd: (cmd, args) => {
          if (cmd.includes("swift")) return { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" };
          fs.writeFileSync(args[args.length - 1], fakePng);
          return { status: 0, stdout: "", stderr: "" };
        },
      }).status,
      "target_already_exists"
    );
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");
    assert.equal(fs.readdirSync(tmpCapDir).length, 0);

    const freshTarget = path.join(dir, "fresh.png");
    const okCap = captureWindowScreenshot({
      pid: 123,
      targetPath: freshTarget,
      tmpDir: tmpCapDir,
      runCmd: (cmd, args) => {
        if (cmd.includes("swift")) return { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" };
        fs.writeFileSync(args[args.length - 1], fakePng);
        return { status: 0, stdout: "", stderr: "" };
      },
    });
    assert.equal(okCap.status, "captured");
    assert.ok(fs.readFileSync(freshTarget).equals(fakePng));
    assert.equal(fs.readdirSync(tmpCapDir).length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
