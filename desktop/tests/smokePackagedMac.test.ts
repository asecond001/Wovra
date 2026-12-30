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
  signalVerifiedOwnedProcess,
} from "../scripts/smoke-packaged-mac-helpers.mjs";

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

test("P1 #1: allowlist env blocks host Git/config/credentials AND overrides all 4 provider BIN paths to non-existent private paths", () => {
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
  assert.equal(gitEnv.GIT_WORK_TREE, undefined);
  assert.equal(gitEnv.GIT_INDEX_FILE, undefined);

  const appEnv = buildIsolatedAppEnv({
    homeDir: "/tmp/smoke/home",
    tmpDir: "/tmp/smoke/tmp",
    workspaceDir: "/tmp/smoke/ws",
    kcFile: "/tmp/smoke/kc/smoke.keychain-db",
    baseEnv: pollutedHostEnv,
  });
  assert.equal(appEnv.HOME, "/tmp/smoke/home");
  assert.equal(appEnv.PATH, "/usr/bin:/bin:/usr/sbin:/sbin");
  assert.equal(appEnv.SHELL, "/bin/sh");
  assert.equal(appEnv.CODEX_HOME, "/tmp/smoke/home/.codex-empty");
  assert.equal(appEnv.CLAUDE_CONFIG_DIR, "/tmp/smoke/home/.claude-empty");
  assert.equal(appEnv.GEMINI_CONFIG_DIR, "/tmp/smoke/home/.gemini-empty");
  assert.equal(appEnv.ANTIGRAVITY_CONFIG_DIR, "/tmp/smoke/home/.antigravity-empty");
  // All 4 provider BIN overrides point strictly into private disabled dir so absolute-path discovery is bypassed!
  assert.equal(appEnv.WOVRA_CODEX_BIN, "/tmp/smoke/home/.disabled-providers/codex-disabled");
  assert.equal(appEnv.WOVRA_CLAUDE_BIN, "/tmp/smoke/home/.disabled-providers/claude-disabled");
  assert.equal(appEnv.WOVRA_AGY_BIN, "/tmp/smoke/home/.disabled-providers/agy-disabled");
  assert.equal(appEnv.WOVRA_ACP_BIN, "/tmp/smoke/home/.disabled-providers/acp-disabled");
  for (const forbidden of [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "WOVRA_DAEMON_BIN",
    "WOVRA_E2E_VERIFY",
    "WOVRA_DB",
    "WOVRA_SOCKET",
  ]) {
    assert.equal(appEnv[forbidden], undefined, `must not inherit ${forbidden}`);
  }
});

test("P1 #2: lifecycle controller keeps signal listeners armed during teardown, absorbs repeated signals, and aborts main flow immediately", async () => {
  const fakeProcess = new EventEmitter();
  let teardownCalls = 0;
  let releaseTeardown!: () => void;
  const teardownGate = new Promise<void>((r) => {
    releaseTeardown = r;
  });
  const signalExits: Array<[string, number]> = [];

  const lc = createLifecycleController({
    target: fakeProcess,
    teardown: async () => {
      teardownCalls += 1;
      await teardownGate;
    },
    onSignalExit: (sig, code) => {
      signalExits.push([sig, code]);
    },
  });

  lc.arm();
  assert.equal(lc.isArmed(), true);
  assert.equal(lc.isAborted(), false);

  // First SIGTERM arrives while main flow is running -> main flow aborts immediately & teardown begins
  fakeProcess.emit("SIGTERM");
  assert.equal(lc.isAborted(), true);
  assert.equal(lc.getAbortedSignal(), "SIGTERM");
  assert.throws(() => lc.assertNotAborted("next RPC"), /aborted by SIGTERM/);
  assert.equal(teardownCalls, 1);
  // Listeners MUST STILL be armed while teardown is awaiting!
  assert.equal(lc.isArmed(), true);
  assert.equal(signalExits.length, 0);

  // Second and third signals arriving mid-teardown MUST be absorbed (no second teardown, no premature exit!)
  fakeProcess.emit("SIGTERM");
  fakeProcess.emit("SIGINT");
  assert.equal(teardownCalls, 1);
  assert.equal(lc.getSignalCount(), 3);
  assert.equal(lc.isArmed(), true);
  assert.equal(signalExits.length, 0);

  // Also calling runTeardown from `finally` shares the exact same teardown promise
  const finallyPromise = lc.runTeardown();
  releaseTeardown();
  await finallyPromise;
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(teardownCalls, 1);
  assert.equal(lc.isArmed(), false, "listeners must be disarmed only AFTER teardown completes");
  assert.deepEqual(signalExits, [["SIGTERM", 143]]);
});

test("P1 #3 & #4: strict ps, exact exec/arg matching rejects grep/tail false positives, tracks replacement daemons & reparented PID-1 children, and re-verifies before kill", () => {
  // ps failure MUST throw
  assert.throws(
    () => listProcessesStrict(() => ({ status: null, signal: "SIGTERM", stdout: "", stderr: "" })),
    /ps enumeration exited abnormally/
  );
  assert.throws(
    () => listProcessesStrict(() => ({ status: 1, stdout: "", stderr: "denied" })),
    /ps enumeration exited abnormally/
  );

  const ownership = {
    appPid: 100,
    appBundle: "/tmp/app/Wovra.app",
    userDataDir: "/tmp/run/userdata",
    bundledWovrad: "/tmp/app/Wovra.app/Contents/Resources/bin/wovrad",
    sockPath: "/tmp/run/home/.wovra/wovrad.sock",
    registry: new Map(),
  };

  // Phase 1: original processes + Astra's exact grep & tail counterexamples!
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
    {
      pid: 201,
      ppid: 200,
      lstart: "Tue Dec 30 21:17:03 2026",
      command: "/bin/sh",
    },
    // Astra counterexample 1: unrelated grep mentioning Wovra.app AND --user-data-dir=/tmp/run/userdata
    {
      pid: 901,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:04 2026",
      command: "grep /tmp/app/Wovra.app --user-data-dir=/tmp/run/userdata /var/log/test.log",
    },
    // Astra counterexample 2: unrelated tail reading wovrad.log and wovrad.sock.log
    {
      pid: 902,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:04 2026",
      command:
        "tail -f /tmp/app/Wovra.app/Contents/Resources/bin/wovrad.log /tmp/run/home/.wovra/wovrad.sock.log",
    },
    // Unrelated Wovra instance with a prefix-similar user-data-dir (`userdata2`)
    {
      pid: 903,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:04 2026",
      command:
        "/tmp/app/Wovra.app/Contents/Frameworks/Wovra Helper.app/Contents/MacOS/Wovra Helper --user-data-dir=/tmp/run/userdata2",
    },
  ];
  const owned1 = filterOwnedProcesses(snap1, ownership);
  assert.deepEqual(
    owned1.map((p) => [p.pid, p.role]),
    [
      [100, "app_main"],
      [101, "app_helper"],
      [200, "wovrad"],
      [201, "wovrad_child"],
    ],
    "grep, tail, and userdata2 MUST NOT be misclassified as owned"
  );

  // Phase 2: original daemon PID 200 exits, its child PID 201 is reparented to PID 1, AND a
  // replacement bundled daemon (NEW PID 300) starts serving our exact sockPath!
  const snap2 = [
    {
      pid: 201,
      ppid: 1, // reparented to init/launchd!
      lstart: "Tue Dec 30 21:17:03 2026", // exact same lstart recorded in registry!
      command: "/bin/sh",
    },
    {
      pid: 300,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:10 2026",
      command:
        "/tmp/app/Wovra.app/Contents/Resources/bin/wovrad --socket /tmp/run/home/.wovra/wovrad.sock --mode embedded-home",
    },
    // PID 200 reused by an unrelated process with a DIFFERENT lstart!
    {
      pid: 200,
      ppid: 1,
      lstart: "Tue Dec 30 21:17:12 2026",
      command: "/usr/bin/sleep 60",
    },
  ];
  const owned2 = filterOwnedProcesses(snap2, ownership);
  assert.deepEqual(
    owned2.map((p) => [p.pid, p.role]),
    [
      [201, "wovrad_child"],
      [300, "wovrad"],
    ],
    "must still track reparented child PID 201 AND detect replacement daemon PID 300 while ignoring reused PID 200"
  );

  // Pre-signal identity re-verification MUST refuse to signal reused PID 200!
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
  assert.equal(reusedCheck.reason, "exited_or_identity_changed");
  assert.deepEqual(killed, []);

  // Verified PID 300 IS signaled cleanly
  const validCheck = signalVerifiedOwnedProcess(
    { pid: 300, lstart: "Tue Dec 30 21:17:10 2026" },
    "SIGTERM",
    {
      ownership,
      listProcs: () => snap2,
      killFn: (pid, sig) => {
        killed.push([pid, String(sig)]);
      },
    }
  );
  assert.equal(validCheck.signaled, true);
  assert.deepEqual(killed, [[300, "SIGTERM"]]);
});

test("P1 #4: PTY verifier rejects pure input echo and matchCanonicalProject refuses fallback to projects[0]", () => {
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

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-smoke-proj-"));
  try {
    const repoA = path.join(dir, "repo-a");
    const repoB = path.join(dir, "repo-b");
    fs.mkdirSync(repoA);
    fs.mkdirSync(repoB);
    assert.throws(
      () => matchCanonicalProject([{ project_id: "p1", repo_path: repoA }], repoB),
      /no project matched canonical workspace/
    );
    const matched = matchCanonicalProject(
      [
        { project_id: "p1", repo_path: repoA },
        { project_id: "p2", repo_path: repoB },
      ],
      repoB
    );
    assert.equal(matched.project_id, "p2");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("P1 #5 & P2 #5: screenshot capture preserves pre-existing file and classifies generic vs explicit permission failures honestly", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-smoke-shot-"));
  try {
    const tmpCapDir = path.join(dir, "tmp");
    fs.mkdirSync(tmpCapDir);
    const existingTarget = path.join(dir, "existing.png");
    fs.writeFileSync(existingTarget, "DO_NOT_DELETE_OR_OVERWRITE", "utf8");

    // 1) Swift tool failure -> window_lookup_tool_error
    const toolErr = captureWindowScreenshot({
      pid: 123,
      targetPath: existingTarget,
      tmpDir: tmpCapDir,
      runCmd: () => ({ status: 1, stdout: "", stderr: "xcrun: error: unable to find swift" }),
    });
    assert.equal(toolErr.status, "window_lookup_tool_error");
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");

    // 2) Clean NO_WINDOW -> no_onscreen_window
    const noWin = findWindowIdForPid(123, () => ({ status: 0, stdout: "NO_WINDOW\n", stderr: "" }));
    assert.equal(noWin.status, "no_onscreen_window");

    // 3) Generic `could not create image from window` MUST be capture_failed (NOT permission_denied!)
    const genericFail = captureWindowScreenshot({
      pid: 123,
      targetPath: existingTarget,
      tmpDir: tmpCapDir,
      runCmd: (cmd) => {
        if (cmd.includes("swift")) return { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" };
        return { status: 1, stdout: "", stderr: "could not create image from window" };
      },
    });
    assert.equal(genericFail.status, "capture_failed");
    assert.equal(genericFail.stderr, "could not create image from window");
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");
    assert.equal(fs.readdirSync(tmpCapDir).length, 0);

    // 4) Explicit permission denial stderr -> permission_denied
    const explicitPerm = captureWindowScreenshot({
      pid: 123,
      targetPath: existingTarget,
      tmpDir: tmpCapDir,
      runCmd: (cmd) => {
        if (cmd.includes("swift")) return { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" };
        return { status: 1, stdout: "", stderr: "Screen Recording permission denied by TCC" };
      },
    });
    assert.equal(explicitPerm.status, "permission_denied");
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");

    // 5) Valid capture refuses to overwrite pre-existing file (target_already_exists)
    const fakePng = Buffer.concat([PNG_MAGIC, Buffer.alloc(5000, 0x42)]);
    const noOverwrite = captureWindowScreenshot({
      pid: 123,
      targetPath: existingTarget,
      tmpDir: tmpCapDir,
      runCmd: (cmd, args) => {
        if (cmd.includes("swift")) return { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" };
        fs.writeFileSync(args[args.length - 1], fakePng);
        return { status: 0, stdout: "", stderr: "" };
      },
    });
    assert.equal(noOverwrite.status, "target_already_exists");
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");
    assert.equal(fs.readdirSync(tmpCapDir).length, 0);

    // 6) Valid capture to brand-new path delivers exact PNG & removes temp file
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
    assert.equal(okCap.bytes, fakePng.length);
    assert.ok(fs.readFileSync(freshTarget).equals(fakePng));
    assert.equal(fs.readdirSync(tmpCapDir).length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
