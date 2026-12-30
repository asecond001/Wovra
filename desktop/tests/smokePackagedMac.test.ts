import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  buildIsolatedAppEnv,
  buildIsolatedGitEnv,
  captureWindowScreenshot,
  createCleanupController,
  filterOwnedProcesses,
  findWindowIdForPid,
  hasStandalonePtyOutputLine,
  listProcessesStrict,
  matchCanonicalProject,
} from "../scripts/smoke-packaged-mac-helpers.mjs";

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

test("P1 #1: smoke-packaged-mac builds strict allowlist env for Git and App with zero host config/CLI/credential inheritance", () => {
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
    ANTHROPIC_API_KEY: "sk-ant-secret",
    OPENAI_API_KEY: "sk-openai-secret",
    WOVRA_CODEX_BIN: "/custom/codex",
    WOVRA_CLAUDE_BIN: "/custom/claude",
    WOVRA_AGY_BIN: "/custom/agy",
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
  assert.equal(gitEnv.GIT_CONFIG_PARAMETERS, undefined);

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
  assert.equal(appEnv.WOVRA_KEYCHAIN_FILE, "/tmp/smoke/kc/smoke.keychain-db");
  assert.equal(appEnv.WOVRA_WORKSPACE_DIR, "/tmp/smoke/ws");
  for (const forbidden of [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "WOVRA_CODEX_BIN",
    "WOVRA_CLAUDE_BIN",
    "WOVRA_AGY_BIN",
    "WOVRA_DAEMON_BIN",
    "WOVRA_E2E_VERIFY",
    "WOVRA_DB",
    "WOVRA_SOCKET",
  ]) {
    assert.equal(appEnv[forbidden], undefined, `must not inherit ${forbidden}`);
  }
});

test("P1 #2 & #3: idempotent cleanup, strict ps error propagation, and exact process ownership filtering", async () => {
  // Idempotent cleanup runs underlying teardown strictly once even under concurrent signal + catch
  let calls = 0;
  const ctrl = createCleanupController(async () => {
    calls += 1;
    await new Promise((r) => setTimeout(r, 10));
    return "done";
  });
  assert.equal(ctrl.hasStarted(), false);
  const [r1, r2] = await Promise.all([ctrl.run(), ctrl.run()]);
  assert.equal(calls, 1);
  assert.equal(r1, "done");
  assert.equal(r2, "done");
  assert.equal(ctrl.hasStarted(), true);

  // ps failure (status === null or status !== 0 or error) MUST throw instead of returning []
  assert.throws(
    () => listProcessesStrict(() => ({ status: null, signal: "SIGTERM", stdout: "", stderr: "" })),
    /ps enumeration exited abnormally/
  );
  assert.throws(
    () => listProcessesStrict(() => ({ status: 1, stdout: "", stderr: "permission denied" })),
    /ps enumeration exited abnormally/
  );
  assert.throws(
    () => listProcessesStrict(() => ({ error: new Error("ENOENT"), status: null, stdout: "", stderr: "" })),
    /ps enumeration failed/
  );

  // Ownership filtering selects ONLY our app, helpers, daemon & daemon children — never unrelated procs!
  const fakeProcs = [
    { pid: 100, ppid: 1, command: "/tmp/app/Wovra.app/Contents/MacOS/Wovra --user-data-dir=/tmp/run/userdata" },
    { pid: 101, ppid: 100, command: "/tmp/app/Wovra.app/Contents/Frameworks/Wovra Helper (Renderer).app/Contents/MacOS/Wovra Helper (Renderer) --user-data-dir=/tmp/run/userdata" },
    { pid: 200, ppid: 1, command: "/tmp/app/Wovra.app/Contents/Resources/bin/wovrad --socket /tmp/run/home/.wovra/wovrad.sock" },
    { pid: 201, ppid: 200, command: "/bin/sh -l" },
    // Unrelated user process that merely references /tmp/run in its arguments (MUST NOT BE KILLED!)
    { pid: 999, ppid: 1, command: "tail -f /tmp/run/app.log" },
    // Unrelated other Wovra instance using another user-data-dir
    { pid: 888, ppid: 1, command: "/tmp/app/Wovra.app/Contents/MacOS/Wovra --user-data-dir=/Users/other/Wovra" },
  ];
  const owned = filterOwnedProcesses(fakeProcs, {
    appPid: 100,
    appBundle: "/tmp/app/Wovra.app",
    userDataDir: "/tmp/run/userdata",
    bundledWovrad: "/tmp/app/Wovra.app/Contents/Resources/bin/wovrad",
    sockPath: "/tmp/run/home/.wovra/wovrad.sock",
    wovradPid: 200,
  });
  assert.deepEqual(
    owned.map((p) => [p.pid, p.role]),
    [
      [100, "app_main"],
      [101, "app_helper"],
      [200, "wovrad"],
      [201, "wovrad_child"],
    ]
  );
});

test("P1 #4: PTY verifier rejects pure input echo and matchCanonicalProject refuses fallback to projects[0]", () => {
  const token = "WOVRA_PTY_1a2b3c4d_9e8f7a6b";
  // Pure typed split command echo MUST be rejected
  assert.equal(
    hasStandalonePtyOutputLine("$ printf '%s%s\\n' 'WOVRA_PTY_1a2b3c4d' '_9e8f7a6b'\r\n", token),
    false
  );
  // Even an echoed `echo <token>` line where token is NOT standalone MUST be rejected
  assert.equal(
    hasStandalonePtyOutputLine("$ echo WOVRA_PTY_1a2b3c4d_9e8f7a6b\r\n", token),
    false
  );
  // Real executed printf standalone output line (even wrapped in ANSI SGR color) MUST pass
  assert.equal(
    hasStandalonePtyOutputLine(
      "$ printf '%s%s\\n' 'WOVRA_PTY_1a2b3c4d' '_9e8f7a6b'\r\n\x1b[32mWOVRA_PTY_1a2b3c4d_9e8f7a6b\x1b[0m\r\n$ ",
      token
    ),
    true
  );

  // matchCanonicalProject must never silently fall back to projects[0]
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

test("P1 #5 & P2 #6: screenshot capture preserves pre-existing target file on failure/success and distinguishes tool/window/permission errors", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-smoke-shot-"));
  try {
    const tmpCapDir = path.join(dir, "tmp");
    fs.mkdirSync(tmpCapDir);
    const existingTarget = path.join(dir, "existing.png");
    fs.writeFileSync(existingTarget, "DO_NOT_DELETE_OR_OVERWRITE", "utf8");

    // 1) Swift tool failure is reported as window_lookup_tool_error (NOT no_onscreen_window_found)
    const toolErr = captureWindowScreenshot({
      pid: 123,
      targetPath: existingTarget,
      tmpDir: tmpCapDir,
      runCmd: () => ({ status: 1, stdout: "", stderr: "xcrun: error: unable to find swift" }),
    });
    assert.equal(toolErr.status, "window_lookup_tool_error");
    assert.match(toolErr.stderr, /unable to find swift/);
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");

    // 2) Clean NO_WINDOW exit 0 is reported as no_onscreen_window_found
    const noWin = findWindowIdForPid(123, () => ({ status: 0, stdout: "NO_WINDOW\n", stderr: "" }));
    assert.equal(noWin.status, "no_onscreen_window");

    // 3) Explicit screencapture permission denial leaves existing target untouched & cleans temp
    const permDenied = captureWindowScreenshot({
      pid: 123,
      targetPath: existingTarget,
      tmpDir: tmpCapDir,
      runCmd: (cmd) => {
        if (cmd.includes("swift")) return { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" };
        return { status: 1, stdout: "", stderr: "could not create image from window" };
      },
    });
    assert.equal(permDenied.status, "permission_denied");
    assert.equal(permDenied.windowId, 555);
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");
    assert.equal(fs.readdirSync(tmpCapDir).length, 0);

    // 4) Non-permission screencapture failure is reported as capture_failed (NOT permission_denied)
    const unknownFail = captureWindowScreenshot({
      pid: 123,
      targetPath: existingTarget,
      tmpDir: tmpCapDir,
      runCmd: (cmd) => {
        if (cmd.includes("swift")) return { status: 0, stdout: "WINDOW 555 1200x800\n", stderr: "" };
        return { status: 2, stdout: "", stderr: "invalid window id" };
      },
    });
    assert.equal(unknownFail.status, "capture_failed");
    assert.equal(unknownFail.exitCode, 2);
    assert.equal(fs.readFileSync(existingTarget, "utf8"), "DO_NOT_DELETE_OR_OVERWRITE");

    // 5) Valid capture refuses to overwrite pre-existing target file (target_already_exists)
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

    // 6) Valid capture to brand-new destination delivers exact PNG & removes temp file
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
