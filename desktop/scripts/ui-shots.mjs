// macOS visual QA. From desktop/: npm ci && npm run build
// WOVRA_DAEMON_BIN=/path/to/test-fixtures/wovrad WOVRA_DESKTOP_E2E_SAMPLE=/path/to/sample.db \
//   node scripts/ui-shots.mjs [output-directory]
// Node owns the sandbox, including any detached daemon, even if Electron crashes.
// Electron runs the same trusted window, preload, protocol and IPC handlers as e2e.ts.
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { createRequire } from "node:module";
import { setTimeout as sleep } from "node:timers/promises";

const require = createRequire(import.meta.url);
const desktop = path.resolve(import.meta.dirname, "..");
const root = path.dirname(desktop);
const env = process.env;
const json = JSON.stringify;
const write = fs.writeFileSync;
const directory = (dir) => fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
const command = (file, args, options) => execFileSync(file, args, { encoding: "utf8", ...options }).trim();
const security = (...args) => command("/usr/bin/security", args);
const sizes = [[1440, 900], [900, 560]];
const story = "优化文章列表的分页加载";

function keychains() {
  return ["default-keychain", "list-keychains"].map((cmd) => {
    const value = security(cmd, "-d", "user");
    if (!value) throw new Error("Cannot verify macOS keychain settings");
    return value;
  }).join("\n");
}

function fixtures(dir, vars) {
  for (const folder of ["home", "run", "data", "keychain", "codex", "claude/projects/web"]) {
    directory(path.join(dir, folder));
  }
  for (const name of ["NewsHub", "CityGuide", "PaperTrail"]) {
    const cwd = path.join(dir, name);
    const git = (...args) => command("git", args, { cwd, env: vars });
    directory(cwd);
    git("init", "-q", "-b", "main");
    write(path.join(cwd, "README.md"), "# " + name + "\n");
    write(path.join(cwd, "feed.ts"), "export const pageSize = 10;\n");
    git("add", ".");
    git("-c", "user.name=QA", "-c", "user.email=qa@wovra.invalid", "commit", "-qm", "Initial version");
    write(path.join(cwd, "feed.ts"), "export const pageSize = 20;\nexport const preload = 5;\n");
    write(path.join(cwd, "feed.test.ts"), 'import { pageSize } from "./feed";\n');
  }

  // A local history in Claude Code's JSONL format, consumed by the real importer.
  const id = "news-feed";
  const tools = [
    { type: "tool_use", id: "read", name: "Read", input: { file_path: "feed.ts" } },
    { type: "tool_use", id: "test", name: "Bash", input: { command: "npm test" } },
  ];
  const messages = [
    ["user", "滚到文章列表底部时总要等一下，帮我优化加载速度。"],
    ["assistant", tools],
    ["user", tools.map((tool) => ({ type: "tool_result", tool_use_id: tool.id, content: "ok", is_error: false }))],
    ["assistant", [{ type: "text", text: [
      "已更新 **分页策略**，列表还剩 5 篇时就开始加载下一页。",
      "- 每页从 10 篇增加到 20 篇\n- 加载期间避免重复请求",
      "```ts\nexport const pageSize = 20;\nexport const preload = 5;\n```",
      "分页测试已通过，修改在 `feed.ts`。",
    ].join("\n\n") }]],
  ];
  const rows = messages.map(([role, content], i) => ({
    type: role, uuid: id + i, parentUuid: i ? id + (i - 1) : null, isSidechain: false,
    sessionId: id, cwd: vars.WOVRA_WORKSPACE_DIR, gitBranch: "main",
    timestamp: new Date(Date.now() - (5 - i) * 60000).toISOString(),
    message: { role, content, ...(role === "assistant" && { model: "claude-opus-4-6" }) },
  }));
  rows.push({ type: "ai-title", aiTitle: story, sessionId: id });
  write(path.join(vars.CLAUDE_CONFIG_DIR, "projects/web/summary.jsonl"), rows.map((row) => json(row)).join("\n") + "\n");
  const email = Buffer.from(json({ email: "qa@wovra.invalid" })).toString("base64url");
  write(path.join(vars.CODEX_HOME, "auth.json"), json({ tokens: { id_token: "qa." + email + ".qa" } }));
  write(path.join(vars.CODEX_HOME, "models_cache.json"), json({
    identity: vars.WOVRA_ACCOUNT, fetched_at: new Date().toISOString(),
    models: ["gpt-5.4", "gpt-5.4-mini"].map((slug) => ({
      slug, display_name: slug.replace("gpt-", "GPT ").replace("-mini", " mini"),
      visibility: "list", default_reasoning_level: "medium", context_window: 128000,
      supported_reasoning_levels: [{ effort: "medium" }, { effort: "high" }],
    })),
  }));
}

async function stopDaemons(dir, socket) {
  const file = path.join(dir, "pids");
  if (!fs.existsSync(file)) return;
  for (const pid of fs.readFileSync(file, "utf8").trim().split(/\s+/).map(Number)) {
    if (!Number.isSafeInteger(pid) || pid <= 1) continue;
    const ours = () => {
      try {
        return command("ps", ["-ww", "-p", String(pid), "-o", "command="]).split(/\s+/).includes(socket);
      } catch { return false; }
    };
    for (let i = 0; ours(); i++) {
      if (i > 65) throw new Error("Could not stop private daemon " + pid);
      if (i === 0 || i === 50) {
        try { process.kill(pid, i ? "SIGKILL" : "SIGTERM"); }
        catch (err) { if (err.code !== "ESRCH") throw err; }
      }
      await sleep(100);
    }
  }
}

async function run(mode, output, daemon, sample) {
  const before = keychains();
  const dir = fs.realpathSync(fs.mkdtempSync("/tmp/wovra-ui-"));
  const vars = {
    PATH: "/usr/bin:/bin:/usr/sbin:/sbin", LANG: "en_US.UTF-8", GIT_CONFIG_NOSYSTEM: "1",
    HOME: dir + "/home", CFFIXED_USER_HOME: dir + "/home", TMPDIR: dir + "/run/",
    WOVRA_KEYCHAIN_FILE: dir + "/keychain/shots.keychain-db",
    WOVRA_DB: dir + "/data/replica.db", WOVRA_SOCKET: dir + "/run/wovrad.sock",
    WOVRA_WORKSPACE: "e2e", WOVRA_ACCOUNT: "e2e-account", WOVRA_WORKSPACE_DIR: dir + "/NewsHub",
    WOVRA_DAEMON_BIN: dir + "/launch", SHOTS_DAEMON: daemon,
    CODEX_HOME: dir + "/codex", CLAUDE_CONFIG_DIR: dir + "/claude",
    WOVRA_CODEX_BIN: desktop + "/scripts/e2e-codex.sh", WOVRA_TEST_FAKE_CODEX_EGRESS: "1",
    WOVRA_CLAUDE_BIN: desktop + "/scripts/e2e-claude.sh", WOVRA_TEST_FAKE_CLAUDE_EGRESS: "1",
    WOVRA_AGY_BIN: desktop + "/scripts/e2e-agy.sh", WOVRA_TEST_FAKE_AGY_EGRESS: "1",
    SHOTS_MODE: mode, SHOTS_OUTPUT: output, SHOTS_DIR: dir,
  };
  let child, timer, aborted;
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
  const abort = () => {
    aborted = true;
    child?.kill("SIGKILL");
  };
  for (const signal of signals) process.on(signal, abort);
  try {
    fixtures(dir, vars);
    fs.copyFileSync(sample, vars.WOVRA_DB);
    // The sample already exists, so mark this as the first launch of a fresh install.
    write(dir + "/data/onboarding-ui.json", json({ version: 1, installKind: "fresh", firstSeenAtMs: Date.now() }));
    security("create-keychain", "-p", "ui-shots", vars.WOVRA_KEYCHAIN_FILE);
    security("set-keychain-settings", vars.WOVRA_KEYCHAIN_FILE);
    if (keychains() !== before) throw new Error("Keychain settings changed during setup");
    write(vars.WOVRA_DAEMON_BIN, `#!/bin/sh
set -eu
[ "$1" = --mode ] && [ "$2" = embedded-home ] && [ "$3" = --socket ] && [ "$4" = "$WOVRA_SOCKET" ] || exit 2
[ -f "$WOVRA_KEYCHAIN_FILE" ] || exit 2
echo "$$" >>"$SHOTS_DIR/pids"
exec "$SHOTS_DAEMON" "$@"
`, { mode: 0o700 });
    child = spawn(require("electron"), [import.meta.filename, "--user-data-dir=" + dir + "/electron",
      "--use-mock-keychain", "--password-store=basic", "--force-device-scale-factor=1"],
      { cwd: desktop, env: vars, stdio: "inherit" });
    timer = setTimeout(abort, 180_000);
    const [code, signal] = await once(child, "exit");
    if (aborted || code !== 0) throw new Error("Electron stopped: " + (signal ?? code));
    return JSON.parse(fs.readFileSync(dir + "/results.json", "utf8"));
  } finally {
    clearTimeout(timer);
    try {
      await stopDaemons(dir, vars.WOVRA_SOCKET);
      if (fs.existsSync(vars.WOVRA_KEYCHAIN_FILE)) security("delete-keychain", vars.WOVRA_KEYCHAIN_FILE);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      for (const signal of signals) process.off(signal, abort);
      if (keychains() !== before) throw new Error("macOS keychain settings changed");
    }
  }
}

async function main() {
  if (process.platform !== "darwin") throw new Error("This runner requires an isolated macOS keychain");
  const daemon = fs.realpathSync(env.WOVRA_DAEMON_BIN || root + "/target/release/wovrad");
  const sample = fs.realpathSync(env.WOVRA_DESKTOP_E2E_SAMPLE || root + "/ios/WovraApp/Resources/wovra-sample-100k.db");
  fs.accessSync(daemon, fs.constants.X_OK);
  fs.accessSync(desktop + "/out/main/main/main.js");
  fs.accessSync(desktop + "/out/renderer/index.html");
  const output = path.resolve(process.argv[2] || desktop + "/out/ui-shots");
  directory(output);
  const index = { commit: command("git", ["rev-parse", "HEAD"], { cwd: desktop }), shots: [], missing: [] };
  const save = () => write(path.join(output, "index.json"), json(index, null, 2) + "\n");
  save();
  for (const mode of ["light", "dark"]) {
    const result = await run(mode, output, daemon, sample);
    index.shots.push(...result.shots);
    index.missing.push(...result.missing);
    save();
  }
  console.log(output, index.shots.length, "captured,", index.missing.length, "missing");
}

async function capture(app) {
  const { createWindow, registerPrivilegedSchemes, registerWovraProtocol } = require("../out/main/main/windows");
  const { registerIpcHandlers, testHooks } = require("../out/main/main/ipc");
  const session = require("../out/main/main/session");
  const mode = env.SHOTS_MODE;
  const dir = env.SHOTS_DIR;
  if (!dir || env.WOVRA_SOCKET !== dir + "/run/wovrad.sock" || env.HOME !== dir + "/home" ||
      env.WOVRA_KEYCHAIN_FILE !== dir + "/keychain/shots.keychain-db" ||
      env.WOVRA_DB !== dir + "/data/replica.db" || env.WOVRA_DAEMON_BIN !== dir + "/launch") {
    throw new Error("Start ui-shots.mjs with Node to set up isolation");
  }
  registerPrivilegedSchemes();
  await app.whenReady();
  app.dock?.hide();
  registerWovraProtocol();
  registerIpcHandlers();
  const win = createWindow(false);
  const wc = win.webContents;
  wc.setBackgroundThrottling(false);
  await once(wc, "did-finish-load");
  wc.debugger.attach("1.3");
  const cdp = (name, args) => wc.debugger.sendCommand(name, args);
  await cdp("Emulation.setFocusEmulationEnabled", { enabled: true });
  const js = (code) => wc.executeJavaScript(code);
  const api = (name, ...args) => js("window.wovra." + name + "(..." + json(args) + ")");
  const action = (name) => '[data-action="' + name + '"]';
  const element = (selector) => '[...document.querySelectorAll(' + json(selector) +
    ')].find(e => !e.closest("[inert]") && e.checkVisibility() && e.getClientRects().length)';
  const has = (sel) => js("!!" + element(sel));
  async function wait(test, label, timeout = 2500) {
    const end = Date.now() + timeout;
    do {
      if (await js("!!(" + test + ")")) return;
      await sleep(50);
    } while (Date.now() < end);
    throw new Error("Missing " + label);
  }
  const see = (sel, timeout) => wait(element(sel), sel, timeout);
  const gone = (sel) => wait("!" + element(sel), "dismissal of " + sel);
  async function click(sel) {
    await wait(element(sel) + '?.matches(":not(:disabled)")', sel);
    await js("(() => {const e = " + element(sel) + "; e.focus(); e.click()})()");
    await sleep(70);
  }
  async function key(key, code) {
    for (const type of ["keyDown", "keyUp"]) {
      await cdp("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode: code });
    }
  }
  const composer = '[data-input="composer"]';
  async function type(text, sel = composer) {
    await see(sel);
    await js('(() => {const e = ' + element(sel) + '; e.focus(); e.select()})()');
    if (text) await cdp("Input.insertText", { text });
    else await key("Backspace", 8);
    await sleep(100);
  }
  async function resize(width, height) {
    win.setContentSize(width, height);
    await wait("innerWidth === " + width + " && innerHeight === " + height, width + "x" + height);
    await sleep(210);
  }
  const result = { shots: [], missing: [] };
  async function scene(name, open, verify) {
    let error;
    try { await open(); } catch (err) { error = err; }
    for (const [width, height] of sizes) {
      const info = { name, mode, width, height };
      try {
        if (error) throw error;
        await resize(width, height);
        await verify?.();
        await js("document.fonts.ready.then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true)))))");
        const image = await wc.capturePage();
        const file = [name, mode, width + "x" + height].join("-") + ".png";
        if (image.isEmpty()) throw new Error("Empty capture");
        const png = image.toPNG();
        if (png.readUInt32BE(16) !== width || png.readUInt32BE(20) !== height) throw new Error("Wrong image size");
        write(path.join(env.SHOTS_OUTPUT, file), png);
        result.shots.push({ ...info, file });
      } catch (err) {
        result.missing.push({ ...info, reason: String(err) });
        console.warn(mode, name, width, String(err));
      }
    }
    if (win.getContentSize()[0] !== sizes[0][0]) await safe(() => resize(...sizes[0]));
    console.log(mode, name);
  }
  const dismiss = async (name, selector) => {
    if (await has(action(name))) await click(action(name));
    else if (await has(selector)) await key("Escape", 27);
    if (await has(selector)) await gone(selector);
  };
  const safe = async (fn) => {
    try { return await fn(); }
    catch (err) { console.warn(mode, String(err)); }
  };
  const settings = '[data-modal="settings"]';
  const landing = '[data-modal="landing"]';
  const wizard = '[data-modal="import"]';
  const drawer = "[data-right-drawer]";
  const sidebar = '[data-sidebar="true"]';
  const toggle = action("toggle-sidebar");
  async function showSettings() {
    if (!await has(settings)) await click(action("open-settings") + "," + action("topbar-settings"));
    await see(settings);
  }
  const tab = (id) => '[data-settings-tab="' + id + '"]';
  const theme = 'getComputedStyle(document.querySelector(".workbench") || document.body).colorScheme === ' + json(mode);
  const overview = await api("m1Overview");
  const preset = overview.theme_presets.find((p) => p.mode === mode);
  if (!preset) throw new Error("Missing " + mode + " preset");
  await api("m1SetTheme", json(preset));
  const loaded = once(wc, "did-finish-load");
  wc.reload();
  await loaded;
  await wait(theme, mode + " theme", 10000);
  await safe(() => see(landing));

  const step = (n) => '[data-landing-step="' + n + '"]';
  await scene("landing-1", async () => {
    if (!await has(landing)) {
      await showSettings();
      await click(tab("appearance"));
      await click(action("appearance-open-landing"));
    }
  }, () => see(step(1)));
  await scene("landing-2", () => click(action("landing-skip-local") + "," + action("landing-go-offline")), () => see(step(2)));
  await scene("landing-3", async () => {
    await click(action("landing-save-home-mode"));
    await see(step(3));
    await sleep(600);
  }, () => see(step(3)));

  // Hold only delivery of real daemon replies, so the loading UI is reproducible.
  async function whilePending(hook, name, start, selector) {
    let release;
    const pending = new Promise((resolve) => { release = resolve; });
    testHooks[hook] = async (reply) => { await pending; return reply; };
    try {
      await scene(name, start, () => see(selector));
    } finally {
      delete testHooks[hook];
      release();
    }
  }
  await whilePending("importScan", "import-loading", async () => {
    await click(action("landing-open-import") + "," + action("open-import"));
  }, '[data-import-list][aria-busy="true"]');
  await scene("import-scan", async () => {
    await see('[data-import-list][aria-busy="false"] [data-import-key]', 10000);
    await click('[data-import-key] input[type="checkbox"]');
  }, () => see('[data-import-step="scan"]'));
  await scene("import-preview", async () => {
    await click(action("import-to-preview"));
    await see(action("import-start") + ":enabled", 6000);
  }, () => see('[data-import-step="preview"]'));
  await whilePending("importExecute", "import-running", () => click(action("import-start")), '[data-import-report="running"]');
  await scene("import-result", () => see('[data-import-report="done"]', 6000), () => see('[data-import-report="done"]'));
  if (await has(action("import-open-session"))) await safe(() => click(action("import-open-session")));
  await sleep(400);
  await safe(() => dismiss("close-import", wizard));
  if (await has(action("landing-complete"))) await safe(() => click(action("landing-complete")));
  await safe(() => gone(landing));
  await safe(() => dismiss("close-settings", settings));

  const news = "proj-default";
  const blank = "news-new";
  await safe(async () => {
    await api("v2UpdateProject", { project_id: news, name: "NewsHub" });
    await api("v2UpdateSession", { session_id: "main", title: "梳理订阅源" });
    await api("v2CreateSession", {
      project_id: news, session_id: blank, title: "新对话", harness: "codex", model: "gpt-5.4", effort: "medium",
    });
    for (const [name, title, another] of [
      ["CityGuide", "整理周末步行路线", "检查地图标记在不同缩放级别和深色主题下的显示效果"],
      ["PaperTrail", "导出阅读清单", "修复搜索框的中文输入"],
    ]) {
      const { project, sessions } = await api("v2AddProject", { name, repo_path: dir + "/" + name });
      await api("v2UpdateSession", { session_id: sessions[0].session_id, title });
      await api("v2CreateSession", { project_id: project.project_id, title: another });
    }
  });
  async function select(id) {
    const item = '[data-session-id="' + id + '"]';
    await click(item);
    await see('[data-active-session="' + id + '"],' + item + '[aria-current="true"]');
    await see(composer);
  }
  const imported = '[data-imported-turn]';
  let storyId;
  await scene("conversation", async () => {
    storyId = await js('[...document.querySelectorAll("[data-session-id]")].find(e=>e.innerText.includes(' +
      json(story) + '))?.dataset.sessionId');
    if (!await has(imported) && storyId) await select(storyId);
    await see(imported);
    await click(action("toggle-exec-steps"));
    await js(element('[data-imported-turn]') + '.scrollIntoView({block:"start"})');
  }, async () => {
    await see("[data-step]");
    await see("[data-imported-turn] pre code, [data-imported-turn] .md-code");
  });
  await scene("collapsed", () => click(toggle), () => gone(sidebar));
  if (!await has(sidebar)) await safe(() => click(toggle));
  await scene("empty", () => select(blank), async () => {
    await see(composer);
    await gone(imported + ",[data-turn]");
  });
  const longText = [
    "请为文章列表补充一组分页回归测试。",
    "覆盖首次加载、向下滚动、空列表、连续触底、网络中断和重试。",
    "检查每页是否只请求一次，并确认切换订阅源后不会显示旧数据。",
    "测试报告放在 docs/reports/" + "pagination-and-network-recovery-".repeat(6) + "index.md",
    "最后总结修改和测试结果。",
  ].join("\n\n");
  await scene("long-draft", () => type(longText),
    () => wait(element(composer) + "?.value === " + json(longText), "complete draft"));
  await safe(() => type(""));

  for (const [name, text, trigger] of [
    ["composer-menu", "@", '[data-action="composer-menu"],[data-action="composer-more"],[data-action="composer-add"]'],
    ["model", "/model ", 'button[data-select="model"],[data-action="select-model"],[data-action="model-picker"]'],
  ]) {
    const menu = '[data-mention-popover],[role="listbox"],[role="menu"],[data-model-picker],[data-composer-menu]';
    await scene(name, async () => {
      if (await has(trigger)) await click(trigger);
      else await type(text);
    }, () => see(menu));
    await safe(() => key("Escape", 27));
    await safe(() => type(""));
  }
  const palette = '[data-modal="command-palette"]';
  await scene("search", () => click(action("open-command-palette") + "," + action("open-command-palette-bar")), () => see(palette));
  await safe(() => dismiss("close-command-palette", palette));

  const teamMode = '[data-work-mode="team"]';
  await scene("team-composer", async () => {
    if (!await has(teamMode)) await click(action("composer-add"));
    await click(teamMode);
    await type("用 neon 实现文章列表的分页加载，完成后用 codex 审查");
    await see('[data-team-preflight="ok"],[data-team-preflight="blocked"]', 6000);
  },
    () => see('[data-team-composer-bar],' + teamMode + '[aria-pressed="true"]'));
  await safe(() => type(""));
  await safe(() => click(action("team-mode-off") + ',[data-work-mode="auto_code"]'));
  if (storyId) await safe(() => select(storyId));
  for (const id of ["diff", "terminal", "team", "workers"]) {
    await scene(id, async () => {
      await click(action("toggle-drawer-" + id) + ',[data-tab="' + id + '"]');
      if (id === "diff") {
        await wait(element('[data-panel="diff"],[data-drawer-tab="diff"]') +
          '?.innerText.includes("feed.ts")', "tracked changes", 6000);
      }
      if (id === "terminal" && await has('[data-input="terminal"]')) {
        await type("ls", '[data-input="terminal"]');
        await key("Enter", 13);
        await wait(element('[data-panel="terminal"],[data-drawer-tab="terminal"]') +
          '?.innerText.includes("README.md")', "terminal output");
      }
    }, () => see('[data-panel="' + id + '"],[data-drawer-tab="' + id + '"]'));
    await safe(() => dismiss("close-right-drawer", drawer));
    if (!await has(sidebar)) await safe(() => click(toggle));
  }
  await safe(showSettings);
  const tabs = await js('[...document.querySelectorAll("[data-settings-tab]")].map(e=>e.dataset.settingsTab)');
  if (!tabs.length) await scene("settings", () => see("[data-settings-tab]"));
  for (const id of tabs) {
    await scene("settings-" + id.replace(/[^a-zA-Z0-9_-]/g, "-"), () => click(tab(id)),
      () => see(tab(id) + '[aria-selected="true"],' + tab(id) + '[aria-pressed="true"],' + tab(id) + '.active'));
  }
  await safe(() => dismiss("close-settings", settings));
  const approval = '[data-host="strict-approval"]';
  await scene("approval", async () => {
    await select(blank);
    await api("v2UpdateProject", { project_id: news, sensitivity: "high_sensitivity" });
    await sleep(350);
    await type("请检查 feed.ts 中的分页逻辑，补上最后一页的测试。");
    await key("Enter", 13);
    await see(approval, 8000);
  }, () => see(approval));
  if (await has(approval)) await safe(() => click(action("cancel-turn")));
  await scene("disconnected", async () => {
    session.setDaemonReconnectPaused(true);
    session.dropEventConnection();
    await see('[data-host="connection"],[data-host="event-stream"]', 10000);
  }, () => see('[data-host="connection"],[data-host="event-stream"]'));
  write(dir + "/results.json", json(result));
  win.destroy();
  session.disconnect();
}

if (process.versions.electron) {
  const { app } = require("electron");
  capture(app).then(() => app.exit(0), (err) => {
    console.error(err);
    app.exit(1);
  });
} else {
  await main();
}
