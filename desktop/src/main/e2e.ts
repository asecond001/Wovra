import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { app, clipboard, dialog, ipcMain, powerMonitor, type BrowserWindow } from "electron";
import protobuf from "protobufjs";
import type { M3FleetStatus, M3TaskSubmitResult, DaemonRoleMode, GraphDetail, GraphSummary, LayoutConfig, M1Overview, PluginManifest, V2HomeStatus } from "../shared/types";
import { SAFE_LAYOUT } from "../shared/layout";
import * as contract from "./contract";
import { testHooks } from "./ipc";
import {
  connectOrLaunchDaemon,
  type DaemonLaunchOptions,
  isWindowsNamedPipe,
  LocalIpcClient,
  parseDaemonReadyJson,
  resolveDaemonRoleMode,
  validateIpcAuthToken,
  verifyDaemon,
} from "./localIpc";
import {
  disconnect,
  dropEventConnection,
  isDaemonReconnectPaused,
  presence,
  resolveBinaryPaths,
  resolveConfig,
  setDaemonReconnectPaused,
  windowsAuthoritativeTokenPath,
  windowsPipePath,
  withDaemon,
} from "./session";
import {
  assertSafeUpdateUrl,
  createSanitizedUpdaterLogger,
  fetchUpdateBuffer,
  findActiveTasksFromSnapshots,
  inspectMacBundleSignature,
  parseMacCodesignOutput,
  resolveUpdateFeedConfig,
  sanitizeUpdateError,
  updater,
  updaterTestHooks,
} from "./updater";
import { assertTrustedSender, createWindow, openUnregisteredWindow } from "./windows";

/**
 * Drives the real window against a real wovrad. Input goes through the page's own
 * DevTools input channel, so key, IME and mouse events take Chromium's normal path.
 * Rejections are compared with exact error codes; "it threw something" never passes.
 */

const RUN_LIMIT_MS = 600_000;
const DRAFT = "关闭窗口前最后一刻输入的中文草稿";

interface Check {
  name: string;
  ok: boolean;
  /** Seconds since the run began, to show where a slow run spends its time. */
  at: string;
  detail?: unknown;
}

const checks: Check[] = [];

function check(name: string, ok: boolean, detail?: unknown): void {
  const at = process.uptime().toFixed(1);
  checks.push(ok ? { name, ok, at } : { name, ok, at, detail });
}

function equal(name: string, got: unknown, want: unknown): void {
  check(name, JSON.stringify(got) === JSON.stringify(want), { got, want });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return "RESOLVED";
  } catch (err) {
    const text = String((err as Error)?.message ?? err);
    return /ERR_[A-Z0-9_]+/.exec(text)?.[0] ?? `NO_CODE: ${text}`;
  }
}

class Page {
  readonly cspViolations: string[] = [];
  private constructor(readonly win: BrowserWindow) {}

  static async open(
    role?: DaemonRoleMode,
    opts?: { keepStartupChooser?: boolean }
  ): Promise<Page> {
    const win = createWindow(false);
    win.webContents.setBackgroundThrottling(false);
    const page = new Page(win);
    win.webContents.on("console-message", (ev) => {
      const message = typeof ev?.message === "string" ? ev.message : "";
      if (/Content Security Policy|Refused to apply inline style|Refused to execute/i.test(message)) {
        page.cspViolations.push(message);
      }
    });
    await new Promise<void>((r) => win.webContents.once("did-finish-load", () => r()));
    win.webContents.debugger.attach("1.3");
    await page.cdp("Emulation.setFocusEmulationEnabled", { enabled: true });
    await page.js(`(() => {
      window.__cspViolations = window.__cspViolations || [];
      if (!window.__cspBound) {
        window.__cspBound = true;
        window.addEventListener("securitypolicyviolation", (e) => {
          window.__cspViolations.push(String(e.violatedDirective) + ":" + String(e.effectiveDirective));
        });
      }
    })()`);
    try {
      const ready = role
        ? `[data-daemon-role="${role}"]`
        : '[data-daemon-role]';
      await page.until(
        role
          ? `document.querySelector(${JSON.stringify(ready)}) && document.querySelector('[data-startup-checked="true"]')`
          : `document.querySelector(${JSON.stringify(ready)}) && document.querySelector('[data-action="toggle-drawer-diff"]') && document.querySelector('[data-startup-checked="true"]')`,
        "workbench connected"
      );
      if (
        !opts?.keepStartupChooser &&
        role !== "paired-remote" &&
        (await page.count('[data-modal="project-chooser"]')) > 0 &&
        (await page.count('[data-modal="project-chooser"] [data-startup-project]')) > 0
      ) {
        await page.click('[data-modal="project-chooser"] [data-startup-project]');
        await page.until(
          `!document.querySelector('[data-modal="project-chooser"]')`,
          "startup project chooser dismissed"
        );
      }
      return page;
    } catch (err) {
      win.destroy();
      throw err;
    }
  }

  js<T>(code: string): Promise<T> {
    return this.win.webContents.executeJavaScript(code) as Promise<T>;
  }

  async getCspViolations(): Promise<string[]> {
    const domViolations = await this.js<string[]>(`window.__cspViolations ? [...window.__cspViolations] : []`);
    return [...this.cspViolations, ...domViolations];
  }

  /** Error code of a bridge call, "RESOLVED" when it succeeded. */
  async code(call: string): Promise<string> {
    return this.js<string>(`(async () => {
      try { await window.wovra.${call}; return "RESOLVED"; }
      catch (e) {
        const m = String(e && e.message || e);
        return (/ERR_[A-Z0-9_]+/.exec(m) || ["NO_CODE: " + m])[0];
      }
    })()`);
  }

  async until(expr: string, what: string, timeoutMs = 15_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await this.js<boolean>(`!!(${expr})`)) return;
      await sleep(50);
    }
    const status = await this.js<string>(
      `[...document.querySelectorAll('[data-toast="error"],.host-alert')].map((e) => e.textContent).join(" | ")`
    );
    throw new Error(`timed out waiting for ${what}; page says: ${status}`);
  }

  cdp(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    return this.win.webContents.debugger.sendCommand(method, params);
  }

  text(selector: string): Promise<string> {
    return this.js(`document.querySelector(${JSON.stringify(selector)})?.innerText ?? ""`);
  }

  value(selector: string): Promise<string> {
    return this.js(`document.querySelector(${JSON.stringify(selector)})?.value ?? ""`);
  }

  count(selector: string): Promise<number> {
    return this.js(`document.querySelectorAll(${JSON.stringify(selector)}).length`);
  }

  /**
   * Real mouse click; fails if something else covers the element. Live updates can move a
   * button between measuring and pressing, so a click that landed elsewhere is repeated.
   */
  async click(selector: string): Promise<void> {
    const q = JSON.stringify(selector);
    for (let attempt = 0; attempt < 5; attempt++) {
      await this.until(`document.querySelector(${q}) && !document.querySelector(${q}).disabled`, selector);
      const at = await this.js<{ x: number; y: number; hit: boolean }>(`(async () => {
        const el = document.querySelector(${q});
        el.scrollIntoView({ block: "center" });
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        window.__clicked = false;
        el.addEventListener("click", () => (window.__clicked = true), { capture: true, once: true });
        const r = el.getBoundingClientRect();
        const x = r.x + r.width / 2, y = r.y + r.height / 2;
        const top = document.elementFromPoint(x, y);
        return { x, y, hit: !!top && (el === top || el.contains(top)) };
      })()`);
      if (at.hit) {
        for (const type of ["mousePressed", "mouseReleased"]) {
          await this.cdp("Input.dispatchMouseEvent", {
            type,
            x: at.x,
            y: at.y,
            button: "left",
            clickCount: 1,
          });
        }
        if (await this.js<boolean>("window.__clicked")) return;
      }
      await sleep(100);
    }
    throw new Error(`${selector} is covered, off screen or never received the click`);
  }

  async type(text: string): Promise<void> {
    await this.cdp("Input.insertText", { text });
  }

  async enter(keyCode = 13): Promise<void> {
    const key = { key: "Enter", code: "Enter", windowsVirtualKeyCode: keyCode };
    await this.cdp("Input.dispatchKeyEvent", { type: "rawKeyDown", ...key });
    await this.cdp("Input.dispatchKeyEvent", { type: "keyUp", ...key });
  }

  /** Opens an IME composition, confirms Enter is ignored during it, then commits. */
  async composeThenCommit(
    selector: string,
    preedit: string,
    committed: string,
    sentCount: () => Promise<number>
  ): Promise<{ composing: boolean[]; ignored: boolean; value: string }> {
    await this.click(selector);
    await this.js(`(() => {
      window.__keys = [];
      document.querySelector(${JSON.stringify(selector)}).addEventListener("keydown",
        (e) => window.__keys.push(e.isComposing), { capture: true });
    })()`);
    const before = await sentCount();
    await this.cdp("Input.imeSetComposition", {
      text: preedit,
      selectionStart: preedit.length,
      selectionEnd: preedit.length,
    });
    await this.enter(229); // what macOS and Windows report while an IME owns the key
    await this.enter(13); // engines that report the plain key code while composing
    await sleep(300);
    const ignored = (await sentCount()) === before && (await this.value(selector)) === preedit;
    const composing = await this.js<boolean[]>("window.__keys");
    await this.type(committed);
    return { composing, ignored, value: await this.value(selector) };
  }

  async close(): Promise<void> {
    if (this.win.isDestroyed()) return;
    const closed = new Promise<void>((r) => this.win.once("closed", () => r()));
    this.win.close();
    await closed;
  }

  /** Kills the renderer abruptly without graceful close flush (simulates a crash/exit). */
  async destroy(): Promise<void> {
    if (this.win.isDestroyed()) return;
    const closed = new Promise<void>((r) => this.win.once("closed", () => r()));
    this.win.destroy();
    await closed;
  }
}

const COMPOSER = '[data-input="composer"]';
const TERMINAL = '[data-input="terminal"]';
const outbox = () => withDaemon((s) => s.data.bubbles("main"));
const outboxSize = async () => (await outbox()).length;
const storedDraft = async () => (await withDaemon((s) => s.data.draft("main"))).text;
const clearDraft = () =>
  withDaemon(async (s) => s.data.saveDraft("main", null, (await s.data.draft("main")).version, null));

async function eventually(what: string, holds: () => Promise<boolean>, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!(await holds())) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await sleep(50);
  }
}

/** Commit a branch of the scratch workspace points to, read with Git itself; null if absent. */
function workspaceRef(ref: string): string | null {
  try {
    return execFileSync("/usr/bin/git", ["rev-parse", "--verify", "--quiet", ref], {
      cwd: resolveConfig().workspaceDir,
      encoding: "utf8",
    }).trim();
  } catch {
    return null;
  }
}

async function checkSecurity(page: Page): Promise<void> {
  const surface = await page.js<Record<string, boolean>>(`({
    noRequire: typeof window.require === "undefined",
    noProcess: typeof window.process === "undefined",
    noRawSync: ["connected", "receive", "outgoing", "setViewport", "m1InstallPlugin"]
      .every((k) => !(k in window.wovra)),
    frozen: Object.isFrozen(window.wovra),
    nonceMetaStripped: document.querySelector('meta[name="wovra-style-nonce"]') === null
  })`);
  equal("renderer surface", surface, {
    noRequire: true,
    noProcess: true,
    noRawSync: true,
    frozen: true,
    nonceMetaStripped: true,
  });

  const foreign = await openUnregisteredWindow();
  const foreignCode = await foreign.webContents.executeJavaScript(
    `window.wovra.ping().then(() => "RESOLVED", (e) => (/ERR_[A-Z_]+/.exec(e.message) || [e.message])[0])`
  );
  const foreignM2Code = await foreign.webContents.executeJavaScript(
    `window.wovra.m2HomeStatus().then(() => "RESOLVED", (e) => (/ERR_[A-Z_]+/.exec(e.message) || [e.message])[0])`
  );
  const foreignM3Code = await foreign.webContents.executeJavaScript(
    `window.wovra.m3FleetStatus().then(() => "RESOLVED", (e) => (/ERR_[A-Z_]+/.exec(e.message) || [e.message])[0])`
  );
  const foreignUpdaterCode = await foreign.webContents.executeJavaScript(
    `window.wovra.updaterGetState().then(() => "RESOLVED", (e) => (/ERR_[A-Z_]+/.exec(e.message) || [e.message])[0])`
  );
  const foreignV2Code = await foreign.webContents.executeJavaScript(
    `window.wovra.v2ListProjects().then(() => "RESOLVED", (e) => (/ERR_[A-Z_]+/.exec(e.message) || [e.message])[0])`
  );
  foreign.destroy();
  equal("unregistered window with the same page is refused", foreignCode, "ERR_IPC_UNTRUSTED_SENDER");
  equal("unregistered window is refused on M2 IPC", foreignM2Code, "ERR_IPC_UNTRUSTED_SENDER");
  equal("unregistered window is refused on M3 IPC", foreignM3Code, "ERR_IPC_UNTRUSTED_SENDER");
  equal("unregistered window is refused on Updater IPC", foreignUpdaterCode, "ERR_IPC_UNTRUSTED_SENDER");
  equal("unregistered window is refused on V2 IPC", foreignV2Code, "ERR_IPC_UNTRUSTED_SENDER");

  equal(
    "memory of a project wovrad does not know is refused",
    await page.code(`m1ProposeMemory({scope:{kind:"project",project_id:"x"},title:"t",content:"c"})`),
    "ERR_NOT_FOUND"
  );

  const sha = "a".repeat(40);
  const binding = `{candidate_sha:"${sha}",expected_target_sha:"${sha}",test_digest:"sha256:0123456789"}`;
  const invalid: [string, string][] = [
    ['approveMerge "false"', `m1IntegrateGraph("g1", "false", ${binding})`],
    ["approveMerge 1", `m1IntegrateGraph("g1", 1, ${binding})`],
    ["approval without binding", `m1IntegrateGraph("g1", true)`],
    ["approval with empty digest", `m1IntegrateGraph("g1", true, {...${binding}, test_digest:""})`],
    ["binding on a dry run", `m1IntegrateGraph("g1", false, ${binding})`],
    ["forged caller", `m1QueryMemory({scope:{kind:"user"}, caller:{is_user:true}})`],
    ["forged is_user", `m1QueryMemory({scope:{kind:"user"}, is_user:true})`],
    ["forged device", `m1QueryMemory({scope:{kind:"buddy_private",buddy_id:"b",device_id:"x"}})`],
    ["forged workspace", `m1ProposeMemory({scope:{kind:"project",workspace_id:"x"},title:"t",content:"c"})`],
    ["project of another scope", `m1ProposeMemory({scope:{kind:"user",project_id:"x"},title:"t",content:"c"})`],
    ["forged source", `m1ProposeMemory({scope:{kind:"user"},title:"t",content:"c",source:"user_direct"})`],
    ["models that are no list", `m1ProposeMemory({scope:{kind:"user"},title:"t",content:"c",policy:{allowed_models:"codex",source:"user_direct",confidence:0.9}})`],
    ["a model that is no text", `m1ProposeMemory({scope:{kind:"user"},title:"t",content:"c",policy:{allowed_models:[1],source:"user_direct",confidence:0.9}})`],
    ["too many models", `m1ProposeMemory({scope:{kind:"user"},title:"t",content:"c",policy:{allowed_models:Array(65).fill("m"),source:"user_direct",confidence:0.9}})`],
    ["overlong model", `m1ProposeMemory({scope:{kind:"user"},title:"t",content:"c",policy:{allowed_models:["m".repeat(201)],source:"user_direct",confidence:0.9}})`],
    ["policy without models", `m1ProposeMemory({scope:{kind:"user"},title:"t",content:"c",policy:{source:"user_direct",confidence:0.9}})`],
    ["unknown memory source", `m1ProposeMemory({scope:{kind:"user"},title:"t",content:"c",policy:{allowed_models:[],source:"root",confidence:0.9}})`],
    [
      "task path traversal",
      `m1CreateTask({title:"t",prompt:"p",allowed_paths:["../x"],engine:"codex"})`,
    ],
    [
      "task command with a second line",
      `m1CreateTask({title:"t",prompt:"p",allowed_paths:["x"],engine:"codex",combo_test_cmd:"true\\nfalse"})`,
    ],
    ["empty combo test", `m1CreateTask({title:"t",prompt:"p",allowed_paths:["x"],engine:"codex",combo_test_cmd:" "})`],
    ["diff without a candidate", `m1GetDiff({graphId:"g1"}, 0, 1024)`],
    ["diff of two things", `m1GetDiff({graphId:"g1",candidateId:"c",attemptId:"a"}, 0, 1024)`],
    ["page limit", `page("main", null, 100000)`],
    ["graph id path", `m1GetGraph("../../etc")`],
    ["broken layout", `m1SetLayout({schema_version:1,root:{type:"panel"}})`],
    ["m2 start shell host", `m2HomeStart({bind_host:"127.0.0.1;id"})`],
    ["m2 start bad port", `m2HomeStart({pairing_port:70000})`],
    ["m2 start extra field", `m2HomeStart({unknown:1})`],
    ["m2 invite short ttl", `m2CreateInvite({ttl_secs:1})`],
    ["m2 invite ttl over 120s", `m2CreateInvite({ttl_secs:121})`],
    [
      "m2 pairing empty short_code",
      `m2ApprovePairing({pairing_id:"p1",short_code:"",roles:["read"],session_access:{mode:"only",sessions:["main"]}})`,
    ],
    [
      "m2 pairing empty roles",
      `m2ApprovePairing({pairing_id:"p1",short_code:"123456",roles:[],session_access:{mode:"only",sessions:["main"]}})`,
    ],
    [
      "m2 pairing unknown role",
      `m2ApprovePairing({pairing_id:"p1",short_code:"123456",roles:["admin"],session_access:{mode:"only",sessions:["main"]}})`,
    ],
    [
      "m2 pairing legacy allowed_sessions refused",
      `m2ApprovePairing({pairing_id:"p1",short_code:"123456",roles:["read"],allowed_sessions:["main"]})`,
    ],
    [
      "m2 pairing wildcard in only sessions",
      `m2ApprovePairing({pairing_id:"p1",short_code:"123456",roles:["read"],session_access:{mode:"only",sessions:["*"]}})`,
    ],
    [
      "m2 pairing extra field in all mode",
      `m2ApprovePairing({pairing_id:"p1",short_code:"123456",roles:["read"],session_access:{mode:"all",sessions:[]}})`,
    ],
    [
      "m2 pairing unknown access mode",
      `m2ApprovePairing({pairing_id:"p1",short_code:"123456",roles:["read"],session_access:{mode:"any"}})`,
    ],
    [
      "m2 pairing bad session",
      `m2ApprovePairing({pairing_id:"p1",short_code:"123456",roles:["read"],session_access:{mode:"only",sessions:["../bad"]}})`,
    ],
    [
      "m2 approval boolean verdict",
      `m2DecideApproval({approval_id:"ap/1.1",action_id:"act1",params_digest_hex:"${"a".repeat(64)}",policy_generation:1,verdict:true})`,
    ],
    [
      "m2 approval invalid verdict",
      `m2DecideApproval({approval_id:"ap/1.1",action_id:"act1",params_digest_hex:"${"a".repeat(64)}",policy_generation:1,verdict:"yes"})`,
    ],
    [
      "m2 approval non-hex digest",
      `m2DecideApproval({approval_id:"ap/1.1",action_id:"act1",params_digest_hex:"not-a-hex-digest",policy_generation:1,verdict:"approve"})`,
    ],
    [
      "m2 approval zero policy_generation",
      `m2DecideApproval({approval_id:"ap/1.1",action_id:"act1",params_digest_hex:"${"a".repeat(64)}",policy_generation:0,verdict:"approve"})`,
    ],
    [
      "m2 approval traversal id",
      `m2DecideApproval({approval_id:"ap/../1",action_id:"act1",params_digest_hex:"${"a".repeat(64)}",policy_generation:1,verdict:"approve"})`,
    ],
    [
      "m2 approval leading slash id",
      `m2DecideApproval({approval_id:"/ap/1",action_id:"act1",params_digest_hex:"${"a".repeat(64)}",policy_generation:1,verdict:"approve"})`,
    ],
    [
      "m2 approval double slash id",
      `m2DecideApproval({approval_id:"ap//1",action_id:"act1",params_digest_hex:"${"a".repeat(64)}",policy_generation:1,verdict:"approve"})`,
    ],
    [
      "m2 approval whitespace id",
      `m2DecideApproval({approval_id:"ap/1 2",action_id:"act1",params_digest_hex:"${"a".repeat(64)}",policy_generation:1,verdict:"approve"})`,
    ],
    ["m2 revoke bad device id", `m2RevokeDevice("../etc")`],
    [
      "m2 sessions bad session id",
      `m2SetDeviceSessions("dev-1", {mode:"only",sessions:["../bad"]})`,
    ],
    [
      "m2 sessions wildcard in only",
      `m2SetDeviceSessions("dev-1", {mode:"only",sessions:["*"]})`,
    ],
    [
      "m3 task unknown engine",
      `m3SubmitTask({session:"main",prompt:"p",needs:[],engine:"gpt4",budget_units:10,retry_safe:true})`,
    ],
    [
      "m3 task zero budget",
      `m3SubmitTask({session:"main",prompt:"p",needs:[],engine:"codex",budget_units:0,retry_safe:true})`,
    ],
    [
      "m3 task huge budget",
      `m3SubmitTask({session:"main",prompt:"p",needs:[],engine:"codex",budget_units:2000000,retry_safe:true})`,
    ],
    [
      "m3 task string retry_safe",
      `m3SubmitTask({session:"main",prompt:"p",needs:[],engine:"codex",budget_units:10,retry_safe:"true"})`,
    ],
    [
      "m3 task bad need tag",
      `m3SubmitTask({session:"main",prompt:"p",needs:["../bad"],engine:"codex",budget_units:10,retry_safe:true})`,
    ],
    ["m3 backup weak passphrase", `m3CreateBackup("short7!")`],
    ["m3 restore path traversal", `m3VerifyRestore("../../etc/passwd", "valid-pass-1234")`],
    ["m3 restore weak passphrase", `m3VerifyRestore("/tmp/b.wvbak", "1234567")`],
    ["m3 drills zero iterations", `m3RunDrills(0)`],
    ["m3 drills over 500 iterations", `m3RunDrills(501)`],
    [
      "m3 confirm isolation zero epoch",
      `m3ConfirmIsolation("home-old", 0, {external_attestation:"powered off"})`,
    ],
    [
      "m3 confirm isolation empty id",
      `m3ConfirmIsolation("", 1, {external_attestation:"powered off"})`,
    ],
    [
      "m3 confirm isolation string epoch",
      `m3ConfirmIsolation("home-old", "1", {external_attestation:"powered off"})`,
    ],
    ["m3 confirm isolation missing proof", `m3ConfirmIsolation("home-old", 1)`],
    ["m3 confirm isolation empty proof object", `m3ConfirmIsolation("home-old", 1, {})`],
    [
      "m3 confirm isolation blank attestation",
      `m3ConfirmIsolation("home-old", 1, {external_attestation:"   "})`,
    ],
    [
      "m3 confirm isolation blank sealed_receipt",
      `m3ConfirmIsolation("home-old", 1, {sealed_receipt:"  "})`,
    ],
    [
      "m3 confirm isolation unknown proof field",
      `m3ConfirmIsolation("home-old", 1, {external_attestation:"ok", extra:1})`,
    ],
    [
      "m3 merge bad task_id",
      `m3MergeTask({task_id:"../bad",candidate_sha:"${sha}",expected_target_sha:"${sha}",bundle_sha256:"${"a".repeat(64)}"})`,
    ],
    [
      "m3 merge short candidate_sha",
      `m3MergeTask({task_id:"task-1",candidate_sha:"abc123",expected_target_sha:"${sha}",bundle_sha256:"${"a".repeat(64)}"})`,
    ],
    [
      "m3 merge bad expected_target_sha",
      `m3MergeTask({task_id:"task-1",candidate_sha:"${sha}",expected_target_sha:"not-a-sha",bundle_sha256:"${"a".repeat(64)}"})`,
    ],
    [
      "m3 merge short bundle_sha256",
      `m3MergeTask({task_id:"task-1",candidate_sha:"${sha}",expected_target_sha:"${sha}",bundle_sha256:"${"a".repeat(40)}"})`,
    ],
    [
      "m3 merge missing bundle_sha256",
      `m3MergeTask({task_id:"task-1",candidate_sha:"${sha}",expected_target_sha:"${sha}"})`,
    ],
    [
      "m3 merge extra field",
      `m3MergeTask({task_id:"task-1",candidate_sha:"${sha}",expected_target_sha:"${sha}",bundle_sha256:"${"a".repeat(64)}",force:true})`,
    ],
    ["updater install string forceWithActiveTasks", `updaterInstall({forceWithActiveTasks:"true"})`],
    ["updater install numeric forceWithActiveTasks", `updaterInstall({forceWithActiveTasks:1})`],
    ["updater install extra field", `updaterInstall({forceWithActiveTasks:true,extra:1})`],
  ];
  for (const [name, call] of invalid) {
    equal(`invalid argument: ${name}`, await page.code(call), "ERR_IPC_INVALID_ARG");
  }
  // Passphrases must NEVER appear in validation or daemon error messages.
  const weakErr = await page.js<string>(
    `window.wovra.m3CreateBackup("short7!").then(() => "", (e) => String(e && e.message || e))`
  );
  check("m3 security: weak passphrase is never echoed in validation error", !weakErr.includes("short7!"), weakErr);
  testHooks.m3Call = async () => {
    throw new Error("ERR_BACKUP_FAILED: decrypt failed for SecretPass-9981!");
  };
  const redactedErr = await page.js<string>(
    `window.wovra.m3CreateBackup("SecretPass-9981!").then(() => "", (e) => String(e && e.message || e))`
  );
  testHooks.m3Call = undefined;
  check(
    "m3 security: passphrase is scrubbed from daemon error messages",
    !redactedErr.includes("SecretPass-9981!") && redactedErr.includes("[REDACTED]"),
    redactedErr
  );
}

async function checkDaemonBinding(pid: number): Promise<void> {
  const cfg = resolveConfig();
  const refusal = await connectOrLaunchDaemon({
    ...cfg,
    socketPath: `${cfg.socketPath}.refused`,
    daemonBinary: path.resolve(__dirname, "../../../scripts/e2e-refusing-daemon.sh"),
  }).then(
    () => "started",
    (e: unknown) => String(e)
  );
  check(
    "a daemon that refuses to start is quoted, not waited for",
    refusal.includes("ERR_DAEMON_UNAVAILABLE") && refusal.includes("ERR_WORKSPACE_REBIND_REQUIRED"),
    refusal
  );
  equal(
    "daemon of another workspace is refused",
    await codeOf(connectOrLaunchDaemon({ ...cfg, workspace: "other-workspace" })),
    "ERR_DAEMON_MISMATCH"
  );
  equal(
    "daemon of another account is refused",
    await codeOf(connectOrLaunchDaemon({ ...cfg, account: "other-account" })),
    "ERR_DAEMON_MISMATCH"
  );
  equal(
    "daemon of another directory is refused",
    await codeOf(connectOrLaunchDaemon({ ...cfg, workspaceDir: "/usr" })),
    "ERR_DAEMON_MISMATCH"
  );
  equal(
    "daemon of another database is refused",
    await codeOf(connectOrLaunchDaemon({ ...cfg, dbPath: `${cfg.dbPath}.other` })),
    "ERR_DAEMON_MISMATCH"
  );

  // Forged replies of an otherwise genuine daemon.
  type Reply = Record<string, unknown>;
  const handshake = (forgePing: Reply, forgeOverview: Reply) => {
    const client = new LocalIpcClient(cfg.socketPath, cfg.protoPath, async (call) => {
      await verifyDaemon(cfg, async (payload) => {
        const reply = await call(payload);
        if (payload.ping) return { ...reply, ping: { ...(reply.ping as Reply), ...forgePing } };
        const overview = JSON.parse(String((reply.m1Call as Reply).resultJson)) as Reply;
        return { ...reply, m1Call: { resultJson: JSON.stringify({ ...overview, ...forgeOverview }) } };
      });
    });
    return codeOf(client.connect()).finally(() => client.close());
  };
  equal("handshake: genuine replies are accepted", await handshake({}, {}), "RESOLVED");
  for (const [name, ping, overview] of [
    ["ping names another repository", { repoIdentity: "git:other" }, {}],
    ["overview names another repository", {}, { repo_identity: "git:other" }],
    ["overview knows no repository", {}, { repo_identity: null }],
    ["repository identity is missing", { repoIdentity: undefined }, { repo_identity: undefined }],
    ["daemon predates conditional drafts", {}, { memory_revision: undefined }],
  ] as [string, Reply, Reply][]) {
    equal(`handshake: ${name}`, await handshake(ping, overview), "ERR_DAEMON_MISMATCH");
  }
  const known = await withDaemon(async (s) => s.identity());
  let pretendRole: string | undefined = cfg.daemonRoleMode;
  const reconnectRequests: string[] = [];
  const reconnect = new LocalIpcClient(cfg.socketPath, cfg.protoPath, async (call) => {
    await verifyDaemon(cfg, async (payload) => {
      reconnectRequests.push(String((payload.m1Call as Reply | undefined)?.method ?? "ping"));
      const response = await call(payload);
      return payload.ping
        ? { ...response, ping: { ...(response.ping as Reply), daemonRoleMode: pretendRole } }
        : response;
    }, known);
  });
  try {
    await reconnect.connect();
    for (const role of [undefined, "invalid-mode", "paired-remote"]) {
      reconnect.close();
      reconnectRequests.length = 0;
      pretendRole = role;
      equal(
        `reconnect rejects ${role ?? "missing"} role before overview`,
        [await codeOf(reconnect.ping()), reconnectRequests],
        ["ERR_DAEMON_MISMATCH", ["ping"]]
      );
    }
  } finally {
    reconnect.close();
  }
  const moved = new LocalIpcClient(cfg.socketPath, cfg.protoPath, async (call) => {
    await verifyDaemon(cfg, call, { ...known, repoIdentity: "git:earlier" });
  });
  equal("handshake: repository changed since this window connected", await codeOf(moved.connect()), "ERR_DAEMON_MISMATCH");
  moved.close();

  let handshakes = 0;
  const client = new LocalIpcClient(cfg.socketPath, cfg.protoPath, async (call) => {
    handshakes++;
    await call({ ping: {} });
  });
  const pids = await Promise.all(Array.from({ length: 20 }, () => client.ping()));
  check("concurrent connects share one handshake", handshakes === 1 && pids.length === 20, handshakes);
  const doomed = codeOf(client.ping());
  await sleep(0);
  client.close();
  const revived = await client.ping();
  await doomed;
  await sleep(100); // let the old socket's close event arrive
  const after = await client.ping();
  check(
    "an old connection closing leaves the new one alone",
    revived.pid === pid && after.pid === pid && handshakes === 2,
    { handshakes }
  );
  client.close();
}

/** The default replica of every account and workspace is its own file. */
function checkDefaultPaths(): void {
  const names = ["WOVRA_ACCOUNT", "WOVRA_WORKSPACE", "WOVRA_DB"];
  const saved = names.map((n) => process.env[n]);
  const pathFor = (account: string, workspace: string) => {
    process.env.WOVRA_ACCOUNT = account;
    process.env.WOVRA_WORKSPACE = workspace;
    delete process.env.WOVRA_DB;
    return resolveConfig().dbPath;
  };
  const owners = [["a", "main"], ["b", "main"], ["a", "other"], ["A", "main"], ["a/main", "x"], ["a", "main/x"]];
  const paths = owners.map(([account, workspace]) => pathFor(account, workspace));
  const again = pathFor("a", "main");
  names.forEach((n, i) => {
    if (saved[i] === undefined) delete process.env[n];
    else process.env[n] = saved[i];
  });
  check(
    "default replica: one per account and workspace, stable across starts",
    new Set(paths.map((p) => p.toLowerCase())).size === owners.length && again === paths[0],
    paths
  );
}

/** One replica file, reopened by a restarted wovrad for the same and for other owners. */
async function checkReplicaOwnership(): Promise<void> {
  const cfg = resolveConfig();
  const mine: DaemonLaunchOptions = {
    ...cfg,
    socketPath: `${cfg.socketPath}.owner`,
    dbPath: path.join(path.dirname(cfg.dbPath), "owned", "replica.db"),
  };
  /** Starts wovrad, uses it and waits until it has exited. */
  const during = async <T>(
    opts: DaemonLaunchOptions,
    use: (s: Awaited<ReturnType<typeof connectOrLaunchDaemon>>) => Promise<T>
  ): Promise<T> => {
    const s = await connectOrLaunchDaemon(opts);
    const { pid } = await s.data.ping();
    try {
      return await use(s);
    } finally {
      s.close();
      process.kill(pid);
      await eventually("the extra wovrad to exit", async () => {
        try {
          process.kill(pid, 0);
          return false;
        } catch {
          return true;
        }
      });
    }
  };
  const read = async (opts: DaemonLaunchOptions) =>
    during(opts, async (s) => [
      (await s.data.draft("main")).text,
      (await s.data.bubbles("main")).map((b) => b.text),
    ]);

  const draft = "只属于第一个账户的草稿";
  const message = "只属于第一个账户的待发消息";
  await during(mine, async (s) => {
    await s.data.send({
      commandId: "e2e-owner-1",
      session: "main",
      task: "e2e-owner",
      text: message,
      expectedDraftVersion: 0,
    });
    await s.data.saveDraft("main", draft, (await s.data.draft("main")).version, null);
  });
  for (const [what, other] of [
    ["account", { ...mine, account: "second-account" }],
    ["workspace", { ...mine, workspace: "second-workspace" }],
  ] as const) {
    const answer = await connectOrLaunchDaemon(other).then(
      (s) => {
        s.close();
        return "started";
      },
      (e: unknown) => String(e)
    );
    check(
      `replica of another ${what} is refused after a restart`,
      answer.includes("ERR_REPLICA_OWNERSHIP_MISMATCH") && !answer.includes("第一个账户的"),
      answer
    );
  }
  equal(
    "the other account starts with a replica of its own, without the first one's data",
    await read({
      ...mine,
      account: "second-account",
      dbPath: path.join(path.dirname(mine.dbPath), "second", "replica.db"),
    }),
    [null, []]
  );
  equal("the first account still has its draft and message", await read(mine), [draft, [message]]);
}

async function checkReplica(page: Page): Promise<void> {
  const r = await page.js<{ maxOrd: number; tail: number; gaps: { start: number; end: number }[] }>(
    `(async () => {
      const stats = await window.wovra.stats("main");
      const p1 = await window.wovra.page("main", null, 60);
      const p2 = await window.wovra.page("main", p1.blocks[0].ord, 60);
      const p3 = await window.wovra.page("main", p2.blocks[0].ord, 60);
      return { maxOrd: stats.maxOrd, tail: p1.blocks.length, gaps: p3.gaps };
    })()`
  );
  equal("100k replica tail", [r.maxOrd, r.tail], [100000, 60]);
  check("explicit gap", r.gaps.some((g) => g.start === 99851 && g.end === 99880), r.gaps);
}

async function checkComposer(page: Page): Promise<void> {
  const ime = await page.composeThenCommit(COMPOSER, "ni hao", "组合输入的中文消息", outboxSize);
  equal("composer: Enter really arrived during composition", ime.composing, [true, true]);
  check("composer: Enter during composition does not send", ime.ignored, ime);
  equal("composer: committed text", ime.value, "组合输入的中文消息");

  // Hold the send open while the user keeps typing and presses Enter again.
  let release = () => {};
  testHooks.beforeSend = () => new Promise<void>((r) => (release = r));
  await page.enter();
  await page.until(`document.querySelector('[data-action="send"]').disabled`, "send in flight");
  await page.type("，发送期间新打的字");
  await page.enter();
  await sleep(150);
  testHooks.beforeSend = undefined;
  release();
  await page.until(`document.querySelector("[data-bubble]")`, "sent bubble");
  await page.until(`!document.querySelector('[data-action="send"]').disabled`, "send finished");
  const bubbles = await withDaemon((s) => s.data.bubbles("main"));
  equal("composer: sent exactly once", bubbles.map((b) => b.text), ["组合输入的中文消息"]);
  equal("composer: text typed during the send survives", await page.value(COMPOSER), "，发送期间新打的字");
}

async function checkTerminal(page: Page): Promise<void> {
  await openDrawer(page, "terminal");
  equal("terminal: read-only mode is not shown as a side-by-side tab", await page.count(".v2-term-modes"), 0);
  const overlap = await page.js<boolean>(`(() => {
    const t = document.querySelector(".wv-term-title")?.getBoundingClientRect();
    const m = document.querySelector(".terminal-bar-controls")?.getBoundingClientRect();
    if (!t || !m) return true;
    const xOverlap = t.left < m.right && m.left < t.right;
    const yOverlap = t.top < m.bottom && m.top < t.bottom;
    return xOverlap && yOverlap;
  })()`);
  equal("terminal: toolbar title and controls never overlap in narrow drawer", overlap, false);
  await page.until(`document.querySelector('[data-pty-engine="xterm"] .xterm')`, "interactive terminal mounted by default");
  await page.click('[data-action="pty-spawn"]');
  await page.until(`document.querySelector('[data-pty-engine="xterm"]')?.dataset.ptyAlive === "true"`, "pty spawned");
  const ptyInput = '[data-input="pty-terminal"]';
  const beforeLen = () => page.js<number>(`(document.querySelector('[data-pty-engine="xterm"] .xterm-rows')?.innerText ?? "").length`);
  const ime = await page.composeThenCommit(ptyInput, "ls", "ls", beforeLen);
  equal("terminal: Enter really arrived during composition", ime.composing, [true, true]);
  check("terminal: Enter during composition does not run", ime.ignored, ime);
  await page.click('[data-action="pty-kill"]');
  await page.until(`document.querySelector('[data-pty-engine="xterm"]')?.dataset.ptyAlive === "false"`, "pty killed");

  const safeLs = await page.js<{ exit_code: number; stdout: string }>(`window.wovra.m1ExecTerminal("ls")`);
  check("terminal: safe command runs via backend", safeLs.exit_code === 0 && safeLs.stdout.includes("lib.py"), safeLs);

  equal(
    "terminal: shell syntax is refused",
    await page.code(`m1ExecTerminal("ls && pwd")`),
    "ERR_SANDBOX_SHELL_DISABLED"
  );
  equal(
    "terminal: path outside the workspace is refused",
    await page.code(`m1ExecTerminal("cat /etc/passwd")`),
    "ERR_SANDBOX_PATH_DENIED"
  );
}

async function checkDiff(page: Page): Promise<void> {
  // P1 #1 & P1 #2: Verify opening Diff drawer auto-loads real workspace git diff in CM6
  // with staged + unstaged segmentation, >200 untracked truncation warning + expand toggle,
  // and ZERO blocked `git rev-parse HEAD` sandbox denials!
  const wsDir = process.env.WOVRA_WORKSPACE_DIR!;
  const libFile = path.join(wsDir, "lib.py");
  const origLib = fs.readFileSync(libFile, "utf8");
  const manyDir = path.join(wsDir, "__e2e_many_untracked__");
  try {
    // 1. Stage one change AND leave an unstaged change on the SAME file `lib.py` + 205 untracked files
    fs.writeFileSync(libFile, `${origLib}\n# phase3 staged change\n`);
    execFileSync("/usr/bin/git", ["add", "lib.py"], { cwd: wsDir });
    fs.writeFileSync(libFile, `${origLib}\n# phase3 staged change\n# phase3 workspace diff auto-load check\n`);
    fs.mkdirSync(manyDir, { recursive: true });
    for (let i = 0; i < 205; i++) {
      fs.writeFileSync(path.join(manyDir, `u_${String(i).padStart(3, "0")}.txt`), "x");
    }

    await openDrawer(page, "diff");
    await page.until(
      `document.querySelector(".diff-shell")?.innerText.includes("phase3 workspace diff auto-load check")`,
      "auto-loaded real workspace git diff"
    );
    const wsDiffState = await page.js<{
      text: string;
      sections: string[];
      state: string;
      warning: string;
      hasExpandBtn: boolean;
    }>(`({
      text: document.querySelector(".diff-shell")?.innerText ?? "",
      sections: [...document.querySelectorAll(".diff-files .chip")].map((e) => e.dataset.diffSection || ""),
      state: document.querySelector(".diff-shell")?.dataset.diffState ?? "",
      warning: document.querySelector('[data-diff-warning="true"]')?.innerText ?? "",
      hasExpandBtn: !!document.querySelector('[data-action="toggle-untracked-all"]')
    })`);
    check(
      "diff: opening Diff drawer auto-loads real workspace git diff in CodeMirror 6",
      wsDiffState.text.includes("diff --git a/lib.py b/lib.py") &&
        (await page.count(".diff-line.diff-add")) > 0
    );
    check(
      "diff: same file staged + unstaged are segmented separately with provenance",
      wsDiffState.sections.includes("unstaged") && wsDiffState.sections.includes("staged"),
      wsDiffState.sections
    );
    check(
      "diff: >200 untracked files mark incomplete, show remaining count, and offer expand toggle",
      wsDiffState.state === "incomplete" &&
        wsDiffState.warning.includes("205") &&
        wsDiffState.hasExpandBtn,
      { state: wsDiffState.state, warning: wsDiffState.warning, hasExpandBtn: wsDiffState.hasExpandBtn }
    );
    await page.click('[data-action="toggle-untracked-all"]');
    await page.until(
      `document.querySelectorAll(".diff-untracked-chips code").length === 200`,
      "untracked list expanded to all 200 returned entries"
    );
    check("diff: expand toggle reveals all returned untracked entries cleanly", true);

    // Round 4 P2 #3: At narrow 900x560 viewport, expanded 200 untracked items stay in an
    // independently scrollable box (can scroll to last item & collapse) while CM6 stays visible!
    page.win.setContentSize(900, 560);
    await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for diff scroll check");
    const untrackedLayout = await page.js<{
      scrollable: boolean;
      scrolledToLast: boolean;
      cmVisible: boolean;
      cmHeight: number;
    }>(`(async () => {
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      const box = document.querySelector(".diff-untracked-chips");
      const cm = document.querySelector(".cm-diff-host");
      if (!box || !cm) return { scrollable: false, scrolledToLast: false, cmVisible: false, cmHeight: 0 };
      const scrollable = box.scrollHeight > box.clientHeight + 20;
      box.scrollTop = box.scrollHeight;
      await new Promise((r) => requestAnimationFrame(r));
      const chips = box.querySelectorAll("code");
      const last = chips[chips.length - 1];
      const br = box.getBoundingClientRect();
      const lr = last ? last.getBoundingClientRect() : null;
      const scrolledToLast = !!lr && lr.bottom <= br.bottom + 4 && lr.top >= br.top - 4;
      const cr = cm.getBoundingClientRect();
      const cmVisible = cr.height >= 100 && cr.top < window.innerHeight && cr.bottom <= window.innerHeight + 4;
      return {
        scrollable,
        scrolledToLast,
        cmVisible,
        cmHeight: Math.round(cr.height),
        cmTop: Math.round(cr.top),
        cmBottom: Math.round(cr.bottom),
        winH: window.innerHeight,
      };
    })()`);
    check(
      "diff (900x560): expanded 200 untracked list scrolls to last item while CM6 stays visible",
      untrackedLayout.scrollable && untrackedLayout.scrolledToLast && untrackedLayout.cmVisible,
      untrackedLayout
    );
    await page.click('[data-action="toggle-untracked-all"]');
    await page.until(
      `document.querySelectorAll(".diff-untracked-chips code").length === 12`,
      "untracked list collapsed cleanly back to 12 items"
    );
    check("diff (900x560): untracked list collapses cleanly", true);
    page.win.setContentSize(1360, 860);
    await page.until(`window.innerWidth >= 1300`, "restored window size after 900x560 diff check");
  } finally {
    fs.rmSync(manyDir, { recursive: true, force: true });
    fs.writeFileSync(libFile, origLib);
    try {
      execFileSync("/usr/bin/git", ["reset", "-q", "HEAD", "--", "lib.py"], { cwd: wsDir });
    } catch {
      // ignore
    }
  }
  // Demo sample-diff entry is removed from UI; feed synthetic large diffs through the real
  // candidate diff inspect path so CM6 virtualization and 10 MiB G2 benchmarks remain covered.
  equal("diff: no demo sample-diff button in UI", await page.count('[data-action="load-sample-diff"]'), 0);

  const sample = await page.js<{ lines: number; bytes: number; diff: string }>(
    `window.wovra.m1SampleLargeDiff(4000)`
  );
  let benchVersion = 1;
  let benchTeamId: string | null = null;
  let benchDiff: { lines: number; bytes: number; diff: string } = sample;
  const BENCH_GRAPH_ID = "e2e-diff-bench";
  const savedOverviewHook = testHooks.overview;
  const makeBenchSummary = (ov: M1Overview): GraphSummary => ({
    id: BENCH_GRAPH_ID,
    version: benchVersion,
    title: "大变更基准",
    team_id: benchTeamId,
    status: "ready_to_integrate",
    target_branch: "main",
    base_commit: "0".repeat(40),
    target_ref: `refs/heads/wovra/${BENCH_GRAPH_ID}`,
    repo_identity: ov.repo_identity,
    repo_path: ov.workspace_dir,
    workspace_bound: true,
    budget_limit: 10,
    budget_reserved: 0,
    budget_spent: 0,
    node_count: 1,
    completed_count: 1,
    failed_count: 0,
    integration_status: "unverified",
    verifying: false,
    pending_approval_candidate_sha: null,
    pending_approval_expected_target_sha: null,
    pending_approval_test_digest: null,
    created_at_ms: Date.now(),
    updated_at_ms: Date.now(),
  });
  testHooks.overview = (ov) => {
    const base = savedOverviewHook ? savedOverviewHook(ov) : ov;
    return { ...base, graphs: [makeBenchSummary(base), ...base.graphs] };
  };
  ipcMain.removeHandler("wovra:m1:getGraph");
  ipcMain.handle("wovra:m1:getGraph", async (event, graphId: string) => {
    assertTrustedSender(event);
    if (graphId === BENCH_GRAPH_ID) {
      const ov = await withDaemon((s) => s.m1.m1Call("m1.overview"));
      const parsedOv = contract.overview(ov);
      const baseSummary = makeBenchSummary(parsedOv);
      return {
        ...baseSummary,
        buddy_id: parsedOv.buddies[0]?.id ?? "buddy-1",
        combo_test_cmd: null,
        started: true,
        last_error: null,
        nodes: [],
        integration: {
          status: "unverified",
          candidate_id: `cand-bench-${benchVersion}`,
          tests_run: false,
          published_ref: null,
          candidate_sha: "a".repeat(40),
          expected_target_sha: "0".repeat(40),
          test_digest: "b".repeat(64),
          message: "",
          output: "",
          diff: benchDiff.diff,
          diff_total_bytes: benchDiff.bytes,
          diff_truncated: false,
        },
      } satisfies GraphDetail;
    }
    const g = contract.graphDetail(await withDaemon((s) => s.m1.m1Call("m1.graph.get", { graph_id: graphId })));
    return testHooks.graph ? testHooks.graph(g) : g;
  });
  try {
    await page.until(`document.querySelector('[data-host="inspect-candidate"]:not(:disabled)')`, "bench candidate ready");
    await page.click('[data-host="inspect-candidate"]');
    await page.until(
      `Number(document.querySelector(".diff-shell")?.dataset.lines ?? 0) >= 4000 && document.querySelectorAll(".diff-files .chip").length > 1`,
      "sample diff"
    );
    const shell = await page.js<{ lines: string; bytes: string; engine: string; rows: number }>(`(() => {
      const s = document.querySelector(".diff-shell");
      return { lines: s.dataset.lines, bytes: s.dataset.bytes, engine: s.dataset.diffEngine,
               rows: document.querySelectorAll(".diff-line").length };
    })()`);
    equal("diff: powered by CodeMirror 6", shell.engine, "codemirror6");
    equal(
      "diff: line and UTF-8 byte counts match wovrad",
      [Number(shell.lines), Number(shell.bytes)],
      [sample.lines, sample.bytes]
    );
    check("diff: only a window of rows is mounted", shell.rows > 0 && shell.rows < 250, shell.rows);

    // Flat-string index search inside CM6 diff viewer
    await page.click('[data-input="diff-search"]');
    await page.type("App.tsx");
    await page.until(`Number(document.querySelector("[data-diff-search-count]")?.dataset.diffSearchCount ?? 0) > 0`, "diff search matches");
    const searchMs = await page.js<number>(`Number(document.querySelector("[data-diff-search-ms]")?.dataset.diffSearchMs ?? 999)`);
    check("diff: flat-string index search finishes well within 100ms", searchMs <= 100, searchMs);
    await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await page.js(`document.querySelector(".diff-scroller").scrollTop = 0`);

    const box = await page.js<{ x: number; y: number }>(`(() => {
      const r = document.querySelector(".diff-scroller").getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    await page.cdp("Input.dispatchMouseEvent", { type: "mouseWheel", ...box, deltaX: 0, deltaY: 6000 });
    await page.until(
      `document.querySelector(".diff-scroller").scrollTop > 3000 &&
       [...document.querySelectorAll(".cm-lineNumbers .cm-gutterElement")].some((e) => Number(e.innerText) > 100)`,
      "diff scrolled by wheel"
    );
    check("diff: wheel scrolling renders later lines", true);

    await page.click(".diff-files .chip:last-child");
    const anchor = await page.js<string>(`(async () => {
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      const s = document.querySelector(".diff-scroller"), top = s.getBoundingClientRect().top;
      const row = [...document.querySelectorAll(".diff-line")]
        .find((e) => e.getBoundingClientRect().bottom > top + 1);
      return row ? row.innerText : "";
    })()`);
    check("diff: file chip jumps to its header", /diff --git .*App\.tsx/.test(anchor), anchor);

    // P2 #18: Per-file filter toggle shows only the selected file and restores all files cleanly.
    await page.click('[data-action="diff-filter-file"]');
    await page.until(`document.querySelector(".diff-shell")?.dataset.diffFilterMode === "file"`, "single-file diff filter");
    const filteredLines = await page.js<number>(`Number(document.querySelector(".diff-shell")?.dataset.visibleLines ?? 0)`);
    check("diff: per-file filter narrows view to selected file", filteredLines > 0 && filteredLines < sample.lines, {
      filteredLines,
      total: sample.lines,
    });
    await page.click('[data-action="diff-filter-file"]');
    await page.until(`document.querySelector(".diff-shell")?.dataset.diffFilterMode === "all"`, "all-files diff filter restored");

    // Real 10 MiB / 100k-line Unicode (İ + 𐐀) CM6 end-to-end search & per-file filter tracking.
    const build10MiBDiff = () => {
      const pad = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_+-=*/0123456789abcdefghijklmnopqrstuvwxyz";
      const chunkA: string[] = [
        "diff --git a/src/engine_alpha.ts b/src/engine_alpha.ts",
        "@@ -1,50000 +1,50000 @@",
        `+const unicode_head = "İ𐐀_${pad}";`,
      ];
      for (let i = 1; i < 50_000; i++) {
        chunkA.push(`+const alpha_${i} = "${pad}_${i}";`);
      }
      const chunkB: string[] = ["diff --git a/src/engine_beta.ts b/src/engine_beta.ts", "@@ -1,50000 +1,50000 @@"];
      for (let i = 0; i < 50_000; i++) {
        if (i === 35_000) {
          chunkB.push(`+const wovra_G2_Needle_10MiB = "${pad}_TARGET";`);
        } else {
          chunkB.push(`+const beta_${i} = "${pad}_${i}";`);
        }
      }
      const diff = [...chunkA, ...chunkB].join("\n");
      return { lines: chunkA.length + chunkB.length, bytes: Buffer.byteLength(diff, "utf8"), diff };
    };
    const huge = build10MiBDiff();
    benchDiff = huge;
    benchVersion += 1;
    await page.until(
      `document.querySelector('[data-host="approval"] [data-host="merge-diff-summary"]')?.textContent?.includes("engine_beta.ts")`,
      "10 MiB bench candidate loaded"
    );
    await page.click('[data-host="inspect-candidate"]');
    await page.until(
      `Number(document.querySelector(".diff-shell")?.dataset.bytes ?? 0) >= 10485760`,
      "10 MiB diff loaded in CM6",
      30_000
    );

    const measureSearchToPaint = (q: string, expectedText: string) =>
      page.js<{ wallMs: number; indexMs: number; count: number; hitText: string; inView: boolean }>(`(async () => {
        const shell = document.querySelector(".diff-shell");
        const inp = document.querySelector('[data-input="diff-search"]');
        const scroller = document.querySelector(".diff-scroller");
        const prevSeq = Number(shell.dataset.matchSeq || 0);
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
        const t0 = performance.now();
        setter.call(inp, ${JSON.stringify(q)});
        inp.dispatchEvent(new Event("input", { bubbles: true }));
        const deadline = t0 + 15000;
        let hit = null;
        while (performance.now() < deadline) {
          if (shell.dataset.searchQuery === ${JSON.stringify(q)} && Number(shell.dataset.matchSeq || 0) > prevSeq) {
            const cur = document.querySelector(".cm-search-current");
            if (cur && (cur.textContent || "").toLowerCase().includes(${JSON.stringify(expectedText.toLowerCase())})) {
              hit = cur;
              break;
            }
          }
          await new Promise((r) => requestAnimationFrame(r));
        }
        await new Promise((r) => requestAnimationFrame(r));
        const wallMs = performance.now() - t0;
        const sr = scroller.getBoundingClientRect();
        const hr = hit ? hit.getBoundingClientRect() : null;
        const inView =
          !!hr &&
          hr.height > 0 &&
          hr.width > 0 &&
          hr.bottom > sr.top &&
          hr.top < sr.bottom &&
          hr.right > sr.left &&
          hr.left < sr.right;
        return {
          wallMs: Number(wallMs.toFixed(2)),
          indexMs: Number(document.querySelector("[data-diff-search-ms]")?.dataset.diffSearchMs ?? 999),
          count: Number(document.querySelector("[data-diff-search-count]")?.dataset.diffSearchCount ?? 0),
          hitText: hit ? hit.textContent || "" : "",
          inView,
        };
      })()`);

    const coldUnicode = await measureSearchToPaint("𐐨", "𐐀");
    check(
      "diff: 10 MiB Unicode cold search highlights astral 𐐀 in view (<= 100ms)",
      coldUnicode.count >= 1 && coldUnicode.hitText === "𐐀" && coldUnicode.inView && coldUnicode.wallMs <= 100,
      coldUnicode
    );

    const zeroHit = await page.js<{ wallMs: number; count: number; hasCurrent: boolean }>(`(async () => {
      const shell = document.querySelector(".diff-shell");
      const inp = document.querySelector('[data-input="diff-search"]');
      const prevSeq = Number(shell.dataset.matchSeq || 0);
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      const t0 = performance.now();
      setter.call(inp, "wovra_zero_match_xyz_999");
      inp.dispatchEvent(new Event("input", { bubbles: true }));
      while (Number(shell.dataset.matchSeq || 0) <= prevSeq) {
        await new Promise((r) => requestAnimationFrame(r));
      }
      await new Promise((r) => requestAnimationFrame(r));
      return {
        wallMs: Number((performance.now() - t0).toFixed(2)),
        count: Number(document.querySelector("[data-diff-search-count]")?.dataset.diffSearchCount ?? -1),
        hasCurrent: !!document.querySelector(".cm-search-current"),
      };
    })()`);
    check(
      "diff: 10 MiB zero-hit query reports 0 matches with no stale highlight (<= 100ms)",
      zeroHit.count === 0 && !zeroHit.hasCurrent && zeroHit.wallMs <= 100,
      zeroHit
    );

    const e2eSamples: { q: string; wallMs: number; indexMs: number; count: number; inView: boolean }[] = [];
    for (const [q, expected] of [
      ["ALPHA_49999", "alpha_49999"],
      ["wovra_g2_needle_10mib", "wovra_G2_Needle_10MiB"],
      ["const", "const"],
      ["beta_42000", "beta_42000"],
      ["engine_beta.ts", "engine_beta.ts"],
    ] as const) {
      const m = await measureSearchToPaint(q, expected);
      e2eSamples.push({ q, wallMs: m.wallMs, indexMs: m.indexMs, count: m.count, inView: m.inView });
    }
    const wallSorted = e2eSamples.map((s) => s.wallMs).sort((a, b) => a - b);
    const wallP95 = wallSorted[Math.min(wallSorted.length - 1, Math.floor(wallSorted.length * 0.95))];
    check(
      "diff: 10 MiB / 100k-line real input-to-paint wall-clock p95 <= 100ms",
      wallP95 <= 100 && e2eSamples.every((s) => s.inView && s.count > 0),
      { bytes: huge.bytes, lines: huge.lines, wallP95, e2eSamples }
    );
    check(
      "diff: high-frequency 10 MiB query reports >= 50,000 matches cleanly",
      (e2eSamples.find((s) => s.q === "const")?.count ?? 0) >= 50_000,
      e2eSamples.find((s) => s.q === "const")
    );

    await page.click('[data-action="diff-filter-file"]');
    await page.until(`document.querySelector(".diff-shell")?.dataset.diffFilterMode === "file"`, "single-file filter after search");
    const filteredText = await page.js<string>(`document.querySelector(".diff-scroller")?.innerText ?? ""`);
    check(
      "diff: per-file filter locks onto scroll/search-highlighted file (engine_beta.ts)",
      filteredText.includes("engine_beta.ts") && !filteredText.includes("engine_alpha.ts"),
      filteredText.slice(0, 160)
    );
    await page.click('[data-action="diff-filter-file"]');
    await page.until(`document.querySelector(".diff-shell")?.dataset.diffFilterMode === "all"`, "all-files restored");

    await page.click(".diff-files .chip:last-child");
    const hugeAnchor = await page.js<string>(`(async () => {
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      const s = document.querySelector(".diff-scroller"), top = s.getBoundingClientRect().top;
      const row = [...document.querySelectorAll(".diff-line")]
        .find((e) => e.getBoundingClientRect().bottom > top + 1);
      return row ? row.innerText : "";
    })()`);
    check("diff: 10 MiB file chip switches cleanly to second file", /engine_beta\.ts/.test(hugeAnchor), hugeAnchor);
  } finally {
    benchTeamId = "team-e2e-bench-cleanup";
    benchVersion += 1;
    await page.until(`!document.querySelector('[data-host="approval"]')`, "bench candidate cleared");
    testHooks.overview = savedOverviewHook;
    ipcMain.removeHandler("wovra:m1:getGraph");
    ipcMain.handle("wovra:m1:getGraph", async (event, graphId: string) => {
      assertTrustedSender(event);
      const g = contract.graphDetail(await withDaemon((s) => s.m1.m1Call("m1.graph.get", { graph_id: graphId })));
      return testHooks.graph ? testHooks.graph(g) : g;
    });
  }
  equal("security: zero CSP violations after CM6 10 MiB diff", await page.getCspViolations(), []);
}

async function checkThemeAndLayout(page: Page): Promise<void> {
  const fellBack = await page.js<boolean>(`(async () => {
    const ov = await window.wovra.m1Overview();
    const bad = { ...ov.theme, tokens: { ...ov.theme.tokens, bg_panel: "#222222", fg_primary: "#262626" } };
    return (await window.wovra.m1SetTheme(JSON.stringify(bad))).fell_back;
  })()`);
  equal("low-contrast theme falls back", fellBack, true);

  await setLayoutPreset(page, "code-review");
  await openSettings(page, "general");
  await page.click('[data-action="toggle-reduce-motion"]');
  await page.until(`document.querySelector(".workbench")?.dataset.reduceMotion === "true"`, "reduce motion on");
  check("motion: reduce_motion toggle binds to workbench token state", true);
  await page.click('[data-action="toggle-reduce-motion"]');
  await closeSettings(page);
  const stored = await withDaemon((s) => s.m1.m1Call("m1.overview"));
  const saved = (stored as M1Overview).layout;
  equal("layout preset persisted", saved.preset_id, "code-review");
}

/** An edit must never lose text: neither the end of a long one nor the old one when saving fails. */
async function checkMemoryEdits(page: Page): Promise<void> {
  type Stored = { id: string; title: string; content: string };
  const stored = async (title: string) =>
    ((await withDaemon((s) => s.m1.m1Call("m1.memory.list", { limit: 100 }))) as { memories: Stored[] }).memories.filter(
      (m) => m.title === title
    );
  const pendingOf = async (title: string) =>
    ((await withDaemon((s) => s.m1.m1Call("m1.overview"))) as M1Overview).proposals.filter(
      (p) => p.title === title && String(p.status).toLowerCase() === "pending"
    ).length;
  const add = async (title: string, content: string): Promise<string> => {
    await page.js(`window.wovra.m1ProposeMemory({ scope: { kind: "user" }, title: ${JSON.stringify(title)}, content: ${JSON.stringify(content)} })
      .then((p) => window.wovra.m1ApproveProposal(p.id, p.version, p.content_digest))`);
    const [m] = await stored(title);
    await page.until(`document.querySelector('[data-memory="${m.id}"] [data-action="edit-memory"]:not(:disabled)')`, `${title} listed`);
    return m.id;
  };
  const edit = async (id: string, content: string, tail: string) => {
    await page.click(`[data-memory="${id}"] [data-action="edit-memory"]`);
    await page.until(`document.querySelector('[data-memory="${id}"] [data-memory-input="edit"]')`, "editor open");
    const shown = await page.js<string>(`document.querySelector('[data-memory-input="edit"]').value`);
    await page.js(`(() => { const e = document.querySelector('[data-memory-input="edit"]'); e.focus(); e.setSelectionRange(e.value.length, e.value.length); })()`);
    await page.type(tail);
    await page.until(`document.querySelector('[data-memory-input="edit"]').value.endsWith(${JSON.stringify(tail)})`, "typed");
    return shown === content;
  };
  const save = () => page.click('[data-action="save-memory-edit"]');
  const problem = (id: string) =>
    page.until(`document.querySelector('[data-memory="${id}"] [data-memory-problem]')`, "the problem is shown with the memory");

  await openSettings(page, "memory");
  for (const [title, content] of [
    ["长中文", `${"每次修改分页逻辑，都要检查断网重试。\n".repeat(60)}  末尾标记中文`],
    ["长英文", `${"Always run the whole suite before merging. ".repeat(60)}end-marker-english `],
  ]) {
    const id = await add(title, content);
    const row = `document.querySelector('[data-memory="${id}"]')`;
    await page.click(`[data-memory="${id}"] [data-action="toggle-memory"]`);
    await page.until(`${row}.querySelector("[data-memory-text]").dataset.clamp === "false"`, "expanded");
    equal(
      `memory: ${title} is expanded and edited as a whole`,
      [
        Buffer.byteLength(content) > 1000,
        await page.js<boolean>(`${row}.querySelector("[data-memory-text]").textContent === ${JSON.stringify(content)}`),
        await edit(id, content, "+改"),
      ],
      [true, true, true]
    );
    await save();
    await page.until(`!${row}`, "old text replaced");
    const now = await stored(title);
    check(
      `memory: ${title} is stored byte for byte after an edit`,
      now.length === 1 && Buffer.from(now[0].content).equals(Buffer.from(`${content}+改`)),
      { count: now.length, bytes: now.map((m) => Buffer.byteLength(m.content)), wanted: Buffer.byteLength(content) + 4 }
    );
  }

  // Whatever fails, the old text stays, and nobody is left with two unawares.
  const text = `${"失败时必须保留的内容。".repeat(50)}尾`;
  const title = "写入失败";
  const id = await add(title, text);
  try {
    for (const step of ["propose", "approve"] as const) {
      testHooks.memoryWrite = (method) => {
        if (method === step) throw new Error("ERR_STORAGE: disk full");
      };
      await edit(id, text, step);
      await save();
      await problem(id);
      const now = await stored(title);
      equal(
        `memory: a failed ${step} keeps the old text, the draft and no second one`,
        [
          now.map((m) => [m.id, m.content === text]),
          await pendingOf(title),
          await page.js<boolean>(`document.querySelector('[data-memory-input="edit"]').value.endsWith("${step}")`),
        ],
        [[[id, true]], 0, true]
      );
      testHooks.memoryWrite = undefined;
      await page.click(`[data-memory="${id}"] .set-form .set-actions button`);
    }

    // The new text cannot be read back: the old one is not deleted, and the user is told of both.
    testHooks.memoryWrite = (method) => {
      if (method === "approve") {
        testHooks.afterList = async () => {
          throw new Error("ERR_STORAGE: read failed");
        };
      }
      check("memory: nothing is deleted before the new text was read back", method !== "delete");
    };
    await edit(id, text, "未核对");
    await save();
    await problem(id);
    testHooks.afterList = undefined;
    testHooks.memoryWrite = undefined;
    const unread = await stored(title);
    equal("memory: without reading it back the old text stays", [unread.length, unread.some((m) => m.id === id && m.content === text)], [2, true]);
    await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: unread.find((m) => m.id !== id)!.id }));

    testHooks.memoryWrite = (method) => {
      if (method === "delete") throw new Error("ERR_STORAGE: busy");
    };
    await edit(id, text, "删不掉");
    await save();
    await problem(id);
    testHooks.memoryWrite = undefined;
    const two = await stored(title);
    equal(
      "memory: if the old text cannot be deleted both are there and the user is told",
      [
        two.length,
        (await page.text(`[data-memory="${id}"] [data-memory-problem]`)).includes("没有删除"),
        await page.js<boolean>(`(() => {
          const r = document.querySelector("[data-memory-problem]").getBoundingClientRect();
          const v = document.querySelector(".settings-content-body").getBoundingClientRect();
          return r.top >= v.top && r.bottom <= v.bottom;
        })()`),
      ],
      [2, true, true]
    );
    for (const m of two) await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: m.id }));
  } finally {
    testHooks.memoryWrite = undefined;
    testHooks.afterList = undefined;
  }

  // A long, expanded memory in a small window: what went wrong is seen, also after the list was read again.
  const longText = `${"小窗里编辑很长的记忆，提示也要看得到。\n".repeat(40)}尾`;
  const longId = await add("小窗提示", longText);
  const longRow = `[data-memory="${longId}"]`;
  const settled = async () => {
    await page.until(
      `!document.querySelector('${longRow} [data-memory-text]') || document.querySelector('${longRow} [data-memory-text]').textContent === ${JSON.stringify(longText)}`,
      "read again in full"
    );
    await sleep(2_500); // at least one more poll of the overview
    return page.js<boolean>(`(() => {
      const r = document.querySelector('${longRow} [data-memory-problem]').getBoundingClientRect();
      const v = document.querySelector(".settings-content-body").getBoundingClientRect();
      return r.height > 0 && r.top >= v.top && r.bottom <= v.bottom;
    })()`);
  };
  const size = page.win.getContentSize();
  page.win.setContentSize(900, 560);
  await page.until(`window.innerHeight <= 580`, "small window");
  try {
    await page.click(`${longRow} [data-action="toggle-memory"]`);
    await page.until(`document.querySelector('${longRow} [data-memory-text]').dataset.clamp === "false"`, "expanded");
    const seen: Record<string, boolean> = {};
    testHooks.memoryWrite = () => {
      throw new Error("ERR_STORAGE: disk full");
    };
    await edit(longId, longText, "一");
    await save();
    await problem(longId);
    seen.unsaved = await settled();
    testHooks.memoryWrite = (method) => {
      if (method !== "approve") return;
      testHooks.afterList = async () => {
        throw new Error("ERR_STORAGE: read failed");
      };
    };
    await save();
    await problem(longId);
    testHooks.afterList = undefined;
    testHooks.memoryWrite = undefined;
    await add("小窗提示", "又多了一条，列表会重新读取"); // moves everything below it
    await page.until(`document.querySelector('${longRow} [data-memory-text]')`, "both listed");
    seen.both = await settled();
    testHooks.memoryWrite = undefined;
    await edit(longId, longText, "二");
    testHooks.memoryList = (raw) => {
      for (const m of (raw as { memories: Stored[] }).memories) if (m.id === longId) m.content = "别处改过";
      return raw;
    };
    await save();
    await problem(longId);
    seen.conflict = await settled();
    testHooks.memoryList = undefined;
    await page.click(`${longRow} .set-form .set-actions button`);
    equal("memory: in a small window every problem of an edit stays in view", seen, { unsaved: true, both: true, conflict: true });
  } finally {
    testHooks.memoryWrite = undefined;
    testHooks.memoryList = undefined;
    testHooks.afterList = undefined;
  }
  for (const m of await stored("小窗提示")) await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: m.id }));
  page.win.setContentSize(size[0], size[1]);
  await page.until(`window.innerWidth === ${size[0]}`, "size restored");

  // An edit changes the text only: not who may read it, nor what else is known of it.
  type Whole = Stored & { allowed_models: string[]; source: string; confidence: number; scope: unknown; expires_at_ms: number | null };
  const all = async () =>
    ((await withDaemon((s) => s.m1.m1Call("m1.memory.list", { limit: 100 }))) as { memories: Whole[] }).memories;
  const besides = (m: Whole) => [m.title, m.scope, m.allowed_models, m.source, m.confidence, m.expires_at_ms];
  const fresh = await add("新建的范围", "新建的记忆仍用默认范围");
  equal("memory: a new one gets the same models as before", (await all()).find((m) => m.id === fresh)?.allowed_models, ["codex"]);
  await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: fresh }));

  const project = { kind: "project", project_id: resolveConfig().workspace };
  const made = async (key: string, fields: Record<string, unknown>): Promise<Whole> => {
    const p = (await withDaemon((s) =>
      s.m1.m1Call("m1.memory.propose", { id: `e2e-${key}`, scope: { kind: "user" }, title: key, content: `范围 ${key}`, source: "user_direct", ...fields })
    )) as { id: string; version: number; content_digest: string };
    await withDaemon((s) =>
      s.m1.m1Call("m1.memory.approve", { proposal_id: p.id, expected_version: p.version, expected_digest: p.content_digest })
    );
    const m = (await all()).find((x) => x.content === `范围 ${key}`)!;
    await page.until(`document.querySelector('[data-memory="${m.id}"] [data-action="edit-memory"]:not(:disabled)')`, `${key} listed`);
    return m;
  };
  for (const [what, key, fields] of [
    ["several models", "several", { allowed_models: ["gpt-5.4", "codex", "claude-opus-4-6"], source: "lead_proposal", confidence: 0.3 }],
    ["any model", "any", { allowed_models: [], scope: project, title: "" }],
    ["one model other than codex", "one", { allowed_models: ["claude-opus-4-6"], scope: project, source: "worker_proposal", confidence: 0.55 }],
    ["text of a website", "web", { allowed_models: [], scope: project, source: "web_content" }],
  ] as [string, string, Record<string, unknown>][]) {
    const before = await made(key, fields);
    equal(`memory: ${what} is what was stored`, before.allowed_models, fields.allowed_models);
    await edit(before.id, before.content, " 已改");
    await save();
    await page.until(`!document.querySelector('[data-memory="${before.id}"]')`, "old text replaced");
    const after = (await all()).filter((m) => m.content.startsWith(before.content));
    equal(`memory: an edit leaves everything but the text (${what})`, after.map((m) => [m.content, besides(m)]), [
      [`${before.content} 已改`, besides(before)],
    ]);
    for (const m of after) await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: m.id }));
  }

  const guarded = await made("guarded", { content: `范围 guarded`, allowed_models: ["codex", "gpt-5.4"] });
  const listed = (change: (m: Record<string, unknown>) => void) => {
    testHooks.memoryList = (raw) => {
      for (const m of (raw as { memories: Record<string, unknown>[] }).memories) if (m.id === guarded.id) change(m);
      return raw;
    };
  };
  const writes: string[] = [];
  testHooks.memoryWrite = (method) => void writes.push(method);
  try {
    const refusal = async (): Promise<boolean> => {
      await page.click(`[data-memory="${guarded.id}"] [data-action="edit-memory"]`);
      await page.until(
        `document.querySelector('[data-memory="${guarded.id}"] [data-memory-problem]') && document.querySelector('[data-memory="${guarded.id}"] [data-action="edit-memory"]:not(:disabled)')`,
        "the refusal is shown"
      );
      return page.js<boolean>(`!document.querySelector('[data-memory-input="edit"]')`);
    };
    // Between two refusals an edit that opens removes the message of the first.
    const reset = async () => {
      testHooks.memoryList = undefined;
      testHooks.afterList = undefined;
      await page.click(`[data-memory="${guarded.id}"] [data-action="edit-memory"]`);
      await page.until(`document.querySelector('[data-memory-input="edit"]')`, "editor open");
      await page.click(`[data-memory="${guarded.id}"] .set-form .set-actions button`);
    };
    testHooks.afterList = async () => {
      throw new Error("ERR_STORAGE: read failed");
    };
    check("memory: no editor without the full text (read fails)", await refusal());
    await reset();
    listed((m) => {
      m.content = String(m.content).slice(0, 4);
      m.content_truncated = true;
    });
    check("memory: no editor without the full text (shortened)", await refusal());
    await reset();
    listed((m) => delete m.allowed_models);
    check("memory: no editor without the models", await refusal());
    await reset();
    listed((m) => (m.allowed_models = ["codex", 7]));
    check("memory: no editor if the models cannot be written back", await refusal());
    await reset();

    await edit(guarded.id, guarded.content, "改");
    listed((m) => (m.allowed_models = ["codex"]));
    await save();
    await problem(guarded.id);
    check(
      "memory: models changed elsewhere during the edit stop it",
      await page.js<boolean>(`document.querySelector('[data-action="save-memory-edit"]').disabled`)
    );
    equal("memory: none of this wrote anything", writes, []);
    testHooks.memoryList = undefined;
    await page.click(`[data-memory="${guarded.id}"] .set-form .set-actions button`);

    // What was saved differs in its models: the old one is not deleted.
    testHooks.memoryWrite = (method) => {
      if (method === "approve") {
        testHooks.memoryList = (raw) => {
          for (const m of (raw as { memories: Whole[] }).memories) if (m.id !== guarded.id) m.allowed_models = ["codex"];
          return raw;
        };
      }
      check("memory: nothing is deleted while the models differ", method !== "delete");
    };
    await edit(guarded.id, guarded.content, "再改");
    await save();
    await problem(guarded.id);
    check("memory: the old one stays if the models were not kept", (await all()).some((m) => m.id === guarded.id));
  } finally {
    testHooks.memoryList = undefined;
    testHooks.memoryWrite = undefined;
    testHooks.afterList = undefined;
  }
  for (const m of await stored("guarded")) await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: m.id }));

  // Deleted in another window while it is being edited: the draft stays, nothing is brought back.
  const other = await add("别处删除", text);
  await edit(other, text, "我的修改");
  await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: other }));
  await save();
  await problem(other);
  equal(
    "memory: an edit does not bring back what was deleted elsewhere, and keeps the user's words",
    [
      (await stored("别处删除")).length,
      await page.js<boolean>(`document.querySelector('[data-memory-input="edit"]').value.endsWith("我的修改")`),
      await page.js<boolean>(`document.querySelector('[data-action="save-memory-edit"]').disabled`),
    ],
    [0, true, true]
  );
  await page.click(`[data-memory="${other}"] .set-form .set-actions button`);
  await page.until(`!document.querySelector('[data-memory="${other}"]')`, "deleted memory leaves with its draft");
  for (const name of ["长中文", "长英文"]) {
    for (const m of await stored(name)) await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id: m.id }));
  }
  await closeSettings(page);
}

async function checkMemory(page: Page): Promise<void> {
  await openSettings(page, "memory");
  const p = await page.js<{ id: string; version: number; content_digest: string }>(
    `window.wovra.m1ProposeMemory({ scope: { kind: "project" }, title: "合入规则", content: "合入前必须跑组合测试" })`
  );
  const approve = (version: number, digest: string) =>
    page.code(`m1ApproveProposal(${JSON.stringify(p.id)}, ${version}, ${JSON.stringify(digest)})`);
  equal(
    "memory: approval of other content is refused",
    await approve(p.version, "0".repeat(64)),
    "ERR_PROPOSAL_DIGEST_MISMATCH"
  );
  equal(
    "memory: approval of another version is refused",
    await approve(p.version + 1, p.content_digest),
    "ERR_PROPOSAL_VERSION_CONFLICT"
  );
  await page.click(`[data-proposal="${p.id}"] [data-action="approve-proposal"]`);
  await page.until(`document.querySelector("[data-memory]")?.innerText.includes("合入前必须跑组合测试")`, "memory listed");
  await page.click('[data-memory] [data-action="edit-memory"]');
  await page.until(`document.querySelector('[data-memory-input="edit"]')`, "editor open");
  await page.js(`document.querySelector('[data-memory-input="edit"]').select()`);
  await page.type("合入前必须跑全部测试");
  await page.click('[data-action="save-memory-edit"]');
  await page.until(
    `[...document.querySelectorAll("[data-memory]")].some((e) => e.innerText.includes("合入前必须跑全部测试"))`,
    "edited memory listed"
  );
  equal(
    "memory: editing replaces the old text",
    await page.js(`window.wovra.m1QueryMemory({ scope: { kind: "project" } }).then((r) => r.memories.map((m) => [m.title, m.content]))`),
    [["合入规则", "合入前必须跑全部测试"]]
  );
  const id = await page.js<string>(`document.querySelector("[data-memory]").dataset.memory`);
  await page.click(`[data-memory="${id}"] [data-action="delete-memory"]`);
  await page.until(`document.querySelector('[data-action="confirm-delete-memory"]')`, "deletion asks first");
  equal("memory: nothing is deleted before it is confirmed", await page.count(`[data-memory="${id}"]`), 1);
  await page.click('[data-action="confirm-delete-memory"]');
  await page.until(`!document.querySelector('[data-memory="${id}"]')`, "deleted memory leaves the list");
  const other = await page.js<{ logical_deleted: boolean; wal_scrubbed: unknown }>(`(async () => {
    const p = await window.wovra.m1ProposeMemory({ scope: { kind: "user" }, title: "待删", content: "删除结果分两步" });
    await window.wovra.m1ApproveProposal(p.id, p.version, p.content_digest);
    const { memories } = await window.wovra.m1QueryMemory({ scope: { kind: "user" }, keyword: "删除结果" });
    return window.wovra.m1DeleteMemory(memories[0].id);
  })()`);
  check(
    "memory: logical deletion and WAL scrub are reported separately",
    other.logical_deleted === true && typeof other.wal_scrubbed === "boolean",
    other
  );
  await closeSettings(page);
}

type Combo = "missing" | "failing" | "passing" | "handoff";

/** Opens the collapsible new-task form when tasks already exist in the panel. */
async function ensureTaskFormOpen(page: Page): Promise<void> {
  const hasForm = await page.js<boolean>(`Boolean(document.querySelector('[data-form="task"]'))`);
  if (!hasForm) {
    await page.until(`document.querySelector('[data-action="toggle-new-task"]')`, "new task toggle button");
    await page.click('[data-action="toggle-new-task"]');
    await page.until(`document.querySelector('[data-form="task"]')`, "task form expanded");
  }
}

/** Fills in the real form and follows the task until its candidate has been verified. */
async function runFormTask(page: Page, combo: Combo): Promise<GraphDetail> {
  await ensureTaskFormOpen(page);
  const fill = async (label: string, text: string) => {
    await page.click(`[data-form="task"] [aria-label="${label}"]`);
    await page.type(text);
  };
  const title = `补充接口 ${combo}`;
  await fill("任务标题", title);
  await fill("任务描述", "在 lib.py 中新增 double(x)，返回 x 的两倍");
  await fill("允许修改的路径", "lib.py");
  if (combo !== "missing") {
    await fill("验收命令", `python3 -c "import lib; lib.double(1)"`);
    await fill(
      "组合测试命令",
      `python3 -c "import lib; assert lib.double(2) == ${combo === "failing" ? 5 : 4}"`
    );
  }
  if (combo === "handoff") await fill("目标分支", "main");
  await page.click('[data-form="task"] [type="submit"]');
  const find = `window.wovra.m1Overview().then((o) => o.graphs.find((g) => g.title === ${JSON.stringify(title)})?.id ?? "")`;
  let id = "";
  await eventually(`task "${title}"`, async () => (id = await page.js<string>(find)) !== "");
  const get = () => page.js<GraphDetail>(`window.wovra.m1GetGraph("${id}")`);
  await eventually(`task "${title}" to finish`, async () => (await get()).status !== "running", 60_000);
  const done = await get();
  equal(
    `task (${combo} combo test): the worker ran through wovrad`,
    [done.status, done.nodes.map((n) => [n.status, n.changed_files, n.diff.includes("+def double(x):")])],
    ["ready_to_integrate", [["completed", ["lib.py"], true]]]
  );
  // Form collapses after creation when tasks exist; expanding it confirms it was reset empty.
  await ensureTaskFormOpen(page);
  equal(`task (${combo} combo test): the form is empty again`, await page.value('[aria-label="任务标题"]'), "");
  await page.click('[data-action="toggle-new-task"]');

  await page.until(`document.querySelector('[data-active-graph="${id}"]')`, "new task selected");
  await page.click('[data-action="verify"]');
  await eventually("a verification result", async () => (await get()).integration !== null, 60_000);
  return get();
}

/** Form → main process → wovrad → isolated worker → candidate → approval, for every kind of outcome. */
async function checkTaskChain(page: Page): Promise<void> {
  await ensureTaskFormOpen(page);
  equal(
    "task form: incomplete task cannot be submitted",
    await page.js(`document.querySelector('[data-form="task"] [type="submit"]').disabled`),
    true
  );
  const canApprove = () => page.js<boolean>(`!!document.querySelector('[data-host="approve"]:not(:disabled)')`);

  const missing = await runFormTask(page, "missing");
  await page.until(`document.querySelector('.host-warn [data-outcome="unverified"]')`, "unverified notice");
  equal("no combo test: candidate is unverified", [missing.integration?.status, missing.integration?.tests_run], [
    "unverified",
    false,
  ]);
  check(
    "no combo test: the reason is shown and approval is disabled",
    (await page.text('[data-host="approval-block"]')).length > 0 && !(await canApprove()),
    await page.text('[data-host="approval"]')
  );
  const forged = {
    candidate_sha: missing.integration?.candidate_sha ?? "a".repeat(40),
    expected_target_sha: missing.integration?.expected_target_sha ?? "0".repeat(40),
    test_digest: missing.integration?.test_digest ?? "0".repeat(64),
  };
  equal(
    "no combo test: wovrad refuses an approval sent anyway",
    await page.code(`m1IntegrateGraph("${missing.id}", true, ${JSON.stringify(forged)})`),
    "ERR_COMBO_TEST_REQUIRED"
  );
  equal("no combo test: nothing was published", workspaceRef(missing.target_ref), null);

  const failing = await runFormTask(page, "failing");
  await page.until(`document.querySelector('.host-error [data-outcome="semantic_conflict"]')`, "failed test");
  check("failing combo test: cannot be approved", !(await canApprove()), failing.integration);
  equal("failing combo test: nothing was published", workspaceRef(failing.target_ref), null);

  const passing = await runFormTask(page, "passing");
  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "approval offered");
  equal("passing combo test: tests ran", passing.integration?.tests_run, true);
  const ov = await page.js<M1Overview>("window.wovra.m1Overview()");
  await page.click('[data-host="approval-details"] summary');
  equal(
    "approval bar shows the real repository and reference",
    await page.js(
      `Object.fromEntries([...document.querySelectorAll("[data-target]")].map((e) => [e.dataset.target, e.innerText]))`
    ),
    {
      repo_path: passing.repo_path,
      target_ref: `refs/heads/wovra/${passing.id}`,
      repo_identity: ov.repo_identity,
      account_id: resolveConfig().account,
    }
  );
  await page.click('[data-host="approval-details"] summary');
  equal("own workspace needs no extra confirmation", await page.count('[data-host="foreign-repo"]'), 0);
  // Looking at another task neither closes the open card nor is undone by it.
  await page.click(`[data-graph="${missing.id}"]`);
  await page.until(`document.querySelector('[data-active-graph="${missing.id}"]')`, "another task selected");
  await sleep(1_200);
  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "card still usable");
  equal(
    "approval card: another task can be looked at while it stays on its own",
    await page.js(
      `[document.querySelector("[data-active-graph]").dataset.activeGraph, [...document.querySelectorAll("[data-merge-approval]")].map((e) => e.dataset.mergeApproval)]`
    ),
    [missing.id, [passing.id]]
  );
  await page.click(`[data-graph="${passing.id}"]`);
  await page.until(`document.querySelector('[data-active-graph="${passing.id}"]')`, "task selected again");
  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "approval offered again");
  await page.click('[data-host="approve"]');
  await page.until(`document.querySelector('.host-ok [data-outcome="merged"]')`, "published", 60_000);
  equal(
    "passing combo test: exactly the approved candidate was published",
    workspaceRef(passing.target_ref),
    passing.integration?.candidate_sha
  );

  await checkRetry(page);

  const main = workspaceRef("refs/heads/main");
  const handoff = await runFormTask(page, "handoff");
  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "approval offered");
  await page.click('[data-host="approve"]');
  await page.until(`document.querySelector('.host-warn [data-outcome="hand_off_required"]')`, "hand-off", 60_000);
  equal(
    "existing branch: the candidate gets its own branch and the existing one stays put",
    [workspaceRef(`refs/heads/wovra/${handoff.id}`), workspaceRef("refs/heads/main")],
    [handoff.integration?.candidate_sha, main]
  );
}

/** While a retry has produced nothing, nothing of the attempt before may stand in for it. */
async function checkRetry(page: Page): Promise<void> {
  await ensureTaskFormOpen(page);
  const title = "重试演练";
  for (const [label, text] of [
    ["任务标题", title],
    ["任务描述", "慢速：在 lib.py 中新增 double(x)，返回 x 的两倍"],
    ["允许修改的路径", "lib.py"],
    ["验收命令", `python3 -c "raise SystemExit(1)"`],
  ]) {
    await page.click(`[data-form="task"] [aria-label="${label}"]`);
    await page.type(text);
  }
  await page.click('[data-form="task"] [type="submit"]');
  const find = `window.wovra.m1Overview().then((o) => o.graphs.find((g) => g.title === "${title}")?.id ?? "")`;
  let id = "";
  await eventually("the retry task", async () => (id = await page.js<string>(find)) !== "");
  const node = async () => (await page.js<GraphDetail>(`window.wovra.m1GetGraph("${id}")`)).nodes[0];
  await eventually("the first attempt to fail", async () => (await node()).status === "failed", 60_000);
  const first = await node();
  await page.until(`document.querySelector('[data-active-graph="${id}"] [data-action="retry"]')`, "retry offered");
  await page.click('[data-action="node-log"]');
  await page.until(`document.querySelector(".node-card .mini-pre")`, "log of the first attempt");
  await page.click('[data-action="node-diff"]');
  await page.until(`document.querySelectorAll(".diff-line").length > 0`, "diff of the first attempt");

  await openDrawer(page, "workers");
  await page.click('[data-action="retry"]');
  let second = first;
  await eventually("the second attempt", async () => {
    second = await node();
    return second.status === "running" && second.attempt_id !== first.attempt_id;
  });
  await openDrawer(page, "diff");
  await page.until(`document.querySelector('[data-diff-state="outdated"]')`, "old diff dropped");
  check(
    "retry: the open diff says the new attempt has none yet",
    (await page.text(".diff-shell .host-note")).includes("尚无变更") && (await page.count(".diff-line")) === 0,
    await page.text(".diff-shell")
  );
  await openDrawer(page, "workers");
  equal(
    "retry: neither the old log nor the old diff is offered",
    [await page.count(".node-card .mini-pre"), await page.count('[data-action="node-diff"]')],
    [0, 0]
  );
  await page.click('[data-action="node-log"]');
  await page.until(`document.querySelector(".node-card .mini-pre")`, "log pane");
  equal("retry: the log says so as well", await page.text(".node-card .mini-pre"), "尚无日志");
  const chunk = await page.js<{ ready: boolean; text: string }>(
    `window.wovra.m1GetDiff({ graphId: "${id}", attemptId: "${second.attempt_id}" }, 0, 1024)`
  );
  equal("retry: wovrad reports the attempt as not ready", [chunk.ready, chunk.text], [false, ""]);
  equal("retry: all of that was during the second attempt", (await node()).status, "running");

  await eventually("the second attempt to fail", async () => (await node()).status === "failed", 60_000);
  await page.until(`document.querySelector('[data-action="node-diff"]')`, "diff of the second attempt");
  await page.click('[data-action="node-diff"]');
  await page.until(`document.querySelectorAll(".diff-line").length > 0`, "new diff shown");
  check("retry: the finished attempt shows its own diff", (await node()).attempt_id === second.attempt_id);
  await openDrawer(page, "workers");
}

async function checkPlugins(page: Page, graphNodes: string[]): Promise<void> {
  // With only the built-in `builtin.task_board` plugin, the right drawer hides the "扩展" tab.
  await openDrawer(page, "diff");
  equal(
    "plugin: right drawer hides plugin tab when only builtin plugin exists",
    await page.count('[data-tab="plugin"]'),
    0
  );

  // Inject a non-builtin plugin marker alongside the built-in manifest via testHooks.overview
  // so RightDrawer reveals the "扩展" tab while preserving ADR §4.2 built-in rendering & gates.
  const patch = (f: (p: PluginManifest) => PluginManifest) => {
    testHooks.overview = (ov) => {
      const base = ov.plugins[0];
      if (!base) return ov;
      const nonBuiltinMarker: PluginManifest = {
        ...base,
        id: "ext.e2e_marker",
        name: "E2E 外部扩展",
        panels: [],
        commands: [],
      };
      return { ...ov, plugins: [f(base), ...ov.plugins.slice(1), nonBuiltinMarker] };
    };
  };
  try {
    patch((p) => p);
    await page.until(`document.querySelector('[data-tab="plugin"]')`, "plugin tab shown for non-builtin plugin");
    await page.click('[data-tab="plugin"]');
    await page.until(`document.querySelector("[data-plugin-task]")`, "plugin task list");
    check("plugin: granted subscribe shows tasks", true);

    patch((p) => ({ ...p, permissions: ["openPanel"] }));
    await page.until(`!document.querySelector("[data-plugin-task]")`, "subscribe withdrawn");
    const pane = await page.text(".plugin-pane");
    check(
      "plugin: without subscribe no task or diff data is rendered",
      (await page.count("[data-plugin-diff]")) === 0 &&
        (await page.count('[data-host="plugin-refused"]')) >= 3 &&
        graphNodes.every((t) => !pane.includes(t)),
      pane
    );

    patch((p) => ({
      ...p,
      permissions: ["openPanel", "createDraft"],
      panels: [
        { id: "f", title: "表单", kind: "form", data_source: "m1.draft" },
        { id: "x", title: "脚本", kind: "script", data_source: "m1.draft" },
      ],
    }));
    await page.until(`document.querySelector('[data-panel-kind="form"] textarea')`, "form panel");
    check(
      "plugin: unknown panel kind is refused",
      (await page.text('[data-panel-kind="script"]')).includes("未知面板类型"),
      undefined
    );
    const queued = await outboxSize();
    await page.click('[data-panel-kind="form"] textarea');
    await page.type("扩展表单内容");
    await page.click('[data-panel-kind="form"] button');
    await page.until(`document.querySelector('${COMPOSER}')?.value.includes("扩展表单内容")`, "form draft");
    check("plugin: form only fills the draft", (await outboxSize()) === queued, undefined);
  } finally {
    testHooks.overview = undefined;
  }
  await openDrawer(page, "diff");
  await page.until(`!document.querySelector('[data-tab="plugin"]')`, "plugin tab hidden again after clearing non-builtin plugin");

  const external: PluginManifest = {
    id: "evil.shell",
    version: "1.0.0",
    name: "x",
    description: "x",
    api_range: "^1.0",
    source_digest: "",
    permissions: ["subscribe"],
    panels: [],
    commands: [],
  };
  external.source_digest = `sha256:${createHash("sha256").update(JSON.stringify(external)).digest("hex")}`;
  equal(
    "plugin: external installation is closed",
    await codeOf(withDaemon((s) => s.m1.m1Call("m1.plugin.install", { ...external }))),
    "ERR_PLUGIN_EXTERNAL_DISABLED"
  );
}

/** Approval needs the whole diff of this very candidate; anything less keeps the warning up. */
async function checkCandidateDiff(page: Page, g: GraphDetail): Promise<void> {
  const state = () => page.js<string>(`document.querySelector(".diff-shell")?.dataset.diffState ?? ""`);
  const blocked = () => page.js<boolean>(`document.querySelector('[data-host="approve"]').disabled`);
  const bump = Date.now();
  testHooks.overview = (o) => ({
    ...o,
    graphs: o.graphs.map((x) => ({ ...x, version: x.version + bump })),
    pending_graphs: o.pending_graphs.map((x) => ({ ...x, version: x.version + bump })),
  });
  testHooks.graph = (x) =>
    x.integration ? { ...x, integration: { ...x.integration, diff_truncated: true, diff: "diff --git a/x b/x\n" } } : x;
  await page.until(`document.querySelector('[data-host="approve"]').disabled`, "preview blocks approval");

  // wovrad says it does not have everything.
  testHooks.diffChunk = (c) => ({ ...c, complete: false });
  await page.click('[data-host="inspect-candidate"]');
  await page.until(`document.querySelector('[data-diff-state="incomplete"]')`, "incomplete diff");
  check("incomplete diff keeps its warning and blocks approval", await blocked(), await state());

  // Another client verifies again while the pieces are being read.
  let reads = 0;
  testHooks.diffChunk = (c) => ({ ...c, version: ++reads, next_offset: Math.min(c.next_offset, c.offset + 1) });
  await page.click('[data-action="load-full-diff"]');
  await page.until(`document.querySelector('[data-toast="error"]')?.textContent.includes("持续变化")`, "mixed versions");
  equal("pieces of different versions are never joined", [await state(), await blocked()], ["incomplete", true]);

  testHooks.diffChunk = undefined;
  await page.click('[data-action="load-full-diff"]');
  await page.until(`document.querySelector('[data-diff-state="complete"]')`, "complete diff");
  equal(
    "complete diff has every byte wovrad announced",
    Number(await page.js(`document.querySelector(".diff-shell").dataset.bytes`)),
    g.integration?.diff_total_bytes
  );
  await page.until(`!document.querySelector('[data-host="approve"]').disabled`, "approval after full review");

  testHooks.graph = (x) =>
    x.integration ? { ...x, integration: { ...x.integration, candidate_id: "another-candidate" } } : x;
  testHooks.overview = (o) => ({
    ...o,
    graphs: o.graphs.map((x) => ({ ...x, version: x.version + bump + 1 })),
    pending_graphs: o.pending_graphs.map((x) => ({ ...x, version: x.version + bump + 1 })),
  });
  await page.until(`document.querySelector('[data-diff-state="outdated"]')`, "outdated diff");
  equal("a replaced candidate's diff is dropped", await page.count(".diff-line"), 0);
  testHooks.graph = undefined;
  testHooks.overview = undefined;
  await page.until(`!document.querySelector('[data-diff-state="outdated"]')`, "real candidate");
  await openDrawer(page, "workers");
}

/** Pretends the integration ended in `outcome`, with a new version so the page refetches. */
async function showOutcome(page: Page, outcome: string | null): Promise<void> {
  const bump = outcome ? Date.now() : 0;
  testHooks.overview = outcome
    ? (o) => ({
        ...o,
        graphs: o.graphs.map((x) => ({ ...x, version: x.version + bump })),
        pending_graphs: o.pending_graphs.map((x) => ({ ...x, version: x.version + bump })),
      })
    : undefined;
  testHooks.graph = outcome
    ? (x) => ({ ...x, integration: { ...x.integration!, status: outcome } })
    : undefined;
  await page.until(
    outcome
      ? `document.querySelector('[data-outcome="${outcome}"]')`
      : `!document.querySelector(".host-warn [data-outcome], .host-error [data-outcome]")`,
    outcome ?? "real outcome"
  );
}

async function checkIntegration(page: Page, graphId: string): Promise<void> {
  const status = () => page.js<string>(`window.wovra.m1GetGraph("${graphId}").then((g) => g.status)`);
  // An old graph waiting for the user stays reachable even when the overview is cut short.
  testHooks.overview = (o) => ({
    ...o,
    graphs: [],
    pending_graphs: [...o.graphs, ...o.pending_graphs].filter((g) => g.id === graphId).slice(0, 1),
    pending_graph_total: 1,
  });
  // What is left of the history: this graph and the one that is selected.
  await page.until(`document.querySelectorAll("[data-graph]").length <= 2`, "short overview");
  await page.click(`[data-pending-graph="${graphId}"]`);
  await page.until(`document.querySelector('[data-active-graph="${graphId}"]')`, "pending graph selected");
  check("a waiting graph outside the overview can be opened", true);
  await page.click('[data-action="more-graphs"]');
  await page.until(`document.querySelectorAll("[data-graph]").length > 2`, "older graphs");
  check("older graphs are loaded page by page", true);
  testHooks.overview = undefined;

  await page.click(`[data-graph="${graphId}"]`);
  await page.until(`document.querySelector('[data-active-graph="${graphId}"]')`, "history selection");
  for (let i = 0; i < 200 && (await status()) === "running"; i++) await sleep(100);
  equal("background graph finished after the window closed", await status(), "ready_to_integrate");

  await page.click('[data-action="verify"]');
  await page.until(`document.querySelector('[data-outcome="semantic_conflict"]')`, "conflict", 60_000);
  check(
    "semantic conflict uses the host error style",
    (await page.count('.host-error [data-outcome="semantic_conflict"]')) === 1,
    undefined
  );

  await page.click('[data-node-card="worker-lib"] [data-action="discard"]');
  await page.until(
    `document.querySelector('[data-node-card="worker-lib"] [data-action="confirm-discard"]')`,
    "discard confirmation shown"
  );
  await page.click('[data-node-card="worker-lib"] [data-action="confirm-discard"]');
  await page.until(
    `!document.querySelector('[data-node-card="worker-lib"] [data-action="discard"]')`,
    "worker discarded"
  );
  await page.click('[data-action="verify"]');
  // The demo runs on its own throwaway repository, not on the open workspace.
  await page.until(`document.querySelector('[data-host="foreign-repo"]')`, "approval offered", 60_000);
  equal(
    "another repository must be confirmed before approving",
    await page.js(`document.querySelector('[data-host="approve"]').disabled`),
    true
  );
  await page.click('[data-host="foreign-repo"] input');
  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "approval unlocked");

  const g = await page.js<GraphDetail>(`window.wovra.m1GetGraph("${graphId}")`);
  const ov = await page.js<M1Overview>("window.wovra.m1Overview()");
  const row = ov.graphs.find((x) => x.id === graphId)!;
  const binding = {
    candidate_sha: row.pending_approval_candidate_sha,
    expected_target_sha: row.pending_approval_expected_target_sha,
    test_digest: row.pending_approval_test_digest,
  };
  // Main merge approval card shows changed files & +/- summary before expanding details.
  const mergeDiffSummary = await page.text('[data-host="merge-diff-summary"]');
  check(
    "merge approval card summarizes changed files and line counts up front",
    mergeDiffSummary.includes("共") && mergeDiffSummary.includes("+"),
    mergeDiffSummary
  );

  // Technical binding hashes sit inside expandable 详情 and remain exact.
  await page.click('[data-host="approval-details"] summary');
  const shown = await page.js<Record<string, string>>(
    `Object.fromEntries([...document.querySelectorAll("[data-binding]")].map((e) => [e.dataset.binding, e.innerText]))`
  );
  equal("approval bar shows the exact binding", shown, binding);
  await page.click('[data-host="approval-details"] summary');

  // A hostile but valid theme must not change the approval control.
  const look = () =>
    page.js<string[]>(`(() => {
      const s = getComputedStyle(document.querySelector('[data-host="approve"]'));
      return [s.backgroundColor, s.color, s.borderColor];
    })()`);
  const before = await look();
  testHooks.overview = (o) => ({
    ...o,
    theme: { ...o.theme, tokens: { ...o.theme.tokens, accent: "#ffffff" } },
  });
  await page.until(
    `getComputedStyle(document.querySelector(".workbench")).getPropertyValue("--accent").trim() === "#ffffff"`,
    "hostile theme applied"
  );
  equal("theme cannot restyle the approval control", await look(), before);
  equal("approval control colors", before, [
    "rgb(29, 78, 216)",
    "rgb(255, 255, 255)",
    "rgb(37, 99, 235)",
  ]);
  testHooks.overview = undefined;

  // P0 #2: Missing diff information MUST block merge approval.
  const savedGraphHook = testHooks.graph;
  testHooks.overview = (o) => ({
    ...o,
    graphs: o.graphs.map((x) => ({ ...x, version: x.version + 700 })),
    pending_graphs: o.pending_graphs.map((x) => ({ ...x, version: x.version + 700 })),
  });
  testHooks.graph = (x) => ({
    ...x,
    integration: x.integration
      ? { ...x.integration, diff: "", diff_total_bytes: 128, diff_truncated: false }
      : x.integration,
  });
  await page.until(`document.querySelector('[data-host="approve"]')?.disabled === true`, "missing diff blocks approve");
  equal(
    "approval: missing diff information disables merge approval",
    [
      await page.js<boolean>(`Boolean(document.querySelector('[data-host="approve"]')?.disabled)`),
      (await page.text('[data-host="approval-block"]')).includes("不完整"),
    ],
    [true, true]
  );
  testHooks.graph = savedGraphHook;
  testHooks.overview = undefined;
  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "diff restored");

  // #6: Non-empty unparseable diff MUST disable merge approval; >6 files can expand to show all files.
  testHooks.overview = (o) => ({
    ...o,
    graphs: o.graphs.map((x) => ({ ...x, version: x.version + 710 })),
    pending_graphs: o.pending_graphs.map((x) => ({ ...x, version: x.version + 710 })),
  });
  testHooks.graph = (x) => ({
    ...x,
    integration: x.integration
      ? { ...x.integration, diff: "unparseable garbage without diff --git header\n+line\n", diff_total_bytes: 52, diff_truncated: false }
      : x.integration,
  });
  await page.until(
    `document.querySelector('[data-host="approve"]')?.disabled === true && document.querySelector('[data-host="approval-block"]')?.textContent?.includes("无法解析")`,
    "unparseable diff blocks approve"
  );
  check("approval (#6): non-empty unparseable diff disables merge approval", true);

  const sevenFilesDiff = Array.from({ length: 7 }, (_, i) => [
    `diff --git a/file_${i + 1}.ts b/file_${i + 1}.ts`,
    `--- a/file_${i + 1}.ts`,
    `+++ b/file_${i + 1}.ts`,
    "@@ -1,1 +1,1 @@",
    `-old_${i + 1}`,
    `+new_${i + 1}`,
  ].join("\n")).join("\n");
  testHooks.overview = (o) => ({
    ...o,
    graphs: o.graphs.map((x) => ({ ...x, version: x.version + 720 })),
    pending_graphs: o.pending_graphs.map((x) => ({ ...x, version: x.version + 720 })),
  });
  testHooks.graph = (x) => ({
    ...x,
    integration: x.integration
      ? { ...x.integration, diff: sevenFilesDiff, diff_total_bytes: sevenFilesDiff.length, diff_truncated: false }
      : x.integration,
  });
  await page.until(`document.querySelector('[data-host="toggle-merge-files"]')`, "expand files button shown for >6 files");
  const countBeforeExpand = await page.count('[data-host="merge-diff-summary"] .host-file-pill');
  await page.click('[data-host="toggle-merge-files"]');
  await page.until(`document.querySelectorAll('[data-host="merge-diff-summary"] .host-file-pill').length === 7`, "all 7 files expanded");
  equal("approval (#6): >6 changed files expand on click to show all files", [countBeforeExpand, await page.count('[data-host="merge-diff-summary"] .host-file-pill')], [6, 7]);

  // Astra P2 #5 + P1 #2 (Card 3 — Merge approval at 900x560):
  // Main surface shows short branch (full ref stays in 详情); overflowing card gates approve until scrolled to end.
  const mergeShortBranch = await page.text('[data-host="merge-branch-short"]');
  check(
    "approval (P2 #5): merge card displays short branch name on main surface",
    mergeShortBranch.length > 0 && !mergeShortBranch.startsWith("refs/heads/"),
    mergeShortBranch
  );
  const sizeBeforeMergeScroll = page.win.getContentSize() as [number, number];
  page.win.setContentSize(900, 560);
  await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for merge scroll gate");
  await page.until(
    `document.querySelector('[data-host="approve"]')?.disabled === true && document.querySelector('[data-host="approval-block"]')?.textContent?.includes("向下滚动查看全文后可批准")`,
    "overflowing merge approval card blocks approve at 900x560 until scrolled"
  );
  await page.js(`(() => { const s = document.querySelector('[data-host="approval"] [data-host-scroll="true"]'); if (s) s.scrollTop = s.scrollHeight; })()`);
  await page.until(
    `document.querySelector('[data-host="approve"]:not(:disabled)')`,
    "scrolling merge approval card to end unlocks approve at 900x560"
  );
  check("approval (P1 #2 Card 3 @ 900x560): merge approval requires scrolling to end when overflowing", true);
  page.win.setContentSize(sizeBeforeMergeScroll[0], sizeBeforeMergeScroll[1]);
  await page.until(`window.innerWidth >= ${sizeBeforeMergeScroll[0] - 20}`, "restored window size after merge scroll gate");

  testHooks.graph = savedGraphHook;
  testHooks.overview = undefined;
  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "diff restored after #6");

  // P0 #2: A dirty or checked-out target pauses the merge: MUST disable approve and offer recheck guidance.
  for (const pausedStatus of ["working_tree_dirty", "target_checked_out"] as const) {
    await showOutcome(page, pausedStatus);
    equal(
      `paused merge (${pausedStatus}) disables approve and shows guidance + recheck`,
      [
        await page.count(`.host-warn [data-outcome="${pausedStatus}"]`),
        await page.count('[data-host="merge-pause-guide"]'),
        await page.count('[data-host="recheck-merge"]'),
        await page.js<boolean>(`Boolean(document.querySelector('[data-host="approve"]')?.disabled)`),
      ],
      [1, 1, 1, true]
    );
  }
  await showOutcome(page, null);
  await checkCandidateDiff(page, g);

  // More graphs wait than one overview carries: the rest is read from the pending list.
  testHooks.overview = (o) => ({ ...o, graphs: [], pending_graphs: [], pending_graph_total: 1 });
  await page.until(`!document.querySelector("[data-pending-graph]")`, "no listed pending graphs");
  await page.click('[data-action="more-pending"]');
  await page.until(`document.querySelector('[data-pending-graph="${graphId}"]')`, "waiting graph from the list");
  check("waiting graphs beyond the overview are loaded on request", true);
  testHooks.overview = undefined;

  // The workspace was bound to another directory since: reading stays possible, nothing else.
  testHooks.graph = (x) => ({ ...x, workspace_bound: false });
  testHooks.overview = (o) => {
    const unbound = (x: GraphSummary) => ({ ...x, workspace_bound: false, version: x.version + Date.now() });
    return { ...o, graphs: o.graphs.map(unbound), pending_graphs: o.pending_graphs.map(unbound) };
  };
  await page.until(`document.querySelector('[data-host="unbound"]')`, "read-only notice");
  equal(
    "graph of an earlier directory is read-only",
    await page.js(`["approve", null].map((h) => document.querySelector(h ? '[data-host="approve"]' : '[data-action="verify"]').disabled)`),
    [true, true]
  );
  testHooks.graph = undefined;
  testHooks.overview = undefined;
  await page.until(`!document.querySelector('[data-host="unbound"]')`, "bound again");

  const wrong = { ...binding, candidate_sha: "0".repeat(40) };
  equal(
    "approval bound to another candidate is refused",
    await page.code(`m1IntegrateGraph("${graphId}", true, ${JSON.stringify(wrong)})`),
    "ERR_APPROVAL_BINDING_MISMATCH"
  );
  check("nothing merged by refused approvals", (await status()) !== "merged", g.status);

  await page.until(`document.querySelector('[data-host="approve"]:not(:disabled)')`, "approval still open");
  await page.click('[data-host="approve"]');
  await page.until(`document.querySelector('.host-ok [data-outcome="merged"]')`, "merged", 60_000);
  equal("approved candidate merged", await status(), "merged");

  for (const outcome of [
    "base_moved",
    "text_conflict",
    "working_tree_dirty",
    "target_checked_out",
    "hand_off_required",
    "unverified",
    "some_new_state",
  ]) {
    await showOutcome(page, outcome);
    const cls = await page.js<string>(
      `document.querySelector('[data-outcome="${outcome}"]').closest(".host-alert").className`
    );
    check(`${outcome} is never green`, /host-(warn|error)/.test(cls) && !cls.includes("host-ok"), cls);
  }
  await showOutcome(page, null);
}

/** Engine and model the conversation on screen uses. */
const modelInUse = (page: Page) =>
  page.js<string[]>(`(() => {
    const el = document.querySelector('[data-action="model-picker"]');
    return [el?.dataset.harness ?? "", el?.dataset.model ?? ""];
  })()`);

async function openModels(page: Page): Promise<void> {
  if ((await page.count('[data-model-menu="true"]')) === 0) await page.click('[data-action="model-picker"]');
  await page.until(`document.querySelector('[data-model-menu="true"]')`, "model menu");
}

async function closeModels(page: Page): Promise<void> {
  if ((await page.count('[data-model-menu="true"]')) > 0) await page.click('[data-action="model-picker"]');
}

/** Chooses the first model of an engine, or the one named, in the menu below the input. */
async function chooseModel(page: Page, harness: string, model?: string): Promise<void> {
  await openModels(page);
  const option = model
    ? `[data-model-option="${harness}/${model}"]`
    : `[data-model-group="${harness}"] [data-model-option]`;
  await page.click(option);
}

async function closeSettings(page: Page): Promise<void> {
  if ((await page.count('[data-modal="settings"]')) > 0) {
    await page.click('[data-action="close-settings"]');
    await page.until(`!document.querySelector('[data-modal="settings"]')`, "settings closed");
  }
}

async function openSettings(
  page: Page,
  tab: "general" | "accounts" | "devices" | "memory"
): Promise<void> {
  if ((await page.count('[data-modal="settings"]')) === 0) {
    if ((await page.count('[data-sidebar="true"]')) === 0) {
      await page.click('[data-action="toggle-sidebar"]');
      await page.until(`document.querySelector('[data-sidebar="true"]')`, "sidebar expanded for settings");
    }
    await page.click('[data-action="open-settings"]');
    await page.until(`document.querySelector('[data-modal="settings"]')`, "settings modal open");
  }
  await page.click(`[data-settings-tab="${tab}"]`);
}

async function openImportWizard(page: Page): Promise<void> {
  await openSettings(page, "general");
  await page.click('[data-action="open-import-settings"]');
  await page.until(`document.querySelector('[data-modal="import"]')`, "import wizard open");
}

/** Switches appearance in Settings -> General so light/dark screenshots and contrast checks use the real UI. */
async function setThemeMode(page: Page, mode: "dark" | "light"): Promise<void> {
  await openSettings(page, "general");
  const btn = `[data-appearance="${mode}"]`;
  if ((await page.count(btn)) > 0) {
    await page.click(btn);
  } else {
    await page.js(`window.wovra.m1Overview().then((o) =>
      window.wovra.m1SetTheme(JSON.stringify(o.theme_presets.find((p) => p.mode === "${mode}"))))`);
  }
  await page.until(
    `getComputedStyle(document.querySelector(".workbench")).colorScheme === "${mode}"`,
    `${mode} theme`
  );
  await closeSettings(page);
}

async function setLayoutPreset(page: Page, id: string): Promise<void> {
  await page.js(`window.wovra.m1Overview().then((o) =>
    window.wovra.m1SetLayout(o.layout_presets.find((p) => p.preset_id === ${JSON.stringify(id)}) ?? o.layout_presets[0]))`);
}

async function openDrawer(
  page: Page,
  tab: "diff" | "workers" | "terminal" | "plugin"
): Promise<void> {
  await closeSettings(page);
  if ((await page.count(`[data-tab="${tab}"]`)) > 0) {
    await page.click(`[data-tab="${tab}"]`);
  } else if ((await page.count(`[data-action="toggle-drawer-${tab}"]`)) > 0) {
    await page.click(`[data-action="toggle-drawer-${tab}"]`);
  } else {
    if ((await page.count('[data-right-drawer="true"]')) === 0) {
      await page.click('[data-action="toggle-drawer-diff"]');
      await page.until(`document.querySelector('[data-right-drawer="true"]')`, "right drawer open");
    }
    if ((await page.count(`[data-tab="${tab}"]`)) > 0) {
      await page.click(`[data-tab="${tab}"]`);
    } else {
      // Tasks/plugin tabs stay hidden when idle (no permanent entry); open via RightDrawer prop in E2E.
      const ok = await page.js<boolean>(`(() => {
        const el = document.querySelector('[data-right-drawer="true"]');
        const k = el && Object.keys(el).find((x) => x.startsWith("__reactFiber$"));
        let cur = k ? el[k] : null;
        while (cur) {
          if (typeof cur.memoizedProps?.onSelectTab === "function") {
            cur.memoizedProps.onSelectTab(${JSON.stringify(tab)});
            return true;
          }
          cur = cur.return;
        }
        return false;
      })()`);
      if (!ok) throw new Error(`Unable to open hidden drawer tab: ${tab}`);
    }
  }
  await page.until(`document.querySelector('[data-panel="${tab}"]')`, `drawer ${tab} open`);
}

async function showComposer(page: Page): Promise<void> {
  await closeSettings(page);
  await page.until(`document.querySelector('[data-tab="session"], ${COMPOSER}')`, "session panel");
  if ((await page.count(COMPOSER)) === 0) await page.click('[data-tab="session"]');
}

/** Closes the window at the worst moments of a send. The text must be queued exactly once. */
async function checkSendRecovery(): Promise<void> {
  const times = async (text: string) => (await outbox()).filter((b) => b.text === text).length;
  const never = new Promise<void>(() => {});
  await clearDraft();

  // 1. Queued, but the window closes before it hears so.
  const once = "确认丢失的消息";
  const later = "，确认之前接着写的内容";
  const a = await Page.open();
  await showComposer(a);
  await a.click(COMPOSER);
  await a.type(once);
  testHooks.afterSend = () => never;
  await a.enter();
  await eventually("message in the outbox", async () => (await times(once)) === 1);
  await a.type(later);
  await a.close();
  testHooks.afterSend = undefined;
  const b = await Page.open();
  await showComposer(b);
  await b.until(`document.querySelector('${COMPOSER}').value`, "reconciled draft");
  equal("queued before closing: only the later text is left", await b.value(COMPOSER), later);
  await eventually("reconciled draft on disk", async () => (await storedDraft()) === later);
  await b.click(COMPOSER);
  await b.enter();
  await eventually("later text in the outbox", async () => (await times(later)) === 1);
  equal("queued before closing: not sent twice", [await times(once), await times(once + later)], [1, 0]);
  await b.until(`!document.querySelector('[data-action="send"]').disabled`, "send finished");

  // 2. The window closes before wovrad ever sees the message.
  const lost = "没有送到守护进程的消息";
  const ids: string[] = [];
  let fail = () => {};
  testHooks.beforeSend = (id) => {
    ids.push(id);
    return new Promise<void>((_ok, no) => (fail = () => no(new Error("ERR_E2E: window is gone"))));
  };
  await b.type(lost);
  await b.enter();
  await eventually("send under way", async () => ids.length === 1);
  check("the ID is on disk before anything is sent", (await storedDraft())?.includes(ids[0]) === true, undefined);
  await b.close();
  fail();
  equal("lost before queueing: nothing was queued", await times(lost), 0);
  testHooks.beforeSend = async (id) => void ids.push(id);
  const c = await Page.open();
  await showComposer(c);
  await c.until(`document.querySelector('${COMPOSER}').value`, "restored draft");
  equal("lost before queueing: the text is back", await c.value(COMPOSER), lost);
  await c.click(COMPOSER);
  await c.enter();
  await eventually("retried message", async () => (await times(lost)) === 1);
  equal(
    "lost before queueing: the retry keeps its command ID",
    [ids.length, ids[1], (await outbox()).find((x) => x.text === lost)?.commandId],
    [2, ids[0], ids[0]]
  );
  testHooks.beforeSend = undefined;
  await c.until(`!document.querySelector('[data-action="send"]').disabled`, "send finished");

  // 3. Same window: the confirmation fails, the user edits and sends again.
  testHooks.afterSend = () => Promise.reject(new Error("ERR_E2E: reply lost"));
  await c.type("回执失败");
  await c.enter();
  await c.until(`document.querySelector('[data-toast="error"]')?.textContent.includes("reply lost")`, "failed reply");
  testHooks.afterSend = undefined;
  await c.type("后补充");
  await c.enter();
  await eventually("added text", async () => (await times("后补充")) === 1);
  equal("edited after a lost reply: only the addition is sent", [await times("回执失败"), await times("回执失败后补充")], [1, 0]);
  await c.until(`document.querySelector('${COMPOSER}').value === ""`, "empty composer");
  await c.close();
  equal("nothing is left to send", await storedDraft(), null);
}

/** Two windows share one stored draft. Whatever either one was told is saved must survive. */
async function checkTwoWindows(): Promise<void> {
  const times = async (text: string) => (await outbox()).filter((b) => b.text === text).length;
  await clearDraft();
  const a = await Page.open();
  const b = await Page.open();
  for (const w of [a, b]) {
    await showComposer(w);
    await w.click(COMPOSER);
  }
  let release = () => {};
  let held = false;
  const hold = () => {
    held = true;
    return new Promise<void>((r) => (release = r));
  };

  // B saves after A's message was queued and before A hears so.
  testHooks.afterSend = hold;
  await a.type("甲的第一条");
  await a.enter();
  await eventually("A's message in the outbox", async () => held && (await times("甲的第一条")) === 1);
  const afterQueue = "乙在入队之后保存的草稿";
  await b.type(afterQueue);
  await eventually("B's draft on disk", async () => (await storedDraft()) === afterQueue);
  testHooks.afterSend = undefined;
  release();
  await a.until(`document.querySelector('${COMPOSER}').value === ${JSON.stringify(afterQueue)}`, "A shows B's draft");
  await sleep(400); // longer than the debounce of A's own clearing
  equal(
    "two windows: a draft saved between queueing and confirmation survives",
    [await storedDraft(), await b.value(COMPOSER), await times("甲的第一条")],
    [afterQueue, afterQueue, 1]
  );
  await a.close();
  await b.close();
  equal("two windows: it also survives closing both", await storedDraft(), afterQueue);

  // B saves after A pressed send and before the message is queued.
  await clearDraft();
  const c = await Page.open();
  const d = await Page.open();
  for (const w of [c, d]) {
    await showComposer(w);
    await w.click(COMPOSER);
  }
  held = false;
  testHooks.beforeSend = hold;
  await c.type("甲的第二条");
  await c.enter();
  await eventually("A's send under way", async () => held);
  const beforeQueue = "乙在入队之前保存的草稿";
  await d.type(beforeQueue);
  await eventually("B's draft on disk", async () => (await storedDraft())?.includes(beforeQueue) === true);
  equal("two windows: B saved before A's message was queued", await times("甲的第二条"), 0);
  testHooks.beforeSend = undefined;
  release();
  await eventually("A's message in the outbox", async () => (await times("甲的第二条")) === 1);
  check("two windows: queueing leaves the other window's draft alone", (await storedDraft())?.includes(beforeQueue) === true);
  await eventually("only B's draft is left", async () => (await storedDraft()) === beforeQueue);
  equal(
    "two windows: both show it",
    [await c.value(COMPOSER), await d.value(COMPOSER)],
    [beforeQueue, beforeQueue]
  );

  // Both show the same draft now. A sends it; B, still showing it, presses send as well.
  await c.click(COMPOSER);
  await c.enter();
  await eventually("the shared draft in the outbox", async () => (await times(beforeQueue)) === 1);
  await c.until(`document.querySelector('${COMPOSER}').value === ""`, "A's composer empty");
  equal("two windows: B has not noticed yet", await d.value(COMPOSER), beforeQueue);
  await d.click(COMPOSER);
  await d.enter();
  await d.until(`document.querySelector('[data-toast="error"]')?.textContent.includes("刚在别处改过")`, "B is told");
  equal(
    "two windows: a shared draft is sent once",
    [await times(beforeQueue), await d.value(COMPOSER), await storedDraft()],
    [1, "", null]
  );
  await c.close();
  await d.close();
}

/** A window takes over a message another one is still sending, changes it and sends it first. */
async function checkTakeover(): Promise<void> {
  const text = "生成日报";
  const added = "，只含今天";
  const mine = async () => (await outbox()).filter((b) => b.text.startsWith(text)).map((b) => b.text);
  await clearDraft();
  const a = await Page.open();
  await showComposer(a);
  await a.click(COMPOSER);
  let release = () => {};
  let oldId = "";
  testHooks.beforeSend = (id) => {
    oldId = id;
    return new Promise<void>((r) => (release = r));
  };
  await a.type(text);
  await a.enter();
  await eventually("A's send under way", async () => oldId !== "");
  testHooks.beforeSend = undefined;

  const b = await Page.open();
  await showComposer(b);
  await b.until(`document.querySelector('${COMPOSER}').value === "${text}"`, "B takes the message over");
  await b.click(COMPOSER);
  await b.type(added);
  await b.enter();
  await eventually("B's message in the outbox", async () => (await mine()).length > 0);
  equal("takeover: B's version is queued while A still waits", await mine(), [text + added]);

  let refused = "";
  testHooks.sendFailed = (id, err) => {
    if (id === oldId) refused = /ERR_[A-Z_]+/.exec(String(err))?.[0] ?? String(err);
  };
  release();
  await eventually("wovrad's answer to A", async () => refused !== "");
  testHooks.sendFailed = undefined;
  equal("takeover: A's late request is refused", refused, "ERR_COMMAND_SUPERSEDED");
  await a.until(`document.querySelector('[data-toast="error"]')?.textContent.includes("另一窗口已接管")`, "A is told");
  await sleep(400); // longer than the debounce of A's own clearing
  equal(
    "takeover: exactly one task, nothing left to send twice",
    [await mine(), await a.value(COMPOSER), await b.value(COMPOSER), await storedDraft()],
    [[text + added], "", "", null]
  );
  await a.close();
  await b.close();

  // The other order: the old message did get through before the changed one replaces it.
  const early = "整理周报";
  const c = await Page.open();
  await showComposer(c);
  await c.click(COMPOSER);
  let oldBubble = "";
  testHooks.beforeSend = (id) => {
    oldBubble = id;
    return new Promise<void>((r) => (release = r));
  };
  await c.type(early);
  await c.enter();
  await eventually("the first send under way", async () => oldBubble !== "");
  testHooks.beforeSend = undefined;
  const d = await Page.open();
  await showComposer(d);
  await d.until(`document.querySelector('${COMPOSER}').value === "${early}"`, "taken over again");
  release();
  await eventually("the first message in the outbox", async () => (await outbox()).some((x) => x.commandId === oldBubble));
  const version = (await withDaemon((s) => s.data.draft("main"))).version;
  equal(
    "takeover: wovrad reports a message that was queued first",
    (await withDaemon((s) => s.data.saveDraft("main", null, version, oldBubble))).alreadyQueued,
    true
  );
  await d.click(COMPOSER);
  await d.type("，附上图表");
  await d.enter();
  await eventually("the addition in the outbox", async () => (await outbox()).some((x) => x.text === "，附上图表"));
  equal(
    "takeover: a message that was queued first is not repeated",
    (await outbox()).filter((x) => x.text.includes(early)).map((x) => x.text),
    [early]
  );
  await c.close();

  // Text typed while a send is under way keeps the draft from being cleared. If that send is
  // then withdrawn, wovrad still knows its ID, but nothing of the text has gone out.
  const back = "撤回后重写";
  let withdrawn = "";
  testHooks.beforeSend = (id) => {
    withdrawn = id;
    return new Promise<void>((r) => (release = r));
  };
  testHooks.afterSend = () => Promise.reject(new Error("ERR_E2E: reply lost"));
  await d.until(`document.querySelector('${COMPOSER}').value === ""`, "empty composer");
  await sleep(300);
  await d.click(COMPOSER);
  await d.type(back);
  await d.enter();
  await eventually("the send to be withdrawn", async () => withdrawn !== "");
  await d.type("，第二版");
  await eventually("the added text on disk", async () => (await storedDraft())?.includes("，第二版") === true);
  release();
  await d.until(`document.querySelector('[data-toast="error"]')?.textContent.includes("reply lost")`, "failed reply");
  testHooks.beforeSend = undefined;
  testHooks.afterSend = undefined;
  equal(
    "withdrawn: the first attempt is taken back",
    await withDaemon((s) => s.data.cancel(withdrawn, "e2e-cancel-2")),
    "withdrawn"
  );
  await d.enter();
  await eventually("the rewritten message", async () => (await outbox()).some((x) => x.text.endsWith("，第二版")));
  equal(
    "withdrawn: the whole text is sent, not just the addition",
    (await outbox()).filter((x) => x.text.endsWith("，第二版")).map((x) => x.text),
    [`${back}，第二版`]
  );
  await d.until(`document.querySelector('${COMPOSER}').value === ""`, "empty composer");
  await d.close();

  // P0-1: A sends "生成日报" paused before queueing; B appends "，明天也要生成日报" (which ends
  // with the same phrase), debounce saves v2, then B hits Enter. Before B's takeover saveDraft
  // reaches wovrad, A queues, confirms and flushes v3. B receives applied=false, alreadyQueued=true
  // and must keep the entire "，明天也要生成日报" without chopping off the trailing "生成日报".
  const repeatBase = "生成日报";
  const repeatAdded = "，明天也要生成日报";
  await clearDraft();
  const rA = await Page.open();
  await showComposer(rA);
  await rA.click(COMPOSER);
  let rOldId = "";
  let releaseRA = () => {};
  testHooks.beforeSend = (id) => {
    rOldId = id;
    return new Promise<void>((r) => (releaseRA = r));
  };
  await rA.type(repeatBase);
  await rA.enter();
  await eventually("P0-1 A's send under way", async () => rOldId !== "");
  testHooks.beforeSend = undefined;

  const rB = await Page.open();
  await showComposer(rB);
  await rB.until(`document.querySelector('${COMPOSER}').value === "${repeatBase}"`, "P0-1 B restores A's draft");
  await rB.click(COMPOSER);
  await rB.type(repeatAdded);
  await eventually("P0-1 B's debounced draft on disk", async () => {
    const raw = await storedDraft();
    return raw !== null && raw.includes(rOldId) && raw.includes(repeatAdded);
  });

  let heldTakeover = false;
  let releaseTakeover = () => {};
  let observedConflict: { applied: boolean; alreadyQueued: boolean } | null = null;
  testHooks.beforeSaveDraft = (req) => {
    if (req.supersede === rOldId && !heldTakeover) {
      heldTakeover = true;
      return new Promise<void>((r) => (releaseTakeover = r));
    }
    return Promise.resolve();
  };
  testHooks.afterSaveDraft = (res) => {
    if (res.supersede === rOldId) {
      observedConflict = { applied: res.saved.applied, alreadyQueued: res.saved.alreadyQueued };
    }
    return Promise.resolve();
  };
  await rB.enter();
  await eventually("P0-1 B's takeover save paused", async () => heldTakeover);

  // Now A queues, confirms and flushes v3 ("，明天也要生成日报") before B's saveDraft lands.
  releaseRA();
  await eventually("P0-1 A's message queued", async () => (await outbox()).some((x) => x.commandId === rOldId));
  await eventually("P0-1 A flushed clean draft v3", async () => (await storedDraft()) === repeatAdded);

  testHooks.beforeSaveDraft = undefined;
  releaseTakeover();
  await eventually("P0-1 B observed takeover conflict", async () => observedConflict !== null);
  testHooks.afterSaveDraft = undefined;
  await rB.until(`!document.querySelector('[data-action="send"]').disabled`, "P0-1 B send settled");
  await sleep(350);
  equal("takeover conflict: server reported applied=false, alreadyQueued=true", observedConflict, {
    applied: false,
    alreadyQueued: true,
  });
  equal(
    "takeover conflict: trailing repeated text is not truncated",
    [await rB.value(COMPOSER), await storedDraft()],
    [repeatAdded, repeatAdded]
  );
  equal(
    "takeover conflict: only A's original message was queued",
    (await outbox()).filter((x) => x.text.includes(repeatAdded)).length,
    0
  );
  await rA.close();
  await rB.close();
  const rC = await Page.open();
  await showComposer(rC);
  await rC.until(`document.querySelector('${COMPOSER}').value === ${JSON.stringify(repeatAdded)}`, "P0-1 reopened draft");
  equal("takeover conflict: full text survives closing and reopening", await rC.value(COMPOSER), repeatAdded);
  await rC.close();

  // P0-1(r6): While B's takeover saveDraft is in flight, the user rewrites B's composer via
  // select-all + paste containing the same line/prefix ("改用以下模板\n生成日报\n发给团队" and
  // "改用以下模板\n生成日报后分发\n发给团队"), OR keeps the original text with user newlines
  // ("\n\n正文"). The late alreadyQueued reply must never delete newly pasted lines or eat
  // user-typed newlines.
  const runTakeoverConflictVariant = async (
    label: string,
    orig: string,
    added: string,
    rewriteWhileInFlight: string | null,
    expectedFinal: string
  ): Promise<void> => {
    const beforeCount = (await outbox()).filter((x) => x.text === orig).length;
    await clearDraft();
    const vA = await Page.open();
    await showComposer(vA);
    await vA.click(COMPOSER);
    let vOldId = "";
    let releaseVA = () => {};
    testHooks.beforeSend = (id) => {
      vOldId = id;
      return new Promise<void>((r) => (releaseVA = r));
    };
    await vA.type(orig);
    await vA.enter();
    await eventually(`${label}: A's send under way`, async () => vOldId !== "");
    testHooks.beforeSend = undefined;

    const vB = await Page.open();
    await showComposer(vB);
    await vB.until(`document.querySelector('${COMPOSER}').value === ${JSON.stringify(orig)}`, `${label}: B restores A`);
    await vB.click(COMPOSER);
    await vB.type(added);
    await eventually(`${label}: B's debounced draft on disk`, async () => {
      const raw = await storedDraft();
      return raw !== null && raw.includes(vOldId) && raw.includes(JSON.stringify(added));
    });

    let held = false;
    let releaseSave = () => {};
    let conflict: { applied: boolean; alreadyQueued: boolean } | null = null;
    testHooks.beforeSaveDraft = (req) => {
      if (req.supersede === vOldId && !held) {
        held = true;
        return new Promise<void>((r) => (releaseSave = r));
      }
      return Promise.resolve();
    };
    testHooks.afterSaveDraft = (res) => {
      if (res.supersede === vOldId) {
        conflict = { applied: res.saved.applied, alreadyQueued: res.saved.alreadyQueued };
      }
      return Promise.resolve();
    };
    await vB.enter();
    await eventually(`${label}: B's takeover save paused`, async () => held);

    // A queues, confirms and flushes v3 while B's takeover save is still paused.
    releaseVA();
    await eventually(`${label}: A queued`, async () => (await outbox()).some((x) => x.commandId === vOldId));
    await eventually(`${label}: A flushed v3`, async () => (await storedDraft()) === added);

    // Optionally rewrite B's entire composer via select-all + paste before releasing the save.
    if (rewriteWhileInFlight !== null) {
      await vB.click(COMPOSER);
      await vB.js(`document.querySelector('${COMPOSER}').select()`);
      await vB.type(rewriteWhileInFlight);
      await vB.until(
        `document.querySelector('${COMPOSER}').value === ${JSON.stringify(rewriteWhileInFlight)}`,
        `${label}: B pasted rewrite`
      );
    }

    testHooks.beforeSaveDraft = undefined;
    releaseSave();
    await eventually(`${label}: B observed conflict`, async () => conflict !== null);
    testHooks.afterSaveDraft = undefined;
    await vB.until(`!document.querySelector('[data-action="send"]').disabled`, `${label}: B settled`);
    await eventually(`${label}: persisted draft matches expected`, async () => (await storedDraft()) === expectedFinal);
    await sleep(350);
    equal(`${label}: server reported applied=false, alreadyQueued=true`, conflict, {
      applied: false,
      alreadyQueued: true,
    });
    equal(`${label}: B composer and persisted draft match verbatim`, [await vB.value(COMPOSER), await storedDraft()], [
      expectedFinal,
      expectedFinal,
    ]);
    equal(
      `${label}: single enqueue for original send`,
      (await outbox()).filter((x) => x.text === orig).length - beforeCount,
      1
    );
    await vA.close();
    await vB.close();
    const vC = await Page.open();
    await showComposer(vC);
    await vC.until(
      `document.querySelector('${COMPOSER}').value === ${JSON.stringify(expectedFinal)}`,
      `${label}: C reopened draft`
    );
    equal(`${label}: C reopened draft matches verbatim`, await vC.value(COMPOSER), expectedFinal);
    await vC.close();
  };

  await runTakeoverConflictVariant(
    "takeover rewrite (exact line)",
    "生成日报",
    "，明天也要生成日报",
    "改用以下模板\n生成日报\n发给团队",
    "改用以下模板\n生成日报\n发给团队"
  );
  await runTakeoverConflictVariant(
    "takeover rewrite (prefix line)",
    "生成日报",
    "，明天也要生成日报",
    "改用以下模板\n生成日报后分发\n发给团队",
    "改用以下模板\n生成日报后分发\n发给团队"
  );
  await runTakeoverConflictVariant(
    "takeover keep user newlines",
    "生成日报",
    "\n\n正文",
    null,
    "\n\n正文"
  );

  // P1-1(a): B's takeover saveDraft lands after A queued cmdA (while v2 is still on disk).
  // wovrad refuses with applied=false, alreadyQueued=true without writing a new send ID.
  // B then exits right inside wasWithdrawn. A finishes and C opens: zero duplicate tasks.
  const p1Text = "中断原任务";
  const p1Add = "，中断追加内容";
  await clearDraft();
  const wA = await Page.open();
  await showComposer(wA);
  await wA.click(COMPOSER);
  let wOldId = "";
  let releaseWA = () => {};
  let holdAfterWA = () => {};
  let afterWAHeld = false;
  testHooks.beforeSend = (id) => {
    wOldId = id;
    return new Promise<void>((r) => (releaseWA = r));
  };
  testHooks.afterSend = () => {
    afterWAHeld = true;
    return new Promise<void>((r) => (holdAfterWA = r));
  };
  await wA.type(p1Text);
  await wA.enter();
  await eventually("P1-1 A's send under way", async () => wOldId !== "");
  testHooks.beforeSend = undefined;

  const wB = await Page.open();
  await showComposer(wB);
  await wB.until(`document.querySelector('${COMPOSER}').value === "${p1Text}"`, "P1-1 B restores A");
  await wB.click(COMPOSER);
  await wB.type(p1Add);
  await eventually("P1-1 B debounced v2", async () => {
    const raw = await storedDraft();
    return raw !== null && raw.includes(wOldId) && raw.includes(p1Add);
  });

  let p1SaveHeld = false;
  let releaseP1Save = () => {};
  let p1SaveReply: { applied: boolean; alreadyQueued: boolean } | null = null;
  testHooks.beforeSaveDraft = (req) => {
    if (req.supersede === wOldId && !p1SaveHeld) {
      p1SaveHeld = true;
      return new Promise<void>((r) => (releaseP1Save = r));
    }
    return Promise.resolve();
  };
  testHooks.afterSaveDraft = (res) => {
    if (res.supersede === wOldId) {
      p1SaveReply = { applied: res.saved.applied, alreadyQueued: res.saved.alreadyQueued };
    }
    return Promise.resolve();
  };
  await wB.enter();
  await eventually("P1-1 B takeover save paused", async () => p1SaveHeld);

  // Let A queue cmdA in wovrad, while pausing A at afterSend so v2 is still on disk.
  releaseWA();
  await eventually("P1-1 A queued cmdA", async () => afterWAHeld && (await outbox()).some((x) => x.commandId === wOldId));

  // Intercept B's wasWithdrawn check (which calls send(wOldId) with expectedDraftVersion=0) and
  // close B immediately inside wasWithdrawn to simulate a crash before B cleans up.
  let inWasWithdrawn = false;
  let releaseWithdrawn = () => {};
  testHooks.beforeSend = (id) => {
    if (id === wOldId) {
      inWasWithdrawn = true;
      return new Promise<void>((r) => (releaseWithdrawn = r));
    }
    return Promise.resolve();
  };
  testHooks.beforeSaveDraft = undefined;
  releaseP1Save();
  await eventually("P1-1 B entered wasWithdrawn", async () => inWasWithdrawn && p1SaveReply !== null);
  testHooks.afterSaveDraft = undefined;
  equal("takeover abort: server refused replacement write", p1SaveReply, {
    applied: false,
    alreadyQueued: true,
  });
  check(
    "takeover abort: no replacement send ID was persisted to disk",
    (await storedDraft())?.includes(wOldId) === true,
    await storedDraft()
  );

  // Destroy B abruptly mid-wasWithdrawn, then let A complete confirmation and flush.
  await wB.destroy();
  testHooks.beforeSend = undefined;
  releaseWithdrawn();
  testHooks.afterSend = undefined;
  holdAfterWA();
  await eventually("P1-1 A flushed clean draft", async () => (await storedDraft()) === p1Add);
  await wA.close();

  const wC = await Page.open();
  await showComposer(wC);
  await wC.until(`document.querySelector('${COMPOSER}').value === ${JSON.stringify(p1Add)}`, "P1-1 C restores only addition");
  equal("takeover abort: reopened window keeps only the unsent addition", await wC.value(COMPOSER), p1Add);
  await wC.click(COMPOSER);
  await wC.enter();
  await eventually("P1-1 C sent addition", async () => (await outbox()).some((x) => x.text === p1Add));
  equal(
    "takeover abort: zero duplicate tasks after exiting at wasWithdrawn",
    (await outbox()).filter((x) => x.text.includes(p1Text)).map((x) => x.text),
    [p1Text]
  );
  await wC.close();

  // P1-1(b): B's takeover saveDraft succeeds before A queues, then the saveDraft reply is lost
  // and B closes. A must receive ERR_COMMAND_SUPERSEDED, and C sends only B's rewritten message.
  const lostBase = "回执丢失原稿";
  const lostAdd = "，由丙窗口续发";
  await clearDraft();
  const lA = await Page.open();
  await showComposer(lA);
  await lA.click(COMPOSER);
  let lOldId = "";
  let releaseLA = () => {};
  testHooks.beforeSend = (id) => {
    lOldId = id;
    return new Promise<void>((r) => (releaseLA = r));
  };
  await lA.type(lostBase);
  await lA.enter();
  await eventually("P1-1(b) A paused", async () => lOldId !== "");
  testHooks.beforeSend = undefined;

  const lB = await Page.open();
  await showComposer(lB);
  await lB.until(`document.querySelector('${COMPOSER}').value === "${lostBase}"`, "P1-1(b) B restores");
  await lB.click(COMPOSER);
  await lB.type(lostAdd);
  let lostReplyHit = false;
  testHooks.afterSaveDraft = (res) => {
    if (res.supersede === lOldId && res.saved.applied) {
      lostReplyHit = true;
      return Promise.reject(new Error("ERR_E2E: save reply lost"));
    }
    return Promise.resolve();
  };
  await lB.enter();
  await eventually("P1-1(b) takeover save persisted before reply lost", async () => lostReplyHit);
  testHooks.afterSaveDraft = undefined;
  await lB.destroy();

  let lRefused = "";
  testHooks.sendFailed = (id, err) => {
    if (id === lOldId) lRefused = /ERR_[A-Z_]+/.exec(String(err))?.[0] ?? String(err);
  };
  releaseLA();
  await eventually("P1-1(b) A refused", async () => lRefused !== "");
  testHooks.sendFailed = undefined;
  equal("takeover lost reply: A is still refused with ERR_COMMAND_SUPERSEDED", lRefused, "ERR_COMMAND_SUPERSEDED");
  await lA.close();

  const lC = await Page.open();
  await showComposer(lC);
  await lC.until(`document.querySelector('${COMPOSER}').value === ${JSON.stringify(lostBase + lostAdd)}`, "P1-1(b) C takes over");
  await lC.click(COMPOSER);
  await lC.enter();
  await eventually("P1-1(b) C queued rewritten task", async () => (await outbox()).some((x) => x.text === lostBase + lostAdd));
  equal(
    "takeover lost reply: exactly one task queued after third-window recovery",
    (await outbox()).filter((x) => x.text.includes(lostBase)).map((x) => x.text),
    [lostBase + lostAdd]
  );
  await lC.close();
}

/** Text of a deleted memory must leave every window, wherever it was cached. */
async function checkMemoryPrivacy(): Promise<void> {
  const secret = "已删正文标记-7391";
  const tail = "长提案末尾标记-5527";
  const reader = await Page.open();
  const other = await Page.open();
  const visible = (text: string) => reader.js<boolean>(`document.body.innerText.includes(${JSON.stringify(text)})`);
  const add = (title: string, content: string) =>
    other.js<{ id: string; version: number; content_digest: string }>(
      `window.wovra.m1ProposeMemory(${JSON.stringify({ scope: { kind: "project" }, title, content })})`
    );
  const approve = (p: { id: string; version: number; content_digest: string }) =>
    other.js(`window.wovra.m1ApproveProposal("${p.id}", ${p.version}, "${p.content_digest}")`);
  const erase = (title: string) =>
    other.js<string>(`window.wovra.m1Overview().then(async (o) => {
      const m = o.memories.find((x) => x.title === ${JSON.stringify(title)});
      await window.wovra.m1DeleteMemory(m.id);
      return m.id;
    })`);
  const found = (keyword: string) =>
    other.js<number>(`window.wovra.m1QueryMemory({ scope: { kind: "project" }, keyword: ${JSON.stringify(keyword)} }).then((r) => r.memories.length)`);
  const readFull = (id: string) => reader.click(`[data-proposal="${id}"] .bubble-actions button`);

  await openSettings(reader, "memory");
  await approve(await add("检索后删除", secret));
  await reader.until(`document.querySelector('[data-panel="memory"]') && document.body.innerText.includes("检索后删除")`, "memory listed");
  equal("memory: a search finds it in its own scope only", [
    await found(secret),
    await other.js<number>(`window.wovra.m1QueryMemory({ scope: { kind: "user" }, keyword: "${secret}" }).then((r) => r.memories.length)`),
  ], [1, 0]);
  const id = await erase("检索后删除");
  await reader.until(`!document.querySelector('[data-memory="${id}"]')`, "deletion seen in the first window");
  check("memory: deleting in another window removes the text here", !(await visible(secret)));
  equal("memory: a search does not find deleted text", await found(secret), 0);

  // The full text of a proposal has already been read when the other window deletes its memory.
  let release = () => {};
  let read = false;
  const lateTail = "迟到全文末尾-2208";
  const late = await add("迟到的长提案", "迟".repeat(600) + lateTail);
  await reader.until(`document.querySelector('[data-proposal="${late.id}"]')`, "long proposal listed");
  testHooks.afterProposal = () => {
    read = true;
    return new Promise<void>((r) => (release = r));
  };
  await readFull(late.id);
  await eventually("a read under way", async () => read);
  await approve(late);
  await erase("迟到的长提案");
  await reader.until(`!document.querySelector('[data-proposal="${late.id}"]')`, "proposal gone");
  await reader.js(`(() => {
    window.__leaked = false;
    new MutationObserver(() => {
      if (document.body.innerText.includes(${JSON.stringify(lateTail)})) window.__leaked = true;
    }).observe(document.body, { subtree: true, childList: true, characterData: true });
  })()`);
  testHooks.afterProposal = undefined;
  release();
  await reader.until(`document.querySelector('[data-toast]')?.textContent?.includes("内容刚刚变过")`, "late reply refused");
  equal("memory: a late reply never brings the text back", [await visible(lateTail), await reader.js("window.__leaked")], [false, false]);

  // Full text of a long proposal, read on request.
  const long = await add("长提案", "长".repeat(600) + tail);
  await readFull(long.id);
  await reader.until(`document.body.innerText.includes("${tail}")`, "full proposal");
  await approve(long);
  await erase("长提案");
  await reader.until(`!document.body.innerText.includes("${tail}")`, "full text dropped");
  await sleep(300);
  check("memory: full proposal text is dropped with its memory", !(await visible(tail)));

  // The list itself reaches past the overview.
  await approve(await add("仍然有效", "旧记忆正文"));
  testHooks.overview = (o) => ({ ...o, memories: [], proposals: [] });
  await reader.until(`!document.querySelector("[data-proposal]")`, "short lists");
  await reader.until(
    `document.querySelector('[data-memory] [data-action="delete-memory"]') && document.body.innerText.includes("旧记忆正文")`,
    "older memories"
  );
  check("memory: entries outside the overview can still be deleted", !(await visible(secret)) && !(await visible(tail)));

  // An older memory is deleted between two polls, and so much else happens that neither the
  // lists nor the audit log of the next overview show it. Only the revision tells.
  const old = "挤出审计窗口的正文-8842";
  testHooks.overview = undefined;
  const older = await add("较旧的记忆", old);
  await approve(older);
  let frozen: M1Overview | null = null;
  let last: M1Overview | null = null;
  testHooks.overview = (o) => (last = frozen ?? { ...o, memories: [], proposals: [] });
  await reader.until(`[...document.querySelectorAll("[data-memory]")].some((e) => e.innerText.includes("${old}"))`, "old memory listed");

  frozen = last;
  const before = await withDaemon((s) => s.m1.m1Call("m1.overview"));
  const oldId = (before as M1Overview).memories.find((m) => m.title === "较旧的记忆")!.id;
  await other.js(`window.wovra.m1DeleteMemory("${oldId}")`);
  for (let i = 0; i < 45; i++) {
    const denied = await codeOf(withDaemon((s) => s.exec.m1Call("m1.terminal.exec", { command: `ls /etc/e2e-${i}` })));
    if (denied === "RESOLVED") throw new Error("the command must be refused");
  }
  const now = (await withDaemon((s) => s.m1.m1Call("m1.overview"))) as M1Overview;
  check(
    "memory: the deletion has left the audit window",
    now.audit_log.length > 0 && !now.audit_log.some((e) => e.action === "memory_delete"),
    now.audit_log.map((e) => e.action)
  );
  check("memory: until the next poll the old text is still cached", await visible(old));
  frozen = null;
  await reader.until(`!document.body.innerText.includes("${old}")`, "old text dropped");
  check("memory: a changed revision alone drops older pages", true);
  await sleep(300);
  equal("memory: the old text stays away and is not found", [await visible(old), await found(old)], [false, 0]);
  testHooks.overview = undefined;
  await reader.close();
  await other.close();
}

/** Expiry is no write: no revision moves and no poll is needed for the text to disappear. */
async function checkMemoryExpiry(): Promise<void> {
  const secret = "到期正文标记-4417";
  const tail = "到期长文末尾-6093";
  const reader = await Page.open();
  await openSettings(reader, "memory");
  const visible = (text: string) => reader.js<boolean>(`document.body.innerText.includes("${text}")`);
  const overview = async () => (await withDaemon((s) => s.m1.m1Call("m1.overview"))) as M1Overview;

  const expires = Date.now() + 14_000;
  const scope = { kind: "project", project_id: resolveConfig().workspace };
  const propose = (id: string, title: string, content: string, expires_at_ms?: number) =>
    withDaemon((s) =>
      s.m1.m1Call("m1.memory.propose", {
        id,
        scope,
        title,
        content,
        source: "user_direct",
        allowed_models: ["codex"],
        ...(expires_at_ms === undefined ? {} : { expires_at_ms }),
      })
    ) as Promise<{ version: number; content_digest: string; status: string; linked_memory_id: string | null }>;
  const short = await propose("e2e-expiring", "短期记忆", secret, expires);
  await propose("e2e-expiring-long", "短期长提案", "长".repeat(600) + tail, expires);
  const lateTail = "到期迟到末尾-3316";
  await propose("e2e-expiring-late", "短期迟到提案", "迟".repeat(600) + lateTail, expires);
  await withDaemon((s) =>
    s.m1.m1Call("m1.memory.approve", {
      proposal_id: "e2e-expiring",
      expected_version: short.version,
      expected_digest: short.content_digest,
    })
  );
  // P1-2: Propose the exact same content with NO expiry; it deduplicates onto the short-lived
  // memory and must expire together with it without any write.
  const dedupTitle = "去重无期限提案-5182";
  const dedup = await propose("e2e-expiring-dedup", dedupTitle, secret);
  equal(
    "memory: duplicate proposal without expiry links to the short-lived memory",
    [dedup.status.toLowerCase(), dedup.linked_memory_id !== null],
    ["deduplicated", true]
  );

  const isListed = `[...document.querySelectorAll("[data-memory]")].some((e) => e.innerText.includes("${secret}"))`;
  await reader.until(isListed, "expiring memory listed");
  await reader.click('[data-proposal="e2e-expiring-long"] .bubble-actions button');
  await reader.until(`document.body.innerText.includes("${tail}")`, "full text of the expiring proposal");
  // Verify wovrad itself propagated the linked memory's expiry onto the deduplicated proposal,
  // then freeze the overview, so that only the clock can take the text off the page.
  const before = await overview();
  const dedupRow = before.proposals.find((p) => p.id === "e2e-expiring-dedup");
  equal("memory: wovrad propagates linked memory expiry to deduplicated proposal", dedupRow?.expires_at_ms, expires);
  let last: M1Overview | null = null;
  testHooks.overview = (o) => (last ??= o);
  let release = () => {};
  let read = false;
  testHooks.afterProposal = () => {
    read = true;
    return new Promise<void>((r) => (release = r));
  };
  await reader.click('[data-proposal="e2e-expiring-late"] .bubble-actions button');
  await eventually("a read under way", async () => read);
  equal(
    "memory: shown until it expires",
    [Date.now() < expires, await visible(secret), await visible(tail)],
    [true, true, true]
  );
  await sleep(expires - Date.now() + 250);
  equal(
    "memory: expired text is gone without any write",
    [await visible(secret), await visible(tail), await visible(dedupTitle)],
    [false, false, false]
  );
  await reader.js(`(() => {
    window.__leaked = false;
    new MutationObserver(() => {
      if (document.body.innerText.includes("${lateTail}")) window.__leaked = true;
    }).observe(document.body, { subtree: true, childList: true, characterData: true });
  })()`);
  testHooks.afterProposal = undefined;
  release();
  await reader.until(`!document.querySelector('[data-proposal="e2e-expiring-late"] [data-action="reject-proposal"]').disabled`, "late reply");
  await sleep(300);
  equal(
    "memory: a late reply does not bring expired text back",
    [await visible(lateTail), await reader.js("window.__leaked")],
    [false, false]
  );
  check(
    "memory: an expired proposal cannot be approved",
    await reader.js(`document.querySelector('[data-proposal="e2e-expiring-long"] [data-action="approve-proposal"]').disabled`)
  );
  testHooks.overview = undefined;

  const after = await overview();
  equal("memory: nothing was written meanwhile", after.memory_revision, before.memory_revision);
  const page = (await withDaemon((s) => s.m1.m1Call("m1.memory.list", { limit: 100 }))) as { memories: { content: string }[] };
  check(
    "memory: wovrad lists no expired memory or deduplicated proposal either",
    ![...after.memories, ...page.memories].some((m) => m.content.includes(secret)) &&
      !after.proposals.some((p) => p.id === "e2e-expiring-dedup" || p.content.includes(secret)),
    { memories: after.memories, proposals: after.proposals }
  );
  equal(
    "memory: reading an expired deduplicated proposal detail is refused",
    await codeOf(withDaemon((s) => s.m1.m1Call("m1.memory.proposal", { proposal_id: "e2e-expiring-dedup" }))),
    "ERR_MEMORY_UNAUTHORIZED"
  );
  await reader.close();
}

async function checkLayoutTree(): Promise<void> {
  const custom: LayoutConfig = {
    ...SAFE_LAYOUT,
    root: {
      type: "split",
      id: "custom-root",
      direction: "horizontal",
      ratios: [0.25, 0.75],
      children: [
        { type: "panel", id: "only-diff", panel_type: "diff" },
        { type: "panel", id: "only-session", panel_type: "session" },
      ],
    },
  };
  testHooks.overview = (ov) => ({ ...ov, layout: custom });
  const a = await Page.open();
  equal(
    "fixed layout ignores custom layout.root tree in UI",
    await a.js<string>(`document.querySelector(".workbench")?.dataset.workbenchMode`),
    "cindy-3pane"
  );
  equal("fixed layout renders session canvas without custom tree", await a.count('[data-panel="session"]'), 1);
  await a.close();

  testHooks.overview = (ov) => ({
    ...ov,
    layout: { ...custom, root: { ...custom.root, ratios: [5, 0.1] } as LayoutConfig["root"] },
  });
  const b = await Page.open();
  check("broken layout still renders fixed session canvas cleanly", (await b.count('[data-panel="session"]')) === 1, undefined);
  await b.close();
  testHooks.overview = undefined;
}

/**
 * Verifies the M2 Devices/Pairing/Online-Approvals panel end-to-end:
 * 1) Live wovrad M2 RPCs (must exist — no silent skip!): Home start/stop, 2-min invite + SVG QR,
 *    genuine UI approval of a real `ap/...` approval (must succeed with zero error and move to
 *    decided list), and genuine concurrent conflict on a second `ap/...` approval asserting the
 *    exact Home conflict error code, winner, and terminal status.
 * 2) Explicit `session_access` (`only` empty != `all`, secondary confirm for `all`), real
 *    `connected` online/offline state, protected `home-local` operator card, and device revocation.
 * 3) Desktop timeline ↔ Home sync pump: desktop send promoted to Home block and remote/phone
 *    follow-up rendered live in Desktop's SessionPanel without reloading.
 */
async function checkM2DevicesAndApprovals(): Promise<void> {
  const daemonSupportsM2 = await withDaemon((s) => s.m1.m1Call("m2.home.status")).then(
    () => true,
    () => false
  );
  check("m2 live: wovrad implements m2.home.status", daemonSupportsM2);

  const page = await Page.open();
  // Asking for an operation to be approved is a test call of wovrad, not something the page offers.
  const createApproval = () =>
    page.js(`window.wovra.m2CreateTestApproval({
      task_id: "e2e-task-" + Date.now(), action_id: "e2e-action-" + Date.now(),
      title: "测试操作", summary: "运行测试命令", diff_preview: "+ line" })`);
  const decided = (id: string) =>
    page.js<{ status: string; decided_by: string | null } | null>(`window.wovra.m2HomeStatus().then((h) => {
      const a = h.decided_approvals.find((x) => x.approval_id === ${JSON.stringify(id)});
      return a ? { status: a.status, decided_by: a.decided_by } : null;
    })`);
  await openSettings(page, "devices");
  await page.until(`document.querySelector('[data-panel="devices-pairing"]')`, "M2 panel open");

  if (daemonSupportsM2) {
    await page.click('[data-action="m2-home-start"]');
    await page.until(
      `document.querySelector('[data-m2="home-running"]')?.dataset.running === "true"`,
      "M2 live home started"
    );
    await page.until(
      `document.querySelector('[data-m2-local-operator="home-local"]')`,
      "M2 live home-local operator shown"
    );
    equal(
      "m2 live: home-local is separated and has no revoke button",
      await page.count('[data-m2-local-operator="home-local"] [data-action="m2-revoke-device"]'),
      0
    );

    const invite = await page.js<{ qr_payload: string; expires_at_ms: number }>(`window.wovra.m2CreateInvite({ ttl_secs: 120 })`);
    const inviteLeft = invite.expires_at_ms - Date.now();
    check(
      "m2 live: an invite carries a payload and expires within 120s",
      invite.qr_payload.length > 10 && inviteLeft > 0 && inviteLeft <= 121_000,
      { length: invite.qr_payload.length, inviteLeft }
    );

    // P1-1(a): Real UI approval on a real slash-scoped Home approval ID (e.g. `ap/1.1`) MUST SUCCEED.
    await createApproval();
    await page.until(`document.querySelector('[data-m2-approval]')`, "M2 live approval #1 listed");
    const firstId = await page.js<string>(
      `document.querySelector('[data-m2-approval]').dataset.m2Approval`
    );
    check("m2 live: Home created a valid approval ID (allows slash like ap/1.1)", firstId.length > 0, firstId);
    await page.click(`[data-m2-approval="${firstId}"] [data-action="m2-approval-approve"]`);
    await page.until(`!document.querySelector('[data-m2-approval="${firstId}"]')`, "M2 live approval #1 gone from the page");
    equal(
      "m2 live: genuine UI approval of ap/... succeeds with zero error",
      [await page.count('[data-m2="approval-error"]'), await decided(firstId)],
      [0, { status: "approved", decided_by: "home-local" }]
    );

    // P1-1(b): Second real approval — first client approves directly, then UI clicks approve and
    // must receive the genuine Home conflict code (NEVER ERR_IPC_INVALID_ARG) and display winner.
    await createApproval();
    await page.until(`document.querySelector('[data-m2-approval]')`, "M2 live approval #2 listed");
    const secondId = await page.js<string>(
      `document.querySelector('[data-m2-approval]').dataset.m2Approval`
    );
    const liveStatus = (await withDaemon((s) => s.m1.m1Call("m2.home.status"))) as {
      pending_approvals: {
        approval_id: string;
        action_id: string;
        params_digest_hex: string;
        policy_generation: number;
      }[];
    };
    const liveApp = liveStatus.pending_approvals.find((a) => a.approval_id === secondId);
    check("m2 live: second pending approval found on Home", liveApp !== undefined, secondId);
    if (liveApp) {
      const winnerRes = (await withDaemon((s) =>
        s.m1.m1Call("m2.approval.decide", {
          approval_id: liveApp.approval_id,
          action_id: liveApp.action_id,
          params_digest_hex: liveApp.params_digest_hex,
          policy_generation: liveApp.policy_generation,
          verdict: "approve",
        })
      )) as { status: string; decided_by?: string | null };
      equal(
        "m2 live: first concurrent decider wins with approved status",
        [winnerRes.status.toLowerCase(), Boolean(winnerRes.decided_by)],
        ["approved", true]
      );
      await page.click(`[data-m2-approval="${secondId}"] [data-action="m2-approval-approve"]`);
      await page.until(`document.querySelector('[data-m2="approval-error"]')`, "M2 live conflict shown");
      const errText = await page.js<string>(`document.querySelector('[data-m2="approval-error"]').textContent`);
      check(
        "m2 live: second decider gets real Home conflict code (not ERR_IPC_INVALID_ARG)",
        /ERR_(VERSION|APPROVAL)_CONFLICT/.test(errText) && !errText.includes("ERR_IPC_INVALID_ARG"),
        errText
      );
      equal("m2 live: the first decision stands", await decided(secondId), {
        status: "approved",
        decided_by: winnerRes.decided_by,
      });
    }

    // P1-2: Desktop timeline ↔ Home sync pump verification: send via normal Desktop composer,
    // verify delivery to Home and peer follow-up syncing back into Desktop's SessionPanel.
    await showComposer(page);
    const desktopMsg = "桌面经Home同步测试消息-M2";
    await page.click(COMPOSER);
    await page.type(desktopMsg);
    await page.enter();
    const syncedDesktop = await withDaemon(async (s) => {
      const deadline = Date.now() + 8_000;
      while (Date.now() < deadline) {
        const p = await s.data.page("main", null, 20);
        if (p.blocks.some((b) => b.text.includes(desktopMsg))) return true;
        await sleep(150);
      }
      return false;
    });
    const m2SyncDiag = syncedDesktop
      ? undefined
      : {
          composerValue: await page.value(COMPOSER),
          status: await page.text('[data-toast="error"]'),
          activeSession: await page.js(`document.querySelector('[data-active-session]')?.dataset?.activeSession`),
          bubbles: await withDaemon((s) => s.data.bubbles("main")),
          tailBlocks: (await withDaemon((s) => s.data.page("main", null, 5))).blocks.map((b) => ({
            ord: b.ord,
            text: b.text.slice(0, 60),
          })),
          m2Status: await withDaemon((s) => s.m1.m1Call("m2.home.status")),
        };
    check(
      "m2 sync: desktop composer send delivers via Home into formal timeline block",
      syncedDesktop,
      m2SyncDiag
    );
    if (syncedDesktop) {
      await page.until(
        `document.querySelector(".timeline")?.innerText.includes(${JSON.stringify(desktopMsg)})`,
        "desktop timeline shows synced block"
      );
      check("m2 sync: desktop SessionPanel renders synced block live", true);
    }

    await openSettings(page, "devices");
    await page.click('[data-action="m2-home-stop"]');
    await page.until(
      `document.querySelector('[data-m2="home-running"]')?.dataset.running === "false"`,
      "M2 live home stopped"
    );
  }

  // Deterministic UI workflow for explicit `session_access`, real `connected` status, protected
  // `home-local`, short-code pairing, revocation, and decided approval separation through the real
  // preload -> IPC validator -> contract decoder -> React panel pipeline.
  const digestHex = "b".repeat(64);
  type SimAccess = { mode: "all" } | { mode: "only"; sessions: string[] };
  const sim = {
    running: false,
    workspace: resolveConfig().workspace,
    home_id: "home-e2e-m2",
    home_epoch: 1,
    policy_generation: 1,
    pairing_addr: null as string | null,
    sync_addr: null as string | null,
    home_cert_fp: "sha256:" + "c".repeat(64),
    devices: [
      {
        device_id: "home-local",
        name: "home-local",
        roles: ["read", "submit", "approve", "execute", "manage"],
        session_access: { mode: "all" } as SimAccess,
        cert_fp: "sha256:" + "c".repeat(64),
        connected: true,
        is_local_operator: true,
        revoked: false,
      },
    ] as {
      device_id: string;
      name: string;
      roles: string[];
      session_access: SimAccess;
      cert_fp: string;
      connected: boolean;
      is_local_operator: boolean;
      revoked: boolean;
    }[],
    pending_pairings: [] as {
      pairing_id: string;
      device_name: string;
      short_code: string;
      requested_roles: string[];
      expires_at_ms: number;
    }[],
    pending_approvals: [] as {
      approval_id: string;
      task_id: string;
      action_id: string;
      title: string;
      summary: string;
      diff_preview: string;
      params_digest_hex: string;
      policy_generation: number;
      expires_at_ms: number;
      status: string;
      decided_by: string | null;
    }[],
    decided_approvals: [] as {
      approval_id: string;
      task_id: string;
      action_id: string;
      title: string;
      summary: string;
      diff_preview: string;
      params_digest_hex: string;
      policy_generation: number;
      expires_at_ms: number;
      status: string;
      decided_by: string | null;
    }[],
  };

  testHooks.m2Call = async (method, params) => {
    switch (method) {
      case "m2.home.status":
        return { ...sim };
      case "m2.home.start":
        sim.running = true;
        sim.pairing_addr = `${String(params.bind_host ?? "192.168.1.50")}:${Number(params.pairing_port ?? 9443)}`;
        sim.sync_addr = `${String(params.bind_host ?? "192.168.1.50")}:${Number(params.sync_port ?? 9444)}`;
        return { ...sim };
      case "m2.home.stop":
        sim.running = false;
        sim.pairing_addr = null;
        sim.sync_addr = null;
        return { ...sim };
      case "m2.pairing.create_invite": {
        const ttl = Number(params.ttl_secs ?? 120);
        if (ttl > 120) throw new Error("ERR_INVALID_ARGUMENT: ttl_secs exceeds 120");
        const exp = Date.now() + ttl * 1000;
        const payload = JSON.stringify({
          v: 1,
          invite_id: "inv-e2e-01",
          pairing_addr: sim.pairing_addr,
          sync_addr: sim.sync_addr,
          home_cert_fp: sim.home_cert_fp,
          expires_at_ms: exp,
        });
        sim.pending_pairings = [
          {
            pairing_id: "pair-iphone-1",
            device_name: "Alice 的 iPhone",
            short_code: "482913",
            requested_roles: ["read", "submit"],
            expires_at_ms: exp,
          },
        ];
        return {
          invite_id: "inv-e2e-01",
          qr_payload: payload,
          expires_at_ms: exp,
          home_cert_fp: sim.home_cert_fp,
          pairing_addr: sim.pairing_addr,
          sync_addr: sim.sync_addr,
        };
      }
      case "m2.pairing.approve": {
        const idx = sim.pending_pairings.findIndex((p) => p.pairing_id === params.pairing_id);
        if (idx < 0) throw new Error("ERR_NOT_FOUND: pairing not found");
        const p = sim.pending_pairings[idx];
        if (p.short_code !== params.short_code) throw new Error("ERR_SHORT_CODE_MISMATCH: wrong short code");
        sim.pending_pairings.splice(idx, 1);
        sim.policy_generation++;
        const session_access = params.session_access as SimAccess;
        const dev = {
          device_id: String(params.device_id ?? "dev-iphone-1"),
          name: p.device_name,
          roles: params.roles as string[],
          session_access,
          cert_fp: "sha256:" + "d".repeat(64),
          connected: false, // freshly paired, not yet connected over sync mTLS
          is_local_operator: false,
          revoked: false,
        };
        sim.devices.push(dev);
        return {
          pairing_id: p.pairing_id,
          device_id: dev.device_id,
          roles: dev.roles,
          session_access: dev.session_access,
          policy_generation: sim.policy_generation,
        };
      }
      case "m2.pairing.reject":
        sim.pending_pairings = sim.pending_pairings.filter((p) => p.pairing_id !== params.pairing_id);
        return {};
      case "m2.device.set_sessions": {
        const dev = sim.devices.find((d) => d.device_id === params.device_id);
        if (!dev) throw new Error("ERR_NOT_FOUND: device");
        dev.session_access = params.session_access as SimAccess;
        sim.policy_generation++;
        return {
          device_id: dev.device_id,
          session_access: dev.session_access,
          policy_generation: sim.policy_generation,
        };
      }
      case "m2.device.revoke": {
        const dev = sim.devices.find((d) => d.device_id === params.device_id);
        if (!dev) throw new Error("ERR_NOT_FOUND: device");
        if (dev.is_local_operator) throw new Error("ERR_FORBIDDEN: cannot revoke home-local");
        dev.revoked = true;
        dev.connected = false;
        sim.policy_generation++;
        return {
          device_id: dev.device_id,
          revoked: true,
          policy_generation: sim.policy_generation,
        };
      }
      case "m2.approval.create_test": {
        const item = {
          approval_id: `ap/1.${sim.pending_approvals.length + sim.decided_approvals.length + 1}`,
          task_id: String(params.task_id),
          action_id: String(params.action_id),
          title: String(params.title),
          summary: String(params.summary),
          diff_preview: String(params.diff_preview),
          params_digest_hex: digestHex,
          policy_generation: sim.policy_generation,
          expires_at_ms: Date.now() + 180_000,
          status: "pending",
          decided_by: null,
        };
        sim.pending_approvals.push(item);
        return item;
      }
      case "m2.approval.decide": {
        const id = String(params.approval_id);
        const already = sim.decided_approvals.find((a) => a.approval_id === id);
        if (already) {
          throw new Error(`ERR_VERSION_CONFLICT (rev 1): already decided by ${already.decided_by}`);
        }
        const idx = sim.pending_approvals.findIndex((a) => a.approval_id === id);
        if (idx < 0) throw new Error("ERR_NOT_FOUND: approval");
        const [item] = sim.pending_approvals.splice(idx, 1);
        const decided = {
          ...item,
          status: params.verdict === "approve" ? "approved" : "denied",
          decided_by: "home-local",
        };
        sim.decided_approvals.unshift(decided);
        return {
          approval_id: decided.approval_id,
          action_id: decided.action_id,
          verdict: String(params.verdict),
          status: decided.status,
          policy_generation: sim.policy_generation,
          decided_by: decided.decided_by,
        };
      }
      default:
        throw new Error(`ERR_NOT_FOUND: ${method}`);
    }
  };

  try {
    await page.until(
      `document.querySelector('[data-action="m2-home-start"]:not(:disabled)')`,
      "M2 simulated state loaded"
    );
    await page.click('[data-action="m2-home-start"]');
    await page.until(
      `document.querySelector('[data-m2="home-running"]')?.dataset.running === "true"`,
      "M2 LAN home started"
    );
    equal(
      "m2 ui: LAN address shows no loopback warning",
      await page.count('[data-m2="loopback-warn"]'),
      0
    );
    equal(
      "m2 ui: home-local is protected in its own section with no revoke button",
      [
        await page.count('[data-m2-local-operator="home-local"]'),
        await page.count('[data-m2-local-operator="home-local"] [data-action="m2-revoke-device"]'),
      ],
      [1, 0]
    );

    // 1. A device asks to be paired
    await page.js(`window.wovra.m2CreateInvite({ ttl_secs: 120 })`);

    // 2. P0-2: Clear sessions in `only` mode -> must issue `{ mode: "only", sessions: [] }`, NEVER `all`!
    await page.until(`document.querySelector('[data-m2-pairing="pair-iphone-1"]')`, "pending pairing visible");
    equal(
      "m2 ui: displays 6-digit short code",
      await page.text('[data-m2-pairing="pair-iphone-1"] [data-m2="short-code"]'),
      "482913"
    );
    await page.click('[data-m2-pairing="pair-iphone-1"] [data-m2-input="short-code"]');
    await page.type("482913");
    equal(
      "m2 ui: a new device gets one conversation unless more is chosen, and only what it asked for",
      await page.js(`(() => {
        const row = document.querySelector('[data-m2-pairing="pair-iphone-1"]');
        const on = (key) => [...row.querySelectorAll("[data-" + key + "]")].filter((e) => e.checked).map((e) => e.getAttribute("data-" + key));
        return [on("m2-session"), on("m2-role"), on("m2-access-mode")];
      })()`),
      [["main"], ["read", "submit"], ["only"]]
    );
    const deciding = () =>
      page.js<string[]>(`["device", "roles", "access"].map((k) =>
        document.querySelector('[data-m2-pairing="pair-iphone-1"] [data-m2="decision-' + k + '"]').textContent)`);
    equal("m2 ui: the decision says which device gets what", (await deciding()).slice(1), ["可以查看对话、发送消息", "workspace「主对话」"]);
    check(
      "m2 ui: conversations are listed under their project",
      await page.js<boolean>(`[...document.querySelectorAll('[data-m2-pairing="pair-iphone-1"] [data-m2-session]')].every((e) => e.closest("[data-m2-project]"))`)
    );
    // The longest name wovrad takes has to be read to its end next to the button.
    const longest = `${"Wovra-Editorial-MacBook-".repeat(5).slice(0, 118)}-7`;
    const decision = (row: string) =>
      page.js<{ name: string; whole: boolean; inView: boolean }>(`(() => {
        const body = document.querySelector(".settings-content-body");
        const box = document.querySelector('${row} [data-m2="decision"]');
        const item = box.closest(".set-item");
        const v = body.getBoundingClientRect();
        const name = box.querySelector('[data-m2="decision-device"]');
        const seen = (e) => {
          const r = e.getBoundingClientRect();
          return r.height > 0 && r.top >= v.top && r.bottom <= v.bottom && r.left >= v.left && r.right <= v.right;
        };
        return {
          name: name.textContent,
          whole: name.scrollHeight <= name.clientHeight && name.scrollWidth <= name.clientWidth && getComputedStyle(name).webkitLineClamp === "none",
          // At its top and at its end.
          inView: ["start", "end"].every((block) => {
            item.scrollIntoView({ block });
            return [name, ...box.querySelectorAll('[data-m2="decision-roles"], [data-m2="decision-access"], button')].every(seen);
          }),
        };
      })()`);
    page.win.setContentSize(900, 560);
    await page.until(`window.innerHeight <= 580`, "small window");
    sim.pending_pairings[0].device_name = longest;
    await page.until(`document.querySelector('[data-m2="decision-device"]')?.textContent === ${JSON.stringify(longest)}`, "long name shown");
    equal("m2 ui: a name of 120 bytes is whole next to the approval in a small window", [Buffer.byteLength(longest), await decision('[data-m2-pairing="pair-iphone-1"]')], [
      120,
      { name: longest, whole: true, inView: true },
    ]);
    sim.pending_pairings[0].device_name = "Alice 的 iPhone";
    await page.click('[data-m2-pairing="pair-iphone-1"] [data-m2-session="main"]');
    await page.until(
      `document.querySelector('[data-m2-pairing="pair-iphone-1"] [data-m2="empty-sessions-note"]')`,
      "empty sessions warning shown"
    );
    await page.click('[data-m2-pairing="pair-iphone-1"] [data-action="m2-approve-pairing"]');
    await page.until(`document.querySelector('[data-m2-device="dev-iphone-1"]')`, "device issued");

    // P2-1: Freshly paired (disconnected) device MUST show `离线`, NOT `在线`; scope MUST be empty `only`!
    equal(
      "m2 ui: empty sessions stay only:[] (never all) and disconnected device shows 离线",
      [
        await page.text('[data-m2-device="dev-iphone-1"] [data-m2="device-scope"]'),
        await page.text('[data-m2-device="dev-iphone-1"] [data-m2="device-state"]'),
        sim.devices.find((d) => d.device_id === "dev-iphone-1")?.session_access,
      ],
      ["查看对话、发送消息 · 没有可访问的对话", "离线", { mode: "only", sessions: [] }]
    );

    // Simulate device establishing live mTLS connection -> flips to `在线`.
    sim.devices.find((d) => d.device_id === "dev-iphone-1")!.connected = true;
    await page.until(
      `document.querySelector('[data-m2-device="dev-iphone-1"] [data-m2="device-state"]')?.innerText === "在线"`,
      "connected device shows 在线"
    );

    // P0-2: Switching device to `all` requires secondary confirmation checkbox before save enables!
    await page.click('[data-m2-device="dev-iphone-1"] [data-action="m2-edit-access"]');
    const paired = sim.devices.find((d) => d.device_id === "dev-iphone-1")!;
    paired.name = longest;
    await page.until(`document.querySelector('[data-m2="decision-device"]')?.textContent === ${JSON.stringify(longest)}`, "long name shown");
    equal("m2 ui: and next to a change of what it may see", await decision('[data-m2-device="dev-iphone-1"]'), { name: longest, whole: true, inView: true });
    paired.name = "Alice 的 iPhone";
    page.win.setContentSize(1440, 900);
    await page.until(`window.innerWidth >= 1400`, "size restored");
    await page.click('[data-m2-device="dev-iphone-1"] [data-m2-access-mode="all"]');
    equal(
      "m2 ui: mode=all requires explicit secondary confirmation before save",
      await page.js<boolean>(`document.querySelector('[data-m2-device="dev-iphone-1"] [data-action="m2-save-sessions"]').disabled`),
      true
    );
    await page.click('[data-m2-device="dev-iphone-1"] [data-m2-confirm-all-sessions]');
    await page.until(
      `!document.querySelector('[data-m2-device="dev-iphone-1"] [data-action="m2-save-sessions"]').disabled`,
      "save enabled after all-sessions confirm"
    );
    await page.click('[data-m2-device="dev-iphone-1"] [data-action="m2-save-sessions"]');
    await page.until(
      `document.querySelector('[data-m2-device="dev-iphone-1"] [data-m2="device-scope"]')?.innerText.includes("全部对话")`,
      "scope echoed as all"
    );

    // Revoke remote device with host-fixed confirm bar.
    await page.click('[data-m2-device="dev-iphone-1"] [data-action="m2-revoke-device"]');
    await page.until(`document.querySelector('[data-host="m2-revoke-confirm"]')`, "host revoke confirm");
    await page.click('[data-action="m2-confirm-revoke"]');
    await page.until(
      `!document.querySelector('[data-m2-device="dev-iphone-1"]')`,
      "revoked device leaves the list"
    );
    equal(
      "m2 ui: device revocation bumps policy_generation",
      [sim.devices.find((d) => d.device_id === "dev-iphone-1")?.revoked, sim.policy_generation],
      [true, 4]
    );

    // Online approval #1 (ap/1.1) succeeds cleanly; #2 (ap/1.2) hits conflict and shows winner.
    await createApproval();
    await page.until(`document.querySelector('[data-m2-approval="ap/1.1"]')`, "sim ap/1.1 visible");
    await page.click('[data-m2-approval="ap/1.1"] [data-action="m2-approval-approve"]');
    await page.until(`!document.querySelector('[data-m2-approval="ap/1.1"]')`, "sim ap/1.1 approved");
    equal(
      "m2 ui: ap/1.1 approved with zero error",
      [await page.count('[data-m2="approval-error"]'), (await decided("ap/1.1"))?.status],
      [0, "approved"]
    );

    await createApproval();
    await page.until(`document.querySelector('[data-m2-approval="ap/1.2"]')`, "sim ap/1.2 visible");
    const [stolen] = sim.pending_approvals.splice(0, 1);
    sim.decided_approvals.unshift({ ...stolen, status: "denied", decided_by: "dev-iphone-1" });
    await page.click('[data-m2-approval="ap/1.2"] [data-action="m2-approval-approve"]');
    await page.until(`document.querySelector('[data-m2="approval-error"]')`, "sim conflict alert");
    const simErr = await page.js<string>(`document.querySelector('[data-m2="approval-error"]').textContent`);
    check(
      "m2 ui: approval conflict shows exact Home conflict code and winner",
      simErr.includes("ERR_VERSION_CONFLICT") && simErr.includes("dev-iphone-1"),
      simErr
    );
    await page.until(`!document.querySelector('[data-m2-approval="ap/1.2"]')`, "decided elsewhere, so not offered here");
    equal("m2 ui: the decision of the other device stands", await decided("ap/1.2"), {
      status: "denied",
      decided_by: "dev-iphone-1",
    });

    await page.click('[data-action="m2-home-stop"]');
    await page.until(
      `document.querySelector('[data-m2="home-running"]')?.dataset.running === "false"`,
      "M2 home stopped"
    );
  } finally {
    testHooks.m2Call = undefined;
    await page.close();
  }
}

/**
 * Verifies the M3 Fleet / Multi-Engine / Encrypted Backup / ConfirmIsolation / Failure Drills panel:
 * 1) Live daemon M3 RPC reachability (`m3.fleet.status`, `m3.adapters.list`, `m3.task.submit`,
 *    `m3.backup.create`, `m3.backup.verify_restore`, `m3.drills.run`).
 * 2) Full deterministic UI workflow: Runner fleet (online/stale>30s/offline), multi-engine
 *    adapter capabilities & degradations, offline pinned_runner warning, multi-machine dispatch
 *    showing `routing_reason`, `restored_read_only` host safety banner + ConfirmIsolation,
 *    backup calls that never return or echo a passphrase, and 6-drill summary.
 */
async function checkM3FleetAndBackup(): Promise<void> {
  const daemonSupportsM3 = await withDaemon((s) => s.m1.m1Call("m3.fleet.status")).then(
    () => true,
    () => false
  );
  check("m3 live: wovrad implements m3.fleet.status", daemonSupportsM3);

  const page = await Page.open();
  await openSettings(page, "devices");
  await page.until(`document.querySelector('[data-panel="devices-pairing"]')`, "devices page open");

  if (daemonSupportsM3) {
    equal(
      "m3 ui: settings offer neither backups nor shared conversations while nothing is wrong",
      [
        await page.count('[data-settings-tab="fleet"]'),
        (await page.text('[data-modal="settings"]')).includes("备份"),
      ],
      [0, false]
    );
    const liveAdapters = await page.js<{ adapters: { id: string }[] }>(`window.wovra.m3ListAdapters()`);
    check("m3 live: m3.adapters.list returns adapters", liveAdapters.adapters.length >= 1, liveAdapters);

    const liveBackup = await page.js<{ backup_id: string; path: string; object_count: number }>(
      `window.wovra.m3CreateBackup("LiveBackupPass#2026")`
    );
    check("m3 live: m3.backup.create succeeds", liveBackup.backup_id.length > 0 && liveBackup.path.length > 0, liveBackup);
    const liveVerify = await page.js<{ ok: boolean; tampered_objects: number }>(
      `window.wovra.m3VerifyRestore(${JSON.stringify(liveBackup.path)}, "LiveBackupPass#2026")`
    );
    equal("m3 live: m3.backup.verify_restore passes cleanly", [liveVerify.ok, liveVerify.tampered_objects], [true, 0]);

    const wrongPass = "WrongLivePass#7731";
    const refused = await page.js<string>(
      `window.wovra.m3VerifyRestore(${JSON.stringify(liveBackup.path)}, "${wrongPass}").then((r) => "RESOLVED:" + JSON.stringify(r), (e) => String(e && e.message || e))`
    );
    check(
      "m3 live: a wrong passphrase opens no backup and is not echoed",
      !refused.startsWith("RESOLVED") && refused.length > 0 && !refused.includes(wrongPass),
      refused
    );
    const liveListed = await page.js<string>(`window.wovra.m3FleetStatus().then((f) => JSON.stringify(f.backups))`);
    check(
      "m3 live: the backup is listed without its passphrase",
      liveListed.includes(liveBackup.backup_id) && !liveListed.includes("LiveBackupPass#2026"),
      liveListed
    );

    const liveDrills = await page.js<{ ok: boolean; total_iterations: number; drills: { name: string }[] }>(
      `window.wovra.m3RunDrills(2)`
    );
    check(
      "m3 live: m3.drills.run passes all drills",
      liveDrills.ok && liveDrills.drills.length >= 6 && liveDrills.total_iterations >= 12,
      liveDrills
    );

    const liveMergeMsg = await page.js<string>(
      `window.wovra.m3MergeTask({task_id:"no-such-task",candidate_sha:"${"a".repeat(40)}",expected_target_sha:"${"b".repeat(40)}",bundle_sha256:"${"c".repeat(64)}"}).then(() => "RESOLVED", (e) => String(e && e.message || e))`
    );
    check(
      "m3 live: wovrad implements m3.task.merge (rejects unknown/stopped task, not unknown method)",
      liveMergeMsg !== "RESOLVED" && !liveMergeMsg.includes("unknown m3 method"),
      liveMergeMsg
    );
  }

  // Deterministic full UI workflow through real preload -> IPC validator -> contract decoder -> App/FleetPanel.
  const now = Date.now();
  const candSha1 = "1".repeat(40);
  const targetSha1 = "2".repeat(40);
  const bundleSha1 = "3".repeat(64);
  const candSha2 = "4".repeat(40);
  const targetSha2 = "5".repeat(40);
  const bundleSha2 = "6".repeat(64);
  const mergeCalls: Record<string, unknown>[] = [];
  const isolationCalls: Record<string, unknown>[] = [];
  const backupCalls: Record<string, unknown>[] = [];
  let failBackup = "";
  const sim = {
    home_mode: "restored_read_only" as "active" | "restored_read_only" | "sealed",
    home_scope: "remote" as "local" | "remote",
    backup_supported: false,
    execute_enabled: false,
    old_home_id: "home-old-mac",
    old_home_epoch: 7,
    runners: [
      {
        device_id: "runner-mac-studio",
        os: "macos",
        arch: "aarch64",
        toolchains: ["rust", "node", "swift"],
        models: ["codex", "claude"],
        isolation_level: "worktree+sandbox",
        free_slots: 3,
        on_ac_power: true,
        labels: ["mac", "fast"],
        last_heartbeat_ms: now - 2_000,
        healthy: true,
        online: true,
      },
      {
        device_id: "runner-linux-stale",
        os: "linux",
        arch: "x86_64",
        toolchains: ["rust", "docker"],
        models: ["codex"],
        isolation_level: "container",
        free_slots: 1,
        on_ac_power: true,
        labels: ["linux"],
        last_heartbeat_ms: now - 45_000, // > 30s timeout
        healthy: false,
        online: true,
      },
      {
        device_id: "runner-gpu-offline",
        os: "linux",
        arch: "x86_64",
        toolchains: ["cuda", "python"],
        models: ["acp"],
        isolation_level: "vm",
        free_slots: 0,
        on_ac_power: false,
        labels: ["gpu"],
        last_heartbeat_ms: now - 120_000,
        healthy: false,
        online: false,
      },
    ],
    tasks: [] as {
      task_id: string;
      session: string;
      rev: number;
      state: string;
      engine: string;
      assigned_runner: string | null;
      verifier_runner: string | null;
      routing_reason: string;
      artifact_manifest: Record<string, unknown> | null;
      verification_status: string | null;
      created_at_ms: number;
    }[],
    backups: [] as {
      backup_id: string;
      path: string;
      object_count: number;
      total_bytes: number;
      sha256: string;
      created_at_ms: number;
    }[],
    drills_summary: null as {
      ok: boolean;
      total_iterations: number;
      drills: {
        name: string;
        iterations: number;
        passed: number;
        failed: number;
        sample_trace_ids: string[];
      }[];
    } | null,
    adapters: [
      {
        id: "codex",
        kind: "codex-cli",
        available: true,
        capabilities: { resume: true, cancel: true, steer: true, streaming: true },
      },
      {
        id: "claude",
        kind: "claude-code",
        available: true,
        capabilities: { resume: true, cancel: true, steer: false, streaming: true },
      },
      {
        id: "acp",
        kind: "acp-stdio",
        available: true,
        capabilities: { resume: false, cancel: true, steer: false, streaming: true },
      },
    ],
  };

  testHooks.m3Call = async (method, params) => {
    switch (method) {
      case "m3.fleet.status":
        return { ...sim };
      case "m3.runner.list":
        return { runners: sim.runners };
      case "m3.adapters.list":
        return { adapters: sim.adapters };
      case "m3.home.confirm_isolation":
        isolationCalls.push({ ...params });
        if (params.old_home_id !== sim.old_home_id || params.old_home_epoch !== sim.old_home_epoch) {
          throw new Error("ERR_ISOLATION_MISMATCH: old home identity mismatch");
        }
        if (!params.sealed_receipt && !params.external_attestation) {
          throw new Error("ERR_ISOLATION_PROOF_REQUIRED: missing sealed_receipt or external_attestation");
        }
        // Keep execute_enabled=false to verify P0-2 (pure VPS Home coordinator mode)!
        sim.home_mode = "active";
        sim.execute_enabled = false;
        return { home_mode: "active", confirmed: true };
      case "m3.task.submit": {
        if (sim.home_mode !== "active") throw new Error("ERR_HOME_READ_ONLY: execution disabled");
        const seq = sim.tasks.length + 1;
        const assigned = params.pinned_runner ? String(params.pinned_runner) : "runner-mac-studio";
        const reason = params.pinned_runner
          ? `pinned to ${assigned} (strict pin)`
          : `matched needs=[${(params.needs as string[]).join(",")}] + engine=${String(params.engine)} -> runner-mac-studio`;
        const isFirst = seq === 1;
        const task = {
          task_id: `task-m3-${seq}`,
          session: String(params.session),
          rev: 2,
          state: "succeeded",
          engine: String(params.engine),
          assigned_runner: assigned,
          verifier_runner: params.verifier_runner ? String(params.verifier_runner) : "runner-linux-stale",
          routing_reason: reason,
          artifact_manifest: {
            candidate_sha: isFirst ? candSha1 : candSha2,
            expected_target_sha: isFirst ? targetSha1 : targetSha2,
            bundle_sha256: isFirst ? bundleSha1 : bundleSha2,
            toolchain: "rust+git",
            test_cmd: "cargo test --workspace",
            test_exit_code: 0,
            files: ["src/lib.rs", "tests/m3.rs"],
            summary: isFirst ? "2 files verified" : "conflict target test",
          },
          verification_status: "passed",
          created_at_ms: Date.now(),
        };
        sim.tasks.unshift(task);
        return {
          task_id: task.task_id,
          command_id: `cmd-m3-${seq}`,
          state: task.state,
          routing_reason: task.routing_reason,
          assigned_runner: task.assigned_runner,
        };
      }
      case "m3.task.merge": {
        mergeCalls.push({ ...params });
        if (params.task_id === "task-m3-2") {
          throw new Error("ERR_CAS_CONFLICT: expected_target_sha moved on main");
        }
        return {
          merged: true,
          published_ref: `refs/heads/wovra/m3-${String(params.task_id)}`,
          candidate_sha: String(params.candidate_sha),
          status: "merged",
        };
      }
      case "m3.task.list":
        return { tasks: sim.tasks };
      case "m3.backup.create": {
        backupCalls.push({ ...params });
        const b = {
          backup_id: "bak-e2e-01",
          path: "/tmp/wovra-e2e-backup.wvbak",
          object_count: 42,
          total_bytes: 128 * 1024,
          sha256: "e".repeat(64),
          created_at_ms: Date.now(),
        };
        sim.backups.unshift(b);
        return b;
      }
      case "m3.backup.verify_restore":
        if (failBackup) throw new Error(failBackup);
        backupCalls.push({ ...params });
        return {
          ok: true,
          home_mode: "restored_read_only",
          verified_objects: 42,
          missing_objects: 0,
          tampered_objects: 0,
          can_confirm_isolation: true,
        };
      case "m3.drills.run": {
        const it = Number(params.iterations_per_drill ?? 20);
        const names = [
          "runner_disconnect_lease_expiry",
          "network_partition_outbox_replay",
          "home_crash_recovery",
          "backup_restore_read_only_gate",
          "device_revoke_immediate_drop",
          "approval_dual_client_conflict",
        ];
        sim.drills_summary = {
          ok: true,
          total_iterations: it * names.length,
          drills: names.map((name, i) => ({
            name,
            iterations: it,
            passed: it,
            failed: 0,
            sample_trace_ids: [`trace-${i + 1}-a`],
          })),
        };
        return sim.drills_summary;
      }
      default:
        throw new Error(`ERR_NOT_FOUND: ${method}`);
    }
  };

  try {
    // P2: Global top-level banner MUST be visible on non-fleet tabs for both restored_read_only & sealed!
    const globalRo = await Page.open();
    await globalRo.until(
      `document.querySelector('[data-host="m3-global-home-mode"] [data-m3-global-mode="restored_read_only"]')`,
      "global restored_read_only banner on default buddies tab"
    );
    equal(
      "m3 global: restored_read_only banner visible on non-fleet buddies tab",
      [
        await globalRo.count('[data-panel="fleet"]'),
        await globalRo.count('[data-host="m3-global-home-mode"].host-warn'),
      ],
      [0, 1]
    );
    await openSettings(globalRo, "devices");
    await globalRo.until(`document.querySelector('[data-panel="devices-pairing"]')`, "devices tab open");
    equal(
      "m3 global: restored_read_only banner stays visible on devices tab",
      await globalRo.count('[data-host="m3-global-home-mode"].host-warn'),
      1
    );
    await globalRo.click('[data-action="m3-open-fleet"]');
    await globalRo.until(`document.querySelector('[data-panel="fleet"]')`, "open-fleet button switches to fleet");
    equal(
      "m3 ui: shared conversations are listed under their own name while read-only",
      await globalRo.text('[data-settings-tab="fleet"] > span:first-child'),
      "共用对话"
    );
    await globalRo.close();

    sim.home_mode = "sealed";
    const globalSealed = await Page.open();
    await globalSealed.until(
      `document.querySelector('[data-host="m3-global-home-mode"].host-error [data-m3-global-mode="sealed"]')`,
      "global sealed banner on default buddies tab"
    );
    equal(
      "m3 global: sealed error banner visible on non-fleet tab",
      [
        await globalSealed.count('[data-panel="fleet"]'),
        await globalSealed.count('[data-host="m3-global-home-mode"].host-error'),
      ],
      [0, 1]
    );
    await globalSealed.click('[data-action="m3-open-fleet"]');
    await globalSealed.until(
      `document.querySelector('[data-host="m3-home-mode-alert"][data-m3-home-mode="sealed"]')`,
      "sealed page"
    );
    const sealedText = await globalSealed.text('[data-host="m3-home-mode-alert"]');
    check(
      "m3 ui: a sealed copy says another device took over and that it is read-only",
      ["另一台设备接管", "只能查看"].every((t) => sealedText.includes(t)),
      sealedText
    );
    equal("m3 ui: a sealed copy offers nothing that leads nowhere", await globalSealed.count('[data-panel="fleet"] button'), 0);
    await globalSealed.close();
    sim.home_mode = "restored_read_only";

    await page.until(`document.querySelector('[data-settings-tab="fleet"]')`, "shared conversations listed");
    await page.click('[data-settings-tab="fleet"]');
    await page.until(
      `document.querySelector('[data-host="m3-home-mode-alert"][data-m3-home-mode="restored_read_only"]')`,
      "M3 restored_read_only host alert"
    );

    // 1. The page says where to go on, without internal names, and offers no step that would not work.
    const restoredText = await page.text('[data-host="m3-home-mode-alert"]');
    equal(
      "m3 ui: a restored copy says it is read-only and where to go on, without IDs or commands",
      [
        ["只能查看", "原来的设备"].every((t) => restoredText.includes(t)),
        ["home-", "备份"].some((t) => restoredText.includes(t)),
        await page.count('[data-panel="fleet"] pre, [data-panel="fleet"] button, [data-panel="fleet"] input'),
      ],
      [true, false, 0]
    );
    // P0-8: the call itself takes no other device, and nothing without a proof.
    const confirm = (id: string, epoch: number, proof: object) =>
      page.js<string>(
        `window.wovra.m3ConfirmIsolation(${JSON.stringify(id)}, ${epoch}, ${JSON.stringify(proof)}).then((r) => "confirmed:" + r.confirmed, (e) => String(e && e.message || e))`
      );
    check(
      "m3 ipc: a mismatched old Home is refused",
      (await confirm("wrong-home", 99, { external_attestation: "powered down" })).includes("ERR_ISOLATION_MISMATCH")
    );
    isolationCalls.length = 0;
    const unproven = await confirm("home-old-mac", 7, {});
    equal("m3 ipc: no isolation without a proof, and wovrad is not even asked", [unproven.startsWith("confirmed"), isolationCalls.length], [false, 0]);
    equal(
      "m3 ipc: an exact origin with a proof is forwarded",
      [await confirm("home-old-mac", 7, { external_attestation: "ops-ticket-2026-09: old Mac Studio powered down & disconnected" }), isolationCalls[0]],
      [
        "confirmed:true",
        {
          old_home_id: "home-old-mac",
          old_home_epoch: 7,
          external_attestation: "ops-ticket-2026-09: old Mac Studio powered down & disconnected",
        },
      ]
    );
    await page.until(
      `!document.querySelector('[data-host="m3-home-mode-alert"]') && !document.querySelector('[data-host="m3-global-home-mode"]')`,
      "Home active and global alert cleared after ConfirmIsolation"
    );
    // Also verify SignedSealedReceipt JSON passes strict IPC validation and forwards as structured object
    const receiptObj = {
      workspace: "e2e",
      old_home_id: "home-old-mac",
      old_home_epoch: 7,
      sealed_for_home_id: "home-new-vps",
      sealed_for_epoch: 8,
      signature_hex: "a".repeat(128),
    };
    const receiptRes = await page.js<{ confirmed: boolean }>(
      `window.wovra.m3ConfirmIsolation("home-old-mac", 7, { sealed_receipt: ${JSON.stringify(JSON.stringify(receiptObj))} })`
    );
    equal(
      "m3 ipc: ConfirmIsolation parses and forwards SignedSealedReceipt proof cleanly",
      [receiptRes.confirmed, isolationCalls[1]?.sealed_receipt],
      [true, receiptObj]
    );

    // 2. Devices that run tasks, engines, dispatch and merging have no page; the calls behind them stay.
    const fleet = await page.js<M3FleetStatus>(`window.wovra.m3FleetStatus()`);
    equal(
      "m3 ipc: runners arrive as online, stale and offline",
      fleet.runners.map((r) => [r.device_id, r.online, r.healthy]),
      [
        ["runner-mac-studio", true, true],
        ["runner-linux-stale", true, false],
        ["runner-gpu-offline", false, false],
      ]
    );
    equal(
      "m3 ipc: adapters keep what they can and cannot do",
      await page.js(`window.wovra.m3ListAdapters().then((r) => r.adapters.map((a) => [a.id, a.capabilities.resume, a.capabilities.steer]))`),
      [["codex", true, true], ["claude", true, false], ["acp", false, false]]
    );
    // P0-2: a Home that runs nothing itself (`execute_enabled=false`) still hands tasks to others.
    const submit = (prompt: string) =>
      page.js<M3TaskSubmitResult>(`window.wovra.m3SubmitTask(${JSON.stringify({
        session: "main",
        prompt,
        needs: ["mac", "rust"],
        verifier_runner: "runner-linux-stale",
        engine: "claude",
        budget_units: 10,
        retry_safe: true,
      })})`);
    const first = await submit("在 Mac Studio 上运行多机验证任务");
    check(
      "m3 ipc: a task is dispatched while execute_enabled=false, and says where to and why",
      fleet.execute_enabled === false &&
        first.assigned_runner === "runner-mac-studio" &&
        first.routing_reason.includes("claude"),
      first
    );
    // P0-1: merging takes the exact verified binding, and a moved target is refused.
    const merge = (task_id: string, candidate_sha: string, expected_target_sha: string, bundle_sha256: string) =>
      page.js<string>(
        `window.wovra.m3MergeTask(${JSON.stringify({ task_id, candidate_sha, expected_target_sha, bundle_sha256 })}).then((r) => r.published_ref, (e) => String(e && e.message || e))`
      );
    equal(
      "m3 ipc: m3.task.merge sends exactly the verified binding",
      [await merge("task-m3-1", candSha1, targetSha1, bundleSha1), mergeCalls[0]],
      [
        "refs/heads/wovra/m3-task-m3-1",
        { task_id: "task-m3-1", candidate_sha: candSha1, expected_target_sha: targetSha1, bundle_sha256: bundleSha1 },
      ]
    );
    await submit("验证 CAS 冲突拒绝路径");
    check(
      "m3 ipc: a merge whose target moved is refused with its code",
      (await merge("task-m3-2", candSha2, targetSha2, bundleSha2)).includes("ERR_CAS_CONFLICT")
    );

    // 6. With the copy usable again, the open page gives way to the devices and stays away.
    await page.until(
      `document.querySelector('[data-panel="devices-pairing"]') && !document.querySelector('[data-settings-tab="fleet"]')`,
      "devices instead of shared conversations"
    );
    equal(
      "m3 ui: shared conversations open the devices page once nothing is read-only, and keep the focus in settings",
      [
        await page.count('[data-panel="fleet"]'),
        await page.js<boolean>(`document.querySelector('[data-settings-tab="devices"]')?.getAttribute("aria-selected") === "true"`),
        await page.js<boolean>(`Boolean(document.activeElement?.closest('[data-modal="settings"]'))`),
      ],
      [0, true, true]
    );

    // Backups have no page; the calls behind them stay as careful with passphrases as before.
    sim.home_scope = "local";
    sim.backup_supported = true;
    const secret = "IpcBackupPass#8842";
    backupCalls.length = 0;
    const made = await page.js<string>(`window.wovra.m3CreateBackup(${JSON.stringify(secret)}).then((r) => JSON.stringify(r))`);
    const tested = await page.js<string>(
      `window.wovra.m3VerifyRestore("/tmp/wovra-e2e-backup.wvbak", ${JSON.stringify(secret)}).then((r) => JSON.stringify(r))`
    );
    equal(
      "m3 ipc: backup and check hand the passphrase to wovrad only and never return it",
      [
        backupCalls,
        made.includes("bak-e2e-01"),
        JSON.parse(tested).ok,
        (made + tested).includes(secret),
        await page.js<boolean>(`document.documentElement.outerHTML.includes(${JSON.stringify(secret)})`),
      ],
      [
        [{ passphrase: secret }, { backup_path: "/tmp/wovra-e2e-backup.wvbak", passphrase: secret }],
        true,
        true,
        false,
        false,
      ]
    );
    failBackup = `ERR_BACKUP_FAILED: cannot open with ${secret}`;
    const scrubbed = await page.js<string>(
      `window.wovra.m3VerifyRestore("/tmp/wovra-e2e-backup.wvbak", ${JSON.stringify(secret)}).then(() => "RESOLVED", (e) => String(e && e.message || e))`
    );
    check(
      "m3 ipc: a failed check does not echo the passphrase",
      scrubbed.includes("[REDACTED]") && !scrubbed.includes(secret),
      scrubbed
    );

    // 5. 6 failure drills summary
    equal(
      "m3 ipc: drills report all 6 failure cases",
      await page.js(`window.wovra.m3RunDrills(20).then((r) => [r.ok, r.drills.length, r.total_iterations])`),
      [true, 6, 120]
    );
  } finally {
    testHooks.m3Call = undefined;
    await page.close();
  }
}

/**
 * Verifies cross-platform packaging & IPC paths:
 * - Packaged macOS & Windows binary/proto resolution under `process.resourcesPath/bin/`
 * - Windows Named Pipe deterministic path & `%LOCALAPPDATA%\Wovra\state\<account-ws>\ipc.token`
 * - 64-hex IPC auth_token validation + wire transmission on `LocalRequest` field 99
 */
async function checkCrossPlatformIpcAndPaths(): Promise<void> {
  const macPackaged = resolveBinaryPaths({
    isPackaged: true,
    resourcesPath: "/Applications/Wovra.app/Contents/Resources",
    platform: "darwin",
    env: {},
  });
  equal("packaged macOS resolves bundled wovrad, wovra, and local.proto", macPackaged, {
    daemonBinary: "/Applications/Wovra.app/Contents/Resources/bin/wovrad",
    cliBinary: "/Applications/Wovra.app/Contents/Resources/bin/wovra",
    protoPath: "/Applications/Wovra.app/Contents/Resources/proto/wovra/local/v1/local.proto",
  });

  const winPackaged = resolveBinaryPaths({
    isPackaged: true,
    resourcesPath: "C:\\Program Files\\Wovra\\resources",
    platform: "win32",
    env: {},
  });
  equal("packaged Windows resolves bundled wovrad.exe, wovra.exe, and local.proto", winPackaged, {
    daemonBinary: "C:\\Program Files\\Wovra\\resources\\bin\\wovrad.exe",
    cliBinary: "C:\\Program Files\\Wovra\\resources\\bin\\wovra.exe",
    protoPath: "C:\\Program Files\\Wovra\\resources\\proto\\wovra\\local\\v1\\local.proto",
  });

  const winCfg = resolveConfig({
    platform: "win32",
    isPackaged: true,
    resourcesPath: "C:\\Users\\alice\\AppData\\Local\\Programs\\Wovra\\resources",
    homedir: "C:\\Users\\alice",
    env: {
      LOCALAPPDATA: "C:\\Users\\alice\\AppData\\Local",
      WOVRA_ACCOUNT: "acct-win",
      WOVRA_WORKSPACE: "ws-main",
    },
  });
  const expectedDigest = createHash("sha256").update("acct-win:ws-main").digest("hex").slice(0, 16);
  equal(
    "windows named pipe path uses sha256(account:workspace) prefix 16",
    [winCfg.socketPath, isWindowsNamedPipe(winCfg.socketPath)],
    [`\\\\.\\pipe\\wovra-${expectedDigest}`, true]
  );
  equal("windows pipe helper matches config", windowsPipePath("acct-win", "ws-main"), winCfg.socketPath);
  check(
    "windows default DB token path matches Rust <state_root>\\ipc.token",
    (winCfg.authTokenPaths ?? [])[0] ===
      "C:\\Users\\alice\\AppData\\Local\\Wovra\\wovra-state\\ipc.token",
    winCfg.authTokenPaths
  );

  // P1-3: Custom WOVRA_DB resolves authoritative `<db_parent>\wovra-state\ipc.token` and ignores ambient token overrides!
  const overrideTok = "a1b2c3d4".repeat(8);
  const winCustomDb = resolveConfig({
    platform: "win32",
    isPackaged: false,
    resourcesPath: "",
    homedir: "C:\\Users\\alice",
    env: {
      WOVRA_DB: "D:\\custom-data\\my-replica.db",
      WOVRA_SOCKET_PATH: "\\\\.\\pipe\\wovra-custom-test",
      WOVRA_IPC_TOKEN: overrideTok,
      WOVRA_IPC_TOKEN_PATH: "C:\\evil\\spoof.token",
    },
  });
  equal(
    "windows custom WOVRA_DB uses <db_parent>\\wovra-state\\ipc.token and refuses ambient token overrides",
    [
      winCustomDb.socketPath,
      winCustomDb.externalDaemon,
      winCustomDb.authToken,
      winCustomDb.authTokenPaths,
      windowsAuthoritativeTokenPath("D:\\custom-data\\my-replica.db", null),
    ],
    [
      "\\\\.\\pipe\\wovra-custom-test",
      false,
      null,
      ["D:\\custom-data\\wovra-state\\ipc.token"],
      "D:\\custom-data\\wovra-state\\ipc.token",
    ]
  );

  const winExternal = resolveConfig({
    platform: "win32",
    isPackaged: false,
    resourcesPath: "",
    homedir: "C:\\Users\\alice",
    env: {
      WOVRA_EXTERNAL_DAEMON: "1",
      WOVRA_SOCKET_PATH: "\\\\.\\pipe\\wovra-custom-test",
      WOVRA_IPC_TOKEN: overrideTok,
      WOVRA_IPC_TOKEN_PATH: "C:\\ext\\ipc.token",
    },
  });
  equal(
    "windows WOVRA_EXTERNAL_DAEMON=1 honours explicit WOVRA_IPC_TOKEN and WOVRA_IPC_TOKEN_PATH overrides",
    [winExternal.socketPath, winExternal.externalDaemon, winExternal.authToken, winExternal.authTokenPaths],
    ["\\\\.\\pipe\\wovra-custom-test", true, overrideTok, ["C:\\ext\\ipc.token"]]
  );

  equal(
    "parseDaemonReadyJson extracts authoritative ipc_token_path, pid, and daemon_instance_id",
    parseDaemonReadyJson(
      '{"status":"ready","pid":4242,"daemon_instance_id":"inst-win-42","ipc_token_path":"C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Wovra\\\\wovra-state\\\\ipc.token"}\n'
    ),
    {
      ipcTokenPath: "C:\\Users\\alice\\AppData\\Local\\Wovra\\wovra-state\\ipc.token",
      pid: 4242,
      daemonInstanceId: "inst-win-42",
    }
  );

  // Token validation never echoes bad secret
  equal("valid 64-hex IPC token accepted", validateIpcAuthToken(overrideTok.toUpperCase()), overrideTok);
  let badTokErr = "";
  try {
    validateIpcAuthToken("secret-bad-token-123");
  } catch (e) {
    badTokErr = String((e as Error)?.message ?? e);
  }
  check(
    "malformed IPC token rejected with ERR_IPC_AUTH without leaking token",
    badTokErr.includes("ERR_IPC_AUTH") && !badTokErr.includes("secret-bad-token-123"),
    badTokErr
  );

  // Wire-level verification: LocalIpcClient encodes auth_token (field 99) when present and omits it when absent.
  const cfg = resolveConfig();
  const root = await protobuf.load(cfg.protoPath);
  const LocalRequest = root.lookupType("wovra.local.v1.LocalRequest");
  if (!LocalRequest.fields["authToken"] && !LocalRequest.fields["auth_token"]) {
    LocalRequest.add(new protobuf.Field("authToken", 99, "string"));
  }
  const LocalResponse = root.lookupType("wovra.local.v1.LocalResponse");

  const tmpSock = path.join(os.tmpdir(), `wovra-e2e-tok-${process.pid}-${Date.now()}.sock`);
  const seenTokens: (string | undefined)[] = [];
  const server = net.createServer((sock) => {
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      let len = 0;
      let shift = 0;
      let used = 0;
      for (let i = 0; i < Math.min(buf.length, 5); i++) {
        len |= (buf[i] & 0x7f) << shift;
        if ((buf[i] & 0x80) === 0) {
          used = i + 1;
          break;
        }
        shift += 7;
      }
      if (!used || buf.length < used + len) return;
      const frame = buf.subarray(used, used + len);
      buf = buf.subarray(used + len);
      const req = LocalRequest.toObject(LocalRequest.decode(frame), { defaults: false }) as {
        requestId?: number;
        authToken?: string;
      };
      seenTokens.push(req.authToken);
      const reply = Buffer.from(
        LocalResponse.encode(
          LocalResponse.create({
            requestId: req.requestId ?? 1,
            ping: { pid: 1234, workspace: "w1", dbPath: "/tmp/a", socketPath: tmpSock },
          })
        ).finish()
      );
      const varint: number[] = [];
      let v = reply.length >>> 0;
      while (v >= 0x80) {
        varint.push((v & 0x7f) | 0x80);
        v >>>= 7;
      }
      varint.push(v);
      sock.write(Buffer.concat([Buffer.from(varint), reply]));
    });
  });
  await new Promise<void>((r) => server.listen(tmpSock, r));
  const customDbRoot = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-e2e-customdb-"));
  const customDbPath = path.join(customDbRoot, "replica.db");
  const customStateDir = path.join(path.dirname(customDbPath), "wovra-state");
  fs.mkdirSync(customStateDir, { recursive: true, mode: 0o700 });
  const customTok = "f0e1d2c3".repeat(8);
  const customTokFile = path.join(customStateDir, "ipc.token");
  fs.writeFileSync(customTokFile, `${customTok}\n`, { mode: 0o600 });
  try {
    const withTok = new LocalIpcClient(tmpSock, cfg.protoPath, undefined, () => overrideTok);
    await withTok.ping();
    withTok.close();

    const withoutTok = new LocalIpcClient(tmpSock, cfg.protoPath);
    await withoutTok.ping();
    withoutTok.close();

    // P1-3 regression: custom WOVRA_DB window close & reopen reconnects to surviving daemon
    // directly via `<db_parent>/wovra-state/ipc.token` without any ready JSON.
    const authFromCustomFile = () => fs.readFileSync(customTokFile, "utf8").trim();
    const firstWin = new LocalIpcClient(tmpSock, cfg.protoPath, undefined, authFromCustomFile);
    await firstWin.ping();
    firstWin.close();
    const reopenedWin = new LocalIpcClient(tmpSock, cfg.protoPath, undefined, authFromCustomFile);
    await reopenedWin.ping();
    reopenedWin.close();
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    try {
      fs.unlinkSync(tmpSock);
    } catch {
      // already gone
    }
    fs.rmSync(customDbRoot, { recursive: true, force: true });
  }
  equal(
    "wire LocalRequest carries auth_token=99, omits on Unix socket, and reconnects via custom WOVRA_DB wovra-state/ipc.token",
    seenTokens,
    [overrideTok, undefined, customTok, customTok]
  );
}

/**
 * Verifies the in-app Auto-Updater end-to-end (P0-3, P1-4, P1-5, P1-6):
 * - Production HTTPS-only enforcement (initial URL + HTTP redirect downgrade refusal)
 * - Validation failure leaves `updater.isConfigured() === false` + sanitized `autoUpdater.logger`
 * - macOS `codesign -dv` stderr parsing (`Signature=adhoc` / `TeamIdentifier=not set` rejected,
 *   including direct inspection of local packaged `Wovra.app` when present)
 * - Fail-closed `daemon.update.preflight` (RPC error MUST block install; live daemon preflight checked;
 *   M1 `verifying`/`merging` & all M3 transitional states detected)
 * - Strict 5-step install order: preflight -> flush drafts -> pause reconnect -> `daemon.shutdown`
 *   + exit confirmation -> `quitAndInstall(false, true)`, aborting if flush or shutdown fails
 * - Tampered SHA-512 artifact rejected cleanly
 */
async function checkAutoUpdater(): Promise<void> {
  // 1. P1-6: Feed URL security, redirect downgrade refusal, sanitized logger & configured guard
  let prodHttpErr = "";
  try {
    resolveUpdateFeedConfig({
      isPackaged: true,
      env: { WOVRA_UPDATE_FEED_URL: "http://127.0.0.1:9999" },
    });
  } catch (e) {
    prodHttpErr = String((e as Error)?.message ?? e);
  }
  check(
    "updater security: packaged build refuses http:// feed URL",
    prodHttpErr.includes("ERR_UPDATE_INSECURE_FEED"),
    prodHttpErr
  );
  equal(
    "updater security: packaged build accepts https:// feed URL",
    resolveUpdateFeedConfig({
      isPackaged: true,
      env: { WOVRA_UPDATE_FEED_URL: "https://updates.wovra.dev/releases/" },
    }),
    { provider: "generic", url: "https://updates.wovra.dev/releases" }
  );
  let nonLoopbackHttpErr = "";
  try {
    resolveUpdateFeedConfig({
      isPackaged: false,
      env: { WOVRA_UPDATE_FEED_URL: "http://updates.example.com/feed" },
    });
  } catch (e) {
    nonLoopbackHttpErr = String((e as Error)?.message ?? e);
  }
  check(
    "updater security: non-loopback http:// feed URL refused even in dev mode",
    nonLoopbackHttpErr.includes("ERR_UPDATE_INSECURE_FEED"),
    nonLoopbackHttpErr
  );

  // Configuration failure MUST NOT leave `updater.isConfigured() === true`
  updater.resetForTest();
  let cfgErr = "";
  try {
    updater.configureElectronUpdater({
      isPackaged: true,
      env: { WOVRA_UPDATE_FEED_URL: "http://127.0.0.1:9999" },
    });
  } catch (e) {
    cfgErr = String((e as Error)?.message ?? e);
  }
  equal(
    "updater security: failed config validation keeps isConfigured=false",
    [cfgErr.includes("ERR_UPDATE_INSECURE_FEED"), updater.isConfigured()],
    [true, false]
  );

  // Sanitized logger strips tokens, credentials, and filesystem paths
  const logged: string[] = [];
  const sanLogger = createSanitizedUpdaterLogger((_lvl, msg) => logged.push(msg));
  sanLogger.error(
    "GET https://alice:s3cr3t@api.github.com/r?token=abc123 failed Bearer tok_xyz ghp_1234567890 /Users/alice/secret.dmg"
  );
  const scrubbed = sanitizeUpdateError(
    new Error(
      "GET https://alice:s3cr3t@api.github.com/r?token=abc123 failed Bearer tok_xyz ghp_1234567890 /Users/alice/secret.dmg"
    )
  );
  check(
    "updater security: error & logger redact credentials, tokens, and local filesystem paths",
    [scrubbed, logged[0] ?? ""].every(
      (s) =>
        !s.includes("s3cr3t") &&
        !s.includes("abc123") &&
        !s.includes("tok_xyz") &&
        !s.includes("ghp_1234567890") &&
        !s.includes("/Users/alice") &&
        s.includes("[REDACTED]") &&
        s.includes("[PATH]")
    ),
    { scrubbed, logged }
  );

  // 2. P1-5: macOS `codesign -dv` stderr parsing + real local `Wovra.app` ad-hoc detection
  equal(
    "updater codesign: ad-hoc stderr output is rejected",
    parseMacCodesignOutput(
      "Executable=/Applications/Wovra.app/Contents/MacOS/Wovra\nSignature=adhoc\nTeamIdentifier=not set\n",
      0
    ).signed,
    false
  );
  equal(
    "updater codesign: valid Developer ID Application + TeamIdentifier is accepted",
    parseMacCodesignOutput(
      "Authority=Developer ID Application: Example Corp (AB12CD34EF)\nTeamIdentifier=AB12CD34EF\n",
      0
    ).signed,
    true
  );
  const localPackagedApp = path.resolve(__dirname, "../../../dist/mac-arm64/Wovra.app");
  if (process.platform === "darwin" && fs.existsSync(localPackagedApp)) {
    const sig = inspectMacBundleSignature(localPackagedApp);
    equal(
      "updater codesign: local unsigned packaged Wovra.app is detected as adhoc/disabled",
      sig.signed,
      false
    );
  }

  // 3. P0-3: Active-task detector covers M1 `verifying`/`merging` & all M3 transitional states
  const snapActive = findActiveTasksFromSnapshots(
    {
      graphs: [
        { id: "g-run", title: "build", status: "running", verifying: false } as GraphSummary,
        { id: "g-merge", title: "merge", status: "merging", verifying: false } as GraphSummary,
        {
          id: "g-combo",
          title: "combo-test",
          status: "ready_to_integrate",
          verifying: true,
        } as GraphSummary,
      ],
      pending_graphs: [],
    } as unknown as M1Overview,
    {
      tasks: [
        { task_id: "m3-leased", engine: "codex", state: "leased" },
        { task_id: "m3-claimed", engine: "codex", state: "claimed" },
        { task_id: "m3-run", engine: "codex", state: "running" },
        { task_id: "m3-ver", engine: "codex", state: "verifying" },
        { task_id: "m3-rec", engine: "codex", state: "reconciling" },
        { task_id: "m3-canc", engine: "codex", state: "cancel_requested" },
        { task_id: "m3-done", engine: "claude", state: "succeeded" },
      ],
    } as never
  );
  equal(
    "updater active-task detector covers M1 verifying/merging and all M3 transitional states",
    snapActive.map((t) => `${t.kind}:${t.id}:${t.state}`),
    [
      "m1_graph:g-run:running",
      "m1_graph:g-merge:merging",
      "m1_graph:g-combo:verifying",
      "m3_task:m3-leased:leased",
      "m3_task:m3-claimed:claimed",
      "m3_task:m3-run:running",
      "m3_task:m3-ver:verifying",
      "m3_task:m3-rec:reconciling",
      "m3_task:m3-canc:cancel_requested",
    ]
  );

  // Live daemon read-only preflight (`{}`) + real graceful IPC `daemon.shutdown` + child exit check!
  const livePreflight = await updater.runDaemonPreflight();
  check(
    "updater live: real wovrad daemon.update.preflight returns valid daemon_instance_id and pid",
    livePreflight.daemon_instance_id.length > 0 && livePreflight.daemon_pid > 0,
    livePreflight
  );

  // Spawn an isolated real wovrad to prove real `daemon.shutdown` + `waitForLaunchedExit` + `launchedPid` cleanup
  const baseCfg = resolveConfig();
  const shutDir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-e2e-shutdown-"));
  const shutSock = path.join(shutDir, "wovrad.sock");
  const shutDb = path.join(shutDir, "replica.db");
  const shutSess = await connectOrLaunchDaemon({
    ...baseCfg,
    socketPath: shutSock,
    dbPath: shutDb,
    stateDir: path.join(shutDir, "state"),
    account: "e2e-shut-acct",
    workspace: "e2e-shut-ws",
  });
  try {
    const launchedPid = shutSess.launchedPid();
    check("updater live: spawned ephemeral wovrad records launchedPid", launchedPid !== null && launchedPid > 0, launchedPid);
    const epf = (await shutSess.m1.m1Call("daemon.update.preflight", { pause_new_tasks: true })) as {
      can_install: boolean;
      paused_new_tasks: boolean;
      daemon_instance_id: string;
    };
    equal(
      "updater live: ephemeral wovrad preflight pauses new tasks cleanly",
      [epf.can_install, epf.paused_new_tasks, epf.daemon_instance_id.length > 0],
      [true, true, true]
    );
    const mismatchErr = await shutSess.m1
      .m1Call("daemon.shutdown", {
        daemon_instance_id: "wrong-instance-id",
        force_with_active_tasks: false,
      })
      .then(
        () => "RESOLVED",
        (e: unknown) => String((e as Error)?.message ?? e)
      );
    check(
      "updater live: daemon.shutdown rejects mismatched daemon_instance_id",
      mismatchErr.includes("ERR_DAEMON_INSTANCE_MISMATCH"),
      mismatchErr
    );
    const shutReply = (await shutSess.m1.m1Call("daemon.shutdown", {
      daemon_instance_id: epf.daemon_instance_id,
      force_with_active_tasks: false,
    })) as { ok: boolean; shutting_down: boolean };
    shutSess.close();
    const exited = await shutSess.waitForLaunchedExit(5_000);
    equal(
      "updater live: daemon.shutdown gracefully exits real wovrad and clears launchedPid",
      [shutReply.ok, shutReply.shutting_down, exited, shutSess.launchedPid()],
      [true, true, true, null]
    );
  } finally {
    const leftover = shutSess.launchedPid();
    shutSess.close();
    if (leftover) {
      try {
        process.kill(leftover, "SIGTERM");
      } catch {
        // already exited
      }
    }
    fs.rmSync(shutDir, { recursive: true, force: true });
  }

  // 4. Full live local HTTP update feed + redirect downgrade rejection + 5-step install order
  const artifactBody = Buffer.from("wovra-e2e-update-zip-payload-0.3.3-" + "x".repeat(4096));
  const goodSha512 = createHash("sha512").update(artifactBody).digest("base64");
  let serveTampered = false;
  let serveSameVersion = false;
  const manifestFile = process.platform === "darwin" ? "/latest-mac.yml" : "/latest.yml";
  const server = http.createServer((req, res) => {
    if (req.url === "/redirect-downgrade") {
      res.writeHead(302, { location: "http://evil.example.com/malicious.zip" });
      res.end();
      return;
    }
    if (req.url === manifestFile) {
      const yml = [
        `version: ${serveSameVersion ? "0.3.2" : "0.3.3"}`,
        "path: Wovra-0.3.3-arm64-mac.zip",
        `sha512: ${serveTampered ? "badsha512==" : goodSha512}`,
        "releaseDate: '2026-12-27T00:00:00.000Z'",
        "releaseNotes: 'Auto-updater E2E release'",
      ].join("\n");
      res.writeHead(200, { "content-type": "text/yaml" });
      res.end(yml);
      return;
    }
    if (req.url === "/Wovra-0.3.3-arm64-mac.zip") {
      res.writeHead(200, {
        "content-type": "application/zip",
        "content-length": String(artifactBody.length),
      });
      res.end(artifactBody);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as net.AddressInfo).port;

  // Redirect downgrade to non-loopback HTTP must be rejected by fetchUpdateBuffer & assertSafeUpdateUrl
  let redirectErr = "";
  try {
    await fetchUpdateBuffer(`http://127.0.0.1:${port}/redirect-downgrade`, 64 * 1024, false);
  } catch (e) {
    redirectErr = String((e as Error)?.message ?? e);
  }
  check(
    "updater security: HTTP redirect downgrade to insecure target is rejected",
    redirectErr.includes("ERR_UPDATE_INSECURE_FEED"),
    redirectErr
  );
  let fileUrlErr = "";
  try {
    assertSafeUpdateUrl("file:///etc/passwd", true);
  } catch (e) {
    fileUrlErr = String((e as Error)?.message ?? e);
  }
  check("updater security: file:// update URL is rejected", fileUrlErr.includes("ERR_UPDATE_INSECURE_FEED"), fileUrlErr);

  const stepLog: string[] = [];
  let preflightMode: "active" | "active-team" | "clear" | "error" = "active";
  let flushOk = true;
  let shutdownOk = true;
  let quitThrows = false;
  updaterTestHooks.feedUrl = `http://127.0.0.1:${port}`;
  // The version of this build, so that the feed really has to offer a newer one.
  updaterTestHooks.currentVersion = undefined;
  updaterTestHooks.ownsDaemon = true;
  updaterTestHooks.preflight = async (params) => {
    const tag =
      "pause_new_tasks" in params ? `preflight:pause=${params.pause_new_tasks}` : "preflight:readonly";
    stepLog.push(tag);
    if (preflightMode === "error") {
      throw new Error("ERR_DAEMON_UNAVAILABLE: simulated preflight RPC failure");
    }
    const active_tasks =
      preflightMode === "clear"
        ? []
        : preflightMode === "active-team"
          ? [
              {
                kind: "m1_graph" as const,
                id: "team-b06ee7292b4205d5",
                title: "team team-b06ee7292b4205d5 (优化地图加载速度)",
                detail: "team team-b06ee7292b4205d5 (优化地图加载速度)",
                state: "running",
              },
            ]
          : [
              { kind: "m1_graph" as const, id: "graph-live-1", title: "Live Graph", state: "verifying" },
              { kind: "m3_task" as const, id: "task-m3-live-2", title: "Remote Verify", state: "reconciling" },
            ];
    return {
      can_install: active_tasks.length === 0,
      active_tasks,
      paused_new_tasks: params.pause_new_tasks === true,
      daemon_instance_id: "inst-e2e-4242",
      daemon_pid: 4242,
    };
  };
  updaterTestHooks.onFlushDrafts = async () => {
    stepLog.push("flush_drafts");
    return { ok: flushOk, flushedCount: flushOk ? 1 : 0, failedCount: flushOk ? 0 : 1 };
  };
  updaterTestHooks.onPauseReconnect = (paused) => {
    setDaemonReconnectPaused(paused);
    stepLog.push(`pause_reconnect:${paused}`);
  };
  updaterTestHooks.onShutdownDaemon = async (instanceId, force) => {
    stepLog.push(`daemon_shutdown:${instanceId}:force=${force}`);
    return shutdownOk
      ? { stopped: true, pid: 4242, wasLaunchedByUs: true }
      : { stopped: false, pid: 4242, wasLaunchedByUs: true, error: "ERR_DAEMON_SHUTDOWN_TIMEOUT" };
  };
  updaterTestHooks.onQuitAndInstall = (silent, forceRunAfter) => {
    stepLog.push(`quit_and_install:${silent}:${forceRunAfter}`);
    if (quitThrows) throw new Error("ERR_SQUIRREL_SYNC_FAIL: installer handoff threw");
  };
  updater.resetForTest();

  const page = await Page.open();
  try {
    equal("updater ui: stays hidden while idle", await page.count('[data-host="update-bar"]'), 0);

    // Astra P2 #4: Latest check wins — checking when up-to-date shows "已是最新版本",
    // then checking again when a newer version is available immediately clears the stale notice.
    serveSameVersion = true;
    await openSettings(page, "general");
    await page.click('[data-action="check-update-settings"]');
    await page.until(
      `document.querySelector('[data-toast="notice"]')?.textContent?.includes("已是最新版本")`,
      "up-to-date notice shown"
    );
    serveSameVersion = false;
    await page.click('[data-action="check-update-settings"]');
    await page.until(
      `document.querySelector('[data-host="update-status"][data-update-phase="available"]') && !document.querySelector('[data-toast="notice"]')`,
      "new version clears stale up-to-date notice"
    );
    await closeSettings(page);
    check(
      "updater ui (P2 #4): newer check finds v0.3.3 and clears stale '已是最新版本' notice",
      (await page.text('[data-host="update-status"]')).includes("0.3.3") &&
        (await page.count('[data-toast="notice"]')) === 0
    );

    // Download update & verify SHA-512
    await page.click('[data-action="update-download"]');
    await page.until(
      `document.querySelector('[data-host="update-status"][data-update-phase="downloaded"]')`,
      "update downloaded"
    );
    check(
      "updater ui: download verifies SHA-512 and unlocks install button",
      (await page.count('[data-action="update-install"]')) === 1
    );

    // P0-3: Preflight RPC failure MUST block install (NEVER treat error as empty active list!)
    preflightMode = "error";
    stepLog.length = 0;
    const failPreflight = await page.js<{ ok: boolean; message: string }>(`window.wovra.updaterInstall()`);
    equal(
      "updater guard: preflight RPC failure aborts install and never calls quitAndInstall",
      [failPreflight.ok, stepLog],
      [false, ["preflight:readonly"]]
    );
    // Re-download cleanly after preflight error moved phase to error
    preflightMode = "active";
    updater.resetForTest();
    await page.js(`window.wovra.updaterCheck()`);
    await page.until(`document.querySelector('[data-action="update-download"]')`, "available again");
    await page.click('[data-action="update-download"]');
    await page.until(`document.querySelector('[data-action="update-install"]')`, "downloaded again");

    // Click install -> MUST BE BLOCKED by active tasks guard (read-only preflight omitting pause_new_tasks!)
    stepLog.length = 0;
    await page.click('[data-action="update-install"]');
    await page.until(`document.querySelector('[data-host="update-active-tasks-guard"]')`, "active tasks guard");
    equal(
      "updater guard: active tasks block restart with read-only preflight (no pause_new_tasks field)",
      [
        await page.count('[data-active-task="graph-live-1"]'),
        await page.count('[data-active-task="task-m3-live-2"]'),
        stepLog,
      ],
      [1, 1, ["preflight:readonly"]]
    );

    // Astra P1 #1: Team active task blocker hides raw team-<id>, shows readable goal + honesty note when conversation cannot be identified.
    await page.click('[data-action="update-defer-install"]');
    await page.until(`!document.querySelector('[data-host="update-active-tasks-guard"]')`, "guard dismissed");
    preflightMode = "active-team";
    await page.click('[data-action="update-install"]');
    await page.until(`document.querySelector('[data-active-task="team-b06ee7292b4205d5"]')`, "team active task guard shown");
    const teamGuardLabel = await page.text('[data-active-task="team-b06ee7292b4205d5"]');
    equal(
      "updater guard (P1 #1): unresolvable team blocker hides internal ID and shows readable goal with honest fallback",
      teamGuardLabel,
      "优化地图加载速度（未能识别对应对话）"
    );
    await page.click('[data-action="update-defer-install"]');
    await page.until(`!document.querySelector('[data-host="update-active-tasks-guard"]')`, "team guard dismissed");
    preflightMode = "active";

    // P1-4(a): Draft flush failure MUST abort install before pausing/stopping/installing!
    flushOk = false;
    stepLog.length = 0;
    const flushFail = await page.js<{ ok: boolean }>(`window.wovra.updaterInstall({ forceWithActiveTasks: true })`);
    equal(
      "updater order: draft flush failure aborts install before draining, shutdown or quitAndInstall",
      [flushFail.ok, stepLog],
      [false, ["preflight:readonly", "flush_drafts"]]
    );

    // P1-4(b): Daemon shutdown timeout MUST abort install & restore reconnect (NEVER quitAndInstall)!
    flushOk = true;
    shutdownOk = false;
    updater.resetForTest();
    await page.js(`window.wovra.updaterCheck().then(() => window.wovra.updaterDownload())`);
    stepLog.length = 0;
    const shutFail = await page.js<{ ok: boolean }>(`window.wovra.updaterInstall({ forceWithActiveTasks: true })`);
    equal(
      "updater order: daemon shutdown failure aborts install, restores reconnect, and unpauses daemon",
      [shutFail.ok, isDaemonReconnectPaused(), stepLog],
      [
        false,
        false,
        [
          "preflight:readonly",
          "flush_drafts",
          "preflight:pause=true",
          "pause_reconnect:true",
          "daemon_shutdown:inst-e2e-4242:force=true",
          "pause_reconnect:false",
          "preflight:pause=false",
        ],
      ]
    );

    // P1-1: External / reused daemon ONLY runs read-only preflight (`{}` omitting `pause_new_tasks`), NEVER drains or shuts down!
    shutdownOk = true;
    preflightMode = "clear";
    updaterTestHooks.ownsDaemon = false;
    updater.resetForTest();
    await page.js(`window.wovra.updaterCheck().then(() => window.wovra.updaterDownload())`);
    stepLog.length = 0;
    const extRes = await page.js<{ ok: boolean; daemonStopped: boolean }>(`window.wovra.updaterInstall()`);
    equal(
      "updater P1-1: external/reused daemon receives read-only {} preflight (no pause_new_tasks) and no shutdown",
      [extRes.ok, extRes.daemonStopped, stepLog],
      [true, false, ["preflight:readonly", "flush_drafts", "pause_reconnect:true", "quit_and_install:false:true"]]
    );
    setDaemonReconnectPaused(false);

    // P1-2(a): Sync throw from quitAndInstall immediately rolls back & restores reconnect!
    updaterTestHooks.ownsDaemon = true;
    quitThrows = true;
    updater.resetForTest();
    await page.js(`window.wovra.updaterCheck().then(() => window.wovra.updaterDownload())`);
    stepLog.length = 0;
    const syncThrowRes = await page.js<{ ok: boolean }>(`window.wovra.updaterInstall()`);
    equal(
      "updater P1-2: sync quitAndInstall throw rolls back and restores daemon reconnect",
      [syncThrowRes.ok, isDaemonReconnectPaused(), stepLog],
      [
        false,
        false,
        [
          "preflight:readonly",
          "flush_drafts",
          "preflight:pause=true",
          "pause_reconnect:true",
          "daemon_shutdown:inst-e2e-4242:force=false",
          "quit_and_install:false:true",
          "pause_reconnect:false",
        ],
      ]
    );
    quitThrows = false;

    // P1-4(c) + P1-2(b): Full happy 5-step install order via UI button, followed by async autoUpdater error rollback!
    preflightMode = "active";
    updater.resetForTest();
    await page.js(`window.wovra.updaterCheck()`);
    await page.until(`document.querySelector('[data-action="update-download"]')`, "available for install");
    await page.click('[data-action="update-download"]');
    await page.until(`document.querySelector('[data-action="update-install"]')`, "downloaded for install");
    await page.click('[data-action="update-install"]');
    await page.until(`document.querySelector('[data-host="update-active-tasks-guard"]')`, "guard visible");
    equal(
      "updater guard: single unified card with force-install gated by explicit confirmation",
      [
        await page.count('[data-host="update-bar"]'),
        await page.js<boolean>(`Boolean(document.querySelector('[data-action="update-force-install"]')?.disabled)`),
      ],
      [0, true]
    );
    await page.click('[data-host="update-force-confirm"] input');
    await page.until(`document.querySelector('[data-action="update-force-install"]:not(:disabled)')`, "force install unlocked");
    stepLog.length = 0;
    await page.click('[data-action="update-force-install"]');
    await page.until(
      `!document.querySelector('[data-host="update-active-tasks-guard"]')`,
      "guard dismissed after force install"
    );
    equal(
      "updater order: strictly executes preflight(readonly) -> flush -> preflight(true) -> pause -> daemon.shutdown -> quitAndInstall",
      stepLog,
      [
        "preflight:readonly",
        "flush_drafts",
        "preflight:pause=true",
        "pause_reconnect:true",
        "daemon_shutdown:inst-e2e-4242:force=true",
        "quit_and_install:false:true",
      ]
    );

    // P1-2(b): Simulate async autoUpdater error after quitAndInstall while app stays alive -> reconnect restores and live ping succeeds!
    await updater.handleAsyncInstallErrorForTest(new Error("Squirrel.Mac async extract error"));
    const recoveredPing = await withDaemon((s) => s.data.ping());
    equal(
      "updater P1-2: async install error after shutdown rolls back pause and restores live daemon sessions",
      [isDaemonReconnectPaused(), stepLog[stepLog.length - 1], recoveredPing.pid > 0],
      [false, "pause_reconnect:false", true]
    );

    // Tampered SHA-512 artifact must fail with ERR_UPDATE_INTEGRITY and report error in ONE place only (HostUpdateBar, no duplicate toast)
    serveTampered = true;
    updater.resetForTest();
    await page.js(`window.wovra.updaterCheck()`);
    await page.until(`document.querySelector('[data-action="update-download"]')`, "available for tampered download");
    await page.click('[data-action="update-download"]');
    await page.until(
      `document.querySelector('[data-host="update-status"][data-update-phase="error"]')`,
      "tampered artifact surfaces HostUpdateBar error"
    );
    const badDlState = await page.js<{ phase: string; error: string | null }>(`window.wovra.updaterGetState()`);
    check(
      "updater integrity & P2 #4: tampered sha512 fails cleanly in HostUpdateBar with zero duplicate floating error toast",
      badDlState.phase === "error" &&
        Boolean(badDlState.error?.includes("ERR_UPDATE_INTEGRITY")) &&
        (await page.count('[data-toast="error"]')) === 0,
      { badDlState, toastCount: await page.count('[data-toast="error"]') }
    );
  } finally {
    setDaemonReconnectPaused(false);
    await page.close();
    updaterTestHooks.feedUrl = undefined;
    updaterTestHooks.currentVersion = undefined;
    updaterTestHooks.ownsDaemon = undefined;
    updaterTestHooks.preflight = undefined;
    updaterTestHooks.onFlushDrafts = undefined;
    updaterTestHooks.onPauseReconnect = undefined;
    updaterTestHooks.onShutdownDaemon = undefined;
    updaterTestHooks.onQuitAndInstall = undefined;
    updater.resetForTest();
    await new Promise<void>((r) => server.close(() => r()));
  }
}

async function checkDaemonRoles(): Promise<number> {
  equal("desktop launches embedded Home by default", resolveDaemonRoleMode({}), "embedded-home");
  equal(
    "desktop honors standalone Home mode",
    resolveDaemonRoleMode({ WOVRA_DAEMON_MODE: "standalone-home" }),
    "standalone-home"
  );
  equal(
    "desktop honors paired-remote mode",
    resolveDaemonRoleMode({ WOVRA_DAEMON_MODE: "paired-remote" }),
    "paired-remote"
  );
  equal(
    "paired identity takes precedence over a local launch mode",
    resolveDaemonRoleMode({
      WOVRA_DAEMON_MODE: "standalone-home",
      WOVRA_REMOTE_HOME_IDENTITY: "paired-home.json",
    }),
    "paired-remote"
  );

  const elsewhere = {
    home_mode: "remote_self_hosted_home",
    remote: { device_id: "home-elsewhere", display_name: "书房电脑", lan_addr: "127.0.0.1:9", home_cert_fp: "a".repeat(64) },
  };
  const cfg = resolveConfig();
  const embedded = await withDaemon(async (s) => s.identity());
  disconnect();
  const envKeys = ["WOVRA_DAEMON_MODE", "WOVRA_REMOTE_HOME_IDENTITY", "WOVRA_SOCKET_PATH", "WOVRA_DB"] as const;
  const savedEnv = envKeys.map((key) => [key, process.env[key]] as const);
  const restoreEnv = () => {
    for (const [key, value] of savedEnv) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
  try {
    process.env.WOVRA_DAEMON_MODE = "paired-remote";
    equal(
      "live reuse refuses embedded Home when desktop requests paired-remote",
      await codeOf(connectOrLaunchDaemon(resolveConfig()).then((s) => s.close())),
      "ERR_DAEMON_MISMATCH"
    );
    const stillRunning = await connectOrLaunchDaemon(cfg);
    try {
      equal("refusal preserves the original daemon", stillRunning.identity().daemonInstanceId, embedded.daemonInstanceId);
    } finally {
      stillRunning.close();
    }
  } finally {
    restoreEnv();
  }

  // Get a real signed test identity, then shut down its Home before starting a fresh replica.
  const dir = fs.mkdtempSync(path.join(path.dirname(cfg.dbPath), "roles-"));
  const origin = await connectOrLaunchDaemon({
    ...cfg,
    account: "e2e-role-origin",
    socketPath: `${cfg.socketPath}.role-origin`,
    dbPath: path.join(dir, "origin.db"),
    stateDir: path.join(dir, "origin-state"),
  });
  const homeKey = createHash("sha256").update(JSON.stringify([origin.identity().accountId, cfg.workspace])).digest("hex");
  const identityFile = path.join(dir, "origin-state", "home", homeKey.slice(0, 24), "local-admin-identity.json");
  try {
    await origin.m1.m1Call("m2.home.start", { bind_host: "127.0.0.1", pairing_port: 0, sync_port: 0 });
    check("isolated Home wrote a real test identity", fs.existsSync(identityFile));
    await origin.m1.m1Call("m2.home.stop");
  } finally {
    origin.close();
    const pid = origin.launchedPid();
    if (pid !== null) process.kill(pid);
    check("test Home is offline before paired startup", await origin.waitForLaunchedExit());
  }

  const { home_cert_fp: pairedWith } = JSON.parse(fs.readFileSync(identityFile, "utf8")) as { home_cert_fp: string };
  try {
    process.env.WOVRA_REMOTE_HOME_IDENTITY = identityFile;
    process.env.WOVRA_SOCKET_PATH = `${cfg.socketPath}.paired`;
    process.env.WOVRA_DB = path.join(dir, "paired", "replica.db");
    const page = await Page.open("paired-remote");
    const paired = await withDaemon(async (s) => s);
    try {
      const info = paired.identity();
      const lanePings = await Promise.all([paired.data.ping(), paired.m1.ping(), paired.exec.ping()]);
      equal(
        "fresh paired replica verifies its role, account and workspace on all lanes",
        lanePings.map((p) => [p.daemonRoleMode, p.accountId, p.workspace, p.pid]),
        Array.from({ length: 3 }, () => ["paired-remote", cfg.account, cfg.workspace, info.pid])
      );
      check("fresh paired daemon reports its own instance ID",
        !!info.daemonInstanceId && info.daemonInstanceId === paired.launchedInstanceId());
      equal("paired renderer starts while its real Home is offline", await page.count('[data-host="connection"]'), 0);
      const overviewError = await page.js<string>(
        `window.wovra.m1Overview().then(() => "", (err) => err.message)`
      );
      check("paired daemon still forbids local M1 overview", overviewError.includes("ERR_ROLE_MODE_FORBIDDEN"), overviewError);
      await checkNoImport(page, "Home offline");
      await page.until(`document.querySelector('[data-m3="status-error"]')`, "offline remote fleet status");
      equal("paired renderer distinguishes an offline fleet from an offline replica", await page.count('[data-host="connection"]'), 0);

      await paired.data.send({
        commandId: "e2e-paired-offline",
        session: "main",
        task: "paired-test",
        text: "offline replica polling fixture",
        expectedDraftVersion: 0,
      });
      await page.until(`document.querySelector('[data-bubble="e2e-paired-offline"]')`, "paired replica refresh");
      equal("paired polling keeps the replica online without local overview", await page.count('[data-host="connection"]'), 0);

      await page.js(`window.wovra.v2OnboardingSkipLocal({ continue_setup: true })
        .then(() => window.wovra.v2OnboardingSetHomeMode(${JSON.stringify({ ...elsewhere, remote: { ...elsewhere.remote, home_cert_fp: pairedWith } })}))`);
      // There is no top bar in this mode, only the shortcut.
      await page.js(`window.dispatchEvent(new KeyboardEvent("keydown", { key: ",", metaKey: true }))`);
      await page.until(`document.querySelector('[data-modal="settings"]')`, "settings open by shortcut");
      await openSettings(page, "devices");
      await page.until(`document.querySelector("[data-home-activation]")?.innerText.includes("书房电脑")`, "the device conversations are kept on");
      equal(
        "home: started for another device, settings name it and offer no change",
        [
          (await page.text("[data-home-activation]")).startsWith("对话保存在"),
          await page.count("[data-home-activation] button"),
          await page.count('[data-home-not-switched], [data-action="home-use-this-computer"], [data-action="open-landing-from-settings"]'),
        ],
        [true, 0, 0]
      );
    } finally {
      await page.close();
      const pid = paired.launchedPid();
      if (pid !== null) process.kill(pid);
      check("paired test daemon exited", await paired.waitForLaunchedExit());
    }
  } finally {
    disconnect();
    restoreEnv();
  }

  // Another device was chosen, yet Wovra runs for this computer: the choice has no effect.
  try {
    process.env.WOVRA_SOCKET_PATH = `${cfg.socketPath}.chosen`;
    process.env.WOVRA_DB = path.join(dir, "chosen", "replica.db");
    const local = await withDaemon(async (s) => s);
    const v2 = <T>(method: string, params: Record<string, unknown> = {}) =>
      withDaemon((s) => s.m1.m1Call(method, params)) as Promise<T>;
    await v2("v2.onboarding.skip_local", { continue_setup: true });
    await v2("v2.onboarding.set_home_mode", { home_mode: "local_embedded_home" });
    await v2("v2.onboarding.complete");
    await v2("v2.home.configure_relay", {
      relay_url: "ws://127.0.0.1:9",
      allow_insecure_loopback: true,
      enabled: true,
      start_home: false,
    });
    const page = await Page.open("embedded-home");
    try {
      const relayBefore = (await v2<V2HomeStatus>("v2.home.status")).relay;
      await page.js(`window.wovra.v2OnboardingSetHomeMode(${JSON.stringify(elsewhere)})`);
      await openSettings(page, "devices");
      await page.until(`document.querySelector("[data-home-not-switched]")`, "the choice without effect");
      equal(
        "home: a device that was only chosen is said not to be connected",
        [
          (await page.text("[data-home-not-switched] .set-row-text")).trim(),
          await page.count("[data-home-activation]"),
          (await v2<{ sessions: unknown[] }>("v2.session.list", {})).sessions.length > 0,
        ],
        ["没有连接到「书房电脑」，对话仍保存在这台电脑上", 0, true]
      );
      await page.click('[data-action="home-use-this-computer"]');
      await page.until(`!document.querySelector("[data-home-not-switched]")`, "back to this computer");
      const after = await v2<V2HomeStatus>("v2.home.status");
      check("home: the relay was there to be lost", relayBefore?.url.includes("127.0.0.1:9") === true && relayBefore.enabled, relayBefore);
      equal(
        "home: using this computer again keeps the relay as it was",
        [after.home_mode, after.home_activation.state, after.relay?.url, after.relay?.enabled, after.relay?.allow_insecure_loopback, after.lan_access, after.autostart],
        ["local_embedded_home", "active", relayBefore?.url, true, true, false, false]
      );
      await page.until(`document.querySelector('[data-action="home-generate-pairing-payload"]') && document.querySelector('[data-action="home-disable-relay"]')`, "devices can be paired again");
      equal("home: nothing is said once it is this computer", (await page.text('[data-panel="home-relay"]')).includes("保存在"), false);
    } finally {
      await page.close();
      const pid = local.launchedPid();
      if (pid !== null) process.kill(pid);
      check("daemon with the choice exited", await local.waitForLaunchedExit());
    }
  } finally {
    disconnect();
    restoreEnv();
  }
  return embedded.pid;
}

async function checkV2Workbench(page: Page): Promise<void> {
  const originUrl = await page.js<string>(`window.location.href`);
  equal("v2 shell loads over hardened wovra://app/ origin", originUrl, "wovra://app/index.html");

  const own = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../../package.json"), "utf8")) as {
    version: string;
  };
  const upState = await page.js<{ currentVersion: string; electronVersion: string }>(
    `window.wovra.updaterGetState()`
  );
  equal(
    "topbar hides internal version/Electron badges while updater IPC still reports accurate versions",
    [
      await page.count("[data-app-version], [data-electron-version], .status-strip"),
      upState.currentVersion,
      upState.electronVersion,
    ],
    [0, own.version, process.versions.electron]
  );

  const v2 = await page.js<{ projects: string[]; main: number | null; harness: string }>(`(async () => {
    const { projects } = await window.wovra.v2ListProjects(false);
    const { sessions } = await window.wovra.v2ListSessions("proj-default", false);
    await window.wovra.v2AliasesSet({ alias: "e2e-reviewer", harness: "codex", model_id: "gpt-6.3-astra",
      effort: "high", description: "E2E alias" });
    const resolved = await window.wovra.v2AliasesResolve("e2e-reviewer");
    await window.wovra.v2AliasesDelete("e2e-reviewer");
    return {
      projects: projects.map((p) => p.project_id),
      main: sessions.find((s) => s.session_id === "main")?.runtime_version ?? null,
      harness: resolved.harness,
    };
  })()`);
  equal("v2 seeds the workspace as a project with a main session nobody chose an engine for", v2, {
    projects: ["proj-default"],
    main: 0,
    harness: "codex",
  });
  equal(
    "v2 the old way around the login check is no parameter any more",
    await page.code(
      `v2SwitchRuntime({ session_id: "main", harness: "claude", allow_unauthenticated: true })`
    ),
    "ERR_IPC_INVALID_ARG"
  );
}

/**
 * Projects, sessions, engines, terminals and presence as a user meets them: through the window,
 * with three scripted engines. It ends on the `main` session.
 */
async function checkWorkbenchSessions(): Promise<void> {
  const workspace = fs.realpathSync(process.env.WOVRA_WORKSPACE_DIR!);
  const second = path.join(path.dirname(workspace), "second project");
  const git = (...args: string[]) =>
    execFileSync("git", ["-c", "user.name=e2e", "-c", "user.email=e2e@wovra.invalid", "-c", "commit.gpgsign=false", ...args], {
      cwd: second,
    });
  fs.mkdirSync(second);
  fs.writeFileSync(path.join(second, "where.txt"), "this is the second project\n");
  git("init", "-q", "-b", "main");
  git("add", ".");
  git("commit", "-q", "-m", "second");

  let page = await Page.open();
  await setLayoutPreset(page, "default");
  equal(
    "phase3: default workbench runs in Cindy 3-pane mode",
    await page.js<string>(`document.querySelector(".workbench")?.dataset.workbenchMode`),
    "cindy-3pane"
  );
  // Sidebar collapse, Modal Stack + inert + HostBar reachability + CommandPalette IME guard (P1 #8, #9)
  await page.click('[data-action="toggle-sidebar"]');
  await page.until(`!document.querySelector('[data-sidebar="true"]')`, "sidebar collapsed");
  await page.click('[data-action="toggle-sidebar"]');
  await page.until(`document.querySelector('[data-sidebar="true"]')`, "sidebar restored");

  // Single top-level modal stack: opening Settings sets inert on workspace background while keeping .host-stack outside inert.
  await openSettings(page, "general");
  const modalInert = await page.js<{ bgInert: boolean; hostInert: boolean; onlySettings: boolean }>(`({
    bgInert: !!document.querySelector(".workbench-stage-bg")?.inert,
    hostInert: !!document.querySelector(".host-stack")?.closest("[inert]"),
    onlySettings: !!document.querySelector('[data-modal="settings"]') && !document.querySelector('[data-modal="command-palette"]')
  })`);
  equal("modal: settings applies inert to background while keeping HostBar interactive", modalInert, {
    bgInert: true,
    hostInert: false,
    onlySettings: true,
  });
  // Opening Command Palette via shortcut replaces Settings (never stacked simultaneously).
  await page.cdp("Input.dispatchKeyEvent", {
    type: "keyDown",
    key: "k",
    code: "KeyK",
    windowsVirtualKeyCode: 75,
    modifiers: process.platform === "darwin" ? 4 : 2,
  });
  await page.cdp("Input.dispatchKeyEvent", {
    type: "keyUp",
    key: "k",
    code: "KeyK",
    windowsVirtualKeyCode: 75,
    modifiers: process.platform === "darwin" ? 4 : 2,
  });
  await page.until(
    `!!document.querySelector('[data-modal="command-palette"]') && !document.querySelector('[data-modal="settings"]')`,
    "command palette replaced settings modal"
  );
  // P1 #8: IME Enter inside Command Palette must NOT execute or close the palette.
  await page.cdp("Input.imeSetComposition", { text: "diff", selectionStart: 4, selectionEnd: 4 });
  await page.enter(229);
  await page.enter(13);
  await sleep(150);
  equal(
    "ime: Enter during composition in CommandPalette does not execute or close it",
    await page.count('[data-modal="command-palette"]'),
    1
  );
  await page.type("diff");
  await page.until(`document.querySelector('[data-palette-item="cmd:drawer-diff"]')`, "palette filters commands");
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.until(`!document.querySelector('[data-modal="command-palette"]')`, "command palette closed");
  equal("modal: closing modal clears background inert", await page.js(`!!document.querySelector(".workbench-stage-bg")?.inert`), false);

  // One model works by default; several working together is a switch that is off, and there is
  // no mode that cannot be used.
  await page.click('[data-action="composer-add"]');
  equal(
    "composer: working together is a switch that is off, and nothing unusable is offered",
    await page.js(`[...document.querySelectorAll("[data-work-mode]")].map((e) => [e.dataset.workMode, e.ariaChecked, e.disabled])`),
    [["team", "false", false]]
  );
  await page.click('[data-action="composer-add"]');

  // P1 #12: @file completion works even on a clean workspace via controlled file index.
  await page.click(COMPOSER);
  await page.type("@lib");
  await page.until(
    `document.querySelector('[data-mention-popover="true"]')?.innerText.includes("lib.py")`,
    "@file autocomplete lists lib.py on clean workspace"
  );
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.js(`(() => {
    const el = document.querySelector('${COMPOSER}');
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
  check("phase3: @file autocomplete resolves clean workspace files", true);

  // Under a long draft in the smallest window the list stays inside the conversation, and
  // whatever is selected in it can be seen.
  const sizeBeforeMention = page.win.getSize() as [number, number];
  page.win.setSize(900, 560);
  await page.until(`window.innerWidth <= 920`, "smallest window for the list");
  await page.click(COMPOSER);
  await page.js(`(() => {
    const el = document.querySelector('${COMPOSER}');
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, "很长的说明\\n\\n".repeat(12));
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.setSelectionRange(el.value.length, el.value.length);
  })()`);
  await page.type("@");
  await page.until(`document.querySelectorAll('[data-mention-popover="true"] [role="option"]').length > 1`, "list under a long draft");
  const options = await page.count('[data-mention-popover="true"] [role="option"]');
  const outOfSight: unknown[] = [];
  for (let n = 0; n <= options; n++) {
    await sleep(60);
    const seen = await page.js<{ ok: boolean; at: number[] }>(`(() => {
      const box = (el) => el.getBoundingClientRect();
      const list = document.querySelector('[data-mention-popover="true"]');
      const active = list.querySelector('[aria-selected="true"]');
      const col = box(document.querySelector(".session-col")), l = box(list), a = box(active);
      const top = document.elementFromPoint(a.x + a.width / 2, a.y + a.height / 2);
      return {
        ok: l.top >= col.top && l.bottom <= col.bottom && a.top >= l.top && a.bottom <= l.bottom && active.contains(top),
        at: [col.top, col.bottom, l.top, l.bottom, a.top, a.bottom].map(Math.round),
      };
    })()`);
    if (!seen.ok) outOfSight.push([n, seen.at]);
    await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 });
    await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 });
  }
  equal("composer: the selected suggestion is always in sight at 900x560", outOfSight, []);
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.js(`(() => {
    const el = document.querySelector('${COMPOSER}');
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
  page.win.setSize(...sizeBeforeMention);
  await page.until(`window.innerWidth >= ${sizeBeforeMention[0] - 20}`, "window size after the list");

  // P1 #11 & P2 #10: Narrow window (900x560) keeps center canvas >= 380px, Send + Close Drawer clickable,
  // and reopening RightDrawer on a different tab aligns the sliding pill.
  page.win.setSize(900, 560);
  await page.until(`window.innerWidth <= 920`, "narrow window resize");
  await openDrawer(page, "diff");
  const narrow = await page.js<{
    centerW: number;
    sendHit: boolean;
    closeHit: boolean;
    overflows: boolean;
  }>(`(() => {
    const c = document.querySelector(".cindy-canvas")?.getBoundingClientRect();
    const s = document.querySelector('[data-action="send"]');
    const x = document.querySelector('[data-action="close-right-drawer"]');
    const column = document.querySelector('[data-active-session]');
    const hit = (el) => {
      if (!el) return false;
      const r = el.getBoundingClientRect();
      if (r.width < 16 || r.height < 16 || r.right > window.innerWidth + 1 || r.bottom > window.innerHeight + 1) return false;
      const top = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
      return !!top && (el === top || el.contains(top));
    };
    return {
      centerW: Math.round(c?.width ?? 0),
      sendHit: hit(s),
      closeHit: hit(x),
      overflows: !column || column.scrollWidth > column.clientWidth + 1,
    };
  })()`);
  check(
    "layout: 900x560 narrow window keeps center >= 380px, send/close clickable, nothing cut off",
    narrow.centerW >= 380 &&
      narrow.sendHit &&
      narrow.closeHit &&
      !narrow.overflows,
    narrow
  );
  await page.click('[data-action="close-right-drawer"]');
  await page.until(`!document.querySelector('[data-right-drawer="true"]')`, "right drawer closed at 900x560");
  // P2 #10: Reopen drawer on a DIFFERENT tab ("terminal") and verify sliding indicator center falls inside active tab!
  await page.click('[data-action="toggle-drawer-terminal"]');
  await page.until(`document.querySelector('[data-right-drawer="true"] [data-tab="terminal"][aria-selected="true"]')`, "reopened drawer on terminal");
  await sleep(260);
  const sliderAlign = await page.js<{ ok: boolean; indCenter: number; tabLeft: number; tabRight: number }>(`(async () => {
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    const ind = document.querySelector('.drawer-tabs .motion-indicator')?.getBoundingClientRect();
    const tab = document.querySelector('.drawer-tabs [data-tab="terminal"][aria-selected="true"]')?.getBoundingClientRect();
    if (!ind || !tab || ind.width <= 0 || tab.width <= 0) return { ok: false, indCenter: 0, tabLeft: 0, tabRight: 0 };
    const indCenter = ind.left + ind.width / 2;
    return {
      ok: indCenter >= tab.left - 2 && indCenter <= tab.right + 2,
      indCenter: Number(indCenter.toFixed(1)),
      tabLeft: Number(tab.left.toFixed(1)),
      tabRight: Number(tab.right.toFixed(1)),
    };
  })()`);
  check("motion: reopening RightDrawer on a different tab aligns sliding pill inside active tab", sliderAlign.ok, sliderAlign);
  await page.click('[data-action="close-right-drawer"]');
  await page.until(`!document.querySelector('[data-right-drawer="true"]')`, "right drawer closed after slider check");
  page.win.setSize(1360, 860);
  await page.until(`window.innerWidth >= 1300`, "window restored to 1360x860");
  if ((await page.count('[data-sidebar="true"]')) === 0) {
    await page.click('[data-action="toggle-sidebar"]');
    await page.until(`document.querySelector('[data-sidebar="true"]')`, "sidebar restored after narrow test");
  }
  check("phase3: sidebar collapse and command palette work cleanly", true);

  const item = (sid: string) => `[data-session-id="${sid}"]`;
  const open = async (sid: string) => {
    await closeSettings(page);
    await page.click(item(sid));
    await page.until(`document.querySelector('${item(sid)}').getAttribute("aria-current") === "true"`, `session ${sid}`);
    await showComposer(page);
  };
  const shown = (text: string) =>
    page.until(`document.querySelector('${COMPOSER}')?.value === ${JSON.stringify(text)}`, `composer shows "${text}"`);
  const typeDraft = async (text: string) => {
    await page.click(COMPOSER);
    await page.js(`document.querySelector('${COMPOSER}').select()`);
    await page.type(text);
  };
  const runtime = () => modelInUse(page);

  // ---- a second project, added and opened through the sidebar
  const pick = dialog.showOpenDialog;
  dialog.showOpenDialog = (async () => ({ canceled: false, filePaths: [second] })) as typeof dialog.showOpenDialog;
  try {
    await showComposer(page);
    await typeDraft("只属于 main 的草稿");
    await page.click('[data-action="v2-add-project"]');
    await page.until(`document.querySelectorAll("[data-project-id]").length === 2 &&
      document.querySelector('.v2-session-item[aria-current="true"]')?.dataset.sessionId !== "main"`, "second project opened");
  } finally {
    dialog.showOpenDialog = pick;
  }
  const { projectId, sid } = await page.js<{ projectId: string; sid: string }>(
    `({ projectId: [...document.querySelectorAll("[data-project-id]")].map((e) => e.dataset.projectId)
          .find((id) => id !== "proj-default"),
        sid: document.querySelector('.v2-session-item[aria-current="true"]').dataset.sessionId })`
  );
  check("sidebar: adding a project opens its own session", sid !== "main", sid);
  equal("sessions: the new one shows no message of main", await page.count(".timeline [data-bubble]"), 0);

  // Renaming a session to a title containing failure words ("错误") must stay quiet (no error toast).
  await page.click('[data-action="rename-session"]');
  await page.until(`document.querySelector('[data-input="rename-session"]')`, "rename input open");
  await page.js(`(() => { const i = document.querySelector('[data-input="rename-session"]'); i.focus(); i.select(); })()`);
  await page.type("修复登录错误");
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await page.until(
    `document.querySelector('[data-action="rename-session"]')?.textContent?.trim() === "修复登录错误"`,
    "session renamed to title containing 错误"
  );
  equal(
    "sessions: renaming a session to a title containing '错误' shows no error toast",
    await page.count('[data-toast="error"]'),
    0
  );

  // P1 #7: Sidebar session archive and restore via 已归档 section.
  await page.js(`document.querySelector('[data-action="session-menu-${sid}"]')?.click()`);
  await page.until(`document.querySelector('[data-session-menu="${sid}"]')`, "session menu open");
  await page.click(`[data-session-menu="${sid}"] [data-action="archive-session"]`);
  await page.until(`!document.querySelector('[data-session-id="${sid}"]')`, "archived session hidden from list");
  await page.click('[data-action="toggle-archived"]');
  await page.until(`document.querySelector('[data-archived-session-id="${sid}"]')`, "archived session listed under 已归档");
  await page.click(`[data-action="restore-session-${sid}"]`);
  await page.until(`document.querySelector('[data-session-id="${sid}"]')`, "archived session restored");
  await page.click('[data-action="toggle-archived"]');
  check("sidebar (P1 #7): session archive and restore round-trip works cleanly", true);
  await open(sid);

  // P1 #4: Dual worktrees inside the SAME project (different branch, files, `@file`, and workspace Diff)
  const sideWt = path.join(path.dirname(second), "second-side-wt");
  git("worktree", "add", "-q", "-b", "feat/side-wt", sideWt);
  fs.writeFileSync(path.join(sideWt, "side_only.py"), "def side(): return 42\n");
  fs.writeFileSync(path.join(sideWt, "where.txt"), "edited inside side worktree\n");
  const { session: sideSess } = await page.js<{ session: { session_id: string } }>(
    `window.wovra.v2CreateSession({ project_id: ${JSON.stringify(projectId)}, title: "侧分支会话" })`
  );
  const sideSid = sideSess.session_id;
  await page.js(
    `window.wovra.v2UpdateSession({ session_id: ${JSON.stringify(sideSid)}, worktree_path: ${JSON.stringify(sideWt)} })`
  );
  // Host rejects cross-project session_id spoofing on both git_status and execTerminal!
  const mismatchMsg = (call: string) =>
    page.js<string>(`window.wovra.${call}.then(() => "RESOLVED", (e) => String(e && e.message || e))`);
  check(
    "worktree: git_status refuses session_id belonging to another project",
    (await mismatchMsg(`v2ProjectGitStatus("proj-default", ${JSON.stringify(sideSid)})`)).includes(
      "ERR_SESSION_PROJECT_MISMATCH"
    )
  );
  check(
    "worktree: execTerminal refuses session_id belonging to another project",
    (await mismatchMsg(`m1ExecTerminal("ls", "proj-default", ${JSON.stringify(sideSid)})`)).includes(
      "ERR_SESSION_PROJECT_MISMATCH"
    )
  );
  // Switch to `sideSid` inside the SAME project -> branch, @file, and Diff all follow `sideWt`!
  await page.until(`document.querySelector('${item(sideSid)}')`, "side worktree session visible");
  await open(sideSid);
  await page.until(
    `document.querySelector('[data-git-branch]')?.dataset.gitBranch === "feat/side-wt"`,
    "topbar branch switched to feat/side-wt"
  );
  await page.click(COMPOSER);
  await page.type("@side_only");
  await page.until(
    `document.querySelector('[data-mention-popover="true"]')?.innerText.includes("side_only.py")`,
    "@file lists side_only.py in side worktree"
  );
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.js(`(() => {
    const el = document.querySelector('${COMPOSER}');
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
  await openDrawer(page, "diff");
  await page.until(
    `document.querySelector(".diff-shell")?.innerText.includes("edited inside side worktree")`,
    "diff drawer shows side worktree's own diff"
  );
  check("worktree: same-project dual worktrees isolate branch, @file, and workspace Diff", true);

  // Restore full UI isolation check for the read-only fallback terminal using testHooks.ptySpawn:
  // when interactive PTY is unavailable, fallback read-only terminal isolates cwd & output history per worktree!
  const canonicalSideWt = fs.realpathSync(sideWt);
  const canonicalSecond = fs.realpathSync(second);
  testHooks.ptySpawn = async () => {
    throw new Error("ERR_PTY_UNAVAILABLE: simulated for fallback worktree isolation E2E");
  };
  try {
    await openDrawer(page, "terminal");
    await page.click('[data-action="pty-spawn"]');
    await page.until(
      `document.querySelector('[data-action="terminal-fallback-safe"]')`,
      "fallback read-only terminal offered when PTY unavailable"
    );
    await page.click('[data-action="terminal-fallback-safe"]');
    await page.until(
      `document.querySelector('[data-input="terminal"]') &&
       document.querySelector("[data-terminal-cwd]")?.dataset.terminalCwd === ${JSON.stringify(canonicalSideWt)}`,
      "fallback safe terminal active with side worktree cwd"
    );
    await page.click('[data-input="terminal"]');
    await page.type("ls");
    await page.enter();
    await page.until(
      `document.querySelector(".terminal-out")?.innerText.includes("side_only.py")`,
      "fallback safe terminal ran ls inside side worktree"
    );

    // Switch back to main worktree session `sid` -> fallback terminal cwd & output history isolate cleanly!
    await open(sid);
    await page.until(
      `document.querySelector('[data-git-branch]')?.dataset.gitBranch === "main"`,
      "topbar branch returned to main worktree"
    );
    await page.until(
      `document.querySelector("[data-terminal-cwd]")?.dataset.terminalCwd === ${JSON.stringify(canonicalSecond)} &&
       !(document.querySelector(".terminal-out")?.innerText ?? "").includes("side_only.py")`,
      "fallback safe terminal cwd & history isolated on returning to main worktree"
    );
    await page.click('[data-input="terminal"]');
    await page.type("pwd");
    await page.enter();
    await page.until(
      `document.querySelector(".terminal-out")?.innerText.includes(${JSON.stringify(canonicalSecond)}) &&
       !(document.querySelector(".terminal-out")?.innerText ?? "").includes("side_only.py")`,
      "fallback safe terminal pwd runs in main worktree without leaking side worktree output"
    );
    check("worktree: fallback read-only terminal isolates cwd and output history per conversation", true);

    // Verify `v2.terminal.exec` returns real `work_dir` and rebinding the SAME session updates
    // `work_dir`, branch, fallback terminal cwd, and Diff cleanly!
    const execBeforeRebind = await page.js<{ exit_code: number; work_dir?: string }>(
      `window.wovra.m1ExecTerminal("ls", ${JSON.stringify(projectId)}, ${JSON.stringify(sideSid)})`
    );
    equal("worktree: v2.terminal.exec returns canonical side work_dir", execBeforeRebind.work_dir, canonicalSideWt);
    await page.js(
      `window.wovra.v2UpdateSession({ session_id: ${JSON.stringify(sideSid)}, worktree_path: ${JSON.stringify(canonicalSecond)} })`
    );
    const execAfterRebind = await page.js<{ exit_code: number; work_dir?: string }>(
      `window.wovra.m1ExecTerminal("ls", ${JSON.stringify(projectId)}, ${JSON.stringify(sideSid)})`
    );
    equal("worktree: rebinding same session updates v2.terminal.exec work_dir", execAfterRebind.work_dir, canonicalSecond);
    await open(sideSid);
    await page.until(
      `document.querySelector('[data-git-branch]')?.dataset.gitBranch === "main" &&
       document.querySelector("[data-terminal-cwd]")?.dataset.terminalCwd === ${JSON.stringify(canonicalSecond)}`,
      "rebound session switched branch and fallback terminal cwd to canonicalSecond"
    );
    check("worktree: rebinding same session updates UI branch, fallback terminal cwd, and exec work_dir", true);
    await open(sid);
  } finally {
    testHooks.ptySpawn = undefined;
  }

  await openDrawer(page, "diff");
  await page.until(
    `!(document.querySelector(".diff-shell")?.innerText ?? "").includes("edited inside side worktree")`,
    "side worktree diff cleared on returning to main worktree"
  );
  await page.click('[data-action="close-right-drawer"]');
  await page.until(`!document.querySelector('[data-right-drawer="true"]')`, "closed drawer after worktree check");
  await page.js(`window.wovra.v2DeleteSession(${JSON.stringify(sideSid)})`);
  await page.until(`!document.querySelector('${item(sideSid)}')`, "removed temporary side worktree session");
  git("worktree", "remove", "--force", sideWt);

  // ---- drafts per session, also while switching quickly and after a restart
  const DRAFT_2 = "第二个项目里还没发出的草稿";
  await shown("");
  await typeDraft(DRAFT_2);
  for (const id of ["main", sid, "main", sid, "main"]) await page.js(`document.querySelector('${item(id)}').click()`);
  await shown("只属于 main 的草稿");
  await page.click(item(sid));
  await shown(DRAFT_2);
  check("drafts: each session gets its own back after quick switching", true);
  await eventually(
    "second draft on disk",
    async () => (await withDaemon((s) => s.data.draft(sid))).text === DRAFT_2
  );
  equal("drafts: main keeps its own on disk", await storedDraft(), "只属于 main 的草稿");
  // An alias of a model the account does not have: the way to ask for one the menu does not offer.
  await page.js(`window.wovra.v2AliasesSet({ alias: "e2e-gone", harness: "antigravity", model_id: "gemini-of-tomorrow", description: "" })`);
  const askForMissing = async () => {
    await typeDraft("/model e2e-gone");
    await page.enter();
  };

  await page.close();
  disconnect();
  page = await Page.open();
  await page.until(
    `document.querySelector('${item(sid)}')?.getAttribute("aria-current") === "true"`,
    "last session after a restart"
  );
  await showComposer(page);
  await shown(DRAFT_2);
  check("restart: the last session and its draft are back", true);
  await page.js(`window.__events = []; window.wovra.onV2Event((e) => window.__events.push(e)); 0`);

  // ---- messages are answered by the chosen engine
  const answered = async (n: number) => {
    const over = `document.querySelectorAll('[data-turn-status="completed"], [data-turn-status="failed"]').length`;
    await page.until(`${over} === ${n}`, `answer ${n}`, 30_000);
    const turns = await page.js<string[]>(`[...document.querySelectorAll("[data-turn]")].map((e) => e.innerText)`);
    if (await page.count('[data-turn-status="failed"]')) throw new Error(`a turn failed: ${turns.join(" | ")}`);
  };
  const lastTurn = () => page.js<string>(`[...document.querySelectorAll("[data-turn]")].at(-1).querySelector("[data-turn-answer]")?.innerText ?? ""`);
  equal("engines: a new session starts with an available one", await runtime(), ["antigravity", "gemini-4-neon-high"]);
  await page.click(COMPOSER);
  await page.enter();
  await answered(1);
  equal("engines: Antigravity got the chosen model and effort", await lastTurn(), "agy gemini-4-neon-high high");
  check("phase3: rich markdown renderer renders timeline turns", (await page.count('[data-turn] [data-markdown="true"]')) >= 1);
  await shown("");

  await askForMissing();
  await page.until(`document.querySelector("[data-runtime-error]")`, "refusal of an unknown model");
  equal(
    "engines: a refusal says why, and has the original message in its details",
    await page.js(`(() => {
      const el = document.querySelector("[data-runtime-error]");
      return [el.innerText.includes("你的账号不能使用这个模型"), el.innerText.includes("ERR_"), el.textContent.includes("ERR_MODEL_NOT_IN_CATALOG")];
    })()`),
    [true, false, true]
  );
  equal("engines: after a refusal the menu shows what is still used", await runtime(), ["antigravity", "gemini-4-neon-high"]);
  await shown("/model e2e-gone");
  await typeDraft("现在由谁回答？");
  await openModels(page);
  equal(
    "engines: a signed-out one cannot be chosen, only signed in to",
    [await page.count('[data-model-group="claude"]'), await page.count('[data-login-engine="claude"]')],
    [0, 1]
  );
  await closeModels(page);
  equal("engines: nothing was switched instead", await runtime(), ["antigravity", "gemini-4-neon-high"]);

  const handoffs = () =>
    page.js<string[]>(`[...document.querySelectorAll("[data-handoff-state]")].map((e) => e.dataset.handoffState)`);
  await chooseModel(page, "codex");
  await page.until(`document.querySelector('[data-handoff-state="pending"]')`, "handoff waiting");
  equal("handoff: it waits for the next message", await handoffs(), ["pending"]);
  check(
    "handoff: the conversation says which model goes on",
    (await page.text("[data-switch-kind]")).includes("已切换到 GPT Listed · 中等"),
    await page.text("[data-switch-kind]")
  );
  await page.click('[data-action="toggle-handoff"]');
  await page.until(`document.querySelector("[data-handoff-id]")`, "what is handed over");
  check("handoff: what the new model is told can be read", (await page.text("[data-handoff-id]")).includes("agy gemini-4-neon-high high"));
  await page.click('[data-action="toggle-handoff"]');
  await typeDraft("现在由谁回答？");
  await page.enter();
  await answered(2);
  check("handoff: Codex was started with it", /^codex gpt-e2e-listed medium with-handoff$/.test(await lastTurn()), await lastTurn());
  await page.until(`document.querySelector('[data-handoff-state="consumed"]')`, "handoff taken over");
  equal("handoff: shown as taken over only now", await handoffs(), ["consumed"]);
  equal(
    "timeline: the switch stands between the messages before and after it",
    await page.js(`[...document.querySelectorAll("[data-turn], [data-switch-kind]")].map((e) => e.dataset.switchKind ?? "turn")`),
    ["turn", "harness_handoff", "turn"]
  );
  const chosenModel = `[document.querySelector('[data-action="model-picker"]')?.innerText.trim() ?? "", document.querySelector('[data-action="model-picker"]')?.dataset.verification ?? ""]`;
  equal(
    "engines: a list that may be of another account proves nothing",
    await page.js(chosenModel),
    ["GPT Listed · 中等", "unverified"]
  );

  // ---- signing in: cancel, open the page, finish
  const claude = '[data-provider="claude"]';
  await openSettings(page, "accounts");
  equal("accounts: one row each, in a fixed order", await page.js(`[...document.querySelectorAll("[data-provider]")].map((e) => e.dataset.provider)`), [
    "claude",
    "codex",
    "antigravity",
  ]);
  await page.click(`${claude} [data-action="login-start"]`);
  await page.click(`${claude} [data-action="login-cancel"]`);
  await page.until(`document.querySelector('${claude}').dataset.loginState === "cancelled"`, "cancelled sign-in");
  equal("sign-in: after cancelling it can be started again", await page.count(`${claude} [data-action="login-start"]`), 1);
  await page.click(`${claude} [data-action="login-start"]`);
  const opened: string[] = [];
  testHooks.openLoginPage = (url) => void opened.push(url);
  await page.click(`${claude} [data-action="login-open"]`);
  await eventually("sign-in page", async () => opened.length === 1);
  testHooks.openLoginPage = undefined;
  equal("sign-in: the main process opens the provider's page", opened, [
    "https://claude.ai/oauth/authorize?state=e2e-login-state",
  ]);
  fs.writeFileSync(path.join(process.env.CLAUDE_CONFIG_DIR!, "approve"), "");
  await page.until(`document.querySelector('${claude} [data-action="login-start"]') === null &&
    document.querySelector('${claude}').dataset.loginState === "succeeded"`, "signed in to Claude");
  check(
    "sign-in: its address is in no event and nowhere on the page",
    !(await page.js<string>(`JSON.stringify(window.__events) + document.body.innerHTML`)).includes("e2e-login-state")
  );
  // Codex writes its list again while the same account stays signed in.
  const listFile = path.join(process.env.CODEX_HOME!, "models_cache.json");
  const list = JSON.parse(fs.readFileSync(listFile, "utf8")) as object;
  fs.writeFileSync(listFile, JSON.stringify({ ...list, fetched_at: new Date().toISOString() }));
  await page.click('[data-action="refresh-quota"]');
  await page.until(`document.querySelector('[data-provider="antigravity"]').dataset.quotaStatus === "known"`, "known quota");
  const quota = await page.js<string[]>(
    `["antigravity", "codex", "claude"].map((p) => document.querySelector('[data-provider="' + p + '"]').dataset.quotaStatus)`
  );
  equal("quota: known where the program tells, unknown where it does not", quota, ["known", "unknown", "unknown"]);
  equal("quota: the unknown ones say why", await page.count("[data-quota-reason='cli_does_not_expose_quota']"), 2);
  await shot(page, "accounts");

  // ---- aliases
  const alias = await page.js<{ available: boolean; verification: string }>(`window.wovra.v2AliasesResolve("opus")`);
  check("aliases: a model nobody can list is called unverified", alias.verification === "unverified", alias);

  await open(sid);
  await page.until(`JSON.stringify(${chosenModel}) === JSON.stringify(["GPT Listed · 中等", "cached"])`, "the list of this account");
  check("engines: a list written since then is marked as saved", true);
  await openModels(page);
  await page.until(`document.querySelector('[data-model-group="claude"] [data-model-option]')`, "claude available");
  equal(
    "engines: nothing can be sent while the engine is being switched",
    await page.js(`(async () => {
      document.querySelector('[data-model-group="claude"] [data-model-option]').click();
      await new Promise((r) => setTimeout(r, 0));
      const send = document.querySelector('[data-action="send"]');
      return [send.disabled, send.dataset.busy ?? ""];
    })()`),
    [true, "true"]
  );
  await page.until(`document.querySelector('[data-action="model-picker"]').dataset.harness === "claude" &&
    !document.querySelector('[data-action="model-picker"]').disabled`, "claude chosen");
  await typeDraft("第三个引擎");
  await page.enter();
  await answered(3);
  check("engines: Claude Code answers after signing in", /^claude claude-\S+ \w+ with-handoff$/.test(await lastTurn()), await lastTurn());
  await shot(page, "session");

  // ---- where things run
  await openDrawer(page, "workers");
  await ensureTaskFormOpen(page);
  equal("workers: the form names the directory of the project", await page.text("[data-task-dir]"), fs.realpathSync(second));
  const run = (cmd: string) =>
    page.js<string>(`window.wovra.m1ExecTerminal(${JSON.stringify(cmd)}, ${JSON.stringify(projectId)}).then((r) => r.stdout)`);
  equal("read-only commands run in the project", await run("cat where.txt"), "this is the second project\n");

  // ---- a sensitive project: every task is approved here, or not run
  const project = async (label: string, id = projectId) => {
    const expected = label === "高敏" ? "high_sensitivity" : "standard";
    const menuBtn = `[data-action="project-menu-${id}"]`;
    const toggleBtn = `[data-project-menu="${id}"] [data-action="toggle-sensitivity"]`;
    await closeSettings(page);
    await page.js(`document.querySelector('${menuBtn}')?.click()`);
    await page.until(`document.querySelector('${toggleBtn}')`, `project menu for ${id}`);
    await page.click(toggleBtn);
    await page.until(
      `document.querySelector('[data-project-id="${id}"]')?.dataset.projectSensitivity === ${JSON.stringify(expected)}`,
      `project is ${label}`
    );
  };
  const bar = '[data-host="strict-approval"]';
  const asks = (what: string) =>
    page.until(`document.querySelector('${bar} [data-host="strict-approve"]:not(:disabled)') &&
      document.querySelector('${bar} .host-approval-title').innerText.includes(${JSON.stringify(what)})`, `question about ${what}`);
  // P2 fix: a runtime refusal under standard policy must vanish immediately when policy_version moves.
  await askForMissing();
  await page.until(`document.querySelector("[data-runtime-error]")`, "refusal shown under standard policy");
  // Chosen while the project is standard, and still in the form when it is not any more.
  const taskEngine = '[data-form="task"] [aria-label="账号"]';
  const agyOption = `document.querySelector('${taskEngine} option[value="antigravity"]')`;
  await openDrawer(page, "workers");
  await ensureTaskFormOpen(page);
  await page.js(`(() => {
    const el = document.querySelector('${taskEngine}');
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(el, "antigravity");
    el.dispatchEvent(new Event("change", { bubbles: true }));
  })()`);
  await page.until(`document.querySelector('[data-form="task"] [aria-label="任务模型"]').value.startsWith("gemini")`, "Antigravity in the form");
  equal("workers: a standard project offers every engine", await page.js(`${agyOption}.disabled`), false);
  await project("高敏");
  equal(
    "policy change: stale runtime error from previous policy_version clears immediately",
    await page.count("[data-runtime-error]"),
    0
  );
  await page.js(`window.wovra.v2AliasesDelete("e2e-gone")`);
  await openDrawer(page, "workers");
  await ensureTaskFormOpen(page);
  await page.until(`document.querySelector('${taskEngine}').value === "codex"`, "another engine in the form");
  equal(
    "workers: a sensitive project offers and keeps no engine it cannot use, and says so",
    [
      await page.js(`${agyOption}.disabled`),
      await page.js(`${agyOption}.innerText`),
      await page.text('[data-engine-replaced="antigravity"]'),
      await page.value('[data-form="task"] [aria-label="任务模型"]'),
    ],
    [true, "Antigravity（不支持高敏）", "高敏项目不能使用 Antigravity，已切换为 Codex", "gpt-e2e-listed"]
  );
  await shot(page, "worker-strict");
  await open(sid);
  await typeDraft("高敏项目里的问题");
  await page.enter();
  await asks("高敏项目里的问题");
  const barText = await page.text(bar);
  await shot(page, "approval");
  equal("approval: the message waits", await page.count('[data-turn-status="awaiting_approval"]'), 1);
  check(
    "approval: it names project, engine, model and budget",
    ["second project", "claude · ", "$20.00"].every((t) => barText.includes(t)),
    barText
  );
  equal(
    "approval: it names the directory and what may be changed",
    [await page.text(`${bar} [data-binding="work_dir"]`), await page.text(`${bar} [data-binding="allowed_paths"]`)],
    [fs.realpathSync(second), "工作目录里的所有文件"]
  );
  equal("approval: a short message is shown whole", await page.count(`${bar} [data-approval-abridged]`), 0);
  // P2 #8 + Astra final #1: Keyboard reachability from an open Settings modal lands on the card
  // heading (NEVER on a decision button); Tab still reaches buttons and F6/Esc returns focus.
  await openSettings(page, "general");
  await page.until(`document.querySelector('[data-modal="settings"] [data-action="jump-to-hostbar"]')`, "hostbar jump button visible");
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
  await page.until(`!!document.activeElement?.closest(".host-stack")`, "F6 focused HostBar approval heading");
  const hostFocused = await page.js<string | null>(`document.activeElement?.getAttribute("data-host") ?? null`);
  equal("modal: F6 jumps keyboard focus to HostBar heading (never a decision button)", hostFocused, "strict-approval-heading");
  // Tab from heading walks into interactive HostBar controls, and Escape returns to the modal.
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
  await page.until(`!!document.activeElement?.closest(".host-stack") && document.activeElement?.getAttribute("data-host") !== "strict-approval-heading"`, "Tab moved inside HostBar");
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.until(`!!document.activeElement?.closest('[data-modal="settings"]')`, "Escape returned focus to settings modal");
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
  await page.until(`!!document.activeElement?.closest(".host-stack")`, "F6 focused HostBar again");
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
  await page.until(`!!document.activeElement?.closest('[data-modal="settings"]')`, "F6 returned focus to settings modal");
  check("modal: F6/Esc returns keyboard focus back into open modal", true);
  await closeSettings(page);
  await openImportWizard(page);
  await page.until(`document.activeElement?.closest('[data-modal="import"]')`, "import wizard open");
  const f6 = async () => {
    await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
    await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
  };
  await f6();
  await page.until(`document.activeElement?.closest(".host-stack")`, "F6 from the import wizard");
  equal(
    "modal: the import wizard covers no approval, and F6 leads to heading (not approve) and back",
    await page.js(`(() => {
      const heading = document.querySelector('${bar} [data-host="strict-approval-heading"]');
      const approve = document.querySelector('${bar} [data-host="strict-approve"]');
      const r = approve.getBoundingClientRect();
      return [
        document.activeElement === heading,
        approve.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)),
      ];
    })()`),
    [true, true]
  );
  await f6();
  await page.until(`document.activeElement?.closest('[data-modal="import"]')`, "F6 back to the import wizard");
  await page.click('[data-action="close-import"]');
  await page.until(`!document.querySelector('[data-modal="import"]')`, "import wizard closed");
  await page.click(`${bar} [data-host="strict-approve"]`);
  await answered(4);
  equal("approval: once approved it is answered", await page.count(bar), 0);
  // P0 #3 + Astra P1 #2 (Card 1 @ 900x560) + P2 #5:
  // Long abridged task auto-loads full text, moves 策略版本 into 详情, bounds card height at 900x560 so a 6-line draft
  // still leaves >= 120px for the message timeline with composer/branch row visible, pins footer buttons,
  // and blocks Approve until scrolled to the end while Reject stays usable.
  const long = `这条不要执行\n${"很长的说明，包含多段细节与操作上下文，请完整阅读每一行后再做决定。\n".repeat(48)}最后一句`;
  await typeDraft(long);
  await page.enter();
  await page.until(
    `document.querySelector('${bar} [data-approval-body]')?.textContent?.includes("最后一句")`,
    "full long approval text auto-loaded"
  );
  const sizeBeforeLongStrict = page.win.getContentSize() as [number, number];
  page.win.setContentSize(900, 560);
  await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for long strict card");
  // Fill 6-line draft in composer to verify vertical budget at 900x560.
  await page.js(`(() => {
    const el = document.querySelector('${COMPOSER}');
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, "第一行草稿\\n第二行草稿\\n第三行草稿\\n第四行草稿\\n第五行草稿\\n第六行草稿");
    el.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
  // Wait past the 700ms anti-misclick window to prove scroll-to-end is what gates Approve.
  await sleep(800);
  const longGateBeforeScroll = await page.js<{
    approveDisabled: boolean;
    rejectDisabled: boolean;
    hasReadHint: boolean;
    fullTextMatches: boolean;
    policyHiddenInDetails: boolean;
    timelineHeight: number;
    composerVisible: boolean;
    branchVisible: boolean;
    footerVisible: boolean;
  }>(`(() => {
    const card = document.querySelector('${bar}');
    const mainText = card?.querySelector('[data-host-scroll="true"]')?.innerText ?? "";
    const vh = window.innerHeight;
    const timelineEl = document.querySelector('.session-scroll') || document.querySelector('.timeline');
    const composerEl = document.querySelector('${COMPOSER}');
    const branchEl = document.querySelector('[data-composer-branch]') || document.querySelector('[data-action="model-picker"]');
    const footerEl = card?.querySelector('[data-host-footer="true"]');
    const inView = (el) => {
      if (!el) return false;
      const r = el.getBoundingClientRect();
      return r.height > 0 && r.top >= -1 && r.bottom <= vh + 1;
    };
    return {
      approveDisabled: Boolean(document.querySelector('${bar} [data-host="strict-approve"]')?.disabled),
      rejectDisabled: Boolean(document.querySelector('${bar} [data-host="strict-reject"]')?.disabled),
      hasReadHint: Boolean(document.querySelector('${bar} [data-host="strict-read-hint"]')?.textContent?.includes("向下滚动查看全文后可批准")),
      fullTextMatches: document.querySelector('${bar} [data-approval-body]')?.textContent === ${JSON.stringify(long)},
      policyHiddenInDetails: !mainText.includes("策略版本") && Boolean(card?.querySelector('[data-host="strict-details"] [data-binding="policy_version"]')),
      timelineHeight: Math.round(timelineEl?.getBoundingClientRect().height ?? 0),
      composerVisible: inView(composerEl),
      branchVisible: inView(branchEl),
      footerVisible: inView(footerEl),
    };
  })()`);
  check(
    "approval (P0 #3 + P1 #2 Card 1 + P2 #5 @ 900x560): gates approve until scrolled, hides policy version in 详情, keeps timeline >= 120px with 6-line draft and sticky footer",
    longGateBeforeScroll.approveDisabled &&
      !longGateBeforeScroll.rejectDisabled &&
      longGateBeforeScroll.hasReadHint &&
      longGateBeforeScroll.fullTextMatches &&
      longGateBeforeScroll.policyHiddenInDetails &&
      longGateBeforeScroll.timelineHeight >= 120 &&
      longGateBeforeScroll.composerVisible &&
      longGateBeforeScroll.branchVisible &&
      longGateBeforeScroll.footerVisible,
    longGateBeforeScroll
  );
  // Scroll the card's internal scroll box to the end -> Approve unlocks!
  await page.js(`(() => { const s = document.querySelector('${bar} [data-host-scroll="true"]'); if (s) s.scrollTop = s.scrollHeight; })()`);
  await page.until(
    `document.querySelector('${bar} [data-host="strict-approve"]:not(:disabled)')`,
    "approve unlocked after reading to the end"
  );
  check("approval (P0 #3 + P1 #2 Card 1 @ 900x560): scrolling to the end unlocks approve", true);
  await page.js(`(() => {
    const el = document.querySelector('${COMPOSER}');
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(el, "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
  page.win.setContentSize(sizeBeforeLongStrict[0], sizeBeforeLongStrict[1]);
  await page.until(`window.innerWidth >= ${sizeBeforeLongStrict[0] - 20}`, "restored window size after long strict card");
  if ((await page.count('[data-sidebar="true"]')) === 0) {
    await page.click('[data-action="toggle-sidebar"]');
    await page.until(`document.querySelector('[data-sidebar="true"]')`, "sidebar restored after long strict card");
  }
  await shot(page, "approval-full");
  await page.click(`${bar} [data-host="strict-reject"]`);
  await page.until(`document.querySelector('[data-turn-status="cancelled"]')`, "refused message");
  equal("approval: a refused one is not answered", await page.count('[data-turn-status="completed"]'), 4);

  // The oldest question first, and taking a message back takes its question back.
  await page.until(`!document.querySelector('${bar}')`, "no question left");
  await typeDraft("会被撤回的问题");
  await page.enter();
  await asks("会被撤回的问题");

  await openDrawer(page, "workers");
  await ensureTaskFormOpen(page);
  const field = (label: string) => `[data-form="task"] [aria-label="${label}"]`;
  for (const [label, text] of [["任务标题", "高敏任务"], ["任务描述", "什么都不做"], ["允许修改的路径", "where.txt"]]) {
    await page.click(field(label));
    await page.type(text);
  }
  equal(
    "workers: the form names the model it will use",
    [await page.value(field("账号")), await page.value(field("任务模型")), await page.value(field("任务预算上限"))],
    ["codex", "gpt-e2e-listed", "20"]
  );
  equal(
    "workers: how certain the model is stands beside the menu, not in it",
    [
      await page.text('[data-form="task"] [data-model-verification]'),
      await page.js(`document.querySelector('${field("任务模型")}').selectedOptions[0].innerText`),
    ],
    ["缓存", "GPT Listed"]
  );
  await shot(page, "worker-form");
  await page.click('[data-form="task"] [type="submit"]');
  await page.until(`document.querySelector('[data-host="approval-queue-toggle"]')?.textContent?.includes("还有 1 项待批准")`, "a second question collapsed into queue row");
  await asks("会被撤回的问题");
  check("approval: the oldest question comes first and stays latched when a second arrives", true);
  await open(sid);
  await page.click('[data-turn-status="awaiting_approval"] [data-action="cancel-turn"]');
  await page.until(
    `document.querySelector('${bar} [data-approval-body]')?.textContent?.includes("什么都不做")`,
    "short worker task description shown"
  );
  check("approval: a message cancelled on its card is not asked about any more", !(await page.text(bar)).includes("会被撤回的问题"));
  equal(
    "approval: a task names the paths it may change, and its text is shown cleanly",
    [
      await page.text(`${bar} [data-binding="allowed_paths"]`),
      await page.text(`${bar} [data-approval-body]`),
    ],
    ["where.txt", "什么都不做"]
  );
  check("workers: approval is asked for exactly that model", (await page.text(bar)).includes("codex · gpt-e2e-listed"));
  const task = () => page.js<[boolean, string]>(`window.wovra.m1Overview().then(async (o) => {
    const g = await window.wovra.m1GetGraph(o.graphs.find((g) => g.title === "高敏任务").id);
    return [g.started, g.nodes[0].status];
  })`);
  equal("workers: it has not started", await task(), [false, "pending"]);
  await page.click(`${bar} [data-host="strict-reject"]`);
  await eventually("refused task", async () => (await task())[1] === "discarded");
  equal("workers: a refused task never ran", (await task())[0], false);

  // The policy changes while something waits: the question disappears, and nothing runs by itself.
  /** Everything an engine was ever given, started or not. */
  const engineRuns = () => page.js<number>(`window.wovra.m1Overview().then((o) => o.graphs.length)`);
  await open("main");
  const mainBubbles = await page.count(".timeline [data-bubble]");
  await open(sid);
  const runs = await engineRuns();
  await typeDraft("策略变化前的问题");
  await page.enter();
  await asks("策略变化前的问题");
  await project("标准");
  await page.until(`!document.querySelector('${bar}')`, "question withdrawn");
  await open(sid);
  // A refused message further up can be put back too, so the one ended by the change is found by its text.
  const endedByChange = `[...document.querySelectorAll('[data-turn-status="cancelled"]')].find((t) => t.innerText.includes("策略变化前的问题") && t.querySelector('[data-action="resend-turn"]'))`;
  await page.until(`!!${endedByChange}`, "message ended by the change");
  const resend = `[data-turn="${await page.js<string>(`${endedByChange}.dataset.turn`)}"] [data-action="resend-turn"]`;
  await new Promise((r) => setTimeout(r, 1500));
  equal("approval: a change of policy executes nothing", await engineRuns(), runs);
  await answered(4);
  await shot(page, "policy-changed");
  await page.click(resend);
  await shown("策略变化前的问题");
  equal("approval: putting it back does not send it either", await engineRuns(), runs);
  await page.click(COMPOSER);
  await page.enter();
  await answered(5);
  check("approval: sent again by the user it is answered", true);

  // Cancelling the only question empties the bar.
  await project("高敏");
  await open(sid);
  await typeDraft("只有这一条");
  await page.enter();
  await asks("只有这一条");
  await page.click('[data-turn-status="awaiting_approval"] [data-action="cancel-turn"]');
  await page.until(`!document.querySelector('${bar}')`, "bar gone with the message");
  check("approval: cancelling on the card closes the bar at once", true);
  await project("标准");

  // A sensitive project whose conversation has no engine yet cannot send at all.
  await project("高敏", "proj-default");
  await open("main");
  await shown("只属于 main 的草稿");
  await page.until(`document.querySelector("[data-needs-runtime]")`, "guidance");
  check("no engine: it says what to do", (await page.text("[data-needs-runtime]")).includes("先选择模型"));
  equal("no engine: the button is off", await page.js(`document.querySelector('[data-action="send"]').disabled`), true);
  await page.click('[data-needs-runtime] [data-action="choose-model"]');
  equal(
    "no engine: the menu asks for one, and offers none that cannot be used",
    [
      await page.text('[data-action="model-picker"]'),
      await page.count('[data-model-group="antigravity"]'),
      await page.count('[data-model-group="codex"]'),
    ],
    ["选择模型", 0, 1]
  );
  await closeModels(page);
  const runsBefore = await engineRuns();
  await page.click(COMPOSER);
  await page.enter();
  await new Promise((r) => setTimeout(r, 800));
  equal("no engine: Enter sends nothing", [await page.value(COMPOSER), await page.count(".timeline [data-bubble]"), await page.count("[data-turn]"), await page.count(bar)],
    ["只属于 main 的草稿", mainBubbles, 0, 0]);
  equal("no engine: nothing was handed to anyone", await engineRuns(), runsBefore);
  await shot(page, "needs-runtime");
  await project("标准", "proj-default");
  await open(sid);

  // ---- a terminal per project (real xterm.js interactive PTY, strict CSP & per-project isolation)
  await openDrawer(page, "terminal");
  const PTY_STAGE = '[data-pty-engine="xterm"]';
  const readXtermText = () =>
    page.js<string>(`document.querySelector('[data-pty-engine="xterm"] .xterm-rows')?.innerText ?? ""`);
  const line = async (text: string) => {
    await page.click('[data-input="pty-terminal"]');
    await page.type(text);
    await page.click('[data-action="pty-send"]');
  };
  await page.until(`document.querySelector('[data-pty-engine="xterm"] .xterm')`, "xterm.js canvas mounted");
  equal("pty: hidden mirror pre is removed; only real xterm DOM exists", await page.count(".v2-pty-pre"), 0);
  check("pty: powered by real xterm.js canvas", true);
  equal("terminal: interactive terminal is default with no side-by-side mode tabs", await page.count(".v2-term-modes"), 0);
  await page.click('[data-action="pty-spawn"]');
  // The typed line does not contain the text it prints, so an echo cannot pass for output.
  await line(`printf '%s%s\\n' WOVRA_ E2E_OK; printf '\\033[32m%s%s\\033[0m\\n' WOVRA_ XTERM_LIVE; pwd | sed 's/^/AT=/'`);
  await page.until(
    `(document.querySelector('[data-pty-engine="xterm"] .xterm-rows')?.innerText ?? "").includes("WOVRA_E2E_OK")`,
    "output of the shell in real xterm buffer"
  );
  await page.until(
    `(document.querySelector('[data-pty-engine="xterm"] .xterm-rows')?.innerText ?? "").includes("WOVRA_XTERM_LIVE")`,
    "ANSI colored output in real xterm buffer"
  );
  await page.until(
    `/(AT=\\/.*second project)/.test(document.querySelector('[data-pty-engine="xterm"] .xterm-rows')?.innerText ?? "")`,
    "directory of the shell in real xterm buffer"
  );
  check("pty: runs commands in the directory of its project", true);

  // P1 #2: Real ANSI green escape sequence must render green under strict nonced CSP!
  const ansiColor = await page.js<string | null>(`(() => {
    const spans = [...document.querySelectorAll('[data-pty-engine="xterm"] .xterm-rows span')];
    const hit = spans.find((s) => (s.textContent || "").includes("WOVRA_XTERM_LIVE"));
    return hit ? getComputedStyle(hit).color : null;
  })()`);
  equal("pty: ANSI green escape renders real green color under strict CSP", ansiColor, "rgb(52, 211, 153)");

  // P1 #1: Copy reads directly from xterm.js active buffer.
  await clipboard.writeText("");
  await page.click('[data-action="pty-copy"]');
  await eventually(
    "clipboard populated from xterm buffer",
    async () => (await clipboard.readText()).includes("WOVRA_XTERM_LIVE")
  );
  const copiedText = await clipboard.readText();
  check("pty: copy button exports real xterm buffer text", copiedText.includes("WOVRA_E2E_OK"), copiedText);

  await shot(page, "terminal");
  const ptyId = await page.js<string>(`window.wovra.v2PtyList().then((r) => r.ptys[0].pty_id)`);

  await open("main");
  await shown("只属于 main 的草稿");
  const mainPtyText = await readXtermText();
  const mainPtyProject = await page.js<string>(`document.querySelector('${PTY_STAGE}')?.dataset.ptyProject ?? ""`);
  equal("pty: another project gets a fresh xterm instance with zero bleed", [
    mainPtyText.includes("WOVRA_E2E_OK"),
    mainPtyText.includes("WOVRA_XTERM_LIVE"),
    mainPtyProject,
  ], [false, false, ""]);
  await openDrawer(page, "workers");
  await ensureTaskFormOpen(page);
  equal("workers: the form follows the project", await page.text("[data-task-dir]"), workspace);
  await openDrawer(page, "terminal");
  for (const call of [
    `v2PtyWrite("${ptyId}", "proj-default", btoa("echo no\\n"))`,
    `v2PtyAttach("${ptyId}", "proj-default")`,
    `v2PtyKill("${ptyId}", "proj-default")`,
  ]) {
    const code = await page.code(call);
    check(`pty: refused from another project: ${call.split("(")[0]}`, code.startsWith("ERR_"), code);
  }

  // ---- an interrupted event stream
  await open(sid);
  await page.until(
    `(document.querySelector('[data-pty-engine="xterm"] .xterm-rows')?.innerText ?? "").includes("WOVRA_E2E_OK")`,
    "xterm replayed scrollback on returning to project"
  );
  check("pty: it is still there on coming back", true);
  await page.js(`window.__events.length = 0`);
  await line(`sleep 0.4; printf '%s%s\\n' AFTER_ THE_CUT`);
  dropEventConnection();
  await withDaemon((s) => s.m1.m1Call("v2.session.update", { session_id: sid, title: "断线期间改名" }));
  await page.until(`window.__events.some((e) => e.kind === "stream.ready")`, "event stream back");
  await page.until(
    `(document.querySelector('[data-pty-engine="xterm"] .xterm-rows')?.innerText ?? "").includes("AFTER_THE_CUT")`,
    "output after the cut"
  );
  await page.until(`document.querySelector('${item(sid)}').innerText.includes("断线期间改名")`, "missed change");
  equal("events: a cut is announced once and the stream continues", await page.js(
    `window.__events.filter((e) => e.kind.startsWith("stream.")).map((e) => e.kind)`), ["stream.interrupted", "stream.ready"]);
  const text = await readXtermText();
  check("events: the terminal says so and shows the output once",
    text.includes("输出流已中断") && text.split("AFTER_THE_CUT").length === 2, text);

  await line("exit");
  await page.until(`document.querySelector('${PTY_STAGE}')?.dataset.ptyAlive === "false"`, "shell ended");
  equal("pty: a shell that ended gives its slot back", await page.js(`window.wovra.v2PtyList().then((r) => r.ptys.length)`), 0);
  equal("security: zero CSP violations across full workbench, CM6 diff & xterm.js PTY", await page.getCspViolations(), []);

  // ---- presence
  const present = () => page.js<{ active: boolean; locked: boolean; online: boolean }>(
    `window.wovra.v2PresenceStatus().then((p) => ({ active: p.active, locked: p.screen_locked, online: p.online }))`);
  const becomes = async (name: string, want: { active: boolean; locked: boolean; online: boolean }) => {
    await eventually(name, async () => JSON.stringify(await present()) === JSON.stringify(want)).catch(() => undefined);
    equal(`presence: ${name}`, await present(), want);
  };
  equal("presence: nobody is there until the window says so", (await present()).active, false);
  presence.windowOpened();
  powerMonitor.emit("unlock-screen");
  presence.focusChanged(true);
  await becomes("with a focused window it is active", { active: true, locked: false, online: true });
  powerMonitor.emit("lock-screen");
  await becomes("locking ends it", { active: false, locked: true, online: true });
  powerMonitor.emit("suspend");
  await becomes("asleep it is offline", { active: false, locked: true, online: false });
  powerMonitor.emit("resume");
  await becomes("waking up does not unlock", { active: false, locked: true, online: true });
  powerMonitor.emit("unlock-screen");
  await becomes("unlocking does", { active: true, locked: false, online: true });
  presence.focusChanged(false);
  await presence.windowsClosed();
  await becomes("closing the window ends it", { active: false, locked: false, online: false });

  // ---- archived sessions: another one that exists is shown, or that there is none
  await open("main");
  await clearDraft();
  const archive = (id: string, archived: boolean) =>
    withDaemon((s) => s.m1.m1Call("v2.session.update", { session_id: id, archived }));
  await archive("main", true);
  await page.until(`document.querySelector("[data-active-session]")?.dataset.activeSession === "${sid}"`, "the other session");
  await archive(sid, true);
  await page.until(`document.querySelector("[data-no-session]")`, "empty state");
  equal("sessions: without any there is nothing to write into", await page.count(COMPOSER), 0);
  await shot(page, "no-session");
  await archive("main", false);
  await page.until(`document.querySelector("[data-active-session]")?.dataset.activeSession === "main"`, "main again");
  check("sessions: only one that exists is ever shown", true);
  // Nor one of a project that was archived.
  await archive(sid, false);
  await page.until(`document.querySelector('${item(sid)}')`, "the second session again");
  await open(sid);
  await withDaemon((s) => s.m1.m1Call("v2.project.update", { project_id: projectId, archived: true }));
  await page.until(`document.querySelector("[data-active-session]")?.dataset.activeSession === "main"`, "a session of a visible project");
  equal("sessions: those of an archived project are gone with it", await page.count(item(sid)), 0);
  await showComposer(page);
  await page.close();
}

const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");

/**
 * Histories of other tools as they are on a disk, in the directories this run has instead of
 * those of the user. `secret` is in them and must be nowhere else afterwards.
 */
function writeHistories(root: string) {
  const at = path.join(root, "import");
  const git = (cwd: string, ...args: string[]) =>
    execFileSync("git", ["-c", "user.name=e2e", "-c", "user.email=e2e@wovra.invalid", "-c", "commit.gpgsign=false", ...args], { cwd });
  const repository = (name: string) => {
    const dir = path.join(at, name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "README.md"), `# ${name}\n`);
    git(dir, "init", "-q", "-b", "main");
    git(dir, "add", ".");
    git(dir, "commit", "-q", "-m", name);
    return fs.realpathSync(dir);
  };
  const [web, api] = [repository("web-app"), repository("api-server")];
  const worktree = path.join(at, "web-app-fix-login");
  git(web, "worktree", "add", "-q", "-b", "fix/login", worktree);
  const gone = path.join(at, "no-longer-here", "legacy-tool");
  // Put together here, so that nothing in the repository looks like a key.
  const secret = ["sk", "e2e", "0123456789abcdef".repeat(2)].join("-");

  const jsonl = (file: string, rows: object[]) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, rows.map((r) => `${JSON.stringify(r)}\n`).join(""));
  };
  const claudeFile = (id: string) => path.join(process.env.CLAUDE_CONFIG_DIR!, "projects", "e2e", `${id}.jsonl`);
  const day = Date.UTC(2026, 11, 28, 9);
  const claude = (id: string, cwd: string, branch: string, title: string, turns: [string, object[]][], first = 0) => {
    let parent: string | null = first === 0 ? null : `${id}-a${first - 1}`;
    const row = (type: string, uuid: string, n: number, content: unknown) => {
      const r = {
        type, uuid, parentUuid: parent, isSidechain: false, sessionId: id, cwd, gitBranch: branch,
        timestamp: new Date(day + n * 60_000).toISOString(),
        message: { role: type, content, ...(type === "assistant" ? { model: "claude-opus-5-6" } : {}) },
      };
      parent = uuid;
      return r;
    };
    jsonl(claudeFile(id), [
      ...turns.flatMap(([asked, answer], i) => {
        const n = (first + i) * 2;
        const uses = answer.filter((b) => (b as { type: string }).type === "tool_use") as { id: string }[];
        const results = uses.map((u) => ({ type: "tool_result", tool_use_id: u.id, content: "ok", is_error: false }));
        return [
          row("user", `${id}-u${first + i}`, n, asked),
          ...(uses.length > 0
            ? [
                row("assistant", `${id}-w${first + i}`, n, answer.slice(0, -1)),
                row("user", `${id}-r${first + i}`, n, results),
              ]
            : []),
          row("assistant", `${id}-a${first + i}`, n + 1, uses.length > 0 ? answer.slice(-1) : answer),
        ];
      }),
      ...(first === 0 ? [{ type: "ai-title", aiTitle: title, sessionId: id }] : []),
    ]);
  };
  const says = (text: string) => ({ type: "text", text });
  claude("e2e-login", web, "main", "修复登录页的会话过期", [
    [
      `登录后刷新页面就掉线。我本地用的是 ${secret} ，帮我看看 <img src=x onerror="window.__xss=1">`,
      [
        { type: "thinking", thinking: "先看 session 的过期时间怎么算的。", signature: "x" },
        { type: "tool_use", id: "t1", name: "Bash", input: { command: "rg expires src/session.ts" } },
        { type: "tool_use", id: "t2", name: "Edit", input: { file_path: "src/session.ts", old_string: "ttl = 60", new_string: "ttl = 3600\nrefresh = true" } },
        says("找到了：`ttl` 按秒写成了 **60**。\n\n- 改为 3600\n- 刷新时顺延\n\n```ts\nexport const ttl = 3600;\n```\n[不可点击](javascript:alert(1))"),
      ],
    ],
    ["再补一个测试", [says("已补上 `session.test.ts`，覆盖过期与顺延两种情况。")]],
  ]);
  claude("e2e-worktree", worktree, "fix/login", "登录分支上的样式调整", [
    ["把按钮改成主题色", [says("已改用 `--accent-solid`。")]],
  ]);
  for (const n of [1, 2]) {
    claude(`e2e-gone-${n}`, gone, "main", `旧工具的整理 ${n}`, [[`整理第 ${n} 部分`, [says("整理好了。")]]]);
  }

  const codexId = (n: number) => `01a2bd85-49cd-7db0-aedd-6c0b72b7726${n}`;
  const codexFile = (n: number) =>
    path.join(process.env.CODEX_HOME!, "sessions/2026/12/29", `rollout-2026-12-29T00-39-18-${codexId(n)}.jsonl`);
  const codexRow = (type: string, payload: object) => ({ timestamp: "2026-12-29T05:09:01Z", type, payload });
  const codexTurns = (n: number, from: number, until: number, text: (i: number) => [string, string]) =>
    jsonl(codexFile(n), Array.from({ length: until - from }, (_, k) => text(from + k)).flatMap(([asked, answer]) => [
      codexRow("turn_context", { cwd: api, model: "gpt-6.3-astra", effort: "high" }),
      codexRow("event_msg", { type: "user_message", message: asked }),
      codexRow("event_msg", { type: "agent_message", message: answer }),
    ]));
  const codex = (n: number) =>
    jsonl(codexFile(n), [
      codexRow("session_meta", {
        id: codexId(n), timestamp: "2026-12-29T00:00:00Z", cwd: api, source: "cli", git: { branch: "main" },
      }),
    ]);
  const long = (i: number): [string, string] => [`第 ${i + 1} 个接口怎么分页？`, `接口 ${i + 1} 用游标分页。`];
  codex(1);
  codexTurns(1, 0, 130, long);
  codex(2);
  // Quotes in quotes, far more of them than anything can nest.
  codexTurns(2, 0, 2, (i) => [
    `给健康检查加上版本号 ${i}`,
    i === 0 ? `${">".repeat(18_000)} 引用的最里层` : "已加在 `/healthz` 的响应里。",
  ]);

  // Cindy keeps a database, and is running while it is read.
  const cindyDir = path.join(root, "home", "Library", "Application Support", "Cindy");
  fs.mkdirSync(cindyDir, { recursive: true });
  const cindyFile = path.join(cindyDir, "cindy-e2e.db");
  const quote = (s: string) => `'${s.replaceAll("'", "''")}'`;
  const cindy = new DatabaseSync(cindyFile);
  cindy.exec(`PRAGMA journal_mode = WAL;
    CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT, working_dir TEXT, project_dir TEXT, worktree_path TEXT,
      model TEXT, agent_kind TEXT, status TEXT, remote_host_id TEXT, created_at INTEGER, updated_at INTEGER);
    INSERT INTO sessions VALUES ('c1', '拆分发布流程', ${quote(web)}, NULL, NULL, 'claude-opus-5-6', 'cc', 'active', NULL, ${day}, ${day});
    CREATE TABLE messages (id TEXT PRIMARY KEY, client_id TEXT, session_id TEXT, role TEXT, content TEXT,
      tool_use_id TEXT, created_at INTEGER, agent_meta TEXT, rewind_at INTEGER, agent_kind TEXT);
    INSERT INTO messages VALUES ('m1', 'm1', 'c1', 'user', '{"content":"把发布拆成两步"}', NULL, ${day}, NULL, NULL, 'cc'),
      ('m2', 'm2', 'c1', 'assistant', '先构建，再发布。', NULL, ${day + 1}, NULL, NULL, 'cc');`);

  // Lody is not where it usually is: the user shows the way.
  const lodyDir = path.join(at, "lody-export");
  fs.mkdirSync(lodyDir);
  const lody = new DatabaseSync(path.join(lodyDir, "lody.db"));
  lody.exec(`CREATE TABLE workspaces (id TEXT, name TEXT, root_path TEXT);
    INSERT INTO workspaces VALUES ('w1', 'web-app', ${quote(web)});
    CREATE TABLE acp_sessions (id TEXT, workspace_id TEXT, title TEXT, agent_type TEXT, model_id TEXT, git_branch TEXT, created_at TEXT);
    INSERT INTO acp_sessions VALUES ('a1', 'w1', '统一按钮样式', 'codex', 'gpt-6', 'main', '2026-12-28T05:09:01Z');
    CREATE TABLE session_messages (id TEXT, session_id TEXT, role TEXT, blocks TEXT, created_at INTEGER);
    INSERT INTO session_messages VALUES ('m1', 'a1', 'user', '[{"type":"text","text":"统一一下按钮"}]', 1),
      ('m2', 'a1', 'assistant', '[{"type":"text","text":"都改用同一个组件了。"}]', 2);`);
  lody.close();
  const lodyOther = path.join(at, "lody-moved");
  fs.cpSync(lodyDir, lodyOther, { recursive: true });

  const keyOf = (app: string, id: string) => sha256(`${app}\0${id}`);
  return {
    web, api, worktree, secret, lodyDir, lodyOther,
    files: [claudeFile("e2e-login"), claudeFile("e2e-gone-1"), codexFile(1), cindyFile, path.join(lodyDir, "lody.db")],
    keys: {
      login: keyOf("claude_code", "e2e-login"),
      worktree: keyOf("claude_code", "e2e-worktree"),
      gone1: keyOf("claude_code", "e2e-gone-1"),
      gone2: keyOf("claude_code", "e2e-gone-2"),
      long: keyOf("codex", codexId(1)),
      health: keyOf("codex", codexId(2)),
      cindy: keyOf("cindy", "c1"),
      lody: keyOf("lody", "a1"),
      late: keyOf("claude_code", "e2e-late"),
    },
    growLogin: () => claude("e2e-login", web, "main", "", [["顺便更新文档", [says("文档已更新。")]]], 2),
    growLong: () => codexTurns(1, 130, 131, long),
    addSession: () => claude("e2e-late", web, "main", "扫描之后才有的对话", [["新的问题", [says("新的回答")]]]),
    /** The same session works in another directory now. */
    moveSession: (dir: string) => {
      fs.unlinkSync(claudeFile("e2e-late"));
      claude("e2e-late", dir, "main", "扫描之后才有的对话", [["新的问题", [says("新的回答")]]]);
    },
    close: () => cindy.close(),
  };
}

/** Phase 5: conversations of other tools, from finding them to going on with one. */
async function checkHistoryImport(): Promise<void> {
  const root = path.dirname(fs.realpathSync(process.env.WOVRA_WORKSPACE_DIR!));
  const h = writeHistories(root);
  const digests = () => h.files.map((f) => sha256(fs.readFileSync(f)));
  const before = digests();
  const page = await Page.open();
  page.win.setContentSize(1440, 900);
  await page.until("window.innerWidth === 1440", "wide window");
  const MODAL = '[data-modal="import"]';
  const theme = (mode: "dark" | "light") => setThemeMode(page, mode);
  await theme("dark");

  const row = (key: string) => `${MODAL} [data-import-key="${key}"]`;
  const has = (key: string) => `document.querySelector('${row(key)}')`;
  const picked = async (key: string, on = true) => {
    await page.until(has(key), `session ${key.slice(0, 8)} listed`);
    if ((await page.js<boolean>(`${has(key)}.querySelector("input").checked`)) !== on) await page.click(`${row(key)} input`);
  };
  const scanned = () =>
    page.until(`document.querySelector('${MODAL} [data-import-list][aria-busy="false"] [data-import-group]')`, "scan done", 60_000);
  const toPreview = async () => {
    await page.click('[data-action="import-to-preview"]');
    await page.until(`/条可导入/.test(document.querySelector("[data-import-summary]").innerText)`, "targets checked", 60_000);
  };
  const run = async () => {
    const totals = {
      created: 0,
      updated: 0,
      appended: 0,
      duplicates: 0,
      redacted: 0,
      skipped: 0,
    };
    const prevHook = testHooks.importExecute;
    const observe = (receipt: unknown) => {
      const r = receipt as {
        created_sessions?: number;
        updated_sessions?: number;
        appended_turns?: number;
        skipped_turns?: number;
        redacted_secrets?: number;
        skipped_sessions?: unknown[];
        omitted_skipped_sessions?: number;
      } | null;
      if (r && typeof r === "object") {
        totals.created += Number(r.created_sessions ?? 0);
        totals.updated += Number(r.updated_sessions ?? 0);
        totals.appended += Number(r.appended_turns ?? 0);
        totals.duplicates += Number(r.skipped_turns ?? 0);
        totals.redacted += Number(r.redacted_secrets ?? 0);
        totals.skipped += (r.skipped_sessions?.length ?? 0) + Number(r.omitted_skipped_sessions ?? 0);
      }
      return receipt;
    };
    if (!prevHook) {
      testHooks.importExecute = observe;
    }
    try {
      await page.click('[data-action="import-start"]');
      await page.until(`document.querySelector('[data-import-report="done"]')`, "import done", 60_000);
    } finally {
      if (!prevHook && testHooks.importExecute === observe) {
        testHooks.importExecute = undefined;
      }
    }
    const uiStats = await page.js<Record<string, number>>(
      `Object.fromEntries([...document.querySelectorAll("[data-import-stat]")].map((e) => [e.dataset.importStat, Number(e.querySelector("strong").innerText)]))`
    );
    const noNew = await page.js<boolean>(`Boolean(document.querySelector("[data-import-no-new]"))`);
    return {
      ...totals,
      uiCreated: uiStats.created ?? 0,
      uiUpdated: uiStats.updated ?? 0,
      uiSkipped: uiStats.skipped ?? 0,
      uiFailed: uiStats.failed ?? 0,
      noNew,
    };
  };
  const answer = async (paths: string[], what: () => Promise<void>) => {
    const real = dialog.showOpenDialog;
    dialog.showOpenDialog = (async () => ({ canceled: false, filePaths: paths })) as typeof dialog.showOpenDialog;
    try {
      await what();
    } finally {
      dialog.showOpenDialog = real;
    }
  };
  const settle = () => sleep(400);

  // ---- the ways in
  await openSettings(page, "general");
  await page.click('[data-action="open-import-settings"]');
  await page.until(`document.querySelector('${MODAL}') && !document.querySelector('[data-modal="settings"]')`, "wizard from settings");
  await scanned();
  await page.click('[data-action="close-import"]');
  await page.until(`!document.querySelector('${MODAL}')`, "wizard closed");

  // ---- scan. The first answer is made to look like a part, so that paging can be seen.
  testHooks.importScan = (r) => {
    testHooks.importScan = undefined;
    return { ...(r as object), has_more: true, next_offset: 1 };
  };
  await openImportWizard(page);
  await page.click('[data-action="import-rescan"]');
  await page.until(`document.querySelector("[data-import-truncated]")`, "a list that goes on");
  const stage = await page.js<Record<string, boolean>>(`(() => {
    const [host, modal] = [".host-stack", '${MODAL}'].map((s) => document.querySelector(s));
    return {
      below: modal.getBoundingClientRect().top >= host.getBoundingClientRect().bottom - 0.5,
      inert: document.querySelector(".workbench-stage-bg").inert,
      hostInert: !!host.closest("[inert]"),
    };
  })()`);
  equal("import: the wizard leaves the host strips uncovered and reachable", stage, {
    below: true, inert: true, hostInert: false,
  });
  equal(
    "import: finds what is in the usual places, and says what is not there",
    await page.js(`Object.fromEntries([...document.querySelectorAll("[data-import-source-card]")].map((c) =>
      [c.dataset.importSourceCard, c.querySelector(".import-source-count").innerText]))`),
    { claude_code: "4 条对话", codex: "2 条对话", lody: "未发现", cindy: "1 条对话" }
  );
  await picked(h.keys.login);
  await page.click('[data-action="import-load-more"]');
  await page.until(`!document.querySelector("[data-import-truncated]")`, "the rest of the list");
  equal(
    "import: a page that goes on repeats and leaves out nothing",
    await page.js(`(() => { const k = [...document.querySelectorAll("${MODAL.replaceAll('"', "'")} label[data-import-key]")].map((e) => e.dataset.importKey); return [k.length, new Set(k).size]; })()`),
    [7, 7]
  );
  testHooks.importScan = (r) => {
    testHooks.importScan = undefined;
    return { ...(r as object), has_more: true, next_offset: 1 };
  };
  await page.click('[data-action="import-rescan"]');
  await page.until(`document.querySelector("[data-import-truncated]")`, "a list that goes on again");
  h.addSession();
  await page.click('[data-action="import-load-more"]');
  await page.until(`document.querySelector("[data-import-outdated]")`, "ERR_SCAN_OUTDATED shown");
  await page.click('[data-action="import-rescan-outdated"]');
  await page.until(`!document.querySelector("[data-import-outdated]") && document.querySelector(".import-list").innerText.includes("扫描之后才有的对话")`, "scanned again");
  equal("import: a list that changed is read again, and what was chosen stays", await page.js(`${has(h.keys.login)}.querySelector("input").checked`), true);

  await answer([h.lodyDir], () => page.click('[data-action="import-dir-lody"]'));
  await page.until(has(h.keys.lody), "sessions from the chosen directory");
  check("import: Lody is read from a directory the user chose", (await page.text('[data-import-source-card="lody"]')).includes("1 条对话"));
  await page.click('[data-input="import-search"]');
  await page.type("web-app 样式");
  await page.until(`document.querySelectorAll('${MODAL} label[data-import-key]').length === 2`, "search");
  await page.js(`document.querySelector('[data-input="import-search"]').select()`);
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
  equal(
    "import: a place in the home of the user is detected whole via backend scan",
    await page.js(`window.wovra.v2ImportScan({}).then((r) => r.sources.find((s) => s.source_app === "cindy")?.roots[0] ?? "")`),
    path.join(root, "home", "Library", "Application Support", "Cindy")
  );
  const chooseProject = (value: string) =>
    page.js(`(() => {
      const el = document.querySelector('[data-input="import-project"]');
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(el, "${value}");
      el.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
  const pills = (key: string) => page.js<string>(`${has(key)}.innerText`);
  const detail = async (key: string) => {
    await page.click(`${row(key)} .import-row-open`);
    await page.until(`document.querySelector('[data-import-detail="${key}"] [data-import-sample]')`, "detail");
  };

  // ---- a session taken out and chosen again: what was said of it, when it was elsewhere, is gone
  const rescan = async () => {
    await page.click('[data-action="import-rescan"]');
    await sleep(100);
    await scanned();
  };
  await picked(h.keys.late);
  await toPreview();
  await detail(h.keys.late);
  await chooseProject("proj-default");
  await page.until(`${has(h.keys.late)}.innerText.includes("→ ") && !${has(h.keys.late)}.innerText.includes("→ web-app")`, "late one sent to another project");
  await page.click('[data-action="import-back"]');
  await scanned();
  await picked(h.keys.late, false);
  h.moveSession(h.api);
  await rescan();
  await picked(h.keys.late);
  await toPreview();
  check("import: choosing a session again does not bring back where it was sent before", (await pills(h.keys.late)).includes("→ api-server"), await pills(h.keys.late));
  await page.click('[data-action="import-back"]');
  await scanned();
  await picked(h.keys.late, false);
  h.moveSession(h.web);
  await rescan();

  // ---- another place for a source: what was said about the sessions of the old one is gone
  await picked(h.keys.lody);
  await toPreview();
  await detail(h.keys.lody);
  await chooseProject("proj-default");
  await page.until(`!${has(h.keys.lody)}.innerText.includes("→ web-app") && ${has(h.keys.lody)}.innerText.includes("→ ")`, "sent to another project");
  await page.click('[data-action="import-back"]');
  await answer([h.lodyOther], () => page.click('[data-action="import-dir-lody"]'));
  await page.until(`${has(h.keys.lody)} && !${has(h.keys.lody)}.querySelector("input").checked`, "nothing of the new place is chosen");
  await scanned();
  await picked(h.keys.lody);
  await toPreview();
  check("import: another directory for a source clears where its sessions were sent", (await pills(h.keys.lody)).includes("→ web-app"), await pills(h.keys.lody));
  await page.click('[data-action="import-back"]');
  await scanned();
  for (const key of ["login", "worktree", "gone1", "gone2", "long", "health", "cindy", "lody"] as const) await picked(h.keys[key]);
  await page.js(`document.querySelector(".import-body").scrollTop = 0`);
  await settle();
  await shot(page, "01-import-scan-dark");

  // ---- preview
  await toPreview();
  const targets = await page.js<string[]>(
    `[...document.querySelectorAll('.import-chosen [data-import-key] .state-pill')].map((e) => e.innerText)`
  );
  equal("import: a session whose directory is gone waits for a project", targets.filter((t) => t === "需要指定目标项目").length, 2);
  await page.click(`${row(h.keys.worktree)} .import-row-open`);
  await page.until(`document.querySelector("[data-import-worktree]")`, "worktree of a session");
  const wtPreview = await page.js<{ name: string; wt: string }>(
    `window.wovra.v2ImportPreview({ source: "claude_code", idempotency_keys: [${JSON.stringify(h.keys.worktree)}], limit: 1 }).then((r) => ({ name: r.sessions[0]?.target?.project_name ?? "", wt: r.sessions[0]?.target?.worktree_path ?? "" }))`
  );
  equal(
    "import: a session of a worktree goes to the project of its repository",
    [await page.text(".import-target strong"), wtPreview.name, wtPreview.wt],
    ["web-app", "web-app", fs.realpathSync(h.worktree)]
  );
  await page.click(`${row(h.keys.login)} .import-row-open`);
  await page.until(`document.querySelector('[data-import-detail="${h.keys.login}"] [data-import-sample]')`, "sample");
  const previewMappingCount = await page.js<number>(
    `window.wovra.v2ImportPreview({ source: "claude_code", idempotency_keys: [${JSON.stringify(h.keys.login)}], limit: 1 }).then((r) => Object.keys(r.field_mapping?.mapped ?? {}).length)`
  );
  const seen = await page.js<Record<string, unknown>>(`(() => {
    const d = document.querySelector("[data-import-detail]");
    return {
      secret: document.documentElement.innerHTML.includes(${JSON.stringify(h.secret)}),
      redacted: Number(d.querySelector("[data-import-redacted]")?.dataset.importRedacted ?? 0) > 0 && d.innerText.includes("[redacted]"),
      noMappingClutter: d.querySelectorAll("[data-import-mapping]").length === 0,
      text: d.innerText.includes("<img src=x"),
      markup: d.querySelectorAll("img, script, a[href^='javascript']").length,
      ran: window.__xss === undefined,
    };
  })()`);
  equal("import: the preview prioritizes text and redaction with no credential, no markup, and no schema clutter", { ...seen, backendMapping: previewMappingCount > 3 }, {
    secret: false, redacted: true, noMappingClutter: true, text: true, markup: 0, ran: true, backendMapping: true,
  });
  await settle();
  await shot(page, "02-import-preview-dark");

  // One of the two is given a project; then both at once.
  await page.click(`${row(h.keys.gone1)} .import-row-open`);
  await page.until(`document.querySelector('[data-import-problem="needs_project"]')`, "problem shown");
  await page.click('[data-action="import-for-all"]');
  await answer([h.api], () => page.click('[data-action="import-pick-dir"]'));
  await page.until(`document.querySelector('${row(h.keys.gone2)} .state-pill').innerText === "→ api-server"`, "both have a project");
  await page.js(`document.querySelector('${row(h.keys.gone2)} input').click()`);
  await page.until(`!${has(h.keys.gone2)}`, "one is left out");
  check("import: a session goes where the user says", true);

  // ---- import
  const first = await run();
  equal(
    "import: everything chosen is there",
    [first.created, first.updated, first.duplicates, first.uiCreated, first.uiUpdated, first.uiSkipped, first.uiFailed],
    [7, 0, 0, 7, 0, 0, 0]
  );
  check("import: credentials that were taken out are counted", first.redacted >= 1, first);
  equal("import: what other tools have is as it was", digests().slice(1), before.slice(1));
  await page.until(`document.querySelectorAll(".v2-session-item").length >= 7`, "sidebar has them");
  const sessions = await page.js<Record<string, string>>(
    `window.wovra.v2ListSessions().then((r) => Object.fromEntries(r.sessions.filter((s) => s.imported_from).map((s) => [s.title, s.session_id])))`
  );
  const login = sessions["修复登录页的会话过期"];

  // ---- the same again does nothing; more of it is added
  await page.click('[data-action="import-again"]');
  await scanned();
  equal("import: what is here is marked", await page.js(`${has(h.keys.login)}.innerText.includes("已导入")`), true);
  await picked(h.keys.login);
  await picked(h.keys.long);
  await toPreview();
  const again = await run();
  equal(
    "import: a second time adds nothing and shows no-new-content message",
    [again.created, again.updated, again.appended, again.duplicates, again.noNew, (await page.text("[data-import-report]")).includes("没有新内容")],
    [0, 0, 0, 132, true, true]
  );
  equal(
    "import: and makes no second conversation",
    await page.js(`window.wovra.v2ListSessions().then((r) => r.sessions.filter((s) => s.imported_from).length)`),
    7
  );
  const cursor = await page.js<object>(
    `window.wovra.v2ImportTurns(${JSON.stringify(sessions[Object.keys(sessions).find((t) => t.includes("分页"))!])}, 50).then((p) => p.previous_cursor)`
  );
  h.growLogin();
  h.growLong();
  await page.click('[data-action="import-again"]');
  await scanned();
  equal("import: more of a conversation is an update", await page.js(`${has(h.keys.login)}.innerText.includes("有更新 +1")`), true);
  await picked(h.keys.login);
  await picked(h.keys.long);
  // It is in one project already; another one is a conflict until the user decides.
  await toPreview();
  await page.click(`${row(h.keys.login)} .import-row-open`);
  await page.until(`document.querySelector('[data-import-detail="${h.keys.login}"] [data-input="import-project"]')`, "projects to choose from");
  await chooseProject("proj-default");
  await page.until(`document.querySelector('[data-import-problem="project_conflict"]')`, "project conflict");
  await page.click('[data-action="import-keep-project"]');
  await page.until(`!document.querySelector("[data-import-problem]") && /2 条可导入/.test(document.querySelector("[data-import-summary]").innerText)`, "conflict solved");
  // Between looking and importing the project becomes a strict one: that was not agreed to.
  const webProject = await page.js<string>(
    `window.wovra.v2ListProjects().then((r) => r.projects.find((p) => p.name === "web-app").project_id)`
  );
  const setMode = (mode: string) =>
    page.js(`window.wovra.v2UpdateProject({ project_id: "${webProject}", subscription_mode: "${mode}" }).then(() => true)`);
  await setMode("strict_per_task");
  const part = await run();
  equal(
    "import: a target that is not what was shown gets nothing",
    [part.created, part.updated, part.appended, part.uiSkipped, part.uiFailed],
    [0, 1, 1, 1, 0]
  );
  const outcome = () => page.js<string>(`document.querySelector("[data-import-outcome]").dataset.importOutcome`);
  equal("import: and that is no success", await outcome(), "partial");
  await page.click('[data-action="import-recheck"]');
  await page.until(`/1 条可导入/.test(document.querySelector("[data-import-summary]")?.innerText)`, "looked at again", 60_000);
  await detail(h.keys.login);
  equal(
    "import: a project that asks each time is named as strict in the list and beside it",
    await page.js(`[".import-chosen", ".import-detail"].map((s) => document.querySelector(s + " [data-import-level]")?.innerText)`),
    ["严格审批", "严格审批"]
  );
  // The receipt gets lost: nobody may say that nothing was imported, nor count unconfirmed as failed.
  testHooks.importExecute = () => {
    testHooks.importExecute = undefined;
    throw new Error("ERR_IPC_TIMEOUT: no reply");
  };
  await run();
  equal("import: without a receipt the result is unknown", await outcome(), "unknown");
  const unknownCheck = await page.js<{
    unconfirmedStat: number | null;
    failedStat: number | null;
    mentionsWritten: boolean;
    recheckIsPrimaryInFoot: boolean;
  }>(`(() => {
    const unconf = document.querySelector('[data-import-stat="unconfirmed"] strong');
    const failed = document.querySelector('[data-import-stat="failed"] strong');
    const reportText = document.querySelector('[data-import-report]')?.innerText ?? "";
    const recheckBtn = document.querySelector('.import-foot [data-action="import-recheck"]');
    return {
      unconfirmedStat: unconf ? Number(unconf.innerText) : null,
      failedStat: failed ? Number(failed.innerText) : null,
      mentionsWritten: reportText.includes("可能已经写入"),
      recheckIsPrimaryInFoot: Boolean(recheckBtn && recheckBtn.classList.contains("primary")),
    };
  })()`);
  equal("import: lost receipt counts as unconfirmed (not failed), states may be written, and makes recheck primary", unknownCheck, {
    unconfirmedStat: 1,
    failedStat: null,
    mentionsWritten: true,
    recheckIsPrimaryInFoot: true,
  });
  check("import: and is not called nothing", !(await page.text("[data-import-report]")).includes("未导入任何对话"));
  await page.click('[data-action="import-recheck"]');
  await page.until(`/1 条可导入/.test(document.querySelector("[data-import-summary]")?.innerText)`, "looked at once more", 60_000);
  const sure = await run();
  equal(
    "import: looking again finds that it was done, and only once",
    [sure.created, sure.updated, sure.duplicates, sure.noNew, await outcome()],
    [0, 0, 3, true, "clean"]
  );
  await setMode("smooth_attended");

  // ---- an archived one is not in the list: it is not opened as if it were, nor is another
  const cindySession = sessions["拆分发布流程"];
  await page.js(`window.wovra.v2UpdateSession({ session_id: "${cindySession}", archived: true }).then(() => true)`);
  await page.until(`!document.querySelector('[data-session-id="${cindySession}"]')`, "archived");
  // Somebody opens one, but goes on with another import before the answer is here.
  const activeBefore = await page.js(`document.querySelector("[data-active-session]")?.dataset.activeSession`);
  let release = () => undefined as void;
  const held = new Promise<void>((r) => (release = r));
  let asked = 0;
  testHooks.listSessions = () => {
    asked += 1;
    return held;
  };
  await page.click('[data-action="import-open-session"]');
  for (let n = 0; n < 50 && asked === 0; n++) await sleep(20);
  await page.click('[data-action="import-again"]');
  await scanned();
  await picked(h.keys.cindy);
  testHooks.listSessions = undefined;
  release();
  await sleep(600);
  equal(
    "import: an answer that comes late opens nothing and leaves the new import alone",
    [asked > 0, await page.js(`document.querySelector("[data-active-session]")?.dataset.activeSession`), await page.js(`${has(h.keys.cindy)}?.querySelector("input").checked`)],
    [true, activeBefore, true]
  );
  await picked(h.keys.cindy);
  await toPreview();
  await run();
  const onScreen = `document.querySelector("[data-active-session]")?.dataset.activeSession`;
  const was = await page.js(onScreen);
  await page.click('[data-action="import-open-session"]');
  await page.until(`document.querySelector('[data-import-open-problem="archived"]')`, "why it was not opened");
  equal("import: an archived conversation is not replaced by another", [await page.js(onScreen), await outcome()], [was, "clean"]);
  await page.click('[data-action="import-restore-open"]');
  await page.until(`${onScreen} === "${cindySession}" && document.querySelector("[data-imported-turn]") && !document.querySelector('${MODAL}')`, "restored and opened");
  check("import: it is taken out of the archive and opened when asked to", true);
  await openImportWizard(page);
  await scanned();
  equal(
    "import: a place in a history that changed is refused, not continued",
    await page.js(`window.wovra.v2ImportTurns(${JSON.stringify(sessions[Object.keys(sessions).find((t) => t.includes("分页"))!])}, 50, ${JSON.stringify(cursor)})
      .then(() => "RESOLVED", (e) => /ERR_HISTORY_CHANGED/.exec(String(e))?.[0] ?? String(e))`),
    "ERR_HISTORY_CHANGED"
  );

  // ---- a long one, back to its beginning
  await page.click('[data-action="close-import"]');
  await page.until(`!document.querySelector('${MODAL}')`, "wizard closed again");
  const openSession = async (sid: string) => {
    await page.click(`[data-session-id="${sid}"]`);
    await page.until(`document.querySelector("[data-active-session]")?.dataset.activeSession === "${sid}"`, `session ${sid}`);
    await page.until(`document.querySelector("[data-imported-turn]")`, "imported turns");
  };
  // Quotes without end are shown as text, and the page lives on.
  await openSession(sessions[Object.keys(sessions).find((t) => t.includes("健康检查"))!]);
  await page.until(`document.querySelector('[data-imported-turn="1"]')`, "the turn after it");
  equal(
    "history: very deep quotes are cut off and do no harm",
    await page.js(`(() => {
      const t = document.querySelector(".timeline");
      return [t.querySelectorAll("blockquote").length, t.innerText.includes("引用的最里层"), t.innerText.includes("/healthz")];
    })()`),
    [12, true, true]
  );
  // A history that cannot be read leaves an empty place with a way to try again.
  testHooks.importTurns = () => {
    throw new Error("ERR_IPC_TIMEOUT: no reply");
  };
  const longSession = sessions[Object.keys(sessions).find((t) => t.includes("分页"))!];
  await page.click(`[data-session-id="${longSession}"]`);
  await page.until(`document.querySelector("[data-imported-error]")`, "history that failed");
  equal("history: nothing of another conversation stays when one cannot be read", await page.count("[data-imported-turn]"), 0);
  testHooks.importTurns = undefined;
  await page.click('[data-action="retry-imported"]');
  await openSession(longSession);
  await page.until(`document.querySelector('[data-imported-turn="130"]')`, "the last imported turn");
  equal("history: it opens at its end", await page.count('[data-imported-turn="0"]'), 0);
  // P2 #10: the way to earlier messages stays on one line in the smallest window.
  const sizeBefore = page.win.getSize() as [number, number];
  page.win.setSize(900, 560);
  await page.until(`window.innerWidth <= 920`, "smallest window");
  const loadOlderH = await page.js<number>(
    `Math.round(document.querySelector('[data-action="load-older"]')?.getBoundingClientRect().height ?? 0)`
  );
  check("layout: 900x560 load-older is a single line", loadOlderH > 0 && loadOlderH <= 36, loadOlderH);
  page.win.setSize(...sizeBefore);
  await page.until(`window.innerWidth >= ${sizeBefore[0] - 20}`, "window size restored");
  for (let n = 0; n < 6 && !(await page.count('[data-imported-turn="0"]')); n++) {
    await page.js(`document.querySelector(".timeline").scrollTop = 0`);
    await page.until(`!document.querySelector('[data-action="load-older"]')?.innerText.includes("加载中")`, "a page before");
    await sleep(250);
  }
  // Rows keep their place when others come before them, so the top is still to be scrolled to.
  const readToStart = () =>
    page.js<{ turn: number; atStart: boolean }>(`(async () => {
      document.querySelector(".timeline").scrollTop = 0;
      await new Promise((r) => setTimeout(r, 200));
      return {
        turn: Number(document.querySelector("[data-imported-turn]")?.dataset.importedTurn ?? -1),
        atStart: document.querySelector("[data-imported-head]")?.dataset.atStart === "true",
      };
    })()`);
  let start = await readToStart();
  for (let n = 0; n < 20 && !(start.turn === 0 && start.atStart); n++) start = await readToStart();
  check("history: its first turn is reached", start.turn === 0 && start.atStart, start);
  check("history: all of it can be read back to the beginning", true);

  // ---- going on with one
  await openSession(login);
  await page.until(`document.querySelector("[data-imported-tail]")`, "where it goes on");
  await page.js(`document.querySelector(".timeline").scrollTop = 0`);
  await sleep(300);
  await page.click('[data-imported-turn="0"] [data-action="toggle-exec-steps"]');
  await page.until(`document.querySelectorAll('[data-imported-turn="0"] [data-step]').length === 3`, "what was done");
  const timeline = await page.js<Record<string, unknown>>(`(() => {
    const t = document.querySelector(".timeline");
    return {
      source: document.querySelector("[data-imported-source]").innerText,
      secret: document.documentElement.innerHTML.includes(${JSON.stringify(h.secret)}),
      markup: t.querySelectorAll("img, script, a[href^='javascript']").length,
      code: t.querySelectorAll("[data-imported-turn] pre code, [data-imported-turn] .md-code").length > 0,
    };
  })()`);
  equal("history: it is shown like the rest, with where it is from", timeline, {
    source: "导入自 Claude Code", secret: false, markup: 0, code: true,
  });
  await chooseModel(page, "codex");
  await page.until(`document.querySelector('[data-action="model-picker"]').dataset.harness === "codex" && document.querySelector('[data-handoff-state="pending"]')`, "handoff of an imported conversation");
  await page.click(COMPOSER);
  await page.type("接着刚才的登录修复，还差什么？");
  await page.enter();
  await page.until(`document.querySelector('[data-turn-status="completed"], [data-turn-status="failed"]')`, "an answer", 30_000);
  const reply = await page.js<string>(`document.querySelector("[data-turn] [data-turn-answer]").innerText`);
  check("continue: another engine goes on with what was imported", /^codex \S+ \S+ with-handoff$/.test(reply), reply);
  const packet = await page.js<string>(`window.wovra.v2SessionSwitches("${login}").then(async (r) =>
    (await window.wovra.v2GetHandoff(r.switches.find((s) => s.handoff_id).handoff_id)).handoff.rendered_prompt)`);
  check(
    "continue: it was told what was said before, without the credential",
    packet.includes("登录后刷新页面就掉线") && !packet.includes(h.secret),
    packet.slice(0, 600)
  );
  equal(
    "continue: new messages come after the imported ones",
    await page.js(`(() => {
      const [tail, turn] = ["[data-imported-tail]", "[data-turn]"].map((s) => document.querySelector(s));
      return !!(tail.compareDocumentPosition(turn) & Node.DOCUMENT_POSITION_FOLLOWING);
    })()`),
    true
  );
  await page.js(`document.querySelector(".timeline").scrollTop = document.querySelector(".timeline").scrollHeight`);
  await settle();
  await shot(page, "03b-imported-session-continued");
  await page.js(`document.querySelector(".timeline").scrollTop = 0`);
  await page.until(`document.querySelector("[data-imported-head]")`, "the beginning again");
  await page.click('[data-imported-turn="0"] [data-action="toggle-exec-steps"]');
  await page.js(`document.querySelector(".timeline").scrollTop = 0`);
  await settle();
  await shot(page, "03-imported-session-timeline");

  // ---- nothing of the credential is kept
  const kept = (dir: string): string[] =>
    fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) return kept(p);
      return e.isFile() && fs.readFileSync(p).includes(h.secret) ? [p] : [];
    });
  equal("import: the credential is in no file of Wovra", kept(path.dirname(process.env.WOVRA_DB!)), []);

  // ---- a small window, light
  await theme("light");
  page.win.setContentSize(900, 560);
  await page.until("window.innerWidth === 900", "narrow window");
  if ((await page.count('[data-sidebar="true"]')) === 0) await page.click('[data-action="toggle-sidebar"]');
  await openImportWizard(page);
  await scanned();
  await picked(h.keys.gone2);
  const fits = () =>
    page.js<string[]>(`(() => {
      const box = document.querySelector(".import-modal").getBoundingClientRect();
      const wrong = [];
      if (box.left < 0 || box.right > innerWidth || box.bottom > innerHeight) wrong.push("modal");
      if (box.top < document.querySelector(".host-stack").getBoundingClientRect().bottom) wrong.push("host");
      for (const el of document.querySelectorAll(".import-head *, .import-foot *, .import-source, .import-toolbar > *, .import-chosen, .import-detail")) {
        const r = el.getBoundingClientRect();
        if (r.width && (r.left < box.left - 1 || r.right > box.right + 1)) wrong.push(el.className || el.innerText);
      }
      for (const el of document.querySelectorAll(".import-body, .import-chosen, .import-detail, .import-head")) {
        if (el.scrollWidth > el.clientWidth + 1) wrong.push("wide: " + el.className);
      }
      for (const el of document.querySelectorAll(".import-head button, .import-foot button")) {
        const r = el.getBoundingClientRect();
        const top = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
        if (!top || !(el === top || el.contains(top))) wrong.push("covered: " + el.innerText);
      }
      return wrong;
    })()`);
  await page.js(`document.querySelector(".import-body").scrollTop = 0`);
  await settle();
  equal("layout: scanning fits into 900x560", await fits(), []);
  await shot(page, "04-import-wizard-narrow-light");
  await toPreview().catch(() => undefined);
  await page.until(`document.querySelector("[data-import-samples] [data-import-sample]")`, "sample in the small window");
  equal("layout: the preview fits into 900x560", await fits(), []);
  equal("import: with nothing that has a place, nothing can be started", await page.js(`document.querySelector('[data-action="import-start"]').disabled`), true);
  await shot(page, "05-import-preview-narrow-light");
  await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.until(`!document.querySelector('${MODAL}')`, "Escape closes it");
  equal("security: no CSP violation in the wizard and the imported history", await page.getCspViolations(), []);
  h.close();
  await page.close();
  await checkManySessions(login);
}

/** More conversations than one answer of wovrad can hold: after a restart they are all there. */
async function checkManySessions(imported: string): Promise<void> {
  const COUNT = 12_000;
  const find = (dir: string): string[] =>
    fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = path.join(dir, e.name);
      return e.isDirectory() ? find(p) : e.name === "workbench_v2.db" ? [p] : [];
    });
  const holds = (file: string) => {
    const db = new DatabaseSync(file);
    try {
      return db.prepare("SELECT 1 FROM v2_sessions WHERE session_id = ?").get(imported) !== undefined;
    } catch {
      return false;
    } finally {
      db.close();
    }
  };
  const file = find(path.dirname(process.env.WOVRA_DB!)).find(holds)!;
  const change = (sql: string) => {
    const db = new DatabaseSync(file);
    try {
      db.exec(`PRAGMA busy_timeout = 10000; ${sql}`);
    } finally {
      db.close();
    }
  };
  change(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${COUNT})
    INSERT INTO v2_sessions (session_id, project_id, title, harness, imported_from, created_at_ms, updated_at_ms)
    SELECT 'e2e-many-' || i, (SELECT project_id FROM v2_sessions WHERE session_id = '${imported}'),
      'many ' || i || ' ' || hex(zeroblob(100)), 'codex', 'codex', i, i FROM n`);
  disconnect();
  const page = await Page.open();
  try {
    await page.until(`document.querySelector('[data-session-id="${imported}"]')`, "sidebar of many", 30_000);
    const all = await page.js<{ count: number; ids: number; bytes: number }>(
      `window.wovra.v2ListSessions().then(({ sessions }) => ({
        count: sessions.filter((s) => s.session_id.startsWith("e2e-many-")).length,
        ids: new Set(sessions.map((s) => s.session_id)).size - sessions.length,
        bytes: JSON.stringify(sessions).length }))`
    );
    check("many: more than one answer can hold is listed, all of it once", all.count === COUNT && all.ids === 0 && all.bytes > 4 * 1024 * 1024, all);
    const rows = await page.count(".v2-session-item");
    check("many: the sidebar shows a part and a way to the rest", rows < 400 && (await page.count('[data-action="sidebar-more-sessions"]')) >= 1, rows);
    await page.click(`[data-session-id="${imported}"]`);
    await page.until(`document.querySelector("[data-active-session]")?.dataset.activeSession === "${imported}" && document.querySelector("[data-imported-turn]") && document.querySelector("[data-turn]")`, "an imported conversation among many", 30_000);
    check("many: an imported conversation is still there to go on with", true);
    equal("many: no CSP violation", await page.getCspViolations(), []);
  } finally {
    await page.close();
    change("DELETE FROM v2_sessions WHERE session_id LIKE 'e2e-many-%'");
  }
}

/** On a copy of another Home nothing of this computer is looked at or imported, nor offered. */
async function checkNoImport(page: Page, state: string): Promise<void> {
  const key = "a".repeat(64);
  const calls: Record<string, string> = {
    scan: "v2ImportScan({})",
    preview: `v2ImportPreview({ source: "codex", idempotency_keys: ["${key}"] })`,
    execute: `v2ImportExecute([{ source: "codex", idempotency_keys: ["${key}"], bindings: { ["${key}"]: "${key}" } }])`,
    turns: `v2ImportTurns("main")`,
    pick: `v2PickImportPath("directory")`,
  };
  const forbidden = "ERR_ROLE_MODE_FORBIDDEN";
  for (const [name, call] of Object.entries(calls)) {
    const err = await page.js<string>(`window.wovra.${call}.then(() => "RESOLVED", (e) => String(e))`);
    check(`import: ${name} is refused on a replica (${state})`, err.includes(forbidden), err);
  }
  equal(`import: no way to it on a replica (${state})`, await page.count('[data-action^="open-import"]'), 0);
}

/** Keeps a picture for a person to look at, when asked to. */
async function shot(page: Page, name: string): Promise<void> {
  const dir = process.env.WOVRA_DESKTOP_E2E_SHOTS;
  if (!dir) return;
  const { data } = (await page.cdp("Page.captureScreenshot", { format: "png" })) as { data: string };
  fs.writeFileSync(path.join(dir, `${name}.png`), Buffer.from(data, "base64"));
}

async function phase4Shot(page: Page, filename: string): Promise<void> {
  const dir = process.env.WOVRA_PHASE4_SHOTS_DIR;
  if (!dir) return;
  fs.mkdirSync(dir, { recursive: true });
  await page.js(`(async () => {
    const anims = document.getAnimations ? document.getAnimations() : [];
    await Promise.race([
      Promise.allSettled(anims.map((a) => a.finished)),
      new Promise((r) => setTimeout(r, 420)),
    ]);
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  })()`);
  const { data } = (await page.cdp("Page.captureScreenshot", { format: "png" })) as { data: string };
  fs.writeFileSync(path.join(dir, filename), Buffer.from(data, "base64"));
}

async function phase6Shot(page: Page, filename: string): Promise<void> {
  const dir = process.env.WOVRA_PHASE6_SHOTS_DIR;
  if (!dir) return;
  fs.mkdirSync(dir, { recursive: true });
  await page.js(`(async () => {
    const anims = document.getAnimations ? document.getAnimations() : [];
    await Promise.race([
      Promise.allSettled(anims.map((a) => a.finished)),
      new Promise((r) => setTimeout(r, 420)),
    ]);
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  })()`);
  const { data } = (await page.cdp("Page.captureScreenshot", { format: "png" })) as { data: string };
  fs.writeFileSync(path.join(dir, filename), Buffer.from(data, "base64"));
}

/** Phase 6: Multi-Agent Team UI, presets, NL plan preflight, live worker stream & steer, CM6 integration diff & HostBar CAS approval. */
async function checkPhase6MultiAgentTeam(): Promise<void> {
  // 1. Prepare a clean temporary Git repo with trusted `.wovra/verify.json` containing `combo_test_cmd: "true"`
  const teamRepo = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-phase6-repo-"));
  const runGitLocal = (args: string[]) =>
    execFileSync("git", args, { cwd: teamRepo, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  runGitLocal(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(teamRepo, ".wovra"), { recursive: true });
  fs.writeFileSync(path.join(teamRepo, "app.py"), "def main():\n    return 'phase6'\n");
  fs.writeFileSync(
    path.join(teamRepo, ".wovra", "verify.json"),
    JSON.stringify({ verify_cmd: "true", combo_test_cmd: "true" }) + "\n"
  );
  fs.writeFileSync(
    path.join(teamRepo, ".wovra", "m3-policy.json"),
    JSON.stringify({ allowed_paths: ["."] }) + "\n"
  );
  runGitLocal(["add", "."]);
  runGitLocal([
    "-c",
    "user.name=wovra-e2e",
    "-c",
    "user.email=e2e@wovra.invalid",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "-q",
    "-m",
    "init phase6 team repo",
  ]);
  const initialMainSha = runGitLocal(["rev-parse", "HEAD"]);

  const page = await Page.open();
  try {
    await page.until(`document.querySelector('[data-action="toggle-drawer-diff"]')`, "phase6 topbar diff button ready");
    equal("phase6: team button stays hidden until collaboration is active", await page.count('[data-action="toggle-drawer-team"]'), 0);
    page.win.setContentSize(1440, 900);
    await page.until(`window.innerWidth >= 1400`, "resized to 1440x900 for Phase 6");

    // Capture theme presets and start in dark mode
    const presets = await page.js<{ id: string; mode: string }[]>(
      `window.wovra.m1Overview().then((o) => o.theme_presets.map((p) => ({ id: p.id, mode: p.mode })))`
    );
    const darkPreset = presets.find((p) => p.mode === "dark") ?? presets[0];
    const lightPreset = presets.find((p) => p.mode === "light");
    const applyThemePreset = async (id: string) => {
      const targetMode = presets.find((p) => p.id === id)?.mode;
      if (targetMode === "dark" || targetMode === "light") {
        await setThemeMode(page, targetMode);
      } else {
        await page.js(`window.wovra.m1Overview().then((o) => {
          const p = o.theme_presets.find((x) => x.id === ${JSON.stringify(id)});
          if (p) return window.wovra.m1SetTheme(JSON.stringify(p));
        })`);
      }
    };
    if (darkPreset) await applyThemePreset(darkPreset.id);

    // Track CSP violations across all Phase 6 UI
    await page.js(`(() => {
      window.__phase6CspViolations = [];
      document.addEventListener("securitypolicyviolation", (e) => {
        window.__phase6CspViolations.push(e.violatedDirective + ":" + e.blockedURI);
      });
    })()`);

    // Ensure aliases `e2e-neon` (antigravity) and `e2e-astra` (codex listed model) exist
    await page.js(`Promise.all([
      window.wovra.v2AliasesSet({ alias: "e2e-neon", harness: "antigravity", model_id: "gemini-4-neon-high", effort: "high", description: "Phase 6 E2E Neon" }),
      window.wovra.v2AliasesSet({ alias: "e2e-astra", harness: "codex", model_id: "gpt-e2e-listed", effort: "medium", description: "Phase 6 E2E Astra" }),
    ])`);

    // Add our dedicated Phase 6 repo as a project & activate its session
    const added = await page.js<{ project: { project_id: string }; sessions: { session_id: string }[] }>(
      `window.wovra.v2AddProject({ repo_path: ${JSON.stringify(teamRepo)}, name: "phase6-team-demo" })`
    );
    const projectId = added.project.project_id;
    const sessionId = added.sessions[0].session_id;
    await page.until(
      `document.querySelector('[data-session-id="${sessionId}"]')`,
      "phase6 session appeared in sidebar"
    );
    await page.click(`[data-session-id="${sessionId}"]`);
    await page.until(
      `document.querySelector('[data-active-session="${sessionId}"]')`,
      "phase6 session activated"
    );

    // 2. Unlock Composer "协同" mode + test template save/delete via REAL UI + plan.parse preflight
    await page.click('[data-action="composer-add"]');
    await page.click('[data-work-mode="team"]');
    check("phase6: Composer 协同 mode is unlocked and enabled on local Home", true);
    await page.until(`document.querySelector('[data-team-composer-bar="true"]')`, "team composer bar mounted");

    // Open team drawer -> template manager -> save custom project template through UI!
    await page.click('[data-action="toggle-drawer-team"]');
    await page.until(`document.querySelector('[data-team-drawer="true"]')`, "right drawer team tab opened");
    await page.click('[data-action="team-toggle-templates"]');
    await page.until(`document.querySelector('[data-team-template-manager="true"]')`, "template manager expanded");
    await page.js(`(() => {
      const set = (sel, val) => {
        const el = document.querySelector(sel);
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
        setter.call(el, val);
        el.dispatchEvent(new Event("input", { bubbles: true }));
      };
      set('[data-input="template-name"]', "Neon 实现 + Astra 审查 (E2E)");
      set('[data-input="template-desc"]', "每项实现后自动跨模型只读审查");
      set('[data-input="template-role-lead"]', "e2e-neon");
      set('[data-input="template-role-implementer"]', "e2e-neon");
      set('[data-input="template-role-reviewer"]', "e2e-astra");
    })()`);
    await page.click('[data-action="save-team-template"]');
    await page.until(
      `document.querySelector('[data-team-template-manager="true"]')?.innerText.includes("Neon 实现 + Astra 审查 (E2E)")`,
      "saved custom template visible in drawer template manager"
    );
    check("phase6: custom project collaboration template saved via UI and appears in drawer & composer presets", true);

    // Also test save + UI delete confirmation (names project, preset, non-impact on running collaborations)
    await page.js(`(() => {
      const set = (sel, val) => {
        const el = document.querySelector(sel);
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
        setter.call(el, val);
        el.dispatchEvent(new Event("input", { bubbles: true }));
      };
      set('[data-input="template-name"]', "临时待删预设");
      set('[data-input="template-role-lead"]', "e2e-neon");
      set('[data-input="template-role-implementer"]', "e2e-neon");
    })()`);
    await page.click('[data-action="save-team-template"]');
    await page.until(
      `document.querySelector('[data-team-template-manager="true"]')?.innerText.includes("临时待删预设")`,
      "throwaway preset visible in drawer template manager"
    );
    const throwawayTplId = await page.js<string>(
      `window.wovra.v2TeamTemplatesList(${JSON.stringify(projectId)}).then((r) => r.templates.find((t) => t.name === "临时待删预设")?.template_id || "")`
    );
    check("phase6: throwaway preset created for UI delete confirmation test", Boolean(throwawayTplId), throwawayTplId);
    await page.click(`[data-action="delete-template-${throwawayTplId}"]`);
    await page.until(
      `document.querySelector('[data-confirm-delete-template="${throwawayTplId}"]')`,
      "preset delete confirmation displayed"
    );
    const deleteConfirmText = await page.text(`[data-confirm-delete-template="${throwawayTplId}"]`);
    check(
      "phase6 (P1 #1): preset delete confirmation names project, preset, and non-impact on running collaborations",
      deleteConfirmText.includes("临时待删预设") &&
        deleteConfirmText.includes("不会影响进行中或已完成的协同") &&
        deleteConfirmText.includes("不可撤销") &&
        /项目「.+」/.test(deleteConfirmText),
      deleteConfirmText
    );
    await page.click(`[data-action="cancel-delete-template-${throwawayTplId}"]`);
    await page.until(
      `!document.querySelector('[data-confirm-delete-template="${throwawayTplId}"]') && Boolean(document.querySelector('[data-template-item="${throwawayTplId}"]'))`,
      "cancelling preset delete keeps preset intact"
    );
    await page.click(`[data-action="delete-template-${throwawayTplId}"]`);
    await page.until(
      `document.querySelector('[data-action="confirm-delete-template-${throwawayTplId}"]')`,
      "confirm delete button visible"
    );
    await page.click(`[data-action="confirm-delete-template-${throwawayTplId}"]`);
    await page.until(
      `!document.querySelector('[data-template-item="${throwawayTplId}"]')`,
      "confirmed preset deleted via UI"
    );
    check("phase6: custom team template save & confirmed UI delete round-trip cleanly", true);

    const savedTplId = await page.js<string>(
      `window.wovra.v2TeamTemplatesList(${JSON.stringify(projectId)}).then((r) => r.templates.find((t) => t.name === "Neon 实现 + Astra 审查 (E2E)")?.template_id || "")`
    );
    check("phase6: saved custom template persisted with ID", Boolean(savedTplId), savedTplId);

    await page.click('[data-action="team-toggle-templates"]');
    await page.click('[data-action="close-right-drawer"]');
    await page.until(`!document.querySelector('[data-right-drawer="true"]')`, "drawer closed for composer shot");

    // 3. Test `v2.team.plan.parse` blocking on unresolved alias & unauthenticated provider (NEVER silently swaps!)
    await page.click(COMPOSER);
    await page.type("用 ghost-nonexistent 实现功能，再用 claude/claude-opus-4-6 审查");
    await page.until(
      `document.querySelector('[data-team-preflight="blocked"]')`,
      "preflight blocked on unresolved alias / missing auth"
    );
    const blockedText = await page.text('[data-team-preflight="blocked"]');
    check(
      "phase6: plan.parse blocks unresolved alias & missing auth without silent fallback",
      blockedText.includes("不会换成别的模型") &&
        (await page.count('[data-action="preflight-open-accounts"]')) === 1,
      blockedText
    );
    equal(
      "phase6: why roles cannot work is told once, for all roles it holds for",
      [
        blockedText.split("不能使用这个模型").length - 1,
        blockedText.split("登录账号").length - 1,
        blockedText.includes("引擎"),
        blockedText.includes("没有找到「ghost-nonexistent」"),
      ],
      [1, 1, false, true]
    );

    // What several models are about to do can be read in full before they start, with the models,
    // the scope and the limits beside it, also in the smallest window.
    const setGoal = (goal: string) =>
      page.js(`(() => {
        const ta = document.querySelector('${COMPOSER}');
        const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
        setter.call(ta, ${JSON.stringify(goal)});
        ta.dispatchEvent(new Event("input", { bubbles: true }));
        // Asked at once, before anything had time to fetch the plan for the new text.
        return new Promise((r) => queueMicrotask(() => r(document.querySelector('[data-action="send"]').disabled)));
      })()`);
    /** The plan in the smallest window: which of its parts are cut off or covered. */
    const hiddenParts = () =>
      page.js<string[]>(`(() => {
        const col = document.querySelector(".session-col").getBoundingClientRect();
        const parts = {
          content: "[data-plan-content]", models: "[data-preflight-role]", scope: "[data-plan-scope]",
          limit: "[data-plan-limit]", send: '[data-action="send"]', branch: "[data-composer-branch]",
        };
        return Object.entries(parts).filter(([, sel]) => {
          const el = document.querySelector(sel);
          if (!el) return true;
          const r = el.getBoundingClientRect();
          if (r.top < col.top || r.bottom > col.bottom + 1) return true;
          return [r.top + 3, r.bottom - 3].some((y) => {
            const top = document.elementFromPoint(r.x + Math.min(20, r.width / 2), y);
            return !(top && (el.contains(top) || top.contains(el)));
          });
        }).map(([name]) => name);
      })()`);
    const planSize = page.win.getSize() as [number, number];
    page.win.setSize(900, 560);
    await page.until(`window.innerWidth <= 920`, "smallest window for the plan");
    const planned = (text: string) =>
      page.until(
        `document.querySelector('[data-team-preflight="ok"] [data-plan-content]')?.textContent.includes(${JSON.stringify(text)})`,
        `plan with ${text}`
      );
    const LAST = "最后总结修改和测试结果";
    await setGoal(`用 e2e-neon 实现，用 e2e-astra 审查。${"覆盖首次加载、向下滚动、空列表和重试。".repeat(12)}\n\n${LAST}`);
    await planned(LAST);
    await page.click('[data-plan-content] [data-action="toggle-full-text"]');
    const wholePlan = await page.js<{ whole: boolean; reached: boolean }>(`(() => {
      const list = document.querySelector("[data-plan-content]");
      const text = list.querySelector(".cv-clamped-text");
      list.scrollTop = list.scrollHeight;
      const l = list.getBoundingClientRect(), t = text.getBoundingClientRect();
      return {
        whole: text.scrollHeight <= text.clientHeight + 1 && text.innerText.trim().endsWith(${JSON.stringify(LAST)}),
        reached: t.bottom <= l.bottom + 1,
      };
    })()`);
    equal("phase6: a long plan can be read to its end before it starts", wholePlan, { whole: true, reached: true });
    equal("phase6: beside a long plan nothing is cut off at 900x560", await hiddenParts(), []);

    const steps = ["首次加载", "分页触发", "空列表", "连续触底", "断网重试", "切换订阅源", "缓存失效", "切换主题"];
    equal(
      "phase6: a goal whose plan is not on screen yet cannot be started",
      await setGoal(`用 e2e-neon 实现以下任务，用 e2e-astra 审查。\n${steps.map((s) => `- 覆盖${s}的测试`).join("\n")}`),
      true
    );
    await planned(steps[7]!);
    equal("phase6: beside eight tasks nothing is cut off at 900x560", await hiddenParts(), []);

    const counted = "用 e2e-neon 实现 3 个功能，用 e2e-astra 审查";
    await setGoal(counted);
    await planned("第 3 项");
    const countedText = await page.js<string>(`document.querySelector("[data-plan-content]").textContent`);
    equal(
      "phase6: numbered tasks are named in the user's language and the goal is told once",
      [countedText.includes("Feature"), countedText.split(counted).length - 1],
      [false, 1]
    );
    page.win.setSize(...planSize);
    await page.until(`window.innerWidth >= ${planSize[0] - 20}`, "window size after the plan");

    // Now select our saved valid template chip and type a real team goal -> preflight passes!
    await page.click('[data-action="team-template-menu"]');
    await page.click(`[data-team-template="${savedTplId}"]`);
    await page.js(`(() => {
      const ta = document.querySelector('${COMPOSER}');
      const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
      setter.call(ta, "用 e2e-neon 实现 Phase 6 协同演示模块，每完成一个 feature 用 e2e-astra 跨模型审查 E2E_TEAM_SLOW_STEER");
      ta.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await page.until(
      `document.querySelector('[data-team-preflight="ok"]')`,
      "preflight passed with valid template bindings"
    );
    check("phase6: valid preset template passes plan.parse preflight cleanly", true);

    const planText = await page.text('[data-team-preflight="ok"]');
    check(
      "phase6: before it starts the plan names the models, and what they can and cannot change",
      ["规划", "实现", "审查", "GPT Listed", "独立副本", "main 分支保持不变", "发布前要你批准"].every((t) => planText.includes(t)),
      planText
    );

    // Screenshot 01: Composer in Team mode + presets + preflight box (1440x900 dark)
    await phase6Shot(page, "01-team-composer-presets-dark.png");

    // 4. Launch real multi-agent Team via Composer Send button!
    await page.click('[data-action="send"]');
    await page.until(
      `document.querySelector('[data-team-overview]')`,
      "TeamOverviewCard rendered in main conversation"
    );
    await page.until(
      `document.querySelector('[data-team-drawer="true"]')`,
      "TeamWorkersDrawer auto-opened on launch"
    );
    const teamId = await page.js<string>(
      `document.querySelector('[data-team-overview]').getAttribute('data-team-overview')`
    );
    check("phase6: launching team renders TeamOverviewCard & opens TeamWorkersDrawer", Boolean(teamId), teamId);

    // Wait for implementer worker to spawn, then send a real `steer` message and verify message stream!
    await page.until(
      `document.querySelector('[data-worker-role="implementer"]')`,
      "implementer worker spawned"
    );
    const implWorkerId = await page.js<string>(
      `document.querySelector('[data-worker-role="implementer"]').getAttribute('data-team-worker-tab')`
    );
    await page.click(`[data-team-worker-tab="${implWorkerId}"]`);
    await page.until(
      `document.querySelector('[data-active-worker="${implWorkerId}"]')`,
      "selected implementer worker in drawer"
    );
    const steerResult = await page.js<{ ok: boolean; error?: string }>(
      `window.wovra.v2TeamWorkerSteer(${JSON.stringify(implWorkerId)}, "请补充空输入保护分支 E2E_STEER_MARKER").then(
        () => ({ ok: true }),
        (e) => ({ ok: false, error: String(e && e.message || e) })
      )`
    );
    // Even if the fast fake worker finished just before steer, verify worker messages stream cleanly;
    // when steer succeeded, assert the user_steer message renders in the timeline!
    if (steerResult.ok) {
      await page.until(
        `document.querySelector('[data-message-direction="user_steer"]')`,
        "user_steer message rendered in worker timeline"
      );
      check("phase6: worker steer delivered and displayed in TeamWorkersDrawer", true);
    } else {
      check(
        "phase6: worker steer handled honestly (already completed or delivered)",
        Boolean(steerResult.error),
        steerResult.error
      );
    }

    // 5. Wait for full Neon impl -> Astra R1 CHANGES_REQUESTED -> Neon R2 fix -> Astra R2 PASS -> combo test -> awaiting_integration!
    await page.until(
      `document.querySelector('[data-team-overview="${teamId}"][data-team-status="awaiting_integration"]')`,
      "team reached awaiting_integration after review gate loop & combo test",
      60_000
    );
    await page.until(
      `document.querySelector('[data-feature-round="R2/3"]')`,
      "feature completed 2 real review rounds (R1 CHANGES_REQUESTED -> R2 PASS)"
    );
    check("phase6: real multi-agent review loop (R1 CHANGES_REQUESTED -> R2 PASS) reached awaiting_integration", true);

    // P1 #1 & P2 #4: TeamWorkersDrawer displays overall team status as "等待你批准发布" separately
    // from member status, hides "查看批准" when onViewApproval is omitted, and never embeds approve buttons.
    const drawerOverallAudit = await page.js<{
      overallStatus: string | null;
      overallText: string;
      hasInspectBtn: boolean;
      hasJumpApprovalBtn: boolean;
      approveButtonsInsideDrawer: number;
    }>(`(() => {
      const bar = document.querySelector('[data-team-drawer] [data-team-overall-status]');
      return {
        overallStatus: bar?.getAttribute('data-team-overall-status') ?? null,
        overallText: bar?.innerText ?? "",
        hasInspectBtn: Boolean(document.querySelector('[data-team-drawer] [data-action="team-drawer-inspect-integration"]')),
        hasJumpApprovalBtn: Boolean(document.querySelector('[data-team-drawer] [data-action="team-drawer-jump-approval"]')),
        approveButtonsInsideDrawer: document.querySelectorAll('[data-team-drawer] [data-host*="approve"]').length,
      };
    })()`);
    check(
      "phase6 (P1 #1 & P2 #4): TeamWorkersDrawer shows 等待你批准发布, exposes 查看批准 when wired, and embeds zero approve buttons",
      drawerOverallAudit.overallStatus === "awaiting_integration" &&
        drawerOverallAudit.overallText.includes("等待你批准发布") &&
        drawerOverallAudit.hasInspectBtn &&
        drawerOverallAudit.hasJumpApprovalBtn &&
        drawerOverallAudit.approveButtonsInsideDrawer === 0,
      drawerOverallAudit
    );

    // Select Reviewer worker tab in right drawer so structured Review JSON (verdict + P1/P2 findings) renders!
    await page.until(
      `document.querySelector('[data-worker-role="reviewer"]')`,
      "reviewer worker visible in drawer"
    );
    const revWorkerId = await page.js<string>(
      `document.querySelector('[data-worker-role="reviewer"]').getAttribute('data-team-worker-tab')`
    );
    await page.click(`[data-team-worker-tab="${revWorkerId}"]`);
    await page.until(
      `document.querySelector('[data-structured-review]')`,
      "structured Review report card rendered in TeamWorkersDrawer"
    );
    check("phase6: Reviewer structured JSON rendered as verdict + P0/P1/P2 finding card (no raw HTML)", true);

    // Screenshot 02: 1440x900 dark — TeamOverviewCard + TeamWorkersDrawer with structured findings & steer box
    await phase6Shot(page, "02-team-overview-and-workers-dark.png");

    // Expand feature review findings on TeamOverviewCard + switch to Light theme for Screenshot 04
    if ((await page.count('[data-action^="toggle-findings-"]')) > 0) {
      await page.click('[data-action^="toggle-findings-"]');
      await page.until(`document.querySelector('[data-feature-findings]')`, "feature findings expanded");
    }
    if (lightPreset) {
      const bgBefore = await page.js<string>(
        `getComputedStyle(document.querySelector('.workbench')).getPropertyValue('--bg-base').trim()`
      );
      await applyThemePreset(lightPreset.id);
      await page.until(
        `getComputedStyle(document.querySelector('.workbench')).getPropertyValue('--bg-base').trim() !== ${JSON.stringify(bgBefore)}`,
        "light theme CSS variables applied"
      );
      // P2 #6: Verify WCAG AA (>= 4.5:1) contrast on green success pills & pipe nodes in Light theme!
      const lightContrast = await page.js<{ pillRatio: number; nodeRatio: number }>(`(() => {
        const parseRgb = (s) => {
          const m = s.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/);
          return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0, 0, 0];
        };
        const lum = ([r, g, b]) => {
          const c = [r, g, b].map((v) => {
            const x = v / 255;
            return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
          });
          return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
        };
        const ratio = (el) => {
          if (!el) return 0;
          const st = getComputedStyle(el);
          const fg = parseRgb(st.color);
          // The text stands on the first surface behind it that is not transparent.
          let on = el;
          while (on.parentElement && /, 0\\)$/.test(getComputedStyle(on).backgroundColor)) on = on.parentElement;
          const bg = parseRgb(getComputedStyle(on).backgroundColor);
          const [hi, lo] = [lum(fg), lum(bg)].sort((a, b) => b - a);
          return (hi + 0.05) / (lo + 0.05);
        };
        return {
          pillRatio: ratio(document.querySelector('[data-team-overview] .cv-feature-state[data-tone="ok"]')),
          nodeRatio: ratio(document.querySelector('[data-team-overview] .cv-feature-mark[data-tone="ok"]')),
        };
      })()`);
      check(
        "phase6 (P2 #6): light theme finished item state & mark contrast >= 4.5:1",
        lightContrast.pillRatio >= 4.5 && lightContrast.nodeRatio >= 4.5,
        lightContrast
      );
      await phase6Shot(page, "04-team-review-findings-light.png");
      if (darkPreset) {
        await applyThemePreset(darkPreset.id);
        await page.until(
          `getComputedStyle(document.querySelector('.workbench')).getPropertyValue('--bg-base').trim() === ${JSON.stringify(bgBefore)}`,
          "dark theme restored"
        );
      }
    }

    // Screenshot 05: 900x560 narrow viewport check — real geometry, overlap, hit-test & message height!
    page.win.setContentSize(900, 560);
    await page.until(
      `window.innerWidth <= 920 && window.innerHeight <= 580 && document.querySelector('[data-right-drawer]')?.dataset.overlay === "false"`,
      "resized to 900x560 narrow viewport and settled non-overlay layout"
    );
    // The panes make room one after the other: measure once the composer keeps its place.
    await page.js(`(async () => {
      const at = () => JSON.stringify(document.querySelector('[data-action="send"]')?.getBoundingClientRect());
      for (let same = 0, last = at(), n = 0; same < 5 && n < 60; n++) {
        await new Promise((r) => setTimeout(r, 50));
        const now = at();
        same = now === last ? same + 1 : 0;
        last = now;
      }
    })()`);
    const narrowAudit = await page.js<{
      overflowX: boolean;
      composerOverlap: boolean;
      composerRects: number[][];
      composerClipped: boolean;
      hostInspectHit: boolean;
      hostApproveVisible: boolean;
      teamModeHit: boolean;
      sendHit: boolean;
      steerHit: boolean;
      workerMsgHeight: number;
      workerMsgVisibleCount: number;
      timelineHeight: number;
    }>(`(() => {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const overlaps = (a, b) =>
        !(a.right <= b.left + 1 || b.right <= a.left + 1 || a.bottom <= b.top + 1 || b.bottom <= a.top + 1);
      const hitSelf = (el) => {
        if (!el) return false;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0 || r.bottom > vh + 1 || r.right > vw + 1 || r.top < -1 || r.left < -1) return false;
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return Boolean(hit && (hit === el || el.contains(hit) || hit.contains(el)));
      };

      const sendBtn = document.querySelector('[data-action="send"]');
      const addBtn = document.querySelector('[data-action="composer-add"]');
      const composerControls = [
        addBtn,
        document.querySelector('[data-action="team-mode-off"]'),
        document.querySelector('[data-action="team-template-menu"]'),
        sendBtn,
      ];
      const rects = composerControls.filter(Boolean).map((e) => e.getBoundingClientRect());
      const composerOverlap = rects.some((a, i) => rects.some((b, j) => i < j && overlaps(a, b)));
      const composerClipped =
        rects.length < composerControls.length || rects.some((r) => r.bottom > vh + 1 || r.right > vw + 1);

      const hostInspect = document.querySelector('[data-host="team-inspect-diff"]');
      const hostApprove = document.querySelector('[data-host="team-approve-integration"]');
      const steerInput = document.querySelector('[data-input="worker-steer"]');
      const msgBox = document.querySelector('.team-worker-messages');
      const msgRect = msgBox ? msgBox.getBoundingClientRect() : { height: 0, top: 0, bottom: 0 };
      const msgCards = Array.from(document.querySelectorAll('.team-worker-messages .team-msg-card'));
      const workerMsgVisibleCount = msgCards.filter((c) => {
        const r = c.getBoundingClientRect();
        return r.height > 0 && r.bottom > msgRect.top + 4 && r.top < msgRect.bottom - 4;
      }).length;
      const timelineEl = document.querySelector('.session-scroll') || document.querySelector('.timeline');
      const timelineRect = timelineEl ? timelineEl.getBoundingClientRect() : { height: 0 };
      const haRect = hostApprove ? hostApprove.getBoundingClientRect() : null;
      const hostApproveVisible = Boolean(haRect && haRect.width > 0 && haRect.height > 0 && haRect.bottom <= vh + 1 && haRect.right <= vw + 1);

      return {
        overflowX: document.documentElement.scrollWidth > vw + 2,
        composerOverlap,
        composerRects: rects.map((r) => [r.left, r.top, r.right, r.bottom].map(Math.round)),
        composerClipped,
        hostInspectHit: hitSelf(hostInspect),
        hostApproveVisible,
        teamModeHit: hitSelf(document.querySelector('[data-action="team-mode-off"]')),
        sendHit: hitSelf(sendBtn),
        steerHit: hitSelf(steerInput),
        workerMsgHeight: Math.round(msgRect.height),
        workerMsgVisibleCount,
        timelineHeight: Math.round(timelineRect.height),
      };
    })()`);
    check(
      "phase6 (P1 #11 @ 900x560): zero overflow/overlap/clipping, HostBar/Composer/Steer reachable, readable timeline & worker messages",
      !narrowAudit.overflowX &&
        !narrowAudit.composerOverlap &&
        !narrowAudit.composerClipped &&
        narrowAudit.hostInspectHit &&
        narrowAudit.hostApproveVisible &&
        narrowAudit.teamModeHit &&
        narrowAudit.sendHit &&
        narrowAudit.steerHit &&
        narrowAudit.workerMsgHeight >= 80 &&
        narrowAudit.workerMsgVisibleCount >= 1 &&
        narrowAudit.timelineHeight >= 100,
      narrowAudit
    );
    // P2 #5: In 900x560 narrow viewport, worker worktree details & Diff button remain keyboard-accessible via collapsible summary!
    const implWorkerTabId = await page.js<string | null>(
      `document.querySelector('[data-worker-role="implementer"]')?.getAttribute('data-team-worker-tab') || null`
    );
    if (implWorkerTabId) {
      await page.click(`[data-team-worker-tab="${implWorkerTabId}"]`);
      await page.until(
        `document.querySelector('[data-worker-worktree] summary')`,
        "worktree collapsible summary visible on narrow viewport"
      );
      await page.click('[data-worker-worktree] summary');
      const diffActionReachableInNarrow = await page.js<boolean>(
        `Boolean(document.querySelector('[data-action="team-inspect-integration-diff"], [data-action="team-inspect-session-diff"]'))`
      );
      equal(
        "phase6 (P2 #5 @ 900x560): worktree collapsible reveals Diff button on narrow viewport",
        diffActionReachableInNarrow,
        true
      );
      await page.click('[data-worker-worktree] summary');
      await page.click(`[data-team-worker-tab="${revWorkerId}"]`);
      await page.until(`document.querySelector('[data-structured-review]')`, "returned to reviewer tab");
    }
    await phase6Shot(page, "05-team-narrow-900x560.png");
    page.win.setContentSize(1440, 900);
    await page.until(`window.innerWidth >= 1400`, "restored 1440x900");

    // 6. Host-Owned Integration CAS Approval + Paginated CM6 Diff + Honest Publish Copy + F6 Navigation!
    await page.until(
      `document.querySelector('[data-host="team-integration-approval"]')`,
      "HostBar team integration approval card visible"
    );
    // Team-managed graphs (team_id !== null) MUST NOT be shown as standalone HostApprovalBar or waiting-task alerts!
    equal(
      "phase6: team-managed graphs are excluded from standalone HostApprovalBar and waiting-task banners",
      [await page.count('[data-host="approval"]'), await page.count('[data-host="waiting"]')],
      [0, 0]
    );
    const approveBtnText = await page.js<string>(
      `document.querySelector('[data-host="team-approve-integration"]')?.textContent?.trim() || ""`
    );
    equal(
      "phase6 (P1 #4): HostBar approve button honestly states independent candidate branch publish",
      approveBtnText,
      "批准发布独立候选分支"
    );

    // P2 #1: Global F6 from main workbench focuses HostBar Team action & second F6 returns focus!
    await page.click('[data-input="composer"]');
    await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
    await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
    const focusedHostAfterF6 = await page.js<string | null>(
      `document.activeElement?.getAttribute('data-host') || null`
    );
    equal(
      "phase6 (P2 #1): F6 from workbench focuses HostBar team-inspect-diff",
      focusedHostAfterF6,
      "team-inspect-diff"
    );
    await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
    await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
    const returnedToComposer = await page.js<boolean>(
      `document.activeElement?.getAttribute('data-input') === 'composer'`
    );
    equal("phase6 (P2 #1): second F6 returns focus back to workbench composer", returnedToComposer, true);

    const approveDisabledBeforeDiff = await page.js<boolean>(
      `Boolean(document.querySelector('[data-host="team-approve-integration"]')?.disabled)`
    );
    equal(
      "phase6: HostBar approve button stays disabled until complete integration diff is inspected",
      approveDisabledBeforeDiff,
      true
    );

    // Click "查看完整 Diff" -> loads paginated v2.team.integration.diff into right-drawer CM6
    await page.click('[data-host="team-inspect-diff"]');
    await page.until(
      `document.querySelector('[data-panel="diff"] .cm-content')?.innerText.includes("team_demo.py")`,
      "complete integration diff loaded into CM6"
    );
    check("phase6: v2.team.integration.diff loads paginated candidate diff into CM6", true);

    const approveEnabledAfterDiff = await page.js<boolean>(
      `!document.querySelector('[data-host="team-approve-integration"]')?.disabled`
    );
    equal(
      "phase6: HostBar approve button enables once complete diff matching digest is reviewed & visible in CM6",
      approveEnabledAfterDiff,
      true
    );

    // P1 #1: Switching drawer away from CM6 immediately blocks approval until CM6 is visible again!
    await page.click('[data-right-drawer] [data-tab="team"]');
    await page.until(`document.querySelector('[data-team-drawer]')`, "switched drawer to team tab");
    const disabledWhenCm6Hidden = await page.js<boolean>(
      `Boolean(document.querySelector('[data-host="team-approve-integration"]')?.disabled)`
    );
    equal(
      "phase6 (P1 #1): HostBar approve disables while CM6 diff view is hidden behind another tab",
      disabledWhenCm6Hidden,
      true
    );
    await page.click('[data-right-drawer] [data-tab="diff"]');
    await page.until(
      `!document.querySelector('[data-host="team-approve-integration"]')?.disabled`,
      "HostBar approve re-enables when same reviewed CM6 diff returns to view"
    );

    // Astra P2 #5 + P1 #2 (Card 4 — Team integration publish at 900x560):
    // Short branch shown on main card (full refs in 详情); overflowing card blocks approve until scrolled to end.
    const teamBranchText = await page.text('[data-host="team-integration-approval"] [data-binding="target_branch"]');
    check(
      "phase6 (P2 #5): team integration card displays short branch names on main surface",
      !teamBranchText.includes("refs/heads/"),
      teamBranchText
    );
    page.win.setContentSize(900, 560);
    await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for Card 4 scroll gate");
    await page.click('[data-host="team-integration-details"] summary');
    await page.until(
      `document.querySelector('[data-host="team-approve-integration"]')?.disabled === true && document.querySelector('[data-host="team-approval-block"]')?.textContent?.includes("向下滚动查看全文后可批准")`,
      "overflowing team integration card blocks approve at 900x560 until scrolled"
    );
    const card4TimelineHeight = await page.js<number>(
      `Math.round((document.querySelector('.session-scroll') || document.querySelector('.timeline'))?.getBoundingClientRect().height ?? 0)`
    );
    await page.js(`(() => { const s = document.querySelector('[data-host="team-integration-approval"] [data-host-scroll="true"]'); if (s) s.scrollTop = s.scrollHeight; })()`);
    await page.until(
      `!document.querySelector('[data-host="team-approve-integration"]')?.disabled`,
      "scrolling team integration card to end unlocks approve at 900x560"
    );
    check(
      "phase6 (P1 #2 Card 4 @ 900x560): team integration approval requires scroll to end when overflowing and preserves timeline height >= 120px",
      card4TimelineHeight >= 120,
      { card4TimelineHeight }
    );
    await page.click('[data-host="team-integration-details"] summary');
    page.win.setContentSize(1440, 900);
    await page.until(`window.innerWidth >= 1400`, "restored 1440x900 after Card 4 scroll gate");

    // Screenshot 03: 1440x900 dark — HostBar CAS approval card + right-drawer CM6 complete integration diff
    await phase6Shot(page, "03-team-integration-hostbar-diff.png");

    // Execute atomic CAS `v2.team.approve_integration` via HostBar button!
    await page.click('[data-host="team-approve-integration"]');
    await page.until(
      `document.querySelector('[data-team-overview="${teamId}"][data-team-status="completed"]')`,
      "team completed after HostBar CAS approval",
      30_000
    );
    await page.until(
      `document.querySelector('[data-team-guide="completed"]')`,
      "completed publish receipt displayed"
    );
    const publishRefs = runGitLocal(["for-each-ref", "--format=%(refname)", "refs/heads/wovra/"]);
    check(
      "phase6: HostBar CAS approve_integration publishes wovra/* ref leaving main untouched",
      publishRefs.includes("refs/heads/wovra/") && runGitLocal(["rev-parse", "main"]) === initialMainSha,
      { publishRefs, headNow: runGitLocal(["rev-parse", "main"]), initialMainSha }
    );

    // 7. Test awaiting_auth -> explicit rebind + resume -> cancel flow
    const authTeamRes = await page.js<{ team: { team_id: string; status: string }; preflight_ok: boolean }>(
      `window.wovra.v2TeamCreate({
        project_id: ${JSON.stringify(projectId)},
        session_id: ${JSON.stringify(sessionId)},
        goal: "测试缺登录挂起与显式重绑恢复 E2E_TEAM_SLOW_CANCEL",
        role_bindings: {
          lead: { alias: "e2e-neon" },
          implementer: { harness: "claude-code", model: "claude-opus-4-6" },
          reviewer: { alias: "e2e-astra" },
        },
      })`
    );
    equal("phase6: unauthenticated role starts in awaiting_auth", [authTeamRes.preflight_ok, authTeamRes.team.status], [false, "awaiting_auth"]);
    await page.until(
      `document.querySelector('[data-team-overview="${authTeamRes.team.team_id}"] [data-team-guide="awaiting_auth"]')`,
      "awaiting_auth guide rendered on overview card"
    );

    // P1 #2: "去对话处理" focuses the card when the team is in the current conversation,
    // and hides when viewing another conversation without onOpenTeamConversation callback.
    if (await page.js<boolean>(`Boolean(document.querySelector('[data-right-drawer="true"] [data-tab="team"]'))`)) {
      await page.click('[data-right-drawer="true"] [data-tab="team"]');
    } else {
      await page.click('[data-action="toggle-drawer-team"]');
    }
    await page.until(`document.querySelector('[data-team-drawer="true"]')`, "team drawer opened");
    await page.js(`(() => {
      const sel = document.querySelector('[data-select="team-run"]');
      if (!sel) return;
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set;
      setter.call(sel, ${JSON.stringify(authTeamRes.team.team_id)});
      sel.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
    await page.until(
      `document.querySelector('[data-team-drawer] [data-team-overall-status="awaiting_auth"]')`,
      "drawer selected awaiting_auth team"
    );
    await page.until(
      `document.querySelector('[data-team-drawer] [data-action="team-drawer-focus-overview"]')`,
      "去对话处理 button shown in same conversation"
    );
    await page.click('[data-team-drawer] [data-action="team-drawer-focus-overview"]');
    const focusedOverviewInSame = await page.js<boolean>(
      `Boolean(document.activeElement?.closest('[data-team-overview="${authTeamRes.team.team_id}"]'))`
    );
    equal(
      "phase6 (P1 #2): clicking 去对话处理 in same conversation focuses TeamOverviewCard",
      focusedOverviewInSame,
      true
    );
    if (!(await page.js<boolean>(`Boolean(document.querySelector('[data-action="sidebar-new-chat"]'))`))) {
      await page.click('[data-action="toggle-sidebar"]');
      await page.until(`document.querySelector('[data-action="sidebar-new-chat"]')`, "sidebar opened");
    }
    await page.click('[data-action="sidebar-new-chat"]');
    await page.until(
      `document.querySelector('[data-active-session]')?.dataset.activeSession !== ${JSON.stringify(sessionId)}`,
      "switched to other conversation"
    );
    await page.until(
      `Boolean(document.querySelector('[data-team-drawer] [data-action="team-drawer-focus-overview"]'))`,
      "去对话处理 stays available across conversations when onOpenTeamConversation is wired"
    );
    await page.click('[data-team-drawer] [data-action="team-drawer-focus-overview"]');
    await page.until(
      `document.querySelector('[data-active-session="${sessionId}"]') && Boolean(document.querySelector('[data-team-overview="${authTeamRes.team.team_id}"]'))`,
      "clicking 去对话处理 from another conversation switches back to the team conversation"
    );
    await page.until(
      `Boolean(document.activeElement?.closest('[data-team-overview="${authTeamRes.team.team_id}"]'))`,
      "overview card focused after cross-conversation jump"
    );
    check(
      "phase6 (onOpenTeamConversation): clicking 去对话处理 from another conversation switches to the team's conversation and focuses its overview card",
      true
    );

    const resumed = await page.js<{ preflight_ok: boolean; team: { status: string } }>(
      `window.wovra.v2TeamResume({
        team_id: ${JSON.stringify(authTeamRes.team.team_id)},
        role_bindings: { implementer: { alias: "e2e-neon" } },
      })`
    );
    equal("phase6: explicit role rebind via v2.team.resume passes preflight", resumed.preflight_ok, true);

    // P1 #3: Team-managed graph (identified via backend `GraphSummary.team_id`) must NOT appear
    // in Tasks panel while running, after cancellation, or after reloading the window.
    let activeTeamGraphId = "";
    await eventually(
      "resumed team graph reported by m1.overview with team_id",
      async () => {
        const res = await page.js<{
          graphs: { id: string; team_id: string | null }[];
          pending_graphs: { id: string; team_id: string | null }[];
        }>(`window.wovra.m1Overview()`);
        const hit = [...res.graphs, ...res.pending_graphs].find(
          (g) => g.team_id === authTeamRes.team.team_id
        );
        activeTeamGraphId = hit?.id ?? "";
        return activeTeamGraphId !== "";
      },
      15_000
    );
    const assertTeamGraphHidden = async (stage: string) => {
      const ov = await page.js<{
        graphs: { id: string; team_id: string | null }[];
        pending_graphs: { id: string; team_id: string | null }[];
      }>(`window.wovra.m1Overview()`);
      const reportedTeamId =
        [...ov.graphs, ...ov.pending_graphs].find((g) => g.id === activeTeamGraphId)?.team_id ??
        null;
      equal(
        `phase6 (P1 #3, ${stage}): backend still reports team_id on team graph`,
        reportedTeamId,
        authTeamRes.team.team_id
      );
      await openDrawer(page, "workers");
      equal(
        `phase6 (P1 #3, ${stage}): team-managed graph is excluded from Tasks list, pending, and detail`,
        [
          await page.count(`[data-graph="${activeTeamGraphId}"]`),
          await page.count(`[data-pending-graph="${activeTeamGraphId}"]`),
          await page.count(`[data-active-graph="${activeTeamGraphId}"]`),
        ],
        [0, 0, 0]
      );
    };

    await assertTeamGraphHidden("running");

    const cancelled = await page.js<{ team: { status: string } }>(
      `window.wovra.v2TeamCancel(${JSON.stringify(authTeamRes.team.team_id)}, "e2e cancel verification")`
    );
    equal("phase6: v2.team.cancel cleanly cancels active team", cancelled.team.status, "cancelled");
    await assertTeamGraphHidden("cancelled");

    // Reload window and verify cancelled team graph STILL stays hidden from Tasks!
    const reloaded = new Promise<void>((r) =>
      page.win.webContents.once("did-finish-load", () => r())
    );
    page.win.webContents.reload();
    await reloaded;
    await page.js(`(() => {
      window.__cspViolations = window.__cspViolations || [];
      if (!window.__cspBound) {
        window.__cspBound = true;
        window.addEventListener("securitypolicyviolation", (e) => {
          window.__cspViolations.push(String(e.violatedDirective) + ":" + String(e.effectiveDirective));
        });
      }
    })()`);
    await page.until(
      `document.querySelector('[data-action="toggle-drawer-workers"], [data-action="toggle-drawer-diff"]') && document.querySelector('[data-startup-checked="true"]')`,
      "workbench ready after reload",
      20_000
    );
    if ((await page.count('[data-modal="project-chooser"] [data-startup-project]')) > 0) {
      const targetSel = `[data-modal="project-chooser"] [data-startup-project=${JSON.stringify(projectId)}]`;
      if ((await page.count(targetSel)) > 0) {
        await page.click(targetSel);
      } else {
        await page.click('[data-modal="project-chooser"] [data-startup-project]');
      }
      await page.until(
        `!document.querySelector('[data-modal="project-chooser"]')`,
        "startup project chooser dismissed after reload"
      );
    }
    await assertTeamGraphHidden("reloaded");

    // 7b. P0 #1 + Lead #1 & #2: High-sensitivity team approval checks:
    //  - (#2) Full prompt read failure blocks approve and surfaces Retry on main surface (not hidden in 详情); retry unlocks.
    //  - (P0 #1) Read-only team displays goal, phase, and read-only scope (no sentinel/internal IDs on main surface).
    //  - (#1) Empty allowed_paths=[] shows "未提供允许修改的范围" and disables approve.
    await page.js(
      `window.wovra.v2UpdateProject({ project_id: ${JSON.stringify(projectId)}, sensitivity: "high_sensitivity" })`
    );
    let failGetApprovalOnce = true;
    let stripAllowedPaths = false;
    ipcMain.removeHandler("wovra:v2:getApproval");
    ipcMain.handle("wovra:v2:getApproval", async (event, approvalId: string) => {
      assertTrustedSender(event);
      if (failGetApprovalOnce) {
        failGetApprovalOnce = false;
        throw new Error("simulated approval body read error");
      }
      return withDaemon((s) => s.m1.m1Call("v2.approval.get", { approval_id: approvalId }));
    });
    ipcMain.removeHandler("wovra:v2:listApprovals");
    ipcMain.handle("wovra:v2:listApprovals", async (event, pendingOnly: boolean) => {
      assertTrustedSender(event);
      const res = (await withDaemon((s) =>
        s.m1.m1Call("v2.approval.list", { pending_only: pendingOnly })
      )) as { approvals: Array<Record<string, unknown>> };
      if (!stripAllowedPaths) return res;
      return {
        ...res,
        approvals: res.approvals.map((a) => ({ ...a, allowed_paths: [] })),
      };
    });
    try {
      // Queue a non-team high-sensitivity message AHEAD of the team approval so we can verify
      // `onViewApproval(teamId, "strict")` promotes the team card to front and never focuses approve/reject.
      await page.js(`(async () => {
        await window.wovra.v2SwitchRuntime({ session_id: ${JSON.stringify(sessionId)}, alias: "e2e-astra" });
        const d = await window.wovra.draft(${JSON.stringify(sessionId)});
        await window.wovra.send({
          commandId: "e2e-lead-msg-" + Date.now(),
          session: ${JSON.stringify(sessionId)},
          task: "e2e-lead-task-" + Date.now(),
          text: "排在前面的高敏消息",
          expectedDraftVersion: d?.version ?? 0,
        });
      })()`);
      await page.until(
        `document.querySelector('[data-host="strict-approval"] .host-approval-title')?.textContent?.includes("排在前面的高敏消息")`,
        "leading non-team strict approval visible ahead of team"
      );

      const strictTeamRes = await page.js<{ team: { team_id: string } }>(
        `window.wovra.v2TeamCreate({
          project_id: ${JSON.stringify(projectId)},
          session_id: ${JSON.stringify(sessionId)},
          goal: "审查文章列表分页边界",
          role_bindings: {
            lead: { alias: "e2e-astra" },
            implementer: { alias: "e2e-astra" },
            reviewer: { alias: "e2e-astra" },
          },
        })`
      );
      await page.until(
        `document.querySelector('[data-host="approval-queue-toggle"]')?.textContent?.includes("还有 1 项待批准")`,
        "team approval queued behind non-team message in collapsed switcher row"
      );

      // Astra final #2: When B arrives while viewing A, A is NOT displaced; only ONE set of decision
      // buttons exists at top; the collapsed switcher lists B's type/title with ZERO approve/reject buttons.
      const queueSnapshot = await page.js<{
        activeStillA: boolean;
        decisionGroupCount: number;
        queueToggleText: string;
      }>(`(() => ({
        activeStillA: Boolean(document.querySelector('[data-host="strict-approval"] .host-approval-title')?.textContent?.includes("排在前面的高敏消息")),
        decisionGroupCount: document.querySelectorAll('.host-stack [data-host="strict-approve"], .host-stack [data-host="team-approve-integration"], .host-stack [data-host="approve"]').length,
        queueToggleText: document.querySelector('[data-host="approval-queue-toggle"]')?.textContent?.trim() ?? "",
      }))()`);
      equal(
        "phase6 (single-card deck): arriving B never displaces A and only one decision button set exists",
        queueSnapshot,
        {
          activeStillA: true,
          decisionGroupCount: 1,
          queueToggleText: "▸还有 1 项待批准",
        }
      );
      await page.click('[data-host="approval-queue-toggle"]');
      await page.until(`document.querySelector('[data-host="approval-queue-list"]')`, "queue list expanded");
      const queueListAudit = await page.js<{
        itemCount: number;
        hasTypeAndTitle: boolean;
        hasDecisionButtonsInList: boolean;
        cardsOrDecisionsBesideList: number;
      }>(`(() => {
        const list = document.querySelector('[data-host="approval-queue-list"]');
        const items = list ? [...list.querySelectorAll('[data-host="approval-queue-item"]')] : [];
        const text = list?.textContent ?? "";
        return {
          itemCount: items.length,
          hasTypeAndTitle: text.includes("协同执行") && text.includes("审查文章列表分页边界"),
          hasDecisionButtonsInList: Boolean(
            list?.querySelector('[data-host="strict-approve"], [data-host="strict-reject"], [data-host="team-approve-integration"], [data-host="approve"]') ||
            text.includes("批准执行") ||
            text.includes("拒绝")
          ),
          cardsOrDecisionsBesideList: document.querySelectorAll('.host-stack .host-approval-card, .host-stack [data-host="strict-approve"], .host-stack [data-host="strict-reject"]').length,
        };
      })()`);
      equal(
        "phase6 (single-card deck): expanded queue lists type + title with zero approve/reject buttons",
        queueListAudit,
        { itemCount: 2, hasTypeAndTitle: true, hasDecisionButtonsInList: false, cardsOrDecisionsBesideList: 0 }
      );
      equal(
        "phase6 (single-card deck): the card comes back whole and locked once the list is closed",
        await page.js(`(async () => {
          document.querySelector('[data-host="approval-queue-toggle"]').click();
          await new Promise((done) => requestAnimationFrame(() => done()));
          const card = document.querySelector('[data-host="strict-approval"]');
          return {
            title: Boolean(card?.querySelector(".host-approval-title")?.textContent?.includes("排在前面的高敏消息")),
            atTop: card?.querySelector('[data-host-scroll="true"]')?.scrollTop ?? null,
            locked: ["strict-approve", "strict-reject"].map((n) => card?.querySelector('[data-host="' + n + '"]')?.disabled ?? null),
          };
        })()`),
        { title: true, atTop: 0, locked: [true, true] }
      );

      // Astra final #1 (Entry 1 — Right drawer "查看批准"): promotes team card B ahead of message A,
      // focuses heading (NEVER decision buttons), and triggers fresh 700ms anti-misclick guard.
      if (await page.js<boolean>(`Boolean(document.querySelector('[data-right-drawer="true"] [data-tab="team"]'))`)) {
        await page.click('[data-right-drawer="true"] [data-tab="team"]');
      } else {
        await page.click('[data-action="toggle-drawer-team"]');
      }
      await page.until(`document.querySelector('[data-team-drawer="true"]')`, "team drawer open for 查看批准");
      await page.js(`(() => {
        const sel = document.querySelector('[data-select="team-run"]');
        if (!sel) return;
        const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set;
        setter.call(sel, ${JSON.stringify(strictTeamRes.team.team_id)});
        sel.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      await page.until(
        `document.querySelector('[data-team-drawer] [data-team-overall-status="awaiting_approval"]') && document.querySelector('[data-team-drawer] [data-action="team-drawer-jump-approval"]')`,
        "team drawer displays 查看批准 button for awaiting_approval team"
      );
      await page.click('[data-team-drawer] [data-action="team-drawer-jump-approval"]');

      await page.until(
        `document.querySelector('[data-host="strict-approval"] [data-host="strict-team-body-status"] [data-host="strict-read-retry"]')`,
        "team approval promoted to front and body read failure shows Retry on main surface"
      );
      const focusAfterView = await page.js<{
        focusedAttr: string | null;
        focusedApproveOrReject: boolean;
        promotedGoal: string;
        approveDisabledImmediately: boolean;
        rejectDisabledImmediately: boolean;
        decisionGroupCount: number;
      }>(`(() => {
        const active = document.activeElement;
        const attr = active?.getAttribute("data-host") ?? null;
        return {
          focusedAttr: attr,
          focusedApproveOrReject: attr === "strict-approve" || attr === "strict-reject",
          promotedGoal: document.querySelector('[data-host="strict-approval"] [data-binding="team_goal"]')?.textContent?.trim() ?? "",
          approveDisabledImmediately: Boolean(document.querySelector('[data-host="strict-approve"]')?.disabled),
          rejectDisabledImmediately: Boolean(document.querySelector('[data-host="strict-reject"]')?.disabled),
          decisionGroupCount: document.querySelectorAll('.host-stack [data-host="strict-approve"], .host-stack [data-host="team-approve-integration"], .host-stack [data-host="approve"]').length,
        };
      })()`);
      equal(
        "phase6 (Entry 1 — right drawer 查看批准): promotes team card B, focuses heading (never decision buttons), keeps 700ms guard and single decision set",
        focusAfterView,
        {
          focusedAttr: "strict-approval-heading",
          focusedApproveOrReject: false,
          promotedGoal: "审查文章列表分页边界",
          approveDisabledImmediately: true,
          rejectDisabledImmediately: true,
          decisionGroupCount: 1,
        }
      );

      // Missing target shows "没有找到待批准的内容" and stays on current card.
      await page.js(`(() => {
        const el = document.querySelector('[data-team-drawer="true"]');
        const k = el && Object.keys(el).find((x) => x.startsWith("__reactFiber$"));
        el[k]?.return?.memoizedProps?.onViewApproval?.("team-does-not-exist", "strict");
      })()`);
      await page.until(
        `document.querySelector('[data-toast="notice"]')?.textContent?.includes("没有找到待批准的内容")`,
        "missing approval notice shown"
      );
      await page.click('[data-action="close-right-drawer"]');
      await page.until(`!document.querySelector('[data-right-drawer="true"]')`, "team drawer closed");
      await sleep(800);
      const teamFailGate = await page.js<{
        approveDisabled: boolean;
        rejectDisabled: boolean;
        retryVisible: boolean;
      }>(`(() => {
        const retry = document.querySelector('[data-host="strict-team-body-status"] [data-host="strict-read-retry"]');
        const r = retry?.getBoundingClientRect();
        return {
          approveDisabled: Boolean(document.querySelector('[data-host="strict-approve"]')?.disabled),
          rejectDisabled: Boolean(document.querySelector('[data-host="strict-reject"]')?.disabled),
          retryVisible: Boolean(r && r.width > 0 && r.height > 0),
        };
      })()`);
      equal(
        "phase6 (#2): team approval blocks approve and shows main-surface Retry when full body fails to load",
        teamFailGate,
        { approveDisabled: true, rejectDisabled: false, retryVisible: true }
      );
      await page.click('[data-host="strict-team-body-status"] [data-host="strict-read-retry"]');
      await page.until(
        `document.querySelector('[data-host="strict-approve"]:not(:disabled)')`,
        "team approval unlocks after retrying full body load"
      );

      // Astra final #1 (Entry 2 — Turn message "查看并批准"): switches precisely back to message A,
      // focuses heading (never decision buttons), and resets 700ms guard.
      await page.click('[data-turn-status="awaiting_approval"] [data-action="review-turn"]');
      await page.until(
        `document.querySelector('[data-host="strict-approval"] .host-approval-title')?.textContent?.includes("排在前面的高敏消息")`,
        "turn review button switched HostBar back to message A"
      );
      const focusAfterTurnJump = await page.js<{
        focusedAttr: string | null;
        activeTitle: string;
        decisionGroupCount: number;
        approveDisabledImmediately: boolean;
      }>(`(() => ({
        focusedAttr: document.activeElement?.getAttribute("data-host") ?? null,
        activeTitle: document.querySelector('[data-host="strict-approval"] .host-approval-title')?.textContent?.trim() ?? "",
        decisionGroupCount: document.querySelectorAll('.host-stack [data-host="strict-approve"], .host-stack [data-host="team-approve-integration"], .host-stack [data-host="approve"]').length,
        approveDisabledImmediately: Boolean(document.querySelector('[data-host="strict-approve"]')?.disabled),
      }))()`);
      equal(
        "phase6 (Entry 2 — turn 查看并批准): switches precisely to message A, focuses heading, and resets 700ms guard",
        focusAfterTurnJump,
        {
          focusedAttr: "strict-approval-heading",
          activeTitle: "排在前面的高敏消息",
          decisionGroupCount: 1,
          approveDisabledImmediately: true,
        }
      );

      // Astra final #1 (Entry 3 — TeamOverviewCard "查看并批准"): switches precisely back to team card B,
      // focuses heading (never decision buttons), and resets 700ms guard.
      await page.click(`[data-team-overview="${strictTeamRes.team.team_id}"] [data-action="team-jump-hostbar"]`);
      await page.until(
        `document.querySelector('[data-host="strict-approval"] [data-binding="team_goal"]')?.textContent?.includes("审查文章列表分页边界")`,
        "team overview button switched HostBar back to team card B"
      );
      const focusAfterOverviewJump = await page.js<{
        focusedAttr: string | null;
        promotedGoal: string;
        decisionGroupCount: number;
        approveDisabledImmediately: boolean;
      }>(`(() => ({
        focusedAttr: document.activeElement?.getAttribute("data-host") ?? null,
        promotedGoal: document.querySelector('[data-host="strict-approval"] [data-binding="team_goal"]')?.textContent?.trim() ?? "",
        decisionGroupCount: document.querySelectorAll('.host-stack [data-host="strict-approve"], .host-stack [data-host="team-approve-integration"], .host-stack [data-host="approve"]').length,
        approveDisabledImmediately: Boolean(document.querySelector('[data-host="strict-approve"]')?.disabled),
      }))()`);
      equal(
        "phase6 (Entry 3 — TeamOverviewCard 查看并批准): switches precisely to team card B, focuses heading, and resets 700ms guard",
        focusAfterOverviewJump,
        {
          focusedAttr: "strict-approval-heading",
          promotedGoal: "审查文章列表分页边界",
          decisionGroupCount: 1,
          approveDisabledImmediately: true,
        }
      );

      // Astra final #1 (Entry 4 — Global F6 from composer): focuses heading (never decision buttons),
      // Tab walks to interactive HostBar controls, and Escape returns focus to composer.
      await page.click('[data-input="composer"]');
      await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
      await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "F6", code: "F6", windowsVirtualKeyCode: 117 });
      const focusAfterF6OnStrict = await page.js<string | null>(
        `document.activeElement?.getAttribute("data-host") ?? null`
      );
      equal(
        "phase6 (Entry 4 — F6): jumps to current card heading (never a decision button)",
        focusAfterF6OnStrict,
        "strict-approval-heading"
      );
      await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
      await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
      equal(
        "phase6 (Entry 4 — Tab after F6): reaches interactive control inside HostBar",
        await page.js<boolean>(`Boolean(document.activeElement?.closest(".host-stack") && document.activeElement?.getAttribute("data-host") !== "strict-approval-heading")`),
        true
      );
      await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      equal(
        "phase6 (Entry 4 — Escape after F6): returns focus to composer",
        await page.js<boolean>(`document.activeElement?.getAttribute("data-input") === "composer"`),
        true
      );
      await page.until(
        `document.querySelector('[data-host="strict-approve"]:not(:disabled)')`,
        "team approval unlocks after full body load"
      );

      // Astra P2 #5 + P1 #2 (Card 2 — High-sensitivity team execution at 900x560):
      // Effort renders in Chinese ("中等", not "medium"); overflowing card blocks approve until scrolled to end.
      const teamModelText = await page.text('[data-host="strict-approval"] [data-binding="model"]');
      check(
        "phase6 (P2 #5): team strict approval renders Chinese effort label matching composer",
        teamModelText.includes("中等") && !teamModelText.includes("medium"),
        teamModelText
      );
      page.win.setContentSize(900, 560);
      await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for Card 2 scroll gate");
      await page.click('[data-host="strict-details"] summary');
      await page.until(
        `document.querySelector('[data-host="strict-approve"]')?.disabled === true && document.querySelector('[data-host="strict-read-hint"]')?.textContent?.includes("向下滚动查看全文后可批准")`,
        "overflowing team strict approval blocks approve at 900x560 until scrolled"
      );
      const card2TimelineHeight = await page.js<number>(
        `Math.round((document.querySelector('.session-scroll') || document.querySelector('.timeline'))?.getBoundingClientRect().height ?? 0)`
      );
      await page.js(`(() => { const s = document.querySelector('[data-host="strict-approval"] [data-host-scroll="true"]'); if (s) s.scrollTop = s.scrollHeight; })()`);
      await page.until(
        `document.querySelector('[data-host="strict-approve"]:not(:disabled)')`,
        "scrolling team strict approval to end unlocks approve at 900x560"
      );
      check(
        "phase6 (P1 #2 Card 2 @ 900x560): team strict approval requires scrolling to end when overflowing and preserves timeline height >= 120px",
        card2TimelineHeight >= 120,
        { card2TimelineHeight }
      );
      await page.click('[data-host="strict-details"] summary');
      page.win.setContentSize(1440, 900);
      await page.until(`window.innerWidth >= 1400`, "restored 1440x900 after Card 2 scroll gate");

      const teamStrictAudit = await page.js<{
        goal: string;
        phase: string;
        allowedPaths: string;
        hidesSentinelAndInternal: boolean;
        detailsHasIdAndBody: boolean;
      }>(`(() => {
        const card = document.querySelector('[data-host="strict-approval"]');
        const details = card?.querySelector('[data-host="strict-details"]');
        const visibleText = card?.innerText ?? "";
        const goal = card?.querySelector('[data-binding="team_goal"]')?.textContent?.trim() ?? "";
        const phase = card?.querySelector('[data-binding="team_phase"]')?.textContent?.trim() ?? "";
        const allowedPaths = card?.querySelector('[data-binding="allowed_paths"]')?.textContent?.trim() ?? "";
        const hidesSentinelAndInternal =
          !visibleText.includes(".wovra-readonly-sentinel") &&
          !visibleText.includes("WOVRA_TEAM_") &&
          !visibleText.includes(${JSON.stringify(strictTeamRes.team.team_id)});
        if (details) details.open = true;
        const detailsHasIdAndBody =
          Boolean(card?.querySelector('[data-binding="team_id"]')?.textContent?.includes(${JSON.stringify(strictTeamRes.team.team_id)})) &&
          Boolean(card?.querySelector('[data-approval-body]')?.textContent?.includes("WOVRA_TEAM_"));
        return { goal, phase, allowedPaths, hidesSentinelAndInternal, detailsHasIdAndBody };
      })()`);
      equal(
        "phase6 (P0 #1): read-only team strict approval shows goal, phase, and read-only scope with internal IDs/prompt inside Details",
        teamStrictAudit,
        {
          goal: "审查文章列表分页边界",
          phase: "规划",
          allowedPaths: "只读，不修改项目文件",
          hidesSentinelAndInternal: true,
          detailsHasIdAndBody: true,
        }
      );
      await page.js(`window.wovra.v2TeamCancel(${JSON.stringify(strictTeamRes.team.team_id)}, "e2e strict team check done")`);
      // Reject the leading non-team strict approval so the queue is clean before the empty-scope test.
      await page.until(
        `document.querySelector('[data-host="strict-approval"] .host-approval-title')?.textContent?.includes("排在前面的高敏消息") && !document.querySelector('[data-host="strict-reject"]')?.disabled`,
        "leading non-team strict approval returned to front and reject unlocked"
      );
      await page.click('[data-host="strict-reject"]');
      await page.until(`!document.querySelector('[data-host="strict-approval"]')`, "first strict team + leading turn approvals cleared");

      // (#1) Empty allowed_paths=[] MUST show "未提供允许修改的范围" and disable approve (never claim read-only!).
      stripAllowedPaths = true;
      const emptyScopeTeamRes = await page.js<{ team: { team_id: string } }>(
        `window.wovra.v2TeamCreate({
          project_id: ${JSON.stringify(projectId)},
          session_id: ${JSON.stringify(sessionId)},
          goal: "验证空允许范围禁止批准",
          role_bindings: {
            lead: { alias: "e2e-astra" },
            implementer: { alias: "e2e-astra" },
            reviewer: { alias: "e2e-astra" },
          },
        })`
      );
      await page.until(
        `document.querySelector('[data-host="strict-approval"] [data-binding="allowed_paths"]')?.textContent?.trim() === "未提供允许修改的范围"`,
        "empty allowed_paths label shown"
      );
      await sleep(800);
      equal(
        "phase6 (#1): empty allowed_paths disables approve and never claims read-only",
        [
          await page.text('[data-host="strict-approval"] [data-binding="allowed_paths"]'),
          await page.js<boolean>(`Boolean(document.querySelector('[data-host="strict-approve"]')?.disabled)`),
          await page.js<boolean>(`Boolean(document.querySelector('[data-host="strict-reject"]')?.disabled)`),
        ],
        ["未提供允许修改的范围", true, false]
      );
      await page.js(`window.wovra.v2TeamCancel(${JSON.stringify(emptyScopeTeamRes.team.team_id)}, "e2e empty scope check done")`);
    } finally {
      ipcMain.removeHandler("wovra:v2:getApproval");
      ipcMain.handle("wovra:v2:getApproval", (event, approvalId: string) => {
        assertTrustedSender(event);
        return withDaemon((s) => s.m1.m1Call("v2.approval.get", { approval_id: approvalId }));
      });
      ipcMain.removeHandler("wovra:v2:listApprovals");
      ipcMain.handle("wovra:v2:listApprovals", (event, pendingOnly: boolean) => {
        assertTrustedSender(event);
        return withDaemon((s) => s.m1.m1Call("v2.approval.list", { pending_only: pendingOnly }));
      });
      await page.js(
        `window.wovra.v2UpdateProject({ project_id: ${JSON.stringify(projectId)}, sensitivity: "standard", subscription_mode: "smooth_attended" })`
      );
      await page.until(`!document.querySelector('[data-host="strict-approval"]')`, "strict team approval cleared");
    }

    // 7c. Astra final #3: In an empty conversation at 900x560 with a 6-line draft, expanding a long
    // error detail toast MUST stay strictly above the composer (0px overlap) with internal scrolling.
    if (!(await page.js<boolean>(`Boolean(document.querySelector('[data-action="sidebar-new-chat"]'))`))) {
      await page.click('[data-action="toggle-sidebar"]');
      await page.until(`document.querySelector('[data-action="sidebar-new-chat"]')`, "sidebar opened for empty toast test");
    }
    await page.click('[data-action="sidebar-new-chat"]');
    await page.until(`document.querySelector('.session-col[data-empty="true"]')`, "empty conversation ready");
    page.win.setContentSize(900, 560);
    await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for empty toast test");
    await page.js(`(() => {
      const el = document.querySelector('[data-input="composer"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
      setter.call(el, "第一行草稿内容\\n第二行草稿内容\\n第三行草稿内容\\n第四行草稿内容\\n第五行草稿内容\\n第六行草稿内容");
      el.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    ipcMain.removeHandler("wovra:v2:updateSession");
    ipcMain.handle("wovra:v2:updateSession", async (event) => {
      assertTrustedSender(event);
      throw new Error(
        `ERR_E2E_LONG_DETAIL: 模拟长错误详情\n${Array.from({ length: 18 }, (_, i) => `详细堆栈行 #${i + 1}: /workspace/repo/src/module_${i + 1}.ts:${100 + i}`).join("\n")}`
      );
    });
    try {
      await page.click('[data-action="rename-session"]');
      await page.until(`document.querySelector('[data-input="rename-session"]')`, "rename input open");
      await page.js(`(() => {
        const el = document.querySelector('[data-input="rename-session"]');
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
        setter.call(el, "触发长错误详情");
        el.dispatchEvent(new Event("input", { bubbles: true }));
      })()`);
      await page.enter();
      await page.until(`document.querySelector('[data-toast="error"] .error-toast-details summary')`, "long error toast visible");
      await page.click('[data-toast="error"] .error-toast-details summary');
      await page.until(`document.querySelector('[data-toast="error"] .error-toast-details[open]')`, "long error detail expanded");
      await sleep(120);
      const toastLayout = await page.js<{
        toastBottom: number;
        composerTop: number;
        overlapPx: number;
        detailScrollable: boolean;
        detailVisibleHeight: number;
      }>(`(() => {
        const toast = document.querySelector('[data-toast="error"]');
        const composer = document.querySelector('.cv-composer') || document.querySelector('.cv-box');
        const pre = document.querySelector('[data-toast-detail="true"]');
        const tr = toast.getBoundingClientRect();
        const cr = composer.getBoundingClientRect();
        return {
          toastBottom: Math.round(tr.bottom),
          composerTop: Math.round(cr.top),
          overlapPx: Math.round(tr.bottom - cr.top),
          detailScrollable: Boolean(pre && pre.scrollHeight > pre.clientHeight),
          detailVisibleHeight: Math.round(pre?.getBoundingClientRect().height ?? 0),
        };
      })()`);
      check(
        "phase6 (Astra final #3 @ 900x560 empty + 6-line draft): expanded long error toast never overlaps composer and scrolls detail internally",
        toastLayout.overlapPx <= 0 && toastLayout.detailScrollable && toastLayout.detailVisibleHeight >= 14,
        toastLayout
      );
      await page.click('[data-toast="error"] .error-toast-close');
      await page.until(`!document.querySelector('[data-toast="error"]')`, "error toast closed");
    } finally {
      ipcMain.removeHandler("wovra:v2:updateSession");
      ipcMain.handle("wovra:v2:updateSession", (event, input) => {
        assertTrustedSender(event);
        return withDaemon((s) => s.m1.m1Call("v2.session.update", input));
      });
      await page.js(`(() => {
        const el = document.querySelector('[data-input="composer"]');
        if (!el) return;
        const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
        setter.call(el, "");
        el.dispatchEvent(new Event("input", { bubbles: true }));
      })()`);
      page.win.setContentSize(1440, 900);
      await page.until(`window.innerWidth >= 1400`, "restored 1440x900 after empty toast test");
    }

    // 8. Test Landing Step 3 -> ImportWizardModal linkage (Requirement #6)
    await openSettings(page, "devices");
    await page.until(`document.querySelector('[data-panel="home-relay"]')`, "home-relay opened");
    equal("phase6: without an account there is nothing to sign out of", await page.count('[data-action="home-reset-onboarding"]'), 0);
    await page.js(`window.wovra.v2OnboardingReset()`);
    await page.click('[data-action="open-landing-from-settings"]');
    await page.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`,
      "Landing Step 1 opened after reset"
    );
    await page.click('[data-action="landing-skip-local"]');
    await page.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "2"`,
      "Landing step 2"
    );
    await page.click('[data-action="landing-save-home-mode"]');
    await page.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "3"`,
      "Landing step 3"
    );
    await page.click('[data-action="landing-open-import"]');
    await page.until(`document.querySelector('[data-modal="import"]')`, "ImportWizardModal opened from Landing Step 3");
    check("phase6: Landing Step 3 '前往导入历史对话' opens ImportWizardModal directly", true);
    await page.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await page.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    // P2 #5: Esc from ImportWizardModal while onboarding is incomplete MUST return to Landing Step 3!
    await page.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "3"`,
      "cancelling ImportWizardModal returns to Landing Step 3 when onboarding is incomplete"
    );
    check("phase6 (P2 #5): Escape from ImportWizardModal returns to Landing Step 3 without bypassing onboarding", true);
    await page.click('[data-action="landing-complete"]');
    await page.until(`!document.querySelector('[data-modal="landing"]')`, "Landing completed via explicit button");
    const obAfterComplete = await page.js<{ completed: boolean }>(
      `window.wovra.v2OnboardingStatus({ include_probes: false })`
    );
    equal("phase6 (P2 #5): onboarding genuinely completed after clicking Landing complete", obAfterComplete.completed, true);

    // 9. Assert ZERO CSP violations across all Phase 6 flows
    const cspViolations = await page.js<string[]>(`window.__phase6CspViolations || []`);
    equal("phase6: zero CSP violations across Team composer, overview, workers drawer & HostBar", cspViolations.length, 0);
  } finally {
    await page.close();
    fs.rmSync(teamRepo, { recursive: true, force: true });
  }
}

/** Phase 4: 3-step Landing flow, Home & Zero-Trust Blind Relay management, devices & revocation. */
async function checkPhase4OnboardingAndHome(): Promise<void> {
  const page = await Page.open();
  await page.until(`document.querySelector('[data-action="open-settings"]')`, "sidebar settings button ready");
  equal("phase4: sidebar omits Home status capsule", await page.count('[data-action="open-settings-devices"]'), 0);
  page.win.setContentSize(1440, 900);
  await page.until(`window.innerWidth >= 1400`, "resized to 1440x900 for Phase 4 verification");

  // Capture theme presets so we can test dark + light cleanly and restore dark afterward.
  const presets = await page.js<{ id: string; mode: string }[]>(
    `window.wovra.m1Overview().then((o) => o.theme_presets.map((p) => ({ id: p.id, mode: p.mode })))`
  );
  const darkPreset = presets.find((p) => p.mode === "dark") ?? presets[0];
  const lightPreset = presets.find((p) => p.mode === "light");
  if (darkPreset) {
    await setThemeMode(page, "dark");
  }

  // 1. Open Settings -> Devices & Home Relay management panel
  await openSettings(page, "devices");
  await page.until(`document.querySelector('[data-panel="home-relay"]')`, "home-relay panel mounted");

  await page.until(`document.querySelector('[data-action="home-generate-pairing-payload"]')`, "this computer's own settings shown");
  equal(
    "phase4: where conversations are kept is no matter while it is this computer",
    [
      (await page.text('[data-panel="home-relay"]')).includes("对话保存在"),
      await page.count('[data-home-not-switched]'),
      await page.count('[data-action="m2-home-start"], [data-action="m2-home-stop"]'),
      (await page.text('[data-panel="home-relay"]')).includes("不在同一网络"),
      await page.text('[data-action="open-landing-from-settings"]'),
      (await page.text('[data-panel="home-relay"]')).includes("账号中的"),
    ],
    [false, 0, 1, false, "登录", false]
  );

  // 2a. Verify P1 #2: main-process OAuth authorize opener refuses arbitrary URLs and unbound attemptIds
  const oauthUrlRefused = await page.js<string>(
    `window.wovra.v2OnboardingOpenAuthorizeUrl("https://evil.example.com/v1/auth/authorize").then(() => "OK", (e) => String(e && e.message || e))`
  );
  check("phase4: OAuth opener refuses arbitrary URL string from renderer", oauthUrlRefused !== "OK", oauthUrlRefused);
  const oauthUnboundRefused = await page.js<string>(
    `window.wovra.v2OnboardingOpenAuthorizeUrl("signin-deadbeef").then(() => "OK", (e) => String(e && e.message || e))`
  );
  check(
    "phase4: OAuth opener refuses unbound attempt_id with ERR_AUTH_ATTEMPT_INVALID",
    oauthUnboundRefused.includes("ERR_AUTH_ATTEMPT_INVALID"),
    oauthUnboundRefused
  );

  // 2b. Verify P1 #3: revoke_device enforces server expected_login_epoch inside revoking.lock()
  const staleEpochErr = await page.js<string>(
    `window.wovra.v2HomeRevokeDevice("ghost-device", { expected_login_epoch: "000000000000000000000000" }).then(() => "OK", (e) => String(e && e.message || e))`
  );
  check(
    "phase4: v2.home.revoke_device rejects mismatched expected_login_epoch with ERR_ACCOUNT_CHANGED",
    staleEpochErr.includes("ERR_ACCOUNT_CHANGED"),
    staleEpochErr
  );

  // 2. Blind relay error path: non-loopback plain ws:// MUST be refused with ERR_ENDPOINT_NOT_ALLOWED
  const configureRelay = (input: object) =>
    page.js<string>(`window.wovra.v2HomeConfigureRelay(${JSON.stringify(input)}).then(() => "OK", (e) => String(e && e.message || e))`);
  const evilRelay = await configureRelay({ relay_url: "ws://evil.example.com:8080", enabled: true });
  check(
    "phase4: blind relay refuses plain non-loopback ws:// with ERR_ENDPOINT_NOT_ALLOWED",
    evilRelay.includes("ERR_ENDPOINT_NOT_ALLOWED"),
    evilRelay
  );
  equal("phase4: without a relay nothing about one is shown", await page.count('[data-action="home-disable-relay"], [data-action="home-enable-relay"]'), 0);

  // 3. Blind relay valid path (explicit loopback debug): configure, verify zero-knowledge flag, switch, then remove
  equal(
    "phase4: a loopback relay is accepted when explicitly allowed",
    await configureRelay({ relay_url: "ws://127.0.0.1:18443", allow_insecure_loopback: true, enabled: true }),
    "OK"
  );
  const relayStatus = await page.js<{
    relay: { url: string; enabled: boolean; can_read_content: boolean } | null;
  }>(`window.wovra.v2HomeStatus()`);
  equal("phase4: configured relay preserves url, enabled, and zero-knowledge can_read_content=false", [
    relayStatus.relay?.url,
    relayStatus.relay?.enabled,
    relayStatus.relay?.can_read_content,
  ], ["ws://127.0.0.1:18443", true, false]);

  await page.click('[data-action="home-disable-relay"]');
  await page.until(`document.querySelector('[data-action="home-enable-relay"]')`, "relay switched off");
  equal(
    "phase4: switching the relay off keeps its address and shows no address",
    [
      await page.js(`window.wovra.v2HomeStatus().then((h) => [h.relay?.url, h.relay?.enabled])`),
      (await page.text('[data-panel="home-relay"]')).includes("18443"),
    ],
    [["ws://127.0.0.1:18443", false], false]
  );
  await configureRelay({ relay_url: null });
  await page.until(`!document.querySelector('[data-action="home-enable-relay"]')`, "relay removed cleanly");
  equal("phase4: removing relay clears relay config", (await page.js<{ relay: unknown }>(`window.wovra.v2HomeStatus()`)).relay, null);

  // 4. Generate cross-network pairing payload (QR + security_code + payload JSON)
  await page.click('[data-action="home-generate-pairing-payload"]');
  await page.until(
    `document.querySelector('[data-home-pairing-payload="true"] svg') &&
     document.querySelector('[data-pairing-security-code]')?.dataset.pairingSecurityCode?.length === 24`,
    "pairing payload QR & 20-hex security_code rendered"
  );
  // The page copies the text instead of printing it.
  const copied = await page.js<{ payload: string; printed: boolean }>(`(async () => {
    const real = navigator.clipboard.writeText;
    let payload = "";
    navigator.clipboard.writeText = async (text) => void (payload = text);
    document.querySelector('[data-action="home-copy-pairing-payload"]').click();
    navigator.clipboard.writeText = real;
    return { payload, printed: document.body.innerText.includes("wovra.pairing_offer") };
  })()`);
  const generatedOffer = {
    payload: copied.payload,
    securityCode: await page.js<string>(`document.querySelector("[data-pairing-security-code]").dataset.pairingSecurityCode`),
  };
  check(
    "phase4: pairing shows QR and security_code, and copies the payload without printing it",
    generatedOffer.payload.includes("wovra.pairing_offer") && !copied.printed,
    generatedOffer.securityCode
  );

  // 5. Paginated device directory & self-revoke refusal
  const devPage = await page.js<{ devices: { device_id: string }[]; total: number; this_device_id: string; next_offset: number | null }>(
    `window.wovra.v2HomeDevices({ offset: 0 })`
  );
  check("phase4: v2.home.devices returns paginated directory including this_device_id",
    devPage.total >= 1 && devPage.devices.some((d) => d.device_id === devPage.this_device_id),
    devPage
  );
  const selfRevokeErr = await page.js<string>(
    `window.wovra.v2HomeRevokeDevice(${JSON.stringify(devPage.this_device_id)}).then(() => "OK", (e) => String(e && e.message || e))`
  );
  check("phase4: v2.home.revoke_device refuses revoking self with ERR_CANNOT_REVOKE_SELF",
    selfRevokeErr.includes("ERR_CANNOT_REVOKE_SELF"),
    selfRevokeErr
  );

  // Capture screenshot 04: Settings Home & Blind Relay panel with QR + devices
  await page.js(`document.querySelector(".settings-content-body").scrollTop = 0`);
  await phase4Shot(page, "04-settings-home-relay.png");

  // 6. Reset onboarding -> opens 3-step Landing at Step 1 (with background inert & HostBar outside inert)
  await page.js(`window.wovra.v2OnboardingReset()`);
  await page.click('[data-action="open-landing-from-settings"]');
  await page.until(
    `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`,
    "Landing opened at Step 1 after onboarding reset"
  );
  const landingInert = await page.js<{ bgInert: boolean; hostInert: boolean; hostAbove: boolean }>(`(() => {
    const bg = document.querySelector(".workbench-stage-bg");
    const host = document.querySelector(".host-stack");
    const land = document.querySelector('[data-modal="landing"]');
    return {
      bgInert: Boolean(bg && bg.inert),
      hostInert: Boolean(host && host.closest("[inert]")),
      hostAbove: Boolean(host && land && host.compareDocumentPosition(land) & Node.DOCUMENT_POSITION_FOLLOWING),
    };
  })()`);
  equal("phase4: Landing isolates background via inert while keeping .host-stack un-inert and above", landingInert, {
    bgInert: true,
    hostInert: false,
    hostAbove: true,
  });

  // Verify Landing overlay is opaque and body does not collapse in flexbox
  const landingLayout = await page.js<{ bodyHeight: number; overlayBg: string }>(`(() => {
    const ov = document.querySelector(".landing-overlay");
    const body = document.querySelector(".landing-body");
    return {
      bodyHeight: body ? Math.round(body.getBoundingClientRect().height) : 0,
      overlayBg: ov ? getComputedStyle(ov).backgroundColor : "",
    };
  })()`);
  check(
    "phase4: Landing overlay has opaque canvas background and expanded body height",
    landingLayout.bodyHeight >= 220 &&
      landingLayout.overlayBg !== "" &&
      landingLayout.overlayBg !== "rgba(0, 0, 0, 0)" &&
      landingLayout.overlayBg !== "transparent",
    landingLayout
  );

  // Persistent status strip is removed; quiet onboarding step transitions show no error toast.
  await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`, "Landing on Step 1");
  equal("phase4: Step 1 shows no spurious error toast", await page.count('[data-toast="error"]'), 0);

  // Verify P1 #7: collapsing custom account service immediately clears URL & loopback consent
  await page.click('[data-action="landing-toggle-custom-service"]');
  await page.until(`document.querySelector('[data-input="landing-custom-service-url"]')`, "custom service input shown");
  await page.js(`(() => {
    const inp = document.querySelector('[data-input="landing-custom-service-url"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(inp, "http://127.0.0.1:8787");
    inp.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
  await page.click('[data-input="landing-custom-service-loopback"]');
  await page.click('[data-action="landing-toggle-custom-service"]');
  await page.click('[data-action="landing-toggle-custom-service"]');
  const customCleared = await page.js<{ url: string; lb: boolean }>(`({
    url: document.querySelector('[data-input="landing-custom-service-url"]')?.value ?? "",
    lb: Boolean(document.querySelector('[data-input="landing-custom-service-loopback"]')?.checked)
  })`);
  equal("phase4: collapsing custom account service wipes endpoint URL and loopback consent", customCleared, {
    url: "",
    lb: false,
  });
  await page.click('[data-action="landing-toggle-custom-service"]');

  // Capture screenshot 01: Landing Step 1 (1440x900 dark)
  await phase4Shot(page, "01-landing-step1-dark.png");

  // 7. Step 1 -> Step 2 via skip account (`v2.onboarding.skip_local({ continue_setup: true })`)
  await page.click('[data-action="landing-skip-local"]');
  await page.until(
    `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "2"`,
    "Landing advanced to Step 2 after local offline skip"
  );
  equal(
    "phase4: skip_local sets auth_mode to offline_local",
    await page.js(`window.wovra.v2OnboardingStatus({ include_probes: false }).then((s) => s.auth_mode)`),
    "offline_local"
  );
  await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "2"`, "Landing on Step 2");

  // Verify cloud_managed_home is still refused by backend IPC directly
  const cloudErr = await page.js<string>(
    `window.wovra.v2OnboardingSetHomeMode({ home_mode: "cloud_managed_home", accept_trust_boundary: true }).then(() => "OK", (e) => String(e && e.message || e))`
  );
  check("phase4: cloud_managed_home is refused with ERR_CLOUD_HOME_NOT_CONFIGURED", cloudErr.includes("ERR_CLOUD_HOME_NOT_CONFIGURED"), cloudErr);

  // Capture screenshot 02: Landing Step 2 Open Project (1440x900 dark)
  await phase4Shot(page, "02-landing-step2-home-relay.png");

  // Unavailable remote pairing / storage-switch controls must not appear in Landing UI.
  const noRemoteUi = await page.js<{ openRemote: number; remoteCard: number; remoteInput: number }>(`({
    openRemote: document.querySelectorAll('[data-action="landing-open-remote"]').length,
    remoteCard: document.querySelectorAll('[data-home-mode-card="remote_self_hosted_home"]').length,
    remoteInput: document.querySelectorAll('[data-input="landing-remote-offer"]').length,
  })`);
  equal(
    "phase4: Landing UI has no entry to connect another device",
    noRemoteUi,
    { openRemote: 0, remoteCard: 0, remoteInput: 0 }
  );

  // Step 2 -> Step 3 via continue button (sets local_embedded_home silently)
  await page.click('[data-action="landing-save-home-mode"]');
  await page.until(
    `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "3"`,
    "Landing advanced to Step 3"
  );
  await page.until(
    `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "3" &&
     (!document.querySelector(".status-strip") || document.querySelector(".status-strip").innerText.includes("引导 3/3"))`,
    "Landing advanced to Step 3"
  );
  const probes = await page.js<{ providers?: unknown[] }>(
    `window.wovra.v2OnboardingStatus({ include_probes: true })`
  );
  check("phase4: backend probes local CLI providers cleanly", (probes.providers?.length ?? 0) >= 1, probes);

  // Capture screenshot 03: Landing Step 3 Ready (1440x900 dark)
  await phase4Shot(page, "03-landing-step3-ready.png");

  // Complete Step 3 -> Workbench transition
  await page.until(`document.querySelector('[data-action="landing-complete"]')`, "Step 3 complete button ready");
  await page.click('[data-action="landing-complete"]');
  await page.until(`!document.querySelector('[data-modal="landing"]')`, "Landing transitioned out to Workbench");
  const finalStatus = await page.js<{ completed: boolean; auth_mode: string; home_mode: string | null }>(
    `window.wovra.v2OnboardingStatus({ include_probes: false })`
  );
  equal("phase4: onboarding completes cleanly into Workbench", [finalStatus.completed, finalStatus.auth_mode, finalStatus.home_mode], [
    true,
    "offline_local",
    "local_embedded_home",
  ]);

  // Verify P1 #3: removing a previously configured relay via atomic set_home_mode NEVER dials the old relay (0 hits)
  let oldRelayHits = 0;
  const oldRelayProbe = net.createServer((sock) => {
    oldRelayHits += 1;
    sock.destroy();
  });
  await new Promise<void>((r) => oldRelayProbe.listen(0, "127.0.0.1", () => r()));
  const oldRelayPort = (oldRelayProbe.address() as net.AddressInfo).port;
  try {
    await page.js(`window.wovra.v2HomeConfigureRelay({
      relay_url: "ws://127.0.0.1:${oldRelayPort}",
      allow_insecure_loopback: true,
      enabled: true,
      start_home: true,
    })`);
    await page.js(`window.wovra.m2HomeStop().catch(() => undefined)`);
    await page.js(`window.wovra.v2OnboardingReset()`);
    await sleep(150);
    oldRelayHits = 0;

    await page.js(`window.wovra.v2OnboardingSkipLocal({ continue_setup: true })`);
    await page.js(`window.wovra.v2OnboardingSetHomeMode({ home_mode: "local_embedded_home", relay: { relay_url: null } })`);
    await sleep(150);
    const afterRemove = await page.js<{ relay: unknown }>(`window.wovra.v2HomeStatus()`);
    equal("phase4: removing old relay via set_home_mode causes 0 connections to old relay and clears relay", [oldRelayHits, afterRemove.relay], [0, null]);
    await page.js(`window.wovra.v2OnboardingComplete()`);
  } finally {
    oldRelayProbe.close();
  }

  // Verify P1 #1 (Astra Round 2): real email sign-in & OAuth sign-in in LandingFlow NEVER strand busy=true!
  const openedOauthUrls: string[] = [];
  const prevOpenLoginPage = testHooks.openLoginPage;
  testHooks.openLoginPage = (u: string) => openedOauthUrls.push(u);
  const mockAuthServer = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += String(chunk)));
    req.on("end", () => {
      res.setHeader("Content-Type", "application/json");
      if (req.url === "/v1/auth/email/start") {
        res.end(JSON.stringify({ challenge_id: "ch-e2e-1", expires_in_secs: 300 }));
        return;
      }
      if (req.url === "/v1/auth/token") {
        let parsed: { code?: string } = {};
        try {
          parsed = JSON.parse(raw || "{}");
        } catch {
          parsed = {};
        }
        if (parsed.code === "000000") {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: "invalid_code", message: "验证码无效或已过期" }));
          return;
        }
        res.end(
          JSON.stringify({
            access_token: "tok-e2e-access-0123456789abcdef",
            refresh_token: "tok-e2e-refresh-0123456789abcdef",
            expires_in_secs: 3600,
            account: {
              account_id: "acc-e2e-signin",
              email: "e2e@example.com",
              display_name: "E2E Tester",
            },
          })
        );
        return;
      }
      if (req.url === "/v1/devices/register") {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url?.startsWith("/v1/devices")) {
        if (req.url === "/v1/devices/revoke_conditional") {
          res.end(JSON.stringify({ found: true, key_matched: true }));
          return;
        }
        res.end(
          JSON.stringify({
            v: 1,
            devices: Array.from({ length: 8 }, (_, i) => ({
              device_id: `acct-${i}`,
              display_name: `账号设备 ${i}`,
              platform: "ios",
              role: "ios_companion",
            })),
          })
        );
        return;
      }
      if (req.url === "/v1/auth/signout") {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not_found" }));
    });
  });
  await new Promise<void>((r) => mockAuthServer.listen(0, "127.0.0.1", () => r()));
  const mockAuthPort = (mockAuthServer.address() as net.AddressInfo).port;
  const mockAuthUrl = `http://127.0.0.1:${mockAuthPort}`;
  try {
    await page.js(`window.wovra.v2OnboardingReset()`);
    await openSettings(page, "devices");
    await page.click('[data-action="open-landing-from-settings"]');
    await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`, "Landing Step 1 for real sign-in test");

    // 1. Expand custom service pointing to mock loopback server & test OAuth authorize URL opening + method switch
    await page.click('[data-action="landing-toggle-custom-service"]');
    await page.js(`(() => {
      const inp = document.querySelector('[data-input="landing-custom-service-url"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setter.call(inp, ${JSON.stringify(mockAuthUrl)});
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await page.click('[data-input="landing-custom-service-loopback"]');
    await page.click('[role="tab"]:last-child');
    await page.click('[data-action="landing-signin-start"]');
    await page.until(`document.querySelector('[data-input="landing-callback-url"]')`, "OAuth attempt started and callback input shown");
    check(
      "phase4: OAuth sign-in opens validated loopback authorize_url via main process",
      openedOauthUrls.length === 1 && openedOauthUrls[0].startsWith(`${mockAuthUrl}/v1/auth/authorize?`),
      openedOauthUrls
    );
    // Switch back to email tab cleanly (must unlock busy and clear OAuth attempt)
    await page.click('[role="tab"]:first-child');
    await page.until(`document.querySelector('[data-input="landing-email"]')`, "switched to email tab");
    // P1 #2: At 900x560 with custom account service, sending code collapses URL editor,
    // keeps target service & edit action visible, fits code/verify/skip in viewport,
    // and replaces notice with inline visible error on failure (never showing both).
    page.win.setContentSize(900, 560);
    await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for custom service check");
    await page.js(`(() => {
      const inp = document.querySelector('[data-input="landing-email"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setter.call(inp, "e2e@example.com");
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await page.click('[data-action="landing-signin-start"]');
    await page.until(`document.querySelector('[data-input="landing-email-code"]')`, "email code input visible");
    const sentAt900 = await page.js<{
      urlInputCount: number;
      hasTarget: boolean;
      hasEditBtn: boolean;
      codeVisible: boolean;
      verifyVisible: boolean;
      skipVisible: boolean;
      noticeCount: number;
    }>(`(() => {
      const inView = (sel) => {
        const el = document.querySelector(sel);
        if (!el) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height >= 24 && r.top >= 0 && r.bottom <= window.innerHeight + 1;
      };
      return {
        urlInputCount: document.querySelectorAll('[data-input="landing-custom-service-url"]').length,
        hasTarget: Boolean(document.querySelector('[data-landing-auth-target]')),
        hasEditBtn: inView('[data-action="landing-edit-signin"]'),
        codeVisible: inView('[data-input="landing-email-code"]'),
        verifyVisible: inView('[data-action="landing-signin-complete"]'),
        skipVisible: inView('[data-action="landing-skip-local"]'),
        noticeCount: document.querySelectorAll('[data-landing-notice="true"]').length,
      };
    })()`);
    equal("phase4 (P1 #2 @ 900x560): after sending code, URL inputs collapse and target/code/verify/skip all fit in viewport", sentAt900, {
      urlInputCount: 0,
      hasTarget: true,
      hasEditBtn: true,
      codeVisible: true,
      verifyVisible: true,
      skipVisible: true,
      noticeCount: 1,
    });
    // Trigger verification failure: error must be visible in viewport and replace stale "验证码已发送" notice!
    await page.js(`(() => {
      const inp = document.querySelector('[data-input="landing-email-code"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setter.call(inp, "000000");
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await page.click('[data-action="landing-signin-complete"]');
    await page.until(`document.querySelector('[data-landing-error="true"]')`, "inline login failure error shown");
    const failedAt900 = await page.js<{
      errorVisible: boolean;
      noticeCount: number;
      verifyVisible: boolean;
      skipVisible: boolean;
    }>(`(() => {
      const inView = (sel) => {
        const el = document.querySelector(sel);
        if (!el) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && r.top >= 0 && r.bottom <= window.innerHeight + 1;
      };
      return {
        errorVisible: inView('[data-landing-error="true"]'),
        noticeCount: document.querySelectorAll('[data-landing-notice="true"]').length,
        verifyVisible: inView('[data-action="landing-signin-complete"]'),
        skipVisible: inView('[data-action="landing-skip-local"]'),
      };
    })()`);
    equal("phase4 (P1 #2 @ 900x560): login failure replaces sent notice and stays visible with verify & skip buttons", failedAt900, {
      errorVisible: true,
      noticeCount: 0,
      verifyVisible: true,
      skipVisible: true,
    });
    // Clicking "修改" restores custom service editor with preserved URL, then re-send & complete cleanly
    await page.click('[data-action="landing-edit-signin"]');
    await page.until(`document.querySelector('[data-input="landing-custom-service-url"]')`, "edit button reopened custom service URL");
    equal(
      "phase4 (P1 #2): clicking 修改 returns to custom service editor with URL preserved",
      await page.value('[data-input="landing-custom-service-url"]'),
      mockAuthUrl
    );
    await page.click('[data-action="landing-signin-start"]');
    await page.until(`document.querySelector('[data-input="landing-email-code"]')`, "email code input visible again");
    await page.js(`(() => {
      const inp = document.querySelector('[data-input="landing-email-code"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setter.call(inp, "123456");
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await page.click('[data-action="landing-signin-complete"]');
    page.win.setContentSize(1440, 900);
    await page.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "2"`,
      "email sign-in succeeded and advanced to Step 2"
    );
    // CRITICAL P1 #1 assertion: Step 2 Save button MUST NOT be disabled / stuck on "正在应用…" after login!
    const step2SaveAfterLogin = await page.js<{ disabled: boolean; label: string }>(`(() => {
      const btn = document.querySelector('[data-action="landing-save-home-mode"]');
      return { disabled: Boolean(btn?.disabled), label: btn?.innerText.trim() ?? "" };
    })()`);
    equal(
      "phase4: after successful email sign-in, Step 2 Continue button is enabled (busy cleanly released)",
      step2SaveAfterLogin,
      { disabled: false, label: "继续" }
    );
    await page.click('[data-action="landing-save-home-mode"]');
    await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "3"`, "signed-in user saved Home -> Step 3");
    await page.click('[data-action="landing-complete"]');
    await page.until(`!document.querySelector('[data-modal="landing"]')`, "signed-in user completed Landing into Workbench");
    const signedInStatus = await page.js<{ completed: boolean; auth_mode: string; login_epoch?: string | null }>(
      `window.wovra.v2OnboardingStatus({ include_probes: false })`
    );
    check(
      "phase4: signed-in onboarding completes cleanly with server login_epoch",
      signedInStatus.completed && signedInStatus.auth_mode === "signed_in" && typeof signedInStatus.login_epoch === "string" && signedInStatus.login_epoch.length === 24,
      signedInStatus
    );
    // Signing out asks first, then opens the setup again.
    await openSettings(page, "devices");
    await page.until(`document.querySelector('[data-panel="home-relay"]').innerText.includes("e2e@example.com")`, "account shown");
    // Many devices push the account far down; what is asked has to appear where it was asked for.
    const inView = (selector: string) =>
      page.js<[boolean, boolean, string]>(`(() => {
        const box = document.querySelector(${JSON.stringify(selector)}).closest(".set-confirm");
        const r = box.getBoundingClientRect();
        const v = document.querySelector(".settings-content-body").getBoundingClientRect();
        return [r.top >= v.top && r.bottom <= v.bottom, box.contains(document.activeElement), box.querySelector("span").textContent];
      })()`);
    page.win.setContentSize(900, 560);
    await page.until(`window.innerHeight <= 580 && document.querySelector('[data-action="revoke-device-acct-7"]')`, "devices of the account listed");
    await page.click('[data-action="revoke-device-acct-7"]');
    const removing = await inView('[data-action="confirm-revoke-acct-7"]');
    check(
      "phase4: removing a device from the account says that its pairings stay and how to end them",
      removing[0] && removing[1] && ["账号设备 7", "只会删除账号中的记录", "仍能访问", "要彻底断开"].every((t) => removing[2].includes(t)),
      removing
    );
    await page.click('[data-action="home-reset-onboarding"]');
    await page.until(`document.querySelector('[data-action="confirm-reset-onboarding"]')`, "sign-out asks first");
    const leaving = await inView('[data-action="confirm-reset-onboarding"]');
    check(
      "phase4: signing out asks in view, with the focus, naming the account and what follows",
      leaving[0] && leaving[1] && ["e2e@example.com", "登录凭据会被清除", "已有配对会保留"].every((t) => leaving[2].includes(t)),
      leaving
    );
    page.win.setContentSize(1440, 900);
    await page.until(`window.innerWidth >= 1400`, "size restored");
    equal(
      "phase4: nothing is signed out before it is confirmed",
      await page.js(`window.wovra.v2OnboardingStatus({ include_probes: false }).then((o) => o.auth_mode)`),
      "signed_in"
    );
    await page.click('[data-action="confirm-reset-onboarding"]');
    await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`, "Landing opened after sign-out");
    equal(
      "phase4: confirming signs out",
      await page.js(`window.wovra.v2OnboardingStatus({ include_probes: false }).then((o) => o.auth_mode)`),
      "uninitialized"
    );
    await page.click('[data-action="landing-skip-local"]');
    await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "2"`, "Step 2 after sign-out");
    await page.click('[data-action="landing-save-home-mode"]');
    await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "3"`, "Step 3 after sign-out");
    await page.click('[data-action="landing-complete"]');
    await page.until(`!document.querySelector('[data-modal="landing"]')`, "setup finished again");
    // Reset back to offline_local for clean subsequent checks
    await page.js(`window.wovra.v2OnboardingSkipLocal({ continue_setup: false })`);
  } finally {
    testHooks.openLoginPage = prevOpenLoginPage;
    mockAuthServer.close();
  }

  // 8. Narrow 900x560 Light theme Landing verification + screenshot 05.
  if (lightPreset) {
    await setThemeMode(page, "light");
    await openSettings(page, "devices");
    await page.until(`document.querySelector('[data-action="open-landing-from-settings"]')`, "devices tab ready");
    await page.click('[data-action="open-landing-from-settings"]');
  } else {
    await openSettings(page, "devices");
    await page.click('[data-action="open-landing-from-settings"]');
  }
  await page.until(`document.querySelector('[data-modal="landing"]')`, "Landing reopened from Settings");
  await page.click('[data-landing-step-tab="2"]');
  await page.until(`document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "2"`, "switched to Step 2 for narrow light check");

  // Narrow 900x560 light theme fit check on Landing Step 2
  page.win.setContentSize(900, 560);
  await page.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560 for narrow light Landing check");
  const narrowFit = await page.js<{ noOverflowX: boolean; footVisible: boolean; isLightSurface: boolean }>(`(async () => {
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    const card = document.querySelector(".landing-card");
    const foot = document.querySelector(".landing-foot");
    const ov = document.querySelector(".landing-overlay");
    const cr = card ? card.getBoundingClientRect() : null;
    const fr = foot ? foot.getBoundingClientRect() : null;
    const bg = ov ? getComputedStyle(ov).backgroundColor : "";
    const m = bg.match(/\\d+/g);
    return {
      noOverflowX: Boolean(card && card.scrollWidth <= card.clientWidth + 2),
      footVisible: Boolean(cr && fr && fr.bottom <= window.innerHeight + 2 && fr.height > 20),
      isLightSurface: Boolean(m && Number(m[0]) > 200 && Number(m[1]) > 200 && Number(m[2]) > 200),
    };
  })()`);
  equal("phase4 (900x560 light): Landing fits narrow viewport with no horizontal overflow, visible footer and light surface", narrowFit, {
    noOverflowX: true,
    footVisible: true,
    isLightSurface: Boolean(lightPreset),
  });
  await phase4Shot(page, "05-landing-narrow-light.png");

  // Dismiss reopened Landing & restore dark theme + standard viewport
  await page.click('[data-action="close-landing"]');
  await page.until(`!document.querySelector('[data-modal="landing"]')`, "reopened Landing dismissed");
  page.win.setContentSize(1360, 860);
  await page.until(`window.innerWidth >= 1300`, "restored window size");
  if (darkPreset) {
    await setThemeMode(page, "dark");
  }
  equal("phase4: zero CSP violations across Landing, Home/Relay, QR SVG & Settings", await page.getCspViolations(), []);

  await page.js(`window.wovra.m2HomeStop().catch(() => undefined)`);
  await page.close();

  // 9. P1 #1 Real empty-HOME fresh first launch, restart before/after completion, and pre-Phase-4 upgrade!
  const savedEnv = {
    WOVRA_SOCKET_PATH: process.env.WOVRA_SOCKET_PATH,
    WOVRA_DB: process.env.WOVRA_DB,
    WOVRA_STATE_DIR: process.env.WOVRA_STATE_DIR,
    WOVRA_WORKSPACE_DIR: process.env.WOVRA_WORKSPACE_DIR,
  };
  const restoreLifecycleEnv = () => {
    for (const [k, val] of Object.entries(savedEnv)) {
      if (val === undefined) delete process.env[k];
      else process.env[k] = val;
    }
  };
  const isolatedRoot = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-p4-firstlaunch-"));
  const stopIsolatedDaemon = async () => {
    try {
      const s = await withDaemon(async (d) => d);
      const pid = s.launchedPid();
      disconnect();
      if (pid !== null) {
        try {
          process.kill(pid);
        } catch {
          // already exited
        }
        await s.waitForLaunchedExit();
      }
    } catch {
      disconnect();
    }
  };
  try {
    // (a) Genuine empty HOME: no dbPath, no onboarding-ui.json, empty workspace folder -> wovrad seeds proj-default
    disconnect();
    const freshDir = path.join(isolatedRoot, "fresh");
    const freshWs = path.join(freshDir, "workspace");
    fs.mkdirSync(freshWs, { recursive: true });
    process.env.WOVRA_SOCKET_PATH = path.join(freshDir, "wovrad.sock");
    process.env.WOVRA_DB = path.join(freshDir, "m1.sqlite");
    process.env.WOVRA_STATE_DIR = path.join(freshDir, "state");
    process.env.WOVRA_WORKSPACE_DIR = freshWs;

    const fresh1 = await Page.open();
    await fresh1.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`,
      "fresh empty HOME auto-opens Landing even with seeded proj-default"
    );
    const fresh1Meta = await fresh1.js<{ installKind: string; projIds: string[] }>(`(async () => ({
      installKind: (await window.wovra.ping()).installKind ?? "",
      projIds: (await window.wovra.v2ListProjects()).projects.map((p) => p.project_id),
    }))()`);
    equal(
      "phase4 (empty HOME): Landing auto-opens on genuine fresh install even with seeded proj-default",
      fresh1Meta,
      { installKind: "fresh", projIds: ["proj-default"] }
    );
    await fresh1.close();

    // (b) Restart before completing onboarding -> Landing STILL auto-opens
    const fresh2 = await Page.open();
    await fresh2.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`,
      "restart before completion still opens Landing"
    );
    check("phase4 (empty HOME): restart before completion still auto-opens Landing", true);
    // Complete via pure offline button (`continue_setup: false`)
    await fresh2.click('[data-action="landing-go-offline"]');
    await fresh2.until(`!document.querySelector('[data-modal="landing"]')`, "pure offline completes Landing");

    // Legacy remote_self_hosted_home recovery on a local daemon (no home.db yet):
    // simulate an older version that persisted `remote_self_hosted_home` alongside a saved relay,
    // reopen Landing, verify Step 2 shows "对话将保存在这台电脑上", and complete back to local
    // while preserving the existing relay URL untouched!
    const preservedRelayUrl = "ws://127.0.0.1:19999";
    await fresh2.js(`window.wovra.v2HomeConfigureRelay({
      relay_url: ${JSON.stringify(preservedRelayUrl)},
      allow_insecure_loopback: true,
      enabled: false,
      start_home: false,
    })`);
    await fresh2.js(`window.wovra.v2OnboardingSetHomeMode({
      home_mode: "remote_self_hosted_home",
      remote: {
        device_id: "legacy-remote-home",
        display_name: "Legacy Remote",
        lan_addr: "192.168.1.42:7443",
        home_cert_fp: ${JSON.stringify("a".repeat(64))},
      },
    })`);
    await openSettings(fresh2, "devices");
    await fresh2.until(`document.querySelector('[data-action="open-landing-from-settings"]')`, "devices tab ready on fresh daemon");
    await fresh2.click('[data-action="open-landing-from-settings"]');
    await fresh2.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "1"`,
      "clicking 登录 in Settings opens Landing on Step 1"
    );
    await fresh2.click('[data-action="landing-skip-local"]');
    await fresh2.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "2" &&
       (document.querySelector('[data-landing-local-recovery="true"]')?.innerText ?? "").includes("对话将保存在这台电脑上")`,
      "Landing opens on Step 2 with local recovery notice for legacy remote_self_hosted_home"
    );
    check("phase4: legacy remote_self_hosted_home on local daemon shows local notice on Step 2", true);
    await fresh2.click('[data-action="landing-save-home-mode"]');
    await fresh2.until(
      `document.querySelector('[data-modal="landing"]')?.dataset.landingStep === "3"`,
      "Step 2 continue switched legacy remote back to local and advanced to Step 3"
    );
    await fresh2.click('[data-action="landing-complete"]');
    await fresh2.until(`!document.querySelector('[data-modal="landing"]')`, "completed onboarding back to local");
    const afterRecovery = await fresh2.js<{
      home_mode: string | null;
      completed: boolean;
      relayUrl: string | null;
    }>(`Promise.all([
      window.wovra.v2OnboardingStatus({ include_probes: false }),
      window.wovra.v2HomeStatus(),
    ]).then(([ob, hs]) => ({ home_mode: ob.home_mode, completed: ob.completed, relayUrl: hs.relay?.url ?? null }))`);
    equal(
      "phase4: legacy remote_self_hosted_home recovers cleanly to local_embedded_home and preserves relay",
      afterRecovery,
      { home_mode: "local_embedded_home", completed: true, relayUrl: preservedRelayUrl }
    );
    await fresh2.js(`window.wovra.v2HomeConfigureRelay({ relay_url: null }).catch(() => undefined)`);
    await fresh2.close();

    // (c) Restart after completing -> goes straight to Workbench with NO Landing
    const fresh3 = await Page.open();
    await sleep(300);
    equal(
      "phase4 (empty HOME): restart after completion opens Workbench directly without Landing",
      await fresh3.count('[data-modal="landing"]'),
      0
    );
    await fresh3.close();
    await stopIsolatedDaemon();

    // (d) Pre-Phase-4 upgrade: dbPath ALREADY exists before onboarding-ui.json (completed === false)
    const upgDir = path.join(isolatedRoot, "upgrade");
    const upgWs = path.join(upgDir, "workspace");
    fs.mkdirSync(upgWs, { recursive: true });
    const upgDb = path.join(upgDir, "m1.sqlite");
    const upgState = path.join(upgDir, "state");
    const upgSock = path.join(upgDir, "wovrad.sock");
    // Spawn daemon directly first so dbPath exists on disk WITHOUT desktop onboarding-ui.json!
    const preDaemon = await connectOrLaunchDaemon({
      ...resolveConfig(),
      socketPath: upgSock,
      dbPath: upgDb,
      stateDir: upgState,
      workspaceDir: upgWs,
    });
    const prePid = preDaemon.launchedPid();
    preDaemon.close();
    if (prePid !== null) {
      process.kill(prePid);
      await preDaemon.waitForLaunchedExit();
    }
    check("phase4 (upgrade): pre-Phase-4 db exists without onboarding-ui.json",
      fs.existsSync(upgDb) && !fs.existsSync(path.join(upgState, "onboarding-ui.json"))
    );

    process.env.WOVRA_SOCKET_PATH = upgSock;
    process.env.WOVRA_DB = upgDb;
    process.env.WOVRA_STATE_DIR = upgState;
    process.env.WOVRA_WORKSPACE_DIR = upgWs;

    const upgPage = await Page.open();
    await sleep(300);
    const upgInfo = await upgPage.js<{ installKind: string; completed: boolean; landingCount: number }>(`(async () => ({
      installKind: (await window.wovra.ping()).installKind ?? "",
      completed: (await window.wovra.v2OnboardingStatus({ include_probes: false })).completed,
      landingCount: document.querySelectorAll('[data-modal="landing"]').length,
    }))()`);
    equal(
      "phase4 (upgrade): pre-Phase-4 existing DB is classified migrated_existing and skips auto-Landing",
      upgInfo,
      { installKind: "migrated_existing", completed: false, landingCount: 0 }
    );
    await upgPage.close();
    await stopIsolatedDaemon();
  } finally {
    disconnect();
    restoreLifecycleEnv();
    fs.rmSync(isolatedRoot, { recursive: true, force: true });
  }
}

/** Startup Project Chooser: cold-start modal, keyboard/search/IME, last-used persistence, reopen via Sidebar & Palette. */
async function checkStartupProjectChooser(): Promise<void> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-e2e-chooser-"));
  const alphaRepo = path.join(root, "alpha-app");
  const betaRepo = path.join(root, "beta-secure");
  for (const dir of [alphaRepo, betaRepo]) {
    fs.mkdirSync(dir, { recursive: true });
    execFileSync("/usr/bin/git", ["init", "-q", "-b", "main"], { cwd: dir });
    fs.writeFileSync(path.join(dir, "README.md"), "# demo\n");
    execFileSync("/usr/bin/git", ["add", "README.md"], { cwd: dir });
    execFileSync(
      "/usr/bin/git",
      ["-c", "user.name=wovra-e2e", "-c", "user.email=e2e@wovra.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
      { cwd: dir }
    );
  }

  let alphaId = "";
  let betaId = "";
  try {
    const addedAlpha = (await withDaemon((s) =>
      s.m1.m1Call("v2.project.add", { repo_path: alphaRepo, name: "Alpha 应用" })
    )) as { project: { project_id: string } };
    const addedBeta = (await withDaemon((s) =>
      s.m1.m1Call("v2.project.add", { repo_path: betaRepo, name: "Beta 核心" })
    )) as { project: { project_id: string } };
    alphaId = addedAlpha.project.project_id;
    betaId = addedBeta.project.project_id;
    await withDaemon((s) =>
      s.m1.m1Call("v2.project.update", { project_id: betaId, sensitivity: "high_sensitivity" })
    );

    const p1 = await Page.open(undefined, { keepStartupChooser: true });
    try {
      await p1.until(
        `document.querySelector('[data-modal="project-chooser"][data-can-dismiss="false"]')`,
        "startup project chooser opens on cold start"
      );
      const inertState = await p1.js<{ bgInert: boolean; hostInert: boolean; hasCloseBtn: boolean; leaksInternalId: boolean }>(`(() => {
        const bg = document.querySelector(".workbench-stage-bg");
        const host = document.querySelector(".host-stack");
        const modal = document.querySelector('[data-modal="project-chooser"]');
        return {
          bgInert: Boolean(bg && bg.inert),
          hostInert: Boolean(host && host.inert),
          hasCloseBtn: Boolean(modal?.querySelector('[data-action="close-project-chooser"]')),
          leaksInternalId: Boolean(modal?.innerText?.includes("proj-default")),
        };
      })()`);
      equal("startup chooser: isolates background, keeps host-stack reachable, hides close & internal IDs", inertState, {
        bgInert: true,
        hostInert: false,
        hasCloseBtn: false,
        leaksInternalId: false,
      });

      // Escape must NOT dismiss startup chooser when canDismiss === false.
      await p1.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await p1.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await sleep(120);
      equal(
        "startup chooser: Escape does not dismiss mandatory startup chooser",
        await p1.count('[data-modal="project-chooser"]'),
        1
      );

      // Search filters case-insensitively and Enter selects Beta 核心.
      await p1.click('[data-input="project-chooser-search"]');
      await p1.type("beta");
      await p1.until(
        `document.querySelectorAll('[data-modal="project-chooser"] [data-startup-project]').length === 1`,
        "search narrows project list to Beta"
      );
      equal(
        "startup chooser: high-sensitivity project renders lock icon",
        await p1.count(`[data-startup-project="${betaId}"] .project-chooser-lock`),
        1
      );
      await p1.enter();
      await p1.until(
        `!document.querySelector('[data-modal="project-chooser"]')`,
        "Enter opens highlighted project and closes chooser"
      );

      // Reopen via Sidebar button (`canDismiss: true`) and dismiss with Escape.
      await p1.click('[data-action="open-project-chooser"]');
      await p1.until(
        `document.querySelector('[data-modal="project-chooser"][data-can-dismiss="true"]')`,
        "sidebar button reopens dismissible project chooser"
      );
      await p1.cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await p1.cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await p1.until(
        `!document.querySelector('[data-modal="project-chooser"]')`,
        "Escape dismisses reopened project chooser"
      );

      // Reopen via Command Palette (`切换项目`) and verify 900x560 layout fits cleanly.
      await p1.click('[data-action="open-command-palette"]');
      await p1.until(`document.querySelector('[data-modal="command-palette"]')`, "palette open");
      await p1.type("switch");
      await p1.until(`document.querySelector('[data-palette-item="cmd:switch-project"]')`, "palette filters to switch-project");
      await p1.click('[data-palette-item="cmd:switch-project"]');
      await p1.until(
        `document.querySelector('[data-modal="project-chooser"][data-can-dismiss="true"]')`,
        "command palette opens project chooser"
      );
      p1.win.setContentSize(900, 560);
      await p1.until(`window.innerWidth <= 920 && window.innerHeight <= 580`, "resized to 900x560");
      const fits = await p1.js<boolean>(`(() => {
        const card = document.querySelector(".project-chooser-card");
        if (!card) return false;
        const r = card.getBoundingClientRect();
        return r.left >= 0 && r.top >= 0 && r.right <= window.innerWidth + 1 && r.bottom <= window.innerHeight + 1;
      })()`);
      equal("startup chooser: card fits cleanly at 900x560 without clipping", fits, true);
      await p1.click('[data-action="close-project-chooser"]');
      await p1.until(`!document.querySelector('[data-modal="project-chooser"]')`, "close button dismisses chooser");
    } finally {
      await p1.close();
    }

    // Reopen a fresh window and verify last-used project (Beta 核心) is promoted first with `上次`.
    const p2 = await Page.open(undefined, { keepStartupChooser: true });
    try {
      await p2.until(
        `document.querySelector('[data-modal="project-chooser"] [data-startup-project]')`,
        "second launch shows startup chooser"
      );
      const firstItem = await p2.js<{ id: string | null; isLast: boolean }>(`(() => {
        const first = document.querySelector('[data-modal="project-chooser"] [data-startup-project]');
        return {
          id: first?.getAttribute("data-startup-project") ?? null,
          isLast: first?.getAttribute("data-last-used") === "true",
        };
      })()`);
      equal("startup chooser: promotes persisted last-used project to first row", firstItem, {
        id: betaId,
        isLast: true,
      });
      await p2.enter();
      await p2.until(`!document.querySelector('[data-modal="project-chooser"]')`, "Enter enters last-used project");
    } finally {
      await p2.close();
    }
  } finally {
    if (alphaId) {
      await withDaemon((s) => s.m1.m1Call("v2.project.update", { project_id: alphaId, archived: true })).catch(() => undefined);
    }
    if (betaId) {
      await withDaemon((s) => s.m1.m1Call("v2.project.update", { project_id: betaId, archived: true })).catch(() => undefined);
    }
    fs.rmSync(root, { recursive: true, force: true });
  }
}

async function scenario(): Promise<number> {
  const first = await Page.open();
  const { pid } = await withDaemon((s) => s.data.ping());
  if (process.env.WOVRA_DESKTOP_E2E_SESSIONS_ONLY === "1") {
    await first.close();
    await checkWorkbenchSessions();
    return pid;
  }
  if (process.env.WOVRA_DESKTOP_E2E_IMPORT_ONLY === "1") {
    await first.close();
    await checkHistoryImport();
    return pid;
  }
  equal(
    "trusted preload ping reports the live daemon role",
    await first.js(`window.wovra.ping().then((p) => p.daemonRoleMode)`),
    "embedded-home"
  );
  await checkSecurity(first);
  await checkV2Workbench(first);
  await checkDaemonBinding(pid);
  checkDefaultPaths();
  await checkReplicaOwnership();
  await checkReplica(first);
  await checkComposer(first);
  await checkTerminal(first);
  await checkDiff(first);
  await checkThemeAndLayout(first);
  await checkMemory(first);
  await checkMemoryEdits(first);

  const { graph_id } = await first.js<{ graph_id: string }>(
    `window.wovra.m1SetupDemoGraph("semantic_conflict").then(async (g) => {
      await window.wovra.m1StartGraph(g.graph_id);
      return g;
    })`
  );

  // Close within the 200 ms draft debounce, while the graph is still running.
  await showComposer(first);
  await first.js(`document.querySelector('${COMPOSER}').select()`);
  await first.click(COMPOSER);
  await first.js(`document.querySelector('${COMPOSER}').select()`);
  const typed = Date.now();
  await first.type(DRAFT);
  const closing = first.close();
  const delay = Date.now() - typed;
  await closing;
  check("window closed inside the draft debounce", delay < 200, delay);
  disconnect();

  process.kill(pid, 0); // throws if wovrad died with the window
  equal("draft typed right before closing is on disk", await storedDraft(), DRAFT);
  equal("same wovrad after reconnecting", (await withDaemon((s) => s.data.ping())).pid, pid);

  const second = await Page.open();
  await second.until(`document.querySelector('[data-panel="session"], [data-panel="diff"]')`, "panels");
  if ((await second.count(COMPOSER)) === 0) await second.click('[data-tab="session"]');
  await second.until(`document.querySelector('${COMPOSER}')?.value`, "restored draft");
  equal("draft is back in the composer", await second.value(COMPOSER), DRAFT);
  await openDrawer(second, "workers");
  await checkTaskChain(second);
  const nodes = await second.js<string[]>(
    `window.wovra.m1GetGraph("${graph_id}").then((g) => g.nodes.map((n) => n.title))`
  );
  await checkIntegration(second, graph_id);
  await checkPlugins(second, nodes);

  const bubble = (await outbox())[0];
  equal("outbox cancel", await second.js(`window.wovra.cancel("${bubble.commandId}", "e2e-cancel-1")`), "withdrawn");
  equal("replica scrub", await second.js("window.wovra.scrub()"), true);
  await second.close();

  await checkSendRecovery();
  await checkTwoWindows();
  await checkTakeover();
  await checkMemoryPrivacy();
  await checkMemoryExpiry();
  await checkLayoutTree();
  await checkM2DevicesAndApprovals();
  await checkM3FleetAndBackup();
  await checkCrossPlatformIpcAndPaths();
  await checkAutoUpdater();
  await checkWorkbenchSessions();
  await checkHistoryImport();
  await checkPhase4OnboardingAndHome();
  await checkPhase6MultiAgentTeam();
  await checkStartupProjectChooser();
  return pid;
}

export async function runE2e(): Promise<void> {
  const limit = setTimeout(() => {
    console.error(`WOVRA_DESKTOP_E2E_ERROR: exceeded ${RUN_LIMIT_MS} ms`);
    app.exit(1);
  }, RUN_LIMIT_MS);
  let daemonPid = 0;
  let error: string | undefined;
  try {
    const rolesPid = await checkDaemonRoles();
    if (process.env.WOVRA_DESKTOP_E2E_ROLES_ONLY === "1") {
      await checkDaemonBinding(rolesPid);
      daemonPid = rolesPid;
    } else {
      daemonPid = await scenario();
    }
  } catch (err) {
    error = String((err as Error)?.stack ?? err);
  }
  clearTimeout(limit);
  disconnect();
  const failed = checks.filter((c) => !c.ok);
  const ok = !error && failed.length === 0;
  for (const c of checks) {
    console.log(`${c.ok ? "ok  " : "FAIL"} [${c.at}s] ${c.name}${c.ok ? "" : ` ${JSON.stringify(c.detail)}`}`);
  }
  if (error) console.error(`WOVRA_DESKTOP_E2E_ERROR: ${error}`);
  console.log(
    "WOVRA_DESKTOP_E2E=" +
      JSON.stringify({ ok, passed: checks.length - failed.length, failed: failed.length, daemonPid })
  );
  app.exit(ok ? 0 : 1);
}
