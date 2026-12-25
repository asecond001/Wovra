import path from "node:path";
import os from "node:os";
import { app, BrowserWindow, ipcMain, type IpcMainInvokeEvent } from "electron";
import { connectOrLaunchDaemon, LocalIpcClient } from "./localIpc";
import type { FollowUpInput, SendInput } from "../shared/types";

const REPO_ROOT = path.resolve(__dirname, "../../../..");
const PROTO_PATH = path.join(REPO_ROOT, "crates/wovrad/proto/wovra/local/v1/local.proto");
const DEFAULT_DAEMON_BIN = path.join(REPO_ROOT, "target/release/wovrad");
const RENDERER_INDEX = path.resolve(__dirname, "../../renderer/index.html");

let ipcClient: LocalIpcClient | null = null;

function resolveConfig() {
  const base = path.join(os.homedir(), ".wovra");
  return {
    socketPath: process.env.WOVRA_SOCKET || path.join(base, "wovrad.sock"),
    dbPath: process.env.WOVRA_DB || path.join(base, "replica.db"),
    workspace: process.env.WOVRA_WORKSPACE || "w1",
    daemonBinary: process.env.WOVRA_DAEMON_BIN || DEFAULT_DAEMON_BIN,
    protoPath: PROTO_PATH,
  };
}

function assertLocalSender(event: IpcMainInvokeEvent): void {
  const url = event.senderFrame?.url ?? "";
  if (!url.startsWith("file://")) {
    throw new Error(`Rejected IPC from untrusted frame URL: ${url}`);
  }
}

function registerIpcHandlers(): void {
  const client = () => {
    if (!ipcClient) throw new Error("wovrad client not connected");
    return ipcClient;
  };

  ipcMain.handle("wovra:ping", (e) => {
    assertLocalSender(e);
    return client().ping();
  });
  ipcMain.handle("wovra:page", (e, session: string, beforeOrd: number | null, limit: number) => {
    assertLocalSender(e);
    return client().page(String(session), beforeOrd === null ? null : Number(beforeOrd), Number(limit));
  });
  ipcMain.handle("wovra:bubbles", (e, session: string) => {
    assertLocalSender(e);
    return client().bubbles(String(session));
  });
  ipcMain.handle("wovra:draft", (e, session: string) => {
    assertLocalSender(e);
    return client().draft(String(session));
  });
  ipcMain.handle("wovra:saveDraft", (e, session: string, text: string | null) => {
    assertLocalSender(e);
    return client().saveDraft(String(session), text === null ? null : String(text));
  });
  ipcMain.handle("wovra:send", (e, input: SendInput) => {
    assertLocalSender(e);
    return client().send(input);
  });
  ipcMain.handle("wovra:followUp", (e, input: FollowUpInput) => {
    assertLocalSender(e);
    return client().followUp(input);
  });
  ipcMain.handle("wovra:cancel", (e, submitId: string, cancelId: string) => {
    assertLocalSender(e);
    return client().cancel(String(submitId), String(cancelId));
  });
  ipcMain.handle("wovra:connected", (e) => {
    assertLocalSender(e);
    return client().connected();
  });
  ipcMain.handle("wovra:receive", (e, frame: Uint8Array, viewportFirstOrd: number | null) => {
    assertLocalSender(e);
    return client().receive(new Uint8Array(frame), viewportFirstOrd);
  });
  ipcMain.handle("wovra:outgoing", (e, activeSession: string | null, feeds: string[]) => {
    assertLocalSender(e);
    return client().outgoing(activeSession, Array.isArray(feeds) ? feeds.map(String) : []);
  });
  ipcMain.handle("wovra:setViewport", (e, session: string, firstVisibleOrd: number | null) => {
    assertLocalSender(e);
    return client().setViewport(String(session), firstVisibleOrd);
  });
  ipcMain.handle("wovra:scrub", (e) => {
    assertLocalSender(e);
    return client().scrub();
  });
  ipcMain.handle("wovra:stats", (e, session: string) => {
    assertLocalSender(e);
    return client().stats(String(session));
  });
}

function createWindow(show = true): BrowserWindow {
  const win = new BrowserWindow({
    width: 1080,
    height: 760,
    show,
    title: "Wovra Desktop (M0)",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  // Security hardening: forbid arbitrary navigation and popups.
  win.webContents.on("will-navigate", (event) => {
    event.preventDefault();
  });
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));

  void win.loadFile(RENDERER_INDEX);
  return win;
}

async function runE2eVerification(): Promise<void> {
  const cfg = resolveConfig();
  ipcClient = await connectOrLaunchDaemon(cfg);

  // Window #1: open UI, verify sandbox isolation, read 100k DB + explicit gap, save draft + send bubble.
  const win1 = createWindow(false);
  await new Promise<void>((resolve) => win1.webContents.once("did-finish-load", () => resolve()));

  const step1 = await win1.webContents.executeJavaScript(`(async () => {
    const security = {
      noNodeRequire: typeof window.require === "undefined",
      noProcess: typeof window.process === "undefined",
      hasWovraBridge: typeof window.wovra === "object" && typeof window.wovra.page === "function",
    };
    const ping = await window.wovra.ping();
    const stats = await window.wovra.stats("main");
    const t0 = performance.now();
    const p1 = await window.wovra.page("main", null, 60);
    const tailMs = performance.now() - t0;
    const p2 = await window.wovra.page("main", p1.blocks[0].ord, 60);
    const p3 = await window.wovra.page("main", p2.blocks[0].ord, 60);
    await window.wovra.saveDraft("main", "persisted-across-window-close");
    const bubble = await window.wovra.send({
      commandId: "e2e-cmd-1",
      session: "main",
      task: "e2e-task-1",
      text: "desktop outbox bubble",
      budgetUnits: 5,
      pinnedRunner: "",
      retrySafe: true
    });
    // Re-save draft after send (send clears draft atomically per spec)
    await window.wovra.saveDraft("main", "draft-survives-close");
    return {
      security,
      daemonPid: ping.pid,
      presentBlocks: stats.presentBlocks,
      maxOrd: stats.maxOrd,
      tailCount: p1.blocks.length,
      tailMs: Number(tailMs.toFixed(2)),
      p3Gaps: p3.gaps,
      bubbleState: bubble.state,
    };
  })()`);

  // Close window #1 and disconnect client socket — wovrad MUST stay alive!
  const closed1 = new Promise<void>((resolve) => win1.once("closed", () => resolve()));
  win1.close();
  await closed1;
  ipcClient.close();
  ipcClient = null;

  // Verify daemon process is still running at OS level
  process.kill(step1.daemonPid, 0);

  // Reconnect & open Window #2: verify same daemon PID, history, bubbles, and draft!
  ipcClient = await connectOrLaunchDaemon(cfg);
  const win2 = createWindow(false);
  await new Promise<void>((resolve) => win2.webContents.once("did-finish-load", () => resolve()));

  const step2 = await win2.webContents.executeJavaScript(`(async () => {
    const ping = await window.wovra.ping();
    const page = await window.wovra.page("main", null, 60);
    const draft = await window.wovra.draft("main");
    const bubbles = await window.wovra.bubbles("main");
    const cancel = await window.wovra.cancel("e2e-cmd-1", "e2e-cancel-1");
    const scrub = await window.wovra.scrub();
    return {
      daemonPid: ping.pid,
      tailCount: page.blocks.length,
      draft,
      bubblesCount: bubbles.length,
      cancelOutcome: cancel,
      scrubClean: scrub,
    };
  })()`);

  win2.close();
  ipcClient.close();

  const ok =
    step1.security.noNodeRequire &&
    step1.security.noProcess &&
    step1.security.hasWovraBridge &&
    step1.maxOrd === 100000 &&
    step1.tailCount === 60 &&
    step1.p3Gaps.some((g: { start: number; end: number }) => g.start === 99851 && g.end === 99880) &&
    step2.daemonPid === step1.daemonPid &&
    step2.tailCount === 60 &&
    step2.draft === "draft-survives-close" &&
    step2.bubblesCount === 1 &&
    step2.cancelOutcome === "withdrawn" &&
    step2.scrubClean === true;

  console.log("WOVRA_DESKTOP_E2E=" + JSON.stringify({ ok, step1, step2 }));
  app.exit(ok ? 0 : 1);
}

app.whenReady().then(async () => {
  registerIpcHandlers();
  if (process.env.WOVRA_E2E_VERIFY === "1") {
    try {
      await runE2eVerification();
    } catch (err) {
      console.error("WOVRA_DESKTOP_E2E_ERROR:", err);
      app.exit(1);
    }
    return;
  }

  try {
    ipcClient = await connectOrLaunchDaemon(resolveConfig());
  } catch (err) {
    console.error("Failed to connect to wovrad:", err);
  }
  createWindow(true);

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow(true);
    }
  });
});

// Closing all windows quits Electron UI, while wovrad keeps running independently.
app.on("window-all-closed", () => {
  if (process.env.WOVRA_E2E_VERIFY === "1") return;
  ipcClient?.close();
  if (process.platform !== "darwin") {
    app.quit();
  }
});
