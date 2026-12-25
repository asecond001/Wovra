import path from "node:path";
import os from "node:os";
import { app, BrowserWindow, ipcMain, type IpcMainInvokeEvent } from "electron";
import { connectOrLaunchDaemon, LocalIpcClient } from "./localIpc";
import type { FollowUpInput, LayoutConfig, PluginManifest, SendInput } from "../shared/types";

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
    return client().page(
      String(session),
      beforeOrd === null ? null : Number(beforeOrd),
      Number(limit)
    );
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

  // Fixed M1 workbench RPC handlers
  ipcMain.handle("wovra:m1:overview", (e) => {
    assertLocalSender(e);
    return client().m1Call("m1.overview");
  });
  ipcMain.handle("wovra:m1:setTheme", (e, themeJson: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.theme.set", { theme_json: String(themeJson) });
  });
  ipcMain.handle("wovra:m1:setLayout", (e, layout: Partial<LayoutConfig>) => {
    assertLocalSender(e);
    return client().m1Call("m1.layout.set", layout as Record<string, unknown>);
  });
  ipcMain.handle("wovra:m1:installPlugin", (e, manifest: PluginManifest) => {
    assertLocalSender(e);
    return client().m1Call("m1.plugin.install", manifest as unknown as Record<string, unknown>);
  });
  ipcMain.handle("wovra:m1:proposeMemory", (e, input: Record<string, unknown>) => {
    assertLocalSender(e);
    return client().m1Call("m1.memory.propose", input);
  });
  ipcMain.handle("wovra:m1:approveProposal", (e, proposalId: string, memoryId?: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.memory.approve", {
      proposal_id: String(proposalId),
      ...(memoryId ? { memory_id: String(memoryId) } : {}),
    });
  });
  ipcMain.handle("wovra:m1:rejectProposal", (e, proposalId: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.memory.reject", { proposal_id: String(proposalId) });
  });
  ipcMain.handle("wovra:m1:deleteMemory", (e, memoryId: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.memory.delete", { memory_id: String(memoryId) });
  });
  ipcMain.handle("wovra:m1:queryMemory", (e, input: Record<string, unknown>) => {
    assertLocalSender(e);
    return client().m1Call("m1.memory.query", input);
  });
  ipcMain.handle("wovra:m1:setupDemoGraph", (e, mode: string, delayMs: number) => {
    assertLocalSender(e);
    return client().m1Call("m1.demo.setup_dual_worker", {
      mode: String(mode),
      delay_ms: Number(delayMs || 0),
    });
  });
  ipcMain.handle("wovra:m1:startGraph", (e, graphId: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.graph.start", { graph_id: String(graphId) });
  });
  ipcMain.handle("wovra:m1:getGraph", (e, graphId: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.graph.get", { graph_id: String(graphId) });
  });
  ipcMain.handle("wovra:m1:discardNode", (e, graphId: string, nodeId: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.graph.discard_node", {
      graph_id: String(graphId),
      node_id: String(nodeId),
    });
  });
  ipcMain.handle("wovra:m1:integrateGraph", (e, graphId: string, approveMerge: boolean) => {
    assertLocalSender(e);
    return client().m1Call("m1.graph.integrate", {
      graph_id: String(graphId),
      approve_merge: Boolean(approveMerge),
    });
  });
  ipcMain.handle("wovra:m1:sampleLargeDiff", (e, lines?: number) => {
    assertLocalSender(e);
    return client().m1Call("m1.diff.sample_large", lines ? { lines: Number(lines) } : {});
  });
  ipcMain.handle("wovra:m1:execTerminal", (e, command: string) => {
    assertLocalSender(e);
    return client().m1Call("m1.terminal.exec", { command: String(command) });
  });
}

function createWindow(show = true): BrowserWindow {
  const win = new BrowserWindow({
    width: 1360,
    height: 860,
    show,
    title: "Wovra Desktop Workbench (M1)",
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

  // Window #1: verify M0 + M1 workbench, start dual-worker DAG in background, close window mid-flight!
  const win1 = createWindow(false);
  await new Promise<void>((resolve) => win1.webContents.once("did-finish-load", () => resolve()));

  const step1 = await win1.webContents.executeJavaScript(`(async () => {
    const security = {
      noNodeRequire: typeof window.require === "undefined",
      noProcess: typeof window.process === "undefined",
      hasWovraBridge: typeof window.wovra === "object" && typeof window.wovra.m1Overview === "function",
    };
    const ping = await window.wovra.ping();
    const stats = await window.wovra.stats("main");
    const t0 = performance.now();
    const p1 = await window.wovra.page("main", null, 60);
    const tailMs = performance.now() - t0;
    const p2 = await window.wovra.page("main", p1.blocks[0].ord, 60);
    const p3 = await window.wovra.page("main", p2.blocks[0].ord, 60);

    // M0 outbox + Chinese draft persistence
    await window.wovra.saveDraft("main", "中文输入测试：只修改接口层");
    const bubble = await window.wovra.send({
      commandId: "e2e-cmd-1",
      session: "main",
      task: "e2e-task-1",
      text: "桌面待发气泡中文测试",
      budgetUnits: 5,
      pinnedRunner: "",
      retrySafe: true
    });
    await window.wovra.saveDraft("main", "关闭窗口后仍保留的中文草稿");

    // M1 overview: buddies, personas, codex adapter, themes, layouts, declarative plugin
    const ov = await window.wovra.m1Overview();

    // Switch layout preset & verify persistence across window reopen
    const savedLayout = await window.wovra.m1SetLayout({ preset_id: "code-review" });

    // Test low-contrast theme fallback
    const badThemeRes = await window.wovra.m1SetTheme(JSON.stringify({
      ...ov.theme,
      tokens: { ...ov.theme.tokens, bg_panel: "#222222", fg_primary: "#262626" }
    }));

    // Test declarative plugin rejecting unknown permission
    let unknownPermRejected = false;
    try {
      await window.wovra.m1InstallPlugin({
        ...ov.plugins[0],
        id: "evil.shell",
        permissions: ["execShell"]
      });
    } catch {
      unknownPermRejected = true;
    }

    // Test memory proposal -> approve -> unauthorized worker read rejected
    const prop = await window.wovra.m1ProposeMemory({
      id: "e2e-prop-1",
      scope: { kind: "buddy_private", buddy_id: "buddy-lead", device_id: ov.local_device_id },
      title: "私密项目笔记",
      content: "禁止越权读取的私密上下文",
      source: "lead_proposal",
      proposed_by: "buddy-lead",
      allowed_models: ["codex"]
    });
    await window.wovra.m1ApproveProposal(prop.id, "e2e-mem-1");

    let unauthMemRejected = false;
    try {
      await window.wovra.m1QueryMemory({
        caller: {
          actor_id: "rogue-worker",
          is_user: false,
          device_id: "foreign-device",
          buddy_id: "buddy-reviewer",
          project_id: "other",
          task_id: null,
          model: "codex",
          allow_user_scope: false,
          now_ms: Date.now()
        },
        scope: { kind: "buddy_private", buddy_id: "buddy-lead", device_id: ov.local_device_id }
      });
    } catch {
      unauthMemRejected = true;
    }

    // Test scoped terminal: host escape rejected, Chinese UTF-8 allowed
    let hostEscapeRejected = false;
    try {
      await window.wovra.m1ExecTerminal("cat /etc/passwd");
    } catch {
      hostEscapeRejected = true;
    }
    const termOk = await window.wovra.m1ExecTerminal("printf '终端中文输出OK'");

    // Test long diff loading (4000 lines)
    const largeDiff = await window.wovra.m1SampleLargeDiff(4000);

    // Launch dual-worker semantic-conflict DAG in background inside wovrad, then CLOSE Window #1!
    const demoGraph = await window.wovra.m1SetupDemoGraph("semantic_conflict", 150);
    await window.wovra.m1StartGraph(demoGraph.id);

    return {
      security,
      daemonPid: ping.pid,
      presentBlocks: stats.presentBlocks,
      maxOrd: stats.maxOrd,
      tailCount: p1.blocks.length,
      tailMs: Number(tailMs.toFixed(2)),
      p3Gaps: p3.gaps,
      bubbleState: bubble.state,
      buddiesCount: ov.buddies.length,
      pluginsCount: ov.plugins.length,
      codexEngine: ov.codex.engine,
      codexSandbox: ov.codex.sandbox_mode,
      savedLayoutPreset: savedLayout.preset_id,
      themeFellBack: badThemeRes.fell_back,
      unknownPermRejected,
      unauthMemRejected,
      hostEscapeRejected,
      termStdout: termOk.stdout,
      largeDiffLines: largeDiff.lines,
      graphId: demoGraph.id,
    };
  })()`);

  // Close window #1 while background DAG is still executing in wovrad!
  const closed1 = new Promise<void>((resolve) => win1.once("closed", () => resolve()));
  win1.close();
  await closed1;
  ipcClient.close();
  ipcClient = null;

  // Verify wovrad process is still running at OS level
  process.kill(step1.daemonPid, 0);

  // Reconnect & open Window #2: verify same daemon PID, persisted layout/draft/bubbles,
  // AND background DAG finished -> semantic conflict caught -> discard -> merge!
  ipcClient = await connectOrLaunchDaemon(cfg);
  const win2 = createWindow(false);
  await new Promise<void>((resolve) => win2.webContents.once("did-finish-load", () => resolve()));

  const step2 = await win2.webContents.executeJavaScript(`(async () => {
    const ping = await window.wovra.ping();
    const page = await window.wovra.page("main", null, 60);
    const draft = await window.wovra.draft("main");
    const bubbles = await window.wovra.bubbles("main");
    const ov = await window.wovra.m1Overview();

    // Wait for background dual-worker DAG started before window #1 closed
    let g = null;
    for (let i = 0; i < 40; i++) {
      g = await window.wovra.m1GetGraph(${JSON.stringify(step1.graphId)});
      if (g.status === "ready_to_integrate") break;
      await new Promise(r => setTimeout(r, 80));
    }

    // 1. Integrate both -> semantic conflict caught by combo test!
    const integ1 = await window.wovra.m1IntegrateGraph(g.id, true);
    // 2. Discard conflicting worker-lib -> remaining worker merges cleanly!
    await window.wovra.m1DiscardNode(g.id, "worker-lib");
    const integ2 = await window.wovra.m1IntegrateGraph(g.id, true);

    const cancel = await window.wovra.cancel("e2e-cmd-1", "e2e-cancel-1");
    const scrub = await window.wovra.scrub();
    return {
      daemonPid: ping.pid,
      tailCount: page.blocks.length,
      draft,
      bubblesCount: bubbles.length,
      restoredLayoutPreset: ov.layout.preset_id,
      bgGraphStatus: g.status,
      semanticConflictStatus: integ1.outcome.status,
      afterDiscardMergeStatus: integ2.outcome.status,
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
    step1.buddiesCount >= 2 &&
    step1.pluginsCount >= 1 &&
    step1.codexEngine === "codex" &&
    step1.codexSandbox === "workspace-write" &&
    step1.themeFellBack === true &&
    step1.unknownPermRejected === true &&
    step1.unauthMemRejected === true &&
    step1.hostEscapeRejected === true &&
    step1.termStdout === "终端中文输出OK" &&
    step1.largeDiffLines >= 4000 &&
    step2.daemonPid === step1.daemonPid &&
    step2.tailCount === 60 &&
    step2.draft === "关闭窗口后仍保留的中文草稿" &&
    step2.bubblesCount === 1 &&
    step2.restoredLayoutPreset === "code-review" &&
    step2.bgGraphStatus === "ready_to_integrate" &&
    step2.semanticConflictStatus === "semantic_conflict" &&
    step2.afterDiscardMergeStatus === "merged" &&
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
