import { contextBridge, ipcRenderer } from "electron";
import type {
  FollowUpInput,
  LayoutConfig,
  MemoryScope,
  PluginManifest,
  SendInput,
  WovraBridge,
} from "../shared/types";

// Strict preload: exposes ONLY the fixed wovra-client + M1 workbench methods.
// Renderer runs with sandbox=true, contextIsolation=true, nodeIntegration=false.
const api: WovraBridge = Object.freeze({
  ping: () => ipcRenderer.invoke("wovra:ping"),
  page: (session: string, beforeOrd: number | null, limit: number) =>
    ipcRenderer.invoke("wovra:page", session, beforeOrd, limit),
  bubbles: (session: string) => ipcRenderer.invoke("wovra:bubbles", session),
  draft: (session: string) => ipcRenderer.invoke("wovra:draft", session),
  saveDraft: (session: string, text: string | null) =>
    ipcRenderer.invoke("wovra:saveDraft", session, text),
  send: (input: SendInput) => ipcRenderer.invoke("wovra:send", input),
  followUp: (input: FollowUpInput) => ipcRenderer.invoke("wovra:followUp", input),
  cancel: (submitCommandId: string, cancelCommandId: string) =>
    ipcRenderer.invoke("wovra:cancel", submitCommandId, cancelCommandId),
  connected: () => ipcRenderer.invoke("wovra:connected"),
  receive: (frame: Uint8Array, viewportFirstOrd?: number | null) =>
    ipcRenderer.invoke("wovra:receive", frame, viewportFirstOrd ?? null),
  outgoing: (activeSession: string | null, feeds: string[]) =>
    ipcRenderer.invoke("wovra:outgoing", activeSession, feeds),
  setViewport: (session: string, firstVisibleOrd: number | null) =>
    ipcRenderer.invoke("wovra:setViewport", session, firstVisibleOrd),
  scrub: () => ipcRenderer.invoke("wovra:scrub"),
  stats: (session: string) => ipcRenderer.invoke("wovra:stats", session),

  // Fixed M1 workbench methods
  m1Overview: () => ipcRenderer.invoke("wovra:m1:overview"),
  m1SetTheme: (themeJson: string) => ipcRenderer.invoke("wovra:m1:setTheme", themeJson),
  m1SetLayout: (layout: Partial<LayoutConfig>) => ipcRenderer.invoke("wovra:m1:setLayout", layout),
  m1InstallPlugin: (manifest: PluginManifest) =>
    ipcRenderer.invoke("wovra:m1:installPlugin", manifest),
  m1ProposeMemory: (input: {
    id: string;
    scope: MemoryScope;
    title: string;
    content: string;
    source: string;
    proposed_by: string;
    allowed_models?: string[];
  }) => ipcRenderer.invoke("wovra:m1:proposeMemory", input),
  m1ApproveProposal: (proposalId: string, memoryId?: string) =>
    ipcRenderer.invoke("wovra:m1:approveProposal", proposalId, memoryId),
  m1RejectProposal: (proposalId: string) =>
    ipcRenderer.invoke("wovra:m1:rejectProposal", proposalId),
  m1DeleteMemory: (memoryId: string) => ipcRenderer.invoke("wovra:m1:deleteMemory", memoryId),
  m1QueryMemory: (input: {
    caller: Record<string, unknown>;
    scope: MemoryScope;
    keyword?: string;
  }) => ipcRenderer.invoke("wovra:m1:queryMemory", input),
  m1SetupDemoGraph: (
    mode: "semantic_conflict" | "clean_merge" | "codex_live",
    delayMs?: number
  ) => ipcRenderer.invoke("wovra:m1:setupDemoGraph", mode, delayMs ?? 0),
  m1StartGraph: (graphId: string) => ipcRenderer.invoke("wovra:m1:startGraph", graphId),
  m1GetGraph: (graphId: string) => ipcRenderer.invoke("wovra:m1:getGraph", graphId),
  m1DiscardNode: (graphId: string, nodeId: string) =>
    ipcRenderer.invoke("wovra:m1:discardNode", graphId, nodeId),
  m1IntegrateGraph: (graphId: string, approveMerge: boolean) =>
    ipcRenderer.invoke("wovra:m1:integrateGraph", graphId, approveMerge),
  m1SampleLargeDiff: (lines?: number) => ipcRenderer.invoke("wovra:m1:sampleLargeDiff", lines),
  m1ExecTerminal: (command: string) => ipcRenderer.invoke("wovra:m1:execTerminal", command),
});

contextBridge.exposeInMainWorld("wovra", api);
