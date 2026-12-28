import { contextBridge, ipcRenderer } from "electron";
import type { WovraBridge } from "../shared/types";

// Strict preload: exposes only the fixed workbench methods below. Raw sync frames and
// plugin installation are deliberately not reachable from the page.
// Runs with sandbox=true, contextIsolation=true, nodeIntegration=false.

let flushDraft: (() => Promise<void>) | null = null;

ipcRenderer.on("wovra:flushRequest", async (_event, token: string) => {
  let ok = true;
  try {
    await flushDraft?.();
  } catch {
    ok = false;
  }
  await ipcRenderer.invoke("wovra:flushDone", token, ok);
});

const api: WovraBridge = Object.freeze<WovraBridge>({
  // The trusted ping handler returns the daemon's reported role with the existing status fields.
  ping: () => ipcRenderer.invoke("wovra:ping"),
  page: (session, beforeOrd, limit) => ipcRenderer.invoke("wovra:page", session, beforeOrd, limit),
  bubbles: (session) => ipcRenderer.invoke("wovra:bubbles", session),
  draft: (session) => ipcRenderer.invoke("wovra:draft", session),
  saveDraft: (session, text, expectedVersion, supersede) =>
    ipcRenderer.invoke("wovra:saveDraft", session, text, expectedVersion, supersede),
  send: (input) => ipcRenderer.invoke("wovra:send", input),
  followUp: (input) => ipcRenderer.invoke("wovra:followUp", input),
  cancel: (submitCommandId, cancelCommandId) =>
    ipcRenderer.invoke("wovra:cancel", submitCommandId, cancelCommandId),
  scrub: () => ipcRenderer.invoke("wovra:scrub"),
  stats: (session) => ipcRenderer.invoke("wovra:stats", session),

  m1Overview: () => ipcRenderer.invoke("wovra:m1:overview"),
  m1SetTheme: (themeJson) => ipcRenderer.invoke("wovra:m1:setTheme", themeJson),
  m1SetLayout: (layout) => ipcRenderer.invoke("wovra:m1:setLayout", layout),
  m1ProposeMemory: (input) => ipcRenderer.invoke("wovra:m1:proposeMemory", input),
  m1GetProposal: (proposalId) => ipcRenderer.invoke("wovra:m1:getProposal", proposalId),
  m1ApproveProposal: (proposalId, expectedVersion, expectedDigest) =>
    ipcRenderer.invoke("wovra:m1:approveProposal", proposalId, expectedVersion, expectedDigest),
  m1RejectProposal: (proposalId, expectedVersion) =>
    ipcRenderer.invoke("wovra:m1:rejectProposal", proposalId, expectedVersion),
  m1DeleteMemory: (memoryId) => ipcRenderer.invoke("wovra:m1:deleteMemory", memoryId),
  m1QueryMemory: (input) => ipcRenderer.invoke("wovra:m1:queryMemory", input),
  m1ListMemories: (cursor) => ipcRenderer.invoke("wovra:m1:listMemories", cursor),
  m1ListGraphs: (cursor, pendingOnly) =>
    ipcRenderer.invoke("wovra:m1:listGraphs", cursor, pendingOnly),
  m1CreateTask: (input) => ipcRenderer.invoke("wovra:m1:createTask", input),
  m1SetupDemoGraph: (mode) => ipcRenderer.invoke("wovra:m1:setupDemoGraph", mode),
  m1StartGraph: (graphId) => ipcRenderer.invoke("wovra:m1:startGraph", graphId),
  m1GetGraph: (graphId) => ipcRenderer.invoke("wovra:m1:getGraph", graphId),
  m1GetNodeLog: (graphId, nodeId, attemptId, offset, limit) =>
    ipcRenderer.invoke("wovra:m1:getNodeLog", graphId, nodeId, attemptId, offset, limit),
  m1GetDiff: (target, offset, limit) =>
    ipcRenderer.invoke("wovra:m1:getDiff", target, offset, limit),
  m1RetryNode: (graphId, nodeId) => ipcRenderer.invoke("wovra:m1:retryNode", graphId, nodeId),
  m1DiscardNode: (graphId, nodeId) => ipcRenderer.invoke("wovra:m1:discardNode", graphId, nodeId),
  // Forwarded untouched: the main process type-checks approveMerge and the binding.
  m1IntegrateGraph: (graphId, approveMerge, approvalBinding) =>
    ipcRenderer.invoke("wovra:m1:integrateGraph", graphId, approveMerge, approvalBinding),
  m1SampleLargeDiff: (lines) => ipcRenderer.invoke("wovra:m1:sampleLargeDiff", lines),
  m1ExecTerminal: (command) => ipcRenderer.invoke("wovra:m1:execTerminal", command),

  m2HomeStatus: () => ipcRenderer.invoke("wovra:m2:homeStatus"),
  m2HomeStart: (input) => ipcRenderer.invoke("wovra:m2:homeStart", input),
  m2HomeStop: () => ipcRenderer.invoke("wovra:m2:homeStop"),
  m2CreateInvite: (input) => ipcRenderer.invoke("wovra:m2:createInvite", input),
  m2ApprovePairing: (input) => ipcRenderer.invoke("wovra:m2:approvePairing", input),
  m2RejectPairing: (pairingId) => ipcRenderer.invoke("wovra:m2:rejectPairing", pairingId),
  m2RevokeDevice: (deviceId) => ipcRenderer.invoke("wovra:m2:revokeDevice", deviceId),
  m2SetDeviceSessions: (deviceId, sessionAccess) =>
    ipcRenderer.invoke("wovra:m2:setDeviceSessions", deviceId, sessionAccess),
  m2CreateTestApproval: (input) => ipcRenderer.invoke("wovra:m2:createTestApproval", input),
  m2DecideApproval: (input) => ipcRenderer.invoke("wovra:m2:decideApproval", input),

  m3FleetStatus: () => ipcRenderer.invoke("wovra:m3:fleetStatus"),
  m3ListRunners: () => ipcRenderer.invoke("wovra:m3:listRunners"),
  m3SubmitTask: (input) => ipcRenderer.invoke("wovra:m3:submitTask", input),
  m3ListTasks: (session) => ipcRenderer.invoke("wovra:m3:listTasks", session),
  m3MergeTask: (input) => ipcRenderer.invoke("wovra:m3:mergeTask", input),
  m3CreateBackup: (passphrase) => ipcRenderer.invoke("wovra:m3:createBackup", passphrase),
  m3VerifyRestore: (backupPath, passphrase) =>
    ipcRenderer.invoke("wovra:m3:verifyRestore", backupPath, passphrase),
  m3ConfirmIsolation: (oldHomeId, oldHomeEpoch, proof) =>
    ipcRenderer.invoke("wovra:m3:confirmIsolation", oldHomeId, oldHomeEpoch, proof),
  m3RunDrills: (iterationsPerDrill) => ipcRenderer.invoke("wovra:m3:runDrills", iterationsPerDrill),
  m3ListAdapters: () => ipcRenderer.invoke("wovra:m3:listAdapters"),

  updaterGetState: () => ipcRenderer.invoke("wovra:updater:getState"),
  updaterCheck: () => ipcRenderer.invoke("wovra:updater:check"),
  updaterDownload: () => ipcRenderer.invoke("wovra:updater:download"),
  updaterInstall: (options) => ipcRenderer.invoke("wovra:updater:install", options),

  onFlushRequest: (flush) => {
    flushDraft = flush;
    return () => {
      if (flushDraft === flush) flushDraft = null;
    };
  },
});

contextBridge.exposeInMainWorld("wovra", api);
