import { contextBridge, ipcRenderer } from "electron";
import type { V2PushEvent, WovraBridge } from "../shared/types";

// Strict preload: exposes only the fixed workbench methods below. Raw sync frames and
// plugin installation are deliberately not reachable from the page.
// Runs with sandbox=true, contextIsolation=true, nodeIntegration=false.

let flushDraft: (() => Promise<void>) | null = null;
const v2EventListeners = new Set<(ev: V2PushEvent) => void>();

ipcRenderer.on("wovra:v2:event", (_event, payload: V2PushEvent) => {
  for (const fn of v2EventListeners) {
    try {
      fn(payload);
    } catch {
      // Isolate individual renderer listener exceptions.
    }
  }
});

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
  m1ExecTerminal: (command, projectId, sessionId) =>
    ipcRenderer.invoke("wovra:m1:execTerminal", command, projectId, sessionId),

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

  v2PickProjectFolder: () => ipcRenderer.invoke("wovra:v2:pickProjectFolder"),
  v2ListProjects: (includeArchived) => ipcRenderer.invoke("wovra:v2:listProjects", includeArchived),
  v2AddProject: (input) => ipcRenderer.invoke("wovra:v2:addProject", input),
  v2UpdateProject: (input) => ipcRenderer.invoke("wovra:v2:updateProject", input),
  v2RemoveProject: (projectId) => ipcRenderer.invoke("wovra:v2:removeProject", projectId),
  v2ProjectGitStatus: (projectId, sessionId) =>
    ipcRenderer.invoke("wovra:v2:projectGitStatus", projectId, sessionId),

  v2ListSessions: (projectId, includeArchived, sessionIds) =>
    ipcRenderer.invoke("wovra:v2:listSessions", projectId, includeArchived, sessionIds),
  v2CreateSession: (input) => ipcRenderer.invoke("wovra:v2:createSession", input),
  v2UpdateSession: (input) => ipcRenderer.invoke("wovra:v2:updateSession", input),
  v2DeleteSession: (sessionId) => ipcRenderer.invoke("wovra:v2:deleteSession", sessionId),
  v2SwitchRuntime: (input) => ipcRenderer.invoke("wovra:v2:switchRuntime", input),
  v2SessionSwitches: (sessionId, limit, beforeId) =>
    ipcRenderer.invoke("wovra:v2:sessionSwitches", sessionId, limit, beforeId),
  v2GetHandoff: (handoffId) => ipcRenderer.invoke("wovra:v2:getHandoff", handoffId),
  v2ListTurns: (sessionId, limit, beforeOrd) =>
    ipcRenderer.invoke("wovra:v2:listTurns", sessionId, limit, beforeOrd),
  v2CancelTurn: (turnId) => ipcRenderer.invoke("wovra:v2:cancelTurn", turnId),
  v2ListApprovals: (pendingOnly) => ipcRenderer.invoke("wovra:v2:listApprovals", pendingOnly),
  // Forwarded untouched: the main process type-checks the decision and what it is bound to.
  v2GetApproval: (approvalId) => ipcRenderer.invoke("wovra:v2:getApproval", approvalId),
  v2DecideApproval: (decision) => ipcRenderer.invoke("wovra:v2:decideApproval", decision),

  v2ProviderStatusAll: (options) => ipcRenderer.invoke("wovra:v2:providerStatusAll", options),
  v2ProviderLoginStart: (provider, deviceAuth) =>
    ipcRenderer.invoke("wovra:v2:providerLoginStart", provider, deviceAuth),
  v2ProviderLoginOpen: (provider, attemptId) =>
    ipcRenderer.invoke("wovra:v2:providerLoginOpen", provider, attemptId),
  v2ProviderLoginCancel: (provider, attemptId) =>
    ipcRenderer.invoke("wovra:v2:providerLoginCancel", provider, attemptId),
  v2ProviderLogout: (provider) => ipcRenderer.invoke("wovra:v2:providerLogout", provider),
  v2ProviderRefreshQuota: (provider) =>
    ipcRenderer.invoke("wovra:v2:providerRefreshQuota", provider),

  v2CatalogList: () => ipcRenderer.invoke("wovra:v2:catalogList"),
  v2CatalogRefresh: () => ipcRenderer.invoke("wovra:v2:catalogRefresh"),
  v2AliasesList: () => ipcRenderer.invoke("wovra:v2:aliasesList"),
  v2AliasesSet: (input) => ipcRenderer.invoke("wovra:v2:aliasesSet", input),
  v2AliasesDelete: (alias) => ipcRenderer.invoke("wovra:v2:aliasesDelete", alias),
  v2AliasesResolve: (query) => ipcRenderer.invoke("wovra:v2:aliasesResolve", query),

  v2PresenceStatus: () => ipcRenderer.invoke("wovra:v2:presenceStatus"),
  v2PtySpawn: (input) => ipcRenderer.invoke("wovra:v2:ptySpawn", input),
  v2PtyAttach: (ptyId, projectId) => ipcRenderer.invoke("wovra:v2:ptyAttach", ptyId, projectId),
  v2PtyWrite: (ptyId, projectId, dataB64) =>
    ipcRenderer.invoke("wovra:v2:ptyWrite", ptyId, projectId, dataB64),
  v2PtyResize: (ptyId, projectId, cols, rows) =>
    ipcRenderer.invoke("wovra:v2:ptyResize", ptyId, projectId, cols, rows),
  v2PtyKill: (ptyId, projectId) => ipcRenderer.invoke("wovra:v2:ptyKill", ptyId, projectId),
  v2PtyList: () => ipcRenderer.invoke("wovra:v2:ptyList"),

  v2PickImportPath: (kind) => ipcRenderer.invoke("wovra:v2:pickImportPath", kind),
  v2ImportScan: (input) => ipcRenderer.invoke("wovra:v2:importScan", input),
  v2ImportPreview: (input) => ipcRenderer.invoke("wovra:v2:importPreview", input),
  v2ImportExecute: (selections) => ipcRenderer.invoke("wovra:v2:importExecute", selections),
  v2ImportTurns: (sessionId, limit, cursor) =>
    ipcRenderer.invoke("wovra:v2:importTurns", sessionId, limit, cursor),

  v2OnboardingStatus: (options) => ipcRenderer.invoke("wovra:v2:onboardingStatus", options),
  v2OnboardingSignInStart: (input) => ipcRenderer.invoke("wovra:v2:onboardingSignInStart", input),
  v2OnboardingSignInComplete: (input) =>
    ipcRenderer.invoke("wovra:v2:onboardingSignInComplete", input),
  v2OnboardingOpenAuthorizeUrl: (attemptId) =>
    ipcRenderer.invoke("wovra:v2:onboardingOpenAuthorizeUrl", attemptId),
  v2OnboardingSkipLocal: (options) => ipcRenderer.invoke("wovra:v2:onboardingSkipLocal", options),
  v2OnboardingSetHomeMode: (input) => ipcRenderer.invoke("wovra:v2:onboardingSetHomeMode", input),
  v2OnboardingComplete: () => ipcRenderer.invoke("wovra:v2:onboardingComplete"),
  v2OnboardingReset: () => ipcRenderer.invoke("wovra:v2:onboardingReset"),
  v2HomeStatus: () => ipcRenderer.invoke("wovra:v2:homeStatus"),
  v2HomeConfigureRelay: (input) => ipcRenderer.invoke("wovra:v2:homeConfigureRelay", input),
  v2HomePairingPayload: (options) => ipcRenderer.invoke("wovra:v2:homePairingPayload", options),
  v2HomeDevices: (options) => ipcRenderer.invoke("wovra:v2:homeDevices", options),
  v2HomeRevokeDevice: (deviceId, options) =>
    ipcRenderer.invoke("wovra:v2:homeRevokeDevice", deviceId, options),

  v2TeamTemplatesList: (projectId) =>
    ipcRenderer.invoke("wovra:v2:teamTemplatesList", projectId),
  v2TeamTemplatesSave: (input) => ipcRenderer.invoke("wovra:v2:teamTemplatesSave", input),
  v2TeamTemplatesDelete: (templateId, projectId) =>
    ipcRenderer.invoke("wovra:v2:teamTemplatesDelete", templateId, projectId),
  v2TeamPlanParse: (input) => ipcRenderer.invoke("wovra:v2:teamPlanParse", input),
  v2TeamCreate: (input) => ipcRenderer.invoke("wovra:v2:teamCreate", input),
  v2TeamGet: (teamId) => ipcRenderer.invoke("wovra:v2:teamGet", teamId),
  v2TeamList: (options) => ipcRenderer.invoke("wovra:v2:teamList", options),
  v2TeamWorkerMessages: (workerId, options) =>
    ipcRenderer.invoke("wovra:v2:teamWorkerMessages", workerId, options),
  v2TeamWorkerSteer: (workerId, message) =>
    ipcRenderer.invoke("wovra:v2:teamWorkerSteer", workerId, message),
  v2TeamWorkerPause: (workerId, resume) =>
    ipcRenderer.invoke("wovra:v2:teamWorkerPause", workerId, resume),
  v2TeamWorkerDiscard: (workerId, reason) =>
    ipcRenderer.invoke("wovra:v2:teamWorkerDiscard", workerId, reason),
  v2TeamResume: (input) => ipcRenderer.invoke("wovra:v2:teamResume", input),
  v2TeamUserDecision: (input) => ipcRenderer.invoke("wovra:v2:teamUserDecision", input),
  v2TeamIntegrationDiff: (input) => ipcRenderer.invoke("wovra:v2:teamIntegrationDiff", input),
  v2TeamApproveIntegration: (input) =>
    ipcRenderer.invoke("wovra:v2:teamApproveIntegration", input),
  v2TeamCancel: (teamId, reason) => ipcRenderer.invoke("wovra:v2:teamCancel", teamId, reason),

  v2PickAttachments: (sessionId, kind) =>
    ipcRenderer.invoke("wovra:v2:pickAttachments", sessionId, kind),
  v2UploadAttachment: (sessionId, filename, mimeType, dataB64) =>
    ipcRenderer.invoke("wovra:v2:uploadAttachment", sessionId, filename, mimeType, dataB64),
  v2ListAttachments: (sessionId, options) =>
    ipcRenderer.invoke("wovra:v2:listAttachments", sessionId, options),
  v2ReadAttachment: (attachmentId) => ipcRenderer.invoke("wovra:v2:readAttachment", attachmentId),
  v2DeleteAttachment: (attachmentId) =>
    ipcRenderer.invoke("wovra:v2:deleteAttachment", attachmentId),
  v2BindTurnAttachments: (sessionId, turnId, attachmentIds) =>
    ipcRenderer.invoke("wovra:v2:bindTurnAttachments", sessionId, turnId, attachmentIds),
  v2UnbindTurnAttachments: (sessionId, turnId) =>
    ipcRenderer.invoke("wovra:v2:unbindTurnAttachments", sessionId, turnId),

  v2GitWorktreeList: (projectId) => ipcRenderer.invoke("wovra:v2:gitWorktreeList", projectId),
  v2GitWorktreeCreate: (input) => ipcRenderer.invoke("wovra:v2:gitWorktreeCreate", input),
  v2GitWorktreeRemove: (input) => ipcRenderer.invoke("wovra:v2:gitWorktreeRemove", input),
  v2GitWorktreeBindSession: (sessionId, worktreePath) =>
    ipcRenderer.invoke("wovra:v2:gitWorktreeBindSession", sessionId, worktreePath),
  v2GitBranches: (projectId, sessionId) =>
    ipcRenderer.invoke("wovra:v2:gitBranches", projectId, sessionId),
  v2GitCheckout: (input) => ipcRenderer.invoke("wovra:v2:gitCheckout", input),
  v2GitCommit: (input) => ipcRenderer.invoke("wovra:v2:gitCommit", input),
  v2GitPush: (input) => ipcRenderer.invoke("wovra:v2:gitPush", input),
  v2GitPull: (projectId, sessionId) =>
    ipcRenderer.invoke("wovra:v2:gitPull", projectId, sessionId),
  v2GithubStatus: (projectId, sessionId) =>
    ipcRenderer.invoke("wovra:v2:githubStatus", projectId, sessionId),
  v2GithubPrList: (input) => ipcRenderer.invoke("wovra:v2:githubPrList", input),
  v2GithubPrGet: (projectId, number) =>
    ipcRenderer.invoke("wovra:v2:githubPrGet", projectId, number),
  v2GithubPrCreate: (input) => ipcRenderer.invoke("wovra:v2:githubPrCreate", input),
  v2GithubPrMerge: (input) => ipcRenderer.invoke("wovra:v2:githubPrMerge", input),
  v2GithubPrCheckout: (input) => ipcRenderer.invoke("wovra:v2:githubPrCheckout", input),
  v2GithubIssueList: (input) => ipcRenderer.invoke("wovra:v2:githubIssueList", input),
  v2GithubChecks: (input) => ipcRenderer.invoke("wovra:v2:githubChecks", input),
  v2OpenExternalUrl: (url) => ipcRenderer.invoke("wovra:v2:openExternalUrl", url),

  onV2Event: (listener) => {
    v2EventListeners.add(listener);
    return () => {
      v2EventListeners.delete(listener);
    };
  },

  onFlushRequest: (flush) => {
    flushDraft = flush;
    return () => {
      if (flushDraft === flush) flushDraft = null;
    };
  },
});

contextBridge.exposeInMainWorld("wovra", api);
