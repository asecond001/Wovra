import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { BrowserWindow, dialog, ipcMain, shell } from "electron";
import { layoutProblem } from "../shared/layout";
import type {
  DiffChunk,
  DraftSaved,
  GraphDetail,
  M1Overview,
  MemoryScope,
  MemoryScopeInput,
  TextChunk,
  V2Attachment,
  V2AttachmentReadResult,
} from "../shared/types";
import * as contract from "./contract";
import type { DaemonSession } from "./localIpc";
import { checkedLoginUrl } from "./loginPage";
import { OAuthAuthorizeStore, validateOAuthAuthorizeUrl } from "./oauthAuthorize";
import { getSessionInstallKind, withDaemon } from "./session";
import { updater } from "./updater";
import * as v from "./validate";
import { assertTrustedSender, registerFlushHandler } from "./windows";

const MINUTE = 60_000;
const PAGE_SIZE = 50;

/** Fault injection for the E2E run. Empty in normal use; only `e2e.ts` writes to it. */
export const testHooks: {
  overview?: (ov: M1Overview) => M1Overview;
  graph?: (g: GraphDetail) => GraphDetail;
  beforeSaveDraft?: (req: {
    text: string | null;
    expectedVersion: number;
    supersede: string | null;
  }) => Promise<void>;
  afterSaveDraft?: (res: {
    text: string | null;
    expectedVersion: number;
    supersede: string | null;
    saved: DraftSaved;
  }) => Promise<void>;
  beforeSend?: (commandId: string) => Promise<void>;
  /** wovrad has stored the message, the page has not heard of it yet. */
  afterSend?: () => Promise<void>;
  /** Sees how wovrad answered a send. */
  sendFailed?: (commandId: string, error: unknown) => void;
  /** The reply has been read from wovrad, the page has not received it yet. */
  afterQuery?: () => Promise<void>;
  afterList?: () => Promise<void>;
  /** Replaces what wovrad listed, before it is checked. */
  memoryList?: (raw: unknown) => unknown;
  afterProposal?: () => Promise<void>;
  /** Sees what is about to be written to the memories. May fail instead. */
  memoryWrite?: (method: "propose" | "approve" | "delete") => void;
  diffChunk?: (c: DiffChunk) => DiffChunk;
  logChunk?: (c: TextChunk) => TextChunk;
  /** Sees what wovrad found, before the page does. */
  importScan?: (found: unknown) => unknown;
  /** The same of the receipt of an import that was done. May fail instead. */
  importExecute?: (receipt: unknown) => unknown;
  /** Holds the list of conversations back. */
  listSessions?: () => Promise<void>;
  /** The same of a page of imported turns. May fail instead. */
  importTurns?: (page: unknown, cursor: unknown) => unknown;
  sampleDiff?: (s: { lines: number; bytes: number; diff: string }) => {
    lines: number;
    bytes: number;
    diff: string;
  };
  /** Optional override for M2 RPC calls after IPC validation, for simulating phone-side pairing in E2E. */
  m2Call?: (method: string, params: Record<string, unknown>) => Promise<unknown>;
  /** Optional override for M3 RPC calls after IPC validation, for E2E verification. */
  m3Call?: (method: string, params: Record<string, unknown>) => Promise<unknown>;
  /** Gets the checked sign-in address instead of the browser. */
  openLoginPage?: (url: string) => void;
  /** Optional override for `v2.pty.spawn`, e.g. simulating PTY unavailability in fallback E2E. */
  ptySpawn?: (input: unknown) => Promise<unknown>;
} = {};

/** Every channel checks its sender and argument count before the handler sees anything. */
function handle(channel: string, arity: number, fn: (...args: unknown[]) => unknown): void {
  ipcMain.handle(channel, (event, ...args: unknown[]) => {
    assertTrustedSender(event);
    if (args.length > arity) throw new v.InvalidArgError(`${channel} takes ${arity} arguments`);
    return fn(...args);
  });
}

/**
 * On a copy of another Home there is no workbench to import to, and the page has no business with
 * the histories of this computer. wovrad refuses it as well.
 */
function assertLocalHome(s: DaemonSession): void {
  if (s.identity().daemonRoleMode === "paired-remote") {
    throw new Error("ERR_ROLE_MODE_FORBIDDEN: history import is not available in paired-remote mode");
  }
}

function handleWithEvent(
  channel: string,
  arity: number,
  fn: (event: Electron.IpcMainInvokeEvent, ...args: unknown[]) => unknown
): void {
  ipcMain.handle(channel, (event, ...args: unknown[]) => {
    assertTrustedSender(event);
    if (args.length > arity) throw new v.InvalidArgError(`${channel} takes ${arity} arguments`);
    return fn(event, ...args);
  });
}

const oauthAuthorizeStore = new OAuthAuthorizeStore();
const watchedOauthSenders = new Set<number>();

function watchOauthSender(sender: Electron.WebContents): void {
  if (watchedOauthSenders.has(sender.id)) return;
  watchedOauthSenders.add(sender.id);
  sender.once("destroyed", () => {
    watchedOauthSenders.delete(sender.id);
    oauthAuthorizeStore.invalidateWindow(sender.id);
  });
}

/** Completes a scope with the identity the daemon proved, never with page-supplied IDs. */
async function resolveScope(scope: MemoryScopeInput, s: DaemonSession): Promise<MemoryScope> {
  const who = s.identity();
  if (scope.kind === "project") {
    if (scope.project_id === undefined) return { kind: "project", project_id: who.workspaceId };
    // wovrad knows under which name a project's notes are kept; handoffs read the same ones.
    const found = v.record(
      await s.m1.m1Call("v2.project.memory_scope", { project_id: scope.project_id }),
      "memoryScope",
      ["project_id", "memory_project_id"]
    );
    return { kind: "project", project_id: v.id(found.memory_project_id, "memory_project_id") };
  }
  if (scope.kind === "buddy_private") {
    if (!who.localDeviceId) throw new Error("ERR_ROLE_MODE_FORBIDDEN: local M1 memory is unavailable in paired-remote mode");
    return { ...scope, device_id: who.localDeviceId };
  }
  return scope;
}

function page(cursor: unknown): Record<string, unknown> {
  const c = v.cursor(cursor);
  return { limit: PAGE_SIZE, ...(c === null ? {} : { cursor: c }) };
}

export function registerIpcHandlers(): void {
  registerFlushHandler();

  // ---------------------------------------------------------------- M0 replica
  handle("wovra:ping", 0, async () => {
    const info = await withDaemon((s) => s.data.ping());
    return { ...info, installKind: getSessionInstallKind() };
  });
  handle("wovra:page", 3, (session, beforeOrd, limit) => {
    const sid = v.id(session, "session");
    const before =
      beforeOrd === null ? null : v.int(beforeOrd, "beforeOrd", 0, Number.MAX_SAFE_INTEGER);
    const n = v.int(limit, "limit", 1, 200);
    return withDaemon((s) => s.data.page(sid, before, n));
  });
  handle("wovra:bubbles", 1, (session) => {
    const sid = v.id(session, "session");
    return withDaemon((s) => s.data.bubbles(sid));
  });
  handle("wovra:draft", 1, (session) => {
    const sid = v.id(session, "session");
    return withDaemon((s) => s.data.draft(sid));
  });
  handle("wovra:saveDraft", 4, async (session, text, expectedVersion, supersede) => {
    const sid = v.id(session, "session");
    const expected = v.version(expectedVersion, "expectedVersion");
    const replaced = supersede === null ? null : v.id(supersede, "supersede");
    const body = text === null ? null : v.text(text, "draft", v.MAX_DRAFT_BYTES, true);
    await testHooks.beforeSaveDraft?.({ text: body, expectedVersion: expected, supersede: replaced });
    const saved = await withDaemon((s) => s.data.saveDraft(sid, body, expected, replaced));
    await testHooks.afterSaveDraft?.({
      text: body,
      expectedVersion: expected,
      supersede: replaced,
      saved,
    });
    return saved;
  });
  handle("wovra:send", 1, async (input) => {
    const checked = v.sendInput(input);
    await testHooks.beforeSend?.(checked.commandId);
    const bubble = await withDaemon((s) => s.data.send(checked)).catch((err: unknown) => {
      testHooks.sendFailed?.(checked.commandId, err);
      throw err;
    });
    await testHooks.afterSend?.();
    return bubble;
  });
  handle("wovra:followUp", 1, (input) => {
    const checked = v.followUpInput(input);
    return withDaemon((s) => s.data.followUp(checked));
  });
  handle("wovra:cancel", 2, (submitId, cancelId) => {
    const submit = v.id(submitId, "submitCommandId");
    const cancel = v.id(cancelId, "cancelCommandId");
    return withDaemon((s) => s.data.cancel(submit, cancel));
  });
  handle("wovra:scrub", 0, () => withDaemon((s) => s.data.scrub()));
  handle("wovra:stats", 1, (session) => {
    const sid = v.id(session, "session");
    return withDaemon((s) => s.data.stats(sid));
  });

  // -------------------------------------------------------------- M1 workbench
  handle("wovra:m1:overview", 0, async () => {
    const ov = contract.overview(await withDaemon((s) => s.m1.m1Call("m1.overview")));
    return testHooks.overview ? testHooks.overview(ov) : ov;
  });
  handle("wovra:m1:setTheme", 1, (themeJson) => {
    const theme_json = v.text(themeJson, "theme", 64 * 1024);
    return withDaemon((s) => s.m1.m1Call("m1.theme.set", { theme_json }));
  });
  handle("wovra:m1:setLayout", 1, (layout) => {
    const problem = layoutProblem(layout);
    if (problem) throw new v.InvalidArgError(`layout: ${problem}`);
    return withDaemon((s) => s.m1.m1Call("m1.layout.set", layout as Record<string, unknown>));
  });

  handle("wovra:m1:proposeMemory", 1, async (input) => {
    const p = v.memoryProposal(input);
    testHooks.memoryWrite?.("propose");
    return contract.proposal(
      await withDaemon(async (s) =>
        s.m1.m1Call("m1.memory.propose", {
          id: `prop-${randomUUID()}`,
          scope: await resolveScope(p.scope, s),
          title: p.title,
          content: p.content,
          proposed_by: "user",
          ...(p.policy ?? { source: "user_direct", allowed_models: ["codex"] }),
        })
      )
    );
  });
  handle("wovra:m1:getProposal", 1, async (proposalId) => {
    const proposal_id = v.id(proposalId, "proposalId");
    const read = contract.readProposal(
      await withDaemon((s) => s.m1.m1Call("m1.memory.proposal", { proposal_id }))
    );
    await testHooks.afterProposal?.();
    return read;
  });
  handle("wovra:m1:approveProposal", 3, async (proposalId, version, digest) => {
    const params = {
      proposal_id: v.id(proposalId, "proposalId"),
      expected_version: v.version(version, "expectedVersion"),
      expected_digest: v.digest(digest, "expectedDigest"),
    };
    testHooks.memoryWrite?.("approve");
    await withDaemon((s) => s.m1.m1Call("m1.memory.approve", params));
  });
  handle("wovra:m1:rejectProposal", 2, async (proposalId, version) => {
    const params = {
      proposal_id: v.id(proposalId, "proposalId"),
      expected_version: v.version(version, "expectedVersion"),
    };
    await withDaemon((s) => s.m1.m1Call("m1.memory.reject", params));
  });
  handle("wovra:m1:deleteMemory", 1, async (memoryId) => {
    const memory_id = v.id(memoryId, "memoryId");
    testHooks.memoryWrite?.("delete");
    return contract.memoryDelete(
      await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id }))
    );
  });
  handle("wovra:m1:queryMemory", 1, async (input) => {
    const q = v.memoryQuery(input);
    const found = contract.memoryResults(
      await withDaemon(async (s) => {
        const scope = await resolveScope(q.scope, s);
        return s.m1.m1Call("m1.memory.query", {
          scope,
          ...(scope.kind === "project" ? { project_id: scope.project_id } : {}),
          ...(scope.kind === "buddy_private" ? { buddy_id: scope.buddy_id } : {}),
          ...(q.keyword === undefined ? {} : { keyword: q.keyword }),
        });
      })
    );
    await testHooks.afterQuery?.();
    return found;
  });
  handle("wovra:m1:listMemories", 1, async (cursor) => {
    const params = page(cursor);
    const found = contract.memoryPage(
      await withDaemon(async (s) => {
        const raw = await s.m1.m1Call("m1.memory.list", params);
        return testHooks.memoryList ? testHooks.memoryList(raw) : raw;
      })
    );
    await testHooks.afterList?.();
    return found;
  });
  handle("wovra:m1:listGraphs", 2, async (cursor, pendingOnly) => {
    const params = { ...page(cursor), pending_only: v.bool(pendingOnly, "pendingOnly") };
    return contract.graphPage(await withDaemon((s) => s.m1.m1Call("m1.graph.list", params)));
  });

  handle("wovra:m1:createTask", 1, async (input) => {
    const { project_id, engine, budget_usd, ...task } = v.createTask(input);
    // With a project the task runs in its repository, else in the workspace of the daemon.
    const [method, params] =
      project_id === undefined
        ? ["m1.graph.create", { ...task, engine }]
        : ["v2.worker.create", { ...task, project_id, harness: engine, ...(budget_usd === undefined ? {} : { budget_usd }) }];
    return contract.createdGraphId(await withDaemon((s) => s.m1.m1Call(method, params, MINUTE)));
  });
  handle("wovra:m1:setupDemoGraph", 1, async (mode) => {
    const m = v.demoMode(mode);
    return contract.createdGraphId(
      await withDaemon((s) =>
        s.m1.m1Call(
          "m1.demo.setup_dual_worker",
          { mode: m, delay_ms: m === "codex_live" ? 0 : 150 },
          MINUTE
        )
      )
    );
  });
  handle("wovra:m1:startGraph", 1, async (graphId) => {
    const graph_id = v.id(graphId, "graphId");
    await withDaemon((s) => s.m1.m1Call("m1.graph.start", { graph_id }, MINUTE));
  });
  handle("wovra:m1:getGraph", 1, async (graphId) => {
    const graph_id = v.id(graphId, "graphId");
    const g = contract.graphDetail(
      await withDaemon((s) => s.m1.m1Call("m1.graph.get", { graph_id }))
    );
    return testHooks.graph ? testHooks.graph(g) : g;
  });
  handle("wovra:m1:getNodeLog", 5, async (graphId, nodeId, attemptId, offset, limit) => {
    const attempt = attemptId === null ? {} : { attempt_id: v.id(attemptId, "attemptId") };
    const req = {
      graph_id: v.id(graphId, "graphId"),
      node_id: v.id(nodeId, "nodeId"),
      offset: v.int(offset, "offset", 0, Number.MAX_SAFE_INTEGER),
    };
    const params = { ...req, ...attempt, limit: v.int(limit, "limit", 1, 256 * 1024) };
    const chunk = contract.textChunk(
      await withDaemon((s) => s.m1.m1Call("m1.graph.node_log", params)),
      { ...req, ...attempt }
    );
    return testHooks.logChunk ? testHooks.logChunk(chunk) : chunk;
  });
  handle("wovra:m1:getDiff", 3, async (target, offset, limit) => {
    const t = v.diffTarget(target);
    const from = v.int(offset, "offset", 0, Number.MAX_SAFE_INTEGER);
    const params = {
      graph_id: t.graphId,
      ...("candidateId" in t ? { candidate_id: t.candidateId } : { attempt_id: t.attemptId }),
      offset: from,
      limit: v.int(limit, "limit", 1, 256 * 1024),
    };
    const chunk = contract.diffChunk(
      await withDaemon((s) => s.m1.m1Call("m1.graph.diff", params, MINUTE)),
      t,
      from
    );
    return testHooks.diffChunk ? testHooks.diffChunk(chunk) : chunk;
  });
  handle("wovra:m1:retryNode", 2, async (graphId, nodeId) => {
    const params = { graph_id: v.id(graphId, "graphId"), node_id: v.id(nodeId, "nodeId") };
    await withDaemon((s) => s.m1.m1Call("m1.graph.retry_node", params, MINUTE));
  });
  handle("wovra:m1:discardNode", 2, async (graphId, nodeId) => {
    const params = { graph_id: v.id(graphId, "graphId"), node_id: v.id(nodeId, "nodeId") };
    await withDaemon((s) => s.m1.m1Call("m1.graph.discard_node", params, MINUTE));
  });
  handle("wovra:m1:integrateGraph", 3, async (graphId, approveMerge, approval) => {
    const graph_id = v.id(graphId, "graphId");
    const approve_merge = v.bool(approveMerge, "approveMerge");
    if (!approve_merge && approval !== undefined) {
      throw new v.InvalidArgError("approvalBinding is only valid with approveMerge=true");
    }
    const params = approve_merge
      ? { graph_id, approve_merge, approval_binding: v.approvalBinding(approval) }
      : { graph_id, approve_merge };
    const outcome = contract.integration(
      await withDaemon((s) => s.exec.m1Call("m1.graph.integrate", params, 15 * MINUTE))
    );
    if (!outcome) throw new Error("ERR_CONTRACT: wovrad returned no integration outcome");
    return outcome;
  });

  handle("wovra:m1:sampleLargeDiff", 1, async (lines) => {
    const params = lines === undefined ? {} : { lines: v.int(lines, "lines", 1, 20_000) };
    const res = (await withDaemon((s) =>
      s.m1.m1Call("m1.diff.sample_large", params)
    )) as { lines: number; bytes: number; diff: string };
    return testHooks.sampleDiff ? testHooks.sampleDiff(res) : res;
  });
  handle("wovra:m1:execTerminal", 3, (command, projectId, sessionId) => {
    const params: Record<string, unknown> = { command: v.terminalCommand(command) };
    if (projectId === undefined || projectId === null) {
      if (sessionId !== undefined && sessionId !== null) {
        throw new v.InvalidArgError("sessionId requires projectId");
      }
      return withDaemon((s) => s.exec.m1Call("m1.terminal.exec", params, 2 * MINUTE));
    }
    params.project_id = v.id(projectId, "projectId");
    if (sessionId !== undefined && sessionId !== null) {
      params.session_id = v.id(sessionId, "sessionId");
    }
    return withDaemon((s) => s.exec.m1Call("v2.terminal.exec", params, 2 * MINUTE));
  });

  // -------------------------------------------------------------- M2 mobile follow-up
  const callM2 = (method: string, params: Record<string, unknown> = {}) =>
    testHooks.m2Call
      ? testHooks.m2Call(method, params)
      : withDaemon((s) => s.m1.m1Call(method, params));

  handle("wovra:m2:homeStatus", 0, async () =>
    contract.m2HomeStatus(await callM2("m2.home.status"))
  );
  handle("wovra:m2:homeStart", 1, async (input) => {
    const params = { ...v.m2HomeStart(input) };
    return contract.m2HomeStatus(await callM2("m2.home.start", params));
  });
  handle("wovra:m2:homeStop", 0, async () => contract.m2HomeStatus(await callM2("m2.home.stop")));
  handle("wovra:m2:createInvite", 1, async (input) => {
    const params = { ...v.m2CreateInvite(input) };
    return contract.m2PairingInvite(await callM2("m2.pairing.create_invite", params));
  });
  handle("wovra:m2:approvePairing", 1, async (input) => {
    const params = { ...v.m2ApprovePairing(input) };
    return contract.m2PairingApprove(await callM2("m2.pairing.approve", params));
  });
  handle("wovra:m2:rejectPairing", 1, async (pairingId) => {
    const pairing_id = v.id(pairingId, "pairingId");
    await callM2("m2.pairing.reject", { pairing_id });
  });
  handle("wovra:m2:revokeDevice", 1, async (deviceId) => {
    const device_id = v.id(deviceId, "deviceId");
    return contract.m2DeviceRevoke(await callM2("m2.device.revoke", { device_id }));
  });
  handle("wovra:m2:setDeviceSessions", 2, async (deviceId, sessionAccess) => {
    const params = {
      device_id: v.id(deviceId, "deviceId"),
      session_access: v.m2SessionAccess(sessionAccess, "sessionAccess"),
    };
    return contract.m2SetSessions(await callM2("m2.device.set_sessions", params));
  });
  handle("wovra:m2:createTestApproval", 1, async (input) => {
    const params = { ...v.m2CreateTestApproval(input) };
    return contract.m2PendingApproval(await callM2("m2.approval.create_test", params));
  });
  handle("wovra:m2:decideApproval", 1, async (input) => {
    const params = { ...v.m2DecideApproval(input) };
    return contract.m2DecideApproval(await callM2("m2.approval.decide", params));
  });

  // -------------------------------------------------------------- M3 multi-machine fleet & backup
  const callM3 = (
    method: string,
    params: Record<string, unknown> = {},
    longRunning = false
  ) =>
    testHooks.m3Call
      ? testHooks.m3Call(method, params)
      : withDaemon((s) =>
          longRunning ? s.exec.m1Call(method, params, 2 * MINUTE) : s.m1.m1Call(method, params)
        );

  /** Scrubs any occurrence of a backup passphrase before an error leaves the main process. */
  const redactPassphrase = (err: unknown, secret: string): Error => {
    const raw = String((err as Error)?.message ?? err);
    const cleaned = secret.length > 0 ? raw.split(secret).join("[REDACTED]") : raw;
    return new Error(cleaned);
  };

  handle("wovra:m3:fleetStatus", 0, async () =>
    contract.m3FleetStatus(await callM3("m3.fleet.status"))
  );
  handle("wovra:m3:listRunners", 0, async () =>
    contract.m3RunnerList(await callM3("m3.runner.list"))
  );
  handle("wovra:m3:submitTask", 1, async (input) => {
    const params = { ...v.m3TaskSubmit(input) };
    return contract.m3TaskSubmit(await callM3("m3.task.submit", params));
  });
  handle("wovra:m3:listTasks", 1, async (session) => {
    const params = session === undefined ? {} : { session: v.id(session, "session") };
    return contract.m3TaskList(await callM3("m3.task.list", params));
  });
  handle("wovra:m3:mergeTask", 1, async (input) => {
    const params = { ...v.m3TaskMerge(input) };
    return contract.m3TaskMerge(await callM3("m3.task.merge", params, true));
  });
  handle("wovra:m3:createBackup", 1, async (passphrase) => {
    const secret = v.m3Passphrase(passphrase);
    try {
      return contract.m3BackupInfo(
        await callM3("m3.backup.create", { passphrase: secret }, true)
      );
    } catch (err) {
      throw redactPassphrase(err, secret);
    }
  });
  handle("wovra:m3:verifyRestore", 2, async (backupPath, passphrase) => {
    const backup_path = v.m3BackupPath(backupPath, "backupPath");
    const secret = v.m3Passphrase(passphrase);
    try {
      return contract.m3RestoreVerify(
        await callM3("m3.backup.verify_restore", { backup_path, passphrase: secret }, true)
      );
    } catch (err) {
      throw redactPassphrase(err, secret);
    }
  });
  handle("wovra:m3:confirmIsolation", 3, async (oldHomeId, oldHomeEpoch, proof) => {
    const params = v.m3ConfirmIsolation(oldHomeId, oldHomeEpoch, proof);
    return contract.m3ConfirmIsolation(await callM3("m3.home.confirm_isolation", params));
  });
  handle("wovra:m3:runDrills", 1, async (iterationsPerDrill) => {
    const iter = v.m3DrillsIterations(iterationsPerDrill);
    const params = iter === undefined ? {} : { iterations_per_drill: iter };
    return contract.m3DrillsSummary(await callM3("m3.drills.run", params, true));
  });
  handle("wovra:m3:listAdapters", 0, async () =>
    contract.m3AdaptersList(await callM3("m3.adapters.list"))
  );

  // -------------------------------------------------------------- In-app auto-updater
  handle("wovra:updater:getState", 0, async () => updater.getState());
  handle("wovra:updater:check", 0, async () => updater.checkForUpdates());
  handle("wovra:updater:download", 0, async () => updater.downloadUpdate());
  handle("wovra:updater:install", 1, async (options) =>
    updater.installUpdate(v.updaterInstallOptions(options))
  );

  // -------------------------------------------------------------- WovraBridgeV2 (v0.2.0)
  const callV2 = (method: string, params: Record<string, unknown> = {}, timeoutMs = MINUTE) =>
    withDaemon((s) => s.m1.m1Call(method, params, timeoutMs));

  /** All of a list that may be larger than one answer: a page goes on after the last ID. */
  const listPaged = (list: "projects" | "sessions", method: string, params: Record<string, unknown>) =>
    withDaemon(async (s) => {
      const all: unknown[] = [];
      let after: string | undefined;
      do {
        const part = v.v2ListPage(
          await s.m1.m1Call(method, { ...params, paged: true, ...(after === undefined ? {} : { after }) }, MINUTE),
          list,
          after
        );
        for (const item of part.items) all.push(item);
        after = part.after;
      } while (after !== undefined);
      return { [list]: all };
    });

  handle("wovra:v2:pickProjectFolder", 0, async () => {
    const win = BrowserWindow.getFocusedWindow() ?? BrowserWindow.getAllWindows()[0];
    const res = await dialog.showOpenDialog(win, {
      title: "选择项目目录",
      properties: ["openDirectory"],
    });
    return { path: res.canceled ? null : (res.filePaths[0] ?? null) };
  });

  handle("wovra:v2:listProjects", 1, (includeArchived) => {
    const inc = includeArchived === undefined ? false : v.bool(includeArchived, "includeArchived");
    return listPaged("projects", "v2.project.list", { include_archived: inc });
  });
  handle("wovra:v2:addProject", 1, (input) =>
    callV2("v2.project.add", { ...v.v2AddProject(input) })
  );
  handle("wovra:v2:updateProject", 1, (input) =>
    callV2("v2.project.update", { ...v.v2UpdateProject(input) })
  );
  handle("wovra:v2:removeProject", 1, (projectId) =>
    callV2("v2.project.remove", { project_id: v.id(projectId, "projectId") })
  );
  handle("wovra:v2:projectGitStatus", 2, (projectId, sessionId) => {
    const params: Record<string, unknown> = { project_id: v.id(projectId, "projectId") };
    if (sessionId !== undefined && sessionId !== null) {
      params.session_id = v.id(sessionId, "sessionId");
    }
    return callV2("v2.project.git_status", params);
  });

  handle("wovra:v2:listSessions", 3, async (projectId, includeArchived, sessionIds) => {
    await testHooks.listSessions?.();
    const params: Record<string, unknown> = {};
    if (projectId !== undefined && projectId !== null) {
      params.project_id = v.id(projectId, "projectId");
    }
    if (includeArchived !== undefined) {
      params.include_archived = v.bool(includeArchived, "includeArchived");
    }
    if (sessionIds !== undefined) params.session_ids = v.v2SessionIds(sessionIds);
    return listPaged("sessions", "v2.session.list", params);
  });
  handle("wovra:v2:createSession", 1, (input) =>
    callV2("v2.session.create", { ...v.v2CreateSession(input) })
  );
  handle("wovra:v2:updateSession", 1, (input) =>
    callV2("v2.session.update", { ...v.v2UpdateSession(input) })
  );
  handle("wovra:v2:deleteSession", 1, (sessionId) =>
    callV2("v2.session.delete", { session_id: v.id(sessionId, "sessionId") })
  );
  handle("wovra:v2:switchRuntime", 1, (input) =>
    callV2("v2.session.switch_runtime", { ...v.v2SwitchRuntime(input) })
  );
  handle("wovra:v2:sessionSwitches", 3, (sessionId, limit, beforeId) => {
    const sid = v.id(sessionId, "sessionId");
    const params: Record<string, unknown> = { session_id: sid };
    if (limit !== undefined) params.limit = v.int(limit, "limit", 1, 200);
    if (beforeId !== undefined) {
      params.before_id = v.int(beforeId, "beforeId", 1, Number.MAX_SAFE_INTEGER);
    }
    return callV2("v2.session.switches", params);
  });
  handle("wovra:v2:getHandoff", 1, (handoffId) =>
    callV2("v2.handoff.get", { handoff_id: v.id(handoffId, "handoffId") })
  );
  handle("wovra:v2:listTurns", 3, (sessionId, limit, beforeOrd) =>
    callV2("v2.turn.list", {
      session_id: v.id(sessionId, "sessionId"),
      ...(limit === undefined ? {} : { limit: v.int(limit, "limit", 1, 200) }),
      ...(beforeOrd === undefined
        ? {}
        : { before_ord: v.int(beforeOrd, "beforeOrd", 1, Number.MAX_SAFE_INTEGER) }),
    })
  );
  handle("wovra:v2:cancelTurn", 1, (turnId) =>
    callV2("v2.turn.cancel", { turn_id: v.id(turnId, "turnId") })
  );

  handle("wovra:v2:listApprovals", 1, (pendingOnly) =>
    callV2("v2.approval.list", { pending_only: v.bool(pendingOnly, "pendingOnly") })
  );
  handle("wovra:v2:getApproval", 1, (approvalId) =>
    callV2("v2.approval.get", { approval_id: v.id(approvalId, "approvalId") })
  );
  handle("wovra:v2:decideApproval", 1, (decision) =>
    callV2("v2.approval.decide", { ...v.v2ApprovalDecision(decision) })
  );

  handle("wovra:v2:providerStatusAll", 1, (options) => {
    const params: Record<string, unknown> = {};
    if (options !== undefined) {
      const o = v.record(options, "providerStatusOptions", [], ["refresh", "include_quota"]);
      if (o.refresh !== undefined) params.refresh = v.bool(o.refresh, "refresh");
      if (o.include_quota !== undefined) params.include_quota = v.bool(o.include_quota, "include_quota");
    }
    return callV2("v2.provider.status_all", params);
  });
  handle("wovra:v2:providerLoginStart", 2, (provider, deviceAuth) =>
    callV2("v2.provider.login_start", {
      provider: v.v2Provider(provider),
      device_auth: deviceAuth === undefined ? false : v.bool(deviceAuth, "deviceAuth"),
    })
  );
  handle("wovra:v2:providerLoginOpen", 2, async (provider, attemptId) => {
    const who = v.v2Provider(provider);
    const attempt_id = v.id(attemptId, "attemptId");
    const page = v.record(
      await callV2("v2.provider.login_page", { provider: who, attempt_id }),
      "loginPage",
      ["provider", "attempt_id"],
      ["url", "user_code"]
    );
    const user_code = typeof page.user_code === "string" ? page.user_code : null;
    if (page.url === null || page.url === undefined) return { opened: false, user_code };
    // The address holds the state of the sign-in. It goes to the browser and nowhere else.
    const url = checkedLoginUrl(who, page.url);
    if (testHooks.openLoginPage) testHooks.openLoginPage(url);
    else await shell.openExternal(url);
    return { opened: true, user_code };
  });
  handle("wovra:v2:providerLoginCancel", 2, (provider, attemptId) =>
    callV2("v2.provider.login_cancel", {
      provider: v.v2Provider(provider),
      ...(attemptId === undefined ? {} : { attempt_id: v.id(attemptId, "attemptId") }),
    })
  );
  handle("wovra:v2:providerLogout", 1, (provider) =>
    callV2("v2.provider.logout", { provider: v.v2Provider(provider) })
  );
  handle("wovra:v2:providerRefreshQuota", 1, (provider) =>
    callV2(
      "v2.provider.refresh_quota",
      provider === undefined ? {} : { provider: v.v2Provider(provider) }
    )
  );

  handle("wovra:v2:catalogList", 0, () => callV2("v2.catalog.list"));
  handle("wovra:v2:catalogRefresh", 0, () => callV2("v2.catalog.refresh"));
  handle("wovra:v2:aliasesList", 0, () => callV2("v2.aliases.list"));
  handle("wovra:v2:aliasesSet", 1, (input) =>
    callV2("v2.aliases.set", { ...v.v2SetAlias(input) })
  );
  handle("wovra:v2:aliasesDelete", 1, (alias) =>
    callV2("v2.aliases.delete", { alias: v.v2AliasName(alias) })
  );
  handle("wovra:v2:aliasesResolve", 1, (query) =>
    callV2("v2.aliases.resolve", { query: v.text(query, "query", 160) })
  );

  handle("wovra:v2:presenceStatus", 0, () => callV2("v2.presence.status"));
  handle("wovra:v2:ptySpawn", 1, async (input) => {
    const validated = v.v2PtySpawn(input);
    if (testHooks.ptySpawn) return testHooks.ptySpawn(validated);
    return withDaemon((s) => s.exec.m1Call("v2.pty.spawn", validated, MINUTE));
  });
  handle("wovra:v2:ptyAttach", 2, (ptyId, projectId) =>
    withDaemon((s) =>
      s.exec.m1Call("v2.pty.attach", {
        pty_id: v.id(ptyId, "ptyId"),
        project_id: v.id(projectId, "projectId"),
      })
    )
  );
  handle("wovra:v2:ptyWrite", 3, (ptyId, projectId, dataB64) =>
    withDaemon((s) =>
      s.exec.m1Call("v2.pty.write", {
        pty_id: v.id(ptyId, "ptyId"),
        project_id: v.id(projectId, "projectId"),
        data_b64: v.text(dataB64, "dataB64", 512 * 1024),
      })
    )
  );
  handle("wovra:v2:ptyResize", 4, (ptyId, projectId, cols, rows) =>
    withDaemon((s) =>
      s.exec.m1Call("v2.pty.resize", {
        pty_id: v.id(ptyId, "ptyId"),
        project_id: v.id(projectId, "projectId"),
        cols: v.int(cols, "cols", 20, 400),
        rows: v.int(rows, "rows", 5, 200),
      })
    )
  );
  handle("wovra:v2:ptyKill", 2, (ptyId, projectId) =>
    withDaemon((s) =>
      s.exec.m1Call("v2.pty.kill", {
        pty_id: v.id(ptyId, "ptyId"),
        project_id: v.id(projectId, "projectId"),
      })
    )
  );
  handle("wovra:v2:ptyList", 0, () => withDaemon((s) => s.exec.m1Call("v2.pty.list")));

  // -------------------------------------------------------------- History import (Phase 5)
  handle("wovra:v2:pickImportPath", 1, async (kind) => {
    const what = v.v2ImportPathKind(kind);
    await withDaemon(async (s) => assertLocalHome(s));
    const win = BrowserWindow.getFocusedWindow() ?? BrowserWindow.getAllWindows()[0];
    const res = await dialog.showOpenDialog(win, {
      title: what === "file" ? "选择导出的历史文件" : "选择历史记录所在的目录",
      // The usual places all begin with a dot.
      properties: [what === "file" ? "openFile" : "openDirectory", "showHiddenFiles"],
    });
    return { path: res.canceled ? null : (res.filePaths[0] ?? null) };
  });
  // Whole histories are read, which may take minutes: never on the connection others poll on.
  const callImport = (method: string, params: Record<string, unknown>) =>
    withDaemon(async (s) => {
      assertLocalHome(s);
      return s.exec.m1Call(method, params, 15 * MINUTE);
    });
  handle("wovra:v2:importScan", 1, async (input) => {
    const found = await callImport("v2.import.scan", { ...v.v2ImportScan(input) });
    return testHooks.importScan?.(found) ?? found;
  });
  handle("wovra:v2:importPreview", 1, (input) =>
    callImport("v2.import.preview", { ...v.v2ImportPreview(input) })
  );
  handle("wovra:v2:importExecute", 1, async (selections) => {
    const receipt = await callImport("v2.import.execute", { selections: v.v2ImportSelections(selections) });
    return testHooks.importExecute?.(receipt) ?? receipt;
  });
  handle("wovra:v2:importTurns", 3, (sessionId, limit, cursor) =>
    withDaemon(async (s) => {
      const params = {
        session_id: v.id(sessionId, "sessionId"),
        backwards: true,
        ...(limit === undefined ? {} : { limit: v.int(limit, "limit", 1, 200) }),
        ...(cursor === undefined ? {} : v.v2ImportCursor(cursor)),
      };
      assertLocalHome(s);
      const page = await s.m1.m1Call("v2.import.turns", params, MINUTE);
      return testHooks.importTurns ? testHooks.importTurns(page, cursor) : page;
    })
  );

  // -------------------------------------------------------------- Phase 4: Onboarding & Home Relay
  handle("wovra:v2:onboardingStatus", 1, (options) =>
    callV2("v2.onboarding.status", v.v2OnboardingStatusArgs(options))
  );
  handleWithEvent("wovra:v2:onboardingSignInStart", 1, async (event, input) => {
    const checked = v.v2OnboardingSignInStart(input);
    // Reserve monotonic token before awaiting daemon so reset/skip/re-start/destroy invalidates late records.
    const startToken = oauthAuthorizeStore.beginStart();
    watchOauthSender(event.sender);
    const res = (await callV2("v2.onboarding.sign_in_start", { ...checked })) as {
      attempt_id?: string;
      method?: string;
      authorize_url?: string;
      expires_at_ms?: number;
    };
    if (
      res &&
      res.method === "oauth" &&
      typeof res.attempt_id === "string" &&
      typeof res.authorize_url === "string" &&
      typeof res.expires_at_ms === "number"
    ) {
      let expectedServiceUrl =
        checked.service?.kind === "http" ? checked.service.url : undefined;
      let allowLoopback =
        checked.service?.kind === "http" ? Boolean(checked.service.allow_insecure_loopback) : false;
      if (!expectedServiceUrl) {
        const status = (await callV2("v2.onboarding.status", { include_probes: false })) as {
          sign_in?: { attempt_id?: string } | null;
          account_service?: {
            service?: { kind?: string; url?: string; allow_insecure_loopback?: boolean } | null;
          };
        };
        if (status?.sign_in?.attempt_id && status.sign_in.attempt_id !== res.attempt_id) {
          return res;
        }
        const svc = status?.account_service?.service;
        if (svc?.kind === "http" && typeof svc.url === "string") {
          expectedServiceUrl = svc.url;
          allowLoopback = Boolean(svc.allow_insecure_loopback);
        }
      }
      if (!expectedServiceUrl) {
        throw new v.InvalidArgError(
          "ERR_AUTH_URL_INVALID: cannot verify OAuth authorize_url without an HTTP account service"
        );
      }
      const verifiedUrl = validateOAuthAuthorizeUrl({
        rawUrl: res.authorize_url,
        expectedServiceUrl,
        allowInsecureLoopback: allowLoopback,
      });
      if (!event.sender.isDestroyed()) {
        oauthAuthorizeStore.record(
          event.sender.id,
          {
            attemptId: res.attempt_id,
            authorizeUrl: verifiedUrl,
            expiresAtMs: res.expires_at_ms,
          },
          startToken
        );
      }
    }
    return res;
  });
  handle("wovra:v2:onboardingSignInComplete", 1, async (input) => {
    oauthAuthorizeStore.invalidateAll();
    return callV2("v2.onboarding.sign_in_complete", { ...v.v2OnboardingSignInComplete(input) });
  });
  handleWithEvent("wovra:v2:onboardingOpenAuthorizeUrl", 1, async (event, rawAttemptId) => {
    const attemptId = v.v2AuthorizeAttemptId(rawAttemptId);
    const verifiedUrl = oauthAuthorizeStore.consume(event.sender.id, attemptId);
    if (testHooks.openLoginPage) testHooks.openLoginPage(verifiedUrl);
    else await shell.openExternal(verifiedUrl);
    return { opened: true };
  });
  handle("wovra:v2:onboardingSkipLocal", 1, async (options) => {
    oauthAuthorizeStore.invalidateAll();
    return callV2("v2.onboarding.skip_local", v.v2OnboardingSkipLocal(options));
  });
  handle("wovra:v2:onboardingSetHomeMode", 1, (input) =>
    callV2("v2.onboarding.set_home_mode", { ...v.v2OnboardingSetHomeMode(input) })
  );
  handle("wovra:v2:onboardingComplete", 0, () => callV2("v2.onboarding.complete", {}));
  handle("wovra:v2:onboardingReset", 0, async () => {
    oauthAuthorizeStore.invalidateAll();
    return callV2("v2.onboarding.reset", {});
  });

  handle("wovra:v2:homeStatus", 0, () => callV2("v2.home.status", {}));
  handle("wovra:v2:homeConfigureRelay", 1, (input) =>
    callV2("v2.home.configure_relay", { ...v.v2HomeConfigureRelay(input) })
  );
  handle("wovra:v2:homePairingPayload", 1, (options) =>
    callV2("v2.home.pairing_payload", v.v2HomePairingPayloadArgs(options))
  );
  handle("wovra:v2:homeDevices", 1, (options) =>
    callV2("v2.home.devices", v.v2HomeDevicesArgs(options))
  );
  handle("wovra:v2:homeRevokeDevice", 2, (deviceId, options) =>
    callV2("v2.home.revoke_device", {
      device_id: v.id(deviceId, "deviceId"),
      ...v.v2HomeRevokeDeviceOptions(options),
    })
  );

  // -------------------------------------------------------------- Phase 6: Multi-Agent Teams
  const callTeam = (method: string, params: Record<string, unknown> = {}, timeoutMs = 2 * MINUTE) =>
    withDaemon(async (s) => {
      if (s.identity().daemonRoleMode === "paired-remote") {
        throw new Error(
          `ERR_ROLE_MODE_FORBIDDEN: ${method} is not available in paired-remote mode`
        );
      }
      return s.m1.m1Call(method, params, timeoutMs);
    });

  handle("wovra:v2:teamTemplatesList", 1, (projectId) =>
    callTeam("v2.team.templates.list", v.v2TeamTemplatesListArgs(projectId))
  );
  handle("wovra:v2:teamTemplatesSave", 1, (input) =>
    callTeam("v2.team.templates.save", { ...v.v2TeamTemplateSave(input) })
  );
  handle("wovra:v2:teamTemplatesDelete", 2, (templateId, projectId) =>
    callTeam("v2.team.templates.delete", {
      template_id: v.id(templateId, "templateId"),
      project_id: v.id(projectId, "projectId"),
    })
  );
  handle("wovra:v2:teamPlanParse", 1, (input) =>
    callTeam("v2.team.plan.parse", { ...v.v2TeamPlanParse(input) })
  );
  handle("wovra:v2:teamCreate", 1, (input) =>
    callTeam("v2.team.create", { ...v.v2TeamCreate(input) })
  );
  handle("wovra:v2:teamGet", 1, (teamId) =>
    callTeam("v2.team.get", { team_id: v.id(teamId, "teamId") })
  );
  handle("wovra:v2:teamList", 1, (options) =>
    callTeam("v2.team.list", v.v2TeamListArgs(options))
  );
  handle("wovra:v2:teamWorkerMessages", 2, (workerId, options) =>
    callTeam("v2.team.worker.messages", {
      worker_id: v.id(workerId, "workerId"),
      ...v.v2TeamWorkerMessagesOptions(options),
    })
  );
  handle("wovra:v2:teamWorkerSteer", 2, (workerId, message) =>
    callTeam("v2.team.worker.steer", {
      worker_id: v.id(workerId, "workerId"),
      message: v.text(message, "message", 8000),
    })
  );
  handle("wovra:v2:teamWorkerPause", 2, (workerId, resume) =>
    callTeam("v2.team.worker.pause", {
      worker_id: v.id(workerId, "workerId"),
      resume: resume === undefined ? false : v.bool(resume, "resume"),
    })
  );
  handle("wovra:v2:teamWorkerDiscard", 2, (workerId, reason) =>
    callTeam("v2.team.worker.discard", {
      worker_id: v.id(workerId, "workerId"),
      ...(reason === undefined ? {} : { reason: v.text(reason, "reason", 1000, true) }),
    })
  );
  handle("wovra:v2:teamResume", 1, (input) =>
    callTeam("v2.team.resume", { ...v.v2TeamResume(input) })
  );
  handle("wovra:v2:teamUserDecision", 1, (input) =>
    callTeam("v2.team.user_decision", { ...v.v2TeamUserDecision(input) })
  );
  handle("wovra:v2:teamIntegrationDiff", 1, (input) =>
    callTeam("v2.team.integration.diff", { ...v.v2TeamIntegrationDiff(input) }, 3 * MINUTE)
  );
  handle("wovra:v2:teamApproveIntegration", 1, (input) =>
    callTeam("v2.team.approve_integration", { ...v.v2TeamApproveIntegration(input) }, 3 * MINUTE)
  );
  handle("wovra:v2:teamCancel", 2, (teamId, reason) =>
    callTeam("v2.team.cancel", {
      team_id: v.id(teamId, "teamId"),
      ...(reason === undefined ? {} : { reason: v.text(reason, "reason", 1000, true) }),
    })
  );

  // -------------------------------------------------------------- File & Picture Attachments (Feature 3)
  const DIRECT_UPLOAD_LIMIT = Math.floor(1.5 * 1024 * 1024);
  const DEFAULT_CHUNK_SIZE = 1024 * 1024;

  const callAttachment = (
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = 2 * MINUTE
  ) =>
    withDaemon(async (s) => {
      if (s.identity().daemonRoleMode === "paired-remote") {
        throw new Error(
          `ERR_ROLE_MODE_FORBIDDEN: ${method} is not available in paired-remote mode`
        );
      }
      return s.m1.m1Call(method, params, timeoutMs);
    });

  const callAttachmentExec = (
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = 2 * MINUTE
  ) =>
    withDaemon(async (s) => {
      if (s.identity().daemonRoleMode === "paired-remote") {
        throw new Error(
          `ERR_ROLE_MODE_FORBIDDEN: ${method} is not available in paired-remote mode`
        );
      }
      return s.exec.m1Call(method, params, timeoutMs);
    });

  async function uploadBufferToDaemon(
    sessionId: string,
    filename: string,
    mimeType: string | null,
    buf: Buffer
  ): Promise<V2Attachment> {
    if (buf.length === 0) {
      throw new v.InvalidArgError("ERR_ATTACHMENT_EMPTY: file is empty");
    }
    if (buf.length > v.MAX_ATTACHMENT_BYTES) {
      throw new v.InvalidArgError(
        `ERR_ATTACHMENT_TOO_LARGE: file exceeds ${v.MAX_ATTACHMENT_BYTES} bytes`
      );
    }
    if (buf.length <= DIRECT_UPLOAD_LIMIT) {
      const res = (await callAttachment("v2.attachment.upload", {
        session_id: sessionId,
        filename,
        ...(mimeType ? { mime_type: mimeType } : {}),
        data_b64: buf.toString("base64"),
      })) as { attachment: V2Attachment };
      return res.attachment;
    }
    const sha256 = createHash("sha256").update(buf).digest("hex");
    const begin = (await callAttachmentExec("v2.attachment.upload_begin", {
      session_id: sessionId,
      filename,
      ...(mimeType ? { mime_type: mimeType } : {}),
      total_bytes: buf.length,
    })) as { upload_id: string; chunk_size: number };
    const chunkSize = Math.min(begin.chunk_size || DEFAULT_CHUNK_SIZE, DEFAULT_CHUNK_SIZE);
    for (let offset = 0; offset < buf.length; offset += chunkSize) {
      const slice = buf.subarray(offset, Math.min(offset + chunkSize, buf.length));
      await callAttachmentExec("v2.attachment.upload_chunk", {
        upload_id: begin.upload_id,
        offset,
        data_b64: slice.toString("base64"),
      });
    }
    const finished = (await callAttachmentExec("v2.attachment.upload_finish", {
      upload_id: begin.upload_id,
      expected_sha256: sha256,
    })) as { attachment: V2Attachment };
    return finished.attachment;
  }

  handle("wovra:v2:pickAttachments", 2, async (sessionId, kindArg) => {
    const sid = v.id(sessionId, "sessionId");
    const kind = v.v2AttachmentKind(kindArg);
    const existing = (await callAttachment("v2.attachment.list", {
      session_id: sid,
      staged_only: true,
    })) as { attachments: V2Attachment[] };
    let remaining = Math.max(0, v.MAX_ATTACHMENTS_PER_TURN - (existing.attachments?.length ?? 0));
    if (remaining === 0) {
      return {
        attachments: [],
        errors: [`每条消息最多添加 ${v.MAX_ATTACHMENTS_PER_TURN} 个附件`],
      };
    }
    const win = BrowserWindow.getFocusedWindow() ?? BrowserWindow.getAllWindows()[0];
    const filters =
      kind === "image"
        ? [{ name: "图片", extensions: ["png", "jpg", "jpeg", "gif", "webp"] }]
        : undefined;
    const res = await dialog.showOpenDialog(win, {
      title: kind === "image" ? "选择图片" : "选择文件",
      properties: ["openFile", "multiSelections"],
      ...(filters ? { filters } : {}),
    });
    if (res.canceled || res.filePaths.length === 0) {
      return { attachments: [], errors: [] };
    }
    const attachments: V2Attachment[] = [];
    const errors: string[] = [];
    for (const filePath of res.filePaths) {
      if (remaining <= 0) {
        errors.push(`每条消息最多添加 ${v.MAX_ATTACHMENTS_PER_TURN} 个附件`);
        break;
      }
      const base = path.basename(filePath);
      try {
        const filename = v.v2AttachmentFilename(base);
        const stat = await fs.stat(filePath);
        if (!stat.isFile()) {
          errors.push(`${filename} 不是普通文件`);
          continue;
        }
        if (stat.size === 0) {
          errors.push(`${filename} 内容为空`);
          continue;
        }
        if (stat.size > v.MAX_ATTACHMENT_BYTES) {
          errors.push(`${filename} 超过 20 MB 限制`);
          continue;
        }
        const buf = await fs.readFile(filePath);
        const att = await uploadBufferToDaemon(sid, filename, null, buf);
        attachments.push(att);
        remaining -= 1;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        errors.push(`${base}: ${msg}`);
      }
    }
    return { attachments, errors };
  });

  handle("wovra:v2:uploadAttachment", 4, async (sessionId, filenameArg, mimeArg, dataB64Arg) => {
    const sid = v.id(sessionId, "sessionId");
    const filename = v.v2AttachmentFilename(filenameArg);
    const mimeType = v.v2AttachmentMime(mimeArg);
    const dataB64 = v.v2AttachmentDataB64(dataB64Arg);
    const buf = Buffer.from(dataB64, "base64");
    const attachment = await uploadBufferToDaemon(sid, filename, mimeType, buf);
    return { attachment };
  });

  handle("wovra:v2:listAttachments", 2, (sessionId, options) =>
    callAttachment("v2.attachment.list", {
      session_id: v.id(sessionId, "sessionId"),
      ...v.v2AttachmentListOptions(options),
    })
  );

  handle("wovra:v2:readAttachment", 1, async (attachmentId): Promise<V2AttachmentReadResult> => {
    const aid = v.id(attachmentId, "attachmentId");
    const chunks: Buffer[] = [];
    let offset = 0;
    let totalRead = 0;
    let attachment: V2Attachment | null = null;
    while (true) {
      const part = (await callAttachment("v2.attachment.read", {
        attachment_id: aid,
        offset,
        limit: DEFAULT_CHUNK_SIZE,
      })) as {
        attachment: V2Attachment;
        data_b64: string;
        offset: number;
        next_offset: number;
        total_bytes: number;
        eof: boolean;
      };
      attachment = part.attachment;
      if (part.data_b64) {
        const buf = Buffer.from(part.data_b64, "base64");
        totalRead += buf.length;
        if (totalRead > v.MAX_ATTACHMENT_BYTES) {
          throw new Error(
            `ERR_ATTACHMENT_TOO_LARGE: attachment read exceeded ${v.MAX_ATTACHMENT_BYTES} bytes`
          );
        }
        chunks.push(buf);
      }
      if (part.eof) break;
      if (part.next_offset <= offset) {
        throw new Error(
          "ERR_ATTACHMENT_READ_STALLED: attachment read made no progress before eof"
        );
      }
      offset = part.next_offset;
    }
    if (!attachment) {
      throw new Error("ERR_ATTACHMENT_NOT_FOUND: attachment could not be read");
    }
    return {
      attachment,
      dataB64: Buffer.concat(chunks).toString("base64"),
    };
  });

  handle("wovra:v2:deleteAttachment", 1, (attachmentId) =>
    callAttachment("v2.attachment.delete", { attachment_id: v.id(attachmentId, "attachmentId") })
  );

  handle("wovra:v2:bindTurnAttachments", 3, (sessionId, turnId, attachmentIds) =>
    callAttachment("v2.attachment.bind_turn", {
      session_id: v.id(sessionId, "sessionId"),
      turn_id: v.id(turnId, "turnId"),
      attachment_ids: v.v2AttachmentIds(attachmentIds),
    })
  );

  handle("wovra:v2:unbindTurnAttachments", 2, (sessionId, turnId) =>
    callAttachment("v2.attachment.unbind_turn", {
      session_id: v.id(sessionId, "sessionId"),
      turn_id: v.id(turnId, "turnId"),
    })
  );

  // -------------------------------------------------------------- Git Worktrees & GitHub (Feature 2)
  const callGit = (method: string, params: Record<string, unknown> = {}, timeoutMs = 2 * MINUTE) =>
    withDaemon(async (s) => {
      if (s.identity().daemonRoleMode === "paired-remote") {
        throw new Error(
          `ERR_ROLE_MODE_FORBIDDEN: ${method} is not available in paired-remote mode`
        );
      }
      return s.m1.m1Call(method, params, timeoutMs);
    });

  handle("wovra:v2:gitWorktreeList", 1, (projectId) =>
    callGit("v2.git.worktree.list", { project_id: v.id(projectId, "projectId") })
  );
  handle("wovra:v2:gitWorktreeCreate", 1, (input) =>
    callGit("v2.git.worktree.create", { ...v.v2GitWorktreeCreate(input) })
  );
  handle("wovra:v2:gitWorktreeRemove", 1, (input) =>
    callGit("v2.git.worktree.remove", { ...v.v2GitWorktreeRemove(input) })
  );
  handle("wovra:v2:gitWorktreeBindSession", 2, (sessionId, worktreePath) =>
    callGit("v2.git.worktree.bind_session", v.v2GitWorktreeBind(sessionId, worktreePath))
  );
  handle("wovra:v2:gitBranches", 2, (projectId, sessionId) => {
    const params: Record<string, unknown> = { project_id: v.id(projectId, "projectId") };
    if (sessionId !== undefined && sessionId !== null) {
      params.session_id = v.id(sessionId, "sessionId");
    }
    return callGit("v2.git.branches", params);
  });
  handle("wovra:v2:gitCheckout", 1, (input) =>
    callGit("v2.git.checkout", { ...v.v2GitCheckout(input) })
  );
  handle("wovra:v2:gitCommit", 1, (input) =>
    callGit("v2.git.commit", { ...v.v2GitCommit(input) })
  );
  handle("wovra:v2:gitPush", 1, (input) =>
    callGit("v2.git.push", { ...v.v2GitPush(input) })
  );
  handle("wovra:v2:gitPull", 2, (projectId, sessionId) => {
    const params: Record<string, unknown> = { project_id: v.id(projectId, "projectId") };
    if (sessionId !== undefined && sessionId !== null) {
      params.session_id = v.id(sessionId, "sessionId");
    }
    return callGit("v2.git.pull", params);
  });
  handle("wovra:v2:githubStatus", 2, (projectId, sessionId) => {
    const params: Record<string, unknown> = { project_id: v.id(projectId, "projectId") };
    if (sessionId !== undefined && sessionId !== null) {
      params.session_id = v.id(sessionId, "sessionId");
    }
    return callGit("v2.github.status", params);
  });
  handle("wovra:v2:githubPrList", 1, (input) =>
    callGit("v2.github.pr.list", { ...v.v2GithubPrList(input) })
  );
  handle("wovra:v2:githubPrGet", 2, (projectId, number) =>
    callGit("v2.github.pr.get", {
      project_id: v.id(projectId, "projectId"),
      number: v.int(number, "number", 1, 1_000_000_000),
    })
  );
  handle("wovra:v2:githubPrCreate", 1, (input) =>
    callGit("v2.github.pr.create", { ...v.v2GithubPrCreate(input) })
  );
  handle("wovra:v2:githubPrMerge", 1, (input) =>
    callGit("v2.github.pr.merge", { ...v.v2GithubPrMerge(input) })
  );
  handle("wovra:v2:githubPrCheckout", 1, (input) =>
    callGit("v2.github.pr.checkout", { ...v.v2GithubPrCheckout(input) })
  );
  handle("wovra:v2:githubIssueList", 1, (input) =>
    callGit("v2.github.issue.list", { ...v.v2GithubIssueList(input) })
  );
  handle("wovra:v2:githubChecks", 1, (input) =>
    callGit("v2.github.checks", { ...v.v2GithubChecks(input) })
  );
  handle("wovra:v2:openExternalUrl", 1, async (rawUrl) => {
    const checked = v.v2GithubExternalUrl(rawUrl);
    await shell.openExternal(checked);
    return { opened: true };
  });
}
