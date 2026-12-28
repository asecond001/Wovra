import { randomUUID } from "node:crypto";
import { ipcMain } from "electron";
import { layoutProblem } from "../shared/layout";
import type {
  DiffChunk,
  DraftSaved,
  GraphDetail,
  M1Overview,
  MemoryScope,
  MemoryScopeInput,
  TextChunk,
} from "../shared/types";
import * as contract from "./contract";
import type { DaemonIdentity } from "./localIpc";
import { withDaemon } from "./session";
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
  diffChunk?: (c: DiffChunk) => DiffChunk;
  logChunk?: (c: TextChunk) => TextChunk;
  /** Optional override for M2 RPC calls after IPC validation, for simulating phone-side pairing in E2E. */
  m2Call?: (method: string, params: Record<string, unknown>) => Promise<unknown>;
  /** Optional override for M3 RPC calls after IPC validation, for E2E verification. */
  m3Call?: (method: string, params: Record<string, unknown>) => Promise<unknown>;
} = {};

/** Every channel checks its sender and argument count before the handler sees anything. */
function handle(channel: string, arity: number, fn: (...args: unknown[]) => unknown): void {
  ipcMain.handle(channel, (event, ...args: unknown[]) => {
    assertTrustedSender(event);
    if (args.length > arity) throw new v.InvalidArgError(`${channel} takes ${arity} arguments`);
    return fn(...args);
  });
}

/** Completes a scope with the identity the daemon proved, never with page-supplied IDs. */
function resolveScope(scope: MemoryScopeInput, who: DaemonIdentity): MemoryScope {
  if (scope.kind === "project") return { kind: "project", project_id: who.workspaceId };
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
  handle("wovra:ping", 0, () => withDaemon((s) => s.data.ping()));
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
    return contract.proposal(
      await withDaemon((s) =>
        s.m1.m1Call("m1.memory.propose", {
          id: `prop-${randomUUID()}`,
          scope: resolveScope(p.scope, s.identity()),
          title: p.title,
          content: p.content,
          source: "user_direct",
          proposed_by: "user",
          allowed_models: ["codex"],
        })
      )
    );
  });
  handle("wovra:m1:getProposal", 1, async (proposalId) => {
    const proposal_id = v.id(proposalId, "proposalId");
    return contract.readProposal(
      await withDaemon((s) => s.m1.m1Call("m1.memory.proposal", { proposal_id }))
    );
  });
  handle("wovra:m1:approveProposal", 3, async (proposalId, version, digest) => {
    const params = {
      proposal_id: v.id(proposalId, "proposalId"),
      expected_version: v.version(version, "expectedVersion"),
      expected_digest: v.digest(digest, "expectedDigest"),
    };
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
    return contract.memoryDelete(
      await withDaemon((s) => s.m1.m1Call("m1.memory.delete", { memory_id }))
    );
  });
  handle("wovra:m1:queryMemory", 1, async (input) => {
    const q = v.memoryQuery(input);
    const found = contract.memoryResults(
      await withDaemon((s) => {
        const scope = resolveScope(q.scope, s.identity());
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
      await withDaemon((s) => s.m1.m1Call("m1.memory.list", params))
    );
    await testHooks.afterList?.();
    return found;
  });
  handle("wovra:m1:listGraphs", 2, async (cursor, pendingOnly) => {
    const params = { ...page(cursor), pending_only: v.bool(pendingOnly, "pendingOnly") };
    return contract.graphPage(await withDaemon((s) => s.m1.m1Call("m1.graph.list", params)));
  });

  handle("wovra:m1:createTask", 1, async (input) => {
    const params = { ...v.createTask(input) };
    return contract.createdGraphId(
      await withDaemon((s) => s.m1.m1Call("m1.graph.create", params, MINUTE))
    );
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

  handle("wovra:m1:sampleLargeDiff", 1, (lines) => {
    const params = lines === undefined ? {} : { lines: v.int(lines, "lines", 1, 20_000) };
    return withDaemon((s) => s.m1.m1Call("m1.diff.sample_large", params));
  });
  handle("wovra:m1:execTerminal", 1, (command) => {
    const params = { command: v.terminalCommand(command) };
    return withDaemon((s) => s.exec.m1Call("m1.terminal.exec", params, 2 * MINUTE));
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
}
