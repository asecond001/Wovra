import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import * as validate from "../src/main/validate";
import {
  activatePanel,
  layoutHasPanel,
  layoutPanelIsActive,
  layoutProblem,
  SAFE_LAYOUT,
} from "../src/shared/layout";
import { parseMarkdown } from "../src/renderer/markdown";
import {
  applyWorkerMessageLivePush,
  applyWorkerMessagesPageBatch,
  availableUserDecisions,
  buildTeamResumePayload,
  buildWorkerScopeKey,
  canUseTeamMode,
  checkTeamIntegrationApproval,
  classifyWorkerMessage,
  clearSteerDraftIfVersion,
  clearTemplateDraftIfMatching,
  collectTeamGraphIds,
  computeWorkerMessagesFetchStart,
  countActiveTeamWorkers,
  countReviewFindings,
  defaultTemplateEditorDraft,
  describeTeamError,
  executeTeamDetailLoad,
  executeWorkerSteer,
  fetchProjectTeamsWithSupplement,
  filterMessagesForWorker,
  formatResolvedTargetKey,
  initialTeamStoreState,
  initialWorkerMessagesStreamState,
  inspectRebindSelections,
  isPendingInputActionRequiredError,
  isScopedResponseFresh,
  isTeamManagedGraph,
  isWorkerEventForActiveProject,
  listTeamsWithFrameFallback,
  MAX_REVIEW_FINDINGS_DISPLAY,
  MAX_TEAM_INTEGRATION_DIFF_BYTES,
  mergeTeamsSnapshot,
  mergeWorkerMessages,
  mergeWorkersSnapshot,
  nextWorkerMessagesSyncAfterId,
  parseWorkerReviewReport,
  planBlockingSummary,
  readFullTeamIntegrationDiff,
  rebindComboKey,
  resolveSelectedTeamId,
  sha256HexBytes,
  TEAM_STATUS_META,
  teamIntegrationCandidateKey,
  teamStoreReducer,
  upsertTeamInList,
  upsertWorkerInList,
  validateTeamTemplateForm,
  type TeamIntegrationReviewedDiff,
  type TeamSubstituteOption,
} from "../src/renderer/teamState";
import type {
  LayoutConfig,
  V2Project,
  V2TeamIntegrationDiffPage,
  V2TeamRun,
  V2TeamWorker,
  V2TeamWorkerMessage,
} from "../src/shared/types";

function sha256(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function mockTeam(overrides: Partial<V2TeamRun> = {}): V2TeamRun {
  return {
    team_id: "team-1",
    project_id: "proj-1",
    policy_version: 2,
    session_id: "sess-1",
    goal: "用 neon 实现 feature，用 astra 审查",
    template_id: null,
    loop_policy: "per_feature_review",
    combo_test_cmd: "true",
    selected_feature_id: null,
    role_bindings: {
      lead: { alias: "neon", harness: "antigravity", model: "gemini-4-neon-high", effort: "high" },
      implementer: { alias: "neon", harness: "antigravity", model: "gemini-4-neon-high", effort: "high" },
      reviewer: { alias: "astra", harness: "codex", model: "gpt-6.3-astra", effort: "high" },
    },
    features: [
      {
        feature_id: "feat-1",
        ord: 0,
        title: "Auth Module",
        description: "Implement auth",
        role: "implementer",
        status: "passed",
        current_round: 2,
        max_rounds: 3,
        implementer_worker_id: "w-impl",
        reviewer_worker_id: "w-rev",
        active_execution_id: null,
        base_sha: "a".repeat(40),
        commit_sha: "b".repeat(40),
        diff_ref: null,
        diff_stat: "1 file changed, 10 insertions(+)",
        test_log: null,
        latest_review: {
          verdict: "PASS",
          summary: "All blocking issues fixed.",
          findings: [
            {
              severity: "P2",
              file: "src/auth.ts",
              line: 14,
              issue: "Consider adding JSDoc",
              suggestion: "Add brief docstring",
            },
          ],
        },
        error: null,
        updated_at_ms: 1000,
      },
    ],
    max_review_rounds: 3,
    budget_cap_usd: 20,
    target_branch: "main",
    status: "running",
    missing_providers: [],
    integration_proposal: null,
    pending_merge: null,
    approval_id: null,
    needs_resume: false,
    error: null,
    version: 3,
    created_at_ms: 1000,
    updated_at_ms: 2000,
    finished_at_ms: null,
    ...overrides,
  };
}

function mockWorker(overrides: Partial<V2TeamWorker> = {}): V2TeamWorker {
  return {
    worker_id: "w-1",
    team_id: "team-1",
    feature_id: "feat-1",
    name: "Neon Impl",
    role: "implementer",
    harness: "antigravity",
    model: "gemini-4-neon-high",
    effort: "high",
    workspace_mode: "write_subset",
    worktree_path: "/tmp/wt/w-1",
    branch_name: "wovra/team-1/w-1",
    status: "running",
    current_round: 1,
    active_graph_id: "g-1",
    active_approval_id: null,
    stop_gen: 0,
    report_json: null,
    created_at_ms: 1000,
    updated_at_ms: 2000,
    ...overrides,
  };
}

test("P1 #6 & P2 #2: monotonic snapshot merging, live-event preservation, reconnect rescan, and cross-project worker filtering", () => {
  const tNew = mockTeam({ team_id: "team-1", version: 5, status: "awaiting_integration", updated_at_ms: 5000 });
  const tStale = mockTeam({ team_id: "team-1", version: 4, status: "running", updated_at_ms: 6000 });
  const list1 = upsertTeamInList([tNew], tStale);
  assert.equal(list1[0].version, 5);
  assert.equal(list1[0].status, "awaiting_integration");

  // Late list snapshot MUST NOT overwrite newer live event or drop newly arrived / active teams
  const tLiveNew = mockTeam({
    team_id: "team-live",
    project_id: "proj-1",
    version: 1,
    status: "running",
    created_at_ms: 9000,
  });
  const tOldActive = mockTeam({
    team_id: "team-old-awaiting",
    project_id: "proj-1",
    version: 2,
    status: "awaiting_integration",
    created_at_ms: 100,
  });
  const tForeignProj = mockTeam({
    team_id: "team-other-proj",
    project_id: "proj-2",
    version: 9,
    status: "running",
  });
  const mergedTeams = mergeTeamsSnapshot(
    [tNew, tLiveNew, tOldActive],
    [tStale, tForeignProj],
    {
      projectId: "proj-1",
      seenSinceReqStart: new Set(["team-live"]),
    }
  );
  assert.deepEqual(
    mergedTeams.map((t) => t.team_id),
    ["team-live", "team-1", "team-old-awaiting"]
  );
  assert.equal(mergedTeams.find((t) => t.team_id === "team-1")?.version, 5);

  // Late detail worker snapshot MUST NOT revert newer stop_gen/terminal state or drop live-created worker
  const wDone = mockWorker({ worker_id: "w-1", status: "completed", updated_at_ms: 4000, stop_gen: 1 });
  const wOld = mockWorker({ worker_id: "w-1", status: "running", updated_at_ms: 5000, stop_gen: 1 });
  const wLive = mockWorker({ worker_id: "w-2", status: "running", created_at_ms: 3000 });
  const mergedWorkers = mergeWorkersSnapshot([wDone, wLive], [wOld], {
    teamId: "team-1",
    seenSinceReqStart: new Set(["w-2"]),
  });
  assert.deepEqual(
    mergedWorkers.map((w) => [w.worker_id, w.status]),
    [
      ["w-1", "completed"],
      ["w-2", "running"],
    ]
  );

  // Cross-project worker events must be rejected and excluded from global active counts
  assert.equal(
    isWorkerEventForActiveProject({
      activeProjectId: "proj-1",
      teams: [tNew],
      workerTeamId: "team-foreign",
      payloadProjectId: null,
    }),
    false
  );
  assert.equal(
    isWorkerEventForActiveProject({
      activeProjectId: "proj-1",
      teams: [tNew],
      workerTeamId: "team-1",
      payloadProjectId: "proj-2",
    }),
    false
  );
  assert.equal(
    isWorkerEventForActiveProject({
      activeProjectId: "proj-1",
      teams: [tNew],
      workerTeamId: "team-1",
      payloadProjectId: null,
    }),
    true
  );
  const foreignRunningWorker = mockWorker({
    worker_id: "w-foreign",
    team_id: "team-other-proj",
    status: "running",
  });
  assert.equal(
    countActiveTeamWorkers([tNew], [foreignRunningWorker], "proj-1"),
    1,
    "foreign project worker must not inflate active count"
  );

  // Worker messages deduplicate by id, update consumed monotonically, and compute safe after_id
  const m1: V2TeamWorkerMessage = {
    id: 10,
    worker_id: "w-1",
    team_id: "team-1",
    direction: "lead_brief",
    sender: "lead",
    content: "Implement feature",
    consumed: true,
    created_at_ms: 100,
  };
  const m2Pending: V2TeamWorkerMessage = {
    id: 12,
    worker_id: "w-1",
    team_id: "team-1",
    direction: "user_steer",
    sender: "user",
    content: "Use strict error codes",
    consumed: false,
    created_at_ms: 200,
  };
  const m2Consumed: V2TeamWorkerMessage = { ...m2Pending, consumed: true };
  const mForeign: V2TeamWorkerMessage = {
    id: 11,
    worker_id: "w-OTHER",
    team_id: "team-1",
    direction: "worker_output",
    sender: "worker",
    content: "MUST NOT BLEED",
    consumed: true,
    created_at_ms: 150,
  };
  assert.equal(nextWorkerMessagesSyncAfterId([m1, m2Pending], false), 11);
  const merged = mergeWorkerMessages("w-1", [m2Pending, m1], [m1, m2Consumed, mForeign]);
  assert.deepEqual(merged.messages.map((m) => m.id), [10, 12]);
  assert.equal(merged.messages[1].consumed, true);
  assert.equal(nextWorkerMessagesSyncAfterId(merged.messages, false), 12);
  assert.equal(nextWorkerMessagesSyncAfterId(merged.messages, true), 0);

  // Round 2 P1 #2: Queue-ordered reducer preserves same-batch TEAM_UPSERT -> WORKER_UPSERT (no project_id)
  // -> stale TEAMS_SNAPSHOT, AND same-millisecond pending detail snapshot NEVER reverts running worker!
  let store = initialTeamStoreState("proj-1");
  const batchTeam = mockTeam({
    team_id: "team-batch",
    project_id: "proj-1",
    version: 2,
    status: "running",
    created_at_ms: 8000,
    updated_at_ms: 8000,
  });
  const batchWorkerRunning = mockWorker({
    worker_id: "w-batch",
    team_id: "team-batch",
    status: "running",
    stop_gen: 0,
    current_round: 1,
    updated_at_ms: 8000,
  });
  store = teamStoreReducer(store, {
    type: "TEAM_UPSERT",
    projectId: "proj-1",
    team: batchTeam,
  });
  // Worker event has NO project_id, arriving in the exact same batch right after TEAM_UPSERT
  store = teamStoreReducer(store, {
    type: "WORKER_PUSH",
    projectId: "proj-1",
    worker: batchWorkerRunning,
    payloadProjectId: null,
  });
  // Stale TEAMS_SNAPSHOT (v1, missing team-batch) arrives after queued TEAM_UPSERT
  store = teamStoreReducer(store, {
    type: "TEAMS_SNAPSHOT",
    projectId: "proj-1",
    incoming: [{ ...batchTeam, version: 1, status: "planning", updated_at_ms: 7000 }],
    seenSinceReqStart: new Set(["team-batch"]),
    activeSessionId: "sess-1",
    truncated: false,
  });
  assert.equal(store.teams.find((t) => t.team_id === "team-batch")?.version, 2);
  assert.equal(store.workersByTeam["team-batch"]?.[0]?.status, "running");

  // Same-millisecond, same stop_gen, same current_round stale `pending` snapshot MUST NOT revert `running`!
  const sameMsPendingWorker = mockWorker({
    worker_id: "w-batch",
    team_id: "team-batch",
    status: "pending",
    stop_gen: 0,
    current_round: 1,
    updated_at_ms: 8000,
  });
  store = teamStoreReducer(store, {
    type: "TEAM_DETAIL_SNAPSHOT",
    projectId: "proj-1",
    team: batchTeam,
    workers: [sameMsPendingWorker],
    seenSinceReqStart: new Set(["w-batch"]),
  });
  assert.equal(store.workersByTeam["team-batch"]?.[0]?.status, "running");

  // Round 3 P1 #1a: Live v5 Team + [W, W2] followed by late v4 create response with ONLY [W]
  // MUST retain v5 Team, MUST NOT delete W2, and MUST NOT reset selection!
  let r3Store = initialTeamStoreState("proj-1");
  const tV5 = mockTeam({ team_id: "team-r3", project_id: "proj-1", version: 5, status: "running", updated_at_ms: 5000 });
  const w1 = mockWorker({ worker_id: "w-1", team_id: "team-r3", status: "running", active_graph_id: "g-live", stop_gen: 0, current_round: 1, updated_at_ms: 8000, created_at_ms: 100 });
  const w2 = mockWorker({ worker_id: "w-2", team_id: "team-r3", status: "running", stop_gen: 0, current_round: 1, updated_at_ms: 8000, created_at_ms: 200 });
  r3Store = teamStoreReducer(r3Store, { type: "TEAM_UPSERT", projectId: "proj-1", team: tV5, selectTeam: true, selectWorkerId: "w-2" });
  r3Store = teamStoreReducer(r3Store, { type: "WORKER_PUSH", projectId: "proj-1", worker: w1 });
  r3Store = teamStoreReducer(r3Store, { type: "WORKER_PUSH", projectId: "proj-1", worker: w2 });
  // Late v4 create response containing ONLY [w1]
  r3Store = teamStoreReducer(r3Store, {
    type: "TEAM_UPSERT",
    projectId: "proj-1",
    team: { ...tV5, version: 4, status: "planning", updated_at_ms: 4000 },
    workers: [{ ...w1, status: "pending", active_graph_id: null }],
    selectTeam: true,
    selectWorkerId: "w-1",
  });
  assert.equal(r3Store.teams.find((t) => t.team_id === "team-r3")?.version, 5);
  assert.deepEqual(
    r3Store.workersByTeam["team-r3"]?.map((w) => w.worker_id),
    ["w-1", "w-2"],
    "late create response must NEVER prune live-pushed worker W2"
  );
  assert.equal(r3Store.selection.workerId, "w-2", "stale create response must NEVER reset worker selection");

  // Round 3 P1 #1b: Same stop_gen/ms/round stale `waiting` snapshot MUST NOT overwrite live `running` or wipe active_graph_id!
  const staleWaiting = mockWorker({
    worker_id: "w-1",
    team_id: "team-r3",
    status: "waiting",
    active_graph_id: null,
    stop_gen: 0,
    current_round: 1,
    updated_at_ms: 8000,
    created_at_ms: 100,
  });
  r3Store = teamStoreReducer(r3Store, {
    type: "TEAM_DETAIL_SNAPSHOT",
    projectId: "proj-1",
    team: tV5,
    workers: [staleWaiting, w2],
    seenSinceReqStart: new Set(["w-1"]),
  });
  const w1After = r3Store.workersByTeam["team-r3"]?.find((w) => w.worker_id === "w-1");
  assert.equal(w1After?.status, "running");
  assert.equal(w1After?.active_graph_id, "g-live");

  // Round 4 P1 #1a: Live push (`running/g-live`) -> late RPC command response (`waiting/null` at
  // same stop_gen/ms/round, where live push arrived while cmd was in-flight) MUST NOT regress
  // live state; AND a subsequent fresh authoritative `TEAM_DETAIL_SNAPSHOT` (with no live updates
  // during the fresh read) MUST always reconcile same-order state!
  let r4Store = initialTeamStoreState("proj-1");
  r4Store = teamStoreReducer(r4Store, { type: "TEAM_UPSERT", projectId: "proj-1", team: tV5 });
  const wRunningLive = mockWorker({
    worker_id: "w-1",
    team_id: "team-r3",
    status: "running",
    active_graph_id: "g-live",
    stop_gen: 1,
    current_round: 1,
    updated_at_ms: 9000,
  });
  const wLateWaitingCmd = mockWorker({
    worker_id: "w-1",
    team_id: "team-r3",
    status: "waiting",
    active_graph_id: null,
    stop_gen: 1,
    current_round: 1,
    updated_at_ms: 9000,
  });
  r4Store = teamStoreReducer(r4Store, {
    type: "WORKER_PUSH",
    projectId: "proj-1",
    worker: wRunningLive,
  });
  // Late steer/pause RPC response whose `seenSinceReqStart` recorded the live push
  r4Store = teamStoreReducer(r4Store, {
    type: "WORKER_CMD_RESPONSE",
    projectId: "proj-1",
    worker: wLateWaitingCmd,
    seenSinceReqStart: new Set(["w-1"]),
  });
  assert.equal(r4Store.workersByTeam["team-r3"]?.[0]?.status, "running");
  assert.equal(r4Store.workersByTeam["team-r3"]?.[0]?.active_graph_id, "g-live");
  // Even without `seenSinceReqStart`, untracked WORKER_CMD_RESPONSE fails closed on ties
  r4Store = teamStoreReducer(r4Store, {
    type: "WORKER_CMD_RESPONSE",
    projectId: "proj-1",
    worker: wLateWaitingCmd,
  });
  assert.equal(r4Store.workersByTeam["team-r3"]?.[0]?.status, "running");
  assert.equal(r4Store.workersByTeam["team-r3"]?.[0]?.active_graph_id, "g-live");
  // Fresh authoritative detail read (empty seenSinceReqStart) corrects same-order `waiting/null` back to `running/g-live`
  let r4Reconcile = initialTeamStoreState("proj-1");
  r4Reconcile = teamStoreReducer(r4Reconcile, { type: "TEAM_UPSERT", projectId: "proj-1", team: tV5 });
  r4Reconcile = teamStoreReducer(r4Reconcile, {
    type: "WORKER_CMD_RESPONSE",
    projectId: "proj-1",
    worker: wLateWaitingCmd,
    seenSinceReqStart: new Set(),
  });
  assert.equal(r4Reconcile.workersByTeam["team-r3"]?.[0]?.status, "waiting");
  r4Reconcile = teamStoreReducer(r4Reconcile, {
    type: "TEAM_DETAIL_SNAPSHOT",
    projectId: "proj-1",
    team: tV5,
    workers: [wRunningLive],
    seenSinceReqStart: new Set(),
  });
  assert.equal(r4Reconcile.workersByTeam["team-r3"]?.[0]?.status, "running");
  assert.equal(r4Reconcile.workersByTeam["team-r3"]?.[0]?.active_graph_id, "g-live");

  // Round 4 P1 #1b: Received `stopping` -> dropped `paused` push -> fresh authoritative same-ms
  // `TEAM_DETAIL_SNAPSHOT` (`paused`, same `stop_gen` & `updated_at_ms`, empty `seenSinceReqStart`)
  // MUST advance state from `stopping` to `paused` so "继续 Worker" becomes available!
  const wStopping = mockWorker({
    worker_id: "w-1",
    team_id: "team-r3",
    status: "stopping",
    active_graph_id: "g-live",
    stop_gen: 2,
    current_round: 1,
    updated_at_ms: 9500,
  });
  const wPausedSameMs = mockWorker({
    worker_id: "w-1",
    team_id: "team-r3",
    status: "paused",
    active_graph_id: null,
    stop_gen: 2,
    current_round: 1,
    updated_at_ms: 9500,
  });
  r4Store = teamStoreReducer(r4Store, {
    type: "WORKER_PUSH",
    projectId: "proj-1",
    worker: wStopping,
  });
  assert.equal(r4Store.workersByTeam["team-r3"]?.[0]?.status, "stopping");
  r4Store = teamStoreReducer(r4Store, {
    type: "TEAM_DETAIL_SNAPSHOT",
    projectId: "proj-1",
    team: tV5,
    workers: [wPausedSameMs],
    seenSinceReqStart: new Set(),
  });
  assert.equal(
    r4Store.workersByTeam["team-r3"]?.[0]?.status,
    "paused",
    "fresh authoritative detail snapshot with no concurrent live push MUST reconcile stopping -> paused at same ms/stop_gen"
  );
  assert.equal(r4Store.workersByTeam["team-r3"]?.[0]?.active_graph_id, null);

  // Round 3 P2 #1: Live message #6001 arriving during paginated history (at #5000 with hasMoreHistory=true)
  // MUST NOT advance historyCursorId past 5000, and unconsumed steer #12 still triggers incremental re-read!
  let stream = initialWorkerMessagesStreamState("w-1");
  stream = applyWorkerMessagesPageBatch(stream, {
    workerId: "w-1",
    fetched: [
      { id: 12, worker_id: "w-1", team_id: "team-1", direction: "user_steer", sender: "user", content: "steer", consumed: false, created_at_ms: 12 },
      { id: 5000, worker_id: "w-1", team_id: "team-1", direction: "worker_output", sender: "worker", content: "m5000", consumed: true, created_at_ms: 5000 },
    ],
    startedAfterId: 0,
    lastContiguousId: 5000,
    hitBatchCap: true,
  });
  assert.equal(stream.historyCursorId, 5000);
  assert.equal(stream.hasMoreHistory, true);
  // Live push #6001 arrives while 5001..6000 have not been paged yet!
  stream = applyWorkerMessageLivePush(stream, {
    id: 6001,
    worker_id: "w-1",
    team_id: "team-1",
    direction: "worker_output",
    sender: "worker",
    content: "live 6001",
    consumed: true,
    created_at_ms: 6001,
  });
  assert.equal(stream.historyCursorId, 5000, "live push must NEVER advance historyCursorId past gap");
  assert.equal(stream.hasMoreHistory, true);
  assert.equal(stream.liveMaxId, 6001);
  // "continue" resumes strictly at 5000 (closing 5001..6000), NEVER 6001!
  assert.equal(computeWorkerMessagesFetchStart(stream, "continue"), 5000);
  // "incremental" with unconsumed steer #12 starts at 11 to refresh steer consumed status!
  assert.equal(computeWorkerMessagesFetchStart(stream, "incremental"), 11);
  // After steer #12 becomes consumed=true, incremental resumes at historyCursorId (5000), NOT 6001!
  stream = applyWorkerMessagesPageBatch(stream, {
    workerId: "w-1",
    fetched: [
      { id: 12, worker_id: "w-1", team_id: "team-1", direction: "user_steer", sender: "user", content: "steer", consumed: true, created_at_ms: 12 },
    ],
    startedAfterId: 11,
    lastContiguousId: 5000,
    hitBatchCap: true,
  });
  assert.equal(stream.messages.find((m) => m.id === 12)?.consumed, true);
  assert.equal(computeWorkerMessagesFetchStart(stream, "incremental"), 5000);

  // Foreign project worker event with no project_id is still rejected
  store = teamStoreReducer(store, {
    type: "WORKER_PUSH",
    projectId: "proj-1",
    worker: mockWorker({ worker_id: "w-foreign", team_id: "team-unknown-proj" }),
    payloadProjectId: null,
  });
  assert.equal(store.workersByTeam["team-unknown-proj"], undefined);
});

test("Round 4 P2 #2: status-filtered pagination discovers 201st single-session & 13th sibling awaiting_integration teams with zero approvals", async () => {
  // Build 201 teams in ONE session (`sess-single`) where the oldest (#201) is `awaiting_integration`
  // with NO `v2_approvals` record, PLUS 13 sibling sessions where the 13th sibling also holds an
  // `awaiting_integration` team!
  const allTeams: V2TeamRun[] = [];
  allTeams.push(
    mockTeam({
      team_id: "team-single-201-awaiting",
      project_id: "proj-1",
      session_id: "sess-single",
      status: "awaiting_integration",
      approval_id: null,
      created_at_ms: 1000,
    })
  );
  for (let i = 1; i <= 200; i++) {
    allTeams.push(
      mockTeam({
        team_id: `team-single-${String(i).padStart(3, "0")}`,
        project_id: "proj-1",
        session_id: "sess-single",
        status: "completed",
        created_at_ms: 2000 + i * 10,
      })
    );
  }
  for (let s = 1; s <= 13; s++) {
    allTeams.push(
      mockTeam({
        team_id: `team-sib-${String(s).padStart(2, "0")}`,
        project_id: "proj-1",
        session_id: `sess-sib-${String(s).padStart(2, "0")}`,
        status: s === 13 ? "awaiting_integration" : "completed",
        approval_id: null,
        created_at_ms: 500 - s,
      })
    );
  }
  const sortedDb = [...allTeams].sort(
    (a, b) => b.created_at_ms - a.created_at_ms || a.team_id.localeCompare(b.team_id)
  );

  const fakeListTeams = async (args: {
    project_id?: string;
    session_id?: string;
    statuses?: V2TeamRun["status"][];
    offset?: number;
    limit?: number;
  }) => {
    const filtered = sortedDb.filter((t) => {
      if (args.project_id && t.project_id !== args.project_id) return false;
      if (args.session_id && t.session_id !== args.session_id) return false;
      if (args.statuses && !args.statuses.includes(t.status)) return false;
      return true;
    });
    const offset = args.offset ?? 0;
    const limit = Math.min(200, Math.max(1, args.limit ?? 50));
    const slice = filtered.slice(offset, offset + limit);
    const has_more = offset + slice.length < filtered.length;
    return {
      teams: slice,
      has_more,
      next_offset: has_more ? offset + slice.length : null,
    };
  };

  const fetched = await fetchProjectTeamsWithSupplement({
    projectId: "proj-1",
    activeSessionId: "sess-single",
    pendingApprovalTeamIds: [],
    listTeams: fakeListTeams,
    getTeam: async () => {
      throw new Error("should not be needed when no pending approvals exist");
    },
    pageSize: 200,
  });

  assert.equal(fetched.supplementFailures.length, 0);
  assert.equal(fetched.hasMore, true);
  assert.equal(fetched.nextOffset, 200);
  const fetchedIds = new Set(fetched.teams.map((t) => t.team_id));
  assert.ok(
    fetchedIds.has("team-single-201-awaiting"),
    "201st single-session awaiting_integration team without v2_approvals MUST be discovered on cold start"
  );
  assert.ok(
    fetchedIds.has("team-sib-13"),
    "13th sibling session awaiting_integration team MUST be discovered on cold start"
  );

  // Reducer stores nextOffset and supports TEAMS_APPEND_PAGE all the way to the end of history
  let store = initialTeamStoreState("proj-1");
  store = teamStoreReducer(store, {
    type: "TEAMS_SNAPSHOT",
    projectId: "proj-1",
    incoming: fetched.teams,
    activeSessionId: "sess-single",
    truncated: fetched.hasMore,
    nextOffset: fetched.nextOffset,
  });
  assert.equal(store.teamsTruncated, true);
  assert.equal(store.teamsNextOffset, 200);
  const page2 = await fakeListTeams({ project_id: "proj-1", offset: store.teamsNextOffset!, limit: 200 });
  store = teamStoreReducer(store, {
    type: "TEAMS_APPEND_PAGE",
    projectId: "proj-1",
    incoming: page2.teams,
    hasMore: page2.has_more,
    nextOffset: page2.next_offset,
  });
  assert.equal(store.teamsTruncated, false);
  assert.equal(store.teamsNextOffset, null);
  assert.equal(store.teams.length, allTeams.length);

  // IPC validator accepts statuses, cursor & offset and rejects invalid inputs
  assert.deepEqual(
    validate.v2TeamListArgs({
      project_id: "proj-1",
      statuses: ["awaiting_integration", "running"],
      cursor: { created_at_ms: 12345, team_id: "team-1" },
      offset: 200,
      limit: 200,
    }),
    {
      project_id: "proj-1",
      statuses: ["awaiting_integration", "running"],
      cursor: { created_at_ms: 12345, team_id: "team-1" },
      offset: 200,
      limit: 200,
    }
  );
  assert.throws(() => validate.v2TeamListArgs({ statuses: [] }));
  assert.throws(() => validate.v2TeamListArgs({ statuses: ["bogus_status"] }));
  assert.throws(() => validate.v2TeamListArgs({ offset: -1 }));
  assert.throws(() => validate.v2TeamListArgs({ cursor: { created_at_ms: -1, team_id: "team-1" } }));
  assert.throws(() => validate.v2TeamListArgs({ cursor: { created_at_ms: 100 } }));
  assert.throws(() => validate.v2TeamListArgs({ cursor: { created_at_ms: 100, team_id: "team-1", extra: 1 } }));
});

test("Round 5 P1 #1: concurrent steer and team.get NEVER regress worker under either Promise completion order", async () => {
  type Deferred<T> = { promise: Promise<T>; resolve: (v: T) => void };
  const defer = <T,>(): Deferred<T> => {
    let resolve!: (v: T) => void;
    const promise = new Promise<T>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };

  const team = mockTeam({ team_id: "team-r5", project_id: "proj-1", version: 3 });
  const wRunningLive = mockWorker({
    worker_id: "w-1",
    team_id: "team-r5",
    status: "running",
    active_graph_id: "g-live",
    stop_gen: 1,
    current_round: 1,
    updated_at_ms: 9000,
  });
  const wStaleWaiting = mockWorker({
    worker_id: "w-1",
    team_id: "team-r5",
    status: "waiting",
    active_graph_id: null,
    stop_gen: 1,
    current_round: 1,
    updated_at_ms: 9000,
  });
  const steerMsg: V2TeamWorkerMessage = {
    id: 42,
    worker_id: "w-1",
    team_id: "team-r5",
    direction: "user_steer",
    sender: "user",
    content: "focus on auth",
    consumed: false,
    created_at_ms: 9000,
  };

  for (const order of ["get-first", "steer-first"] as const) {
    let store = initialTeamStoreState("proj-1");
    store = teamStoreReducer(store, {
      type: "TEAM_UPSERT",
      projectId: "proj-1",
      team,
      selectTeam: true,
      selectWorkerId: "w-1",
    });
    let detailGen = 0;
    const detailSeen = new Map<string, Set<Set<string>>>();
    const confirmedMsgs: number[] = [];
    const getDeferreds: Deferred<{ team: V2TeamRun; workers: V2TeamWorker[] }>[] = [];
    const steerDef = defer<{
      message: V2TeamWorkerMessage;
      worker: V2TeamWorker;
      reapproval_triggered: boolean;
    }>();

    const ctx = {
      getScopeEpoch: () => 1,
      getActiveProjectId: () => "proj-1",
      getSelectedTeamId: () => store.selection.teamId,
      getSelectedWorkerId: () => store.selection.workerId,
      isPairedRemote: () => false,
      nextDetailGen: () => ++detailGen,
      getLatestDetailGen: () => detailGen,
      activeDetailSeenSets: detailSeen,
      dispatch: (action: Parameters<typeof teamStoreReducer>[1]) => {
        store = teamStoreReducer(store, action);
      },
      onSteerMessageConfirmed: (_wid: string, _tid: string, msg: V2TeamWorkerMessage) => {
        confirmedMsgs.push(msg.id);
      },
    };

    const getTeam = () => {
      const d = defer<{ team: V2TeamRun; workers: V2TeamWorker[] }>();
      getDeferreds.push(d);
      return d.promise;
    };
    const refreshDetail = (tid: string) => {
      void executeTeamDetailLoad(ctx, tid, getTeam);
    };

    // Start steer FIRST, then start get#1 concurrently (zero live pushes!)
    const steerPromise = executeWorkerSteer(
      ctx,
      "w-1",
      "focus on auth",
      () => steerDef.promise,
      refreshDetail
    );
    const get1Promise = executeTeamDetailLoad(ctx, "team-r5", getTeam);
    assert.equal(getDeferreds.length, 1);

    if (order === "get-first") {
      // Order A: get#1 resolves first with running/g-live, then stale steer resolves with waiting/null
      getDeferreds[0].resolve({ team, workers: [wRunningLive] });
      await get1Promise;
      assert.equal(store.workersByTeam["team-r5"]?.[0]?.status, "running");
      assert.equal(store.workersByTeam["team-r5"]?.[0]?.active_graph_id, "g-live");

      steerDef.resolve({ message: steerMsg, worker: wStaleWaiting, reapproval_triggered: false });
      await steerPromise;
      // Steer MUST NOT regress worker to waiting/null even before get#2 finishes!
      assert.equal(store.workersByTeam["team-r5"]?.[0]?.status, "running");
      assert.equal(store.workersByTeam["team-r5"]?.[0]?.active_graph_id, "g-live");
      // Unconditional fresh get#2 issued!
      assert.equal(getDeferreds.length, 2);
      getDeferreds[1].resolve({ team, workers: [wRunningLive] });
      await Promise.resolve();
      await Promise.resolve();
    } else {
      // Order B: stale steer resolves first with waiting/null, then get#1 resolves, then get#2 resolves
      steerDef.resolve({ message: steerMsg, worker: wStaleWaiting, reapproval_triggered: false });
      await steerPromise;
      // Steer MUST NOT write waiting/null and MUST issue fresh get#2
      assert.notEqual(store.workersByTeam["team-r5"]?.[0]?.status, "waiting");
      assert.equal(getDeferreds.length, 2);

      getDeferreds[0].resolve({ team, workers: [wRunningLive] });
      await get1Promise;
      getDeferreds[1].resolve({ team, workers: [wRunningLive] });
      await Promise.resolve();
      await Promise.resolve();
    }

    assert.deepEqual(confirmedMsgs, [42], `${order}: steer message must be confirmed`);
    assert.equal(getDeferreds.length, 2, `${order}: steer must trigger authoritative refresh get#2`);
    assert.equal(store.workersByTeam["team-r5"]?.[0]?.status, "running", `${order}: final status`);
    assert.equal(
      store.workersByTeam["team-r5"]?.[0]?.active_graph_id,
      "g-live",
      `${order}: final active_graph_id`
    );
  }
});

test("Round 5 P1 #2 & P2: keyset cursor survives shrinking non-terminal set AND frame-limit fallback reaches older awaiting_integration team", async () => {
  // 1) Shrinking non-terminal set (P2): 201 non-terminal teams where oldest (#201) is
  // `awaiting_integration`. After page 1 (200 rows), team #1 completes (set shrinks to 200).
  // Keyset cursor continuation MUST still reach team #201 with zero errors!
  const shrinkDb: V2TeamRun[] = [
    mockTeam({
      team_id: "team-shrink-201-awaiting",
      project_id: "proj-shrink",
      session_id: "sess-1",
      status: "awaiting_integration",
      created_at_ms: 1000,
    }),
  ];
  for (let i = 1; i <= 200; i++) {
    shrinkDb.push(
      mockTeam({
        team_id: `team-shrink-${String(i).padStart(3, "0")}`,
        project_id: "proj-shrink",
        session_id: "sess-1",
        status: "running",
        created_at_ms: 2000 + i * 10,
      })
    );
  }
  let statusQueryCalls = 0;
  const shrinkingList = async (args: {
    project_id?: string;
    session_id?: string;
    statuses?: V2TeamRun["status"][];
    offset?: number;
    cursor?: { created_at_ms: number; team_id: string };
    limit?: number;
  }) => {
    const sorted = [...shrinkDb].sort(
      (a, b) => b.created_at_ms - a.created_at_ms || a.team_id.localeCompare(b.team_id)
    );
    let filtered = sorted.filter((t) => {
      if (args.project_id && t.project_id !== args.project_id) return false;
      if (args.session_id && t.session_id !== args.session_id) return false;
      if (args.statuses && !args.statuses.includes(t.status)) return false;
      return true;
    });
    if (args.cursor) {
      const c = args.cursor;
      filtered = filtered.filter(
        (t) =>
          t.created_at_ms < c.created_at_ms ||
          (t.created_at_ms === c.created_at_ms && t.team_id > c.team_id)
      );
    } else if (args.offset) {
      filtered = filtered.slice(args.offset);
    }
    const lim = Math.min(200, Math.max(1, args.limit ?? 50));
    const slice = filtered.slice(0, lim);
    const has_more = filtered.length > slice.length;
    const next_cursor =
      has_more && slice.length > 0
        ? {
            created_at_ms: slice[slice.length - 1].created_at_ms,
            team_id: slice[slice.length - 1].team_id,
          }
        : null;
    // Right after page 1 of status-filtered query, complete the newest team so OFFSET 200 would fail!
    if (args.statuses && ++statusQueryCalls === 1) {
      const newest = shrinkDb.find((t) => t.team_id === "team-shrink-200");
      if (newest) newest.status = "completed";
    }
    return {
      teams: slice,
      has_more,
      next_offset: has_more && !args.cursor ? (args.offset ?? 0) + slice.length : null,
      next_cursor,
    };
  };

  const shrinkRes = await fetchProjectTeamsWithSupplement({
    projectId: "proj-shrink",
    activeSessionId: "sess-1",
    pendingApprovalTeamIds: [],
    listTeams: shrinkingList,
    getTeam: async () => {
      throw new Error("unused");
    },
    pageSize: 200,
  });
  assert.equal(shrinkRes.supplementFailures.length, 0);
  assert.ok(
    shrinkRes.teams.some((t) => t.team_id === "team-shrink-201-awaiting"),
    "keyset cursor MUST still discover 201st awaiting_integration team even when earlier page shrinks"
  );

  // 2) Frame-limit fallback (P1 #2): simulate a strict 4 MiB frame cap returning
  // ERR_RESPONSE_TOO_LARGE whenever >25 large teams (~75 KiB each) are requested at once.
  const bigGoal = `12 features ${"x".repeat(6000)}`;
  const bigDb: V2TeamRun[] = [
    mockTeam({
      team_id: "team-big-000-awaiting",
      project_id: "proj-big",
      session_id: "sess-big",
      goal: bigGoal,
      status: "awaiting_integration",
      created_at_ms: 1000,
    }),
  ];
  for (let i = 1; i <= 60; i++) {
    bigDb.push(
      mockTeam({
        team_id: `team-big-${String(i).padStart(3, "0")}`,
        project_id: "proj-big",
        session_id: "sess-big",
        goal: bigGoal,
        status: "completed",
        created_at_ms: 1000 + i * 10,
      })
    );
  }
  const frameCappedList = async (args: {
    project_id?: string;
    session_id?: string;
    statuses?: V2TeamRun["status"][];
    offset?: number;
    cursor?: { created_at_ms: number; team_id: string };
    limit?: number;
  }) => {
    const lim = args.limit ?? 200;
    const sorted = [...bigDb].sort(
      (a, b) => b.created_at_ms - a.created_at_ms || a.team_id.localeCompare(b.team_id)
    );
    let filtered = sorted.filter((t) => {
      if (args.project_id && t.project_id !== args.project_id) return false;
      if (args.session_id && t.session_id !== args.session_id) return false;
      if (args.statuses && !args.statuses.includes(t.status)) return false;
      return true;
    });
    if (args.cursor) {
      const c = args.cursor;
      filtered = filtered.filter(
        (t) =>
          t.created_at_ms < c.created_at_ms ||
          (t.created_at_ms === c.created_at_ms && t.team_id > c.team_id)
      );
    } else if (args.offset) {
      filtered = filtered.slice(args.offset);
    }
    const slice = filtered.slice(0, lim);
    if (slice.length > 25) {
      throw new Error("ERR_RESPONSE_TOO_LARGE: the reply has 4500000 bytes, the limit is 4194304");
    }
    const has_more = filtered.length > slice.length;
    return {
      teams: slice,
      has_more,
      next_offset: has_more && !args.cursor ? (args.offset ?? 0) + slice.length : null,
      next_cursor:
        has_more && slice.length > 0
          ? {
              created_at_ms: slice[slice.length - 1].created_at_ms,
              team_id: slice[slice.length - 1].team_id,
            }
          : null,
    };
  };

  const bigFetched = await fetchProjectTeamsWithSupplement({
    projectId: "proj-big",
    activeSessionId: "sess-big",
    pendingApprovalTeamIds: [],
    listTeams: frameCappedList,
    getTeam: async () => {
      throw new Error("unused");
    },
    pageSize: 200,
  });
  assert.equal(bigFetched.supplementFailures.length, 0);
  assert.equal(bigFetched.hasMore, true);
  assert.ok(bigFetched.nextCursor, "must return nextCursor for manual history paging");
  assert.ok(
    bigFetched.teams.some((t) => t.team_id === "team-big-000-awaiting"),
    "frame-limit fallback MUST keep cold start working and discover awaiting_integration team"
  );

  // Manual history paging via listTeamsWithFrameFallback + nextCursor walks all remaining large teams
  let cursor = bigFetched.nextCursor;
  const walked = new Set(bigFetched.teams.map((t) => t.team_id));
  while (cursor) {
    const p = await listTeamsWithFrameFallback(frameCappedList, {
      project_id: "proj-big",
      cursor,
      limit: 200,
    });
    for (const t of p.teams) walked.add(t.team_id);
    cursor = p.has_more ? (p.next_cursor ?? null) : null;
  }
  assert.equal(walked.size, 61, "manual keyset paging with frame fallback reaches all 61 large teams");

  // 3) Round 6 P2: Offset-only parent daemon (like 2cb1e4e with `deny_unknown_fields` rejecting
  // `cursor`, returning ONLY `has_more` + `next_offset` and NO `next_cursor`) MUST continue via
  // `next_offset` without EVER sending `cursor` — both during cold-start status supplement AND
  // manual history paging!
  const legacyDb: V2TeamRun[] = [
    mockTeam({
      team_id: "team-legacy-201-awaiting",
      project_id: "proj-legacy",
      session_id: "sess-legacy",
      status: "awaiting_integration",
      created_at_ms: 1000,
    }),
  ];
  for (let i = 1; i <= 200; i++) {
    legacyDb.push(
      mockTeam({
        team_id: `team-legacy-${String(i).padStart(3, "0")}`,
        project_id: "proj-legacy",
        session_id: "sess-legacy",
        status: "running",
        created_at_ms: 2000 + i * 10,
      })
    );
  }
  const legacyOffsetOnlyDaemon = async (args: {
    project_id?: string;
    session_id?: string;
    statuses?: V2TeamRun["status"][];
    offset?: number;
    cursor?: { created_at_ms: number; team_id: string };
    limit?: number;
  }) => {
    if ("cursor" in args && args.cursor !== undefined) {
      throw new Error("ERR_INVALID_ARGUMENT: unknown field `cursor`, expected one of `project_id`, `session_id`, `statuses`, `offset`, `limit`");
    }
    const sorted = [...legacyDb].sort(
      (a, b) => b.created_at_ms - a.created_at_ms || a.team_id.localeCompare(b.team_id)
    );
    const filtered = sorted.filter((t) => {
      if (args.project_id && t.project_id !== args.project_id) return false;
      if (args.session_id && t.session_id !== args.session_id) return false;
      if (args.statuses && !args.statuses.includes(t.status)) return false;
      return true;
    });
    const offset = args.offset ?? 0;
    const limit = Math.min(200, Math.max(1, args.limit ?? 50));
    const slice = filtered.slice(offset, offset + limit);
    const has_more = offset + slice.length < filtered.length;
    // Note: NO `next_cursor` returned by offset-only parent daemon!
    return {
      teams: slice,
      has_more,
      next_offset: has_more ? offset + slice.length : null,
    };
  };

  const legacyFetched = await fetchProjectTeamsWithSupplement({
    projectId: "proj-legacy",
    activeSessionId: "sess-legacy",
    pendingApprovalTeamIds: [],
    listTeams: legacyOffsetOnlyDaemon,
    getTeam: async () => {
      throw new Error("unused");
    },
    pageSize: 200,
  });
  assert.equal(legacyFetched.supplementFailures.length, 0);
  assert.equal(legacyFetched.hasMore, true);
  assert.equal(legacyFetched.nextCursor, null, "must NOT fabricate cursor for offset-only daemon");
  assert.equal(legacyFetched.nextOffset, 200);
  assert.ok(
    legacyFetched.teams.some((t) => t.team_id === "team-legacy-201-awaiting"),
    "offset-only daemon MUST still reach 201st awaiting_integration team via next_offset without sending cursor"
  );

  // Manual history paging on offset-only daemon also works via nextOffset (zero cursor sent)
  const legacyPage2 = await listTeamsWithFrameFallback(legacyOffsetOnlyDaemon, {
    project_id: "proj-legacy",
    offset: legacyFetched.nextOffset!,
    limit: 200,
  });
  assert.deepEqual(
    legacyPage2.teams.map((t) => t.team_id),
    ["team-legacy-201-awaiting"]
  );
  assert.equal(legacyPage2.has_more, false);
});

test("P1 #7 & P1 #8: preserves manual old-team selection and isolates worker steer drafts & messages", () => {
  const tOld = mockTeam({ team_id: "team-old", session_id: "sess-1", status: "completed", created_at_ms: 100 });
  const tNew = mockTeam({ team_id: "team-new", session_id: "sess-1", status: "running", created_at_ms: 200 });
  // Detail refresh creates a new `teams` array with `sessionChanged = false`: MUST keep `team-old`!
  assert.equal(
    resolveSelectedTeamId({
      currentSelectedTeamId: "team-old",
      teams: [tNew, tOld],
      activeSessionId: "sess-1",
      sessionChanged: false,
    }),
    "team-old"
  );
  // Genuine session switch (`sessionChanged = true`) auto-picks that session's primary team
  assert.equal(
    resolveSelectedTeamId({
      currentSelectedTeamId: "team-old",
      teams: [tNew, tOld],
      activeSessionId: "sess-1",
      sessionChanged: true,
    }),
    "team-new"
  );

  // Worker steer draft & version isolation across workers
  const keyA = buildWorkerScopeKey("proj-1", "team-1", "w-a")!;
  const keyB = buildWorkerScopeKey("proj-1", "team-1", "w-b")!;
  assert.notEqual(keyA, keyB);
  const drafts = {
    [keyA]: { text: "steer A v2", version: 2 },
    [keyB]: { text: "steer B v1", version: 1 },
  };
  // Stale send of version 1 for A must NOT wipe version 2 for A or B
  const afterStaleClear = clearSteerDraftIfVersion(drafts, keyA, 1);
  assert.equal(afterStaleClear[keyA]?.text, "steer A v2");
  assert.equal(afterStaleClear[keyB]?.text, "steer B v1");
  // Exact version match clears ONLY A, leaving B intact
  const afterExactClear = clearSteerDraftIfVersion(drafts, keyA, 2);
  assert.equal(afterExactClear[keyA], undefined);
  assert.equal(afterExactClear[keyB]?.text, "steer B v1");

  // Message ownership filtering prevents Worker A messages from rendering under Worker B header
  const msgA: V2TeamWorkerMessage = {
    id: 1,
    worker_id: "w-a",
    team_id: "team-1",
    direction: "worker_output",
    sender: "worker",
    content: "A output",
    consumed: true,
    created_at_ms: 100,
  };
  assert.deepEqual(filterMessagesForWorker([msgA], "w-a", "team-1", "w-b"), []);
  assert.deepEqual(filterMessagesForWorker([msgA], "w-a", "team-1", "w-a"), [msgA]);
});

test("P2 #3: strictly trusts Reviewer reports, overrides PASS+P1 to CHANGES_REQUESTED, and bounds findings", () => {
  // PASS with P1 finding MUST be overridden to CHANGES_REQUESTED matching Rust team_orchestrator.rs:8192
  const passWithP1 = JSON.stringify({
    verdict: "PASS",
    summary: "Claimed pass despite P1",
    findings: [
      { severity: "P1", file: "lib.py", line: 12, issue: "Blocking race", suggestion: "Lock" },
    ],
  });
  const parsed = parseWorkerReviewReport(passWithP1);
  assert.ok(parsed);
  assert.equal(parsed.verdict, "CHANGES_REQUESTED");
  assert.equal(parsed.verdict_overridden, true);
  assert.deepEqual(countReviewFindings(parsed), { p0: 0, p1: 1, p2: 0, total: 1, blocking: 1 });

  // Huge findings list (100 P2 + 1 P1 at index 100): MUST count ALL findings BEFORE truncating,
  // prioritize P1 at index 0, override PASS -> CHANGES_REQUESTED, and report P1=1, blocking=1!
  const hundredP2PlusOneP1 = [
    ...Array.from({ length: 100 }, (_, i) => ({
      severity: "P2" as const,
      file: `f${i}.ts`,
      line: i,
      issue: "x".repeat(3000),
      suggestion: "y".repeat(3000),
    })),
    {
      severity: "P1" as const,
      file: "critical.ts",
      line: 99,
      issue: "Blocking race at tail",
      suggestion: "Fix lock",
    },
  ];
  const bounded = parseWorkerReviewReport({
    verdict: "PASS",
    summary: "z".repeat(6000),
    findings: hundredP2PlusOneP1,
  });
  assert.ok(bounded);
  assert.equal(bounded.verdict, "CHANGES_REQUESTED");
  assert.equal(bounded.verdict_overridden, true);
  assert.deepEqual(countReviewFindings(bounded), {
    p0: 0,
    p1: 1,
    p2: 100,
    total: 101,
    blocking: 1,
  });
  assert.equal(bounded.findings.length, MAX_REVIEW_FINDINGS_DISPLAY);
  assert.equal(bounded.findings[0].severity, "P1");
  assert.equal(bounded.findings[0].file, "critical.ts");
  assert.equal(bounded.findings_truncated, true);
  assert.equal(bounded.total_findings_count, 101);
  assert.ok(bounded.summary.length <= 4001);
  assert.ok(bounded.findings[1].issue.length <= 2001);

  // Ordinary Lead/Implementer worker JSON MUST NOT render as structured review verdict!
  const jsonMsg: V2TeamWorkerMessage = {
    id: 1,
    worker_id: "w-impl",
    team_id: "team-1",
    direction: "worker_output",
    sender: "worker",
    content: passWithP1,
    consumed: true,
    created_at_ms: 100,
  };
  assert.equal(classifyWorkerMessage(jsonMsg, "implementer").kind, "markdown");
  assert.equal(classifyWorkerMessage(jsonMsg, "lead").kind, "markdown");
  assert.equal(classifyWorkerMessage({ ...jsonMsg, direction: "lead_brief" }, "reviewer").kind, "markdown");
  // Reviewer worker_report DOES render as structured review with blocking override applied
  const revCls = classifyWorkerMessage({ ...jsonMsg, direction: "worker_report" }, "reviewer");
  assert.equal(revCls.kind, "review");
  assert.equal(revCls.review?.verdict, "CHANGES_REQUESTED");

  // XSS payload in markdown message stays inert
  const xssMsg: V2TeamWorkerMessage = {
    ...jsonMsg,
    content: "<img src=x onerror=alert(1)> [click](javascript:alert(2))",
  };
  const blocks = parseMarkdown(xssMsg.content);
  assert.ok(!JSON.stringify(blocks).includes('"href":"javascript:'));
});

test("P1 #1 & P1 #4: ADR-002 approval requires full 5-tuple + mandatory digest + project/session + visible CM6 displayGen", () => {
  const candSha = "a".repeat(40);
  const targetSha = "b".repeat(40);
  const diffSha = "c".repeat(64);
  const testDigest = "d".repeat(64);
  const project = { project_id: "proj-1", policy_version: 2 } as V2Project;

  const team = mockTeam({
    status: "awaiting_integration",
    policy_version: 2,
    integration_proposal: {
      target_branch: "main",
      candidate_branch: "wovra/cand/team-1",
      candidate_sha: candSha,
      expected_target_sha: targetSha,
      policy_version: 2,
      diff_stat: "1 file changed",
      diff_total_bytes: 512,
      diff_complete: true,
      diff_object_sha256: diffSha,
      tests_run: true,
      tests_passed: true,
      test_digest: testDigest,
    },
  });

  const validProof: TeamIntegrationReviewedDiff = {
    projectId: "proj-1",
    sessionId: "sess-1",
    teamId: "team-1",
    candidateSha: candSha,
    expectedTargetSha: targetSha,
    testDigest,
    policyVersion: 2,
    diffObjectSha256: diffSha,
    totalBytes: 512,
    complete: true,
    displayGen: 7,
  };

  const validMounted = {
    displayGen: 7,
    candidateKey: teamIntegrationCandidateKey("team-1", candSha, diffSha),
  };

  // Round 2 P1 #1 Case 1: Custom layout with ONLY session (no Diff panel) is legal layout but MUST block approval!
  const sessionOnlyLayout: LayoutConfig = {
    ...SAFE_LAYOUT,
    root: { type: "panel", id: "custom-root", panel_type: "session", plugin_id: null },
  };
  assert.equal(layoutProblem(sessionOnlyLayout), null);
  assert.equal(layoutHasPanel(sessionOnlyLayout, "diff"), false);
  assert.equal(layoutPanelIsActive(sessionOnlyLayout, "diff"), false);
  const noDiffPanel = checkTeamIntegrationApproval({
    team,
    project,
    activeProjectId: "proj-1",
    activeSessionId: "sess-1",
    reviewedDiff: validProof,
    mountedCm6Proof: validMounted,
    diffSurfaceAvailable: layoutHasPanel(sessionOnlyLayout, "diff"),
    diffVisible: layoutPanelIsActive(sessionOnlyLayout, "diff"),
    currentDiffGen: 7,
  });
  assert.equal(noDiffPanel.ready, false);
  assert.match(noDiffPanel.blockReason ?? "", /未包含变更面板/);

  // Round 2 P1 #1 Case 2: Custom layout with Diff tab present but inactive -> blocked until activated!
  const inactiveDiffLayout: LayoutConfig = {
    ...SAFE_LAYOUT,
    root: {
      type: "tabs",
      id: "custom-tabs",
      active_tab: "session",
      tabs: [
        { id: "t-sess", title: "会话", panel_type: "session", plugin_id: null },
        { id: "t-diff", title: "Diff", panel_type: "diff", plugin_id: null },
      ],
    },
  };
  assert.equal(layoutHasPanel(inactiveDiffLayout, "diff"), true);
  assert.equal(layoutPanelIsActive(inactiveDiffLayout, "diff"), false);
  assert.equal(layoutPanelIsActive(activatePanel(inactiveDiffLayout, "diff"), "diff"), true);
  assert.equal(
    checkTeamIntegrationApproval({
      team,
      project,
      activeProjectId: "proj-1",
      activeSessionId: "sess-1",
      reviewedDiff: validProof,
      mountedCm6Proof: null,
      diffSurfaceAvailable: true,
      diffVisible: false,
      currentDiffGen: 7,
    }).ready,
    false
  );

  // Round 2 P1 #1 Case 3: Diff downloaded & panel visible, but CM6 failed to mount (`mountedCm6Proof: null`) -> BLOCKED!
  const mountFailed = checkTeamIntegrationApproval({
    team,
    project,
    activeProjectId: "proj-1",
    activeSessionId: "sess-1",
    reviewedDiff: validProof,
    mountedCm6Proof: null,
    diffSurfaceAvailable: true,
    diffVisible: true,
    currentDiffGen: 7,
  });
  assert.equal(mountFailed.ready, false);
  assert.match(mountFailed.blockReason ?? "", /尚未加载完成/);

  // Mutating ONLY expected_target_sha or test_digest MUST invalidate old review proof!
  const targetMoved = checkTeamIntegrationApproval({
    team: {
      ...team,
      integration_proposal: { ...team.integration_proposal!, expected_target_sha: "e".repeat(40) },
    },
    project,
    activeProjectId: "proj-1",
    activeSessionId: "sess-1",
    reviewedDiff: validProof,
    mountedCm6Proof: validMounted,
    diffSurfaceAvailable: true,
    diffVisible: true,
    currentDiffGen: 7,
  });
  assert.equal(targetMoved.ready, false);

  const testDigestChanged = checkTeamIntegrationApproval({
    team: {
      ...team,
      integration_proposal: { ...team.integration_proposal!, test_digest: "f".repeat(64) },
    },
    project,
    activeProjectId: "proj-1",
    activeSessionId: "sess-1",
    reviewedDiff: validProof,
    mountedCm6Proof: validMounted,
    diffSurfaceAvailable: true,
    diffVisible: true,
    currentDiffGen: 7,
  });
  assert.equal(testDigestChanged.ready, false);

  // Missing diff_object_sha256 on proposal MUST block approval (digest is mandatory)
  const missingDigest = checkTeamIntegrationApproval({
    team: {
      ...team,
      integration_proposal: { ...team.integration_proposal!, diff_object_sha256: "" },
    },
    project,
    activeProjectId: "proj-1",
    activeSessionId: "sess-1",
    reviewedDiff: validProof,
    mountedCm6Proof: validMounted,
    diffSurfaceAvailable: true,
    diffVisible: true,
    currentDiffGen: 7,
  });
  assert.equal(missingDigest.ready, false);

  // Hidden/occluded CM6 or changed displayGen or switched session/project MUST block approval
  assert.equal(
    checkTeamIntegrationApproval({
      team,
      project,
      activeProjectId: "proj-1",
      activeSessionId: "sess-1",
      reviewedDiff: validProof,
      mountedCm6Proof: validMounted,
      diffSurfaceAvailable: true,
      diffVisible: false,
      currentDiffGen: 7,
    }).ready,
    false
  );
  assert.equal(
    checkTeamIntegrationApproval({
      team,
      project,
      activeProjectId: "proj-1",
      activeSessionId: "sess-1",
      reviewedDiff: validProof,
      mountedCm6Proof: validMounted,
      diffSurfaceAvailable: true,
      diffVisible: true,
      currentDiffGen: 8,
    }).ready,
    false
  );
  assert.equal(
    checkTeamIntegrationApproval({
      team,
      project,
      activeProjectId: "proj-2",
      activeSessionId: "sess-1",
      reviewedDiff: validProof,
      mountedCm6Proof: validMounted,
      diffSurfaceAvailable: true,
      diffVisible: true,
      currentDiffGen: 7,
    }).ready,
    false
  );
  assert.equal(
    checkTeamIntegrationApproval({
      team,
      project,
      activeProjectId: "proj-1",
      activeSessionId: "sess-2",
      reviewedDiff: validProof,
      mountedCm6Proof: validMounted,
      diffSurfaceAvailable: true,
      diffVisible: true,
      currentDiffGen: 7,
    }).ready,
    false
  );

  // Passes ONLY when every binding field, digest, scope, displayGen, layout surface, visibility & REAL CM6 mount match
  const ok = checkTeamIntegrationApproval({
    team,
    project,
    activeProjectId: "proj-1",
    activeSessionId: "sess-1",
    reviewedDiff: validProof,
    mountedCm6Proof: validMounted,
    diffSurfaceAvailable: true,
    diffVisible: true,
    currentDiffGen: 7,
  });
  assert.equal(ok.ready, true);
  assert.deepEqual(ok.binding, {
    team_id: "team-1",
    candidate_sha: candSha,
    expected_target_sha: targetSha,
    test_digest: testDigest,
    policy_version: 2,
  });
});

test("P1 #2 & P1 #3: integration diff verifies per-page ownership, contiguous offset, real SHA-256, fatal UTF-8, and 64 MiB limit", async () => {
  const fullText = "diff --git a/你好.py b/你好.py\n+print('世界🚀')\n";
  const rawBytes = Buffer.from(fullText, "utf8");
  const realDigest = sha256(rawBytes);
  assert.equal(await sha256HexBytes(rawBytes), realDigest);

  // Split right inside multi-byte UTF-8 sequence of '世'
  const splitAt = rawBytes.indexOf(Buffer.from("世", "utf8")) + 1;
  const page1Bytes = rawBytes.subarray(0, splitAt);
  const page2Bytes = rawBytes.subarray(splitAt);
  const expected = {
    teamId: "team-1",
    candidateSha: "a".repeat(40),
    expectedTargetSha: "b".repeat(40),
    diffObjectSha256: realDigest,
    totalBytes: rawBytes.length,
  };

  const pages: V2TeamIntegrationDiffPage[] = [
    {
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      expected_target_sha: "b".repeat(40),
      diff_object_sha256: realDigest,
      diff_complete: true,
      offset: 0,
      limit: 64,
      chunk_bytes: page1Bytes.length,
      total_bytes: rawBytes.length,
      has_more: true,
      next_offset: page1Bytes.length,
      chunk_b64: page1Bytes.toString("base64"),
    },
    {
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      expected_target_sha: "b".repeat(40),
      diff_object_sha256: realDigest,
      diff_complete: true,
      offset: page1Bytes.length,
      limit: 64,
      chunk_bytes: page2Bytes.length,
      total_bytes: rawBytes.length,
      has_more: false,
      next_offset: rawBytes.length,
      chunk_b64: page2Bytes.toString("base64"),
    },
  ];
  let idx = 0;
  const result = await readFullTeamIntegrationDiff(expected, async () => pages[idx++], () => false);
  assert.ok(result);
  assert.equal(result.text, fullText);
  assert.equal(result.complete, true);
  assert.equal(result.diffObjectSha256, realDigest);

  // Astra counterexample: declared digest of AB, both pages return A with offset=0 -> MUST REJECT!
  const abBytes = Buffer.from("AB", "utf8");
  const aBytes = Buffer.from("A", "utf8");
  const abDigest = sha256(abBytes);
  let dupIdx = 0;
  await assert.rejects(
    readFullTeamIntegrationDiff(
      { ...expected, diffObjectSha256: abDigest, totalBytes: 2 },
      async () => ({
        ...pages[0],
        diff_object_sha256: abDigest,
        offset: 0,
        chunk_bytes: 1,
        total_bytes: 2,
        has_more: dupIdx++ === 0,
        next_offset: dupIdx === 1 ? 1 : 2,
        chunk_b64: aBytes.toString("base64"),
      }),
      () => false
    ),
    /ERR_DIFF_OFFSET_MISMATCH|ERR_DIFF_DIGEST_MISMATCH/
  );

  // Even with forged contiguous offsets, wrong actual bytes fail real SHA-256 verification!
  let spoofIdx = 0;
  await assert.rejects(
    readFullTeamIntegrationDiff(
      { ...expected, diffObjectSha256: abDigest, totalBytes: 2 },
      async (offset) => ({
        ...pages[0],
        diff_object_sha256: abDigest,
        offset,
        chunk_bytes: 1,
        total_bytes: 2,
        has_more: spoofIdx++ === 0,
        next_offset: offset + 1,
        chunk_b64: aBytes.toString("base64"),
      }),
      () => false
    ),
    /ERR_DIFF_DIGEST_MISMATCH/
  );

  // Invalid UTF-8 bytes (lossy replacement) MUST be rejected so corrupted diff cannot be approved
  const badUtf8 = new Uint8Array([0xff, 0xfe, 0x80]);
  const badDigest = sha256(badUtf8);
  await assert.rejects(
    readFullTeamIntegrationDiff(
      { ...expected, diffObjectSha256: badDigest, totalBytes: badUtf8.length },
      async () => ({
        ...pages[0],
        diff_object_sha256: badDigest,
        offset: 0,
        chunk_bytes: badUtf8.length,
        total_bytes: badUtf8.length,
        has_more: false,
        next_offset: badUtf8.length,
        chunk_b64: Buffer.from(badUtf8).toString("base64"),
      }),
      () => false
    ),
    /ERR_DIFF_DECODE_FAILED/
  );

  // P1 #3: IPC validator unified at 64 MiB — crossing 50 MiB (52_559_872) & 64 MiB last page succeed!
  assert.equal(validate.MAX_TEAM_INTEGRATION_DIFF_BYTES, MAX_TEAM_INTEGRATION_DIFF_BYTES);
  assert.equal(
    validate.v2TeamIntegrationDiff({
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      offset: 52_559_872,
      limit: 128 * 1024,
    }).offset,
    52_559_872
  );
  assert.equal(
    validate.v2TeamIntegrationDiff({
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      offset: 64 * 1024 * 1024 - 128 * 1024,
      limit: 128 * 1024,
    }).offset,
    64 * 1024 * 1024 - 128 * 1024
  );
  assert.throws(() =>
    validate.v2TeamIntegrationDiff({
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      offset: 64 * 1024 * 1024 + 1,
      limit: 128 * 1024,
    })
  );
});

test("P1 #9: resume payload omits default pending_input_action, requires explicit choice on ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED, and drops hidden role overrides", () => {
  assert.equal(
    isPendingInputActionRequiredError("ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED: retiring worker has 1 undelivered steer"),
    true
  );
  assert.match(
    describeTeamError("ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED: 1 pending"),
    /迁移.*丢弃/
  );

  const targetNeon = formatResolvedTargetKey("antigravity", "gemini-4-neon-high", "high");
  const targetAstra = formatResolvedTargetKey("codex", "gpt-6.3-astra", "high");
  const targetModelB = formatResolvedTargetKey("codex", "gpt-model-b", "medium");
  const opts: TeamSubstituteOption[] = [
    {
      value: "alias:dev",
      label: "@dev (antigravity · gemini-4-neon-high)",
      resolvedTargetKey: targetNeon,
      binding: { harness: "antigravity", model: "gemini-4-neon-high", effort: "high" },
    },
    {
      value: "alias:astra",
      label: "@astra (codex · gpt-6.3-astra)",
      resolvedTargetKey: targetAstra,
      binding: { harness: "codex", model: "gpt-6.3-astra", effort: "high" },
    },
  ];
  const selDev = { implementer: { value: "alias:dev", confirmedTargetKey: targetNeon } };
  const selAstra = { implementer: { value: "alias:astra", confirmedTargetKey: targetAstra } };
  const selEmpty = { implementer: undefined };

  const comboDev = rebindComboKey(["implementer"], selDev, opts);
  const comboAstra = rebindComboKey(["implementer"], selAstra, opts);
  const comboEmpty = rebindComboKey(["implementer"], selEmpty, opts);

  // Hidden/stale role override (`reviewer`) is dropped; initial pending_input_action is omitted (NOT "migrate")
  // AND submitted binding pins concrete `{ harness, model, effort }` (no mutable alias)!
  const initial = buildTeamResumePayload({
    visibleMissingRoles: ["implementer"],
    rebindSelections: {
      ...selDev,
      reviewer: { value: "alias:astra", confirmedTargetKey: targetAstra },
    },
    substituteOptions: opts,
    pendingInputAction: "",
    pendingInputSelectorVisible: true,
    pendingActionComboKey: comboDev,
    currentComboKey: comboDev,
    requirePendingInputAction: false,
  });
  assert.equal(initial.ok, true);
  if (initial.ok) {
    assert.deepEqual(initial.roleBindings, {
      implementer: { harness: "antigravity", model: "gemini-4-neon-high", effort: "high" },
    });
    assert.equal(initial.pendingInputAction, undefined);
  }

  // Round 2 P1 #3 Case 1: Picked `discard`, then reverted to "保持原绑定" (selector hidden) -> MUST NOT submit `discard`!
  const hiddenDiscard = buildTeamResumePayload({
    visibleMissingRoles: ["implementer"],
    rebindSelections: selEmpty,
    substituteOptions: opts,
    pendingInputAction: "discard",
    pendingInputSelectorVisible: false,
    pendingActionComboKey: comboDev,
    currentComboKey: comboEmpty,
    requirePendingInputAction: false,
  });
  assert.equal(hiddenDiscard.ok, true);
  if (hiddenDiscard.ok) {
    assert.equal(hiddenDiscard.roleBindings, undefined);
    assert.equal(hiddenDiscard.pendingInputAction, undefined);
  }

  // Round 2 P1 #3 Case 2: Picked `discard` for @dev, then switched substitute to @astra -> stale `discard` MUST NOT carry over!
  const changedTarget = buildTeamResumePayload({
    visibleMissingRoles: ["implementer"],
    rebindSelections: selAstra,
    substituteOptions: opts,
    pendingInputAction: "discard",
    pendingInputSelectorVisible: true,
    pendingActionComboKey: comboDev,
    currentComboKey: comboAstra,
    requirePendingInputAction: false,
  });
  assert.equal(changedTarget.ok, true);
  if (changedTarget.ok) {
    assert.deepEqual(changedTarget.roleBindings, {
      implementer: { harness: "codex", model: "gpt-6.3-astra", effort: "high" },
    });
    assert.equal(changedTarget.pendingInputAction, undefined);
  }

  // Round 3 P1 #2a: Same-name alias `@dev` repointed from Model A -> Model B after catalog refresh!
  // Combo key MUST change, inspection MUST flag target_changed, and buildTeamResumePayload MUST block!
  const optsRepointed: TeamSubstituteOption[] = [
    {
      value: "alias:dev",
      label: "@dev (codex · gpt-model-b)",
      resolvedTargetKey: targetModelB,
      binding: { harness: "codex", model: "gpt-model-b", effort: "medium" },
    },
  ];
  const comboRepointed = rebindComboKey(["implementer"], selDev, optsRepointed);
  assert.notEqual(comboRepointed, comboDev, "alias repointing MUST change comboKey");
  assert.equal(
    inspectRebindSelections(["implementer"], selDev, optsRepointed).invalidRoles[0]?.reason,
    "target_changed"
  );
  const blockedRepointed = buildTeamResumePayload({
    visibleMissingRoles: ["implementer"],
    rebindSelections: selDev,
    substituteOptions: optsRepointed,
    pendingInputAction: "discard",
    pendingInputSelectorVisible: true,
    pendingActionComboKey: comboDev,
    currentComboKey: comboRepointed,
    requirePendingInputAction: false,
  });
  assert.equal(blockedRepointed.ok, false);

  // Round 3 P1 #2b: Selected option disappears (catalog refresh / strict filter -> substituteOptions=[])!
  // MUST return `{ ok: false }` — NEVER `{ ok: true, pendingInputAction: "discard" }` with empty roleBindings!
  assert.equal(
    inspectRebindSelections(["implementer"], selDev, []).invalidRoles[0]?.reason,
    "missing"
  );
  const blockedMissingOpt = buildTeamResumePayload({
    visibleMissingRoles: ["implementer"],
    rebindSelections: selDev,
    substituteOptions: [],
    pendingInputAction: "discard",
    pendingInputSelectorVisible: true,
    pendingActionComboKey: comboDev,
    currentComboKey: rebindComboKey(["implementer"], selDev, []),
    requirePendingInputAction: false,
  });
  assert.equal(blockedMissingOpt.ok, false);

  // When backend requires explicit decision and user has not chosen for current combo, MUST block locally
  const blocked = buildTeamResumePayload({
    visibleMissingRoles: ["implementer"],
    rebindSelections: selDev,
    substituteOptions: opts,
    pendingInputAction: "",
    pendingInputSelectorVisible: true,
    pendingActionComboKey: comboDev,
    currentComboKey: comboDev,
    requirePendingInputAction: true,
  });
  assert.equal(blocked.ok, false);

  // When user explicitly picks "discard" for the current visible combo, payload includes pinned target & discard cleanly
  const explicitDiscard = buildTeamResumePayload({
    visibleMissingRoles: ["implementer"],
    rebindSelections: selDev,
    substituteOptions: opts,
    pendingInputAction: "discard",
    pendingInputSelectorVisible: true,
    pendingActionComboKey: comboDev,
    currentComboKey: comboDev,
    requirePendingInputAction: true,
  });
  assert.equal(explicitDiscard.ok, true);
  if (explicitDiscard.ok) {
    assert.equal(explicitDiscard.pendingInputAction, "discard");
  }

  // Round 2 P1 #4: Template editor drafts are strictly isolated per projectId & version
  const tplDrafts = {
    "proj-a": { ...defaultTemplateEditorDraft(), name: "A v2", version: 2 },
    "proj-b": { ...defaultTemplateEditorDraft(), name: "B v1", version: 1 },
  };
  // Late save for proj-a v1 MUST NOT clear proj-a v2 or proj-b!
  const afterStaleSave = clearTemplateDraftIfMatching(tplDrafts, "proj-a", 1);
  assert.equal(afterStaleSave["proj-a"].name, "A v2");
  assert.equal(afterStaleSave["proj-b"].name, "B v1");
  // Exact version match for proj-a v2 clears ONLY proj-a, leaving proj-b untouched!
  const afterExactSave = clearTemplateDraftIfMatching(tplDrafts, "proj-a", 2);
  assert.equal(afterExactSave["proj-a"].name, "");
  assert.equal(afterExactSave["proj-b"].name, "B v1");
});

test("teamState guards paired-remote, validates templates & IPC args, and maps user decisions/errors", () => {
  assert.equal(canUseTeamMode({ pairedRemote: true, projectId: "proj-1" }).allowed, false);
  assert.equal(canUseTeamMode({ pairedRemote: false, projectId: null }).allowed, false);
  assert.equal(canUseTeamMode({ pairedRemote: false, projectId: "proj-1" }).allowed, true);
  assert.equal(
    isScopedResponseFresh({ expectedScope: "a", liveScope: "b", requestGen: 1, latestGen: 1 }),
    false
  );

  const badTpl = validateTeamTemplateForm({
    projectId: "proj-1",
    name: "   ",
    loopPolicy: "per_feature_review",
    maxReviewRounds: 3,
    roleBindings: { implementer: { alias: "neon" } },
  });
  assert.equal(badTpl.ok, false);

  const okTpl = validateTeamTemplateForm({
    projectId: "proj-1",
    name: "Neon + Astra",
    description: "标准修审流",
    loopPolicy: "per_feature_review",
    maxReviewRounds: 3,
    roleBindings: {
      lead: { alias: "neon" },
      implementer: { alias: "neon" },
      reviewer: { alias: "astra" },
    },
  });
  assert.equal(okTpl.ok, true);
  if (okTpl.ok) {
    assert.deepEqual(validate.v2TeamTemplateSave(okTpl.payload), okTpl.payload);
  }

  assert.throws(() =>
    validate.v2TeamApproveIntegration({
      team_id: "team-1",
      candidate_sha: "not-a-sha",
      expected_target_sha: "b".repeat(40),
      test_digest: "c".repeat(64),
      policy_version: 0,
    })
  );
  assert.equal(
    validate.v2TeamApproveIntegration({
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      expected_target_sha: "b".repeat(40),
      test_digest: "sha256:abcdef1234567890",
      policy_version: 0,
    }).policy_version,
    0
  );

  const awaitingTeam = mockTeam({
    status: "awaiting_user",
    planning_completed: true,
    features: [
      {
        ...mockTeam().features[0],
        status: "awaiting_user",
        current_round: 3,
        max_rounds: 3,
      },
    ],
  });
  const decs = availableUserDecisions(awaitingTeam).map((d) => d.decision);
  assert.ok(decs.includes("continue_one_round"));
  assert.ok(decs.includes("accept_candidate"));
  assert.ok(decs.includes("cancel"));

  assert.match(describeTeamError("ERR_CAS_CONFLICT: target moved"), /合并已中止.*ERR_CAS_CONFLICT/);
  assert.match(describeTeamError("ERR_POLICY_CHANGED: stale policy"), /安全策略已变更/);

  const summary = planBlockingSummary({
    project_id: "proj-1",
    goal: "用 ghost 实现",
    template_id: null,
    target_branch: "main",
    loop_policy: "per_feature_review",
    combo_test_cmd: null,
    max_review_rounds: 3,
    budget_cap_usd: 20,
    role_bindings: {},
    unresolved_roles: [{ role: "implementer", token: "ghost", reason: "unknown alias" }],
    features: [],
    preflight_ok: false,
    requires_approval: false,
    missing_providers: [],
  });
  assert.match(summary ?? "", /不会自动替换模型/);
});

test("isTeamManagedGraph & collectTeamGraphIds identify team-owned graphs without guessing by title", () => {
  assert.equal(TEAM_STATUS_META.awaiting_integration.label, "等待你批准发布");

  const wActive = mockWorker({ worker_id: "w-a", active_graph_id: "graph-team-1" });
  const wCleared = mockWorker({ worker_id: "w-a", active_graph_id: null });
  const teamIds1 = collectTeamGraphIds({
    workers: [wActive],
    approvals: [
      { graph_id: "graph-team-2", team_id: "team-1" },
      { graph_id: "graph-user-1", team_id: null },
    ],
  });
  assert.equal(isTeamManagedGraph({ id: "graph-team-1" }, teamIds1), true);
  assert.equal(isTeamManagedGraph({ id: "graph-team-2" }, teamIds1), true);
  assert.equal(isTeamManagedGraph({ id: "graph-user-1" }, teamIds1), false);

  // Monotonic cache remembers observed team graph IDs even after active_graph_id clears to null.
  const teamIds2 = collectTeamGraphIds({ workers: [wCleared], previous: teamIds1 });
  assert.equal(isTeamManagedGraph({ id: "graph-team-1" }, teamIds2), true);

  // Backend owner.team_id or direct team_id is authoritative even with an empty set.
  assert.equal(
    isTeamManagedGraph({ id: "graph-backend-owned", owner: { team_id: "team-9" } }),
    true
  );
  assert.equal(
    isTeamManagedGraph({ id: "graph-backend-direct", team_id: "team-10" }),
    true
  );
  assert.equal(
    isTeamManagedGraph({ id: "graph-user-with-lead-title", owner: { team_id: null } }, teamIds2),
    false
  );
});
