import type {
  GraphSummary,
  V2Approval,
  V2MissingProviderDetail,
  V2ParsedTeamPlan,
  V2PendingInputAction,
  V2Project,
  V2ReviewFinding,
  V2ReviewReport,
  V2RoleBindingInput,
  V2TeamApproveIntegrationInput,
  V2TeamFeature,
  V2TeamFeatureStatus,
  V2TeamIntegrationDiffPage,
  V2TeamListCursor,
  V2TeamLoopPolicy,
  V2TeamRun,
  V2TeamRunStatus,
  V2TeamTemplateSaveInput,
  V2TeamUserDecisionKind,
  V2TeamWorker,
  V2TeamWorkerMessage,
  V2TeamWorkerStatus,
} from "../shared/types";
import { errorText } from "./errors";
import { featureNameUnder } from "./teamFeatures";

export type TeamBadgeTone = "ok" | "running" | "warn" | "danger" | "idle";

/** Must match `crates/wovra-m1/src/git_iso.rs::MAX_DIFF_BYTES` (64 MiB). */
export const MAX_TEAM_INTEGRATION_DIFF_BYTES = 64 * 1024 * 1024;
export const MAX_REVIEW_FINDINGS_DISPLAY = 100;
const MAX_REVIEW_SUMMARY_CHARS = 4000;
const MAX_REVIEW_FILE_CHARS = 512;
const MAX_REVIEW_ISSUE_CHARS = 2000;
const MAX_REVIEW_SUGGESTION_CHARS = 2000;
const SHA256_HEX = /^[0-9a-fA-F]{64}$/;
const STRICT_B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export const TEAM_STATUS_META: Record<
  V2TeamRunStatus,
  { label: string; tone: TeamBadgeTone; active: boolean; terminal: boolean }
> = {
  planning: { label: "规划中", tone: "running", active: true, terminal: false },
  awaiting_auth: { label: "需要登录", tone: "warn", active: false, terminal: false },
  awaiting_approval: { label: "待批准", tone: "warn", active: false, terminal: false },
  running: { label: "运行中", tone: "running", active: true, terminal: false },
  stopping: { label: "停止中", tone: "warn", active: false, terminal: false },
  awaiting_user: { label: "待确认", tone: "warn", active: false, terminal: false },
  awaiting_integration: { label: "等待你批准发布", tone: "warn", active: false, terminal: false },
  completed: { label: "已完成", tone: "ok", active: false, terminal: true },
  paused: { label: "已暂停", tone: "idle", active: false, terminal: false },
  failed: { label: "失败", tone: "danger", active: false, terminal: true },
  cancelled: { label: "已取消", tone: "idle", active: false, terminal: true },
};

export const FEATURE_STATUS_META: Record<
  V2TeamFeatureStatus,
  { label: string; tone: TeamBadgeTone }
> = {
  pending: { label: "待开始", tone: "idle" },
  implementing: { label: "实现中", tone: "running" },
  reviewing: { label: "审查中", tone: "running" },
  fixing: { label: "修复中", tone: "running" },
  passed: { label: "已通过", tone: "ok" },
  awaiting_user: { label: "待确认", tone: "warn" },
  failed: { label: "失败", tone: "danger" },
  cancelled: { label: "已取消", tone: "idle" },
};

export const WORKER_STATUS_META: Record<
  V2TeamWorkerStatus,
  { label: string; tone: TeamBadgeTone; terminal: boolean }
> = {
  pending: { label: "等待中", tone: "idle", terminal: false },
  running: { label: "运行中", tone: "running", terminal: false },
  waiting: { label: "待命", tone: "idle", terminal: false },
  stopping: { label: "停止中", tone: "warn", terminal: false },
  paused: { label: "已暂停", tone: "warn", terminal: false },
  completed: { label: "已完成", tone: "ok", terminal: true },
  failed: { label: "失败", tone: "danger", terminal: true },
  discarded: { label: "已丢弃", tone: "idle", terminal: true },
  cancelled: { label: "已取消", tone: "idle", terminal: true },
};

export const LOOP_POLICY_META: Record<
  V2TeamLoopPolicy,
  { label: string; shortLabel: string; description: string }
> = {
  per_feature_review: {
    label: "逐项实现与审查",
    shortLabel: "逐项审查",
    description: "逐项实现并审查，发现严重问题后自动修复",
  },
  compete_and_select: {
    label: "多方案并行对比",
    shortLabel: "方案对比",
    description: "多个方案独立实现，确认后采用所选结果",
  },
  parallel_and_verify: {
    label: "并行实现与统一验收",
    shortLabel: "并行验收",
    description: "多项并行实现，通过审查后统一验证",
  },
};

export const ROLE_LABELS: Record<string, string> = {
  lead: "编排",
  implementer: "实现",
  reviewer: "审查",
  frontend: "前端",
  backend: "后端",
  candidate_a: "方案 A",
  candidate_b: "方案 B",
};

export function roleLabel(role: string): string {
  return ROLE_LABELS[role] ?? role;
}

export function loopPolicyLabel(policy: string): string {
  return LOOP_POLICY_META[policy as V2TeamLoopPolicy]?.shortLabel ?? policy;
}

export const NON_TERMINAL_TEAM_STATUSES: readonly V2TeamRunStatus[] = [
  "planning",
  "awaiting_auth",
  "awaiting_approval",
  "running",
  "stopping",
  "awaiting_user",
  "awaiting_integration",
  "paused",
];

export function isTeamActiveStatus(status: V2TeamRunStatus): boolean {
  return (
    status === "planning" ||
    status === "running" ||
    status === "awaiting_approval" ||
    status === "awaiting_integration" ||
    status === "awaiting_user" ||
    status === "awaiting_auth" ||
    status === "stopping"
  );
}

export function isTeamRunningStatus(status: V2TeamRunStatus): boolean {
  return status === "planning" || status === "running" || status === "stopping";
}

export function isTeamTerminalStatus(status: V2TeamRunStatus): boolean {
  return status === "completed" || status === "failed" || status === "cancelled";
}

export function canUseTeamMode(opts: {
  pairedRemote: boolean;
  projectId: string | null;
}): { allowed: boolean; reason: string | null } {
  if (opts.pairedRemote) {
    return {
      allowed: false,
      reason: "当前远程设备不支持在本地运行协同",
    };
  }
  if (!opts.projectId) {
    return {
      allowed: false,
      reason: "请先打开一个本地项目",
    };
  }
  return { allowed: true, reason: null };
}

/**
 * Checks whether an async response still belongs to the currently active scope and generation.
 * Rejects stale responses across project/session/team/worker switches or superseding requests.
 */
export function isScopedResponseFresh(opts: {
  expectedScope: string;
  liveScope: string;
  requestGen: number;
  latestGen: number;
}): boolean {
  return opts.expectedScope === opts.liveScope && opts.requestGen === opts.latestGen;
}

function shouldReplaceTeam(
  cur: V2TeamRun,
  incoming: V2TeamRun,
  preferExistingOnTie = false
): boolean {
  if (incoming.version > cur.version) return true;
  if (incoming.version < cur.version) return false;
  if (incoming.updated_at_ms > cur.updated_at_ms) return true;
  if (incoming.updated_at_ms < cur.updated_at_ms) return false;
  return !preferExistingOnTie;
}

/**
 * Compares worker updates without inventing a non-monotonic priority between `waiting`, `running`,
 * and `paused` (since `waiting <-> running` cycles legitimately at the same millisecond).
 * Only strictly monotonic progressions (`stop_gen`, `terminal`, `updated_at_ms`, `current_round`,
 * and initial `pending -> non-pending`) can override; on ties, `preferExistingOnTie` keeps the
 * live pushed state intact!
 */
function shouldReplaceWorker(
  cur: V2TeamWorker,
  incoming: V2TeamWorker,
  preferExistingOnTie = false
): boolean {
  const curStop = cur.stop_gen ?? 0;
  const nextStop = incoming.stop_gen ?? 0;
  if (nextStop > curStop) return true;
  if (nextStop < curStop) return false;
  const curTerm = WORKER_STATUS_META[cur.status]?.terminal ?? false;
  const nextTerm = WORKER_STATUS_META[incoming.status]?.terminal ?? false;
  if (curTerm && !nextTerm) return false;
  if (!curTerm && nextTerm) return true;
  if (incoming.updated_at_ms !== cur.updated_at_ms) {
    return incoming.updated_at_ms > cur.updated_at_ms;
  }
  if (incoming.current_round !== cur.current_round) {
    return incoming.current_round > cur.current_round;
  }
  // Only `pending` -> started is irreversible at the same `(stop_gen, ms, round)`.
  if (cur.status !== "pending" && incoming.status === "pending") return false;
  if (cur.status === "pending" && incoming.status !== "pending") return true;
  return !preferExistingOnTie;
}

/**
 * Monotonically merges a `V2TeamRun` into a newest-first list without letting an older `version`
 * overwrite a newer snapshot of the same `team_id`.
 */
export function upsertTeamInList(list: V2TeamRun[], incoming: V2TeamRun): V2TeamRun[] {
  const idx = list.findIndex((t) => t.team_id === incoming.team_id);
  if (idx >= 0) {
    if (!shouldReplaceTeam(list[idx], incoming)) return list;
    const next = [...list];
    next[idx] = incoming;
    return next;
  }
  return [incoming, ...list].sort(
    (a, b) => b.created_at_ms - a.created_at_ms || a.team_id.localeCompare(b.team_id)
  );
}

/**
 * Monotonically merges a full project team list snapshot (`v2.team.list`) against live state:
 * - Strictly filters to `projectId`
 * - Never lets a stale snapshot revert a newer `team.version` / `updated_at_ms`
 * - Retains teams seen via live events since the snapshot request started, plus active/pending
 *   teams and explicitly preserved IDs (so >50/200 history rows never hide an active/pending team).
 */
export function mergeTeamsSnapshot(
  current: V2TeamRun[],
  incoming: V2TeamRun[],
  opts: {
    projectId: string;
    seenSinceReqStart?: ReadonlySet<string>;
    preserveIds?: ReadonlySet<string>;
  }
): V2TeamRun[] {
  const byId = new Map<string, V2TeamRun>();
  const incomingIds = new Set<string>();

  for (const t of current) {
    if (t.project_id === opts.projectId) {
      byId.set(t.team_id, t);
    }
  }

  for (const t of incoming) {
    if (t.project_id !== opts.projectId) continue;
    incomingIds.add(t.team_id);
    const cur = byId.get(t.team_id);
    // Snapshot merges prefer existing live pushes on exact version/timestamp ties.
    if (!cur || shouldReplaceTeam(cur, t, true)) {
      byId.set(t.team_id, t);
    }
  }

  const out: V2TeamRun[] = [];
  for (const t of byId.values()) {
    const keep =
      incomingIds.has(t.team_id) ||
      Boolean(opts.seenSinceReqStart?.has(t.team_id)) ||
      Boolean(opts.preserveIds?.has(t.team_id)) ||
      isTeamActiveStatus(t.status);
    if (keep) out.push(t);
  }

  return out.sort(
    (a, b) => b.created_at_ms - a.created_at_ms || a.team_id.localeCompare(b.team_id)
  );
}

/**
 * Monotonically merges a `V2TeamWorker` into a worker list, preventing stale snapshots or late
 * command responses from reverting a newer `stop_gen`, terminal state, or `updated_at_ms`.
 * On exact ties `(stop_gen, terminal, updated_at_ms, current_round, non-pending)`,
 * `preferExistingOnTie` keeps the existing live worker intact.
 */
export function upsertWorkerInList(
  list: V2TeamWorker[],
  incoming: V2TeamWorker,
  preferExistingOnTie = false
): V2TeamWorker[] {
  const idx = list.findIndex((w) => w.worker_id === incoming.worker_id);
  if (idx >= 0) {
    if (!shouldReplaceWorker(list[idx], incoming, preferExistingOnTie)) return list;
    const next = [...list];
    next[idx] = incoming;
    return next;
  }
  return [...list, incoming].sort(
    (a, b) => a.created_at_ms - b.created_at_ms || a.worker_id.localeCompare(b.worker_id)
  );
}

/**
 * Additive-only monotonic merge of workers (used by `v2.team.create` / `TEAM_UPSERT`).
 * NEVER prunes existing workers that were already delivered via live pushes, and prefers existing
 * live state on ties so late create/write responses cannot delete or regress newer workers.
 */
export function mergeWorkersAdditive(
  current: V2TeamWorker[],
  incoming: V2TeamWorker[],
  teamId: string
): V2TeamWorker[] {
  const byId = new Map<string, V2TeamWorker>();
  for (const w of current) {
    if (w.team_id === teamId) byId.set(w.worker_id, w);
  }
  for (const w of incoming) {
    if (w.team_id !== teamId) continue;
    const cur = byId.get(w.worker_id);
    if (!cur || shouldReplaceWorker(cur, w, true)) {
      byId.set(w.worker_id, w);
    }
  }
  return [...byId.values()].sort(
    (a, b) => a.created_at_ms - b.created_at_ms || a.worker_id.localeCompare(b.worker_id)
  );
}

/**
 * Monotonically merges a `v2.team.get` worker snapshot against live worker updates:
 * - Preserves workers created after the detail request was issued (`seenSinceReqStart`).
 * - On exact ties `(stop_gen, terminal, updated_at_ms, current_round, non-pending)`, ONLY defers
 *   to existing memory when that worker received a live update AFTER this `team.get` started
 *   (`seenSinceReqStart.has(worker_id)`). If NO live update arrived during the request (e.g. a
 *   missed `paused` event after `stopping`, or reconciling after a stale command), this fresh
 *   authoritative read wins!
 */
export function mergeWorkersSnapshot(
  current: V2TeamWorker[],
  incoming: V2TeamWorker[],
  opts: { teamId: string; seenSinceReqStart?: ReadonlySet<string> }
): V2TeamWorker[] {
  const byId = new Map<string, V2TeamWorker>();
  const incomingIds = new Set<string>();

  for (const w of current) {
    if (w.team_id === opts.teamId) {
      byId.set(w.worker_id, w);
    }
  }
  for (const w of incoming) {
    if (w.team_id !== opts.teamId) continue;
    incomingIds.add(w.worker_id);
    const cur = byId.get(w.worker_id);
    const sawUpdateDuringReq = Boolean(opts.seenSinceReqStart?.has(w.worker_id));
    if (!cur || shouldReplaceWorker(cur, w, sawUpdateDuringReq)) {
      byId.set(w.worker_id, w);
    }
  }

  const out: V2TeamWorker[] = [];
  for (const w of byId.values()) {
    if (incomingIds.has(w.worker_id) || opts.seenSinceReqStart?.has(w.worker_id)) {
      out.push(w);
    }
  }
  return out.sort(
    (a, b) => a.created_at_ms - b.created_at_ms || a.worker_id.localeCompare(b.worker_id)
  );
}

export interface TeamStoreState {
  projectId: string | null;
  teams: V2TeamRun[];
  workersByTeam: Record<string, V2TeamWorker[]>;
  selection: { teamId: string | null; workerId: string | null };
  teamsTruncated: boolean;
  teamsNextOffset: number | null;
  teamsNextCursor: V2TeamListCursor | null;
}

export function initialTeamStoreState(projectId: string | null = null): TeamStoreState {
  return {
    projectId,
    teams: [],
    workersByTeam: {},
    selection: { teamId: null, workerId: null },
    teamsTruncated: false,
    teamsNextOffset: null,
    teamsNextCursor: null,
  };
}

export type TeamStoreAction =
  | { type: "RESET_PROJECT"; projectId: string | null }
  | {
      type: "TEAMS_SNAPSHOT";
      projectId: string;
      incoming: V2TeamRun[];
      seenSinceReqStart?: ReadonlySet<string>;
      preserveIds?: ReadonlySet<string>;
      activeSessionId: string;
      truncated: boolean;
      nextOffset?: number | null;
      nextCursor?: V2TeamListCursor | null;
    }
  | {
      type: "TEAMS_APPEND_PAGE";
      projectId: string;
      incoming: V2TeamRun[];
      hasMore: boolean;
      nextOffset: number | null;
      nextCursor?: V2TeamListCursor | null;
    }
  | {
      type: "TEAM_UPSERT";
      projectId: string;
      team: V2TeamRun;
      workers?: V2TeamWorker[];
      selectTeam?: boolean;
      selectWorkerId?: string | null;
    }
  | {
      type: "TEAM_DETAIL_SNAPSHOT";
      projectId: string;
      team: V2TeamRun;
      workers: V2TeamWorker[];
      seenSinceReqStart?: ReadonlySet<string>;
    }
  | {
      type: "WORKER_PUSH";
      projectId: string;
      worker: V2TeamWorker;
      payloadProjectId?: string | null;
    }
  | {
      type: "WORKER_CMD_RESPONSE";
      projectId: string;
      worker: V2TeamWorker;
      seenSinceReqStart?: ReadonlySet<string>;
      payloadProjectId?: string | null;
    }
  | { type: "SELECT_TEAM"; teamId: string | null }
  | { type: "SELECT_WORKER"; workerId: string | null }
  | { type: "OPEN_TEAM_WORKER"; teamId?: string; workerId?: string }
  | { type: "SESSION_CHANGED"; activeSessionId: string; sessionChanged: boolean };

/**
 * Single queue-ordered pure reducer for Team runs, Workers, and atomic `(teamId, workerId)`
 * selection: separates live pushes (`WORKER_PUSH`), command responses (`WORKER_CMD_RESPONSE`),
 * and authoritative detail snapshots (`TEAM_DETAIL_SNAPSHOT`) so late responses never regress
 * live pushes while fresh authoritative reads always reconcile missed events.
 */
export function teamStoreReducer(
  state: TeamStoreState,
  action: TeamStoreAction
): TeamStoreState {
  switch (action.type) {
    case "RESET_PROJECT":
      return initialTeamStoreState(action.projectId);

    case "TEAMS_SNAPSHOT": {
      if (state.projectId !== action.projectId) return state;
      const preserve = new Set<string>(action.preserveIds ?? []);
      if (state.selection.teamId) preserve.add(state.selection.teamId);
      const nextTeams = mergeTeamsSnapshot(state.teams, action.incoming, {
        projectId: action.projectId,
        seenSinceReqStart: action.seenSinceReqStart,
        preserveIds: preserve,
      });
      const nextTeamId = resolveSelectedTeamId({
        currentSelectedTeamId: state.selection.teamId,
        teams: nextTeams,
        activeSessionId: action.activeSessionId,
        sessionChanged: false,
      });
      const nextSelection =
        nextTeamId === state.selection.teamId
          ? state.selection
          : { teamId: nextTeamId, workerId: null };
      return {
        ...state,
        teams: nextTeams,
        selection: nextSelection,
        teamsTruncated: action.truncated,
        teamsNextOffset: action.nextOffset !== undefined ? action.nextOffset : null,
        teamsNextCursor: action.nextCursor !== undefined ? action.nextCursor : null,
      };
    }

    case "TEAMS_APPEND_PAGE": {
      if (state.projectId !== action.projectId) return state;
      const byId = new Map<string, V2TeamRun>();
      for (const t of state.teams) {
        if (t.project_id === action.projectId) byId.set(t.team_id, t);
      }
      for (const t of action.incoming) {
        if (t.project_id !== action.projectId) continue;
        const cur = byId.get(t.team_id);
        if (!cur || shouldReplaceTeam(cur, t, true)) {
          byId.set(t.team_id, t);
        }
      }
      const nextTeams = [...byId.values()].sort(
        (a, b) => b.created_at_ms - a.created_at_ms || a.team_id.localeCompare(b.team_id)
      );
      return {
        ...state,
        teams: nextTeams,
        teamsTruncated: action.hasMore,
        teamsNextOffset: action.hasMore ? action.nextOffset : null,
        teamsNextCursor: action.hasMore ? (action.nextCursor ?? null) : null,
      };
    }

    case "TEAM_UPSERT": {
      if (state.projectId !== action.projectId || action.team.project_id !== action.projectId) {
        return state;
      }
      const tid = action.team.team_id;
      const existingTeam = state.teams.find((t) => t.team_id === tid) ?? null;
      const teamWasStale = Boolean(
        existingTeam && !shouldReplaceTeam(existingTeam, action.team, false)
      );
      const nextTeams = upsertTeamInList(state.teams, action.team);
      let nextWorkersByTeam = state.workersByTeam;
      if (action.workers && action.workers.length > 0) {
        // Additive merge ONLY: a late create/write response must NEVER delete live-pushed workers!
        const merged = mergeWorkersAdditive(state.workersByTeam[tid] ?? [], action.workers, tid);
        nextWorkersByTeam = { ...state.workersByTeam, [tid]: merged };
      }
      let nextSelection = state.selection;
      if (action.selectTeam && !teamWasStale) {
        const curWorkers = nextWorkersByTeam[tid] ?? [];
        const keepExistingWorker =
          state.selection.teamId === tid &&
          state.selection.workerId !== null &&
          curWorkers.some((w) => w.worker_id === state.selection.workerId);
        nextSelection = {
          teamId: tid,
          workerId: keepExistingWorker
            ? state.selection.workerId
            : action.selectWorkerId !== undefined
              ? action.selectWorkerId
              : (curWorkers[0]?.worker_id ?? null),
        };
      }
      return {
        ...state,
        teams: nextTeams,
        workersByTeam: nextWorkersByTeam,
        selection: nextSelection,
      };
    }

    case "TEAM_DETAIL_SNAPSHOT": {
      if (state.projectId !== action.projectId || action.team.project_id !== action.projectId) {
        return state;
      }
      const tid = action.team.team_id;
      const nextTeams = upsertTeamInList(state.teams, action.team);
      const mergedWorkers = mergeWorkersSnapshot(state.workersByTeam[tid] ?? [], action.workers, {
        teamId: tid,
        seenSinceReqStart: action.seenSinceReqStart,
      });
      const nextWorkersByTeam = { ...state.workersByTeam, [tid]: mergedWorkers };
      let nextSelection = state.selection;
      if (state.selection.teamId === tid) {
        const keepWorker =
          state.selection.workerId &&
          mergedWorkers.some((w) => w.worker_id === state.selection.workerId);
        nextSelection = {
          teamId: tid,
          workerId: keepWorker ? state.selection.workerId : (mergedWorkers[0]?.worker_id ?? null),
        };
      }
      return {
        ...state,
        teams: nextTeams,
        workersByTeam: nextWorkersByTeam,
        selection: nextSelection,
      };
    }

    case "WORKER_PUSH": {
      if (state.projectId !== action.projectId) return state;
      if (
        !isWorkerEventForActiveProject({
          activeProjectId: state.projectId,
          teams: state.teams,
          workerTeamId: action.worker.team_id,
          payloadProjectId: action.payloadProjectId ?? null,
        })
      ) {
        return state;
      }
      const tid = action.worker.team_id;
      // Live event stream pushes arrive in order, so same-ms transitions (e.g. waiting->running,
      // stopping->paused) advance immediately.
      const nextList = upsertWorkerInList(state.workersByTeam[tid] ?? [], action.worker, false);
      const nextSelection =
        state.selection.teamId === tid && !state.selection.workerId
          ? { teamId: tid, workerId: action.worker.worker_id }
          : state.selection;
      return {
        ...state,
        workersByTeam: { ...state.workersByTeam, [tid]: nextList },
        selection: nextSelection,
      };
    }

    case "WORKER_CMD_RESPONSE": {
      if (state.projectId !== action.projectId) return state;
      if (
        !isWorkerEventForActiveProject({
          activeProjectId: state.projectId,
          teams: state.teams,
          workerTeamId: action.worker.team_id,
          payloadProjectId: action.payloadProjectId ?? null,
        })
      ) {
        return state;
      }
      const tid = action.worker.team_id;
      // A command RPC response MUST NOT overwrite a same-order live update that arrived while the
      // command was in-flight (or when `seenSinceReqStart` is not provided, fail closed on ties).
      const sawNewerDuringCmd = action.seenSinceReqStart
        ? action.seenSinceReqStart.has(action.worker.worker_id)
        : true;
      const nextList = upsertWorkerInList(
        state.workersByTeam[tid] ?? [],
        action.worker,
        sawNewerDuringCmd
      );
      const nextSelection =
        state.selection.teamId === tid && !state.selection.workerId
          ? { teamId: tid, workerId: action.worker.worker_id }
          : state.selection;
      return {
        ...state,
        workersByTeam: { ...state.workersByTeam, [tid]: nextList },
        selection: nextSelection,
      };
    }

    case "SELECT_TEAM":
      return {
        ...state,
        selection: { teamId: action.teamId, workerId: null },
      };

    case "SELECT_WORKER":
      return {
        ...state,
        selection: { teamId: state.selection.teamId, workerId: action.workerId },
      };

    case "OPEN_TEAM_WORKER": {
      const nextTeamId = action.teamId ?? state.selection.teamId;
      const nextWorkerId =
        action.workerId !== undefined
          ? action.workerId
          : action.teamId && action.teamId !== state.selection.teamId
            ? null
            : state.selection.workerId;
      return {
        ...state,
        selection: { teamId: nextTeamId, workerId: nextWorkerId },
      };
    }

    case "SESSION_CHANGED": {
      if (state.teams.length === 0) return state;
      const nextTeamId = resolveSelectedTeamId({
        currentSelectedTeamId: state.selection.teamId,
        teams: state.teams,
        activeSessionId: action.activeSessionId,
        sessionChanged: action.sessionChanged,
      });
      if (nextTeamId === state.selection.teamId) return state;
      return {
        ...state,
        selection: { teamId: nextTeamId, workerId: null },
      };
    }
  }
}

export interface TeamListPageRequest {
  project_id?: string;
  session_id?: string;
  statuses?: V2TeamRunStatus[];
  offset?: number;
  cursor?: V2TeamListCursor;
  limit?: number;
}

export interface TeamListPageResponse {
  teams: V2TeamRun[];
  has_more?: boolean;
  next_offset?: number | null;
  next_cursor?: V2TeamListCursor | null;
}

export interface ProjectTeamsFetchResult {
  teams: V2TeamRun[];
  hasMore: boolean;
  nextOffset: number | null;
  nextCursor: V2TeamListCursor | null;
  supplementFailures: string[];
}

function isResponseTooLargeError(err: unknown): boolean {
  return errorText(err).includes("ERR_RESPONSE_TOO_LARGE");
}

function cursorsEqual(a: V2TeamListCursor | null, b: V2TeamListCursor | null): boolean {
  return Boolean(a && b && a.created_at_ms === b.created_at_ms && a.team_id === b.team_id);
}

/**
 * Calls `v2.team.list` with automatic limit-halving fallback if an older daemon or unexpectedly
 * large frame ever responds with `ERR_RESPONSE_TOO_LARGE`.
 */
export async function listTeamsWithFrameFallback(
  listTeams: (args: TeamListPageRequest) => Promise<TeamListPageResponse>,
  args: TeamListPageRequest
): Promise<TeamListPageResponse & { effectiveLimit: number }> {
  let limit = Math.max(1, Math.min(200, args.limit ?? 200));
  while (true) {
    try {
      const res = await listTeams({ ...args, limit });
      return { ...res, effectiveLimit: limit };
    } catch (err) {
      if (isResponseTooLargeError(err) && limit > 1) {
        limit = Math.max(1, Math.floor(limit / 2));
        continue;
      }
      throw err;
    }
  }
}

/**
 * Loads the newest project team page AND, whenever the project has more than one page (either
 * >200 teams or split by the backend 2 MiB frame budget), pages through ALL non-terminal /
 * actionable teams across the entire project using stable `(created_at_ms, team_id)` keyset
 * cursors (so teams completing in earlier pages NEVER skip older awaiting_integration teams at
 * page boundaries!). Also supplements the active session and any approval-referenced teams.
 */
export async function fetchProjectTeamsWithSupplement(opts: {
  projectId: string;
  activeSessionId?: string | null;
  pendingApprovalTeamIds?: readonly string[];
  listTeams: (args: TeamListPageRequest) => Promise<TeamListPageResponse>;
  getTeam: (teamId: string) => Promise<{ team: V2TeamRun }>;
  pageSize?: number;
  maxActionablePages?: number;
}): Promise<ProjectTeamsFetchResult> {
  const pageSize = Math.max(1, Math.min(200, opts.pageSize ?? 200));
  const maxActionablePages = Math.max(1, opts.maxActionablePages ?? 50);

  const page0 = await listTeamsWithFrameFallback(opts.listTeams, {
    project_id: opts.projectId,
    offset: 0,
    limit: pageSize,
  });
  const hasMore = Boolean(page0.has_more ?? page0.teams.length >= page0.effectiveLimit);
  // Only adopt keyset cursor when explicitly returned by the daemon; older offset-only daemons
  // reject unknown `cursor` fields with `deny_unknown_fields`.
  const nextCursor: V2TeamListCursor | null =
    hasMore && page0.next_cursor ? page0.next_cursor : null;
  const nextOffset =
    page0.next_offset !== undefined
      ? page0.next_offset
      : hasMore
        ? page0.teams.length
        : null;

  const incoming: V2TeamRun[] = [];
  const loadedIds = new Set<string>();
  const addTeam = (t: V2TeamRun) => {
    if (t.project_id === opts.projectId && !loadedIds.has(t.team_id)) {
      loadedIds.add(t.team_id);
      incoming.push(t);
    }
  };
  for (const t of page0.teams) addTeam(t);

  const supplementFailures: string[] = [];
  const extraTasks: Promise<void>[] = [];

  if (hasMore) {
    // 1) Page through ALL non-terminal / actionable teams project-wide by status filter using
    // stable keyset cursors (`created_at_ms DESC, team_id ASC`) so live completions NEVER shift
    // offsets and skip the 201st+ awaiting_integration team!
    extraTasks.push(
      (async () => {
        let cursor: V2TeamListCursor | null = null;
        let fallbackOffset = 0;
        let pages = 0;
        while (pages < maxActionablePages) {
          pages += 1;
          const req: TeamListPageRequest = cursor
            ? {
                project_id: opts.projectId,
                statuses: [...NON_TERMINAL_TEAM_STATUSES],
                cursor,
                limit: pageSize,
              }
            : {
                project_id: opts.projectId,
                statuses: [...NON_TERMINAL_TEAM_STATUSES],
                offset: fallbackOffset,
                limit: pageSize,
              };
          const res = await listTeamsWithFrameFallback(opts.listTeams, req);
          for (const t of res.teams) addTeam(t);
          const more = Boolean(res.has_more ?? res.teams.length >= res.effectiveLimit);
          if (!more || res.teams.length === 0) return;

          // Only use keyset `cursor` if the server explicitly emitted `next_cursor`; otherwise
          // continue strictly via `next_offset` / returned row count for offset-only daemons!
          if (res.next_cursor && !cursorsEqual(res.next_cursor, cursor)) {
            cursor = res.next_cursor;
            continue;
          }
          cursor = null;
          const nextOff = res.next_offset ?? fallbackOffset + res.teams.length;
          if (nextOff <= fallbackOffset) return;
          fallbackOffset = nextOff;
        }
        supplementFailures.push(
          `活跃/待处理团队超过 ${maxActionablePages} 页自动补查上限`
        );
      })().catch((err) => {
        supplementFailures.push(`全项目待处理/待发布团队补查失败：${describeTeamError(err)}`);
      })
    );

    // 2) Supplement active session's newest page so session-local history is also ready.
    if (opts.activeSessionId) {
      const sid = opts.activeSessionId;
      extraTasks.push(
        listTeamsWithFrameFallback(opts.listTeams, {
          project_id: opts.projectId,
          session_id: sid,
          offset: 0,
          limit: pageSize,
        })
          .then((sessRes) => {
            for (const t of sessRes.teams) addTeam(t);
          })
          .catch((err) => {
            supplementFailures.push(`当前会话(${sid})补查失败：${describeTeamError(err)}`);
          })
      );
    }
  }

  // 3) Defense-in-depth: fetch any approval-referenced team not yet loaded.
  const pendingIds = new Set(opts.pendingApprovalTeamIds ?? []);
  for (const tid of pendingIds) {
    if (!loadedIds.has(tid)) {
      extraTasks.push(
        opts
          .getTeam(tid)
          .then((d) => addTeam(d.team))
          .catch((err) => {
            supplementFailures.push(`待审批团队(${tid})补查失败：${describeTeamError(err)}`);
          })
      );
    }
  }

  if (extraTasks.length > 0) {
    await Promise.all(extraTasks);
  }

  return { teams: incoming, hasMore, nextOffset, nextCursor, supplementFailures };
}

/**
 * Coordinates `v2.team.get` authoritative detail refreshes with live `team.worker.updated` pushes
 * and concurrent `v2.team.worker.steer` commands so neither Promise completion order can regress
 * a worker or suppress a fresh authoritative read:
 * - Only live `team.worker.updated` pushes add to `activeDetailSeenSets`.
 * - `executeWorkerSteer` NEVER writes `res.worker` into store and NEVER poisons
 *   `activeDetailSeenSets`; it confirms the steer message and unconditionally initiates a fresh
 *   generation of `executeTeamDetailLoad` for the selected team.
 */
export interface TeamDetailCoordinatorContext {
  getScopeEpoch: () => number;
  getActiveProjectId: () => string | null;
  getSelectedTeamId: () => string | null;
  getSelectedWorkerId: () => string | null;
  isPairedRemote: () => boolean;
  nextDetailGen: () => number;
  getLatestDetailGen: () => number;
  activeDetailSeenSets: Map<string, Set<Set<string>>>;
  dispatch: (action: TeamStoreAction) => void;
  onTeamDetailApplied?: (team: V2TeamRun) => void;
  onSteerMessageConfirmed?: (workerId: string, teamId: string, message: V2TeamWorkerMessage) => void;
}

export async function executeTeamDetailLoad(
  ctx: TeamDetailCoordinatorContext,
  teamId: string | null,
  getTeam: (teamId: string) => Promise<{ team: V2TeamRun; workers: V2TeamWorker[] }>
): Promise<boolean> {
  if (!teamId || ctx.isPairedRemote()) return false;
  if (ctx.getSelectedTeamId() !== teamId) return false;
  const gen = ctx.nextDetailGen();
  const scopeEpoch = ctx.getScopeEpoch();
  const expectedProject = ctx.getActiveProjectId() ?? "";
  const seenWorkers = new Set<string>();
  let bucket = ctx.activeDetailSeenSets.get(teamId);
  if (!bucket) {
    bucket = new Set();
    ctx.activeDetailSeenSets.set(teamId, bucket);
  }
  bucket.add(seenWorkers);
  try {
    const res = await getTeam(teamId);
    if (
      scopeEpoch !== ctx.getScopeEpoch() ||
      !isScopedResponseFresh({
        expectedScope: `${expectedProject}:${teamId}`,
        liveScope: `${ctx.getActiveProjectId() ?? ""}:${ctx.getSelectedTeamId() ?? ""}`,
        requestGen: gen,
        latestGen: ctx.getLatestDetailGen(),
      })
    ) {
      return false;
    }
    if (res.team.project_id !== expectedProject) return false;
    ctx.dispatch({
      type: "TEAM_DETAIL_SNAPSHOT",
      projectId: expectedProject,
      team: res.team,
      workers: res.workers,
      seenSinceReqStart: seenWorkers,
    });
    ctx.onTeamDetailApplied?.(res.team);
    return true;
  } finally {
    const b = ctx.activeDetailSeenSets.get(teamId);
    if (b) {
      b.delete(seenWorkers);
      if (b.size === 0) ctx.activeDetailSeenSets.delete(teamId);
    }
  }
}

export async function executeWorkerSteer(
  ctx: TeamDetailCoordinatorContext,
  workerId: string,
  message: string,
  steerWorker: (
    workerId: string,
    message: string
  ) => Promise<{
    message: V2TeamWorkerMessage;
    worker: V2TeamWorker;
    reapproval_triggered: boolean;
  }>,
  refreshTeamDetail: (teamId: string) => Promise<void> | void
): Promise<{ ok: boolean; reapprovalTriggered: boolean }> {
  const scopeEpoch = ctx.getScopeEpoch();
  const projId = ctx.getActiveProjectId();
  if (!projId || ctx.isPairedRemote()) return { ok: false, reapprovalTriggered: false };
  const res = await steerWorker(workerId, message);
  if (scopeEpoch !== ctx.getScopeEpoch() || ctx.getActiveProjectId() !== projId) {
    return { ok: true, reapprovalTriggered: false };
  }
  // Confirm the steer message WITHOUT writing `res.worker` as a live worker event and WITHOUT
  // poisoning any in-flight `v2.team.get` seen-set; then unconditionally issue a fresh-generation
  // detail refresh for the active team so worker state converges to server ground truth!
  if (
    workerId === ctx.getSelectedWorkerId() &&
    res.worker.team_id === ctx.getSelectedTeamId()
  ) {
    ctx.onSteerMessageConfirmed?.(workerId, res.worker.team_id, res.message);
  }
  if (ctx.getSelectedTeamId() === res.worker.team_id) {
    void refreshTeamDetail(res.worker.team_id);
  }
  return { ok: true, reapprovalTriggered: res.reapproval_triggered };
}

/**
 * Verifies whether a `team.worker.*` event belongs to the currently active project.
 * Rejects events carrying another `project_id` or belonging to a `team_id` not loaded in the
 * active project so cross-project workers never pollute global counters or maps.
 */
export function isWorkerEventForActiveProject(opts: {
  activeProjectId: string | null;
  teams: V2TeamRun[];
  workerTeamId: string;
  payloadProjectId?: string | null;
}): boolean {
  if (!opts.activeProjectId) return false;
  if (opts.payloadProjectId && opts.payloadProjectId !== opts.activeProjectId) return false;
  if (opts.payloadProjectId === opts.activeProjectId) return true;
  return opts.teams.some(
    (t) => t.team_id === opts.workerTeamId && t.project_id === opts.activeProjectId
  );
}

/**
 * Deduplicates and orders worker messages for a single `worker_id` by monotonic `id`.
 * Drops messages belonging to any other `worker_id` to guarantee strict worker isolation.
 * Updates `consumed` monotonically (`cur.consumed || incoming.consumed`).
 */
export function mergeWorkerMessages(
  workerId: string,
  existing: V2TeamWorkerMessage[],
  incoming: V2TeamWorkerMessage[]
): { messages: V2TeamWorkerMessage[]; maxId: number } {
  const byId = new Map<number, V2TeamWorkerMessage>();
  for (const m of existing) {
    if (m.worker_id === workerId) byId.set(m.id, m);
  }
  for (const m of incoming) {
    if (m.worker_id !== workerId) continue;
    const prev = byId.get(m.id);
    if (prev) {
      byId.set(m.id, { ...m, consumed: prev.consumed || m.consumed });
    } else {
      byId.set(m.id, m);
    }
  }
  const messages = [...byId.values()].sort((a, b) => a.id - b.id);
  const maxId = messages.length > 0 ? messages[messages.length - 1].id : 0;
  return { messages, maxId };
}

/**
 * P2 #1: Strictly separates the continuous history pagination cursor (`historyCursorId` +
 * `hasMoreHistory`) from live push tail (`liveMaxId`) so a live event arriving during pagination
 * (e.g. #6001 arriving while history reached #5000) NEVER advances `historyCursorId` past a gap!
 */
export interface WorkerMessagesStreamState {
  workerId: string | null;
  messages: V2TeamWorkerMessage[];
  historyCursorId: number;
  hasMoreHistory: boolean;
  liveMaxId: number;
  error: string | null;
}

export function initialWorkerMessagesStreamState(
  workerId: string | null = null
): WorkerMessagesStreamState {
  return {
    workerId,
    messages: [],
    historyCursorId: 0,
    hasMoreHistory: false,
    liveMaxId: 0,
    error: null,
  };
}

export function computeWorkerMessagesFetchStart(
  state: WorkerMessagesStreamState,
  mode: "initial" | "incremental" | "continue"
): number {
  if (mode === "initial" || state.messages.length === 0) return 0;
  if (mode === "continue") return state.historyCursorId;
  // Incremental: check unconsumed steer messages first so `consumed` updates reliably;
  // never advance past `historyCursorId` when a historical gap (`hasMoreHistory`) still exists!
  let minUnconsumedSteer = Number.POSITIVE_INFINITY;
  for (const m of state.messages) {
    if (m.direction === "user_steer" && !m.consumed && m.id < minUnconsumedSteer) {
      minUnconsumedSteer = m.id;
    }
  }
  if (Number.isFinite(minUnconsumedSteer)) {
    const steerAfter = Math.max(0, minUnconsumedSteer - 1);
    return state.hasMoreHistory ? Math.min(steerAfter, state.historyCursorId) : steerAfter;
  }
  return state.historyCursorId;
}

export function applyWorkerMessageLivePush(
  state: WorkerMessagesStreamState,
  msg: V2TeamWorkerMessage
): WorkerMessagesStreamState {
  if (state.workerId !== msg.worker_id) return state;
  const merged = mergeWorkerMessages(msg.worker_id, state.messages, [msg]);
  return {
    ...state,
    messages: merged.messages,
    // NEVER touch `historyCursorId` or `hasMoreHistory` on a live push!
    liveMaxId: Math.max(state.liveMaxId, msg.id, merged.maxId),
  };
}

export function applyWorkerMessagesPageBatch(
  state: WorkerMessagesStreamState,
  opts: {
    workerId: string;
    fetched: V2TeamWorkerMessage[];
    startedAfterId: number;
    lastContiguousId: number;
    hitBatchCap: boolean;
  }
): WorkerMessagesStreamState {
  const base = state.workerId === opts.workerId ? state.messages : [];
  const prevCursor = state.workerId === opts.workerId ? state.historyCursorId : 0;
  const prevHasMore = state.workerId === opts.workerId ? state.hasMoreHistory : false;
  const prevLiveMax = state.workerId === opts.workerId ? state.liveMaxId : 0;

  const merged = mergeWorkerMessages(opts.workerId, base, opts.fetched);
  // Only advance continuous history cursor when this batch started at or before `prevCursor`
  // (contiguous with confirmed history, never jumping over a gap).
  const isContiguous = opts.startedAfterId <= prevCursor;
  const nextHistoryCursorId = isContiguous
    ? Math.max(prevCursor, opts.lastContiguousId)
    : prevCursor;
  const nextHasMoreHistory = isContiguous
    ? opts.hitBatchCap
    : prevHasMore;

  return {
    workerId: opts.workerId,
    messages: merged.messages,
    historyCursorId: nextHistoryCursorId,
    hasMoreHistory: nextHasMoreHistory,
    liveMaxId: Math.max(prevLiveMax, merged.maxId, nextHistoryCursorId),
    error: null,
  };
}

/** Legacy helper preserved for backward compatibility in tests. */
export function nextWorkerMessagesSyncAfterId(
  existing: V2TeamWorkerMessage[],
  fullSync: boolean
): number {
  if (fullSync || existing.length === 0) return 0;
  let minUnconsumedSteer = Number.POSITIVE_INFINITY;
  let maxId = 0;
  for (const m of existing) {
    if (m.id > maxId) maxId = m.id;
    if (m.direction === "user_steer" && !m.consumed && m.id < minUnconsumedSteer) {
      minUnconsumedSteer = m.id;
    }
  }
  if (Number.isFinite(minUnconsumedSteer)) {
    return Math.max(0, minUnconsumedSteer - 1);
  }
  return maxId;
}

/** Filters messages strictly to the active `(teamId, workerId)` pair. */
export function filterMessagesForWorker(
  messages: V2TeamWorkerMessage[],
  messagesOwnerWorkerId: string | null,
  activeTeamId: string | null,
  activeWorkerId: string | null
): V2TeamWorkerMessage[] {
  if (!activeTeamId || !activeWorkerId) return [];
  if (messagesOwnerWorkerId !== activeWorkerId) return [];
  return messages.filter(
    (m) => m.worker_id === activeWorkerId && m.team_id === activeTeamId
  );
}

export function buildWorkerScopeKey(
  projectId: string | null,
  teamId: string | null,
  workerId: string | null
): string | null {
  if (!projectId || !teamId || !workerId) return null;
  return `${projectId}:${teamId}:${workerId}`;
}

export interface VersionedSteerDraft {
  text: string;
  version: number;
}

/** Clears a worker's steer draft ONLY if it still holds the exact version that was sent. */
export function clearSteerDraftIfVersion(
  drafts: Record<string, VersionedSteerDraft>,
  scopeKey: string,
  sentVersion: number
): Record<string, VersionedSteerDraft> {
  const cur = drafts[scopeKey];
  if (!cur || cur.version !== sentVersion) return drafts;
  const next = { ...drafts };
  delete next[scopeKey];
  return next;
}

function clipText(raw: string, maxChars: number): string {
  if (raw.length <= maxChars) return raw;
  return `${raw.slice(0, maxChars)}…`;
}

export interface ReviewSeverityCounts {
  p0: number;
  p1: number;
  p2: number;
  total: number;
  blocking: number;
}

export interface ParsedReviewReport extends V2ReviewReport {
  total_findings_count?: number;
  findings_truncated?: boolean;
  severity_counts?: ReviewSeverityCounts;
}

/**
 * Strictly validates and extracts a structured `V2ReviewReport` from raw JSON or a fenced JSON block.
 * Mirrors Rust `team_orchestrator.rs:8170–8197`:
 * - Requires non-empty `summary`, non-empty `file` and `issue` on every finding.
 * - Counts ALL findings (P0/P1/P2) BEFORE bounding display window, prioritizing blocking (P0->P1->P2).
 * - Forces `PASS` -> `CHANGES_REQUESTED` with `verdict_overridden = true` whenever P0/P1 exists.
 */
export function parseWorkerReviewReport(raw: unknown): ParsedReviewReport | null {
  if (!raw) return null;
  let obj: unknown = raw;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    let jsonText = trimmed;
    const fenced = /^```(?:json)?\s*\n([\s\S]*?)\n```$/i.exec(trimmed);
    if (fenced) jsonText = fenced[1].trim();
    if (!jsonText.startsWith("{") || !jsonText.endsWith("}")) return null;
    try {
      obj = JSON.parse(jsonText);
    } catch {
      return null;
    }
  }
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) return null;
  const rec = obj as Record<string, unknown>;
  if (rec.verdict !== "PASS" && rec.verdict !== "CHANGES_REQUESTED") return null;
  if (typeof rec.summary !== "string" || rec.summary.trim().length === 0) return null;
  if (!Array.isArray(rec.findings)) return null;

  const totalFindings = rec.findings.length;
  let p0 = 0;
  let p1 = 0;
  let p2 = 0;
  const p0List: V2ReviewFinding[] = [];
  const p1List: V2ReviewFinding[] = [];
  const p2List: V2ReviewFinding[] = [];

  for (let i = 0; i < rec.findings.length; i += 1) {
    const item = rec.findings[i];
    if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
    const f = item as Record<string, unknown>;
    if (f.severity !== "P0" && f.severity !== "P1" && f.severity !== "P2") return null;
    if (typeof f.file !== "string" || f.file.trim().length === 0) return null;
    if (typeof f.issue !== "string" || f.issue.trim().length === 0) return null;

    const line =
      typeof f.line === "number" && Number.isFinite(f.line) ? Math.trunc(f.line) : null;
    const makeFinding = (): V2ReviewFinding => ({
      severity: f.severity as "P0" | "P1" | "P2",
      file: clipText((f.file as string).trim(), MAX_REVIEW_FILE_CHARS),
      line,
      issue: clipText((f.issue as string).trim(), MAX_REVIEW_ISSUE_CHARS),
      suggestion:
        typeof f.suggestion === "string"
          ? clipText(f.suggestion.trim(), MAX_REVIEW_SUGGESTION_CHARS)
          : "",
    });

    if (f.severity === "P0") {
      p0 += 1;
      if (p0List.length < MAX_REVIEW_FINDINGS_DISPLAY) p0List.push(makeFinding());
    } else if (f.severity === "P1") {
      p1 += 1;
      if (p1List.length < MAX_REVIEW_FINDINGS_DISPLAY) p1List.push(makeFinding());
    } else {
      p2 += 1;
      if (p2List.length < MAX_REVIEW_FINDINGS_DISPLAY) p2List.push(makeFinding());
    }
  }

  const findings = [...p0List, ...p1List, ...p2List].slice(0, MAX_REVIEW_FINDINGS_DISPLAY);
  const blocking = p0 + p1;
  const hasBlocking = blocking > 0;
  const verdictOverridden =
    rec.verdict_overridden === true || (hasBlocking && rec.verdict === "PASS");
  const effectiveVerdict: "PASS" | "CHANGES_REQUESTED" =
    hasBlocking && rec.verdict === "PASS" ? "CHANGES_REQUESTED" : rec.verdict;

  return {
    verdict: effectiveVerdict,
    summary: clipText(rec.summary.trim(), MAX_REVIEW_SUMMARY_CHARS),
    findings,
    verdict_overridden: verdictOverridden,
    total_findings_count: totalFindings,
    findings_truncated: totalFindings > MAX_REVIEW_FINDINGS_DISPLAY,
    severity_counts: { p0, p1, p2, total: totalFindings, blocking },
  };
}

export function countReviewFindings(
  report: ParsedReviewReport | V2ReviewReport | null | undefined
): ReviewSeverityCounts {
  if (!report) return { p0: 0, p1: 0, p2: 0, total: 0, blocking: 0 };
  const parsed = report as ParsedReviewReport;
  if (parsed.severity_counts) return parsed.severity_counts;
  let p0 = 0;
  let p1 = 0;
  let p2 = 0;
  for (const f of report.findings) {
    if (f.severity === "P0") p0 += 1;
    else if (f.severity === "P1") p1 += 1;
    else if (f.severity === "P2") p2 += 1;
  }
  return { p0, p1, p2, total: p0 + p1 + p2, blocking: p0 + p1 };
}

/**
 * Classifies a worker message for display.
 * P2 #3: Structured review cards are ONLY rendered when the owning worker has role `reviewer`
 * AND the message direction is `worker_report` / `worker_output` (never for Lead/Implementer JSON
 * or prompt briefs).
 */
export function classifyWorkerMessage(
  msg: V2TeamWorkerMessage,
  workerRole?: string | null
): {
  kind: "review" | "steer" | "system" | "markdown";
  review: ParsedReviewReport | null;
  badge: string;
} {
  if (msg.direction === "user_steer") {
    return { kind: "steer", review: null, badge: "指令" };
  }
  if (msg.direction === "system") {
    return { kind: "system", review: null, badge: "状态" };
  }
  const isAuthoritativeReviewerOutput =
    workerRole === "reviewer" &&
    (msg.direction === "worker_report" || msg.direction === "worker_output");
  if (isAuthoritativeReviewerOutput) {
    const review = parseWorkerReviewReport(msg.content);
    if (review) {
      return {
        kind: "review",
        review,
        badge: review.verdict === "PASS" ? "审查通过" : "需修改",
      };
    }
  }
  const badge =
    msg.direction === "lead_brief" || msg.direction === "lead_to_worker"
      ? "编排指令"
      : msg.direction === "worker_report" || msg.direction === "worker_output"
        ? "执行输出"
        : msg.direction;
  return { kind: "markdown", review: null, badge };
}

/**
 * Complete review proof binding a verified CM6 integration diff display to exact project, session,
 * team, full 5-tuple CAS fields, mandatory diff SHA-256 digest, and current display generation.
 */
export interface TeamIntegrationReviewedDiff {
  projectId: string;
  sessionId: string | null;
  teamId: string;
  candidateSha: string;
  expectedTargetSha: string;
  testDigest: string;
  policyVersion: number;
  diffObjectSha256: string;
  totalBytes: number;
  complete: boolean;
  displayGen: number;
}

export interface TeamIntegrationApprovalCheck {
  ready: boolean;
  binding: V2TeamApproveIntegrationInput | null;
  blockReason: string | null;
  diffReviewed: boolean;
}

export function teamIntegrationCandidateKey(
  teamId: string,
  candidateSha: string,
  diffObjectSha256: string
): string {
  return `${teamId}:${candidateSha}:${diffObjectSha256.toLowerCase()}`;
}

export interface Cm6MountedProof {
  displayGen: number;
  candidateKey: string;
}

/**
 * Pure ADR-002 CAS binding verifier for `v2.team.approve_integration`.
 * Refuses approval unless combo tests passed, diff is complete, mandatory SHA-256 digest exists,
 * policy version matches, active project/session match, a visible Diff panel exists in the active
 * layout, CM6 ACTUALLY mounted this exact `(displayGen, candidateKey)` document, and EVERY field
 * of the 5-tuple + diff digest matches the reviewed proof.
 */
export function checkTeamIntegrationApproval(opts: {
  team: V2TeamRun | null;
  project?: V2Project | null;
  activeProjectId?: string | null;
  activeSessionId?: string | null;
  reviewedDiff?: TeamIntegrationReviewedDiff | null;
  mountedCm6Proof?: Cm6MountedProof | null;
  diffSurfaceAvailable?: boolean;
  diffVisible?: boolean;
  currentDiffGen?: number;
}): TeamIntegrationApprovalCheck {
  const {
    team,
    project,
    activeProjectId,
    activeSessionId,
    reviewedDiff,
    mountedCm6Proof = null,
    diffSurfaceAvailable = true,
    diffVisible,
    currentDiffGen,
  } = opts;
  if (!team || team.status !== "awaiting_integration") {
    return { ready: false, binding: null, blockReason: "当前协同未处于待合并状态", diffReviewed: false };
  }
  if (activeProjectId !== undefined && team.project_id !== activeProjectId) {
    return {
      ready: false,
      binding: null,
      blockReason: "当前协同不属于所选项目，不能跨项目合并",
      diffReviewed: false,
    };
  }
  const p = team.integration_proposal;
  if (!p) {
    return { ready: false, binding: null, blockReason: "尚未生成待合并的候选变更", diffReviewed: false };
  }
  if (!p.tests_run || !p.tests_passed) {
    return {
      ready: false,
      binding: null,
      blockReason: "组合测试未通过，不能批准合并",
      diffReviewed: false,
    };
  }
  if (!p.diff_complete) {
    return {
      ready: false,
      binding: null,
      blockReason: "变更内容超出完整审阅上限，不能批准合并",
      diffReviewed: false,
    };
  }
  if (!p.candidate_sha || !p.expected_target_sha || !p.test_digest) {
    return {
      ready: false,
      binding: null,
      blockReason: "候选缺少必要的校验信息，不能批准合并",
      diffReviewed: false,
    };
  }
  if (!p.diff_object_sha256 || !SHA256_HEX.test(p.diff_object_sha256)) {
    return {
      ready: false,
      binding: null,
      blockReason: "候选缺少变更校验摘要，不能批准合并",
      diffReviewed: false,
    };
  }
  if (project && project.policy_version !== p.policy_version) {
    return {
      ready: false,
      binding: null,
      blockReason: "项目安全策略已变更，此候选已失效，请重新验证",
      diffReviewed: false,
    };
  }
  if (!diffSurfaceAvailable) {
    return {
      ready: false,
      binding: null,
      blockReason: "当前布局未包含变更面板，请先切换布局以查看完整变更后再批准",
      diffReviewed: false,
    };
  }

  const proposalDigest = p.diff_object_sha256.toLowerCase();
  const expectedCandidateKey = teamIntegrationCandidateKey(
    team.team_id,
    p.candidate_sha,
    proposalDigest
  );
  const proofMatchesTuple =
    Boolean(reviewedDiff) &&
    reviewedDiff!.complete === true &&
    reviewedDiff!.projectId === team.project_id &&
    (activeSessionId === undefined || reviewedDiff!.sessionId === (activeSessionId ?? null)) &&
    reviewedDiff!.teamId === team.team_id &&
    reviewedDiff!.candidateSha === p.candidate_sha &&
    reviewedDiff!.expectedTargetSha === p.expected_target_sha &&
    reviewedDiff!.testDigest === p.test_digest &&
    reviewedDiff!.policyVersion === p.policy_version &&
    reviewedDiff!.diffObjectSha256.toLowerCase() === proposalDigest &&
    (currentDiffGen === undefined || reviewedDiff!.displayGen === currentDiffGen);

  if (!proofMatchesTuple) {
    return {
      ready: false,
      binding: null,
      blockReason: "请先查看完整变更后再批准合并",
      diffReviewed: false,
    };
  }

  if (diffVisible === false) {
    return {
      ready: false,
      binding: null,
      blockReason: "完整变更当前未显示在屏幕上，请先打开变更面板审阅后再批准",
      diffReviewed: false,
    };
  }

  const cm6MountedMatches =
    Boolean(mountedCm6Proof) &&
    mountedCm6Proof!.displayGen === reviewedDiff!.displayGen &&
    mountedCm6Proof!.candidateKey === expectedCandidateKey;

  if (!cm6MountedMatches) {
    return {
      ready: false,
      binding: null,
      blockReason: "完整变更尚未加载完成，暂不能批准合并",
      diffReviewed: false,
    };
  }

  // Construct CAS binding strictly from the verified & CM6-mounted tuple.
  const binding: V2TeamApproveIntegrationInput = {
    team_id: reviewedDiff!.teamId,
    candidate_sha: reviewedDiff!.candidateSha,
    expected_target_sha: reviewedDiff!.expectedTargetSha,
    test_digest: reviewedDiff!.testDigest,
    policy_version: reviewedDiff!.policyVersion,
  };
  return { ready: true, binding, blockReason: null, diffReviewed: true };
}

export interface UserDecisionOption {
  decision: V2TeamUserDecisionKind;
  label: string;
  description: string;
  tone: "primary" | "secondary" | "danger";
  featureId?: string;
}

/**
 * Computes ONLY the legally valid `UserDecisionKind` actions for a team in `awaiting_user` / `paused`.
 */
export function availableUserDecisions(team: V2TeamRun): UserDecisionOption[] {
  if (team.status !== "awaiting_user" && team.status !== "paused") return [];
  const out: UserDecisionOption[] = [];

  if (team.pending_merge) {
    out.push({
      decision: "reconcile_publish",
      label: "核对并恢复发布状态",
      description: "核对中断的原子发布事务与目标分支 reflog 证据",
      tone: "primary",
    });
    return out;
  }

  if (team.loop_policy === "compete_and_select") {
    for (let idx = 0; idx < team.features.length; idx += 1) {
      const f = team.features[idx];
      if (f.status !== "passed" || !f.commit_sha) continue;
      const name = featureNameUnder(team.goal, f, idx);
      out.push({
        decision: "select_candidate",
        featureId: f.feature_id,
        label: `选择方案：${name}`,
        description: `选定「${name}」进入合并与组合测试`,
        tone: "primary",
      });
    }
  }

  if (
    team.planning_completed &&
    team.lead_step_pending &&
    (team.orchestrate_sub_round ?? 0) >= (team.orchestrate_sub_round_cap ?? 4)
  ) {
    out.push({
      decision: "continue_one_round",
      label: "再允许 1 轮编排",
      description: "将编排轮次上限加 1 并继续执行",
      tone: "primary",
    });
    out.push({
      decision: "finish_orchestration",
      label: "结束当前编排轮",
      description: "跳过剩余子轮次并推进下一阶段",
      tone: "secondary",
    });
  } else if (!team.planning_completed) {
    out.push({
      decision: "continue_one_round",
      label: "重试规划",
      description: "附带可选补充说明后重新规划",
      tone: "primary",
    });
  } else {
    const awaitingIdx = team.features.findIndex((f) => f.status === "awaiting_user");
    const fallbackIdx = awaitingIdx >= 0 ? awaitingIdx : team.features.findIndex((f) => f.status !== "passed");
    const awaitingFeat = fallbackIdx >= 0 ? team.features[fallbackIdx] : undefined;
    if (awaitingFeat) {
      const name = featureNameUnder(team.goal, awaitingFeat, fallbackIdx);
      if (awaitingFeat.max_rounds < 5 || awaitingFeat.current_round < awaitingFeat.max_rounds) {
        out.push({
          decision: "continue_one_round",
          featureId: awaitingFeat.feature_id,
          label: `再修审 1 轮（${name}）`,
          description: `允许「${name}」继续一轮修复与审查`,
          tone: "primary",
        });
      }
      if (awaitingFeat.commit_sha) {
        out.push({
          decision: "accept_candidate",
          featureId: awaitingFeat.feature_id,
          label: `采纳当前候选（${name}）`,
          description: `跳过进一步打回，直接将「${name}」标为通过`,
          tone: "secondary",
        });
      }
    }
  }

  out.push({
    decision: "cancel",
    label: "取消协同",
    description: "停止所有成员并清理未合并改动",
    tone: "danger",
  });
  return out;
}

export function decodeBase64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  if (b64.length % 4 !== 0 || !STRICT_B64.test(b64)) {
    throw new Error("ERR_DIFF_BASE64_INVALID: 候选变更分页编码损坏");
  }
  if (typeof Buffer !== "undefined") {
    return Uint8Array.from(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// Pure-TS SHA-256 fallback (used only when WebCrypto `crypto.subtle` is unavailable).
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256FallbackHex(data: Uint8Array): string {
  const bitLen = data.byteLength * 8;
  const padLen = ((data.byteLength + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(data);
  buf[data.byteLength] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let i = 0; i < padLen; i += 64) {
    for (let j = 0; j < 16; j += 1) w[j] = view.getUint32(i + j * 4, false);
    for (let j = 16; j < 64; j += 1) {
      const s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
      const s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let j = 0; j < 64; j += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[j] + w[j]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, "0"))
    .join("");
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const ab = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(ab).set(bytes);
    const digest = await subtle.digest("SHA-256", ab);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return sha256FallbackHex(bytes);
}

export interface ExpectedIntegrationDiffProposal {
  teamId: string;
  candidateSha: string;
  expectedTargetSha: string;
  diffObjectSha256: string;
  totalBytes?: number;
}

/**
 * Fetches ALL pages of `v2.team.integration.diff` for a fixed proposal, verifying on EVERY page:
 * - proposal ownership (`team_id`, `candidate_sha`, `expected_target_sha`, `diff_object_sha256`)
 * - contiguous `offset`, exact `chunk_bytes`, bounded `total_bytes <= 64 MiB`, and exact final page
 * - real SHA-256 over the concatenated raw bytes matching `expected.diffObjectSha256`
 * - fatal UTF-8 decoding (refuses corrupted / lossy replacement sequences so they cannot be approved)
 */
export async function readFullTeamIntegrationDiff(
  expected: ExpectedIntegrationDiffProposal,
  fetchPage: (offset: number, limit: number) => Promise<V2TeamIntegrationDiffPage>,
  superseded: () => boolean,
  pageBytes = 128 * 1024
): Promise<{
  text: string;
  totalBytes: number;
  diffObjectSha256: string;
  complete: boolean;
} | null> {
  const expectedDigest = expected.diffObjectSha256?.trim().toLowerCase() ?? "";
  if (!SHA256_HEX.test(expectedDigest)) {
    throw new Error("ERR_DIFF_DIGEST_MISSING: 提案缺少有效的变更摘要，禁止审阅放行");
  }
  if (
    expected.totalBytes !== undefined &&
    (!Number.isInteger(expected.totalBytes) ||
      expected.totalBytes < 0 ||
      expected.totalBytes > MAX_TEAM_INTEGRATION_DIFF_BYTES)
  ) {
    throw new Error("ERR_DIFF_INCOMPLETE: 候选变更超过 64 MiB 完整审阅上限");
  }

  const clampedPageBytes = Math.max(1, Math.min(256 * 1024, Math.trunc(pageBytes)));
  const maxPages = Math.max(2048, Math.ceil(MAX_TEAM_INTEGRATION_DIFF_BYTES / clampedPageBytes) + 16);
  const chunks: Uint8Array[] = [];
  let offset = 0;
  let totalBytes: number | null = expected.totalBytes ?? null;
  let receivedBytes = 0;
  let finished = false;

  for (let guard = 0; guard < maxPages; guard += 1) {
    if (superseded()) return null;
    const page = await fetchPage(offset, clampedPageBytes);
    if (superseded()) return null;

    if (
      page.team_id !== expected.teamId ||
      page.candidate_sha !== expected.candidateSha ||
      page.expected_target_sha !== expected.expectedTargetSha
    ) {
      throw new Error("ERR_DIFF_OWNERSHIP_MISMATCH: 分页响应与当前候选提案归属不一致");
    }
    if (!page.diff_complete) {
      throw new Error("ERR_DIFF_INCOMPLETE: 后端报告该候选变更未完整可审阅");
    }
    const pageDigest = typeof page.diff_object_sha256 === "string" ? page.diff_object_sha256.toLowerCase() : "";
    if (pageDigest !== expectedDigest) {
      throw new Error("ERR_DIFF_DIGEST_MISMATCH: 分页声明的变更摘要与提案不一致");
    }
    if (
      !Number.isInteger(page.total_bytes) ||
      page.total_bytes < 0 ||
      page.total_bytes > MAX_TEAM_INTEGRATION_DIFF_BYTES
    ) {
      throw new Error("ERR_DIFF_INCOMPLETE: 候选变更总大小超出 64 MiB 完整审阅上限");
    }
    if (totalBytes === null) {
      totalBytes = page.total_bytes;
    } else if (page.total_bytes !== totalBytes) {
      throw new Error("ERR_DIFF_DIGEST_MISMATCH: 分页加载期间变更大小发生变化");
    }
    if (page.offset !== offset) {
      throw new Error(
        `ERR_DIFF_OFFSET_MISMATCH: 期望分页偏移 ${offset}，实收 ${page.offset}`
      );
    }

    const bytes = decodeBase64ToBytes(page.chunk_b64);
    if (bytes.byteLength !== page.chunk_bytes) {
      throw new Error(
        `ERR_DIFF_CHUNK_SIZE_MISMATCH: 声明分片长度 ${page.chunk_bytes}，实际解码 ${bytes.byteLength}`
      );
    }
    const nextExpectedOffset = offset + bytes.byteLength;
    if (page.next_offset !== nextExpectedOffset) {
      throw new Error(
        `ERR_DIFF_OFFSET_MISMATCH: 期望 next_offset=${nextExpectedOffset}，实收 ${page.next_offset}`
      );
    }
    if (nextExpectedOffset > totalBytes || nextExpectedOffset > MAX_TEAM_INTEGRATION_DIFF_BYTES) {
      throw new Error("ERR_DIFF_INCOMPLETE: 实收字节超出声明总长或 64 MiB 上限");
    }

    chunks.push(bytes);
    receivedBytes = nextExpectedOffset;

    if (!page.has_more) {
      if (receivedBytes !== totalBytes) {
        throw new Error(
          `ERR_DIFF_TRUNCATED: 末页实收 ${receivedBytes} B，少于总长 ${totalBytes} B`
        );
      }
      finished = true;
      break;
    }
    if (bytes.byteLength === 0 || page.next_offset >= totalBytes) {
      throw new Error("ERR_DIFF_PAGINATION_STALLED: 候选变更分页未推进或末页标志异常");
    }
    offset = page.next_offset;
  }

  if (!finished || totalBytes === null || receivedBytes !== totalBytes) {
    throw new Error("ERR_DIFF_INCOMPLETE: 候选变更分页未能完整收齐");
  }

  const combined = new Uint8Array(receivedBytes);
  let pos = 0;
  for (const c of chunks) {
    combined.set(c, pos);
    pos += c.byteLength;
  }

  const computedDigest = await sha256HexBytes(combined);
  if (superseded()) return null;
  if (computedDigest !== expectedDigest) {
    throw new Error(
      `ERR_DIFF_DIGEST_MISMATCH: 实收字节 SHA-256 (${computedDigest.slice(0, 12)}) 与提案摘要 (${expectedDigest.slice(0, 12)}) 不一致`
    );
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(combined);
  } catch {
    throw new Error("ERR_DIFF_DECODE_FAILED: 候选变更包含无法无损 UTF-8 解码的字节，禁止批准发布");
  }

  return {
    text,
    totalBytes,
    diffObjectSha256: computedDigest,
    complete: true,
  };
}

/**
 * Validates a custom team collaboration template before calling `v2.team.templates.save`.
 */
export function validateTeamTemplateForm(input: {
  projectId: string | null;
  name: string;
  description?: string;
  loopPolicy: string;
  maxReviewRounds: number;
  roleBindings: Record<string, V2RoleBindingInput>;
}): { ok: true; payload: V2TeamTemplateSaveInput } | { ok: false; error: string } {
  if (!input.projectId) {
    return { ok: false, error: "请先选择项目后再保存预设" };
  }
  const name = input.name.trim();
  if (!name) return { ok: false, error: "预设名称不能为空" };
  if (name.length > 120) return { ok: false, error: "预设名称过长（最多 120 字）" };

  if (
    input.loopPolicy !== "per_feature_review" &&
    input.loopPolicy !== "compete_and_select" &&
    input.loopPolicy !== "parallel_and_verify"
  ) {
    return { ok: false, error: `不支持的协作方式：${input.loopPolicy}` };
  }
  if (
    !Number.isInteger(input.maxReviewRounds) ||
    input.maxReviewRounds < 1 ||
    input.maxReviewRounds > 5
  ) {
    return { ok: false, error: "最多审查轮次必须为 1–5 之间的整数" };
  }
  const cleanedBindings: Record<string, V2RoleBindingInput> = {};
  for (const [role, spec] of Object.entries(input.roleBindings)) {
    const r = role.trim();
    if (!r) continue;
    const alias = spec.alias?.trim();
    const harness = spec.harness?.trim();
    const model = spec.model?.trim();
    const effort = spec.effort?.trim();
    if (!alias && !(harness && model)) {
      return { ok: false, error: `角色 ${roleLabel(r)} 必须指定模型别名或完整账号/模型` };
    }
    cleanedBindings[r] = {
      ...(alias ? { alias } : {}),
      ...(harness ? { harness } : {}),
      ...(model ? { model } : {}),
      ...(effort ? { effort } : {}),
    };
  }
  if (Object.keys(cleanedBindings).length === 0) {
    return { ok: false, error: "至少需要配置一个角色模型绑定" };
  }
  return {
    ok: true,
    payload: {
      project_id: input.projectId,
      name,
      ...(input.description?.trim() ? { description: input.description.trim() } : {}),
      role_bindings: cleanedBindings,
      loop_policy: input.loopPolicy,
      max_review_rounds: input.maxReviewRounds,
    },
  };
}

export function planNeedsLoginAction(
  missing: V2MissingProviderDetail[] | undefined
): boolean {
  if (!missing || missing.length === 0) return false;
  return missing.some(
    (m) =>
      m.required_action === "login" ||
      m.reason.includes("ERR_PROVIDER_AUTH") ||
      m.reason.includes("not signed in") ||
      m.reason.includes("未登录")
  );
}

export function planBlockingSummary(plan: V2ParsedTeamPlan | null): string | null {
  if (!plan || plan.preflight_ok) return null;
  const parts: string[] = [];
  if (plan.unresolved_roles && plan.unresolved_roles.length > 0) {
    parts.push(
      `未识别模型：${plan.unresolved_roles
        .map((u) => `${roleLabel(u.role)}${u.token ? ` ${u.token}` : ""}`)
        .join("、")}`
    );
  }
  if (plan.missing_providers.length > 0) {
    parts.push(
      `不可用模型：${plan.missing_providers
        .map((m) => `${roleLabel(m.role)} ${m.alias ?? m.model}`)
        .join("、")}`
    );
  }
  return parts.length > 0
    ? `${parts.join("；")}，不会自动替换模型，请先登录账号或指定可用模型`
    : "预检未通过，不会自动替换模型";
}

export function isPendingInputActionRequiredError(errText: string | null | undefined): boolean {
  if (!errText) return false;
  return (
    errText.includes("ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED") ||
    errText.includes("ERR_PENDING_INPUT_REQUIRES_DECISION")
  );
}

export function describeTeamError(err: unknown): string {
  const raw = errorText(err);
  if (raw.includes("ERR_CAS_CONFLICT") || raw.includes("ERR_BASE_MOVED") || raw.includes("ERR_CANDIDATE_MISMATCH")) {
    return `目标分支或候选已变化，合并已中止 (${raw})`;
  }
  if (raw.includes("ERR_POLICY_CHANGED")) {
    return `项目安全策略已变更，原候选已失效，请重新核对 (${raw})`;
  }
  if (raw.includes("ERR_APPROVAL_BINDING_MISMATCH")) {
    return `批准信息与当前候选不一致，已拒绝执行 (${raw})`;
  }
  if (raw.includes("ERR_COMBO_TEST_REQUIRED")) {
    return `缺少通过的组合测试结果，不能批准合并 (${raw})`;
  }
  if (raw.includes("ERR_DIFF_INCOMPLETE") || raw.includes("ERR_DIFF_TRUNCATED")) {
    return `变更内容不完整或超出审阅上限，不能批准合并 (${raw})`;
  }
  if (raw.includes("ERR_DIFF_DECODE_FAILED")) {
    return `变更内容无法正常解码，不能批准合并 (${raw})`;
  }
  if (isPendingInputActionRequiredError(raw)) {
    return `仍有未送达的指令，切换模型时请先选择迁移或丢弃 (${raw})`;
  }
  if (raw.includes("ERR_ROLE_MODE_FORBIDDEN")) {
    return `当前远程设备不支持在本地运行协同 (${raw})`;
  }
  if (raw.includes("ERR_UNRESOLVED_ROLE_BINDING")) {
    return `存在未识别的模型配置，请明确指定可用模型 (${raw})`;
  }
  return raw;
}

export type TeamOwnedGraphCandidate = Pick<GraphSummary, "id"> & {
  owner?: { team_id?: string | null } | null;
  team_id?: string | null;
};

/**
 * Collects graph IDs owned by multi-agent teams from backend worker & approval records.
 * Passing `previous` preserves observed IDs across completion/cancellation when `wovrad`
 * clears `worker.active_graph_id` to `null`.
 */
export function collectTeamGraphIds(opts: {
  workers?: readonly Pick<V2TeamWorker, "active_graph_id">[];
  approvals?: readonly Pick<V2Approval, "graph_id" | "team_id">[];
  previous?: ReadonlySet<string>;
}): Set<string> {
  const ids = new Set<string>(opts.previous ?? []);
  for (const w of opts.workers ?? []) {
    if (typeof w.active_graph_id === "string" && w.active_graph_id.trim().length > 0) {
      ids.add(w.active_graph_id.trim());
    }
  }
  for (const a of opts.approvals ?? []) {
    if (
      typeof a.team_id === "string" &&
      a.team_id.trim().length > 0 &&
      typeof a.graph_id === "string" &&
      a.graph_id.trim().length > 0
    ) {
      ids.add(a.graph_id.trim());
    }
  }
  return ids;
}

/**
 * Returns true when a task graph is owned/managed by a multi-agent team rather than
 * a standalone user task. Checks backend ownership fields first (`owner.team_id` / `team_id`)
 * and falls back to `teamGraphIds` collected from team worker & approval records.
 * Never guesses by title prefix.
 */
export function isTeamManagedGraph(
  graph: TeamOwnedGraphCandidate | null | undefined,
  teamGraphIds?: ReadonlySet<string>
): boolean {
  if (!graph) return false;
  if (typeof graph.team_id === "string" && graph.team_id.trim().length > 0) {
    return true;
  }
  if (typeof graph.owner?.team_id === "string" && graph.owner.team_id.trim().length > 0) {
    return true;
  }
  return Boolean(teamGraphIds?.has(graph.id));
}

/**
 * Extracts active team badges for topbar & drawer counts.
 * Strictly scopes workers to the active project's teams so cross-project workers never leak in.
 */
export function countActiveTeamWorkers(
  teams: V2TeamRun[],
  workers: V2TeamWorker[],
  activeProjectId?: string | null
): number {
  const scopedTeams =
    activeProjectId !== undefined
      ? teams.filter((t) => t.project_id === activeProjectId)
      : teams;
  const teamIds = new Set(scopedTeams.map((t) => t.team_id));
  const activeTeams = scopedTeams.filter((t) => isTeamActiveStatus(t.status)).length;
  const liveWorkers = workers.filter(
    (w) =>
      teamIds.has(w.team_id) &&
      (w.status === "running" || w.status === "pending" || w.status === "stopping")
  ).length;
  return Math.max(activeTeams, liveWorkers);
}

/** Picks the primary team to highlight for the active session (newest active first, else newest). */
export function pickSessionTeam(teams: V2TeamRun[], sessionId: string): V2TeamRun | null {
  const forSession = teams.filter((t) => t.session_id === sessionId);
  if (forSession.length === 0) return null;
  const active = forSession.find((t) => isTeamActiveStatus(t.status));
  return active ?? forSession[0];
}

/**
 * P1 #7: Preserves an explicit user team selection across detail refreshes and live updates;
 * only auto-picks a session's team when the session genuinely changed or the current selection
 * is empty / no longer present in `teams`.
 */
export function resolveSelectedTeamId(opts: {
  currentSelectedTeamId: string | null;
  teams: V2TeamRun[];
  activeSessionId: string;
  sessionChanged: boolean;
}): string | null {
  if (opts.teams.length === 0) return null;
  const currentStillValid =
    opts.currentSelectedTeamId !== null &&
    opts.teams.some((t) => t.team_id === opts.currentSelectedTeamId);

  if (!opts.sessionChanged && currentStillValid) {
    return opts.currentSelectedTeamId;
  }
  const forSession = pickSessionTeam(opts.teams, opts.activeSessionId);
  if (forSession) return forSession.team_id;
  if (currentStillValid) return opts.currentSelectedTeamId;
  return opts.teams[0].team_id;
}

export function featureRoundLabel(f: V2TeamFeature): string {
  const round = Math.max(0, f.current_round);
  const max = Math.max(1, f.max_rounds);
  return `R${round}/${max}`;
}

export interface TeamSubstituteOption {
  value: string;
  label: string;
  /** Concrete resolved `(harness, model, effort)` target key — never just a mutable alias name. */
  resolvedTargetKey: string;
  /** Pinned concrete binding `{ harness, model, effort }` sent to `v2.team.resume` so alias repointing cannot swap models. */
  binding: V2RoleBindingInput;
}

export interface ConfirmedRebindChoice {
  value: string;
  confirmedTargetKey: string;
}

export function formatResolvedTargetKey(
  harness: string,
  model: string,
  effort?: string | null
): string {
  return `${harness.trim().toLowerCase()}/${model.trim()}/${(effort ?? "").trim().toLowerCase()}`;
}

/**
 * Computes a combo key binding every visible missing role to its ACTUAL resolved
 * `(harness, model, effort)` target (not just an alias name). If `@dev` is repointed from A to B
 * or disappears from `substituteOptions`, this key changes immediately and invalidates any prior
 * `pending_input_action`!
 */
export function rebindComboKey(
  visibleMissingRoles: string[],
  rebindSelections: Record<string, ConfirmedRebindChoice | undefined>,
  substituteOptions: TeamSubstituteOption[]
): string {
  return [...visibleMissingRoles]
    .sort()
    .map((r) => {
      const sel = rebindSelections[r];
      if (!sel || !sel.value) return `${r}=`;
      const opt = substituteOptions.find((o) => o.value === sel.value);
      if (!opt) return `${r}=MISSING:${sel.value}`;
      if (opt.resolvedTargetKey !== sel.confirmedTargetKey) {
        return `${r}=DRIFTED:${sel.value}:${sel.confirmedTargetKey}->${opt.resolvedTargetKey}`;
      }
      return `${r}=${sel.value}@${opt.resolvedTargetKey}`;
    })
    .join("|");
}

export interface RebindInspection {
  validChoiceCount: number;
  invalidRoles: { role: string; value: string; reason: "missing" | "target_changed"; newTarget?: string }[];
}

export function inspectRebindSelections(
  visibleMissingRoles: string[],
  rebindSelections: Record<string, ConfirmedRebindChoice | undefined>,
  substituteOptions: TeamSubstituteOption[]
): RebindInspection {
  let validChoiceCount = 0;
  const invalidRoles: RebindInspection["invalidRoles"] = [];
  for (const role of visibleMissingRoles) {
    const sel = rebindSelections[role];
    if (!sel || !sel.value) continue;
    const opt = substituteOptions.find((o) => o.value === sel.value);
    if (!opt) {
      invalidRoles.push({ role, value: sel.value, reason: "missing" });
    } else if (opt.resolvedTargetKey !== sel.confirmedTargetKey) {
      invalidRoles.push({
        role,
        value: sel.value,
        reason: "target_changed",
        newTarget: opt.resolvedTargetKey,
      });
    } else {
      validChoiceCount += 1;
    }
  }
  return { validChoiceCount, invalidRoles };
}

/**
 * Round 3 P1 #2 (orig P1 #9): Builds a strictly scoped & target-pinned `v2.team.resume` payload:
 * - Refuses recovery if ANY selected substitute option disappeared from catalog/strict filter OR
 *   if a selected alias's resolved `(harness, model, effort)` changed since user confirmed it!
 * - Submits ONLY pinned concrete `{ harness, model, effort }` bindings (no mutable alias drift).
 * - Binds `pending_input_action` strictly to the confirmed `(roles, resolvedTargets)` combo key;
 *   never submits a hidden or stale `discard`/`migrate`!
 */
export function buildTeamResumePayload(opts: {
  visibleMissingRoles: string[];
  rebindSelections: Record<string, ConfirmedRebindChoice | undefined>;
  substituteOptions: TeamSubstituteOption[];
  pendingInputAction: V2PendingInputAction | "";
  pendingInputSelectorVisible: boolean;
  pendingActionComboKey: string | null;
  currentComboKey: string;
  requirePendingInputAction: boolean;
}):
  | {
      ok: true;
      roleBindings?: Record<string, V2RoleBindingInput>;
      pendingInputAction?: V2PendingInputAction;
    }
  | { ok: false; error: string } {
  const inspection = inspectRebindSelections(
    opts.visibleMissingRoles,
    opts.rebindSelections,
    opts.substituteOptions
  );
  if (inspection.invalidRoles.length > 0) {
    const detail = inspection.invalidRoles
      .map((item) =>
        item.reason === "target_changed"
          ? `${roleLabel(item.role)} 已选替补 (${item.value}) 的解析目标已变更为 ${item.newTarget}`
          : `${roleLabel(item.role)} 已选替补 (${item.value}) 在当前目录或安全策略中已不可用`
      )
      .join("；");
    return {
      ok: false,
      error: `${detail}。请重新确认选择有效替补模型（或切回「保持原绑定」）后再恢复`,
    };
  }

  const visibleSet = new Set(opts.visibleMissingRoles);
  const overrides: Record<string, V2RoleBindingInput> = {};
  for (const [role, sel] of Object.entries(opts.rebindSelections)) {
    if (!sel || !sel.value || !visibleSet.has(role)) continue;
    const opt = opts.substituteOptions.find((o) => o.value === sel.value);
    if (opt) overrides[role] = opt.binding;
  }

  const effectivePendingAction: V2PendingInputAction | "" =
    opts.pendingInputSelectorVisible &&
    opts.pendingActionComboKey === opts.currentComboKey
      ? opts.pendingInputAction
      : "";

  if (opts.requirePendingInputAction && !effectivePendingAction) {
    return {
      ok: false,
      error: "仍有未送达的指令，请先选择「迁移」或「丢弃」后再继续",
    };
  }

  return {
    ok: true,
    ...(Object.keys(overrides).length > 0 ? { roleBindings: overrides } : {}),
    ...(effectivePendingAction ? { pendingInputAction: effectivePendingAction } : {}),
  };
}

export interface TemplateEditorDraft {
  name: string;
  desc: string;
  policy: V2TeamLoopPolicy;
  maxRounds: number;
  lead: string;
  impl: string;
  reviewer: string;
  version: number;
}

export function defaultTemplateEditorDraft(): TemplateEditorDraft {
  return {
    name: "",
    desc: "",
    policy: "per_feature_review",
    maxRounds: 3,
    lead: "neon",
    impl: "neon",
    reviewer: "astra",
    version: 0,
  };
}

/**
 * P1 #4: Clears a project's template draft ONLY if the project's editor still holds the exact
 * version that was submitted, leaving newer edits and all other projects untouched.
 */
export function clearTemplateDraftIfMatching(
  drafts: Record<string, TemplateEditorDraft>,
  projectId: string,
  submittedVersion: number
): Record<string, TemplateEditorDraft> {
  const cur = drafts[projectId];
  if (!cur || cur.version !== submittedVersion) return drafts;
  const next = { ...drafts };
  next[projectId] = {
    ...defaultTemplateEditorDraft(),
    policy: cur.policy,
    maxRounds: cur.maxRounds,
    lead: cur.lead,
    impl: cur.impl,
    reviewer: cur.reviewer,
    version: cur.version + 1,
  };
  return next;
}
