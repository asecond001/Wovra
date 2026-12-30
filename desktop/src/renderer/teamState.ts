import type {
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

export type TeamBadgeTone = "ok" | "running" | "warn" | "danger" | "idle";

export const TEAM_STATUS_META: Record<
  V2TeamRunStatus,
  { label: string; tone: TeamBadgeTone; active: boolean; terminal: boolean }
> = {
  planning: { label: "规划中", tone: "running", active: true, terminal: false },
  awaiting_auth: { label: "待登录 / 补全模型", tone: "warn", active: false, terminal: false },
  awaiting_approval: { label: "待高敏任务审批", tone: "warn", active: false, terminal: false },
  running: { label: "协同运行中", tone: "running", active: true, terminal: false },
  stopping: { label: "停止中", tone: "warn", active: false, terminal: false },
  awaiting_user: { label: "待用户拍板", tone: "warn", active: false, terminal: false },
  awaiting_integration: { label: "待批准合入", tone: "warn", active: false, terminal: false },
  completed: { label: "已完成", tone: "ok", active: false, terminal: true },
  paused: { label: "已暂停", tone: "idle", active: false, terminal: false },
  failed: { label: "执行失败", tone: "danger", active: false, terminal: true },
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
  awaiting_user: { label: "待拍板", tone: "warn" },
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
    label: "逐 Feature 实现 + 审查闭环",
    shortLabel: "逐项修审",
    description: "每个 Feature 独立 worktree 实现后交由只读 Reviewer 审查，P0/P1 自动打回修复",
  },
  compete_and_select: {
    label: "多方案并行竞写 + 择优合入",
    shortLabel: "方案竞写",
    description: "多个实现者各自在隔离 worktree 独立求解，由用户拍板选出最优候选合入",
  },
  parallel_and_verify: {
    label: "并行开发 + 统一组合验收",
    shortLabel: "并行验收",
    description: "多 Feature 并发在独立 worktree 实现，全部通过审查后统一集成并运行组合测试",
  },
};

export const ROLE_LABELS: Record<string, string> = {
  lead: "Lead 编排",
  implementer: "实现者",
  reviewer: "审查者",
  frontend: "前端实现",
  backend: "后端实现",
  candidate_a: "候选 A",
  candidate_b: "候选 B",
};

export function roleLabel(role: string): string {
  return ROLE_LABELS[role] ?? role;
}

export function loopPolicyLabel(policy: string): string {
  return LOOP_POLICY_META[policy as V2TeamLoopPolicy]?.shortLabel ?? policy;
}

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
      reason: "远端副本模式（paired-remote）不支持本地多 Agent 协同，请在 Home 主控机上发起",
    };
  }
  if (!opts.projectId) {
    return {
      allowed: false,
      reason: "请先选择或添加一个本地 Git 项目后再发起多 Agent 协同",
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

/**
 * Monotonically merges a `V2TeamRun` into a newest-first list without letting an older `version`
 * overwrite a newer snapshot of the same `team_id`.
 */
export function upsertTeamInList(list: V2TeamRun[], incoming: V2TeamRun): V2TeamRun[] {
  const idx = list.findIndex((t) => t.team_id === incoming.team_id);
  if (idx >= 0) {
    const cur = list[idx];
    if (
      incoming.version < cur.version ||
      (incoming.version === cur.version && incoming.updated_at_ms < cur.updated_at_ms)
    ) {
      return list;
    }
    const next = [...list];
    next[idx] = incoming;
    return next;
  }
  return [incoming, ...list].sort((a, b) => b.created_at_ms - a.created_at_ms);
}

/**
 * Monotonically merges a `V2TeamWorker` into a worker list, preventing stale snapshots from
 * reverting a newer `updated_at_ms` or terminal state.
 */
export function upsertWorkerInList(list: V2TeamWorker[], incoming: V2TeamWorker): V2TeamWorker[] {
  const idx = list.findIndex((w) => w.worker_id === incoming.worker_id);
  if (idx >= 0) {
    const cur = list[idx];
    const curTerm = WORKER_STATUS_META[cur.status]?.terminal ?? false;
    const nextTerm = WORKER_STATUS_META[incoming.status]?.terminal ?? false;
    const curStop = cur.stop_gen ?? 0;
    const nextStop = incoming.stop_gen ?? 0;
    if (nextStop < curStop) return list;
    if (nextStop === curStop && curTerm && !nextTerm) return list;
    if (nextStop === curStop && incoming.updated_at_ms < cur.updated_at_ms) return list;
    const next = [...list];
    next[idx] = incoming;
    return next;
  }
  return [...list, incoming].sort((a, b) => a.created_at_ms - b.created_at_ms);
}

/**
 * Deduplicates and orders worker messages for a single `worker_id` by monotonic `id`.
 * Drops messages belonging to any other `worker_id` to guarantee strict worker isolation.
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
    if (m.worker_id === workerId) byId.set(m.id, m);
  }
  const messages = [...byId.values()].sort((a, b) => a.id - b.id);
  const maxId = messages.length > 0 ? messages[messages.length - 1].id : 0;
  return { messages, maxId };
}

/**
 * Strictly validates and extracts a structured `V2ReviewReport` from raw JSON or a fenced JSON block.
 * Never throws; returns `null` for plain prose, malformed JSON, or objects missing `findings`.
 */
export function parseWorkerReviewReport(raw: unknown): V2ReviewReport | null {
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
  if (typeof rec.summary !== "string") return null;
  if (!Array.isArray(rec.findings)) return null;

  const findings: V2ReviewFinding[] = [];
  for (const item of rec.findings) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
    const f = item as Record<string, unknown>;
    if (f.severity !== "P0" && f.severity !== "P1" && f.severity !== "P2") return null;
    if (typeof f.file !== "string" || typeof f.issue !== "string") return null;
    const line =
      typeof f.line === "number" && Number.isFinite(f.line) ? Math.trunc(f.line) : null;
    findings.push({
      severity: f.severity,
      file: f.file,
      line,
      issue: f.issue,
      suggestion: typeof f.suggestion === "string" ? f.suggestion : "",
    });
  }
  return {
    verdict: rec.verdict,
    summary: rec.summary,
    findings,
    verdict_overridden: rec.verdict_overridden === true,
  };
}

export function countReviewFindings(report: V2ReviewReport | null | undefined): {
  p0: number;
  p1: number;
  p2: number;
  total: number;
  blocking: number;
} {
  if (!report) return { p0: 0, p1: 0, p2: 0, total: 0, blocking: 0 };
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

export function classifyWorkerMessage(msg: V2TeamWorkerMessage): {
  kind: "review" | "steer" | "system" | "markdown";
  review: V2ReviewReport | null;
  badge: string;
} {
  if (msg.direction === "user_steer") {
    return { kind: "steer", review: null, badge: "用户纠偏 (Steer)" };
  }
  if (msg.direction === "system") {
    return { kind: "system", review: null, badge: "系统事件" };
  }
  const review = parseWorkerReviewReport(msg.content);
  if (review) {
    return {
      kind: "review",
      review,
      badge: review.verdict === "PASS" ? "审查结论 · PASS" : "审查结论 · CHANGES_REQUESTED",
    };
  }
  const badge =
    msg.direction === "lead_brief" || msg.direction === "lead_to_worker"
      ? "Lead 指令"
      : msg.direction === "worker_report" || msg.direction === "worker_output"
        ? "Worker 产出"
        : msg.direction;
  return { kind: "markdown", review: null, badge };
}

export interface TeamIntegrationApprovalCheck {
  ready: boolean;
  binding: V2TeamApproveIntegrationInput | null;
  blockReason: string | null;
  diffReviewed: boolean;
}

/**
 * Pure ADR-002 CAS binding verifier for `v2.team.approve_integration`.
 * Never fabricates or mutates any field; refuses approval unless combo tests passed, diff is
 * complete, policy version matches, all CAS fields are present, and the user has inspected the
 * full candidate diff matching `(team_id, candidate_sha, diff_object_sha256)`.
 */
export function checkTeamIntegrationApproval(opts: {
  team: V2TeamRun | null;
  project?: V2Project | null;
  reviewedDiff?: {
    teamId: string;
    candidateSha: string;
    diffObjectSha256: string;
    complete: boolean;
  } | null;
}): TeamIntegrationApprovalCheck {
  const { team, project, reviewedDiff } = opts;
  if (!team || team.status !== "awaiting_integration") {
    return { ready: false, binding: null, blockReason: "当前团队未处于待合入状态", diffReviewed: false };
  }
  const p = team.integration_proposal;
  if (!p) {
    return { ready: false, binding: null, blockReason: "wovrad 尚未提供候选集成提案", diffReviewed: false };
  }
  if (!p.tests_run || !p.tests_passed) {
    return {
      ready: false,
      binding: null,
      blockReason: "组合测试未通过，禁止批准合入目标分支",
      diffReviewed: false,
    };
  }
  if (!p.diff_complete) {
    return {
      ready: false,
      binding: null,
      blockReason: "候选 Diff 超过完整审阅上限，无法批准合入",
      diffReviewed: false,
    };
  }
  if (!p.candidate_sha || !p.expected_target_sha || !p.test_digest) {
    return {
      ready: false,
      binding: null,
      blockReason: "候选缺少完整 CAS 绑定字段（candidate_sha / expected_target_sha / test_digest）",
      diffReviewed: false,
    };
  }
  if (project && project.policy_version !== p.policy_version) {
    return {
      ready: false,
      binding: null,
      blockReason: `项目安全策略已变更（当前第 ${project.policy_version} 版 ≠ 提案第 ${p.policy_version} 版），此候选已失效`,
      diffReviewed: false,
    };
  }
  const binding: V2TeamApproveIntegrationInput = {
    team_id: team.team_id,
    candidate_sha: p.candidate_sha,
    expected_target_sha: p.expected_target_sha,
    test_digest: p.test_digest,
    policy_version: p.policy_version,
  };
  const diffReviewed =
    Boolean(reviewedDiff) &&
    reviewedDiff!.complete &&
    reviewedDiff!.teamId === team.team_id &&
    reviewedDiff!.candidateSha === p.candidate_sha &&
    (!p.diff_object_sha256 || reviewedDiff!.diffObjectSha256 === p.diff_object_sha256);

  if (!diffReviewed) {
    return {
      ready: false,
      binding,
      blockReason: "请先点击「查看完整 Diff」加载并审阅完整候选变更后再批准合入",
      diffReviewed: false,
    };
  }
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
    const passed = team.features.filter((f) => f.status === "passed" && f.commit_sha);
    for (const f of passed) {
      out.push({
        decision: "select_candidate",
        featureId: f.feature_id,
        label: `选择方案：${f.title}`,
        description: `选定 ${f.feature_id} (${f.commit_sha?.slice(0, 8)}) 进入集成与组合测试`,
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
      label: "再允许 1 轮 Lead 编排",
      description: "将 Lead 子轮次上限 +1 并继续执行",
      tone: "primary",
    });
    out.push({
      decision: "finish_orchestration",
      label: "结束当前 Lead 编排轮",
      description: "跳过多余子轮次并推进下一阶段",
      tone: "secondary",
    });
  } else if (!team.planning_completed) {
    out.push({
      decision: "continue_one_round",
      label: "重试 Lead 规划",
      description: "附带可选补充说明后重新触发 Lead 规划",
      tone: "primary",
    });
  } else {
    const awaitingFeat =
      team.features.find((f) => f.status === "awaiting_user") ??
      team.features.find((f) => f.status !== "passed");
    if (awaitingFeat) {
      if (awaitingFeat.max_rounds < 5 || awaitingFeat.current_round < awaitingFeat.max_rounds) {
        out.push({
          decision: "continue_one_round",
          featureId: awaitingFeat.feature_id,
          label: `再修审 1 轮 (${awaitingFeat.title})`,
          description: `允许 ${awaitingFeat.feature_id} 继续一轮修复与审查`,
          tone: "primary",
        });
      }
      if (awaitingFeat.commit_sha) {
        out.push({
          decision: "accept_candidate",
          featureId: awaitingFeat.feature_id,
          label: `采纳当前候选 (${awaitingFeat.commit_sha.slice(0, 8)})`,
          description: `跳过进一步打回，直接将 ${awaitingFeat.feature_id} 标为通过`,
          tone: "secondary",
        });
      }
    }
  }

  out.push({
    decision: "cancel",
    label: "取消协同",
    description: "停止所有 Worker 并清理隔离工作树",
    tone: "danger",
  });
  return out;
}

export function decodeBase64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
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

/**
 * Fetches ALL pages of `v2.team.integration.diff` for a fixed `(teamId, candidateSha)`, verifies
 * `diff_object_sha256` immutability across every page, concatenates raw bytes before UTF-8
 * decoding (preventing multi-byte splits at page boundaries), and respects caller cancellation.
 */
export async function readFullTeamIntegrationDiff(
  fetchPage: (offset: number, limit: number) => Promise<V2TeamIntegrationDiffPage>,
  superseded: () => boolean,
  pageBytes = 128 * 1024
): Promise<{
  text: string;
  totalBytes: number;
  diffObjectSha256: string;
  complete: boolean;
} | null> {
  const chunks: Uint8Array[] = [];
  let offset = 0;
  let totalBytes = 0;
  let digest = "";
  let complete = true;
  let guard = 0;

  while (guard < 512) {
    guard += 1;
    if (superseded()) return null;
    const page = await fetchPage(offset, pageBytes);
    if (superseded()) return null;
    if (!digest) {
      digest = page.diff_object_sha256;
      totalBytes = page.total_bytes;
    } else if (page.diff_object_sha256 !== digest || page.total_bytes !== totalBytes) {
      throw new Error("ERR_DIFF_DIGEST_MISMATCH: 集成 Diff 在分页加载期间发生变化，请重试");
    }
    complete = complete && page.diff_complete;
    const bytes = decodeBase64ToBytes(page.chunk_b64);
    chunks.push(bytes);
    if (!page.has_more) break;
    if (page.next_offset <= offset) {
      throw new Error("ERR_DIFF_PAGINATION_STALLED: 集成 Diff 分页偏移未前进");
    }
    offset = page.next_offset;
  }

  const combinedLen = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const combined = new Uint8Array(combinedLen);
  let pos = 0;
  for (const c of chunks) {
    combined.set(c, pos);
    pos += c.byteLength;
  }
  const text = new TextDecoder("utf-8", { fatal: false }).decode(combined);
  return {
    text,
    totalBytes,
    diffObjectSha256: digest,
    complete: complete && combinedLen === totalBytes,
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
    return { ok: false, error: "请先选择项目后再保存协作模板" };
  }
  const name = input.name.trim();
  if (!name) return { ok: false, error: "模板名称不能为空" };
  if (name.length > 120) return { ok: false, error: "模板名称过长（最多 120 字）" };

  if (
    input.loopPolicy !== "per_feature_review" &&
    input.loopPolicy !== "compete_and_select" &&
    input.loopPolicy !== "parallel_and_verify"
  ) {
    return { ok: false, error: `不支持的修审策略：${input.loopPolicy}` };
  }
  if (
    !Number.isInteger(input.maxReviewRounds) ||
    input.maxReviewRounds < 1 ||
    input.maxReviewRounds > 5
  ) {
    return { ok: false, error: "最大修审轮次必须为 1–5 之间的整数" };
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
      return { ok: false, error: `角色 ${roleLabel(r)} 必须指定模型别名或完整引擎/模型` };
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
      `未解析角色槽位：${plan.unresolved_roles
        .map((u) => `${roleLabel(u.role)}${u.token ? `(${u.token})` : ""}`)
        .join("、")}`
    );
  }
  if (plan.missing_providers.length > 0) {
    parts.push(
      `不可用模型/供应商：${plan.missing_providers
        .map((m) => `${roleLabel(m.role)}→${m.alias ?? m.model}`)
        .join("、")}`
    );
  }
  return parts.length > 0
    ? `${parts.join("；")}。系统绝不会静默替换模型，请先登录或显式指定可用模型。`
    : "预检未通过，系统不会静默替换模型。";
}

export function describeTeamError(err: unknown): string {
  const raw = errorText(err);
  if (raw.includes("ERR_CAS_CONFLICT") || raw.includes("ERR_BASE_MOVED") || raw.includes("ERR_CANDIDATE_MISMATCH")) {
    return `目标分支或候选提交已漂移（CAS 冲突），合并已安全中止 (${raw})`;
  }
  if (raw.includes("ERR_POLICY_CHANGED")) {
    return `项目安全策略版本已变更，原候选或审批已失效，请重新核对 (${raw})`;
  }
  if (raw.includes("ERR_APPROVAL_BINDING_MISMATCH")) {
    return `审批绑定元组不匹配（SHA / test_digest / policy_version），已拒绝执行 (${raw})`;
  }
  if (raw.includes("ERR_COMBO_TEST_REQUIRED")) {
    return `候选缺少通过的组合测试摘要，禁止批准合入 (${raw})`;
  }
  if (raw.includes("ERR_DIFF_INCOMPLETE")) {
    return `候选 Diff 超出完整审阅上限，无法直接批准合入 (${raw})`;
  }
  if (raw.includes("ERR_PENDING_INPUT_REQUIRES_DECISION")) {
    return `存在未消费的纠偏/指令输入，重绑模型时请明确选择迁移或丢弃待处理输入 (${raw})`;
  }
  if (raw.includes("ERR_ROLE_MODE_FORBIDDEN")) {
    return `当前为 paired-remote 远端副本模式，禁止本地发起或操控多 Agent 协同 (${raw})`;
  }
  if (raw.includes("ERR_UNRESOLVED_ROLE_BINDING")) {
    return `存在未解析的角色或模型别名，系统绝不静默降级，请明确指定有效模型 (${raw})`;
  }
  return raw;
}

/** Extracts active team badges for topbar & drawer counts. */
export function countActiveTeamWorkers(teams: V2TeamRun[], workers: V2TeamWorker[]): number {
  const activeTeams = teams.filter((t) => isTeamActiveStatus(t.status)).length;
  const liveWorkers = workers.filter(
    (w) => w.status === "running" || w.status === "pending" || w.status === "stopping"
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

export function featureRoundLabel(f: V2TeamFeature): string {
  const round = Math.max(0, f.current_round);
  const max = Math.max(1, f.max_rounds);
  return `R${round}/${max}`;
}

export function buildPendingInputActionHint(team: V2TeamRun): {
  defaultAction: V2PendingInputAction;
  showSelector: boolean;
} {
  // Show explicit pending_input_action selector whenever resuming a team that already ran or paused
  // so users rebinding roles never hit unexpected `ERR_PENDING_INPUT_REQUIRES_DECISION`.
  const showSelector = Boolean(team.planning_completed || team.status === "paused" || team.needs_resume);
  return { defaultAction: "migrate", showSelector };
}
