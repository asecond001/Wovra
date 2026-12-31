import { useEffect, useState, type ReactNode } from "react";
import { errorText } from "./errors";
import {
  checkTeamIntegrationApproval,
  type Cm6MountedProof,
  type TeamIntegrationReviewedDiff,
} from "./teamState";
import type {
  ApprovalBinding,
  GraphDetail,
  GraphSummary,
  UpdaterState,
  V2Approval,
  V2ApprovalDecision,
  V2Project,
  V2TeamApproveIntegrationInput,
  V2TeamRun,
} from "../shared/types";

/**
 * Host-owned safety surface for approvals, merge confirmations, updates and connection alerts.
 * It sits outside the layout/modal tree and uses only fixed `.host-*` colors, so user themes
 * can never hide, restyle or relabel it.
 */

type Tone = "ok" | "pending" | "warn" | "error";

interface BindingSource {
  candidate: string | null;
  target: string | null;
  digest: string | null;
}

function toBinding({ candidate, target, digest }: BindingSource): ApprovalBinding | null {
  return candidate && target && digest
    ? { candidate_sha: candidate, expected_target_sha: target, test_digest: digest }
    : null;
}

/** The binding waiting on user approval, or null when any part of it is missing. */
export function pendingBinding(g: GraphSummary): ApprovalBinding | null {
  return toBinding({
    candidate: g.pending_approval_candidate_sha,
    target: g.pending_approval_expected_target_sha,
    digest: g.pending_approval_test_digest,
  });
}

function sameBinding(a: ApprovalBinding | null, b: ApprovalBinding | null): boolean {
  return (
    !!a &&
    !!b &&
    a.candidate_sha === b.candidate_sha &&
    a.expected_target_sha === b.expected_target_sha &&
    a.test_digest === b.test_digest
  );
}

const OUTCOMES: Record<string, { tone: Tone; text: string }> = {
  merged: { tone: "ok", text: "已合并到目标分支" },
  verified_candidate: { tone: "pending", text: "验证通过，等待批准" },
  unverified: { tone: "warn", text: "未运行验证，无法批准" },
  hand_off_required: { tone: "warn", text: "已发布到独立分支，请手动合并" },
  base_moved: { tone: "warn", text: "目标分支已变化，需重新验证" },
  working_tree_dirty: { tone: "warn", text: "目标目录有未提交改动，合并已暂停" },
  target_checked_out: { tone: "warn", text: "目标分支正在使用，合并已暂停" },
  nothing_to_merge: { tone: "warn", text: "没有可合并的改动" },
  text_conflict: { tone: "error", text: "存在文本冲突，未合并" },
  semantic_conflict: { tone: "error", text: "验证未通过，未合并" },
};

/** Unlisted outcomes are errors: green is reserved for a confirmed merge. */
export function describeOutcome(status: string): { tone: Tone; text: string } {
  return OUTCOMES[status] ?? { tone: "error", text: `合并失败：${status}` };
}

export function HostAlert({
  tone,
  name,
  children,
}: {
  tone: Tone;
  name: string;
  children: ReactNode;
}) {
  return (
    <div className={`host-alert host-${tone}`} data-host={name} role={tone === "ok" ? "status" : "alert"}>
      {children}
    </div>
  );
}

/** The repository this window is connected to. */
export interface HostTarget {
  account: string;
  repoIdentity: string | null;
  repoPath: string;
}

/** How much of the candidate's diff this window has been able to show. */
export type DiffReview = "complete" | "preview" | "incomplete";

const isForeign = (g: GraphSummary, target: HostTarget) => g.repo_identity !== target.repoIdentity;

/**
 * Why this candidate cannot be approved here, or null when it can. The daemon enforces the
 * binding itself; this keeps the window from offering an approval it cannot stand behind.
 */
export function approvalBlock(
  summary: GraphSummary,
  detail: GraphDetail | null,
  review: DiffReview
): string | null {
  if (detail?.id !== summary.id || !detail.integration) return "正在核对候选…";
  const { integration } = detail;
  if (!integration.tests_run) {
    return "未运行验证，无法批准";
  }
  const binding = pendingBinding(summary);
  if (!binding) return "缺少可批准的候选信息";

  // Approve only what is on screen: the loaded detail must describe the same candidate.
  const loaded = toBinding({
    candidate: integration.candidate_sha,
    target: integration.expected_target_sha,
    digest: integration.test_digest,
  });
  if (!sameBinding(pendingBinding(detail), binding) || !sameBinding(loaded, binding)) {
    return "正在核对候选…";
  }
  if (!summary.workspace_bound) {
    return "对应项目目录已变更，仅可查看";
  }
  if (!summary.repo_identity || !summary.repo_path) return "缺少仓库信息，无法核对目标";
  if (summary.target_ref !== `refs/heads/wovra/${summary.id}`) {
    return "目标分支不是对应新建分支，无法核对";
  }
  if (review === "incomplete") return "缺少完整变更，无法审阅";
  if (review === "preview") return "请先查看完整变更";
  return null;
}

export function HostApprovalBar({
  summary,
  detail,
  target,
  review,
  busy,
  onApprove,
  onInspect,
}: {
  summary: GraphSummary;
  detail: GraphDetail | null;
  target: HostTarget;
  review: DiffReview;
  busy: boolean;
  onApprove: (binding: ApprovalBinding) => void;
  onInspect: () => void;
}) {
  /** The other repository the user has explicitly accepted as the target. */
  const [confirmed, setConfirmed] = useState<string | null>(null);
  const binding = pendingBinding(summary);
  const integration = detail?.id === summary.id ? detail.integration : null;
  const status = integration?.status ?? summary.integration_status;

  // A paused merge (dirty or checked-out target) keeps its approval open, so the warning
  // is shown next to the approval controls, not replaced by them.
  const outcome = status && status !== "verified_candidate" ? describeOutcome(status) : null;
  const notice = outcome && (
    <HostAlert tone={outcome.tone} name="integration">
      <strong data-outcome={status}>{outcome.text}</strong>
      <span className="host-mono">{summary.title || summary.id}</span>
      {integration?.message && <span>{integration.message}</span>}
      {status === "hand_off_required" && (
        <span className="host-mono" data-host="hand-off">
          {integration?.published_ref ?? summary.target_ref} → {summary.target_branch}
        </span>
      )}
      {integration?.output && (
        <details className="host-details">
          <summary>详情</summary>
          <pre className="host-pre">{integration.output}</pre>
        </details>
      )}
    </HostAlert>
  );
  // An untested candidate keeps its bar, with the reason in place of the approval.
  if (!binding && status !== "unverified") return notice;

  const blocked = approvalBlock(summary, detail, review);
  const foreign = isForeign(summary, target);
  const confirmKey = JSON.stringify([summary.id, summary.repo_identity, summary.repo_path]);
  const targetSha = binding?.expected_target_sha ?? integration?.expected_target_sha ?? null;
  const newRef = targetSha !== null && /^0+$/.test(targetSha);

  return (
    <>
      {notice}
      <HostAlert tone={binding ? "pending" : "warn"} name="approval">
        <div className="host-approval-head">
          <strong>
            {binding ? "待批准合并" : "无法批准"}：{summary.title || summary.id}
          </strong>
        </div>
        <dl className="host-binding">
          <dt>目标仓库</dt>
          <dd data-target="repo_path">{summary.repo_path ?? "未提供"}</dd>
          <dt>仓库与账号</dt>
          <dd>
            <span data-target="repo_identity">{summary.repo_identity ?? "未提供"}</span> ·{" "}
            <span data-target="account_id">{target.account}</span>
          </dd>
          <dt>{newRef ? "新建分支" : "目标分支"}</dt>
          <dd data-target="target_ref">{summary.target_ref || "未提供"}</dd>
          <dt>候选提交</dt>
          <dd data-binding="candidate_sha">
            {binding?.candidate_sha ?? integration?.candidate_sha ?? "无"}
          </dd>
          <dt>当前提交</dt>
          <dd data-binding="expected_target_sha">{targetSha ?? "无"}</dd>
          <dt>验证摘要</dt>
          <dd data-binding="test_digest">
            {integration && !integration.tests_run ? "未运行验证" : (binding?.test_digest ?? "无")}
          </dd>
        </dl>
        {foreign && blocked === null && (
          <label className="host-confirm" data-host="foreign-repo">
            <input
              type="checkbox"
              checked={confirmed === confirmKey}
              onChange={(e) => setConfirmed(e.target.checked ? confirmKey : null)}
            />
            目标不是当前项目仓库（当前为 {target.repoPath}），确认合并到上述仓库
          </label>
        )}
        <div className="host-actions">
          {blocked && (
            <span className="host-block-reason" data-host="approval-block">
              {blocked}
            </span>
          )}
          <button
            className="host-secondary"
            data-host="inspect-candidate"
            onClick={onInspect}
            disabled={!integration?.candidate_id}
          >
            查看变更
          </button>
          <button
            className="host-approve"
            data-host="approve"
            disabled={
              busy || !binding || blocked !== null || (foreign && confirmed !== confirmKey)
            }
            onClick={() => binding && onApprove(binding)}
          >
            {busy ? "处理中…" : "批准合并"}
          </button>
        </div>
      </HostAlert>
    </>
  );
}

/** What approving allows: exactly what is on screen. */
export function approvalDecision(a: V2Approval, approve: boolean): V2ApprovalDecision {
  return {
    approval_id: a.approval_id,
    approve,
    policy_version: a.policy_version,
    model: a.model,
    budget_usd: a.budget_usd,
  };
}

const READING_TIME_MS = 700;

/** The next task of a sensitive project that needs the user's approval, oldest first. */
export function HostStrictApprovalBar({
  approvals,
  projects,
  busy,
  onRead,
  onDecide,
}: {
  approvals: V2Approval[];
  projects: V2Project[];
  busy: boolean;
  /** All of the text an approval is about. */
  onRead: (approvalId: string) => Promise<string>;
  onDecide: (decision: V2ApprovalDecision) => void;
}) {
  const a = approvals[0];
  const id = a?.approval_id ?? null;
  // The next one appears where the last one was. A click meant for that must not decide it.
  const [readable, setReadable] = useState<string | null>(null);
  useEffect(() => {
    const timer = window.setTimeout(() => setReadable(id), READING_TIME_MS);
    return () => window.clearTimeout(timer);
  }, [id]);
  // The text belongs to its approval, so the next one never shows this one's.
  const [read, setRead] = useState<{ id: string; text: string; failed: boolean } | null>(null);
  if (!a) return null;
  const full = read?.id === a.approval_id ? read : null;
  const toggle = async () => {
    if (full && !full.failed) return setRead(null);
    const asked = a.approval_id;
    try {
      setRead({ id: asked, text: await onRead(asked), failed: false });
    } catch (err) {
      setRead({ id: asked, text: `读取全文失败：${errorText(err)}`, failed: true });
    }
  };
  const locked = busy || readable !== a.approval_id;
  const project = projects.find((p) => p.project_id === a.project_id);
  return (
    <HostAlert tone="pending" name="strict-approval">
      <div className="host-approval-head">
        <strong>
          {a.team_id
            ? "待批准：协同执行"
            : `待批准：${a.turn_id ? "回复消息" : "执行任务"}`}
        </strong>
        {approvals.length > 1 && (
          <span className="host-dim">另有 {approvals.length - 1} 项待批准</span>
        )}
      </div>
      <dl className="host-binding" data-strict-approval={a.approval_id}>
        {a.team_id && (
          <>
            <dt>协同</dt>
            <dd data-binding="team_id">
              {a.team_id}
              {a.team_execution_id ? ` · ${a.team_execution_id}` : ""}
            </dd>
          </>
        )}
        <dt>内容</dt>
        <dd>
          {(!full || full.failed || !a.turn_id) && <div className="host-approval-title">{a.title}</div>}
          {a.abridged && (
            <div className="host-approval-more">
              <span className="host-dim" data-approval-abridged={full && !full.failed ? "false" : "true"}>
                {full && !full.failed ? `全文 ${a.body_chars} 字` : `共 ${a.body_chars} 字`}
              </span>
              <button
                className="host-link"
                data-host="strict-read"
                aria-expanded={full !== null && !full.failed}
                onClick={() => void toggle()}
              >
                {full && !full.failed ? "收起全文" : "查看全文"}
              </button>
            </div>
          )}
          {full && (
            <pre className="host-pre host-approval-body" data-approval-body={full.id} tabIndex={0}>
              {full.text}
            </pre>
          )}
        </dd>
        <dt>项目</dt>
        <dd>{project ? project.name : a.project_id}</dd>
        <dt>目录</dt>
        <dd data-binding="work_dir">{a.work_dir}</dd>
        <dt>允许修改</dt>
        <dd data-binding="allowed_paths">
          {a.allowed_paths.includes(".") ? "工作目录里的所有文件" : a.allowed_paths.join("、")}
        </dd>
        <dt>模型</dt>
        <dd data-binding="model">
          {a.harness} · {a.model}
          {a.effort ? ` (${a.effort})` : ""}
        </dd>
        <dt>预算上限</dt>
        <dd data-binding="budget_usd">${a.budget_usd.toFixed(2)}</dd>
        <dt>策略版本</dt>
        <dd data-binding="policy_version">第 {a.policy_version} 版</dd>
      </dl>
      <div className="host-actions">
        <button
          className="host-secondary"
          data-host="strict-reject"
          disabled={locked}
          onClick={() => onDecide(approvalDecision(a, false))}
        >
          拒绝
        </button>
        <button
          className="host-approve"
          data-host="strict-approve"
          disabled={locked}
          onClick={() => onDecide(approvalDecision(a, true))}
        >
          {busy ? "处理中…" : "批准执行"}
        </button>
      </div>
    </HostAlert>
  );
}

/**
 * Host-owned collaboration integration approval card.
 * Uses only fixed `.host-*` styling outside the layout/theme tree so themes cannot hide or alter
 * the binding tuple (`team_id`, `candidate_sha`, `expected_target_sha`, `test_digest`, `policy_version`).
 */
export function HostTeamIntegrationBar({
  teams,
  activeProjectId,
  activeSessionId,
  preferredTeamId,
  projects,
  reviewedDiff,
  mountedCm6Proof,
  diffSurfaceAvailable,
  diffVisible,
  currentDiffGen,
  busy,
  error,
  onSelectTeam,
  onInspectDiff,
  onApprove,
}: {
  teams: V2TeamRun[];
  activeProjectId: string | null;
  activeSessionId: string | null;
  preferredTeamId: string | null;
  projects: V2Project[];
  reviewedDiff: TeamIntegrationReviewedDiff | null;
  mountedCm6Proof: Cm6MountedProof | null;
  diffSurfaceAvailable: boolean;
  diffVisible: boolean;
  currentDiffGen: number;
  busy: boolean;
  error: string | null;
  onSelectTeam: (teamId: string) => void;
  onInspectDiff: (team: V2TeamRun) => void;
  onApprove: (team: V2TeamRun, binding: V2TeamApproveIntegrationInput) => void;
}) {
  if (!activeProjectId) return null;
  const awaiting = teams.filter(
    (t) =>
      t.project_id === activeProjectId &&
      t.status === "awaiting_integration" &&
      Boolean(t.integration_proposal)
  );
  if (awaiting.length === 0) return null;
  const team = preferredTeamId
    ? (awaiting.find((t) => t.team_id === preferredTeamId) ?? null)
    : null;

  if (!team) {
    const first = awaiting[0];
    return (
      <HostAlert tone="pending" name="team-integration-approval">
        <div className="host-approval-head">
          <strong>有 {awaiting.length} 项协同变更待批准合并</strong>
        </div>
        <div className="host-actions">
          <button
            type="button"
            className="host-secondary"
            data-host="team-select-awaiting"
            onClick={() => onSelectTeam(first.team_id)}
          >
            查看
          </button>
        </div>
      </HostAlert>
    );
  }

  const proposal = team.integration_proposal!;
  const project = projects.find((p) => p.project_id === team.project_id) ?? null;
  const check = checkTeamIntegrationApproval({
    team,
    project,
    activeProjectId,
    activeSessionId,
    reviewedDiff,
    mountedCm6Proof,
    diffSurfaceAvailable,
    diffVisible,
    currentDiffGen,
  });

  return (
    <HostAlert tone="pending" name="team-integration-approval">
      <div className="host-approval-head">
        <strong>
          待批准发布协同候选分支
          {awaiting.length > 1 ? `（另有 ${awaiting.length - 1} 项）` : ""}
        </strong>
        <span className="host-dim">发布为独立分支，目标基线保持不变</span>
      </div>
      <dl className="host-binding" data-team-integration-binding={team.team_id}>
        <dt>项目</dt>
        <dd>
          <span>{project ? project.name : team.project_id}</span> ·{" "}
          <span data-binding="team_id">{team.team_id}</span>
        </dd>
        <dt>分支</dt>
        <dd data-binding="target_branch">
          基线 {proposal.target_branch} ← 候选 {proposal.candidate_branch}
        </dd>
        <dt>候选提交</dt>
        <dd data-binding="candidate_sha">{proposal.candidate_sha}</dd>
        <dt>基线提交</dt>
        <dd data-binding="expected_target_sha">{proposal.expected_target_sha}</dd>
        <dt>验证摘要</dt>
        <dd data-binding="test_digest">
          {proposal.tests_run && proposal.tests_passed
            ? `${proposal.test_digest ?? "无"}（通过）`
            : "未通过验证"}
        </dd>
        <dt>策略版本</dt>
        <dd data-binding="policy_version">第 {proposal.policy_version} 版</dd>
        <dt>改动范围</dt>
        <dd data-binding="diff_stat">
          {proposal.diff_stat || "无摘要"} ·{" "}
          {proposal.diff_complete ? (check.diffReviewed ? "已审阅" : "待审阅") : "超出审阅上限"}
        </dd>
      </dl>
      {error && (
        <div className="host-block-reason" role="alert" data-host="team-integration-error">
          {error}
        </div>
      )}
      <div className="host-actions">
        {check.blockReason && (
          <span className="host-block-reason" data-host="team-approval-block">
            {check.blockReason}
          </span>
        )}
        <button
          type="button"
          className="host-secondary"
          data-host="team-inspect-diff"
          disabled={busy || !proposal.diff_complete || !diffSurfaceAvailable}
          onClick={() => onInspectDiff(team)}
        >
          查看变更
        </button>
        <button
          type="button"
          className="host-approve"
          data-host="team-approve-integration"
          disabled={busy || !check.ready || !check.binding}
          onClick={() => check.binding && onApprove(team, check.binding)}
        >
          {busy ? "正在发布…" : "批准发布独立候选分支"}
        </button>
      </div>
    </HostAlert>
  );
}

/**
 * Host-owned update card: only shown when a new version is available/downloading/downloaded,
 * when updating failed, or when active tasks block restart.
 */
export function HostUpdateBar({
  state,
  busy,
  onCheck,
  onDownload,
  onInstall,
  onDefer,
}: {
  state: UpdaterState | null;
  busy: boolean;
  onCheck: () => void;
  onDownload: () => void;
  onInstall: (forceWithActiveTasks: boolean) => void;
  onDefer: () => void;
}) {
  if (!state) return null;

  const hasActiveGuard = Boolean(state.blockedByActiveTasks && state.activeTasks.length > 0);
  const showUpdateCard =
    state.supported &&
    (state.phase === "available" ||
      state.phase === "downloading" ||
      state.phase === "downloaded" ||
      state.phase === "error");

  if (!showUpdateCard && !hasActiveGuard) return null;

  const label = (() => {
    switch (state.phase) {
      case "available":
        return `发现新版本 v${state.availableVersion ?? ""}`;
      case "downloading":
        return `正在下载 v${state.availableVersion ?? ""} (${state.progress?.percent ?? 0}%)`;
      case "downloaded":
        return `新版本 v${state.availableVersion ?? ""} 已就绪，重启后生效`;
      case "error":
        return "更新失败";
      default:
        return "";
    }
  })();

  const tone: Tone =
    state.phase === "error"
      ? "error"
      : state.phase === "downloaded"
        ? "ok"
        : "pending";

  return (
    <>
      {showUpdateCard && (
        <div className={`host-alert host-${tone} host-update-bar`} data-host="update-bar">
          <strong data-host="update-status" data-update-phase={state.phase}>
            {label}
          </strong>
          {state.phase === "error" && state.error && (
            <details className="host-details">
              <summary>详情</summary>
              <pre className="host-pre">{state.error}</pre>
            </details>
          )}
          <div className="host-actions">
            {state.phase === "error" && (
              <button
                className="host-secondary"
                data-action="update-check"
                disabled={busy}
                onClick={onCheck}
              >
                重试
              </button>
            )}
            {state.phase === "available" && (
              <button
                className="host-approve"
                data-action="update-download"
                disabled={busy}
                onClick={onDownload}
              >
                下载更新
              </button>
            )}
            {state.phase === "downloaded" && (
              <button
                className="host-approve"
                data-action="update-install"
                disabled={busy}
                onClick={() => onInstall(false)}
              >
                重启并更新
              </button>
            )}
          </div>
        </div>
      )}

      {hasActiveGuard && (
        <HostAlert tone="warn" name="update-active-tasks-guard">
          <strong>有 {state.activeTasks.length} 个任务正在运行，已暂停重启</strong>
          <span className="host-mono" data-host="update-active-task-list">
            {state.activeTasks.map((t) => (
              <span key={`${t.kind}:${t.id}`} className="host-task" data-active-task={t.id}>
                {t.id} ({t.state})
              </span>
            ))}
          </span>
          <div className="host-actions">
            <button className="host-secondary" data-action="update-defer-install" onClick={onDefer}>
              稍后
            </button>
            <button
              className="host-approve"
              data-action="update-force-install"
              disabled={busy}
              onClick={() => onInstall(true)}
            >
              强制重启并更新
            </button>
          </div>
        </HostAlert>
      )}
    </>
  );
}
