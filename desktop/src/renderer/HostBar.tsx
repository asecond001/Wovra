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
 * Host-owned strip for approvals and safety states. It sits outside the layout tree and
 * uses only fixed `.host-*` colors, so neither `layout.json` nor `theme.json` can hide,
 * restyle or relabel it.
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

/** The binding wovrad is waiting on, or null when any part of it is missing. */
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
  merged: { tone: "ok", text: "已发布到目标引用" },
  verified_candidate: { tone: "pending", text: "组合测试通过，等待批准" },
  unverified: { tone: "warn", text: "候选未经验证：没有运行组合测试，不能批准" },
  hand_off_required: {
    tone: "warn",
    text: "候选已发布到独立分支。你指定的分支没有被移动，请自行合并",
  },
  base_moved: { tone: "warn", text: "目标引用已变化，候选需要重新验证" },
  working_tree_dirty: { tone: "warn", text: "目标工作树有未提交改动，合并已暂停" },
  target_checked_out: {
    tone: "warn",
    text: "目标分支正被一个工作树检出，合并已暂停；请先在那里切换到其他分支",
  },
  nothing_to_merge: { tone: "warn", text: "没有可合并的改动" },
  text_conflict: { tone: "error", text: "文本冲突，候选未合并" },
  semantic_conflict: { tone: "error", text: "组合测试失败（语义冲突），候选未合并" },
};

/** Unlisted outcomes are errors: green is reserved for a confirmed merge. */
export function describeOutcome(status: string): { tone: Tone; text: string } {
  return OUTCOMES[status] ?? { tone: "error", text: `未成功：${status}` };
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

/** The repository this window is connected to, as wovrad reports it. */
export interface HostTarget {
  account: string;
  repoIdentity: string | null;
  repoPath: string;
}

/** How much of the candidate's diff this window has been able to show. */
export type DiffReview = "complete" | "preview" | "incomplete";

/** Bundled demos run on throwaway repositories, so another repository is legal but never silent. */
const isForeign = (g: GraphSummary, target: HostTarget) => g.repo_identity !== target.repoIdentity;

/**
 * Why this candidate cannot be approved here, or null when it can. wovrad enforces the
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
    return "没有运行组合测试，这个候选不能批准";
  }
  const binding = pendingBinding(summary);
  if (!binding) return "wovrad 没有给出可批准的候选";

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
    return "任务图属于这个工作区以前绑定的目录，现在只能查看";
  }
  if (!summary.repo_identity || !summary.repo_path) return "wovrad 没有给出仓库身份，无法核对目标";
  if (summary.target_ref !== `refs/heads/wovra/${summary.id}`) {
    return "目标引用不是这个任务图自己的新分支，无法核对";
  }
  if (review === "incomplete") return "wovrad 没有提供完整 Diff，无法完成审阅";
  if (review === "preview") return "请先打开候选 Diff 并加载完整内容";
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
      {integration?.output && <pre className="host-pre">{integration.output}</pre>}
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
            {binding ? "待批准" : "不可批准"}：{summary.title || summary.id}
          </strong>
          <span className="host-dim">批准只对下面列出的仓库、引用和候选有效</span>
        </div>
        <dl className="host-binding">
          <dt>仓库</dt>
          <dd data-target="repo_path">{summary.repo_path ?? "未提供"}</dd>
          <dt>仓库身份 · 账户</dt>
          <dd>
            <span data-target="repo_identity">{summary.repo_identity ?? "未提供"}</span> ·{" "}
            <span data-target="account_id">{target.account}</span>
          </dd>
          <dt>{newRef ? "将新建引用" : "将更新引用"}</dt>
          <dd data-target="target_ref">{summary.target_ref || "未提供"}</dd>
          <dt>候选提交</dt>
          <dd data-binding="candidate_sha">
            {binding?.candidate_sha ?? integration?.candidate_sha ?? "无"}
          </dd>
          <dt>目标引用当前提交</dt>
          <dd data-binding="expected_target_sha">{targetSha ?? "无"}</dd>
          <dt>组合测试摘要</dt>
          <dd data-binding="test_digest">
            {integration && !integration.tests_run
              ? "未运行组合测试"
              : (binding?.test_digest ?? "无")}
          </dd>
        </dl>
        {foreign && blocked === null && (
          <label className="host-confirm" data-host="foreign-repo">
            <input
              type="checkbox"
              checked={confirmed === confirmKey}
              onChange={(e) => setConfirmed(e.target.checked ? confirmKey : null)}
            />
            这不是当前工作区的仓库（当前为 {target.repoPath}）。我确认发布到上面列出的仓库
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
            查看候选 Diff
          </button>
          <button
            className="host-approve"
            data-host="approve"
            disabled={
              busy || !binding || blocked !== null || (foreign && confirmed !== confirmKey)
            }
            onClick={() => binding && onApprove(binding)}
          >
            {busy ? "处理中…" : "批准并发布此候选"}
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
      setRead({ id: asked, text: `没有读到全文：${errorText(err)}`, failed: true });
    }
  };
  const locked = busy || readable !== a.approval_id;
  const project = projects.find((p) => p.project_id === a.project_id);
  return (
    <HostAlert tone="pending" name="strict-approval">
      <div className="host-approval-head">
        <strong>
          {a.team_id
            ? "高敏项目多 Agent 协同待批准：执行 Team Worker 任务"
            : `高敏项目待批准：${a.turn_id ? "回答一条消息" : "执行 Worker 任务"}`}
        </strong>
        <span className="host-dim">
          只对下面这一次执行有效{a.turn_id && "，引擎还会读到这个对话里已完成的内容"}{approvals.length > 1 && `，之后还有 ${approvals.length - 1} 个`}
        </span>
      </div>
      <dl className="host-binding" data-strict-approval={a.approval_id}>
        {a.team_id && (
          <>
            <dt>协同团队</dt>
            <dd data-binding="team_id">
              {a.team_id}
              {a.team_execution_id ? ` · 执行 ${a.team_execution_id}` : ""}
            </dd>
          </>
        )}
        <dt>内容</dt>
        <dd>
          {(!full || full.failed || !a.turn_id) && <div className="host-approval-title">{a.title}</div>}
          {a.abridged && (
            <div className="host-approval-more">
              <span className="host-dim" data-approval-abridged={full && !full.failed ? "false" : "true"}>
                {full && !full.failed
                  ? `全文，共 ${a.body_chars} 字`
                  : a.turn_id
                    ? `内容过长，上面只显示了开头，全文共 ${a.body_chars} 字`
                    : `上面只是标题，任务正文共 ${a.body_chars} 字`}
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
        <dt>工作目录</dt>
        <dd data-binding="work_dir">{a.work_dir}</dd>
        <dt>允许修改</dt>
        <dd data-binding="allowed_paths">
          {a.allowed_paths.includes(".") ? "工作目录里的所有文件" : a.allowed_paths.join("、")}
        </dd>
        <dt>引擎 · 模型</dt>
        <dd data-binding="model">
          {a.harness} · {a.model}
          {a.effort ? ` (${a.effort})` : ""}
        </dd>
        <dt>预算上限</dt>
        <dd data-binding="budget_usd">${a.budget_usd.toFixed(2)}（按 API 用量估算）</dd>
        <dt>项目策略</dt>
        <dd data-binding="policy_version">第 {a.policy_version} 版，策略变化后此次审批失效</dd>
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
          {busy ? "处理中…" : "批准并执行"}
        </button>
      </div>
    </HostAlert>
  );
}

/**
 * Host-owned Multi-Agent Team integration CAS approval strip (ADR-002).
 * Uses only fixed `.host-*` styling outside the layout/theme tree so themes cannot hide or alter
 * the CAS binding tuple (`team_id`, `candidate_sha`, `expected_target_sha`, `test_digest`, `policy_version`).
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
  onSwitchToDefaultLayout,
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
  onSwitchToDefaultLayout?: () => void;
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
          <strong>
            当前项目有 {awaiting.length} 个多 Agent 协同候选待发布审批（{first.team_id}）
          </strong>
          <span className="host-dim">
            请先切换到该团队并在 CM6 审阅完整 Diff 后再批准发布独立候选分支
          </span>
        </div>
        <div className="host-actions">
          <button
            type="button"
            className="host-secondary"
            data-host="team-select-awaiting"
            onClick={() => onSelectTeam(first.team_id)}
          >
            切换到待审批团队 ({first.team_id})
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
    <>
      <HostAlert tone="pending" name="team-integration-approval">
        <div className="host-approval-head">
          <strong>
            多 Agent 候选发布审批：{team.team_id}
            {awaiting.length > 1 ? `（另有 ${awaiting.length - 1} 个团队待发布）` : ""}
          </strong>
          <span className="host-dim">
            校验下方 CAS 元组后发布为独立 refs/heads/wovra/* 分支；目标分支与工作树保持不变
          </span>
        </div>
        <dl className="host-binding" data-team-integration-binding={team.team_id}>
          <dt>团队 · 项目</dt>
          <dd>
            <span data-binding="team_id">{team.team_id}</span> ·{" "}
            <span>{project ? project.name : team.project_id}</span>
          </dd>
          <dt>目标基线（不变） · 候选分支</dt>
          <dd data-binding="target_branch">
            基线 {proposal.target_branch}（保持不变） ← 候选 {proposal.candidate_branch}
          </dd>
          <dt>候选提交 (candidate_sha)</dt>
          <dd data-binding="candidate_sha">{proposal.candidate_sha}</dd>
          <dt>目标基线 (expected_target_sha)</dt>
          <dd data-binding="expected_target_sha">{proposal.expected_target_sha}</dd>
          <dt>组合测试摘要 (test_digest)</dt>
          <dd data-binding="test_digest">
            {proposal.tests_run && proposal.tests_passed
              ? `${proposal.test_digest ?? "无"}（已通过）`
              : "未通过组合测试"}
          </dd>
          <dt>安全策略版本 (policy_version)</dt>
          <dd data-binding="policy_version">第 {proposal.policy_version} 版</dd>
          <dt>变更统计</dt>
          <dd data-binding="diff_stat">
            {proposal.diff_stat || "（无摘要）"} · {proposal.diff_total_bytes} B ·{" "}
            {proposal.diff_complete ? "完整可审阅" : "超出完整审阅上限"}
            {check.diffReviewed ? " · 已在 CM6 完成审阅" : ""}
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
          {!diffSurfaceAvailable && onSwitchToDefaultLayout && (
            <button
              type="button"
              className="host-secondary"
              data-host="team-switch-layout"
              onClick={onSwitchToDefaultLayout}
            >
              切换为含 Diff 布局
            </button>
          )}
          <button
            type="button"
            className="host-secondary"
            data-host="team-inspect-diff"
            disabled={busy || !proposal.diff_complete || !diffSurfaceAvailable}
            onClick={() => onInspectDiff(team)}
          >
            查看完整 Diff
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
    </>
  );
}

/**
 * Host-owned update strip: sits outside the layout tree and uses fixed `.host-*` colors
 * so user themes cannot hide update status or the active-task restart safety guard.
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

  const label = (() => {
    if (!state.supported) return state.unsupportedReason ?? "未启用自动更新";
    switch (state.phase) {
      case "idle":
        return "应用更新就绪";
      case "checking":
        return "正在检查更新…";
      case "available":
        return `发现新版本 v${state.availableVersion ?? ""}`;
      case "not-available":
        return "已是最新版本";
      case "downloading":
        return `正在下载 v${state.availableVersion ?? ""} (${state.progress?.percent ?? 0}%)`;
      case "downloaded":
        return `v${state.availableVersion ?? ""} 已下载就绪，重启后生效`;
      case "error":
        return `更新异常：${state.error ?? "未知错误"}`;
    }
  })();

  const chipClass =
    state.phase === "error"
      ? "host-error"
      : state.phase === "downloaded"
        ? "host-ok"
        : state.phase === "available" || state.phase === "downloading"
          ? "host-pending"
          : "host-idle";

  return (
    <>
      <div className="host-update-bar" data-host="update-bar">
        <span className="host-trust-badge" data-host="app-version">
          v{state.currentVersion}
        </span>
        <span
          className={`host-chip ${state.supported ? chipClass : "host-warn"}`}
          data-host="update-status"
          data-update-phase={state.phase}
        >
          {label}
        </span>
        {state.phase === "downloading" && state.progress && (
          <span className="host-mono" data-host="update-progress">
            {state.progress.percent}% ({state.progress.transferred}/{state.progress.total} B)
          </span>
        )}
        <div className="host-actions">
          <button
            className="host-secondary"
            data-action="update-check"
            disabled={busy || !state.supported || state.phase === "checking" || state.phase === "downloading"}
            onClick={onCheck}
          >
            检查更新
          </button>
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
              重启并安装
            </button>
          )}
        </div>
      </div>

      {state.blockedByActiveTasks && state.activeTasks.length > 0 && (
        <HostAlert tone="warn" name="update-active-tasks-guard">
          <strong>存在 {state.activeTasks.length} 个活跃任务，已阻止自动重启安装</strong>
          <span className="host-mono" data-host="update-active-task-list">
            {state.activeTasks.map((t) => (
              <span key={`${t.kind}:${t.id}`} className="host-task" data-active-task={t.id}>
                [{t.kind}] {t.id} ({t.state})
              </span>
            ))}
          </span>
          <div className="host-actions">
            <button className="host-secondary" data-action="update-defer-install" onClick={onDefer}>
              暂缓安装
            </button>
            <button
              className="host-approve"
              data-action="update-force-install"
              disabled={busy}
              onClick={() => onInstall(true)}
            >
              确认强制重启并安装
            </button>
          </div>
        </HostAlert>
      )}
    </>
  );
}
