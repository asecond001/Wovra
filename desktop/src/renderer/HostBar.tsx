import { useState, type ReactNode } from "react";
import type {
  ApprovalBinding,
  GraphDetail,
  GraphSummary,
  UpdaterState,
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
