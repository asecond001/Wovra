import type {
  V2GitBranch,
  V2GitWorktree,
  V2GithubChecksSummary,
  V2GithubIssueSummary,
  V2GithubMergeMethod,
  V2GithubPrSummary,
} from "../shared/types";

const BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/;

/** Client-side branch name guard mirroring backend rules. Returns error message or null. */
export function validateBranchNameInput(raw: string): string | null {
  const name = raw.trim();
  if (!name) return "请输入分支名";
  if (name !== raw) return "分支名不能包含首尾空格";
  if (
    !BRANCH_RE.test(name) ||
    name.startsWith("-") ||
    name.startsWith("/") ||
    name.endsWith("/") ||
    name.endsWith(".") ||
    name.endsWith(".lock") ||
    name === "HEAD" ||
    name.includes("..") ||
    name.includes("//") ||
    name.includes("@{")
  ) {
    return "分支名格式无效";
  }
  return null;
}

export function shortWorktreeLabel(wt: V2GitWorktree): string {
  if (wt.is_main) return "主目录";
  if (wt.branch) return wt.branch;
  const segs = wt.path.split(/[\\/]/).filter(Boolean);
  return segs[segs.length - 1] ?? wt.path;
}

export function formatAheadBehind(ahead: number, behind: number): string | null {
  const parts: string[] = [];
  if (ahead > 0) parts.push(`↑${ahead}`);
  if (behind > 0) parts.push(`↓${behind}`);
  return parts.length > 0 ? parts.join(" ") : null;
}

export function mergeMethodLabel(method: V2GithubMergeMethod): string {
  switch (method) {
    case "merge":
      return "普通合并";
    case "squash":
      return "压缩合并";
    case "rebase":
      return "变基合并";
  }
}

export function reviewDecisionLabel(
  decision: string | null
): { label: string; tone: "ok" | "warn" | "err" | "muted" } | null {
  if (!decision) return null;
  switch (decision.toUpperCase()) {
    case "APPROVED":
      return { label: "已批准", tone: "ok" };
    case "CHANGES_REQUESTED":
      return { label: "需修改", tone: "err" };
    case "REVIEW_REQUIRED":
      return { label: "待审查", tone: "warn" };
    default:
      return null;
  }
}

export function prStateLabel(pr: Pick<V2GithubPrSummary, "state" | "is_draft">): {
  label: string;
  tone: "ok" | "warn" | "err" | "run" | "muted";
} {
  if (pr.is_draft) return { label: "草稿", tone: "muted" };
  switch (pr.state.toUpperCase()) {
    case "OPEN":
      return { label: "开放", tone: "ok" };
    case "MERGED":
      return { label: "已合并", tone: "run" };
    case "CLOSED":
      return { label: "已关闭", tone: "err" };
    default:
      return { label: pr.state, tone: "muted" };
  }
}

export function checksSummaryView(summary: V2GithubChecksSummary): {
  label: string;
  tone: "ok" | "warn" | "err" | "muted";
} | null {
  if (summary.total === 0) return null;
  if (summary.failed > 0) {
    return { label: `检查失败 ${summary.failed}/${summary.total}`, tone: "err" };
  }
  if (summary.pending > 0) {
    return { label: `检查进行中 ${summary.passed}/${summary.total}`, tone: "warn" };
  }
  return { label: `检查通过 ${summary.passed}/${summary.total}`, tone: "ok" };
}

export function checkRunStatusTone(
  status: string,
  conclusion: string | null
): { label: string; tone: "ok" | "warn" | "err" | "muted" } {
  const st = status.toUpperCase();
  const conc = conclusion?.toUpperCase() ?? null;
  if (st === "COMPLETED") {
    if (conc === "SUCCESS" || conc === "NEUTRAL" || conc === "SKIPPED") {
      return { label: conc === "SKIPPED" ? "已跳过" : "通过", tone: "ok" };
    }
    return { label: "失败", tone: "err" };
  }
  return { label: "运行中", tone: "warn" };
}

export function formatIssueReference(issue: Pick<V2GithubIssueSummary, "number" | "title">): string {
  return `#${issue.number} ${issue.title.trim()}`;
}

export function appendReferenceToDraft(existing: string, reference: string): string {
  const clean = reference.trim();
  if (!clean) return existing;
  if (!existing.trim()) return clean;
  return existing.endsWith("\n") ? `${existing}${clean}` : `${existing}\n${clean}`;
}

/** Translates raw Git / GitHub error messages into concise Simplified Chinese + expandable detail. */
export function describeGitError(raw: string): { summary: string; detail: string } {
  const text = raw.trim();
  const rules: [string, string][] = [
    ["ERR_SESSION_TURN_ACTIVE", "当前对话正在执行任务，请等待完成后再切换或删除工作树"],
    ["ERR_WORKTREE_TEAM_OWNED", "该工作树由协同任务占用，不能直接切换或删除"],
    ["ERR_WORKTREE_LOCKED", "该工作树已锁定，请先解锁后再删除"],
    ["ERR_WORKTREE_MAIN_FORBIDDEN", "不能删除项目主目录"],
    ["ERR_WORKTREE_DIRTY_UNKNOWN", "未能读取工作树变更状态，请刷新后重试或选择强制删除"],
    ["ERR_WORKTREE_DIRTY", "工作树存在未提交变更，如需删除请确认强制删除"],
    ["ERR_BRANCH_EXISTS", "同名本地分支已存在，请换一个分支名"],
    ["ERR_BRANCH_NOT_FOUND", "未找到目标分支，请刷新分支列表后重试"],
    ["ERR_DETACHED_HEAD", "当前处于分离头指针状态，请先切换到分支后再推送"],
    ["ERR_UNBORN_HEAD", "当前分支还没有提交记录，请先提交后再推送"],
    ["ERR_PR_HEAD_MISMATCH", "该 PR 已有新提交，请刷新确认后再操作"],
    ["ERR_GH_NOT_INSTALLED", "未检测到 GitHub CLI"],
    ["ERR_INVALID_BRANCH", "分支名格式无效"],
    ["ERR_COMMIT_MESSAGE_EMPTY", "请输入提交说明"],
    ["ERR_NOT_GIT_REPO", "当前目录不是 Git 仓库"],
    ["nothing to commit", "没有可提交的变更"],
    ["non-fast-forward", "远程分支已有新提交，请先拉取后再推送"],
    ["Not possible to fast-forward", "本地与远程分支已分叉，无法直接快进拉取"],
  ];
  for (const [needle, summary] of rules) {
    if (text.includes(needle)) {
      return { summary, detail: text };
    }
  }
  return { summary: "操作未能完成，请重试或查看详情", detail: text };
}

/** Safety Rule #9 confirmation descriptor for removing a worktree. */
export interface WorktreeRemoveConfirm {
  worktree: V2GitWorktree;
  deleteBranch: boolean;
  requiresForce: boolean;
  lines: string[];
}

export function buildWorktreeRemoveConfirm(
  wt: V2GitWorktree,
  deleteBranch: boolean
): WorktreeRemoveConfirm {
  const lines: string[] = [
    `目标目录：${wt.path}`,
    `分支：${wt.branch ?? "分离头指针"}`,
  ];
  if (wt.dirty_unknown) {
    lines.push("未提交变更：未能确认状态，强制删除可能永久丢弃本地改动");
  } else if (wt.dirty_count > 0) {
    lines.push(`未提交变更：${wt.dirty_count} 项，强制删除将永久丢弃这些本地改动`);
  } else {
    lines.push("未提交变更：0 项");
  }
  if (wt.linked_session_ids.length > 0) {
    lines.push(`关联对话：${wt.linked_session_ids.length} 个，删除后将切回主目录`);
  }
  if (deleteBranch && wt.branch) {
    lines.push(`同时删除本地分支 ${wt.branch}`);
  }
  return {
    worktree: wt,
    deleteBranch,
    requiresForce: wt.dirty_count > 0 || wt.dirty_unknown,
    lines,
  };
}

/** Safety Rule #9 confirmation descriptor for pushing to remote. */
export interface GitPushConfirm {
  projectName: string;
  branch: string;
  remote: string;
  ahead: number;
  setUpstream: boolean;
  lines: string[];
}

export function buildGitPushConfirm(params: {
  projectName: string;
  branch: string;
  remote?: string;
  ahead?: number;
  hasUpstream: boolean;
}): GitPushConfirm {
  const remote = params.remote?.trim() || "origin";
  const ahead = params.ahead ?? 0;
  const setUpstream = !params.hasUpstream;
  const lines: string[] = [
    `目标仓库：${params.projectName}`,
    `推送分支：${params.branch} → ${remote}/${params.branch}`,
  ];
  if (ahead > 0) {
    lines.push(`待推送提交：${ahead} 个`);
  }
  if (setUpstream) {
    lines.push("将自动创建远程跟踪分支");
  }
  return {
    projectName: params.projectName,
    branch: params.branch,
    remote,
    ahead,
    setUpstream,
    lines,
  };
}

/** Safety Rule #9 confirmation descriptor for creating a PR with auto-push. */
export interface PrCreatePushConfirm {
  repoSlug: string;
  branch: string;
  base: string;
  title: string;
  draft: boolean;
  lines: string[];
}

export function buildPrCreatePushConfirm(params: {
  repoSlug: string;
  branch: string;
  base: string;
  title: string;
  draft: boolean;
}): PrCreatePushConfirm {
  const lines: string[] = [
    `目标仓库：${params.repoSlug}`,
    `推送分支：${params.branch} → origin/${params.branch}`,
    `合并目标：${params.branch} → ${params.base || "默认分支"}`,
    `PR 标题：${params.title.trim()}`,
  ];
  if (params.draft) {
    lines.push("类型：草稿 PR");
  }
  return {
    repoSlug: params.repoSlug,
    branch: params.branch,
    base: params.base,
    title: params.title.trim(),
    draft: params.draft,
    lines,
  };
}

/** Safety Rule #9 confirmation descriptor for merging a GitHub PR. */
export interface PrMergeConfirm {
  pr: V2GithubPrSummary;
  repoSlug: string | null;
  method: V2GithubMergeMethod;
  deleteBranch: boolean;
  lines: string[];
}

export function buildPrMergeConfirm(params: {
  pr: V2GithubPrSummary;
  repoSlug: string | null;
  method: V2GithubMergeMethod;
  deleteBranch: boolean;
}): PrMergeConfirm {
  const lines: string[] = [
    `目标仓库：${params.repoSlug ?? "当前 GitHub 仓库"}`,
    `PR：#${params.pr.number} ${params.pr.title}`,
    `合并方向：${params.pr.head_ref} → ${params.pr.base_ref}`,
    `合并方式：${mergeMethodLabel(params.method)}`,
  ];
  if (params.pr.head_sha) {
    lines.push(`已审查提交：${params.pr.head_sha.slice(0, 7)}`);
  }
  if (params.pr.checks_summary.failed > 0) {
    lines.push(`有 ${params.pr.checks_summary.failed} 项检查未通过`);
  }
  if (params.deleteBranch) {
    lines.push(`合并后将删除远程分支 ${params.pr.head_ref}`);
  }
  return {
    pr: params.pr,
    repoSlug: params.repoSlug,
    method: params.method,
    deleteBranch: params.deleteBranch,
    lines,
  };
}

export function findCurrentBranchInfo(
  branches: V2GitBranch[],
  currentName: string | null
): V2GitBranch | null {
  return (
    branches.find((b) => !b.is_remote && b.is_current) ??
    (currentName ? branches.find((b) => !b.is_remote && b.name === currentName) ?? null : null)
  );
}

export function filterBranches(branches: V2GitBranch[], query: string): V2GitBranch[] {
  const q = query.trim().toLowerCase();
  if (!q) return branches;
  return branches.filter((b) => b.name.toLowerCase().includes(q));
}
