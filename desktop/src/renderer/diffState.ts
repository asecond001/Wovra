import type { TerminalOutput, V2GitSnapshot } from "../shared/types";
import { WORKSPACE_SECTION_STAGED, WORKSPACE_SECTION_UNSTAGED } from "./diffIndex";
import type { DiffSource } from "./plugins";

/** `terminal.rs` caps stdout at 1 MiB and appends `\n[output truncated]\n` when truncated. */
export const WORKSPACE_DIFF_SAFE_LIMIT_BYTES = 960 * 1024;
export const MAX_UNTRACKED_DISPLAY = 200;
const TRUNCATED_MARKER = "[output truncated]";
const UTF8 = new TextEncoder();

export type DiffOrigin = "empty" | "workspace" | "sample" | "explicit";

export interface DiffDrawerState {
  projectId: string | null;
  worktreeDir: string | null;
  origin: DiffOrigin;
  generation: number;
  loading: boolean;
  source: DiffSource;
  untrackedFiles: string[];
  /** Total untracked files reported before response/display truncation. */
  untrackedTotalCount: number;
  /** True when git status itself hit the 200-entry truncation cap. */
  statusTruncated: boolean;
  warning: string | null;
}

export const EMPTY_DIFF: DiffSource = {
  title: "变更 Diff 查看器",
  text: "",
  state: "complete",
  totalBytes: 0,
};

export function initialDiffState(
  projectId: string | null = null,
  worktreeDir: string | null = null
): DiffDrawerState {
  return {
    projectId,
    worktreeDir,
    origin: "empty",
    generation: 0,
    loading: false,
    source: EMPTY_DIFF,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    statusTruncated: false,
    warning: null,
  };
}

/**
 * Sets an immediate explicit diff (candidate preview, worker attempt, or sample) and advances
 * generation to cancel any in-flight workspace/sample/full-diff loads.
 */
export function setExplicitDiffState(
  prev: DiffDrawerState,
  source: DiffSource,
  projectId: string | null,
  explicitGeneration?: number,
  origin: "explicit" | "sample" = "explicit",
  worktreeDir: string | null = prev.worktreeDir
): DiffDrawerState {
  return {
    projectId,
    worktreeDir,
    origin,
    generation: explicitGeneration ?? prev.generation + 1,
    loading: false,
    source,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    statusTruncated: false,
    warning: null,
  };
}

/**
 * Atomically resets Diff state whenever switching projects OR switching worktrees within the same
 * project (P1 #3 & P1 #4). Always clears previous explicit/target diffs so Project A's candidate
 * target can never linger or block Project B from auto-loading its workspace diff.
 */
export function switchDiffProjectState(
  prev: DiffDrawerState,
  nextProjectId: string | null,
  explicitGeneration?: number,
  nextWorktreeDir: string | null = null
): DiffDrawerState {
  if (prev.projectId === nextProjectId && prev.worktreeDir === nextWorktreeDir) return prev;
  return {
    projectId: nextProjectId,
    worktreeDir: nextWorktreeDir,
    origin: "empty",
    generation: explicitGeneration ?? prev.generation + 1,
    loading: false,
    source: EMPTY_DIFF,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    statusTruncated: false,
    warning: null,
  };
}

/**
 * Unified request start transition for ALL diff loaders (workspace, sample, and full candidate diff).
 * Allocates/records a shared `(projectId, worktreeDir, generation)` token so out-of-order responses
 * or cross-project responses are strictly rejected.
 */
export function beginDiffRequestState(
  prev: DiffDrawerState,
  projectId: string | null,
  explicitGeneration?: number,
  worktreeDir: string | null = prev.worktreeDir
): DiffDrawerState {
  return {
    ...prev,
    projectId,
    worktreeDir,
    generation: explicitGeneration ?? prev.generation + 1,
    loading: true,
    warning: null,
  };
}

/** Backwards-compatible alias for starting a workspace diff fetch. */
export function beginWorkspaceDiffState(
  prev: DiffDrawerState,
  projectId: string,
  explicitGeneration?: number,
  worktreeDir: string | null = prev.worktreeDir
): DiffDrawerState {
  return beginDiffRequestState(prev, projectId, explicitGeneration, worktreeDir);
}

/** Resolves an async explicit or sample diff request ONLY if `(generation, projectId)` still matches. */
export function resolveExplicitDiffState(
  prev: DiffDrawerState,
  params: {
    projectId: string | null;
    worktreeDir?: string | null;
    generation: number;
    origin: "explicit" | "sample";
    source: DiffSource;
  }
): DiffDrawerState {
  if (prev.generation !== params.generation || prev.projectId !== params.projectId) {
    return prev;
  }
  if (params.worktreeDir !== undefined && prev.worktreeDir !== params.worktreeDir) {
    return prev;
  }
  return {
    projectId: params.projectId,
    worktreeDir: prev.worktreeDir,
    origin: params.origin,
    generation: prev.generation,
    loading: false,
    source: params.source,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    statusTruncated: false,
    warning: null,
  };
}

/** Cancels ANY in-flight diff load (workspace, sample, or full candidate) on close or superseding action. */
export function cancelWorkspaceDiffState(
  prev: DiffDrawerState,
  explicitGeneration?: number
): DiffDrawerState {
  if (!prev.loading) return prev;
  return {
    ...prev,
    generation: explicitGeneration ?? prev.generation + 1,
    loading: false,
  };
}

function extractUntracked(snap: V2GitSnapshot): { files: string[]; total: number } {
  const fromField = Array.isArray(snap.untracked_files) ? snap.untracked_files : null;
  if (fromField !== null) {
    return {
      files: fromField.slice(0, MAX_UNTRACKED_DISPLAY),
      total: Math.max(fromField.length, snap.total_untracked_count ?? fromField.length),
    };
  }
  const parsed = snap.status_short
    .filter((line) => line.startsWith("?? "))
    .map((line) => line.slice(3).trim())
    .filter(Boolean);
  return {
    files: parsed.slice(0, MAX_UNTRACKED_DISPLAY),
    total: Math.max(parsed.length, snap.total_untracked_count ?? parsed.length),
  };
}

/**
 * Evaluates raw `git diff` + `git diff --staged` + structured before/after `v2.project.git_status`
 * snapshots honestly (P1 #1 & P1 #2):
 * - Uses structured `head_sha`, `unborn_head`, `status_ok`, `status_error`, `status_digest`,
 *   `total_untracked_count`, and `truncated` (never relies on blocked `git rev-parse HEAD`).
 * - Detects BOTH HEAD movement AND in-place staging/working-tree drift between before/after snapshots.
 * - Never falls back to stale cache or claims "workspace clean" when status failed, drifted, or truncated.
 * - Preserves real trailing spaces on unified diff lines (never calls `.trimEnd()`).
 * - Segments unstaged (Working Tree) vs staged (Staged) hunks with explicit headers.
 */
export function resolveWorkspaceDiffState(
  prev: DiffDrawerState,
  params: {
    projectId: string;
    worktreeDir?: string | null;
    generation: number;
    projectName: string;
    unstaged: TerminalOutput | { error: string };
    staged: TerminalOutput | { error: string };
    /** Structured `v2.project.git_status` taken BEFORE reading the two diffs (null if RPC failed). */
    beforeStatus?: V2GitSnapshot | null;
    beforeStatusError?: string | null;
    /** Structured `v2.project.git_status` taken AFTER reading the two diffs (null if RPC failed). */
    afterStatus?: V2GitSnapshot | null;
    afterStatusError?: string | null;
  }
): DiffDrawerState {
  if (prev.generation !== params.generation || prev.projectId !== params.projectId) {
    return prev;
  }
  if (params.worktreeDir !== undefined && prev.worktreeDir !== params.worktreeDir) {
    return prev;
  }

  const errors: string[] = [];
  const checkOut = (
    label: string,
    res: TerminalOutput | { error: string }
  ): { text: string; truncated: boolean } => {
    if ("error" in res) {
      errors.push(`${label}读取失败：${res.error}`);
      return { text: "", truncated: false };
    }
    if (res.exit_code !== 0) {
      const detail = res.stderr.trim() || `exit ${res.exit_code}`;
      errors.push(`${label}失败：${detail}`);
      return { text: "", truncated: false };
    }
    if (res.stderr.trim()) {
      errors.push(`${label}告警：${res.stderr.trim()}`);
    }
    const bytes = UTF8.encode(res.stdout).length;
    const truncated =
      res.stdout.includes(TRUNCATED_MARKER) || bytes >= WORKSPACE_DIFF_SAFE_LIMIT_BYTES;
    return { text: res.stdout, truncated };
  };

  const u = checkOut("未暂存 Diff", params.unstaged);
  const s = checkOut("已暂存 Diff", params.staged);
  const diffTruncated = u.truncated || s.truncated;

  const before = params.beforeStatus ?? null;
  const after = params.afterStatus ?? null;

  const beforeOk = Boolean(before && before.status_ok !== false && !before.status_error);
  const afterOk = Boolean(after && after.status_ok !== false && !after.status_error);

  if (!beforeOk) {
    const why = params.beforeStatusError ?? before?.status_error ?? "读取前置 Git 状态失败";
    errors.push(`前置状态校验失败：${why}`);
  }
  if (!afterOk) {
    const why = params.afterStatusError ?? after?.status_error ?? "读取后置 Git 状态失败";
    errors.push(`后置状态校验失败：${why}`);
  }

  let snapshotDrifted = false;
  if (before && after && beforeOk && afterOk) {
    const headMoved =
      before.head_sha !== after.head_sha || Boolean(before.unborn_head) !== Boolean(after.unborn_head);
    const digestMoved =
      before.status_digest !== undefined &&
      after.status_digest !== undefined &&
      before.status_digest !== after.status_digest;
    const digestMissing =
      after.is_git_repo && (before.status_digest == null || after.status_digest == null);
    if (headMoved || digestMoved) {
      snapshotDrifted = true;
    } else if (digestMissing) {
      errors.push("缺少工作区状态指纹，无法确认 Diff 快照一致性");
    }
  }

  const untrackedInfo = after && afterOk ? extractUntracked(after) : { files: [], total: 0 };
  const untrackedFiles = untrackedInfo.files;
  const untrackedTotalCount = untrackedInfo.total;
  const statusTruncated = Boolean(after?.truncated || untrackedTotalCount > untrackedFiles.length);

  // Join without `.trimEnd()` so real trailing spaces on unified diff lines are never destroyed.
  const ensureTrailingLf = (t: string) => (t && !t.endsWith("\n") ? `${t}\n` : t);
  const hasUnstaged = u.text.length > 0;
  const hasStaged = s.text.length > 0;

  let combined = "";
  if (hasUnstaged && hasStaged) {
    combined =
      `${WORKSPACE_SECTION_UNSTAGED}\n${ensureTrailingLf(u.text)}` +
      `${WORKSPACE_SECTION_STAGED}\n${ensureTrailingLf(s.text)}`;
  } else if (hasUnstaged) {
    combined = `${WORKSPACE_SECTION_UNSTAGED}\n${ensureTrailingLf(u.text)}`;
  } else if (hasStaged) {
    combined = `${WORKSPACE_SECTION_STAGED}\n${ensureTrailingLf(s.text)}`;
  }
  const totalBytes = UTF8.encode(combined).length;

  const scopeLabel =
    hasUnstaged && hasStaged
      ? "未暂存 + 已暂存"
      : hasStaged
        ? "已暂存"
        : hasUnstaged
          ? "未暂存"
          : "";

  const warnings: string[] = [...errors];
  if (diffTruncated) {
    warnings.push("工作区 Diff 接近或超过只读终端 1 MiB 输出上限，内容可能不完整，请谨慎审阅。");
  }
  if (snapshotDrifted) {
    warnings.push("读取期间工作区 HEAD 或暂存/改动快照已变化，请刷新获取一致的工作区 Diff。");
  }
  if (statusTruncated) {
    const totalChanged = after?.total_changed_count ?? untrackedTotalCount;
    const shownCount = Math.max(after?.status_short.length ?? 0, untrackedFiles.length);
    const remaining = Math.max(0, totalChanged - shownCount);
    warnings.push(
      untrackedTotalCount > untrackedFiles.length
        ? `工作区变更清单已截断：未跟踪文件共 ${untrackedTotalCount} 个，仅返回前 ${untrackedFiles.length} 个（剩余 ${untrackedTotalCount - untrackedFiles.length} 个未展示）。`
        : `工作区变更清单已截断：共 ${totalChanged} 项变更，仅返回前 ${shownCount} 项${remaining > 0 ? `（剩余 ${remaining} 项未展示）` : ""}。`
    );
  }

  const incomplete = diffTruncated || errors.length > 0 || snapshotDrifted || statusTruncated;

  // Both diff streams empty, but an error, drift, or status truncation occurred: NEVER claim clean!
  if ((errors.length > 0 || snapshotDrifted || statusTruncated) && !combined && untrackedFiles.length === 0) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
      statusTruncated,
      warning: warnings.join("；"),
      source: {
        title: `工作区变更 · ${params.projectName}（读取不完整）`,
        text: "",
        state: "incomplete",
        totalBytes: 0,
      },
    };
  }

  if (combined) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
      statusTruncated,
      warning: warnings.length > 0 ? warnings.join("；") : null,
      source: {
        title: `工作区变更 · ${params.projectName}${scopeLabel ? ` (${scopeLabel})` : ""}`,
        text: combined,
        state: incomplete ? "incomplete" : "complete",
        totalBytes,
      },
    };
  }

  // No tracked unified diff, but untracked files exist
  if (untrackedFiles.length > 0) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
      statusTruncated,
      warning: warnings.length > 0 ? warnings.join("；") : null,
      source: {
        title: `工作区变更 · ${params.projectName}（仅未跟踪文件）`,
        text: "",
        state: incomplete ? "incomplete" : "complete",
        totalBytes: 0,
      },
    };
  }

  return {
    ...prev,
    origin: "empty",
    loading: false,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    statusTruncated: false,
    warning: warnings.length > 0 ? warnings.join("；") : null,
    source: EMPTY_DIFF,
  };
}
