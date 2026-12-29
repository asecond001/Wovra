import type { TerminalOutput } from "../shared/types";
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
  origin: DiffOrigin;
  generation: number;
  loading: boolean;
  source: DiffSource;
  untrackedFiles: string[];
  /** Total untracked files reported before capping display at `MAX_UNTRACKED_DISPLAY`. */
  untrackedTotalCount: number;
  warning: string | null;
}

export const EMPTY_DIFF: DiffSource = {
  title: "变更 Diff 查看器",
  text: "",
  state: "complete",
  totalBytes: 0,
};

export function initialDiffState(projectId: string | null = null): DiffDrawerState {
  return {
    projectId,
    origin: "empty",
    generation: 0,
    loading: false,
    source: EMPTY_DIFF,
    untrackedFiles: [],
    untrackedTotalCount: 0,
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
  origin: "explicit" | "sample" = "explicit"
): DiffDrawerState {
  return {
    projectId,
    origin,
    generation: explicitGeneration ?? prev.generation + 1,
    loading: false,
    source,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    warning: null,
  };
}

/**
 * Atomically resets project-bound diff state when switching projects (cancelling all in-flight loads).
 * Always resets workspace and sample diffs so the new project can immediately auto-load its own diff.
 */
export function switchDiffProjectState(
  prev: DiffDrawerState,
  nextProjectId: string | null,
  explicitGeneration?: number
): DiffDrawerState {
  if (prev.projectId === nextProjectId) return prev;
  // Preserve explicit task-graph target diffs (e.g. inspecting a graph candidate), drop everything else.
  if (prev.origin === "explicit" && prev.source.target) {
    return {
      ...prev,
      generation: explicitGeneration ?? prev.generation + 1,
      loading: false,
    };
  }
  return {
    projectId: nextProjectId,
    origin: "empty",
    generation: explicitGeneration ?? prev.generation + 1,
    loading: false,
    source: EMPTY_DIFF,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    warning: null,
  };
}

/**
 * Unified request start transition for ALL diff loaders (workspace, sample, and full candidate diff).
 * Allocates/records a shared `(projectId, generation)` token so out-of-order responses are rejected.
 */
export function beginDiffRequestState(
  prev: DiffDrawerState,
  projectId: string | null,
  explicitGeneration?: number
): DiffDrawerState {
  return {
    ...prev,
    projectId,
    generation: explicitGeneration ?? prev.generation + 1,
    loading: true,
    warning: null,
  };
}

/** Backwards-compatible alias for starting a workspace diff fetch. */
export function beginWorkspaceDiffState(
  prev: DiffDrawerState,
  projectId: string,
  explicitGeneration?: number
): DiffDrawerState {
  return beginDiffRequestState(prev, projectId, explicitGeneration);
}

/** Resolves an async explicit or sample diff request ONLY if `(generation, projectId)` still matches. */
export function resolveExplicitDiffState(
  prev: DiffDrawerState,
  params: {
    projectId: string | null;
    generation: number;
    origin: "explicit" | "sample";
    source: DiffSource;
  }
): DiffDrawerState {
  if (prev.generation !== params.generation || prev.projectId !== params.projectId) {
    return prev;
  }
  return {
    projectId: params.projectId,
    origin: params.origin,
    generation: prev.generation,
    loading: false,
    source: params.source,
    untrackedFiles: [],
    untrackedTotalCount: 0,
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

/**
 * Evaluates raw `git diff` + `git diff --staged` + git status outputs honestly:
 * - Never falls back to stale untracked cache when status fails (`untrackedFiles === null`).
 * - Never claims "workspace clean" when either diff or status failed/unknown.
 * - Preserves real trailing spaces on unified diff lines (never calls `.trimEnd()`).
 * - Segments unstaged (Working Tree) vs staged (Staged) hunks with explicit headers so the same
 *   file modified in both stages keeps clear provenance.
 * - Keeps untracked file list visible even alongside tracked diffs (capped at 200 with count).
 * - Detects snapshot drift when `headBefore !== headAfter`.
 */
export function resolveWorkspaceDiffState(
  prev: DiffDrawerState,
  params: {
    projectId: string;
    generation: number;
    projectName: string;
    unstaged: TerminalOutput | { error: string };
    staged: TerminalOutput | { error: string };
    /** `null` indicates git status check failed and untracked files are unknown. */
    untrackedFiles: string[] | null;
    statusError?: string | null;
    headBefore?: string | null;
    headAfter?: string | null;
  }
): DiffDrawerState {
  // Reject stale responses from superseded generations or another project.
  if (prev.generation !== params.generation || prev.projectId !== params.projectId) {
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
  const truncated = u.truncated || s.truncated;

  const statusFailed = params.untrackedFiles === null || Boolean(params.statusError);
  if (statusFailed) {
    errors.push(
      params.statusError
        ? `工作区状态检查失败（${params.statusError}），无法确认未跟踪文件`
        : "工作区状态检查失败，无法确认是否存在未跟踪文件"
    );
  }

  const snapshotDrifted =
    Boolean(params.headBefore) &&
    Boolean(params.headAfter) &&
    params.headBefore !== params.headAfter;

  const rawUntracked = params.untrackedFiles ?? [];
  const untrackedTotalCount = rawUntracked.length;
  const untrackedFiles = rawUntracked.slice(0, MAX_UNTRACKED_DISPLAY);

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
  if (truncated) {
    warnings.push("工作区 Diff 接近或超过只读终端 1 MiB 输出上限，内容可能不完整，请谨慎审阅。");
  }
  if (snapshotDrifted) {
    warnings.push("读取期间工作区 HEAD 快照已变化，请刷新获取一致的工作区 Diff。");
  }
  if (untrackedTotalCount > MAX_UNTRACKED_DISPLAY) {
    warnings.push(
      `未跟踪文件共 ${untrackedTotalCount} 个，清单仅展示前 ${MAX_UNTRACKED_DISPLAY} 个。`
    );
  }

  const incomplete = truncated || errors.length > 0 || snapshotDrifted;

  // Both diff streams empty, but an error or status failure occurred: NEVER claim clean!
  if ((errors.length > 0 || snapshotDrifted) && !combined) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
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
    warning: warnings.length > 0 ? warnings.join("；") : null,
    source: EMPTY_DIFF,
  };
}
