import type { TerminalOutput } from "../shared/types";
import type { DiffSource } from "./plugins";

/** `terminal.rs` caps stdout at 1 MiB and appends `\n[output truncated]\n` when truncated. */
export const WORKSPACE_DIFF_SAFE_LIMIT_BYTES = 960 * 1024;
const TRUNCATED_MARKER = "[output truncated]";
const UTF8 = new TextEncoder();

export type DiffOrigin = "empty" | "workspace" | "explicit";

export interface DiffDrawerState {
  projectId: string | null;
  origin: DiffOrigin;
  generation: number;
  loading: boolean;
  source: DiffSource;
  untrackedFiles: string[];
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
    warning: null,
  };
}

/** Sets an explicit diff (candidate, worker attempt, or large sample) and cancels in-flight workspace reads. */
export function setExplicitDiffState(
  prev: DiffDrawerState,
  source: DiffSource,
  projectId: string | null
): DiffDrawerState {
  return {
    projectId,
    origin: "explicit",
    generation: prev.generation + 1,
    loading: false,
    source,
    untrackedFiles: [],
    warning: null,
  };
}

/** Atomically resets project-bound diff state when switching projects (cancelling in-flight loads). */
export function switchDiffProjectState(
  prev: DiffDrawerState,
  nextProjectId: string | null
): DiffDrawerState {
  if (prev.projectId === nextProjectId) return prev;
  // Preserve explicit candidate/sample diffs belonging to a task graph target, but drop previous workspace diffs.
  if (prev.origin === "explicit" && prev.source.target) {
    return {
      ...prev,
      loading: false,
    };
  }
  return {
    projectId: nextProjectId,
    origin: "empty",
    generation: prev.generation + 1,
    loading: false,
    source: EMPTY_DIFF,
    untrackedFiles: [],
    warning: null,
  };
}

/** Marks the start of a workspace diff fetch and returns the new generation token. */
export function beginWorkspaceDiffState(
  prev: DiffDrawerState,
  projectId: string,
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

/** Cancels any in-flight workspace diff load (e.g. when closing the Diff drawer). */
export function cancelWorkspaceDiffState(prev: DiffDrawerState): DiffDrawerState {
  if (!prev.loading) return prev;
  return {
    ...prev,
    generation: prev.generation + 1,
    loading: false,
  };
}

/**
 * Evaluates raw `git diff` + `git diff --staged` terminal outputs honestly without silent truncation
 * or stripping real trailing spaces on diff lines.
 */
export function resolveWorkspaceDiffState(
  prev: DiffDrawerState,
  params: {
    projectId: string;
    generation: number;
    projectName: string;
    unstaged: TerminalOutput | { error: string };
    staged: TerminalOutput | { error: string };
    untrackedFiles: string[];
  }
): DiffDrawerState {
  // Reject stale responses from superseded generations or another project.
  if (prev.generation !== params.generation || prev.projectId !== params.projectId) {
    return prev;
  }

  const errors: string[] = [];
  const checkOut = (label: string, res: TerminalOutput | { error: string }): { text: string; truncated: boolean } => {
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

  // Join without `.trimEnd()` so real trailing spaces on unified diff lines are never destroyed.
  const ensureTrailingLf = (t: string) => (t && !t.endsWith("\n") ? `${t}\n` : t);
  const hasUnstaged = u.text.length > 0;
  const hasStaged = s.text.length > 0;
  const combined =
    hasUnstaged && hasStaged
      ? `${ensureTrailingLf(u.text)}${ensureTrailingLf(s.text)}`
      : ensureTrailingLf(u.text || s.text);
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

  if (errors.length > 0 && !combined) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles: params.untrackedFiles,
      warning: warnings.join("；"),
      source: {
        title: `工作区变更 · ${params.projectName}`,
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
      untrackedFiles: params.untrackedFiles,
      warning: warnings.length > 0 ? warnings.join("；") : null,
      source: {
        title: `工作区变更 · ${params.projectName}${scopeLabel ? ` (${scopeLabel})` : ""}`,
        text: combined,
        state: truncated || errors.length > 0 ? "incomplete" : "complete",
        totalBytes,
      },
    };
  }

  // No tracked unified diff, but untracked files exist
  if (params.untrackedFiles.length > 0) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles: params.untrackedFiles,
      warning: null,
      source: {
        title: `工作区变更 · ${params.projectName}（仅未跟踪文件）`,
        text: "",
        state: "complete",
        totalBytes: 0,
      },
    };
  }

  return {
    ...prev,
    origin: "empty",
    loading: false,
    untrackedFiles: [],
    warning: warnings.length > 0 ? warnings.join("；") : null,
    source: EMPTY_DIFF,
  };
}
