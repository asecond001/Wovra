import type { V2GitSnapshot } from "../shared/types";

export const WORKSPACE_FILE_INDEX_LIMIT = 500;
export const WORKSPACE_FILE_INDEX_DEPTH = 4;

/**
 * Unified `(projectId, worktreeDir, generation)` state machine for Git status, branch,
 * changed files, untracked files, and controlled `@file` completion index (P1 #6).
 */
export interface ProjectGitState {
  projectId: string | null;
  worktreeDir: string | null;
  generation: number;
  git: V2GitSnapshot | null;
  /** Controlled workspace file index (replaced wholesale on every refresh; never merges deleted paths). */
  files: string[];
  /** True when workspace `find` hit `WORKSPACE_FILE_INDEX_LIMIT` or stdout truncation. */
  filesTruncated: boolean;
  /** Non-null when git status failed for the current `(projectId, worktreeDir)`. */
  statusError: string | null;
}

export function initialProjectGitState(): ProjectGitState {
  return {
    projectId: null,
    worktreeDir: null,
    generation: 0,
    git: null,
    files: [],
    filesTruncated: false,
    statusError: null,
  };
}

/**
 * Starts a refresh for `(projectId, worktreeDir)`.
 * Immediately invalidates stale state whenever either `projectId` OR `worktreeDir` changes
 * (including switching between two worktrees of the same project).
 */
export function beginProjectGitRefresh(
  prev: ProjectGitState,
  projectId: string | null,
  worktreeDir: string | null,
  generation: number
): ProjectGitState {
  if (!projectId) {
    return {
      projectId: null,
      worktreeDir: null,
      generation,
      git: null,
      files: [],
      filesTruncated: false,
      statusError: null,
    };
  }
  const sameScope = prev.projectId === projectId && prev.worktreeDir === worktreeDir;
  if (sameScope) {
    return { ...prev, generation };
  }
  return {
    projectId,
    worktreeDir,
    generation,
    git: null,
    files: [],
    filesTruncated: false,
    statusError: null,
  };
}

/**
 * Resolves a Git + file-index snapshot ONLY if `(projectId, worktreeDir, generation)` still matches.
 * Replaces `files` cleanly from the fresh snapshot so deleted files never linger.
 */
export function resolveProjectGitRefresh(
  prev: ProjectGitState,
  params: {
    projectId: string;
    worktreeDir: string | null;
    generation: number;
    git: V2GitSnapshot | null;
    findStdout: string | null;
    statusError?: string | null;
  }
): ProjectGitState {
  if (
    prev.generation !== params.generation ||
    prev.projectId !== params.projectId ||
    prev.worktreeDir !== params.worktreeDir
  ) {
    return prev;
  }

  let filesTruncated = false;
  let fromFind: string[] = [];
  if (params.findStdout !== null) {
    const rawLines = params.findStdout
      .split("\n")
      .map((line) => line.trim().replace(/^\.\//, ""))
      .filter(Boolean);
    if (rawLines.some((line) => line.startsWith("[output truncated]"))) {
      filesTruncated = true;
    }
    const clean = rawLines.filter((line) => !line.startsWith("[output truncated]"));
    if (clean.length > WORKSPACE_FILE_INDEX_LIMIT) {
      filesTruncated = true;
    }
    fromFind = clean.slice(0, WORKSPACE_FILE_INDEX_LIMIT);
  }

  const fromGit = params.git
    ? [
        ...params.git.changed_files,
        ...params.git.status_short.map((line) => line.slice(3).trim()).filter(Boolean),
      ]
    : [];

  return {
    projectId: params.projectId,
    worktreeDir: params.worktreeDir,
    generation: params.generation,
    git: params.git,
    files: [...new Set([...fromGit, ...fromFind])],
    filesTruncated,
    statusError: params.statusError ?? null,
  };
}

/**
 * Updates only the `git` snapshot from a workspace diff refresh if `(projectId, worktreeDir)`
 * still matches AND the generation is not older than the current state.
 * Never merges stale `prev.files` blindly: refreshes tracked git paths alongside existing `find` paths.
 */
export function mergeGitStatusSnapshot(
  prev: ProjectGitState,
  params: {
    projectId: string;
    worktreeDir: string | null;
    generation: number;
    git: V2GitSnapshot | null;
    statusError?: string | null;
  }
): ProjectGitState {
  if (
    prev.projectId !== params.projectId ||
    prev.worktreeDir !== params.worktreeDir ||
    params.generation < prev.generation
  ) {
    return prev;
  }
  return {
    ...prev,
    git: params.git,
    statusError: params.statusError ?? null,
  };
}
