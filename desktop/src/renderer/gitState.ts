import type { V2GitSnapshot } from "../shared/types";

export const WORKSPACE_FILE_INDEX_LIMIT = 500;
export const WORKSPACE_FILE_INDEX_DEPTH = 4;

export function normalizeWorkDir(dir: string): string {
  if (dir.trim().length === 0) return "";
  // Windows drive root (`C:\...` / `C:/...`) or UNC path (`\\server\share`)
  if (/^[A-Za-z]:[\\/]/.test(dir)) {
    const root = dir.slice(0, 3);
    const rest = dir.slice(3).replace(/[\\/]+$/, "");
    return rest ? `${root}${rest}` : root;
  }
  if (dir.startsWith("\\\\")) {
    return dir.replace(/[\\/]+$/, "") || "\\\\";
  }
  // POSIX path: strip trailing `/` ONLY, preserving literal trailing `\` and spaces!
  return dir.replace(/\/+$/, "") || "/";
}

/**
 * Strict worktree directory verification for v2 responses (Round 6 P2 #3, Round 7 P2 #2):
 * - When `expected` is null/empty (legacy no-project `m1.terminal.exec` path), returns `true`.
 * - When `expected` is a non-empty worktree path, `returned` MUST be a non-empty string whose
 *   normalized path (stripping trailing `/` or `\` ONLY, preserving real trailing spaces in POSIX
 *   paths) matches `expected`; missing (`undefined`/`null`) or whitespace-only `work_dir` is rejected.
 */
export function matchesExpectedWorkDir(
  returned: string | null | undefined,
  expected: string | null | undefined
): boolean {
  const exp = expected ? normalizeWorkDir(expected) : "";
  if (!exp) return true;
  if (typeof returned !== "string") return false;
  const act = normalizeWorkDir(returned);
  if (!act) return false;
  return act === exp;
}

export function verifyV2ResponseWorkDir(
  response: { work_dir?: string | null } | null | undefined,
  expected: string | null | undefined
): { ok: true } | { ok: false; returned: string } {
  if (!response) return { ok: true };
  if (matchesExpectedWorkDir(response.work_dir, expected)) return { ok: true };
  const raw =
    typeof response.work_dir === "string" && response.work_dir.trim().length > 0
      ? response.work_dir
      : "";
  return { ok: false, returned: raw || "<missing work_dir>" };
}

/**
 * Atomic `(projectId, worktreeDir, seq)` state machine for Git status, branch,
 * changed files, untracked files, and controlled `@file` completion index (P1 #4 & P1 #5).
 *
 * Every refresh (whether triggered by `refreshProjectGit` or `loadWorkspaceDiff`) receives
 * its own strictly increasing monotonic `seq` AND refreshes both Git status and workspace files
 * atomically, so a slower earlier request can NEVER overwrite a newer branch or resurrect
 * a deleted file path.
 */
export interface ProjectGitState {
  projectId: string | null;
  worktreeDir: string | null;
  /** Highest applied monotonic sequence number for the active `(projectId, worktreeDir)` scope. */
  seq: number;
  git: V2GitSnapshot | null;
  /** Controlled workspace file index (replaced wholesale on every applied snapshot). */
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
    seq: 0,
    git: null,
    files: [],
    filesTruncated: false,
    statusError: null,
  };
}

/**
 * Immediately clears stale state whenever switching to a different `(projectId, worktreeDir)`
 * (including switching between two worktrees of the same project).
 * Within the same scope, preserves currently displayed data while awaiting the newer `seq`.
 */
export function beginProjectGitRefresh(
  prev: ProjectGitState,
  projectId: string | null,
  worktreeDir: string | null,
  seq: number
): ProjectGitState {
  if (!projectId) {
    return {
      projectId: null,
      worktreeDir: null,
      seq,
      git: null,
      files: [],
      filesTruncated: false,
      statusError: null,
    };
  }
  const sameScope = prev.projectId === projectId && prev.worktreeDir === worktreeDir;
  if (sameScope) {
    return prev;
  }
  return {
    projectId,
    worktreeDir,
    seq,
    git: null,
    files: [],
    filesTruncated: false,
    statusError: null,
  };
}

/**
 * Applies an atomic `(git, findStdout)` snapshot ONLY if `(projectId, worktreeDir)` matches
 * and `seq > prev.seq` (or `seq === prev.seq` when initializing an empty scope).
 *
 * Strictly rejects out-of-order earlier requests (even across `refreshProjectGit` and
 * `loadWorkspaceDiff`), guaranteeing newer `branch` and deleted-file removals are never reverted.
 */
export function resolveProjectGitRefresh(
  prev: ProjectGitState,
  params: {
    projectId: string;
    worktreeDir: string | null;
    seq: number;
    git: V2GitSnapshot | null;
    findStdout: string | null;
    statusError?: string | null;
  }
): ProjectGitState {
  if (prev.projectId !== params.projectId || prev.worktreeDir !== params.worktreeDir) {
    return prev;
  }
  if (params.seq < prev.seq || (params.seq === prev.seq && prev.git !== null)) {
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

  const fromGit =
    params.git && params.git.status_ok !== false
      ? [
          ...params.git.changed_files,
          ...(params.git.untracked_files ?? []),
          ...params.git.status_short.map((line) => line.slice(3).trim()).filter(Boolean),
        ]
      : [];

  return {
    projectId: params.projectId,
    worktreeDir: params.worktreeDir,
    seq: params.seq,
    git: params.git,
    files: [...new Set([...fromFind, ...fromGit])],
    filesTruncated,
    statusError: params.statusError ?? params.git?.status_error ?? null,
  };
}
