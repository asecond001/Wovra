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
  /** Tracked non-untracked `status_short` lines when unified diff is empty (e.g. modified submodule). */
  trackedStatusShort: string[];
  /** Tracked `status_short` entries not covered by any file header in the combined unified diff. */
  omittedTrackedStatusShort: string[];
  /** Total entries reported by `git status` before truncation. */
  totalChangedCount: number;
  /** True when git status itself hit the 200-entry truncation cap or streaming byte/time budget. */
  statusTruncated: boolean;
  /**
   * True ONLY when a completed workspace inspection verified:
   * `!loading && status_ok && !truncated && !drifted && total_changed_count === 0 && total_untracked_count === 0`.
   * Only when `cleanVerified === true` may the UI display「工作区当前干净」.
   */
  cleanVerified: boolean;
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
    trackedStatusShort: [],
    omittedTrackedStatusShort: [],
    totalChangedCount: 0,
    statusTruncated: false,
    cleanVerified: false,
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
    trackedStatusShort: [],
    omittedTrackedStatusShort: [],
    totalChangedCount: 0,
    statusTruncated: false,
    cleanVerified: false,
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
    trackedStatusShort: [],
    omittedTrackedStatusShort: [],
    totalChangedCount: 0,
    statusTruncated: false,
    cleanVerified: false,
    warning: null,
  };
}

/**
 * Unified request start transition for ALL diff loaders (workspace, sample, and full candidate diff).
 * Clears `cleanVerified` immediately so loading never displays「工作区当前干净」.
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
    cleanVerified: false,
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
    trackedStatusShort: [],
    omittedTrackedStatusShort: [],
    totalChangedCount: 0,
    statusTruncated: false,
    cleanVerified: false,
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
 * snapshots honestly:
 * - Strictly gates `cleanVerified`: ONLY true when status succeeded, untruncated, undrifted, and
 *   both `total_changed_count === 0` AND `total_untracked_count === 0`.
 * - Surfaces tracked non-unified changes (e.g. modified git submodules or binary/ignored diffs)
 *   explicitly instead of mislabeling them "clean" or "untracked only".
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

  // Strict explicit status_ok === true (never treat missing/undefined status_ok as ok!).
  const beforeOk = Boolean(before && before.status_ok === true && !before.status_error);
  const afterOk = Boolean(after && after.status_ok === true && !after.status_error);
  const isGitRepoVerified = Boolean(before?.is_git_repo === true && after?.is_git_repo === true);

  if (!beforeOk) {
    const why = params.beforeStatusError ?? before?.status_error ?? "前置 Git 状态缺少有效 status_ok";
    errors.push(`前置状态校验失败：${why}`);
  }
  if (!afterOk) {
    const why = params.afterStatusError ?? after?.status_error ?? "后置 Git 状态缺少有效 status_ok";
    errors.push(`后置状态校验失败：${why}`);
  }

  let snapshotDrifted = false;
  if (before && after && beforeOk && afterOk) {
    if (Boolean(before.is_git_repo) !== Boolean(after.is_git_repo)) {
      snapshotDrifted = true;
    } else if (isGitRepoVerified) {
      const headMoved =
        before.head_sha !== after.head_sha ||
        Boolean(before.unborn_head) !== Boolean(after.unborn_head);
      const beforeDigest =
        typeof before.status_digest === "string" && before.status_digest.length > 0
          ? before.status_digest
          : null;
      const afterDigest =
        typeof after.status_digest === "string" && after.status_digest.length > 0
          ? after.status_digest
          : null;
      if (headMoved || (beforeDigest && afterDigest && beforeDigest !== afterDigest)) {
        snapshotDrifted = true;
      } else if (!beforeDigest || !afterDigest) {
        errors.push("缺少工作区状态指纹，无法确认 Diff 快照一致性");
      }
    } else {
      errors.push("当前目录不是已确认的 Git 仓库，无法验证工作区是否干净");
    }
  }

  const untrackedInfo = after && afterOk ? extractUntracked(after) : { files: [], total: 0 };
  const untrackedFiles = untrackedInfo.files;
  const untrackedTotalCount = untrackedInfo.total;
  const trackedStatusShort =
    after && afterOk
      ? after.status_short.filter((line) => !line.startsWith("?? ") && !line.startsWith("!! "))
      : [];
  const totalChangedCount =
    after && afterOk
      ? Math.max(after.total_changed_count ?? 0, trackedStatusShort.length + untrackedTotalCount)
      : 0;
  // Treat either before.truncated === true OR after.truncated === true OR missing truncated flag as truncated!
  const beforeTruncated = Boolean(
    before && (before.truncated === true || typeof before.truncated !== "boolean")
  );
  const afterTruncated = Boolean(
    after && (after.truncated === true || typeof after.truncated !== "boolean")
  );
  const statusTruncated =
    beforeTruncated || afterTruncated || untrackedTotalCount > untrackedFiles.length;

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

  // Reconcile `trackedStatusShort` against actual file paths covered in the combined unified diff.
  // Any tracked item missing from unified diff (e.g. modified git submodule alongside normal file edits)
  // MUST force `incomplete` and be surfaced explicitly to the user (Round 5 P1 #2, Round 6 P1 #1)!
  const parsedDiffPaths = combined
    ? extractUnifiedDiffPaths(combined)
    : { paths: new Set<string>(), uncertain: false };
  const coveredDiffPaths = parsedDiffPaths.paths;
  const omittedTrackedStatusShort = combined
    ? trackedStatusShort.filter((line) => {
        const paths = extractStatusLinePaths(line);
        if (paths.length === 0) return false;
        return !paths.some((p) => coveredDiffPaths.has(p));
      })
    : [];

  const warnings: string[] = [...errors];
  if (parsedDiffPaths.uncertain) {
    warnings.push("工作区 Diff 包含无法确认文件路径的头部片段，无法保证完整性。");
  }
  if (diffTruncated) {
    warnings.push("工作区 Diff 接近或超过只读终端 1 MiB 输出上限，内容可能不完整，请谨慎审阅。");
  }
  if (snapshotDrifted) {
    warnings.push("读取期间工作区 HEAD 或暂存/改动快照已变化，请刷新获取一致的工作区 Diff。");
  }
  if (statusTruncated) {
    const totalChanged = Math.max(
      after?.total_changed_count ?? 0,
      before?.total_changed_count ?? 0,
      untrackedTotalCount
    );
    const shownCount = Math.max(after?.status_short.length ?? 0, untrackedFiles.length);
    const remaining = Math.max(0, totalChanged - shownCount);
    warnings.push(
      untrackedTotalCount > untrackedFiles.length
        ? `工作区变更清单已截断：未跟踪文件共 ${untrackedTotalCount} 个，仅返回前 ${untrackedFiles.length} 个（剩余 ${untrackedTotalCount - untrackedFiles.length} 个未展示）。`
        : beforeTruncated && !afterTruncated
          ? "前置工作区变更快照已截断，无法保证工作区 Diff 完整性。"
          : `工作区变更清单已截断：共 ${totalChanged} 项变更，仅返回前 ${shownCount} 项${remaining > 0 ? `（剩余 ${remaining} 项未展示）` : ""}。`
    );
  }
  if (omittedTrackedStatusShort.length > 0) {
    warnings.push(
      `另有 ${omittedTrackedStatusShort.length} 项已跟踪变更未在 unified diff 中完整展示（如子模块或受限项），请核对下方跟踪变更摘要。`
    );
  }

  const incomplete =
    diffTruncated ||
    errors.length > 0 ||
    snapshotDrifted ||
    statusTruncated ||
    parsedDiffPaths.uncertain ||
    omittedTrackedStatusShort.length > 0;
  const hasTrackedNonUnified =
    !combined && (trackedStatusShort.length > 0 || totalChangedCount > untrackedTotalCount);

  if (combined) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
      trackedStatusShort,
      omittedTrackedStatusShort,
      totalChangedCount,
      statusTruncated,
      cleanVerified: false,
      warning: warnings.length > 0 ? warnings.join("；") : null,
      source: {
        title: `工作区变更 · ${params.projectName}${scopeLabel ? ` (${scopeLabel})` : ""}`,
        text: combined,
        state: incomplete ? "incomplete" : "complete",
        totalBytes,
      },
    };
  }

  // Tracked non-unified changes (e.g. modified git submodule or binary/ignored diff):
  // NEVER claim clean or untracked-only!
  if (hasTrackedNonUnified) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
      trackedStatusShort,
      omittedTrackedStatusShort: trackedStatusShort,
      totalChangedCount,
      statusTruncated,
      cleanVerified: false,
      warning: warnings.length > 0 ? warnings.join("；") : null,
      source: {
        title: `工作区变更 · ${params.projectName}（跟踪变更未在 unified diff 展示）`,
        text: "",
        state: incomplete ? "incomplete" : "complete",
        totalBytes: 0,
      },
    };
  }

  // Both diff streams empty, but an error, drift, or status truncation occurred: NEVER claim clean!
  if ((errors.length > 0 || snapshotDrifted || statusTruncated) && untrackedFiles.length === 0) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
      trackedStatusShort: [],
      omittedTrackedStatusShort: [],
      totalChangedCount,
      statusTruncated,
      cleanVerified: false,
      warning: warnings.join("；"),
      source: {
        title: `工作区变更 · ${params.projectName}（读取不完整）`,
        text: "",
        state: "incomplete",
        totalBytes: 0,
      },
    };
  }

  // No tracked unified diff and no tracked status entries, only untracked files exist
  if (untrackedFiles.length > 0) {
    return {
      ...prev,
      origin: "workspace",
      loading: false,
      untrackedFiles,
      untrackedTotalCount,
      trackedStatusShort: [],
      omittedTrackedStatusShort: [],
      totalChangedCount,
      statusTruncated,
      cleanVerified: false,
      warning: warnings.length > 0 ? warnings.join("；") : null,
      source: {
        title: `工作区变更 · ${params.projectName}（仅未跟踪文件）`,
        text: "",
        state: incomplete ? "incomplete" : "complete",
        totalBytes: 0,
      },
    };
  }

  // Strictly verified clean: apply identical explicit check to BOTH `before` and `after` snapshots!
  const cleanVerified =
    isSnapshotVerifiedClean(before) &&
    isSnapshotVerifiedClean(after) &&
    before!.status_digest === after!.status_digest &&
    before!.head_sha === after!.head_sha &&
    Boolean(before!.unborn_head) === Boolean(after!.unborn_head) &&
    !incomplete;

  return {
    ...prev,
    origin: "empty",
    loading: false,
    untrackedFiles: [],
    untrackedTotalCount: 0,
    trackedStatusShort: [],
    omittedTrackedStatusShort: [],
    totalChangedCount: 0,
    statusTruncated: false,
    cleanVerified,
    warning: warnings.length > 0 ? warnings.join("；") : null,
    source: EMPTY_DIFF,
  };
}

function isSnapshotVerifiedClean(snap: V2GitSnapshot | null): boolean {
  return Boolean(
    snap &&
      snap.is_git_repo === true &&
      snap.status_ok === true &&
      !snap.status_error &&
      snap.truncated === false &&
      typeof snap.status_digest === "string" &&
      snap.status_digest.length > 0 &&
      typeof snap.total_changed_count === "number" &&
      snap.total_changed_count === 0 &&
      typeof snap.total_untracked_count === "number" &&
      snap.total_untracked_count === 0
  );
}

function unquoteGitPath(raw: string): string {
  if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
    return raw.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  }
  return raw;
}

function stripDiffLinePath(raw: string, prefix: "a/" | "b/"): string {
  const withoutTab = raw.endsWith("\t") && !raw.startsWith('"') ? raw.slice(0, -1) : raw;
  const clean = unquoteGitPath(withoutTab);
  const stripped = clean.startsWith(prefix) ? clean.slice(2) : clean;
  return stripped.replace(/\/+$/, "");
}

function extractStatusLinePaths(line: string): string[] {
  const rest = line.slice(3);
  if (!rest) return [];
  const arrow = rest.indexOf(" -> ");
  if (arrow >= 0) {
    return [
      unquoteGitPath(rest.slice(0, arrow)).replace(/\/+$/, ""),
      unquoteGitPath(rest.slice(arrow + 4)).replace(/\/+$/, ""),
    ].filter(Boolean);
  }
  return [unquoteGitPath(rest).replace(/\/+$/, "")].filter(Boolean);
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/**
 * Header/hunk state-machine parser for unified git diffs (Round 6 P1 #1, Round 7 P1 #1).
 * - Resolves real paths per file block: prefers explicit `---`/`+++`, `rename`/`copy` (without
 *   stripping literal `a/`/`b/` dirs!), or unambiguous `Binary files` headers.
 * - Falls back to `diff --git` ONLY when unambiguous (quoted pair or single `" b/"` with matching
 *   `a/<p>` and `b/<p>`); never guesses with `lastIndexOf(" b/")` on paths like `"dir b/libs/sub"`.
 * - Once `@@ ` enters a hunk body, ALL body lines are ignored until the next file/hunk header.
 * - Marks `uncertain = true` if a file block has no unambiguous path.
 */
export function extractUnifiedDiffPaths(diffText: string): {
  paths: Set<string>;
  uncertain: boolean;
} {
  const paths = new Set<string>();
  let uncertain = false;
  let mode: "idle" | "header" | "hunk" | "between_hunks" = "idle";
  let hunkOldLeft = 0;
  let hunkNewLeft = 0;
  let inFile = false;
  let explicitPaths: string[] = [];
  let headerFallbackPaths: string[] = [];

  const flushFile = () => {
    if (!inFile) return;
    if (explicitPaths.length > 0) {
      for (const p of explicitPaths) paths.add(p);
    } else if (headerFallbackPaths.length > 0) {
      for (const p of headerFallbackPaths) paths.add(p);
    } else {
      uncertain = true;
    }
    inFile = false;
    explicitPaths = [];
    headerFallbackPaths = [];
  };

  const lines = diffText.split(/\r?\n/);
  for (const line of lines) {
    if (mode === "hunk") {
      if (hunkOldLeft > 0 || hunkNewLeft > 0) {
        if (line.startsWith(" ")) {
          if (hunkOldLeft > 0) hunkOldLeft--;
          if (hunkNewLeft > 0) hunkNewLeft--;
          continue;
        }
        if (line.startsWith("-")) {
          if (hunkOldLeft > 0) hunkOldLeft--;
          continue;
        }
        if (line.startsWith("+")) {
          if (hunkNewLeft > 0) hunkNewLeft--;
          continue;
        }
        if (line.startsWith("\\")) {
          continue;
        }
        // Real hunk body lines ALWAYS begin with ' ', '-', '+', or '\\'.
        // A column-0 `diff --git `, `@@ `, or section marker cleanly ends the previous hunk.
        if (
          line.startsWith("diff --git ") ||
          line === WORKSPACE_SECTION_UNSTAGED ||
          line === WORKSPACE_SECTION_STAGED ||
          HUNK_HEADER_RE.test(line)
        ) {
          hunkOldLeft = 0;
          hunkNewLeft = 0;
          mode = "between_hunks";
        } else {
          continue;
        }
      } else {
        mode = "between_hunks";
      }
    }

    if (line === WORKSPACE_SECTION_UNSTAGED || line === WORKSPACE_SECTION_STAGED) {
      flushFile();
      mode = "idle";
      continue;
    }

    if (line.startsWith("diff --git ")) {
      flushFile();
      inFile = true;
      mode = "header";
      hunkOldLeft = 0;
      hunkNewLeft = 0;

      const rest = line.slice("diff --git ".length);
      const quoted = /^"((?:[^"\\]|\\.)+)" "((?:[^"\\]|\\.)+)"$/.exec(rest);
      if (quoted) {
        const a = stripDiffLinePath(`"${quoted[1]}"`, "a/");
        const b = stripDiffLinePath(`"${quoted[2]}"`, "b/");
        if (a) headerFallbackPaths.push(a);
        if (b) headerFallbackPaths.push(b);
      } else if (rest.startsWith("a/")) {
        const firstB = rest.indexOf(" b/");
        const lastB = rest.lastIndexOf(" b/");
        // Only accept unquoted `diff --git` fallback when there is EXACTLY ONE `" b/"`
        // AND both sides name the exact same path (zero space ambiguity!).
        if (firstB > 2 && firstB === lastB) {
          const left = rest.slice(2, firstB).replace(/\/+$/, "");
          const right = rest.slice(firstB + 3).replace(/\/+$/, "");
          if (left && left === right) {
            headerFallbackPaths.push(left);
          }
        }
      }
      continue;
    }

    if (mode === "header") {
      const hunkMatch = HUNK_HEADER_RE.exec(line);
      if (hunkMatch) {
        hunkOldLeft = hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2]);
        hunkNewLeft = hunkMatch[4] === undefined ? 1 : Number(hunkMatch[4]);
        mode = "hunk";
        continue;
      }
      if (line.startsWith("--- ") && !line.startsWith("--- /dev/null")) {
        const p = stripDiffLinePath(line.slice(4), "a/");
        if (p) explicitPaths.push(p);
      } else if (line.startsWith("+++ ") && !line.startsWith("+++ /dev/null")) {
        const p = stripDiffLinePath(line.slice(4), "b/");
        if (p) explicitPaths.push(p);
      } else if (line.startsWith("rename from ")) {
        // Extended rename/copy headers carry raw repo-relative paths (NO git `a/`/`b/` prefix!).
        const p = unquoteGitPath(line.slice("rename from ".length)).replace(/\/+$/, "");
        if (p) explicitPaths.push(p);
      } else if (line.startsWith("rename to ")) {
        const p = unquoteGitPath(line.slice("rename to ".length)).replace(/\/+$/, "");
        if (p) explicitPaths.push(p);
      } else if (line.startsWith("copy from ")) {
        const p = unquoteGitPath(line.slice("copy from ".length)).replace(/\/+$/, "");
        if (p) explicitPaths.push(p);
      } else if (line.startsWith("copy to ")) {
        const p = unquoteGitPath(line.slice("copy to ".length)).replace(/\/+$/, "");
        if (p) explicitPaths.push(p);
      } else if (line.startsWith("Binary files ") && line.endsWith(" differ")) {
        const inner = line.slice("Binary files ".length, -" differ".length);
        const firstAnd = inner.indexOf(" and ");
        const lastAnd = inner.lastIndexOf(" and ");
        if (firstAnd > 0 && firstAnd === lastAnd) {
          const leftRaw = inner.slice(0, firstAnd);
          const rightRaw = inner.slice(firstAnd + 5);
          if (leftRaw !== "/dev/null") {
            const p = stripDiffLinePath(leftRaw, "a/");
            if (p) explicitPaths.push(p);
          }
          if (rightRaw !== "/dev/null") {
            const p = stripDiffLinePath(rightRaw, "b/");
            if (p) explicitPaths.push(p);
          }
        }
      }
      continue;
    }

    if (mode === "between_hunks") {
      const hunkMatch = HUNK_HEADER_RE.exec(line);
      if (hunkMatch) {
        hunkOldLeft = hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2]);
        hunkNewLeft = hunkMatch[4] === undefined ? 1 : Number(hunkMatch[4]);
        mode = "hunk";
      }
    }
  }

  flushFile();
  paths.delete("");
  return { paths, uncertain };
}
