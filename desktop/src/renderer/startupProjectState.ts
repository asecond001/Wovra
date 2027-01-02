import type { PingInfo, V2Project, V2Session } from "../shared/types";

export interface StartupProjectChooserTriggerInput {
  pairedRemote: boolean;
  workspaceKnown: boolean;
  landingWillShow: boolean;
  projects: readonly V2Project[];
  alreadyChosen: boolean;
}

export interface StartupProjectSummary {
  project: V2Project;
  projectId: string;
  name: string;
  repoPath: string;
  displayPath: string;
  sessionCount: number;
  lastActiveAtMs: number;
  defaultBranch: string | null;
  isLastUsed: boolean;
  isHighSensitivity: boolean;
}

/** Storage key scoped to account and workspace so separate replicas never leak last-used projects. */
export function lastProjectStorageKey(scope: Pick<PingInfo, "accountId" | "workspace">): string {
  return `wovra.last-project/${JSON.stringify([scope.accountId, scope.workspace])}`;
}

/** Storage key scoped to account and workspace for the last active conversation. */
export function lastSessionStorageKey(scope: Pick<PingInfo, "accountId" | "workspace">): string {
  return `wovra.last-session/${JSON.stringify([scope.accountId, scope.workspace])}`;
}

export function readStoredLastSessionId(
  scope: Pick<PingInfo, "accountId" | "workspace">
): string | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(lastSessionStorageKey(scope));
    const trimmed = raw?.trim() ?? "";
    return trimmed.length > 0 ? trimmed : null;
  } catch {
    return null;
  }
}

export function readStoredLastProjectId(
  scope: Pick<PingInfo, "accountId" | "workspace">
): string | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(lastProjectStorageKey(scope));
    const trimmed = raw?.trim() ?? "";
    return trimmed.length > 0 ? trimmed : null;
  } catch {
    return null;
  }
}

export function writeStoredLastProjectId(
  scope: Pick<PingInfo, "accountId" | "workspace">,
  projectId: string
): void {
  if (typeof window === "undefined") return;
  const trimmed = projectId.trim();
  if (!trimmed) return;
  try {
    window.localStorage.setItem(lastProjectStorageKey(scope), trimmed);
  } catch {
    // Ignore storage write errors.
  }
}

/**
 * Determines whether the Startup Project Chooser should open on initial app launch:
 * - Waits until workspace metadata is loaded (`workspaceKnown`).
 * - Never opens in `paired-remote` mode (projects live on the remote Home).
 * - Never stacks over Landing onboarding when Landing is auto-shown on fresh install.
 * - Does not re-trigger automatically once a project has been chosen in this launch.
 */
export function shouldShowStartupProjectChooser(
  input: StartupProjectChooserTriggerInput
): boolean {
  if (!input.workspaceKnown) return false;
  if (input.pairedRemote) return false;
  if (input.landingWillShow) return false;
  if (input.alreadyChosen) return false;
  return true;
}

/**
 * Formats a repository path into a clean, readable display string:
 * - Replaces macOS/Linux/Windows user home prefixes with `~`.
 * - Condenses deeply nested paths (> 4 segments) while preserving the leading root and last two segments.
 */
export function shortenProjectPath(repoPath: string): string {
  const raw = repoPath.trim();
  if (!raw) return "";

  const isWin = /^[A-Za-z]:\\/.test(raw) || (!raw.includes("/") && raw.includes("\\"));
  const sep = isWin ? "\\" : "/";

  // Strip trailing separators unless path is just root ("/" or "C:\").
  let normalized = raw;
  if (isWin) {
    normalized = normalized.replace(/\\+$/, "");
    if (/^[A-Za-z]:$/.test(normalized)) normalized += "\\";
  } else {
    normalized = normalized.replace(/\/+$/, "");
    if (normalized === "") normalized = "/";
  }

  let shortened = normalized;
  if (isWin) {
    const winHome = /^[A-Za-z]:\\Users\\[^\\]+(\\(.*))?$/i.exec(normalized);
    if (winHome) {
      shortened = winHome[2] ? `~\\${winHome[2]}` : "~";
    }
  } else {
    const unixHome = /^\/(?:Users|home)\/[^/]+(?:\/(.*))?$/.exec(normalized);
    if (unixHome) {
      shortened = unixHome[1] ? `~/${unixHome[1]}` : "~";
    }
  }

  if (shortened === "~" || shortened === "/" || /^[A-Za-z]:\\$/.test(shortened)) {
    return shortened;
  }

  const parts = shortened.split(sep).filter(Boolean);
  if (parts.length <= 4) {
    return shortened;
  }

  const tail = parts.slice(-2).join(sep);
  if (shortened.startsWith("~")) {
    return `~${sep}…${sep}${tail}`;
  }
  if (isWin && /^[A-Za-z]:/.test(parts[0]!)) {
    return `${parts[0]}${sep}…${sep}${tail}`;
  }
  return `${sep}${parts[0]}${sep}…${sep}${tail}`;
}

function projectDisplayName(project: V2Project): string {
  const trimmed = project.name.trim();
  if (trimmed) return trimmed;
  const cleaned = project.repo_path.trim().replace(/[\\/]+$/, "");
  const segments = cleaned.split(/[\\/]/).filter(Boolean);
  const last = segments[segments.length - 1];
  return last || "未命名项目";
}

function sessionActivityMs(session: V2Session): number {
  return Math.max(session.updated_at_ms, session.last_turn_at_ms ?? 0);
}

/**
 * Filters out archived projects and ranks remaining projects for the Startup Project Chooser:
 * - If `lastProjectId` matches an active project, promotes it first and marks `isLastUsed: true`.
 * - Orders remaining projects by most recent activity (`lastActiveAtMs` descending),
 *   breaking ties by `sort_order` ascending, then name, then `project_id`.
 */
export function rankStartupProjects(
  projects: readonly V2Project[],
  sessions: readonly V2Session[],
  lastProjectId: string | null | undefined
): StartupProjectSummary[] {
  const activeProjects = projects.filter((p) => !p.archived);
  if (activeProjects.length === 0) return [];

  const sessionCountByProject = new Map<string, number>();
  const latestSessionMsByProject = new Map<string, number>();

  for (const s of sessions) {
    if (s.archived) continue;
    sessionCountByProject.set(s.project_id, (sessionCountByProject.get(s.project_id) ?? 0) + 1);
    const activeAt = sessionActivityMs(s);
    const prev = latestSessionMsByProject.get(s.project_id) ?? 0;
    if (activeAt > prev) {
      latestSessionMsByProject.set(s.project_id, activeAt);
    }
  }

  const matchedLastId =
    lastProjectId && activeProjects.some((p) => p.project_id === lastProjectId)
      ? lastProjectId
      : null;

  const summaries: StartupProjectSummary[] = activeProjects.map((project) => {
    const latestSessionMs = latestSessionMsByProject.get(project.project_id) ?? 0;
    const lastActiveAtMs = Math.max(project.updated_at_ms, latestSessionMs);
    const branch = project.default_branch?.trim() || null;
    return {
      project,
      projectId: project.project_id,
      name: projectDisplayName(project),
      repoPath: project.repo_path,
      displayPath: shortenProjectPath(project.repo_path),
      sessionCount: sessionCountByProject.get(project.project_id) ?? 0,
      lastActiveAtMs,
      defaultBranch: branch,
      isLastUsed: matchedLastId !== null && project.project_id === matchedLastId,
      isHighSensitivity: project.sensitivity === "high_sensitivity",
    };
  });

  summaries.sort((a, b) => {
    if (a.isLastUsed !== b.isLastUsed) return a.isLastUsed ? -1 : 1;
    if (b.lastActiveAtMs !== a.lastActiveAtMs) return b.lastActiveAtMs - a.lastActiveAtMs;
    if (a.project.sort_order !== b.project.sort_order) {
      return a.project.sort_order - b.project.sort_order;
    }
    const byName = a.name.localeCompare(b.name, "zh-Hans-CN");
    if (byName !== 0) return byName;
    return a.projectId.localeCompare(b.projectId);
  });

  return summaries;
}

/** Case-insensitive filter by project display name, full path, or shortened display path. */
export function filterStartupProjects(
  ranked: readonly StartupProjectSummary[],
  query: string
): StartupProjectSummary[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...ranked];
  return ranked.filter(
    (item) =>
      item.name.toLowerCase().includes(q) ||
      item.repoPath.toLowerCase().includes(q) ||
      item.displayPath.toLowerCase().includes(q)
  );
}

/**
 * Selects the conversation to open when entering `projectId`:
 * - Prefers `lastSessionId` if it belongs to `projectId` and is not archived.
 * - Otherwise picks the most recently active non-archived session in `projectId`.
 * - Returns `null` when the project has no active conversations (caller creates one).
 */
export function pickTargetSessionForProject(
  sessions: readonly V2Session[],
  projectId: string,
  lastSessionId: string | null | undefined
): V2Session | null {
  const candidates = sessions.filter((s) => s.project_id === projectId && !s.archived);
  if (candidates.length === 0) return null;

  if (lastSessionId) {
    const remembered = candidates.find((s) => s.session_id === lastSessionId);
    if (remembered) return remembered;
  }

  let best = candidates[0]!;
  let bestAt = sessionActivityMs(best);
  for (let i = 1; i < candidates.length; i += 1) {
    const cur = candidates[i]!;
    const curAt = sessionActivityMs(cur);
    if (curAt > bestAt) {
      best = cur;
      bestAt = curAt;
    }
  }
  return best;
}
