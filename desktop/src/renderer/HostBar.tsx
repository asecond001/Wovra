import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { effortLabel } from "./conversationParts";
import { errorText } from "./errors";
import {
  checkTeamIntegrationApproval,
  type Cm6MountedProof,
  type TeamIntegrationReviewedDiff,
} from "./teamState";
import type {
  ActiveTaskRef,
  ApprovalBinding,
  GraphDetail,
  GraphSummary,
  UpdaterState,
  V2Approval,
  V2ApprovalDecision,
  V2Project,
  V2Session,
  V2TeamApproveIntegrationInput,
  V2TeamRun,
} from "../shared/types";

/**
 * Host-owned safety surface for approvals, merge confirmations, updates and connection alerts.
 * It sits outside the layout/modal tree and uses only fixed `.host-*` literal colors (light/dark),
 * so user themes can never hide, restyle or relabel it.
 */

type Tone = "ok" | "pending" | "warn" | "error";

const READONLY_SENTINEL = ".wovra-readonly-sentinel";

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

/** The binding waiting on user approval, or null when any part of it is missing. */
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
  merged: { tone: "ok", text: "已合并到目标分支" },
  verified_candidate: { tone: "pending", text: "验证通过，等待批准" },
  unverified: { tone: "warn", text: "未运行验证，无法批准" },
  hand_off_required: { tone: "warn", text: "已发布到独立分支，请手动合并" },
  base_moved: { tone: "warn", text: "目标分支已变化，需重新验证" },
  working_tree_dirty: { tone: "warn", text: "目标目录有未提交改动，合并已暂停" },
  target_checked_out: { tone: "warn", text: "目标分支正在使用，合并已暂停" },
  nothing_to_merge: { tone: "warn", text: "没有可合并的改动" },
  text_conflict: { tone: "error", text: "存在文本冲突，未合并" },
  semantic_conflict: { tone: "error", text: "验证未通过，未合并" },
};

/** Unlisted outcomes are errors: green is reserved for a confirmed merge. */
export function describeOutcome(status: string): { tone: Tone; text: string } {
  return OUTCOMES[status] ?? { tone: "error", text: `合并失败：${status}` };
}

/** Whether `allowed_paths` names a valid execution scope (strict readonly sentinel or >=1 real path). */
export function hasValidAllowedPaths(paths: readonly string[]): boolean {
  if (paths.length === 0) return false;
  if (paths.length === 1 && paths[0] === READONLY_SENTINEL) return true;
  return paths.some((p) => p !== READONLY_SENTINEL && p.trim().length > 0);
}

/** Moves a chosen approval to the front of the displayed queue without changing the rest. */
export function prioritizeApproval(
  approvals: readonly V2Approval[],
  prioritizedApprovalId: string | null
): V2Approval[] {
  if (!prioritizedApprovalId || approvals.length <= 1) return [...approvals];
  const idx = approvals.findIndex((a) => a.approval_id === prioritizedApprovalId);
  if (idx <= 0) return [...approvals];
  return [approvals[idx], ...approvals.slice(0, idx), ...approvals.slice(idx + 1)];
}

export type HostApprovalKind = "strict" | "integration" | "merge";

export interface HostApprovalQueueItem {
  /** Stable identity across all approval card types: `strict:<id>` | `integration:<id>` | `merge:<id>`. */
  key: string;
  kind: HostApprovalKind;
  /** Short Chinese type badge shown in the collapsed approval switcher list. */
  typeLabel: string;
  /** Human-readable title shown in the collapsed approval switcher list. */
  title: string;
  /** Wait start timestamp used to default to the oldest waiting approval. */
  createdAtMs: number;
  approvalId?: string;
  turnId?: string | null;
  teamId?: string | null;
  graphId?: string | null;
}

/**
 * Selects the single expanded approval card and the remaining collapsed items:
 * - Defaults to the oldest waiting approval across all types.
 * - Keeps the user's currently viewed card latched so newly arriving approvals never displace it.
 * - Falls back to the oldest remaining item when the active card is resolved or disappears.
 */
export function resolveActiveHostApproval(
  items: readonly HostApprovalQueueItem[],
  activeKey: string | null
): {
  active: HostApprovalQueueItem | null;
  others: HostApprovalQueueItem[];
  ordered: HostApprovalQueueItem[];
} {
  if (items.length === 0) {
    return { active: null, others: [], ordered: [] };
  }
  const sorted = [...items].sort((a, b) => {
    if (a.createdAtMs !== b.createdAtMs) return a.createdAtMs - b.createdAtMs;
    return a.key.localeCompare(b.key);
  });
  const active = (activeKey ? sorted.find((item) => item.key === activeKey) : null) ?? sorted[0];
  const others = sorted.filter((item) => item.key !== active.key);
  return { active, others, ordered: [active, ...others] };
}

/**
 * Switcher for several pending approvals (never renders decision buttons). While its list is open
 * the caller hides the card: in a small window the two would leave buttons without their subject.
 */
export function HostApprovalQueueBar({
  items,
  open,
  onToggle,
  onSelect,
}: {
  /** Everything that waits, the card on screen first. */
  items: HostApprovalQueueItem[];
  open: boolean;
  onToggle: () => void;
  onSelect: (key: string) => void;
}) {
  if (items.length < 2) return null;

  return (
    <div className="host-queue-bar" data-host="approval-queue">
      <button
        type="button"
        className="host-queue-toggle"
        data-host="approval-queue-toggle"
        aria-expanded={open}
        onClick={onToggle}
      >
        <span className="host-queue-chevron" aria-hidden="true">
          {open ? "▾" : "▸"}
        </span>
        <span>{open ? `${items.length} 项待批准` : `还有 ${items.length - 1} 项待批准`}</span>
      </button>
      {open && (
        <div className="host-queue-list" data-host="approval-queue-list" role="list">
          {items.map((item) => (
            <button
              key={item.key}
              type="button"
              role="listitem"
              className="host-queue-item"
              data-host="approval-queue-item"
              data-host-queue-key={item.key}
              data-host-queue-kind={item.kind}
              onClick={() => onSelect(item.key)}
            >
              <span className="host-queue-type">{item.typeLabel}</span>
              <span className="host-queue-title">{item.title}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Formats allowed_paths honestly: only reports read-only when it is strictly `[.wovra-readonly-sentinel]`. */
export function formatAllowedPaths(paths: readonly string[]): string {
  if (paths.length === 0) return "未提供允许修改的范围";
  if (paths.length === 1 && paths[0] === READONLY_SENTINEL) {
    return "只读，不修改项目文件";
  }
  const real = paths.filter((p) => p !== READONLY_SENTINEL && p.trim().length > 0);
  if (real.length === 0) return "未提供允许修改的范围";
  if (real.includes(".")) return "工作目录里的所有文件";
  return real.join("、");
}

/** Formats model + optional effort in Chinese matching the composer picker. */
export function formatModelWithEffort(
  harness: string,
  model: string,
  effort: string | null | undefined
): string {
  const base = `${harness} · ${model}`;
  if (!effort?.trim()) return base;
  return `${base} · ${effortLabel(effort.trim())}`;
}

/**
 * Extracts goal and phase for a team strict approval without trusting arbitrary text inside the
 * prompt body (which can contain user/repository content):
 * - Phase prefers the daemon-generated title prefix (`[lead]` / `[reviewer]` / `[implementer]`),
 *   falling back ONLY to consecutive `[WOVRA_TEAM_*=...]` header lines anchored at line 0.
 * - Goal comes ONLY from live `teams` state; if unavailable, falls back to `approval.title`
 *   with `goalFromFallback = true` so the UI asks the user to inspect the full prompt in 详情.
 */
export function parseTeamStrictContext(
  approval: Pick<V2Approval, "title" | "team_id">,
  fullText: string | null,
  teams: readonly V2TeamRun[]
): { goal: string; phase: string; goalFromFallback: boolean } {
  const team = approval.team_id ? teams.find((t) => t.team_id === approval.team_id) : undefined;
  const titleLower = approval.title.trim().toLowerCase();

  let phase: string | null = null;
  if (titleLower.startsWith("[lead]")) {
    phase = "规划";
  } else if (titleLower.startsWith("[reviewer]")) {
    phase = "审查";
  } else if (titleLower.startsWith("[implementer]")) {
    phase = "实现";
  }

  if (phase === null && fullText) {
    const headerTags = new Map<string, string>();
    for (const line of fullText.split(/\r?\n/)) {
      const m = line.match(/^\[WOVRA_TEAM_([A-Z0-9_]+)=([a-zA-Z0-9_-]+)\]$/);
      if (!m) break;
      headerTags.set(m[1], m[2].toLowerCase());
    }
    const phaseTag = headerTags.get("PHASE") ?? "";
    const roleTag = headerTags.get("ROLE") ?? "";
    const actionTag = headerTags.get("ACTION") ?? "";

    if (
      phaseTag === "planning" ||
      phaseTag === "orchestrate" ||
      actionTag === "plan" ||
      actionTag === "orchestrate" ||
      roleTag === "lead"
    ) {
      phase = "规划";
    } else if (roleTag === "reviewer" || phaseTag === "review") {
      phase = "审查";
    } else if (roleTag === "implementer" || actionTag === "implement" || actionTag === "fix") {
      phase = "实现";
    }
  }

  const liveGoal = team?.goal?.trim() ?? "";
  if (liveGoal) {
    return { goal: liveGoal, phase: phase ?? "执行", goalFromFallback: false };
  }
  return {
    goal: approval.title.trim() || "协同执行",
    phase: phase ?? "执行",
    goalFromFallback: true,
  };
}

export type UnifiedDiffFileKind = "modified" | "added" | "deleted" | "renamed";

export interface UnifiedDiffFileStat {
  path: string;
  oldPath?: string;
  kind: UnifiedDiffFileKind;
  binary: boolean;
  added: number;
  removed: number;
}

export interface UnifiedDiffSummary {
  files: UnifiedDiffFileStat[];
  totalAdded: number;
  totalRemoved: number;
}

/** Decodes a git C-quoted path (including octal UTF-8 escapes) or trims an unquoted path. */
function decodeGitPath(raw: string, stripPrefix?: "a/" | "b/"): string {
  const trimmed = raw.trim();
  let decoded = trimmed;
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    const inner = trimmed.slice(1, -1);
    const bytes: number[] = [];
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (ch === "\\" && i + 1 < inner.length) {
        const next = inner[i + 1];
        if (next >= "0" && next <= "7") {
          const oct = inner.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)?.[0] ?? next;
          bytes.push(parseInt(oct, 8) & 0xff);
          i += oct.length;
          continue;
        }
        i += 1;
        switch (next) {
          case "a": bytes.push(0x07); break;
          case "b": bytes.push(0x08); break;
          case "f": bytes.push(0x0c); break;
          case "n": bytes.push(0x0a); break;
          case "r": bytes.push(0x0d); break;
          case "t": bytes.push(0x09); break;
          case "v": bytes.push(0x0b); break;
          case "\\": bytes.push(0x5c); break;
          case '"': bytes.push(0x22); break;
          default: bytes.push(next.charCodeAt(0) & 0xff); break;
        }
      } else {
        const encoded = new TextEncoder().encode(ch);
        for (const b of encoded) bytes.push(b);
      }
    }
    decoded = new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
  }
  if (stripPrefix && decoded.startsWith(stripPrefix)) {
    return decoded.slice(stripPrefix.length);
  }
  return decoded;
}

/** Splits the `<left> <right>` header arguments of a `diff --git` line, handling quotes and spaces. */
function parseDiffGitPaths(rest: string): { oldPath: string; newPath: string } {
  const s = rest.trim();
  if (s.startsWith('"')) {
    let i = 1;
    while (i < s.length) {
      if (s[i] === "\\") {
        i += 2;
        continue;
      }
      if (s[i] === '"') {
        i += 1;
        break;
      }
      i += 1;
    }
    const left = s.slice(0, i);
    const right = s.slice(i).trim();
    return {
      oldPath: decodeGitPath(left, "a/"),
      newPath: decodeGitPath(right, "b/"),
    };
  }
  const quotedB = s.indexOf(' "b/');
  if (quotedB > 0) {
    return {
      oldPath: decodeGitPath(s.slice(0, quotedB), "a/"),
      newPath: decodeGitPath(s.slice(quotedB + 1), "b/"),
    };
  }
  const unquotedB = s.lastIndexOf(" b/");
  if (unquotedB > 0) {
    return {
      oldPath: decodeGitPath(s.slice(0, unquotedB), "a/"),
      newPath: decodeGitPath(s.slice(unquotedB + 1), "b/"),
    };
  }
  return { oldPath: decodeGitPath(s, "a/"), newPath: decodeGitPath(s, "b/") };
}

const HUNK_HEADER_RE = /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/;

/**
 * Parses unified diff text into changed files (with added/deleted/renamed/binary flags) and
 * line additions/deletions. Uses `@@` hunk headers to distinguish file headers from hunk bodies
 * so added/removed lines whose content begins with `++ ` or `-- ` are counted accurately.
 */
export function parseUnifiedDiffSummary(diffText: string): UnifiedDiffSummary {
  const files: UnifiedDiffFileStat[] = [];
  let current: UnifiedDiffFileStat | null = null;
  let inHunk = false;
  let totalAdded = 0;
  let totalRemoved = 0;

  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith("diff --git ")) {
      const { oldPath, newPath } = parseDiffGitPaths(line.slice("diff --git ".length));
      current = {
        path: newPath || oldPath,
        oldPath: oldPath && oldPath !== newPath ? oldPath : undefined,
        kind: "modified",
        binary: false,
        added: 0,
        removed: 0,
      };
      inHunk = false;
      files.push(current);
      continue;
    }
    if (!current) continue;

    if (!inHunk) {
      if (HUNK_HEADER_RE.test(line)) {
        inHunk = true;
        continue;
      }
      if (line.startsWith("new file mode ")) {
        current.kind = "added";
      } else if (line.startsWith("deleted file mode ")) {
        current.kind = "deleted";
      } else if (line.startsWith("rename from ")) {
        current.kind = "renamed";
        current.oldPath = decodeGitPath(line.slice("rename from ".length));
      } else if (line.startsWith("rename to ")) {
        current.kind = "renamed";
        current.path = decodeGitPath(line.slice("rename to ".length));
      } else if (line.startsWith("GIT binary patch") || /^Binary files .+ differ$/.test(line)) {
        current.binary = true;
      } else if (line.startsWith("--- ")) {
        const raw = line.slice(4);
        const target = raw.startsWith('"') ? raw : raw.replace(/\t.*$/, "");
        if (target.trim() === "/dev/null") {
          current.kind = "added";
        } else if (current.kind === "deleted" || !current.path) {
          current.path = decodeGitPath(target, "a/");
        }
      } else if (line.startsWith("+++ ")) {
        const raw = line.slice(4);
        const target = raw.startsWith('"') ? raw : raw.replace(/\t.*$/, "");
        if (target.trim() === "/dev/null") {
          current.kind = "deleted";
        } else {
          current.path = decodeGitPath(target, "b/");
        }
      }
      continue;
    }

    // Inside a hunk body: every leading `+` or `-` is a real content change (never skip `+++ ` / `--- `).
    if (HUNK_HEADER_RE.test(line) || line.startsWith("\\ No newline at end of file")) {
      continue;
    }
    if (line.startsWith("+")) {
      current.added += 1;
      totalAdded += 1;
    } else if (line.startsWith("-")) {
      current.removed += 1;
      totalRemoved += 1;
    }
  }

  return { files, totalAdded, totalRemoved };
}

function formatDiffFilePill(file: UnifiedDiffFileStat): string {
  const name =
    file.kind === "renamed" && file.oldPath && file.oldPath !== file.path
      ? `${file.oldPath} → ${file.path}`
      : file.path;
  const kindTag =
    file.kind === "added"
      ? "新增"
      : file.kind === "deleted"
        ? "删除"
        : file.kind === "renamed"
          ? "重命名"
          : null;
  const prefix = kindTag ? `${kindTag} · ${name}` : name;
  if (file.binary) return `${prefix}（二进制）`;
  if (file.kind === "added") return `${prefix} +${file.added}`;
  if (file.kind === "deleted") return `${prefix} -${file.removed}`;
  if (file.kind === "renamed" && file.added === 0 && file.removed === 0) return prefix;
  return `${prefix} +${file.added} -${file.removed}`;
}

/** Summarizes raw `git diff --stat` text into concise Chinese counts. */
export function formatDiffStatSummary(diffStat: string): string {
  const trimmed = diffStat.trim();
  if (!trimmed) return "无改动摘要";
  const filesMatch = trimmed.match(/(\d+)\s+files?\s+changed/);
  const insMatch = trimmed.match(/(\d+)\s+insertions?\(\+\)/);
  const delMatch = trimmed.match(/(\d+)\s+deletions?\(-\)/);
  if (filesMatch) {
    const count = Number(filesMatch[1]);
    const ins = insMatch ? Number(insMatch[1]) : 0;
    const del = delMatch ? Number(delMatch[1]) : 0;
    const delta =
      ins > 0 && del > 0
        ? `+${ins} -${del}`
        : ins > 0
          ? `+${ins}`
          : del > 0
            ? `-${del}`
            : "0 行变动";
    return `共 ${count} 个文件（${delta}）`;
  }
  const firstLine = trimmed.split(/\r?\n/).find((l) => l.trim().length > 0) ?? trimmed;
  return firstLine.length > 80 ? `${firstLine.slice(0, 79)}…` : firstLine;
}

const RAW_TASK_ID_RE = /^(?:turn|graph|task|team|exec|node|worker|m1|m3)-[a-z0-9_-]{6,}$/i;
/** Matches daemon `active_update_blockers` team detail: `team team-<id> (<goal>)`. */
const TEAM_BLOCKER_DETAIL_RE = /^team\s+team-[a-z0-9_-]+\s*(?:\((.+)\))?$/i;

/**
 * Resolves a human-readable label for a running task blocking an update restart:
 * - Resolves linked project & conversation when known (never guessing an unrelated conversation).
 * - Never exposes raw internal IDs (`team-...`, `turn-...`, `graph-...`).
 * - When a team's conversation cannot be identified, shows the readable goal and states clearly
 *   that the corresponding conversation could not be identified.
 */
export function describeActiveTask(
  task: ActiveTaskRef,
  sessions: readonly V2Session[],
  graphs: readonly GraphSummary[],
  teams: readonly V2TeamRun[],
  projects: readonly V2Project[] = []
): string {
  const team = teams.find((t) => t.team_id === task.id);
  if (team) {
    const project = projects.find((p) => p.project_id === team.project_id);
    const sess = sessions.find((s) => s.session_id === team.session_id);
    if (project && sess?.title?.trim()) {
      return `${project.name} · ${sess.title.trim()}`;
    }
    if (sess?.title?.trim()) {
      return sess.title.trim();
    }
    const goal = team.goal?.trim();
    if (project && goal) {
      return `${project.name} · ${goal}（未能识别对应对话）`;
    }
    if (goal) {
      return `${goal}（未能识别对应对话）`;
    }
    return "1 个正在进行的协同任务（未能识别对应对话）";
  }

  const graph = graphs.find((g) => g.id === task.id);
  if (graph?.title?.trim()) return graph.title.trim();

  const bySessionId = sessions.find(
    (s) => s.session_id === task.id || (task.detail && task.detail.includes(s.session_id))
  );
  if (bySessionId?.title?.trim()) {
    const project = projects.find((p) => p.project_id === bySessionId.project_id);
    return project ? `${project.name} · ${bySessionId.title.trim()}` : bySessionId.title.trim();
  }

  // Parse daemon team blocker format `team team-<id> (<goal>)` without exposing the internal ID.
  const detailText = (task.detail || task.title || "").trim();
  const teamMatch = detailText.match(TEAM_BLOCKER_DETAIL_RE);
  if (teamMatch) {
    const goal = teamMatch[1]?.trim() ?? "";
    return goal ? `${goal}（未能识别对应对话）` : "1 个正在进行的协同任务（未能识别对应对话）";
  }

  const rawTitle = task.title?.trim() ?? "";
  if (
    rawTitle &&
    rawTitle !== task.id &&
    !RAW_TASK_ID_RE.test(rawTitle) &&
    !/\b(?:team|turn|graph|exec)-[a-z0-9_-]{6,}\b/i.test(rawTitle)
  ) {
    return rawTitle;
  }

  return "1 个正在进行的任务（未能识别对应对话）";
}

function shortRefName(ref: string | null | undefined): string {
  if (!ref) return "未提供";
  return ref.replace(/^refs\/heads\//, "");
}

/**
 * Tracks whether the user has viewed to the end of an approval card's scrollable body.
 * - Bound strictly to `contentKey`: changing the card or its content re-evaluates immediately.
 * - If the content fits without scrolling, unlocks immediately (zero extra steps).
 * - If the card overflows (including after resizing down to 900x560), stays locked until scrolled
 *   to the bottom.
 */
function useScrollToEndGate(contentKey: string, enabled: boolean) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const innerRef = useRef<HTMLDivElement | null>(null);
  const [state, setState] = useState<{ key: string; scrolled: boolean } | null>(null);

  useLayoutEffect(() => {
    if (!enabled) {
      setState(null);
      return;
    }
    const el = scrollRef.current;
    if (!el) return;

    const evaluate = (fromScroll: boolean) => {
      const node = scrollRef.current;
      if (!node) return;
      const overflows = node.scrollHeight > node.clientHeight + 4;
      const atEnd = node.scrollTop + node.clientHeight >= node.scrollHeight - 8;
      if (!overflows) {
        setState((prev) =>
          prev?.key === contentKey && prev.scrolled
            ? prev
            : { key: contentKey, scrolled: false }
        );
      } else if (atEnd) {
        setState({ key: contentKey, scrolled: true });
      } else if (!fromScroll) {
        // If viewport/content changed so it now overflows and user had only "fit" before (not scrolled), re-lock!
        setState((prev) => (prev?.key === contentKey && prev.scrolled ? prev : null));
      }
    };

    evaluate(false);
    const raf = window.requestAnimationFrame(() => evaluate(false));
    const onScroll = () => evaluate(true);
    const onResize = () => evaluate(false);
    el.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onResize);
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(() => evaluate(false)) : null;
    if (ro) {
      ro.observe(el);
      if (innerRef.current) ro.observe(innerRef.current);
    }

    return () => {
      window.cancelAnimationFrame(raf);
      el.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onResize);
      ro?.disconnect();
    };
  }, [contentKey, enabled]);

  const needsScroll = enabled && state?.key !== contentKey;
  return { scrollRef, innerRef, needsScroll };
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

/** Shared bounded approval card shell: scrollable body on top, fixed action footer at bottom. */
function HostApprovalCard({
  tone,
  name,
  scrollRef,
  innerRef,
  dataMergeApproval,
  body,
  footer,
}: {
  tone: Tone;
  name: string;
  scrollRef: React.RefObject<HTMLDivElement | null>;
  innerRef: React.RefObject<HTMLDivElement | null>;
  dataMergeApproval?: string;
  body: ReactNode;
  footer: ReactNode;
}) {
  return (
    <div
      className={`host-alert host-${tone} host-approval-card`}
      data-host={name}
      data-merge-approval={dataMergeApproval}
      role="alert"
    >
      <div className="host-approval-scroll" ref={scrollRef} data-host-scroll="true">
        <div className="host-approval-scroll-inner" ref={innerRef}>
          {body}
        </div>
      </div>
      <div className="host-approval-footer" data-host-footer="true">
        {footer}
      </div>
    </div>
  );
}

/** The repository this window is connected to. */
export interface HostTarget {
  account: string;
  repoIdentity: string | null;
  repoPath: string;
}

/** How much of the candidate's diff this window has been able to show. */
export type DiffReview = "complete" | "preview" | "incomplete";

const isForeign = (g: GraphSummary, target: HostTarget) => g.repo_identity !== target.repoIdentity;

const isPausedMergeStatus = (status: string | null | undefined): boolean =>
  status === "working_tree_dirty" || status === "target_checked_out";

/**
 * Why this candidate cannot be approved here, or null when it can. The daemon enforces the
 * binding itself; this keeps the window from offering an approval it cannot stand behind.
 */
export function approvalBlock(
  summary: GraphSummary,
  detail: GraphDetail | null,
  review: DiffReview,
  diffText?: string | null
): string | null {
  if (detail?.id !== summary.id || !detail.integration) return "正在核对候选…";
  const { integration } = detail;
  const status = integration.status || summary.integration_status;
  if (status === "working_tree_dirty") {
    return "目标目录有未提交改动，合并已暂停";
  }
  if (status === "target_checked_out") {
    return "目标分支正在使用，合并已暂停";
  }
  if (!integration.tests_run) {
    return "未运行验证，无法批准";
  }
  const binding = pendingBinding(summary);
  if (!binding) return "缺少可批准的候选信息";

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
    return "对应项目目录已变更，仅可查看";
  }
  if (!summary.repo_identity || !summary.repo_path) return "缺少仓库信息，无法核对目标";
  if (summary.target_ref !== `refs/heads/wovra/${summary.id}`) {
    return "目标分支不是对应新建分支，无法核对";
  }
  if (review === "incomplete") return "变更信息不完整，无法批准";
  if (review === "preview") return "请先点击「查看变更」加载完整改动后再批准";

  const effective = (diffText ?? integration.diff ?? "").trim();
  if ((integration.diff_total_bytes > 0 || effective.length > 0) && parseUnifiedDiffSummary(effective).files.length === 0) {
    return "无法解析改动文件明细，无法批准";
  }
  return null;
}

export function HostApprovalBar({
  summary,
  detail,
  target,
  review,
  diffText,
  busy,
  activationKey = 0,
  mode = "both",
  onApprove,
  onInspect,
  onRecheck,
}: {
  summary: GraphSummary;
  detail: GraphDetail | null;
  target: HostTarget;
  review: DiffReview;
  diffText?: string | null;
  busy: boolean;
  activationKey?: number;
  mode?: "both" | "approval" | "outcome";
  onApprove: (binding: ApprovalBinding) => void;
  onInspect: () => void;
  onRecheck?: () => void;
}) {
  /** The other repository the user has explicitly accepted as the target. */
  const [confirmed, setConfirmed] = useState<string | null>(null);
  const [expandedFiles, setExpandedFiles] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const binding = pendingBinding(summary);
  const integration = detail?.id === summary.id ? detail.integration : null;
  const status = integration?.status ?? summary.integration_status;
  const paused = isPausedMergeStatus(status);
  const cardActivation = `${summary.id}:${integration?.candidate_id ?? ""}:${activationKey}`;
  const [readable, setReadable] = useState<string | null>(null);

  useEffect(() => {
    setExpandedFiles(false);
    setDetailsOpen(false);
  }, [cardActivation]);

  const showApprovalCard = Boolean(binding || status === "unverified");
  const renderApprovalCard = showApprovalCard && mode !== "outcome";

  useEffect(() => {
    if (!renderApprovalCard) return;
    setReadable(null);
    const timer = window.setTimeout(() => setReadable(cardActivation), READING_TIME_MS);
    return () => window.clearTimeout(timer);
  }, [cardActivation, renderApprovalCard]);

  const effectiveDiff = (diffText ?? integration?.diff ?? "").trim();
  const diffSummary = useMemo(
    () => (effectiveDiff ? parseUnifiedDiffSummary(effectiveDiff) : { files: [], totalAdded: 0, totalRemoved: 0 }),
    [effectiveDiff]
  );

  const scrollKey = [
    cardActivation,
    binding?.candidate_sha ?? "",
    status ?? "",
    effectiveDiff.length,
    diffSummary.files.length,
    expandedFiles ? "1" : "0",
    detailsOpen ? "1" : "0",
  ].join("|");
  const { scrollRef, innerRef, needsScroll } = useScrollToEndGate(scrollKey, renderApprovalCard);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [cardActivation, scrollRef]);

  const outcome = status && status !== "verified_candidate" ? describeOutcome(status) : null;

  // Non-paused outcomes without an open approval render a single status banner.
  if (!showApprovalCard) {
    if (mode === "approval" || !outcome) return null;
    return (
      <HostAlert tone={outcome.tone} name="integration">
        <strong data-outcome={status}>{outcome.text}</strong>
        <span className="host-mono">{summary.title || summary.id}</span>
        {integration?.message && <span>{integration.message}</span>}
        {status === "hand_off_required" && (
          <span className="host-mono" data-host="hand-off">
            {shortRefName(integration?.published_ref ?? summary.target_ref)} → {shortRefName(summary.target_branch)}
          </span>
        )}
        {integration?.output && (
          <details className="host-details">
            <summary>详情</summary>
            <pre className="host-pre">{integration.output}</pre>
          </details>
        )}
      </HostAlert>
    );
  }
  if (!renderApprovalCard) return null;

  const blocked = approvalBlock(summary, detail, review, effectiveDiff);
  const foreign = isForeign(summary, target);
  const confirmKey = JSON.stringify([summary.id, summary.repo_identity, summary.repo_path]);
  const targetSha = binding?.expected_target_sha ?? integration?.expected_target_sha ?? null;
  const newRef = targetSha !== null && /^0+$/.test(targetSha);
  const shortBranch = shortRefName(summary.target_ref);

  const diffOverview = (() => {
    if (!integration) return "正在读取变更信息…";
    if (review === "incomplete") return "变更信息未完整获取，无法批准";
    if (review === "preview") {
      return diffSummary.files.length > 0
        ? `预览：${diffSummary.files.length}+ 个文件（内容较长，请先查看完整变更）`
        : "变更内容较长，请先点击「查看变更」加载完整改动";
    }
    if (integration.diff_total_bytes === 0 && !effectiveDiff) return "无文件改动（0 行）";
    if (diffSummary.files.length === 0) return "无法解析改动文件明细，无法批准";
    const hasBinary = diffSummary.files.some((f) => f.binary);
    const hasRenamed = diffSummary.files.some((f) => f.kind === "renamed");
    if (diffSummary.totalAdded === 0 && diffSummary.totalRemoved === 0) {
      if (hasBinary) return `共 ${diffSummary.files.length} 个文件（含二进制文件）`;
      if (hasRenamed) return `共 ${diffSummary.files.length} 个文件（重命名）`;
    }
    return `共 ${diffSummary.files.length} 个文件（+${diffSummary.totalAdded} -${diffSummary.totalRemoved}）`;
  })();

  const pausedGuidance =
    status === "working_tree_dirty"
      ? "请先在目标目录提交或暂存未提交改动，处理后点击「重新检查」继续。"
      : status === "target_checked_out"
        ? "请先在对应目录切换到其他分支，处理后点击「重新检查」继续。"
        : null;

  const tone: Tone = paused || !binding ? "warn" : "pending";
  const timingLocked = readable !== cardActivation;
  const footerReason = !paused ? (blocked ?? (needsScroll ? "向下滚动查看全文后可批准" : null)) : null;

  return (
    <HostApprovalCard
      tone={tone}
      name="approval"
      dataMergeApproval={summary.id}
      scrollRef={scrollRef}
      innerRef={innerRef}
      body={
        <>
          <div className="host-approval-head">
            <strong tabIndex={-1} data-host="merge-approval-heading">
              {paused && outcome ? (
                <span data-outcome={status}>{outcome.text}</span>
              ) : (
                <>
                  {binding ? "待批准合并" : "无法批准"}：{summary.title || summary.id}
                </>
              )}
            </strong>
            {paused && <span className="host-dim">{summary.title || summary.id}</span>}
            {!paused && outcome && (
              <span className="host-dim" data-outcome={status}>
                {outcome.text}
              </span>
            )}
          </div>

          {pausedGuidance && (
            <div className="host-pause-guide" data-host="merge-pause-guide">
              <span>{pausedGuidance}</span>
              {integration?.message && <span className="host-dim">（{integration.message}）</span>}
            </div>
          )}

          <dl className="host-binding">
            <dt>改动范围</dt>
            <dd data-host="merge-diff-summary">
              <span>{diffOverview}</span>
              {review === "complete" && diffSummary.files.length > 0 && (
                <div className="host-file-list">
                  {(expandedFiles ? diffSummary.files : diffSummary.files.slice(0, 6)).map((f) => (
                    <span key={`${f.kind}:${f.oldPath ?? ""}:${f.path}`} className="host-file-pill">
                      {formatDiffFilePill(f)}
                    </span>
                  ))}
                  {diffSummary.files.length > 6 && (
                    <button
                      type="button"
                      className="host-link"
                      data-host="toggle-merge-files"
                      aria-expanded={expandedFiles}
                      onClick={() => setExpandedFiles((v) => !v)}
                    >
                      {expandedFiles ? "收起" : `展开全部 ${diffSummary.files.length} 个文件`}
                    </button>
                  )}
                </div>
              )}
            </dd>
            <dt>目标仓库</dt>
            <dd data-target="repo_path">{summary.repo_path ?? "未提供"}</dd>
            <dt>{newRef ? "新建分支" : "目标分支"}</dt>
            <dd data-host="merge-branch-short">{shortBranch}</dd>
            <dt>批准后影响</dt>
            <dd>
              {newRef
                ? `将在目标仓库新建分支 ${shortBranch} 并写入上述改动，不会改动当前工作分支`
                : `将更新分支 ${shortBranch} 并写入上述改动`}
            </dd>
          </dl>

          <details
            className="host-details"
            data-host="approval-details"
            open={detailsOpen}
            onToggle={(e) => setDetailsOpen(e.currentTarget.open)}
          >
            <summary>详情</summary>
            <dl className="host-binding host-binding-detail">
              <dt>完整引用</dt>
              <dd data-target="target_ref">{summary.target_ref || "未提供"}</dd>
              <dt>仓库与账号</dt>
              <dd>
                <span data-target="repo_identity">{summary.repo_identity ?? "未提供"}</span> ·{" "}
                <span data-target="account_id">{target.account}</span>
              </dd>
              <dt>候选提交</dt>
              <dd data-binding="candidate_sha">
                {binding?.candidate_sha ?? integration?.candidate_sha ?? "无"}
              </dd>
              <dt>当前提交</dt>
              <dd data-binding="expected_target_sha">{targetSha ?? "无"}</dd>
              <dt>验证摘要</dt>
              <dd data-binding="test_digest">
                {integration && !integration.tests_run ? "未运行验证" : (binding?.test_digest ?? "无")}
              </dd>
            </dl>
            {integration?.output && <pre className="host-pre">{integration.output}</pre>}
          </details>
        </>
      }
      footer={
        <>
          {foreign && blocked === null && !paused && (
            <label className="host-confirm" data-host="foreign-repo">
              <input
                type="checkbox"
                checked={confirmed === confirmKey}
                onChange={(e) => setConfirmed(e.target.checked ? confirmKey : null)}
              />
              目标不是当前项目仓库（当前为 {target.repoPath}），确认合并到上述仓库
            </label>
          )}
          <div className="host-actions">
            {footerReason && (
              <span className="host-block-reason" data-host="approval-block">
                {footerReason}
              </span>
            )}
            <button
              className="host-secondary"
              data-host="inspect-candidate"
              onClick={onInspect}
              disabled={!integration?.candidate_id}
            >
              查看变更
            </button>
            {paused && onRecheck && (
              <button
                className="host-secondary"
                data-host="recheck-merge"
                disabled={busy}
                onClick={onRecheck}
              >
                {busy ? "检查中…" : "重新检查"}
              </button>
            )}
            <button
              className="host-approve"
              data-host="approve"
              disabled={
                busy ||
                timingLocked ||
                paused ||
                !binding ||
                blocked !== null ||
                needsScroll ||
                (foreign && confirmed !== confirmKey)
              }
              onClick={() => binding && onApprove(binding)}
            >
              {busy ? "处理中…" : "批准合并"}
            </button>
          </div>
        </>
      }
    />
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

/** The active task of a sensitive project that needs the user's approval. */
export function HostStrictApprovalBar({
  approvals,
  projects,
  teams = [],
  busy,
  activationKey = 0,
  onRead,
  onDecide,
}: {
  approvals: V2Approval[];
  projects: V2Project[];
  teams?: V2TeamRun[];
  busy: boolean;
  activationKey?: number;
  /** All of the text an approval is about. */
  onRead: (approvalId: string) => Promise<string>;
  onDecide: (decision: V2ApprovalDecision) => void;
}) {
  const a = approvals[0];
  const id = a?.approval_id ?? null;
  const abridged = Boolean(a?.abridged);
  const isTeam = Boolean(a?.team_id);
  const cardActivation = id ? `${id}:${activationKey}` : null;

  // The next one appears where the last one was. A click meant for that must not decide it.
  const [readable, setReadable] = useState<string | null>(null);
  useEffect(() => {
    setReadable(null);
    if (!cardActivation) return;
    const timer = window.setTimeout(() => setReadable(cardActivation), READING_TIME_MS);
    return () => window.clearTimeout(timer);
  }, [cardActivation]);

  // Automatically fetch full text whenever content is abridged so the user never approves unseen text.
  const [read, setRead] = useState<{
    key: string;
    status: "loading" | "loaded" | "error";
    text: string;
  } | null>(null);
  const [retrySeq, setRetrySeq] = useState(0);
  const [detailsOpen, setDetailsOpen] = useState(false);

  useEffect(() => {
    setDetailsOpen(false);
  }, [cardActivation]);

  useEffect(() => {
    if (!id || !cardActivation || !abridged) return;
    let cancelled = false;
    setRead({ key: cardActivation, status: "loading", text: "" });
    void onRead(id)
      .then((text) => {
        if (!cancelled) setRead({ key: cardActivation, status: "loaded", text });
      })
      .catch((err) => {
        if (!cancelled) {
          setRead({ key: cardActivation, status: "error", text: `读取全文失败：${errorText(err)}` });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [id, cardActivation, abridged, retrySeq, onRead]);

  const full = read?.key === cardActivation ? read : null;
  const teamCtx =
    a && isTeam
      ? parseTeamStrictContext(a, full?.status === "loaded" ? full.text : null, teams)
      : null;

  const scrollKey = a && cardActivation
    ? [
        cardActivation,
        full?.status ?? "none",
        full?.text.length ?? 0,
        teamCtx?.goal ?? a.title,
        detailsOpen ? "1" : "0",
      ].join("|")
    : "";
  const { scrollRef, innerRef, needsScroll } = useScrollToEndGate(scrollKey, Boolean(a));

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [cardActivation, scrollRef]);

  if (!a) return null;

  const project = projects.find((p) => p.project_id === a.project_id);
  const scopeValid = hasValidAllowedPaths(a.allowed_paths);
  const allowedLabel = formatAllowedPaths(a.allowed_paths);
  const modelDisplay = formatModelWithEffort(a.harness, a.model, a.effort);

  const timingLocked = readable !== cardActivation;
  const fullLoaded = !abridged || full?.status === "loaded";
  const approveLocked = busy || timingLocked || !scopeValid || !fullLoaded || needsScroll;
  const rejectLocked = busy || timingLocked;

  const approveBlockHint = !scopeValid
    ? "未提供允许修改的范围，无法批准"
    : !fullLoaded
      ? full?.status === "error"
        ? "原文读取失败，请重试后再批准"
        : "正在读取原文，读取完成后可批准"
      : needsScroll
        ? "向下滚动查看全文后可批准"
        : null;

  return (
    <HostApprovalCard
      tone="pending"
      name="strict-approval"
      scrollRef={scrollRef}
      innerRef={innerRef}
      body={
        <>
          <div className="host-approval-head">
            <strong tabIndex={-1} data-host="strict-approval-heading">
              {isTeam
                ? "待批准：协同执行"
                : `待批准：${a.turn_id ? "回复消息" : "执行任务"}`}
            </strong>
          </div>

          {isTeam && teamCtx ? (
            <>
              <dl className="host-binding" data-strict-approval={a.approval_id}>
                <dt>协同目标</dt>
                <dd className="host-approval-title" data-binding="team_goal">
                  {teamCtx.goal}
                  {teamCtx.goalFromFallback && (
                    <span className="host-dim">（请在「详情」查看原文）</span>
                  )}
                </dd>
                <dt>当前阶段</dt>
                <dd data-binding="team_phase">{teamCtx.phase}</dd>
                <dt>项目</dt>
                <dd>{project ? project.name : a.project_id}</dd>
                <dt>目录</dt>
                <dd data-binding="work_dir">{a.work_dir}</dd>
                <dt>允许修改</dt>
                <dd data-binding="allowed_paths">{allowedLabel}</dd>
                <dt>模型</dt>
                <dd data-binding="model">{modelDisplay}</dd>
                <dt>预算上限</dt>
                <dd data-binding="budget_usd">${a.budget_usd.toFixed(2)}</dd>
              </dl>

              {abridged && !fullLoaded && (
                <div className="host-approval-more" data-host="strict-team-body-status">
                  {full?.status === "error" ? (
                    <>
                      <span className="host-block-reason">{full.text}</span>
                      <button
                        type="button"
                        className="host-link"
                        data-host="strict-read-retry"
                        onClick={() => setRetrySeq((n) => n + 1)}
                      >
                        重试
                      </button>
                    </>
                  ) : (
                    <span className="host-dim">正在读取发送给模型的原文…</span>
                  )}
                </div>
              )}

              <details
                className="host-details"
                data-host="strict-details"
                open={detailsOpen}
                onToggle={(e) => setDetailsOpen(e.currentTarget.open)}
              >
                <summary>详情</summary>
                <dl className="host-binding host-binding-detail">
                  <dt>协同 ID</dt>
                  <dd data-binding="team_id">
                    {a.team_id}
                    {a.team_execution_id ? ` · ${a.team_execution_id}` : ""}
                  </dd>
                  <dt>策略版本</dt>
                  <dd data-binding="policy_version">第 {a.policy_version} 版</dd>
                </dl>
                {full?.status === "loading" && <p className="host-dim">正在读取发送给模型的原文…</p>}
                {full?.status === "error" && (
                  <div className="host-approval-more">
                    <span className="host-block-reason">{full.text}</span>
                    <button
                      type="button"
                      className="host-link"
                      onClick={() => setRetrySeq((n) => n + 1)}
                    >
                      重试
                    </button>
                  </div>
                )}
                {(full?.status === "loaded" || !a.abridged) && (
                  <pre
                    className="host-pre host-approval-body host-approval-body-flow"
                    data-approval-body={a.approval_id}
                    tabIndex={0}
                  >
                    {full?.status === "loaded" ? full.text : a.title}
                  </pre>
                )}
              </details>
            </>
          ) : (
            <>
              <dl className="host-binding" data-strict-approval={a.approval_id}>
                {!a.abridged && (
                  <>
                    <dt>内容</dt>
                    <dd className="host-approval-title">{a.title}</dd>
                  </>
                )}
                <dt>项目</dt>
                <dd>{project ? project.name : a.project_id}</dd>
                <dt>目录</dt>
                <dd data-binding="work_dir">{a.work_dir}</dd>
                <dt>允许修改</dt>
                <dd data-binding="allowed_paths">{allowedLabel}</dd>
                <dt>模型</dt>
                <dd data-binding="model">{modelDisplay}</dd>
                <dt>预算上限</dt>
                <dd data-binding="budget_usd">${a.budget_usd.toFixed(2)}</dd>
              </dl>

              {a.abridged && (
                <div className="host-full-section" data-approval-abridged={fullLoaded ? "false" : "true"}>
                  <div className="host-full-meta">
                    <span>完整内容（共 {a.body_chars} 字）</span>
                    {full?.status === "loading" && <span className="host-dim">正在读取全文…</span>}
                    {full?.status === "error" && (
                      <button
                        type="button"
                        className="host-link"
                        data-host="strict-read-retry"
                        onClick={() => setRetrySeq((n) => n + 1)}
                      >
                        重试
                      </button>
                    )}
                  </div>
                  {full?.status === "error" && (
                    <div className="host-block-reason">{full.text}</div>
                  )}
                  {full?.status === "loaded" && (
                    <pre
                      className="host-pre host-approval-body host-approval-body-flow"
                      data-approval-body={a.approval_id}
                      tabIndex={0}
                    >
                      {full.text}
                    </pre>
                  )}
                </div>
              )}

              <details
                className="host-details"
                data-host="strict-details"
                open={detailsOpen}
                onToggle={(e) => setDetailsOpen(e.currentTarget.open)}
              >
                <summary>详情</summary>
                <dl className="host-binding host-binding-detail">
                  <dt>策略版本</dt>
                  <dd data-binding="policy_version">第 {a.policy_version} 版</dd>
                </dl>
              </details>
            </>
          )}
        </>
      }
      footer={
        <div className="host-actions">
          {approveBlockHint && (
            <span className="host-block-reason" data-host="strict-read-hint">
              {approveBlockHint}
            </span>
          )}
          <button
            className="host-secondary"
            data-host="strict-reject"
            disabled={rejectLocked}
            onClick={() => onDecide(approvalDecision(a, false))}
          >
            拒绝
          </button>
          <button
            className="host-approve"
            data-host="strict-approve"
            disabled={approveLocked}
            onClick={() => onDecide(approvalDecision(a, true))}
          >
            {busy ? "处理中…" : "批准执行"}
          </button>
        </div>
      }
    />
  );
}

/**
 * Host-owned collaboration integration approval card.
 * Uses only fixed `.host-*` styling outside the layout/theme tree so themes cannot hide or alter
 * the binding tuple (`team_id`, `candidate_sha`, `expected_target_sha`, `test_digest`, `policy_version`).
 */
export function HostTeamIntegrationBar({
  team,
  activeProjectId,
  activeSessionId,
  projects,
  reviewedDiff,
  mountedCm6Proof,
  diffSurfaceAvailable,
  diffVisible,
  currentDiffGen,
  busy,
  error,
  activationKey = 0,
  onInspectDiff,
  onApprove,
}: {
  team: V2TeamRun | null;
  activeProjectId: string | null;
  activeSessionId: string | null;
  projects: V2Project[];
  reviewedDiff: TeamIntegrationReviewedDiff | null;
  mountedCm6Proof: Cm6MountedProof | null;
  diffSurfaceAvailable: boolean;
  diffVisible: boolean;
  currentDiffGen: number;
  busy: boolean;
  error: string | null;
  activationKey?: number;
  onInspectDiff: (team: V2TeamRun) => void;
  onApprove: (team: V2TeamRun, binding: V2TeamApproveIntegrationInput) => void;
}) {
  const [detailsOpen, setDetailsOpen] = useState(false);
  const proposal =
    team &&
    activeProjectId &&
    team.project_id === activeProjectId &&
    team.status === "awaiting_integration"
      ? (team.integration_proposal ?? null)
      : null;
  const cardActivation =
    team && proposal ? `${team.team_id}:${proposal.candidate_sha}:${activationKey}` : null;

  const [readable, setReadable] = useState<string | null>(null);
  useEffect(() => {
    setReadable(null);
    if (!cardActivation) return;
    const timer = window.setTimeout(() => setReadable(cardActivation), READING_TIME_MS);
    return () => window.clearTimeout(timer);
  }, [cardActivation]);

  useEffect(() => {
    setDetailsOpen(false);
  }, [cardActivation]);

  const scrollKey =
    team && proposal && cardActivation
      ? [
          cardActivation,
          team.version,
          proposal.diff_stat?.length ?? 0,
          detailsOpen ? "1" : "0",
          error ?? "",
        ].join("|")
      : "";
  const { scrollRef, innerRef, needsScroll } = useScrollToEndGate(
    scrollKey,
    Boolean(team && proposal)
  );

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [cardActivation, scrollRef]);

  if (!activeProjectId || !team || !proposal) return null;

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

  const statSummary = formatDiffStatSummary(proposal.diff_stat || "");
  const shortCandidateBranch = shortRefName(proposal.candidate_branch);
  const shortTargetBranch = shortRefName(proposal.target_branch);
  const timingLocked = readable !== cardActivation;
  const blockReason = check.blockReason ?? (needsScroll ? "向下滚动查看全文后可批准" : null);

  return (
    <HostApprovalCard
      tone="pending"
      name="team-integration-approval"
      scrollRef={scrollRef}
      innerRef={innerRef}
      body={
        <>
          <div className="host-approval-head">
            <strong tabIndex={-1} data-host="team-integration-heading">
              待批准发布协同候选分支
            </strong>
            <span className="host-dim">发布为独立分支，目标基线保持不变</span>
          </div>
          <dl className="host-binding" data-team-integration-binding={team.team_id}>
            <dt>项目</dt>
            <dd>{project ? project.name : team.project_id}</dd>
            <dt>目标分支</dt>
            <dd data-binding="target_branch">
              新建 {shortCandidateBranch}（基线 {shortTargetBranch} 保持不变）
            </dd>
            <dt>改动范围</dt>
            <dd data-binding="diff_stat">
              {statSummary} ·{" "}
              {proposal.diff_complete ? (check.diffReviewed ? "已审阅" : "待审阅") : "超出审阅上限"}
            </dd>
            <dt>验证</dt>
            <dd>{proposal.tests_run && proposal.tests_passed ? "已通过" : "未通过验证"}</dd>
          </dl>

          <details
            className="host-details"
            data-host="team-integration-details"
            open={detailsOpen}
            onToggle={(e) => setDetailsOpen(e.currentTarget.open)}
          >
            <summary>详情</summary>
            <dl className="host-binding host-binding-detail">
              <dt>协同 ID</dt>
              <dd data-binding="team_id">{team.team_id}</dd>
              <dt>完整引用</dt>
              <dd data-binding="full_refs">
                {proposal.candidate_branch} ← {proposal.target_branch}
              </dd>
              <dt>候选提交</dt>
              <dd data-binding="candidate_sha">{proposal.candidate_sha}</dd>
              <dt>基线提交</dt>
              <dd data-binding="expected_target_sha">{proposal.expected_target_sha}</dd>
              <dt>验证摘要</dt>
              <dd data-binding="test_digest">
                {proposal.tests_run && proposal.tests_passed
                  ? `${proposal.test_digest ?? "无"}（通过）`
                  : "未通过验证"}
              </dd>
              <dt>策略版本</dt>
              <dd data-binding="policy_version">第 {proposal.policy_version} 版</dd>
            </dl>
            {proposal.diff_stat && (
              <pre className="host-pre host-approval-body-flow">{proposal.diff_stat}</pre>
            )}
          </details>

          {error && (
            <div className="host-block-reason" role="alert" data-host="team-integration-error">
              {error}
            </div>
          )}
        </>
      }
      footer={
        <div className="host-actions">
          {blockReason && (
            <span className="host-block-reason" data-host="team-approval-block">
              {blockReason}
            </span>
          )}
          <button
            type="button"
            className="host-secondary"
            data-host="team-inspect-diff"
            disabled={busy || !proposal.diff_complete || !diffSurfaceAvailable}
            onClick={() => onInspectDiff(team)}
          >
            查看变更
          </button>
          <button
            type="button"
            className="host-approve"
            data-host="team-approve-integration"
            disabled={busy || timingLocked || !check.ready || !check.binding || needsScroll}
            onClick={() => check.binding && onApprove(team, check.binding)}
          >
            {busy ? "正在发布…" : "批准发布独立候选分支"}
          </button>
        </div>
      }
    />
  );
}

/**
 * Host-owned update card: only shown when a new version is available/downloading/downloaded,
 * when updating failed, or when active tasks block restart (merged into one unified card).
 */
export function HostUpdateBar({
  state,
  projects = [],
  sessions = [],
  graphs = [],
  teams = [],
  busy,
  onCheck,
  onDownload,
  onInstall,
  onDefer,
}: {
  state: UpdaterState | null;
  projects?: V2Project[];
  sessions?: V2Session[];
  graphs?: GraphSummary[];
  teams?: V2TeamRun[];
  busy: boolean;
  onCheck: () => void;
  onDownload: () => void;
  onInstall: (forceWithActiveTasks: boolean) => void;
  onDefer: () => void;
}) {
  const [forceConfirmed, setForceConfirmed] = useState(false);
  const guardKey = state?.blockedByActiveTasks
    ? state.activeTasks.map((t) => `${t.kind}:${t.id}`).join(",")
    : "";

  useEffect(() => {
    setForceConfirmed(false);
  }, [guardKey]);

  if (!state) return null;

  const hasActiveGuard = Boolean(state.blockedByActiveTasks && state.activeTasks.length > 0);
  const showUpdateCard =
    state.supported &&
    (state.phase === "available" ||
      state.phase === "downloading" ||
      state.phase === "downloaded" ||
      state.phase === "error");

  if (!showUpdateCard && !hasActiveGuard) return null;

  // When active tasks block restart, combine into a single unified card with one primary action
  // requiring explicit confirmation (never two stacked update cards with two primary buttons).
  if (hasActiveGuard) {
    return (
      <HostAlert tone="warn" name="update-active-tasks-guard">
        <div className="host-approval-head">
          <strong tabIndex={-1} data-host="update-status" data-update-phase={state.phase}>
            {state.availableVersion
              ? `新版本 v${state.availableVersion} 已就绪，有 ${state.activeTasks.length} 个任务正在运行`
              : `有 ${state.activeTasks.length} 个任务正在运行，已暂停重启`}
          </strong>
          <span className="host-dim">强制重启会中断下列运行中的任务</span>
        </div>
        <div className="host-task-list" data-host="update-active-task-list">
          {state.activeTasks.map((t) => (
            <span key={`${t.kind}:${t.id}`} className="host-file-pill" data-active-task={t.id}>
              {describeActiveTask(t, sessions, graphs, teams, projects)}
            </span>
          ))}
        </div>
        <label className="host-confirm" data-host="update-force-confirm">
          <input
            type="checkbox"
            checked={forceConfirmed}
            onChange={(e) => setForceConfirmed(e.target.checked)}
          />
          确认中断上述任务并立即重启更新
        </label>
        <div className="host-actions">
          <button className="host-secondary" data-action="update-defer-install" onClick={onDefer}>
            稍后
          </button>
          <button
            className="host-approve"
            data-action="update-force-install"
            disabled={busy || !forceConfirmed}
            onClick={() => onInstall(true)}
          >
            {busy ? "正在重启…" : "中断任务并更新"}
          </button>
        </div>
      </HostAlert>
    );
  }

  const label = (() => {
    switch (state.phase) {
      case "available":
        return `发现新版本 v${state.availableVersion ?? ""}`;
      case "downloading":
        return `正在下载 v${state.availableVersion ?? ""} (${state.progress?.percent ?? 0}%)`;
      case "downloaded":
        return `新版本 v${state.availableVersion ?? ""} 已就绪，重启后生效`;
      case "error":
        return "更新失败";
      default:
        return "";
    }
  })();

  const tone: Tone =
    state.phase === "error"
      ? "error"
      : state.phase === "downloaded"
        ? "ok"
        : "pending";

  return (
    <div className={`host-alert host-${tone} host-update-bar`} data-host="update-bar">
      <strong data-host="update-status" data-update-phase={state.phase}>
        {label}
      </strong>
      {state.phase === "error" && state.error && (
        <details className="host-details">
          <summary>详情</summary>
          <pre className="host-pre">{state.error}</pre>
        </details>
      )}
      <div className="host-actions">
        {state.phase === "error" && (
          <button
            className="host-secondary"
            data-action="update-check"
            disabled={busy}
            onClick={onCheck}
          >
            重试
          </button>
        )}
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
            重启并更新
          </button>
        )}
      </div>
    </div>
  );
}
