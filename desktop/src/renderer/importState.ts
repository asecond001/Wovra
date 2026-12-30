import type {
  V2ImportBatch,
  V2ImportCursor,
  V2ImportedBlock,
  V2ImportedTurn,
  V2ImportedTurnPage,
  V2ImportPreviewInput,
  V2ImportPreviewResult,
  V2ImportPreviewSession,
  V2ImportReceipt,
  V2ImportScanInput,
  V2ImportScanProject,
  V2ImportScanResult,
  V2ImportScanSession,
  V2ImportScanSource,
  V2ImportSelection,
  V2ImportSkipped,
  V2ImportSourceApp,
  V2ImportWish,
  V2SubscriptionMode,
  V2WorkspaceSensitivity,
  WovraBridge,
} from "../shared/types";
import { errorText } from "./errors";

/** Everything the import wizard and the imported part of a conversation decide, without a page. */

export const IMPORT_SOURCES: { id: V2ImportSourceApp; label: string; usual: string }[] = [
  { id: "claude_code", label: "Claude Code", usual: "~/.claude" },
  { id: "codex", label: "Codex", usual: "~/.codex" },
  { id: "lody", label: "Lody", usual: "Lody 应用数据、~/.lody" },
  { id: "cindy", label: "Cindy", usual: "Cindy 应用数据" },
];

/** The name of a source, or null if a conversation was not imported from one. */
export const importSourceLabel = (app: string | null | undefined): string | null =>
  app ? (IMPORT_SOURCES.find((s) => s.id === app)?.label ?? app) : null;

export const hasCode = (err: unknown, code: string): boolean => errorText(err).includes(code);

const PROBLEMS: Record<string, string> = {
  needs_project: "需要指定目标项目",
  project_conflict: "归属冲突",
  unsafe_path: "目录名疑似含凭据",
  not_found: "来源中已找不到",
  import_outdated: "预览后有变化",
  not_checked: "没有检查归属",
};
export const problemLabel = (code: string): string => PROBLEMS[code] ?? code;

const HINTS: Record<string, string> = {
  needs_project: "来源没有说明它在哪个目录工作，或这台电脑上没有那个目录。请指定目标项目或目录。",
  project_conflict: "它会和安全级别更严的项目共用文件，或它已经在另一个项目里。请确认它属于哪个项目。",
  unsafe_path: "它的目录名里像是有凭据，不能保存。请另外指定目标项目或目录。",
  not_found: "来源里没有这个对话了，或没能完整读到它。请重新扫描。",
  import_outdated: "来源内容、目标项目或安全级别和预览时不同，没有写入。请重新核对后再导入。",
};
/** What to do about it. The reason wovrad gives says more, with the names of files in it. */
export const problemHint = (code: string): string | null => HINTS[code] ?? null;

const FAILURES: Record<string, string> = {
  ERR_SCAN_OUTDATED: "来源里的对话有增减或顺序改变，需要重新扫描",
  ERR_IMPORT_OUTDATED: "导入期间项目、安全级别或对话刚被改过，请重新检查后再导入",
  ERR_HISTORY_CHANGED: "导入历史已更新，需要从头读取",
  ERR_ROLE_MODE_FORBIDDEN: "这台电脑是另一台 Home 的副本，不能在这里导入。请在 Home 上导入",
  ERR_NOT_FOUND: "来源中已找不到这些对话，请重新扫描",
  ERR_IPC_TIMEOUT: "等待超时，结果未知。重新扫描可看到实际写入的内容",
  ERR_IPC_CLOSED: "与 wovrad 的连接中断，结果未知。重新扫描可看到实际写入的内容",
};
export function importErrorText(err: unknown): string {
  const message = errorText(err);
  const code = Object.keys(FAILURES).find((c) => message.includes(c));
  return code ? `${FAILURES[code]}（${code}）` : message;
}

/** What the security level of a target means for the user, or null at the usual one. */
export function levelLabel(p: {
  sensitivity: V2WorkspaceSensitivity;
  subscription_mode: V2SubscriptionMode;
}): string | null {
  if (p.sensitivity === "high_sensitivity") return "高敏 · 严格审批";
  return p.subscription_mode === "strict_per_task" ? "严格审批" : null;
}

/** A path in two parts: when there is no room, the first is shortened and the end stays. */
export function splitPath(path: string): { head: string; tail: string } {
  const at = [...path.matchAll(/[\\/](?=[^\\/])/g)].map((m) => m.index);
  const cut = at[at.length - 1] ?? 0;
  return { head: path.slice(0, cut), tail: path.slice(cut) };
}

// ------------------------------------------------------------------ scan

/** Places the user chose instead of the usual ones. */
export type SourcePaths = Partial<Record<V2ImportSourceApp, string>>;

export interface ScanView {
  sources: V2ImportScanSource[];
  snapshot: string;
  /** Where the next page begins; null once everything is listed. */
  nextOffset: number | null;
  /** The sources have changed since: this can still be looked at, but not be continued. */
  outdated: boolean;
}

/** The first page, or the one after `after`, counted in the very list `after` is from. */
export function scanInput(paths: SourcePaths, after: ScanView | null = null): V2ImportScanInput {
  return {
    sources: IMPORT_SOURCES.map(({ id }) => {
      const path = paths[id];
      return path === undefined ? { source: id } : { source: id, path };
    }),
    ...(after && after.nextOffset !== null
      ? { offset: after.nextOffset, snapshot: after.snapshot }
      : {}),
  };
}

const sameProject = (a: V2ImportScanProject, b: V2ImportScanProject): boolean =>
  a.project_path === b.project_path && a.name === b.name;

/** A page may begin in the middle of a project, whose sessions then belong together. */
export function mergeScan(prev: ScanView | null, page: V2ImportScanResult): ScanView {
  const sources = page.sources.map((next) => {
    const known = prev?.sources.find((s) => s.source_app === next.source_app);
    if (!known) return next;
    const projects = known.projects.map((p) => ({ ...p }));
    for (const p of next.projects) {
      const at = projects.findIndex((q) => sameProject(p, q));
      if (at < 0) {
        projects.push(p);
        continue;
      }
      const have = new Set(projects[at].sessions.map((s) => s.idempotency_key));
      projects[at] = {
        ...p,
        sessions: [
          ...projects[at].sessions,
          ...p.sessions.filter((s) => !have.has(s.idempotency_key)),
        ],
      };
    }
    return { ...next, projects };
  });
  return {
    sources,
    snapshot: page.snapshot,
    nextOffset: page.has_more ? page.next_offset : null,
    outdated: false,
  };
}

/** Reads one more page. A list that has changed is never continued, only marked. */
export async function readScan(
  scan: WovraBridge["v2ImportScan"],
  paths: SourcePaths,
  after: ScanView | null
): Promise<ScanView> {
  try {
    return mergeScan(after, await scan(scanInput(paths, after)));
  } catch (err) {
    if (after && hasCode(err, "ERR_SCAN_OUTDATED")) return { ...after, outdated: true };
    throw err;
  }
}

export const listedSessions = (view: ScanView | null): number =>
  (view?.sources ?? []).reduce(
    (n, s) => n + s.projects.reduce((m, p) => m + p.sessions.length, 0),
    0
  );

export type StatusFilter = "all" | "new" | "has_updates" | "imported";
export interface ScanFilter {
  source: V2ImportSourceApp | null;
  status: StatusFilter;
  query: string;
}

export interface ScanGroup {
  id: string;
  source: V2ImportSourceApp;
  name: string;
  path: string | null;
  sessions: V2ImportScanSession[];
}

/** The projects with the sessions that match. A project that matches by name shows all of its. */
export function filterScan(view: ScanView | null, filter: ScanFilter): ScanGroup[] {
  const words = filter.query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const out: ScanGroup[] = [];
  for (const src of view?.sources ?? []) {
    if (filter.source !== null && src.source_app !== filter.source) continue;
    for (const p of src.projects) {
      const about = `${p.name} ${p.project_path ?? ""}`.toLowerCase();
      const sessions = p.sessions.filter((s) => {
        if (filter.status !== "all" && s.import_state.status !== filter.status) return false;
        const all = `${about} ${s.title} ${s.branch ?? ""} ${s.origin_model ?? ""}`.toLowerCase();
        return words.every((w) => all.includes(w));
      });
      if (sessions.length === 0) continue;
      out.push({
        id: JSON.stringify([src.source_app, p.project_path, p.name]),
        source: src.source_app,
        name: p.name,
        path: p.project_path,
        sessions,
      });
    }
  }
  return out;
}

// ------------------------------------------------------------------ selection

/** A chosen session, with all that is needed to ask for it again. */
export interface PickedSession {
  key: string;
  source: V2ImportSourceApp;
  path?: string;
  title: string;
  projectPath: string | null;
  projectName: string;
  turns: number;
}
export type Picks = ReadonlyMap<string, PickedSession>;

export const pickOf = (g: ScanGroup, s: V2ImportScanSession, paths: SourcePaths): PickedSession => ({
  key: s.idempotency_key,
  source: g.source,
  ...(paths[g.source] === undefined ? {} : { path: paths[g.source] }),
  title: s.title,
  projectPath: g.path,
  projectName: g.name,
  turns: s.turn_count,
});

export function setPicked(picks: Picks, items: PickedSession[], on: boolean): Picks {
  const next = new Map(picks);
  for (const p of items) {
    if (on) next.set(p.key, p);
    else next.delete(p.key);
  }
  return next;
}

/** Nothing of a source that is now read elsewhere stays: neither its sessions nor what was said of them. */
export function withoutSource(
  picks: Picks,
  wishes: Wishes,
  app: V2ImportSourceApp
): { picks: Picks; wishes: Wishes } {
  const gone = [...picks.values()].filter((p) => p.source === app);
  const rest = setPicked(picks, gone, false);
  return { picks: rest, wishes: wishesOf(rest, wishes) };
}

/** Takes sessions back out, and all that was said of them: choosing one again begins anew. */
export function unpick(
  picks: Picks,
  wishes: Wishes,
  items: PickedSession[]
): { picks: Picks; wishes: Wishes } {
  const rest = setPicked(picks, items, false);
  return { picks: rest, wishes: wishesOf(rest, wishes) };
}

/** What still counts of what was said: of what is chosen, and works where it did then. */
const wishesOf = (picks: Picks, wishes: Wishes): Wishes =>
  new Map([...wishes].filter(([key]) => wishOf(picks.get(key), wishes) !== undefined));

/**
 * Takes over what a new scan says of the chosen sessions. One that is of another directory now
 * stays chosen, but what the user said about where it goes was about the one before: it is named
 * in `reset` and has to be decided again.
 */
export function refreshPicks(
  picks: Picks,
  wishes: Wishes,
  view: ScanView,
  paths: SourcePaths
): { picks: Picks; wishes: Wishes; reset: string[] } {
  const next = new Map(picks);
  for (const g of filterScan(view, { source: null, status: "all", query: "" })) {
    for (const s of g.sessions) {
      if (picks.has(s.idempotency_key)) next.set(s.idempotency_key, pickOf(g, s, paths));
    }
  }
  const said = wishesOf(next, wishes);
  return { picks: next, wishes: said, reset: [...wishes.keys()].filter((k) => next.has(k) && !said.has(k)) };
}

/** Where a session comes from. What the user says of where it goes is about just this. */
type Origin = Pick<PickedSession, "source" | "path" | "projectPath" | "projectName">;
const sameOrigin = (a: Origin, b: Origin): boolean =>
  a.source === b.source &&
  a.path === b.path &&
  a.projectPath === b.projectPath &&
  a.projectName === b.projectName;

export type Tri = "none" | "some" | "all";
export function triOf(keys: string[], has: (key: string) => boolean): Tri {
  const on = keys.filter(has).length;
  return on === 0 ? "none" : on === keys.length ? "all" : "some";
}

// ------------------------------------------------------------------ where sessions go

export type Wish =
  | { kind: "keep" }
  | { kind: "project"; projectId: string }
  | { kind: "dir"; path: string };
/**
 * Only what the user said, with what it was said of. All others go where the source says they
 * worked. Read it with `wishOf` only: of a session that works elsewhere now nothing was said.
 */
export type Wishes = ReadonlyMap<string, { wish: Wish; of: Origin }>;

export function wishOf(pick: PickedSession | undefined, wishes: Wishes): Wish | undefined {
  const said = pick && wishes.get(pick.key);
  return said && sameOrigin(said.of, pick) ? said.wish : undefined;
}

/** The user says where these go, or takes it back. */
export function withWish(picks: Picks, wishes: Wishes, keys: string[], wish: Wish | null): Wishes {
  const next = new Map(wishes);
  for (const key of keys) {
    const of = picks.get(key);
    if (wish && of) next.set(key, { wish, of });
    else next.delete(key);
  }
  return next;
}

/**
 * Before sessions are looked at once more because something is not as it was: that they stay in
 * the project they are in was agreed to as things were, and is asked again if it matters still.
 */
export const withoutConsent = (wishes: Wishes, keys: string[]): Wishes =>
  new Map([...wishes].filter(([key, { wish }]) => wish.kind !== "keep" || !keys.includes(key)));

export function wishInput(wish: Wish | undefined): V2ImportWish {
  switch (wish?.kind) {
    case "keep":
      return { keep_project: true };
    case "project":
      return { project_id: wish.projectId };
    case "dir":
      return { project_dir: wish.path };
    default:
      return {};
  }
}

/** Sessions that can be asked for together: of one source, at one place, with one wish. */
export function batchesOf(picks: Iterable<PickedSession>, wishes: Wishes, size: number): V2ImportBatch[] {
  const groups = new Map<string, V2ImportBatch>();
  for (const p of picks) {
    const wish = wishInput(wishOf(p, wishes));
    const id = JSON.stringify([p.source, p.path ?? null, wish]);
    let group = groups.get(id);
    if (!group) {
      group = {
        source: p.source,
        ...(p.path === undefined ? {} : { path: p.path }),
        ...wish,
        idempotency_keys: [],
      };
      groups.set(id, group);
    }
    group.idempotency_keys.push(p.key);
  }
  const out: V2ImportBatch[] = [];
  for (const g of groups.values()) {
    for (let at = 0; at < g.idempotency_keys.length; at += size) {
      out.push({ ...g, idempotency_keys: g.idempotency_keys.slice(at, at + size) });
    }
  }
  return out;
}

/** What wovrad said about one chosen session. `found` is null if the source has it no more. */
export interface Checked {
  found: V2ImportPreviewSession | null;
  problem: { code: string; reason: string } | null;
}
export type CheckedAll = ReadonlyMap<string, Checked>;

const CHECK_BATCH = 20;
const ATTEMPTS = 3;

async function checkBatch(
  preview: (input: V2ImportPreviewInput) => Promise<V2ImportPreviewResult>,
  batch: V2ImportBatch
): Promise<Map<string, Checked>> {
  for (let attempt = 1; ; attempt++) {
    const out = new Map<string, Checked>();
    let next: { offset: number; snapshot: string } | null = null;
    try {
      do {
        const page: V2ImportPreviewResult = await preview({
          ...batch,
          ...(next ?? {}),
          limit: CHECK_BATCH,
          sample_turns: 1,
        });
        for (const s of page.sessions) {
          // What it says is read when it is looked at.
          out.set(s.session.idempotency_key, {
            found: { ...s, sample_turns: [] },
            problem: s.target_problem,
          });
        }
        next =
          page.has_more && page.next_offset !== null
            ? { offset: page.next_offset, snapshot: page.snapshot }
            : null;
      } while (next);
    } catch (err) {
      if (hasCode(err, "ERR_SCAN_OUTDATED") && attempt < ATTEMPTS) continue;
      if (!hasCode(err, "ERR_NOT_FOUND")) throw err;
    }
    for (const key of batch.idempotency_keys) {
      if (!out.has(key)) {
        out.set(key, {
          found: null,
          problem: { code: "not_found", reason: "来源里没有这个对话了，或没能完整读到它" },
        });
      }
    }
    return out;
  }
}

/**
 * Checks what is chosen, and again without the wish those of which the source says now that they
 * work elsewhere. `now` is what is chosen at that time; `take` gets everything a part changes at
 * once, so that nothing is left half done if the next part fails. It returns false to stop.
 */
export async function checkAndTakeOver(
  preview: (input: V2ImportPreviewInput) => Promise<V2ImportPreviewResult>,
  of: PickedSession[],
  at: Wishes,
  now: () => { picks: Picks; wishes: Wishes } | null,
  take: (next: { picks: Picks; wishes: Wishes; known: CheckedAll; again: string[] }) => void
): Promise<void> {
  let todo = of;
  let said = at;
  while (todo.length > 0) {
    const again: PickedSession[] = [];
    let isStopped = false;
    await checkTargets(preview, todo, said, (part) => {
      const chosen = now();
      if (!chosen) {
        isStopped = true;
        return false;
      }
      const next = takeOver(chosen.picks, chosen.wishes, part);
      for (const key of next.again) again.push(next.picks.get(key)!);
      // One that was taken out meanwhile is not known to be anywhere.
      const known = new Map([...part].filter(([k]) => next.picks.has(k) && !next.again.includes(k)));
      take({ ...next, known });
      return true;
    });
    if (isStopped) return;
    said = new Map([...said].filter(([key]) => !again.some((p) => p.key === key)));
    todo = again;
  }
}

/** Asks where every chosen session would go. `onPart` returns false to stop. */
export async function checkTargets(
  preview: (input: V2ImportPreviewInput) => Promise<V2ImportPreviewResult>,
  picks: Iterable<PickedSession>,
  wishes: Wishes,
  onPart: (part: Map<string, Checked>) => boolean
): Promise<void> {
  for (const batch of batchesOf(picks, wishes, CHECK_BATCH)) {
    if (!onPart(await checkBatch(preview, batch))) return;
  }
}

/** The session as the preview has just read it, with all that decides where it goes. */
const pickFrom = (old: PickedSession, found: V2ImportPreviewSession): PickedSession => ({
  ...old,
  title: found.session.title,
  turns: found.session.turn_count,
  projectPath: found.project_path,
  projectName: found.project_name,
});

/**
 * What a check has found out about the sessions themselves. Those in `again` worked somewhere
 * else when the user said where they go: that is taken back, and they are to be checked anew.
 * Sessions that are not chosen any more are not brought back.
 */
export function takeOver(
  picks: Picks,
  wishes: Wishes,
  part: CheckedAll
): { picks: Picks; wishes: Wishes; again: string[] } {
  const next = new Map(picks);
  for (const [key, { found }] of part) {
    const old = picks.get(key);
    if (old && found) next.set(key, pickFrom(old, found));
  }
  const said = wishesOf(next, wishes);
  return { picks: next, wishes: said, again: [...part.keys()].filter((k) => wishes.has(k) && next.has(k) && !said.has(k)) };
}

/** Whether what is shown of a session is of the very state that was checked. */
export const isSameState = (checked: Checked | undefined, sample: V2ImportPreviewSession): boolean =>
  !checked?.found ||
  (checked.found.source_version === sample.source_version && checked.found.binding === sample.binding);

/** The source has moved on since it was checked: it cannot be imported until it is looked at again. */
export const outdatedCheck = (c: Checked): Checked => ({
  ...c,
  problem: { code: "import_outdated", reason: "ERR_IMPORT_OUTDATED" },
});

/** Splits what was chosen into what can be imported and what the user has to decide about. */
export function readiness(
  picks: Picks,
  checked: CheckedAll
): { ready: PickedSession[]; blocked: PickedSession[]; unchecked: PickedSession[] } {
  const out = { ready: [] as PickedSession[], blocked: [] as PickedSession[], unchecked: [] as PickedSession[] };
  for (const p of picks.values()) {
    const c = checked.get(p.key);
    (c === undefined ? out.unchecked : c.problem ? out.blocked : out.ready).push(p);
  }
  return out;
}

// ------------------------------------------------------------------ import

export interface ImportFailure {
  source: V2ImportSourceApp;
  keys: string[];
  titles: string[];
  message: string;
  /** False if nothing was sent for these. Otherwise some of them may have been written. */
  attempted: boolean;
}

export interface ImportReport {
  receipt: V2ImportReceipt;
  failures: ImportFailure[];
  /** Sessions that went to another project than the preview had named. */
  moved: string[];
  done: number;
  total: number;
  stopped: boolean;
}

const EMPTY_RECEIPT: V2ImportReceipt = {
  created_projects: 0,
  reused_projects: 0,
  created_sessions: 0,
  updated_sessions: 0,
  appended_turns: 0,
  extended_turns: 0,
  conflicting_turns: 0,
  skipped_turns: 0,
  redacted_secrets: 0,
  projects: [],
  sessions: [],
  omitted_sessions: 0,
  skipped_sessions: [],
  omitted_skipped_sessions: 0,
  warnings: [],
};

/** Adds up what two parts of an import did. A project made by the first is not a reused one. */
export function mergeReceipts(a: V2ImportReceipt, b: V2ImportReceipt): V2ImportReceipt {
  const projects = new Map(a.projects.map((p) => [p.project_id, p]));
  let [created, reused] = [a.created_projects + b.created_projects, a.reused_projects + b.reused_projects];
  for (const p of b.projects) {
    if (projects.has(p.project_id)) {
      if (p.created) created -= 1;
      else reused -= 1;
    } else projects.set(p.project_id, p);
  }
  return {
    created_projects: created,
    reused_projects: reused,
    created_sessions: a.created_sessions + b.created_sessions,
    updated_sessions: a.updated_sessions + b.updated_sessions,
    appended_turns: a.appended_turns + b.appended_turns,
    extended_turns: a.extended_turns + b.extended_turns,
    conflicting_turns: a.conflicting_turns + b.conflicting_turns,
    skipped_turns: a.skipped_turns + b.skipped_turns,
    redacted_secrets: a.redacted_secrets + b.redacted_secrets,
    projects: [...projects.values()],
    sessions: [...a.sessions, ...b.sessions],
    omitted_sessions: a.omitted_sessions + b.omitted_sessions,
    skipped_sessions: [...a.skipped_sessions, ...b.skipped_sessions],
    omitted_skipped_sessions: a.omitted_skipped_sessions + b.omitted_skipped_sessions,
    warnings: [...new Set([...a.warnings, ...b.warnings])],
  };
}

const IMPORT_BATCH = 20;
/** After these nothing more is sent: whether anything arrives is not known. */
const LOST = ["ERR_IPC_TIMEOUT", "ERR_IPC_CLOSED"];

/**
 * Imports what is ready, part by part. Those that go nowhere yet are not sent, since they were
 * shown as left out, and are named in the report. A part that fails does not hide the others.
 */
export async function runImport(
  execute: (selections: V2ImportSelection[]) => Promise<V2ImportReceipt>,
  picks: Picks,
  wishes: Wishes,
  checked: CheckedAll,
  onProgress: (report: ImportReport) => void,
  isStopped: () => boolean = () => false
): Promise<ImportReport> {
  const { ready, blocked, unchecked } = readiness(picks, checked);
  const left: V2ImportSkipped[] = [...blocked, ...unchecked].map((p) => ({
    source: p.source,
    idempotency_key: p.key,
    title: p.title,
    ...(checked.get(p.key)?.problem ?? { code: "not_checked", reason: "还没有检查归属" }),
  }));
  let report: ImportReport = {
    receipt: { ...EMPTY_RECEIPT, skipped_sessions: left },
    failures: [],
    moved: [],
    done: 0,
    total: ready.length,
    stopped: false,
  };
  onProgress(report);
  const expected = new Map(
    ready.flatMap((p) => {
      const s = checked.get(p.key)?.found;
      return s?.target?.project_id
        ? [[JSON.stringify([p.source, s.session.external_id]), s.target.project_id]]
        : [];
    })
  );
  let lost = false;
  for (const batch of batchesOf(ready, wishes, IMPORT_BATCH)) {
    const titles = batch.idempotency_keys.map((k) => picks.get(k)?.title ?? k);
    const fail = (message: string, attempted: boolean) => ({
      failures: [
        ...report.failures,
        { source: batch.source, keys: batch.idempotency_keys, titles, message, attempted },
      ],
    });
    if (lost || isStopped()) {
      report = {
        ...report,
        ...fail(lost ? "连接中断，没有发送" : "你停止了导入，没有发送", false),
        stopped: true,
      };
      continue;
    }
    try {
      const bindings = Object.fromEntries(
        batch.idempotency_keys.map((k) => [k, checked.get(k)?.found?.binding ?? ""])
      );
      const part = await execute([{ ...batch, bindings }]);
      const moved = part.sessions
        .filter((s) => {
          const want = expected.get(JSON.stringify([s.source, s.external_id]));
          return want !== undefined && want !== s.project_id;
        })
        .map((s) => s.session_id);
      report = {
        ...report,
        receipt: mergeReceipts(report.receipt, part),
        moved: [...report.moved, ...moved],
      };
    } catch (err) {
      lost = LOST.some((c) => hasCode(err, c));
      report = { ...report, ...fail(importErrorText(err), true) };
    }
    report = { ...report, done: report.done + batch.idempotency_keys.length };
    onProgress(report);
  }
  onProgress(report);
  return report;
}

/** The conversation to open after an import: a new one, else one that has more now. */
export function sessionToOpen(
  receipt: V2ImportReceipt
): { sessionId: string; projectId: string } | null {
  const by = (action: string) => {
    const s = receipt.sessions.find((s) => s.action === action);
    return s && { sessionId: s.session_id, projectId: s.project_id };
  };
  return by("created") ?? by("updated") ?? by("unchanged") ?? null;
}

/**
 * How an import ended. `unknown` if a part of it was sent and no receipt came back: some of it
 * may be there. Anything but `clean` is never called a success.
 */
export type Outcome = "clean" | "partial" | "unknown" | "nothing";
export function outcomeOf(r: ImportReport): Outcome {
  if (r.failures.some((f) => f.attempted)) return "unknown";
  if (isClean(r)) return "clean";
  return r.receipt.sessions.length + r.receipt.omitted_sessions > 0 ? "partial" : "nothing";
}

/** Whether everything went as wished. */
export const isClean = (r: ImportReport): boolean =>
  r.failures.length === 0 &&
  r.moved.length === 0 &&
  r.receipt.skipped_sessions.length === 0 &&
  r.receipt.omitted_skipped_sessions === 0 &&
  r.receipt.conflicting_turns === 0;

/** Sessions of a report that can be looked at once more and imported then. */
export function toRecheck(r: ImportReport, picks: Picks): PickedSession[] {
  const keys = new Set([
    ...r.failures.flatMap((f) => f.keys),
    ...r.receipt.skipped_sessions.flatMap((s) => s.idempotency_key ?? []),
  ]);
  return [...picks.values()].filter((p) => keys.has(p.key));
}

// ------------------------------------------------------------------ imported history

/** Turns asked for at once. wovrad sends fewer if they are long, but always some. */
const HISTORY_PAGE = 30;

type ReadTurns = (
  sessionId: string,
  limit?: number,
  cursor?: V2ImportCursor
) => Promise<V2ImportedTurnPage>;

/**
 * The imported part of a conversation, from its end backwards: the end is what the user goes on
 * from. Only what was asked for is read and kept, however long the conversation is.
 */
export interface ImportedHistory {
  sessionId: string;
  revision: number;
  /** Pages without a hole between them, up to the last one. */
  pages: V2ImportedTurn[][];
  /** Where the page before these ends, as wovrad gave it; null at the beginning. */
  previous: V2ImportCursor | null;
  totalTurns: number;
}

export const hasEarlier = (h: ImportedHistory | null): boolean => h !== null && h.previous !== null;

/**
 * One page, checked to be of this conversation, of this state of it, and to end right where it
 * was asked to. Nothing else may be put together with what is on screen.
 */
async function readPage(
  read: ReadTurns,
  sessionId: string,
  at: V2ImportCursor | null
): Promise<V2ImportedTurnPage> {
  const page = await read(sessionId, HISTORY_PAGE, at ?? undefined);
  const { turns, previous_cursor: previous, import_revision: revision } = page;
  if (page.session_id !== sessionId) {
    throw new Error("ERR_HISTORY_MISMATCH: a page of another conversation");
  }
  if ((at && revision !== at.import_revision) || (previous && previous.import_revision !== revision)) {
    throw new Error("ERR_HISTORY_CHANGED: a page of another revision");
  }
  const [first, last] = [turns[0], turns[turns.length - 1]];
  const end = last && last.block_offset + last.blocks.length;
  const meets =
    !at || !last
      ? !at
      : at.before_block > 0
        ? last.ordinal === at.before_ordinal && end === at.before_block
        : last.ordinal < at.before_ordinal && last.omitted_blocks === 0;
  const goesOn =
    !previous ||
    (first !== undefined &&
      previous.before_ordinal === first.ordinal &&
      previous.before_block === first.block_offset);
  if (!meets || !goesOn) throw new Error("ERR_HISTORY_MISMATCH: a page from another place");
  return page;
}

export interface HistoryState {
  sessionId: string | null;
  history: ImportedHistory | null;
  loading: boolean;
  error: string | null;
}
const NO_HISTORY: HistoryState = { sessionId: null, history: null, loading: false, error: null };
const HISTORY_UPDATED = "导入历史已更新，已从头重新读取";

/**
 * Reads the imported part of the conversation on screen. As soon as it is known that there is
 * another state of it, nothing of the old one is left, whether or not the new one can be read.
 * Every read belongs to one number, and what comes back for an older one is dropped.
 */
export class HistoryReader {
  private state = NO_HISTORY;
  private reads = 0;

  constructor(
    private readonly read: ReadTurns,
    private readonly onState: (state: HistoryState) => void,
    private readonly onNotice: (text: string) => void
  ) {}

  /** The end of a conversation, or of none. `notice` is said once it is there. */
  async open(sessionId: string | null, notice?: string): Promise<void> {
    const read = ++this.reads;
    if (sessionId === null) return this.set(NO_HISTORY);
    this.set({ sessionId, history: null, loading: true, error: null });
    for (let attempt = 1; ; attempt++) {
      try {
        const page = await readPage(this.read, sessionId, null);
        if (read !== this.reads) return;
        const history: ImportedHistory = {
          sessionId,
          revision: page.import_revision,
          pages: [page.turns],
          previous: page.previous_cursor,
          totalTurns: page.total_turns,
        };
        this.set({ sessionId, history, loading: false, error: null });
        if (notice) this.onNotice(notice);
        return;
      } catch (err) {
        if (read !== this.reads) return;
        if (hasCode(err, "ERR_HISTORY_CHANGED") && attempt < ATTEMPTS) continue;
        this.set({ sessionId, history: null, loading: false, error: importErrorText(err) });
        return;
      }
    }
  }

  /** Puts the page before the ones on screen in front of them. */
  async earlier(): Promise<void> {
    const { sessionId, history, loading } = this.state;
    if (!history?.previous || loading) return;
    const read = ++this.reads;
    this.set({ ...this.state, loading: true });
    try {
      const page = await readPage(this.read, history.sessionId, history.previous);
      if (read !== this.reads) return;
      this.set({
        sessionId,
        history: { ...history, pages: [page.turns, ...history.pages], previous: page.previous_cursor },
        loading: false,
        error: null,
      });
    } catch (err) {
      if (read !== this.reads) return;
      if (hasCode(err, "ERR_HISTORY_CHANGED")) return this.open(sessionId, HISTORY_UPDATED);
      this.set({ ...this.state, loading: false });
      this.onNotice(`读取更早的导入历史失败: ${importErrorText(err)}`);
    }
  }

  /** More was imported to these conversations: what is on screen may be an old state. */
  changed(sessionIds: string[]): void {
    const { sessionId } = this.state;
    if (sessionId !== null && sessionIds.includes(sessionId)) void this.open(sessionId, HISTORY_UPDATED);
  }

  retry(): void {
    void this.open(this.state.sessionId);
  }

  private set(state: HistoryState): void {
    this.state = state;
    this.onState(state);
  }
}

/** The turns of all pages, with those that are spread over several put together again. */
export function joinTurns(pages: V2ImportedTurn[][]): V2ImportedTurn[] {
  const out: V2ImportedTurn[] = [];
  for (const t of pages.flat()) {
    const last = out[out.length - 1];
    if (last?.ordinal === t.ordinal && last.block_offset + last.blocks.length === t.block_offset) {
      // Its own list, made below: a turn of very many pages is not copied for each of them.
      for (const b of t.blocks) last.blocks.push(b);
      last.omitted_blocks = t.omitted_blocks;
    } else {
      out.push({ ...t, blocks: [...t.blocks] });
    }
  }
  return out;
}

export type ImportedStep = Exclude<V2ImportedBlock, { kind: "user" | "assistant" }>;

export type ImportedPart =
  | { type: "user" | "assistant"; text: string }
  | { type: "steps"; steps: ImportedStep[] };

/**
 * What was said, with everything done in between as one part that can be opened. `at` is where a
 * part ends: that stays the same when blocks before it are added.
 */
export function partsOf(blocks: V2ImportedBlock[]): { at: number; part: ImportedPart }[] {
  const out: { at: number; part: ImportedPart }[] = [];
  blocks.forEach((b, at) => {
    if (b.kind === "user" || b.kind === "assistant") {
      out.push({ at, part: { type: b.kind, text: b.text } });
      return;
    }
    const last = out[out.length - 1];
    if (last?.part.type === "steps") {
      last.part.steps.push(b);
      last.at = at;
    } else out.push({ at, part: { type: "steps", steps: [b] } });
  });
  return out;
}

export interface ImportedRow {
  kind: "imported";
  key: string;
  turn: { ordinal: number; model: string | null; created_at_ms: number | null };
  part: ImportedPart;
}

export function importedRows(h: ImportedHistory | null): ImportedRow[] {
  if (!h) return [];
  return joinTurns(h.pages).flatMap(({ blocks, ...turn }) =>
    partsOf(blocks).map(({ at, part }) => ({
      kind: "imported" as const,
      key: `imported:${h.revision}:${turn.ordinal}:${turn.block_offset + at}`,
      turn: { ordinal: turn.ordinal, model: turn.model, created_at_ms: turn.created_at_ms },
      part,
    }))
  );
}

/** "3 次思考 · 5 次工具调用 · 2 处文件变更" */
export function stepsSummary(steps: ImportedStep[]): string {
  const count = (kind: ImportedStep["kind"]) => steps.filter((s) => s.kind === kind).length;
  return [
    [count("thinking"), "段思考摘要"],
    [count("tool_call_summary"), "次工具调用"],
    [count("diff_summary"), "处文件变更"],
  ]
    .filter(([n]) => (n as number) > 0)
    .map(([n, what]) => `${n} ${what}`)
    .join(" · ");
}

/** Cut where a character ends. Very long texts are shown whole only when asked for. */
export function clipText(text: string, max: number): { text: string; cut: number } {
  if (text.length <= max) return { text, cut: 0 };
  const code = text.charCodeAt(max - 1);
  const end = code >= 0xd800 && code <= 0xdbff ? max - 1 : max;
  return { text: text.slice(0, end), cut: text.length - end };
}
