import type {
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
};
export const problemLabel = (code: string): string => PROBLEMS[code] ?? code;

const FAILURES: Record<string, string> = {
  ERR_SCAN_OUTDATED: "来源里的对话有增减或顺序改变，需要重新扫描",
  ERR_IMPORT_OUTDATED: "导入期间项目、安全级别或对话刚被改过，请重新检查后再导入",
  ERR_HISTORY_CHANGED: "导入历史已更新，需要从头读取",
  ERR_NOT_FOUND: "来源中已找不到这些对话，请重新扫描",
  ERR_IPC_TIMEOUT: "等待超时，结果未知。重新扫描可看到实际写入的内容",
  ERR_IPC_CLOSED: "与 wovrad 的连接中断，结果未知。重新扫描可看到实际写入的内容",
};
export function importErrorText(err: unknown): string {
  const message = errorText(err);
  const code = Object.keys(FAILURES).find((c) => message.includes(c));
  return code ? `${FAILURES[code]}（${code}）` : message;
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
/** Only what the user said. All others go where the source says they worked. */
export type Wishes = ReadonlyMap<string, Wish>;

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
export function batchesOf(picks: Iterable<PickedSession>, wishes: Wishes, size: number): V2ImportSelection[] {
  const groups = new Map<string, V2ImportSelection>();
  for (const p of picks) {
    const wish = wishInput(wishes.get(p.key));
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
  const out: V2ImportSelection[] = [];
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
  batch: V2ImportSelection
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
      failures: [...report.failures, { source: batch.source, titles, message, attempted }],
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
      const part = await execute([batch]);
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
export function sessionToOpen(receipt: V2ImportReceipt): string | null {
  const by = (action: string) => receipt.sessions.find((s) => s.action === action)?.session_id;
  return by("created") ?? by("updated") ?? by("unchanged") ?? null;
}

/** Whether everything went as wished. Anything else is never called a success. */
export const isClean = (r: ImportReport): boolean =>
  r.failures.length === 0 &&
  r.receipt.skipped_sessions.length === 0 &&
  r.receipt.omitted_skipped_sessions === 0 &&
  r.receipt.conflicting_turns === 0;

// ------------------------------------------------------------------ imported history

const HISTORY_PAGE = 50;
/** Turns shown at first, if there are as many. */
const HISTORY_TAIL = 20;

type ReadTurns = (
  sessionId: string,
  limit?: number,
  cursor?: V2ImportCursor
) => Promise<V2ImportedTurnPage>;

/**
 * The imported part of a conversation. wovrad reads it only forwards, but the end is what the
 * user goes on from. So all pages are passed once, and of each the cursor it begins at is kept,
 * as wovrad gave it. With that a page before those on screen can be read again later.
 */
export interface ImportedHistory {
  sessionId: string;
  revision: number;
  /** Where each page begins; null is the beginning. */
  starts: (V2ImportCursor | null)[];
  /** Pages without a hole between them, up to the last one. */
  pages: V2ImportedTurn[][];
  totalTurns: number;
}

/** Of one page, checked to be of the history that was asked for. */
async function readPage(
  read: ReadTurns,
  sessionId: string,
  at: V2ImportCursor | null
): Promise<V2ImportedTurnPage> {
  const page = await read(sessionId, HISTORY_PAGE, at ?? undefined);
  if (at && page.import_revision !== at.import_revision) {
    throw new Error("ERR_HISTORY_CHANGED: a page of another revision");
  }
  return page;
}

/** Finds the end. Null if nothing was imported, or if nobody wants it any more. */
export async function openHistory(
  read: ReadTurns,
  sessionId: string,
  isWanted: () => boolean = () => true
): Promise<ImportedHistory | null> {
  for (let attempt = 1; ; attempt++) {
    try {
      const starts: (V2ImportCursor | null)[] = [];
      let pages: V2ImportedTurn[][] = [];
      let at: V2ImportCursor | null = null;
      let revision = 0;
      let last = -1;
      let totalTurns = 0;
      do {
        const page: V2ImportedTurnPage = await readPage(read, sessionId, at);
        if (!isWanted()) return null;
        starts.push(at);
        revision = page.import_revision;
        for (const t of page.turns) {
          if (t.ordinal !== last) totalTurns += 1;
          last = t.ordinal;
        }
        pages.push(page.turns);
        // Only what is shown is kept: a history can be larger than the memory for it.
        while (pages.length > 1 && countTurns(pages.slice(1)) >= HISTORY_TAIL) pages = pages.slice(1);
        at = page.next_cursor;
      } while (at);
      return totalTurns === 0 ? null : { sessionId, revision, starts, pages, totalTurns };
    } catch (err) {
      if (!hasCode(err, "ERR_HISTORY_CHANGED") || attempt >= ATTEMPTS) throw err;
    }
  }
}

const countTurns = (pages: V2ImportedTurn[][]): number =>
  new Set(pages.flatMap((p) => p.map((t) => t.ordinal))).size;

export const hasEarlier = (h: ImportedHistory | null): boolean =>
  h !== null && h.pages.length < h.starts.length;

/**
 * Puts the page before the ones on screen in front. If the history has changed, nothing of the
 * old one is kept: it is read from the beginning, and `reset` says so.
 */
export async function openEarlier(
  read: ReadTurns,
  h: ImportedHistory,
  isWanted: () => boolean = () => true
): Promise<{ history: ImportedHistory | null; reset: boolean }> {
  if (!hasEarlier(h)) return { history: h, reset: false };
  try {
    const page = await readPage(read, h.sessionId, h.starts[h.starts.length - h.pages.length - 1]);
    if (page.import_revision !== h.revision) {
      throw new Error("ERR_HISTORY_CHANGED: a page of another revision");
    }
    return { history: { ...h, pages: [page.turns, ...h.pages] }, reset: false };
  } catch (err) {
    if (!hasCode(err, "ERR_HISTORY_CHANGED")) throw err;
    return { history: await openHistory(read, h.sessionId, isWanted), reset: true };
  }
}

/** The turns of all pages, with those that are spread over several put together again. */
export function joinTurns(pages: V2ImportedTurn[][]): V2ImportedTurn[] {
  const out: V2ImportedTurn[] = [];
  for (const t of pages.flat()) {
    const last = out[out.length - 1];
    if (last?.ordinal === t.ordinal && last.block_offset + last.blocks.length === t.block_offset) {
      out[out.length - 1] = {
        ...last,
        blocks: [...last.blocks, ...t.blocks],
        omitted_blocks: t.omitted_blocks,
      };
    } else {
      out.push(t);
    }
  }
  return out;
}

export type ImportedStep = Exclude<V2ImportedBlock, { kind: "user" | "assistant" }>;

export type ImportedPart =
  | { type: "user" | "assistant"; text: string }
  | { type: "steps"; steps: ImportedStep[] };

/** What was said, with everything done in between as one part that can be opened. */
export function partsOf(blocks: V2ImportedBlock[]): { at: number; part: ImportedPart }[] {
  const out: { at: number; part: ImportedPart }[] = [];
  blocks.forEach((b, at) => {
    if (b.kind === "user" || b.kind === "assistant") {
      out.push({ at, part: { type: b.kind, text: b.text } });
      return;
    }
    const last = out[out.length - 1]?.part;
    if (last?.type === "steps") last.steps.push(b);
    else out.push({ at, part: { type: "steps", steps: [b] } });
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
