import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  v2ImportCursor,
  v2ImportPreview,
  v2ImportScan,
  v2ImportSelections,
  v2ListPage,
  v2SessionIds,
} from "../src/main/validate";
import { ImportedPartView, ImportedRowView } from "../src/renderer/ImportedHistory";
import {
  batchesOf,
  checkTargets,
  clipText,
  filterScan,
  hasEarlier,
  importedRows,
  importErrorText,
  importSourceLabel,
  isClean,
  joinTurns,
  listedSessions,
  mergeReceipts,
  HistoryReader,
  isSameState,
  levelLabel,
  outcomeOf,
  outdatedCheck,
  partsOf,
  problemHint,
  refreshPicks,
  splitPath,
  takeOver,
  checkAndTakeOver,
  toRecheck,
  unpick,
  wishOf,
  withoutConsent,
  withWish,
  withoutSource,
  readiness,
  readScan,
  runImport,
  scanInput,
  sessionToOpen,
  setPicked,
  stepsSummary,
  triOf,
  type Checked,
  type HistoryState,
  type ImportReport,
  type PickedSession,
  type Wish,
  type Wishes,
} from "../src/renderer/importState";
import { computeVirtualWindow, rowOffsetOf, scrollAnchorOf } from "../src/renderer/virtualList";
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
  V2ImportScanResult,
  V2ImportSelection,
} from "../src/shared/types";

const key = (n: number) => n.toString(16).padStart(64, "0");
const SNAPSHOT = "a".repeat(32);
/** As it reaches the page: Electron and wovrad each put something in front of the code. */
const failure = (code: string) =>
  new Error(`Error invoking remote method 'x': LocalIpcError: ERR_VERSION_CONFLICT: ${code}: why`);

const scanPage = (
  sessions: [project: string, n: number][],
  next: number | null,
  snapshot = SNAPSHOT
): V2ImportScanResult => {
  const names = [...new Set(sessions.map((s) => s[0]))];
  return {
    has_more: next !== null,
    next_offset: next,
    snapshot,
    sources: (["claude_code", "codex", "lody", "cindy"] as const).map((source_app) => ({
      source_app,
      path: null,
      roots: [],
      detected: source_app === "codex",
      session_count: source_app === "codex" ? 5 : 0,
      redacted_secrets: 0,
      field_mapping: {},
      warnings: [],
      projects:
        source_app !== "codex"
          ? []
          : names.map((name) => ({
              project_path: `/work/${name}`,
              name,
              session_count: 9,
              first_activity_ms: 1,
              last_activity_ms: 2,
              estimated_bytes: 3,
              sessions: sessions
                .filter((s) => s[0] === name)
                .map(([, n]) => ({
                  external_id: `ext-${n}`,
                  idempotency_key: key(n),
                  title: `Session ${n}`,
                  created_at_ms: n,
                  updated_at_ms: n,
                  origin_harness: "codex",
                  origin_model: null,
                  branch: n === 3 ? "feature/login" : null,
                  turn_count: 1,
                  estimated_bytes: 1,
                  redacted_secrets: 0,
                  warnings: [],
                  import_state: { status: n === 2 ? "imported" : "new", new_turns: 0 },
                })),
            })),
    })),
  };
};

/** Said of these sessions as they are. */
const wished = (...all: [PickedSession, Wish][]): Wishes => new Map(all.map(([of, wish]) => [of.key, { wish, of }]));

test("a scan goes on in the list it is from, and a project over two pages is one", async () => {
  const asked: V2ImportScanInput[] = [];
  const pages = [
    scanPage([["app", 1], ["app", 2]], 2),
    scanPage([["app", 2], ["app", 3], ["web", 4]], null),
  ];
  const scan = async (input: V2ImportScanInput) => {
    v2ImportScan(input); // what is sent also passes the main process
    asked.push(input);
    return pages.shift()!;
  };
  const first = await readScan(scan, {}, null);
  assert.equal(first.nextOffset, 2);
  assert.equal("offset" in asked[0], false);
  const all = await readScan(scan, {}, first);
  assert.deepEqual([asked[1].offset, asked[1].snapshot], [2, SNAPSHOT]);
  assert.equal(all.nextOffset, null);
  const groups = filterScan(all, { source: null, status: "all", query: "" });
  assert.deepEqual(
    groups.map((g) => [g.name, g.sessions.map((s) => s.external_id)]),
    [["app", ["ext-1", "ext-2", "ext-3"]], ["web", ["ext-4"]]]
  );
  assert.equal(listedSessions(all), 4);
});

test("a list that has changed is marked and never continued with other pages", async () => {
  const first = await readScan(async () => scanPage([["app", 1]], 1), {}, null);
  const stale = await readScan(async () => Promise.reject(failure("ERR_SCAN_OUTDATED")), {}, first);
  assert.equal(stale.outdated, true);
  assert.deepEqual([stale.nextOffset, stale.sources], [first.nextOffset, first.sources]);
  // From the beginning it is a new list, with nothing left of the old one.
  const again = await readScan(async () => scanPage([["web", 9]], null, "b".repeat(32)), {}, null);
  assert.equal(again.outdated, false);
  assert.equal(listedSessions(again), 1);
  await assert.rejects(readScan(async () => Promise.reject(failure("ERR_X")), {}, first), /ERR_X/);
  assert.match(importErrorText(failure("ERR_SCAN_OUTDATED")), /重新扫描（ERR_SCAN_OUTDATED）/);
});

test("a place the user chose replaces the usual one of that source only", () => {
  assert.deepEqual(scanInput({ lody: "/tmp/export" }).sources, [
    { source: "claude_code" },
    { source: "codex" },
    { source: "lody", path: "/tmp/export" },
    { source: "cindy" },
  ]);
});

test("filters by source, state and words, also of the project", async () => {
  const view = await readScan(async () => scanPage([["app", 1], ["app", 2], ["web", 3]], null), {}, null);
  const found = (f: Partial<Parameters<typeof filterScan>[1]>) =>
    filterScan(view, { source: null, status: "all", query: "", ...f }).flatMap((g) =>
      g.sessions.map((s) => s.external_id)
    );
  assert.deepEqual(found({ query: "APP session" }), ["ext-1", "ext-2"]);
  assert.deepEqual(found({ query: "login" }), ["ext-3"]);
  assert.deepEqual(found({ status: "imported" }), ["ext-2"]);
  assert.deepEqual(found({ source: "lody" }), []);
});

const pick = (n: number, more: Partial<PickedSession> = {}): PickedSession => ({
  key: key(n),
  source: "codex",
  title: `Session ${n}`,
  projectPath: "/work/app",
  projectName: "app",
  turns: 1,
  ...more,
});
const picksOf = (...all: PickedSession[]) => setPicked(new Map(), all, true);

test("choosing is by session, and a project is all, some or none of its", () => {
  const some = picksOf(pick(1), pick(2));
  const has = (k: string) => some.has(k);
  assert.equal(triOf([key(1), key(2)], has), "all");
  assert.equal(triOf([key(1), key(3)], has), "some");
  assert.equal(triOf([key(3)], has), "none");
  assert.equal(setPicked(some, [pick(1)], false).size, 1);
  assert.equal(some.size, 2, "what was there is not changed");
});

test("sessions are only asked for together with the same place and wish", () => {
  const wishes = wished(
    [pick(2), { kind: "project", projectId: "proj-1" }],
    [pick(3), { kind: "keep" }],
    [pick(4), { kind: "dir", path: "/work/other" }]
  );
  const all = [pick(1), pick(2), pick(3), pick(4), pick(5), pick(6), pick(7, { path: "/x" })];
  const batches = batchesOf(all, wishes, 2);
  assert.deepEqual(batches, [
    { source: "codex", idempotency_keys: [key(1), key(5)] },
    { source: "codex", idempotency_keys: [key(6)] },
    { source: "codex", project_id: "proj-1", idempotency_keys: [key(2)] },
    { source: "codex", keep_project: true, idempotency_keys: [key(3)] },
    { source: "codex", project_dir: "/work/other", idempotency_keys: [key(4)] },
    { source: "codex", path: "/x", idempotency_keys: [key(7)] },
  ]);
  const bound = batches.map((b) => ({
    ...b,
    bindings: Object.fromEntries(b.idempotency_keys.map((k) => [k, key(99)])),
  }));
  assert.deepEqual(v2ImportSelections(bound), bound);
});

const previewed = (
  n: number,
  about: { project?: string; problem?: { code: string; reason: string } }
): V2ImportPreviewResult["sessions"][number] => ({
  session: {
    external_id: `ext-${n}`,
    idempotency_key: key(n),
    title: `Session ${n}`,
    created_at_ms: 0,
    updated_at_ms: 0,
    origin_harness: "codex",
    origin_model: null,
    branch: null,
    turn_count: 1,
    estimated_bytes: 1,
    redacted_secrets: 2,
    warnings: [],
  },
  project_path: "/work/app",
  project_name: "app",
  target: about.problem
    ? null
    : {
        action: about.project ? "existing" : "new",
        project_id: about.project ?? null,
        project_name: "app",
        project_path: "/work/app",
        sensitivity: "standard",
        subscription_mode: "smooth_attended",
        policy_version: 1,
        worktree_path: null,
        note: null,
      },
  target_problem: about.problem ?? null,
  source_version: "v1",
  binding: about.problem ? null : key(1000 + n),
  import_state: { status: "new", new_turns: 1 },
  sample_turns: [
    { ordinal: 0, created_at_ms: null, model: null, blocks: [], omitted_blocks: 0, truncated_texts: 0 },
  ],
  next_turn_offset: null,
});
const previewPage = (
  sessions: V2ImportPreviewResult["sessions"],
  next: number | null = null
): V2ImportPreviewResult => ({
  source: "codex",
  roots: [],
  total_sessions: sessions.length,
  has_more: next !== null,
  next_offset: next,
  snapshot: SNAPSHOT,
  redacted_secrets: 0,
  field_mapping: {},
  warnings: [],
  sessions,
});

async function checkAll(
  preview: (i: V2ImportPreviewInput) => Promise<V2ImportPreviewResult>,
  all: PickedSession[],
  wishes: Wishes = new Map()
): Promise<Map<string, Checked>> {
  const out = new Map<string, Checked>();
  await checkTargets(preview, all, wishes, (part) => {
    part.forEach((v, k) => out.set(k, v));
    return true;
  });
  return out;
}

test("where sessions go is read page by page with its snapshot, and again if that is outdated", async () => {
  const asked: V2ImportPreviewInput[] = [];
  let outdated = true;
  const checked = await checkAll(async (input) => {
    v2ImportPreview(input);
    asked.push(input);
    if (!input.offset) return previewPage([previewed(1, {})], 1);
    if (outdated) {
      outdated = false;
      throw failure("ERR_SCAN_OUTDATED");
    }
    return previewPage([previewed(2, {})]);
  }, [pick(1), pick(2), pick(3)]);
  assert.deepEqual(asked.map((a) => [a.offset, a.snapshot]), [
    [undefined, undefined],
    [1, SNAPSHOT],
    [undefined, undefined],
    [1, SNAPSHOT],
  ]);
  assert.equal(checked.get(key(1))?.problem, null);
  assert.deepEqual(checked.get(key(1))?.found?.sample_turns, []);
  assert.equal(checked.get(key(3))?.problem?.code, "not_found", "one that is gone is not left out silently");
});

test("a batch of which nothing is left does not stop the others", async () => {
  const checked = await checkAll(
    async (input) => {
      if (input.path === "/gone") throw new Error("ERR_NOT_FOUND: no session");
      return previewPage([previewed(1, {})]);
    },
    [pick(2, { path: "/gone" }), pick(1)]
  );
  assert.equal(checked.get(key(2))?.problem?.code, "not_found");
  assert.equal(checked.get(key(1))?.problem, null);
});

test("a conflict is left out until the user says where the session goes", async () => {
  const preview = async (input: V2ImportPreviewInput) =>
    previewPage([
      previewed(
        1,
        input.keep_project || input.project_id
          ? { project: input.project_id ?? "proj-old" }
          : { problem: { code: "project_conflict", reason: "stricter" } }
      ),
    ]);
  const picks = picksOf(pick(1));
  const conflict = readiness(picks, await checkAll(preview, [pick(1)]));
  assert.deepEqual([conflict.ready.length, conflict.blocked.length], [0, 1]);
  for (const wish of [{ kind: "keep" }, { kind: "project", projectId: "proj-9" }] as Wish[]) {
    const wishes = wished([pick(1), wish]);
    const solved = readiness(picks, await checkAll(preview, [pick(1)], wishes));
    assert.deepEqual([solved.ready.length, solved.blocked.length], [1, 0], wish.kind);
  }
  assert.equal(readiness(picks, new Map()).unchecked.length, 1);
});

const receipt = (more: Partial<V2ImportReceipt> = {}): V2ImportReceipt => ({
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
  ...more,
});
const into = (n: number, action: "created" | "updated" | "unchanged", project_id = "proj-1") => ({
  source: "codex" as const,
  external_id: `ext-${n}`,
  session_id: `sess-${n}`,
  project_id,
  action,
  appended_turns: action === "unchanged" ? 0 : 1,
});

test("receipts add up, and a project that both used is counted once", () => {
  const sum = mergeReceipts(
    receipt({ created_projects: 1, created_sessions: 1, projects: [{ project_id: "p", created: true }], warnings: ["w"] }),
    receipt({ reused_projects: 1, created_sessions: 2, projects: [{ project_id: "p", created: false }], warnings: ["w"] })
  );
  assert.deepEqual([sum.created_projects, sum.reused_projects, sum.created_sessions], [1, 0, 3]);
  assert.deepEqual([sum.projects.length, sum.warnings.length], [1, 1]);
});

test("importing again changes nothing and is still a success, with something to open", async () => {
  const picks = picksOf(pick(1));
  const checked = new Map([[key(1), { found: previewed(1, { project: "proj-1" }), problem: null }]]);
  const run = await runImport(
    async () => receipt({ reused_projects: 1, skipped_turns: 4, sessions: [into(1, "unchanged")] }),
    picks,
    new Map(),
    checked,
    () => undefined
  );
  assert.equal(isClean(run), true);
  assert.deepEqual([run.receipt.created_sessions, run.receipt.appended_turns, run.receipt.skipped_turns], [0, 0, 4]);
  assert.deepEqual(sessionToOpen(run.receipt), { sessionId: "sess-1", projectId: "proj-1" });
  assert.equal(sessionToOpen(receipt({ sessions: [into(1, "unchanged"), into(2, "created")] }))?.sessionId, "sess-2");
  assert.equal(sessionToOpen(receipt()), null);
});

test("what is left out, refused or fails is all in the report", async () => {
  const sent: string[] = [];
  const picks = picksOf(pick(1), pick(2, { path: "/a" }), pick(3, { path: "/b" }), pick(4));
  const ok = (n: number, project?: string): Checked => ({ found: previewed(n, { project }), problem: null });
  const checked = new Map<string, Checked>([
    [key(1), ok(1, "proj-1")],
    [key(2), ok(2)],
    [key(3), ok(3)],
    [key(4), { found: null, problem: { code: "needs_project", reason: "no directory" } }],
  ]);
  const progress: number[] = [];
  const run = await runImport(
    async ([s]: V2ImportSelection[]) => {
      sent.push(...s.idempotency_keys);
      if (s.path === "/a") throw failure("ERR_IMPORT_OUTDATED");
      if (s.path === "/b") {
        return receipt({
          skipped_sessions: [{ source: "codex", title: "Session 3", code: "unsafe_path", reason: "secret" }],
        });
      }
      return receipt({ created_sessions: 1, sessions: [into(1, "created", "proj-2")] });
    },
    picks,
    new Map(),
    checked,
    (r: ImportReport) => progress.push(r.done)
  );
  assert.deepEqual(sent, [key(1), key(2), key(3)], "one with a problem is not sent");
  assert.deepEqual(run.receipt.skipped_sessions.map((s) => s.code), ["needs_project", "unsafe_path"]);
  assert.equal(run.failures.length, 1);
  assert.deepEqual([run.failures[0].titles, run.failures[0].attempted], [["Session 2"], true]);
  assert.deepEqual(run.moved, ["sess-1"], "it went elsewhere than was shown");
  assert.equal(isClean(run), false);
  assert.deepEqual([run.done, run.total], [3, 3]);
  assert.deepEqual(progress, [0, 1, 2, 3, 3]);
});

test("nothing more is sent once the connection is lost or the user stops", async () => {
  const picks = picksOf(pick(1), pick(2, { path: "/a" }));
  const checked = new Map([1, 2].map((n) => [key(n), { found: previewed(n, {}), problem: null }]));
  let calls = 0;
  const lost = await runImport(
    async () => {
      calls += 1;
      throw new Error("ERR_IPC_TIMEOUT: no reply");
    },
    picks,
    new Map(),
    checked,
    () => undefined
  );
  assert.equal(calls, 1);
  assert.deepEqual(lost.failures.map((f) => f.attempted), [true, false]);
  const stopped = await runImport(async () => receipt(), picks, new Map(), checked, () => undefined, () => true);
  assert.deepEqual([stopped.done, stopped.stopped, stopped.failures.length], [0, true, 2]);
});

// ------------------------------------------------------------------ imported history

const turn = (ordinal: number, blocks: V2ImportedBlock[], from = 0, omitted = 0): V2ImportedTurn => ({
  ordinal,
  model: null,
  created_at_ms: null,
  block_offset: from,
  omitted_blocks: omitted,
  blocks,
});
const said = (text: string): V2ImportedBlock => ({ kind: "user", text });

/** As wovrad: from the end, by a cursor that is good for one revision. Turn `long` has `blocks`. */
function historyOf(turns: number, long?: { turn: number; blocks: number }) {
  const state = { turns, revision: 1, asked: [] as (V2ImportCursor | undefined)[] };
  const all = () =>
    Array.from({ length: state.turns }, (_, n) =>
      Array.from({ length: n === long?.turn ? long.blocks : 1 }, (_x, b) => ({ n, b }))
    ).flat();
  const read = async (id: string, limit = 30, cursor?: V2ImportCursor): Promise<V2ImportedTurnPage> => {
    if (cursor) v2ImportCursor(cursor);
    state.asked.push(cursor);
    if (cursor && cursor.import_revision !== state.revision) throw failure("ERR_HISTORY_CHANGED");
    const before = all().filter(
      ({ n, b }) =>
        !cursor || n < cursor.before_ordinal || (n === cursor.before_ordinal && b < cursor.before_block)
    );
    const part = before.slice(-limit);
    const out: V2ImportedTurn[] = [];
    for (const { n, b } of part) {
      const text = said(`r${state.revision} t${n}`);
      if (out[out.length - 1]?.ordinal === n) out[out.length - 1].blocks.push(text);
      else out.push(turn(n, [text], b));
    }
    return {
      session_id: id,
      import_revision: state.revision,
      turns: out,
      total_turns: state.turns,
      has_more: before.length > part.length,
      previous_cursor:
        before.length > part.length
          ? {
              before_ordinal: out[0].ordinal,
              before_block: out[0].block_offset,
              import_revision: state.revision,
            }
          : null,
    };
  };
  return { state, read };
}

/** A reader with everything it has shown and said. */
function reading(read: ConstructorParameters<typeof HistoryReader>[0]) {
  const states: HistoryState[] = [];
  const notices: string[] = [];
  const reader = new HistoryReader(read, (s) => states.push(s), (n) => notices.push(n));
  return { reader, states, notices, now: () => states[states.length - 1] };
}

test("an imported history opens at its end and is read backwards with the cursors wovrad gave", async () => {
  const { state, read } = historyOf(130);
  const { reader, now } = reading(read);
  await reader.open("s");
  assert.equal(now().history!.totalTurns, 130);
  assert.equal(state.asked.length, 1, "only the end is read, not all that is before it");
  assert.deepEqual(importedRows(now().history).map((r) => r.turn.ordinal)[0], 100);
  while (hasEarlier(now().history)) await reader.earlier();
  assert.deepEqual(state.asked.slice(1, 3), [
    { before_ordinal: 100, before_block: 0, import_revision: 1 },
    { before_ordinal: 70, before_block: 0, import_revision: 1 },
  ]);
  const rows = importedRows(now().history);
  assert.deepEqual(rows.map((r) => r.turn.ordinal), Array.from({ length: 130 }, (_, i) => i));
  assert.equal(new Set(rows.map((r) => r.key)).size, 130);
  const reads = state.asked.length;
  await reader.earlier();
  assert.equal(state.asked.length, reads);
});

test("one turn of very many pages is read page by page and keeps its place", async () => {
  const { state, read } = historyOf(3, { turn: 1, blocks: 128 * 30 });
  const { reader, now } = reading(read);
  await reader.open("s");
  assert.equal(state.asked.length, 1);
  assert.equal(hasEarlier(now().history), true, "there is more of the same turn");
  for (let n = 0; n < 3; n++) {
    const before = importedRows(now().history);
    await reader.earlier();
    const after = importedRows(now().history);
    // What was on screen is still there under the same names, below what is new.
    assert.deepEqual(after.slice(-before.length).map((r) => r.key), before.map((r) => r.key));
    assert.equal(after.length, before.length + 30);
  }
  while (hasEarlier(now().history)) await reader.earlier();
  assert.equal(joinTurns(now().history!.pages)[1].blocks.length, 128 * 30);
});

test("steps that begin on the page before keep their name when that is added", () => {
  const thought = (text: string): V2ImportedBlock => ({ kind: "thinking", text });
  const history = (pages: V2ImportedTurn[][]) => ({
    sessionId: "s", revision: 1, pages, previous: null, totalTurns: 1,
  });
  const end = [turn(0, [thought("c"), { kind: "assistant", text: "d" }], 2)];
  const [steps] = importedRows(history([end]));
  const [question, same] = importedRows(history([[turn(0, [said("a"), thought("b")], 0, 2)], end]));
  assert.equal(question.part.type, "user");
  assert.equal(same.key, steps.key);
  assert.equal(same.part.type === "steps" && same.part.steps.length, 2);
});

test("a history that changed leaves nothing of the old one, also if the new one cannot be read", async () => {
  const { state, read } = historyOf(130);
  let isDown = false;
  const { reader, states, notices, now } = reading(async (id, n, c) => {
    if (isDown && !c) throw new Error("ERR_IPC_TIMEOUT: no reply");
    return read(id, n, c);
  });
  await reader.open("s");
  Object.assign(state, { turns: 140, revision: 2 });
  isDown = true;
  const seen = states.length;
  await reader.earlier();
  const after = states.slice(seen).filter((s) => s.history?.revision === 1);
  assert.equal(after.length, 1, "only until it is known, while it is asked for");
  assert.equal(now().history, null);
  assert.match(now().error!, /ERR_IPC_TIMEOUT/);
  assert.deepEqual(notices, [], "nothing is said to be read again that was not");
  // Again from the end, and not with the cursor that is void.
  isDown = false;
  reader.retry();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(state.asked[state.asked.length - 1], undefined);
  assert.deepEqual([now().history!.revision, now().history!.totalTurns], [2, 140]);
  for (const r of importedRows(now().history)) {
    assert.ok(r.key.startsWith("imported:2:") && r.part.type === "user" && r.part.text.startsWith("r2 "));
  }
});

test("news of an import takes the old state away at once, for this conversation only", async () => {
  const { state, read } = historyOf(5);
  const { reader, notices, now } = reading(read);
  await reader.open("s");
  reader.changed(["other"]);
  assert.equal(now().history!.revision, 1);
  Object.assign(state, { turns: 6, revision: 2 });
  reader.changed(["other", "s"]);
  assert.deepEqual([now().history, now().loading], [null, true]);
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual([now().history!.revision, notices.length], [2, 1]);
});

test("what comes late for another conversation, or for an earlier visit, is dropped", async () => {
  const { read } = historyOf(3);
  const waiting: { id: string; answer: () => void }[] = [];
  const { reader, now } = reading(
    (id, n, c) =>
      new Promise((resolve) => waiting.push({ id, answer: () => void read(id, n, c).then(resolve) }))
  );
  const settle = () => new Promise((r) => setTimeout(r, 0));
  void reader.open("A");
  void reader.open("B");
  void reader.open("A");
  assert.deepEqual(waiting.map((w) => w.id), ["A", "B", "A"]);
  waiting[1].answer();
  waiting[0].answer();
  await settle();
  assert.deepEqual([now().sessionId, now().history, now().loading], ["A", null, true]);
  waiting[2].answer();
  await settle();
  assert.equal(now().history!.sessionId, "A");
  void reader.open("B");
  void reader.open(null);
  waiting[3].answer();
  await settle();
  assert.deepEqual([now().sessionId, now().history], [null, null]);
});

test("a page of another conversation, state or place is not taken", async () => {
  const { read } = historyOf(130);
  const wrong = async (change: (p: V2ImportedTurnPage) => object, onlyEarlier: boolean) => {
    const r = reading(async (id, n, c) => {
      const p = await read(id, n, c);
      return onlyEarlier && !c ? p : { ...p, ...change(p) };
    });
    await r.reader.open("s");
    if (onlyEarlier) await r.reader.earlier();
    return r;
  };
  const other = await wrong(() => ({ session_id: "B" }), false);
  assert.equal(other.now().history, null);
  assert.match(other.now().error!, /ERR_HISTORY_MISMATCH/);
  for (const change of [
    () => ({ session_id: "B" }),
    (p: V2ImportedTurnPage) => ({ turns: p.turns.slice(5) }),
    (p: V2ImportedTurnPage) => ({ turns: p.turns.map((t) => ({ ...t, ordinal: t.ordinal + 90 })) }),
  ]) {
    const r = await wrong(change, true);
    assert.equal(r.now().history!.pages.length, 1);
    assert.match(r.notices[0], /ERR_HISTORY_MISMATCH/);
  }
  const revision = await wrong(() => ({ import_revision: 7 }), true);
  assert.equal(revision.now().history!.pages.length, 1, "read again from the end");
});

test("a turn over several pages is one turn again, unless a part is missing", () => {
  const pages = [
    [turn(0, [said("a")]), turn(1, [said("b"), { kind: "assistant", text: "c" }], 0, 1)],
    [turn(1, [{ kind: "assistant", text: "d" }], 2), turn(2, [said("e")])],
  ];
  const joined = joinTurns(pages);
  assert.deepEqual(joined.map((t) => [t.ordinal, t.blocks.length, t.omitted_blocks]), [[0, 1, 0], [1, 3, 0], [2, 1, 0]]);
  assert.equal(joinTurns([pages[0], [turn(1, [said("z")], 5)]]).length, 3);
});

test("what was done between two answers is one part, with an honest summary", () => {
  const blocks: V2ImportedBlock[] = [
    said("q"),
    { kind: "thinking", text: "hm" },
    { kind: "tool_call_summary", tool: "Bash", input: "ls", output: null, is_error: null },
    { kind: "diff_summary", path: "a.rs", added: 2, removed: 1, excerpt: "+x" },
    { kind: "assistant", text: "done" },
  ];
  const parts = partsOf(blocks);
  assert.deepEqual(parts.map((p) => [p.at, p.part.type]), [[0, "user"], [3, "steps"], [4, "assistant"]]);
  const steps = parts[1].part;
  assert.equal(steps.type === "steps" && stepsSummary(steps.steps), "1 段思考摘要 · 1 次工具调用 · 1 处文件变更");
});

test("imported text cannot become markup or a script link, and what was redacted stays so", () => {
  const evil = `<img src=x onerror=alert(1)><script>alert(1)</script> [go](javascript:alert(1)) [REDACTED]`;
  for (const type of ["user", "assistant"] as const) {
    const html = renderToStaticMarkup(
      createElement(ImportedRowView, {
        row: {
          kind: "imported",
          key: "k",
          turn: { ordinal: 0, model: "<b>m</b>", created_at_ms: 1 },
          part: { type, text: evil },
        },
      })
    );
    assert.doesNotMatch(html, /<(img|script|b)\b|href="javascript:/i);
    assert.match(html, /&lt;script&gt;/);
    assert.match(html, /REDACTED/);
  }
  const steps = renderToStaticMarkup(
    createElement(ImportedPartView, {
      id: "x",
      part: { type: "steps", steps: [{ kind: "tool_call_summary", tool: evil, input: evil, output: evil, is_error: true }] },
    })
  );
  assert.doesNotMatch(steps, /<(img|script)\b/i);
});

test("long texts are cut where a character ends", () => {
  assert.deepEqual(clipText("abc", 3), { text: "abc", cut: 0 });
  assert.deepEqual(clipText("ab😀c", 3), { text: "ab", cut: 3 });
});

test("the name of a source is only there for what was imported", () => {
  assert.equal(importSourceLabel(null), null);
  assert.equal(importSourceLabel("codex"), "Codex");
  assert.equal(importSourceLabel("other_tool"), "other_tool");
});

// ------------------------------------------------------------------ what the main process lets through

test("the main process refuses anything it does not know, and half of a position", () => {
  const bad = (f: () => unknown) => assert.throws(f, /ERR_IPC_INVALID_ARG/);
  assert.deepEqual(v2ImportScan(undefined), {});
  bad(() => v2ImportScan({ offset: 5 }));
  bad(() => v2ImportScan({ limit: 5 }));
  bad(() => v2ImportScan({ offset: 5, snapshot: "../x" }));
  bad(() => v2ImportScan({ sources: [{ source: "chatgpt" }] }));
  bad(() => v2ImportScan({ sources: [{ source: "codex", path: "relative/dir" }] }));
  bad(() => v2ImportScan({ sources: [{ source: "codex", path: "/a\nb" }] }));
  assert.equal(v2ImportScan({ sources: [{ source: "lody", path: "C:\\Lody" }] }).sources![0].path, "C:\\Lody");
  bad(() => v2ImportPreview({ source: "codex", project_id: "p", project_dir: "/x" }));
  bad(() => v2ImportPreview({ source: "codex", idempotency_keys: ["abc"] }));
  bad(() => v2ImportPreview({ source: "codex", keep_project: "yes" }));
  bad(() => v2ImportSelections([]));
  bad(() => v2ImportSelections([{ source: "codex", idempotency_keys: [] }]));
  bad(() => v2ImportSelections([{ source: "codex", all: true }]));
  // Nothing is imported that was not agreed to, for each session by its own binding.
  const one = { source: "codex", idempotency_keys: [key(1), key(2)] };
  bad(() => v2ImportSelections([one]));
  bad(() => v2ImportSelections([{ ...one, bindings: { [key(1)]: key(8) } }]));
  bad(() => v2ImportSelections([{ ...one, bindings: { [key(1)]: key(8), [key(2)]: "" } }]));
  bad(() => v2ImportSelections([{ ...one, bindings: { [key(1)]: key(8), [key(2)]: key(8), [key(3)]: key(8) } }]));
  bad(() => v2ImportCursor({ before_ordinal: 3, before_block: 0 }));
  const cursor = { before_ordinal: 3, before_block: 4, import_revision: 2 };
  assert.deepEqual(v2ImportCursor(cursor), cursor);
  bad(() => v2SessionIds(Array(501).fill("s")));
  bad(() => v2SessionIds(["../x"]));
});

test("earlier turns go above what is being read, also when the note above it is in view", () => {
  const heights = new Map([["imported-head", 40]]);
  const at = (keys: string[], top: number) =>
    scrollAnchorOf(keys, heights, 100, computeVirtualWindow(keys, heights, 100, top, 300, 2), "imported-head");
  const anchor = at(["imported-head", "t50", "t51"], 0);
  assert.deepEqual(anchor, { visibleKey: "t50", visibleDelta: -40 });
  const longer = ["imported-head", "t48", "t49", "t50", "t51"];
  assert.equal(rowOffsetOf(longer, heights, 100, "t50")! + anchor.visibleDelta, 200);
  assert.deepEqual(at(longer, 150), { visibleKey: "t49", visibleDelta: 10 });
  assert.deepEqual(at(["a", "b"], 20), { visibleKey: "a", visibleDelta: 20 });
});

// ------------------------------------------------------------------ what was agreed to

test("each session is sent with the binding of its preview, and what is refused is in the report", async () => {
  const picks = picksOf(pick(1), pick(2));
  const checked = new Map([1, 2].map((n) => [key(n), { found: previewed(n, {}), problem: null }]));
  let sent: V2ImportSelection[] = [];
  const run = await runImport(
    async (s) => {
      sent = v2ImportSelections(s);
      return receipt({
        created_sessions: 1,
        sessions: [into(1, "created", "proj-1")],
        skipped_sessions: [
          { source: "codex", idempotency_key: key(2), title: "Session 2", code: "import_outdated", reason: "ERR_IMPORT_OUTDATED" },
        ],
      });
    },
    picks,
    new Map(),
    checked,
    () => undefined
  );
  assert.deepEqual(sent[0].bindings, { [key(1)]: key(1001), [key(2)]: key(1002) });
  assert.equal(outcomeOf(run), "partial");
  assert.deepEqual(toRecheck(run, picks).map((p) => p.key), [key(2)]);
  assert.match(problemHint("import_outdated")!, /没有写入/);
});

const reported = (more: Partial<ImportReport>): ImportReport => ({
  receipt: receipt(), failures: [], moved: [], done: 1, total: 1, stopped: false, ...more,
});

test("a session that went elsewhere is no success", () => {
  assert.equal(isClean(reported({ moved: ["other"] })), false);
  assert.equal(outcomeOf(reported({ moved: ["other"], receipt: receipt({ sessions: [into(1, "created")] }) })), "partial");
});

test("without a receipt nobody says that nothing was imported", () => {
  const fail = (attempted: boolean) => ({
    source: "codex" as const, keys: [key(1)], titles: ["Session 1"], message: "ERR_IPC_TIMEOUT", attempted,
  });
  assert.equal(outcomeOf(reported({ failures: [fail(true)] })), "unknown");
  assert.equal(outcomeOf(reported({ failures: [fail(false)] })), "nothing");
  assert.equal(outcomeOf(reported({})), "clean");
  assert.deepEqual(toRecheck(reported({ failures: [fail(true)] }), picksOf(pick(1), pick(2))).map((p) => p.key), [key(1)]);
});

test("a sample is of the state that was checked, or the check is void", () => {
  const c: Checked = { found: previewed(1, {}), problem: null };
  const now = previewed(1, {});
  assert.equal(isSameState(c, now), true);
  assert.equal(isSameState(c, { ...now, source_version: "v2" }), false);
  assert.equal(isSameState(c, { ...now, binding: key(7) }), false);
  assert.equal(isSameState(undefined, now), true);
  assert.equal(readiness(picksOf(pick(1)), new Map([[key(1), outdatedCheck(c)]])).ready.length, 0);
});

test("another place for a source leaves nothing of what was said about the one before", () => {
  const picks = picksOf(pick(1, { path: "/a" }), pick(2, { source: "lody" }));
  const wishes = wished(
    [pick(1, { path: "/a" }), { kind: "project", projectId: "strict" }],
    [pick(2, { source: "lody" }), { kind: "keep" }],
    // Not chosen any more, and nobody knows of which source.
    [pick(3), { kind: "keep" }]
  );
  const rest = withoutSource(picks, wishes, "codex");
  assert.deepEqual([...rest.picks.keys()], [key(2)]);
  assert.deepEqual([...rest.wishes.keys()], [key(2)]);
  // The same session is found at the new place: it goes where it belongs, not where the old one was sent.
  const again = setPicked(rest.picks, [pick(1, { path: "/b" })], true);
  assert.deepEqual(batchesOf(again.values(), rest.wishes, 20)[1], {
    source: "codex", path: "/b", idempotency_keys: [key(1)],
  });
});

test("a new scan refreshes what is chosen, and takes back a target if the directory is another", async () => {
  const scan = async (sessions: [string, number][]) => readScan(async () => scanPage(sessions, null), {}, null);
  const old = { title: "Old title", turns: 9 };
  const picks = picksOf(pick(1, old), pick(2, old), pick(3, old));
  const wishes = wished([pick(1, old), { kind: "project", projectId: "p" }], [pick(2, old), { kind: "keep" }]);
  const now = refreshPicks(picks, wishes, await scan([["app", 1], ["moved", 2]]), {});
  assert.deepEqual([...now.picks.keys()], [key(1), key(2), key(3)], "all stay chosen");
  assert.deepEqual([now.picks.get(key(1))!.title, now.picks.get(key(1))!.turns], ["Session 1", 1]);
  assert.equal(now.picks.get(key(2))!.projectPath, "/work/moved");
  assert.deepEqual([[...now.wishes.keys()], now.reset], [[key(1)], [key(2)]]);
  assert.equal(now.picks.get(key(3))!.title, "Old title", "not listed yet");
});

test("a check that finds another directory asks again without what was said about the one before", () => {
  const wishes = wished([pick(1), { kind: "keep" }], [pick(2), { kind: "keep" }]);
  const part = new Map<string, Checked>([
    [key(1), { found: { ...previewed(1, {}), project_path: "/work/other" }, problem: null }],
    [key(2), { found: previewed(2, {}), problem: null }],
  ]);
  const now = takeOver(picksOf(pick(1), pick(2)), wishes, part);
  assert.deepEqual([now.again, [...now.wishes.keys()]], [[key(1)], [key(2)]]);
  // Now that it is known it is not asked for ever.
  assert.deepEqual(takeOver(now.picks, now.wishes, part).again, []);
});

test("every strict level is named, whichever way it is set", () => {
  assert.equal(levelLabel({ sensitivity: "standard", subscription_mode: "smooth_attended" }), null);
  assert.equal(levelLabel({ sensitivity: "standard", subscription_mode: "strict_per_task" }), "严格审批");
  assert.match(levelLabel({ sensitivity: "high_sensitivity", subscription_mode: "strict_per_task" })!, /高敏.*严格审批/);
});

test("the end of a path is what can always be read", () => {
  assert.deepEqual(splitPath("/private/tmp/x/home/Library/Cindy"), { head: "/private/tmp/x/home/Library", tail: "/Cindy" });
  assert.deepEqual(splitPath("C:\\Users\\me\\Lody\\data"), { head: "C:\\Users\\me\\Lody", tail: "\\data" });
  assert.deepEqual(splitPath("~/.codex/"), { head: "~", tail: "/.codex/" });
  for (const short of ["/a", "x", ""]) assert.deepEqual(splitPath(short), { head: "", tail: short });
});

test("a page of a list goes on, or is refused", () => {
  assert.deepEqual(v2ListPage({ sessions: [1], next_after: null }, "sessions", "a"), { items: [1], after: undefined });
  assert.deepEqual(v2ListPage({ sessions: [1], next_after: "b" }, "sessions", "a"), { items: [1], after: "b" });
  for (const bad of [{}, null, { sessions: [1], next_after: "a" }, { sessions: [], next_after: "b" }]) {
    assert.throws(() => v2ListPage(bad, "sessions", "a"), /ERR_INVALID_RESPONSE/);
  }
});

// ------------------------------------------------------------------ consent is about what it was given for

const elsewhere = (n: number): V2ImportPreviewSession => ({ ...previewed(n, {}), project_path: "/work/other" });

test("a session that is taken out and chosen again elsewhere does not go where it was sent before", () => {
  const picks = picksOf(pick(1), pick(2));
  const wishes = withWish(picks, new Map(), [key(1), key(2)], { kind: "keep" });
  const rest = unpick(picks, wishes, [pick(1)]);
  assert.deepEqual([[...rest.picks.keys()], [...rest.wishes.keys()]], [[key(2)], [key(2)]]);
  // Even as it was, it is a new choice; and works it elsewhere, the old wish is no good if it were there.
  for (const now of [pick(1), pick(1, { projectPath: "/work/strict" })]) {
    const [batch] = batchesOf(setPicked(new Map(), [now], true).values(), rest.wishes, 20);
    assert.equal(batch.keep_project, undefined);
  }
  const moved = pick(1, { projectPath: "/work/strict" });
  assert.equal(wishOf(moved, wishes), undefined);
  assert.equal(batchesOf([moved], wishes, 20)[0].keep_project, undefined);
  assert.deepEqual(wishOf(pick(1), wishes), { kind: "keep" });
});

/** What the wizard keeps, and one check of it. The first look finds session 1 elsewhere. */
async function checkedOnce(second: "fails" | "is left" | "works") {
  const all = Array.from({ length: 25 }, (_, i) => pick(i + 1));
  let state = { picks: picksOf(...all), wishes: new Map() as Wishes };
  state = { ...state, wishes: withWish(state.picks, state.wishes, all.map((p) => p.key), { kind: "keep" }) };
  const asked: V2ImportPreviewInput[] = [];
  const known = new Map<string, Checked>();
  let isLeft = false;
  const seen: unknown[] = [];
  const done = checkAndTakeOver(
    async (input) => {
      asked.push(input);
      if (asked.length === 2) {
        if (second === "fails") throw new Error("ERR_IPC_TIMEOUT");
        if (second === "is left") isLeft = true;
      }
      return previewPage(
        input.idempotency_keys!.map((k) => (k === key(1) ? elsewhere(1) : previewed(Number.parseInt(k, 16), {}))),
        null
      );
    },
    all,
    state.wishes,
    () => (isLeft ? null : state),
    (next) => {
      // The new place and the old wish are never there together.
      seen.push([next.picks.get(key(1))!.projectPath, next.wishes.has(key(1)), next.known.has(key(1)), next.again]);
      state = next;
      next.known.forEach((v, k) => known.set(k, v));
    }
  );
  if (second === "fails") await assert.rejects(done, /ERR_IPC_TIMEOUT/);
  else await done;
  return { state, asked, known, seen };
}

test("a wish is taken back with the part that shows it is void, whatever becomes of the next", async () => {
  for (const second of ["fails", "is left"] as const) {
    const { state, known, seen } = await checkedOnce(second);
    assert.deepEqual(seen, [["/work/other", false, false, [key(1)]]], second);
    assert.equal(known.has(key(1)), false, "it cannot be imported before it was looked at again");
    // The next look at it, whoever begins it, says nothing of keeping.
    const [batch] = batchesOf([state.picks.get(key(1))!], state.wishes, 20);
    assert.equal(batch.keep_project, undefined, second);
    assert.equal(state.wishes.size, 24, "the others are as they were");
  }
  const { asked, known } = await checkedOnce("works");
  assert.deepEqual([asked.length, asked[2].idempotency_keys, asked[2].keep_project], [3, [key(1)], undefined]);
  assert.equal(known.size, 25);
});

test("a session taken out while it is checked is not brought back", async () => {
  let state = { picks: picksOf(pick(1), pick(2)), wishes: wished([pick(1), { kind: "keep" }]) as Wishes };
  let known: string[] = [];
  await checkAndTakeOver(
    async (input) => {
      state = unpick(state.picks, state.wishes, [pick(1)]);
      return previewPage(input.idempotency_keys!.map((k) => previewed(Number.parseInt(k, 16), {})), null);
    },
    [...state.picks.values()],
    state.wishes,
    () => state,
    (next) => {
      state = next;
      known = [...known, ...next.known.keys()];
    }
  );
  assert.deepEqual([[...state.picks.keys()], state.wishes.size, known], [[key(2)], 0, [key(2)]]);
});

test("after a drift the consent to stay in a project is asked for again, a chosen target is not", () => {
  const wishes = wished(
    [pick(1), { kind: "keep" }],
    [pick(2), { kind: "project", projectId: "p" }],
    [pick(3), { kind: "keep" }]
  );
  assert.deepEqual([...withoutConsent(wishes, [key(1), key(2)]).keys()], [key(2), key(3)]);
});
