import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  v2ImportCursor,
  v2ImportPreview,
  v2ImportScan,
  v2ImportSelections,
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
  openEarlier,
  openHistory,
  partsOf,
  readiness,
  readScan,
  runImport,
  scanInput,
  sessionToOpen,
  setPicked,
  stepsSummary,
  triOf,
  type Checked,
  type ImportReport,
  type PickedSession,
  type Wish,
} from "../src/renderer/importState";
import { computeVirtualWindow, rowOffsetOf, scrollAnchorOf } from "../src/renderer/virtualList";
import type {
  V2ImportCursor,
  V2ImportedBlock,
  V2ImportedTurn,
  V2ImportedTurnPage,
  V2ImportPreviewInput,
  V2ImportPreviewResult,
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
  const wishes = new Map<string, Wish>([
    [key(2), { kind: "project", projectId: "proj-1" }],
    [key(3), { kind: "keep" }],
    [key(4), { kind: "dir", path: "/work/other" }],
  ]);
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
  assert.deepEqual(v2ImportSelections(batches), batches);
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
  wishes = new Map<string, Wish>()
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
    const wishes = new Map([[key(1), wish]]);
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
  assert.equal(sessionToOpen(run.receipt), "sess-1");
  assert.equal(sessionToOpen(receipt({ sessions: [into(1, "unchanged"), into(2, "created")] })), "sess-2");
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

/** As wovrad: forwards only, by a cursor that is good for one revision. */
function historyOf(turns: number) {
  const state = { turns, revision: 1, asked: [] as (V2ImportCursor | undefined)[] };
  const read = async (_: string, limit = 50, cursor?: V2ImportCursor): Promise<V2ImportedTurnPage> => {
    if (cursor) v2ImportCursor(cursor);
    state.asked.push(cursor);
    if (cursor && cursor.import_revision !== state.revision) throw failure("ERR_HISTORY_CHANGED");
    const from = cursor?.after_ordinal == null ? 0 : cursor.after_ordinal + 1;
    const until = Math.min(from + limit, state.turns);
    return {
      session_id: "s",
      import_revision: state.revision,
      turns: Array.from({ length: until - from }, (_x, i) =>
        turn(from + i, [said(`r${state.revision} t${from + i}`)])
      ),
      has_more: until < state.turns,
      next_cursor:
        until < state.turns
          ? { after_ordinal: until - 1, block_offset: 0, import_revision: state.revision }
          : null,
    };
  };
  return { state, read };
}

test("an imported history opens at its end and is read backwards with the cursors wovrad gave", async () => {
  const { state, read } = historyOf(130);
  let h = (await openHistory(read, "s"))!;
  assert.equal(h.totalTurns, 130);
  assert.deepEqual(h.pages.map((p) => p.length), [30]);
  assert.equal(hasEarlier(h), true);
  assert.deepEqual(state.asked.slice(1), [
    { after_ordinal: 49, block_offset: 0, import_revision: 1 },
    { after_ordinal: 99, block_offset: 0, import_revision: 1 },
  ]);
  while (hasEarlier(h)) h = (await openEarlier(read, h)).history!;
  const rows = importedRows(h);
  assert.deepEqual(rows.map((r) => r.turn.ordinal), Array.from({ length: 130 }, (_, i) => i));
  assert.equal(new Set(rows.map((r) => r.key)).size, 130);
  assert.equal((await openEarlier(read, h)).history, h);
});

test("a short last page is shown together with the one before", async () => {
  const h = (await openHistory(historyOf(53).read, "s"))!;
  assert.deepEqual(h.pages.map((p) => p.length), [50, 3]);
  assert.equal(await openHistory(historyOf(0).read, "s"), null);
});

test("a history that changed is read from the beginning, never joined with the old one", async () => {
  const { state, read } = historyOf(130);
  const old = (await openHistory(read, "s"))!;
  Object.assign(state, { turns: 140, revision: 2 });
  const { history, reset } = await openEarlier(read, old);
  assert.equal(reset, true);
  assert.equal(history!.totalTurns, 140);
  for (const r of importedRows(history)) {
    assert.ok(r.key.startsWith("imported:2:") && r.part.type === "user" && r.part.text.startsWith("r2 "));
  }
  // Also if it happens while the end is looked for; one that never holds still is an error.
  let changes = 0;
  const once = async (s: string, n?: number, c?: V2ImportCursor) => {
    if (c && changes++ === 0) state.revision = 3;
    return read(s, n, c);
  };
  assert.equal((await openHistory(once, "s"))!.revision, 3);
  const never = async (s: string, n?: number, c?: V2ImportCursor) => {
    if (c) state.revision += 1;
    return read(s, n, c);
  };
  await assert.rejects(openHistory(never, "s"), /ERR_HISTORY_CHANGED/);
});

test("an answer of another revision than was asked for is not taken", async () => {
  const { read } = historyOf(130);
  const old = (await openHistory(read, "s"))!;
  const wrong = async (s: string, n?: number, c?: V2ImportCursor) => ({
    ...(await read(s, n, c)),
    import_revision: 7,
  });
  await assert.rejects(openEarlier(wrong, old), /ERR_HISTORY_CHANGED/);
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
  assert.deepEqual(parts.map((p) => [p.at, p.part.type]), [[0, "user"], [1, "steps"], [4, "assistant"]]);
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
  bad(() => v2ImportCursor({ after_ordinal: 3, block_offset: 0 }));
  assert.deepEqual(v2ImportCursor({ after_ordinal: null, block_offset: 4, import_revision: 2 }), {
    block_offset: 4,
    import_revision: 2,
  });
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
