import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildRows,
  mergeOlder,
  mergeRecent,
  needsOlderTurns,
  readRecent,
  type Paged,
  type PageSource,
  type RowItem,
} from "../src/renderer/timeline";
import type { BlockView, PendingBubble, V2SessionSwitch, V2Turn } from "../src/shared/types";

const turn = (n: number, over: Partial<V2Turn> = {}) =>
  ({
    turn_id: `cmd-${n}`,
    ord: n * 10,
    prompt: `question ${n}`,
    status: "completed",
    created_at_ms: n * 1000,
    finished_at_ms: n * 1000 + 1,
    ...over,
  }) as V2Turn;
const block = (ord: number, command: string | null) =>
  ({ blockId: `b${ord}`, ord, text: `text ${ord}`, submitCommandId: command }) as BlockView;
const bubble = (command: string) => ({ commandId: command }) as PendingBubble;
const change = (id: number, at: number) =>
  ({ id, created_at_ms: at, handoff_state: null }) as V2SessionSwitch;

const name = (r: RowItem) =>
  r.kind === "turn"
    ? r.turn.turn_id
    : r.kind === "block"
      ? `block ${r.block.ord}`
      : r.kind === "switch"
        ? `switch ${r.change.id}`
        : r.kind === "bubble"
          ? `bubble ${r.bubble.commandId}`
          : `gap ${r.range.start}`;
const rows = (data: Partial<Parameters<typeof buildRows>[0]>) =>
  buildRows({
    blocks: [],
    gaps: [],
    bubbles: [],
    hasMoreBlocks: false,
    turns: { items: [], hasMore: false },
    switches: [],
    ...data,
  }).map(name);

/** wovrad's side of a paged list. */
function served(all: V2Turn[]): PageSource<V2Turn> & { asked: (number | null)[] } {
  const asked: (number | null)[] = [];
  return {
    asked,
    fetch: async (before) => {
      asked.push(before);
      const older = all.filter((t) => before === null || t.ord < before);
      return { items: older.slice(-50), hasMore: older.length > 50 };
    },
    position: (t) => t.ord,
    open: (t) => t.finished_at_ms === null,
  };
}

test("51 answered messages stay in order and appear once while paging back", async () => {
  const all = Array.from({ length: 51 }, (_, i) => turn(i + 1));
  const src = served(all);
  // All of them were confirmed by the Home, with messages of others in between.
  const blocks = all.flatMap((t, i) => [
    block(2 * i + 1, t.turn_id),
    ...(i % 10 === 0 ? [block(2 * i + 2, null)] : []),
  ]);
  const page = (before: number) => blocks.filter((b) => b.ord < before).slice(-20);
  const switches = [change(1, 500), change(2, 25_500)];

  let turns: Paged<V2Turn> = mergeRecent(src, null, await readRecent(src, null));
  assert.deepEqual([turns.items.length, turns.hasMore], [50, true]);
  let shown = page(Infinity);
  assert.equal(needsOlderTurns(shown, turns), false);
  // Back to the very first one, the way the button does it.
  while (shown.length < blocks.length || turns.hasMore) {
    const got = rows({ blocks: shown, hasMoreBlocks: shown.length < blocks.length, turns, switches });
    assert.equal(new Set(got).size, got.length, "nothing twice");
    assert.ok(got.every((r) => r !== "switch 1") || !turns.hasMore);
    shown = [...page(shown[0].ord), ...shown];
    if (turns.hasMore) turns = mergeOlder(src, turns, await src.fetch(turns.items[0].ord));
  }
  const got = rows({ blocks: shown, turns, switches });
  const expected = all.flatMap((t, i) => [
    ...(i === 0 ? ["switch 1"] : []),
    ...(i === 25 ? ["switch 2"] : []),
    t.turn_id,
    ...(i % 10 === 0 ? [`block ${2 * i + 2}`] : []),
  ]);
  assert.deepEqual(got, expected);
});

test("the question of a turn that is not loaded yet asks for older turns", () => {
  const blocks = [block(1, "cmd-1"), block(2, "cmd-2")];
  assert.equal(needsOlderTurns(blocks, { items: [turn(2)], hasMore: true }), true);
  assert.equal(needsOlderTurns(blocks, { items: [turn(2)], hasMore: false }), false);
  assert.equal(needsOlderTurns(blocks, { items: [turn(1), turn(2)], hasMore: true }), false);
  assert.equal(needsOlderTurns([block(1, null)], { items: [turn(2)], hasMore: true }), false);
});

test("unconfirmed turns come last, withdrawn ones between their neighbours", () => {
  const turns = { items: [1, 2, 3, 4].map((n) => turn(n)), hasMore: false };
  const blocks = [block(1, "cmd-1"), block(2, "cmd-3"), block(3, null)];
  assert.deepEqual(
    rows({ blocks, turns, bubbles: [bubble("cmd-4"), bubble("cmd-home")], switches: [change(1, 3500)] }),
    ["cmd-1", "cmd-2", "cmd-3", "block 3", "switch 1", "cmd-4", "bubble cmd-home"]
  );
  // Without any Home everything is in the order in which it was sent.
  assert.deepEqual(rows({ turns, bubbles: [bubble("cmd-1")] }), ["cmd-1", "cmd-2", "cmd-3", "cmd-4"]);
  // Older ones than the first message on screen are not put between the messages.
  assert.deepEqual(rows({ blocks: [block(8, null), block(9, "cmd-2")], turns, hasMoreBlocks: true }), [
    "cmd-1",
    "block 8",
    "cmd-2",
    "cmd-3",
    "cmd-4",
  ]);
});

test("reading the end again leaves no hole and refreshes what was still open", async () => {
  const all = Array.from({ length: 60 }, (_, i) => turn(i + 1));
  const known = { items: [turn(1, { finished_at_ms: null }), turn(2)], hasMore: false };
  const src = served(all);
  const merged = mergeRecent(src, known, await readRecent(src, known));
  assert.equal(merged.items.length, 60);
  assert.deepEqual([merged.items[0].finished_at_ms, merged.hasMore], [1001, false]);

  // Nothing new: one page is enough, and what was paged in before stays.
  const again = served(all);
  const kept = mergeRecent(again, merged, await readRecent(again, merged));
  assert.deepEqual([again.asked.length, kept.items.length, kept.hasMore], [1, 60, false]);
  // Deleted meanwhile.
  const less = served(all.slice(0, 30));
  assert.equal(mergeRecent(less, kept, await readRecent(less, kept)).items.length, 30);
});
