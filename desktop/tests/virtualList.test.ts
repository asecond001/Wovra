import assert from "node:assert/strict";
import { test } from "node:test";
import { computeVirtualWindow, rowOffsetOf } from "../src/renderer/virtualList";

test("dynamic-height virtualizer keeps tall Markdown rows mounted across partial scroll positions", () => {
  const keys = Array.from({ length: 50 }, (_, i) => `row-${i}`);
  const heights = new Map<string, number>([
    ["row-10", 1400], // Long Markdown code block
    ["row-11", 80],
  ]);

  // Top of row-10 is at 10 * 100 = 1000px; bottom of row-10 is at 2400px.
  // Scrolling to 1900px (near the bottom of row-10) must STILL keep row-10 in the visible window!
  const win = computeVirtualWindow(keys, heights, 100, 1900, 480, 2);
  assert.ok(win.startIdx <= 10 && win.endIdx > 10, `expected row-10 mounted, got [${win.startIdx}, ${win.endIdx})`);
  assert.equal(win.firstVisibleKey, "row-10");
  assert.equal(win.firstVisibleOffset, 900);
});

test("dynamic-height anchor preserves exact row offset when older rows are prepended", () => {
  const oldKeys = ["b1", "b2", "b3"];
  const heights = new Map<string, number>([
    ["b1", 200],
    ["b2", 600],
    ["b3", 120],
  ]);
  const before = computeVirtualWindow(oldKeys, heights, 100, 350, 400, 1);
  assert.equal(before.firstVisibleKey, "b2");
  assert.equal(before.firstVisibleOffset, 150);

  // Prepend 2 older rows (default 100px each -> +200px)
  const newKeys = ["a1", "a2", ...oldKeys];
  const newTop = rowOffsetOf(newKeys, heights, 100, before.firstVisibleKey!);
  assert.equal(newTop, 400);
  // Restored scrollTop = 400 + 150 = 550 keeps b2 at the exact same pixel position!
  const after = computeVirtualWindow(newKeys, heights, 100, newTop! + before.firstVisibleOffset, 400, 1);
  assert.equal(after.firstVisibleKey, "b2");
  assert.equal(after.firstVisibleOffset, 150);
});
