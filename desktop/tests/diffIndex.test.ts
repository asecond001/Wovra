import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { test } from "node:test";
import {
  buildDiffIndex,
  findAdjacentMatch,
  lineIndexAtOffset,
  lowerBoundOffset,
  searchDiffIndex,
  sliceFileDiff,
  stepDiffMatch,
  WORKSPACE_SECTION_STAGED,
  WORKSPACE_SECTION_UNSTAGED,
} from "../src/renderer/diffIndex";

/** Generates the exact 10 MiB / 100,000-line / 100-file ADR-002 G2 benchmark fixture. */
function make10MiBDiff(): { diff: string; bytes: number; lineCount: number; fileCount: number; bodyLineCount: number } {
  const bytes = 10 * 1024 * 1024;
  const lineCount = 100_000;
  const fileCount = 100;
  const bodyLinesPerFile = lineCount / fileCount - 4;
  const bodyLineCount = fileCount * bodyLinesPerFile;

  const headers = Array.from({ length: fileCount }, (_, index) => {
    const name = `src/module-${String(index).padStart(3, "0")}.txt`;
    const hunkLines = (bodyLinesPerFile / 3) * 2;
    return `diff --git a/${name} b/${name}\n--- a/${name}\n+++ b/${name}\n@@ -1,${hunkLines} +1,${hunkLines} @@\n`;
  });
  const bodyBytes = bytes - headers.reduce((sum, header) => sum + header.length, 0);
  const baseWidth = Math.floor(bodyBytes / bodyLineCount);
  const extraLines = bodyBytes % bodyLineCount;
  const parts: string[] = [];
  let row = 0;
  for (const header of headers) {
    parts.push(header);
    for (let index = 0; index < bodyLinesPerFile; index++, row++) {
      const prefix = "-+ "[index % 3];
      const tag = index === 0 ? " file-marker" : "";
      const content = `${prefix}item-${String(row).padStart(5, "0")}${tag} sample payload `;
      const fill = "0123456789abcdefghijklmnopqrstuvwxyz".repeat(3);
      parts.push(content.padEnd(baseWidth + Number(row < extraLines) - 1, fill), "\n");
    }
  }
  return { diff: parts.join(""), bytes, lineCount, fileCount, bodyLineCount };
}

test("CM6 flat-string diff index handles 10 MiB / 100k lines (case-sensitive & case-insensitive) within 100ms G2 budget", () => {
  const { diff, bytes, lineCount, fileCount, bodyLineCount } = make10MiBDiff();
  assert.equal(Buffer.byteLength(diff), bytes);

  const indexStart = performance.now();
  const index = buildDiffIndex(diff);
  const indexMs = performance.now() - indexStart;

  assert.equal(index.byteLength, bytes);
  assert.equal(index.lineCount, lineCount);
  assert.equal(index.files.length, fileCount);
  assert.equal(index.files[0].name, "src/module-000.txt");
  assert.equal(index.files[99].name, "src/module-099.txt");
  assert.equal(lineIndexAtOffset(index, index.files[50].fromOffset), index.files[50].lineIndex);

  const queries = [
    { text: "item-00000", expected: 1 },
    { text: "file-marker", expected: fileCount },
    { text: `item-${bodyLineCount - 1}`, expected: 1 },
    { text: "absent-term", expected: 0 },
  ];

  // Case-sensitive benchmark
  const csSamples: number[] = [];
  for (let i = 0; i < 16; i++) {
    const q = queries[i % queries.length];
    const res = searchDiffIndex(index, q.text, { caseSensitive: true });
    assert.equal(res.totalMatches, q.expected);
    if (res.count > 0) {
      const lineNo = lineIndexAtOffset(index, res.froms[0]);
      assert.ok(lineNo >= 0 && lineNo < lineCount);
      assert.equal(lowerBoundOffset(res.froms, res.froms[0]), 0);
    }
    if (i >= 4) csSamples.push(res.elapsedMs);
  }

  // Case-insensitive benchmark (warmup builds lazy lowercase map once; subsequent searches stay << 100ms)
  const ciSamples: number[] = [];
  for (let i = 0; i < 16; i++) {
    const q = queries[i % queries.length];
    const res = searchDiffIndex(index, q.text.toUpperCase(), { caseSensitive: false });
    assert.equal(res.totalMatches, q.expected);
    if (i >= 4) ciSamples.push(res.elapsedMs);
  }

  csSamples.sort((a, b) => a - b);
  ciSamples.sort((a, b) => a - b);
  const csP95 = csSamples[Math.ceil(0.95 * csSamples.length) - 1];
  const ciP95 = ciSamples[Math.ceil(0.95 * ciSamples.length) - 1];
  console.log(
    `  • CM6 flat-string 10 MiB diff benchmark: index=${indexMs.toFixed(2)}ms cs_p95=${csP95.toFixed(2)}ms ci_p95=${ciP95.toFixed(2)}ms (budget <=100ms)`
  );
  assert.ok(csP95 <= 100, `expected 10 MiB CS search p95 <= 100ms, got ${csP95.toFixed(2)}ms`);
  assert.ok(ciP95 <= 100, `expected 10 MiB CI search p95 <= 100ms, got ${ciP95.toFixed(2)}ms`);
});

test("diffIndex normalizes CRLF/CR identically to CM6 and preserves exact Unicode case-insensitive offsets", () => {
  const crlf = "diff --git a/a.ts b/a.ts\r\n@@ -1,2 +1,2 @@\r\n-İstanbul alpha\r\n+İSTANBUL beta\r\n";
  const idx = buildDiffIndex(crlf);
  assert.equal(idx.byteLength, Buffer.byteLength(crlf));
  assert.equal(idx.lineCount, 4);
  assert.equal(idx.text.includes("\r"), false);
  assert.equal(idx.files.length, 1);
  assert.equal(idx.files[0].fromOffset, 0);

  // `İ` (U+0130, 1 UTF-16 code unit) lowercases to `i\u0307` (2 UTF-16 code units).
  // Search for "beta" after `İSTANBUL` must map back to the EXACT original offset in `idx.text`!
  const betaHit = searchDiffIndex(idx, "BETA", { caseSensitive: false });
  assert.equal(betaHit.count, 1);
  assert.equal(idx.text.slice(betaHit.froms[0], betaHit.tos[0]), "beta");

  const istanbulHit = searchDiffIndex(idx, "i\u0307stanbul", { caseSensitive: false });
  assert.equal(istanbulHit.count, 2);
  assert.equal(idx.text.slice(istanbulHit.froms[0], istanbulHit.tos[0]), "İstanbul");
  assert.equal(idx.text.slice(istanbulHit.froms[1], istanbulHit.tos[1]), "İSTANBUL");

  // P1 #3: Astral / surrogate-pair case folding (`𐐀` U+10400 ↔ `𐐨` U+10428) right after `İ`
  const astral = buildDiffIndex("İ𐐀");
  const deseretHit = searchDiffIndex(astral, "𐐨", { caseSensitive: false });
  assert.equal(deseretHit.totalMatches, 1);
  assert.equal(deseretHit.froms[0], 1);
  assert.equal(deseretHit.tos[0], 3);
  assert.equal(astral.text.slice(deseretHit.froms[0], deseretHit.tos[0]), "𐐀");
});

test("10 MiB Unicode diff starting with İ and astral 𐐀 completes cold case-insensitive search < 100ms (P1 #3)", () => {
  const { diff } = make10MiBDiff();
  const unicodeDiff = `diff --git a/İ𐐀.ts b/İ𐐀.ts\n@@ -1 +1 @@\n+İ𐐀 marker\n${diff}`;
  const idx = buildDiffIndex(unicodeDiff);

  const coldStart = performance.now();
  const hit = searchDiffIndex(idx, "𐐨", { caseSensitive: false });
  const coldMs = performance.now() - coldStart;
  console.log(`  • 10 MiB Unicode (İ + 𐐀) cold CI search: ${coldMs.toFixed(2)}ms (budget <=100ms)`);
  assert.equal(hit.totalMatches, 3);
  assert.equal(idx.text.slice(hit.froms[0], hit.tos[0]), "𐐀");
  assert.ok(coldMs <= 100, `expected 10 MiB Unicode cold CI search <= 100ms, got ${coldMs.toFixed(2)}ms`);

  const warmHit = searchDiffIndex(idx, "FILE-MARKER", { caseSensitive: false });
  assert.equal(warmHit.totalMatches, 100);
  assert.ok(warmHit.elapsedMs <= 100, `expected warm CI search <= 100ms, got ${warmHit.elapsedMs.toFixed(2)}ms`);

  // P2 #8: Ultra-high-frequency 10 MiB (`İ𐐀` + 10M × 'a') searching 'a' MUST stay well under 100ms!
  const tenMillionA = buildDiffIndex(`İ𐐀${"a".repeat(10 * 1024 * 1024)}`);
  const hfStart = performance.now();
  const hfHit = searchDiffIndex(tenMillionA, "a", { caseSensitive: false });
  const hfMs = performance.now() - hfStart;
  console.log(`  • 10 MiB ultra-high-frequency (İ𐐀 + 10M 'a') cold CI search: ${hfMs.toFixed(2)}ms (budget <=100ms)`);
  assert.equal(hfHit.count, 50_000);
  assert.equal(hfHit.truncated, true);
  assert.equal(hfHit.totalExact, false);
  assert.ok(hfMs <= 100, `expected 10 MiB ultra-high-frequency cold CI search <= 100ms, got ${hfMs.toFixed(2)}ms`);

  // O(1) wrap-around prev from match #0 lands cleanly on the very last `'a'`
  const lastA = findAdjacentMatch(
    tenMillionA,
    "a",
    { from: hfHit.froms[0], to: hfHit.tos[0] },
    "prev",
    false,
    { froms: hfHit.froms, tos: hfHit.tos }
  );
  assert.ok(lastA && lastA.from === tenMillionA.text.length - 1 && lastA.to === tenMillionA.text.length);
});

test("diffIndex supports high-frequency non-overlapping bidirectional navigation & segmented sections (P2 #11, P1 #2)", () => {
  // Exact regression test from Astra P2 #11: 100,002 × 'a' searching 'aa' -> 50,001 non-overlapping matches
  const repeated = buildDiffIndex("a".repeat(100_002));
  const res = searchDiffIndex(repeated, "aa", { caseSensitive: true, maxMatches: 50_000 });
  assert.equal(res.totalMatches, 50_001);
  assert.equal(res.count, 50_000);
  assert.equal(res.truncated, true);
  assert.equal(res.froms[49_999], 99_998);
  assert.equal(res.tos[49_999], 100_000);

  const cached = { froms: res.froms, tos: res.tos };
  // Next after index 49,999 (`[99998, 100000)`) MUST be `[100000, 100002)` (NOT overlapping 99999!)
  const match50000 = findAdjacentMatch(
    repeated,
    "aa",
    { from: res.froms[49_999], to: res.tos[49_999] },
    "next",
    true,
    cached
  );
  assert.deepEqual(match50000, { from: 100_000, to: 100_002 });

  // Next after last match wraps cleanly to `[0, 2)`
  const wrappedForward = findAdjacentMatch(repeated, "aa", match50000!, "next", true, cached);
  assert.deepEqual(wrappedForward, { from: 0, to: 2 });

  // Prev from `[0, 2)` wraps cleanly to the last non-overlapping match `[100000, 100002)`
  const wrappedBackward = findAdjacentMatch(repeated, "aa", { from: 0, to: 2 }, "prev", true, cached);
  assert.deepEqual(wrappedBackward, { from: 100_000, to: 100_002 });

  // Prev from `[100000, 100002)` lands on `[99998, 100000)`
  const backTo49999 = findAdjacentMatch(repeated, "aa", wrappedBackward!, "prev", true, cached);
  assert.deepEqual(backTo49999, { from: 99_998, to: 100_000 });

  // Odd length `"aaaaa"` searching `"aa"`: non-overlapping hits are `[0,2)` & `[2,4)` — backward MUST NOT hit `[3,5)`!
  const odd = buildDiffIndex("aaaaa");
  const oddPrev = findAdjacentMatch(odd, "aa", { from: 0, to: 2 }, "prev", true);
  assert.deepEqual(oddPrev, { from: 2, to: 4 });

  // Segmented unstaged + staged workspace diff distinguishes same file cleanly
  const segmented = buildDiffIndex(
    `${WORKSPACE_SECTION_UNSTAGED}\ndiff --git a/lib.py b/lib.py\n@@ -1 +1 @@\n+unstaged\n` +
      `${WORKSPACE_SECTION_STAGED}\ndiff --git a/lib.py b/lib.py\n@@ -1 +1 @@\n+staged\n`
  );
  assert.equal(segmented.files.length, 2);
  assert.equal(segmented.files[0].section, "unstaged");
  assert.equal(segmented.files[1].section, "staged");
  const f2Slice = sliceFileDiff(segmented, 1);
  assert.match(f2Slice, /\+staged/);
  assert.doesNotMatch(f2Slice, /\+unstaged/);
});

test("stepDiffMatch navigates honestly by activeRange when totalExact=false without fabricating indices (Round 4 P2 #7)", () => {
  const index = buildDiffIndex("a".repeat(100_000));
  const res = searchDiffIndex(index, "a", { caseSensitive: false, maxMatches: 50_000 });
  assert.equal(res.count, 50_000);
  assert.equal(res.truncated, true);
  assert.equal(res.totalExact, false);

  let state: { idx: number | null; range: { from: number; to: number } | null } = {
    idx: 0,
    range: { from: res.froms[0], to: res.tos[0] },
  };

  // Step backward 1,001 times from offset 0 -> wraps to 99,999, then steps strictly by adjacency to 98,999!
  for (let i = 0; i < 1_001; i++) {
    state = stepDiffMatch(index, res, state, "prev");
    assert.equal(state.idx, null, `step ${i}: must never fabricate an index when outside cached prefix`);
  }
  assert.deepEqual(state.range, { from: 98_999, to: 99_000 });
  assert.equal(state.idx, null);

  // Step forward 1,001 times -> returns cleanly to offset 0 with exact idx=0 restored!
  for (let i = 0; i < 1_001; i++) {
    state = stepDiffMatch(index, res, state, "next");
  }
  assert.deepEqual(state.range, { from: 0, to: 1 });
  assert.equal(state.idx, 0);

  // Re-entering the cached prefix from offset 50,000 restores exact idx=49,999
  const backIntoPrefix = stepDiffMatch(
    index,
    res,
    { idx: null, range: { from: 50_000, to: 50_001 } },
    "prev"
  );
  assert.deepEqual(backIntoPrefix.range, { from: 49_999, to: 50_000 });
  assert.equal(backIntoPrefix.idx, 49_999);
});
