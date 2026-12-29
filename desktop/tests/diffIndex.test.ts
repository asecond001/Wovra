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
});

test("diffIndex supports high-frequency continuation past maxMatches and per-file slicing", () => {
  const body = Array.from({ length: 40 }, (_, i) => `+needle-${i}`).join("\n");
  const diff = `diff --git a/f1.txt b/f1.txt\n@@ -1,20 +1,20 @@\n${body}\ndiff --git a/f2.txt b/f2.txt\n@@ -1,1 +1,1 @@\n+second-file\n`;
  const idx = buildDiffIndex(diff);

  // Truncated match cache (maxMatches=5) still reports totalMatches=40 and navigates past index 4
  const res = searchDiffIndex(idx, "needle", { caseSensitive: true, maxMatches: 5 });
  assert.equal(res.totalMatches, 40);
  assert.equal(res.count, 5);
  assert.equal(res.truncated, true);

  const sixth = findAdjacentMatch(idx, "needle", res.froms[4], "next", true);
  assert.ok(sixth && sixth.from > res.froms[4]);
  assert.equal(idx.text.slice(sixth.from, sixth.to), "needle");

  const f2Slice = sliceFileDiff(idx, 1);
  assert.match(f2Slice, /^diff --git a\/f2\.txt b\/f2\.txt/);
  assert.doesNotMatch(f2Slice, /f1\.txt/);
});
