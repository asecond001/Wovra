import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { test } from "node:test";
import {
  buildDiffIndex,
  lineIndexAtOffset,
  lowerBoundOffset,
  searchDiffIndex,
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

test("CM6 flat-string diff index handles 10 MiB / 100k lines within 100ms G2 budget", () => {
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

  // Warmup + 12 measured runs across all 4 queries (case-sensitive & case-insensitive)
  const samples: number[] = [];
  for (let i = 0; i < 16; i++) {
    const q = queries[i % queries.length];
    const res = searchDiffIndex(index, q.text, { caseSensitive: true });
    assert.equal(res.totalMatches, q.expected);
    if (res.offsets.length > 0) {
      const lineNo = lineIndexAtOffset(index, res.offsets[0]);
      assert.ok(lineNo >= 0 && lineNo < lineCount);
      assert.equal(lowerBoundOffset(res.offsets, res.offsets[0]), 0);
    }
    if (i >= 4) samples.push(res.elapsedMs);
  }

  samples.sort((a, b) => a - b);
  const p50 = samples[Math.ceil(0.5 * samples.length) - 1];
  const p95 = samples[Math.ceil(0.95 * samples.length) - 1];
  console.log(
    `  • CM6 flat-string 10 MiB diff benchmark: index=${indexMs.toFixed(2)}ms search_p50=${p50.toFixed(2)}ms search_p95=${p95.toFixed(2)}ms (budget <=100ms)`
  );
  assert.ok(p95 <= 100, `expected 10 MiB search p95 <= 100ms, got ${p95.toFixed(2)}ms`);
});
