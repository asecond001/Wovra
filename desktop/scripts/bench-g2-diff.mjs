#!/usr/bin/env node
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import os from "node:os";
import { performance } from "node:perf_hooks";

const bytes = 10 * 1024 * 1024;
const lineCount = 100_000;
const fileCount = 100;
const bodyLinesPerFile = lineCount / fileCount - 4;
const bodyLineCount = fileCount * bodyLinesPerFile;
const warmups = 5;
const iterations = 20;
const sliceLines = 80;
const searchBudgetMs = 100;

function makeDiff() {
  const headers = Array.from({ length: fileCount }, (_, index) => {
    const name = `src/module-${String(index).padStart(3, "0")}.txt`;
    // Each triplet replaces one line and retains one context line.
    const hunkLines = (bodyLinesPerFile / 3) * 2;
    return `diff --git a/${name} b/${name}\n--- a/${name}\n+++ b/${name}\n@@ -1,${hunkLines} +1,${hunkLines} @@\n`;
  });
  // All content is ASCII. Allocate the remaining bytes across the hunk lines,
  // including their line prefixes and trailing LF bytes.
  const bodyBytes = bytes - headers.reduce((sum, header) => sum + header.length, 0);
  const baseWidth = Math.floor(bodyBytes / bodyLineCount);
  const extraLines = bodyBytes % bodyLineCount;
  const parts = [];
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
  return parts.join("");
}

function parseDiff(text) {
  const lines = text.split("\n");
  lines.pop(); // A terminal LF ends the last line.
  const anchors = [];
  for (const [lineIndex, line] of lines.entries()) {
    if (line.startsWith("diff --git ")) {
      anchors.push({ lineIndex, name: line.split(" b/")[1] });
    }
  }
  return { lines, anchors };
}

function searchDiff(lines, query) {
  let matches = 0;
  for (const line of lines) {
    if (line.includes(query)) matches++;
  }
  return matches;
}

function stats(samples) {
  const sorted = [...samples].sort((left, right) => left - right);
  const percentile = (p) => sorted[Math.ceil(p * sorted.length) - 1];
  return { samplesMs: samples, p50Ms: percentile(0.5), p95Ms: percentile(0.95) };
}

const args = process.argv.slice(2);
if (args.length > 0 && (args.length !== 2 || args[0] !== "--write-fixture" || !args[1])) {
  throw new Error("Usage: node desktop/scripts/bench-g2-diff.mjs [--write-fixture PATH]");
}

const diff = makeDiff();
assert.equal(Buffer.byteLength(diff), bytes);
const parsed = parseDiff(diff);
assert.equal(parsed.lines.length, lineCount);
assert.equal(parsed.anchors.length, fileCount);
if (args.length) writeFileSync(args[1], diff, { flag: "wx" });

const queries = [
  { text: "item-00000", matches: 1 },
  { text: "file-marker", matches: fileCount },
  { text: `item-${bodyLineCount - 1}`, matches: 1 },
  { text: "absent-term", matches: 0 },
];
const samples = { parse: [], search: [], slice: [] };
for (let index = 0; index < warmups + iterations; index++) {
  const query = queries[index % queries.length];
  const offset = (index * 7_919) % (lineCount - sliceLines + 1);

  let start = performance.now();
  const parsedSample = parseDiff(diff);
  const parseMs = performance.now() - start;
  start = performance.now();
  const matches = searchDiff(parsed.lines, query.text);
  const searchMs = performance.now() - start;
  start = performance.now();
  const visible = parsed.lines.slice(offset, offset + sliceLines);
  const sliceMs = performance.now() - start;

  assert.equal(parsedSample.lines.length, lineCount);
  assert.equal(parsedSample.anchors.length, fileCount);
  assert.equal(matches, query.matches);
  assert.equal(visible.length, sliceLines);
  if (index >= warmups) {
    samples.parse.push(parseMs);
    samples.search.push(searchMs);
    samples.slice.push(sliceMs);
  }
}

const search = stats(samples.search);
const searchWithinBudget = search.p95Ms <= searchBudgetMs;
console.log(JSON.stringify({
  scope: "Node CPU baseline for line splitting and file indexing, literal search, and viewport slicing",
  runtime: { node: process.version, os: os.platform(), release: os.release(), arch: os.arch(), cpu: os.cpus()[0]?.model },
  fixture: { bytes, lines: lineCount, files: fileCount, sha256: createHash("sha256").update(diff).digest("hex") },
  warmups,
  iterations,
  queries,
  firstSampleQueryIndex: warmups % queries.length,
  sliceLines,
  parse: stats(samples.parse),
  search,
  slice: stats(samples.slice),
  searchBudgetMs,
  searchWithinBudget,
}, null, 2));
if (!searchWithinBudget) process.exitCode = 1;
