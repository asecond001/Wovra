/**
 * Flat-String Index for Large Diffs (ADR-002 G2: 10 MiB / 100k lines, search p95 <= 100ms).
 *
 * Avoids scanning CodeMirror's B-tree Rope via `SearchCursor` (which takes 290-710ms on 10 MiB).
 * Instead keeps the flat string + precomputed `Int32Array` line start offsets, performs native
 * V8 `String.prototype.indexOf` search, and maps hits to CM6 document offsets & line numbers
 * via binary search in O(log N).
 */

export interface DiffFileAnchor {
  name: string;
  /** 0-based line index. */
  lineIndex: number;
  /** Character offset in the flat diff string (matches CM6 doc offset). */
  fromOffset: number;
  added: number;
  removed: number;
}

export interface DiffIndex {
  text: string;
  /** Lazily populated lowercase copy for case-insensitive search. */
  textLower: string | null;
  /** UTF-8 byte length. */
  byteLength: number;
  /** Number of logical lines (trailing LF ends the last line, does not add an empty one). */
  lineCount: number;
  /** Character start offset of each line (`length === lineCount`). */
  lineStarts: Int32Array;
  files: DiffFileAnchor[];
  added: number;
  removed: number;
}

export interface DiffSearchResult {
  query: string;
  caseSensitive: boolean;
  /** Character offsets of matches in `index.text`. */
  offsets: number[];
  /** Total match count (may exceed `offsets.length` only if `maxMatches` cap was hit). */
  totalMatches: number;
  /** Elapsed wall time in milliseconds. */
  elapsedMs: number;
}

const UTF8_ENCODER = new TextEncoder();

/** Builds a flat-string + Int32Array line index and file anchor table in one linear pass. */
export function buildDiffIndex(rawText: string): DiffIndex {
  if (!rawText) {
    return {
      text: "",
      textLower: null,
      byteLength: 0,
      lineCount: 0,
      lineStarts: new Int32Array(0),
      files: [],
      added: 0,
      removed: 0,
    };
  }

  const byteLength = UTF8_ENCODER.encode(rawText).length;
  const effectiveEnd = rawText.endsWith("\n") ? rawText.length - 1 : rawText.length;

  // Estimate capacity to avoid frequent TypedArray reallocations on 100k-line diffs.
  let capacity = Math.max(64, Math.min(250_000, Math.ceil(rawText.length / 48)));
  let starts = new Int32Array(capacity);
  let lineCount = 0;

  const files: DiffFileAnchor[] = [];
  let added = 0;
  let removed = 0;
  let inHunk = false;

  let pos = 0;
  while (pos <= effectiveEnd) {
    if (lineCount === capacity) {
      capacity *= 2;
      const grown = new Int32Array(capacity);
      grown.set(starts);
      starts = grown;
    }
    starts[lineCount] = pos;

    const nl = rawText.indexOf("\n", pos);
    const lineEnd = nl === -1 || nl > effectiveEnd ? effectiveEnd : nl;
    const first = rawText.charCodeAt(pos);

    // Fast first-char dispatch avoids substring allocation on >99% of lines.
    if (first === 100 /* 'd' */ && rawText.startsWith("diff --git ", pos)) {
      inHunk = false;
      const line = rawText.slice(pos, lineEnd);
      const bIdx = line.indexOf(" b/");
      files.push({
        name: bIdx !== -1 ? line.slice(bIdx + 3) : line,
        lineIndex: lineCount,
        fromOffset: pos,
        added: 0,
        removed: 0,
      });
    } else if (first === 64 /* '@' */ && rawText.charCodeAt(pos + 1) === 64) {
      inHunk = true;
    } else if (inHunk && first === 43 /* '+' */) {
      added++;
      if (files.length > 0) files[files.length - 1].added++;
    } else if (inHunk && first === 45 /* '-' */) {
      removed++;
      if (files.length > 0) files[files.length - 1].removed++;
    }

    lineCount++;
    if (nl === -1 || nl >= effectiveEnd) break;
    pos = nl + 1;
  }

  return {
    text: rawText,
    textLower: null,
    byteLength,
    lineCount,
    lineStarts: starts.subarray(0, lineCount),
    files,
    added,
    removed,
  };
}

/**
 * Searches `index` using V8's SIMD-accelerated `String.prototype.indexOf` over the flat string.
 * Returns match offsets ready for direct CodeMirror 6 `scrollIntoView` and viewport decoration.
 */
export function searchDiffIndex(
  index: DiffIndex,
  query: string,
  options?: { caseSensitive?: boolean; maxMatches?: number }
): DiffSearchResult {
  const t0 = performance.now();
  const caseSensitive = options?.caseSensitive ?? false;
  const maxMatches = options?.maxMatches ?? 50_000;

  if (!query || index.text.length === 0) {
    return { query, caseSensitive, offsets: [], totalMatches: 0, elapsedMs: performance.now() - t0 };
  }

  let haystack: string;
  let needle: string;
  if (caseSensitive) {
    haystack = index.text;
    needle = query;
  } else {
    if (index.textLower === null) {
      index.textLower = index.text.toLowerCase();
    }
    haystack = index.textLower;
    needle = query.toLowerCase();
  }

  const offsets: number[] = [];
  let totalMatches = 0;
  let pos = 0;
  const step = Math.max(1, needle.length);

  while (true) {
    const found = haystack.indexOf(needle, pos);
    if (found === -1) break;
    totalMatches++;
    if (offsets.length < maxMatches) {
      offsets.push(found);
    }
    pos = found + step;
  }

  return {
    query,
    caseSensitive,
    offsets,
    totalMatches,
    elapsedMs: performance.now() - t0,
  };
}

/** Maps a character offset in `index.text` to a 0-based line index via binary search in O(log N). */
export function lineIndexAtOffset(index: DiffIndex, offset: number): number {
  const starts = index.lineStarts;
  let lo = 0;
  let hi = starts.length - 1;
  if (hi < 0) return 0;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (starts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(0, hi);
}

/** Returns the 0-based index of the first offset `>= from` in a sorted offsets array. */
export function lowerBoundOffset(offsets: number[], from: number): number {
  let lo = 0;
  let hi = offsets.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid] < from) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}
