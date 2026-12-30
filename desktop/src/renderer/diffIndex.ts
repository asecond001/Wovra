/**
 * Flat-String Index for Large Diffs (ADR-002 G2: 10 MiB / 100k lines, search p95 <= 100ms).
 *
 * - Normalizes `\r\n` and `\r` to `\n` identically to CodeMirror 6's `Text.of`, while keeping
 *   the original UTF-8 `byteLength` for exact byte accounting.
 * - Supports Unicode-safe case-insensitive search (including length-changing chars like `İ`
 *   → `i\u0307` and astral surrogate pairs like `𐐀` ↔ `𐐨`) using a single native `toLowerCase()`
 *   and a zero-string-allocation `Int32Array` offset table (< 20ms cold on 10 MiB Unicode diffs).
 * - Supports high-frequency (> 50,000 hits) match pagination & strict non-overlapping
 *   bidirectional navigation so forward and backward stepping share identical boundaries.
 */

export type DiffSectionKind = "unstaged" | "staged";

export interface DiffFileAnchor {
  name: string;
  /** 0-based line index in normalized text. */
  lineIndex: number;
  /** Character start offset in normalized `index.text` (exact CM6 doc offset). */
  fromOffset: number;
  /** Exclusive character end offset in normalized `index.text` (start of next file or end). */
  toOffset: number;
  added: number;
  removed: number;
  /** Present for segmented workspace diffs distinguishing unstaged vs staged hunks. */
  section?: DiffSectionKind;
}

export interface LowerMap {
  text: string;
  /**
   * Maps each UTF-16 code unit index in `text` (`0..text.length`) to its starting UTF-16
   * code unit index in `orig`, with `toOrig[text.length] = orig.length`.
   * Null when `text` has an exact 1:1 code-unit mapping with `orig`.
   */
  toOrig: Int32Array | null;
}

export interface DiffIndex {
  /** Line-ending normalized text (`\n` only), exact 1:1 match with CM6 doc offsets. */
  text: string;
  /** Lazily populated lowercase representation with exact original-offset mapping. */
  lower: LowerMap | null;
  /** Original raw UTF-8 byte length (before line-ending normalization). */
  byteLength: number;
  /** Number of logical lines (a single trailing LF ends the last line). */
  lineCount: number;
  /** Character start offset of each line in `text` (`length === lineCount`). */
  lineStarts: Int32Array;
  files: DiffFileAnchor[];
  added: number;
  removed: number;
}

export interface DiffMatchRange {
  from: number;
  to: number;
}

export interface DiffSearchResult {
  query: string;
  caseSensitive: boolean;
  /** Parallel typed arrays of exact `[from, to)` offsets in `index.text`. */
  froms: Int32Array;
  tos: Int32Array;
  /** Number of cached hits (`froms.length`). */
  count: number;
  /**
   * Non-overlapping match count observed (exact when `totalExact === true`,
   * lower bound `>= maxMatches + 1` when `totalExact === false` for ultra-high-frequency hits).
   */
  totalMatches: number;
  /** False when scanning stopped early past `maxMatches` to keep 10 MiB ultra-high-frequency search < 30ms. */
  totalExact: boolean;
  /** True when more matches exist beyond the cached `count` window. */
  truncated: boolean;
  /** Elapsed wall time in milliseconds. */
  elapsedMs: number;
}

const UTF8_ENCODER = new TextEncoder();

export const WORKSPACE_SECTION_UNSTAGED = "# === 未暂存变更 (Working Tree) ===";
export const WORKSPACE_SECTION_STAGED = "# === 已暂存变更 (Staged) ===";

/** Normalizes `\r\n` and bare `\r` to `\n`, matching CodeMirror 6's internal document model. */
export function normalizeDiffLineEndings(rawText: string): string {
  if (!rawText || !rawText.includes("\r")) return rawText;
  return rawText.replace(/\r\n?/g, "\n");
}

/** Builds a flat-string + Int32Array line index and file anchor table in one linear pass. */
export function buildDiffIndex(rawText: string): DiffIndex {
  if (!rawText) {
    return {
      text: "",
      lower: null,
      byteLength: 0,
      lineCount: 0,
      lineStarts: new Int32Array(0),
      files: [],
      added: 0,
      removed: 0,
    };
  }

  const byteLength = UTF8_ENCODER.encode(rawText).length;
  const text = normalizeDiffLineEndings(rawText);
  const effectiveEnd = text.endsWith("\n") ? text.length - 1 : text.length;

  let capacity = Math.max(64, Math.min(250_000, Math.ceil(text.length / 48)));
  let starts = new Int32Array(capacity);
  let lineCount = 0;

  const files: DiffFileAnchor[] = [];
  let added = 0;
  let removed = 0;
  let inHunk = false;
  let activeSection: DiffSectionKind | undefined;

  let pos = 0;
  while (pos <= effectiveEnd) {
    if (lineCount === capacity) {
      capacity *= 2;
      const grown = new Int32Array(capacity);
      grown.set(starts);
      starts = grown;
    }
    starts[lineCount] = pos;

    const nl = text.indexOf("\n", pos);
    const lineEnd = nl === -1 || nl > effectiveEnd ? effectiveEnd : nl;
    const first = text.charCodeAt(pos);

    if (first === 35 /* '#' */) {
      const line = text.slice(pos, lineEnd);
      if (line === WORKSPACE_SECTION_UNSTAGED) {
        inHunk = false;
        activeSection = "unstaged";
        if (files.length > 0 && files[files.length - 1].toOffset === effectiveEnd) {
          files[files.length - 1].toOffset = pos;
        }
      } else if (line === WORKSPACE_SECTION_STAGED) {
        inHunk = false;
        activeSection = "staged";
        if (files.length > 0 && files[files.length - 1].toOffset === effectiveEnd) {
          files[files.length - 1].toOffset = pos;
        }
      }
    } else if (first === 100 /* 'd' */ && text.startsWith("diff --git ", pos)) {
      inHunk = false;
      if (files.length > 0 && files[files.length - 1].toOffset === effectiveEnd) {
        files[files.length - 1].toOffset = pos;
      }
      const line = text.slice(pos, lineEnd);
      const bIdx = line.indexOf(" b/");
      files.push({
        name: bIdx !== -1 ? line.slice(bIdx + 3) : line,
        lineIndex: lineCount,
        fromOffset: pos,
        toOffset: effectiveEnd,
        added: 0,
        removed: 0,
        ...(activeSection ? { section: activeSection } : {}),
      });
    } else if (first === 64 /* '@' */ && text.charCodeAt(pos + 1) === 64) {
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
    text,
    lower: null,
    byteLength,
    lineCount,
    lineStarts: starts.subarray(0, lineCount),
    files,
    added,
    removed,
  };
}

/**
 * Lazily constructs a lowercase string + exact original-index map.
 *
 * - Runs a single native `orig.toLowerCase()` (preserving surrogate pairs like `𐐀` → `𐐨`).
 * - Fast path (1:1 UTF-16 length): returns `toOrig: null` with zero extra allocations.
 * - Non-1:1 Unicode path (e.g. `İ` → `i\u0307`): fills a single `Int32Array` using a tight
 *   ASCII fast-skip loop with zero intermediate string array allocations (< 20ms on 10 MiB).
 */
function getLowerMap(index: DiffIndex): LowerMap {
  if (index.lower) return index.lower;
  const orig = index.text;
  const lowerAll = orig.toLowerCase();
  const n = orig.length;

  // Fast path check: verify whether any non-ASCII code point changed UTF-16 code unit length.
  let needsMap = lowerAll.length !== n;
  if (!needsMap) {
    for (let i = 0; i < n; ) {
      const c = orig.charCodeAt(i);
      if (c < 128) {
        i++;
        continue;
      }
      const cp = orig.codePointAt(i)!;
      const cpLen = cp > 0xffff ? 2 : 1;
      const loLen = orig.slice(i, i + cpLen).toLowerCase().length;
      if (loLen !== cpLen) {
        needsMap = true;
        break;
      }
      i += cpLen;
    }
  }

  if (!needsMap) {
    index.lower = { text: lowerAll, toOrig: null };
    return index.lower;
  }

  // Non-1:1 Unicode path: reuse `lowerAll` directly and map indices with a single Int32Array.
  const map = new Int32Array(lowerAll.length + 1);
  let outPos = 0;
  let i = 0;
  while (i < n) {
    const c = orig.charCodeAt(i);
    if (c < 128) {
      map[outPos++] = i++;
      continue;
    }
    const cp = orig.codePointAt(i)!;
    const cpLen = cp > 0xffff ? 2 : 1;
    const loLen = orig.slice(i, i + cpLen).toLowerCase().length;
    if (loLen === cpLen) {
      for (let k = 0; k < cpLen; k++) {
        map[outPos++] = i + k;
      }
    } else {
      for (let k = 0; k < loLen; k++) {
        map[outPos++] = i;
      }
    }
    i += cpLen;
  }
  map[outPos] = n;
  index.lower = { text: lowerAll, toOrig: map.subarray(0, outPos + 1) };
  return index.lower;
}

function mapRangeToOrig(orig: string, lower: LowerMap, loFrom: number, loTo: number): DiffMatchRange {
  const map = lower.toOrig;
  if (!map) return { from: loFrom, to: loTo };
  const from = map[loFrom];
  if (loTo <= loFrom) return { from, to: from };
  const lastOrig = map[loTo - 1];
  const nextOrig = map[loTo];
  if (nextOrig > lastOrig) {
    return { from, to: nextOrig };
  }
  // `loTo` landed inside a multi-unit lowercase expansion (e.g. `i` of `İ` → `i\u0307`):
  // include the entire original code point.
  const code = orig.charCodeAt(lastOrig);
  const cpLen = code >= 0xd800 && code <= 0xdbff && lastOrig + 1 < orig.length ? 2 : 1;
  return { from, to: lastOrig + cpLen };
}

function mapOrigToHaystack(lower: LowerMap | null, origOffset: number, haystackLen: number): number {
  if (!lower?.toOrig) {
    return Math.max(0, Math.min(haystackLen, origOffset));
  }
  const map = lower.toOrig;
  let lo = 0;
  let hi = map.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (map[mid] < origOffset) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * Searches `index` using V8's SIMD-accelerated `String.prototype.indexOf` over the flat string.
 * Returns exact `[from, to)` offsets in normalized `index.text` (matching CM6 doc positions).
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
    return {
      query,
      caseSensitive,
      froms: new Int32Array(0),
      tos: new Int32Array(0),
      count: 0,
      totalMatches: 0,
      totalExact: true,
      truncated: false,
      elapsedMs: performance.now() - t0,
    };
  }

  const normalizedQuery = normalizeDiffLineEndings(query);
  let haystack: string;
  let needle: string;
  let lowerMap: LowerMap | null = null;

  if (caseSensitive) {
    haystack = index.text;
    needle = normalizedQuery;
  } else {
    lowerMap = getLowerMap(index);
    haystack = lowerMap.text;
    needle = normalizedQuery.toLowerCase();
  }

  let cap = 256;
  let froms = new Int32Array(cap);
  let tos = new Int32Array(cap);
  let count = 0;
  let totalMatches = 0;
  let totalExact = true;
  let pos = 0;
  const step = Math.max(1, needle.length);
  // P2 #8: Cap post-window counting scan so 10 MiB of `'a'` searching `'a'` (10M+ hits)
  // never blocks the UI thread (>100ms); exact up to `maxMatches + 1000`, then `50,000+`.
  const scanCap = maxMatches + 1_000;

  while (true) {
    const found = haystack.indexOf(needle, pos);
    if (found === -1) break;
    totalMatches++;
    if (count < maxMatches) {
      if (count === cap) {
        cap = Math.min(maxMatches, cap * 2);
        const nf = new Int32Array(cap);
        const nt = new Int32Array(cap);
        nf.set(froms);
        nt.set(tos);
        froms = nf;
        tos = nt;
      }
      if (lowerMap) {
        const mapped = mapRangeToOrig(index.text, lowerMap, found, found + needle.length);
        froms[count] = mapped.from;
        tos[count] = mapped.to;
      } else {
        froms[count] = found;
        tos[count] = found + needle.length;
      }
      count++;
    } else if (totalMatches >= scanCap) {
      // Check if at least one more exists to know whether total is strictly > scanCap.
      if (haystack.indexOf(needle, found + step) !== -1) {
        totalExact = false;
      }
      break;
    }
    pos = found + step;
  }

  return {
    query,
    caseSensitive,
    froms: froms.subarray(0, count),
    tos: tos.subarray(0, count),
    count,
    totalMatches,
    totalExact,
    truncated: totalMatches > count,
    elapsedMs: performance.now() - t0,
  };
}

/**
 * Finds the next or previous non-overlapping match relative to `currentRange`, adhering
 * strictly to the exact same non-overlapping left-to-right match boundaries as `searchDiffIndex`
 * in BOTH forward and backward directions (including wrap-around).
 *
 * Optionally accepts `cachedTail` (the end of the cached `searchDiffIndex` window) to avoid
 * rescanning the first 50,000 matches when stepping backward in high-frequency results.
 */
export function findAdjacentMatch(
  index: DiffIndex,
  query: string,
  current: number | DiffMatchRange,
  direction: "next" | "prev",
  caseSensitive = false,
  cached?: { froms: Int32Array; tos: Int32Array }
): DiffMatchRange | null {
  if (!query || !index.text) return null;
  const normalizedQuery = normalizeDiffLineEndings(query);
  let haystack: string;
  let needle: string;
  let lowerMap: LowerMap | null = null;

  if (caseSensitive) {
    haystack = index.text;
    needle = normalizedQuery;
  } else {
    lowerMap = getLowerMap(index);
    haystack = lowerMap.text;
    needle = normalizedQuery.toLowerCase();
  }

  const step = Math.max(1, needle.length);
  const toRange = (found: number): DiffMatchRange =>
    lowerMap
      ? mapRangeToOrig(index.text, lowerMap, found, found + needle.length)
      : { from: found, to: found + needle.length };

  const curFrom = typeof current === "number" ? current : current.from;
  const curTo = typeof current === "number" ? current + step : current.to;
  const hFrom = mapOrigToHaystack(lowerMap, curFrom, haystack.length);
  const hTo = mapOrigToHaystack(lowerMap, curTo, haystack.length);

  if (direction === "next") {
    // Non-overlapping: start strictly at `hTo` (the end of the current match), NEVER `hFrom + 1`.
    let found = haystack.indexOf(needle, hTo);
    if (found === -1) found = haystack.indexOf(needle, 0); // wrap around to match #0
    return found === -1 ? null : toRange(found);
  }

  // O(1) exact backward lookup for single-code-unit needles (every match is non-overlapping!).
  if (step === 1) {
    let found = hFrom > 0 ? haystack.lastIndexOf(needle, hFrom - 1) : -1;
    if (found === -1) found = haystack.lastIndexOf(needle);
    return found === -1 ? null : toRange(found);
  }

  // Backward direction for multi-code-unit needles: scan non-overlapping boundaries left-to-right
  // so we NEVER land on an overlapping offset (e.g. `aaaaa` searching `aa` only visits `[0,2)` and `[2,4)`).
  // Fast start from the end of `cached` if `curFrom` lies past the cached window (or wrapping from 0).
  let scanPos = 0;
  let prevFound = -1;
  if (cached && cached.froms.length > 0) {
    const lastIdx = cached.froms.length - 1;
    const lastCachedFrom = mapOrigToHaystack(lowerMap, cached.froms[lastIdx], haystack.length);
    const lastCachedTo = mapOrigToHaystack(lowerMap, cached.tos[lastIdx], haystack.length);
    if (hFrom > lastCachedFrom) {
      prevFound = lastCachedFrom;
      scanPos = lastCachedTo;
    } else if (hFrom === 0 || hFrom <= mapOrigToHaystack(lowerMap, cached.froms[0], haystack.length)) {
      // Wrapping from the first match to the very last non-overlapping match in the document:
      // jump straight past the cached prefix!
      prevFound = lastCachedFrom;
      scanPos = lastCachedTo;
      while (true) {
        const f = haystack.indexOf(needle, scanPos);
        if (f === -1) break;
        prevFound = f;
        scanPos = f + step;
      }
      return prevFound === -1 ? null : toRange(prevFound);
    }
  }

  while (true) {
    const f = haystack.indexOf(needle, scanPos);
    if (f === -1 || f >= hFrom) break;
    prevFound = f;
    scanPos = f + step;
  }

  if (prevFound !== -1) return toRange(prevFound);

  // Wrap around to the very last non-overlapping match in the document.
  scanPos = 0;
  let lastFound = -1;
  while (true) {
    const f = haystack.indexOf(needle, scanPos);
    if (f === -1) break;
    lastFound = f;
    scanPos = f + step;
  }
  return lastFound === -1 ? null : toRange(lastFound);
}

/** Extracts the exact unified diff slice for a single file anchor (P2 #18 file filter). */
export function sliceFileDiff(index: DiffIndex, fileIndex: number): string {
  const file = index.files[fileIndex];
  if (!file) return index.text;
  return index.text.slice(file.fromOffset, file.toOffset);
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

/** Returns the 0-based index of the first offset `>= from` in a sorted Int32Array. */
export function lowerBoundOffset(offsets: Int32Array | number[], from: number): number {
  let lo = 0;
  let hi = offsets.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid] < from) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

export interface MatchStepState {
  /** Exact 0-based ordinal inside `[0, totalMatches)` when known, or `null` when `totalExact=false` past cached window. */
  idx: number | null;
  range: DiffMatchRange | null;
}

/**
 * Steps forward or backward across `searchResult` without ever fabricating a fake ordinal
 * when `totalExact === false` (P2 #7):
 * - Inside the cached `[0, count)` window, uses O(1) typed-array indexing.
 * - Past the cached window (or wrapping backward from 0 when `!totalExact`), strictly advances
 *   via `findAdjacentMatch` from `state.range`, returning `idx: null` until the match offset
 *   re-enters the cached window (where binary search restores the exact 0-based ordinal!).
 */
export function stepDiffMatch(
  index: DiffIndex,
  result: DiffSearchResult,
  state: MatchStepState,
  direction: "next" | "prev"
): MatchStepState {
  if (result.totalMatches === 0 || result.count === 0) {
    return { idx: null, range: null };
  }

  // Fast exact path: every match lives inside `result.froms`.
  if (result.totalExact && !result.truncated) {
    const cur = state.idx ?? 0;
    const delta = direction === "next" ? 1 : -1;
    const nextIdx = ((cur + delta) % result.count + result.count) % result.count;
    return { idx: nextIdx, range: { from: result.froms[nextIdx], to: result.tos[nextIdx] } };
  }

  // Fast O(1) cached-window step when staying strictly inside `[0, result.count)`.
  if (state.idx !== null) {
    if (direction === "next" && state.idx + 1 < result.count) {
      const nextIdx = state.idx + 1;
      return { idx: nextIdx, range: { from: result.froms[nextIdx], to: result.tos[nextIdx] } };
    }
    if (direction === "prev" && state.idx > 0 && state.idx <= result.count) {
      const nextIdx = state.idx - 1;
      return { idx: nextIdx, range: { from: result.froms[nextIdx], to: result.tos[nextIdx] } };
    }
  }

  const anchor = state.range ?? { from: result.froms[0], to: result.tos[0] };
  const nextRange = findAdjacentMatch(
    index,
    result.query,
    anchor,
    direction,
    result.caseSensitive,
    { froms: result.froms, tos: result.tos }
  );
  if (!nextRange) {
    return { idx: null, range: null };
  }

  // Check in O(log count) whether `nextRange` landed back inside the cached `[0, count)` window.
  const k = lowerBoundOffset(result.froms, nextRange.from);
  if (k < result.count && result.froms[k] === nextRange.from && result.tos[k] === nextRange.to) {
    return { idx: k, range: nextRange };
  }

  // If total is exact (`totalExact === true`, e.g. 50,001 matches with 50,000 cached), compute exact ordinal;
  // otherwise keep `idx: null` so UI never fabricates an internal ordinal like `50,999`.
  if (result.totalExact && state.idx !== null) {
    const delta = direction === "next" ? 1 : -1;
    const nextIdx =
      ((state.idx + delta) % result.totalMatches + result.totalMatches) % result.totalMatches;
    return { idx: nextIdx, range: nextRange };
  }
  return { idx: null, range: nextRange };
}
