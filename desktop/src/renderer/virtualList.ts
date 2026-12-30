/**
 * Measured dynamic-height virtual list helper (P1 #10).
 *
 * Uses per-row measured pixel heights + prefix-sum offsets so long Markdown code blocks
 * (hundreds or thousands of pixels tall) are never prematurely unmounted and scroll anchors
 * stay rock-steady when loading older pages, expanding steps, or resizing the window.
 */

export interface VirtualWindow {
  startIdx: number;
  endIdx: number;
  topSpacer: number;
  bottomSpacer: number;
  totalHeight: number;
  /** Key of the first row whose bottom extends past `scrollTop` (for scroll anchoring). */
  firstVisibleKey: string | null;
  /** Pixel offset from `firstVisibleKey`'s top to `scrollTop`. */
  firstVisibleOffset: number;
}

export function computeVirtualWindow(
  keys: readonly string[],
  heights: ReadonlyMap<string, number>,
  defaultHeight: number,
  scrollTop: number,
  viewportHeight: number,
  overscan: number
): VirtualWindow {
  const n = keys.length;
  if (n === 0) {
    return {
      startIdx: 0,
      endIdx: 0,
      topSpacer: 0,
      bottomSpacer: 0,
      totalHeight: 0,
      firstVisibleKey: null,
      firstVisibleOffset: 0,
    };
  }

  // Build prefix sums: `offsets[i]` is the top of row `i`, `offsets[n]` is `totalHeight`.
  const offsets = new Float64Array(n + 1);
  for (let i = 0; i < n; i++) {
    const h = heights.get(keys[i]);
    offsets[i + 1] = offsets[i] + (h !== undefined && h > 0 ? h : defaultHeight);
  }
  const totalHeight = offsets[n];
  const clampedTop = Math.max(0, Math.min(scrollTop, totalHeight));
  const viewBottom = clampedTop + Math.max(1, viewportHeight);

  // Binary search first row whose bottom (`offsets[i + 1]`) > `clampedTop`.
  let lo = 0;
  let hi = n - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid + 1] <= clampedTop) lo = mid + 1;
    else hi = mid;
  }
  const firstVisible = lo;

  // Binary search first row whose top (`offsets[i]`) >= `viewBottom`.
  lo = firstVisible;
  hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid] < viewBottom) lo = mid + 1;
    else hi = mid;
  }
  const lastVisibleExclusive = lo;

  const startIdx = Math.max(0, firstVisible - overscan);
  const endIdx = Math.min(n, lastVisibleExclusive + overscan);
  const topSpacer = offsets[startIdx];
  const bottomSpacer = Math.max(0, totalHeight - offsets[endIdx]);

  return {
    startIdx,
    endIdx,
    topSpacer,
    bottomSpacer,
    totalHeight,
    firstVisibleKey: keys[firstVisible] ?? null,
    firstVisibleOffset: clampedTop - offsets[firstVisible],
  };
}

/** Computes the exact top offset of a row key in the current prefix layout, or null if absent. */
export function rowOffsetOf(
  keys: readonly string[],
  heights: ReadonlyMap<string, number>,
  defaultHeight: number,
  targetKey: string
): number | null {
  let y = 0;
  for (let i = 0; i < keys.length; i++) {
    if (keys[i] === targetKey) return y;
    const h = heights.get(keys[i]);
    y += h !== undefined && h > 0 ? h : defaultHeight;
  }
  return null;
}

/**
 * The row to hold in place, and how far below its top the view begins. A row that always stays
 * first (`pinnedKey`) is no anchor: what is loaded goes below it, so the row after it is held.
 */
export function scrollAnchorOf(
  keys: readonly string[],
  heights: ReadonlyMap<string, number>,
  defaultHeight: number,
  win: VirtualWindow,
  pinnedKey: string
): { visibleKey: string | null; visibleDelta: number } {
  if (win.firstVisibleKey !== pinnedKey || keys[0] !== pinnedKey || keys.length < 2) {
    return { visibleKey: win.firstVisibleKey, visibleDelta: win.firstVisibleOffset };
  }
  const h = heights.get(pinnedKey);
  return {
    visibleKey: keys[1],
    visibleDelta: win.firstVisibleOffset - (h !== undefined && h > 0 ? h : defaultHeight),
  };
}
