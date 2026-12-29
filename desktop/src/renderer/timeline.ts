import type { BlockView, OrdRange, PendingBubble, V2SessionSwitch, V2Turn } from "../shared/types";

/** One entry of a conversation on screen. */
export type RowItem =
  | { kind: "block"; key: string; block: BlockView }
  | { kind: "gap"; key: string; range: OrdRange }
  | { kind: "turn"; key: string; turn: V2Turn }
  | { kind: "switch"; key: string; change: V2SessionSwitch }
  | { kind: "bubble"; key: string; bubble: PendingBubble };

/** Part of a list that is read from its end backwards. */
export interface Paged<T> {
  items: T[];
  hasMore: boolean;
}

export interface PageSource<T> {
  /** The last items before `before`, oldest first, or the last ones of all. */
  fetch(before: number | null): Promise<Paged<T>>;
  position(item: T): number;
  /** Whether it can still change, so that it has to be read again. */
  open(item: T): boolean;
}

const byPosition = <T>(src: PageSource<T>, items: T[]): T[] => {
  const all = new Map(items.map((i) => [src.position(i), i]));
  return [...all.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
};

/**
 * Reads the end of the list again: back to the last item known already and to the oldest one
 * that could still change, so that no hole is left and nothing on screen goes stale.
 */
export async function readRecent<T>(src: PageSource<T>, known: Paged<T> | null): Promise<Paged<T>> {
  let { items, hasMore } = await src.fetch(null);
  const old = known?.items ?? [];
  const wanted = Math.min(
    ...old.slice(-1).map(src.position),
    ...old.filter(src.open).map(src.position)
  );
  while (hasMore && items.length > 0 && old.length > 0 && src.position(items[0]) > wanted) {
    const page = await src.fetch(src.position(items[0]));
    items = [...page.items, ...items];
    hasMore = page.hasMore && page.items.length > 0;
  }
  return { items, hasMore };
}

/** Puts what `readRecent` returned over the older pages. What it does not have is gone. */
export function mergeRecent<T>(src: PageSource<T>, prev: Paged<T> | null, recent: Paged<T>): Paged<T> {
  const from = recent.items.length > 0 ? src.position(recent.items[0]) : -Infinity;
  const older = recent.hasMore ? (prev?.items ?? []).filter((i) => src.position(i) < from) : [];
  return {
    items: byPosition(src, [...older, ...recent.items]),
    hasMore: older.length > 0 ? prev!.hasMore : recent.hasMore,
  };
}

/** Puts one page that was read before `prev.items[0]` in front. */
export function mergeOlder<T>(src: PageSource<T>, prev: Paged<T>, page: Paged<T>): Paged<T> {
  const first = prev.items.length > 0 ? src.position(prev.items[0]) : Infinity;
  const reaches = page.items.length === 0 || src.position(page.items[0]) < first;
  return {
    items: byPosition(src, [...page.items, ...prev.items]),
    hasMore: reaches ? page.hasMore : prev.hasMore,
  };
}

/**
 * Whether a message on screen may have been answered by a turn that is not loaded yet. Turns
 * and messages have the same order, so only messages before the oldest loaded turn can.
 */
export function needsOlderTurns(blocks: BlockView[], turns: Paged<V2Turn>): boolean {
  if (!turns.hasMore) return false;
  const loaded = new Set(turns.items.map((t) => t.turn_id));
  for (const b of blocks) {
    if (!b.submitCommandId) continue;
    // The first one that has a turn: everything before it had none, or this returned already.
    return !loaded.has(b.submitCommandId);
  }
  return false;
}

/**
 * Everything of a conversation in its order.
 *
 * - A message the local engine answered is shown once, with its answer, where the message is.
 * - A turn whose message is not confirmed yet comes last. One whose message is nowhere, e.g.
 *   because it was taken back, stays between the turns around it.
 * - A change of the runtime comes before the first turn that was sent after it.
 */
export function buildRows(data: {
  blocks: BlockView[];
  gaps: OrdRange[];
  bubbles: PendingBubble[];
  /** Whether there are messages before `blocks`. */
  hasMoreBlocks: boolean;
  turns: Paged<V2Turn>;
  switches: V2SessionSwitch[];
}): RowItem[] {
  const turns = new Map(data.turns.items.map((t) => [t.turn_id, t]));
  const turnRow = (turn: V2Turn): RowItem => ({ kind: "turn", key: `turn:${turn.turn_id}`, turn });

  const confirmed: RowItem[] = [];
  const placed = new Set<string>();
  const minLoaded = data.blocks[0]?.ord ?? 0;
  const gaps = data.gaps.filter((g) => g.end + 1 >= minLoaded).sort((a, b) => a.start - b.start);
  const pushGap = (range: OrdRange) =>
    confirmed.push({ kind: "gap", key: `gap:${range.start}-${range.end}`, range });
  for (const block of data.blocks) {
    while (gaps.length > 0 && gaps[0].end < block.ord) pushGap(gaps.shift()!);
    const turn = block.submitCommandId ? turns.get(block.submitCommandId) : undefined;
    if (turn && !placed.has(turn.turn_id)) {
      placed.add(turn.turn_id);
      confirmed.push(turnRow(turn));
    } else if (!turn) {
      confirmed.push({ kind: "block", key: `blk:${block.ord}:${block.blockId}`, block });
    }
  }
  gaps.forEach(pushGap);

  const waiting = new Set(data.bubbles.map((b) => b.commandId));
  const top: RowItem[] = [];
  const last: RowItem[] = [];
  const beforeFirst: RowItem[] = [];
  const after = new Map<string, RowItem[]>();
  let previous: string | null = null;
  for (const turn of [...turns.values()].sort((a, b) => a.ord - b.ord)) {
    if (placed.has(turn.turn_id)) {
      previous = turn.turn_id;
    } else if (waiting.has(turn.turn_id) || placed.size === 0) {
      last.push(turnRow(turn));
    } else if (previous !== null) {
      after.set(previous, [...(after.get(previous) ?? []), turnRow(turn)]);
    } else {
      // Before the first one on screen: its surroundings may still have to be loaded.
      (data.hasMoreBlocks ? top : beforeFirst).push(turnRow(turn));
    }
  }

  const ordered: RowItem[] = [...top];
  let first = true;
  for (const row of confirmed) {
    if (row.kind === "turn" && first) {
      ordered.push(...beforeFirst);
      first = false;
    }
    ordered.push(row);
    if (row.kind === "turn") ordered.push(...(after.get(row.turn.turn_id) ?? []));
  }
  ordered.push(...last);

  const oldest = data.turns.items[0]?.created_at_ms ?? 0;
  const switches = data.switches
    // Those from before the loaded turns come with the turns around them.
    .filter((s) => !data.turns.hasMore || s.created_at_ms >= oldest)
    .sort((a, b) => a.created_at_ms - b.created_at_ms || a.id - b.id);
  const out: RowItem[] = [];
  const pushSwitch = (change: V2SessionSwitch) =>
    out.push({ kind: "switch", key: `switch:${change.id}`, change });
  for (const row of ordered) {
    while (
      row.kind === "turn" &&
      switches.length > 0 &&
      switches[0].created_at_ms <= row.turn.created_at_ms
    ) {
      pushSwitch(switches.shift()!);
    }
    out.push(row);
  }
  switches.forEach(pushSwitch);
  for (const bubble of data.bubbles) {
    if (!turns.has(bubble.commandId)) {
      out.push({ kind: "bubble", key: `bub:${bubble.commandId}`, bubble });
    }
  }
  return out;
}
