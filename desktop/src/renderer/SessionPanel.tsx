import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import type {
  BlockAuthor,
  BlockView,
  BubbleState,
  OrdRange,
  PendingBubble,
  ReplicaStats,
} from "../shared/types";
import type { DraftStore } from "./draft";
import { errorText } from "./errors";
import { useIme } from "./ime";

export const SESSION = "main";
const ROW_ESTIMATE_PX = 94;
const OVERSCAN = 12;
const MAX_BLOCK_CHARS = 500;

const AUTHORS: Record<BlockAuthor, string> = { user: "你", agent: "Agent", unspecified: "未标注" };

const BUBBLE_STATES: Record<BubbleState, { label: string; tone: string }> = {
  saved: { label: "已落盘", tone: "info" },
  sent: { label: "已发送", tone: "info" },
  accepted: { label: "已接受", tone: "ok" },
  rejected: { label: "被拒绝", tone: "danger" },
  withdrawn: { label: "已撤回", tone: "" },
  needsReview: { label: "待复核", tone: "warn" },
};

type RowItem =
  | { kind: "block"; key: string; block: BlockView }
  | { kind: "gap"; key: string; range: OrdRange }
  | { kind: "bubble"; key: string; bubble: PendingBubble };

export interface Timeline {
  blocks: BlockView[];
  gaps: OrdRange[];
  bubbles: PendingBubble[];
  stats: ReplicaStats | null;
  hasMore: boolean;
  loading: boolean;
  load(): Promise<void>;
  loadOlder(): Promise<void>;
  refreshAux(): Promise<ReplicaStats>;
  refreshTail(): Promise<void>;
}

/** Timeline data lives above the layout tree, so switching tabs does not reload it. */
export function useTimeline(onStatus: (text: string) => void): Timeline {
  const [blocks, setBlocks] = useState<BlockView[]>([]);
  const [gaps, setGaps] = useState<OrdRange[]>([]);
  const [bubbles, setBubbles] = useState<PendingBubble[]>([]);
  const [stats, setStats] = useState<ReplicaStats | null>(null);
  const [hasMore, setHasMore] = useState(true);
  const [loading, setLoading] = useState(false);
  const busy = useRef(false);
  const lastGeneration = useRef<number | null>(null);

  const refreshAux = useCallback(async () => {
    const [b, s] = await Promise.all([window.wovra.bubbles(SESSION), window.wovra.stats(SESSION)]);
    setBubbles(b);
    setStats(s);
    return s;
  }, []);

  const load = useCallback(async () => {
    const [page, s] = await Promise.all([window.wovra.page(SESSION, null, 60), refreshAux()]);
    lastGeneration.current = s.generation;
    setBlocks(page.blocks);
    setGaps(page.gaps);
    setHasMore(page.hasMore);
  }, [refreshAux]);

  const tailInFlight = useRef(false);
  /** Merges newly synced tail blocks (e.g. from Home / phone follow-up); resets if replica generation moved. */
  const refreshTail = useCallback(async () => {
    if (tailInFlight.current) return;
    tailInFlight.current = true;
    try {
      const [page, s] = await Promise.all([window.wovra.page(SESSION, null, 60), refreshAux()]);
      const reset = lastGeneration.current !== null && s.generation !== lastGeneration.current;
      lastGeneration.current = s.generation;
      if (reset) {
        setBlocks(page.blocks);
        setGaps(page.gaps);
        setHasMore(page.hasMore);
        return;
      }
      const tailMax = page.blocks[page.blocks.length - 1]?.ord ?? 0;
      const tailMin = page.blocks[0]?.ord ?? 0;
      setBlocks((prev) => {
        const prevMax = prev[prev.length - 1]?.ord ?? 0;
        if (prev.length > 0 && tailMax < prevMax) return page.blocks;
        return mergeBy(prev, page.blocks, (b) => b.ord);
      });
      setGaps((prev) =>
        mergeBy(
          prev.filter((g) => g.end < tailMin),
          page.gaps,
          (g) => g.start
        )
      );
    } finally {
      tailInFlight.current = false;
    }
  }, [refreshAux]);

  const loadOlder = useCallback(async () => {
    if (busy.current || !hasMore || blocks.length === 0) return;
    busy.current = true;
    setLoading(true);
    try {
      const t0 = performance.now();
      const page = await window.wovra.page(SESSION, blocks[0].ord, 60);
      setHasMore(page.hasMore);
      setBlocks((prev) => mergeBy(page.blocks, prev, (b) => b.ord));
      setGaps((prev) => mergeBy(prev, page.gaps, (g) => g.start));
      onStatus(`向上翻页 60 块耗时 ${(performance.now() - t0).toFixed(2)} ms`);
    } catch (err) {
      onStatus(`翻页失败: ${errorText(err)}`);
    } finally {
      busy.current = false;
      setLoading(false);
    }
  }, [blocks, hasMore, onStatus]);

  return { blocks, gaps, bubbles, stats, hasMore, loading, load, loadOlder, refreshAux, refreshTail };
}

function mergeBy<T>(first: T[], second: T[], key: (v: T) => number): T[] {
  const map = new Map<number, T>();
  for (const v of first) map.set(key(v), v);
  for (const v of second) map.set(key(v), v);
  return [...map.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
}

function buildRows({ blocks, gaps, bubbles }: Timeline): RowItem[] {
  const out: RowItem[] = [];
  const minLoaded = blocks[0]?.ord ?? 0;
  const pending = gaps.filter((g) => g.end + 1 >= minLoaded).sort((a, b) => a.start - b.start);
  const pushGap = (range: OrdRange) =>
    out.push({ kind: "gap", key: `gap:${range.start}-${range.end}`, range });
  for (const block of blocks) {
    while (pending.length > 0 && pending[0].end < block.ord) pushGap(pending.shift()!);
    out.push({ kind: "block", key: `blk:${block.ord}:${block.blockId}`, block });
  }
  pending.forEach(pushGap);
  for (const bubble of bubbles) out.push({ kind: "bubble", key: `bub:${bubble.commandId}`, bubble });
  return out;
}

/** Where the reader was, kept across tab switches. `null` means "follow the tail". */
export type ScrollMemory = { current: number | null };

export function SessionPanel({
  timeline,
  scrollMemory,
  draft,
  followUpTask,
  onFollowUp,
  sending,
  onSend,
  onStatus,
}: {
  timeline: Timeline;
  scrollMemory: ScrollMemory;
  draft: DraftStore;
  followUpTask: string | null;
  onFollowUp: (task: string | null) => void;
  sending: boolean;
  onSend: () => void;
  onStatus: (text: string) => void;
}) {
  const scrollerRef = useRef<HTMLElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(480);
  const rows = useMemo(
    () => buildRows(timeline),
    [timeline.blocks, timeline.gaps, timeline.bubbles]
  );

  // Pages prepended above keep the block under the reader in place; otherwise follow the tail.
  const anchor = useRef<{ first: number; height: number } | null>(null);
  useLayoutEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const first = timeline.blocks[0]?.ord ?? 0;
    const prev = anchor.current;
    if (scrollMemory.current === null) {
      el.scrollTop = el.scrollHeight;
    } else if (!prev) {
      el.scrollTop = scrollMemory.current;
    } else if (first < prev.first) {
      el.scrollTop = scrollMemory.current + Math.max(0, el.scrollHeight - prev.height);
    }
    anchor.current = { first, height: el.scrollHeight };
    setScrollTop(el.scrollTop);
    setViewportH(el.clientHeight);
  }, [rows, timeline.blocks, scrollMemory]);

  // The composer grows with its text and takes that height from the timeline.
  useEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      if (scrollMemory.current === null) el.scrollTop = el.scrollHeight;
      setViewportH(el.clientHeight);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [scrollMemory]);

  const visibleCount = Math.ceil(viewportH / ROW_ESTIMATE_PX) + OVERSCAN * 2;
  const startIdx = Math.min(
    Math.max(0, rows.length - visibleCount),
    Math.max(0, Math.floor(scrollTop / ROW_ESTIMATE_PX) - OVERSCAN)
  );
  const endIdx = Math.min(rows.length, startIdx + visibleCount);

  // Real rows replace estimated heights, which moves the tail; stay on it while following.
  useLayoutEffect(() => {
    const el = scrollerRef.current;
    if (el && scrollMemory.current === null) el.scrollTop = el.scrollHeight;
  }, [startIdx, endIdx, scrollMemory]);

  const cancel = async (b: PendingBubble) => {
    try {
      const o = await window.wovra.cancel(b.commandId, `desk-cancel-${crypto.randomUUID()}`);
      await timeline.refreshAux();
      onStatus(`取消结果: ${o}`);
    } catch (err) {
      onStatus(`取消失败: ${errorText(err)}`);
    }
  };

  return (
    <div className="session-col">
      <div className="session-toolbar">
        <div className="session-heading">
          <strong>{SESSION}</strong>
          <span className="session-count">
            已载 {timeline.blocks.length} / {timeline.stats?.presentBlocks ?? 0} 块
          </span>
        </div>
        <button
          className="ghost"
          title="向上翻页，再载入 60 块"
          onClick={() => void timeline.loadOlder()}
          disabled={!timeline.hasMore || timeline.loading}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="M8 12.5v-9M4.25 7.25 8 3.5l3.75 3.75" />
          </svg>
          {timeline.loading ? "加载中…" : timeline.hasMore ? "加载更早" : "已到最早"}
        </button>
      </div>
      <main
        className="timeline"
        ref={scrollerRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          const atTail = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
          scrollMemory.current = atTail ? null : el.scrollTop;
          setScrollTop(el.scrollTop);
          setViewportH(el.clientHeight);
          if (el.scrollTop < 240) void timeline.loadOlder();
        }}
      >
        <div style={{ height: startIdx * ROW_ESTIMATE_PX }} />
        {rows.slice(startIdx, endIdx).map((row) => (
          <Row key={row.key} row={row} onFollowUp={onFollowUp} onCancel={(b) => void cancel(b)} />
        ))}
        {rows.length === 0 && timeline.stats && (
          <div className="empty-state">还没有消息，在下方写下第一条。</div>
        )}
        <div style={{ height: Math.max(0, (rows.length - endIdx) * ROW_ESTIMATE_PX) }} />
      </main>
      <Composer
        draft={draft}
        followUpTask={followUpTask}
        onFollowUp={onFollowUp}
        sending={sending}
        onSend={onSend}
      />
    </div>
  );
}

function Row({
  row,
  onFollowUp,
  onCancel,
}: {
  row: RowItem;
  onFollowUp: (task: string) => void;
  onCancel: (b: PendingBubble) => void;
}) {
  if (row.kind === "gap") {
    const { start, end } = row.range;
    return (
      <div className="tl-row">
        <div className="card gap-card">
          <div className="card-meta">
            <strong>
              缺页 #{start} – #{end}
            </strong>
            <span>共 {end - start + 1} 块</span>
          </div>
          <div className="card-body">这段内容没有缓存在本机，时间线在这里不连续。</div>
        </div>
      </div>
    );
  }
  if (row.kind === "bubble") {
    const b = row.bubble;
    return (
      <div className="tl-row tl-own">
        <div className="card bubble-card" data-bubble={b.commandId}>
          <div className="card-meta">
            <strong>待发</strong>
            <span className={`state-pill ${BUBBLE_STATES[b.state].tone}`}>
              {BUBBLE_STATES[b.state].label}
            </span>
            <span className="card-id" title={b.task}>
              {b.task}
            </span>
          </div>
          <div className="card-body">{b.text}</div>
          <div className="bubble-actions">
            <button onClick={() => onFollowUp(b.task)}>追问</button>
            <button className="danger" onClick={() => onCancel(b)}>
              取消
            </button>
          </div>
        </div>
      </div>
    );
  }
  const b = row.block;
  const state = b.deleted ? "deleted" : b.sealed ? "sealed" : "live";
  return (
    <div className={`tl-row ${b.author === "user" ? "tl-own" : ""}`}>
      <div className={`card block-card ${b.author}`}>
        <div className="card-meta">
          <strong>{AUTHORS[b.author]}</strong>
          <span>#{b.ord}</span>
          <span>r{b.rev}</span>
          <span className={`block-state ${state}`}>{state.toUpperCase()}</span>
        </div>
        <div className="card-body">
          {b.deleted
            ? "此块已删除，仅保留墓碑"
            : b.text.length > MAX_BLOCK_CHARS
              ? `${b.text.slice(0, MAX_BLOCK_CHARS)}…`
              : b.text}
        </div>
      </div>
    </div>
  );
}

function Composer({
  draft,
  followUpTask,
  onFollowUp,
  sending,
  onSend,
}: {
  draft: DraftStore;
  followUpTask: string | null;
  onFollowUp: (task: string | null) => void;
  sending: boolean;
  onSend: () => void;
}) {
  const text = useSyncExternalStore(draft.subscribe, draft.getText);
  const ime = useIme(() => draft.setComposing(false));
  const beforeEdit = useRef<{ value: string; start: number; end: number } | null>(null);
  // Switching tabs mid-composition removes the textarea without a compositionend.
  useEffect(() => () => draft.setComposing(false), [draft]);
  const captureSelection = (el: HTMLTextAreaElement) => {
    beforeEdit.current = {
      value: el.value,
      start: el.selectionStart ?? 0,
      end: el.selectionEnd ?? 0,
    };
  };
  return (
    <footer className="composer">
      <div className="composer-dock">
        {followUpTask && (
          <div className="follow-up">
            <span className="follow-up-label">追问</span>
            <span className="follow-up-task" title={followUpTask}>
              {followUpTask}
            </span>
            <button aria-label="取消追问" title="取消追问" onClick={() => onFollowUp(null)}>
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <path d="m4.75 4.75 6.5 6.5m0-6.5-6.5 6.5" />
              </svg>
            </button>
          </div>
        )}
        <textarea
          aria-label="消息内容"
          data-input="composer"
          value={text}
          onBeforeInput={(e) => captureSelection(e.currentTarget)}
          onPaste={(e) => captureSelection(e.currentTarget)}
          onCut={(e) => captureSelection(e.currentTarget)}
          onChange={(e) => {
            const snap = beforeEdit.current;
            beforeEdit.current = null;
            const range =
              snap && snap.value === draft.getText() && snap.start !== snap.end
                ? { start: snap.start, end: snap.end }
                : undefined;
            draft.set(e.target.value, range);
          }}
          onCompositionStart={(e) => {
            captureSelection(e.currentTarget);
            ime.handlers.onCompositionStart();
            draft.setComposing(true);
          }}
          onCompositionEnd={ime.handlers.onCompositionEnd}
          onKeyDown={(e) => {
            if (!ime.isSubmit(e)) return;
            e.preventDefault();
            onSend();
          }}
          placeholder={followUpTask ? "继续追问…" : "给伙伴发消息，或写下要做的事…"}
          rows={2}
        />
        <div className="composer-row">
          <span className="composer-hint">回车发送，Shift + 回车换行</span>
          <button
            className="primary send-button"
            data-action="send"
            disabled={sending}
            onClick={onSend}
          >
            {sending ? "发送中…" : "发送"}
            <svg viewBox="0 0 16 16" aria-hidden="true">
              <path d="M8 12.5v-9M4.25 7.25 8 3.5l3.75 3.75" />
            </svg>
          </button>
        </div>
      </div>
    </footer>
  );
}
