import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { BlockView, OrdRange, PendingBubble, PingInfo, ReplicaStats } from "../shared/types";

type RowItem =
  | { kind: "block"; key: string; block: BlockView }
  | { kind: "gap"; key: string; range: OrdRange }
  | { kind: "bubble"; key: string; bubble: PendingBubble };

const SESSION = "main";
const ROW_ESTIMATE_PX = 96;
const OVERSCAN = 12;

export function App() {
  const [ping, setPing] = useState<PingInfo | null>(null);
  const [stats, setStats] = useState<ReplicaStats | null>(null);
  const [blocks, setBlocks] = useState<BlockView[]>([]);
  const [gaps, setGaps] = useState<OrdRange[]>([]);
  const [bubbles, setBubbles] = useState<PendingBubble[]>([]);
  const [hasMore, setHasMore] = useState(true);
  const [loadingPage, setLoadingPage] = useState(false);

  const [draft, setDraft] = useState("");
  const [followUpTask, setFollowUpTask] = useState<string | null>(null);
  const [status, setStatus] = useState("正在连接 wovrad…");

  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(560);
  const draftTimerRef = useRef<number | null>(null);

  const rows: RowItem[] = useMemo(() => {
    const out: RowItem[] = [];
    const minLoaded = blocks[0]?.ord ?? 0;
    const sortedGaps = [...gaps].sort((a, b) => a.start - b.start);
    let gi = 0;
    for (const b of blocks) {
      while (gi < sortedGaps.length && sortedGaps[gi].end < b.ord) {
        if (sortedGaps[gi].end + 1 >= minLoaded) {
          out.push({
            kind: "gap",
            key: `gap:${sortedGaps[gi].start}-${sortedGaps[gi].end}`,
            range: sortedGaps[gi],
          });
        }
        gi++;
      }
      out.push({ kind: "block", key: `blk:${b.ord}:${b.blockId}`, block: b });
    }
    while (gi < sortedGaps.length) {
      if (sortedGaps[gi].end + 1 >= minLoaded) {
        out.push({
          kind: "gap",
          key: `gap:${sortedGaps[gi].start}-${sortedGaps[gi].end}`,
          range: sortedGaps[gi],
        });
      }
      gi++;
    }
    for (const bub of bubbles) {
      out.push({ kind: "bubble", key: `bub:${bub.commandId}`, bubble: bub });
    }
    return out;
  }, [blocks, gaps, bubbles]);

  const refreshAux = useCallback(async () => {
    const [bList, st] = await Promise.all([
      window.wovra.bubbles(SESSION),
      window.wovra.stats(SESSION),
    ]);
    setBubbles(bList);
    setStats(st);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const t0 = performance.now();
        const [pInfo, page, bList, savedDraft, st] = await Promise.all([
          window.wovra.ping(),
          window.wovra.page(SESSION, null, 60),
          window.wovra.bubbles(SESSION),
          window.wovra.draft(SESSION),
          window.wovra.stats(SESSION),
        ]);
        if (cancelled) return;
        setPing(pInfo);
        setBlocks(page.blocks);
        setGaps(page.gaps);
        setHasMore(page.hasMore);
        setBubbles(bList);
        setStats(st);
        if (savedDraft) setDraft(savedDraft);
        setStatus(
          `已连接 wovrad (PID ${pInfo.pid}) · 首屏 60 块耗时 ${(performance.now() - t0).toFixed(1)} ms`
        );
        requestAnimationFrame(() => {
          const el = scrollerRef.current;
          if (el) el.scrollTop = el.scrollHeight;
        });
      } catch (err) {
        if (!cancelled) setStatus(`连接失败: ${String(err)}`);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const loadOlderPage = useCallback(async () => {
    if (loadingPage || !hasMore || blocks.length === 0) return;
    setLoadingPage(true);
    try {
      const el = scrollerRef.current;
      const prevHeight = el?.scrollHeight ?? 0;
      const prevScrollTop = el?.scrollTop ?? 0;
      const t0 = performance.now();
      const page = await window.wovra.page(SESSION, blocks[0].ord, 60);
      setHasMore(page.hasMore);
      if (page.blocks.length > 0 || page.gaps.length > 0) {
        setBlocks((prev) => {
          const map = new Map<number, BlockView>();
          for (const b of page.blocks) map.set(b.ord, b);
          for (const b of prev) map.set(b.ord, b);
          return Array.from(map.values()).sort((a, b) => a.ord - b.ord);
        });
        setGaps((prev) => {
          const map = new Map<number, OrdRange>();
          for (const g of prev) map.set(g.start, g);
          for (const g of page.gaps) map.set(g.start, g);
          return Array.from(map.values()).sort((a, b) => a.start - b.start);
        });
        requestAnimationFrame(() => {
          if (el) {
            const delta = el.scrollHeight - prevHeight;
            el.scrollTop = prevScrollTop + Math.max(0, delta);
          }
        });
      }
      setStatus(`向上翻页 60 块耗时 ${(performance.now() - t0).toFixed(2)} ms`);
    } catch (err) {
      setStatus(`翻页失败: ${String(err)}`);
    } finally {
      setLoadingPage(false);
    }
  }, [blocks, hasMore, loadingPage]);

  const onScroll = useCallback(() => {
    const el = scrollerRef.current;
    if (!el) return;
    setScrollTop(el.scrollTop);
    setViewportH(el.clientHeight);
    if (el.scrollTop < 260 && hasMore && !loadingPage) {
      void loadOlderPage();
    }
  }, [hasMore, loadingPage, loadOlderPage]);

  const onDraftChange = (val: string) => {
    setDraft(val);
    if (draftTimerRef.current !== null) window.clearTimeout(draftTimerRef.current);
    draftTimerRef.current = window.setTimeout(async () => {
      const t0 = performance.now();
      await window.wovra.saveDraft(SESSION, val.length > 0 ? val : null);
      setStatus(`草稿已落盘 (${(performance.now() - t0).toFixed(2)} ms)`);
    }, 200);
  };

  const onSend = async () => {
    const text = draft.trim();
    if (!text) return;
    if (draftTimerRef.current !== null) window.clearTimeout(draftTimerRef.current);
    const t0 = performance.now();
    try {
      const suffix = Math.random().toString(36).slice(2, 10);
      if (followUpTask) {
        await window.wovra.followUp({
          commandId: `desk-fu-${suffix}`,
          session: SESSION,
          task: followUpTask,
          expectedRev: null,
          text,
        });
        setStatus(`追问已落盘 (${(performance.now() - t0).toFixed(2)} ms)`);
      } else {
        await window.wovra.send({
          commandId: `desk-cmd-${suffix}`,
          session: SESSION,
          task: `desk-task-${Date.now()}`,
          text,
          budgetUnits: 10,
          pinnedRunner: "",
          retrySafe: true,
        });
        setStatus(`待发气泡已落盘 (${(performance.now() - t0).toFixed(2)} ms)`);
      }
      setDraft("");
      setFollowUpTask(null);
      await refreshAux();
      requestAnimationFrame(() => {
        const el = scrollerRef.current;
        if (el) el.scrollTop = el.scrollHeight;
      });
    } catch (err) {
      setStatus(`提交失败: ${String(err)}`);
    }
  };

  const onCancelBubble = async (bub: PendingBubble) => {
    const suffix = Math.random().toString(36).slice(2, 10);
    const outcome = await window.wovra.cancel(bub.commandId, `desk-cancel-${suffix}`);
    setStatus(`取消结果: ${outcome}`);
    await refreshAux();
  };

  const onScrub = async () => {
    const t0 = performance.now();
    const clean = await window.wovra.scrub();
    await refreshAux();
    setStatus(`Scrub ${clean ? "完成" : "有读占用"} (${(performance.now() - t0).toFixed(2)} ms)`);
  };

  // Virtual window slice over loaded rows
  const totalVirtualH = rows.length * ROW_ESTIMATE_PX;
  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_ESTIMATE_PX) - OVERSCAN);
  const visibleCount = Math.ceil(viewportH / ROW_ESTIMATE_PX) + OVERSCAN * 2;
  const endIdx = Math.min(rows.length, startIdx + visibleCount);
  const topPad = startIdx * ROW_ESTIMATE_PX;
  const bottomPad = Math.max(0, (rows.length - endIdx) * ROW_ESTIMATE_PX);

  return (
    <div className="shell">
      <header className="topbar">
        <div>
          <strong>Wovra Desktop (M0)</strong>
          <span className="meta">
            {" "}
            · wovrad PID {ping?.pid ?? "—"} · 已载 {blocks.length} / {stats?.presentBlocks ?? 0} 块
            (max_ord {stats?.maxOrd ?? 0}, 缺页 {stats?.gapCount ?? 0})
          </span>
        </div>
        <div className="actions">
          <button onClick={() => void loadOlderPage()} disabled={!hasMore || loadingPage}>
            向上翻页 (+60)
          </button>
          <button onClick={() => void onScrub()}>Scrub WAL</button>
        </div>
      </header>

      <div className="status-strip">{status}</div>

      <main className="timeline" ref={scrollerRef} onScroll={onScroll}>
        <div style={{ height: topPad }} />
        {rows.slice(startIdx, endIdx).map((row) => {
          if (row.kind === "gap") {
            const count = row.range.end - row.range.start + 1;
            return (
              <div key={row.key} className="card gap-card">
                <div className="card-meta">
                  缺页范围 #{row.range.start} – #{row.range.end}（缺失 {count} 块）
                </div>
                <div className="card-body">本机未保存此区间 · 显式缺页展示（非空白）</div>
              </div>
            );
          }
          if (row.kind === "bubble") {
            const b = row.bubble;
            return (
              <div key={row.key} className="card bubble-card">
                <div className="card-meta">
                  待发气泡 · {b.state.toUpperCase()} · task:{b.task} · cmd:{b.commandId}
                </div>
                <div className="card-body">{b.text}</div>
                <div className="bubble-actions">
                  <button onClick={() => setFollowUpTask(b.task)}>追问</button>
                  <button className="danger" onClick={() => void onCancelBubble(b)}>
                    取消
                  </button>
                </div>
              </div>
            );
          }
          const b = row.block;
          return (
            <div key={row.key} className={`card block-card ${b.author}`}>
              <div className="card-meta">
                #{b.ord} · {b.author.toUpperCase()} · r{b.rev} ·{" "}
                {b.deleted ? "DELETED" : b.sealed ? "SEALED" : "LIVE"} · {b.blockId}
              </div>
              <div className="card-body">
                {b.deleted ? "（此块已删除 · 墓碑保留）" : b.text.slice(0, 600)}
              </div>
            </div>
          );
        })}
        <div style={{ height: bottomPad }} />
        <div className="virtual-hint" data-total-height={totalVirtualH} />
      </main>

      <footer className="composer">
        {followUpTask && (
          <div className="followup-banner">
            追问目标: {followUpTask}{" "}
            <button onClick={() => setFollowUpTask(null)}>取消追问</button>
          </div>
        )}
        <div className="composer-row">
          <textarea
            value={draft}
            onChange={(e) => onDraftChange(e.target.value)}
            placeholder="输入指令（实时落盘至 wovrad，关闭窗口重开仍在）..."
            rows={2}
          />
          <button className="primary" onClick={() => void onSend()}>
            发送
          </button>
        </div>
      </footer>
    </div>
  );
}
