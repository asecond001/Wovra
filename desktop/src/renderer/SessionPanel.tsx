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
  V2EffortLevel,
  V2HandoffPacket,
  V2HarnessId,
  V2RuntimeCatalog,
  V2Session,
  V2SessionSwitch,
  V2Turn,
} from "../shared/types";
import {
  applyMention,
  buildMentionCandidates,
  detectMentionTrigger,
  parseSlashModelCommand,
  type MentionCandidate,
  type MentionTrigger,
} from "./composerMentions";
import type { DraftStore } from "./draft";
import { errorText } from "./errors";
import { ExecutionSteps, InlineDiffCard } from "./ExecutionSteps";
import { useIme } from "./ime";
import { MarkdownView } from "./MarkdownView";
import { useSlidingIndicator } from "./motion";
import {
  canChoose,
  canUse,
  harnessNote,
  modelLabel,
  NEEDS_RUNTIME,
  NO_SESSION,
  refusalText,
  usableModel,
  VERIFICATIONS,
} from "./runtime";
import { buildRows, type Paged, type RowItem } from "./timeline";

const ROW_ESTIMATE_PX = 104;
const OVERSCAN = 12;

const AUTHORS: Record<BlockAuthor, string> = { user: "你", agent: "Agent", unspecified: "未标注" };

const BUBBLE_STATES: Record<BubbleState, { label: string; tone: string }> = {
  saved: { label: "已落盘", tone: "info" },
  sent: { label: "已发送", tone: "info" },
  accepted: { label: "已接受", tone: "ok" },
  rejected: { label: "被拒绝", tone: "danger" },
  withdrawn: { label: "已撤回", tone: "" },
  needsReview: { label: "待复核", tone: "warn" },
};

export type WorkMode = "chat" | "auto_code" | "team";

const WORK_MODES: { id: WorkMode; label: string; title: string }[] = [
  { id: "chat", label: "直聊", title: "直接对话与问答" },
  { id: "auto_code", label: "自动编码", title: "在当前项目直接分析并编码" },
  { id: "team", label: "协同", title: "多 Agent 协同与 Worker 编排" },
];

export interface Timeline {
  sessionId: string;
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

interface TimelineData {
  sessionId: string;
  blocks: BlockView[];
  gaps: OrdRange[];
  bubbles: PendingBubble[];
  stats: ReplicaStats | null;
  hasMore: boolean;
}

const emptyTimeline = (sessionId: string): TimelineData => ({
  sessionId,
  blocks: [],
  gaps: [],
  bubbles: [],
  stats: null,
  hasMore: true,
});

/**
 * Timeline data lives above the layout tree, so switching tabs does not reload it.
 *
 * All of it belongs to one session. Reads carry the visit they were made for and a number: an
 * answer for a session that was left, or one overtaken by a later answer, changes nothing.
 */
export function useTimeline(sessionId: string, onStatus: (text: string) => void): Timeline {
  const [stored, setStored] = useState<TimelineData>(() => emptyTimeline(sessionId));
  const [loading, setLoading] = useState(false);
  const data = stored.sessionId === sessionId ? stored : emptyTimeline(sessionId);
  const visit = useRef({ sessionId, number: 0 });
  if (visit.current.sessionId !== sessionId) {
    visit.current = { sessionId, number: visit.current.number + 1 };
  }
  const requests = useRef(0);
  const applied = useRef({ visit: 0, aux: 0, page: 0 });
  const replicaGeneration = useRef<number | null>(null);
  const older = useRef<number | null>(null);
  const tail = useRef<{ visit: number; done: Promise<void> } | null>(null);

  const accept = useCallback((of: number, request: number, kind: "aux" | "page"): boolean => {
    if (of !== visit.current.number) return false;
    if (applied.current.visit !== of) {
      applied.current = { visit: of, aux: 0, page: 0 };
      replicaGeneration.current = null;
    }
    if (request < applied.current[kind]) return false;
    applied.current[kind] = request;
    return true;
  }, []);
  const update = useCallback((sid: string, change: (prev: TimelineData) => Partial<TimelineData>) => {
    setStored((prev) => {
      const base = prev.sessionId === sid ? prev : emptyTimeline(sid);
      return { ...base, ...change(base) };
    });
  }, []);

  const refreshAux = useCallback(async () => {
    const { sessionId: sid, number } = visit.current;
    const request = ++requests.current;
    const [bubbles, stats] = await Promise.all([window.wovra.bubbles(sid), window.wovra.stats(sid)]);
    if (accept(number, request, "aux")) update(sid, () => ({ bubbles, stats }));
    return stats;
  }, [accept, update]);

  const load = useCallback(async () => {
    const { sessionId: sid, number } = visit.current;
    if (sid === NO_SESSION) return;
    const request = ++requests.current;
    const [page, s] = await Promise.all([window.wovra.page(sid, null, 60), refreshAux()]);
    if (!accept(number, request, "page")) return;
    replicaGeneration.current = s.generation;
    update(sid, () => ({ blocks: page.blocks, gaps: page.gaps, hasMore: page.hasMore }));
  }, [accept, refreshAux, update]);

  const refreshTail = useCallback((): Promise<void> => {
    const { sessionId: sid, number } = visit.current;
    if (sid === NO_SESSION) return Promise.resolve();
    if (tail.current?.visit === number) return tail.current.done;
    const request = ++requests.current;
    const read = async () => {
      const [page, s] = await Promise.all([window.wovra.page(sid, null, 60), refreshAux()]);
      if (!accept(number, request, "page")) return;
      const reset =
        replicaGeneration.current !== null && s.generation !== replicaGeneration.current;
      replicaGeneration.current = s.generation;
      const tailMax = page.blocks[page.blocks.length - 1]?.ord ?? 0;
      const tailMin = page.blocks[0]?.ord ?? 0;
      update(sid, (prev) => {
        if (reset || prev.blocks.length === 0) {
          return { blocks: page.blocks, gaps: page.gaps, hasMore: page.hasMore };
        }
        const prevMax = prev.blocks[prev.blocks.length - 1].ord;
        return {
          blocks:
            tailMax < prevMax ? page.blocks : mergeBy(prev.blocks, page.blocks, (b) => b.ord),
          gaps: mergeBy(
            prev.gaps.filter((g) => g.end < tailMin),
            page.gaps,
            (g) => g.start
          ),
        };
      });
    };
    const done = read().finally(() => {
      if (tail.current?.done === done) tail.current = null;
    });
    tail.current = { visit: number, done };
    return done;
  }, [accept, refreshAux, update]);

  const { blocks, hasMore } = data;
  const loadOlder = useCallback(async () => {
    const { sessionId: sid, number } = visit.current;
    if (older.current === number || !hasMore || blocks.length === 0) return;
    older.current = number;
    setLoading(true);
    try {
      const t0 = performance.now();
      const page = await window.wovra.page(sid, blocks[0].ord, 60);
      if (visit.current.number !== number) return;
      update(sid, (prev) => ({
        hasMore: page.hasMore,
        blocks: mergeBy(page.blocks, prev.blocks, (b) => b.ord),
        gaps: mergeBy(prev.gaps, page.gaps, (g) => g.start),
      }));
      onStatus(`向上翻页 60 块耗时 ${(performance.now() - t0).toFixed(2)} ms`);
    } catch (err) {
      if (visit.current.number === number) onStatus(`翻页失败: ${errorText(err)}`);
    } finally {
      if (older.current === number) {
        older.current = null;
        setLoading(false);
      }
    }
  }, [blocks, hasMore, onStatus, update]);

  useEffect(() => setLoading(false), [sessionId]);

  return useMemo(
    () => ({ ...data, loading, load, loadOlder, refreshAux, refreshTail }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [stored, sessionId, loading, load, loadOlder, refreshAux, refreshTail]
  );
}

function mergeBy<T>(first: T[], second: T[], key: (v: T) => number): T[] {
  const map = new Map<number, T>();
  for (const v of first) map.set(key(v), v);
  for (const v of second) map.set(key(v), v);
  return [...map.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
}

/** Which runtime the user asks for. What is left out stays as it is. */
export interface RuntimeChoice {
  harness?: V2HarnessId;
  model?: string;
  effort?: V2EffortLevel;
  alias?: string;
}

const HANDOFF_STATES: Record<string, string> = {
  pending: "待下一轮承接",
  delivering: "正在承接",
  consumed: "已自动承接",
  superseded: "已被后面的切换取代",
};

const TURN_STATES: Record<V2Turn["status"], { label: string; tone: string }> = {
  queued: { label: "排队中", tone: "info" },
  awaiting_approval: { label: "等待你批准", tone: "warn" },
  running: { label: "执行中", tone: "info" },
  completed: { label: "已完成", tone: "ok" },
  failed: { label: "失败", tone: "danger" },
  cancelled: { label: "已取消", tone: "" },
};

/** Where the reader was, kept across tab switches. `null` means "follow the tail". */
export type ScrollMemory = { current: number | null };

export function SessionPanel({
  timeline,
  sessionMeta,
  switches,
  turns,
  hasMore,
  onLoadOlder,
  catalog,
  strict,
  projectPolicyVersion,
  needsRuntime,
  runtimeError,
  workspaceFiles = [],
  workMode = "auto_code",
  onWorkModeChange,
  scrollMemory,
  draft,
  followUpTask,
  onFollowUp,
  sending,
  switching,
  onSend,
  onSwitchRuntime,
  onOpenDiff,
  onOpenGraph,
  onStatus,
}: {
  timeline: Timeline;
  sessionMeta?: V2Session | null;
  switches: V2SessionSwitch[];
  turns: Paged<V2Turn>;
  hasMore: boolean;
  onLoadOlder: () => void;
  catalog?: V2RuntimeCatalog | null;
  strict: boolean;
  projectPolicyVersion?: number | null;
  needsRuntime: boolean;
  runtimeError: string | null;
  workspaceFiles?: string[];
  workMode?: WorkMode;
  onWorkModeChange?: (mode: WorkMode) => void;
  scrollMemory: ScrollMemory;
  draft: DraftStore;
  followUpTask: string | null;
  onFollowUp: (task: string | null) => void;
  sending: boolean;
  switching: boolean;
  onSend: () => void;
  onSwitchRuntime?: (next: RuntimeChoice) => Promise<void>;
  onOpenDiff?: () => void;
  onOpenGraph?: (graphId: string) => void;
  onStatus: (text: string) => void;
}) {
  const scrollerRef = useRef<HTMLElement | null>(null);
  const modelSelectRef = useRef<HTMLSelectElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(480);
  const [isScrolling, setIsScrolling] = useState(false);
  const scrollIdleTimer = useRef(0);
  const [openHandoff, setOpenHandoff] = useState<V2HandoffPacket | null>(null);
  const handoff = openHandoff?.session_id === timeline.sessionId ? openHandoff : null;

  const rows = useMemo(
    () =>
      buildRows({
        blocks: timeline.blocks,
        gaps: timeline.gaps,
        bubbles: timeline.bubbles,
        hasMoreBlocks: timeline.hasMore && timeline.blocks.length > 0,
        turns,
        switches,
      }),
    [timeline.blocks, timeline.gaps, timeline.bubbles, timeline.hasMore, turns, switches]
  );

  // Track seen row keys per session so only genuinely new tail rows animate in.
  const seenRef = useRef<{ sessionId: string; initialized: boolean; keys: Set<string>; lastKey: string | null }>({
    sessionId: timeline.sessionId,
    initialized: false,
    keys: new Set(),
    lastKey: null,
  });
  const enteringKeys = useMemo(() => {
    const tracker = seenRef.current;
    if (tracker.sessionId !== timeline.sessionId) {
      tracker.sessionId = timeline.sessionId;
      tracker.initialized = false;
      tracker.keys = new Set();
      tracker.lastKey = null;
    }
    const fresh = new Set<string>();
    if (!tracker.initialized) {
      if (rows.length > 0) {
        tracker.initialized = true;
        for (const r of rows) tracker.keys.add(r.key);
        tracker.lastKey = rows[rows.length - 1]?.key ?? null;
      }
      return fresh;
    }
    // Only animate new items that arrived at the tail (not prepended older history).
    const prevTailIdx = tracker.lastKey ? rows.findIndex((r) => r.key === tracker.lastKey) : -1;
    for (let i = 0; i < rows.length; i++) {
      const k = rows[i].key;
      if (!tracker.keys.has(k)) {
        tracker.keys.add(k);
        if (i > prevTailIdx && !timeline.loading) {
          fresh.add(k);
        }
      }
    }
    tracker.lastKey = rows[rows.length - 1]?.key ?? null;
    return fresh;
  }, [rows, timeline.sessionId, timeline.loading]);

  const anchor = useRef<{ first: string | null; height: number } | null>(null);
  useLayoutEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const first = rows[0]?.key ?? null;
    const prev = anchor.current;
    if (scrollMemory.current === null) {
      el.scrollTop = el.scrollHeight;
    } else if (!prev) {
      el.scrollTop = scrollMemory.current;
    } else if (prev.first !== first && rows.some((r) => r.key === prev.first)) {
      el.scrollTop = scrollMemory.current + Math.max(0, el.scrollHeight - prev.height);
    }
    anchor.current = { first, height: el.scrollHeight };
    setScrollTop(el.scrollTop);
    setViewportH(el.clientHeight);
  }, [rows, scrollMemory]);

  useEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      if (scrollMemory.current === null) el.scrollTop = el.scrollHeight;
      setViewportH(el.clientHeight);
    });
    observer.observe(el);
    return () => {
      observer.disconnect();
      window.clearTimeout(scrollIdleTimer.current);
    };
  }, [scrollMemory]);

  const visibleCount = Math.ceil(viewportH / ROW_ESTIMATE_PX) + OVERSCAN * 2;
  const startIdx = Math.min(
    Math.max(0, rows.length - visibleCount),
    Math.max(0, Math.floor(scrollTop / ROW_ESTIMATE_PX) - OVERSCAN)
  );
  const endIdx = Math.min(rows.length, startIdx + visibleCount);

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

  const inspectHandoff = async (handoffId: string) => {
    const asked = timeline.sessionId;
    try {
      const res = await window.wovra.v2GetHandoff(handoffId);
      if (res.handoff.session_id === asked) setOpenHandoff(res.handoff);
    } catch (err) {
      onStatus(`读取交接上下文失败: ${errorText(err)}`);
    }
  };

  const retryWithAnotherModel = (promptText: string) => {
    draft.set(promptText);
    modelSelectRef.current?.focus();
    onStatus("已将问题放回输入框并聚焦模型选择器，切换模型后按回车重试");
  };

  return (
    <div className="session-col">
      <div className="session-toolbar">
        <div className="session-heading">
          <strong data-active-session={timeline.sessionId}>
            {sessionMeta?.title || timeline.sessionId}
          </strong>
          {sessionMeta && (
            <span className="v2-runtime-pill" title="当前会话引擎与模型">
              {sessionMeta.harness}
              {sessionMeta.model ? ` · ${sessionMeta.model}` : ""}
              {sessionMeta.effort ? ` (${sessionMeta.effort})` : ""}
            </span>
          )}
          <span className="session-count">
            {timeline.blocks.length} / {timeline.stats?.presentBlocks ?? 0} 块
          </span>
        </div>
        <button
          type="button"
          className="ghost"
          title="向上翻页，载入更早的消息和回答"
          data-action="load-older"
          onClick={onLoadOlder}
          disabled={!hasMore || timeline.loading}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="M8 12.5v-9M4.25 7.25 8 3.5l3.75 3.75" />
          </svg>
          {timeline.loading ? "加载中…" : hasMore ? "加载更早" : "已到最早"}
        </button>
      </div>
      <main
        className="timeline"
        ref={scrollerRef}
        data-scrolling={isScrolling ? "true" : "false"}
        data-paging={timeline.loading ? "true" : "false"}
        onScroll={(e) => {
          const el = e.currentTarget;
          const atTail = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
          scrollMemory.current = atTail ? null : el.scrollTop;
          setScrollTop(el.scrollTop);
          setViewportH(el.clientHeight);
          if (!isScrolling) setIsScrolling(true);
          window.clearTimeout(scrollIdleTimer.current);
          scrollIdleTimer.current = window.setTimeout(() => setIsScrolling(false), 160);
          if (el.scrollTop < 240 && hasMore) onLoadOlder();
        }}
      >
        <div className="timeline-inner">
          <div style={{ height: startIdx * ROW_ESTIMATE_PX }} />
          {rows.slice(startIdx, endIdx).map((row) => (
            <Row
              key={row.key}
              row={row}
              entering={enteringKeys.has(row.key)}
              onFollowUp={onFollowUp}
              onCancel={(b) => void cancel(b)}
              onHandoff={(id) => void inspectHandoff(id)}
              onOpenDiff={onOpenDiff}
              onOpenGraph={onOpenGraph}
              onRetryWithModel={retryWithAnotherModel}
              onResend={(text) => {
                const written = draft.getText();
                draft.set(written.trim() ? `${written}\n${text}` : text);
                onStatus("已放回输入框，确认后再发送");
              }}
              onStatus={onStatus}
            />
          ))}
          <div style={{ height: Math.max(0, (rows.length - endIdx) * ROW_ESTIMATE_PX) }} />
          {workspaceFiles.length > 0 && onOpenDiff && rows.length > 0 && (
            <InlineDiffCard files={workspaceFiles} onOpenDiff={onOpenDiff} />
          )}
          {handoff && (
            <div className="v2-handoff-preview motion-disclosure-panel" data-handoff-id={handoff.handoff_id}>
              <div className="v2-handoff-head">
                <strong>
                  引擎交接内容 · {handoff.from_harness} → {handoff.to_harness}
                </strong>
                <button type="button" className="ghost v2-xs-btn" onClick={() => setOpenHandoff(null)}>
                  收起
                </button>
              </div>
              <div className="v2-muted-note">
                {handoff.boundary_reason} · 摘要 {handoff.digest.slice(0, 20)}…
                {handoff.excluded_private_memory ? " · 不含伙伴私密记忆" : ""}
              </div>
              {handoff.incomplete_sources.length > 0 && (
                <div className="v2-warn-line" data-incomplete-sources="true">
                  没有读到的内容：{handoff.incomplete_sources.join("；")}
                </div>
              )}
              <pre className="v2-handoff-pre">{handoff.rendered_prompt}</pre>
              {handoff.unconfirmed_inputs.length > 0 && (
                <div className="v2-muted-note" data-unconfirmed-inputs="true">
                  还没有回答的消息，只在这里显示，不会交给引擎：
                  {handoff.unconfirmed_inputs.map((u, i) => (
                    <div key={i}>· {u.text}</div>
                  ))}
                </div>
              )}
            </div>
          )}
          {rows.length === 0 && timeline.stats && (
            <div className="empty-state timeline-welcome">
              <div className="welcome-badge">对话即工作流</div>
              <h2>直接写下你的需求，回车开始</h2>
              <p>支持 `@别名` / `@文件` 补全、`/model` 秒切引擎与模型，无需前置表单。</p>
            </div>
          )}
        </div>
      </main>
      <Composer
        draft={draft}
        sessionMeta={sessionMeta}
        catalog={catalog}
        strict={strict}
        projectPolicyVersion={projectPolicyVersion}
        needsRuntime={needsRuntime}
        runtimeError={runtimeError}
        workspaceFiles={workspaceFiles}
        workMode={workMode}
        onWorkModeChange={onWorkModeChange}
        followUpTask={followUpTask}
        onFollowUp={onFollowUp}
        sending={sending}
        switching={switching}
        modelSelectRef={modelSelectRef}
        onSend={onSend}
        onSwitchRuntime={onSwitchRuntime}
        onStatus={onStatus}
      />
    </div>
  );
}

/** A change of the runtime, between the messages before and after it. */
function SwitchRow({
  change: sw,
  entering,
  onHandoff,
}: {
  change: V2SessionSwitch;
  entering: boolean;
  onHandoff: (id: string) => void;
}) {
  return (
    <div
      className={`v2-switch-divider ${sw.switch_kind === "harness_handoff" ? "handoff" : ""}${entering ? " tl-enter" : ""}`}
      data-switch-kind={sw.switch_kind}
    >
      <span className="v2-switch-dot" aria-hidden="true" />
      <span className="v2-switch-text">{sw.summary}</span>
      {sw.handoff_state && (
        <span
          className={`state-pill ${sw.handoff_state === "consumed" ? "ok" : sw.handoff_state === "superseded" ? "" : "info"}`}
          data-handoff-state={sw.handoff_state}
        >
          {HANDOFF_STATES[sw.handoff_state]}
        </span>
      )}
      {sw.handoff_id && (
        <button type="button" className="ghost v2-xs-btn" onClick={() => onHandoff(sw.handoff_id!)}>
          查看交接包
        </button>
      )}
    </div>
  );
}

/** One message and what the engine of this session made of it. */
function TurnCard({
  turn,
  entering,
  onHandoff,
  onOpenGraph,
  onRetryWithModel,
  onResend,
  onStatus,
}: {
  turn: V2Turn;
  entering: boolean;
  onHandoff: (id: string) => void;
  onOpenGraph?: (graphId: string) => void;
  onRetryWithModel: (prompt: string) => void;
  onResend: (text: string) => void;
  onStatus: (text: string) => void;
}) {
  const [copied, setCopied] = useState(false);
  const state = TURN_STATES[turn.status];
  const open = ["queued", "awaiting_approval", "running"].includes(turn.status);

  const cancel = async () => {
    try {
      const { cancelled } = await window.wovra.v2CancelTurn(turn.turn_id);
      onStatus(cancelled ? "已取消这条消息" : "这条消息已经处理完，不能取消");
    } catch (err) {
      onStatus(`取消失败: ${errorText(err)}`);
    }
  };

  const copySummary = () => {
    if (!turn.summary) return;
    void navigator.clipboard?.writeText(turn.summary).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1400);
      },
      () => undefined
    );
  };

  return (
    <div className={`v2-turn${entering ? " tl-enter" : ""}`}>
      <div className="tl-row tl-own">
        <div className="card block-card user">
          <div className="card-body">
            <MarkdownView text={turn.prompt} />
          </div>
        </div>
      </div>
      <div className="card v2-turn-card" data-turn={turn.turn_id} data-turn-status={turn.status}>
        <div className="card-meta">
          <strong>{turn.harness ?? "等待引擎"}</strong>
          {turn.model && <span>{turn.model}</span>}
          {turn.effort && <span>{turn.effort}</span>}
          <span className={`state-pill ${state.tone}`}>
            {open && turn.cancel_requested ? "正在停止" : state.label}
          </span>
          {open && !turn.cancel_requested && (
            <button type="button" className="ghost v2-xs-btn" data-action="cancel-turn" onClick={() => void cancel()}>
              取消
            </button>
          )}
          {turn.status === "cancelled" && turn.summary.includes("ERR_POLICY_CHANGED") && (
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="resend-turn"
              onClick={() => onResend(turn.prompt)}
            >
              放回输入框
            </button>
          )}
        </div>

        <ExecutionSteps
          turn={turn}
          onOpenHandoff={onHandoff}
          onOpenGraph={onOpenGraph}
        />

        {turn.status === "awaiting_approval" && (
          <div className="host-note" role="status" data-host="turn-approval-hint">
            高敏项目的每个任务都要先批准。请在窗口上方 Host 审批条核对后批准或拒绝。
          </div>
        )}

        {turn.summary && (
          <div className="card-body">
            {turn.status === "completed" ? (
              <MarkdownView text={turn.summary} />
            ) : (
              refusalText(turn.summary)
            )}
          </div>
        )}

        {turn.status === "completed" && (
          <div className="response-footer">
            <span className="response-badge">
              {turn.harness ?? "engine"}
              {turn.model ? ` · ${turn.model}` : ""}
            </span>
            <div className="response-actions">
              {turn.summary && (
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="copy-turn"
                  onClick={copySummary}
                >
                  {copied ? "已复制" : "复制"}
                </button>
              )}
              <button
                type="button"
                className="ghost v2-xs-btn"
                data-action="retry-with-model"
                onClick={() => onRetryWithModel(turn.prompt)}
              >
                换模型重试
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Row({
  row,
  entering,
  onFollowUp,
  onCancel,
  onHandoff,
  onOpenGraph,
  onRetryWithModel,
  onResend,
  onStatus,
}: {
  row: RowItem;
  entering: boolean;
  onFollowUp: (task: string) => void;
  onCancel: (b: PendingBubble) => void;
  onHandoff: (id: string) => void;
  onOpenDiff?: () => void;
  onOpenGraph?: (graphId: string) => void;
  onRetryWithModel: (prompt: string) => void;
  onResend: (text: string) => void;
  onStatus: (text: string) => void;
}) {
  const [copied, setCopied] = useState(false);

  if (row.kind === "turn") {
    return (
      <TurnCard
        turn={row.turn}
        entering={entering}
        onHandoff={onHandoff}
        onOpenGraph={onOpenGraph}
        onRetryWithModel={onRetryWithModel}
        onResend={onResend}
        onStatus={onStatus}
      />
    );
  }
  if (row.kind === "switch") {
    return <SwitchRow change={row.change} entering={entering} onHandoff={onHandoff} />;
  }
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
      <div className={`tl-row tl-own${entering ? " tl-enter" : ""}`}>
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
          <div className="card-body">
            <MarkdownView text={b.text} />
          </div>
          <div className="bubble-actions">
            <button type="button" onClick={() => onFollowUp(b.task)}>
              追问
            </button>
            <button type="button" className="danger" onClick={() => onCancel(b)}>
              取消
            </button>
          </div>
        </div>
      </div>
    );
  }
  const b = row.block;
  const state = b.deleted ? "deleted" : b.sealed ? "sealed" : "live";
  const copyBlock = () => {
    void navigator.clipboard?.writeText(b.text).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1400);
      },
      () => undefined
    );
  };

  return (
    <div className={`tl-row ${b.author === "user" ? "tl-own" : ""}${entering ? " tl-enter" : ""}`}>
      <div className={`card block-card ${b.author}`}>
        <div className="card-meta">
          <strong>{AUTHORS[b.author]}</strong>
          <span>#{b.ord}</span>
          <span>r{b.rev}</span>
          <span className={`block-state ${state}`}>{state.toUpperCase()}</span>
        </div>
        <div className="card-body">
          {b.deleted ? "此块已删除，仅保留墓碑" : <MarkdownView text={b.text} />}
        </div>
        {!b.deleted && b.author === "agent" && (
          <div className="response-footer">
            <span className="response-badge">Agent · #{b.ord}</span>
            <div className="response-actions">
              <button type="button" className="ghost v2-xs-btn" onClick={copyBlock}>
                {copied ? "已复制" : "复制"}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Composer({
  draft,
  sessionMeta,
  catalog,
  strict,
  projectPolicyVersion,
  needsRuntime,
  runtimeError,
  workspaceFiles,
  workMode,
  onWorkModeChange,
  followUpTask,
  onFollowUp,
  sending,
  switching,
  modelSelectRef,
  onSend,
  onSwitchRuntime,
  onStatus,
}: {
  draft: DraftStore;
  sessionMeta?: V2Session | null;
  catalog?: V2RuntimeCatalog | null;
  strict: boolean;
  projectPolicyVersion?: number | null;
  needsRuntime: boolean;
  runtimeError: string | null;
  workspaceFiles: string[];
  workMode: WorkMode;
  onWorkModeChange?: (mode: WorkMode) => void;
  followUpTask: string | null;
  onFollowUp: (task: string | null) => void;
  sending: boolean;
  switching: boolean;
  modelSelectRef: React.RefObject<HTMLSelectElement | null>;
  onSend: () => void;
  onSwitchRuntime?: (next: RuntimeChoice) => Promise<void>;
  onStatus: (text: string) => void;
}) {
  const text = useSyncExternalStore(draft.subscribe, draft.getText);
  const ime = useIme(() => draft.setComposing(false));
  const beforeEdit = useRef<{ value: string; start: number; end: number } | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const modeWrapRef = useRef<HTMLDivElement | null>(null);
  const modeIndicator = useSlidingIndicator(modeWrapRef, workMode);

  const [cursorPos, setCursorPos] = useState(0);
  const [mentionIdx, setMentionIdx] = useState(0);
  const [mentionDismissedAt, setMentionDismissedAt] = useState<string | null>(null);

  useEffect(() => () => draft.setComposing(false), [draft]);

  // ⌘⇧M / Ctrl+Shift+M focuses the model switcher directly.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "m") {
        e.preventDefault();
        modelSelectRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [modelSelectRef]);

  const captureSelection = (el: HTMLTextAreaElement) => {
    beforeEdit.current = {
      value: el.value,
      start: el.selectionStart ?? 0,
      end: el.selectionEnd ?? 0,
    };
  };

  const curHarness: V2HarnessId = sessionMeta?.harness ?? "antigravity";
  const curModel = sessionMeta?.model ?? "";
  const curEffort = sessionMeta?.effort ?? null;
  const modelsForHarness = useMemo(
    () => (catalog?.models ?? []).filter((m) => m.harness === curHarness),
    [catalog, curHarness]
  );
  const activeModelMeta = modelsForHarness.find((m) => m.model_id === curModel) ?? null;

  const [localError, setLocalError] = useState<string | null>(null);
  // Clear stale local refusal whenever session, runtime version, OR project policy_version changes!
  useEffect(
    () => setLocalError(null),
    [sessionMeta?.session_id, sessionMeta?.runtime_version, projectPolicyVersion]
  );
  const refusal = localError ?? runtimeError;
  const chosen = (sessionMeta?.runtime_version ?? 0) > 0;
  const locked = switching || sending;

  const runSwitch = async (next: RuntimeChoice) => {
    if (!onSwitchRuntime || locked) return;
    setLocalError(null);
    await onSwitchRuntime(next);
  };

  const chooseHarness = (harness: V2HarnessId) => {
    const descriptor = catalog?.harnesses.find((h) => h.id === harness);
    const model = usableModel(catalog, harness, strict);
    if (!model) {
      setLocalError(`${descriptor?.display_name ?? harness} 现在没有可用的模型，仍使用原来的引擎`);
      return;
    }
    void runSwitch({
      harness,
      model: model.model_id,
      ...(model.default_effort ? { effort: model.default_effort } : {}),
    });
  };

  // Detect `@alias` / `@file` or `/model` autocomplete menu
  const mentionTrigger: MentionTrigger | null = useMemo(() => {
    const t = detectMentionTrigger(text, cursorPos);
    if (!t) return null;
    if (mentionDismissedAt === `${t.start}:${t.query}`) return null;
    return t;
  }, [text, cursorPos, mentionDismissedAt]);

  const mentionCandidates = useMemo(() => {
    if (!mentionTrigger) return [];
    return buildMentionCandidates(
      mentionTrigger.query,
      catalog?.aliases ?? [],
      workspaceFiles,
      mentionTrigger.kind
    );
  }, [mentionTrigger, catalog?.aliases, workspaceFiles]);

  useEffect(() => {
    setMentionIdx(0);
  }, [mentionTrigger?.query, mentionTrigger?.kind]);

  const acceptMention = (cand: MentionCandidate) => {
    if (!mentionTrigger) return;
    if (mentionTrigger.kind === "slash-model" && cand.alias) {
      draft.set("");
      setCursorPos(0);
      void runSwitch({
        alias: cand.alias.alias,
        harness: cand.alias.harness,
        model: cand.alias.model_id,
        ...(cand.alias.effort ? { effort: cand.alias.effort } : {}),
      });
      return;
    }
    const applied = applyMention(text, mentionTrigger, cand.insertText);
    draft.set(applied.text);
    setCursorPos(applied.cursor);
    requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (el) {
        el.focus();
        el.setSelectionRange(applied.cursor, applied.cursor);
      }
    });
  };

  const handleSubmit = () => {
    if (switching) return;
    // `/model` quick switch command
    const slash = parseSlashModelCommand(text, catalog);
    if (slash) {
      if (slash.matchedModel && onSwitchRuntime) {
        draft.set("");
        setCursorPos(0);
        void runSwitch({
          ...(slash.matchedAlias ? { alias: slash.matchedAlias.alias } : {}),
          harness: slash.matchedModel.harness,
          model: slash.matchedModel.model_id,
          ...(slash.matchedModel.effort ? { effort: slash.matchedModel.effort } : {}),
        });
      } else if (!slash.query) {
        draft.set("");
        setCursorPos(0);
        modelSelectRef.current?.focus();
        onStatus("已聚焦模型选择器，可选择要切换的模型");
      } else {
        setLocalError(`未找到匹配的模型或别名「${slash.query}」`);
      }
      return;
    }
    if (!needsRuntime) onSend();
  };

  return (
    <footer className="composer">
      <div className="composer-dock">
        {mentionTrigger && mentionCandidates.length > 0 && (
          <div
            className="mention-popover motion-popover"
            role="listbox"
            aria-label="提及补全"
            data-mention-popover="true"
          >
            <div className="mention-popover-head">
              {mentionTrigger.kind === "slash-model"
                ? "快捷切换模型 (/model)"
                : "补全模型别名 (@alias) 或工作区文件 (@file)"}
            </div>
            {mentionCandidates.map((cand, idx) => (
              <button
                type="button"
                key={cand.id}
                role="option"
                aria-selected={idx === mentionIdx}
                className={`mention-item ${idx === mentionIdx ? "active" : ""}`}
                data-mention-kind={cand.kind}
                onMouseDown={(e) => {
                  e.preventDefault();
                  acceptMention(cand);
                }}
              >
                <span className={`mention-badge ${cand.kind}`}>
                  {cand.kind === "alias" ? "模型" : "文件"}
                </span>
                <span className="mention-label">{cand.label}</span>
                <span className="mention-detail">{cand.detail}</span>
              </button>
            ))}
          </div>
        )}

        {followUpTask && (
          <div className="follow-up motion-disclosure-panel">
            <span className="follow-up-label">追问</span>
            <span className="follow-up-task" title={followUpTask}>
              {followUpTask}
            </span>
            <button type="button" aria-label="取消追问" title="取消追问" onClick={() => onFollowUp(null)}>
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <path d="m4.75 4.75 6.5 6.5m0-6.5-6.5 6.5" />
              </svg>
            </button>
          </div>
        )}

        <textarea
          ref={textareaRef}
          aria-label="消息内容"
          data-input="composer"
          value={text}
          onBeforeInput={(e) => captureSelection(e.currentTarget)}
          onPaste={(e) => captureSelection(e.currentTarget)}
          onCut={(e) => captureSelection(e.currentTarget)}
          onSelect={(e) => setCursorPos(e.currentTarget.selectionStart ?? 0)}
          onChange={(e) => {
            const snap = beforeEdit.current;
            beforeEdit.current = null;
            const range =
              snap && snap.value === draft.getText() && snap.start !== snap.end
                ? { start: snap.start, end: snap.end }
                : undefined;
            setMentionDismissedAt(null);
            setCursorPos(e.target.selectionStart ?? e.target.value.length);
            draft.set(e.target.value, range);
          }}
          onCompositionStart={(e) => {
            captureSelection(e.currentTarget);
            ime.handlers.onCompositionStart();
            draft.setComposing(true);
          }}
          onCompositionEnd={ime.handlers.onCompositionEnd}
          onKeyDown={(e) => {
            // Mention popover keyboard navigation (never interferes with IME composition!)
            if (mentionTrigger && mentionCandidates.length > 0 && !e.nativeEvent.isComposing) {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setMentionIdx((i) => (i + 1) % mentionCandidates.length);
                return;
              }
              if (e.key === "ArrowUp") {
                e.preventDefault();
                setMentionIdx((i) => (i - 1 + mentionCandidates.length) % mentionCandidates.length);
                return;
              }
              if (e.key === "Tab" || (e.key === "Enter" && !e.shiftKey)) {
                e.preventDefault();
                acceptMention(mentionCandidates[mentionIdx]);
                return;
              }
              if (e.key === "Escape") {
                e.preventDefault();
                setMentionDismissedAt(`${mentionTrigger.start}:${mentionTrigger.query}`);
                return;
              }
            }
            if (!ime.isSubmit(e)) return;
            e.preventDefault();
            handleSubmit();
          }}
          placeholder={
            followUpTask
              ? "继续追问…"
              : "输入需求直接开始，@ 提及文件或模型别名，/model 快捷切模型…"
          }
          rows={2}
        />

        {needsRuntime && (
          <div className="v2-warn-line" role="status" data-needs-runtime="true">
            {NEEDS_RUNTIME}
          </div>
        )}
        {refusal && (
          <div className="v2-warn-line" role="alert" data-runtime-error="true">
            {refusal}
          </div>
        )}

        <div className="composer-row">
          {catalog && onSwitchRuntime ? (
            <div className="v2-runtime-dock" data-runtime-dock="true">
              <select
                aria-label="切换 Harness"
                data-select="harness"
                className="v2-compact-select"
                disabled={locked}
                value={needsRuntime ? "" : curHarness}
                onChange={(e) => chooseHarness(e.target.value as V2HarnessId)}
              >
                {needsRuntime && (
                  <option value="" disabled>
                    选择引擎…
                  </option>
                )}
                {catalog.harnesses
                  .filter((h) => h.id !== "acp" || h.id === curHarness)
                  .map((h) => (
                    <option key={h.id} value={h.id} disabled={!canChoose(h, strict)}>
                      {h.display_name}
                      {harnessNote(h, strict)}
                    </option>
                  ))}
              </select>

              {!needsRuntime && (
                <select
                  ref={modelSelectRef}
                  aria-label="切换模型 (⌘⇧M)"
                  data-select="model"
                  className="v2-compact-select"
                  title={activeModelMeta ? VERIFICATIONS[activeModelMeta.verification].explain : undefined}
                  data-verification={activeModelMeta?.verification}
                  disabled={locked || modelsForHarness.length === 0}
                  value={curModel}
                  onChange={(e) => {
                    const m = modelsForHarness.find((x) => x.model_id === e.target.value);
                    void runSwitch({
                      harness: curHarness,
                      model: e.target.value,
                      ...(m?.default_effort ? { effort: m.default_effort } : {}),
                    });
                  }}
                >
                  {!activeModelMeta && (
                    <option value={curModel} disabled>
                      {curModel ? `${curModel}（不在当前目录中）` : "未选择模型"}
                    </option>
                  )}
                  {modelsForHarness.map((m) => (
                    <option key={m.model_id} value={m.model_id} disabled={!canUse(catalog, m, strict)}>
                      {modelLabel(m)}
                    </option>
                  ))}
                </select>
              )}

              {!needsRuntime && activeModelMeta && (
                <span
                  className={`state-pill v2-verify-pill ${
                    activeModelMeta.verification === "live"
                      ? "ok"
                      : activeModelMeta.verification === "unavailable"
                        ? "danger"
                        : activeModelMeta.verification === "unverified"
                          ? "warn"
                          : "info"
                  }`}
                  data-verification-badge={activeModelMeta.verification}
                  title={VERIFICATIONS[activeModelMeta.verification].explain}
                >
                  {VERIFICATIONS[activeModelMeta.verification].label}
                </span>
              )}

              {!needsRuntime && activeModelMeta && activeModelMeta.effort_levels.length > 0 && (
                <select
                  aria-label="思考深度"
                  data-select="effort"
                  className="v2-compact-select v2-effort-select"
                  disabled={locked}
                  value={curEffort ?? ""}
                  onChange={(e) =>
                    void runSwitch({
                      harness: curHarness,
                      model: curModel,
                      effort: e.target.value as V2EffortLevel,
                    })
                  }
                >
                  {(curEffort === null || !activeModelMeta.effort_levels.includes(curEffort)) && (
                    <option value={curEffort ?? ""} disabled>
                      {curEffort ? `${curEffort}（不支持）` : "默认"}
                    </option>
                  )}
                  {activeModelMeta.effort_levels.map((eff) => (
                    <option key={eff} value={eff}>
                      {eff}
                    </option>
                  ))}
                </select>
              )}

              {sessionMeta && !chosen && !needsRuntime && (
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="use-local-engine"
                  disabled={locked || !activeModelMeta || !canUse(catalog, activeModelMeta, strict)}
                  title="这个对话的消息现在由 Home 分派。点此改由上面选中的引擎在本机回答"
                  onClick={() =>
                    void runSwitch({
                      harness: curHarness,
                      model: curModel,
                      ...(curEffort ? { effort: curEffort } : {}),
                    })
                  }
                >
                  在本机回答
                </button>
              )}
            </div>
          ) : (
            <span className="composer-hint">回车发送，Shift + 回车换行</span>
          )}

          <div className="composer-right-controls">
            {onWorkModeChange && (
              <div
                className="mode-pill-group motion-segmented"
                role="radiogroup"
                aria-label="工作模式"
                ref={modeWrapRef}
              >
                <span className="motion-indicator" style={modeIndicator} aria-hidden="true" />
                {WORK_MODES.map((m) => (
                  <button
                    type="button"
                    key={m.id}
                    role="radio"
                    aria-checked={workMode === m.id}
                    aria-pressed={workMode === m.id}
                    data-work-mode={m.id}
                    title={m.title}
                    className={workMode === m.id ? "active" : ""}
                    onClick={() => onWorkModeChange(m.id)}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
            )}

            <button
              type="button"
              className="primary send-button"
              data-action="send"
              disabled={locked || needsRuntime}
              title={needsRuntime ? NEEDS_RUNTIME : undefined}
              onClick={handleSubmit}
            >
              {sending ? "发送中…" : switching ? "切换中…" : "发送"}
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <path d="M8 12.5v-9M4.25 7.25 8 3.5l3.75 3.75" />
              </svg>
            </button>
          </div>
        </div>
      </div>
    </footer>
  );
}
