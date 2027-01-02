import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type {
  BlockView,
  OrdRange,
  PendingBubble,
  ReplicaStats,
  V2Attachment,
  V2AttachmentKind,
  V2EffortLevel,
  V2HandoffPacket,
  V2HarnessId,
  V2ParsedTeamPlan,
  V2PendingInputAction,
  V2RoleBindingInput,
  V2RuntimeCatalog,
  V2Session,
  V2SessionSwitch,
  V2TeamRun,
  V2TeamTemplate,
  V2TeamUserDecisionKind,
  V2TeamWorker,
  V2Turn,
} from "../shared/types";
import { MessageAttachments } from "./AttachmentBar";
import type { PendingAttachmentUpload } from "./attachmentState";
import { Composer, type ComposerHandle } from "./Composer";
import { FailureNotice, Notice, runtimeLabel } from "./conversationParts";
import "./conversation.css";
import type { DraftStore } from "./draft";
import { errorText } from "./errors";
import { ExecutionSteps, InlineDiffCard } from "./ExecutionSteps";
import { describeFailure } from "./failures";
import {
  ImportedHead,
  ImportedRowView,
  ImportedTail,
  useImportedHistory,
} from "./ImportedHistory";
import { MarkdownView } from "./MarkdownView";
import { NO_SESSION, SESSION } from "./runtime";
import { buildRows, type Paged, type RowItem } from "./timeline";
import { TeamOverviewCard } from "./TeamOverviewCard";
import { computeVirtualWindow, rowOffsetOf, scrollAnchorOf } from "./virtualList";

const ROW_ESTIMATE_PX = 104;
const OVERSCAN = 10;

/** `auto_code`: the chosen model answers and works in the project. `team`: several do. */
export type WorkMode = "auto_code" | "team";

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
  /** Asks again for messages that are missing here; whether they have arrived meanwhile. */
  reloadGap(gap: OrdRange): Promise<boolean>;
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

export function useTimeline(
  sessionId: string,
  onStatus: (text: string, level: "error" | "notice") => void
): Timeline {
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
      const page = await window.wovra.page(sid, blocks[0].ord, 60);
      if (visit.current.number !== number) return;
      update(sid, (prev) => ({
        hasMore: page.hasMore,
        blocks: mergeBy(page.blocks, prev.blocks, (b) => b.ord),
        gaps: mergeBy(prev.gaps, page.gaps, (g) => g.start),
      }));
    } catch {
      if (visit.current.number === number) onStatus("更早的消息没有加载出来，请再试一次", "error");
    } finally {
      if (older.current === number) {
        older.current = null;
        setLoading(false);
      }
    }
  }, [blocks, hasMore, onStatus, update]);

  const reloadGap = useCallback(
    async (gap: OrdRange): Promise<boolean> => {
      const { sessionId: sid, number } = visit.current;
      const page = await window.wovra.page(sid, gap.end + 1, 60);
      if (visit.current.number !== number) return false;
      const filled = !page.gaps.some((g) => g.start <= gap.end && g.end >= gap.start);
      if (filled) {
        update(sid, (prev) => ({
          blocks: mergeBy(prev.blocks, page.blocks, (b) => b.ord),
          gaps: mergeBy(
            prev.gaps.filter((g) => g.start !== gap.start),
            page.gaps,
            (g) => g.start
          ),
        }));
      }
      return filled;
    },
    [update]
  );

  useEffect(() => setLoading(false), [sessionId]);

  return useMemo(
    () => ({ ...data, loading, load, loadOlder, refreshAux, refreshTail, reloadGap }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [stored, sessionId, loading, load, loadOlder, refreshAux, refreshTail, reloadGap]
  );
}

function mergeBy<T>(first: T[], second: T[], key: (v: T) => number): T[] {
  const map = new Map<number, T>();
  for (const v of first) map.set(key(v), v);
  for (const v of second) map.set(key(v), v);
  return [...map.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
}

export interface RuntimeChoice {
  harness?: V2HarnessId;
  model?: string;
  effort?: V2EffortLevel;
  alias?: string;
}

export type ScrollMemory = { current: number | null };

export function SessionPanel({
  timeline,
  sessionMeta,
  switches,
  turns,
  hasMore: hasLiveOlder,
  onLoadOlder: onLoadLiveOlder,
  catalog,
  strict,
  projectPolicyVersion,
  needsRuntime,
  runtimeError,
  workspaceFiles = [],
  changedFiles = [],
  workMode = "auto_code",
  onWorkModeChange,
  modalOpen = false,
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
  pairedRemote = false,
  projectId = null,
  projectName = null,
  branchName = null,
  gitEventSeq = 0,
  onWorkspaceChanged,
  sessionTeams = [],
  teamTemplates = [],
  selectedTemplateId = null,
  onSelectTemplate,
  teamPlanPreview = null,
  teamPlanLoading = false,
  teamPlanError = null,
  teamBusy = false,
  teamError = null,
  onOpenTeamDrawer,
  onOpenAccountsSettings,
  onJumpToHostBar,
  onViewTurnApproval,
  onViewTeamApproval,
  onInspectTeamIntegrationDiff,
  onResumeTeam,
  onTeamUserDecision,
  onCancelTeam,
  onSendTeam,
  onPlanDraftChange,
  onStatus,
  stagedAttachments = [],
  uploadingAttachments = [],
  onPickAttachments,
  onUploadFiles,
  onRemoveAttachment,
  onPreviewAttachment,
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
  /** Controlled workspace file index for `@file` completion (P1 #12). */
  workspaceFiles?: string[];
  /** Not shown; accepted for the caller. */
  workspaceFilesTruncated?: boolean;
  /** Currently changed Git files for inline diff summary cards. */
  changedFiles?: string[];
  workMode?: WorkMode;
  onWorkModeChange?: (mode: WorkMode) => void;
  /** True while a top-level modal is open; suppresses background shortcuts like ⌘⇧M (P1 #9). */
  modalOpen?: boolean;
  scrollMemory: ScrollMemory;
  draft: DraftStore;
  followUpTask: string | null;
  onFollowUp: (task: string | null) => void;
  sending: boolean;
  switching: boolean;
  onSend: () => void;
  onSwitchRuntime?: (next: RuntimeChoice) => Promise<boolean>;
  onOpenDiff?: () => void;
  onOpenGraph?: (graphId: string) => void;
  pairedRemote?: boolean;
  projectId?: string | null;
  /** Shown below the input. The branch falls back to the one of the conversation. */
  projectName?: string | null;
  branchName?: string | null;
  gitEventSeq?: number;
  onWorkspaceChanged?: () => Promise<void> | void;
  sessionTeams?: V2TeamRun[];
  /** Not shown; accepted for the caller. */
  teamWorkers?: V2TeamWorker[];
  teamTemplates?: V2TeamTemplate[];
  selectedTemplateId?: string | null;
  onSelectTemplate?: (templateId: string | null) => void;
  teamPlanPreview?: V2ParsedTeamPlan | null;
  teamPlanLoading?: boolean;
  teamPlanError?: string | null;
  teamBusy?: boolean;
  teamError?: { teamId: string | null; version: number | null; message: string } | null;
  onOpenTeamDrawer?: (teamId?: string, workerId?: string) => void;
  onOpenAccountsSettings?: () => void;
  onJumpToHostBar?: () => void;
  onViewTurnApproval?: (turnId: string, graphId?: string | null) => void;
  onViewTeamApproval?: (teamId: string, kind: "strict" | "integration") => void;
  onInspectTeamIntegrationDiff?: (team: V2TeamRun) => void;
  onResumeTeam?: (
    teamId: string,
    roleBindings?: Record<string, V2RoleBindingInput>,
    pendingInputAction?: V2PendingInputAction
  ) => Promise<void>;
  onTeamUserDecision?: (
    teamId: string,
    decision: V2TeamUserDecisionKind,
    featureId?: string,
    note?: string
  ) => Promise<void>;
  onCancelTeam?: (teamId: string, reason?: string) => Promise<void>;
  onSendTeam?: (goal: string) => Promise<boolean>;
  onPlanDraftChange?: (goal: string) => void;
  onStatus: (text: string, level: "error" | "notice") => void;
  stagedAttachments?: V2Attachment[];
  uploadingAttachments?: PendingAttachmentUpload[];
  onPickAttachments?: (kind: V2AttachmentKind) => void;
  onUploadFiles?: (files: File[]) => void;
  onRemoveAttachment?: (attachmentId: string) => void;
  onPreviewAttachment?: (attachment: V2Attachment) => void;
}) {
  const scrollerRef = useRef<HTMLElement | null>(null);
  const innerRef = useRef<HTMLDivElement | null>(null);
  const composerRef = useRef<ComposerHandle | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(480);
  const [isScrolling, setIsScrolling] = useState(false);
  const scrollIdleTimer = useRef(0);
  const [openHandoff, setOpenHandoff] = useState<V2HandoffPacket | null>(null);
  const [pendingRetryPrompt, setPendingRetryPrompt] = useState<string | null>(null);
  const [canvasDropActive, setCanvasDropActive] = useState(false);
  const dragDepthRef = useRef(0);
  const handoff = openHandoff?.session_id === timeline.sessionId ? openHandoff : null;

  // Measured per-row heights for true dynamic-height virtualization (P1 #10).
  const heightsRef = useRef<Map<string, number>>(new Map());
  const [heightsVersion, setHeightsVersion] = useState(0);

  // Clear measured heights and pending retry confirmation when changing sessions.
  useEffect(() => {
    heightsRef.current.clear();
    setHeightsVersion((v) => v + 1);
    setPendingRetryPrompt(null);
    dragDepthRef.current = 0;
    setCanvasDropActive(false);
  }, [timeline.sessionId]);

  const attachmentsByTurnId = useMemo(() => {
    const map = new Map<string, V2Attachment[]>();
    for (const t of turns.items) {
      if (t.attachments && t.attachments.length > 0) {
        map.set(t.turn_id, t.attachments);
      }
    }
    return map;
  }, [turns.items]);

  const liveRows = useMemo(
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
  // What was imported comes before everything said here, so only once the beginning of that is
  // on screen: otherwise it would look as if one followed the other.
  const imported = useImportedHistory(sessionMeta, onStatus);
  const showsImported = imported.label !== null && !hasLiveOlder && timeline.stats !== null;
  const importedRows = imported.rows;
  const rows = useMemo(
    () =>
      showsImported
        ? [
            { kind: "imported-head" as const, key: "imported-head" },
            ...importedRows,
            ...(importedRows.length > 0
              ? [{ kind: "imported-tail" as const, key: "imported-tail" }]
              : []),
            ...liveRows,
          ]
        : liveRows,
    [showsImported, importedRows, liveRows]
  );
  const hasMore = hasLiveOlder || (showsImported && imported.hasEarlier);
  const isLoadingOlder = timeline.loading || (showsImported && imported.loading);
  const onLoadOlder = () => (hasLiveOlder ? onLoadLiveOlder() : imported.loadEarlier());

  const rowKeys = useMemo(() => rows.map((r) => r.key), [rows]);

  // Tail-only entrance tracking; consumed/cleared immediately on scroll or paging so it never replays (P2 #15).
  const seenRef = useRef<{
    sessionId: string;
    initialized: boolean;
    keys: Set<string>;
    lastKey: string | null;
    entering: Set<string>;
  }>({
    sessionId: timeline.sessionId,
    initialized: false,
    keys: new Set(),
    lastKey: null,
    entering: new Set(),
  });

  const enteringKeys = useMemo(() => {
    const tracker = seenRef.current;
    if (tracker.sessionId !== timeline.sessionId) {
      tracker.sessionId = timeline.sessionId;
      tracker.initialized = false;
      tracker.keys = new Set();
      tracker.lastKey = null;
      tracker.entering = new Set();
    }
    if (isScrolling || isLoadingOlder) {
      // Consume any pending entrance flags while scrolling/paging so they never replay after stop.
      tracker.entering.clear();
      for (const k of rowKeys) tracker.keys.add(k);
      tracker.lastKey = rowKeys[rowKeys.length - 1] ?? null;
      return new Set<string>();
    }
    if (!tracker.initialized) {
      if (rowKeys.length > 0) {
        tracker.initialized = true;
        for (const k of rowKeys) tracker.keys.add(k);
        tracker.lastKey = rowKeys[rowKeys.length - 1] ?? null;
      }
      return new Set<string>();
    }
    const prevTailIdx = tracker.lastKey ? rowKeys.indexOf(tracker.lastKey) : -1;
    const fresh = new Set<string>();
    for (let i = 0; i < rowKeys.length; i++) {
      const k = rowKeys[i];
      if (!tracker.keys.has(k)) {
        tracker.keys.add(k);
        if (i > prevTailIdx) fresh.add(k);
      }
    }
    tracker.lastKey = rowKeys[rowKeys.length - 1] ?? null;
    tracker.entering = fresh;
    return fresh;
  }, [rowKeys, timeline.sessionId, isLoadingOlder, isScrolling]);

  const vwin = useMemo(
    () =>
      computeVirtualWindow(
        rowKeys,
        heightsRef.current,
        ROW_ESTIMATE_PX,
        scrollTop,
        viewportH,
        OVERSCAN
      ),
    // `heightsVersion` invalidates prefix offsets whenever any row's measured height changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [rowKeys, heightsVersion, scrollTop, viewportH]
  );

  // Scroll anchor: keeps the exact first visible row key & offset locked during prepends,
  // height changes (e.g. expanding ExecutionSteps), or window resizes.
  const anchorRef = useRef<{
    firstRowKey: string | null;
    visibleKey: string | null;
    visibleDelta: number;
  } | null>(null);

  useLayoutEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const prev = anchorRef.current;
    if (scrollMemory.current === null) {
      el.scrollTop = el.scrollHeight;
    } else if (!prev) {
      el.scrollTop = scrollMemory.current;
    } else if (prev.visibleKey) {
      const newTop = rowOffsetOf(rowKeys, heightsRef.current, ROW_ESTIMATE_PX, prev.visibleKey);
      if (newTop !== null) {
        const target = Math.max(0, newTop + prev.visibleDelta);
        if (Math.abs(el.scrollTop - target) > 1) {
          el.scrollTop = target;
          scrollMemory.current = target;
        }
      }
    }
    setScrollTop(el.scrollTop);
    setViewportH(el.clientHeight);
    const updated = computeVirtualWindow(
      rowKeys,
      heightsRef.current,
      ROW_ESTIMATE_PX,
      el.scrollTop,
      el.clientHeight,
      OVERSCAN
    );
    anchorRef.current = {
      firstRowKey: rowKeys[0] ?? null,
      ...scrollAnchorOf(rowKeys, heightsRef.current, ROW_ESTIMATE_PX, updated, "imported-head"),
    };
  }, [rowKeys, heightsVersion, scrollMemory]);

  useEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      if (scrollMemory.current === null) {
        el.scrollTop = el.scrollHeight;
      }
      setViewportH(el.clientHeight);
    });
    observer.observe(el);
    // P2 #9: Also observe `.timeline-inner` so async tail cards (InlineDiffCard / handoff preview)
    // scroll fully into view while pinned at tail, without disturbing scrolled-up history.
    const inner = innerRef.current;
    if (inner) observer.observe(inner);
    return () => {
      observer.disconnect();
      window.clearTimeout(scrollIdleTimer.current);
    };
  }, [scrollMemory]);

  const measureRow = useCallback((key: string, height: number) => {
    if (height <= 0) return;
    const prev = heightsRef.current.get(key);
    if (prev !== undefined && Math.abs(prev - height) < 1) return;
    heightsRef.current.set(key, height);
    setHeightsVersion((v) => v + 1);
  }, []);

  const cancel = async (b: PendingBubble) => {
    try {
      const outcome = await window.wovra.cancel(b.commandId, `desk-cancel-${crypto.randomUUID()}`);
      await timeline.refreshAux();
      if (outcome !== "withdrawn" && outcome !== "queued") {
        onStatus("这条消息已经处理，不能撤回", "notice");
      }
    } catch (err) {
      onStatus(describeFailure(errorText(err), "没有撤回，请再试一次").text, "error");
    }
  };

  const cancelTurn = async (turnId: string) => {
    try {
      const { cancelled } = await window.wovra.v2CancelTurn(turnId);
      if (!cancelled) onStatus("这条消息已经处理完", "notice");
    } catch (err) {
      onStatus(describeFailure(errorText(err), "没有停止，请再试一次").text, "error");
    }
  };

  const toggleHandoff = async (handoffId: string) => {
    if (handoff?.handoff_id === handoffId) {
      setOpenHandoff(null);
      return;
    }
    const asked = timeline.sessionId;
    try {
      const res = await window.wovra.v2GetHandoff(handoffId);
      if (res.handoff.session_id === asked) setOpenHandoff(res.handoff);
    } catch (err) {
      onStatus(describeFailure(errorText(err), "交接内容没有加载出来，请再试一次").text, "error");
    }
  };

  const putBack = (text: string) => {
    const written = draft.getText();
    draft.set(written.trim() ? `${written}\n${text}` : text);
  };

  // P1 #7: Never silently overwrite an existing non-empty draft when clicking "换模型重试".
  const retryWithAnotherModel = (promptText: string) => {
    const existing = draft.getText().trim();
    if (existing && existing !== promptText.trim()) {
      setPendingRetryPrompt(promptText);
      return;
    }
    setPendingRetryPrompt(null);
    draft.set(promptText);
    composerRef.current?.chooseModel();
  };

  const running = turns.items.find((t) => isOpen(t) && !t.cancel_requested) ?? null;
  const followUpText =
    followUpTask === null ? null : (timeline.bubbles.find((b) => b.task === followUpTask)?.text ?? "上一条消息");
  const lastTurnId = turns.items[turns.items.length - 1]?.turn_id ?? null;

  // A conversation that was never used is known to be empty before anything has been read.
  const isUnused =
    sessionMeta != null &&
    sessionMeta.session_id !== SESSION &&
    sessionMeta.last_turn_at_ms === null &&
    !sessionMeta.imported_from;
  const isEmpty =
    rows.length === 0 && sessionTeams.length === 0 && (timeline.stats !== null || isUnused) && imported.label === null;

  const canAcceptDrops =
    !pairedRemote && workMode !== "team" && onUploadFiles !== undefined && !sending && !switching;
  const handlePreviewAttachment = onPreviewAttachment ?? (() => undefined);

  return (
    <div
      className="session-col"
      data-active-session={timeline.sessionId}
      data-empty={isEmpty ? "true" : undefined}
      onDragEnter={(e) => {
        if (!canAcceptDrops || !e.dataTransfer.types.includes("Files")) return;
        e.preventDefault();
        dragDepthRef.current += 1;
        setCanvasDropActive(true);
      }}
      onDragOver={(e) => {
        if (!canAcceptDrops || !e.dataTransfer.types.includes("Files")) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = "copy";
      }}
      onDragLeave={() => {
        if (!canAcceptDrops) return;
        dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
        if (dragDepthRef.current === 0) setCanvasDropActive(false);
      }}
      onDrop={(e) => {
        dragDepthRef.current = 0;
        setCanvasDropActive(false);
        if (!canAcceptDrops) return;
        const dropped = Array.from(e.dataTransfer.files ?? []);
        if (dropped.length === 0) return;
        e.preventDefault();
        onUploadFiles?.(dropped);
      }}
    >
      {canvasDropActive && (
        <div className="cv-drop-overlay" data-attachment-drop-overlay="true">
          释放以添加附件
        </div>
      )}
      {hasMore && (
        <button
          type="button"
          className="cv-btn cv-load-older"
          data-action="load-older"
          data-shown={scrollTop < 400 || isLoadingOlder ? "true" : "false"}
          onClick={onLoadOlder}
          disabled={isLoadingOlder}
        >
          {isLoadingOlder ? "加载中" : "加载更早"}
        </button>
      )}
      <main
        className="timeline"
        ref={scrollerRef}
        data-scrolling={isScrolling ? "true" : "false"}
        data-paging={isLoadingOlder ? "true" : "false"}
        onScroll={(e) => {
          const el = e.currentTarget;
          const atTail = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
          scrollMemory.current = atTail ? null : el.scrollTop;
          setScrollTop(el.scrollTop);
          setViewportH(el.clientHeight);
          const curWin = computeVirtualWindow(
            rowKeys,
            heightsRef.current,
            ROW_ESTIMATE_PX,
            el.scrollTop,
            el.clientHeight,
            OVERSCAN
          );
          anchorRef.current = {
            firstRowKey: rowKeys[0] ?? null,
            ...scrollAnchorOf(rowKeys, heightsRef.current, ROW_ESTIMATE_PX, curWin, "imported-head"),
          };
          if (!isScrolling) {
            seenRef.current.entering.clear();
            setIsScrolling(true);
          }
          window.clearTimeout(scrollIdleTimer.current);
          scrollIdleTimer.current = window.setTimeout(() => setIsScrolling(false), 160);
          if (el.scrollTop < 240 && hasMore) onLoadOlder();
        }}
      >
        <div className="timeline-inner" ref={innerRef}>
          <div style={{ height: vwin.topSpacer }} />
          {rows.slice(vwin.startIdx, vwin.endIdx).map((row) => (
            <MeasuredRow key={row.key} rowKey={row.key} onMeasure={measureRow}>
              {row.kind === "imported-head" ? (
                <ImportedHead view={imported} />
              ) : row.kind === "imported-tail" ? (
                <ImportedTail />
              ) : row.kind === "imported" ? (
                <ImportedRowView row={row} />
              ) : (
                <Row
                  row={row}
                  entering={enteringKeys.has(row.key)}
                  isLast={row.kind === "turn" && row.turn.turn_id === lastTurnId}
                  catalog={catalog ?? null}
                  handoff={handoff}
                  onFollowUp={onFollowUp}
                  onCancel={(b) => void cancel(b)}
                  onCancelTurn={(id) => void cancelTurn(id)}
                  onHandoff={(id) => void toggleHandoff(id)}
                  onOpenGraph={onOpenGraph}
                  onApprove={
                    row.kind === "turn"
                      ? () =>
                          onViewTurnApproval
                            ? onViewTurnApproval(row.turn.turn_id, row.turn.graph_id)
                            : onJumpToHostBar?.()
                      : onJumpToHostBar
                  }
                  onLogin={onOpenAccountsSettings}
                  onRetryWithModel={retryWithAnotherModel}
                  onResend={putBack}
                  onReloadGap={timeline.reloadGap}
                  attachmentsByTurnId={attachmentsByTurnId}
                  onPreviewAttachment={handlePreviewAttachment}
                />
              )}
            </MeasuredRow>
          ))}
          <div style={{ height: vwin.bottomSpacer }} />
          {sessionTeams.length > 0 &&
            onOpenTeamDrawer &&
            onOpenAccountsSettings &&
            onJumpToHostBar &&
            onInspectTeamIntegrationDiff &&
            onResumeTeam &&
            onTeamUserDecision &&
            onCancelTeam &&
            sessionTeams.map((team) => (
              <TeamOverviewCard
                key={team.team_id}
                team={team}
                catalog={catalog ?? null}
                strict={strict}
                busy={teamBusy}
                error={
                  teamError &&
                  teamError.teamId === team.team_id &&
                  (teamError.version === null || teamError.version === team.version)
                    ? teamError.message
                    : null
                }
                onOpenWorkersDrawer={(tid, wid) => onOpenTeamDrawer(tid, wid)}
                onOpenAccountsSettings={onOpenAccountsSettings}
                onJumpToHostBar={onJumpToHostBar}
                onViewApproval={onViewTeamApproval}
                onInspectIntegrationDiff={onInspectTeamIntegrationDiff}
                onResumeTeam={onResumeTeam}
                onUserDecision={onTeamUserDecision}
                onCancelTeam={onCancelTeam}
              />
            ))}
          {changedFiles.length > 0 && onOpenDiff && rows.length > 0 && (
            <InlineDiffCard files={changedFiles} onOpenDiff={onOpenDiff} />
          )}
          {isEmpty && <h1 className="cv-greeting">接下来做什么</h1>}
          {rows.length === 0 && !isEmpty && timeline.stats === null && (
            <div className="cv-loading" role="status">
              加载中
            </div>
          )}
        </div>
      </main>
      <Composer
        ref={composerRef}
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
        pairedRemote={pairedRemote}
        projectId={projectId}
        projectName={projectName}
        branchName={branchName ?? sessionMeta?.branch_name ?? null}
        gitEventSeq={gitEventSeq}
        onWorkspaceChanged={onWorkspaceChanged}
        onStatus={onStatus}
        teamTemplates={teamTemplates}
        selectedTemplateId={selectedTemplateId}
        onSelectTemplate={onSelectTemplate}
        teamPlanPreview={teamPlanPreview}
        teamPlanLoading={teamPlanLoading}
        teamPlanError={teamPlanError}
        teamCreateError={teamError && teamError.teamId === null ? teamError.message : null}
        teamBusy={teamBusy}
        onOpenTeamDrawer={onOpenTeamDrawer}
        onOpenAccountsSettings={onOpenAccountsSettings}
        onSendTeam={onSendTeam}
        onPlanDraftChange={onPlanDraftChange}
        modalOpen={modalOpen}
        pendingRetryPrompt={pendingRetryPrompt}
        onConfirmRetryReplace={() => {
          if (pendingRetryPrompt !== null) {
            draft.set(pendingRetryPrompt);
            setPendingRetryPrompt(null);
            composerRef.current?.chooseModel();
          }
        }}
        onDismissRetry={() => setPendingRetryPrompt(null)}
        followUpText={followUpText}
        onCancelFollowUp={() => onFollowUp(null)}
        sending={sending}
        switching={switching}
        onStop={running && (() => void cancelTurn(running.turn_id))}
        onSend={onSend}
        onSwitchRuntime={onSwitchRuntime}
        attachments={pairedRemote ? [] : stagedAttachments}
        uploadingAttachments={pairedRemote ? [] : uploadingAttachments}
        onPickAttachments={pairedRemote ? undefined : onPickAttachments}
        onUploadFiles={pairedRemote ? undefined : onUploadFiles}
        onRemoveAttachment={pairedRemote ? undefined : onRemoveAttachment}
        onPreviewAttachment={handlePreviewAttachment}
      />
    </div>
  );
}

/** Measures each rendered timeline row with ResizeObserver for true dynamic virtualization. */
function MeasuredRow({
  rowKey,
  onMeasure,
  children,
}: {
  rowKey: string;
  onMeasure: (key: string, height: number) => void;
  children: React.ReactNode;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const report = () => {
      const h = el.getBoundingClientRect().height;
      if (h > 0) onMeasure(rowKey, Math.ceil(h));
    };
    report();
    const ro = new ResizeObserver(report);
    ro.observe(el);
    return () => ro.disconnect();
  }, [rowKey, onMeasure]);

  return (
    <div ref={ref} className="timeline-measured-row" data-measured-row={rowKey}>
      {children}
    </div>
  );
}

const isOpen = (t: V2Turn): boolean =>
  t.status === "queued" || t.status === "awaiting_approval" || t.status === "running";

function CopyButton({ text, action }: { text: string; action?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="cv-quiet"
      data-action={action}
      onClick={() =>
        void navigator.clipboard?.writeText(text).then(
          () => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1400);
          },
          () => undefined
        )
      }
    >
      {copied ? "已复制" : "复制"}
    </button>
  );
}

/** From here on another model answers. What it was told can be read. */
function SwitchRow({
  change: sw,
  entering,
  catalog,
  handoff,
  onHandoff,
}: {
  change: V2SessionSwitch;
  entering: boolean;
  catalog: V2RuntimeCatalog | null;
  handoff: V2HandoffPacket | null;
  onHandoff: (id: string) => void;
}) {
  const open = handoff !== null && handoff.handoff_id === sw.handoff_id;
  return (
    <div
      className={entering ? "tl-enter" : undefined}
      data-switch-kind={sw.switch_kind}
      data-handoff-state={sw.handoff_state ?? undefined}
    >
      <div className="cv-divider">
        <span>
          已切换到 {runtimeLabel(catalog, { harness: sw.to_harness, model: sw.to_model, effort: sw.to_effort })}
        </span>
        {sw.handoff_id && (
          <button
            type="button"
            className="cv-quiet"
            data-action="toggle-handoff"
            aria-expanded={open}
            onClick={() => onHandoff(sw.handoff_id!)}
          >
            {open ? "收起" : "查看交接内容"}
          </button>
        )}
      </div>
      {open && (
        <div className="cv-handoff motion-disclosure-panel" data-handoff-id={handoff.handoff_id}>
          {handoff.incomplete_sources.length > 0 && (
            <Notice data-incomplete-sources="true" detail={handoff.incomplete_sources.join("\n")}>
              有些内容没有读到，没有交给新模型
            </Notice>
          )}
          <pre className="cv-output">{handoff.rendered_prompt}</pre>
          {handoff.unconfirmed_inputs.length > 0 && (
            <div data-unconfirmed-inputs="true">
              <div className="cv-muted">没有交给新模型的消息</div>
              {handoff.unconfirmed_inputs.map((u, i) => (
                <div key={i}>{u.text}</div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function TurnRow({
  turn,
  entering,
  isLast,
  onCancelTurn,
  onOpenGraph,
  onApprove,
  onLogin,
  onRetryWithModel,
  onResend,
  onPreviewAttachment,
}: {
  turn: V2Turn;
  entering: boolean;
  isLast: boolean;
  onCancelTurn: (turnId: string) => void;
  onOpenGraph?: (graphId: string) => void;
  onApprove?: () => void;
  onLogin?: () => void;
  onRetryWithModel: (prompt: string) => void;
  onResend: (text: string) => void;
  onPreviewAttachment: (attachment: V2Attachment) => void;
}) {
  const cancelButton = !turn.cancel_requested && (
    <button
      type="button"
      className="cv-quiet"
      data-action="cancel-turn"
      onClick={() => onCancelTurn(turn.turn_id)}
    >
      {turn.status === "running" ? "停止" : "取消"}
    </button>
  );
  const resendButton = (
    <button type="button" className="cv-btn" data-action="resend-turn" onClick={() => onResend(turn.prompt)}>
      放回输入框
    </button>
  );

  return (
    <div
      className={`cv-turn${entering ? " tl-enter" : ""}`}
      data-turn={turn.turn_id}
      data-turn-status={turn.status}
    >
      <div className="cv-user">
        {turn.attachments && turn.attachments.length > 0 && (
          <MessageAttachments attachments={turn.attachments} onPreview={onPreviewAttachment} />
        )}
        <MarkdownView text={turn.prompt} />
      </div>

      <ExecutionSteps turn={turn} onOpenGraph={onOpenGraph} />

      {(turn.status === "running" || turn.status === "queued") && (
        <div className="cv-working" role="status">
          <span className="cv-pulse status-pulse" aria-hidden="true" />
          <span>{turn.cancel_requested ? "正在停止" : turn.status === "running" ? "正在处理" : "等待处理"}</span>
          {cancelButton}
        </div>
      )}
      {turn.status === "awaiting_approval" && (
        <Notice
          role="status"
          data-host="turn-approval-hint"
          actions={
            <>
              {onApprove && !turn.cancel_requested && (
                <button type="button" className="cv-btn" data-action="review-turn" onClick={onApprove}>
                  查看并批准
                </button>
              )}
              {cancelButton}
            </>
          }
        >
          {turn.cancel_requested ? "正在停止" : "等待你批准后执行"}
        </Notice>
      )}

      {turn.status === "completed" && turn.summary && (
        <div className="cv-answer" data-turn-answer="true">
          <MarkdownView text={turn.summary} />
        </div>
      )}
      {turn.status === "failed" && (
        <FailureNotice raw={turn.summary} onLogin={onLogin} extra={resendButton} data-turn-answer="true" />
      )}
      {turn.status === "cancelled" &&
        (/ERR_[A-Z]/.test(turn.summary) ? (
          <Notice actions={resendButton} detail={turn.summary} data-turn-answer="true">
            {describeFailure(turn.summary, "已停止").text}
          </Notice>
        ) : (
          <div className="cv-muted">已停止</div>
        ))}

      {(turn.status === "completed" || turn.status === "failed") && (
        <div className="cv-row-actions" data-always={isLast ? "true" : undefined}>
          {turn.status === "completed" && turn.summary && <CopyButton text={turn.summary} action="copy-turn" />}
          <button
            type="button"
            className="cv-quiet"
            data-action="retry-with-model"
            onClick={() => onRetryWithModel(turn.prompt)}
          >
            换模型重试
          </button>
        </div>
      )}
    </div>
  );
}

/** Messages that are not on this device. They may have arrived since the page was read. */
function GapRow({ range, onReload }: { range: OrdRange; onReload: (gap: OrdRange) => Promise<boolean> }) {
  const [state, setState] = useState<"idle" | "loading" | "missing">("idle");
  const reload = () => {
    setState("loading");
    onReload(range).then(
      (filled) => setState(filled ? "idle" : "missing"),
      () => setState("missing")
    );
  };
  return (
    <div className="cv-divider" data-gap="true">
      <span>{state === "missing" ? "这段消息还没有同步到这台设备" : "这里缺少一段消息"}</span>
      <button
        type="button"
        className="cv-quiet"
        data-action="reload-gap"
        disabled={state === "loading"}
        onClick={reload}
      >
        {state === "loading" ? "加载中" : "重新加载"}
      </button>
    </div>
  );
}

/** A message that was sent and is not part of the conversation yet. */
function BubbleRow({
  bubble: b,
  entering,
  onFollowUp,
  onCancel,
  onResend,
  attachments,
  onPreviewAttachment,
}: {
  bubble: PendingBubble;
  entering: boolean;
  onFollowUp: (task: string) => void;
  onCancel: (b: PendingBubble) => void;
  onResend: (text: string) => void;
  attachments?: V2Attachment[];
  onPreviewAttachment: (attachment: V2Attachment) => void;
}) {
  const cancelButton = (
    <button type="button" className="cv-quiet" data-action="cancel-bubble" onClick={() => onCancel(b)}>
      撤回
    </button>
  );
  const resendButton = (
    <button type="button" className="cv-btn" data-action="resend-bubble" onClick={() => onResend(b.text)}>
      放回输入框
    </button>
  );
  return (
    <div
      className={`cv-turn${entering ? " tl-enter" : ""}`}
      data-bubble={b.commandId}
      data-bubble-state={b.state}
    >
      <div className="cv-user">
        {attachments && attachments.length > 0 && (
          <MessageAttachments attachments={attachments} onPreview={onPreviewAttachment} />
        )}
        <MarkdownView text={b.text} />
      </div>
      {b.state === "rejected" ? (
        <FailureNotice raw={b.errorMessage || "没有发送成功"} fallback="没有发送成功" extra={resendButton} />
      ) : b.state === "needsReview" ? (
        <Notice
          role="status"
          actions={
            <>
              {resendButton}
              {cancelButton}
            </>
          }
        >
          不确定这条消息是否已经处理
        </Notice>
      ) : b.state === "withdrawn" ? (
        <div className="cv-muted cv-end">已撤回</div>
      ) : (
        <div className="cv-row-actions cv-end">
          <button type="button" className="cv-quiet" data-action="follow-up" onClick={() => onFollowUp(b.task)}>
            追问
          </button>
          {cancelButton}
        </div>
      )}
    </div>
  );
}

function BlockRow({
  block: b,
  entering,
  attachments,
  onPreviewAttachment,
}: {
  block: BlockView;
  entering: boolean;
  attachments?: V2Attachment[];
  onPreviewAttachment: (attachment: V2Attachment) => void;
}) {
  const enter = entering ? " tl-enter" : "";
  if (b.deleted) return <div className={`cv-muted${enter}`}>消息已删除</div>;
  if (b.author === "user") {
    return (
      <div className={`cv-user${enter}`}>
        {attachments && attachments.length > 0 && (
          <MessageAttachments attachments={attachments} onPreview={onPreviewAttachment} />
        )}
        <MarkdownView text={b.text} />
      </div>
    );
  }
  return (
    <div className={`cv-turn${enter}`}>
      <div className="cv-answer">
        <MarkdownView text={b.text} />
      </div>
      <div className="cv-row-actions">
        <CopyButton text={b.text} />
      </div>
    </div>
  );
}

function Row({
  row,
  entering,
  isLast,
  catalog,
  handoff,
  onFollowUp,
  onCancel,
  onCancelTurn,
  onHandoff,
  onOpenGraph,
  onApprove,
  onLogin,
  onRetryWithModel,
  onResend,
  onReloadGap,
  attachmentsByTurnId,
  onPreviewAttachment,
}: {
  row: RowItem;
  entering: boolean;
  isLast: boolean;
  catalog: V2RuntimeCatalog | null;
  handoff: V2HandoffPacket | null;
  onFollowUp: (task: string) => void;
  onCancel: (b: PendingBubble) => void;
  onCancelTurn: (turnId: string) => void;
  onHandoff: (id: string) => void;
  onOpenGraph?: (graphId: string) => void;
  onApprove?: () => void;
  onLogin?: () => void;
  onRetryWithModel: (prompt: string) => void;
  onResend: (text: string) => void;
  onReloadGap: (gap: OrdRange) => Promise<boolean>;
  attachmentsByTurnId: Map<string, V2Attachment[]>;
  onPreviewAttachment: (attachment: V2Attachment) => void;
}) {
  switch (row.kind) {
    case "turn":
      return (
        <TurnRow
          turn={row.turn}
          entering={entering}
          isLast={isLast}
          onCancelTurn={onCancelTurn}
          onOpenGraph={onOpenGraph}
          onApprove={onApprove}
          onLogin={onLogin}
          onRetryWithModel={onRetryWithModel}
          onResend={onResend}
          onPreviewAttachment={onPreviewAttachment}
        />
      );
    case "switch":
      return (
        <SwitchRow
          change={row.change}
          entering={entering}
          catalog={catalog}
          handoff={handoff}
          onHandoff={onHandoff}
        />
      );
    case "gap":
      return <GapRow range={row.range} onReload={onReloadGap} />;
    case "bubble":
      return (
        <BubbleRow
          bubble={row.bubble}
          entering={entering}
          onFollowUp={onFollowUp}
          onCancel={onCancel}
          onResend={onResend}
          attachments={attachmentsByTurnId.get(row.bubble.commandId)}
          onPreviewAttachment={onPreviewAttachment}
        />
      );
    case "block":
      return (
        <BlockRow
          block={row.block}
          entering={entering}
          attachments={
            row.block.submitCommandId ? attachmentsByTurnId.get(row.block.submitCommandId) : undefined
          }
          onPreviewAttachment={onPreviewAttachment}
        />
      );
  }
}
