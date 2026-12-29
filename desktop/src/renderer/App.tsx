import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { activatePanel, layoutProblem, presetToLayout, SAFE_LAYOUT } from "../shared/layout";
import type {
  ApprovalBinding,
  CreatedTask,
  CreateTaskInput,
  DemoMode,
  DiffChunk,
  DiffTarget,
  GraphDetail,
  GraphSummary,
  LayoutConfig,
  M1Overview,
  M3FleetStatus,
  PanelRef,
  PanelType,
  PendingBubble,
  PingInfo,
  ThemeConfig,
  UpdaterState,
  V2PresenceStatus,
  V2Project,
  V2ProviderStatus,
  V2RuntimeCatalog,
  V2Session,
  V2SessionSwitch,
  V2Approval,
  V2ApprovalDecision,
  V2Turn,
} from "../shared/types";
import { AccountsProvidersPanel } from "./AccountsProvidersPanel";
import { DeclarativePluginPane } from "./DeclarativePluginPane";
import { DevicesPairingPanel } from "./DevicesPairingPanel";
import { FleetPanel } from "./FleetPanel";
import { decodeDraft, DraftStore, type PendingSend } from "./draft";
import { errorText } from "./errors";
import {
  describeOutcome,
  HostAlert,
  HostApprovalBar,
  HostStrictApprovalBar,
  HostUpdateBar,
  pendingBinding,
  type DiffReview,
} from "./HostBar";
import { LayoutTree } from "./LayoutTree";
import { EMPTY_MEMORY_FORM, MemoryPanel, type MemoryForm } from "./MemoryPanel";
import { usePages } from "./pages";
import { outdatedReason, type DiffSource } from "./plugins";
import { PtyStore } from "./ptyStore";
import {
  isStrict,
  NEEDS_RUNTIME,
  needsRuntime,
  NO_SESSION,
  pickSession,
  refusalText,
  SESSION,
  visibleSessions,
} from "./runtime";
import {
  SessionPanel,
  useTimeline,
  type RuntimeChoice,
  type Timeline,
} from "./SessionPanel";
import { TerminalPanel, useTerminal } from "./TerminalPanel";
import {
  mergeOlder,
  mergeRecent,
  needsOlderTurns,
  readRecent,
  type Paged,
  type PageSource,
} from "./timeline";
import { themeProblem, themeStyle } from "./theme";
import { VirtualDiffViewer } from "./VirtualDiffViewer";
import { EMPTY_TASK_FORM, isActive, WorkersPanel, type TaskForm } from "./WorkersPanel";

const POLL_ACTIVE_MS = 1_000;
const POLL_IDLE_MS = 5_000;
const DIFF_CHUNK_BYTES = 256 * 1024;
const MAX_DIFF_BYTES = 64 * 1024 * 1024;
const DIFF_ATTEMPTS = 3;
const EMPTY_DIFF: DiffSource = {
  title: "长 Diff 查看器",
  text: "",
  state: "complete",
  totalBytes: 0,
};

const PAIRED_LAYOUT: LayoutConfig = {
  ...SAFE_LAYOUT,
  show_terminal: false,
  root: {
    type: "split",
    id: "paired-workbench",
    direction: "horizontal",
    ratios: [0.6, 0.4],
    children: [
      { type: "panel", id: "paired-session", panel_type: "session", plugin_id: null },
      { type: "panel", id: "paired-fleet", panel_type: "buddies", plugin_id: null },
    ],
  },
};

/** Survives a restart. One entry per account and workspace, so none opens another's session. */
const lastSessionKey = (p: PingInfo) => `wovra.last-session/${JSON.stringify([p.accountId, p.workspace])}`;

/** What is known about one session besides its messages, read from the end backwards. */
interface SessionRecords {
  switches: Paged<V2SessionSwitch>;
  turns: Paged<V2Turn>;
}
const NOTHING = { items: [], hasMore: false };
const NO_RECORDS: SessionRecords = { switches: NOTHING, turns: NOTHING };
const RECORD_PAGE = 50;

const turnsOf = (sid: string): PageSource<V2Turn> => ({
  fetch: async (before) => {
    const page = await window.wovra.v2ListTurns(sid, RECORD_PAGE, before ?? undefined);
    return { items: page.turns, hasMore: page.has_more };
  },
  position: (t) => t.ord,
  open: (t) => t.finished_at_ms === null,
});
const switchesOf = (sid: string): PageSource<V2SessionSwitch> => ({
  fetch: async (before) => {
    const page = await window.wovra.v2SessionSwitches(sid, RECORD_PAGE, before ?? undefined);
    return { items: page.switches, hasMore: page.has_more };
  },
  position: (s) => s.id,
  open: (s) => s.handoff_state === "pending" || s.handoff_state === "delivering",
});

const readGraphs = (pendingOnly: boolean) => async (cursor: string | null) => {
  const page = await window.wovra.m1ListGraphs(cursor, pendingOnly);
  return { items: page.graphs, next: page.next_cursor };
};
const listGraphs = readGraphs(false);
const listPendingGraphs = readGraphs(true);

export function App() {
  const [status, setStatus] = useState("正在连接 wovrad (M1 工作台)…");
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [ping, setPing] = useState<PingInfo | null>(null);
  const [overview, setOverview] = useState<M1Overview | null>(null);
  const [fleet, setFleet] = useState<M3FleetStatus | null>(null);
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [updaterState, setUpdaterState] = useState<UpdaterState | null>(null);
  const [updaterBusy, setUpdaterBusy] = useState(false);
  const [leftTab, setLeftTab] = useState<"buddies" | "accounts" | "devices" | "fleet">("buddies");
  const [selectedGraphId, setSelectedGraphId] = useState<string | null>(null);
  const [buddyId, setBuddyId] = useState<string | null>(null);

  // V2 multi-project / multi-session / accounts / runtime catalog state
  const [activeSessionId, setActiveSessionId] = useState<string>(SESSION);
  const [v2Projects, setV2Projects] = useState<V2Project[]>([]);
  const [v2Sessions, setV2Sessions] = useState<V2Session[]>([]);
  /** The list above was read, so an empty one means that there is none. */
  const [workspaceKnown, setWorkspaceKnown] = useState(false);
  const [approvals, setApprovals] = useState<V2Approval[]>([]);
  const [approvalBusy, setApprovalBusy] = useState(false);
  // Everything below is kept per session, so nothing of one shows up in another.
  const [records, setRecords] = useState<Record<string, SessionRecords>>({});
  const [followUps, setFollowUps] = useState<Record<string, string | null>>({});
  const [runtimeErrors, setRuntimeErrors] = useState<Record<string, string | null>>({});
  const [sendingIn, setSendingIn] = useState<Record<string, boolean>>({});
  const [switchingIn, setSwitchingIn] = useState<Record<string, boolean>>({});
  // Sending and switching the runtime of one session exclude each other.
  const sendLock = useRef(new Set<string>());
  const switchLock = useRef(new Set<string>());
  const activeSessionRef = useRef(activeSessionId);
  activeSessionRef.current = activeSessionId;
  const [v2Catalog, setV2Catalog] = useState<V2RuntimeCatalog | null>(null);
  const [v2Providers, setV2Providers] = useState<V2ProviderStatus[]>([]);
  const [v2Presence, setV2Presence] = useState<V2PresenceStatus | null>(null);

  const draftsRef = useRef<Map<string, DraftStore>>(new Map());
  const getOrCreateDraft = useCallback((sid: string) => {
    let store = draftsRef.current.get(sid);
    if (!store) {
      store = new DraftStore(
        (stored, expectedVersion, supersede) =>
          window.wovra.saveDraft(sid, stored, expectedVersion, supersede),
        // Repeating a known command changes nothing and tells its state.
        async (known) => (await transmit(sid, known, 0)).state === "withdrawn",
        setStatus
      );
      draftsRef.current.set(sid, store);
    }
    return store;
  }, []);
  const draft = getOrCreateDraft(activeSessionId);

  const followUpTask = followUps[activeSessionId] ?? null;
  const setFollowUpTask = useCallback(
    (task: string | null) => setFollowUps((prev) => ({ ...prev, [activeSessionId]: task })),
    [activeSessionId]
  );
  const [graphBusy, setGraphBusy] = useState(false);

  const [diff, setDiff] = useState<DiffSource>(EMPTY_DIFF);
  const [memoryForm, setMemoryForm] = useState<MemoryForm>(EMPTY_MEMORY_FORM);
  const [taskForm, setTaskForm] = useState<TaskForm>(EMPTY_TASK_FORM);

  const timeline = useTimeline(activeSessionId, setStatus);
  const scrollMemoriesRef = useRef<Map<string, { current: number | null }>>(new Map());
  const scrollMemory = useMemo(() => {
    let mem = scrollMemoriesRef.current.get(activeSessionId);
    if (!mem) {
      mem = { current: null };
      scrollMemoriesRef.current.set(activeSessionId, mem);
    }
    return mem;
  }, [activeSessionId]);

  const activeSessionMeta = useMemo(
    () => v2Sessions.find((s) => s.session_id === activeSessionId) ?? null,
    [v2Sessions, activeSessionId]
  );
  const activeProjectMeta = useMemo(
    () =>
      v2Projects.find((p) => p.project_id === activeSessionMeta?.project_id) ?? null,
    [v2Projects, activeSessionMeta]
  );
  const activeProjectId = activeProjectMeta?.project_id ?? null;

  /** The copy of another Home: projects, sessions, turns and approvals are only over there. */
  const pairedRef = useRef(false);
  const approvalReads = useRef(0);
  const loadApprovals = useCallback(async () => {
    if (pairedRef.current) return;
    const read = ++approvalReads.current;
    try {
      const { approvals: asked } = await window.wovra.v2ListApprovals(true);
      if (read === approvalReads.current) setApprovals(asked);
    } catch (err) {
      setStatus(`读取待审批任务失败: ${errorText(err)}`);
    }
  }, []);

  const workspaceReads = useRef(0);
  /** Projects, sessions and presence. The answer to an older request never replaces a newer one. */
  const readV2Workspace = useCallback(async (): Promise<V2Session[]> => {
    const read = ++workspaceReads.current;
    const [projRes, sessRes, presRes] = await Promise.all([
      window.wovra.v2ListProjects(false),
      window.wovra.v2ListSessions(undefined, false),
      window.wovra.v2PresenceStatus(),
      loadApprovals(),
    ]);
    const sessions = visibleSessions(projRes.projects, sessRes.sessions);
    if (read === workspaceReads.current) {
      setV2Projects(projRes.projects);
      setV2Sessions(sessions);
      setV2Presence(presRes);
      setWorkspaceKnown(true);
    }
    return sessions;
  }, [loadApprovals]);
  /** The same after something changed. What is on screen stays if it cannot be read. */
  const loadV2Workspace = useCallback(async (): Promise<void> => {
    if (pairedRef.current) return;
    try {
      await readV2Workspace();
    } catch (err) {
      setStatus(`读取项目与对话失败: ${errorText(err)}`);
    }
  }, [readV2Workspace]);

  const recordsRef = useRef(records);
  recordsRef.current = records;
  const recordReads = useRef(new Map<string, number>());
  /** Switches and turns of one session, stored under that session whichever is on screen. */
  const loadRecords = useCallback(async (sid: string) => {
    if (sid === NO_SESSION || pairedRef.current) return;
    const read = (recordReads.current.get(sid) ?? 0) + 1;
    recordReads.current.set(sid, read);
    const [ofTurns, ofSwitches] = [turnsOf(sid), switchesOf(sid)];
    try {
      const known = recordsRef.current[sid];
      const [turns, switches] = await Promise.all([
        readRecent(ofTurns, known?.turns ?? null),
        readRecent(ofSwitches, known?.switches ?? null),
      ]);
      if (recordReads.current.get(sid) !== read) return;
      setRecords((prev) => ({
        ...prev,
        [sid]: {
          turns: mergeRecent(ofTurns, prev[sid]?.turns ?? null, turns),
          switches: mergeRecent(ofSwitches, prev[sid]?.switches ?? null, switches),
        },
      }));
    } catch (err) {
      setStatus(`读取这个对话的执行记录失败: ${errorText(err)}`);
    }
  }, []);

  const olderReads = useRef(new Set<string>());
  /** One more page of turns and of switches before those that are loaded. */
  const loadOlderRecords = useCallback(async (sid: string) => {
    const known = recordsRef.current[sid];
    if (!known || olderReads.current.has(sid)) return;
    olderReads.current.add(sid);
    const older = async <T,>(src: PageSource<T>, have: Paged<T>) =>
      have.hasMore && have.items.length > 0 ? src.fetch(src.position(have.items[0])) : null;
    const [ofTurns, ofSwitches] = [turnsOf(sid), switchesOf(sid)];
    try {
      const [turns, switches] = await Promise.all([
        older(ofTurns, known.turns),
        older(ofSwitches, known.switches),
      ]);
      setRecords((prev) => {
        const cur = prev[sid] ?? known;
        return {
          ...prev,
          [sid]: {
            turns: turns ? mergeOlder(ofTurns, cur.turns, turns) : cur.turns,
            switches: switches ? mergeOlder(ofSwitches, cur.switches, switches) : cur.switches,
          },
        };
      });
    } catch (err) {
      setStatus(`读取更早的执行记录失败: ${errorText(err)}`);
    } finally {
      olderReads.current.delete(sid);
    }
  }, []);

  /** One read of the stored draft per session. It is finished whichever session is on screen. */
  const draftReads = useRef(new Map<string, Promise<string | null>>());
  const loadDraft = useCallback(
    (sid: string): Promise<string | null> => {
      let read = draftReads.current.get(sid);
      if (!read) {
        read = (async () => {
          const saved = await window.wovra.draft(sid);
          // Asked only after the draft was read: a message queued in between is then found here.
          const doc = decodeDraft(saved.text);
          const queued = doc.sends.length > 0 ? await queuedCommands(sid) : new Set<string>();
          const store = getOrCreateDraft(sid);
          store.restore(doc, saved.version, queued);
          const unfinished = store.pending;
          if (unfinished) {
            setFollowUps((prev) => ({ ...prev, [sid]: prev[sid] ?? unfinished.followUp }));
            return "上次发送未完成，草稿已恢复";
          }
          return doc.sends.length > 0 ? "上次发送已确认入队，未重复发送" : null;
        })();
        draftReads.current.set(sid, read);
        // A failed read is tried again the next time.
        read.catch(() => draftReads.current.delete(sid));
      }
      return read;
    },
    [getOrCreateDraft]
  );

  const catalogReads = useRef(0);
  const loadV2ProvidersAndCatalog = useCallback(async () => {
    const read = ++catalogReads.current;
    try {
      const [provRes, catRes] = await Promise.all([
        window.wovra.v2ProviderStatusAll({ refresh: false, include_quota: false }),
        window.wovra.v2CatalogList(),
      ]);
      if (read !== catalogReads.current) return;
      setV2Providers(provRes.providers);
      setV2Catalog(catRes);
    } catch {
      // Non-fatal if CLI probing fails transiently.
    }
  }, []);
  const mergeProviders = useCallback((changed: V2ProviderStatus[]) => {
    catalogReads.current++; // a read already under way may predate this
    setV2Providers((prev) => {
      const known = prev.map((p) => changed.find((c) => c.provider === p.provider) ?? p);
      return [...known, ...changed.filter((c) => !prev.some((p) => p.provider === c.provider))];
    });
    void window.wovra.v2CatalogList().then(setV2Catalog, () => undefined);
  }, []);

  const [ptys] = useState(
    () =>
      new PtyStore({
        list: () => window.wovra.v2PtyList(),
        attach: (ptyId, projectId) => window.wovra.v2PtyAttach(ptyId, projectId),
      })
  );

  // ------------------------------------------------------------ overview polling

  const overviewInFlight = useRef<Promise<M1Overview> | null>(null);
  const pollOverview = useCallback((): Promise<M1Overview> => {
    overviewInFlight.current ??= window.wovra
      .m1Overview()
      .then((ov) => {
        setOverview(ov);
        // Keeps whichever graph the user chose, even if they chose it during this call.
        setSelectedGraphId((prev) => prev ?? ov.graphs[0]?.id ?? ov.pending_graphs[0]?.id ?? null);
        return ov;
      })
      .finally(() => {
        overviewInFlight.current = null;
      });
    return overviewInFlight.current;
  }, []);

  /** After a write: a poll that was already running may predate it, so fetch once more. */
  const refresh = useCallback(async () => {
    await overviewInFlight.current?.catch(() => undefined);
    await pollOverview();
  }, [pollOverview]);

  const fleetInFlight = useRef<Promise<M3FleetStatus | null> | null>(null);
  const pollFleet = useCallback((): Promise<M3FleetStatus | null> => {
    fleetInFlight.current ??= window.wovra
      .m3FleetStatus()
      .then((st) => {
        setFleet(st);
        setFleetError(null);
        return st;
      })
      .catch((err: unknown) => {
        setFleetError(errorText(err));
        return null;
      })
      .finally(() => {
        fleetInFlight.current = null;
      });
    return fleetInFlight.current;
  }, []);

  const refreshUpdater = useCallback((): Promise<void> => {
    return window.wovra
      .updaterGetState()
      .then((st) => setUpdaterState(st))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    void refreshUpdater();
  }, [refreshUpdater]);

  const checkForUpdates = async () => {
    if (updaterBusy) return;
    setUpdaterBusy(true);
    try {
      const next = await window.wovra.updaterCheck();
      setUpdaterState(next);
      if (next.phase === "available") {
        setStatus(`发现新版本 v${next.availableVersion}，可点击下载更新`);
      } else if (next.phase === "not-available") {
        setStatus("当前已是最新版本");
      } else if (next.phase === "error") {
        setStatus(`检查更新失败: ${next.error}`);
      }
    } catch (err) {
      setStatus(`检查更新失败: ${errorText(err)}`);
    } finally {
      setUpdaterBusy(false);
    }
  };

  const downloadUpdate = async () => {
    if (updaterBusy) return;
    setUpdaterBusy(true);
    try {
      const next = await window.wovra.updaterDownload();
      setUpdaterState(next);
      if (next.phase === "downloaded") {
        setStatus(`v${next.availableVersion} 下载完成，点击「重启并安装」生效`);
      } else if (next.phase === "error") {
        setStatus(`下载更新失败: ${next.error}`);
      }
    } catch (err) {
      setStatus(`下载更新失败: ${errorText(err)}`);
    } finally {
      setUpdaterBusy(false);
    }
  };

  const installUpdate = async (forceWithActiveTasks: boolean) => {
    if (updaterBusy) return;
    setUpdaterBusy(true);
    try {
      const res = await window.wovra.updaterInstall(
        forceWithActiveTasks ? { forceWithActiveTasks: true } : undefined
      );
      await refreshUpdater();
      setStatus(res.message);
    } catch (err) {
      setStatus(`安装更新失败: ${errorText(err)}`);
    } finally {
      setUpdaterBusy(false);
    }
  };

  const connected = ping !== null;
  const pairedRemote = ping?.daemonRoleMode === "paired-remote";
  const anyActive = overview?.graphs.some(isActive) ?? false;
  const refreshTail = timeline.refreshTail;

  /** Reads everything again that events would otherwise have kept current. */
  const reloadAll = useCallback(() => {
    void loadV2Workspace();
    void loadV2ProvidersAndCatalog();
    void loadRecords(activeSessionRef.current);
    void refreshTail().catch(() => undefined);
    void pollOverview().catch(() => undefined);
  }, [loadV2Workspace, loadV2ProvidersAndCatalog, loadRecords, refreshTail, pollOverview]);

  const [streamLost, setStreamLost] = useState(false);
  // Real-time push event listener from wovrad (replaces pure polling latency).
  useEffect(() => {
    if (!connected) return;
    return window.wovra.onV2Event((ev) => {
      ptys.handle(ev);
      const active = activeSessionRef.current;
      switch (ev.kind) {
        case "stream.interrupted":
          setStreamLost(true);
          break;
        case "stream.ready":
          setStreamLost(false);
          break;
        case "stream.gap":
          setStatus("实时事件有缺失，已重新读取当前状态");
          reloadAll();
          break;
        case "timeline.updated":
          if (!ev.payload.session || ev.payload.session === active) {
            void refreshTail().catch(() => undefined);
          }
          break;
        case "project.changed":
        case "session.changed":
          void loadV2Workspace();
          break;
        case "session.runtime_switched":
          void loadV2Workspace();
          void loadRecords(String(ev.payload.session_id ?? active));
          break;
        case "approval.changed":
          void loadApprovals();
          break;
        case "session.turn_changed":
          void loadRecords(String(ev.payload.session_id ?? active));
          if (ev.payload.session_id === active) void refreshTail().catch(() => undefined);
          break;
        case "provider.auth_changed":
        case "provider.quota_updated":
        case "catalog.updated":
        case "aliases.changed":
          void loadV2ProvidersAndCatalog();
          break;
        case "presence.changed":
          if (ev.payload && typeof ev.payload.active === "boolean") {
            setV2Presence(ev.payload as unknown as V2PresenceStatus);
          }
          break;
        default:
          break;
      }
    });
  }, [
    connected,
    ptys,
    refreshTail,
    reloadAll,
    loadRecords,
    loadApprovals,
    loadV2Workspace,
    loadV2ProvidersAndCatalog,
  ]);

  useEffect(() => {
    if (!connected) return;
    let stopped = false;
    let timer = 0;
    const tick = async () => {
      try {
        if (pairedRemote) await refreshTail();
        else await Promise.all([pollOverview(), refreshTail(), pollFleet()]);
        if (!stopped) setConnectionError(null);
      } catch (err) {
        if (!stopped) setConnectionError(errorText(err));
      }
      if (!stopped) timer = window.setTimeout(tick, anyActive ? POLL_ACTIVE_MS : POLL_IDLE_MS);
    };
    timer = window.setTimeout(tick, anyActive ? POLL_ACTIVE_MS : POLL_IDLE_MS);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [connected, pairedRemote, anyActive, pollOverview, refreshTail, pollFleet]);

  // ------------------------------------------------------------ first connection

  // Runs until it succeeds once. Nothing in it depends on the session that is on screen later.
  const loadTimeline = timeline.load;
  useEffect(() => {
    let stopped = false;
    let timer = 0;
    const connect = async () => {
      try {
        const t0 = performance.now();
        const p = await window.wovra.ping();
        const isPaired = p.daemonRoleMode === "paired-remote";
        pairedRef.current = isPaired;
        const [sessions, ov] = await Promise.all([
          // The copy of another Home has no projects here, only the Home's conversation. On any
          // other computer an error is one: nothing is guessed about what exists.
          isPaired ? null : readV2Workspace(),
          isPaired ? null : pollOverview(),
          isPaired ? null : pollFleet(),
        ]);
        const last = window.localStorage.getItem(lastSessionKey(p));
        const first = sessions ? pickSession(sessions, last) : SESSION;
        const [resumed] = await Promise.all([
          first === NO_SESSION ? null : loadDraft(first),
          first === activeSessionRef.current ? loadTimeline() : null,
        ]);
        if (stopped) return;
        setActiveSessionId(first);
        setPing(p);
        setBuddyId((prev) => prev ?? ov?.buddies[0]?.id ?? null);
        setConnectionError(null);
        void loadV2ProvidersAndCatalog();
        void ptys.sync().catch(() => undefined);
        setStatus(
          `${resumed ? `${resumed} · ` : ""}已连接 wovrad (PID ${p.pid}) · 工作区 ${p.workspace} · 首屏 60 块 ${(
            performance.now() - t0
          ).toFixed(1)} ms`
        );
      } catch (err) {
        if (stopped) return;
        setConnectionError(errorText(err));
        setStatus("尚未连接 wovrad，稍后自动重试");
        timer = window.setTimeout(connect, POLL_IDLE_MS);
      }
    };
    void connect();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [loadDraft, loadTimeline, pollOverview, pollFleet, readV2Workspace, loadV2ProvidersAndCatalog, ptys]);

  // Whatever session comes on screen: its messages, its draft and its records.
  useEffect(() => {
    if (!ping || activeSessionId === NO_SESSION) return;
    const sid = activeSessionId;
    window.localStorage.setItem(lastSessionKey(ping), sid);
    let left = false;
    let timer = 0;
    const open = async () => {
      try {
        await Promise.all([
          loadTimeline(),
          loadDraft(sid),
          loadRecords(sid),
        ]);
      } catch (err) {
        if (left) return;
        setStatus(`打开对话失败，稍后重试: ${errorText(err)}`);
        timer = window.setTimeout(open, POLL_IDLE_MS);
      }
    };
    void open();
    return () => {
      left = true;
      window.clearTimeout(timer);
    };
  }, [ping, activeSessionId, loadTimeline, loadDraft, loadRecords]);

  // The session on screen was deleted or archived elsewhere, or there was none and now is.
  useEffect(() => {
    if (!connected || pairedRemote || !workspaceKnown) return;
    const next = pickSession(v2Sessions, activeSessionId);
    if (next !== activeSessionId) setActiveSessionId(next);
  }, [connected, pairedRemote, workspaceKnown, v2Sessions, activeSessionId]);

  // Messages on screen whose answers are on an earlier page of turns.
  const activeRecords = records[activeSessionId] ?? NO_RECORDS;
  const missingTurns = needsOlderTurns(timeline.blocks, activeRecords.turns);
  useEffect(() => {
    if (missingTurns) void loadOlderRecords(activeSessionId);
  }, [missingTurns, activeRecords.turns, activeSessionId, loadOlderRecords]);

  const hasOlder =
    (timeline.hasMore && timeline.blocks.length > 0) ||
    activeRecords.turns.hasMore ||
    activeRecords.switches.hasMore;
  const loadOlder = () => {
    void timeline.loadOlder();
    void loadOlderRecords(activeSessionId);
  };

  // ------------------------------------------------------------ draft durability

  useEffect(() => {
    const flushAll = async () => {
      await Promise.all([...draftsRef.current.values()].map((d) => d.flush()));
    };
    const unsubscribe = window.wovra.onFlushRequest(flushAll);
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (![...draftsRef.current.values()].some((d) => d.dirty)) return;
      e.preventDefault();
      flushAll().catch((err: unknown) => setStatus(`草稿保存失败: ${errorText(err)}`));
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => {
      unsubscribe();
      window.removeEventListener("beforeunload", onBeforeUnload);
    };
  }, []);

  const send = async () => {
    const sid = activeSessionId;
    if (sid === NO_SESSION) return;
    if (switchLock.current.has(sid)) {
      setStatus("正在切换引擎，切换完成后再发送");
      return;
    }
    if (needsRuntime(activeProjectMeta, activeSessionMeta)) {
      setStatus(NEEDS_RUNTIME);
      return;
    }
    const activeDraft = getOrCreateDraft(sid);
    if (sendLock.current.has(sid) || !activeDraft.getText().trim()) return;
    sendLock.current.add(sid);
    setSendingIn((prev) => ({ ...prev, [sid]: true }));
    const t0 = performance.now();
    let sent: string | null = null;
    try {
      // Until the stored draft is known, nothing may be written over it.
      await loadDraft(sid);
      const earlier = activeDraft.pending;
      const isRetry = earlier?.text === activeDraft.getText() && earlier.followUp === followUpTask;
      if (earlier && !isRetry) {
        // The text was changed after an attempt with an unknown outcome. If that attempt did
        // arrive, only what was added since is still to be sent.
        if ((await queuedCommands(sid)).has(earlier.commandId)) {
          activeDraft.confirmSend(earlier.commandId);
          await timeline.refreshAux();
        } else {
          activeDraft.forgetSend(earlier.commandId);
        }
        if (!activeDraft.getText().trim()) {
          setStatus("上一次发送已确认入队，没有新的内容需要发送");
          return;
        }
      }
      // An unconfirmed attempt keeps its ID, so wovrad recognises the repeat.
      const attempt = await activeDraft.beginSend(
        activeDraft.pending ?? {
          commandId: `desk-cmd-${crypto.randomUUID()}`,
          task: followUpTask ?? `desk-task-${crypto.randomUUID()}`,
          followUp: followUpTask,
        }
      );
      if (!attempt) {
        setStatus("这份草稿刚在别处改过或已发送，这里已更新；请确认内容后再发送");
        return;
      }
      const { commandId, followUp } = attempt;
      sent = commandId;
      const bubble = await transmit(sid, attempt, attempt.expectedDraftVersion);
      if (bubble.state === "withdrawn") {
        activeDraft.forgetSend(commandId, true);
        setStatus("这条消息已在别处撤回，草稿保留；再次发送会作为新消息");
        return;
      }
      activeDraft.confirmSend(commandId);
      activeDraft.flush().catch((err: unknown) => setStatus(`草稿保存失败: ${errorText(err)}`));
      setFollowUps((prev) => (prev[sid] === followUp ? { ...prev, [sid]: null } : prev));
      scrollMemory.current = null;
      void loadRecords(sid);
      if (activeSessionRef.current === sid) await timeline.refreshTail();
      setStatus(
        `${followUp ? "追问" : "待发气泡"}已落盘 (${(performance.now() - t0).toFixed(2)} ms)`
      );
    } catch (err) {
      if (sent !== null && errorText(err).includes("ERR_COMMAND_SUPERSEDED")) {
        // Another window took this message over, changed it and sends it under its own ID.
        activeDraft.confirmSend(sent);
        activeDraft.flush().catch((e: unknown) => setStatus(`草稿保存失败: ${errorText(e)}`));
        setStatus("另一窗口已接管并改写这条消息，本窗口没有重复发送");
        return;
      }
      setStatus(`提交失败: ${refusalText(errorText(err))}（草稿保留，重试沿用同一编号）`);
    } finally {
      sendLock.current.delete(sid);
      setSendingIn((prev) => ({ ...prev, [sid]: false }));
    }
  };

  // V2 project & session actions
  /** Shows a session that was just created, whichever read of the list finishes first. */
  const openNewSession = (session: V2Session) => {
    setV2Sessions((prev) =>
      prev.some((s) => s.session_id === session.session_id) ? prev : [...prev, session]
    );
    setActiveSessionId(session.session_id);
  };

  const addProjectFolder = async () => {
    try {
      const picked = await window.wovra.v2PickProjectFolder();
      if (!picked.path) return;
      const res = await window.wovra.v2AddProject({ repo_path: picked.path });
      await loadV2Workspace();
      if (res.sessions[0]) {
        openNewSession(res.sessions[0]);
      }
      setStatus(`已添加项目 ${res.project.name}`);
    } catch (err) {
      setStatus(`添加项目失败: ${errorText(err)}`);
    }
  };

  const createSessionInProject = async (projectId: string) => {
    try {
      const res = await window.wovra.v2CreateSession({ project_id: projectId });
      await loadV2Workspace();
      openNewSession(res.session);
      setStatus(`已新建对话 ${res.session.title}`);
    } catch (err) {
      setStatus(`新建对话失败: ${errorText(err)}`);
    }
  };

  const toggleProjectSensitivity = async (project: V2Project) => {
    const next = project.sensitivity === "standard" ? "high_sensitivity" : "standard";
    try {
      const { cancelled_messages: ended } = await window.wovra.v2UpdateProject({
        project_id: project.project_id,
        sensitivity: next,
        ...(next === "standard" ? { subscription_mode: "smooth_attended" } : {}),
        // What the user saw. If it changed meanwhile, they decide again.
        expected_version: project.version,
      });
      await loadV2Workspace();
      setStatus(
        next === "high_sensitivity"
          ? `项目 ${project.name} 已切为高敏隔离：订阅连接已全部断开，之后每个任务都要先批准`
          : `项目 ${project.name} 已切为标准模式（启用顺滑订阅租约）${
              ended > 0 ? `。${ended} 条还没执行的消息已取消，需要的话请重新发送` : ""
            }`
      );
    } catch (err) {
      await loadV2Workspace();
      setStatus(`更新项目安全级别失败: ${refusalText(errorText(err))}`);
    }
  };

  const switchSessionRuntime = async (next: RuntimeChoice) => {
    const sid = activeSessionId;
    if (sendLock.current.has(sid) || switchLock.current.has(sid)) return;
    switchLock.current.add(sid);
    setSwitchingIn((prev) => ({ ...prev, [sid]: true }));
    setRuntimeErrors((prev) => ({ ...prev, [sid]: null }));
    try {
      const res = await window.wovra.v2SwitchRuntime({ session_id: sid, ...next });
      await Promise.all([loadV2Workspace(), loadRecords(sid)]);
      setStatus(res.switch.summary);
    } catch (err) {
      // The session keeps what it had, and the menus show that.
      const why = `没有切换，仍使用原来的设置：${refusalText(errorText(err))}`;
      setRuntimeErrors((prev) => ({ ...prev, [sid]: why }));
      setStatus(why);
      await Promise.all([loadV2Workspace(), loadV2ProvidersAndCatalog()]);
    } finally {
      switchLock.current.delete(sid);
      setSwitchingIn((prev) => ({ ...prev, [sid]: false }));
    }
  };

  const approvalLock = useRef(false);
  const decideApproval = async (decision: V2ApprovalDecision) => {
    if (approvalLock.current) return;
    approvalLock.current = true;
    setApprovalBusy(true);
    try {
      await window.wovra.v2DecideApproval(decision);
      setStatus(decision.approve ? "已批准，任务开始执行" : "已拒绝，任务不会执行");
    } catch (err) {
      setStatus(`审批没有生效: ${refusalText(errorText(err))}`);
    } finally {
      await loadApprovals();
      approvalLock.current = false;
      setApprovalBusy(false);
      void refresh().catch(() => undefined);
    }
  };

  // ------------------------------------------------------------ layout

  const [layout, setLayout] = useState<LayoutConfig>(SAFE_LAYOUT);
  const [layoutError, setLayoutError] = useState<string | null>(null);
  const layoutLoaded = useRef(false);
  useEffect(() => {
    if (!overview || layoutLoaded.current) return;
    layoutLoaded.current = true;
    const problem = layoutProblem(overview.layout);
    setLayoutError(problem);
    if (!problem) setLayout(overview.layout);
  }, [overview]);

  const saveLayout = (next: LayoutConfig, done?: string) => {
    setLayout(next);
    window.wovra.m1SetLayout(next).then(
      () => done && setStatus(done),
      (err: unknown) => setStatus(`布局未保存: ${errorText(err)}`)
    );
  };
  /** In safe mode the stored layout is left untouched until the user picks a replacement. */
  const adjustLayout = (next: LayoutConfig) => (layoutError ? setLayout(next) : saveLayout(next));
  const chooseLayout = (preset: LayoutConfig) => {
    const next = presetToLayout(preset);
    const problem = layoutProblem(next);
    if (problem) {
      setStatus(`布局「${preset.name}」无效，未应用：${problem}`);
      return;
    }
    setLayoutError(null);
    saveLayout(next, `已切换并保存布局：${next.name}`);
  };
  const showPanel = (type: PanelType, tabId?: string) =>
    adjustLayout(activatePanel(layout, type, tabId));

  // ------------------------------------------------------------ theme

  const theme = overview?.theme;
  const themeError = useMemo(() => (theme ? themeProblem(theme) : null), [theme]);
  const style = useMemo(
    () => themeStyle(theme && !themeError ? theme : null),
    [theme, themeError]
  );
  const switchTheme = async (next: ThemeConfig) => {
    try {
      const res = await window.wovra.m1SetTheme(JSON.stringify(next));
      await refresh();
      setStatus(
        res.fell_back
          ? `主题不可用，已回退：${res.warning}`
          : `已切换主题：${res.theme.name}（对比度 ${res.contrast_ratio.toFixed(1)}:1）`
      );
    } catch (err) {
      setStatus(`切换主题失败: ${errorText(err)}`);
    }
  };

  // ------------------------------------------------------------ task graphs

  const olderGraphs = usePages("graphs", listGraphs, setStatus);
  // Read again whenever the waiting graphs change, so a settled one does not linger.
  const pendingKey = useMemo(
    () =>
      JSON.stringify([
        overview?.pending_graph_total,
        overview?.pending_graphs.map((g) => [g.id, g.version]),
      ]),
    [overview]
  );
  const olderPending = usePages(pendingKey, listPendingGraphs, setStatus);
  const pending = useMemo(() => {
    const rows = [...(overview?.pending_graphs ?? []), ...olderPending.items];
    return rows.filter((g, i) => rows.findIndex((x) => x.id === g.id) === i);
  }, [overview, olderPending.items]);
  const live = useMemo(() => {
    const rows = overview ? [...overview.pending_graphs, ...overview.graphs] : [];
    return new Map(rows.map((g) => [g.id, g]));
  }, [overview]);
  const selectedLive = selectedGraphId ? live.get(selectedGraphId) : undefined;
  const detail = useGraphDetail(selectedGraphId, selectedLive, overview, setStatus);
  // Newest report wins: the overview, then the loaded detail, then the page it was listed on.
  const graphs = useMemo(() => {
    const rows = new Map<string, GraphSummary>(
      [...olderGraphs.items, ...olderPending.items].map((g) => [g.id, g])
    );
    if (detail) rows.set(detail.id, detail);
    for (const [id, g] of live) rows.set(id, g);
    return [...rows.values()].sort((a, b) => b.created_at_ms - a.created_at_ms);
  }, [olderGraphs.items, olderPending.items, detail, live]);
  const summary = graphs.find((g) => g.id === selectedGraphId) ?? null;

  const graphLock = useRef(false);
  const graphAction = async (label: string, action: () => Promise<string>): Promise<boolean> => {
    if (graphLock.current) return false;
    graphLock.current = true;
    setGraphBusy(true);
    try {
      const done = await action();
      await refresh();
      setStatus(done);
      return true;
    } catch (err) {
      await refresh().catch(() => undefined);
      setStatus(`${label}失败: ${refusalText(errorText(err))}`);
      return false;
    } finally {
      graphLock.current = false;
      setGraphBusy(false);
    }
  };

  const createAndStart = (create: () => Promise<CreatedTask>) =>
    graphAction("提交任务", async () => {
      const { graph_id, needs_approval } = await create();
      setSelectedGraphId(graph_id);
      if (needs_approval) {
        await loadApprovals();
        return `任务图 ${graph_id} 已创建，在窗口上方批准后执行`;
      }
      try {
        await window.wovra.m1StartGraph(graph_id);
      } catch (err) {
        return `任务图 ${graph_id} 已创建，但启动失败: ${refusalText(errorText(err))}`;
      }
      return `已在 wovrad 后台启动任务图 ${graph_id}（关闭窗口仍会继续执行）`;
    });

  const integrate = (graphId: string, binding: ApprovalBinding | null) =>
    graphAction(binding ? "合并" : "组合测试", async () => {
      const outcome = binding
        ? await window.wovra.m1IntegrateGraph(graphId, true, binding)
        : await window.wovra.m1IntegrateGraph(graphId, false);
      return `集成结果: ${describeOutcome(outcome.status).text}`;
    });

  /** The one candidate whose whole diff was asked for, and whether all of it arrived. */
  const [fullDiff, setFullDiff] = useState<{ candidateId: string; complete: boolean } | null>(null);
  const diffRead = useRef(0);
  const openDiff = (source: DiffSource) => {
    diffRead.current++; // pieces still arriving belong to the diff that was open before
    setDiff(source);
    showPanel("diff");
  };
  const loadFullDiff = async (source: DiffSource) => {
    const { target } = source;
    if (!target) return;
    const read = ++diffRead.current;
    const superseded = () => read !== diffRead.current;
    try {
      const whole = await readWholeDiff(target, superseded);
      if (superseded()) return;
      if (!whole) {
        setDiff({ ...source, text: "", totalBytes: 0, state: "not_ready" });
        return;
      }
      const { text, totalBytes, complete } = whole;
      setDiff({ ...source, text, totalBytes, state: complete ? "complete" : "incomplete" });
      if ("candidateId" in target) setFullDiff({ candidateId: target.candidateId, complete });
    } catch (err) {
      if (!superseded()) setStatus(`加载完整 Diff 失败: ${errorText(err)}`);
    }
  };
  const candidate = detail?.integration ?? null;
  const review: DiffReview =
    fullDiff && fullDiff.candidateId === candidate?.candidate_id
      ? fullDiff.complete
        ? "complete"
        : "incomplete"
      : candidate && !candidate.diff_truncated
        ? "complete"
        : "preview";
  const diffOutdated = outdatedReason(diff, detail);

  const terminal = useTerminal(activeProjectId, () => void refresh().catch(() => undefined));

  // ------------------------------------------------------------ rendering

  const buddy = buddyId ?? overview?.buddies[0]?.id ?? "";
  const pendingProposals = overview?.pending_proposal_total ?? 0;
  const waitingElsewhere = pending.filter((g) => g.id !== summary?.id);
  const waitingTotal =
    (overview?.pending_graph_total ?? 0) - (pending.length - waitingElsewhere.length);
  const toApprove = waitingElsewhere.filter((g) => pendingBinding(g)).length;

  const tabBadge = (tab: PanelRef) => (tab.panel_type === "memory" ? pendingProposals : 0);

  const renderPanel = (type: PanelType, pluginId: string | null) => {
    if (type === "session" && activeSessionId === NO_SESSION) {
      return (
        <div className="empty-state" data-no-session="true">
          <p>这里还没有对话。</p>
          {v2Projects.length > 0 ? (
            <button className="primary" onClick={() => void createSessionInProject(v2Projects[0].project_id)}>
              在 {v2Projects[0].name} 中新建对话
            </button>
          ) : (
            <button className="primary" onClick={() => void addProjectFolder()}>
              添加项目
            </button>
          )}
        </div>
      );
    }
    if (type === "session") {
      return (
        <SessionPanel
          timeline={timeline}
          sessionMeta={activeSessionMeta}
          switches={activeRecords.switches.items}
          turns={activeRecords.turns}
          hasMore={hasOlder}
          onLoadOlder={loadOlder}
          strict={isStrict(activeProjectMeta)}
          needsRuntime={needsRuntime(activeProjectMeta, activeSessionMeta)}
          runtimeError={runtimeErrors[activeSessionId] ?? null}
          catalog={v2Catalog}
          scrollMemory={scrollMemory}
          draft={draft}
          followUpTask={followUpTask}
          onFollowUp={setFollowUpTask}
          sending={sendingIn[activeSessionId] ?? false}
          switching={switchingIn[activeSessionId] ?? false}
          onSend={() => void send()}
          onSwitchRuntime={switchSessionRuntime}
          onStatus={setStatus}
        />
      );
    }
    if (pairedRemote && type === "buddies") {
      return (
        <FleetPanel fleet={fleet} fleetError={fleetError} onRefreshFleet={pollFleet} onStatus={setStatus} />
      );
    }
    if (!overview) return <div className="empty-state">等待连接 wovrad…</div>;
    switch (type) {
      case "buddies":
        return (
          <BuddiesPanel
            overview={overview}
            buddyId={buddy}
            onSelect={setBuddyId}
            timeline={timeline}
            pendingProposals={pendingProposals}
            leftTab={leftTab}
            onLeftTab={setLeftTab}
            fleet={fleet}
            fleetError={fleetError}
            onRefreshFleet={pollFleet}
            projects={v2Projects}
            sessions={v2Sessions}
            activeSessionId={activeSessionId}
            onSelectSession={setActiveSessionId}
            onAddProject={() => void addProjectFolder()}
            onCreateSession={(pid) => void createSessionInProject(pid)}
            onToggleSensitivity={(p) => void toggleProjectSensitivity(p)}
            providers={v2Providers}
            aliases={v2Catalog?.aliases ?? []}
            presence={v2Presence}
            onReloadProviders={loadV2ProvidersAndCatalog}
            onProviders={mergeProviders}
            onStatus={setStatus}
          />
        );
      case "diff":
        return (
          <VirtualDiffViewer
            title={diff.title}
            diffText={diffOutdated ? "" : diff.text}
            state={diff.state}
            totalBytes={diff.totalBytes}
            outdated={diffOutdated}
            onLoadFull={diff.target ? () => void loadFullDiff(diff) : undefined}
            onLoadSample={() =>
              void window.wovra.m1SampleLargeDiff(4000).then(
                (s) =>
                  openDiff({ ...EMPTY_DIFF, title: "长 Diff 样本", text: s.diff, totalBytes: s.bytes }),
                (err: unknown) => setStatus(`加载样本失败: ${errorText(err)}`)
              )
            }
          />
        );
      case "memory":
        return (
          <MemoryPanel
            overview={overview}
            buddyId={buddy}
            project={activeProjectMeta}
            form={memoryForm}
            onForm={setMemoryForm}
            refresh={refresh}
            onStatus={setStatus}
          />
        );
      case "workers":
        return (
          <WorkersPanel
            overview={overview}
            graphs={graphs}
            more={{
              loading: olderGraphs.loading,
              done: olderGraphs.done,
              load: () => olderGraphs.loadMore(new Set(graphs.map((g) => g.id))),
            }}
            pending={pending}
            morePending={{
              loading: olderPending.loading,
              done: olderPending.done,
              load: () => olderPending.loadMore(new Set(pending.map((g) => g.id))),
            }}
            buddyId={buddy}
            summary={summary}
            detail={detail}
            busy={graphBusy}
            project={activeProjectMeta}
            catalog={v2Catalog}
            form={taskForm}
            onForm={setTaskForm}
            onSelect={setSelectedGraphId}
            onCreate={(input: CreateTaskInput) =>
              createAndStart(() => window.wovra.m1CreateTask(input))
            }
            onDemo={(mode: DemoMode) =>
              void createAndStart(() => window.wovra.m1SetupDemoGraph(mode))
            }
            onStart={(id) =>
              void graphAction("启动", async () => {
                await window.wovra.m1StartGraph(id);
                return `已启动任务图 ${id}`;
              })
            }
            onDiscard={(id, nodeId) =>
              void graphAction("丢弃", async () => {
                await window.wovra.m1DiscardNode(id, nodeId);
                return `已丢弃 Worker ${nodeId} 的改动`;
              })
            }
            onRetry={(id, nodeId) =>
              void graphAction("重试", async () => {
                await window.wovra.m1RetryNode(id, nodeId);
                return `已重新启动 Worker ${nodeId}`;
              })
            }
            onVerify={(id) => void integrate(id, null)}
            onInspectDiff={openDiff}
          />
        );
      case "plugin":
        return (
          <div className="scroll-pane">
            <DeclarativePluginPane
              plugins={overview.plugins}
              graph={detail}
              pluginId={pluginId}
              onInspectDiff={openDiff}
              onCreateDraft={(text) => {
                const cur = draft.getText();
                draft.set(cur ? `${cur}\n${text}` : text);
                showPanel("session");
                setStatus("扩展内容已填入草稿，确认后再发送");
              }}
            />
          </div>
        );
      case "terminal":
        return (
          <TerminalPanel
            terminal={terminal}
            ptys={ptys}
            workspaceDir={activeProjectMeta?.repo_path ?? overview.workspace_dir}
            projectId={activeProjectId}
            projectName={activeProjectMeta?.name ?? null}
          />
        );
    }
  };

  return (
    <div className="workbench" style={style}>
      <header className="topbar">
        <div className="topbar-left">
          <BrandMark />
          <strong className="brand-name">Wovra</strong>
          {updaterState && (
            <>
              <span className="brand-version" data-app-version={updaterState.currentVersion}>
                v{updaterState.currentVersion}
              </span>
              <span className="brand-runtime" data-electron-version={updaterState.electronVersion}>
                Electron {updaterState.electronVersion}
              </span>
            </>
          )}
          {pairedRemote && <span className="brand-mode">远端 Home 副本</span>}
          <HostIdentity
            ping={ping}
            link={connectionError ? "error" : connected ? "ok" : "wait"}
          />
          {!pairedRemote && overview && (
            <span className={`state-pill engine-pill ${overview.codex.available ? "ok" : "danger"}`}>
              Codex {overview.codex.available ? (overview.codex.version ?? "ready") : "offline"}
            </span>
          )}
        </div>
        {overview && (
          <div className="topbar-controls">
            <div className="btn-group" role="group" aria-label="布局">
              {overview.layout_presets.map((p) => {
                const active = !layoutError && layout.preset_id === p.preset_id;
                return (
                  <button
                    key={p.preset_id}
                    data-preset={p.preset_id}
                    aria-pressed={active}
                    className={active ? "active" : ""}
                    onClick={() => chooseLayout(p)}
                  >
                    {p.name}
                  </button>
                );
              })}
            </div>
            <div className="select-wrap">
              <select
                aria-label="主题选择"
                value={theme?.id ?? ""}
                onChange={(e) => {
                  const next = overview.theme_presets.find((t) => t.id === e.target.value);
                  if (next) void switchTheme(next);
                }}
              >
                {overview.theme_presets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <path d="M4.5 6.5 8 10l3.5-3.5" />
              </svg>
            </div>
            <button
              className={`icon-button ${layout.show_terminal ? "active" : ""}`}
              aria-label={layout.show_terminal ? "隐藏终端" : "显示终端"}
              aria-pressed={layout.show_terminal}
              title={layout.show_terminal ? "隐藏终端" : "显示终端"}
              onClick={() => adjustLayout({ ...layout, show_terminal: !layout.show_terminal })}
            >
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <rect x="1.75" y="2.75" width="12.5" height="10.5" rx="2.25" />
                <path d="m4.75 6 2 2-2 2M8.5 10.25h2.75" />
              </svg>
            </button>
          </div>
        )}
      </header>

      <div className="host-stack" data-host="stack">
        <HostUpdateBar
          state={updaterState}
          busy={updaterBusy}
          onCheck={() => void checkForUpdates()}
          onDownload={() => void downloadUpdate()}
          onInstall={(force) => void installUpdate(force)}
          onDefer={() =>
            setUpdaterState((prev) =>
              prev ? { ...prev, blockedByActiveTasks: false, activeTasks: [] } : prev
            )
          }
        />

        {connectionError && (
          <HostAlert tone="error" name="connection">
            <strong>与 wovrad 的连接不可用</strong>
            <span>{connectionError}</span>
          </HostAlert>
        )}
        {streamLost && !connectionError && (
          <HostAlert tone="warn" name="event-stream">
            <strong>实时更新已中断</strong>
            <span>正在重新连接。恢复后会补上或重新读取这段时间的内容。</span>
          </HostAlert>
        )}
        {fleet && (fleet.home_mode === "restored_read_only" || fleet.home_mode === "sealed") && (
          <HostAlert
            tone={fleet.home_mode === "sealed" ? "error" : "warn"}
            name="m3-global-home-mode"
          >
            <strong data-m3-global-mode={fleet.home_mode}>
              {fleet.home_mode === "sealed"
                ? "Home 已封存（Sealed）— 全局禁止派发新任务与写入状态"
                : "Home 处于恢复只读模式（RestoredReadOnly）— 全局禁止派发新任务"}
            </strong>
            <span>
              {fleet.home_mode === "sealed"
                ? "当前 Home 已永久封存，仅可只读查看历史与备份。"
                : fleet.old_home_id && fleet.old_home_epoch !== null
                  ? `恢复来源: ${fleet.old_home_id} (epoch ${fleet.old_home_epoch})。请确认旧 Home 已离线隔离后执行 ConfirmIsolation 再恢复派发。`
                  : "请确认旧 Home 已离线隔离后执行 ConfirmIsolation 再恢复派发。"}
            </span>
            {!pairedRemote && (
              <button
                className="host-secondary"
                data-action="m3-open-fleet"
                onClick={() => {
                  setLeftTab("fleet");
                  showPanel("buddies");
                }}
              >
                前往多机与备份
              </button>
            )}
          </HostAlert>
        )}
        {layoutError && (
          <HostAlert tone="warn" name="safe-mode">
            <strong>布局配置无效，已进入安全模式</strong>
            <span>{layoutError}</span>
            <button
              className="host-secondary"
              onClick={() => chooseLayout(overview?.layout_presets[0] ?? SAFE_LAYOUT)}
            >
              用默认布局替换
            </button>
          </HostAlert>
        )}
        {themeError && (
          <HostAlert tone="warn" name="theme">
            <strong>主题不可用，已使用内置配色</strong>
            <span>{themeError}</span>
          </HostAlert>
        )}
        <HostStrictApprovalBar
          approvals={approvals}
          projects={v2Projects}
          busy={approvalBusy}
          onRead={async (id) => (await window.wovra.v2GetApproval(id)).body}
          onDecide={(d) => void decideApproval(d)}
        />
        {overview && summary && (
          <HostApprovalBar
            summary={summary}
            detail={detail}
            target={{
              account: overview.account_id,
              // The project on screen is as familiar as the workspace; any other one is asked about.
              repoIdentity:
                activeProjectMeta && activeProjectMeta.repo_path === summary.repo_path
                  ? summary.repo_identity
                  : overview.repo_identity,
              repoPath: activeProjectMeta?.repo_path ?? overview.workspace_dir,
            }}
            review={review}
            busy={graphBusy}
            onApprove={(binding) => void integrate(summary.id, binding)}
            onInspect={() => {
              if (!candidate?.candidate_id) return;
              const source: DiffSource = {
                title: `合并候选 ${candidate.candidate_sha?.slice(0, 12) ?? ""}`,
                text: candidate.diff,
                state: candidate.diff_truncated ? "preview" : "complete",
                totalBytes: candidate.diff_total_bytes,
                target: { graphId: summary.id, candidateId: candidate.candidate_id },
              };
              openDiff(source);
              // Approving needs the whole diff, so do not wait for a second click.
              if (candidate.diff_truncated) void loadFullDiff(source);
            }}
          />
        )}
        {waitingElsewhere.length > 0 && (
          <HostAlert tone="pending" name="waiting">
            <span>
              另有 {waitingTotal} 个任务图等待处理
              {toApprove > 0 && `，其中 ${toApprove} 个等待批准`}
            </span>
            <button
              className="host-secondary"
              onClick={() => setSelectedGraphId(waitingElsewhere[0].id)}
            >
              查看
            </button>
          </HostAlert>
        )}
      </div>

      <LayoutTree
        layout={pairedRemote ? PAIRED_LAYOUT : layout}
        renderPanel={renderPanel}
        tabBadge={tabBadge}
        onActivate={(tab) => showPanel(tab.panel_type, tab.id)}
      />

      <div className="status-strip" role="status">
        {status}
      </div>
    </div>
  );
}

function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 22 22" aria-hidden="true">
      <rect width="22" height="22" rx="6.5" />
      <path d="M5.5 7.5 8.25 14.5 11 8.75l2.75 5.75 2.75-7" />
    </svg>
  );
}

/**
 * What this window is connected to. The pill gives up its details when space is short, so it
 * opens a card with all of them, by mouse or keyboard.
 */
function HostIdentity({ ping, link }: { ping: PingInfo | null; link: "ok" | "wait" | "error" }) {
  const [open, setOpen] = useState(false);
  const pill = useRef<HTMLButtonElement>(null);
  const workspace = ping?.workspace ?? "未核验";
  const account = ping?.accountId ?? "未核验";
  const pid = ping?.pid ?? "—";
  return (
    <div
      className="host-identity-anchor"
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false);
      }}
      onKeyDown={(e) => {
        if (e.key !== "Escape" || !open) return;
        setOpen(false);
        pill.current?.focus();
      }}
    >
      <button
        ref={pill}
        type="button"
        className="host-trust-badge host-identity"
        data-daemon-role={ping?.daemonRoleMode ?? undefined}
        aria-expanded={open}
        aria-controls="host-identity-card"
        title="查看完整连接身份"
        onClick={() => setOpen((cur) => !cur)}
      >
        <span className={`host-dot host-dot-${link}`} />
        <span className="host-identity-main">工作区 {workspace}</span>
        <span className="host-identity-part">账户 {account}</span>
        <span className="host-identity-part">wovrad PID {pid}</span>
        {ping?.daemonRoleMode === "paired-remote" && (
          <span className="host-identity-part">paired-remote</span>
        )}
      </button>
      {/* Focusable, so selecting text in it does not close it. */}
      <div
        id="host-identity-card"
        className="host-identity-card"
        role="group"
        aria-label="连接身份"
        tabIndex={-1}
        hidden={!open}
      >
        <dl className="host-binding">
          <dt>工作区</dt>
          <dd>{workspace}</dd>
          <dt>账户</dt>
          <dd>{account}</dd>
          <dt>wovrad PID</dt>
          <dd>{pid}</dd>
          <dt>运行模式</dt>
          <dd>{ping?.daemonRoleMode ?? "未报告"}</dd>
        </dl>
      </div>
    </div>
  );
}

/** Queues a message, or returns what became of it if wovrad has it already. */
function transmit(
  sessionId: string,
  send: PendingSend,
  expectedDraftVersion: number
): Promise<PendingBubble> {
  const { commandId, task, followUp } = send;
  const message = { commandId, session: sessionId, task, text: send.text.trim(), expectedDraftVersion };
  return followUp ? window.wovra.followUp(message) : window.wovra.send(message);
}

/** Messages wovrad already holds. */
async function queuedCommands(sessionId: string): Promise<Set<string>> {
  return new Set((await window.wovra.bubbles(sessionId)).map((b) => b.commandId));
}

/**
 * Reads one immutable diff piece by piece. Pieces of different versions are never joined: if
 * the version moves, everything read so far is thrown away and the read starts again.
 * Null: the attempt has not produced a diff yet.
 */
async function readWholeDiff(
  target: DiffTarget,
  superseded: () => boolean
): Promise<{ text: string; totalBytes: number; complete: boolean } | null> {
  for (let attempt = 0; attempt < DIFF_ATTEMPTS; attempt++) {
    const parts: string[] = [];
    let first: DiffChunk | null = null;
    let offset = 0;
    let moved = false;
    do {
      const chunk = await window.wovra.m1GetDiff(target, offset, DIFF_CHUNK_BYTES);
      if (!chunk.ready) return null;
      first ??= chunk;
      moved = chunk.version !== first.version || chunk.total_bytes !== first.total_bytes;
      if (moved || superseded()) break;
      parts.push(chunk.text);
      offset = chunk.next_offset;
      first.complete &&= chunk.complete;
    } while (offset < first.total_bytes && offset < MAX_DIFF_BYTES);
    if (moved) continue;
    const text = parts.join("");
    const received = new TextEncoder().encode(text).length;
    return {
      text,
      totalBytes: first.total_bytes,
      complete: first.complete && received === first.total_bytes,
    };
  }
  throw new Error("候选在加载期间持续变化，已丢弃读到的内容，请稍后重试");
}

/**
 * Loads one graph's detail, and again when its version moves. A graph the overview no longer
 * lists has no version to watch, so it is read again with every overview instead. A single
 * request runs at a time; changes that arrive meanwhile collapse into one follow-up request.
 */
function useGraphDetail(
  id: string | null,
  live: GraphSummary | undefined,
  overview: M1Overview | null,
  onStatus: (text: string) => void
): GraphDetail | null {
  const [detail, setDetail] = useState<GraphDetail | null>(null);
  const wanted = useRef<{ id: string; key: unknown } | null>(null);
  const running = useRef(false);
  const [retry, setRetry] = useState(0);

  const key = live ? `${live.id}@${live.version}:${live.updated_at_ms}` : overview;
  useEffect(() => {
    wanted.current = id && key ? { id, key } : null;
    if (running.current) return;
    running.current = true;
    void (async () => {
      let loaded: unknown = null;
      try {
        while (wanted.current && wanted.current.key !== loaded) {
          const want = wanted.current;
          const next = await window.wovra.m1GetGraph(want.id);
          loaded = want.key;
          if (wanted.current?.id === want.id) setDetail(next);
        }
      } catch (err) {
        onStatus(`加载任务图详情失败: ${errorText(err)}`);
        window.setTimeout(() => setRetry((n) => n + 1), 3_000);
      } finally {
        running.current = false;
      }
    })();
  }, [id, key, retry, onStatus]);

  return detail && detail.id === id ? detail : null;
}

function BuddiesPanel({
  overview,
  buddyId,
  onSelect,
  timeline,
  pendingProposals,
  leftTab,
  onLeftTab,
  fleet,
  fleetError,
  onRefreshFleet,
  projects,
  sessions,
  activeSessionId,
  onSelectSession,
  onAddProject,
  onCreateSession,
  onToggleSensitivity,
  providers,
  aliases,
  presence,
  onReloadProviders,
  onProviders,
  onStatus,
}: {
  overview: M1Overview;
  buddyId: string;
  onSelect: (id: string) => void;
  timeline: Timeline;
  pendingProposals: number;
  leftTab: "buddies" | "accounts" | "devices" | "fleet";
  onLeftTab: (tab: "buddies" | "accounts" | "devices" | "fleet") => void;
  fleet: M3FleetStatus | null;
  fleetError: string | null;
  onRefreshFleet: () => Promise<M3FleetStatus | null>;
  projects: V2Project[];
  sessions: V2Session[];
  activeSessionId: string;
  onSelectSession: (sessionId: string) => void;
  onAddProject: () => void;
  onCreateSession: (projectId: string) => void;
  onToggleSensitivity: (project: V2Project) => void;
  providers: V2ProviderStatus[];
  aliases: V2RuntimeCatalog["aliases"];
  presence: V2PresenceStatus | null;
  onReloadProviders: () => Promise<void>;
  onProviders: (changed: V2ProviderStatus[]) => void;
  onStatus: (text: string) => void;
}) {
  const [m2PendingCount, setM2PendingCount] = useState(0);
  const m3ModeAlert =
    fleet?.home_mode === "restored_read_only" || fleet?.home_mode === "sealed";
  const authedCount = providers.filter((p) => p.authenticated).length;
  const { codex } = overview;
  const scrub = async () => {
    try {
      const clean = await window.wovra.scrub();
      await timeline.refreshAux();
      onStatus(`Replica WAL 清理: ${clean ? "已截断归零" : "仍有读占用，尚未完成"}`);
    } catch (err) {
      onStatus(`Replica WAL 清理失败: ${errorText(err)}`);
    }
  };

  return (
    <div className="left-sidebar">
      <div className="side-nav" role="tablist" aria-label="左侧栏切换">
        <button
          role="tab"
          aria-selected={leftTab === "buddies"}
          data-left-tab="buddies"
          className={leftTab === "buddies" ? "active" : ""}
          onClick={() => onLeftTab("buddies")}
        >
          <span className="tab-label">工作区</span>
        </button>
        <button
          role="tab"
          aria-selected={leftTab === "accounts"}
          data-left-tab="accounts"
          className={leftTab === "accounts" ? "active" : ""}
          title="订阅账号、额度与模型别名"
          onClick={() => onLeftTab("accounts")}
        >
          <span className="tab-label">账号</span>
          {authedCount > 0 && <span className="count-badge">{authedCount}</span>}
        </button>
        <button
          role="tab"
          aria-selected={leftTab === "devices"}
          data-left-tab="devices"
          className={leftTab === "devices" ? "active" : ""}
          title="设备与审批"
          onClick={() => onLeftTab("devices")}
        >
          <span className="tab-label">设备</span>
          {m2PendingCount > 0 && <span className="count-badge">{m2PendingCount}</span>}
        </button>
        <button
          role="tab"
          aria-selected={leftTab === "fleet"}
          data-left-tab="fleet"
          className={leftTab === "fleet" ? "active" : ""}
          title={m3ModeAlert ? "多机与备份（Home 当前不能派发任务）" : "多机与备份"}
          onClick={() => onLeftTab("fleet")}
        >
          <span className="tab-label">多机</span>
          {m3ModeAlert && <span className="count-badge warn">!</span>}
        </button>
      </div>
      {leftTab === "accounts" ? (
        <AccountsProvidersPanel
          providers={providers}
          aliases={aliases}
          presence={presence}
          onReload={onReloadProviders}
          onProviders={onProviders}
          onStatus={onStatus}
        />
      ) : leftTab === "devices" ? (
        <DevicesPairingPanel onStatus={onStatus} onBadgeCount={setM2PendingCount} />
      ) : leftTab === "fleet" ? (
        <FleetPanel
          fleet={fleet}
          fleetError={fleetError}
          onRefreshFleet={onRefreshFleet}
          onStatus={onStatus}
        />
      ) : (
        <div className="scroll-pane">
          <div className="v2-pane-header">
            <span className="pane-title">项目与对话</span>
            <button
              className="ghost v2-xs-btn"
              data-action="v2-add-project"
              title="添加本地 Git 项目目录"
              onClick={onAddProject}
            >
              + 项目
            </button>
          </div>
          <div className="v2-project-tree" data-project-tree="true">
            {projects.map((proj) => {
              const projSessions = sessions.filter((s) => s.project_id === proj.project_id);
              const isHigh = proj.sensitivity === "high_sensitivity";
              return (
                <div key={proj.project_id} className="v2-project-group" data-project-id={proj.project_id}>
                  <div className="v2-project-row">
                    <span className="v2-project-name" title={proj.repo_path}>
                      {proj.name}
                    </span>
                    <button
                      className={`v2-sens-chip ${isHigh ? "high" : "std"}`}
                      title={
                        isHigh
                          ? "高敏隔离（禁止订阅直连，点击切为标准）"
                          : "标准项目（顺滑订阅模式，点击切为高敏隔离）"
                      }
                      onClick={() => onToggleSensitivity(proj)}
                    >
                      {isHigh ? "高敏" : "标准"}
                    </button>
                    <button
                      className="ghost v2-xs-btn"
                      data-action={`v2-new-session-${proj.project_id}`}
                      title={`在 ${proj.name} 中新建对话`}
                      onClick={() => onCreateSession(proj.project_id)}
                    >
                      +
                    </button>
                  </div>
                  <div className="v2-session-list">
                    {projSessions.map((sess) => {
                      const active = sess.session_id === activeSessionId;
                      return (
                        <button
                          key={sess.session_id}
                          className={`v2-session-item ${active ? "selected" : ""}`}
                          data-session-id={sess.session_id}
                          aria-current={active ? "true" : undefined}
                          onClick={() => onSelectSession(sess.session_id)}
                        >
                          <span className={`v2-sess-dot ${sess.status}`} aria-hidden="true" />
                          <span className="v2-sess-title">{sess.title}</span>
                          <span className="v2-sess-engine">{sess.harness}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="pane-title">伙伴与角色</div>
          {overview.buddies.map((b) => {
            const persona = overview.personas.find((p) => p.id === b.persona_id);
            return (
              <button
                key={b.id}
                className={`buddy-item ${buddyId === b.id ? "selected" : ""}`}
                aria-pressed={buddyId === b.id}
                title={b.title}
                onClick={() => onSelect(b.id)}
              >
                <span
                  className="buddy-avatar"
                  aria-hidden="true"
                  style={{ "--buddy": b.accent_hex } as CSSProperties}
                >
                  {[...b.name.trim()][0] ?? "·"}
                </span>
                <span className="buddy-text">
                  <span className="buddy-name">{b.name}</span>
                  <span className="buddy-sub">
                    {persona
                      ? `${persona.name} v${persona.version} · ${persona.model_preference}`
                      : b.title}
                  </span>
                </span>
              </button>
            );
          })}

          <div className="pane-title">引擎适配器</div>
          <div className="sub-card info-card">
            <div className="kv-row">
              <strong>{codex.engine}</strong>
              <span className={`state-pill ${codex.available ? "ok" : "danger"}`}>
                {codex.available ? "已就绪" : "未找到"}
              </span>
            </div>
            {codex.available && codex.version && (
              <div className="kv-row">
                <span>版本</span>
                <span className="kv-value">{codex.version}</span>
              </div>
            )}
            <div className="kv-row">
              <span>沙箱模式</span>
              <span className="kv-value">{codex.sandbox_mode}</span>
            </div>
          </div>

          <div className="pane-title">副本与扩展</div>
          <div className="sub-card info-card">
            <div className="kv-row">
              <span>本地块</span>
              <span className="kv-value">
                {timeline.blocks.length} / {timeline.stats?.presentBlocks ?? 0}
              </span>
            </div>
            <div className="kv-row">
              <span>缺页</span>
              <span className="kv-value">{timeline.stats?.gapCount ?? 0}</span>
            </div>
            <div className="kv-row">
              <span>待审记忆提案</span>
              <span className="kv-value">{pendingProposals}</span>
            </div>
            <div className="kv-row">
              <span>声明式扩展</span>
              <span className="kv-value">{overview.plugins.length}</span>
            </div>
            <button className="block" onClick={() => void scrub()}>
              清理副本 WAL
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
