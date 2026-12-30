import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import {
  activatePanel,
  layoutHasPanel,
  layoutPanelIsActive,
  layoutProblem,
  presetToLayout,
  SAFE_LAYOUT,
} from "../shared/layout";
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
  V2Approval,
  V2ApprovalDecision,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2ModelAlias,
  V2OnboardingStatus,
  V2ParsedTeamPlan,
  V2PendingInputAction,
  V2PresenceStatus,
  V2Project,
  V2ProviderStatus,
  V2RoleBindingInput,
  V2RuntimeCatalog,
  V2Session,
  V2SessionSwitch,
  V2TeamApproveIntegrationInput,
  V2TeamRun,
  V2TeamTemplate,
  V2TeamTemplateSaveInput,
  V2TeamUserDecisionKind,
  V2TeamWorker,
  V2TeamWorkerMessage,
  V2Turn,
} from "../shared/types";
import { CodeMirrorDiffViewer } from "./CodeMirrorDiffViewer";
import { CommandPalette } from "./CommandPalette";
import { DeclarativePluginPane } from "./DeclarativePluginPane";
import {
  beginDiffRequestState,
  beginWorkspaceDiffState,
  cancelWorkspaceDiffState,
  EMPTY_DIFF,
  initialDiffState,
  resolveExplicitDiffState,
  resolveWorkspaceDiffState,
  setExplicitDiffState,
  switchDiffProjectState,
  type DiffDrawerState,
} from "./diffState";
import { decodeDraft, DraftStore, type PendingSend } from "./draft";
import { errorText } from "./errors";
import { ImportWizardModal } from "./ImportWizardModal";
import { openable, openWhenThere, sessionsOf, WorkspaceLists } from "./workspace";
import { FleetPanel } from "./FleetPanel";
import {
  beginProjectGitRefresh,
  initialProjectGitState,
  matchesExpectedWorkDir,
  resolveProjectGitRefresh,
  verifyV2ResponseWorkDir,
  type ProjectGitState,
} from "./gitState";
import {
  describeOutcome,
  HostAlert,
  HostApprovalBar,
  HostStrictApprovalBar,
  HostTeamIntegrationBar,
  HostUpdateBar,
  pendingBinding,
  type DiffReview,
} from "./HostBar";
import { useIme } from "./ime";
import { LandingFlow } from "./LandingFlow";
import { LayoutTree } from "./LayoutTree";
import { EMPTY_MEMORY_FORM, MemoryPanel, type MemoryForm } from "./MemoryPanel";
import { useReducedMotion } from "./motion";
import { mergeOnboardingProbesOnly, shouldAutoShowLanding } from "./onboardingState";
import { usePages } from "./pages";
import { outdatedReason, type DiffSource } from "./plugins";
import { PtyStore } from "./ptyStore";
import { RightDrawer, type DrawerTab } from "./RightDrawer";
import {
  bindRuntimeError,
  isStrict,
  NEEDS_RUNTIME,
  needsRuntime,
  NO_SESSION,
  pickSession,
  projectPolicyVersion,
  refusalText,
  SESSION,
  visibleRuntimeError,
  type BoundRuntimeError,
} from "./runtime";
import {
  SessionPanel,
  useTimeline,
  type RuntimeChoice,
  type WorkMode,
} from "./SessionPanel";
import { SettingsModal, type SettingsTab } from "./SettingsModal";
import { Sidebar } from "./Sidebar";
import { TeamWorkersDrawer } from "./TeamWorkersDrawer";
import {
  applyWorkerMessageLivePush,
  applyWorkerMessagesPageBatch,
  checkTeamIntegrationApproval,
  computeWorkerMessagesFetchStart,
  countActiveTeamWorkers,
  describeTeamError,
  fetchProjectTeamsWithSupplement,
  initialTeamStoreState,
  initialWorkerMessagesStreamState,
  isScopedResponseFresh,
  isWorkerEventForActiveProject,
  readFullTeamIntegrationDiff,
  teamIntegrationCandidateKey,
  teamStoreReducer,
  type Cm6MountedProof,
  type TeamIntegrationReviewedDiff,
  type WorkerMessagesStreamState,
} from "./teamState";
import { TerminalPanel, useTerminal } from "./TerminalPanel";
import { themeProblem, themeStyle } from "./theme";
import {
  mergeOlder,
  mergeRecent,
  needsOlderTurns,
  readRecent,
  type Paged,
  type PageSource,
} from "./timeline";
import { EMPTY_TASK_FORM, isActive, WorkersPanel, type TaskForm } from "./WorkersPanel";

const POLL_ACTIVE_MS = 1_000;
const POLL_IDLE_MS = 5_000;
const DIFF_CHUNK_BYTES = 256 * 1024;
const MAX_DIFF_BYTES = 64 * 1024 * 1024;
const DIFF_ATTEMPTS = 3;
const MIN_CANVAS_PX = 380;

type ActiveModal =
  | { kind: "settings"; tab: SettingsTab }
  | { kind: "palette" }
  | { kind: "import"; returnToLanding?: { canDismiss: boolean; step: 1 | 2 | 3 } }
  | { kind: "landing"; canDismiss: boolean; initialStep?: 1 | 2 | 3 }
  | null;

interface StatusNotice {
  text: string;
  /** Optional session & policy binding so stale runtime errors vanish on session/policy change (P2 #16). */
  sessionId?: string;
  policyVersion?: number | null;
  runtimeVersion?: number | null;
}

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
const lastSessionKey = (p: PingInfo) =>
  `wovra.last-session/${JSON.stringify([p.accountId, p.workspace])}`;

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
  const [statusNotice, setStatusNotice] = useState<StatusNotice>({ text: "正在连接 wovrad…" });
  const setStatus = useCallback((text: string) => setStatusNotice({ text }), []);
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [ping, setPing] = useState<PingInfo | null>(null);
  const [overview, setOverview] = useState<M1Overview | null>(null);
  const [fleet, setFleet] = useState<M3FleetStatus | null>(null);
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [updaterState, setUpdaterState] = useState<UpdaterState | null>(null);
  const [updaterBusy, setUpdaterBusy] = useState(false);
  const [selectedGraphId, setSelectedGraphId] = useState<string | null>(null);
  const [buddyId, setBuddyId] = useState<string | null>(null);

  // Cindy PC 3-pane workbench state
  const [windowWidth, setWindowWidth] = useState<number>(() =>
    typeof window !== "undefined" ? window.innerWidth : 1360
  );
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("diff");
  const [drawerWidth, setDrawerWidth] = useState(460);
  // Single top-level modal stack: Settings and Command Palette can never overlap (P1 #9).
  const [activeModal, setActiveModal] = useState<ActiveModal>(null);
  const [modalInstanceId, setModalInstanceId] = useState(0);
  const modalInstanceIdRef = useRef(0);
  const settingsOpen = activeModal?.kind === "settings";
  const settingsTab: SettingsTab = activeModal?.kind === "settings" ? activeModal.tab : "accounts";
  const paletteOpen = activeModal?.kind === "palette";
  const landingOpen = activeModal?.kind === "landing";
  const landingCanDismiss = activeModal?.kind === "landing" ? activeModal.canDismiss : true;
  const modalOpen = activeModal !== null;
  const lastFocusRef = useRef<HTMLElement | null>(null);
  const modalReturnFocusRef = useRef<HTMLElement | null>(null);
  const hostStackRef = useRef<HTMLDivElement | null>(null);
  const topbarBgRef = useRef<HTMLElement | null>(null);
  const workspaceBgRef = useRef<HTMLDivElement | null>(null);
  // Per-session work mode map (P1 #6).
  const [workModes, setWorkModes] = useState<Record<string, WorkMode>>({});
  const [renamingSession, setRenamingSession] = useState(false);
  const [renameText, setRenameText] = useState("");
  const renameIme = useIme();
  // Unified `(projectId, worktreeDir, generation)` Git snapshot & `@file` index (P1 #6).
  const gitGenRef = useRef(0);
  const [gitState, setGitState] = useState<ProjectGitState>(() => initialProjectGitState());

  // V2 multi-project / multi-session / accounts / runtime catalog state
  const [activeSessionId, setActiveSessionId] = useState<string>(SESSION);
  const [v2Projects, setV2Projects] = useState<V2Project[]>([]);
  const [v2Sessions, setV2Sessions] = useState<V2Session[]>([]);
  const [workspaceKnown, setWorkspaceKnown] = useState(false);
  const [approvals, setApprovals] = useState<V2Approval[]>([]);
  const [approvalBusy, setApprovalBusy] = useState(false);
  const [records, setRecords] = useState<Record<string, SessionRecords>>({});
  const [followUps, setFollowUps] = useState<Record<string, string | null>>({});
  // Bound to project.policy_version & session.runtime_version so policy switches clear stale notices (P2 fix).
  const [runtimeErrors, setRuntimeErrors] = useState<Record<string, BoundRuntimeError | null>>({});
  const [sendingIn, setSendingIn] = useState<Record<string, boolean>>({});
  const [switchingIn, setSwitchingIn] = useState<Record<string, boolean>>({});
  const sendLock = useRef(new Set<string>());
  const switchLock = useRef(new Set<string>());
  const activeSessionRef = useRef(activeSessionId);
  activeSessionRef.current = activeSessionId;
  const [v2Catalog, setV2Catalog] = useState<V2RuntimeCatalog | null>(null);
  const [v2Providers, setV2Providers] = useState<V2ProviderStatus[]>([]);
  const [v2Presence, setV2Presence] = useState<V2PresenceStatus | null>(null);
  // Phase 4: Onboarding & Home / Blind Relay state (unified epoch guards across App + children)
  const [v2Onboarding, setV2Onboarding] = useState<V2OnboardingStatus | null>(null);
  const [v2HomeStatus, setV2HomeStatus] = useState<V2HomeStatus | null>(null);
  const [v2HomeStatusError, setV2HomeStatusError] = useState<string | null>(null);
  const [lastDeviceEvent, setLastDeviceEvent] = useState<{
    seq: number;
    report: V2HomeRevokeDeviceResult | null;
  }>({ seq: 0, report: null });
  const landingAutoCheckedRef = useRef(false);

  const draftsRef = useRef<Map<string, DraftStore>>(new Map());
  const getOrCreateDraft = useCallback((sid: string) => {
    let store = draftsRef.current.get(sid);
    if (!store) {
      store = new DraftStore(
        (stored, expectedVersion, supersede) =>
          window.wovra.saveDraft(sid, stored, expectedVersion, supersede),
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

  const [diffState, setDiffState] = useState<DiffDrawerState>(() => initialDiffState(null));
  const diffStateRef = useRef(diffState);
  diffStateRef.current = diffState;
  const diff = diffState.source;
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
    () => v2Projects.find((p) => p.project_id === activeSessionMeta?.project_id) ?? null,
    [v2Projects, activeSessionMeta]
  );
  const activeProjectId = activeProjectMeta?.project_id ?? null;
  const activeWorktreeDir = activeSessionMeta?.worktree_path ?? activeProjectMeta?.repo_path ?? null;
  const activeSessionIdForProject =
    activeSessionMeta && activeProjectId && activeSessionMeta.project_id === activeProjectId
      ? activeSessionMeta.session_id
      : undefined;
  const activeGitScopeRef = useRef<{
    projectId: string | null;
    worktreeDir: string | null;
    sessionId: string | undefined;
  }>({
    projectId: activeProjectId,
    worktreeDir: activeWorktreeDir,
    sessionId: activeSessionIdForProject,
  });
  activeGitScopeRef.current = {
    projectId: activeProjectId,
    worktreeDir: activeWorktreeDir,
    sessionId: activeSessionIdForProject,
  };

  // Phase 6: Multi-Agent Team state managed via a single queue-ordered reducer (P1 #2 / orig P1 #6)
  // so live `team.updated` / `team.worker.updated` events and async snapshots never race or drop updates.
  const [teamStore, dispatchTeamStore] = useReducer(teamStoreReducer, null, initialTeamStoreState);
  const teams = teamStore.teams;
  const teamsTruncated = teamStore.teamsTruncated;
  const teamsNextOffset = teamStore.teamsNextOffset;
  const selectedTeamId = teamStore.selection.teamId;
  const selectedWorkerId = teamStore.selection.workerId;
  const teamWorkersByTeam = teamStore.workersByTeam;
  const [teamsError, setTeamsError] = useState<string | null>(null);
  const [teamsSupplementError, setTeamsSupplementError] = useState<string | null>(null);
  const [loadingMoreTeams, setLoadingMoreTeams] = useState(false);
  const [workerMessagesState, setWorkerMessagesState] = useState<WorkerMessagesStreamState>(() =>
    initialWorkerMessagesStreamState(null)
  );
  const [loadingWorkerMessages, setLoadingWorkerMessages] = useState(false);
  const [teamTemplates, setTeamTemplates] = useState<V2TeamTemplate[]>([]);
  const [selectedTemplateId, setSelectedTemplateId] = useState<string | null>(null);
  const [teamPlanDraft, setTeamPlanDraft] = useState("");
  const [teamPlanPreview, setTeamPlanPreview] = useState<V2ParsedTeamPlan | null>(null);
  const [teamPlanLoading, setTeamPlanLoading] = useState(false);
  const [teamPlanError, setTeamPlanError] = useState<string | null>(null);
  const [teamBusyScopes, setTeamBusyScopes] = useState<Record<string, number>>({});
  // P1 #3: Scope team errors strictly to `(teamId, version)` so Team A's error never bleeds into Team B.
  const [teamError, setTeamError] = useState<{
    teamId: string | null;
    version: number | null;
    message: string;
  } | null>(null);
  const [teamIntegrationError, setTeamIntegrationError] = useState<string | null>(null);
  const [teamReviewedDiff, setTeamReviewedDiff] = useState<TeamIntegrationReviewedDiff | null>(
    null
  );
  // P1 #1: Real CodeMirror 6 DOM mount proof reported back ONLY when EditorView actually mounts!
  const [mountedCm6Proof, setMountedCm6Proof] = useState<Cm6MountedProof | null>(null);

  const activeProjectIdRef = useRef<string | null>(activeProjectId);
  activeProjectIdRef.current = activeProjectId;
  const v2ProjectsRef = useRef<V2Project[]>(v2Projects);
  v2ProjectsRef.current = v2Projects;
  const approvalsRef = useRef<V2Approval[]>(approvals);
  approvalsRef.current = approvals;
  const teamsRef = useRef<V2TeamRun[]>(teams);
  teamsRef.current = teams;
  const teamsNextOffsetRef = useRef<number | null>(teamsNextOffset);
  teamsNextOffsetRef.current = teamsNextOffset;
  const selectedTeamIdRef = useRef<string | null>(selectedTeamId);
  selectedTeamIdRef.current = selectedTeamId;
  const selectedWorkerIdRef = useRef<string | null>(selectedWorkerId);
  selectedWorkerIdRef.current = selectedWorkerId;
  const workerMessagesStateRef = useRef(workerMessagesState);
  workerMessagesStateRef.current = workerMessagesState;
  const teamReviewedDiffRef = useRef<TeamIntegrationReviewedDiff | null>(teamReviewedDiff);
  teamReviewedDiffRef.current = teamReviewedDiff;
  const mountedCm6ProofRef = useRef<Cm6MountedProof | null>(mountedCm6Proof);
  mountedCm6ProofRef.current = mountedCm6Proof;
  const pingPidRef = useRef<number>(ping?.pid ?? 0);
  pingPidRef.current = ping?.pid ?? 0;
  const commitOnboardingRef = useRef<(next: V2OnboardingStatus) => void>(() => undefined);
  const loadOnboardingAndHomeRef = useRef<() => Promise<void>>(async () => undefined);

  const teamScopeEpochRef = useRef(0);
  const teamsListGenRef = useRef(0);
  const teamDetailGenRef = useRef(0);
  const workerMsgsGenRef = useRef(0);
  const templatesGenRef = useRef(0);
  const planParseGenRef = useRef(0);
  const lastAutoSelectedSessionRef = useRef<string | null>(null);
  const activeListSeenSetsRef = useRef<Set<Set<string>>>(new Set());
  const activeDetailSeenSetsRef = useRef<Map<string, Set<Set<string>>>>(new Map());
  const activeWorkerCmdSeenSetsRef = useRef<Map<string, Set<Set<string>>>>(new Map());

  const markWorkerSeenInFlight = useCallback(
    (teamId: string, workerId: string, excludeCmdSet?: Set<string>) => {
      const detailSeen = activeDetailSeenSetsRef.current.get(teamId);
      if (detailSeen) {
        for (const s of detailSeen) s.add(workerId);
      }
      const cmdSeen = activeWorkerCmdSeenSetsRef.current.get(workerId);
      if (cmdSeen) {
        for (const s of cmdSeen) {
          if (s !== excludeCmdSet) s.add(workerId);
        }
      }
    },
    []
  );

  const currentTeamScopeKey = `${ping?.pid ?? 0}:${activeProjectId ?? ""}`;
  const teamBusy = (teamBusyScopes[currentTeamScopeKey] ?? 0) > 0;
  const beginTeamBusyScope = useCallback((scopeKey: string) => {
    setTeamBusyScopes((prev) => ({ ...prev, [scopeKey]: (prev[scopeKey] ?? 0) + 1 }));
  }, []);
  const endTeamBusyScope = useCallback((scopeKey: string) => {
    setTeamBusyScopes((prev) => {
      const nextCount = (prev[scopeKey] ?? 0) - 1;
      if (nextCount > 0) return { ...prev, [scopeKey]: nextCount };
      const copy = { ...prev };
      delete copy[scopeKey];
      return copy;
    });
  }, []);

  const loadTeamsForProject = useCallback(async (projectId: string | null) => {
    const gen = ++teamsListGenRef.current;
    const scopeEpoch = teamScopeEpochRef.current;
    if (!projectId || pairedRef.current) {
      dispatchTeamStore({ type: "RESET_PROJECT", projectId: null });
      setTeamsError(null);
      setTeamsSupplementError(null);
      setLoadingMoreTeams(false);
      setWorkerMessagesState(initialWorkerMessagesStreamState(null));
      return;
    }
    const seenSinceReqStart = new Set<string>();
    activeListSeenSetsRef.current.add(seenSinceReqStart);
    try {
      const curSess = activeSessionRef.current;
      const pendingApprovalTeamIds: string[] = [];
      for (const ap of approvalsRef.current) {
        if (ap.project_id === projectId && ap.team_id) {
          pendingApprovalTeamIds.push(ap.team_id);
        }
      }
      const fetched = await fetchProjectTeamsWithSupplement({
        projectId,
        activeSessionId: curSess && curSess !== NO_SESSION ? curSess : null,
        pendingApprovalTeamIds,
        listTeams: (args) => window.wovra.v2TeamList(args),
        getTeam: (tid) => window.wovra.v2TeamGet(tid),
        pageSize: 200,
      });
      if (
        scopeEpoch !== teamScopeEpochRef.current ||
        !isScopedResponseFresh({
          expectedScope: projectId,
          liveScope: activeProjectIdRef.current ?? "",
          requestGen: gen,
          latestGen: teamsListGenRef.current,
        })
      ) {
        return;
      }

      dispatchTeamStore({
        type: "TEAMS_SNAPSHOT",
        projectId,
        incoming: fetched.teams,
        seenSinceReqStart,
        activeSessionId: activeSessionRef.current,
        truncated: fetched.hasMore,
        nextOffset: fetched.nextOffset,
      });
      setTeamsError(null);
      setTeamsSupplementError(
        fetched.supplementFailures.length > 0
          ? fetched.supplementFailures.slice(0, 2).join("；")
          : null
      );
    } catch (err) {
      if (scopeEpoch === teamScopeEpochRef.current && gen === teamsListGenRef.current) {
        setTeamsError(describeTeamError(err));
      }
    } finally {
      activeListSeenSetsRef.current.delete(seenSinceReqStart);
    }
  }, []);

  const handleLoadMoreTeamsHistory = useCallback(async () => {
    const projectId = activeProjectIdRef.current;
    const nextOffset = teamsNextOffsetRef.current;
    if (!projectId || pairedRef.current || nextOffset === null || loadingMoreTeams) return;
    const scopeEpoch = teamScopeEpochRef.current;
    const listGen = teamsListGenRef.current;
    setLoadingMoreTeams(true);
    try {
      const res = await window.wovra.v2TeamList({
        project_id: projectId,
        offset: nextOffset,
        limit: 200,
      });
      if (
        scopeEpoch !== teamScopeEpochRef.current ||
        listGen !== teamsListGenRef.current ||
        activeProjectIdRef.current !== projectId ||
        pairedRef.current
      ) {
        return;
      }
      const hasMore = Boolean(res.has_more ?? res.teams.length >= 200);
      const updatedNextOffset =
        res.next_offset !== undefined
          ? res.next_offset
          : hasMore
            ? nextOffset + res.teams.length
            : null;
      dispatchTeamStore({
        type: "TEAMS_APPEND_PAGE",
        projectId,
        incoming: res.teams,
        hasMore,
        nextOffset: updatedNextOffset,
      });
    } catch (err) {
      if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projectId) {
        setTeamsSupplementError(`加载更早历史团队失败：${describeTeamError(err)}`);
      }
    } finally {
      if (scopeEpoch === teamScopeEpochRef.current) {
        setLoadingMoreTeams(false);
      }
    }
  }, [loadingMoreTeams]);

  const supplementTeamsForSession = useCallback(
    async (projectId: string | null, sessionId: string) => {
      if (!projectId || !sessionId || sessionId === NO_SESSION || pairedRef.current) return;
      const scopeEpoch = teamScopeEpochRef.current;
      try {
        const res = await window.wovra.v2TeamList({
          project_id: projectId,
          session_id: sessionId,
          limit: 200,
        });
        if (
          scopeEpoch !== teamScopeEpochRef.current ||
          activeProjectIdRef.current !== projectId ||
          pairedRef.current
        ) {
          return;
        }
        for (const t of res.teams) {
          if (t.project_id === projectId) {
            for (const seen of activeListSeenSetsRef.current) seen.add(t.team_id);
            dispatchTeamStore({ type: "TEAM_UPSERT", projectId, team: t });
          }
        }
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projectId) {
          setTeamsSupplementError(`切换会话补查(${sessionId})失败：${describeTeamError(err)}`);
        }
      }
    },
    []
  );

  const loadTeamDetail = useCallback(async (teamId: string | null) => {
    if (!teamId || pairedRef.current) return;
    // P1 #5: Never let a stale refresh for a non-selected team hijack the active team's request gen.
    if (selectedTeamIdRef.current !== teamId) return;
    const gen = ++teamDetailGenRef.current;
    const scopeEpoch = teamScopeEpochRef.current;
    const expectedProject = activeProjectIdRef.current ?? "";
    const seenWorkers = new Set<string>();
    let bucket = activeDetailSeenSetsRef.current.get(teamId);
    if (!bucket) {
      bucket = new Set();
      activeDetailSeenSetsRef.current.set(teamId, bucket);
    }
    bucket.add(seenWorkers);
    try {
      const res = await window.wovra.v2TeamGet(teamId);
      if (
        scopeEpoch !== teamScopeEpochRef.current ||
        !isScopedResponseFresh({
          expectedScope: `${expectedProject}:${teamId}`,
          liveScope: `${activeProjectIdRef.current ?? ""}:${selectedTeamIdRef.current ?? ""}`,
          requestGen: gen,
          latestGen: teamDetailGenRef.current,
        })
      ) {
        return;
      }
      if (res.team.project_id !== expectedProject) return;
      dispatchTeamStore({
        type: "TEAM_DETAIL_SNAPSHOT",
        projectId: expectedProject,
        team: res.team,
        workers: res.workers,
        seenSinceReqStart: seenWorkers,
      });
      // Invalidate reviewed diff if the team's proposal tuple changed
      const curRev = teamReviewedDiffRef.current;
      if (curRev && curRev.teamId === res.team.team_id) {
        const prop = res.team.integration_proposal;
        if (
          res.team.status !== "awaiting_integration" ||
          !prop ||
          !prop.diff_object_sha256 ||
          prop.candidate_sha !== curRev.candidateSha ||
          prop.expected_target_sha !== curRev.expectedTargetSha ||
          prop.test_digest !== curRev.testDigest ||
          prop.policy_version !== curRev.policyVersion ||
          prop.diff_object_sha256.toLowerCase() !== curRev.diffObjectSha256.toLowerCase()
        ) {
          setTeamReviewedDiff(null);
        }
      }
    } catch {
      // Transient detail refresh error; user can click 刷新
    } finally {
      const b = activeDetailSeenSetsRef.current.get(teamId);
      if (b) {
        b.delete(seenWorkers);
        if (b.size === 0) activeDetailSeenSetsRef.current.delete(teamId);
      }
    }
  }, []);

  const loadTeamTemplates = useCallback(async (projectId: string | null) => {
    const gen = ++templatesGenRef.current;
    const scopeEpoch = teamScopeEpochRef.current;
    if (!projectId || pairedRef.current) {
      setTeamTemplates([]);
      setSelectedTemplateId(null);
      return;
    }
    try {
      const res = await window.wovra.v2TeamTemplatesList(projectId);
      if (
        scopeEpoch !== teamScopeEpochRef.current ||
        !isScopedResponseFresh({
          expectedScope: projectId,
          liveScope: activeProjectIdRef.current ?? "",
          requestGen: gen,
          latestGen: templatesGenRef.current,
        })
      ) {
        return;
      }
      setTeamTemplates(res.templates);
      setSelectedTemplateId((prev) =>
        prev && res.templates.some((t) => t.template_id === prev) ? prev : null
      );
    } catch {
      if (gen !== templatesGenRef.current) return;
    }
  }, []);

  const loadWorkerMessages = useCallback(
    async (
      workerId: string | null,
      mode: "initial" | "incremental" | "continue" = "initial"
    ) => {
      const gen = ++workerMsgsGenRef.current;
      const scopeEpoch = teamScopeEpochRef.current;
      if (!workerId || pairedRef.current) {
        setWorkerMessagesState(initialWorkerMessagesStreamState(null));
        setLoadingWorkerMessages(false);
        return;
      }
      setLoadingWorkerMessages(true);
      setWorkerMessagesState((prev) =>
        prev.workerId === workerId
          ? { ...prev, error: null }
          : initialWorkerMessagesStreamState(workerId)
      );
      try {
        const PAGE_LIMIT = 200;
        const MAX_PAGES = 25;
        const curState =
          workerMessagesStateRef.current.workerId === workerId
            ? workerMessagesStateRef.current
            : initialWorkerMessagesStreamState(workerId);
        const startedAfterId = computeWorkerMessagesFetchStart(curState, mode);
        let afterId = startedAfterId;
        let lastContiguousId = startedAfterId;
        const fetched: V2TeamWorkerMessage[] = [];
        let hitBatchCap = false;

        for (let pageIdx = 0; pageIdx < MAX_PAGES; pageIdx += 1) {
          const res = await window.wovra.v2TeamWorkerMessages(workerId, {
            ...(afterId > 0 ? { after_id: afterId } : {}),
            limit: PAGE_LIMIT,
          });
          if (
            scopeEpoch !== teamScopeEpochRef.current ||
            !isScopedResponseFresh({
              expectedScope: workerId,
              liveScope: selectedWorkerIdRef.current ?? "",
              requestGen: gen,
              latestGen: workerMsgsGenRef.current,
            })
          ) {
            return;
          }
          const batch = res.messages.filter((m) => m.worker_id === workerId);
          fetched.push(...batch);
          if (batch.length > 0) {
            lastContiguousId = Math.max(lastContiguousId, batch[batch.length - 1].id);
          }
          if (batch.length < PAGE_LIMIT) {
            hitBatchCap = false;
            break;
          }
          const lastId = batch[batch.length - 1].id;
          if (lastId <= afterId) {
            hitBatchCap = false;
            break;
          }
          afterId = lastId;
          if (pageIdx === MAX_PAGES - 1) {
            hitBatchCap = true;
          }
        }

        setWorkerMessagesState((prev) =>
          applyWorkerMessagesPageBatch(prev, {
            workerId,
            fetched,
            startedAfterId,
            lastContiguousId,
            hitBatchCap,
          })
        );
      } catch (err) {
        if (
          scopeEpoch === teamScopeEpochRef.current &&
          gen === workerMsgsGenRef.current &&
          selectedWorkerIdRef.current === workerId
        ) {
          setWorkerMessagesState((prev) => ({
            ...(prev.workerId === workerId
              ? prev
              : initialWorkerMessagesStreamState(workerId)),
            error: describeTeamError(err),
          }));
        }
      } finally {
        if (gen === workerMsgsGenRef.current) setLoadingWorkerMessages(false);
      }
    },
    []
  );

  // Responsive width tracking (P1 #11: keep center canvas >= MIN_CANVAS_PX even at 900x560).
  useEffect(() => {
    const onResize = () => setWindowWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  // P2 #4 / Round 6 P2 #3: Strictly verify backend-resolved `work_dir` on every v2 response;
  // missing, empty, or mismatched `work_dir` discards stale snapshots and triggers metadata resync.
  const loadV2WorkspaceRef = useRef<(() => Promise<void>) | null>(null);
  const workDirSyncRef = useRef<{ key: string; at: number }>({ key: "", at: 0 });
  const resyncOnWorkDirMismatch = useCallback((key: string) => {
    const now = Date.now();
    if (workDirSyncRef.current.key === key && now - workDirSyncRef.current.at < 1500) return;
    workDirSyncRef.current = { key, at: now };
    void loadV2WorkspaceRef.current?.();
  }, []);

  // Fetch atomic `(projectId, worktreeDir, seq)` Git snapshot + controlled `@file` index (P1 #4 & P1 #5).
  // Passes `sessionId` so the host validates ownership and runs inside the session's `worktree_path`.
  const refreshProjectGit = useCallback(
    async (
      projectId: string | null,
      worktreeDir: string | null = null,
      sessionId?: string
    ) => {
      const seq = ++gitGenRef.current;
      if (!projectId || pairedRef.current) {
        setGitState((prev) => beginProjectGitRefresh(prev, null, null, seq));
        return;
      }
      setGitState((prev) => beginProjectGitRefresh(prev, projectId, worktreeDir, seq));
      let statusError: string | null = null;
      const [gitRes, findRes] = await Promise.all([
        window.wovra.v2ProjectGitStatus(projectId, sessionId).catch((err: unknown) => {
          statusError = errorText(err);
          return null;
        }),
        window.wovra
          .m1ExecTerminal("find . -type f -maxdepth 4", projectId, sessionId)
          .catch(() => null),
      ]);
      // Round 6 P2 #3: Require non-empty matching `work_dir` on BOTH `gitRes` and `findRes`.
      const gitDirCheck = verifyV2ResponseWorkDir(gitRes, worktreeDir);
      if (!gitDirCheck.ok) {
        resyncOnWorkDirMismatch(`${projectId}:${worktreeDir ?? ""}->${gitDirCheck.returned}`);
        return;
      }
      const findDirCheck = verifyV2ResponseWorkDir(findRes, worktreeDir);
      if (!findDirCheck.ok) {
        resyncOnWorkDirMismatch(`${projectId}:find:${worktreeDir ?? ""}->${findDirCheck.returned}`);
        return;
      }
      setGitState((prev) =>
        resolveProjectGitRefresh(prev, {
          projectId,
          worktreeDir,
          seq,
          git: gitRes?.git ?? null,
          findStdout: findRes && findRes.exit_code === 0 ? findRes.stdout : null,
          statusError,
        })
      );
    },
    [resyncOnWorkDirMismatch]
  );

  useEffect(() => {
    if (!ping || ping.daemonRoleMode === "paired-remote") {
      const seq = ++gitGenRef.current;
      setGitState((prev) => beginProjectGitRefresh(prev, null, null, seq));
      return;
    }
    void refreshProjectGit(activeProjectId, activeWorktreeDir, activeSessionIdForProject);
  }, [activeProjectId, activeWorktreeDir, activeSessionIdForProject, ping, refreshProjectGit]);

  const gitScopeMatches =
    gitState.projectId === activeProjectId && gitState.worktreeDir === activeWorktreeDir;
  const projectGit = gitScopeMatches ? gitState.git : null;
  const changedFiles = useMemo(() => {
    if (!projectGit) return [];
    const fromStatus = projectGit.status_short
      .map((line) => line.slice(3).trim())
      .filter(Boolean);
    return [...new Set([...projectGit.changed_files, ...fromStatus])];
  }, [projectGit]);
  const workspaceFiles = gitScopeMatches ? gitState.files : [];
  const workspaceFilesTruncated = gitScopeMatches ? gitState.filesTruncated : false;

  const openModal = useCallback((next: ActiveModal) => {
    const nextId = ++modalInstanceIdRef.current;
    setModalInstanceId(nextId);
    setActiveModal((prev) => {
      if (prev === null && next !== null) {
        lastFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      }
      return next;
    });
  }, []);

  const closeModal = useCallback(() => {
    modalInstanceIdRef.current += 1;
    setActiveModal(null);
    const prevEl = lastFocusRef.current;
    lastFocusRef.current = null;
    if (prevEl && prevEl.isConnected) {
      requestAnimationFrame(() => prevEl.focus());
    }
  }, []);

  const closeModalIfCurrent = useCallback(
    (expectedSessionId: number) => {
      if (modalInstanceIdRef.current !== expectedSessionId) return;
      closeModal();
    },
    [closeModal]
  );

  const openLandingIfCurrent = useCallback(
    (expectedSessionId?: number) => {
      if (
        expectedSessionId !== undefined &&
        modalInstanceIdRef.current !== expectedSessionId
      ) {
        return;
      }
      openModal({ kind: "landing", canDismiss: true });
    },
    [openModal]
  );

  // P1 #9: Apply `inert` to background topbar & workspace while modal is open; `.host-stack` stays OUTSIDE `inert`!
  useEffect(() => {
    const topEl = topbarBgRef.current as (HTMLElement & { inert: boolean }) | null;
    const wsEl = workspaceBgRef.current as (HTMLElement & { inert: boolean }) | null;
    if (topEl) topEl.inert = modalOpen;
    if (wsEl) wsEl.inert = modalOpen;
  }, [modalOpen]);

  const openDrawerTo = useCallback(
    (tab: DrawerTab) => {
      if (windowWidth < 1100) setSidebarCollapsed(true);
      setDrawerTab(tab);
      setDrawerOpen(true);
    },
    [windowWidth]
  );

  const toggleDrawerTab = useCallback(
    (tab: DrawerTab) => {
      if (drawerOpen && drawerTab === tab) {
        setDrawerOpen(false);
        return;
      }
      if (windowWidth < 1100) setSidebarCollapsed(true);
      setDrawerTab(tab);
      setDrawerOpen(true);
    },
    [drawerOpen, drawerTab, windowWidth]
  );

  const openSettingsTo = useCallback(
    (tab: SettingsTab) => openModal({ kind: "settings", tab }),
    [openModal]
  );

  // Phase 5: history import. Only a Home of this computer can read the histories on it.
  const openImport = useCallback(() => openModal({ kind: "import" }), [openModal]);
  const openImportFromLanding = useCallback(() => {
    openModal({
      kind: "import",
      returnToLanding: { canDismiss: landingCanDismiss, step: 3 },
    });
  }, [landingCanDismiss, openModal]);

  const activeModalRef = useRef<ActiveModal>(activeModal);
  activeModalRef.current = activeModal;
  const v2OnboardingRef = useRef<V2OnboardingStatus | null>(v2Onboarding);
  v2OnboardingRef.current = v2Onboarding;

  const closeImportModal = useCallback(() => {
    const cur = activeModalRef.current;
    if (
      cur?.kind === "import" &&
      cur.returnToLanding &&
      !v2OnboardingRef.current?.completed
    ) {
      openModal({
        kind: "landing",
        canDismiss: cur.returnToLanding.canDismiss,
        initialStep: cur.returnToLanding.step,
      });
      return;
    }
    closeModal();
  }, [openModal, closeModal]);

  // P2 #1: Global F6 keyboard bridge between workbench/modals and `.host-stack` approvals,
  // prioritizing the active Team integration action and scrolling the focused control into view.
  const jumpToHostBar = useCallback(() => {
    const stack = hostStackRef.current;
    if (!stack) return;
    const teamScope =
      (selectedTeamIdRef.current
        ? stack.querySelector<HTMLElement>(
            `[data-team-integration-binding="${selectedTeamIdRef.current}"]`
          )?.closest<HTMLElement>('[data-host="team-integration-approval"]')
        : null) ?? stack.querySelector<HTMLElement>('[data-host="team-integration-approval"]');

    const target =
      teamScope?.querySelector<HTMLElement>('[data-host="team-approve-integration"]:not(:disabled)') ??
      teamScope?.querySelector<HTMLElement>('[data-host="team-inspect-diff"]:not(:disabled)') ??
      teamScope?.querySelector<HTMLElement>('[data-host="team-select-awaiting"]:not(:disabled)') ??
      stack.querySelector<HTMLElement>('[data-host="strict-approve"]:not(:disabled)') ??
      stack.querySelector<HTMLElement>('[data-host="approve"]:not(:disabled)') ??
      stack.querySelector<HTMLElement>(
        '[data-host]:not([data-host="update"]) button:not(:disabled), [data-host]:not([data-host="update"]) input:not(:disabled)'
      ) ??
      stack.querySelector<HTMLElement>(
        'button:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])'
      );
    if (!target) return;
    const cur = document.activeElement;
    if (cur instanceof HTMLElement && !stack.contains(cur)) {
      modalReturnFocusRef.current = cur;
    }
    target.scrollIntoView({ block: "nearest", inline: "nearest" });
    target.focus();
  }, []);

  // Global keyboard shortcuts: ⌘K (Command Palette), ⌘B (Toggle Sidebar), ⌘, (Settings), F6 (HostBar bridge)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "F6") {
        const stack = hostStackRef.current;
        if (stack && stack.contains(document.activeElement)) {
          e.preventDefault();
          const back = modalReturnFocusRef.current;
          if (back && back.isConnected && !back.closest("[inert]")) {
            back.focus();
          } else if (activeModal !== null) {
            const modalEl = document.querySelector<HTMLElement>(
              '[data-modal] button:not(:disabled), [data-modal] input:not(:disabled)'
            );
            modalEl?.focus();
          } else {
            const composer = document.querySelector<HTMLElement>('[data-input="composer"]');
            composer?.focus();
          }
          return;
        }
        if (stack?.querySelector('button:not(:disabled), input:not(:disabled)')) {
          e.preventDefault();
          jumpToHostBar();
          return;
        }
      }
      if (e.key === "Escape") {
        const stack = hostStackRef.current;
        if (stack && stack.contains(document.activeElement)) {
          e.preventDefault();
          const back = modalReturnFocusRef.current;
          if (back && back.isConnected && !back.closest("[inert]")) back.focus();
          return;
        }
      }
      const mod = e.metaKey || e.ctrlKey;
      if (!mod) return;
      const key = e.key.toLowerCase();
      if (key === "k" && !e.shiftKey) {
        e.preventDefault();
        if (activeModal?.kind === "palette") closeModal();
        else openModal({ kind: "palette" });
      } else if (key === "b" && !e.shiftKey) {
        if (activeModal !== null) return; // never leak background shortcuts through open modal
        e.preventDefault();
        setSidebarCollapsed((v) => !v);
      } else if (key === ",") {
        e.preventDefault();
        if (activeModal?.kind === "settings") closeModal();
        else openModal({ kind: "settings", tab: "appearance" });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [activeModal, closeModal, openModal, jumpToHostBar]);

  /** The copy of another Home: projects, sessions, turns and approvals are only over there. */
  const pairedRef = useRef(false);
  const approvalReads = useRef(0);
  const loadApprovals = useCallback(async () => {
    if (pairedRef.current) return;
    const read = ++approvalReads.current;
    try {
      const { approvals: asked } = await window.wovra.v2ListApprovals(true);
      if (read !== approvalReads.current) return;
      setApprovals(asked);
      // P2 #2: Whenever approvals finish loading, pull any referenced team_id not yet loaded in active project!
      const liveProj = activeProjectIdRef.current;
      const scopeEpoch = teamScopeEpochRef.current;
      if (liveProj) {
        const knownIds = new Set(teamsRef.current.map((t) => t.team_id));
        const missingTeamIds = new Set<string>();
        for (const ap of asked) {
          if (ap.project_id === liveProj && ap.team_id && !knownIds.has(ap.team_id)) {
            missingTeamIds.add(ap.team_id);
          }
        }
        for (const tid of missingTeamIds) {
          void window.wovra
            .v2TeamGet(tid)
            .then((d) => {
              if (
                scopeEpoch !== teamScopeEpochRef.current ||
                activeProjectIdRef.current !== liveProj ||
                d.team.project_id !== liveProj
              ) {
                return;
              }
              for (const seen of activeListSeenSetsRef.current) seen.add(d.team.team_id);
              dispatchTeamStore({ type: "TEAM_UPSERT", projectId: liveProj, team: d.team });
            })
            .catch((err) => {
              if (
                scopeEpoch === teamScopeEpochRef.current &&
                activeProjectIdRef.current === liveProj
              ) {
                setTeamsSupplementError(`待审批团队(${tid})补查失败：${describeTeamError(err)}`);
              }
            });
        }
      }
    } catch (err) {
      setStatus(`读取待审批任务失败: ${errorText(err)}`);
    }
  }, []);

  const [lists] = useState(
    () =>
      new WorkspaceLists(
        {
          projects: async () => (await window.wovra.v2ListProjects(false)).projects,
          sessions: async (ids) => (await window.wovra.v2ListSessions(undefined, false, ids)).sessions,
        },
        (view) => {
          setV2Projects(view.projects);
          setV2Sessions(view.sessions);
        },
        (err) => setStatus(`读取项目与对话失败: ${errorText(err)}`)
      )
  );
  const readV2Workspace = useCallback(async (): Promise<V2Session[]> => {
    const [view, presRes] = await Promise.all([
      lists.reload(),
      window.wovra.v2PresenceStatus(),
      loadApprovals(),
    ]);
    setV2Presence(presRes);
    setWorkspaceKnown(true);
    return view.sessions;
  }, [lists, loadApprovals]);

  const loadV2Workspace = useCallback(async (): Promise<void> => {
    if (pairedRef.current) return;
    try {
      await readV2Workspace();
    } catch (err) {
      setStatus(`读取项目与对话失败: ${errorText(err)}`);
    }
  }, [readV2Workspace]);
  loadV2WorkspaceRef.current = loadV2Workspace;

  /** See `openWhenThere`. Choosing another conversation in the meantime voids it as well. */
  const activeNow = useRef(activeSessionId);
  activeNow.current = activeSessionId;
  const openImported = useCallback(
    async (sid: string, projectId: string, restore: boolean, isWanted: () => boolean) => {
      const was = activeNow.current;
      const modalAtStart = activeModalRef.current;
      const modalIdAtStart = modalInstanceIdRef.current;
      const needsOnboardingComplete =
        modalAtStart?.kind === "import" &&
        Boolean(modalAtStart.returnToLanding) &&
        !v2OnboardingRef.current?.completed;

      // P2 #3 (orig P2 #5): Await `v2OnboardingComplete()` and verify `completed === true`,
      // onboarding epoch, and modal ownership before opening an imported session into Workbench.
      if (needsOnboardingComplete) {
        const obEpochBefore = onboardingEpochRef.current;
        try {
          const done = await window.wovra.v2OnboardingComplete();
          if (!isWanted() || modalInstanceIdRef.current !== modalIdAtStart) return "not_wanted";
          if (onboardingEpochRef.current !== obEpochBefore) {
            await loadOnboardingAndHomeRef.current();
            if (!isWanted() || modalInstanceIdRef.current !== modalIdAtStart) return "not_wanted";
            if (!v2OnboardingRef.current?.completed) {
              return {
                reason: "failed" as const,
                message: "初始引导状态已变更，请返回引导页确认 Home 状态并重试",
              };
            }
          } else {
            commitOnboardingRef.current(done);
            if (!done.completed) {
              return {
                reason: "failed" as const,
                message: "初始引导尚未完成（请先确认 Home 模式可用），无法直接进入工作台",
              };
            }
          }
        } catch (err) {
          if (!isWanted() || modalInstanceIdRef.current !== modalIdAtStart) return "not_wanted";
          return {
            reason: "failed" as const,
            message: `完成初始引导失败，请返回引导页重试：${errorText(err)}`,
          };
        }
      }

      return openWhenThere(
        {
          look: async () => {
            const [{ projects }, { sessions }] = await Promise.all([
              window.wovra.v2ListProjects(true),
              window.wovra.v2ListSessions(undefined, true, [sid]),
            ]);
            const project = projects.find((p) => p.project_id === projectId);
            return openable(sessions[0], project, { sessionId: sid, projectId });
          },
          restoreProject: () => window.wovra.v2UpdateProject({ project_id: projectId, archived: false }),
          restoreSession: () => window.wovra.v2UpdateSession({ session_id: sid, archived: false }),
          isListed: async () =>
            (await lists.reload()).sessions.some((s) => s.session_id === sid && s.project_id === projectId),
          show: () => {
            if (modalInstanceIdRef.current !== modalIdAtStart) return;
            closeModal();
            setActiveSessionId(sid);
          },
        },
        restore,
        () =>
          isWanted() &&
          activeNow.current === was &&
          modalInstanceIdRef.current === modalIdAtStart
      );
    },
    [lists, closeModal]
  );

  const recordsRef = useRef(records);
  recordsRef.current = records;
  const recordReads = useRef(new Map<string, number>());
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

  const draftReads = useRef(new Map<string, Promise<string | null>>());
  const loadDraft = useCallback(
    (sid: string): Promise<string | null> => {
      let read = draftReads.current.get(sid);
      if (!read) {
        read = (async () => {
          const saved = await window.wovra.draft(sid);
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

  const onboardingEpochRef = useRef(0);
  const homeEpochRef = useRef(0);

  const getOnboardingEpoch = useCallback(() => onboardingEpochRef.current, []);

  const commitOnboarding = useCallback((next: V2OnboardingStatus) => {
    onboardingEpochRef.current += 1;
    v2OnboardingRef.current = next;
    setV2Onboarding(next);
  }, []);
  commitOnboardingRef.current = commitOnboarding;

  const mergeOnboardingProbes = useCallback(
    (probed: V2OnboardingStatus, expectedEpoch: number) => {
      if (onboardingEpochRef.current !== expectedEpoch) return;
      setV2Onboarding((cur) => mergeOnboardingProbesOnly(cur, probed));
    },
    []
  );

  const commitHomeStatus = useCallback((next: V2HomeStatus) => {
    homeEpochRef.current += 1;
    setV2HomeStatus(next);
    setV2HomeStatusError(null);
  }, []);

  /** Unified epoch-checked Home status reader so late refreshes NEVER overwrite newer writes. */
  const refreshHomeStatus = useCallback(async (): Promise<V2HomeStatus | null> => {
    const homeRead = ++homeEpochRef.current;
    try {
      const next = await window.wovra.v2HomeStatus();
      if (homeRead !== homeEpochRef.current) return null;
      setV2HomeStatus(next);
      setV2HomeStatusError(null);
      return next;
    } catch (err) {
      if (homeRead === homeEpochRef.current) {
        setV2HomeStatusError(errorText(err));
      }
      throw err;
    }
  }, []);

  const loadOnboardingAndHome = useCallback(async () => {
    const obRead = ++onboardingEpochRef.current;
    const homeRead = ++homeEpochRef.current;
    const [obOutcome, homeOutcome] = await Promise.allSettled([
      window.wovra.v2OnboardingStatus({ include_probes: false }),
      window.wovra.v2HomeStatus(),
    ]);
    if (obRead === onboardingEpochRef.current && obOutcome.status === "fulfilled") {
      v2OnboardingRef.current = obOutcome.value;
      setV2Onboarding(obOutcome.value);
    }
    if (homeRead === homeEpochRef.current) {
      if (homeOutcome.status === "fulfilled") {
        setV2HomeStatus(homeOutcome.value);
        setV2HomeStatusError(null);
      } else {
        setV2HomeStatusError(errorText(homeOutcome.reason));
      }
    }
  }, []);
  loadOnboardingAndHomeRef.current = loadOnboardingAndHome;
  const mergeProviders = useCallback((changed: V2ProviderStatus[]) => {
    catalogReads.current++;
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
        setSelectedGraphId((prev) => prev ?? ov.graphs[0]?.id ?? ov.pending_graphs[0]?.id ?? null);
        return ov;
      })
      .finally(() => {
        overviewInFlight.current = null;
      });
    return overviewInFlight.current;
  }, []);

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

  const reloadAll = useCallback(() => {
    void loadV2Workspace();
    void loadV2ProvidersAndCatalog();
    void loadOnboardingAndHome();
    void loadRecords(activeSessionRef.current);
    void refreshTail().catch(() => undefined);
    void pollOverview().catch(() => undefined);
    void refreshProjectGit(
      activeGitScopeRef.current.projectId,
      activeGitScopeRef.current.worktreeDir,
      activeGitScopeRef.current.sessionId
    );
    void loadTeamsForProject(activeProjectIdRef.current);
    void loadTeamTemplates(activeProjectIdRef.current);
    if (selectedTeamIdRef.current) void loadTeamDetail(selectedTeamIdRef.current);
    if (selectedWorkerIdRef.current) void loadWorkerMessages(selectedWorkerIdRef.current, "initial");
  }, [
    loadV2Workspace,
    loadV2ProvidersAndCatalog,
    loadOnboardingAndHome,
    loadRecords,
    refreshTail,
    pollOverview,
    refreshProjectGit,
    loadTeamsForProject,
    loadTeamTemplates,
    loadTeamDetail,
    loadWorkerMessages,
  ]);

  const [streamLost, setStreamLost] = useState(false);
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
          if (pairedRef.current) break;
          // One that an import has made: its conversations are told of apart.
          if (ev.payload.imported === true) void lists.reloadProjects();
          else void loadV2Workspace();
          break;
        case "session.changed": {
          if (pairedRef.current) break;
          const ids = sessionsOf(ev.payload);
          if (ids) void lists.changed(ids);
          else void loadV2Workspace();
          break;
        }
        case "session.runtime_switched":
          void loadV2Workspace();
          void loadRecords(String(ev.payload.session_id ?? active));
          break;
        case "approval.changed":
          void loadApprovals();
          if (activeProjectIdRef.current && !pairedRef.current) {
            void loadTeamsForProject(activeProjectIdRef.current);
            if (selectedTeamIdRef.current) void loadTeamDetail(selectedTeamIdRef.current);
          }
          break;
        case "team.updated": {
          if (pairedRef.current) break;
          const team = ev.payload?.team as V2TeamRun | undefined;
          if (!team || typeof team.team_id !== "string") break;
          const liveProj = activeProjectIdRef.current;
          if (liveProj && team.project_id === liveProj) {
            for (const seen of activeListSeenSetsRef.current) seen.add(team.team_id);
            dispatchTeamStore({ type: "TEAM_UPSERT", projectId: liveProj, team });
            // Invalidate reviewed diff if proposal tuple changed or left `awaiting_integration`
            const curRev = teamReviewedDiffRef.current;
            if (curRev && curRev.teamId === team.team_id) {
              const prop = team.integration_proposal;
              if (
                team.status !== "awaiting_integration" ||
                !prop ||
                !prop.diff_object_sha256 ||
                prop.candidate_sha !== curRev.candidateSha ||
                prop.expected_target_sha !== curRev.expectedTargetSha ||
                prop.test_digest !== curRev.testDigest ||
                prop.policy_version !== curRev.policyVersion ||
                prop.diff_object_sha256.toLowerCase() !== curRev.diffObjectSha256.toLowerCase()
              ) {
                setTeamReviewedDiff(null);
              }
            }
            if (team.status === "awaiting_approval") void loadApprovals();
            if (team.status === "completed") {
              void refreshProjectGit(
                activeGitScopeRef.current.projectId,
                activeGitScopeRef.current.worktreeDir,
                activeGitScopeRef.current.sessionId
              );
            }
            if (team.team_id === selectedTeamIdRef.current) {
              void loadTeamDetail(team.team_id);
            }
          }
          break;
        }
        case "team.worker.updated":
        case "team.worker_updated": {
          if (pairedRef.current) break;
          const worker = ev.payload?.worker as V2TeamWorker | undefined;
          if (!worker || typeof worker.worker_id !== "string") break;
          const liveProj = activeProjectIdRef.current;
          if (!liveProj) break;
          const payloadProjId =
            typeof ev.payload?.project_id === "string" ? ev.payload.project_id : null;
          markWorkerSeenInFlight(worker.team_id, worker.worker_id);
          dispatchTeamStore({
            type: "WORKER_PUSH",
            projectId: liveProj,
            worker,
            payloadProjectId: payloadProjId,
          });
          // P2 #1: When the selected worker advances and has unconsumed steer messages, incrementally
          // re-sync from the unconsumed steer cursor so `已消费` flips accurately!
          if (
            worker.worker_id === selectedWorkerIdRef.current &&
            workerMessagesStateRef.current.workerId === worker.worker_id &&
            workerMessagesStateRef.current.messages.some(
              (m) => m.direction === "user_steer" && !m.consumed
            )
          ) {
            void loadWorkerMessages(worker.worker_id, "incremental");
          }
          break;
        }
        case "team.worker.message":
        case "team.worker_message": {
          if (pairedRef.current) break;
          const msg = ev.payload?.message as V2TeamWorkerMessage | undefined;
          if (!msg || typeof msg.id !== "number" || typeof msg.worker_id !== "string") break;
          const payloadProjId =
            typeof ev.payload?.project_id === "string" ? ev.payload.project_id : null;
          if (
            !isWorkerEventForActiveProject({
              activeProjectId: activeProjectIdRef.current,
              teams: teamsRef.current,
              workerTeamId: msg.team_id,
              payloadProjectId: payloadProjId,
            })
          ) {
            break;
          }
          if (
            msg.worker_id === selectedWorkerIdRef.current &&
            msg.team_id === selectedTeamIdRef.current
          ) {
            setWorkerMessagesState((prev) => applyWorkerMessageLivePush(prev, msg));
          }
          break;
        }
        case "session.turn_changed":
          void loadRecords(String(ev.payload.session_id ?? active));
          if (ev.payload.session_id === active) {
            void refreshTail().catch(() => undefined);
            void refreshProjectGit(
              activeGitScopeRef.current.projectId,
              activeGitScopeRef.current.worktreeDir,
              activeGitScopeRef.current.sessionId
            );
          }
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
        case "onboarding.changed":
        case "home.relay_changed":
        case "home.remote_link":
          void loadOnboardingAndHome();
          break;
        case "home.devices_changed": {
          const payload = ev.payload as unknown as V2HomeRevokeDeviceResult | null;
          const report =
            payload && typeof payload.device_id === "string" && typeof payload.home === "string"
              ? payload
              : null;
          setLastDeviceEvent((prev) => ({ seq: prev.seq + 1, report }));
          void loadOnboardingAndHome();
          break;
        }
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
    lists,
    loadOnboardingAndHome,
    loadTeamsForProject,
    loadTeamDetail,
    loadWorkerMessages,
    markWorkerSeenInFlight,
    refreshProjectGit,
  ]);

  // Reset & load Teams/Templates whenever the active project changes (zero cross-project bleed!)
  useEffect(() => {
    if (!connected) return;
    teamScopeEpochRef.current += 1;
    teamsListGenRef.current += 1;
    teamDetailGenRef.current += 1;
    workerMsgsGenRef.current += 1;
    templatesGenRef.current += 1;
    planParseGenRef.current += 1;
    lastAutoSelectedSessionRef.current = null;
    activeDetailSeenSetsRef.current.clear();
    activeWorkerCmdSeenSetsRef.current.clear();
    dispatchTeamStore({
      type: "RESET_PROJECT",
      projectId: !pairedRemote ? activeProjectId : null,
    });
    setTeamsError(null);
    setTeamsSupplementError(null);
    setLoadingMoreTeams(false);
    setWorkerMessagesState(initialWorkerMessagesStreamState(null));
    setTeamTemplates([]);
    setSelectedTemplateId(null);
    setTeamPlanPreview(null);
    setTeamPlanError(null);
    setTeamError(null);
    setTeamIntegrationError(null);
    setTeamReviewedDiff(null);
    setMountedCm6Proof(null);
    if (!pairedRemote && activeProjectId) {
      void loadTeamsForProject(activeProjectId);
      void loadTeamTemplates(activeProjectId);
    }
  }, [connected, pairedRemote, activeProjectId, loadTeamsForProject, loadTeamTemplates]);

  // P1 #7 & P2 #2: On genuine session switches, auto-focus that session's team AND supplement
  // that session's teams when the project list was truncated (>200 teams)!
  useEffect(() => {
    if (!activeSessionId) return;
    const sessionChanged = lastAutoSelectedSessionRef.current !== activeSessionId;
    if (sessionChanged) {
      setTeamReviewedDiff(null);
      setMountedCm6Proof(null);
      if (connected && !pairedRemote && activeProjectId && teamsTruncated) {
        void supplementTeamsForSession(activeProjectId, activeSessionId);
      }
    }
    if (teams.length === 0) return;
    lastAutoSelectedSessionRef.current = activeSessionId;
    dispatchTeamStore({
      type: "SESSION_CHANGED",
      activeSessionId,
      sessionChanged,
    });
  }, [
    activeSessionId,
    teams.length,
    connected,
    pairedRemote,
    activeProjectId,
    teamsTruncated,
    supplementTeamsForSession,
  ]);

  // P1 #7: Load selected Team detail WITHOUT wiping an atomically requested `selectedWorkerId`!
  useEffect(() => {
    setTeamReviewedDiff((prev) => (prev && prev.teamId === selectedTeamId ? prev : null));
    if (!connected || pairedRemote || !selectedTeamId) {
      setWorkerMessagesState(initialWorkerMessagesStreamState(null));
      return;
    }
    void loadTeamDetail(selectedTeamId);
  }, [connected, pairedRemote, selectedTeamId, loadTeamDetail]);

  // Load selected Worker messages with strict worker ownership & paginated `after_id` sync
  useEffect(() => {
    workerMsgsGenRef.current += 1;
    setWorkerMessagesState(initialWorkerMessagesStreamState(selectedWorkerId));
    if (!connected || pairedRemote || !selectedWorkerId) {
      setLoadingWorkerMessages(false);
      return;
    }
    void loadWorkerMessages(selectedWorkerId, "initial");
  }, [connected, pairedRemote, selectedWorkerId, loadWorkerMessages]);

  // Stable primitive fingerprint of provider auth + alias bindings so background quota/catalog
  // refreshes with identical auth/aliases never re-trigger `v2.team.plan.parse` in a loop!
  const teamPlanEnvKey = useMemo(
    () =>
      JSON.stringify([
        v2Providers.map((p) => `${p.provider}:${p.installed}:${p.authenticated}:${p.login_state}`),
        (v2Catalog?.aliases ?? []).map((a) => `${a.alias}=${a.harness}/${a.model_id}/${a.effort ?? ""}`),
      ]),
    [v2Providers, v2Catalog?.aliases]
  );

  // Debounced NL plan preflight (`v2.team.plan.parse`) when Composer is in Team mode
  const activeWorkModeForEffect: WorkMode = workModes[activeSessionId] ?? "auto_code";
  useEffect(() => {
    if (
      !connected ||
      pairedRemote ||
      activeWorkModeForEffect !== "team" ||
      !activeProjectId
    ) {
      planParseGenRef.current += 1;
      setTeamPlanPreview(null);
      setTeamPlanError(null);
      setTeamPlanLoading(false);
      return;
    }
    const goal = teamPlanDraft.trim();
    if (!goal) {
      planParseGenRef.current += 1;
      setTeamPlanPreview(null);
      setTeamPlanError(null);
      setTeamPlanLoading(false);
      return;
    }
    const gen = ++planParseGenRef.current;
    const scope = `${activeProjectId}:${activeSessionId}:${selectedTemplateId ?? ""}`;
    setTeamPlanLoading(true);
    setTeamPlanError(null);
    const timer = window.setTimeout(() => {
      void window.wovra
        .v2TeamPlanParse({
          project_id: activeProjectId,
          goal,
          ...(selectedTemplateId ? { template_id: selectedTemplateId } : {}),
        })
        .then((plan) => {
          if (
            !isScopedResponseFresh({
              expectedScope: scope,
              liveScope: `${activeProjectIdRef.current ?? ""}:${activeSessionRef.current}:${selectedTemplateId ?? ""}`,
              requestGen: gen,
              latestGen: planParseGenRef.current,
            })
          ) {
            return;
          }
          setTeamPlanPreview(plan);
          setTeamPlanError(null);
        })
        .catch((err) => {
          if (gen !== planParseGenRef.current) return;
          setTeamPlanPreview(null);
          setTeamPlanError(describeTeamError(err));
        })
        .finally(() => {
          if (gen === planParseGenRef.current) setTeamPlanLoading(false);
        });
    }, 220);
    return () => window.clearTimeout(timer);
  }, [
    connected,
    pairedRemote,
    activeWorkModeForEffect,
    activeProjectId,
    activeSessionId,
    selectedTemplateId,
    teamPlanDraft,
    teamPlanEnvKey,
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
        void loadOnboardingAndHome();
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
  }, [
    loadDraft,
    loadTimeline,
    pollOverview,
    pollFleet,
    readV2Workspace,
    loadV2ProvidersAndCatalog,
    loadOnboardingAndHome,
    ptys,
  ]);

  // Phase 4: Auto-show 3-step Landing on genuine fresh install (even with seeded `proj-default`),
  // while never auto-blocking upgraded pre-Phase-4 users (`installKind === "migrated_existing"`).
  useEffect(() => {
    if (landingAutoCheckedRef.current || !workspaceKnown || !v2Onboarding || !ping) return;
    landingAutoCheckedRef.current = true;
    if (
      shouldAutoShowLanding({
        onboarding: v2Onboarding,
        projects: v2Projects,
        sessions: v2Sessions,
        overview,
        pairedRemote,
        installKind: ping.installKind,
      })
    ) {
      openModal({ kind: "landing", canDismiss: false });
    }
  }, [workspaceKnown, v2Onboarding, v2Projects, v2Sessions, overview, pairedRemote, ping, openModal]);

  useEffect(() => {
    if (!ping || activeSessionId === NO_SESSION) return;
    const sid = activeSessionId;
    window.localStorage.setItem(lastSessionKey(ping), sid);
    setRenamingSession(false);
    let left = false;
    let timer = 0;
    const open = async () => {
      try {
        await Promise.all([loadTimeline(), loadDraft(sid), loadRecords(sid)]);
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

  useEffect(() => {
    if (!connected || pairedRemote || !workspaceKnown) return;
    const next = pickSession(v2Sessions, activeSessionId);
    if (next !== activeSessionId) setActiveSessionId(next);
  }, [connected, pairedRemote, workspaceKnown, v2Sessions, activeSessionId]);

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
      await loadDraft(sid);
      const earlier = activeDraft.pending;
      const isRetry = earlier?.text === activeDraft.getText() && earlier.followUp === followUpTask;
      if (earlier && !isRetry) {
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

  const commitRenameSession = async () => {
    const title = renameText.trim();
    setRenamingSession(false);
    if (!activeSessionMeta || !title || title === activeSessionMeta.title) return;
    try {
      await window.wovra.v2UpdateSession({
        session_id: activeSessionMeta.session_id,
        title,
        expected_version: activeSessionMeta.version,
      });
      await loadV2Workspace();
      setStatus(`已重命名对话为「${title}」`);
    } catch (err) {
      setStatus(`重命名失败: ${refusalText(errorText(err))}`);
    }
  };

  const toggleProjectSensitivity = async (project: V2Project) => {
    const next = project.sensitivity === "standard" ? "high_sensitivity" : "standard";
    try {
      const { cancelled_messages: ended } = await window.wovra.v2UpdateProject({
        project_id: project.project_id,
        sensitivity: next,
        ...(next === "standard" ? { subscription_mode: "smooth_attended" } : {}),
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

  const switchSessionRuntime = async (next: RuntimeChoice): Promise<boolean> => {
    const sid = activeSessionId;
    if (sendLock.current.has(sid) || switchLock.current.has(sid)) return false;
    switchLock.current.add(sid);
    setSwitchingIn((prev) => ({ ...prev, [sid]: true }));
    setRuntimeErrors((prev) => ({ ...prev, [sid]: null }));
    const projectBefore = activeProjectMeta;
    const sessionBefore = activeSessionMeta;
    try {
      const res = await window.wovra.v2SwitchRuntime({ session_id: sid, ...next });
      await Promise.all([loadV2Workspace(), loadRecords(sid)]);
      setStatus(res.switch.summary);
      return true;
    } catch (err) {
      const why = `没有切换，仍使用原来的设置：${refusalText(errorText(err))}`;
      const bound = bindRuntimeError(why, projectBefore, sessionBefore);
      setRuntimeErrors((prev) => ({ ...prev, [sid]: bound }));
      // P2 #16: Scope status-strip runtime refusal to `(sessionId, policyVersion, runtimeVersion)`.
      if (activeSessionRef.current === sid) {
        setStatusNotice({
          text: why,
          sessionId: sid,
          policyVersion: bound.policyVersion,
          runtimeVersion: bound.runtimeVersion,
        });
      }
      await Promise.all([loadV2Workspace(), loadV2ProvidersAndCatalog()]);
      return false;
    } finally {
      switchLock.current.delete(sid);
      setSwitchingIn((prev) => ({ ...prev, [sid]: false }));
    }
  };

  const switchByAlias = (alias: V2ModelAlias) => {
    void switchSessionRuntime({
      alias: alias.alias,
      harness: alias.harness,
      model: alias.model_id,
      ...(alias.effort ? { effort: alias.effort } : {}),
    });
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
    if (!problem) {
      setLayout(overview.layout);
      if (overview.layout.preset_id === "code-review") {
        setDrawerTab("diff");
        setDrawerOpen(true);
      }
    }
  }, [overview]);

  const isCustomLayoutTree = !pairedRemote && !layoutError && layout.root.id !== "root";
  const layoutRef = useRef(layout);
  layoutRef.current = layout;
  const isCustomLayoutTreeRef = useRef(isCustomLayoutTree);
  isCustomLayoutTreeRef.current = isCustomLayoutTree;

  const saveLayout = (next: LayoutConfig, done?: string) => {
    setLayout(next);
    window.wovra.m1SetLayout(next).then(
      () => done && setStatus(done),
      (err: unknown) => setStatus(`布局未保存: ${errorText(err)}`)
    );
  };
  const adjustLayout = (next: LayoutConfig) => (layoutError ? setLayout(next) : saveLayout(next));
  const chooseLayout = (preset: LayoutConfig) => {
    const next = presetToLayout(preset);
    const problem = layoutProblem(next);
    if (problem) {
      setStatus(`布局「${preset.name}」无效，未应用：${problem}`);
      return;
    }
    setLayoutError(null);
    // Sync 3-pane workbench drawer/sidebar with the chosen layout preset.
    setSidebarCollapsed(!next.show_left);
    if (next.preset_id === "code-review" || next.active_center_tab === "diff") {
      setDrawerTab("diff");
      setDrawerOpen(true);
    } else if (next.show_terminal) {
      setDrawerTab("terminal");
      setDrawerOpen(true);
    } else if (next.show_right && next.preset_id !== "buddy-chat" && next.preset_id !== "default") {
      setDrawerTab("workers");
      setDrawerOpen(true);
    } else {
      setDrawerOpen(false);
    }
    saveLayout(next, `已切换并保存布局：${next.name}`);
  };
  const showPanel = (type: PanelType, tabId?: string) => {
    if (isCustomLayoutTree) {
      adjustLayout(activatePanel(layout, type, tabId));
      return;
    }
    if (type === "diff" || type === "workers" || type === "terminal" || type === "plugin") {
      openDrawerTo(type);
    } else if (type === "memory") {
      openSettingsTo("memory");
    } else if (type === "buddies") {
      setSidebarCollapsed(false);
    }
  };

  // ------------------------------------------------------------ theme & motion

  const theme = overview?.theme;
  const themeError = useMemo(() => (theme ? themeProblem(theme) : null), [theme]);
  const [localReduceMotion, setLocalReduceMotion] = useState<boolean | null>(null);
  const effectiveTheme = useMemo(() => {
    const base = theme && !themeError ? theme : null;
    if (!base) return null;
    return localReduceMotion === null ? base : { ...base, reduce_motion: localReduceMotion };
  }, [theme, themeError, localReduceMotion]);
  const reduceMotion = useReducedMotion(effectiveTheme?.reduce_motion ?? localReduceMotion ?? false);
  const style = useMemo(
    () => themeStyle(effectiveTheme, reduceMotion),
    [effectiveTheme, reduceMotion]
  );

  const switchTheme = async (next: ThemeConfig) => {
    setLocalReduceMotion(null);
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

  const toggleReduceMotion = (next: boolean) => {
    setLocalReduceMotion(next);
    if (theme && !themeError) {
      void window.wovra
        .m1SetTheme(JSON.stringify({ ...theme, reduce_motion: next }))
        .then(() => refresh(), () => undefined);
    }
    setStatus(next ? "已开启减少动效（0ms 位移）" : "已恢复统一动效");
  };

  // ------------------------------------------------------------ task graphs

  const olderGraphs = usePages("graphs", listGraphs, setStatus);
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

  const [fullDiff, setFullDiff] = useState<{ candidateId: string; complete: boolean } | null>(null);
  const diffGenRef = useRef(0);

  const openDiff = (source: DiffSource, origin: "explicit" | "sample" = "explicit") => {
    setTeamReviewedDiff(null);
    setMountedCm6Proof(null);
    const generation = ++diffGenRef.current;
    setDiffState((prev) => {
      const next = setExplicitDiffState(
        prev,
        source,
        activeProjectId,
        generation,
        origin,
        activeWorktreeDir
      );
      diffStateRef.current = next;
      return next;
    });
    showPanel("diff");
  };

  const loadSampleDiff = useCallback(async () => {
    setTeamReviewedDiff(null);
    setMountedCm6Proof(null);
    const projId = activeProjectId;
    const worktreeDir = activeWorktreeDir;
    const generation = ++diffGenRef.current;
    setDiffState((prev) => {
      const next = beginDiffRequestState(prev, projId, generation, worktreeDir);
      diffStateRef.current = next;
      return next;
    });
    showPanel("diff");
    try {
      const s = await window.wovra.m1SampleLargeDiff(4000);
      if (generation !== diffGenRef.current) return;
      setDiffState((prev) =>
        resolveExplicitDiffState(prev, {
          projectId: projId,
          worktreeDir,
          generation,
          origin: "sample",
          source: {
            ...EMPTY_DIFF,
            title: "长 Diff 样本",
            text: s.diff,
            totalBytes: s.bytes,
          },
        })
      );
    } catch (err) {
      if (generation !== diffGenRef.current) return;
      setDiffState((prev) => cancelWorkspaceDiffState(prev, ++diffGenRef.current));
      setStatus(`加载样本失败: ${errorText(err)}`);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeProjectId, activeWorktreeDir]);

  const loadWorkspaceDiff = useCallback(
    async (force = false) => {
      if (pairedRef.current || !activeProjectId) return;
      const cur = diffStateRef.current;
      if (!force && (cur.origin === "explicit" || cur.origin === "sample")) return;
      setTeamReviewedDiff(null);
      setMountedCm6Proof(null);

      const projId = activeProjectId;
      const worktreeDir = activeGitScopeRef.current.worktreeDir;
      const sessId = activeGitScopeRef.current.sessionId;
      const projName = activeProjectMeta?.name ?? "当前项目";
      const generation = ++diffGenRef.current;
      // P1 #5: Independent monotonic sequence number for atomic `(git, files)` update so a slower
      // earlier `refreshProjectGit` can never revert newer branch or resurrect deleted files.
      const gitSeq = ++gitGenRef.current;

      setDiffState((prev) => {
        const next = beginWorkspaceDiffState(prev, projId, generation, worktreeDir);
        diffStateRef.current = next;
        return next;
      });

      // P1 #1: Structured before-snapshot via `v2.project.git_status` (zero blocked `git rev-parse HEAD`!).
      let beforeStatusError: string | null = null;
      const beforeRes = await window.wovra
        .v2ProjectGitStatus(projId, sessId)
        .catch((err: unknown) => {
          beforeStatusError = errorText(err);
          return null;
        });
      if (generation !== diffGenRef.current) return;
      // Round 6 P2 #3: Require non-empty matching `work_dir` on `beforeRes` when succeeded.
      const beforeDirCheck = verifyV2ResponseWorkDir(beforeRes, worktreeDir);
      if (!beforeDirCheck.ok) {
        setDiffState((prev) => {
          const next = cancelWorkspaceDiffState(prev, ++diffGenRef.current);
          diffStateRef.current = next;
          return next;
        });
        resyncOnWorkDirMismatch(`${projId}:${worktreeDir ?? ""}->${beforeDirCheck.returned}`);
        return;
      }

      const [unstaged, staged, findRes] = await Promise.all([
        window.wovra
          .m1ExecTerminal("git diff", projId, sessId)
          .catch((err: unknown) => ({ error: errorText(err) })),
        window.wovra
          .m1ExecTerminal("git diff --staged", projId, sessId)
          .catch((err: unknown) => ({ error: errorText(err) })),
        window.wovra
          .m1ExecTerminal("find . -type f -maxdepth 4", projId, sessId)
          .catch(() => null),
      ]);
      if (generation !== diffGenRef.current) return;

      // Round 6 P2 #3: Require non-empty matching `work_dir` on unstaged diff, staged diff, and `find`.
      const execChecks = [
        !("error" in unstaged) ? verifyV2ResponseWorkDir(unstaged, worktreeDir) : { ok: true as const },
        !("error" in staged) ? verifyV2ResponseWorkDir(staged, worktreeDir) : { ok: true as const },
        verifyV2ResponseWorkDir(findRes, worktreeDir),
      ];
      const execFailed = execChecks.find((c) => !c.ok);
      if (execFailed && !execFailed.ok) {
        setDiffState((prev) => {
          const next = cancelWorkspaceDiffState(prev, ++diffGenRef.current);
          diffStateRef.current = next;
          return next;
        });
        resyncOnWorkDirMismatch(`${projId}:diff:${worktreeDir ?? ""}->${execFailed.returned}`);
        return;
      }

      // P1 #1: Structured after-snapshot verifies both HEAD & `status_digest` (in-place staging/edits).
      let afterStatusError: string | null = null;
      const afterRes = await window.wovra
        .v2ProjectGitStatus(projId, sessId)
        .catch((err: unknown) => {
          afterStatusError = errorText(err);
          return null;
        });
      if (generation !== diffGenRef.current) return;
      const afterDirCheck = verifyV2ResponseWorkDir(afterRes, worktreeDir);
      const crossDirMismatch =
        beforeRes && afterRes && !matchesExpectedWorkDir(afterRes.work_dir, beforeRes.work_dir);
      if (!afterDirCheck.ok || crossDirMismatch) {
        setDiffState((prev) => {
          const next = cancelWorkspaceDiffState(prev, ++diffGenRef.current);
          diffStateRef.current = next;
          return next;
        });
        resyncOnWorkDirMismatch(
          `${projId}:${worktreeDir ?? ""}->${!afterDirCheck.ok ? afterDirCheck.returned : (afterRes?.work_dir ?? "<missing>")}`
        );
        return;
      }

      setGitState((prev) =>
        resolveProjectGitRefresh(prev, {
          projectId: projId,
          worktreeDir,
          seq: gitSeq,
          git: afterRes?.git ?? null,
          findStdout: findRes && findRes.exit_code === 0 ? findRes.stdout : null,
          statusError: afterStatusError,
        })
      );

      setDiffState((prev) =>
        resolveWorkspaceDiffState(prev, {
          projectId: projId,
          worktreeDir,
          generation,
          projectName: projName,
          unstaged,
          staged,
          beforeStatus: beforeRes?.git ?? null,
          beforeStatusError,
          afterStatus: afterRes?.git ?? null,
          afterStatusError,
        })
      );
    },
    [activeProjectId, activeProjectMeta?.name, resyncOnWorkDirMismatch]
  );

  // P1 #1 / #3 / #4: Single coordinated project & worktree switch + drawer lifecycle effect.
  // Switching project OR worktree ALWAYS clears old Diff (including target explicit diffs) BEFORE auto-loading!
  const prevDiffScopeRef = useRef<{ projectId: string | null; worktreeDir: string | null }>({
    projectId: activeProjectId,
    worktreeDir: activeWorktreeDir,
  });
  useEffect(() => {
    const scopeChanged =
      prevDiffScopeRef.current.projectId !== activeProjectId ||
      prevDiffScopeRef.current.worktreeDir !== activeWorktreeDir;
    prevDiffScopeRef.current = { projectId: activeProjectId, worktreeDir: activeWorktreeDir };

    if (scopeChanged) {
      const nextGen = ++diffGenRef.current;
      const reset = switchDiffProjectState(
        diffStateRef.current,
        activeProjectId,
        nextGen,
        activeWorktreeDir
      );
      diffStateRef.current = reset;
      setDiffState(reset);
      setFullDiff(null);
    }

    if (!drawerOpen || drawerTab !== "diff" || pairedRemote) {
      const nextGen = ++diffGenRef.current;
      const cancelled = cancelWorkspaceDiffState(diffStateRef.current, nextGen);
      diffStateRef.current = cancelled;
      setDiffState(cancelled);
      return;
    }
    if (!activeProjectId) return;
    if (diffStateRef.current.origin === "explicit" || diffStateRef.current.origin === "sample") {
      return;
    }
    void loadWorkspaceDiff(false);
  }, [drawerOpen, drawerTab, activeProjectId, activeWorktreeDir, pairedRemote, loadWorkspaceDiff]);

  const loadFullDiff = async (source: DiffSource) => {
    const { target } = source;
    if (!target) return;
    setTeamReviewedDiff(null);
    setMountedCm6Proof(null);
    // P1 #3: Bind full candidate load strictly to the originating `(projectId, worktreeDir)`.
    const originProjectId = diffStateRef.current.projectId ?? activeProjectId;
    const originWorktreeDir = diffStateRef.current.worktreeDir ?? activeWorktreeDir;
    const generation = ++diffGenRef.current;
    const superseded = () => generation !== diffGenRef.current;
    setDiffState((prev) => {
      const next = beginDiffRequestState(prev, originProjectId, generation, originWorktreeDir);
      diffStateRef.current = next;
      return next;
    });
    try {
      const whole = await readWholeDiff(target, superseded);
      if (superseded()) return;
      if (!whole) {
        setDiffState((prev) =>
          resolveExplicitDiffState(prev, {
            projectId: originProjectId,
            worktreeDir: originWorktreeDir,
            generation,
            origin: "explicit",
            source: { ...source, text: "", totalBytes: 0, state: "not_ready" },
          })
        );
        return;
      }
      const { text, totalBytes, complete } = whole;
      setDiffState((prev) =>
        resolveExplicitDiffState(prev, {
          projectId: originProjectId,
          worktreeDir: originWorktreeDir,
          generation,
          origin: "explicit",
          source: { ...source, text, totalBytes, state: complete ? "complete" : "incomplete" },
        })
      );
      if ("candidateId" in target) setFullDiff({ candidateId: target.candidateId, complete });
    } catch (err) {
      if (!superseded()) {
        setDiffState((prev) => cancelWorkspaceDiffState(prev, ++diffGenRef.current));
        setStatus(`加载完整 Diff 失败: ${errorText(err)}`);
      }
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
  const diffSurfaceAvailable = !pairedRemote && (!isCustomLayoutTree || layoutHasPanel(layout, "diff"));
  const diffPanelActiveInUi = isCustomLayoutTree
    ? layoutPanelIsActive(layout, "diff")
    : drawerOpen && drawerTab === "diff";
  const teamDiffVisibleInCm6 =
    diffSurfaceAvailable &&
    diffPanelActiveInUi &&
    !modalOpen &&
    !diffState.loading &&
    !diffOutdated &&
    diffState.origin === "explicit" &&
    diffState.projectId === activeProjectId;
  const diffSurfaceAvailableRef = useRef(diffSurfaceAvailable);
  diffSurfaceAvailableRef.current = diffSurfaceAvailable;
  const teamDiffVisibleRef = useRef(teamDiffVisibleInCm6);
  teamDiffVisibleRef.current = teamDiffVisibleInCm6;

  const terminal = useTerminal(
    activeProjectId,
    activeSessionIdForProject ?? null,
    activeWorktreeDir,
    () => void refresh().catch(() => undefined),
    (returnedDir) =>
      resyncOnWorkDirMismatch(`term:${activeProjectId ?? ""}:${activeWorktreeDir ?? ""}->${returnedDir}`)
  );

  const scrubWal = async () => {
    try {
      const clean = await window.wovra.scrub();
      await timeline.refreshAux();
      setStatus(`Replica WAL 清理: ${clean ? "已截断归零" : "仍有读占用，尚未完成"}`);
    } catch (err) {
      setStatus(`Replica WAL 清理失败: ${errorText(err)}`);
    }
  };

  // ------------------------------------------------------------ rendering helpers

  const openTeamDrawerTo = useCallback(
    (teamId?: string, workerId?: string) => {
      dispatchTeamStore({ type: "OPEN_TEAM_WORKER", teamId, workerId });
      openDrawerTo("team");
    },
    [openDrawerTo]
  );

  const inspectTeamIntegrationDiff = useCallback(
    async (team: V2TeamRun) => {
      const prop = team.integration_proposal;
      if (!prop || pairedRef.current) return;
      const projId = team.project_id;
      const sessId = activeSessionRef.current;
      const scopeEpoch = teamScopeEpochRef.current;
      if (projId !== activeProjectIdRef.current) return;

      // P1 #1: In custom layouts, verify a visible Diff panel actually exists & activate it!
      if (isCustomLayoutTreeRef.current) {
        if (!layoutHasPanel(layoutRef.current, "diff")) {
          setTeamReviewedDiff(null);
          setMountedCm6Proof(null);
          const msg = "当前自定义布局未包含可显示的 Diff 面板，请先切换为含 Diff 面板的布局后再审阅";
          setTeamIntegrationError(msg);
          setStatus(msg);
          return;
        }
        adjustLayout(activatePanel(layoutRef.current, "diff"));
      } else {
        openDrawerTo("diff");
      }

      const generation = ++diffGenRef.current;
      const worktreeDir = activeGitScopeRef.current.worktreeDir;
      // P1 #1: Immediately invalidate any prior review proof & CM6 mount proof before loading.
      setTeamReviewedDiff(null);
      setMountedCm6Proof(null);
      setTeamIntegrationError(null);
      setDiffState((prev) => {
        const next = setExplicitDiffState(
          prev,
          {
            title: `多 Agent 集成候选 ${team.team_id} (${prop.candidate_sha.slice(0, 10)})`,
            text: "",
            state: "preview",
            totalBytes: prop.diff_total_bytes,
          },
          projId,
          generation,
          "explicit",
          worktreeDir
        );
        diffStateRef.current = { ...next, loading: true };
        return diffStateRef.current;
      });
      try {
        const full = await readFullTeamIntegrationDiff(
          {
            teamId: team.team_id,
            candidateSha: prop.candidate_sha,
            expectedTargetSha: prop.expected_target_sha,
            diffObjectSha256: prop.diff_object_sha256 ?? "",
            totalBytes: prop.diff_total_bytes,
          },
          (offset, limit) =>
            window.wovra.v2TeamIntegrationDiff({
              team_id: team.team_id,
              candidate_sha: prop.candidate_sha,
              offset,
              limit,
            }),
          () => generation !== diffGenRef.current || scopeEpoch !== teamScopeEpochRef.current
        );
        if (
          !full ||
          generation !== diffGenRef.current ||
          scopeEpoch !== teamScopeEpochRef.current ||
          activeProjectIdRef.current !== projId ||
          activeSessionRef.current !== sessId
        ) {
          return;
        }
        setDiffState((prev) => {
          const next = setExplicitDiffState(
            prev,
            {
              title: `多 Agent 集成候选 ${team.team_id} (${prop.candidate_sha.slice(0, 10)})`,
              text: full.text,
              state: full.complete ? "complete" : "incomplete",
              totalBytes: full.totalBytes,
            },
            projId,
            generation,
            "explicit",
            worktreeDir
          );
          diffStateRef.current = next;
          return next;
        });
        if (full.complete) {
          setTeamReviewedDiff({
            projectId: projId,
            sessionId: sessId,
            teamId: team.team_id,
            candidateSha: prop.candidate_sha,
            expectedTargetSha: prop.expected_target_sha,
            testDigest: prop.test_digest ?? "",
            policyVersion: prop.policy_version,
            diffObjectSha256: full.diffObjectSha256,
            totalBytes: full.totalBytes,
            complete: true,
            displayGen: generation,
          });
          setStatus(
            `已加载并校验完整集成 Diff（${full.totalBytes} B），待 CM6 挂载展示后即可在顶部 HostBar 批准发布`
          );
        } else {
          setTeamReviewedDiff(null);
          setStatus("集成 Diff 未完整加载，禁止批准发布独立候选分支");
        }
      } catch (err) {
        if (generation !== diffGenRef.current || scopeEpoch !== teamScopeEpochRef.current) return;
        setTeamReviewedDiff(null);
        setMountedCm6Proof(null);
        setDiffState((prev) => cancelWorkspaceDiffState(prev, ++diffGenRef.current));
        const msg = describeTeamError(err);
        setTeamIntegrationError(msg);
        setStatus(`加载集成 Diff 失败：${msg}`);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [openDrawerTo]
  );

  const handleCreateTeam = useCallback(
    async (goal: string): Promise<boolean> => {
      if (pairedRef.current || !activeProjectId || teamBusy) return false;
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectId;
      const sessId = activeSessionId;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      setTeamError(null);
      setTeamIntegrationError(null);
      try {
        const res = await window.wovra.v2TeamCreate({
          project_id: projId,
          session_id: sessId !== NO_SESSION ? sessId : undefined,
          goal,
          ...(selectedTemplateId ? { template_id: selectedTemplateId } : {}),
        });
        const sameProject =
          scopeEpoch === teamScopeEpochRef.current &&
          activeProjectIdRef.current === projId &&
          res.team.project_id === projId &&
          !pairedRef.current;
        if (!sameProject) return true;
        for (const seen of activeListSeenSetsRef.current) seen.add(res.team.team_id);
        const sameSession = activeSessionRef.current === sessId;
        dispatchTeamStore({
          type: "TEAM_UPSERT",
          projectId: projId,
          team: res.team,
          workers: res.workers,
          selectTeam: sameSession,
          selectWorkerId: res.workers[0]?.worker_id ?? null,
        });
        if (sameSession) {
          setTeamPlanDraft("");
          setTeamPlanPreview(null);
          openDrawerTo("team");
        }
        setStatus(
          res.preflight_ok
            ? `已启动多 Agent 协同 ${res.team.team_id}`
            : `协同 ${res.team.team_id} 预检待处理（请先登录或指定有效模型）`
        );
        return true;
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId: null, version: null, message: msg });
          setStatus(`启动多 Agent 协同失败：${msg}`);
        }
        return false;
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [
      activeProjectId,
      activeSessionId,
      selectedTemplateId,
      teamBusy,
      beginTeamBusyScope,
      endTeamBusyScope,
      openDrawerTo,
    ]
  );

  const handleResumeTeam = useCallback(
    async (
      teamId: string,
      roleBindings?: Record<string, V2RoleBindingInput>,
      pendingInputAction?: V2PendingInputAction
    ) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;
      const targetVersion = teamsRef.current.find((t) => t.team_id === teamId)?.version ?? null;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      setTeamError((prev) => (prev?.teamId === teamId ? null : prev));
      try {
        const res = await window.wovra.v2TeamResume({
          team_id: teamId,
          ...(roleBindings ? { role_bindings: roleBindings } : {}),
          ...(pendingInputAction ? { pending_input_action: pendingInputAction } : {}),
        });
        if (
          scopeEpoch !== teamScopeEpochRef.current ||
          activeProjectIdRef.current !== projId ||
          res.team.project_id !== projId
        ) {
          return;
        }
        for (const seen of activeListSeenSetsRef.current) seen.add(res.team.team_id);
        dispatchTeamStore({ type: "TEAM_UPSERT", projectId: projId, team: res.team });
        if (selectedTeamIdRef.current === teamId) void loadTeamDetail(teamId);
        setStatus(
          res.preflight_ok
            ? `协同 ${teamId} 已恢复执行`
            : `协同 ${teamId} 仍缺少必要登录或模型绑定`
        );
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId, version: targetVersion, message: msg });
          setStatus(`恢复协同失败：${msg}`);
        }
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail]
  );

  const handleTeamUserDecision = useCallback(
    async (
      teamId: string,
      decision: V2TeamUserDecisionKind,
      featureId?: string,
      note?: string
    ) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;
      const targetVersion = teamsRef.current.find((t) => t.team_id === teamId)?.version ?? null;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      setTeamError((prev) => (prev?.teamId === teamId ? null : prev));
      try {
        const res = await window.wovra.v2TeamUserDecision({
          team_id: teamId,
          decision,
          ...(featureId ? { feature_id: featureId } : {}),
          ...(note ? { note } : {}),
        });
        if (
          scopeEpoch !== teamScopeEpochRef.current ||
          activeProjectIdRef.current !== projId ||
          res.team.project_id !== projId
        ) {
          return;
        }
        for (const seen of activeListSeenSetsRef.current) seen.add(res.team.team_id);
        dispatchTeamStore({ type: "TEAM_UPSERT", projectId: projId, team: res.team });
        if (selectedTeamIdRef.current === teamId) void loadTeamDetail(teamId);
        setStatus(`已提交用户裁决 (${decision})：${teamId}`);
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId, version: targetVersion, message: msg });
          setStatus(`裁决提交失败：${msg}`);
        }
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail]
  );

  const handleApproveTeamIntegration = useCallback(
    async (team: V2TeamRun, _binding: V2TeamApproveIntegrationInput) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;

      // P1 #1: Re-verify full review proof, REAL CM6 mount proof, layout surface, visibility & displayGen at click time!
      const liveTeam = teamsRef.current.find((t) => t.team_id === team.team_id) ?? team;
      const liveProject = v2ProjectsRef.current.find((p) => p.project_id === liveTeam.project_id) ?? null;
      const liveCheck = checkTeamIntegrationApproval({
        team: liveTeam,
        project: liveProject,
        activeProjectId: projId,
        activeSessionId: activeSessionRef.current,
        reviewedDiff: teamReviewedDiffRef.current,
        mountedCm6Proof: mountedCm6ProofRef.current,
        diffSurfaceAvailable: diffSurfaceAvailableRef.current,
        diffVisible: teamDiffVisibleRef.current,
        currentDiffGen: diffStateRef.current.generation,
      });
      if (!liveCheck.ready || !liveCheck.binding) {
        const msg = liveCheck.blockReason ?? "候选审阅状态已失效，请重新点击「查看完整 Diff」在 CM6 中核对后再批准发布";
        setTeamIntegrationError(msg);
        setStatus(`批准发布被拦截：${msg}`);
        return;
      }

      const binding = liveCheck.binding;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      setTeamIntegrationError(null);
      try {
        const res = await window.wovra.v2TeamApproveIntegration(binding);
        if (
          scopeEpoch !== teamScopeEpochRef.current ||
          activeProjectIdRef.current !== projId ||
          res.team.project_id !== projId
        ) {
          return;
        }
        for (const seen of activeListSeenSetsRef.current) seen.add(res.team.team_id);
        dispatchTeamStore({ type: "TEAM_UPSERT", projectId: projId, team: res.team });
        setTeamReviewedDiff(null);
        setMountedCm6Proof(null);
        if (selectedTeamIdRef.current === res.team.team_id) void loadTeamDetail(res.team.team_id);
        void refreshProjectGit(
          activeGitScopeRef.current.projectId,
          activeGitScopeRef.current.worktreeDir,
          activeGitScopeRef.current.sessionId
        );
        setStatus(
          `独立候选分支已发布到 ${res.publish_ref}（目标基线 ${res.target_branch} 与工作树保持不变，SHA ${res.merged_sha.slice(0, 10)}）`
        );
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamIntegrationError(msg);
          setTeamReviewedDiff(null);
          setMountedCm6Proof(null);
          setStatus(`批准发布失败：${msg}`);
          if (selectedTeamIdRef.current === binding.team_id) void loadTeamDetail(binding.team_id);
        }
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail, refreshProjectGit]
  );

  const handleCancelTeam = useCallback(
    async (teamId: string, reason?: string) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;
      const targetVersion = teamsRef.current.find((t) => t.team_id === teamId)?.version ?? null;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      setTeamError((prev) => (prev?.teamId === teamId ? null : prev));
      try {
        const res = await window.wovra.v2TeamCancel(teamId, reason);
        if (
          scopeEpoch !== teamScopeEpochRef.current ||
          activeProjectIdRef.current !== projId ||
          res.team.project_id !== projId
        ) {
          return;
        }
        for (const seen of activeListSeenSetsRef.current) seen.add(res.team.team_id);
        dispatchTeamStore({ type: "TEAM_UPSERT", projectId: projId, team: res.team });
        if (teamReviewedDiffRef.current?.teamId === teamId) {
          setTeamReviewedDiff(null);
          setMountedCm6Proof(null);
        }
        if (selectedTeamIdRef.current === teamId) void loadTeamDetail(teamId);
        setStatus(`已取消多 Agent 协同 ${teamId}`);
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId, version: targetVersion, message: msg });
          setStatus(`取消协同失败：${msg}`);
        }
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail]
  );

  const handleSteerWorker = useCallback(
    async (workerId: string, message: string) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return false;
      const cmdSeen = new Set<string>();
      let cmdBucket = activeWorkerCmdSeenSetsRef.current.get(workerId);
      if (!cmdBucket) {
        cmdBucket = new Set();
        activeWorkerCmdSeenSetsRef.current.set(workerId, cmdBucket);
      }
      cmdBucket.add(cmdSeen);
      try {
        const res = await window.wovra.v2TeamWorkerSteer(workerId, message);
        const curBucket = activeWorkerCmdSeenSetsRef.current.get(workerId);
        if (curBucket) {
          curBucket.delete(cmdSeen);
          if (curBucket.size === 0) activeWorkerCmdSeenSetsRef.current.delete(workerId);
        }
        if (scopeEpoch !== teamScopeEpochRef.current || activeProjectIdRef.current !== projId) {
          return true;
        }
        const sawNewerDuringCmd = cmdSeen.has(res.worker.worker_id);
        if (!sawNewerDuringCmd) {
          markWorkerSeenInFlight(res.worker.team_id, res.worker.worker_id, cmdSeen);
        }
        dispatchTeamStore({
          type: "WORKER_CMD_RESPONSE",
          projectId: projId,
          worker: res.worker,
          seenSinceReqStart: cmdSeen,
        });
        if (sawNewerDuringCmd && selectedTeamIdRef.current === res.worker.team_id) {
          void loadTeamDetail(res.worker.team_id);
        }
        if (
          workerId === selectedWorkerIdRef.current &&
          res.worker.team_id === selectedTeamIdRef.current
        ) {
          setWorkerMessagesState((prev) => applyWorkerMessageLivePush(prev, res.message));
        }
        setStatus(
          res.reapproval_triggered
            ? "纠偏指令已发送，已触发高敏审批重审"
            : "纠偏指令 (Steer) 已发送给 Worker"
        );
        return true;
      } finally {
        const b = activeWorkerCmdSeenSetsRef.current.get(workerId);
        if (b) {
          b.delete(cmdSeen);
          if (b.size === 0) activeWorkerCmdSeenSetsRef.current.delete(workerId);
        }
      }
    },
    [loadTeamDetail, markWorkerSeenInFlight]
  );

  const handlePauseWorker = useCallback(
    async (workerId: string, resume: boolean) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      const cmdSeen = new Set<string>();
      let cmdBucket = activeWorkerCmdSeenSetsRef.current.get(workerId);
      if (!cmdBucket) {
        cmdBucket = new Set();
        activeWorkerCmdSeenSetsRef.current.set(workerId, cmdBucket);
      }
      cmdBucket.add(cmdSeen);
      try {
        const res = await window.wovra.v2TeamWorkerPause(workerId, resume);
        const curBucket = activeWorkerCmdSeenSetsRef.current.get(workerId);
        if (curBucket) {
          curBucket.delete(cmdSeen);
          if (curBucket.size === 0) activeWorkerCmdSeenSetsRef.current.delete(workerId);
        }
        if (scopeEpoch !== teamScopeEpochRef.current || activeProjectIdRef.current !== projId) {
          return;
        }
        const sawNewerDuringCmd = cmdSeen.has(res.worker.worker_id);
        if (!sawNewerDuringCmd) {
          markWorkerSeenInFlight(res.worker.team_id, res.worker.worker_id, cmdSeen);
        }
        dispatchTeamStore({
          type: "WORKER_CMD_RESPONSE",
          projectId: projId,
          worker: res.worker,
          seenSinceReqStart: cmdSeen,
        });
        if (selectedTeamIdRef.current === res.worker.team_id) void loadTeamDetail(res.worker.team_id);
        setStatus(resume ? `Worker ${workerId} 已恢复执行` : `Worker ${workerId} 已暂停`);
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          setStatus(`${resume ? "恢复" : "暂停"} Worker 失败：${describeTeamError(err)}`);
        }
      } finally {
        const b = activeWorkerCmdSeenSetsRef.current.get(workerId);
        if (b) {
          b.delete(cmdSeen);
          if (b.size === 0) activeWorkerCmdSeenSetsRef.current.delete(workerId);
        }
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail, markWorkerSeenInFlight]
  );

  const handleDiscardWorker = useCallback(
    async (workerId: string, reason?: string) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      const cmdSeen = new Set<string>();
      let cmdBucket = activeWorkerCmdSeenSetsRef.current.get(workerId);
      if (!cmdBucket) {
        cmdBucket = new Set();
        activeWorkerCmdSeenSetsRef.current.set(workerId, cmdBucket);
      }
      cmdBucket.add(cmdSeen);
      try {
        const res = await window.wovra.v2TeamWorkerDiscard(workerId, reason);
        const curBucket = activeWorkerCmdSeenSetsRef.current.get(workerId);
        if (curBucket) {
          curBucket.delete(cmdSeen);
          if (curBucket.size === 0) activeWorkerCmdSeenSetsRef.current.delete(workerId);
        }
        if (scopeEpoch !== teamScopeEpochRef.current || activeProjectIdRef.current !== projId) {
          return;
        }
        const sawNewerDuringCmd = cmdSeen.has(res.worker.worker_id);
        if (!sawNewerDuringCmd) {
          markWorkerSeenInFlight(res.worker.team_id, res.worker.worker_id, cmdSeen);
        }
        dispatchTeamStore({
          type: "WORKER_CMD_RESPONSE",
          projectId: projId,
          worker: res.worker,
          seenSinceReqStart: cmdSeen,
        });
        if (res.proposal_invalidated) {
          setTeamReviewedDiff(null);
          setMountedCm6Proof(null);
        }
        if (selectedTeamIdRef.current === res.worker.team_id) void loadTeamDetail(res.worker.team_id);
        setStatus(
          res.worktree_removed
            ? `已丢弃 Worker ${workerId} 并清理隔离 worktree`
            : `已丢弃 Worker ${workerId}`
        );
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          setStatus(`丢弃 Worker 失败：${describeTeamError(err)}`);
        }
      } finally {
        const b = activeWorkerCmdSeenSetsRef.current.get(workerId);
        if (b) {
          b.delete(cmdSeen);
          if (b.size === 0) activeWorkerCmdSeenSetsRef.current.delete(workerId);
        }
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail, markWorkerSeenInFlight]
  );

  const handleSaveTeamTemplate = useCallback(
    async (input: V2TeamTemplateSaveInput): Promise<V2TeamTemplate | null> => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = input.project_id;
      const res = await window.wovra.v2TeamTemplatesSave(input);
      if (scopeEpoch !== teamScopeEpochRef.current || activeProjectIdRef.current !== projId) {
        return null;
      }
      await loadTeamTemplates(projId);
      return res.template;
    },
    [loadTeamTemplates]
  );

  const handleDeleteTeamTemplate = useCallback(
    async (templateId: string, projectId: string): Promise<boolean> => {
      const scopeEpoch = teamScopeEpochRef.current;
      const res = await window.wovra.v2TeamTemplatesDelete(templateId, projectId);
      if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projectId) {
        if (selectedTemplateId === templateId) setSelectedTemplateId(null);
        await loadTeamTemplates(projectId);
        setStatus(res.deleted ? `已删除协作模板 ${templateId}` : "模板未删除");
      }
      return res.deleted;
    },
    [loadTeamTemplates, selectedTemplateId]
  );

  const sessionTeams = useMemo(
    () => teams.filter((t) => t.project_id === activeProjectId && t.session_id === activeSessionId),
    [teams, activeProjectId, activeSessionId]
  );
  const allLoadedTeamWorkers = useMemo(
    () => Object.values(teamWorkersByTeam).flat(),
    [teamWorkersByTeam]
  );
  const selectedTeamWorkers = useMemo(
    () => (selectedTeamId ? (teamWorkersByTeam[selectedTeamId] ?? []) : []),
    [teamWorkersByTeam, selectedTeamId]
  );
  const activeTeamCount = useMemo(
    () => countActiveTeamWorkers(teams, allLoadedTeamWorkers, activeProjectId),
    [teams, allLoadedTeamWorkers, activeProjectId]
  );
  const hasTeamIntegrationPending = useMemo(
    () =>
      Boolean(activeProjectId) &&
      teams.some(
        (t) =>
          t.project_id === activeProjectId &&
          t.status === "awaiting_integration" &&
          t.integration_proposal
      ),
    [teams, activeProjectId]
  );
  const hasAnyHostApproval =
    approvals.length > 0 || Boolean(detail && pendingBinding(detail)) || hasTeamIntegrationPending;

  const buddy = buddyId ?? overview?.buddies[0]?.id ?? "";
  const pendingProposals = overview?.pending_proposal_total ?? 0;
  const waitingElsewhere = pending.filter((g) => g.id !== summary?.id);
  const waitingTotal =
    (overview?.pending_graph_total ?? 0) - (pending.length - waitingElsewhere.length);
  const toApprove = waitingElsewhere.filter((g) => pendingBinding(g)).length;
  const activeRuntimeError = visibleRuntimeError(
    runtimeErrors[activeSessionId],
    activeProjectMeta,
    activeSessionMeta
  );
  const activePolicyVersion = projectPolicyVersion(activeProjectMeta);
  // P2 #16: Hide status-strip runtime refusal if session, policy_version, or runtime_version changed.
  const visibleStatusText = useMemo(() => {
    if (statusNotice.sessionId === undefined) return statusNotice.text;
    if (statusNotice.sessionId !== activeSessionId) return "就绪";
    if (
      statusNotice.policyVersion !== undefined &&
      statusNotice.policyVersion !== null &&
      activePolicyVersion !== null &&
      statusNotice.policyVersion !== activePolicyVersion
    ) {
      return "就绪";
    }
    if (
      statusNotice.runtimeVersion !== undefined &&
      statusNotice.runtimeVersion !== null &&
      activeSessionMeta &&
      statusNotice.runtimeVersion !== activeSessionMeta.runtime_version
    ) {
      return "就绪";
    }
    return statusNotice.text;
  }, [statusNotice, activeSessionId, activePolicyVersion, activeSessionMeta]);

  // P2 #15: Sidebar mounted exit lifecycle (immediate unmount under narrow viewport so docked drawer fits side-by-side).
  const [sidebarRendered, setSidebarRendered] = useState(!sidebarCollapsed);
  const [sidebarClosing, setSidebarClosing] = useState(false);
  useEffect(() => {
    if (!sidebarCollapsed) {
      setSidebarRendered(true);
      setSidebarClosing(false);
      return;
    }
    if (!sidebarRendered) return;
    if (reduceMotion || windowWidth < 1100) {
      setSidebarRendered(false);
      setSidebarClosing(false);
      return;
    }
    setSidebarClosing(true);
    const timer = window.setTimeout(() => {
      setSidebarRendered(false);
      setSidebarClosing(false);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [sidebarCollapsed, reduceMotion, sidebarRendered, windowWidth]);

  // P1 #11: Auto-collapse sidebar when shrinking below 1100px while the right drawer is open.
  useEffect(() => {
    if (drawerOpen && windowWidth < 1100 && !sidebarCollapsed) {
      setSidebarCollapsed(true);
    }
  }, [drawerOpen, windowWidth, sidebarCollapsed]);

  // P1 #11: Responsive width calculation guaranteeing Center Canvas >= MIN_CANVAS_PX with zero transient overlay flash.
  const sidebarWidthPx = windowWidth < 1080 ? 228 : 264;
  const effectiveSidebarPx =
    sidebarRendered && !sidebarCollapsed && !(drawerOpen && windowWidth < 1100) ? sidebarWidthPx : 0;
  const drawerOverlay = windowWidth - effectiveSidebarPx - 300 < MIN_CANVAS_PX;
  const drawerMaxWidthPx = drawerOverlay
    ? Math.max(300, Math.min(520, windowWidth - 40))
    : Math.max(300, windowWidth - effectiveSidebarPx - MIN_CANVAS_PX);
  const activeWorkMode: WorkMode = workModes[activeSessionId] ?? "auto_code";

  const renderSessionContent = () => {
    if (activeSessionId === NO_SESSION) {
      return (
        <div className="empty-state" data-no-session="true">
          <p>这里还没有对话。</p>
          {v2Projects.length > 0 ? (
            <button
              type="button"
              className="primary"
              onClick={() => void createSessionInProject(v2Projects[0].project_id)}
            >
              在 {v2Projects[0].name} 中新建对话
            </button>
          ) : (
            <button type="button" className="primary" onClick={() => void addProjectFolder()}>
              添加项目
            </button>
          )}
          {!pairedRemote && (
            <button
              type="button"
              className="empty-import"
              data-action="open-import-empty"
              onClick={openImport}
            >
              导入 Claude Code / Codex / Lody / Cindy 历史
            </button>
          )}
        </div>
      );
    }
    return (
      <SessionPanel
        timeline={timeline}
        sessionMeta={activeSessionMeta}
        switches={activeRecords.switches.items}
        turns={activeRecords.turns}
        hasMore={hasOlder}
        onLoadOlder={loadOlder}
        strict={isStrict(activeProjectMeta)}
        projectPolicyVersion={activePolicyVersion}
        needsRuntime={needsRuntime(activeProjectMeta, activeSessionMeta)}
        runtimeError={activeRuntimeError}
        catalog={v2Catalog}
        workspaceFiles={workspaceFiles}
        workspaceFilesTruncated={workspaceFilesTruncated}
        changedFiles={changedFiles}
        workMode={activeWorkMode}
        onWorkModeChange={(mode) => {
          setWorkModes((prev) => ({ ...prev, [activeSessionId]: mode }));
          if (mode === "team") {
            setTeamPlanDraft(draft.getText());
          }
        }}
        pairedRemote={pairedRemote}
        projectId={activeProjectId}
        sessionTeams={sessionTeams}
        teamWorkers={allLoadedTeamWorkers}
        teamTemplates={teamTemplates}
        selectedTemplateId={selectedTemplateId}
        onSelectTemplate={setSelectedTemplateId}
        teamPlanPreview={teamPlanPreview}
        teamPlanLoading={teamPlanLoading}
        teamPlanError={teamPlanError}
        teamBusy={teamBusy}
        teamError={teamError}
        onOpenTeamDrawer={openTeamDrawerTo}
        onOpenAccountsSettings={() => openSettingsTo("accounts")}
        onJumpToHostBar={jumpToHostBar}
        onInspectTeamIntegrationDiff={(t) => void inspectTeamIntegrationDiff(t)}
        onResumeTeam={handleResumeTeam}
        onTeamUserDecision={handleTeamUserDecision}
        onCancelTeam={handleCancelTeam}
        onSendTeam={handleCreateTeam}
        onPlanDraftChange={setTeamPlanDraft}
        modalOpen={modalOpen}
        scrollMemory={scrollMemory}
        draft={draft}
        followUpTask={followUpTask}
        onFollowUp={setFollowUpTask}
        sending={sendingIn[activeSessionId] ?? false}
        switching={switchingIn[activeSessionId] ?? false}
        onSend={() => void send()}
        onSwitchRuntime={switchSessionRuntime}
        onOpenDiff={() => {
          openDrawerTo("diff");
          void loadWorkspaceDiff(true);
        }}
        onOpenGraph={(graphId) => {
          setSelectedGraphId(graphId);
          openDrawerTo("workers");
        }}
        onStatus={setStatus}
      />
    );
  };

  const renderDrawerTab = (tab: DrawerTab) => {
    if (!overview) return <div className="empty-state">等待连接 wovrad…</div>;
    switch (tab) {
      case "diff":
        return (
          <CodeMirrorDiffViewer
            title={diff.title}
            diffText={diffOutdated ? "" : diff.text}
            state={diff.state}
            totalBytes={diff.totalBytes}
            outdated={diffOutdated}
            untrackedFiles={diffState.origin === "workspace" ? diffState.untrackedFiles : []}
            untrackedTotalCount={diffState.origin === "workspace" ? diffState.untrackedTotalCount : 0}
            trackedStatusShort={diffState.origin === "workspace" ? diffState.trackedStatusShort : []}
            omittedTrackedStatusShort={
              diffState.origin === "workspace" ? diffState.omittedTrackedStatusShort : []
            }
            totalChangedCount={diffState.origin === "workspace" ? diffState.totalChangedCount : 0}
            cleanVerified={diffState.origin === "empty" && diffState.cleanVerified}
            warning={diffState.origin === "workspace" ? diffState.warning : null}
            renderToken={
              teamReviewedDiff && teamReviewedDiff.displayGen === diffState.generation
                ? {
                    displayGen: teamReviewedDiff.displayGen,
                    candidateKey: teamIntegrationCandidateKey(
                      teamReviewedDiff.teamId,
                      teamReviewedDiff.candidateSha,
                      teamReviewedDiff.diffObjectSha256
                    ),
                  }
                : null
            }
            onEditorMountChange={(proof) => {
              mountedCm6ProofRef.current = proof;
              setMountedCm6Proof(proof);
            }}
            onLoadFull={diff.target ? () => void loadFullDiff(diff) : undefined}
            onRefreshWorkspaceDiff={
              activeProjectId ? () => void loadWorkspaceDiff(true) : undefined
            }
            loadingWorkspaceDiff={diffState.loading}
            onLoadSample={() => void loadSampleDiff()}
          />
        );
      case "team":
        return (
          <TeamWorkersDrawer
            project={activeProjectMeta}
            pairedRemote={pairedRemote}
            teams={teams}
            teamsTruncated={teamsTruncated}
            loadingMoreTeams={loadingMoreTeams}
            teamsError={teamsError}
            teamsSupplementError={teamsSupplementError}
            selectedTeamId={selectedTeamId}
            workers={selectedTeamWorkers}
            selectedWorkerId={selectedWorkerId}
            messages={workerMessagesState.messages}
            messagesOwnerWorkerId={workerMessagesState.workerId}
            messagesHasMoreAfter={workerMessagesState.hasMoreHistory}
            messagesError={workerMessagesState.error}
            loadingMessages={loadingWorkerMessages}
            templates={teamTemplates}
            catalog={v2Catalog}
            busy={teamBusy}
            onSelectTeam={(tid) => dispatchTeamStore({ type: "SELECT_TEAM", teamId: tid })}
            onSelectWorker={(wid) => dispatchTeamStore({ type: "SELECT_WORKER", workerId: wid })}
            onRefreshTeam={async (tid) => {
              await loadTeamDetail(tid);
              if (selectedWorkerIdRef.current && selectedTeamIdRef.current === tid) {
                await loadWorkerMessages(selectedWorkerIdRef.current, "incremental");
              }
            }}
            onRetryTeams={() => void loadTeamsForProject(activeProjectId)}
            onLoadMoreTeams={() => void handleLoadMoreTeamsHistory()}
            onRetryMessages={(wid) => void loadWorkerMessages(wid, "initial")}
            onLoadMoreMessages={(wid) => void loadWorkerMessages(wid, "continue")}
            onSteerWorker={handleSteerWorker}
            onPauseWorker={handlePauseWorker}
            onDiscardWorker={handleDiscardWorker}
            onSaveTemplate={handleSaveTeamTemplate}
            onDeleteTemplate={handleDeleteTeamTemplate}
            onInspectIntegrationDiff={(t) => void inspectTeamIntegrationDiff(t)}
            onInspectWorkspaceDiff={() => {
              openDrawerTo("diff");
              void loadWorkspaceDiff(true);
            }}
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
      case "terminal":
        return (
          <TerminalPanel
            terminal={terminal}
            ptys={ptys}
            workspaceDir={activeProjectMeta?.repo_path ?? overview.workspace_dir}
            worktreeDir={activeWorktreeDir}
            projectId={activeProjectId}
            projectName={activeProjectMeta?.name ?? null}
          />
        );
      case "plugin":
        return (
          <div className="scroll-pane">
            <DeclarativePluginPane
              plugins={overview.plugins}
              graph={detail}
              pluginId={overview.plugins[0]?.id ?? null}
              onInspectDiff={openDiff}
              onCreateDraft={(text) => {
                const cur = draft.getText();
                draft.set(cur ? `${cur}\n${text}` : text);
                setStatus("扩展内容已填入草稿，确认后再发送");
              }}
            />
          </div>
        );
    }
  };

  // Fallback renderer for custom `layout.json` trees and `paired-remote` mode
  const tabBadge = (tab: PanelRef) => (tab.panel_type === "memory" ? pendingProposals : 0);
  const renderLayoutPanel = (type: PanelType, pluginId: string | null) => {
    if (type === "session") return renderSessionContent();
    if (pairedRemote && type === "buddies") {
      return (
        <FleetPanel
          fleet={fleet}
          fleetError={fleetError}
          onRefreshFleet={pollFleet}
          onStatus={setStatus}
        />
      );
    }
    if (!overview) return <div className="empty-state">等待连接 wovrad…</div>;
    switch (type) {
      case "buddies":
        return (
          <Sidebar
            collapsed={false}
            projects={v2Projects}
            sessions={v2Sessions}
            activeSessionId={activeSessionId}
            activeProjectId={activeProjectId}
            providers={v2Providers}
            presence={v2Presence}
            fleet={fleet}
            ping={ping}
            connected={connected}
            connectionError={connectionError}
            pendingProposals={pendingProposals}
            onSelectSession={setActiveSessionId}
            onAddProject={() => void addProjectFolder()}
            onCreateSession={(pid) => void createSessionInProject(pid)}
            onToggleSensitivity={(p) => void toggleProjectSensitivity(p)}
            onOpenPalette={() => openModal({ kind: "palette" })}
            onOpenSettings={openSettingsTo}
            onOpenImport={openImport}
          />
        );
      case "diff":
        return renderDrawerTab("diff");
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
        return renderDrawerTab("workers");
      case "terminal":
        return renderDrawerTab("terminal");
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
    }
  };

  // Prefer the live branch from `projectGit` (resolved for the active session's worktree_path)
  // over the static `branch_name` stored at session creation (P1 #4).
  const gitBranch =
    projectGit?.branch ?? activeSessionMeta?.branch_name ?? activeProjectMeta?.default_branch ?? null;
  const activeWorkerCount = (overview?.pending_graph_total ?? 0) + (anyActive ? 1 : 0);

  return (
    <div
      className="workbench cindy-workbench"
      style={style}
      data-reduce-motion={reduceMotion ? "true" : "false"}
      data-workbench-mode={pairedRemote ? "paired" : isCustomLayoutTree ? "custom-tree" : "cindy-3pane"}
    >
      <header ref={topbarBgRef} className="topbar cindy-topbar">
        <div className="topbar-left">
          {!pairedRemote && !isCustomLayoutTree && (
            <button
              type="button"
              className={`icon-button ${sidebarCollapsed ? "" : "active"}`}
              data-action="toggle-sidebar"
              aria-label={sidebarCollapsed ? "展开左侧栏" : "折叠左侧栏"}
              aria-pressed={!sidebarCollapsed}
              title={sidebarCollapsed ? "展开左侧栏 (⌘B)" : "折叠左侧栏 (⌘B)"}
              onClick={() => setSidebarCollapsed((v) => !v)}
            >
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <rect x="2" y="2.5" width="12" height="11" rx="2" />
                <path d="M6 2.5v11" />
              </svg>
            </button>
          )}
          <BrandMark />
          <strong className="brand-name">Wovra</strong>
          {updaterState && (
            <span className="brand-versions" title="产品版本与桌面运行时版本">
              <span className="brand-version" data-app-version={updaterState.currentVersion}>
                v{updaterState.currentVersion}
              </span>
              <span className="brand-runtime" data-electron-version={updaterState.electronVersion}>
                Electron {updaterState.electronVersion}
              </span>
            </span>
          )}
          {pairedRemote && <span className="brand-mode">远端 Home 副本</span>}

          {!pairedRemote && activeProjectMeta && (
            <div className="topbar-context">
              <span className="topbar-sep" aria-hidden="true">
                /
              </span>
              <span className="topbar-project" title={activeProjectMeta.repo_path}>
                {activeProjectMeta.name}
              </span>
              {activeSessionMeta && (
                <>
                  <span className="topbar-sep" aria-hidden="true">
                    /
                  </span>
                  {renamingSession ? (
                    <input
                      className="topbar-rename-input"
                      data-input="rename-session"
                      aria-label="重命名对话"
                      autoFocus
                      value={renameText}
                      onChange={(e) => setRenameText(e.target.value)}
                      {...renameIme.handlers}
                      onBlur={() => void commitRenameSession()}
                      onKeyDown={(e) => {
                        // P1 #8: Unified IME guard before rename commit/cancel!
                        if (renameIme.isComposing(e)) return;
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void commitRenameSession();
                        } else if (e.key === "Escape") {
                          setRenamingSession(false);
                        }
                      }}
                    />
                  ) : (
                    <button
                      type="button"
                      className="topbar-session-title"
                      data-action="rename-session"
                      title="点击重命名对话"
                      onClick={() => {
                        setRenameText(activeSessionMeta.title);
                        setRenamingSession(true);
                      }}
                    >
                      {activeSessionMeta.title}
                    </button>
                  )}
                </>
              )}
              {gitBranch && (
                <span className="git-branch-pill" data-git-branch={gitBranch} title={`Git 分支: ${gitBranch}`}>
                  <svg viewBox="0 0 16 16" aria-hidden="true">
                    <circle cx="5" cy="4" r="1.5" />
                    <circle cx="5" cy="12" r="1.5" />
                    <circle cx="11" cy="7.5" r="1.5" />
                    <path d="M5 5.5v5M6.5 4.7c2 0 4.5.5 4.5 1.3" />
                  </svg>
                  <span>{gitBranch}</span>
                </span>
              )}
            </div>
          )}

          <HostIdentity
            ping={ping}
            link={connectionError ? "error" : connected ? "ok" : "wait"}
          />
        </div>

        {!pairedRemote && overview && (
          <div className="topbar-controls">
            <button
              type="button"
              className={`topbar-drawer-btn ${drawerOpen && drawerTab === "diff" ? "active" : ""}`}
              data-action="toggle-drawer-diff"
              aria-pressed={drawerOpen && drawerTab === "diff"}
              onClick={() => toggleDrawerTab("diff")}
            >
              <span>变更 Diff</span>
              {changedFiles.length > 0 && (
                <span className="count-badge">{changedFiles.length}</span>
              )}
            </button>
            <button
              type="button"
              className={`topbar-drawer-btn ${drawerOpen && drawerTab === "team" ? "active" : ""}`}
              data-action="toggle-drawer-team"
              aria-pressed={drawerOpen && drawerTab === "team"}
              onClick={() => toggleDrawerTab("team")}
            >
              <span>协同团队</span>
              {activeTeamCount > 0 && (
                <span className="count-badge" data-team-active-badge={activeTeamCount}>
                  {activeTeamCount}
                </span>
              )}
            </button>
            <button
              type="button"
              className={`topbar-drawer-btn ${drawerOpen && drawerTab === "workers" ? "active" : ""}`}
              data-action="toggle-drawer-workers"
              aria-pressed={drawerOpen && drawerTab === "workers"}
              onClick={() => toggleDrawerTab("workers")}
            >
              <span>Worker 协同</span>
              {activeWorkerCount > 0 && <span className="count-badge">{activeWorkerCount}</span>}
            </button>
            <button
              type="button"
              className={`topbar-drawer-btn ${drawerOpen && drawerTab === "terminal" ? "active" : ""}`}
              data-action="toggle-drawer-terminal"
              aria-pressed={drawerOpen && drawerTab === "terminal"}
              onClick={() => toggleDrawerTab("terminal")}
            >
              <span>终端</span>
            </button>
            <button
              type="button"
              className={`icon-button ${settingsOpen ? "active" : ""}`}
              data-action="topbar-settings"
              aria-label="设置中心"
              title="设置中心 (⌘,)"
              onClick={() => openSettingsTo("appearance")}
            >
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <circle cx="8" cy="8" r="2.2" />
                <path d="M8 2.2v1.3m0 9v1.3M2.2 8h1.3m9 0h1.3M3.9 3.9l.95.95m6.3 6.3.95.95m0-8.2-.95.95m-6.3 6.3-.95.95" />
              </svg>
            </button>
          </div>
        )}
      </header>

      <div ref={hostStackRef} className="host-stack" data-host="stack">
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
                type="button"
                className="host-secondary"
                data-action="m3-open-fleet"
                onClick={() => openSettingsTo("fleet")}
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
              type="button"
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
        <HostTeamIntegrationBar
          teams={teams}
          activeProjectId={activeProjectId}
          activeSessionId={activeSessionId}
          preferredTeamId={selectedTeamId}
          projects={v2Projects}
          reviewedDiff={teamReviewedDiff}
          mountedCm6Proof={mountedCm6Proof}
          diffSurfaceAvailable={diffSurfaceAvailable}
          diffVisible={teamDiffVisibleInCm6}
          currentDiffGen={diffState.generation}
          busy={teamBusy}
          error={teamIntegrationError}
          onSelectTeam={(tid) => {
            dispatchTeamStore({ type: "SELECT_TEAM", teamId: tid });
            openDrawerTo("team");
          }}
          onSwitchToDefaultLayout={
            isCustomLayoutTree && !diffSurfaceAvailable
              ? () => chooseLayout(overview?.layout_presets[0] ?? SAFE_LAYOUT)
              : undefined
          }
          onInspectDiff={(t) => void inspectTeamIntegrationDiff(t)}
          onApprove={(t, binding) => void handleApproveTeamIntegration(t, binding)}
        />
        {overview && summary && (
          <HostApprovalBar
            summary={summary}
            detail={detail}
            target={{
              account: overview.account_id,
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
              type="button"
              className="host-secondary"
              onClick={() => {
                setSelectedGraphId(waitingElsewhere[0].id);
                openDrawerTo("workers");
              }}
            >
              查看
            </button>
          </HostAlert>
        )}
      </div>

      <div className="workbench-stage">
        <div ref={workspaceBgRef} className="workbench-stage-bg">
          {pairedRemote || isCustomLayoutTree ? (
            <LayoutTree
              layout={pairedRemote ? PAIRED_LAYOUT : layout}
              renderPanel={renderLayoutPanel}
              tabBadge={tabBadge}
              onActivate={(tab) => showPanel(tab.panel_type, tab.id)}
            />
          ) : (
            <div className="cindy-shell">
              {sidebarRendered && (
                <Sidebar
                  collapsed={sidebarCollapsed}
                  closing={sidebarClosing}
                  widthPx={sidebarWidthPx}
                  projects={v2Projects}
                  sessions={v2Sessions}
                  activeSessionId={activeSessionId}
                  activeProjectId={activeProjectId}
                  providers={v2Providers}
                  presence={v2Presence}
                  fleet={fleet}
                  ping={ping}
                  homeStatus={v2HomeStatus}
                  homeStatusError={v2HomeStatusError}
                  onboarding={v2Onboarding}
                  connected={connected}
                  connectionError={connectionError}
                  pendingProposals={pendingProposals}
                  onSelectSession={setActiveSessionId}
                  onAddProject={() => void addProjectFolder()}
                  onCreateSession={(pid) => void createSessionInProject(pid)}
                  onToggleSensitivity={(p) => void toggleProjectSensitivity(p)}
                  onOpenPalette={() => openModal({ kind: "palette" })}
                  onOpenSettings={openSettingsTo}
                  onOpenImport={openImport}
                />
              )}

              <div className="cindy-canvas" data-panel="session">
                {renderSessionContent()}
              </div>

              <RightDrawer
                open={drawerOpen}
                activeTab={drawerTab}
                widthPx={drawerWidth}
                maxWidthPx={drawerMaxWidthPx}
                overlay={drawerOverlay}
                reduceMotion={reduceMotion}
                diffCount={changedFiles.length}
                teamCount={activeTeamCount}
                workerCount={activeWorkerCount}
                onSelectTab={setDrawerTab}
                onClose={() => setDrawerOpen(false)}
                onResizeWidth={setDrawerWidth}
                renderBody={renderDrawerTab}
              />
            </div>
          )}
        </div>

        <SettingsModal
          open={settingsOpen}
          activeTab={settingsTab}
          onSelectTab={(tab) => openSettingsTo(tab)}
          onOpenImport={pairedRemote ? undefined : openImport}
          onClose={closeModal}
          overview={overview}
          buddyId={buddy}
          activeProject={activeProjectMeta}
          timeline={timeline}
          providers={v2Providers}
          catalog={v2Catalog}
          presence={v2Presence}
          fleet={fleet}
          fleetError={fleetError}
          homeStatus={v2HomeStatus}
          onboarding={v2Onboarding}
          lastDeviceEvent={lastDeviceEvent}
          modalSessionId={modalInstanceId}
          onHomeStatusChange={commitHomeStatus}
          onOnboardingChange={commitOnboarding}
          onRefreshHome={refreshHomeStatus}
          onRefreshOnboardingAndHome={loadOnboardingAndHome}
          onOpenLanding={openLandingIfCurrent}
          updaterState={updaterState}
          theme={theme}
          layout={layout}
          layoutError={layoutError}
          reduceMotion={reduceMotion}
          memoryForm={memoryForm}
          pendingProposals={pendingProposals}
          onMemoryForm={setMemoryForm}
          onRefreshOverview={refresh}
          onRefreshFleet={pollFleet}
          onReloadProviders={loadV2ProvidersAndCatalog}
          onProviders={mergeProviders}
          onSwitchTheme={switchTheme}
          onChooseLayout={chooseLayout}
          onToggleReduceMotion={toggleReduceMotion}
          onScrubWal={scrubWal}
          onStatus={setStatus}
          hasHostApproval={hasAnyHostApproval}
          onJumpToHostBar={jumpToHostBar}
        />

        <ImportWizardModal
          open={activeModal?.kind === "import" && !pairedRemote}
          projects={v2Projects}
          reduceMotion={reduceMotion}
          onClose={closeImportModal}
          onImported={loadV2Workspace}
          onOpenSession={openImported}
          onStatus={setStatus}
          hasHostApproval={hasAnyHostApproval}
          onJumpToHostBar={jumpToHostBar}
        />

        <CommandPalette
          open={paletteOpen}
          projects={v2Projects}
          sessions={v2Sessions}
          aliases={v2Catalog?.aliases ?? []}
          reduceMotion={reduceMotion}
          onClose={closeModal}
          onSelectSession={setActiveSessionId}
          onCreateSession={(pid) => void createSessionInProject(pid)}
          onAddProject={() => void addProjectFolder()}
          onSwitchAlias={switchByAlias}
          onOpenDrawer={openDrawerTo}
          onOpenSettings={openSettingsTo}
          onToggleSidebar={() => setSidebarCollapsed((v) => !v)}
          hasHostApproval={hasAnyHostApproval}
          onJumpToHostBar={jumpToHostBar}
        />

        {landingOpen && (
          <LandingFlow
            key={modalInstanceId}
            open={landingOpen}
            modalSessionId={modalInstanceId}
            canDismiss={landingCanDismiss}
            initialStep={activeModal?.kind === "landing" ? activeModal.initialStep : undefined}
            onboarding={v2Onboarding}
            homeStatus={v2HomeStatus}
            reduceMotion={reduceMotion}
            hasHostApproval={hasAnyHostApproval}
            onJumpToHostBar={jumpToHostBar}
            onOnboardingChange={commitOnboarding}
            onOnboardingProbesMerge={mergeOnboardingProbes}
            getOnboardingEpoch={getOnboardingEpoch}
            onRefreshHome={refreshHomeStatus}
            onRefreshOnboardingAndHome={loadOnboardingAndHome}
            onAddProject={addProjectFolder}
            onOpenImportWizard={pairedRemote ? undefined : openImportFromLanding}
            onComplete={closeModalIfCurrent}
            onDismiss={closeModalIfCurrent}
            onStatus={setStatus}
          />
        )}
      </div>

      <div className="status-strip" role="status">
        {visibleStatusText}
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
 * Host-owned connection identity pill. Never reads theme variables.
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

function transmit(
  sessionId: string,
  send: PendingSend,
  expectedDraftVersion: number
): Promise<PendingBubble> {
  const { commandId, task, followUp } = send;
  const message = {
    commandId,
    session: sessionId,
    task,
    text: send.text.trim(),
    expectedDraftVersion,
  };
  return followUp ? window.wovra.followUp(message) : window.wovra.send(message);
}

async function queuedCommands(sessionId: string): Promise<Set<string>> {
  return new Set((await window.wovra.bubbles(sessionId)).map((b) => b.commandId));
}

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
