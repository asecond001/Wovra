import { useCallback, useEffect, useLayoutEffect, useMemo, useReducer, useRef, useState } from "react";
import type {
  ApprovalBinding,
  CreatedTask,
  CreateTaskInput,
  DemoMode,
  DiffChunk,
  DiffTarget,
  GraphDetail,
  GraphSummary,
  M1Overview,
  M3FleetStatus,
  PendingBubble,
  PingInfo,
  UpdaterState,
  V2Approval,
  V2ApprovalDecision,
  V2Attachment,
  V2AttachmentKind,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2ModelAlias,
  V2OnboardingStatus,
  V2ParsedTeamPlan,
  V2PendingInputAction,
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
import { ImagePreviewModal, primeAttachmentPreview } from "./AttachmentBar";
import {
  arrayBufferToBase64,
  buildAttachmentOnlyPrompt,
  isSafeImageMime,
  mergeUploadedAttachments,
  normalizeUploadFilename,
  removeAttachmentById,
  validateFilesForUpload,
  type PendingAttachmentUpload,
} from "./attachmentState";
import { CodeMirrorDiffViewer } from "./CodeMirrorDiffViewer";
import { CommandPalette } from "./CommandPalette";
import { DeclarativePluginPane } from "./DeclarativePluginPane";
import {
  beginDiffRequestState,
  beginWorkspaceDiffState,
  cancelWorkspaceDiffState,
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
import { GitGithubPanel } from "./GitGithubPanel";
import { appendReferenceToDraft } from "./gitGithubState";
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
  HostApprovalQueueBar,
  HostStrictApprovalBar,
  HostTeamIntegrationBar,
  HostUpdateBar,
  parseTeamStrictContext,
  pendingBinding,
  resolveActiveHostApproval,
  type DiffReview,
  type HostApprovalKind,
  type HostApprovalQueueItem,
} from "./HostBar";
import { useIme } from "./ime";
import { LandingFlow } from "./LandingFlow";
import { EMPTY_MEMORY_FORM, type MemoryForm } from "./MemoryPanel";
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
import { StartupProjectChooser } from "./StartupProjectChooser";
import {
  lastSessionStorageKey,
  pickTargetSessionForProject,
  readStoredLastProjectId,
  readStoredLastSessionId,
  shouldShowStartupProjectChooser,
  writeStoredLastProjectId,
} from "./startupProjectState";
import { TeamWorkersDrawer } from "./TeamWorkersDrawer";
import {
  applyWorkerMessageLivePush,
  applyWorkerMessagesPageBatch,
  checkTeamIntegrationApproval,
  computeWorkerMessagesFetchStart,
  countActiveTeamWorkers,
  describeTeamError,
  executeTeamDetailLoad,
  executeWorkerSteer,
  fetchProjectTeamsWithSupplement,
  initialTeamStoreState,
  initialWorkerMessagesStreamState,
  isScopedResponseFresh,
  isTeamManagedGraph,
  isWorkerEventForActiveProject,
  listTeamsWithFrameFallback,
  readFullTeamIntegrationDiff,
  teamIntegrationCandidateKey,
  teamStoreReducer,
  type Cm6MountedProof,
  type TeamDetailCoordinatorContext,
  type TeamIntegrationReviewedDiff,
  type WorkerMessagesStreamState,
  isTeamActiveStatus,
} from "./teamState";
import { TerminalPanel, useTerminal } from "./TerminalPanel";
import {
  BUILTIN_DARK,
  BUILTIN_LIGHT,
  isLegacyBuiltinTheme,
  readStoredAppearance,
  resolveTheme,
  themeProblem,
  themeStyle,
  writeStoredAppearance,
  type AppearanceMode,
} from "./theme";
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
const TOAST_AUTO_HIDE_MS = 6_500;
const INFO_TOAST_HIDE_MS = 3_500;

const PLATFORM: "mac" | "win" | "other" =
  typeof navigator === "undefined"
    ? "other"
    : /Mac/i.test(navigator.platform || navigator.userAgent)
      ? "mac"
      : /Win/i.test(navigator.platform || navigator.userAgent)
        ? "win"
        : "other";

type ActiveModal =
  | { kind: "settings"; tab: SettingsTab }
  | { kind: "palette" }
  | {
      kind: "import";
      returnToLanding?: { canDismiss: boolean; step: 1 | 2 | 3 };
      returnToProjectChooser?: { canDismiss: boolean };
    }
  | { kind: "landing"; canDismiss: boolean; initialStep?: 1 | 2 | 3 }
  | { kind: "project-chooser"; canDismiss: boolean }
  | { kind: "attachment-preview"; attachment: V2Attachment }
  | null;

export type StatusLevel = "error" | "notice";

export interface ClassifiedStatusNotice {
  level: StatusLevel;
  summary: string;
  detail: string | null;
}

interface ErrorToast {
  id: number;
  tone: StatusLevel;
  summary: string;
  detail: string | null;
  tag?: "update-latest";
  /** Optional session & policy binding so stale runtime errors vanish on session/policy change (P2 #16). */
  sessionId?: string;
  policyVersion?: number | null;
  runtimeVersion?: number | null;
}

function splitStatusDetail(text: string, level: StatusLevel): ClassifiedStatusNotice {
  if (level === "error") {
    const sepIdx = text.search(/[:：]/);
    if (sepIdx > 0 && sepIdx < 32) {
      const head = text.slice(0, sepIdx).trim();
      const rest = text.slice(sepIdx + 1).trim();
      if (rest && /失败|错误|异常|未保存|没有切换|没有生效|被拦截/.test(head)) {
        return { level, summary: head, detail: rest };
      }
    }
  }

  const codeMatch = text.match(/（(ERR_[A-Z0-9_]+)）/);
  if (codeMatch) {
    return {
      level,
      summary: text.replace(codeMatch[0], "").trim(),
      detail: text,
    };
  }

  return { level, summary: text, detail: null };
}

/**
 * Classifies an explicitly leveled status message into a transient user-facing toast.
 * Routine confirmations stay quiet by not calling `setStatus`.
 */
export function classifyStatusNotice(
  raw: string,
  level: StatusLevel
): ClassifiedStatusNotice | null {
  const text = raw.trim();
  if (!text) return null;
  return splitStatusDetail(text, level);
}

/** Survives a restart. One entry per account and workspace, so none opens another's session. */
const lastSessionKey = (p: PingInfo) => lastSessionStorageKey(p);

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
  const toastIdRef = useRef(0);
  const [errorToast, setErrorToast] = useState<ErrorToast | null>(null);
  const [toastExpanded, setToastExpanded] = useState(false);
  const [toastHovered, setToastHovered] = useState(false);
  const setStatus = useCallback((text: string, level: StatusLevel) => {
    const parsed = classifyStatusNotice(text, level);
    if (!parsed) return;
    setToastExpanded(false);
    setErrorToast({
      id: ++toastIdRef.current,
      tone: parsed.level,
      summary: parsed.summary,
      detail: parsed.detail,
    });
  }, []);
  const setScopedError = useCallback(
    (
      text: string,
      scope: { sessionId: string; policyVersion: number | null; runtimeVersion: number | null }
    ) => {
      const parsed = classifyStatusNotice(text, "error");
      if (!parsed) return;
      setToastExpanded(false);
      setErrorToast({
        id: ++toastIdRef.current,
        tone: parsed.level,
        summary: parsed.summary,
        detail: parsed.detail,
        ...scope,
      });
    },
    []
  );
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [retryingConnection, setRetryingConnection] = useState(false);
  const [ping, setPing] = useState<PingInfo | null>(null);
  const [overview, setOverview] = useState<M1Overview | null>(null);
  const [fleet, setFleet] = useState<M3FleetStatus | null>(null);
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [updaterState, setUpdaterState] = useState<UpdaterState | null>(null);
  const [updaterBusy, setUpdaterBusy] = useState(false);
  const [guardResolvedTeams, setGuardResolvedTeams] = useState<V2TeamRun[]>([]);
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
  const [gitEventSeq, setGitEventSeq] = useState(0);
  // Single top-level modal stack: Settings and Command Palette can never overlap (P1 #9).
  const [activeModal, setActiveModal] = useState<ActiveModal>(null);
  const [modalInstanceId, setModalInstanceId] = useState(0);
  const modalInstanceIdRef = useRef(0);
  const settingsOpen = activeModal?.kind === "settings";
  const settingsTab: SettingsTab = activeModal?.kind === "settings" ? activeModal.tab : "accounts";
  const paletteOpen = activeModal?.kind === "palette";
  const landingOpen = activeModal?.kind === "landing";
  const landingCanDismiss = activeModal?.kind === "landing" ? activeModal.canDismiss : true;
  const projectChooserOpen = activeModal?.kind === "project-chooser";
  const projectChooserCanDismiss =
    activeModal?.kind === "project-chooser" ? activeModal.canDismiss : true;
  const modalOpen = activeModal !== null;
  const lastFocusRef = useRef<HTMLElement | null>(null);
  const modalReturnFocusRef = useRef<HTMLElement | null>(null);
  const hostStackRef = useRef<HTMLDivElement | null>(null);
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
  // Phase 4: Onboarding & Home / Blind Relay state (unified epoch guards across App + children)
  const [v2Onboarding, setV2Onboarding] = useState<V2OnboardingStatus | null>(null);
  const [onboardingSettled, setOnboardingSettled] = useState(false);
  const [startupChecked, setStartupChecked] = useState(false);
  const [lastProjectId, setLastProjectId] = useState<string | null>(null);
  const [v2HomeStatus, setV2HomeStatus] = useState<V2HomeStatus | null>(null);
  const [lastDeviceEvent, setLastDeviceEvent] = useState<{
    seq: number;
    report: V2HomeRevokeDeviceResult | null;
  }>({ seq: 0, report: null });
  const landingAutoCheckedRef = useRef(false);
  const startupProjectChosenRef = useRef(false);
  const projectChooserBusyRef = useRef(false);
  const pingRef = useRef<PingInfo | null>(null);
  pingRef.current = ping;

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
  const teamsNextCursor = teamStore.teamsNextCursor;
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
  const v2SessionsRef = useRef<V2Session[]>(v2Sessions);
  v2SessionsRef.current = v2Sessions;
  const approvalsRef = useRef<V2Approval[]>(approvals);
  approvalsRef.current = approvals;
  const drawerOverlayRef = useRef<boolean>(false);
  const workbenchStageRef = useRef<HTMLDivElement | null>(null);
  const [toastBounds, setToastBounds] = useState<{ top: number; maxHeight: number } | null>(null);
  const [activeApprovalKey, setActiveApprovalKey] = useState<string | null>(null);
  const activeApprovalKeyRef = useRef<string | null>(null);
  activeApprovalKeyRef.current = activeApprovalKey;
  const [approvalActivationSeq, setApprovalActivationSeq] = useState(0);
  const hostApprovalItemsRef = useRef<HostApprovalQueueItem[]>([]);
  const [approvalListWanted, setApprovalListWanted] = useState(false);
  const [pendingApprovalFocus, setPendingApprovalFocus] = useState<{
    key: string;
    kind: HostApprovalKind;
    teamId?: string;
    approvalId?: string;
    graphId?: string;
    seq: number;
  } | null>(null);
  const [pendingTeamOverviewFocus, setPendingTeamOverviewFocus] = useState<{
    teamId: string;
    sessionId: string;
    seq: number;
  } | null>(null);
  const approvalFocusSeqRef = useRef(0);
  const teamOverviewFocusSeqRef = useRef(0);
  const teamsRef = useRef<V2TeamRun[]>(teams);
  teamsRef.current = teams;
  const teamsNextOffsetRef = useRef<number | null>(teamsNextOffset);
  teamsNextOffsetRef.current = teamsNextOffset;
  const teamsNextCursorRef = useRef(teamsNextCursor);
  teamsNextCursorRef.current = teamsNextCursor;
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

  const teamDetailCoordinatorRef = useRef<TeamDetailCoordinatorContext | null>(null);
  if (!teamDetailCoordinatorRef.current) {
    teamDetailCoordinatorRef.current = {
      getScopeEpoch: () => teamScopeEpochRef.current,
      getActiveProjectId: () => activeProjectIdRef.current,
      getSelectedTeamId: () => selectedTeamIdRef.current,
      getSelectedWorkerId: () => selectedWorkerIdRef.current,
      isPairedRemote: () => pairedRef.current,
      nextDetailGen: () => ++teamDetailGenRef.current,
      getLatestDetailGen: () => teamDetailGenRef.current,
      activeDetailSeenSets: activeDetailSeenSetsRef.current,
      dispatch: dispatchTeamStore,
      onTeamDetailApplied: (team) => {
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
      },
      onSteerMessageConfirmed: (_workerId, _teamId, msg) => {
        setWorkerMessagesState((prev) => applyWorkerMessageLivePush(prev, msg));
      },
    };
  }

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
        nextCursor: fetched.nextCursor,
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
    const nextCursor = teamsNextCursorRef.current;
    const nextOffset = teamsNextOffsetRef.current;
    if (!projectId || pairedRef.current || (nextCursor === null && nextOffset === null) || loadingMoreTeams) {
      return;
    }
    const scopeEpoch = teamScopeEpochRef.current;
    const listGen = teamsListGenRef.current;
    setLoadingMoreTeams(true);
    try {
      const res = await listTeamsWithFrameFallback(
        (args) => window.wovra.v2TeamList(args),
        nextCursor
          ? { project_id: projectId, cursor: nextCursor, limit: 200 }
          : { project_id: projectId, offset: nextOffset ?? 0, limit: 200 }
      );
      if (
        scopeEpoch !== teamScopeEpochRef.current ||
        listGen !== teamsListGenRef.current ||
        activeProjectIdRef.current !== projectId ||
        pairedRef.current
      ) {
        return;
      }
      const hasMore = Boolean(res.has_more ?? res.teams.length >= res.effectiveLimit);
      // Only adopt keyset cursor when explicitly returned by the daemon; older offset-only daemons
      // must continue via `next_offset` / returned count without sending `cursor`.
      const updatedNextCursor = hasMore && res.next_cursor ? res.next_cursor : null;
      const updatedNextOffset =
        res.next_offset !== undefined
          ? res.next_offset
          : hasMore
            ? (nextOffset ?? 0) + res.teams.length
            : null;
      dispatchTeamStore({
        type: "TEAMS_APPEND_PAGE",
        projectId,
        incoming: res.teams,
        hasMore,
        nextOffset: updatedNextOffset,
        nextCursor: updatedNextCursor,
      });
    } catch (err) {
      if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projectId) {
        setTeamsSupplementError(`加载更早协同记录失败：${describeTeamError(err)}`);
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
        const res = await listTeamsWithFrameFallback(
          (args) => window.wovra.v2TeamList(args),
          {
            project_id: projectId,
            session_id: sessionId,
            limit: 200,
          }
        );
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
          setTeamsSupplementError(`加载对话协同记录失败：${describeTeamError(err)}`);
        }
      }
    },
    []
  );

  const loadTeamDetail = useCallback(async (teamId: string | null) => {
    const ctx = teamDetailCoordinatorRef.current;
    if (!ctx) return;
    try {
      await executeTeamDetailLoad(ctx, teamId, (id) => window.wovra.v2TeamGet(id));
    } catch {
      // Transient detail refresh error; user can click 刷新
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
    (expectedSessionId?: number, step?: 1 | 2 | 3) => {
      if (
        expectedSessionId !== undefined &&
        modalInstanceIdRef.current !== expectedSessionId
      ) {
        return;
      }
      openModal({
        kind: "landing",
        canDismiss: true,
        ...(step ? { initialStep: step } : {}),
      });
    },
    [openModal]
  );

  // P1 #9: Apply `inert` to background workspace while modal is open; `.host-stack` stays OUTSIDE `inert`!
  useEffect(() => {
    const wsEl = workspaceBgRef.current as (HTMLElement & { inert: boolean }) | null;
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
  const openImportFromProjectChooser = useCallback(() => {
    openModal({
      kind: "import",
      returnToProjectChooser: { canDismiss: projectChooserCanDismiss },
    });
  }, [projectChooserCanDismiss, openModal]);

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
    if (cur?.kind === "import" && cur.returnToProjectChooser) {
      openModal({
        kind: "project-chooser",
        canDismiss: cur.returnToProjectChooser.canDismiss,
      });
      return;
    }
    closeModal();
  }, [openModal, closeModal]);

  // Safe HostBar focus target selector: ONLY focuses a card heading, "查看变更", or non-decision
  // control — NEVER focuses decision buttons ("批准执行", "拒绝", "批准发布", "批准合并", "重启安装").
  const findSafeHostFocusTarget = useCallback((stack: HTMLElement | null): HTMLElement | null => {
    if (!stack) return null;
    const selectors = [
      '[data-host="team-integration-approval"] [data-host="team-inspect-diff"]:not(:disabled)',
      '[data-host="team-integration-approval"] [data-host="team-integration-heading"]',
      '[data-host="strict-approval"] [data-host="strict-approval-heading"]',
      '[data-host="approval"] [data-host="inspect-candidate"]:not(:disabled)',
      '[data-host="approval"] [data-host="merge-approval-heading"]',
      '[data-host="approval-queue-toggle"]:not(:disabled)',
      '[data-host="update-active-tasks-guard"] [data-action="update-defer-install"]:not(:disabled)',
      '[data-host="update-active-tasks-guard"] [data-host="update-status"]',
      '[data-host="connection"] [data-action="retry-connection"]:not(:disabled)',
      '[data-host="event-stream"] [data-action="retry-connection"]:not(:disabled)',
      '[data-host="m3-global-home-mode"] [data-action="m3-open-fleet"]:not(:disabled)',
      '[data-host="waiting"] button:not(:disabled)',
    ];
    for (const sel of selectors) {
      const el = stack.querySelector<HTMLElement>(sel);
      if (el) return el;
    }
    return null;
  }, []);

  // Global F6 keyboard bridge between workbench/modals and `.host-stack`:
  // lands on the current card heading or "查看变更" (never a decision button); Tab reaches buttons,
  // and Escape or a second F6 returns focus to the previous element.
  const jumpToHostBar = useCallback(() => {
    const stack = hostStackRef.current;
    const target = findSafeHostFocusTarget(stack);
    if (!stack || !target) return;
    const cur = document.activeElement;
    if (cur instanceof HTMLElement && !stack.contains(cur)) {
      modalReturnFocusRef.current = cur;
    }
    target.scrollIntoView({ block: "nearest", inline: "nearest" });
    target.focus();
  }, [findSafeHostFocusTarget]);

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
        if (findSafeHostFocusTarget(stack)) {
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
        if (activeModal?.kind === "project-chooser" && !activeModal.canDismiss) return;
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
        else openModal({ kind: "settings", tab: "general" });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [activeModal, closeModal, openModal, jumpToHostBar, findSafeHostFocusTarget]);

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
                setTeamsSupplementError(`加载待审批协同失败：${describeTeamError(err)}`);
              }
            });
        }
      }
    } catch (err) {
      setStatus(`读取待审批任务失败: ${errorText(err)}`, "error");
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
        (err) => setStatus(`读取项目与对话失败: ${errorText(err)}`, "error")
      )
  );
  const readV2Workspace = useCallback(async (): Promise<V2Session[]> => {
    const [view] = await Promise.all([lists.reload(), loadApprovals()]);
    setWorkspaceKnown(true);
    return view.sessions;
  }, [lists, loadApprovals]);

  const loadV2Workspace = useCallback(async (): Promise<void> => {
    if (pairedRef.current) return;
    try {
      await readV2Workspace();
    } catch (err) {
      setStatus(`读取项目与对话失败: ${errorText(err)}`, "error");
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
                message: "初始引导状态已变更，请返回引导页确认后重试",
              };
            }
          } else {
            commitOnboardingRef.current(done);
            if (!done.completed) {
              return {
                reason: "failed" as const,
                message: "初始引导尚未完成，请先返回引导页完成设置",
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
            startupProjectChosenRef.current = true;
            if (pingRef.current) {
              writeStoredLastProjectId(pingRef.current, projectId);
            }
            setLastProjectId(projectId);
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

  const [stagedAttachmentsBySession, setStagedAttachmentsBySession] = useState<
    Record<string, V2Attachment[]>
  >({});
  const [uploadingBySession, setUploadingBySession] = useState<
    Record<string, PendingAttachmentUpload[]>
  >({});
  const stagedAttachmentsRef = useRef(stagedAttachmentsBySession);
  stagedAttachmentsRef.current = stagedAttachmentsBySession;
  const uploadingBySessionRef = useRef(uploadingBySession);
  uploadingBySessionRef.current = uploadingBySession;
  const stagedAttGenRef = useRef(new Map<string, number>());
  const pendingAttachmentIdsRef = useRef(new Map<string, string[]>());

  const bumpStagedAttGen = useCallback((sid: string): number => {
    const next = (stagedAttGenRef.current.get(sid) ?? 0) + 1;
    stagedAttGenRef.current.set(sid, next);
    return next;
  }, []);

  const loadStagedAttachments = useCallback(
    async (sid: string) => {
      if (!sid || sid === NO_SESSION || pairedRef.current) return;
      const gen = bumpStagedAttGen(sid);
      try {
        const res = await window.wovra.v2ListAttachments(sid, { stagedOnly: true });
        if (stagedAttGenRef.current.get(sid) !== gen) return;
        setStagedAttachmentsBySession((prev) => ({ ...prev, [sid]: res.attachments }));
      } catch {
        // Staged attachments are best-effort on connect/switch; errors surface on user action.
      }
    },
    [bumpStagedAttGen]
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
      setStatus(`读取这个对话的执行记录失败: ${errorText(err)}`, "error");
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
      setStatus(`读取更早的执行记录失败: ${errorText(err)}`, "error");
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
  }, []);

  /** Unified epoch-checked Home status reader so late refreshes NEVER overwrite newer writes. */
  const refreshHomeStatus = useCallback(async (): Promise<V2HomeStatus | null> => {
    const homeRead = ++homeEpochRef.current;
    const next = await window.wovra.v2HomeStatus();
    if (homeRead !== homeEpochRef.current) return null;
    setV2HomeStatus(next);
    return next;
  }, []);

  const loadOnboardingAndHome = useCallback(async () => {
    const obRead = ++onboardingEpochRef.current;
    const homeRead = ++homeEpochRef.current;
    const [obOutcome, homeOutcome] = await Promise.allSettled([
      window.wovra.v2OnboardingStatus({ include_probes: false }),
      window.wovra.v2HomeStatus(),
    ]);
    if (homeRead === homeEpochRef.current && homeOutcome.status === "fulfilled") {
      setV2HomeStatus(homeOutcome.value);
    }
    if (obRead === onboardingEpochRef.current) {
      if (obOutcome.status === "fulfilled") {
        v2OnboardingRef.current = obOutcome.value;
        setV2Onboarding(obOutcome.value);
      }
      setOnboardingSettled(true);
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
        setSelectedGraphId((prev) => {
          if (prev) {
            const existing =
              ov.graphs.find((g) => g.id === prev) ?? ov.pending_graphs.find((g) => g.id === prev);
            if (!existing || !isTeamManagedGraph(existing)) return prev;
          }
          return (
            ov.graphs.find((g) => !isTeamManagedGraph(g))?.id ??
            ov.pending_graphs.find((g) => !isTeamManagedGraph(g))?.id ??
            null
          );
        });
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

  // Clear stale "已是最新版本" toast whenever updater transitions to available/downloading/downloaded/error.
  useEffect(() => {
    const phase = updaterState?.phase;
    if (
      phase === "available" ||
      phase === "downloading" ||
      phase === "downloaded" ||
      phase === "error"
    ) {
      setErrorToast((cur) => (cur?.tag === "update-latest" ? null : cur));
    }
  }, [updaterState?.phase]);

  // Resolve cross-project running teams referenced by updater active-tasks guard so the user sees
  // the real project and conversation instead of raw `team team-...` IDs.
  const guardTaskIdsKey =
    updaterState?.blockedByActiveTasks && updaterState.activeTasks.length > 0
      ? updaterState.activeTasks.map((t) => t.id).join(",")
      : "";
  useEffect(() => {
    if (!guardTaskIdsKey || pairedRef.current) {
      setGuardResolvedTeams([]);
      return;
    }
    const ids = guardTaskIdsKey
      .split(",")
      .filter((id) => id.startsWith("team-"));
    if (ids.length === 0) {
      setGuardResolvedTeams([]);
      return;
    }
    let cancelled = false;
    void Promise.all(
      ids.map((tid) =>
        window.wovra
          .v2TeamGet(tid)
          .then((res) => res.team)
          .catch(() => null)
      )
    ).then((found) => {
      if (!cancelled) {
        setGuardResolvedTeams(found.filter((t): t is V2TeamRun => t !== null));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [guardTaskIdsKey]);

  const checkForUpdates = async () => {
    if (updaterBusy) return;
    setUpdaterBusy(true);
    setErrorToast((cur) => (cur?.tag === "update-latest" ? null : cur));
    try {
      const next = await window.wovra.updaterCheck();
      setUpdaterState(next);
      if (next.phase === "not-available") {
        setToastExpanded(false);
        setErrorToast({
          id: ++toastIdRef.current,
          tone: "notice",
          summary: "已是最新版本",
          detail: null,
          tag: "update-latest",
        });
      }
      // When `next.phase === "error"`, HostUpdateBar already renders the top error card with
      // expandable details and Retry — do not emit a duplicate floating error toast.
    } catch (err) {
      const st = await window.wovra.updaterGetState().catch(() => null);
      if (st) setUpdaterState(st);
      if (st?.phase !== "error") {
        setStatus(`检查更新失败: ${errorText(err)}`, "error");
      }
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
      // HostUpdateBar already renders `phase === "error"` with details and Retry.
    } catch (err) {
      const st = await window.wovra.updaterGetState().catch(() => null);
      if (st) setUpdaterState(st);
      if (st?.phase !== "error") {
        setStatus(`下载更新失败: ${errorText(err)}`, "error");
      }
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
      if (!res.ok && !res.blockedByActiveTasks) setStatus(`安装更新失败: ${res.message}`, "error");
    } catch (err) {
      setStatus(`安装更新失败: ${errorText(err)}`, "error");
    } finally {
      setUpdaterBusy(false);
    }
  };

  const connected = ping !== null;
  const pairedRemote = ping?.daemonRoleMode === "paired-remote";
  const anyActive = overview?.graphs.some(isActive) ?? false;
  const anyStandaloneActive =
    overview?.graphs.some((g) => !isTeamManagedGraph(g) && isActive(g)) ?? false;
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
          setStatus("实时事件有缺失，已重新读取当前状态", "notice");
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
          const detailSeen = activeDetailSeenSetsRef.current.get(worker.team_id);
          if (detailSeen) {
            for (const s of detailSeen) s.add(worker.worker_id);
          }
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
        case "attachment.changed": {
          const attSid = String(ev.payload.session_id ?? "");
          if (attSid) void loadStagedAttachments(attSid);
          break;
        }
        case "provider.auth_changed":
        case "provider.quota_updated":
        case "catalog.updated":
        case "aliases.changed":
          void loadV2ProvidersAndCatalog();
          break;
        case "git.changed":
          if (pairedRef.current) break;
          setGitEventSeq((n) => n + 1);
          void refreshProjectGit(
            activeGitScopeRef.current.projectId,
            activeGitScopeRef.current.worktreeDir,
            activeGitScopeRef.current.sessionId
          );
          break;
        case "presence.changed":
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
    refreshProjectGit,
    loadStagedAttachments,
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
        if (pairedRemote) await Promise.all([refreshTail(), refreshUpdater()]);
        else await Promise.all([pollOverview(), refreshTail(), pollFleet(), refreshUpdater()]);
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
  }, [connected, pairedRemote, anyActive, pollOverview, refreshTail, pollFleet, refreshUpdater]);

  // ------------------------------------------------------------ first connection

  const loadTimeline = timeline.load;
  const connectOnce = useCallback(async (): Promise<boolean> => {
    try {
      const p = await window.wovra.ping();
      const isPaired = p.daemonRoleMode === "paired-remote";
      pairedRef.current = isPaired;
      const [sessions, ov] = await Promise.all([
        isPaired ? null : readV2Workspace(),
        isPaired ? null : pollOverview(),
        isPaired ? null : pollFleet(),
      ]);
      const last = readStoredLastSessionId(p);
      const first = sessions ? pickSession(sessions, last) : SESSION;
      const storedProjectId = readStoredLastProjectId(p);
      const fallbackProjectId =
        !storedProjectId && sessions && last
          ? (sessions.find((s) => s.session_id === last && !s.archived)?.project_id ?? null)
          : null;
      setLastProjectId(storedProjectId ?? fallbackProjectId);
      await Promise.all([
        first === NO_SESSION ? null : loadDraft(first),
        first === activeSessionRef.current ? loadTimeline() : null,
      ]);
      setActiveSessionId(first);
      setPing(p);
      setBuddyId((prev) => prev ?? ov?.buddies[0]?.id ?? null);
      setConnectionError(null);
      setStreamLost(false);
      void loadV2ProvidersAndCatalog();
      void loadOnboardingAndHome();
      void ptys.sync().catch(() => undefined);
      return true;
    } catch (err) {
      setConnectionError(errorText(err));
      return false;
    }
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

  const retryConnection = useCallback(async () => {
    if (retryingConnection) return;
    setRetryingConnection(true);
    try {
      if (!ping) {
        await connectOnce();
        return;
      }
      await window.wovra.ping();
      if (pairedRef.current) await refreshTail();
      else await Promise.all([pollOverview(), refreshTail(), pollFleet()]);
      setConnectionError(null);
      setStreamLost(false);
      reloadAll();
    } catch (err) {
      setConnectionError(errorText(err));
    } finally {
      setRetryingConnection(false);
    }
  }, [retryingConnection, ping, connectOnce, refreshTail, pollOverview, pollFleet, reloadAll]);

  useEffect(() => {
    let stopped = false;
    let timer = 0;
    const attempt = async () => {
      const ok = await connectOnce();
      if (!ok && !stopped) {
        timer = window.setTimeout(attempt, POLL_IDLE_MS);
      }
    };
    void attempt();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [connectOnce]);

  // Phase 4 + Startup Project Chooser:
  // - On genuine fresh install, auto-show 3-step Landing (never stack chooser over Landing).
  // - Otherwise on local Home startup, show Startup Project Chooser until the user picks a project.
  useEffect(() => {
    if (landingAutoCheckedRef.current || !ping) return;
    if (pairedRemote) {
      landingAutoCheckedRef.current = true;
      setStartupChecked(true);
      return;
    }
    if (!workspaceKnown || !onboardingSettled) return;
    landingAutoCheckedRef.current = true;
    const landingWillShow = shouldAutoShowLanding({
      onboarding: v2Onboarding,
      projects: v2Projects,
      sessions: v2Sessions,
      overview,
      pairedRemote,
      installKind: ping.installKind,
    });
    if (landingWillShow) {
      openModal({ kind: "landing", canDismiss: false });
    } else if (
      shouldShowStartupProjectChooser({
        pairedRemote,
        workspaceKnown,
        landingWillShow,
        projects: v2Projects,
        alreadyChosen: startupProjectChosenRef.current,
      })
    ) {
      openModal({ kind: "project-chooser", canDismiss: false });
    }
    setStartupChecked(true);
  }, [
    workspaceKnown,
    onboardingSettled,
    v2Onboarding,
    v2Projects,
    v2Sessions,
    overview,
    pairedRemote,
    ping,
    openModal,
  ]);

  useEffect(() => {
    if (!ping || pairedRemote || !activeProjectId || !startupProjectChosenRef.current) return;
    writeStoredLastProjectId(ping, activeProjectId);
    setLastProjectId(activeProjectId);
  }, [ping, pairedRemote, activeProjectId]);

  useEffect(() => {
    if (!ping || activeSessionId === NO_SESSION) return;
    const sid = activeSessionId;
    window.localStorage.setItem(lastSessionKey(ping), sid);
    setRenamingSession(false);
    let left = false;
    let timer = 0;
    const open = async () => {
      try {
        await Promise.all([
          loadTimeline(),
          loadDraft(sid),
          loadRecords(sid),
          loadStagedAttachments(sid),
        ]);
      } catch (err) {
        if (left) return;
        setStatus(`打开对话失败，稍后重试: ${errorText(err)}`, "error");
        timer = window.setTimeout(open, POLL_IDLE_MS);
      }
    };
    void open();
    return () => {
      left = true;
      window.clearTimeout(timer);
    };
  }, [ping, activeSessionId, loadTimeline, loadDraft, loadRecords, loadStagedAttachments]);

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
      flushAll().catch((err: unknown) => setStatus(`草稿保存失败: ${errorText(err)}`, "error"));
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => {
      unsubscribe();
      window.removeEventListener("beforeunload", onBeforeUnload);
    };
  }, []);

  // ------------------------------------------------------------ File & Picture Attachments

  const pickAttachments = useCallback(
    async (kind: V2AttachmentKind) => {
      const sid = activeSessionRef.current;
      if (sid === NO_SESSION || pairedRef.current) return;
      try {
        const res = await window.wovra.v2PickAttachments(sid, kind);
        if (res.attachments.length > 0) {
          bumpStagedAttGen(sid);
          setStagedAttachmentsBySession((prev) => ({
            ...prev,
            [sid]: mergeUploadedAttachments(prev[sid] ?? [], res.attachments),
          }));
        }
        if (res.errors.length > 0) {
          setStatus(res.errors[0]!, "error");
        }
      } catch (err) {
        setStatus(`上传失败: ${refusalText(errorText(err))}`, "error");
      }
    },
    [bumpStagedAttGen, setStatus]
  );

  const uploadFiles = useCallback(
    async (files: File[]) => {
      const sid = activeSessionRef.current;
      if (sid === NO_SESSION || pairedRef.current || files.length === 0) return;
      const existingCount =
        (stagedAttachmentsRef.current[sid] ?? []).length +
        (uploadingBySessionRef.current[sid] ?? []).length;
      const { acceptedIndices, errors } = validateFilesForUpload(
        files.map((f) => ({ name: f.name, size: f.size })),
        existingCount
      );
      if (errors.length > 0) {
        setStatus(errors[0]!, "error");
      }
      if (acceptedIndices.length === 0) return;

      for (const idx of acceptedIndices) {
        const file = files[idx]!;
        const filename = normalizeUploadFilename(file.name, file.type);
        const tempId = `up-${crypto.randomUUID()}`;
        const pending: PendingAttachmentUpload = {
          tempId,
          filename,
          byteSize: file.size,
          isImage: isSafeImageMime(file.type),
        };
        setUploadingBySession((prev) => ({
          ...prev,
          [sid]: [...(prev[sid] ?? []), pending],
        }));
        try {
          const buf = await file.arrayBuffer();
          const b64 = arrayBufferToBase64(buf);
          const { attachment } = await window.wovra.v2UploadAttachment(
            sid,
            filename,
            file.type || null,
            b64
          );
          if (attachment.is_image && isSafeImageMime(attachment.mime_type)) {
            primeAttachmentPreview(attachment.attachment_id, attachment.mime_type, b64);
          }
          bumpStagedAttGen(sid);
          setStagedAttachmentsBySession((prev) => ({
            ...prev,
            [sid]: mergeUploadedAttachments(prev[sid] ?? [], [attachment]),
          }));
        } catch (err) {
          setStatus(`上传失败: ${refusalText(errorText(err))}`, "error");
        } finally {
          setUploadingBySession((prev) => ({
            ...prev,
            [sid]: (prev[sid] ?? []).filter((p) => p.tempId !== tempId),
          }));
        }
      }
    },
    [bumpStagedAttGen, setStatus]
  );

  const removeAttachment = useCallback(
    async (attachmentId: string) => {
      const sid = activeSessionRef.current;
      if (sid === NO_SESSION || pairedRef.current) return;
      try {
        await window.wovra.v2DeleteAttachment(attachmentId);
        bumpStagedAttGen(sid);
        for (const [cmdId, ids] of pendingAttachmentIdsRef.current.entries()) {
          if (ids.includes(attachmentId)) {
            const next = ids.filter((id) => id !== attachmentId);
            if (next.length === 0) pendingAttachmentIdsRef.current.delete(cmdId);
            else pendingAttachmentIdsRef.current.set(cmdId, next);
          }
        }
        setStagedAttachmentsBySession((prev) => ({
          ...prev,
          [sid]: removeAttachmentById(prev[sid] ?? [], attachmentId),
        }));
      } catch (err) {
        setStatus(`移除附件失败: ${refusalText(errorText(err))}`, "error");
      }
    },
    [bumpStagedAttGen, setStatus]
  );

  const send = async () => {
    const sid = activeSessionId;
    if (sid === NO_SESSION) return;
    if (switchLock.current.has(sid)) {
      setStatus("正在切换模型，切换完成后再发送", "notice");
      return;
    }
    if (needsRuntime(activeProjectMeta, activeSessionMeta)) {
      setStatus(NEEDS_RUNTIME, "error");
      return;
    }
    if ((uploadingBySessionRef.current[sid] ?? []).length > 0) {
      setStatus("附件正在上传，请稍候发送", "notice");
      return;
    }
    const activeDraft = getOrCreateDraft(sid);
    const initialStaged = pairedRef.current ? [] : (stagedAttachmentsRef.current[sid] ?? []);
    if (sendLock.current.has(sid) || (!activeDraft.getText().trim() && initialStaged.length === 0)) {
      return;
    }
    sendLock.current.add(sid);
    setSendingIn((prev) => ({ ...prev, [sid]: true }));
    let sent: string | null = null;
    let boundIds: string[] = [];
    let synthesizedPrompt = false;
    try {
      await loadDraft(sid);
      // Re-read current attachment/upload state AFTER async loadDraft so concurrent changes aren't stale.
      if ((uploadingBySessionRef.current[sid] ?? []).length > 0) {
        setStatus("附件正在上传，请稍候发送", "notice");
        return;
      }
      const staged = pairedRef.current ? [] : (stagedAttachmentsRef.current[sid] ?? []);
      const earlier = activeDraft.pending;
      const isRetry = earlier?.text === activeDraft.getText() && earlier.followUp === followUpTask;
      if (earlier && !isRetry) {
        if ((await queuedCommands(sid)).has(earlier.commandId)) {
          pendingAttachmentIdsRef.current.delete(earlier.commandId);
          activeDraft.confirmSend(earlier.commandId);
          await timeline.refreshAux();
        } else {
          pendingAttachmentIdsRef.current.delete(earlier.commandId);
          activeDraft.forgetSend(earlier.commandId);
        }
        if (!activeDraft.getText().trim() && staged.length === 0) {
          return;
        }
      }
      if (!activeDraft.getText().trim() && staged.length > 0) {
        activeDraft.set(buildAttachmentOnlyPrompt(staged));
        synthesizedPrompt = true;
      }
      const attempt = await activeDraft.beginSend(
        activeDraft.pending ?? {
          commandId: `desk-cmd-${crypto.randomUUID()}`,
          task: followUpTask ?? `desk-task-${crypto.randomUUID()}`,
          followUp: followUpTask,
        }
      );
      if (!attempt) {
        if (synthesizedPrompt) activeDraft.set("");
        setStatus("草稿刚在别处改过或已发送，请确认后再发送", "error");
        return;
      }
      const { commandId, followUp } = attempt;
      sent = commandId;
      // Freeze the exact attachment ID snapshot for this commandId across retries.
      let frozenIds = pendingAttachmentIdsRef.current.get(commandId);
      if (frozenIds === undefined) {
        frozenIds = staged.map((a) => a.attachment_id);
        if (frozenIds.length > 0) {
          pendingAttachmentIdsRef.current.set(commandId, frozenIds);
        }
      }
      if (frozenIds.length > 0) {
        bumpStagedAttGen(sid);
        await window.wovra.v2BindTurnAttachments(sid, commandId, frozenIds);
        boundIds = frozenIds;
      }
      const bubble = await transmit(sid, attempt, attempt.expectedDraftVersion);
      if (bubble.state === "withdrawn") {
        if (boundIds.length > 0) {
          bumpStagedAttGen(sid);
          await window.wovra.v2UnbindTurnAttachments(sid, commandId).catch(() => undefined);
          boundIds = [];
        }
        pendingAttachmentIdsRef.current.delete(commandId);
        activeDraft.forgetSend(commandId, true);
        if (synthesizedPrompt) activeDraft.set("");
        setStatus("消息已在别处撤回，草稿已保留", "notice");
        return;
      }
      pendingAttachmentIdsRef.current.delete(commandId);
      if (boundIds.length > 0) {
        const boundSet = new Set(boundIds);
        bumpStagedAttGen(sid);
        setStagedAttachmentsBySession((prev) => ({
          ...prev,
          [sid]: (prev[sid] ?? []).filter((a) => !boundSet.has(a.attachment_id)),
        }));
        boundIds = [];
      }
      activeDraft.confirmSend(commandId);
      activeDraft.flush().catch((err: unknown) => setStatus(`草稿保存失败: ${errorText(err)}`, "error"));
      setFollowUps((prev) => (prev[sid] === followUp ? { ...prev, [sid]: null } : prev));
      scrollMemory.current = null;
      void loadRecords(sid);
      if (activeSessionRef.current === sid) await timeline.refreshTail();
    } catch (err) {
      if (sent !== null && errorText(err).includes("ERR_COMMAND_SUPERSEDED")) {
        pendingAttachmentIdsRef.current.delete(sent);
        if (boundIds.length > 0) {
          const boundSet = new Set(boundIds);
          bumpStagedAttGen(sid);
          setStagedAttachmentsBySession((prev) => ({
            ...prev,
            [sid]: (prev[sid] ?? []).filter((a) => !boundSet.has(a.attachment_id)),
          }));
        }
        activeDraft.confirmSend(sent);
        activeDraft.flush().catch((e: unknown) => setStatus(`草稿保存失败: ${errorText(e)}`, "error"));
        setStatus("另一窗口已接管这条消息，未重复发送", "error");
        return;
      }
      if (sent !== null && boundIds.length > 0) {
        bumpStagedAttGen(sid);
        await window.wovra.v2UnbindTurnAttachments(sid, sent).catch(() => undefined);
      }
      if (synthesizedPrompt) {
        activeDraft.set("");
      }
      setStatus(`发送失败: ${refusalText(errorText(err))}`, "error");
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

  const addProjectFolder = async (): Promise<boolean> => {
    try {
      const picked = await window.wovra.v2PickProjectFolder();
      if (!picked.path) return false;
      const res = await window.wovra.v2AddProject({ repo_path: picked.path });
      await loadV2Workspace();
      const storedLastSession = pingRef.current
        ? readStoredLastSessionId(pingRef.current)
        : null;
      let targetSession = pickTargetSessionForProject(
        res.sessions,
        res.project.project_id,
        storedLastSession
      );
      if (!targetSession) {
        const created = await window.wovra.v2CreateSession({ project_id: res.project.project_id });
        await loadV2Workspace();
        targetSession = created.session;
      }
      openNewSession(targetSession);
      if (pingRef.current) {
        writeStoredLastProjectId(pingRef.current, res.project.project_id);
      }
      setLastProjectId(res.project.project_id);
      startupProjectChosenRef.current = true;
      return true;
    } catch (err) {
      setStatus(`添加项目失败: ${errorText(err)}`, "error");
      return false;
    }
  };

  const selectStartupProject = useCallback(
    async (projectId: string): Promise<boolean> => {
      if (projectChooserBusyRef.current) return false;
      projectChooserBusyRef.current = true;
      try {
        const targetProject = v2ProjectsRef.current.find(
          (p) => p.project_id === projectId && !p.archived
        );
        if (!targetProject) {
          await loadV2Workspace();
          setStatus("该项目已不可用，请重新选择", "notice");
          return false;
        }
        const storedLastSession = pingRef.current
          ? readStoredLastSessionId(pingRef.current)
          : null;
        const targetSession = pickTargetSessionForProject(
          v2SessionsRef.current,
          projectId,
          storedLastSession
        );
        if (targetSession) {
          setActiveSessionId(targetSession.session_id);
        } else {
          const created = await window.wovra.v2CreateSession({ project_id: projectId });
          await loadV2Workspace();
          openNewSession(created.session);
        }
        if (pingRef.current) {
          writeStoredLastProjectId(pingRef.current, projectId);
        }
        setLastProjectId(projectId);
        startupProjectChosenRef.current = true;
        return true;
      } catch (err) {
        setStatus(`打开项目失败: ${errorText(err)}`, "error");
        return false;
      } finally {
        projectChooserBusyRef.current = false;
      }
    },
    [loadV2Workspace, setStatus]
  );

  const finishLandingModal = useCallback(
    (expectedSessionId: number) => {
      startupProjectChosenRef.current = true;
      if (pingRef.current && activeProjectIdRef.current) {
        writeStoredLastProjectId(pingRef.current, activeProjectIdRef.current);
        setLastProjectId(activeProjectIdRef.current);
      }
      closeModalIfCurrent(expectedSessionId);
    },
    [closeModalIfCurrent]
  );

  const createSessionInProject = async (projectId: string) => {
    try {
      const res = await window.wovra.v2CreateSession({ project_id: projectId });
      await loadV2Workspace();
      openNewSession(res.session);
    } catch (err) {
      setStatus(`新建对话失败: ${errorText(err)}`, "error");
    }
  };

  const createWorktreeSessionInProject = async (
    projectId: string,
    branchName: string
  ): Promise<boolean> => {
    try {
      const created = await window.wovra.v2CreateSession({
        project_id: projectId,
        title: branchName,
      });
      try {
        const wtRes = await window.wovra.v2GitWorktreeCreate({
          project_id: projectId,
          branch_name: branchName,
          create_branch: true,
          session_id: created.session.session_id,
        });
        await loadV2Workspace();
        openNewSession(wtRes.session ?? created.session);
        setGitEventSeq((n) => n + 1);
        return true;
      } catch (wtErr) {
        // Roll back empty session if worktree creation failed.
        await window.wovra.v2DeleteSession(created.session.session_id).catch(() => undefined);
        throw wtErr;
      }
    } catch (err) {
      setStatus(`创建工作树对话失败: ${errorText(err)}`, "error");
      return false;
    }
  };

  const createSessionInExistingWorktree = async (
    projectId: string,
    worktreePath: string,
    branchName: string | null
  ) => {
    try {
      const created = await window.wovra.v2CreateSession({
        project_id: projectId,
        ...(branchName ? { title: branchName } : {}),
      });
      let targetSession = created.session;
      if (worktreePath) {
        const bound = await window.wovra.v2GitWorktreeBindSession(
          created.session.session_id,
          worktreePath
        );
        targetSession = bound.session;
      }
      await loadV2Workspace();
      openNewSession(targetSession);
      setGitEventSeq((n) => n + 1);
    } catch (err) {
      setStatus(`新建对话失败: ${errorText(err)}`, "error");
    }
  };

  const handleGitWorkspaceChanged = useCallback(async () => {
    await loadV2Workspace();
    setGitEventSeq((n) => n + 1);
    void refreshProjectGit(
      activeGitScopeRef.current.projectId,
      activeGitScopeRef.current.worktreeDir,
      activeGitScopeRef.current.sessionId
    );
  }, [loadV2Workspace, refreshProjectGit]);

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
    } catch (err) {
      setStatus(`重命名失败: ${refusalText(errorText(err))}`, "error");
    }
  };

  const renameProject = async (project: V2Project, name: string) => {
    const trimmed = name.trim();
    if (!trimmed || trimmed === project.name) return;
    try {
      await window.wovra.v2UpdateProject({
        project_id: project.project_id,
        name: trimmed,
        expected_version: project.version,
      });
      await loadV2Workspace();
    } catch (err) {
      setStatus(`重命名项目失败: ${refusalText(errorText(err))}`, "error");
    }
  };

  const archiveProject = async (project: V2Project) => {
    try {
      const { cancelled_messages } = await window.wovra.v2UpdateProject({
        project_id: project.project_id,
        archived: true,
        expected_version: project.version,
      });
      await loadV2Workspace();
      if (cancelled_messages > 0) {
        setStatus(`已归档项目，已取消 ${cancelled_messages} 条未执行的消息`, "notice");
      }
    } catch (err) {
      await loadV2Workspace();
      setStatus(`归档项目失败: ${refusalText(errorText(err))}`, "error");
    }
  };

  const renameSessionItem = async (session: V2Session, title: string) => {
    const trimmed = title.trim();
    if (!trimmed || trimmed === session.title) return;
    try {
      await window.wovra.v2UpdateSession({
        session_id: session.session_id,
        title: trimmed,
        expected_version: session.version,
      });
      await loadV2Workspace();
    } catch (err) {
      setStatus(`重命名失败: ${refusalText(errorText(err))}`, "error");
    }
  };

  const archiveSession = async (session: V2Session) => {
    try {
      await window.wovra.v2UpdateSession({
        session_id: session.session_id,
        archived: true,
        expected_version: session.version,
      });
      await loadV2Workspace();
    } catch (err) {
      await loadV2Workspace();
      setStatus(`归档对话失败: ${refusalText(errorText(err))}`, "error");
    }
  };

  const loadArchivedItems = useCallback(async () => {
    const [{ projects: allProjects }, { sessions: allSessions }] = await Promise.all([
      window.wovra.v2ListProjects(true),
      window.wovra.v2ListSessions(undefined, true),
    ]);
    const archivedProjects = allProjects.filter((p) => p.archived);
    const archivedProjectIds = new Set(archivedProjects.map((p) => p.project_id));
    const archivedSessions = allSessions.filter(
      (s) => s.archived && !archivedProjectIds.has(s.project_id)
    );
    return { projects: archivedProjects, sessions: archivedSessions };
  }, []);

  const restoreProject = async (project: V2Project) => {
    try {
      await window.wovra.v2UpdateProject({
        project_id: project.project_id,
        archived: false,
        expected_version: project.version,
      });
      await loadV2Workspace();
    } catch (err) {
      setStatus(`恢复项目失败: ${refusalText(errorText(err))}`, "error");
    }
  };

  const restoreSession = async (session: V2Session) => {
    try {
      await window.wovra.v2UpdateSession({
        session_id: session.session_id,
        archived: false,
        expected_version: session.version,
      });
      await loadV2Workspace();
      setActiveSessionId(session.session_id);
    } catch (err) {
      setStatus(`恢复对话失败: ${refusalText(errorText(err))}`, "error");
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
      if (next === "standard" && ended > 0) {
        setStatus(`${ended} 条未执行的消息已取消，需要时请重新发送`, "notice");
      }
    } catch (err) {
      await loadV2Workspace();
      setStatus(`更新项目安全级别失败: ${refusalText(errorText(err))}`, "error");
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
      await window.wovra.v2SwitchRuntime({ session_id: sid, ...next });
      await Promise.all([loadV2Workspace(), loadRecords(sid)]);
      return true;
    } catch (err) {
      const why = `切换失败: ${refusalText(errorText(err))}`;
      const bound = bindRuntimeError(why, projectBefore, sessionBefore);
      setRuntimeErrors((prev) => ({ ...prev, [sid]: bound }));
      // P2 #16: Scope runtime refusal toast to `(sessionId, policyVersion, runtimeVersion)`.
      if (activeSessionRef.current === sid) {
        setScopedError(why, {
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
    } catch (err) {
      setStatus(`审批没有生效: ${refusalText(errorText(err))}`, "error");
    } finally {
      await loadApprovals();
      approvalLock.current = false;
      setApprovalBusy(false);
      void refresh().catch(() => undefined);
    }
  };

  // ------------------------------------------------------------ theme, appearance & motion

  const [appearance, setAppearance] = useState<AppearanceMode>(() => readStoredAppearance());
  const [osPrefersDark, setOsPrefersDark] = useState<boolean>(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
      : false
  );
  // Detects reloads inside the same window (e.g. visual QA scripts applying a preset then reloading).
  const wasReloadedRef = useRef<boolean>(false);
  useEffect(() => {
    try {
      if (window.sessionStorage.getItem("wovra.seen-load") === "1") {
        wasReloadedRef.current = true;
      } else {
        window.sessionStorage.setItem("wovra.seen-load", "1");
      }
    } catch {
      // Ignore storage failures.
    }
  }, []);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => setOsPrefersDark(mq.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  const theme = overview?.theme;
  const initialDaemonThemeIdRef = useRef<string | null>(null);
  const [daemonThemeChanged, setDaemonThemeChanged] = useState(false);
  useEffect(() => {
    if (!theme) return;
    if (initialDaemonThemeIdRef.current === null) {
      initialDaemonThemeIdRef.current = theme.id;
    } else if (theme.id !== initialDaemonThemeIdRef.current) {
      setDaemonThemeChanged(true);
    }
  }, [theme]);

  const themeError = useMemo(() => (theme ? themeProblem(theme) : null), [theme]);
  const [localReduceMotion, setLocalReduceMotion] = useState<boolean | null>(null);
  const effectiveTheme = useMemo(
    () =>
      resolveTheme({
        appearance,
        osPrefersDark,
        daemonTheme: theme && !themeError ? theme : null,
        respectLegacyDark: daemonThemeChanged || wasReloadedRef.current,
        reduceMotionOverride: localReduceMotion,
      }),
    [appearance, osPrefersDark, theme, themeError, daemonThemeChanged, localReduceMotion]
  );
  const hostMode = useMemo<"light" | "dark">(() => {
    if (appearance === "light") return "light";
    if (appearance === "dark") return "dark";
    const legacy = theme && !themeError ? isLegacyBuiltinTheme(theme) : null;
    if (legacy === "light") return "light";
    if (legacy === "dark" && (daemonThemeChanged || wasReloadedRef.current)) return "dark";
    return osPrefersDark ? "dark" : "light";
  }, [appearance, osPrefersDark, theme, themeError, daemonThemeChanged]);
  const reduceMotion = useReducedMotion(effectiveTheme.reduce_motion);
  const style = useMemo(
    () => themeStyle(effectiveTheme, reduceMotion),
    [effectiveTheme, reduceMotion]
  );

  const handleAppearance = useCallback(
    (next: AppearanceMode) => {
      setAppearance(next);
      writeStoredAppearance(next);
      setDaemonThemeChanged(false);
      wasReloadedRef.current = false;
      if (connected && !pairedRef.current) {
        const target =
          next === "light"
            ? BUILTIN_LIGHT
            : next === "dark"
              ? BUILTIN_DARK
              : osPrefersDark
                ? BUILTIN_DARK
                : BUILTIN_LIGHT;
        const payload =
          localReduceMotion === null ? target : { ...target, reduce_motion: localReduceMotion };
        void window.wovra
          .m1SetTheme(JSON.stringify(payload))
          .then(() => refresh(), () => undefined);
      }
    },
    [connected, osPrefersDark, localReduceMotion, refresh]
  );

  const toggleReduceMotion = (next: boolean) => {
    setLocalReduceMotion(next);
    if (theme && !themeError) {
      void window.wovra
        .m1SetTheme(JSON.stringify({ ...theme, reduce_motion: next }))
        .then(() => refresh(), () => undefined);
    }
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
  const standaloneGraphs = useMemo(
    () => graphs.filter((g) => !isTeamManagedGraph(g)),
    [graphs]
  );
  const standalonePending = useMemo(
    () => pending.filter((g) => !isTeamManagedGraph(g)),
    [pending]
  );
  const summary = graphs.find((g) => g.id === selectedGraphId) ?? null;
  const standaloneSummary = summary && !isTeamManagedGraph(summary) ? summary : null;
  const teamPendingInOverview = (overview?.pending_graphs ?? []).filter(isTeamManagedGraph).length;
  const standalonePendingTotal = Math.max(
    standalonePending.length,
    (overview?.pending_graph_total ?? 0) - teamPendingInOverview
  );

  const graphLock = useRef(false);
  const graphAction = async (
    label: string,
    action: () => Promise<{ text: string; level: StatusLevel } | null | void>
  ): Promise<boolean> => {
    if (graphLock.current) return false;
    graphLock.current = true;
    setGraphBusy(true);
    try {
      const notice = await action();
      await refresh();
      if (notice) setStatus(notice.text, notice.level);
      return true;
    } catch (err) {
      await refresh().catch(() => undefined);
      setStatus(`${label}失败: ${refusalText(errorText(err))}`, "error");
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
        return null;
      }
      try {
        await window.wovra.m1StartGraph(graph_id);
      } catch (err) {
        return { text: `启动任务失败: ${refusalText(errorText(err))}`, level: "error" };
      }
      return null;
    });

  const integrate = (graphId: string, binding: ApprovalBinding | null) =>
    graphAction(binding ? "合并" : "组合测试", async () => {
      const outcome = binding
        ? await window.wovra.m1IntegrateGraph(graphId, true, binding)
        : await window.wovra.m1IntegrateGraph(graphId, false);
      const described = describeOutcome(outcome.status);
      return described.tone === "error"
        ? { text: `合并结果：${described.text}`, level: "error" }
        : null;
    });

  const readApprovalBody = useCallback(
    async (id: string) => (await window.wovra.v2GetApproval(id)).body,
    []
  );

  const [fullDiff, setFullDiff] = useState<{ candidateId: string; complete: boolean; text: string } | null>(null);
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
    openDrawerTo("diff");
  };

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
      if ("candidateId" in target) setFullDiff({ candidateId: target.candidateId, complete, text });
    } catch (err) {
      if (!superseded()) {
        setDiffState((prev) => cancelWorkspaceDiffState(prev, ++diffGenRef.current));
        setStatus(`加载完整变更失败: ${errorText(err)}`, "error");
      }
    }
  };
  const { review, diffText: candidateDiffText } = reviewOf(detail?.integration ?? null, fullDiff);
  const diffOutdated = outdatedReason(diff, detail);
  const diffSurfaceAvailable = !pairedRemote;
  const diffPanelActiveInUi = drawerOpen && drawerTab === "diff";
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

      openDrawerTo("diff");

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
            title: `协同变更 · ${team.goal || "当前协同"}`,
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
              title: `协同变更 · ${team.goal || "当前协同"}`,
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
        } else {
          setTeamReviewedDiff(null);
          setStatus("变更未完整加载，无法批准发布", "error");
        }
      } catch (err) {
        if (generation !== diffGenRef.current || scopeEpoch !== teamScopeEpochRef.current) return;
        setTeamReviewedDiff(null);
        setMountedCm6Proof(null);
        setDiffState((prev) => cancelWorkspaceDiffState(prev, ++diffGenRef.current));
        const msg = describeTeamError(err);
        setTeamIntegrationError(msg);
        setStatus(`加载变更失败: ${msg}`, "error");
      }
    },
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
        if (!res.preflight_ok) {
          setStatus("协同预检待处理，请先登录或指定有效模型", "notice");
        }
        return true;
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId: null, version: null, message: msg });
          setStatus(`启动协同失败：${msg}`, "error");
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
        if (!res.preflight_ok) {
          setStatus("协同仍缺少必要登录或模型绑定", "notice");
        }
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId, version: targetVersion, message: msg });
          setStatus(`恢复协同失败：${msg}`, "error");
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
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId, version: targetVersion, message: msg });
          setStatus(`裁决提交失败：${msg}`, "error");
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
        const msg = liveCheck.blockReason ?? "审阅状态已失效，请重新查看完整变更后再批准发布";
        setTeamIntegrationError(msg);
        setStatus(`批准发布被拦截：${msg}`, "error");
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
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamIntegrationError(msg);
          setTeamReviewedDiff(null);
          setMountedCm6Proof(null);
          setStatus(`批准发布失败：${msg}`, "error");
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
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          const msg = describeTeamError(err);
          setTeamError({ teamId, version: targetVersion, message: msg });
          setStatus(`取消协同失败：${msg}`, "error");
        }
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail]
  );

  const handleSteerWorker = useCallback(
    async (workerId: string, message: string) => {
      const ctx = teamDetailCoordinatorRef.current;
      if (!ctx) return false;
      const out = await executeWorkerSteer(
        ctx,
        workerId,
        message,
        (wid, msg) => window.wovra.v2TeamWorkerSteer(wid, msg),
        loadTeamDetail
      );
      if (!out.ok) return false;
      if (out.reapprovalTriggered) {
        setStatus("指令已发送，需要重新批准", "notice");
      }
      return true;
    },
    [loadTeamDetail]
  );

  const handlePauseWorker = useCallback(
    async (workerId: string, resume: boolean) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      try {
        const res = await window.wovra.v2TeamWorkerPause(workerId, resume);
        if (scopeEpoch !== teamScopeEpochRef.current || activeProjectIdRef.current !== projId) {
          return;
        }
        // Only strictly newer stop_gen/terminal/ms applies immediately (ties fail closed); never
        // poison in-flight detail reads, and always kick off a fresh authoritative detail read!
        dispatchTeamStore({
          type: "WORKER_CMD_RESPONSE",
          projectId: projId,
          worker: res.worker,
        });
        if (selectedTeamIdRef.current === res.worker.team_id) void loadTeamDetail(res.worker.team_id);
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          setStatus(`${resume ? "恢复" : "暂停"}失败: ${describeTeamError(err)}`, "error");
        }
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail]
  );

  const handleDiscardWorker = useCallback(
    async (workerId: string, reason?: string) => {
      const scopeEpoch = teamScopeEpochRef.current;
      const projId = activeProjectIdRef.current;
      if (!projId || pairedRef.current) return;
      const scopeKey = `${pingPidRef.current}:${projId}`;
      beginTeamBusyScope(scopeKey);
      try {
        const res = await window.wovra.v2TeamWorkerDiscard(workerId, reason);
        if (scopeEpoch !== teamScopeEpochRef.current || activeProjectIdRef.current !== projId) {
          return;
        }
        dispatchTeamStore({
          type: "WORKER_CMD_RESPONSE",
          projectId: projId,
          worker: res.worker,
        });
        if (res.proposal_invalidated) {
          setTeamReviewedDiff(null);
          setMountedCm6Proof(null);
        }
        if (selectedTeamIdRef.current === res.worker.team_id) void loadTeamDetail(res.worker.team_id);
      } catch (err) {
        if (scopeEpoch === teamScopeEpochRef.current && activeProjectIdRef.current === projId) {
          setStatus(`丢弃失败: ${describeTeamError(err)}`, "error");
        }
      } finally {
        endTeamBusyScope(scopeKey);
      }
    },
    [beginTeamBusyScope, endTeamBusyScope, loadTeamDetail]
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
        if (!res.deleted) setStatus("预设未删除", "error");
      }
      return res.deleted;
    },
    [loadTeamTemplates, selectedTemplateId]
  );

  const standaloneSummaryStatus =
    standaloneSummary && detail?.id === standaloneSummary.id
      ? (detail.integration?.status ?? standaloneSummary.integration_status)
      : standaloneSummary?.integration_status;

  const standaloneSummaryNeedsApproval = Boolean(
    overview &&
      standaloneSummary &&
      (pendingBinding(standaloneSummary) || standaloneSummaryStatus === "unverified")
  );

  // Unified pending approval deck: strict approvals, team integration publish, and standalone task merges
  // are managed in one sorted queue so at most ONE approval card is expanded at the top at any time.
  const hostApprovalItems = useMemo<HostApprovalQueueItem[]>(() => {
    const compactTitle = (raw: string | null | undefined, fallback: string): string => {
      const line = (raw ?? "")
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find((s) => s.length > 0);
      if (!line) return fallback;
      return line.length > 72 ? `${line.slice(0, 71)}…` : line;
    };

    const items: HostApprovalQueueItem[] = [];

    for (const a of approvals) {
      const isTeam = Boolean(a.team_id);
      const title = isTeam
        ? compactTitle(parseTeamStrictContext(a, null, teams).goal, "协同执行")
        : compactTitle(a.title, a.turn_id ? "回复消息" : "执行任务");
      items.push({
        key: `strict:${a.approval_id}`,
        kind: "strict",
        typeLabel: isTeam ? "协同执行" : a.turn_id ? "回复消息" : "高敏任务",
        title,
        createdAtMs: a.created_at_ms,
        approvalId: a.approval_id,
        turnId: a.turn_id,
        teamId: a.team_id ?? null,
        graphId: a.graph_id,
      });
    }

    if (activeProjectId) {
      for (const t of teams) {
        if (
          t.project_id === activeProjectId &&
          t.status === "awaiting_integration" &&
          Boolean(t.integration_proposal)
        ) {
          items.push({
            key: `integration:${t.team_id}`,
            kind: "integration",
            typeLabel: "协同发布",
            title: compactTitle(t.goal, "协同候选分支"),
            createdAtMs: t.updated_at_ms || t.created_at_ms,
            teamId: t.team_id,
          });
        }
      }
    }

    if (overview) {
      const mergeSeen = new Set<string>();
      const pushMerge = (g: GraphSummary, statusOverride?: string | null) => {
        if (mergeSeen.has(g.id)) return;
        const st = statusOverride ?? g.integration_status;
        if (!pendingBinding(g) && st !== "unverified") return;
        mergeSeen.add(g.id);
        items.push({
          key: `merge:${g.id}`,
          kind: "merge",
          typeLabel: "任务合并",
          title: compactTitle(g.title, "当前任务"),
          createdAtMs: g.updated_at_ms || g.created_at_ms,
          graphId: g.id,
        });
      };
      if (standaloneSummary) pushMerge(standaloneSummary, standaloneSummaryStatus);
      for (const g of standalonePending) pushMerge(g);
    }

    return items;
  }, [
    approvals,
    teams,
    activeProjectId,
    overview,
    standaloneSummary,
    standaloneSummaryStatus,
    standalonePending,
  ]);
  hostApprovalItemsRef.current = hostApprovalItems;

  const { active: activeHostApproval, ordered: orderedHostApprovals } = useMemo(
    () => resolveActiveHostApproval(hostApprovalItems, activeApprovalKey),
    [hostApprovalItems, activeApprovalKey]
  );

  // The open list stands in for the card, whose reading gates start over when it comes back.
  const approvalListOpen = approvalListWanted && hostApprovalItems.length > 1;
  useEffect(() => {
    if (hostApprovalItems.length < 2) setApprovalListWanted(false);
  }, [hostApprovalItems.length]);

  // Latch the currently displayed card before paint so newly arriving approvals never displace it;
  // when the active card disappears or switches, bump activation seq to recalculate 700ms & scroll gates.
  useLayoutEffect(() => {
    const nextKey = activeHostApproval?.key ?? null;
    if (nextKey !== activeApprovalKey) {
      setActiveApprovalKey(nextKey);
      if (nextKey !== null) {
        setApprovalActivationSeq((n) => n + 1);
      }
    }
  }, [activeHostApproval?.key, activeApprovalKey]);

  const activeStrictApproval = useMemo(
    () =>
      activeHostApproval?.kind === "strict"
        ? (approvals.find((a) => a.approval_id === activeHostApproval.approvalId) ?? null)
        : null,
    [activeHostApproval, approvals]
  );

  const activeIntegrationTeam = useMemo(
    () =>
      activeHostApproval?.kind === "integration"
        ? (teams.find((t) => t.team_id === activeHostApproval.teamId) ?? null)
        : null,
    [activeHostApproval, teams]
  );

  const activeMergeSummary = useMemo(() => {
    if (activeHostApproval?.kind !== "merge" || !activeHostApproval.graphId) return null;
    if (standaloneSummary?.id === activeHostApproval.graphId) return standaloneSummary;
    return standaloneGraphs.find((g) => g.id === activeHostApproval.graphId) ?? null;
  }, [activeHostApproval, standaloneSummary, standaloneGraphs]);

  // The card keeps its own task: the one selected in the task list may be another and stays so.
  const otherMergeId =
    activeMergeSummary && activeMergeSummary.id !== selectedGraphId ? activeMergeSummary.id : null;
  const otherMergeDetail = useGraphDetail(
    otherMergeId,
    otherMergeId ? live.get(otherMergeId) : undefined,
    overview,
    setStatus
  );
  const mergeDetail = otherMergeId ? otherMergeDetail : detail;
  const mergeCandidate = mergeDetail?.integration ?? null;
  const mergeReview = reviewOf(mergeCandidate, fullDiff);

  type ApprovalTargetQuery =
    | { kind: "strict"; teamId: string }
    | { kind: "integration"; teamId: string }
    | { kind: "turn"; turnId: string; approvalId?: string | null; graphId?: string | null }
    | { kind: "key"; key: string };

  const focusApprovalTarget = useCallback((query: ApprovalTargetQuery) => {
    const items = hostApprovalItemsRef.current;
    let match: HostApprovalQueueItem | undefined;
    if (query.kind === "key") {
      match = items.find((i) => i.key === query.key);
    } else if (query.kind === "strict") {
      match = items.find((i) => i.kind === "strict" && i.teamId === query.teamId);
    } else if (query.kind === "integration") {
      match = items.find((i) => i.kind === "integration" && i.teamId === query.teamId);
    } else {
      match =
        (query.approvalId
          ? items.find((i) => i.kind === "strict" && i.approvalId === query.approvalId)
          : undefined) ??
        items.find((i) => i.kind === "strict" && i.turnId === query.turnId) ??
        (query.graphId
          ? items.find((i) => i.kind === "strict" && i.graphId === query.graphId)
          : undefined);
    }

    if (!match) {
      setStatus("没有找到待批准的内容", "notice");
      return;
    }

    setApprovalListWanted(false);
    const cur = document.activeElement;
    if (cur instanceof HTMLElement && !hostStackRef.current?.contains(cur)) {
      modalReturnFocusRef.current = cur;
    }

    if (match.kind === "integration" && match.teamId) {
      dispatchTeamStore({ type: "SELECT_TEAM", teamId: match.teamId });
    }

    if (match.key !== activeApprovalKeyRef.current) {
      setActiveApprovalKey(match.key);
      setApprovalActivationSeq((n) => n + 1);
    }

    setPendingApprovalFocus({
      key: match.key,
      kind: match.kind,
      approvalId: match.approvalId,
      teamId: match.teamId ?? undefined,
      graphId: match.graphId ?? undefined,
      seq: ++approvalFocusSeqRef.current,
    });
  }, []);

  const handleViewApproval = useCallback(
    (teamId: string, kind: "strict" | "integration") => {
      focusApprovalTarget({ kind, teamId });
    },
    [focusApprovalTarget]
  );

  const handleViewTurnApproval = useCallback(
    (turnId: string, graphId?: string | null) => {
      focusApprovalTarget({ kind: "turn", turnId, graphId });
    },
    [focusApprovalTarget]
  );

  const handleSelectQueuedApproval = useCallback(
    (key: string) => {
      focusApprovalTarget({ kind: "key", key });
    },
    [focusApprovalTarget]
  );

  const handleOpenTeamConversation = useCallback(
    async (teamId: string) => {
      let team = teamsRef.current.find((t) => t.team_id === teamId) ?? null;
      if (!team) {
        try {
          team = (await window.wovra.v2TeamGet(teamId)).team;
        } catch {
          setStatus("无法读取这个协同所属的对话", "error");
          return;
        }
      }
      const sessionId = team?.session_id;
      if (!sessionId) {
        setStatus("没有找到这个协同所属的对话", "error");
        return;
      }
      const liveSession = v2SessionsRef.current.find((s) => s.session_id === sessionId);
      if (!liveSession) {
        try {
          const [{ projects: allProjects }, { sessions: foundSessions }] = await Promise.all([
            window.wovra.v2ListProjects(true),
            window.wovra.v2ListSessions(undefined, true, [sessionId]),
          ]);
          const found = foundSessions[0];
          const foundProject = found
            ? allProjects.find((p) => p.project_id === found.project_id)
            : undefined;
          if (!found) {
            setStatus("没有找到这个协同所属的对话", "error");
            return;
          }
          if (found.archived || foundProject?.archived) {
            setStatus("这个协同所属的对话已归档，请先恢复后再查看", "notice");
            return;
          }
          await lists.reload();
        } catch (err) {
          setStatus(`无法读取这个协同所属的对话：${errorText(err)}`, "error");
          return;
        }
      } else if (liveSession.archived) {
        setStatus("这个协同所属的对话已归档，请先恢复后再查看", "notice");
        return;
      }
      if (drawerOverlayRef.current) setDrawerOpen(false);
      setActiveSessionId(sessionId);
      setPendingTeamOverviewFocus({
        teamId,
        sessionId,
        seq: ++teamOverviewFocusSeqRef.current,
      });
    },
    [lists]
  );

  useLayoutEffect(() => {
    if (!pendingApprovalFocus) return;
    if (activeHostApproval?.key !== pendingApprovalFocus.key) return;
    const tryFocus = (): boolean => {
      const stack = hostStackRef.current;
      if (!stack) return false;
      if (pendingApprovalFocus.kind === "strict") {
        const card = stack.querySelector<HTMLElement>('[data-host="strict-approval"]');
        if (
          !card ||
          !card.querySelector(
            `[data-strict-approval="${CSS.escape(pendingApprovalFocus.approvalId ?? "")}"]`
          )
        ) {
          return false;
        }
        const scrollBox = card.querySelector<HTMLElement>('[data-host-scroll="true"]');
        if (scrollBox) scrollBox.scrollTop = 0;
        card.scrollIntoView({ block: "nearest" });
        const heading = card.querySelector<HTMLElement>('[data-host="strict-approval-heading"]');
        heading?.focus();
        setPendingApprovalFocus(null);
        return true;
      }

      if (pendingApprovalFocus.kind === "integration") {
        const card = stack.querySelector<HTMLElement>('[data-host="team-integration-approval"]');
        if (
          !card ||
          !card.querySelector(
            `[data-team-integration-binding="${CSS.escape(pendingApprovalFocus.teamId ?? "")}"]`
          )
        ) {
          return false;
        }
        const scrollBox = card.querySelector<HTMLElement>('[data-host-scroll="true"]');
        if (scrollBox) scrollBox.scrollTop = 0;
        card.scrollIntoView({ block: "nearest" });
        // Focus "查看变更" or the card heading — NEVER the approve button.
        const inspectBtn = card.querySelector<HTMLButtonElement>(
          '[data-host="team-inspect-diff"]:not(:disabled)'
        );
        const heading = card.querySelector<HTMLElement>('[data-host="team-integration-heading"]');
        (inspectBtn ?? heading)?.focus();
        setPendingApprovalFocus(null);
        return true;
      }

      const card = stack.querySelector<HTMLElement>(
        `[data-host="approval"][data-merge-approval="${CSS.escape(pendingApprovalFocus.graphId ?? "")}"]`
      );
      if (!card) return false;
      const scrollBox = card.querySelector<HTMLElement>('[data-host-scroll="true"]');
      if (scrollBox) scrollBox.scrollTop = 0;
      card.scrollIntoView({ block: "nearest" });
      const inspectBtn = card.querySelector<HTMLButtonElement>(
        '[data-host="inspect-candidate"]:not(:disabled)'
      );
      const heading = card.querySelector<HTMLElement>('[data-host="merge-approval-heading"]');
      (inspectBtn ?? heading)?.focus();
      setPendingApprovalFocus(null);
      return true;
    };

    if (tryFocus()) return;
    const frame = window.requestAnimationFrame(() => {
      void tryFocus();
    });
    const timer = window.setTimeout(() => setPendingApprovalFocus(null), 3_000);
    return () => {
      window.cancelAnimationFrame(frame);
      window.clearTimeout(timer);
    };
  }, [pendingApprovalFocus, activeHostApproval, activeStrictApproval, activeIntegrationTeam, activeMergeSummary]);

  const sessionTeams = useMemo(
    () => teams.filter((t) => t.project_id === activeProjectId && t.session_id === activeSessionId),
    [teams, activeProjectId, activeSessionId]
  );

  useEffect(() => {
    if (!pendingTeamOverviewFocus) return;
    if (activeSessionId !== pendingTeamOverviewFocus.sessionId) return;
    const focusOverview = (): boolean => {
      const card = document.querySelector<HTMLElement>(
        `[data-team-overview="${CSS.escape(pendingTeamOverviewFocus.teamId)}"]`
      );
      if (!card) return false;
      card.scrollIntoView({ block: "center" });
      const action =
        card.querySelector<HTMLElement>(
          '[data-team-guide] button:not(:disabled), [data-team-guide] input:not(:disabled), [data-team-guide] select:not(:disabled)'
        ) ?? card.querySelector<HTMLElement>("button:not(:disabled)");
      if (action) {
        action.focus();
      } else {
        if (!card.hasAttribute("tabindex")) card.tabIndex = -1;
        card.focus();
      }
      setPendingTeamOverviewFocus(null);
      return true;
    };
    if (focusOverview()) return;
    const frame = window.requestAnimationFrame(() => {
      void focusOverview();
    });
    const timer = window.setTimeout(() => setPendingTeamOverviewFocus(null), 8_000);
    return () => {
      window.cancelAnimationFrame(frame);
      window.clearTimeout(timer);
    };
  }, [pendingTeamOverviewFocus, activeSessionId, sessionTeams]);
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
  const hasAnyHostApproval = hostApprovalItems.length > 0;

  const buddy = buddyId ?? overview?.buddies[0]?.id ?? "";
  const pendingProposals = overview?.pending_proposal_total ?? 0;
  const queuedMergeGraphIds = useMemo(
    () => new Set(hostApprovalItems.filter((i) => i.kind === "merge" && i.graphId).map((i) => i.graphId!)),
    [hostApprovalItems]
  );
  const waitingElsewhere = standalonePending.filter(
    (g) => g.id !== standaloneSummary?.id && !queuedMergeGraphIds.has(g.id)
  );
  const waitingTotal = Math.max(
    waitingElsewhere.length,
    standalonePendingTotal - (standalonePending.length - waitingElsewhere.length)
  );
  const toApprove = waitingElsewhere.filter((g) => pendingBinding(g)).length;
  const activeRuntimeError = visibleRuntimeError(
    runtimeErrors[activeSessionId],
    activeProjectMeta,
    activeSessionMeta
  );
  const activePolicyVersion = projectPolicyVersion(activeProjectMeta);
  // P2 #16: Hide scoped runtime refusal if session, policy_version, or runtime_version changed.
  const visibleErrorToast = useMemo(() => {
    if (!errorToast) return null;
    if (errorToast.sessionId === undefined) return errorToast;
    if (errorToast.sessionId !== activeSessionId) return null;
    if (
      errorToast.policyVersion !== undefined &&
      errorToast.policyVersion !== null &&
      activePolicyVersion !== null &&
      errorToast.policyVersion !== activePolicyVersion
    ) {
      return null;
    }
    if (
      errorToast.runtimeVersion !== undefined &&
      errorToast.runtimeVersion !== null &&
      activeSessionMeta &&
      errorToast.runtimeVersion !== activeSessionMeta.runtime_version
    ) {
      return null;
    }
    return errorToast;
  }, [errorToast, activeSessionId, activePolicyVersion, activeSessionMeta]);

  useEffect(() => {
    if (!visibleErrorToast || toastExpanded || toastHovered) return;
    const delay = visibleErrorToast.tone === "notice" ? INFO_TOAST_HIDE_MS : TOAST_AUTO_HIDE_MS;
    const timer = window.setTimeout(() => {
      setErrorToast((cur) => (cur?.id === visibleErrorToast.id ? null : cur));
    }, delay);
    return () => window.clearTimeout(timer);
  }, [visibleErrorToast, toastExpanded, toastHovered]);

  // Dynamically bound `.error-toast` above the actual composer top edge (no hardcoded height),
  // so expanding long error details in an empty 900x560 conversation with a multi-line draft
  // scrolls internally and never overlaps the input box.
  useLayoutEffect(() => {
    if (!visibleErrorToast) {
      setToastBounds(null);
      return;
    }
    const stage = workbenchStageRef.current;
    if (!stage) return;

    const measure = () => {
      const stageRect = stage.getBoundingClientRect();
      if (stageRect.height <= 0) return;
      const topbar = stage.querySelector<HTMLElement>(".main-topbar");
      const baseTop = topbar
        ? Math.max(8, Math.ceil(topbar.getBoundingClientRect().bottom - stageRect.top) + 6)
        : 46;
      const composer =
        stage.querySelector<HTMLElement>(".cv-composer") ??
        stage.querySelector<HTMLElement>(".cv-box") ??
        stage.querySelector<HTMLElement>('[data-input="composer"]');

      let top = baseTop;
      let maxHeight: number;
      if (composer) {
        const composerTop = Math.floor(composer.getBoundingClientRect().top - stageRect.top);
        const margin = 8;
        const available = composerTop - baseTop - margin;
        if (available >= 44) {
          maxHeight = Math.min(260, available);
        } else {
          // Very tight vertical room: keep the toast strictly above the composer top edge.
          top = Math.max(4, Math.min(baseTop, composerTop - 44 - margin));
          maxHeight = Math.max(28, composerTop - top - margin);
        }
      } else {
        maxHeight = Math.max(44, Math.min(260, Math.floor(stageRect.height - baseTop - 16)));
      }

      setToastBounds((prev) =>
        prev && prev.top === top && prev.maxHeight === maxHeight ? prev : { top, maxHeight }
      );
    };

    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    const observed = new Set<Element>();
    const syncObserved = () => {
      if (!ro) return;
      const targets = [
        stage,
        hostStackRef.current,
        stage.querySelector(".main-topbar"),
        stage.querySelector(".session-col"),
        stage.querySelector(".cv-composer"),
        stage.querySelector(".cv-box"),
        stage.querySelector('[data-input="composer"]'),
      ].filter((el): el is Element => Boolean(el));
      for (const el of targets) {
        if (!observed.has(el)) {
          observed.add(el);
          ro.observe(el);
        }
      }
    };

    syncObserved();
    measure();
    const raf = window.requestAnimationFrame(() => {
      syncObserved();
      measure();
    });
    const mo =
      typeof MutationObserver !== "undefined"
        ? new MutationObserver(() => {
            syncObserved();
            measure();
          })
        : null;
    const canvasBody = stage.querySelector(".cindy-canvas-body") ?? stage;
    mo?.observe(canvasBody, { childList: true, subtree: true, attributes: true, attributeFilter: ["data-empty"] });
    window.addEventListener("resize", measure);

    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("resize", measure);
      ro?.disconnect();
      mo?.disconnect();
    };
  }, [
    visibleErrorToast,
    toastExpanded,
    activeSessionId,
    drawerOpen,
    drawerWidth,
    sidebarCollapsed,
    windowWidth,
  ]);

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
  drawerOverlayRef.current = drawerOverlay;
  const drawerMaxWidthPx = drawerOverlay
    ? Math.max(300, Math.min(520, windowWidth - 40))
    : Math.max(300, windowWidth - effectiveSidebarPx - MIN_CANVAS_PX);
  const activeWorkMode: WorkMode = workModes[activeSessionId] ?? "auto_code";

  // Prefer the live branch from `projectGit` (resolved for the active session's worktree_path)
  // over the static `branch_name` stored at session creation (P1 #4).
  const gitBranch =
    projectGit?.branch ?? activeSessionMeta?.branch_name ?? activeProjectMeta?.default_branch ?? null;

  const renderSessionContent = () => {
    if (activeSessionId === NO_SESSION) {
      return (
        <div className="empty-state empty-session-hero" data-no-session="true">
          <h1 className="empty-greeting">今天想做点什么？</h1>
          {v2Projects.length > 0 ? (
            <button
              type="button"
              className="primary"
              onClick={() => void createSessionInProject(v2Projects[0].project_id)}
            >
              新对话
            </button>
          ) : (
            <button type="button" className="primary" onClick={() => void addProjectFolder()}>
              添加项目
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
        projectName={activeProjectMeta?.name ?? null}
        branchName={gitBranch}
        gitEventSeq={gitEventSeq}
        onWorkspaceChanged={handleGitWorkspaceChanged}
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
        onViewTurnApproval={handleViewTurnApproval}
        onViewTeamApproval={handleViewApproval}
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
        stagedAttachments={stagedAttachmentsBySession[activeSessionId] ?? []}
        uploadingAttachments={uploadingBySession[activeSessionId] ?? []}
        onPickAttachments={pairedRemote ? undefined : (kind) => void pickAttachments(kind)}
        onUploadFiles={pairedRemote ? undefined : (files) => void uploadFiles(files)}
        onRemoveAttachment={pairedRemote ? undefined : (id) => void removeAttachment(id)}
        onPreviewAttachment={(att) => openModal({ kind: "attachment-preview", attachment: att })}
      />
    );
  };

  const renderDrawerTab = (tab: DrawerTab) => {
    if (!overview) return <div className="empty-state">正在连接…</div>;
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
          />
        );
      case "git":
        return (
          <GitGithubPanel
            project={activeProjectMeta}
            session={activeSessionMeta}
            git={projectGit}
            gitEventSeq={gitEventSeq}
            onWorkspaceChanged={handleGitWorkspaceChanged}
            onCreateSessionInWorktree={createSessionInExistingWorktree}
            onInsertReference={(refText) => {
              draft.set(appendReferenceToDraft(draft.getText(), refText));
            }}
            onStatus={setStatus}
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
            onViewApproval={handleViewApproval}
            onOpenTeamConversation={(tid) => void handleOpenTeamConversation(tid)}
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
                return null;
              })
            }
            onDiscard={(id, nodeId) =>
              void graphAction("丢弃", async () => {
                await window.wovra.m1DiscardNode(id, nodeId);
                return null;
              })
            }
            onRetry={(id, nodeId) =>
              void graphAction("重试", async () => {
                await window.wovra.m1RetryNode(id, nodeId);
                return null;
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
              }}
            />
          </div>
        );
    }
  };

  const activeWorkerCount = standalonePendingTotal + (anyStandaloneActive ? 1 : 0);
  const hasTeamActivity =
    teams.length > 0 ||
    activeTeamCount > 0 ||
    activeWorkMode === "team" ||
    (drawerOpen && drawerTab === "team");
  const isEmptySession =
    activeSessionId === NO_SESSION ||
    (timeline.stats !== null &&
      timeline.blocks.length === 0 &&
      timeline.bubbles.length === 0 &&
      timeline.gaps.length === 0 &&
      activeRecords.turns.items.length === 0 &&
      activeRecords.switches.items.length === 0 &&
      sessionTeams.length === 0);

  const activeTeamSessionIds = useMemo(
    () =>
      new Set(
        teams
          .filter((t) => isTeamActiveStatus(t.status))
          .map((t) => t.session_id)
      ),
    [teams]
  );

  const guardTeams = useMemo(() => {
    if (guardResolvedTeams.length === 0) return teams;
    const byId = new Map<string, V2TeamRun>();
    for (const t of teams) byId.set(t.team_id, t);
    for (const t of guardResolvedTeams) byId.set(t.team_id, t);
    return [...byId.values()];
  }, [teams, guardResolvedTeams]);

  return (
    <div
      className="workbench cindy-workbench"
      style={style}
      data-platform={PLATFORM}
      data-daemon-role={ping?.daemonRoleMode ?? undefined}
      data-startup-checked={startupChecked ? "true" : "false"}
      data-reduce-motion={reduceMotion ? "true" : "false"}
      data-workbench-mode={pairedRemote ? "paired" : "cindy-3pane"}
    >
      <div
        ref={hostStackRef}
        className="host-stack"
        data-host="stack"
        data-host-mode={hostMode}
      >
        <HostUpdateBar
          state={updaterState}
          projects={v2Projects}
          sessions={v2Sessions}
          graphs={standaloneGraphs}
          teams={guardTeams}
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
            <strong>连接已断开</strong>
            <span>请重试以恢复连接</span>
            <details className="host-details">
              <summary>详情</summary>
              <pre className="host-pre">{connectionError}</pre>
            </details>
            <div className="host-actions">
              <button
                type="button"
                className="host-secondary"
                data-action="retry-connection"
                disabled={retryingConnection}
                onClick={() => void retryConnection()}
              >
                {retryingConnection ? "重试中…" : "重试"}
              </button>
            </div>
          </HostAlert>
        )}
        {streamLost && !connectionError && (
          <HostAlert tone="warn" name="event-stream">
            <strong>连接暂时中断</strong>
            <span>正在自动重连，也可手动重试</span>
            <div className="host-actions">
              <button
                type="button"
                className="host-secondary"
                data-action="retry-connection"
                disabled={retryingConnection}
                onClick={() => void retryConnection()}
              >
                {retryingConnection ? "重试中…" : "重试"}
              </button>
            </div>
          </HostAlert>
        )}
        {fleet && (fleet.home_mode === "restored_read_only" || fleet.home_mode === "sealed") && (
          <HostAlert
            tone={fleet.home_mode === "sealed" ? "error" : "warn"}
            name="m3-global-home-mode"
          >
            <strong data-m3-global-mode={fleet.home_mode}>
              与其他设备共用的对话目前只能查看
            </strong>
            {!pairedRemote && (
              <div className="host-actions">
                <button
                  type="button"
                  className="host-secondary"
                  data-action="m3-open-fleet"
                  onClick={() => openSettingsTo("fleet")}
                >
                  查看
                </button>
              </div>
            )}
          </HostAlert>
        )}
        {themeError && (
          <HostAlert tone="warn" name="theme">
            <strong>自定义配色不可用，已恢复默认配色</strong>
            <details className="host-details">
              <summary>详情</summary>
              <pre className="host-pre">{themeError}</pre>
            </details>
          </HostAlert>
        )}
        {!approvalListOpen && activeHostApproval?.kind === "strict" && activeStrictApproval && (
          <HostStrictApprovalBar
            approvals={[activeStrictApproval]}
            projects={v2Projects}
            teams={teams}
            busy={approvalBusy}
            activationKey={approvalActivationSeq}
            onRead={readApprovalBody}
            onDecide={(d) => void decideApproval(d)}
          />
        )}
        {!approvalListOpen && activeHostApproval?.kind === "integration" && activeIntegrationTeam && (
          <HostTeamIntegrationBar
            team={activeIntegrationTeam}
            activeProjectId={activeProjectId}
            activeSessionId={activeSessionId}
            projects={v2Projects}
            reviewedDiff={teamReviewedDiff}
            mountedCm6Proof={mountedCm6Proof}
            diffSurfaceAvailable={diffSurfaceAvailable}
            diffVisible={teamDiffVisibleInCm6}
            currentDiffGen={diffState.generation}
            busy={teamBusy}
            error={teamIntegrationError}
            activationKey={approvalActivationSeq}
            onInspectDiff={(t) => void inspectTeamIntegrationDiff(t)}
            onApprove={(t, binding) => void handleApproveTeamIntegration(t, binding)}
          />
        )}
        {!approvalListOpen && overview && activeHostApproval?.kind === "merge" && activeMergeSummary && (
          <HostApprovalBar
            summary={activeMergeSummary}
            detail={mergeDetail}
            target={{
              account: overview.account_id,
              repoIdentity:
                activeProjectMeta && activeProjectMeta.repo_path === activeMergeSummary.repo_path
                  ? activeMergeSummary.repo_identity
                  : overview.repo_identity,
              repoPath: activeProjectMeta?.repo_path ?? overview.workspace_dir,
            }}
            review={mergeReview.review}
            diffText={mergeReview.diffText}
            busy={graphBusy}
            activationKey={approvalActivationSeq}
            mode="approval"
            onApprove={(binding) => void integrate(activeMergeSummary.id, binding)}
            onRecheck={() => void integrate(activeMergeSummary.id, null)}
            onInspect={() => {
              if (!mergeCandidate?.candidate_id) return;
              const source: DiffSource = {
                title: `待合并变更 · ${activeMergeSummary.title || "当前任务"}`,
                text: mergeCandidate.diff,
                state: mergeCandidate.diff_truncated ? "preview" : "complete",
                totalBytes: mergeCandidate.diff_total_bytes,
                target: { graphId: activeMergeSummary.id, candidateId: mergeCandidate.candidate_id },
              };
              openDiff(source);
              if (mergeCandidate.diff_truncated) void loadFullDiff(source);
            }}
          />
        )}
        <HostApprovalQueueBar
          items={orderedHostApprovals}
          open={approvalListOpen}
          onToggle={() => setApprovalListWanted(!approvalListOpen)}
          onSelect={handleSelectQueuedApproval}
        />
        {overview && standaloneSummary && !standaloneSummaryNeedsApproval && (
          <HostApprovalBar
            summary={standaloneSummary}
            detail={detail}
            target={{
              account: overview.account_id,
              repoIdentity:
                activeProjectMeta && activeProjectMeta.repo_path === standaloneSummary.repo_path
                  ? standaloneSummary.repo_identity
                  : overview.repo_identity,
              repoPath: activeProjectMeta?.repo_path ?? overview.workspace_dir,
            }}
            review={review}
            diffText={candidateDiffText}
            busy={graphBusy}
            mode="outcome"
            onApprove={(binding) => void integrate(standaloneSummary.id, binding)}
            onRecheck={() => void integrate(standaloneSummary.id, null)}
            onInspect={() => undefined}
          />
        )}
        {waitingElsewhere.length > 0 && (
          <HostAlert tone="pending" name="waiting">
            <span>
              有 {waitingTotal} 项待处理任务
              {toApprove > 0 && `，其中 ${toApprove} 项待批准`}
            </span>
            <div className="host-actions">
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
            </div>
          </HostAlert>
        )}
      </div>

      <div
        ref={workbenchStageRef}
        className="workbench-stage"
        data-right-drawer-open={!pairedRemote && drawerOpen ? "true" : "false"}
      >
        <div ref={workspaceBgRef} className="workbench-stage-bg">
          <div className="cindy-shell">
            {!pairedRemote && sidebarRendered && (
              <Sidebar
                collapsed={sidebarCollapsed}
                closing={sidebarClosing}
                widthPx={sidebarWidthPx}
                projects={v2Projects}
                sessions={v2Sessions}
                activeSessionId={activeSessionId}
                activeProjectId={activeProjectId}
                activeTeamSessionIds={activeTeamSessionIds}
                onboarding={v2Onboarding}
                onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
                onSelectSession={setActiveSessionId}
                onAddProject={() => void addProjectFolder()}
                onOpenProjectChooser={() => openModal({ kind: "project-chooser", canDismiss: true })}
                onCreateSession={(pid) => void createSessionInProject(pid)}
                onCreateWorktreeSession={createWorktreeSessionInProject}
                onToggleSensitivity={(p) => void toggleProjectSensitivity(p)}
                onRenameProject={(p, name) => renameProject(p, name)}
                onArchiveProject={(p) => archiveProject(p)}
                onRenameSession={(s, title) => renameSessionItem(s, title)}
                onArchiveSession={(s) => archiveSession(s)}
                onLoadArchived={loadArchivedItems}
                onRestoreProject={(p) => restoreProject(p)}
                onRestoreSession={(s) => restoreSession(s)}
                onOpenPalette={() => openModal({ kind: "palette" })}
                onOpenSettings={openSettingsTo}
              />
            )}

            <div
              className="cindy-canvas"
              data-panel="session"
              data-empty-session={isEmptySession ? "true" : "false"}
              data-sidebar-visible={!pairedRemote && sidebarRendered ? "true" : "false"}
            >
              <div className="main-topbar">
                <div className="main-topbar-left" data-git-branch={gitBranch ?? undefined}>
                  {!pairedRemote && !sidebarRendered && (
                    <button
                      type="button"
                      className="icon-button"
                      data-action="toggle-sidebar"
                      aria-label="展开侧栏"
                      aria-pressed={false}
                      title="展开侧栏 (⌘B)"
                      onClick={() => setSidebarCollapsed(false)}
                    >
                      <svg viewBox="0 0 16 16" aria-hidden="true">
                        <rect x="2" y="2.5" width="12" height="11" rx="2" />
                        <path d="M6 2.5v11" />
                      </svg>
                    </button>
                  )}

                  {!pairedRemote && activeSessionMeta && (
                    renamingSession ? (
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
                        title={activeSessionMeta.title}
                        onClick={() => {
                          setRenameText(activeSessionMeta.title);
                          setRenamingSession(true);
                        }}
                      >
                        {activeSessionMeta.title}
                      </button>
                    )
                  )}

                  {pairedRemote && <span className="main-topbar-static-title">对话</span>}
                </div>

                {!pairedRemote && overview && (
                  <div className="main-topbar-right">
                    <button
                      type="button"
                      className={`topbar-drawer-btn ${drawerOpen && drawerTab === "diff" ? "active" : ""}`}
                      data-action="toggle-drawer-diff"
                      aria-label="变更"
                      title="变更"
                      aria-pressed={drawerOpen && drawerTab === "diff"}
                      onClick={() => toggleDrawerTab("diff")}
                    >
                      <svg viewBox="0 0 16 16" aria-hidden="true">
                        <path d="M4.5 3.5v9M11.5 3.5v9M2.5 6h4M9.5 10h4" />
                      </svg>
                      <span className="topbar-drawer-label">变更</span>
                      {changedFiles.length > 0 && (
                        <span className="count-badge">{changedFiles.length}</span>
                      )}
                    </button>

                    <button
                      type="button"
                      className={`topbar-drawer-btn ${drawerOpen && drawerTab === "git" ? "active" : ""}`}
                      data-action="toggle-drawer-git"
                      aria-label="Git"
                      title="Git"
                      aria-pressed={drawerOpen && drawerTab === "git"}
                      onClick={() => toggleDrawerTab("git")}
                    >
                      <svg viewBox="0 0 16 16" aria-hidden="true">
                        <circle cx="5" cy="3.75" r="1.5" />
                        <circle cx="5" cy="12.25" r="1.5" />
                        <circle cx="11" cy="5.25" r="1.5" />
                        <path d="M5 5.25v5.5M11 6.75c0 2.5-6 1.75-6 4" />
                      </svg>
                      <span className="topbar-drawer-label">Git</span>
                    </button>

                    {hasTeamActivity && (
                      <button
                        type="button"
                        className={`topbar-drawer-btn ${drawerOpen && drawerTab === "team" ? "active" : ""}`}
                        data-action="toggle-drawer-team"
                        aria-label="协同"
                        title="协同"
                        aria-pressed={drawerOpen && drawerTab === "team"}
                        onClick={() => toggleDrawerTab("team")}
                      >
                        <svg viewBox="0 0 16 16" aria-hidden="true">
                          <circle cx="5.5" cy="5.5" r="2" />
                          <circle cx="11" cy="6.25" r="1.75" />
                          <path d="M2.25 12.5a3.25 3.25 0 0 1 6.5 0M9.25 12.5a2.75 2.75 0 0 1 4.5-2.1" />
                        </svg>
                        <span className="topbar-drawer-label">协同</span>
                        {activeTeamCount > 0 && (
                          <span className="count-badge" data-team-active-badge={activeTeamCount}>
                            {activeTeamCount}
                          </span>
                        )}
                      </button>
                    )}

                    <button
                      type="button"
                      className={`topbar-drawer-btn ${drawerOpen && drawerTab === "terminal" ? "active" : ""}`}
                      data-action="toggle-drawer-terminal"
                      aria-label="终端"
                      title="终端"
                      aria-pressed={drawerOpen && drawerTab === "terminal"}
                      onClick={() => toggleDrawerTab("terminal")}
                    >
                      <svg viewBox="0 0 16 16" aria-hidden="true">
                        <rect x="2" y="3" width="12" height="10" rx="2" />
                        <path d="M5 6.5 7 8 5 9.5M8.5 9.5h2.5" />
                      </svg>
                      <span className="topbar-drawer-label">终端</span>
                    </button>
                  </div>
                )}
              </div>

              <div className="cindy-canvas-body">{renderSessionContent()}</div>
            </div>

            {pairedRemote ? (
              <aside className="paired-side-pane" aria-label="设备状态">
                <FleetPanel
                  fleet={fleet}
                  fleetError={fleetError}
                  onRefreshFleet={pollFleet}
                  onStatus={setStatus}
                />
              </aside>
            ) : (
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
                hasNonBuiltinPlugins={(overview?.plugins ?? []).some((p) => p.id !== "wovra.worker-metrics" && !p.id.startsWith("builtin."))}
                onSelectTab={setDrawerTab}
                onClose={() => setDrawerOpen(false)}
                onResizeWidth={setDrawerWidth}
                renderBody={renderDrawerTab}
              />
            )}
          </div>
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
          providers={v2Providers}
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
          appearance={appearance}
          onAppearance={handleAppearance}
          onCheckUpdate={() => void checkForUpdates()}
          reduceMotion={reduceMotion}
          memoryForm={memoryForm}
          pendingProposals={pendingProposals}
          onMemoryForm={setMemoryForm}
          onRefreshOverview={refresh}
          onRefreshFleet={pollFleet}
          onReloadProviders={loadV2ProvidersAndCatalog}
          onProviders={mergeProviders}
          onToggleReduceMotion={toggleReduceMotion}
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
          hasTeamActivity={hasTeamActivity}
          onClose={closeModal}
          onSelectSession={setActiveSessionId}
          onCreateSession={(pid) => void createSessionInProject(pid)}
          onAddProject={() => void addProjectFolder()}
          onOpenProjectChooser={
            pairedRemote
              ? undefined
              : () => openModal({ kind: "project-chooser", canDismiss: true })
          }
          onSwitchAlias={switchByAlias}
          onOpenDrawer={openDrawerTo}
          onOpenSettings={openSettingsTo}
          onToggleSidebar={() => setSidebarCollapsed((v) => !v)}
          hasHostApproval={hasAnyHostApproval}
          onJumpToHostBar={jumpToHostBar}
        />

        {projectChooserOpen && !pairedRemote && (
          <StartupProjectChooser
            key={modalInstanceId}
            open={projectChooserOpen}
            modalSessionId={modalInstanceId}
            canDismiss={projectChooserCanDismiss}
            projects={v2Projects}
            sessions={v2Sessions}
            lastProjectId={lastProjectId}
            reduceMotion={reduceMotion}
            hasHostApproval={hasAnyHostApproval}
            onJumpToHostBar={jumpToHostBar}
            onSelectProject={selectStartupProject}
            onAddProject={addProjectFolder}
            onOpenImport={openImportFromProjectChooser}
            onClose={closeModalIfCurrent}
          />
        )}

        {activeModal?.kind === "attachment-preview" && (
          <ImagePreviewModal attachment={activeModal.attachment} onClose={closeModal} />
        )}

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
            onAddProject={async () => {
              await addProjectFolder();
            }}
            onOpenImportWizard={pairedRemote ? undefined : openImportFromLanding}
            onComplete={finishLandingModal}
            onDismiss={finishLandingModal}
            onStatus={setStatus}
          />
        )}

        {visibleErrorToast && (
          <div
            className={`error-toast motion-popover${visibleErrorToast.tone === "notice" ? " info-toast" : ""}`}
            style={{
              ...(!pairedRemote && drawerOpen && !drawerOverlay
                ? { right: `${Math.min(drawerWidth, drawerMaxWidthPx) + 12}px` }
                : {}),
              ...(toastBounds
                ? { top: `${toastBounds.top}px`, maxHeight: `${toastBounds.maxHeight}px` }
                : {}),
            }}
            role={visibleErrorToast.tone === "notice" ? "status" : "alert"}
            data-toast={visibleErrorToast.tone}
            onMouseEnter={() => setToastHovered(true)}
            onMouseLeave={() => setToastHovered(false)}
          >
            <div className="error-toast-head">
              <span className="error-toast-summary">{visibleErrorToast.summary}</span>
              <button
                type="button"
                className="ghost error-toast-close"
                aria-label="关闭"
                onClick={() => setErrorToast(null)}
              >
                <svg viewBox="0 0 16 16" aria-hidden="true">
                  <path d="m4.5 4.5 7 7m0-7-7 7" />
                </svg>
              </button>
            </div>
            {visibleErrorToast.detail && (
              <details
                className="error-toast-details"
                onToggle={(e) => setToastExpanded(e.currentTarget.open)}
              >
                <summary>详情</summary>
                <pre data-toast-detail="true">{visibleErrorToast.detail}</pre>
              </details>
            )}
          </div>
        )}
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

/** The change of a candidate as far as it was loaded, and whether that is all of it. */
function reviewOf(
  candidate: GraphDetail["integration"],
  full: { candidateId: string; complete: boolean; text: string } | null
): { review: DiffReview; diffText: string } {
  if (!candidate) return { review: "incomplete", diffText: "" };
  if (full && full.candidateId === candidate.candidate_id) {
    const whole = full.complete && (candidate.diff_total_bytes === 0 || full.text.trim().length > 0);
    return { review: whole ? "complete" : "incomplete", diffText: full.text };
  }
  const missing = candidate.diff_total_bytes > 0 && !candidate.diff.trim();
  return {
    review: candidate.diff_truncated ? "preview" : missing ? "incomplete" : "complete",
    diffText: candidate.diff,
  };
}

function useGraphDetail(
  id: string | null,
  live: GraphSummary | undefined,
  overview: M1Overview | null,
  onStatus: (text: string, level: StatusLevel) => void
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
        onStatus(`加载任务详情失败: ${errorText(err)}`, "error");
        window.setTimeout(() => setRetry((n) => n + 1), 3_000);
      } finally {
        running.current = false;
      }
    })();
  }, [id, key, retry, onStatus]);

  return detail && detail.id === id ? detail : null;
}
