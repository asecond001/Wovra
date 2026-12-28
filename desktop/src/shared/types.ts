export type BlockAuthor = "unspecified" | "user" | "agent";

export interface BlockView {
  session: string;
  blockId: string;
  ord: number;
  rev: number;
  text: string;
  sealed: boolean;
  deleted: boolean;
  author: BlockAuthor;
}

export interface OrdRange {
  start: number;
  end: number;
}

export interface PageView {
  blocks: BlockView[];
  gaps: OrdRange[];
  locked: boolean;
  hasMore: boolean;
}

export type BubbleState =
  | "saved"
  | "sent"
  | "accepted"
  | "rejected"
  | "withdrawn"
  | "needsReview";

export interface PendingBubble {
  commandId: string;
  order: number;
  session: string;
  task: string;
  text: string;
  state: BubbleState;
  dependsOn: string;
  taskRev: number;
  blockId: string;
  hasError: boolean;
  errorCode: number;
  errorMessage: string;
}

export interface SendInput {
  /**
   * The stored draft holds exactly this message at this version, so queueing the message
   * erases it. Any other stored draft is kept.
   */
  expectedDraftVersion: number;
  commandId: string;
  session: string;
  task: string;
  text: string;
  budgetUnits?: number;
  pinnedRunner?: string;
  retrySafe?: boolean;
}

export interface FollowUpInput {
  /**
   * The stored draft holds exactly this message at this version, so queueing the message
   * erases it. Any other stored draft is kept.
   */
  expectedDraftVersion: number;
  commandId: string;
  session: string;
  task: string;
  expectedRev?: number | null;
  text: string;
}

/** A session's stored draft. The version only grows, also while there is no draft. */
export interface StoredDraft {
  text: string | null;
  version: number;
}

/** `applied: false`: another window wrote first, and `text` and `version` are what it stored. */
export interface DraftSaved extends StoredDraft {
  applied: boolean;
  /** The send to be superseded is in the outbox and stays there. */
  alreadyQueued: boolean;
}

export type CancelOutcome = "withdrawn" | "queued" | "notFound";

export type DaemonRoleMode = "embedded-home" | "standalone-home" | "paired-remote";

export interface PingInfo {
  pid: number;
  accountId: string;
  workspace: string;
  dbPath: string;
  socketPath: string;
  /** Role reported by wovrad. Null if the daemon does not report a recognized role. */
  daemonRoleMode: DaemonRoleMode | null;
}

export interface ReplicaStats {
  presentBlocks: number;
  maxOrd: number;
  gapCount: number;
  pendingBubbles: number;
  hasDraft: boolean;
  locked: boolean;
  ready: boolean;
  generation: number;
  seq: number;
  dbBytes: number;
  walBytes: number;
  shmBytes: number;
}

// ------------------------------------------------------------------ M1 Types

export interface Persona {
  id: string;
  version: number;
  name: string;
  role_summary: string;
  instructions: string;
  output_format: string;
  model_preference: string;
  allowed_tools: string[];
  max_budget_units: number;
}

export interface Buddy {
  id: string;
  name: string;
  title: string;
  accent_hex: string;
  persona_id: string;
  private_device_id: string;
  shared_preferences: string[];
}

export interface ThemeConfig {
  schema_version: number;
  id: string;
  name: string;
  mode: string;
  density: string;
  reduce_motion: boolean;
  fonts: { ui: string; body: string; code: string; terminal: string };
  tokens: {
    bg_base: string;
    bg_panel: string;
    bg_elevated: string;
    fg_primary: string;
    fg_muted: string;
    border: string;
    accent: string;
    editor_bg: string;
    terminal_bg: string;
    terminal_fg: string;
  };
}

export interface ThemeLoadResult {
  theme: ThemeConfig;
  fell_back: boolean;
  warning: string | null;
  contrast_ratio: number;
}

export type PanelType =
  | "buddies"
  | "session"
  | "diff"
  | "memory"
  | "workers"
  | "plugin"
  | "terminal";

export interface PanelRef {
  id: string;
  title: string;
  panel_type: PanelType;
  plugin_id?: string | null;
}

/** Versioned Split / Tabs / Panel tree (`layout.json` root). */
export type LayoutNode =
  | {
      type: "split";
      id: string;
      direction: "horizontal" | "vertical";
      ratios: number[];
      children: LayoutNode[];
    }
  | { type: "tabs"; id: string; active_tab: string; tabs: PanelRef[] }
  | { type: "panel"; id: string; panel_type: PanelType; plugin_id?: string | null };

export interface LayoutConfig {
  schema_version: number;
  preset_id: string;
  name: string;
  left_width_px: number;
  right_width_px: number;
  terminal_height_px: number;
  show_left: boolean;
  show_right: boolean;
  show_terminal: boolean;
  active_center_tab: string;
  active_right_tab: string;
  root: LayoutNode;
}

export interface PluginPanelSpec {
  id: string;
  title: string;
  /** Known kinds: task-list | form | chart | diff-card. Anything else is refused by the host. */
  kind: string;
  data_source: string;
}

export interface PluginManifest {
  id: string;
  version: string;
  name: string;
  description: string;
  api_range: string;
  source_digest: string;
  permissions: string[];
  panels: PluginPanelSpec[];
  commands: { id: string; title: string; action: string }[];
}

export interface AdapterCapabilities {
  engine: string;
  available: boolean;
  binary_path: string | null;
  version: string | null;
  supports_resume: boolean;
  supports_cancel: boolean;
  supports_streaming_jsonl: boolean;
  sandbox_mode: string;
}

export type MemoryScope =
  | { kind: "user" }
  | { kind: "buddy_private"; buddy_id: string; device_id: string }
  | { kind: "project"; project_id: string }
  | { kind: "task_note"; task_id: string };

/**
 * Scope as the renderer may express it. The main process fills in `project_id` and
 * `device_id` from the verified daemon handshake, so the page can never forge them.
 */
export type MemoryScopeInput =
  | { kind: "user" }
  | { kind: "buddy_private"; buddy_id: string }
  | { kind: "project" };

export interface MemoryEntry {
  id: string;
  scope: MemoryScope;
  title: string;
  content: string;
  version: number;
  /** From this moment on the entry must not be shown, whatever it was read with. Null: never. */
  expires_at_ms: number | null;
  deleted: boolean;
  /** Tombstone committed: the entry is no longer readable. */
  logical_deleted: boolean;
  /** The WAL generation holding the old bytes has been physically truncated. */
  wal_scrubbed: boolean;
  pending_scrub_gen: number | null;
}

export type ProposalStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "tombstoned"
  | "deduplicated"
  | "unknown";

export interface MemoryProposal {
  id: string;
  scope: MemoryScope;
  title: string;
  /** The overview shortens long content; the full text comes from `m1GetProposal`. */
  content: string;
  content_truncated: boolean;
  version: number;
  content_digest: string;
  status: ProposalStatus;
  source: string;
  proposed_by: string;
  linked_memory_id: string | null;
  /** When the memory made from it expires; see `MemoryEntry.expires_at_ms`. */
  expires_at_ms: number | null;
}

export interface MemoryDeleteResult {
  memory_id: string;
  logical_deleted: boolean;
  wal_scrubbed: boolean;
  pending_scrub_gen: number | null;
}

export interface AuditEvent {
  id: number;
  at_ms: number;
  actor: string;
  action: string;
  target: string;
  allowed: boolean;
  reason: string;
}

/** Exactly what a merge approval is bound to. All three must match on the daemon side. */
export interface ApprovalBinding {
  candidate_sha: string;
  expected_target_sha: string;
  test_digest: string;
}

/** Compact per-graph row carried by `m1.overview`; never contains diffs or logs. */
export interface GraphSummary {
  /** New branch an approval would create, `refs/heads/wovra/<graph id>`. Empty: not reported. */
  target_ref: string;
  /** Repository this graph was created on. Null when wovrad did not report it. */
  repo_path: string | null;
  repo_identity: string | null;
  /** False for graphs of a directory this workspace no longer means; those are read-only. */
  workspace_bound: boolean;
  id: string;
  version: number;
  title: string;
  status: string;
  target_branch: string;
  base_commit: string;
  budget_limit: number;
  budget_reserved: number;
  budget_spent: number;
  created_at_ms: number;
  updated_at_ms: number;
  node_count: number;
  completed_count: number;
  failed_count: number;
  pending_approval_candidate_sha: string | null;
  pending_approval_expected_target_sha: string | null;
  pending_approval_test_digest: string | null;
  integration_status: string | null;
  /** True while wovrad is running a combo test on this graph's integration candidate. */
  verifying: boolean;
}

export interface GraphNodeDetail {
  id: string;
  title: string;
  goal: string;
  deps: string[];
  allowed_paths: string[];
  budget_units: number;
  status: string;
  run_count: number;
  /** Immutable name of the attempt that produced `candidate_sha` and `diff`. */
  attempt_id: string | null;
  /** That attempt has ended and left a result. Until then there is no diff and no log. */
  ready: boolean;
  candidate_sha: string | null;
  changed_files: string[];
  diff: string;
  diff_total_bytes: number;
  diff_truncated: boolean;
  summary: string;
}

export interface IntegrationDetail {
  /** snake_case outcome, e.g. merged / verified_candidate / unverified / semantic_conflict. */
  status: string;
  /** Immutable name of the candidate whose diff can be read. */
  candidate_id: string | null;
  /** False when no combo test ran; such a candidate can never be approved. */
  tests_run: boolean;
  /** Branch wovrad created for an approved candidate. */
  published_ref: string | null;
  candidate_sha: string | null;
  expected_target_sha: string | null;
  test_digest: string | null;
  message: string;
  output: string;
  diff: string;
  diff_total_bytes: number;
  diff_truncated: boolean;
}

/** Full single graph, fetched on demand via `m1.graph.get`. */
export interface GraphDetail extends GraphSummary {
  buddy_id: string;
  combo_test_cmd: string | null;
  /** wovrad durably accepted a start request. */
  started: boolean;
  last_error: string | null;
  nodes: GraphNodeDetail[];
  integration: IntegrationDetail | null;
}

/** Names one immutable diff: an integrated candidate, or one attempt of a worker. */
export type DiffTarget =
  | { graphId: string; candidateId: string }
  | { graphId: string; attemptId: string };

/** One piece of a diff. All pieces of one read must carry the same `source_id` and `version`. */
export interface DiffChunk {
  /** False while the attempt has produced nothing yet; there is no text then. */
  ready: boolean;
  /** Candidate or attempt the text belongs to, as reported by wovrad. */
  source_id: string;
  version: number;
  offset: number;
  next_offset: number;
  total_bytes: number;
  /** wovrad holds the entire diff. False means text is missing even after the last piece. */
  complete: boolean;
  text: string;
}

export interface GraphPage {
  graphs: GraphSummary[];
  next_cursor: string | null;
}

/** Memory text together with the state it was read in; see `M1Overview.memory_revision`. */
export interface MemoryResults {
  memories: MemoryEntry[];
  memory_revision: number;
}

export interface MemoryPage extends MemoryResults {
  next_cursor: string | null;
}

/** One piece of a node log. */
export interface TextChunk {
  /** False while the current attempt has written nothing yet; there is no text then. */
  ready: boolean;
  /** Attempt the text belongs to. */
  attempt_id: string | null;
  graph_id: string;
  node_id: string;
  offset: number;
  next_offset: number;
  total_bytes: number;
  eof: boolean;
  text: string;
}

export interface CreateTaskInput {
  title: string;
  prompt: string;
  allowed_paths: string[];
  engine: string;
  buddy_id?: string;
  target_branch?: string;
  /** Checked against each worker result. */
  verify_cmd?: string;
  /** Checked against the integrated candidate. Without it the candidate cannot be approved. */
  combo_test_cmd?: string;
}

export interface M1Overview {
  account_id: string;
  /** Identity of the repository in `workspace_dir`; null when there is none. */
  repo_identity: string | null;
  local_device_id: string;
  workspace_id: string;
  workspace_dir: string;
  db_path: string;
  buddies: Buddy[];
  personas: Persona[];
  theme: ThemeConfig;
  theme_presets: ThemeConfig[];
  layout: LayoutConfig;
  layout_presets: LayoutConfig[];
  plugins: PluginManifest[];
  codex: AdapterCapabilities;
  graphs: GraphSummary[];
  /** Newest graphs waiting for the user, however old. Not cut to the size of `graphs`. */
  pending_graphs: GraphSummary[];
  /** All of them; the ones not listed here come from `m1ListGraphs(cursor, true)`. */
  pending_graph_total: number;
  pending_proposal_total: number;
  /**
   * Grows with every change to memories, proposals or permissions, in the transaction that
   * makes the change. Text read at an earlier revision must not be shown any more.
   */
  memory_revision: number;
  memories: MemoryEntry[];
  proposals: MemoryProposal[];
  audit_log: AuditEvent[];
}

export type DemoMode = "semantic_conflict" | "clean_merge" | "codex_live";

export interface TerminalOutput {
  exit_code: number;
  stdout: string;
  stderr: string;
}

export interface LargeDiffSample {
  lines: number;
  bytes: number;
  diff: string;
}

// ------------------------------------------------------------------ M2 Types

export type M2DeviceRole = "read" | "submit" | "approve" | "execute" | "manage";

export type M2ApprovalVerdict = "approve" | "deny";

/** Explicit session scope: empty `only.sessions` grants zero sessions, never all sessions. */
export type M2SessionAccess =
  | { mode: "all" }
  | { mode: "only"; sessions: string[] };

export interface M2Device {
  device_id: string;
  name: string;
  roles: M2DeviceRole[];
  session_access: M2SessionAccess;
  /** Convenience list derived from `session_access` (never `["*"]` unless `mode === "all"`). */
  allowed_sessions: string[];
  cert_fp: string | null;
  /** Live mTLS connection state reported by Home (never inferred from `!revoked`). */
  connected: boolean;
  /** True for the local operator identity (`home-local`), which cannot be revoked as a remote device. */
  is_local_operator: boolean;
  revoked: boolean;
  paired_at_ms: number | null;
  last_seen_ms: number | null;
}

export interface M2PendingPairing {
  pairing_id: string;
  device_name: string;
  short_code: string;
  requested_roles: M2DeviceRole[];
  device_cert_fp: string | null;
  expires_at_ms: number | null;
  created_at_ms: number | null;
}

export interface M2PendingApproval {
  approval_id: string;
  task_id: string;
  action_id: string;
  title: string;
  summary: string;
  diff_preview: string;
  params_digest_hex: string;
  policy_generation: number;
  expires_at_ms: number | null;
  status: string;
  decided_by: string | null;
}

export interface M2HomeStatus {
  running: boolean;
  workspace: string;
  home_id: string;
  home_epoch: number;
  policy_generation: number;
  pairing_addr: string | null;
  sync_addr: string | null;
  home_cert_fp: string | null;
  devices: M2Device[];
  pending_pairings: M2PendingPairing[];
  /** Strictly `status === "pending"` approvals awaiting a decision. */
  pending_approvals: M2PendingApproval[];
  /** Terminal approvals (`approved` / `denied` / `expired`) with winner `decided_by`. */
  decided_approvals: M2PendingApproval[];
}

export interface M2HomeStartInput {
  bind_host?: string;
  pairing_port?: number;
  sync_port?: number;
}

export interface M2PairingInvite {
  invite_id: string;
  qr_payload: string;
  expires_at_ms: number;
  home_cert_fp: string | null;
  pairing_addr: string | null;
  sync_addr: string | null;
}

export interface M2ApprovePairingInput {
  pairing_id: string;
  short_code: string;
  device_id?: string;
  roles: M2DeviceRole[];
  session_access: M2SessionAccess;
}

export interface M2PairingApproveResult {
  pairing_id: string;
  device_id: string;
  roles: M2DeviceRole[];
  session_access: M2SessionAccess;
  policy_generation: number | null;
}

export interface M2RevokeDeviceResult {
  device_id: string;
  revoked: boolean;
  policy_generation: number | null;
}

export interface M2SetSessionsResult {
  device_id: string;
  session_access: M2SessionAccess;
  policy_generation: number | null;
}

export interface M2CreateTestApprovalInput {
  task_id: string;
  action_id: string;
  title: string;
  summary: string;
  diff_preview: string;
  ttl_secs?: number;
}

export interface M2DecideApprovalInput {
  approval_id: string;
  action_id: string;
  params_digest_hex: string;
  policy_generation: number;
  verdict: M2ApprovalVerdict;
}

export interface M2DecideApprovalResult {
  approval_id: string;
  action_id: string;
  verdict: string;
  status: string;
  policy_generation: number | null;
  decided_by: string | null;
}

// ------------------------------------------------------------------ M3 Types

export type M3HomeMode = "active" | "restored_read_only" | "sealed" | "stopped";

export type M3HomeScope = "local" | "remote";

export type M3Engine = "codex" | "claude" | "acp";

export interface M3RunnerInfo {
  device_id: string;
  os: string;
  arch: string;
  toolchains: string[];
  models: string[];
  isolation_level: string;
  free_slots: number;
  on_ac_power: boolean;
  labels: string[];
  last_heartbeat_ms: number | null;
  healthy: boolean;
  online: boolean;
}

export interface M3MultiMachineTask {
  task_id: string;
  session: string;
  rev: number;
  state: string;
  engine: string;
  assigned_runner: string | null;
  verifier_runner: string | null;
  routing_reason: string;
  artifact_manifest: unknown | null;
  verification_status: string | null;
  created_at_ms: number;
}

export interface M3BackupInfo {
  backup_id: string;
  path: string;
  object_count: number;
  total_bytes: number;
  sha256: string;
  created_at_ms: number;
}

export interface M3DrillResult {
  name: string;
  iterations: number;
  passed: number;
  failed: number;
  sample_trace_ids: string[];
}

export interface M3DrillsSummary {
  ok: boolean;
  total_iterations: number;
  drills: M3DrillResult[];
}

export interface M3FleetStatus {
  home_mode: M3HomeMode;
  home_scope: M3HomeScope;
  backup_supported: boolean;
  execute_enabled: boolean;
  old_home_id: string | null;
  old_home_epoch: number | null;
  runners: M3RunnerInfo[];
  tasks: M3MultiMachineTask[];
  backups: M3BackupInfo[];
  drills_summary: M3DrillsSummary | null;
}

export interface M3SignedSealedReceipt {
  workspace: string;
  old_home_id: string;
  old_home_epoch: number;
  sealed_for_home_id: string;
  sealed_for_epoch: number;
  signature_hex: string;
}

export interface M3ConfirmIsolationProof {
  /** SignedSealedReceipt object or its JSON text (parsed & validated in main process). */
  sealed_receipt?: string | M3SignedSealedReceipt;
  external_attestation?: string;
}

export interface M3TaskSubmitInput {
  session: string;
  prompt: string;
  needs: string[];
  pinned_runner?: string;
  verifier_runner?: string;
  engine: M3Engine;
  budget_units: number;
  retry_safe: boolean;
}

export interface M3TaskSubmitResult {
  task_id: string;
  command_id: string;
  state: string;
  routing_reason: string;
  assigned_runner: string | null;
}

export interface M3TaskMergeInput {
  task_id: string;
  candidate_sha: string;
  expected_target_sha: string;
  bundle_sha256: string;
}

export interface M3TaskMergeResult {
  merged: boolean;
  published_ref: string;
  candidate_sha: string;
  status: string;
}

export interface M3RestoreVerifyResult {
  ok: boolean;
  home_mode: M3HomeMode;
  verified_objects: number;
  missing_objects: number;
  tampered_objects: number;
  can_confirm_isolation: boolean;
}

export interface M3ConfirmIsolationResult {
  home_mode: M3HomeMode;
  confirmed: boolean;
}

export interface M3AdapterCapabilities {
  resume: boolean;
  cancel: boolean;
  steer: boolean;
  streaming: boolean;
}

export interface M3AdapterInfo {
  id: string;
  kind: string;
  available: boolean;
  capabilities: M3AdapterCapabilities;
}

// ------------------------------------------------------------------ Auto-Updater Types

export type UpdatePhase =
  | "idle"
  | "checking"
  | "available"
  | "not-available"
  | "downloading"
  | "downloaded"
  | "error";

export interface ActiveTaskRef {
  kind: "m1_graph" | "m3_task";
  id: string;
  title: string;
  state: string;
  detail?: string;
}

export interface DaemonUpdatePreflight {
  can_install: boolean;
  active_tasks: ActiveTaskRef[];
  paused_new_tasks: boolean;
  daemon_instance_id: string;
  daemon_pid: number;
}

export interface DaemonShutdownResult {
  ok: boolean;
  shutting_down: boolean;
}

export interface UpdaterState {
  currentVersion: string;
  phase: UpdatePhase;
  supported: boolean;
  unsupportedReason: string | null;
  availableVersion: string | null;
  releaseDate: string | null;
  releaseNotes: string | null;
  progress: {
    percent: number;
    transferred: number;
    total: number;
  } | null;
  error: string | null;
  blockedByActiveTasks: boolean;
  activeTasks: ActiveTaskRef[];
  checkedAtMs: number | null;
}

export interface InstallUpdateOptions {
  forceWithActiveTasks?: boolean;
}

export interface InstallUpdateResult {
  ok: boolean;
  blockedByActiveTasks: boolean;
  activeTasks: ActiveTaskRef[];
  daemonStopped: boolean;
  message: string;
}

/** Fixed bridge exposed via Electron contextBridge (preload). */
export interface WovraBridge {
  ping(): Promise<PingInfo>;
  page(session: string, beforeOrd: number | null, limit: number): Promise<PageView>;
  bubbles(session: string): Promise<PendingBubble[]>;
  draft(session: string): Promise<StoredDraft>;
  /**
   * Writes only while the stored version is still `expectedVersion`. `supersede` is a send that
   * the text replaces: wovrad refuses it from then on, unless it was queued before.
   */
  saveDraft(
    session: string,
    text: string | null,
    expectedVersion: number,
    supersede: string | null
  ): Promise<DraftSaved>;
  send(input: SendInput): Promise<PendingBubble>;
  followUp(input: FollowUpInput): Promise<PendingBubble>;
  cancel(submitCommandId: string, cancelCommandId: string): Promise<CancelOutcome>;
  scrub(): Promise<boolean>;
  stats(session: string): Promise<ReplicaStats>;

  // Fixed M1 workbench methods
  m1Overview(): Promise<M1Overview>;
  m1SetTheme(themeJson: string): Promise<ThemeLoadResult>;
  m1SetLayout(layout: LayoutConfig): Promise<LayoutConfig>;
  m1ProposeMemory(input: {
    scope: MemoryScopeInput;
    title: string;
    content: string;
  }): Promise<MemoryProposal>;
  m1GetProposal(proposalId: string): Promise<MemoryProposal & { memory_revision: number }>;
  m1ApproveProposal(
    proposalId: string,
    expectedVersion: number,
    expectedDigest: string
  ): Promise<void>;
  m1RejectProposal(proposalId: string, expectedVersion: number): Promise<void>;
  m1DeleteMemory(memoryId: string): Promise<MemoryDeleteResult>;
  m1QueryMemory(input: { scope: MemoryScopeInput; keyword?: string }): Promise<MemoryResults>;
  /** Newest first. `cursor === null` starts at the newest entry. */
  m1ListMemories(cursor: string | null): Promise<MemoryPage>;
  m1ListGraphs(cursor: string | null, pendingOnly: boolean): Promise<GraphPage>;
  m1CreateTask(input: CreateTaskInput): Promise<{ graph_id: string }>;
  m1SetupDemoGraph(mode: DemoMode): Promise<{ graph_id: string }>;
  m1StartGraph(graphId: string): Promise<void>;
  m1GetGraph(graphId: string): Promise<GraphDetail>;
  /** `attemptId` null: the worker has not run yet. */
  m1GetNodeLog(
    graphId: string,
    nodeId: string,
    attemptId: string | null,
    offset: number,
    limit: number
  ): Promise<TextChunk>;
  m1GetDiff(target: DiffTarget, offset: number, limit: number): Promise<DiffChunk>;
  m1RetryNode(graphId: string, nodeId: string): Promise<void>;
  m1DiscardNode(graphId: string, nodeId: string): Promise<void>;
  /** `approveMerge === true` requires the exact binding the user reviewed. */
  m1IntegrateGraph(
    graphId: string,
    approveMerge: boolean,
    approvalBinding?: ApprovalBinding
  ): Promise<IntegrationDetail>;
  m1SampleLargeDiff(lines?: number): Promise<LargeDiffSample>;
  m1ExecTerminal(command: string): Promise<TerminalOutput>;

  // Fixed M2 mobile follow-up methods (Home pairing, device revocation, online approvals)
  m2HomeStatus(): Promise<M2HomeStatus>;
  m2HomeStart(input?: M2HomeStartInput): Promise<M2HomeStatus>;
  m2HomeStop(): Promise<M2HomeStatus>;
  m2CreateInvite(input?: { ttl_secs?: number }): Promise<M2PairingInvite>;
  m2ApprovePairing(input: M2ApprovePairingInput): Promise<M2PairingApproveResult>;
  m2RejectPairing(pairingId: string): Promise<void>;
  m2RevokeDevice(deviceId: string): Promise<M2RevokeDeviceResult>;
  m2SetDeviceSessions(deviceId: string, sessionAccess: M2SessionAccess): Promise<M2SetSessionsResult>;
  m2CreateTestApproval(input: M2CreateTestApprovalInput): Promise<M2PendingApproval>;
  m2DecideApproval(input: M2DecideApprovalInput): Promise<M2DecideApprovalResult>;

  // Fixed M3 multi-machine fleet, multi-engine dispatch, encrypted backup & drills methods
  m3FleetStatus(): Promise<M3FleetStatus>;
  m3ListRunners(): Promise<{ runners: M3RunnerInfo[] }>;
  m3SubmitTask(input: M3TaskSubmitInput): Promise<M3TaskSubmitResult>;
  m3ListTasks(session?: string): Promise<{ tasks: M3MultiMachineTask[] }>;
  m3MergeTask(input: M3TaskMergeInput): Promise<M3TaskMergeResult>;
  m3CreateBackup(passphrase: string): Promise<M3BackupInfo>;
  m3VerifyRestore(backupPath: string, passphrase: string): Promise<M3RestoreVerifyResult>;
  m3ConfirmIsolation(
    oldHomeId: string,
    oldHomeEpoch: number,
    proof: M3ConfirmIsolationProof
  ): Promise<M3ConfirmIsolationResult>;
  m3RunDrills(iterationsPerDrill?: number): Promise<M3DrillsSummary>;
  m3ListAdapters(): Promise<{ adapters: M3AdapterInfo[] }>;

  // Fixed in-app auto-updater methods (with active-task safety guard)
  updaterGetState(): Promise<UpdaterState>;
  updaterCheck(): Promise<UpdaterState>;
  updaterDownload(): Promise<UpdaterState>;
  updaterInstall(options?: InstallUpdateOptions): Promise<InstallUpdateResult>;

  /**
   * Registers the draft flush the main process awaits before closing the window.
   * Returns an unsubscribe function.
   */
  onFlushRequest(flush: () => Promise<void>): () => void;
}

declare global {
  interface Window {
    wovra: WovraBridge;
  }
}
