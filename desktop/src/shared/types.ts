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
  /** The command that sent this message, if that is known on this computer. */
  submitCommandId: string | null;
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
  /** Persisted desktop install classification recorded before wovrad seeds `proj-default`. */
  installKind?: "fresh" | "migrated_existing";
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
  /** Without a project: the workspace wovrad is bound to. */
  | { kind: "project"; project_id?: string };

/** What a memory carries besides its text. An edit writes it back as it was. */
export interface MemoryPolicy {
  /** The models that may read it, in the order wovrad has them. Empty: any. */
  allowed_models: string[];
  source: "user_direct" | "lead_proposal" | "worker_proposal" | "web_content" | "repo_file";
  confidence: number;
}

export interface MemoryEntry {
  id: string;
  scope: MemoryScope;
  title: string;
  /** The overview shortens long content; the full text comes from `m1ListMemories`. */
  content: string;
  content_truncated: boolean;
  /** Null: missing, or nothing wovrad would take back unchanged. Such a memory is not edited. */
  policy: MemoryPolicy | null;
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
  policy: MemoryPolicy | null;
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
  /** The team that runs this graph, or null for a task of its own. */
  team_id: string | null;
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
  /** Runs in this project's repository. Without it, in the workspace wovrad is bound to. */
  project_id?: string;
  model?: string;
  effort?: V2EffortLevel;
  buddy_id?: string;
  target_branch?: string;
  /** Checked against each worker result. */
  verify_cmd?: string;
  /** Checked against the integrated candidate. Without it the candidate cannot be approved. */
  combo_test_cmd?: string;
  /** The most the task may cost, for a project whose tasks need approval. */
  budget_usd?: number;
}

export interface CreatedTask {
  graph_id: string;
  /** It runs once the user has approved it, not by starting it. */
  needs_approval: boolean;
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
  /** Canonical execution directory returned by `v2.terminal.exec` for worktree scope verification. */
  work_dir?: string;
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
  /** Version of Wovra. */
  currentVersion: string;
  /** Version of the runtime it is built on. */
  electronVersion: string;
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

// ------------------------------------------------------------------ V2 Workbench Types (v0.2.0)

export type V2HarnessId = "antigravity" | "codex" | "claude" | "acp";
export type V2ProviderId = "antigravity" | "codex" | "claude";
export type V2EffortLevel = "none" | "low" | "medium" | "high" | "xhigh" | "max";
export type V2WorkspaceSensitivity = "standard" | "high_sensitivity";
export type V2SubscriptionMode = "smooth_attended" | "strict_per_task";
export type V2SessionStatus = "idle" | "running" | "waiting_approval" | "error";

export interface V2Project {
  project_id: string;
  name: string;
  repo_path: string;
  git_root: string | null;
  default_branch: string | null;
  repo_identity: string | null;
  sensitivity: V2WorkspaceSensitivity;
  subscription_mode: V2SubscriptionMode;
  default_harness: V2HarnessId;
  default_model: string | null;
  default_effort: V2EffortLevel | null;
  sort_order: number;
  collapsed: boolean;
  archived: boolean;
  /** Raised by every change. */
  version: number;
  /** Raised whenever security policy changes (sensitivity, subscription mode, archive). */
  policy_version?: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface V2GitSnapshot {
  is_git_repo: boolean;
  git_root: string | null;
  branch: string | null;
  head_sha: string | null;
  /** True when the repo is initialized with zero commits yet (distinct from HEAD read failure). */
  unborn_head?: boolean;
  repo_identity: string | null;
  /** True iff `git status` inspection succeeded cleanly. */
  status_ok?: boolean;
  /** Explicit error when `status_ok === false` (never silently dropped to empty arrays). */
  status_error?: string | null;
  /** Cryptographic fingerprint of HEAD + status + staged/unstaged diffs for snapshot drift checks. */
  status_digest?: string | null;
  status_short: string[];
  diff_stat: string;
  changed_files: string[];
  /** Untracked file paths (capped at 200; exact pre-truncation count in `total_untracked_count`). */
  untracked_files?: string[];
  total_changed_count?: number;
  total_untracked_count?: number;
  /** True when status output exceeded the 200-entry cap. */
  truncated?: boolean;
}

export interface V2Session {
  session_id: string;
  project_id: string;
  title: string;
  harness: V2HarnessId;
  model: string | null;
  effort: V2EffortLevel | null;
  branch_name: string | null;
  worktree_path: string | null;
  status: V2SessionStatus;
  imported_from: string | null;
  external_session_id: string | null;
  archived: boolean;
  version: number;
  /** 0: no engine has been chosen, so messages go to the Home's runners. */
  runtime_version: number;
  created_at_ms: number;
  updated_at_ms: number;
  last_turn_at_ms: number | null;
}

export interface V2SessionSwitch {
  id: number;
  session_id: string;
  from_harness: string;
  from_model: string | null;
  from_effort: string | null;
  to_harness: string;
  to_model: string | null;
  to_effort: string | null;
  switch_kind: "model_change" | "harness_handoff";
  fresh_session_required: boolean;
  handoff_id: string | null;
  changed_files_count: number;
  summary: string;
  created_at_ms: number;
  handoff_state: V2HandoffState | null;
}

/** `consumed` only after the new engine finished a turn that began with the handoff. */
export type V2HandoffState = "pending" | "delivering" | "consumed" | "superseded";

/** A message answered by the engine of its session on this computer. */
export interface V2Turn {
  /** The command that sent the message. */
  turn_id: string;
  session_id: string;
  /** Its place among the turns. */
  ord: number;
  prompt: string;
  status: "queued" | "awaiting_approval" | "running" | "completed" | "failed" | "cancelled";
  cancel_requested: boolean;
  harness: string | null;
  model: string | null;
  effort: string | null;
  handoff_id: string | null;
  resume_decision: string | null;
  graph_id: string | null;
  summary: string;
  created_at_ms: number;
  finished_at_ms: number | null;
  attachments?: V2Attachment[];
}

export interface V2TurnList {
  session_id: string;
  turns: V2Turn[];
  has_more: boolean;
  runs_locally: boolean;
  handoff_pending: boolean;
}

/** One task of a sensitive project the user is asked about, and what exactly it may do. */
export interface V2Approval {
  approval_id: string;
  project_id: string;
  session_id: string | null;
  /** The message, or null for a worker task. */
  turn_id: string | null;
  graph_id: string | null;
  title: string;
  harness: string;
  model: string;
  effort: string | null;
  budget_usd: number;
  /** The project's policy it is asked under. Another policy makes it void. */
  policy_version: number;
  state: "pending" | "approved" | "rejected" | "invalidated" | "used";
  created_at_ms: number;
  /** `title` is not all of it; `v2GetApproval` has the rest. */
  abridged: boolean;
  body_chars: number;
  work_dir: string;
  allowed_paths: string[];
  team_id?: string | null;
  team_execution_id?: string | null;
}

/** Repeats what was on screen, so that nothing else can be approved. */
export interface V2ApprovalDecision {
  approval_id: string;
  approve: boolean;
  policy_version: number;
  model: string;
  budget_usd: number;
}

export interface V2HandoffTurn {
  author: string;
  ord: number;
  text: string;
}

export interface V2HandoffPacket {
  schema_version: number;
  handoff_id: string;
  session_id: string;
  project_id: string;
  project_name: string;
  project_path: string;
  from_harness: string;
  from_model: string | null;
  to_harness: string;
  to_model: string | null;
  to_effort: string | null;
  fresh_session_required: boolean;
  boundary_reason: string;
  created_at_ms: number;
  rolling_summary: string;
  confirmed_messages: number;
  recent_turns: V2HandoffTurn[];
  unconfirmed_inputs: { state: string; text: string }[];
  /** Sources that could not be read, with the reason. */
  incomplete_sources: string[];
  workspace: V2GitSnapshot;
  project_memories: string[];
  excluded_private_memory: boolean;
  rendered_prompt: string;
  digest: string;
}

export interface V2QuotaBucket {
  id: string;
  group: string;
  name: string;
  window: string;
  remaining_fraction: number | null;
  reset_time: string | null;
  description: string | null;
}

export interface V2ProviderQuota {
  updated_at_ms: number;
  summary_text: string | null;
  buckets: V2QuotaBucket[];
}

export interface V2ProviderStatus {
  provider: V2ProviderId;
  display_name: string;
  installed: boolean;
  binary_path: string | null;
  version: string | null;
  authenticated: boolean;
  auth_method: string | null;
  account_label: string | null;
  plan_tier: string | null;
  token_expires_at_ms: number | null;
  needs_refresh: boolean;
  auth_in_progress: boolean;
  /** The latest sign-in run. Its page is opened by the main process, never shown here. */
  login_attempt_id: string | null;
  login_state: "idle" | "in_progress" | "succeeded" | "failed" | "cancelled";
  login_error: string | null;
  login_page_ready: boolean;
  quota: V2ProviderQuota | null;
  quota_status: "known" | "unknown";
  quota_reason: string | null;
  error: string | null;
  checked_at_ms: number;
}

export type V2ModelVerification = "live" | "cached" | "unverified" | "unavailable";

export interface V2ModelDescriptor {
  harness: V2HarnessId;
  model_id: string;
  display_name: string;
  supports_thinking: boolean;
  effort_levels: V2EffortLevel[];
  default_effort: V2EffortLevel | null;
  context_window: number | null;
  supports_vision: boolean;
  supports_steer: boolean;
  available: boolean;
  unavailable_reason: string | null;
  verification: V2ModelVerification;
}

export interface V2HarnessDescriptor {
  id: V2HarnessId;
  display_name: string;
  installed: boolean;
  authenticated: boolean;
  supports_steer: boolean;
  supports_streaming: boolean;
  default_model: string | null;
}

export interface V2ModelAlias {
  alias: string;
  harness: V2HarnessId;
  model_id: string;
  effort: V2EffortLevel | null;
  description: string;
  builtin: boolean;
  updated_at_ms: number;
}

export interface V2RuntimeCatalog {
  harnesses: V2HarnessDescriptor[];
  models: V2ModelDescriptor[];
  aliases: V2ModelAlias[];
}

export interface V2AliasResolution {
  query: string;
  matched_alias: string | null;
  harness: V2HarnessId;
  model_id: string;
  effort: V2EffortLevel | null;
  available: boolean;
  verification: V2ModelVerification;
  unavailable_reason: string | null;
  required_action: string | null;
}

export interface V2PresenceStatus {
  lease_id: string;
  online: boolean;
  screen_locked: boolean;
  window_focused: boolean;
  expires_in_ms: number;
  active: boolean;
  last_heartbeat_wall_ms: number;
}

export interface V2PtyInfo {
  pty_id: string;
  project_id: string | null;
  cwd: string;
  shell: string;
  cols: number;
  rows: number;
  alive: boolean;
}

export interface V2PushEvent {
  seq: number;
  kind: string;
  payload: Record<string, unknown>;
  at_ms: number;
  /** The daemon process that numbered the event. */
  instance_id: string;
}

// ------------------------------------------------------------------ V2 history import (Phase 5)

export type V2ImportSourceApp = "claude_code" | "codex" | "lody" | "cindy";

/** Which fields of a source were understood. Any part is missing if the answer was shortened. */
export interface V2ImportFieldMapping {
  schemas?: string[];
  mapped?: Record<string, string>;
  ignored?: Record<string, number>;
  missing?: string[];
}

/** What is here already of a conversation of another tool. */
export interface V2ImportState {
  status: "new" | "has_updates" | "imported";
  session_id?: string;
  project_id?: string;
  stored_turns?: number;
  new_turns: number;
  extended_turns?: number;
  conflicting_turns?: number;
}

export interface V2ImportSessionSummary {
  external_id: string;
  idempotency_key: string;
  title: string;
  created_at_ms: number;
  updated_at_ms: number;
  origin_harness: string;
  origin_model: string | null;
  branch: string | null;
  turn_count: number;
  estimated_bytes: number;
  redacted_secrets: number;
  warnings: string[];
}

export interface V2ImportScanSession extends V2ImportSessionSummary {
  import_state: V2ImportState;
}

export interface V2ImportScanProject {
  project_path: string | null;
  name: string;
  /** Of the whole source, which may be more than `sessions` of this answer. */
  session_count: number;
  first_activity_ms: number;
  last_activity_ms: number;
  estimated_bytes: number;
  sessions: V2ImportScanSession[];
}

export interface V2ImportScanSource {
  source_app: V2ImportSourceApp;
  path: string | null;
  roots: string[];
  detected: boolean;
  session_count: number;
  redacted_secrets: number;
  field_mapping: V2ImportFieldMapping;
  warnings: string[];
  projects: V2ImportScanProject[];
  is_shortened?: boolean;
}

export interface V2ImportScanInput {
  sources?: { source: V2ImportSourceApp; path?: string }[];
  /** `next_offset` of the answer before; `snapshot` has to come from the same answer. */
  offset?: number;
  snapshot?: string;
}

export interface V2ImportScanResult {
  sources: V2ImportScanSource[];
  has_more: boolean;
  next_offset: number | null;
  snapshot: string;
}

/** Where sessions go instead of the directory they name. At most one of the first two. */
export interface V2ImportWish {
  project_dir?: string;
  project_id?: string;
  /** Sessions that are in another project already stay there. */
  keep_project?: boolean;
}

export interface V2ImportPreviewInput extends V2ImportWish {
  source: V2ImportSourceApp;
  path?: string;
  external_id?: string;
  project_path?: string;
  idempotency_keys?: string[];
  limit?: number;
  offset?: number;
  snapshot?: string;
  sample_turns?: number;
  turn_offset?: number;
}

export interface V2ImportTarget {
  action: "existing" | "new";
  project_id: string | null;
  project_name: string;
  project_path: string;
  sensitivity: V2WorkspaceSensitivity;
  subscription_mode: V2SubscriptionMode;
  policy_version: number;
  worktree_path: string | null;
  note: string | null;
}

export type V2ImportedBlock =
  | { kind: "user"; text: string }
  | { kind: "assistant"; text: string }
  | { kind: "thinking"; text: string }
  | {
      kind: "tool_call_summary";
      tool: string;
      input: string;
      output: string | null;
      is_error: boolean | null;
    }
  | { kind: "diff_summary"; path: string; added: number; removed: number; excerpt: string };

export interface V2ImportSampleTurn {
  ordinal: number;
  created_at_ms: number | null;
  model: string | null;
  blocks: V2ImportedBlock[];
  omitted_blocks: number;
  truncated_texts: number;
}

export interface V2ImportPreviewSession {
  session: V2ImportSessionSummary;
  project_path: string | null;
  project_name: string;
  target: V2ImportTarget | null;
  target_problem: { code: string; reason: string } | null;
  /** Names this version of the source. */
  source_version: string;
  /** Names all that is agreed to by importing it: the source, the target and its rules. */
  binding: string | null;
  import_state: V2ImportState;
  sample_turns: V2ImportSampleTurn[];
  next_turn_offset: number | null;
}

export interface V2ImportPreviewResult {
  source: V2ImportSourceApp;
  roots: string[];
  total_sessions: number;
  has_more: boolean;
  next_offset: number | null;
  snapshot: string;
  redacted_secrets: number;
  field_mapping: V2ImportFieldMapping;
  warnings: string[];
  /** Parts of the mapping or the warnings had no room and are empty. */
  is_shortened?: boolean;
  sessions: V2ImportPreviewSession[];
}

export interface V2ImportBatch extends V2ImportWish {
  source: V2ImportSourceApp;
  path?: string;
  idempotency_keys: string[];
}

/** With the `binding` the preview gave for each key. What is not that any more is left out. */
export interface V2ImportSelection extends V2ImportBatch {
  bindings: Record<string, string>;
}

export interface V2ImportSkipped {
  source: V2ImportSourceApp;
  external_id?: string;
  idempotency_key?: string;
  title: string | null;
  code: string;
  reason: string;
}

export interface V2ImportReceipt {
  created_projects: number;
  reused_projects: number;
  created_sessions: number;
  updated_sessions: number;
  appended_turns: number;
  extended_turns: number;
  conflicting_turns: number;
  skipped_turns: number;
  redacted_secrets: number;
  projects: { project_id: string; created: boolean }[];
  sessions: {
    source: V2ImportSourceApp;
    external_id: string;
    session_id: string;
    project_id: string;
    action: "created" | "updated" | "unchanged";
    appended_turns: number;
  }[];
  omitted_sessions: number;
  skipped_sessions: V2ImportSkipped[];
  omitted_skipped_sessions: number;
  warnings: string[];
}

/** Belongs together: a page is only of the history that `import_revision` names. */
export interface V2ImportCursor {
  before_ordinal: number;
  before_block: number;
  import_revision: number;
}

export interface V2ImportedTurn {
  ordinal: number;
  model: string | null;
  created_at_ms: number | null;
  /** Place of the first of `blocks` in the turn: a long turn is spread over several pages. */
  block_offset: number;
  omitted_blocks: number;
  blocks: V2ImportedBlock[];
}

export interface V2ImportedTurnPage {
  session_id: string;
  import_revision: number;
  turns: V2ImportedTurn[];
  total_turns: number;
  has_more: boolean;
  /** Where the page before this one ends. */
  previous_cursor: V2ImportCursor | null;
}

export interface V2PtyAttachment {
  pty: V2PtyInfo;
  scrollback_b64: string;
  /** Bytes printed so far. Output events up to here are part of the scrollback. */
  end_offset: number;
}

export interface V2AddProjectInput {
  repo_path: string;
  name?: string;
  sensitivity?: V2WorkspaceSensitivity;
  subscription_mode?: V2SubscriptionMode;
  default_harness?: V2HarnessId;
  default_model?: string;
  default_effort?: V2EffortLevel;
}

export interface V2UpdateProjectInput {
  project_id: string;
  name?: string;
  sensitivity?: V2WorkspaceSensitivity;
  subscription_mode?: V2SubscriptionMode;
  default_harness?: V2HarnessId;
  default_model?: string | null;
  default_effort?: V2EffortLevel | null;
  sort_order?: number;
  collapsed?: boolean;
  archived?: boolean;
  /** Refuses the change if the project is no longer at this version. */
  expected_version?: number;
}

export interface V2CreateSessionInput {
  project_id: string;
  session_id?: string;
  title?: string;
  harness?: V2HarnessId;
  model?: string;
  effort?: V2EffortLevel;
  branch_name?: string;
}

export interface V2UpdateSessionInput {
  session_id: string;
  title?: string;
  status?: V2SessionStatus;
  branch_name?: string | null;
  worktree_path?: string | null;
  archived?: boolean;
  touch_turn?: boolean;
  expected_version?: number;
}

export interface V2SwitchRuntimeInput {
  session_id: string;
  alias?: string;
  harness?: V2HarnessId;
  model?: string;
  effort?: V2EffortLevel;
}

export interface V2SetAliasInput {
  alias: string;
  harness: V2HarnessId;
  model_id: string;
  effort?: V2EffortLevel;
  description?: string;
}

// ------------------------------------------------------------------ Phase 4: Onboarding & Home Relay

export type V2OnboardingAuthMode = "uninitialized" | "signed_in" | "offline_local";

export type V2HomeMode =
  | "local_embedded_home"
  | "remote_self_hosted_home"
  | "cloud_managed_home";

export type V2HomeConnectionState =
  | "relay_connected"
  | "lan_ready"
  | "relay_unconfigured"
  | "relay_error";

export type V2AccountServiceConfig =
  | { kind: "http"; url: string; allow_insecure_loopback?: boolean }
  | { kind: "local_directory"; path?: string };

export interface V2OnboardingAccount {
  account_id: string;
  email: string | null;
  display_name: string | null;
  service: V2AccountServiceConfig;
  signed_in_at_ms: number;
  session: "active" | "expired";
  login_epoch?: string | null;
}

export interface V2OnboardingAccountServiceInfo {
  configured: boolean;
  service: V2AccountServiceConfig | null;
  methods: ("email" | "oauth")[];
}

export interface V2CloudTrustBoundary {
  configured: boolean;
  operator: string | null;
  endpoint: string | null;
  decides_about_tasks: string;
  operator_can_read_content: boolean;
  operator_holds_device_keys: boolean;
}

export interface V2HomeModeChoice {
  home_mode: V2HomeMode;
  recommended: boolean;
  available: boolean;
  needs_relaunch?: boolean;
  decides_about_tasks?: string;
  relay_can_read_content?: boolean;
  unavailable_reason?: string | null;
  trust_boundary?: V2CloudTrustBoundary;
}

export interface V2HomeActivation {
  state:
    | "not_chosen"
    | "active"
    | "needs_relaunch"
    | "needs_pairing"
    | "connecting"
    | "revoked"
    | "unavailable";
  error?: string | null;
  message?: string | null;
  requires?: {
    daemon_role_mode?: string;
    separate_state_dir?: boolean;
    remote_home_identity?: boolean;
  } | null;
}

export interface V2OnboardingProviderProbe {
  provider: V2ProviderId;
  display_name: string;
  installed: boolean;
  version: string | null;
  authenticated: boolean;
  plan_tier: string | null;
  needs_refresh: boolean;
}

export interface V2OnboardingImportSource {
  source_app: "claude_code" | "codex" | "lody" | "cindy" | string;
  path: string;
  entries: number;
}

export interface V2OnboardingStatus {
  completed: boolean;
  current_step: number;
  auth_mode: V2OnboardingAuthMode;
  mode: "account" | "local_only" | null;
  login_epoch?: string | null;
  account: V2OnboardingAccount | null;
  account_service: V2OnboardingAccountServiceInfo;
  session_cleanup_pending: boolean;
  sign_in: {
    attempt_id: string;
    method: "email" | "oauth";
    expires_at_ms: number;
  } | null;
  home_mode: V2HomeMode | null;
  home_activation: V2HomeActivation;
  home_modes: V2HomeModeChoice[];
  device: {
    device_id: string;
    display_name: string;
    platform: string;
    role: string;
  };
  providers?: V2OnboardingProviderProbe[];
  import_sources?: {
    count: number;
    sources: V2OnboardingImportSource[];
  };
  device_registered?: boolean;
  device_error?: string | null;
}

export interface V2OnboardingSignInStartInput {
  method: "email" | "oauth";
  email?: string;
  provider?: string;
  service?:
    | { kind: "http"; url: string; allow_insecure_loopback?: boolean }
    | { kind: "local_directory" };
}

export interface V2OnboardingSignInStartResult {
  attempt_id: string;
  method: "email" | "oauth";
  code_challenge_method: string;
  expires_at_ms: number;
  delivery?: Record<string, unknown>;
  authorize_url?: string;
  redirect_uri?: string;
}

export interface V2OnboardingSignInCompleteInput {
  attempt_id?: string;
  callback_url?: string;
  code?: string;
}

export interface V2RemoteHomeTarget {
  device_id: string;
  display_name?: string | null;
  lan_addr?: string | null;
  relay_url?: string | null;
  relay_ca_pem?: string | null;
  allow_insecure_loopback?: boolean;
  home_cert_fp: string;
}

export interface V2OnboardingSetHomeModeInput {
  home_mode: V2HomeMode;
  lan_access?: boolean;
  relay?: V2HomeConfigureRelayInput;
  remote?: V2RemoteHomeTarget;
  accept_trust_boundary?: boolean;
}

export interface V2HomeRelayLink {
  state: "connected" | "connecting" | "error" | string;
  last_error?: string | null;
  connected_at_ms?: number | null;
}

export interface V2HomeRemoteLink {
  state: "inactive" | "pairing_required" | "connecting" | "connected" | "error" | "revoked" | string;
  route: "lan" | "relay" | null;
  error: string | null;
}

export interface V2HomeStatus {
  connection_state: V2HomeConnectionState;
  error: string | null;
  home_mode: V2HomeMode | null;
  home_activation: V2HomeActivation;
  daemon_role_mode: DaemonRoleMode;
  lan_access: boolean;
  autostart: boolean;
  home: {
    running: boolean;
    home_id?: string;
    sync_addr?: string;
    pairing_addr?: string;
    lan_ready: boolean;
    home_cert_fp?: string;
    security_code?: string;
    policy_generation?: number;
    pending_pairings: M2PendingPairing[];
  };
  relay: {
    url: string;
    enabled: boolean;
    own_ca: boolean;
    allow_insecure_loopback: boolean;
    home_route_id: string | null;
    link: V2HomeRelayLink | null;
    can_read_content: boolean;
  } | null;
  remote: {
    target: V2RemoteHomeTarget;
    routes: { lan: string | null; relay: string | null } | null;
    security_code: string;
    link: V2HomeRemoteLink;
  } | null;
  cloud: V2CloudTrustBoundary;
}

export interface V2HomeConfigureRelayInput {
  relay_url?: string | null;
  relay_ca_pem?: string | null;
  allow_insecure_loopback?: boolean;
  enabled?: boolean;
  start_home?: boolean;
}

export interface V2HomePairingPayload {
  payload: string;
  qr_payload: string;
  invite_id: string;
  expires_at_ms: number;
  home_cert_fp: string;
  security_code: string;
  reach: {
    lan: boolean;
    relay: boolean;
    loopback_only: boolean;
  };
  relay_error: string | null;
  approve_with: string;
}

export interface V2DeviceDirectoryEntry {
  device_id: string;
  display_name: string;
  platform: string;
  role: string;
  online: boolean;
  last_seen_ms?: number | null;
  lan_addrs?: string[];
  relay_ticket_id?: string | null;
  ed25519_pubkey?: string | null;
  revoked: boolean;
}

export interface V2LegacyPendingRevocation {
  device_id: string;
  home: V2RevocationStep;
  account: V2RevocationStep;
  relay: V2RevocationStep;
  pending: ("home" | "relay" | "account")[];
  target_source?: V2RevokeTargetSource | null;
  reconfirmation_required: boolean;
  pending_relays?: V2PendingRelayTicket[];
  pending_relays_total?: number;
  pending_relays_truncated?: boolean;
}

export interface V2HomeDevicesPage {
  v: number;
  devices: V2DeviceDirectoryEntry[];
  total: number;
  next_offset: number | null;
  this_device_id: string;
  known_from: Record<string, string[]>;
  device_sources?: string[][];
  reconfirmation_pending?: V2LegacyPendingRevocation[];
  reconfirmation_total?: number;
  reconfirmation_next_offset?: number | null;
  account_error: string | null;
  login_epoch?: string | null;
}

export type V2RevocationStep =
  | "revoked"
  | "pending"
  | "not_paired"
  | "decided_elsewhere"
  | "not_used"
  | "not_listed"
  | "not_signed_in";

export interface V2TicketRelayRecord {
  relay_url: string | null;
  confirmed_generation?: number | null;
}

export interface V2PendingRelayTicket {
  relay_url: string | null;
  ticket_id: string | null;
  revoked_generation: number | null;
  confirmed_generation?: number | null;
}

export type V2RevokeTargetSource = "home" | "account" | "both";

export interface V2HomeRevokeDeviceInput {
  expected_login_epoch?: string | null;
  expected_device_key?: string | null;
  target_source?: V2RevokeTargetSource;
}

export interface V2HomeRevokeDeviceResult {
  device_id: string;
  ed25519_pubkey?: string | null;
  target_source?: V2RevokeTargetSource | null;
  reconfirmation_required?: boolean;
  legacy_pending?: V2LegacyPendingRevocation[];
  login_epoch?: string | null;
  revoked: boolean;
  complete: boolean;
  pending: ("home" | "relay" | "account")[];
  home: V2RevocationStep;
  relay: V2RevocationStep;
  account: V2RevocationStep;
  home_revoked: boolean;
  account_revoked: boolean;
  relay_route_revoked: boolean | null;
  home_error?: string | null;
  relay_error?: string | null;
  account_error?: string | null;
  policy_generation?: number | null;
  relay_ticket_id?: string | null;
  relays?: V2TicketRelayRecord[];
  pending_relays?: V2PendingRelayTicket[];
}

// ------------------------------------------------------------------ Phase 6: Multi-Agent Teams

export type V2TeamLoopPolicy =
  | "per_feature_review"
  | "compete_and_select"
  | "parallel_and_verify";

export interface V2TeamListCursor {
  created_at_ms: number;
  team_id: string;
}

export type V2TeamRunStatus =
  | "planning"
  | "awaiting_auth"
  | "awaiting_approval"
  | "running"
  | "stopping"
  | "awaiting_user"
  | "awaiting_integration"
  | "completed"
  | "paused"
  | "failed"
  | "cancelled";

export type V2TeamFeatureStatus =
  | "pending"
  | "implementing"
  | "reviewing"
  | "fixing"
  | "passed"
  | "awaiting_user"
  | "failed"
  | "cancelled";

export type V2TeamWorkerStatus =
  | "pending"
  | "running"
  | "waiting"
  | "stopping"
  | "paused"
  | "completed"
  | "failed"
  | "discarded"
  | "cancelled";

export type V2TeamWorkspaceMode = "write_subset" | "read_only_snapshot";

export type V2TeamUserDecisionKind =
  | "continue_one_round"
  | "finish_orchestration"
  | "accept_candidate"
  | "select_candidate"
  | "reconcile_publish"
  | "cancel";

export type V2PendingInputAction = "migrate" | "discard";

export type V2ReviewFindingSeverity = "P0" | "P1" | "P2";

export type V2ReviewVerdict = "PASS" | "CHANGES_REQUESTED";

export interface V2RoleRuntimeBinding {
  alias?: string | null;
  harness: string;
  model: string;
  effort?: string | null;
}

export interface V2RoleBindingInput {
  alias?: string;
  harness?: string;
  model?: string;
  effort?: string;
}

export interface V2TeamFeatureInput {
  feature_id?: string;
  title: string;
  description?: string;
  role?: string;
}

export interface V2ParsedFeatureSpec {
  feature_id: string;
  title: string;
  description: string;
  role: string;
}

export interface V2UnresolvedRoleSlot {
  role: string;
  token?: string | null;
  reason: string;
}

export interface V2MissingProviderDetail {
  role: string;
  alias?: string | null;
  harness: string;
  model: string;
  effort?: string | null;
  reason: string;
  required_action?: string | null;
}

export interface V2ReviewFinding {
  severity: V2ReviewFindingSeverity;
  file: string;
  line?: number | null;
  issue: string;
  suggestion?: string;
}

export interface V2ReviewReport {
  verdict: V2ReviewVerdict;
  summary: string;
  findings: V2ReviewFinding[];
  verdict_overridden?: boolean;
}

export interface V2FeatureCommitRef {
  feature_id: string;
  title: string;
  base_sha: string;
  commit_sha: string;
  diff_ref: string;
}

export interface V2TeamIntegrationProposal {
  target_branch: string;
  candidate_branch: string;
  candidate_sha: string;
  expected_target_sha: string;
  policy_version: number;
  diff_stat: string;
  diff_total_bytes: number;
  diff_complete: boolean;
  diff_object_sha256?: string;
  combo_test_cmd?: string | null;
  tests_run: boolean;
  tests_passed: boolean;
  test_digest?: string | null;
  test_output?: string;
  feature_commits?: V2FeatureCommitRef[];
  publish_ref?: string | null;
  publish_auth_id?: string | null;
  publisher_id?: string | null;
  send_gen?: number | null;
  approved_at_ms?: number | null;
  merged_sha?: string | null;
}

export interface V2TeamPublishReceipt {
  publish_auth_id: string;
  publisher_id: string;
  project_id?: string;
  repo_path?: string;
  send_gen: number;
  target_branch: string;
  target_ref: string;
  publish_ref: string;
  expected_target_sha: string;
  candidate_sha: string;
  test_digest: string;
  diff_object_sha256: string;
  verification_trust: string;
  policy_version: number;
  expires_at_ms: number;
  published_at_ms: number;
}

export interface V2TeamFeature {
  feature_id: string;
  ord: number;
  title: string;
  description: string;
  role: string;
  status: V2TeamFeatureStatus;
  current_round: number;
  max_rounds: number;
  implementer_worker_id: string | null;
  reviewer_worker_id: string | null;
  active_execution_id: string | null;
  base_sha: string | null;
  commit_sha: string | null;
  diff_ref: string | null;
  diff_stat: string | null;
  test_log: string | null;
  latest_review: V2ReviewReport | null;
  error: string | null;
  updated_at_ms: number;
}

export interface V2TeamRun {
  team_id: string;
  project_id: string;
  policy_version: number;
  session_id: string;
  goal: string;
  template_id: string | null;
  loop_policy: string;
  combo_test_cmd: string | null;
  selected_feature_id: string | null;
  role_bindings: Record<string, V2RoleRuntimeBinding>;
  required_roles?: string[];
  unresolved_roles?: V2UnresolvedRoleSlot[];
  features: V2TeamFeature[];
  max_review_rounds: number;
  budget_cap_usd: number;
  target_branch: string;
  status: V2TeamRunStatus;
  missing_providers: V2MissingProviderDetail[];
  integration_proposal: V2TeamIntegrationProposal | null;
  pending_merge: Record<string, unknown> | null;
  publish_receipt?: V2TeamPublishReceipt | null;
  publish_send_gen?: number;
  planning_round?: number;
  planning_completed?: boolean;
  orchestrate_sub_round?: number;
  orchestrate_sub_round_cap?: number;
  lead_step_pending?: boolean;
  lead_trigger?: string | null;
  approval_id: string | null;
  needs_resume: boolean;
  error: string | null;
  version: number;
  created_at_ms: number;
  updated_at_ms: number;
  finished_at_ms: number | null;
  list_summary_truncated?: boolean;
}

export interface V2TeamWorker {
  worker_id: string;
  team_id: string;
  feature_id: string | null;
  name: string;
  role: string;
  harness: string;
  model: string;
  effort: string | null;
  workspace_mode: V2TeamWorkspaceMode;
  worktree_path: string | null;
  branch_name: string | null;
  worktree_repo_path?: string | null;
  worktree_base_sha?: string | null;
  worktree_expected_head?: string | null;
  status: V2TeamWorkerStatus;
  current_round: number;
  active_graph_id: string | null;
  active_approval_id: string | null;
  superseded_by_rebind?: boolean;
  stop_gen?: number;
  report_json: Record<string, unknown> | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface V2TeamWorkerMessage {
  id: number;
  worker_id: string;
  team_id: string;
  direction: string;
  sender: string;
  content: string;
  consumed: boolean;
  created_at_ms: number;
}

export interface V2TeamToolCall {
  id: number;
  team_id: string;
  execution_id?: string | null;
  call_seq?: number | null;
  tool_name: string;
  args_json: unknown;
  result_json: unknown | null;
  status: string;
  created_at_ms: number;
  completed_at_ms: number | null;
}

export interface V2TeamTemplate {
  template_id: string;
  project_id: string | null;
  name: string;
  description: string;
  builtin: boolean;
  role_bindings: Record<string, V2RoleRuntimeBinding>;
  loop_policy: string;
  max_review_rounds: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface V2TeamTemplateSaveInput {
  template_id?: string;
  project_id: string;
  name: string;
  description?: string;
  role_bindings: Record<string, V2RoleBindingInput>;
  loop_policy?: V2TeamLoopPolicy;
  max_review_rounds?: number;
}

export interface V2TeamPlanParseInput {
  project_id: string;
  goal: string;
  template_id?: string;
  loop_policy?: V2TeamLoopPolicy;
  combo_test_cmd?: string;
  role_bindings?: Record<string, V2RoleBindingInput>;
  features?: V2TeamFeatureInput[];
  max_review_rounds?: number;
  budget_cap_usd?: number;
  target_branch?: string;
}

export interface V2ParsedTeamPlan {
  project_id: string;
  goal: string;
  template_id: string | null;
  target_branch: string;
  loop_policy: string;
  combo_test_cmd: string | null;
  max_review_rounds: number;
  budget_cap_usd: number;
  role_bindings: Record<string, V2RoleRuntimeBinding>;
  required_roles?: string[];
  unresolved_roles?: V2UnresolvedRoleSlot[];
  features: V2ParsedFeatureSpec[];
  preflight_ok: boolean;
  requires_approval: boolean;
  missing_providers: V2MissingProviderDetail[];
}

export interface V2TeamCreateInput extends V2TeamPlanParseInput {
  session_id?: string;
}

export interface V2TeamCreateResult {
  team: V2TeamRun;
  workers: V2TeamWorker[];
  preflight_ok: boolean;
}

export interface V2TeamGetResult {
  team: V2TeamRun;
  workers: V2TeamWorker[];
  tool_calls: V2TeamToolCall[];
}

export interface V2TeamResumeInput {
  team_id: string;
  role_bindings?: Record<string, V2RoleBindingInput>;
  pending_input_action?: V2PendingInputAction;
}

export interface V2TeamResumeResult {
  team: V2TeamRun;
  preflight_ok: boolean;
  missing_providers: V2MissingProviderDetail[];
}

export interface V2TeamUserDecisionInput {
  team_id: string;
  decision: V2TeamUserDecisionKind;
  feature_id?: string;
  note?: string;
}

export interface V2TeamIntegrationDiffInput {
  team_id: string;
  candidate_sha: string;
  offset?: number;
  limit?: number;
}

export interface V2TeamIntegrationDiffPage {
  team_id: string;
  candidate_sha: string;
  expected_target_sha: string;
  diff_object_sha256: string;
  diff_complete: boolean;
  offset: number;
  limit: number;
  chunk_bytes: number;
  total_bytes: number;
  has_more: boolean;
  next_offset: number;
  chunk_b64: string;
}

export interface V2TeamApproveIntegrationInput {
  team_id: string;
  candidate_sha: string;
  expected_target_sha: string;
  test_digest: string;
  policy_version: number;
}

export interface V2TeamApproveIntegrationResult {
  team: V2TeamRun;
  merged_sha: string;
  publish_ref: string;
  publish_auth_id: string;
  publisher_id: string;
  send_gen: number;
  target_branch: string;
}

// ------------------------------------------------------------------ Git Worktrees & GitHub (Feature 2)

export interface V2GitWorktree {
  path: string;
  head_sha: string | null;
  branch: string | null;
  detached: boolean;
  bare: boolean;
  locked: boolean;
  prunable: boolean;
  is_main: boolean;
  is_managed: boolean;
  is_team: boolean;
  dirty: boolean;
  dirty_count: number;
  dirty_unknown: boolean;
  linked_session_ids: string[];
}

export interface V2GitWorktreeCreateInput {
  project_id: string;
  branch_name: string;
  base_ref?: string;
  create_branch?: boolean;
  session_id?: string;
}

export interface V2GitWorktreeCreateResult {
  project_id: string;
  worktree: V2GitWorktree;
  session: V2Session | null;
  git: V2GitSnapshot;
}

export interface V2GitWorktreeRemoveInput {
  project_id: string;
  worktree_path: string;
  force?: boolean;
  delete_branch?: boolean;
}

export interface V2GitWorktreeRemoveResult {
  project_id: string;
  removed: boolean;
  worktree_path: string;
  unbound_session_ids: string[];
  branch_deleted: boolean;
  branch_delete_error: string | null;
}

export interface V2GitWorktreeBindResult {
  session: V2Session;
  work_dir: string;
  git: V2GitSnapshot;
}

export interface V2GitBranch {
  name: string;
  is_remote: boolean;
  is_current: boolean;
  upstream: string | null;
  ahead: number;
  behind: number;
  worktree_path: string | null;
}

export interface V2GitBranchesResult {
  project_id: string;
  work_dir: string;
  current: string | null;
  branches: V2GitBranch[];
}

export interface V2GitCheckoutInput {
  project_id: string;
  session_id?: string;
  branch: string;
  create?: boolean;
  base_ref?: string;
}

export interface V2GitCheckoutResult {
  project_id: string;
  work_dir: string;
  branch: string | null;
  git: V2GitSnapshot;
}

export interface V2GitCommitInput {
  project_id: string;
  session_id?: string;
  message: string;
  stage_all?: boolean;
  paths?: string[];
}

export interface V2GitCommitResult {
  project_id: string;
  work_dir: string;
  commit_sha: string;
  branch: string | null;
  git: V2GitSnapshot;
}

export interface V2GitPushInput {
  project_id: string;
  session_id?: string;
  remote?: string;
  set_upstream?: boolean;
}

export interface V2GitPushResult {
  ok: boolean;
  project_id: string;
  work_dir: string;
  remote: string;
  branch: string;
  output: string;
  git: V2GitSnapshot;
}

export interface V2GitPullResult {
  ok: boolean;
  project_id: string;
  work_dir: string;
  output: string;
  git: V2GitSnapshot;
}

export interface V2GithubChecksSummary {
  total: number;
  passed: number;
  failed: number;
  pending: number;
}

export interface V2GithubCheckRun {
  name: string;
  status: string;
  conclusion: string | null;
  details_url: string | null;
}

export interface V2GithubPrSummary {
  number: number;
  title: string;
  url: string;
  state: string;
  is_draft: boolean;
  base_ref: string;
  head_ref: string;
  head_sha: string | null;
  mergeable: string;
  review_decision: string | null;
  author: string | null;
  updated_at: string | null;
  checks_summary: V2GithubChecksSummary;
}

export interface V2GithubPrDetail extends V2GithubPrSummary {
  body: string;
  additions: number;
  deletions: number;
  changed_files: number;
  checks: V2GithubCheckRun[];
  files: { path: string; additions: number; deletions: number }[];
  reviews: { author: string | null; state: string; body: string; submitted_at: string | null }[];
}

export interface V2GithubStatus {
  project_id: string;
  gh_installed: boolean;
  gh_authenticated: boolean;
  repo_slug: string | null;
  current_branch: string | null;
  current_pr: V2GithubPrSummary | null;
  error: string | null;
}

export type V2GithubPrStateFilter = "open" | "closed" | "merged" | "all";
export type V2GithubIssueStateFilter = "open" | "closed" | "all";
export type V2GithubMergeMethod = "merge" | "squash" | "rebase";

export interface V2GithubPrListInput {
  project_id: string;
  state?: V2GithubPrStateFilter;
  limit?: number;
}

export interface V2GithubPrListResult {
  project_id: string;
  repo_slug: string | null;
  prs: V2GithubPrSummary[];
}

export interface V2GithubPrCreateInput {
  project_id: string;
  session_id?: string;
  title: string;
  body?: string;
  base?: string;
  draft?: boolean;
  push_first?: boolean;
}

export interface V2GithubPrCreateResult {
  url: string;
  pr: V2GithubPrSummary | null;
}

export interface V2GithubPrMergeInput {
  project_id: string;
  number: number;
  method: V2GithubMergeMethod;
  delete_branch?: boolean;
  head_sha: string;
}

export interface V2GithubPrMergeResult {
  merged: boolean;
  number: number;
  method: V2GithubMergeMethod;
  output: string;
}

export interface V2GithubPrCheckoutInput {
  project_id: string;
  number: number;
  as_worktree?: boolean;
  session_id?: string;
}

export interface V2GithubPrCheckoutResult {
  pr_number: number;
  branch: string | null;
  worktree_path: string | null;
  session: V2Session | null;
  git: V2GitSnapshot;
}

export interface V2GithubIssueSummary {
  number: number;
  title: string;
  url: string;
  state: string;
  author: string | null;
  labels: string[];
  updated_at: string | null;
}

export interface V2GithubIssueListInput {
  project_id: string;
  state?: V2GithubIssueStateFilter;
  limit?: number;
}

export interface V2GithubIssueListResult {
  project_id: string;
  repo_slug: string | null;
  issues: V2GithubIssueSummary[];
}

export interface V2GithubChecksInput {
  project_id: string;
  pr_number?: number;
  session_id?: string;
}

export interface V2GithubChecksResult {
  pr_number: number | null;
  url: string | null;
  summary: V2GithubChecksSummary;
  checks: V2GithubCheckRun[];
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
    /** Of the memory this one replaces. Left out: that of a new one. */
    policy?: MemoryPolicy;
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
  m1CreateTask(input: CreateTaskInput): Promise<CreatedTask>;
  m1SetupDemoGraph(mode: DemoMode): Promise<CreatedTask>;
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
  /** Runs in the directory of `projectId` (or session's validated worktree when `sessionId` is provided). */
  m1ExecTerminal(command: string, projectId?: string, sessionId?: string): Promise<TerminalOutput>;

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

  // Unified WovraBridgeV2 methods (v0.2.0: multi-project/session, provider OAuth/quota, model hot-switch, local PTY)
  v2PickProjectFolder(): Promise<{ path: string | null }>;
  v2ListProjects(includeArchived?: boolean): Promise<{ projects: V2Project[] }>;
  v2AddProject(input: V2AddProjectInput): Promise<{ project: V2Project; sessions: V2Session[] }>;
  v2UpdateProject(input: V2UpdateProjectInput): Promise<{ project: V2Project; cancelled_messages: number }>;
  v2RemoveProject(projectId: string): Promise<{ project_id: string; removed: boolean }>;
  v2ProjectGitStatus(
    projectId: string,
    sessionId?: string
  ): Promise<{ project_id: string; work_dir?: string; git: V2GitSnapshot }>;

  v2ListSessions(
    projectId?: string,
    includeArchived?: boolean,
    sessionIds?: string[]
  ): Promise<{ sessions: V2Session[] }>;
  v2CreateSession(input: V2CreateSessionInput): Promise<{ session: V2Session }>;
  v2UpdateSession(input: V2UpdateSessionInput): Promise<{ session: V2Session }>;
  v2DeleteSession(sessionId: string): Promise<{ session_id: string; deleted: boolean }>;
  v2SwitchRuntime(
    input: V2SwitchRuntimeInput
  ): Promise<{ session: V2Session; switch: V2SessionSwitch; handoff: V2HandoffPacket | null }>;
  /** The latest ones, or those before the switch `beforeId`. */
  v2SessionSwitches(
    sessionId: string,
    limit?: number,
    beforeId?: number
  ): Promise<{ switches: V2SessionSwitch[]; has_more: boolean }>;
  v2GetHandoff(handoffId: string): Promise<{ handoff: V2HandoffPacket; state: V2HandoffState | null }>;
  /** The latest ones, or those before the turn at `beforeOrd`. */
  v2ListTurns(sessionId: string, limit?: number, beforeOrd?: number): Promise<V2TurnList>;
  v2CancelTurn(turnId: string): Promise<{ turn_id: string; cancelled: boolean }>;
  v2ListApprovals(pendingOnly: boolean): Promise<{ approvals: V2Approval[] }>;
  /** One approval with all of the text it is about. */
  v2GetApproval(approvalId: string): Promise<{ approval: V2Approval; body: string }>;
  v2DecideApproval(decision: V2ApprovalDecision): Promise<{ approval: V2Approval }>;

  v2ProviderStatusAll(options?: {
    refresh?: boolean;
    include_quota?: boolean;
  }): Promise<{ providers: V2ProviderStatus[] }>;
  v2ProviderLoginStart(
    provider: V2ProviderId,
    deviceAuth?: boolean
  ): Promise<{ provider: V2ProviderStatus }>;
  /** Has the main process open the sign-in page in the browser. */
  v2ProviderLoginOpen(
    provider: V2ProviderId,
    attemptId: string
  ): Promise<{ opened: boolean; user_code: string | null }>;
  v2ProviderLoginCancel(
    provider: V2ProviderId,
    attemptId?: string
  ): Promise<{ provider: V2ProviderStatus; cancelled: boolean }>;
  v2ProviderLogout(provider: V2ProviderId): Promise<{ provider: V2ProviderStatus }>;
  v2ProviderRefreshQuota(provider?: V2ProviderId): Promise<{ providers: V2ProviderStatus[] }>;

  v2CatalogList(): Promise<V2RuntimeCatalog>;
  v2CatalogRefresh(): Promise<V2RuntimeCatalog>;
  v2AliasesList(): Promise<{ aliases: V2ModelAlias[] }>;
  v2AliasesSet(input: V2SetAliasInput): Promise<{ alias: V2ModelAlias }>;
  v2AliasesDelete(alias: string): Promise<{ alias: string; deleted: boolean }>;
  v2AliasesResolve(query: string): Promise<V2AliasResolution>;

  v2PresenceStatus(): Promise<V2PresenceStatus>;
  v2PtySpawn(input: {
    project_id?: string;
    cols?: number;
    rows?: number;
  }): Promise<{ pty: V2PtyInfo }>;
  /** All calls on a terminal name the project they are made for. wovrad refuses a mismatch. */
  v2PtyAttach(ptyId: string, projectId: string): Promise<V2PtyAttachment>;
  v2PtyWrite(
    ptyId: string,
    projectId: string,
    dataB64: string
  ): Promise<{ pty_id: string; written: number }>;
  v2PtyResize(
    ptyId: string,
    projectId: string,
    cols: number,
    rows: number
  ): Promise<{ pty: V2PtyInfo }>;
  v2PtyKill(ptyId: string, projectId: string): Promise<{ pty_id: string; killed: boolean }>;
  v2PtyList(): Promise<{ ptys: V2PtyInfo[] }>;

  // Phase 5: conversations of other tools. Sources are only ever read.
  v2PickImportPath(kind: "directory" | "file"): Promise<{ path: string | null }>;
  v2ImportScan(input: V2ImportScanInput): Promise<V2ImportScanResult>;
  v2ImportPreview(input: V2ImportPreviewInput): Promise<V2ImportPreviewResult>;
  v2ImportExecute(selections: V2ImportSelection[]): Promise<V2ImportReceipt>;
  /** The end of the history, or what is right before the cursor. */
  v2ImportTurns(
    sessionId: string,
    limit?: number,
    cursor?: V2ImportCursor
  ): Promise<V2ImportedTurnPage>;

  // Phase 4: Onboarding & Home / Blind Relay management
  v2OnboardingStatus(options?: { include_probes?: boolean }): Promise<V2OnboardingStatus>;
  v2OnboardingSignInStart(
    input: V2OnboardingSignInStartInput
  ): Promise<V2OnboardingSignInStartResult>;
  v2OnboardingSignInComplete(
    input: V2OnboardingSignInCompleteInput
  ): Promise<V2OnboardingStatus>;
  v2OnboardingOpenAuthorizeUrl(attemptId: string): Promise<{ opened: boolean }>;
  v2OnboardingSkipLocal(options?: { continue_setup?: boolean }): Promise<V2OnboardingStatus>;
  v2OnboardingSetHomeMode(input: V2OnboardingSetHomeModeInput): Promise<V2OnboardingStatus>;
  v2OnboardingComplete(): Promise<V2OnboardingStatus>;
  v2OnboardingReset(): Promise<V2OnboardingStatus>;
  v2HomeStatus(): Promise<V2HomeStatus>;
  v2HomeConfigureRelay(input: V2HomeConfigureRelayInput): Promise<V2HomeStatus>;
  v2HomePairingPayload(options?: {
    ttl_secs?: number;
    start_home?: boolean;
  }): Promise<V2HomePairingPayload>;
  v2HomeDevices(options?: {
    offset?: number;
    reconfirmation_offset?: number;
  }): Promise<V2HomeDevicesPage>;
  v2HomeRevokeDevice(
    deviceId: string,
    options?: V2HomeRevokeDeviceInput
  ): Promise<V2HomeRevokeDeviceResult>;

  // Phase 6: Multi-Agent Team Orchestration (16 typed RPCs)
  v2TeamTemplatesList(projectId?: string): Promise<{ templates: V2TeamTemplate[] }>;
  v2TeamTemplatesSave(input: V2TeamTemplateSaveInput): Promise<{ template: V2TeamTemplate }>;
  v2TeamTemplatesDelete(
    templateId: string,
    projectId: string
  ): Promise<{ template_id: string; deleted: boolean }>;
  v2TeamPlanParse(input: V2TeamPlanParseInput): Promise<V2ParsedTeamPlan>;
  v2TeamCreate(input: V2TeamCreateInput): Promise<V2TeamCreateResult>;
  v2TeamGet(teamId: string): Promise<V2TeamGetResult>;
  v2TeamList(options?: {
    project_id?: string;
    session_id?: string;
    statuses?: V2TeamRunStatus[];
    offset?: number;
    cursor?: V2TeamListCursor;
    limit?: number;
  }): Promise<{
    teams: V2TeamRun[];
    has_more?: boolean;
    next_offset?: number | null;
    next_cursor?: V2TeamListCursor | null;
  }>;
  v2TeamWorkerMessages(
    workerId: string,
    options?: { after_id?: number; limit?: number }
  ): Promise<{ worker_id: string; messages: V2TeamWorkerMessage[] }>;
  v2TeamWorkerSteer(
    workerId: string,
    message: string
  ): Promise<{
    message: V2TeamWorkerMessage;
    worker: V2TeamWorker;
    reapproval_triggered: boolean;
  }>;
  v2TeamWorkerPause(workerId: string, resume?: boolean): Promise<{ worker: V2TeamWorker }>;
  v2TeamWorkerDiscard(
    workerId: string,
    reason?: string
  ): Promise<{
    worker: V2TeamWorker;
    worktree_removed: boolean;
    proposal_invalidated: boolean;
  }>;
  v2TeamResume(input: V2TeamResumeInput): Promise<V2TeamResumeResult>;
  v2TeamUserDecision(input: V2TeamUserDecisionInput): Promise<{ team: V2TeamRun }>;
  v2TeamIntegrationDiff(
    input: V2TeamIntegrationDiffInput
  ): Promise<V2TeamIntegrationDiffPage>;
  v2TeamApproveIntegration(
    input: V2TeamApproveIntegrationInput
  ): Promise<V2TeamApproveIntegrationResult>;
  v2TeamCancel(teamId: string, reason?: string): Promise<{ team: V2TeamRun }>;

  // Git Worktrees & GitHub (Feature 2)
  v2GitWorktreeList(
    projectId: string
  ): Promise<{ project_id: string; worktrees: V2GitWorktree[] }>;
  v2GitWorktreeCreate(input: V2GitWorktreeCreateInput): Promise<V2GitWorktreeCreateResult>;
  v2GitWorktreeRemove(input: V2GitWorktreeRemoveInput): Promise<V2GitWorktreeRemoveResult>;
  v2GitWorktreeBindSession(
    sessionId: string,
    worktreePath: string | null
  ): Promise<V2GitWorktreeBindResult>;
  v2GitBranches(projectId: string, sessionId?: string): Promise<V2GitBranchesResult>;
  v2GitCheckout(input: V2GitCheckoutInput): Promise<V2GitCheckoutResult>;
  v2GitCommit(input: V2GitCommitInput): Promise<V2GitCommitResult>;
  v2GitPush(input: V2GitPushInput): Promise<V2GitPushResult>;
  v2GitPull(projectId: string, sessionId?: string): Promise<V2GitPullResult>;
  v2GithubStatus(projectId: string, sessionId?: string): Promise<V2GithubStatus>;
  v2GithubPrList(input: V2GithubPrListInput): Promise<V2GithubPrListResult>;
  v2GithubPrGet(projectId: string, number: number): Promise<{ pr: V2GithubPrDetail }>;
  v2GithubPrCreate(input: V2GithubPrCreateInput): Promise<V2GithubPrCreateResult>;
  v2GithubPrMerge(input: V2GithubPrMergeInput): Promise<V2GithubPrMergeResult>;
  v2GithubPrCheckout(input: V2GithubPrCheckoutInput): Promise<V2GithubPrCheckoutResult>;
  v2GithubIssueList(input: V2GithubIssueListInput): Promise<V2GithubIssueListResult>;
  v2GithubChecks(input: V2GithubChecksInput): Promise<V2GithubChecksResult>;
  /** Opens a strictly validated `https://github.com/...` URL in the default browser. */
  v2OpenExternalUrl(url: string): Promise<{ opened: boolean }>;

  /** Subscribes to live push events emitted by wovrad (timeline, projects, sessions, auth, quota, PTY). */
  onV2Event(listener: (event: V2PushEvent) => void): () => void;

  // File & Picture Attachments (Feature 3)
  v2PickAttachments(
    sessionId: string,
    kind?: V2AttachmentKind
  ): Promise<{ attachments: V2Attachment[]; errors: string[] }>;
  v2UploadAttachment(
    sessionId: string,
    filename: string,
    mimeType: string | null,
    dataB64: string
  ): Promise<{ attachment: V2Attachment }>;
  v2ListAttachments(
    sessionId: string,
    options?: { turnId?: string; stagedOnly?: boolean }
  ): Promise<{ attachments: V2Attachment[] }>;
  v2ReadAttachment(attachmentId: string): Promise<V2AttachmentReadResult>;
  v2DeleteAttachment(attachmentId: string): Promise<{ attachment_id: string; deleted: boolean }>;
  v2BindTurnAttachments(
    sessionId: string,
    turnId: string,
    attachmentIds: string[]
  ): Promise<{ attachments: V2Attachment[] }>;
  v2UnbindTurnAttachments(sessionId: string, turnId: string): Promise<{ unbound: number }>;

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

// ------------------------------------------------------------------ File & Picture Attachments (Feature 3)

export type V2AttachmentKind = "any" | "image";

export interface V2Attachment {
  attachment_id: string;
  session_id: string;
  project_id: string;
  turn_id: string | null;
  filename: string;
  mime_type: string;
  byte_size: number;
  sha256: string;
  is_image: boolean;
  width: number | null;
  height: number | null;
  created_at_ms: number;
}

export interface V2AttachmentReadResult {
  attachment: V2Attachment;
  dataB64: string;
}
