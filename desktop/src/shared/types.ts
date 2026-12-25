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
  commandId: string;
  session: string;
  task: string;
  text: string;
  budgetUnits?: number;
  pinnedRunner?: string;
  retrySafe?: boolean;
}

export interface FollowUpInput {
  commandId: string;
  session: string;
  task: string;
  expectedRev?: number | null;
  text: string;
}

export type CancelOutcome = "withdrawn" | "queued" | "notFound";

export interface BlockChange {
  blockId: string;
  ord: number;
  rev: number;
  kind: "inserted" | "updated" | "deleted" | "evicted";
  insertIndex: number;
  beforeViewport: boolean;
}

export interface NextResult {
  kind:
    | "idle"
    | "changed"
    | "behind"
    | "intent"
    | "locked"
    | "deviceRevoked"
    | "outdatedHome";
  feed: string;
  session: string;
  fullReload: boolean;
  itemsChanged: boolean;
  changes: BlockChange[];
  anyBeforeViewport: boolean;
  commandId: string;
}

export interface PingInfo {
  pid: number;
  workspace: string;
  dbPath: string;
  socketPath: string;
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
  root: unknown;
}

export interface PluginPanelSpec {
  id: string;
  title: string;
  kind: "task-list" | "form" | "chart" | "diff-card" | string;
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

export interface MemoryEntry {
  id: string;
  scope: MemoryScope;
  title: string;
  content: string;
  content_digest: string;
  source: string;
  rev: number;
  confidence: number;
  allowed_models: string[];
  expires_at_ms: number | null;
  tombstoned: boolean;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface MemoryProposal {
  id: string;
  scope: MemoryScope;
  title: string;
  content: string;
  content_digest: string;
  source: string;
  proposed_by: string;
  confidence: number;
  allowed_models: string[];
  status: "pending" | "approved" | "rejected" | "deduplicated";
  merged_memory_id: string | null;
  created_at_ms: number;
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

export interface TaskNode {
  id: string;
  title: string;
  goal: string;
  non_goals: string[];
  deps: string[];
  allowed_paths: string[];
  verify_cmd: string | null;
  budget_units: number;
  depth: number;
  status: "pending" | "queued" | "running" | "completed" | "failed" | "discarded";
  run_count: number;
  worktree_path: string | null;
  candidate_commit: string | null;
  changed_files: string[];
  diff: string;
  summary: string;
  output_log: string;
}

export interface IntegrationOutcome {
  status:
    | "merged"
    | "verified_candidate"
    | "text_conflict"
    | "semantic_conflict"
    | "base_moved"
    | "nothing_to_merge";
  new_head?: string;
  candidate_commit?: string;
  merged_nodes?: string[];
  combined_diff?: string;
  test_output?: string;
  command?: string;
  exit_code?: number;
  output?: string;
  message?: string;
}

export interface TaskGraph {
  id: string;
  buddy_id: string;
  goal: string;
  repo_path: string;
  base_commit: string;
  target_branch: string;
  budget_total: number;
  budget_reserved: number;
  max_concurrency: number;
  max_depth: number;
  combo_test_cmd: string | null;
  status: "running" | "ready_to_integrate" | "merged" | "conflict" | "failed" | "paused";
  nodes: TaskNode[];
  integration: IntegrationOutcome | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface M1Overview {
  local_device_id: string;
  workspace_dir: string;
  buddies: Buddy[];
  personas: Persona[];
  theme: ThemeConfig;
  theme_presets: ThemeConfig[];
  layout: LayoutConfig;
  layout_presets: LayoutConfig[];
  plugins: PluginManifest[];
  codex: AdapterCapabilities;
  graphs: TaskGraph[];
  memories: MemoryEntry[];
  proposals: MemoryProposal[];
  audit_log: AuditEvent[];
}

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

/** Fixed bridge exposed via Electron contextBridge (preload). */
export interface WovraBridge {
  ping(): Promise<PingInfo>;
  page(session: string, beforeOrd: number | null, limit: number): Promise<PageView>;
  bubbles(session: string): Promise<PendingBubble[]>;
  draft(session: string): Promise<string | null>;
  saveDraft(session: string, text: string | null): Promise<void>;
  send(input: SendInput): Promise<PendingBubble>;
  followUp(input: FollowUpInput): Promise<PendingBubble>;
  cancel(submitCommandId: string, cancelCommandId: string): Promise<CancelOutcome>;
  connected(): Promise<Uint8Array>;
  receive(frame: Uint8Array, viewportFirstOrd?: number | null): Promise<NextResult>;
  outgoing(activeSession: string | null, feeds: string[]): Promise<Uint8Array[]>;
  setViewport(session: string, firstVisibleOrd: number | null): Promise<void>;
  scrub(): Promise<boolean>;
  stats(session: string): Promise<ReplicaStats>;

  // Fixed M1 workbench methods
  m1Overview(): Promise<M1Overview>;
  m1SetTheme(themeJson: string): Promise<ThemeLoadResult>;
  m1SetLayout(layout: Partial<LayoutConfig>): Promise<LayoutConfig>;
  m1InstallPlugin(manifest: PluginManifest): Promise<PluginManifest>;
  m1ProposeMemory(input: {
    id: string;
    scope: MemoryScope;
    title: string;
    content: string;
    source: string;
    proposed_by: string;
    allowed_models?: string[];
  }): Promise<MemoryProposal>;
  m1ApproveProposal(proposalId: string, memoryId?: string): Promise<MemoryEntry>;
  m1RejectProposal(proposalId: string): Promise<MemoryProposal>;
  m1DeleteMemory(memoryId: string): Promise<{ scrubbed: boolean }>;
  m1QueryMemory(input: {
    caller: Record<string, unknown>;
    scope: MemoryScope;
    keyword?: string;
  }): Promise<MemoryEntry[]>;
  m1SetupDemoGraph(mode: "semantic_conflict" | "clean_merge" | "codex_live", delayMs?: number): Promise<TaskGraph>;
  m1StartGraph(graphId: string): Promise<{ started: boolean; graph_id: string }>;
  m1GetGraph(graphId: string): Promise<TaskGraph>;
  m1DiscardNode(graphId: string, nodeId: string): Promise<TaskGraph>;
  m1IntegrateGraph(
    graphId: string,
    approveMerge: boolean
  ): Promise<{ graph: TaskGraph; outcome: IntegrationOutcome }>;
  m1SampleLargeDiff(lines?: number): Promise<LargeDiffSample>;
  m1ExecTerminal(command: string): Promise<TerminalOutput>;
}

declare global {
  interface Window {
    wovra: WovraBridge;
  }
}
