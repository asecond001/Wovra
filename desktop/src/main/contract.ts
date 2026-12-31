import type {
  ActiveTaskRef,
  CreatedTask,
  DaemonShutdownResult,
  DaemonUpdatePreflight,
  DiffChunk,
  DiffTarget,
  GraphDetail,
  GraphNodeDetail,
  GraphPage,
  GraphSummary,
  IntegrationDetail,
  M1Overview,
  M2DecideApprovalResult,
  M2Device,
  M2DeviceRole,
  M2HomeStatus,
  M2PairingApproveResult,
  M2PairingInvite,
  M2PendingApproval,
  M2PendingPairing,
  M2RevokeDeviceResult,
  M2SessionAccess,
  M2SetSessionsResult,
  M3AdapterInfo,
  M3BackupInfo,
  M3ConfirmIsolationResult,
  M3DrillResult,
  M3DrillsSummary,
  M3FleetStatus,
  M3HomeMode,
  M3HomeScope,
  M3MultiMachineTask,
  M3RestoreVerifyResult,
  M3RunnerInfo,
  M3TaskMergeResult,
  M3TaskSubmitResult,
  MemoryDeleteResult,
  MemoryEntry,
  MemoryPolicy,
  MemoryPage,
  MemoryProposal,
  MemoryResults,
  ProposalStatus,
  TextChunk,
} from "../shared/types";
import { memoryPolicy } from "./validate";

/**
 * Decodes `m1.*` replies into the shared types. Missing security-relevant fields never
 * default to the reassuring value: an absent `wal_scrubbed` reads as "not scrubbed",
 * an absent approval field reads as "nothing to approve".
 */

type Obj = Record<string, unknown>;

const obj = (v: unknown): Obj =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {};
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.map(obj) : []);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const strOrNull = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const numOrNull = (v: unknown): number | null => (typeof v === "number" ? v : null);
const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

/** `BaseMoved` and `base_moved` are the same state to the UI. */
function snake(v: unknown): string {
  return str(v)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase();
}

function required(v: unknown, what: string): string {
  const s = str(v);
  if (!s) throw new Error(`ERR_CONTRACT: wovrad reply is missing ${what}`);
  return s;
}

/** Values the UI compares to decide whether something is stale; absence must not look fresh. */
function requiredCount(v: unknown, what: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
    throw new Error(`ERR_CONTRACT: wovrad reply is missing ${what}`);
  }
  return v;
}

function requiredBool(v: unknown, what: string): boolean {
  if (typeof v !== "boolean") throw new Error(`ERR_CONTRACT: wovrad reply is missing ${what}`);
  return v;
}

/** Pending approvals and pages must not look empty just because the field is absent. */
function requiredList(v: unknown, what: string): Obj[] {
  if (!Array.isArray(v)) throw new Error(`ERR_CONTRACT: wovrad reply is missing ${what}`);
  return v.map(obj);
}

function graphSummary(g: Obj): GraphSummary {
  return {
    // Never derived from target_branch: an approval must show what wovrad says it will do.
    target_ref: str(g.target_ref),
    repo_path: strOrNull(g.repo_path),
    repo_identity: strOrNull(g.repo_identity),
    workspace_bound: g.workspace_bound === true,
    id: required(g.id, "graph id"),
    version: num(g.version),
    title: str(g.title),
    team_id: strOrNull(g.team_id),
    status: snake(g.status),
    target_branch: str(g.target_branch),
    base_commit: str(g.base_commit),
    budget_limit: num(g.budget_limit),
    budget_reserved: num(g.budget_reserved),
    budget_spent: num(g.budget_spent),
    created_at_ms: num(g.created_at_ms),
    updated_at_ms: num(g.updated_at_ms),
    node_count: num(g.node_count),
    completed_count: num(g.completed_count),
    failed_count: num(g.failed_count),
    pending_approval_candidate_sha: strOrNull(g.pending_approval_candidate_sha),
    pending_approval_expected_target_sha: strOrNull(g.pending_approval_expected_target_sha),
    pending_approval_test_digest: strOrNull(g.pending_approval_test_digest),
    integration_status: g.integration_status ? snake(g.integration_status) : null,
    verifying: g.verifying === true,
  };
}

function graphNode(n: Obj): GraphNodeDetail {
  const diff = str(n.diff);
  return {
    id: required(n.id, "node id"),
    title: str(n.title),
    goal: str(n.goal),
    deps: strings(n.deps),
    allowed_paths: strings(n.allowed_paths),
    budget_units: num(n.budget_units),
    status: snake(n.status),
    run_count: num(n.run_count),
    attempt_id: strOrNull(n.attempt_id),
    ready: requiredBool(n.ready, "ready"),
    candidate_sha: strOrNull(n.candidate_sha),
    changed_files: strings(n.changed_files),
    diff,
    diff_total_bytes: numOrNull(n.diff_total_bytes) ?? Buffer.byteLength(diff, "utf8"),
    diff_truncated: n.diff_truncated === true,
    summary: str(n.summary),
  };
}

export function integration(v: unknown): IntegrationDetail | null {
  if (typeof v !== "object" || v === null) return null;
  const i = obj(v);
  // `outcome` is either the bare status or the tagged outcome object.
  const o = obj(i.outcome);
  const pick = (k: string) => i[k] ?? o[k];
  const status = snake(typeof i.outcome === "string" ? i.outcome : pick("status"));
  if (!status) return null;
  const diff = str(pick("diff") ?? pick("combined_diff"));
  return {
    status,
    candidate_id: strOrNull(pick("candidate_id")) ?? strOrNull(pick("candidate_sha")),
    tests_run: pick("tests_run") === true,
    published_ref: strOrNull(pick("published_ref")),
    candidate_sha: strOrNull(pick("candidate_sha")),
    expected_target_sha: strOrNull(pick("expected_target_sha")),
    test_digest: strOrNull(pick("test_digest")),
    message: str(pick("message")),
    output: str(pick("output") ?? pick("test_output")),
    diff,
    diff_total_bytes: numOrNull(pick("diff_total_bytes")) ?? Buffer.byteLength(diff, "utf8"),
    diff_truncated: pick("diff_truncated") === true,
  };
}

export function graphDetail(v: unknown): GraphDetail {
  const g = obj(v);
  return {
    ...graphSummary(g),
    buddy_id: str(g.buddy_id),
    combo_test_cmd: strOrNull(g.combo_test_cmd),
    started: numOrNull(g.started_at_ms) !== null,
    last_error: strOrNull(g.last_error),
    nodes: list(g.nodes).map(graphNode),
    integration: integration(g.integration),
  };
}

/** Absent means "never expires" in wovrad; anything that is no time is an error, not "never". */
function expiry(v: unknown): number | null {
  return v === null || v === undefined ? null : requiredCount(v, "a valid expires_at_ms");
}

/** Strict, unlike the rest: a default here would be written back as if it had been read. */
function policy(m: Obj): MemoryPolicy | null {
  let p: MemoryPolicy;
  try {
    p = memoryPolicy({
      allowed_models: m.allowed_models,
      source: m.source,
      confidence: m.confidence,
    });
  } catch {
    return null;
  }
  // wovrad takes text of third parties only for projects and without restrictions.
  const refused =
    (p.source === "web_content" || p.source === "repo_file") &&
    (p.allowed_models.length > 0 || obj(m.scope).kind !== "project");
  return refused ? null : p;
}

function memory(m: Obj): MemoryEntry {
  return {
    id: required(m.id, "memory id"),
    scope: obj(m.scope) as MemoryEntry["scope"],
    title: str(m.title),
    content: str(m.content),
    content_truncated: m.content_truncated === true,
    policy: policy(m),
    version: num(m.version),
    expires_at_ms: expiry(m.expires_at_ms),
    deleted: m.deleted === true,
    logical_deleted: m.logical_deleted === true,
    wal_scrubbed: m.wal_scrubbed === true,
    pending_scrub_gen: numOrNull(m.pending_scrub_gen),
  };
}

export function memoryResults(v: unknown): MemoryResults {
  const r = obj(v);
  return {
    memories: requiredList(r.memories, "memories").map(memory),
    memory_revision: requiredCount(r.memory_revision, "memory_revision"),
  };
}

const PROPOSAL_STATUSES: readonly string[] = [
  "pending",
  "approved",
  "rejected",
  "tombstoned",
  "deduplicated",
];

export function proposal(v: unknown): MemoryProposal {
  const p = obj(v);
  const status = snake(p.status);
  return {
    id: required(p.id, "proposal id"),
    scope: obj(p.scope) as MemoryProposal["scope"],
    title: str(p.title),
    content: str(p.content),
    content_truncated: p.content_truncated === true,
    version: num(p.version),
    content_digest: str(p.content_digest),
    status: (PROPOSAL_STATUSES.includes(status) ? status : "unknown") as ProposalStatus,
    policy: policy(p),
    source: str(p.source),
    proposed_by: str(p.proposed_by),
    linked_memory_id: strOrNull(p.linked_memory_id),
    expires_at_ms: expiry(p.expires_at_ms),
  };
}

export function readProposal(v: unknown): MemoryProposal & { memory_revision: number } {
  const memory_revision = requiredCount(obj(v).memory_revision, "memory_revision");
  return { ...proposal(v), memory_revision };
}

export function memoryDelete(v: unknown): MemoryDeleteResult {
  const d = obj(v);
  return {
    memory_id: str(d.memory_id),
    logical_deleted: d.logical_deleted === true,
    wal_scrubbed: d.wal_scrubbed === true,
    pending_scrub_gen: numOrNull(d.pending_scrub_gen),
  };
}

export function overview(v: unknown): M1Overview {
  const o = obj(v);
  const pending = requiredList(o.pending_graphs, "pending_graphs").map(graphSummary);
  const proposals = list(o.proposals).map(proposal);
  return {
    ...(o as unknown as M1Overview),
    workspace_id: required(o.workspace_id, "workspace_id"),
    account_id: required(o.account_id, "account_id"),
    repo_identity: strOrNull(o.repo_identity),
    graphs: list(o.graphs).map(graphSummary),
    pending_graphs: pending,
    pending_graph_total: Math.max(num(o.pending_graph_total), pending.length),
    pending_proposal_total: Math.max(
      num(o.pending_proposal_total),
      proposals.filter((p) => p.status === "pending").length
    ),
    memory_revision: requiredCount(o.memory_revision, "memory_revision"),
    memories: list(o.memories).map(memory),
    proposals,
  };
}

export function createdGraphId(v: unknown): CreatedTask {
  const g = obj(v);
  return {
    graph_id: required(g.graph_id ?? g.id, "graph id"),
    needs_approval: typeof g.approval === "object" && g.approval !== null,
  };
}

export function graphPage(v: unknown): GraphPage {
  const p = obj(v);
  return {
    graphs: requiredList(p.graphs, "graphs").map(graphSummary),
    next_cursor: strOrNull(p.next_cursor),
  };
}

export function memoryPage(v: unknown): MemoryPage {
  return { ...memoryResults(v), next_cursor: strOrNull(obj(v).next_cursor) };
}

/**
 * A chunk that belongs to another candidate, or that cannot say how much is missing, is an
 * error: showing it would pass off a partial or mixed diff as the reviewed one.
 */
export function diffChunk(v: unknown, target: DiffTarget, offset: number): DiffChunk {
  const c = obj(v);
  const wanted = "candidateId" in target ? target.candidateId : target.attemptId;
  const got = str("candidateId" in target ? c.candidate_id : (c.attempt_id ?? c.candidate_id));
  if (got !== wanted) {
    throw new Error(`ERR_CONTRACT: asked for the diff of ${wanted}, wovrad sent ${got || "none"}`);
  }
  if (!requiredBool(c.ready, "ready")) {
    const none = { version: num(c.version), offset, next_offset: offset, total_bytes: 0 };
    return { ready: false, source_id: got, ...none, complete: false, text: "" };
  }
  const text = str(c.chunk);
  const next = numOrNull(c.next_offset) ?? offset + Buffer.byteLength(text, "utf8");
  const total = numOrNull(c.total_bytes);
  const version = numOrNull(c.version);
  if (total === null || version === null) {
    throw new Error("ERR_CONTRACT: diff chunk has no total_bytes or version");
  }
  if (next < total && next <= offset) {
    throw new Error("ERR_CONTRACT: diff chunk makes no progress");
  }
  return {
    ready: true,
    source_id: got,
    version,
    offset,
    next_offset: next,
    total_bytes: total,
    complete: c.complete === true && c.truncated !== true,
    text,
  };
}

export function textChunk(
  v: unknown,
  { attempt_id: wanted, ...req }: {
    graph_id: string;
    node_id: string;
    attempt_id?: string;
    offset: number;
  }
): TextChunk {
  const l = obj(v);
  const attempt_id = strOrNull(l.attempt_id);
  if (wanted !== undefined && attempt_id !== wanted) {
    throw new Error(`ERR_CONTRACT: asked for the log of ${wanted}, wovrad sent ${attempt_id}`);
  }
  if (!requiredBool(l.ready, "ready")) {
    const none = { next_offset: req.offset, total_bytes: 0, eof: true, text: "" };
    return { ...req, ready: false, attempt_id, ...none };
  }
  const text = str(l.text);
  const next = numOrNull(l.next_offset) ?? req.offset + Buffer.byteLength(text, "utf8");
  const total = numOrNull(l.total_bytes) ?? next;
  return {
    ...req,
    ready: true,
    attempt_id,
    text,
    next_offset: next,
    total_bytes: total,
    // A chunk that makes no progress must end the paging loop.
    eof: l.eof === true || next >= total || next <= req.offset,
  };
}

// ------------------------------------------------------------------ M2 decoders

const ALLOWED_M2_ROLES: readonly M2DeviceRole[] = [
  "read",
  "submit",
  "approve",
  "execute",
  "manage",
];

function m2RoleList(v: unknown): M2DeviceRole[] {
  return strings(v)
    .map((r) => r.toLowerCase())
    .filter((r): r is M2DeviceRole => ALLOWED_M2_ROLES.includes(r as M2DeviceRole));
}

function decodeSessionAccess(raw: Obj): M2SessionAccess {
  if (typeof raw.session_access === "object" && raw.session_access !== null) {
    const sa = obj(raw.session_access);
    if (sa.mode === "all") return { mode: "all" };
    return {
      mode: "only",
      sessions: strings(sa.sessions).filter((s) => s !== "*"),
    };
  }
  if (raw.all_sessions === true) return { mode: "all" };
  // Never promote an empty `allowed_sessions` array to `{ mode: "all" }`.
  return {
    mode: "only",
    sessions: strings(raw.allowed_sessions).filter((s) => s !== "*"),
  };
}

function m2Device(raw: Obj): M2Device {
  const device_id = required(raw.device_id ?? raw.id, "device_id");
  const session_access = decodeSessionAccess(raw);
  const connected = raw.connected === true;
  const is_local_operator = raw.is_local_operator === true || device_id === "home-local";
  return {
    device_id,
    name: str(raw.name ?? raw.device_name) || device_id,
    roles: m2RoleList(raw.roles),
    session_access,
    allowed_sessions: session_access.mode === "all" ? ["*"] : session_access.sessions,
    cert_fp: strOrNull(raw.cert_fp ?? raw.fingerprint),
    connected,
    is_local_operator,
    revoked: raw.revoked === true,
    paired_at_ms: numOrNull(raw.paired_at_ms),
    last_seen_ms: numOrNull(raw.last_seen_ms),
  };
}

function m2PendingPairing(raw: Obj): M2PendingPairing {
  return {
    pairing_id: required(raw.pairing_id ?? raw.id, "pairing_id"),
    device_name: str(raw.device_name ?? raw.name) || "未命名设备",
    short_code: required(raw.short_code, "short_code"),
    requested_roles: m2RoleList(raw.requested_roles ?? raw.roles),
    device_cert_fp: strOrNull(raw.device_cert_fp ?? raw.cert_fp),
    expires_at_ms: numOrNull(raw.expires_at_ms),
    created_at_ms: numOrNull(raw.created_at_ms),
  };
}

export function m2PendingApproval(v: unknown): M2PendingApproval {
  const raw = obj(v);
  return {
    approval_id: required(raw.approval_id ?? raw.id, "approval_id"),
    task_id: str(raw.task_id),
    action_id: required(raw.action_id, "action_id"),
    title: str(raw.title) || str(raw.action_id),
    summary: str(raw.summary),
    diff_preview: str(raw.diff_preview),
    params_digest_hex: str(raw.params_digest_hex),
    policy_generation: num(raw.policy_generation),
    expires_at_ms: numOrNull(raw.expires_at_ms),
    status: snake(raw.status) || "pending",
    decided_by: strOrNull(raw.decided_by),
  };
}

export function m2HomeStatus(v: unknown): M2HomeStatus {
  const o = obj(v);
  const allApprovals = new Map<string, M2PendingApproval>();
  for (const raw of [...list(o.pending_approvals), ...list(o.decided_approvals), ...list(o.approvals)]) {
    const item = m2PendingApproval(raw);
    allApprovals.set(item.approval_id, item);
  }
  const pending_approvals: M2PendingApproval[] = [];
  const decided_approvals: M2PendingApproval[] = [];
  for (const item of allApprovals.values()) {
    if (item.status === "pending") pending_approvals.push(item);
    else decided_approvals.push(item);
  }
  return {
    running: o.running === true,
    workspace: str(o.workspace),
    home_id: str(o.home_id),
    home_epoch: num(o.home_epoch),
    policy_generation: num(o.policy_generation),
    pairing_addr: strOrNull(o.pairing_addr),
    sync_addr: strOrNull(o.sync_addr),
    home_cert_fp: strOrNull(o.home_cert_fp),
    devices: list(o.devices).map(m2Device),
    pending_pairings: list(o.pending_pairings).map(m2PendingPairing),
    pending_approvals,
    decided_approvals,
  };
}

export function m2PairingInvite(v: unknown): M2PairingInvite {
  const o = obj(v);
  const rawPayload = o.qr_payload;
  const qr_payload =
    typeof rawPayload === "string"
      ? rawPayload
      : rawPayload !== undefined && rawPayload !== null
        ? JSON.stringify(rawPayload)
        : "";
  if (!qr_payload) throw new Error("ERR_CONTRACT: wovrad reply is missing qr_payload");
  return {
    invite_id: required(o.invite_id, "invite_id"),
    qr_payload,
    expires_at_ms: requiredCount(o.expires_at_ms, "expires_at_ms"),
    home_cert_fp: strOrNull(o.home_cert_fp),
    pairing_addr: strOrNull(o.pairing_addr),
    sync_addr: strOrNull(o.sync_addr),
  };
}

export function m2PairingApprove(v: unknown): M2PairingApproveResult {
  const o = obj(v);
  return {
    pairing_id: str(o.pairing_id),
    device_id: str(o.device_id),
    roles: m2RoleList(o.roles),
    session_access: decodeSessionAccess(o),
    policy_generation: numOrNull(o.policy_generation),
  };
}

export function m2DeviceRevoke(v: unknown): M2RevokeDeviceResult {
  const o = obj(v);
  return {
    device_id: str(o.device_id),
    revoked: o.revoked !== false,
    policy_generation: numOrNull(o.policy_generation),
  };
}

export function m2SetSessions(v: unknown): M2SetSessionsResult {
  const o = obj(v);
  return {
    device_id: str(o.device_id),
    session_access: decodeSessionAccess(o),
    policy_generation: numOrNull(o.policy_generation),
  };
}

export function m2DecideApproval(v: unknown): M2DecideApprovalResult {
  const o = obj(v);
  return {
    approval_id: str(o.approval_id),
    action_id: str(o.action_id),
    verdict: snake(o.verdict),
    status: snake(o.status) || snake(o.verdict),
    policy_generation: numOrNull(o.policy_generation),
    decided_by: strOrNull(o.decided_by),
  };
}

// ------------------------------------------------------------------ M3 decoders

function m3HomeMode(v: unknown): M3HomeMode {
  const s = snake(v);
  if (s === "active") return "active";
  if (s === "sealed") return "sealed";
  if (s === "stopped") return "stopped";
  // Unknown or missing home mode fails closed to read-only, never silently allowing execution.
  return "restored_read_only";
}

export function m3Runner(raw: Obj): M3RunnerInfo {
  const device_id = required(raw.device_id ?? raw.id, "runner device_id");
  return {
    device_id,
    os: str(raw.os) || "unknown",
    arch: str(raw.arch) || "unknown",
    toolchains: strings(raw.toolchains),
    models: strings(raw.models),
    isolation_level: str(raw.isolation_level) || "unknown",
    free_slots: num(raw.free_slots),
    on_ac_power: raw.on_ac_power === true,
    labels: strings(raw.labels),
    last_heartbeat_ms: numOrNull(raw.last_heartbeat_ms),
    healthy: raw.healthy === true,
    online: raw.online === true,
  };
}

export function m3RunnerList(v: unknown): { runners: M3RunnerInfo[] } {
  const o = obj(v);
  return { runners: list(o.runners).map(m3Runner) };
}

export function m3Task(raw: Obj): M3MultiMachineTask {
  return {
    task_id: required(raw.task_id ?? raw.id, "task_id"),
    session: str(raw.session) || "main",
    rev: num(raw.rev),
    state: snake(raw.state) || "queued",
    engine: snake(raw.engine) || "codex",
    assigned_runner: strOrNull(raw.assigned_runner),
    verifier_runner: strOrNull(raw.verifier_runner),
    routing_reason: str(raw.routing_reason),
    artifact_manifest: raw.artifact_manifest ?? null,
    verification_status: strOrNull(raw.verification_status),
    created_at_ms: num(raw.created_at_ms),
  };
}

export function m3TaskList(v: unknown): { tasks: M3MultiMachineTask[] } {
  const o = obj(v);
  return { tasks: list(o.tasks).map(m3Task) };
}

export function m3TaskSubmit(v: unknown): M3TaskSubmitResult {
  const o = obj(v);
  return {
    task_id: required(o.task_id, "task_id"),
    command_id: str(o.command_id),
    state: snake(o.state) || "queued",
    routing_reason: str(o.routing_reason),
    assigned_runner: strOrNull(o.assigned_runner),
  };
}

export function m3TaskMerge(v: unknown): M3TaskMergeResult {
  const o = obj(v);
  return {
    merged: o.merged === true,
    published_ref: str(o.published_ref ?? o.publish_ref),
    candidate_sha: str(o.candidate_sha),
    status: snake(o.status) || (o.merged === true ? "merged" : "failed"),
  };
}

export function m3BackupInfo(v: unknown): M3BackupInfo {
  const o = obj(v);
  return {
    backup_id: required(o.backup_id ?? o.id, "backup_id"),
    path: required(o.path, "backup path"),
    object_count: num(o.object_count),
    total_bytes: num(o.total_bytes),
    sha256: str(o.sha256),
    created_at_ms: num(o.created_at_ms),
  };
}

export function m3RestoreVerify(v: unknown): M3RestoreVerifyResult {
  const o = obj(v);
  return {
    ok: o.ok === true,
    home_mode: m3HomeMode(o.home_mode),
    verified_objects: num(o.verified_objects),
    missing_objects: num(o.missing_objects),
    tampered_objects: num(o.tampered_objects),
    can_confirm_isolation: o.can_confirm_isolation === true,
  };
}

export function m3ConfirmIsolation(v: unknown): M3ConfirmIsolationResult {
  const o = obj(v);
  return {
    home_mode: m3HomeMode(o.home_mode),
    confirmed: o.confirmed === true,
  };
}

function m3Drill(raw: Obj): M3DrillResult {
  return {
    name: required(raw.name, "drill name"),
    iterations: num(raw.iterations),
    passed: num(raw.passed),
    failed: num(raw.failed),
    sample_trace_ids: strings(raw.sample_trace_ids),
  };
}

export function m3DrillsSummary(v: unknown): M3DrillsSummary {
  const o = obj(v);
  const drills = list(o.drills).map(m3Drill);
  return {
    ok: o.ok === true,
    total_iterations: num(o.total_iterations),
    drills,
  };
}

export function m3FleetStatus(v: unknown): M3FleetStatus {
  const o = obj(v);
  const home_mode = m3HomeMode(o.home_mode);
  const rawScope = snake(o.home_scope);
  const home_scope: M3HomeScope = rawScope === "remote" ? "remote" : "local";
  const backup_supported =
    o.backup_supported === false
      ? false
      : home_scope === "remote"
        ? o.backup_supported === true
        : true;
  const rawEpoch = numOrNull(o.old_home_epoch);
  const old_home_epoch =
    rawEpoch !== null && Number.isSafeInteger(rawEpoch) && rawEpoch >= 1 ? rawEpoch : null;
  return {
    home_mode,
    home_scope,
    backup_supported,
    execute_enabled: home_mode === "active" && o.execute_enabled === true,
    old_home_id: strOrNull(o.old_home_id),
    old_home_epoch,
    runners: list(o.runners).map(m3Runner),
    tasks: list(o.tasks).map(m3Task),
    backups: list(o.backups).map(m3BackupInfo),
    drills_summary:
      typeof o.drills_summary === "object" && o.drills_summary !== null
        ? m3DrillsSummary(o.drills_summary)
        : null,
  };
}

export function m3AdaptersList(v: unknown): { adapters: M3AdapterInfo[] } {
  const o = obj(v);
  return {
    adapters: list(o.adapters).map((a) => {
      const caps = obj(a.capabilities);
      return {
        id: required(a.id, "adapter id"),
        kind: str(a.kind) || str(a.id),
        available: a.available === true,
        capabilities: {
          resume: caps.resume === true,
          cancel: caps.cancel === true,
          steer: caps.steer === true,
          streaming: caps.streaming === true,
        },
      };
    }),
  };
}

// ------------------------------------------------------------------ Daemon update & shutdown decoders

export function daemonUpdatePreflight(v: unknown): DaemonUpdatePreflight {
  const o = obj(v);
  const active_tasks: ActiveTaskRef[] = requiredList(o.active_tasks, "active_tasks").map((t) => {
    const rawKind = snake(t.kind);
    const kind: ActiveTaskRef["kind"] = rawKind === "m3_task" ? "m3_task" : "m1_graph";
    const id = required(t.id, "active_task.id");
    const detail = str(t.detail);
    return {
      kind,
      id,
      title: detail || id,
      state: snake(t.status ?? t.state) || "running",
      detail,
    };
  });
  return {
    can_install: requiredBool(o.can_install, "can_install"),
    active_tasks,
    paused_new_tasks: o.paused_new_tasks === true,
    daemon_instance_id: required(o.daemon_instance_id, "daemon_instance_id"),
    daemon_pid: num(o.daemon_pid),
  };
}

export function daemonShutdown(v: unknown): DaemonShutdownResult {
  const o = obj(v);
  return {
    ok: o.ok === true,
    shutting_down: o.shutting_down === true,
  };
}
