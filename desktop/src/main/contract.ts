import type {
  DiffChunk,
  DiffTarget,
  GraphDetail,
  GraphNodeDetail,
  GraphPage,
  GraphSummary,
  IntegrationDetail,
  M1Overview,
  MemoryDeleteResult,
  MemoryEntry,
  MemoryPage,
  MemoryProposal,
  MemoryResults,
  ProposalStatus,
  TextChunk,
} from "../shared/types";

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

function memory(m: Obj): MemoryEntry {
  return {
    id: required(m.id, "memory id"),
    scope: obj(m.scope) as MemoryEntry["scope"],
    title: str(m.title),
    content: str(m.content),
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

export function createdGraphId(v: unknown): { graph_id: string } {
  const g = obj(v);
  return { graph_id: required(g.graph_id ?? g.id, "graph id") };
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
