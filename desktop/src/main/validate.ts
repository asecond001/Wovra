import type {
  ApprovalBinding,
  CreateTaskInput,
  DemoMode,
  DiffTarget,
  FollowUpInput,
  M2ApprovePairingInput,
  M2CreateTestApprovalInput,
  M2DecideApprovalInput,
  M2DeviceRole,
  M2HomeStartInput,
  M2SessionAccess,
  MemoryScopeInput,
  SendInput,
} from "../shared/types";

/**
 * Renderer input is untrusted. Every IPC argument passes one of these checks; nothing
 * is coerced, so "false" is an error rather than a truthy approval.
 */

export class InvalidArgError extends Error {
  constructor(message: string) {
    super(`ERR_IPC_INVALID_ARG: ${message}`);
    this.name = "InvalidArgError";
  }
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SHA = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const DIGEST = /^[A-Za-z0-9:._-]{8,160}$/;
const ENGINE = /^[a-z][a-z0-9_-]{0,31}$/;
const BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/;

export const MAX_TEXT_BYTES = 1024 * 1024;
/** A stored draft may also carry the text of an unconfirmed send, JSON-escaped. */
export const MAX_DRAFT_BYTES = 3 * 1024 * 1024;
const MAX_COMMAND_BYTES = 4096;

export function bool(v: unknown, name: string): boolean {
  if (typeof v !== "boolean") throw new InvalidArgError(`${name} must be a boolean`);
  return v;
}

export function int(v: unknown, name: string, min: number, max: number): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) {
    throw new InvalidArgError(`${name} must be an integer in ${min}..${max}`);
  }
  return v;
}

export const version = (v: unknown, name: string): number =>
  int(v, name, 0, Number.MAX_SAFE_INTEGER);

export function text(v: unknown, name: string, maxBytes: number, allowEmpty = false): string {
  if (typeof v !== "string") throw new InvalidArgError(`${name} must be a string`);
  if (!allowEmpty && v.trim().length === 0) throw new InvalidArgError(`${name} is empty`);
  if (Buffer.byteLength(v, "utf8") > maxBytes) {
    throw new InvalidArgError(`${name} exceeds ${maxBytes} bytes`);
  }
  return v;
}

function matching(v: unknown, name: string, re: RegExp): string {
  if (typeof v !== "string" || !re.test(v)) throw new InvalidArgError(`${name} is malformed`);
  return v;
}

function hasControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

export const id = (v: unknown, name: string): string => matching(v, name, ID);
export const digest = (v: unknown, name: string): string => matching(v, name, DIGEST);

/** Accepts a plain object holding only the listed keys, so forged extras are refused. */
export function record(
  v: unknown,
  name: string,
  required: readonly string[],
  optional: readonly string[] = []
): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new InvalidArgError(`${name} must be an object`);
  }
  const obj = v as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (!required.includes(k) && !optional.includes(k)) {
      throw new InvalidArgError(`${name} has unexpected field "${k.slice(0, 64)}"`);
    }
  }
  for (const k of required) {
    if (obj[k] === undefined) throw new InvalidArgError(`${name}.${k} is required`);
  }
  return obj;
}

export function sendInput(v: unknown): SendInput {
  const o = record(
    v,
    "send",
    ["commandId", "session", "task", "text", "expectedDraftVersion"],
    ["budgetUnits", "pinnedRunner", "retrySafe"]
  );
  return {
    commandId: id(o.commandId, "commandId"),
    session: id(o.session, "session"),
    task: id(o.task, "task"),
    text: text(o.text, "text", MAX_TEXT_BYTES),
    expectedDraftVersion: version(o.expectedDraftVersion, "expectedDraftVersion"),
    budgetUnits: o.budgetUnits === undefined ? 10 : int(o.budgetUnits, "budgetUnits", 1, 1_000_000),
    pinnedRunner:
      o.pinnedRunner === undefined || o.pinnedRunner === "" ? "" : id(o.pinnedRunner, "pinnedRunner"),
    retrySafe: o.retrySafe === undefined ? true : bool(o.retrySafe, "retrySafe"),
  };
}

export function followUpInput(v: unknown): FollowUpInput {
  const o = record(
    v,
    "followUp",
    ["commandId", "session", "task", "text", "expectedDraftVersion"],
    ["expectedRev"]
  );
  return {
    commandId: id(o.commandId, "commandId"),
    session: id(o.session, "session"),
    task: id(o.task, "task"),
    text: text(o.text, "text", MAX_TEXT_BYTES),
    expectedDraftVersion: version(o.expectedDraftVersion, "expectedDraftVersion"),
    expectedRev:
      o.expectedRev === undefined || o.expectedRev === null
        ? null
        : int(o.expectedRev, "expectedRev", 0, Number.MAX_SAFE_INTEGER),
  };
}

export function memoryScope(v: unknown): MemoryScopeInput {
  const kind = (v as { kind?: unknown } | null)?.kind;
  if (kind === "buddy_private") {
    const o = record(v, "scope", ["kind", "buddy_id"]);
    return { kind, buddy_id: id(o.buddy_id, "scope.buddy_id") };
  }
  if (kind === "user" || kind === "project") {
    record(v, "scope", ["kind"]);
    return { kind };
  }
  throw new InvalidArgError("scope.kind is unknown");
}

export function memoryProposal(v: unknown): {
  scope: MemoryScopeInput;
  title: string;
  content: string;
} {
  const o = record(v, "proposal", ["scope", "title", "content"]);
  return {
    scope: memoryScope(o.scope),
    title: text(o.title, "title", 200),
    content: text(o.content, "content", 8 * 1024),
  };
}

export function memoryQuery(v: unknown): { scope: MemoryScopeInput; keyword?: string } {
  const o = record(v, "query", ["scope"], ["keyword"]);
  return {
    scope: memoryScope(o.scope),
    ...(o.keyword === undefined ? {} : { keyword: text(o.keyword, "keyword", 1024) }),
  };
}

export function demoMode(v: unknown): DemoMode {
  if (v === "semantic_conflict" || v === "clean_merge" || v === "codex_live") return v;
  throw new InvalidArgError("mode is unknown");
}

/** Repo-relative path without traversal, control characters or Git internals. */
export function relativePath(v: unknown, name: string): string {
  const p = text(v, name, 1024);
  const parts = p.replace(/\/+$/, "").split("/");
  if (
    p !== p.trim() ||
    p.startsWith("/") ||
    p.startsWith("~") ||
    p.includes("\\") ||
    hasControlChar(p) ||
    parts.some((s) => s === "" || s === "." || s === ".." || s.toLowerCase() === ".git")
  ) {
    throw new InvalidArgError(`${name} must be a plain path inside the workspace`);
  }
  return p;
}

export function createTask(v: unknown): CreateTaskInput {
  const o = record(
    v,
    "task",
    ["title", "prompt", "allowed_paths", "engine"],
    ["buddy_id", "target_branch", "verify_cmd", "combo_test_cmd"]
  );
  const paths = o.allowed_paths;
  if (!Array.isArray(paths) || paths.length === 0 || paths.length > 64) {
    throw new InvalidArgError("allowed_paths must list 1..64 paths");
  }
  const out: CreateTaskInput = {
    title: text(o.title, "title", 600),
    prompt: text(o.prompt, "prompt", 64 * 1024),
    allowed_paths: paths.map((p, i) => relativePath(p, `allowed_paths[${i}]`)),
    engine: matching(o.engine, "engine", ENGINE),
  };
  if (o.buddy_id !== undefined) out.buddy_id = id(o.buddy_id, "buddy_id");
  if (o.target_branch !== undefined) {
    const b = matching(o.target_branch, "target_branch", BRANCH);
    if (b.includes("..") || b.includes("//") || b.endsWith("/") || b.endsWith(".lock")) {
      throw new InvalidArgError("target_branch is malformed");
    }
    out.target_branch = b;
  }
  // The commands run in wovrad's sandbox. Here they only have to be one readable line, so
  // what the user approved is what is shown.
  for (const key of ["verify_cmd", "combo_test_cmd"] as const) {
    if (o[key] !== undefined) out[key] = singleLine(o[key], key);
  }
  return out;
}

export function diffTarget(v: unknown): DiffTarget {
  const byAttempt = typeof v === "object" && v !== null && "attemptId" in v;
  const o = record(v, "target", ["graphId", byAttempt ? "attemptId" : "candidateId"]);
  const graphId = id(o.graphId, "target.graphId");
  return byAttempt
    ? { graphId, attemptId: id(o.attemptId, "target.attemptId") }
    : { graphId, candidateId: id(o.candidateId, "target.candidateId") };
}

/** Opaque to us; only wovrad reads it. */
export function cursor(v: unknown): string | null {
  if (v === null) return null;
  const c = text(v, "cursor", 1024);
  if (hasControlChar(c)) throw new InvalidArgError("cursor is malformed");
  return c;
}

export function approvalBinding(v: unknown): ApprovalBinding {
  const o = record(v, "approvalBinding", ["candidate_sha", "expected_target_sha", "test_digest"]);
  return {
    candidate_sha: matching(o.candidate_sha, "approvalBinding.candidate_sha", SHA),
    expected_target_sha: matching(o.expected_target_sha, "approvalBinding.expected_target_sha", SHA),
    test_digest: digest(o.test_digest, "approvalBinding.test_digest"),
  };
}

function singleLine(v: unknown, name: string): string {
  const c = text(v, name, MAX_COMMAND_BYTES);
  if (hasControlChar(c)) throw new InvalidArgError(`${name} contains control characters`);
  return c;
}

export const terminalCommand = (v: unknown): string => singleLine(v, "command");

// ------------------------------------------------------------------ M2 validators

export const M2_ROLES: readonly M2DeviceRole[] = [
  "read",
  "submit",
  "approve",
  "execute",
  "manage",
];

const BIND_HOST = /^[A-Za-z0-9.:\[\]_-]{1,255}$/;
const SHORT_CODE = /^[A-Za-z0-9][A-Za-z0-9-]{3,31}$/;
const HEX_DIGEST = /^[0-9a-fA-F]{16,128}$/;
/** Home approval IDs follow `wovra.v1` slash-scoped identifiers such as `ap/1.1`. */
const APPROVAL_ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

export function approvalId(v: unknown, name = "approval_id"): string {
  const s = matching(v, name, APPROVAL_ID);
  if (
    hasControlChar(s) ||
    s.includes("..") ||
    s.includes("//") ||
    s.startsWith("/") ||
    s.endsWith("/")
  ) {
    throw new InvalidArgError(`${name} is malformed`);
  }
  return s;
}

export function m2HomeStart(v: unknown): M2HomeStartInput {
  if (v === undefined) return {};
  const o = record(v, "m2HomeStart", [], ["bind_host", "pairing_port", "sync_port"]);
  const out: M2HomeStartInput = {};
  if (o.bind_host !== undefined) {
    out.bind_host = matching(o.bind_host, "bind_host", BIND_HOST);
  }
  if (o.pairing_port !== undefined) {
    out.pairing_port = int(o.pairing_port, "pairing_port", 0, 65535);
  }
  if (o.sync_port !== undefined) {
    out.sync_port = int(o.sync_port, "sync_port", 0, 65535);
  }
  return out;
}

/** ADR §6.1: one-time pairing invites are capped at 120 seconds (2 minutes). */
export function m2CreateInvite(v: unknown): { ttl_secs?: number } {
  if (v === undefined) return {};
  const o = record(v, "m2CreateInvite", [], ["ttl_secs"]);
  return o.ttl_secs === undefined ? {} : { ttl_secs: int(o.ttl_secs, "ttl_secs", 10, 120) };
}

export function m2Roles(v: unknown, name = "roles"): M2DeviceRole[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > M2_ROLES.length) {
    throw new InvalidArgError(`${name} must list 1..${M2_ROLES.length} roles`);
  }
  const seen = new Set<M2DeviceRole>();
  const out: M2DeviceRole[] = [];
  for (let i = 0; i < v.length; i++) {
    const item = v[i];
    if (typeof item !== "string" || !M2_ROLES.includes(item as M2DeviceRole)) {
      throw new InvalidArgError(`${name}[${i}] is not an allowed role`);
    }
    const role = item as M2DeviceRole;
    if (!seen.has(role)) {
      seen.add(role);
      out.push(role);
    }
  }
  return out;
}

/**
 * Explicit session scope model: `{ mode: "all" }` or `{ mode: "only", sessions: [...] }`.
 * An empty `only.sessions` grants zero sessions (never wildcard), and `"*"` is refused in `only`.
 */
export function m2SessionAccess(v: unknown, name = "session_access"): M2SessionAccess {
  const mode = (v as { mode?: unknown } | null)?.mode;
  if (mode === "all") {
    record(v, name, ["mode"]);
    return { mode: "all" };
  }
  if (mode === "only") {
    const o = record(v, name, ["mode", "sessions"]);
    const raw = o.sessions;
    if (!Array.isArray(raw) || raw.length > 64) {
      throw new InvalidArgError(`${name}.sessions must be an array of at most 64 sessions`);
    }
    const seen = new Set<string>();
    const sessions: string[] = [];
    for (let i = 0; i < raw.length; i++) {
      const sid = id(raw[i], `${name}.sessions[${i}]`);
      if (!seen.has(sid)) {
        seen.add(sid);
        sessions.push(sid);
      }
    }
    return { mode: "only", sessions };
  }
  throw new InvalidArgError(`${name}.mode must be "all" or "only"`);
}

export function m2ApprovePairing(v: unknown): M2ApprovePairingInput {
  const o = record(
    v,
    "m2ApprovePairing",
    ["pairing_id", "short_code", "roles", "session_access"],
    ["device_id"]
  );
  const rawCode = text(o.short_code, "short_code", 32).trim();
  if (!SHORT_CODE.test(rawCode)) {
    throw new InvalidArgError("short_code is malformed");
  }
  return {
    pairing_id: id(o.pairing_id, "pairing_id"),
    short_code: rawCode,
    ...(o.device_id === undefined ? {} : { device_id: id(o.device_id, "device_id") }),
    roles: m2Roles(o.roles, "roles"),
    session_access: m2SessionAccess(o.session_access, "session_access"),
  };
}

export function m2CreateTestApproval(v: unknown): M2CreateTestApprovalInput {
  const o = record(
    v,
    "m2CreateTestApproval",
    ["task_id", "action_id", "title", "summary", "diff_preview"],
    ["ttl_secs"]
  );
  return {
    task_id: id(o.task_id, "task_id"),
    action_id: id(o.action_id, "action_id"),
    title: text(o.title, "title", 200),
    summary: text(o.summary, "summary", 2000),
    diff_preview: text(o.diff_preview, "diff_preview", 64 * 1024, true),
    ...(o.ttl_secs === undefined ? {} : { ttl_secs: int(o.ttl_secs, "ttl_secs", 10, 3600) }),
  };
}

export function m2DecideApproval(v: unknown): M2DecideApprovalInput {
  const o = record(v, "m2DecideApproval", [
    "approval_id",
    "action_id",
    "params_digest_hex",
    "policy_generation",
    "verdict",
  ]);
  if (o.verdict !== "approve" && o.verdict !== "deny") {
    throw new InvalidArgError('verdict must be "approve" or "deny"');
  }
  return {
    approval_id: approvalId(o.approval_id, "approval_id"),
    action_id: id(o.action_id, "action_id"),
    params_digest_hex: matching(o.params_digest_hex, "params_digest_hex", HEX_DIGEST),
    policy_generation: int(o.policy_generation, "policy_generation", 1, Number.MAX_SAFE_INTEGER),
    verdict: o.verdict,
  };
}
