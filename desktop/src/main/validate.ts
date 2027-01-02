import type {
  ApprovalBinding,
  CreateTaskInput,
  DemoMode,
  DiffTarget,
  FollowUpInput,
  InstallUpdateOptions,
  M2ApprovePairingInput,
  M2CreateTestApprovalInput,
  M2DecideApprovalInput,
  M2DeviceRole,
  M2HomeStartInput,
  M2SessionAccess,
  M3Engine,
  M3SignedSealedReceipt,
  M3TaskMergeInput,
  M3TaskSubmitInput,
  MemoryPolicy,
  MemoryScopeInput,
  SendInput,
  V2AddProjectInput,
  V2ApprovalDecision,
  V2AttachmentKind,
  V2CreateSessionInput,
  V2EffortLevel,
  V2GitCheckoutInput,
  V2GitCommitInput,
  V2GitPushInput,
  V2GitWorktreeCreateInput,
  V2GitWorktreeRemoveInput,
  V2GithubChecksInput,
  V2GithubIssueListInput,
  V2GithubIssueStateFilter,
  V2GithubMergeMethod,
  V2GithubPrCheckoutInput,
  V2GithubPrCreateInput,
  V2GithubPrListInput,
  V2GithubPrMergeInput,
  V2GithubPrStateFilter,
  V2HarnessId,
  V2HomeConfigureRelayInput,
  V2HomeMode,
  V2ImportCursor,
  V2ImportPreviewInput,
  V2ImportScanInput,
  V2ImportSelection,
  V2ImportSourceApp,
  V2ImportWish,
  V2OnboardingSetHomeModeInput,
  V2OnboardingSignInCompleteInput,
  V2OnboardingSignInStartInput,
  V2PendingInputAction,
  V2ProviderId,
  V2RemoteHomeTarget,
  V2RoleBindingInput,
  V2SessionStatus,
  V2SetAliasInput,
  V2SubscriptionMode,
  V2SwitchRuntimeInput,
  V2TeamApproveIntegrationInput,
  V2TeamCreateInput,
  V2TeamFeatureInput,
  V2TeamIntegrationDiffInput,
  V2TeamListCursor,
  V2TeamLoopPolicy,
  V2TeamPlanParseInput,
  V2TeamResumeInput,
  V2TeamRunStatus,
  V2TeamTemplateSaveInput,
  V2TeamUserDecisionInput,
  V2TeamUserDecisionKind,
  V2UpdateProjectInput,
  V2UpdateSessionInput,
  V2WorkspaceSensitivity,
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
    const o = record(v, "scope", ["kind"], kind === "project" ? ["project_id"] : []);
    if (kind === "project" && o.project_id !== undefined) {
      return { kind, project_id: id(o.project_id, "scope.project_id") };
    }
    return { kind };
  }
  throw new InvalidArgError("scope.kind is unknown");
}

const MEMORY_SOURCES: readonly unknown[] = [
  "user_direct",
  "lead_proposal",
  "worker_proposal",
  "web_content",
  "repo_file",
] satisfies MemoryPolicy["source"][];

/** Nothing is trimmed, sorted or left out: what passes is written exactly as it is. */
export function memoryPolicy(v: unknown): MemoryPolicy {
  const o = record(v, "policy", ["allowed_models", "source", "confidence"]);
  if (!Array.isArray(o.allowed_models) || o.allowed_models.length > 64) {
    throw new InvalidArgError("policy.allowed_models must be a list of at most 64 models");
  }
  if (!MEMORY_SOURCES.includes(o.source)) throw new InvalidArgError("policy.source is unknown");
  if (typeof o.confidence !== "number" || !(o.confidence >= 0 && o.confidence <= 1)) {
    throw new InvalidArgError("policy.confidence must be a number in 0..1");
  }
  return {
    allowed_models: Array.from(o.allowed_models, (m) => text(m, "policy.allowed_models", 200)),
    source: o.source as MemoryPolicy["source"],
    confidence: o.confidence,
  };
}

export function memoryProposal(v: unknown): {
  scope: MemoryScopeInput;
  title: string;
  content: string;
  policy: MemoryPolicy | null;
} {
  const o = record(v, "proposal", ["scope", "title", "content"], ["policy"]);
  const policy = o.policy === undefined ? null : memoryPolicy(o.policy);
  return {
    scope: memoryScope(o.scope),
    // A memory that is replaced may have no title, and then keeps none.
    title: text(o.title, "title", 200, policy !== null),
    content: text(o.content, "content", 8 * 1024),
    policy,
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

/** The same limit as in wovrad. */
const MAX_TASK_BUDGET_USD = 100;

function budgetUsd(v: unknown): number {
  if (typeof v !== "number" || !(v > 0 && v <= MAX_TASK_BUDGET_USD)) {
    throw new InvalidArgError(`budget_usd must be more than 0 and at most ${MAX_TASK_BUDGET_USD}`);
  }
  return v;
}

export function createTask(v: unknown): CreateTaskInput {
  const o = record(
    v,
    "task",
    ["title", "prompt", "allowed_paths", "engine"],
    [
      "project_id",
      "model",
      "effort",
      "buddy_id",
      "target_branch",
      "verify_cmd",
      "combo_test_cmd",
      "budget_usd",
    ]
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
  if (o.project_id !== undefined) out.project_id = id(o.project_id, "project_id");
  if (o.model !== undefined) out.model = text(o.model, "model", 160);
  if (o.effort !== undefined) out.effort = v2Effort(o.effort);
  if (o.buddy_id !== undefined) out.buddy_id = id(o.buddy_id, "buddy_id");
  if (o.budget_usd !== undefined) out.budget_usd = budgetUsd(o.budget_usd);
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

// ------------------------------------------------------------------ M3 validators

const M3_ENGINES: readonly M3Engine[] = ["codex", "claude", "acp"];
const NEED_TAG = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export function m3TaskMerge(v: unknown): M3TaskMergeInput {
  const o = record(v, "m3TaskMerge", [
    "task_id",
    "candidate_sha",
    "expected_target_sha",
    "bundle_sha256",
  ]);
  return {
    task_id: id(o.task_id, "task_id"),
    candidate_sha: matching(o.candidate_sha, "candidate_sha", SHA),
    expected_target_sha: matching(o.expected_target_sha, "expected_target_sha", SHA),
    bundle_sha256: matching(o.bundle_sha256, "bundle_sha256", SHA256_HEX),
  };
}

export function m3Engine(v: unknown, name = "engine"): M3Engine {
  if (typeof v !== "string" || !M3_ENGINES.includes(v as M3Engine)) {
    throw new InvalidArgError(`${name} must be "codex", "claude", or "acp"`);
  }
  return v as M3Engine;
}

export function m3Needs(v: unknown, name = "needs"): string[] {
  if (!Array.isArray(v) || v.length > 32) {
    throw new InvalidArgError(`${name} must be an array of at most 32 capability tags`);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < v.length; i++) {
    const tag = matching(v[i], `${name}[${i}]`, NEED_TAG);
    if (tag.includes("..")) throw new InvalidArgError(`${name}[${i}] is malformed`);
    if (!seen.has(tag)) {
      seen.add(tag);
      out.push(tag);
    }
  }
  return out;
}

export function m3TaskSubmit(v: unknown): M3TaskSubmitInput {
  const o = record(
    v,
    "m3TaskSubmit",
    ["session", "prompt", "needs", "engine", "budget_units", "retry_safe"],
    ["pinned_runner", "verifier_runner"]
  );
  return {
    session: id(o.session, "session"),
    prompt: text(o.prompt, "prompt", 64 * 1024),
    needs: m3Needs(o.needs, "needs"),
    engine: m3Engine(o.engine, "engine"),
    budget_units: int(o.budget_units, "budget_units", 1, 1_000_000),
    retry_safe: bool(o.retry_safe, "retry_safe"),
    ...(o.pinned_runner === undefined ? {} : { pinned_runner: id(o.pinned_runner, "pinned_runner") }),
    ...(o.verifier_runner === undefined
      ? {}
      : { verifier_runner: id(o.verifier_runner, "verifier_runner") }),
  };
}

/**
 * Validates backup passphrase without ever quoting or echoing its content in error messages.
 */
export function m3Passphrase(v: unknown): string {
  if (typeof v !== "string" || v.length < 8) {
    throw new InvalidArgError("passphrase must be a string of at least 8 characters");
  }
  if (Buffer.byteLength(v, "utf8") > 1024) {
    throw new InvalidArgError("passphrase exceeds 1024 bytes");
  }
  if (v.includes("\0")) {
    throw new InvalidArgError("passphrase contains invalid NUL byte");
  }
  return v;
}

/** Backup file path: non-empty single-line path without control characters or traversal segments. */
export function m3BackupPath(v: unknown, name = "backup_path"): string {
  const p = text(v, name, 1024);
  if (p !== p.trim() || hasControlChar(p)) {
    throw new InvalidArgError(`${name} is malformed`);
  }
  const parts = p.split(/[\\/]+/);
  if (parts.some((seg) => seg === "..")) {
    throw new InvalidArgError(`${name} must not contain traversal segments`);
  }
  return p;
}

function m3SealedReceipt(v: unknown): M3SignedSealedReceipt {
  let raw: unknown = v;
  if (typeof v === "string") {
    const s = text(v, "sealed_receipt", 16 * 1024).trim();
    if (s.includes("\0")) throw new InvalidArgError("sealed_receipt contains invalid NUL byte");
    try {
      raw = JSON.parse(s);
    } catch {
      throw new InvalidArgError("sealed_receipt must be valid JSON");
    }
  }
  const r = record(raw, "sealed_receipt", [
    "workspace",
    "old_home_id",
    "old_home_epoch",
    "sealed_for_home_id",
    "sealed_for_epoch",
    "signature_hex",
  ]);
  return {
    workspace: id(r.workspace, "sealed_receipt.workspace"),
    old_home_id: id(r.old_home_id, "sealed_receipt.old_home_id"),
    old_home_epoch: int(r.old_home_epoch, "sealed_receipt.old_home_epoch", 1, Number.MAX_SAFE_INTEGER),
    sealed_for_home_id: id(r.sealed_for_home_id, "sealed_receipt.sealed_for_home_id"),
    sealed_for_epoch: int(
      r.sealed_for_epoch,
      "sealed_receipt.sealed_for_epoch",
      1,
      Number.MAX_SAFE_INTEGER
    ),
    signature_hex: matching(r.signature_hex, "sealed_receipt.signature_hex", HEX_DIGEST),
  };
}

export function m3ConfirmIsolation(
  oldHomeId: unknown,
  oldHomeEpoch: unknown,
  proof: unknown
): {
  old_home_id: string;
  old_home_epoch: number;
  sealed_receipt?: M3SignedSealedReceipt;
  external_attestation?: string;
} {
  const old_home_id = id(oldHomeId, "old_home_id");
  const old_home_epoch = int(oldHomeEpoch, "old_home_epoch", 1, Number.MAX_SAFE_INTEGER);
  const o = record(proof, "proof", [], ["sealed_receipt", "external_attestation"]);
  const sealed_receipt =
    o.sealed_receipt === undefined ? undefined : m3SealedReceipt(o.sealed_receipt);
  const external_attestation =
    o.external_attestation === undefined
      ? undefined
      : text(o.external_attestation, "external_attestation", 4096).trim();
  if (external_attestation?.includes("\0")) {
    throw new InvalidArgError("isolation proof contains invalid NUL byte");
  }
  if (!sealed_receipt && !external_attestation) {
    throw new InvalidArgError(
      "proof must include non-empty sealed_receipt or external_attestation"
    );
  }
  return {
    old_home_id,
    old_home_epoch,
    ...(sealed_receipt ? { sealed_receipt } : {}),
    ...(external_attestation ? { external_attestation } : {}),
  };
}

export function m3DrillsIterations(v: unknown): number | undefined {
  if (v === undefined) return undefined;
  return int(v, "iterations_per_drill", 1, 500);
}

// ------------------------------------------------------------------ Updater validators

export function updaterInstallOptions(v: unknown): InstallUpdateOptions {
  if (v === undefined) return {};
  const o = record(v, "updaterInstallOptions", [], ["forceWithActiveTasks"]);
  return o.forceWithActiveTasks === undefined
    ? {}
    : { forceWithActiveTasks: bool(o.forceWithActiveTasks, "forceWithActiveTasks") };
}

// ------------------------------------------------------------------ V2 validators

const V2_HARNESSES: readonly V2HarnessId[] = ["antigravity", "codex", "claude", "acp"];
const V2_PROVIDERS: readonly V2ProviderId[] = ["antigravity", "codex", "claude"];
const V2_EFFORTS: readonly V2EffortLevel[] = ["none", "low", "medium", "high", "xhigh", "max"];
const V2_SENSITIVITIES: readonly V2WorkspaceSensitivity[] = ["standard", "high_sensitivity"];
const V2_SUB_MODES: readonly V2SubscriptionMode[] = ["smooth_attended", "strict_per_task"];
const V2_STATUSES: readonly V2SessionStatus[] = ["idle", "running", "waiting_approval", "error"];
const V2_ALIAS = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function v2Harness(v: unknown, name = "harness"): V2HarnessId {
  if (typeof v !== "string" || !(V2_HARNESSES as readonly string[]).includes(v)) {
    throw new InvalidArgError(`${name} must be one of ${V2_HARNESSES.join(", ")}`);
  }
  return v as V2HarnessId;
}

export function v2Provider(v: unknown, name = "provider"): V2ProviderId {
  if (typeof v !== "string" || !(V2_PROVIDERS as readonly string[]).includes(v)) {
    throw new InvalidArgError(`${name} must be one of ${V2_PROVIDERS.join(", ")}`);
  }
  return v as V2ProviderId;
}

export function v2Effort(v: unknown, name = "effort"): V2EffortLevel {
  if (typeof v !== "string" || !(V2_EFFORTS as readonly string[]).includes(v)) {
    throw new InvalidArgError(`${name} must be one of ${V2_EFFORTS.join(", ")}`);
  }
  return v as V2EffortLevel;
}

function v2Sensitivity(v: unknown, name = "sensitivity"): V2WorkspaceSensitivity {
  if (typeof v !== "string" || !(V2_SENSITIVITIES as readonly string[]).includes(v)) {
    throw new InvalidArgError(`${name} must be standard or high_sensitivity`);
  }
  return v as V2WorkspaceSensitivity;
}

function v2SubMode(v: unknown, name = "subscription_mode"): V2SubscriptionMode {
  if (typeof v !== "string" || !(V2_SUB_MODES as readonly string[]).includes(v)) {
    throw new InvalidArgError(`${name} must be smooth_attended or strict_per_task`);
  }
  return v as V2SubscriptionMode;
}

function v2Status(v: unknown, name = "status"): V2SessionStatus {
  if (typeof v !== "string" || !(V2_STATUSES as readonly string[]).includes(v)) {
    throw new InvalidArgError(`${name} is not a valid session status`);
  }
  return v as V2SessionStatus;
}

function v2DirPath(v: unknown, name = "repo_path"): string {
  // Reject empty/whitespace-only via `text()`, but preserve real trailing spaces in POSIX paths.
  const p = text(v, name, 2048);
  if (p.includes("\0") || hasControlChar(p)) {
    throw new InvalidArgError(`${name} contains invalid control characters`);
  }
  return p;
}

export function v2AddProject(v: unknown): V2AddProjectInput {
  const o = record(
    v,
    "project",
    ["repo_path"],
    [
      "name",
      "sensitivity",
      "subscription_mode",
      "default_harness",
      "default_model",
      "default_effort",
    ]
  );
  const out: V2AddProjectInput = { repo_path: v2DirPath(o.repo_path, "repo_path") };
  if (o.name !== undefined) out.name = text(o.name, "name", 200);
  if (o.sensitivity !== undefined) out.sensitivity = v2Sensitivity(o.sensitivity);
  if (o.subscription_mode !== undefined) out.subscription_mode = v2SubMode(o.subscription_mode);
  if (o.default_harness !== undefined) out.default_harness = v2Harness(o.default_harness);
  if (o.default_model !== undefined) out.default_model = text(o.default_model, "default_model", 160);
  if (o.default_effort !== undefined) out.default_effort = v2Effort(o.default_effort);
  return out;
}

export function v2UpdateProject(v: unknown): V2UpdateProjectInput {
  const o = record(
    v,
    "projectUpdate",
    ["project_id"],
    [
      "name",
      "sensitivity",
      "subscription_mode",
      "default_harness",
      "default_model",
      "default_effort",
      "sort_order",
      "collapsed",
      "archived",
      "expected_version",
    ]
  );
  const out: V2UpdateProjectInput = { project_id: id(o.project_id, "project_id") };
  if (o.name !== undefined) out.name = text(o.name, "name", 200);
  if (o.sensitivity !== undefined) out.sensitivity = v2Sensitivity(o.sensitivity);
  if (o.subscription_mode !== undefined) out.subscription_mode = v2SubMode(o.subscription_mode);
  if (o.default_harness !== undefined) out.default_harness = v2Harness(o.default_harness);
  if (o.default_model !== undefined) {
    out.default_model = o.default_model === null ? null : text(o.default_model, "default_model", 160);
  }
  if (o.default_effort !== undefined) {
    out.default_effort = o.default_effort === null ? null : v2Effort(o.default_effort);
  }
  if (o.sort_order !== undefined) out.sort_order = int(o.sort_order, "sort_order", -100_000, 100_000);
  if (o.collapsed !== undefined) out.collapsed = bool(o.collapsed, "collapsed");
  if (o.expected_version !== undefined) {
    out.expected_version = version(o.expected_version, "expected_version");
  }
  if (o.archived !== undefined) out.archived = bool(o.archived, "archived");
  return out;
}

export function v2CreateSession(v: unknown): V2CreateSessionInput {
  const o = record(
    v,
    "session",
    ["project_id"],
    ["session_id", "title", "harness", "model", "effort", "branch_name"]
  );
  const out: V2CreateSessionInput = { project_id: id(o.project_id, "project_id") };
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  if (o.title !== undefined) out.title = text(o.title, "title", 240);
  if (o.harness !== undefined) out.harness = v2Harness(o.harness);
  if (o.model !== undefined) out.model = text(o.model, "model", 160);
  if (o.effort !== undefined) out.effort = v2Effort(o.effort);
  if (o.branch_name !== undefined) out.branch_name = matching(o.branch_name, "branch_name", BRANCH);
  return out;
}

export function v2UpdateSession(v: unknown): V2UpdateSessionInput {
  const o = record(
    v,
    "sessionUpdate",
    ["session_id"],
    ["title", "status", "branch_name", "worktree_path", "archived", "touch_turn", "expected_version"]
  );
  const out: V2UpdateSessionInput = { session_id: id(o.session_id, "session_id") };
  if (o.title !== undefined) out.title = text(o.title, "title", 240);
  if (o.status !== undefined) out.status = v2Status(o.status);
  if (o.branch_name !== undefined) {
    out.branch_name = o.branch_name === null ? null : matching(o.branch_name, "branch_name", BRANCH);
  }
  if (o.archived !== undefined) out.archived = bool(o.archived, "archived");
  if (o.touch_turn !== undefined) out.touch_turn = bool(o.touch_turn, "touch_turn");
  if (o.worktree_path !== undefined) {
    out.worktree_path = o.worktree_path === null ? null : v2DirPath(o.worktree_path, "worktree_path");
  }
  if (o.expected_version !== undefined) {
    out.expected_version = version(o.expected_version, "expected_version");
  }
  return out;
}

export function v2SwitchRuntime(v: unknown): V2SwitchRuntimeInput {
  const o = record(
    v,
    "switchRuntime",
    ["session_id"],
    ["alias", "harness", "model", "effort"]
  );
  const out: V2SwitchRuntimeInput = { session_id: id(o.session_id, "session_id") };
  if (o.alias !== undefined) out.alias = text(o.alias, "alias", 160);
  if (o.harness !== undefined) out.harness = v2Harness(o.harness);
  if (o.model !== undefined) out.model = text(o.model, "model", 160);
  if (o.effort !== undefined) out.effort = v2Effort(o.effort);
  return out;
}

export function v2ApprovalDecision(v: unknown): V2ApprovalDecision {
  const o = record(v, "decision", [
    "approval_id",
    "approve",
    "policy_version",
    "model",
    "budget_usd",
  ]);
  return {
    approval_id: id(o.approval_id, "approval_id"),
    approve: bool(o.approve, "approve"),
    policy_version: int(o.policy_version, "policy_version", 0, Number.MAX_SAFE_INTEGER),
    model: text(o.model, "model", 160),
    budget_usd: budgetUsd(o.budget_usd),
  };
}

export function v2SetAlias(v: unknown): V2SetAliasInput {
  const o = record(v, "alias", ["alias", "harness", "model_id"], ["effort", "description"]);
  const out: V2SetAliasInput = {
    alias: matching(o.alias, "alias", V2_ALIAS),
    harness: v2Harness(o.harness),
    model_id: text(o.model_id, "model_id", 160),
  };
  if (o.effort !== undefined) out.effort = v2Effort(o.effort);
  if (o.description !== undefined) out.description = text(o.description, "description", 300, true);
  return out;
}

export function v2AliasName(v: unknown, name = "alias"): string {
  return matching(v, name, V2_ALIAS);
}

export function v2PtySpawn(v: unknown): { project_id?: string; cols?: number; rows?: number } {
  const o = record(v ?? {}, "ptySpawn", [], ["project_id", "cols", "rows"]);
  return {
    ...(o.project_id === undefined ? {} : { project_id: id(o.project_id, "project_id") }),
    ...(o.cols === undefined ? {} : { cols: int(o.cols, "cols", 20, 400) }),
    ...(o.rows === undefined ? {} : { rows: int(o.rows, "rows", 5, 200) }),
  };
}

// ------------------------------------------------------------------ History import (Phase 5)

const V2_IMPORT_SOURCES: readonly V2ImportSourceApp[] = ["claude_code", "codex", "lody", "cindy"];
const IMPORT_KEY = /^[0-9a-f]{64}$/;
const IMPORT_SNAPSHOT = /^([0-9a-f]{32}|empty)$/;
const MAX_IMPORT_KEYS = 1000;

function v2ImportSource(v: unknown, name: string): V2ImportSourceApp {
  if (typeof v !== "string" || !(V2_IMPORT_SOURCES as readonly string[]).includes(v)) {
    throw new InvalidArgError(`${name} must be one of ${V2_IMPORT_SOURCES.join(", ")}`);
  }
  return v as V2ImportSourceApp;
}

export function v2ImportPathKind(v: unknown): "directory" | "file" {
  if (v !== "directory" && v !== "file") throw new InvalidArgError("kind must be directory or file");
  return v;
}

function v2AbsolutePath(v: unknown, name: string): string {
  const p = text(v, name, 4096);
  if (hasControlChar(p) || !(/^(\/|~\/)/.test(p) || /^([A-Za-z]:[\\/]|\\\\)/.test(p))) {
    throw new InvalidArgError(`${name} must be an absolute path`);
  }
  return p;
}

/** `offset` counts in the list `snapshot` names, so one is worth nothing without the other. */
function v2ImportPage(o: Record<string, unknown>): { offset?: number; snapshot?: string } {
  const offset = o.offset === undefined ? 0 : int(o.offset, "offset", 0, Number.MAX_SAFE_INTEGER);
  if (offset > 0 && o.snapshot === undefined) {
    throw new InvalidArgError("offset needs the snapshot of the answer it is from");
  }
  return {
    ...(offset === 0 ? {} : { offset }),
    ...(o.snapshot === undefined
      ? {}
      : { snapshot: matching(o.snapshot, "snapshot", IMPORT_SNAPSHOT) }),
  };
}

export function v2ImportScan(v: unknown): V2ImportScanInput {
  const o = record(v ?? {}, "importScan", [], ["sources", "offset", "snapshot"]);
  const out: V2ImportScanInput = v2ImportPage(o);
  if (o.sources !== undefined) {
    if (!Array.isArray(o.sources) || o.sources.length === 0 || o.sources.length > 8) {
      throw new InvalidArgError("sources must list 1..8 sources");
    }
    out.sources = o.sources.map((s: unknown, i) => {
      const e = record(s, `sources[${i}]`, ["source"], ["path"]);
      return {
        source: v2ImportSource(e.source, `sources[${i}].source`),
        ...(e.path === undefined ? {} : { path: v2AbsolutePath(e.path, `sources[${i}].path`) }),
      };
    });
  }
  return out;
}

const IMPORT_WISH = ["project_dir", "project_id", "keep_project"] as const;

function v2ImportWish(o: Record<string, unknown>): V2ImportWish {
  if (o.project_dir !== undefined && o.project_id !== undefined) {
    throw new InvalidArgError("project_dir and project_id cannot both be given");
  }
  return {
    ...(o.project_dir === undefined ? {} : { project_dir: v2AbsolutePath(o.project_dir, "project_dir") }),
    ...(o.project_id === undefined ? {} : { project_id: id(o.project_id, "project_id") }),
    ...(o.keep_project === undefined ? {} : { keep_project: bool(o.keep_project, "keep_project") }),
  };
}

function v2ImportKeys(v: unknown): string[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > MAX_IMPORT_KEYS) {
    throw new InvalidArgError(`idempotency_keys must list 1..${MAX_IMPORT_KEYS} keys`);
  }
  return v.map((k: unknown, i) => matching(k, `idempotency_keys[${i}]`, IMPORT_KEY));
}

export function v2ImportPreview(v: unknown): V2ImportPreviewInput {
  const o = record(
    v,
    "importPreview",
    ["source"],
    [
      "path",
      "external_id",
      "project_path",
      "idempotency_keys",
      "limit",
      "offset",
      "snapshot",
      "sample_turns",
      "turn_offset",
      ...IMPORT_WISH,
    ]
  );
  const out: V2ImportPreviewInput = {
    source: v2ImportSource(o.source, "source"),
    ...v2ImportWish(o),
    ...v2ImportPage(o),
  };
  if (o.path !== undefined) out.path = v2AbsolutePath(o.path, "path");
  if (o.external_id !== undefined) out.external_id = text(o.external_id, "external_id", 1024);
  if (o.project_path !== undefined) out.project_path = text(o.project_path, "project_path", 4096);
  if (o.idempotency_keys !== undefined) out.idempotency_keys = v2ImportKeys(o.idempotency_keys);
  if (o.limit !== undefined) out.limit = int(o.limit, "limit", 1, 20);
  if (o.sample_turns !== undefined) out.sample_turns = int(o.sample_turns, "sample_turns", 1, 10);
  if (o.turn_offset !== undefined) {
    out.turn_offset = int(o.turn_offset, "turn_offset", 0, Number.MAX_SAFE_INTEGER);
  }
  return out;
}

/**
 * Only sessions named one by one can be imported, each as the preview has shown it: without its
 * binding nobody knows what was agreed to.
 */
export function v2ImportSelections(v: unknown): V2ImportSelection[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > 200) {
    throw new InvalidArgError("selections must list 1..200 selections");
  }
  return v.map((s: unknown, i) => {
    const name = `selections[${i}]`;
    const o = record(s, name, ["source", "idempotency_keys", "bindings"], ["path", ...IMPORT_WISH]);
    const keys = v2ImportKeys(o.idempotency_keys);
    const given = record(o.bindings, `${name}.bindings`, keys);
    return {
      source: v2ImportSource(o.source, `${name}.source`),
      idempotency_keys: keys,
      bindings: Object.fromEntries(
        keys.map((k) => [k, matching(given[k], `${name}.bindings`, IMPORT_KEY)])
      ),
      ...(o.path === undefined ? {} : { path: v2AbsolutePath(o.path, `${name}.path`) }),
      ...v2ImportWish(o),
    };
  });
}

/** All of `previous_cursor`, never a part of it: pages of two revisions do not go together. */
export function v2ImportCursor(v: unknown): V2ImportCursor {
  const o = record(v, "cursor", ["before_ordinal", "before_block", "import_revision"]);
  return {
    before_ordinal: version(o.before_ordinal, "before_ordinal"),
    before_block: version(o.before_block, "before_block"),
    import_revision: version(o.import_revision, "import_revision"),
  };
}

export function v2SessionIds(v: unknown): string[] {
  if (!Array.isArray(v) || v.length > 500) throw new InvalidArgError("sessionIds must list 0..500 IDs");
  return v.map((s: unknown, i) => id(s, `sessionIds[${i}]`));
}

/** One page of a list. It always gets further than `after`, so that reading it comes to an end. */
export function v2ListPage(
  v: unknown,
  list: "projects" | "sessions",
  after: string | undefined
): { items: unknown[]; after: string | undefined } {
  const o = (v ?? {}) as Record<string, unknown>;
  const [items, next] = [o[list], o.next_after ?? undefined];
  const goesOn = typeof next === "string" && (after === undefined || next !== after);
  if (!Array.isArray(items) || (next !== undefined && (!goesOn || items.length === 0))) {
    throw new Error(`ERR_INVALID_RESPONSE: wovrad sent no page of ${list}`);
  }
  return { items, after: next as string | undefined };
}

// ------------------------------------------------------------------ Phase 4: Onboarding & Home Relay

const V2_HOME_MODES: readonly V2HomeMode[] = [
  "local_embedded_home",
  "remote_self_hosted_home",
  "cloud_managed_home",
];
const HEX_64 = /^[0-9a-fA-F]{64}$/;
const MAX_CA_PEM_BYTES = 64 * 1024;

function v2HomeMode(v: unknown, name = "home_mode"): V2HomeMode {
  if (typeof v !== "string" || !(V2_HOME_MODES as readonly string[]).includes(v)) {
    throw new InvalidArgError(
      `${name} must be local_embedded_home, remote_self_hosted_home or cloud_managed_home`
    );
  }
  return v as V2HomeMode;
}

function v2AccountService(
  v: unknown
): { kind: "http"; url: string; allow_insecure_loopback?: boolean } | { kind: "local_directory" } {
  const o = record(v, "service", ["kind"], ["url", "allow_insecure_loopback"]);
  if (o.kind === "local_directory") {
    if (o.url !== undefined || o.allow_insecure_loopback !== undefined) {
      throw new InvalidArgError("local_directory service does not accept url or allow_insecure_loopback");
    }
    return { kind: "local_directory" };
  }
  if (o.kind === "http") {
    const out: { kind: "http"; url: string; allow_insecure_loopback?: boolean } = {
      kind: "http",
      url: text(o.url, "service.url", 2048),
    };
    if (o.allow_insecure_loopback !== undefined) {
      out.allow_insecure_loopback = bool(o.allow_insecure_loopback, "service.allow_insecure_loopback");
    }
    return out;
  }
  throw new InvalidArgError("service.kind must be http or local_directory");
}

export function v2OnboardingStatusArgs(v: unknown): { include_probes?: boolean } {
  if (v === undefined) return {};
  const o = record(v, "onboardingStatus", [], ["include_probes"]);
  const out: { include_probes?: boolean } = {};
  if (o.include_probes !== undefined) out.include_probes = bool(o.include_probes, "include_probes");
  return out;
}

export function v2OnboardingSignInStart(v: unknown): V2OnboardingSignInStartInput {
  const o = record(v, "signInStart", ["method"], ["email", "provider", "service"]);
  if (o.method !== "email" && o.method !== "oauth") {
    throw new InvalidArgError("method must be email or oauth");
  }
  const out: V2OnboardingSignInStartInput = { method: o.method };
  if (o.email !== undefined) out.email = text(o.email, "email", 320);
  if (o.provider !== undefined) out.provider = text(o.provider, "provider", 64);
  if (o.service !== undefined) out.service = v2AccountService(o.service);
  return out;
}

export function v2OnboardingSignInComplete(v: unknown): V2OnboardingSignInCompleteInput {
  const o = record(v, "signInComplete", [], ["attempt_id", "callback_url", "code"]);
  const out: V2OnboardingSignInCompleteInput = {};
  if (o.attempt_id !== undefined) out.attempt_id = id(o.attempt_id, "attempt_id");
  if (o.callback_url !== undefined) out.callback_url = text(o.callback_url, "callback_url", 4096);
  if (o.code !== undefined) out.code = text(o.code, "code", 64);
  if (out.attempt_id === undefined && out.callback_url === undefined && out.code === undefined) {
    throw new InvalidArgError("signInComplete requires attempt_id/code or callback_url");
  }
  return out;
}

export function v2OnboardingSkipLocal(v: unknown): { continue_setup?: boolean } {
  if (v === undefined) return {};
  const o = record(v, "skipLocal", [], ["continue_setup"]);
  const out: { continue_setup?: boolean } = {};
  if (o.continue_setup !== undefined) out.continue_setup = bool(o.continue_setup, "continue_setup");
  return out;
}

function v2RemoteHomeTarget(v: unknown): V2RemoteHomeTarget {
  const o = record(
    v,
    "remote",
    ["device_id", "home_cert_fp"],
    ["display_name", "lan_addr", "relay_url", "relay_ca_pem", "allow_insecure_loopback"]
  );
  const out: V2RemoteHomeTarget = {
    device_id: id(o.device_id, "remote.device_id"),
    home_cert_fp: matching(
      typeof o.home_cert_fp === "string" ? o.home_cert_fp.trim() : o.home_cert_fp,
      "remote.home_cert_fp",
      HEX_64
    ).toLowerCase(),
  };
  if (o.display_name !== undefined && o.display_name !== null) {
    out.display_name = text(o.display_name, "remote.display_name", 160);
  }
  if (o.lan_addr !== undefined && o.lan_addr !== null) {
    out.lan_addr = text(o.lan_addr, "remote.lan_addr", 256);
  }
  if (o.relay_url !== undefined && o.relay_url !== null) {
    out.relay_url = text(o.relay_url, "remote.relay_url", 2048);
  }
  if (o.relay_ca_pem !== undefined && o.relay_ca_pem !== null) {
    out.relay_ca_pem = text(o.relay_ca_pem, "remote.relay_ca_pem", MAX_CA_PEM_BYTES);
  }
  if (o.allow_insecure_loopback !== undefined) {
    out.allow_insecure_loopback = bool(o.allow_insecure_loopback, "remote.allow_insecure_loopback");
  }
  return out;
}

export function v2OnboardingSetHomeMode(v: unknown): V2OnboardingSetHomeModeInput {
  const o = record(
    v,
    "setHomeMode",
    ["home_mode"],
    ["lan_access", "relay", "remote", "accept_trust_boundary"]
  );
  const out: V2OnboardingSetHomeModeInput = { home_mode: v2HomeMode(o.home_mode) };
  if (o.lan_access !== undefined) out.lan_access = bool(o.lan_access, "lan_access");
  if (o.relay !== undefined) out.relay = v2HomeConfigureRelay(o.relay);
  if (o.remote !== undefined) out.remote = v2RemoteHomeTarget(o.remote);
  if (o.accept_trust_boundary !== undefined) {
    out.accept_trust_boundary = bool(o.accept_trust_boundary, "accept_trust_boundary");
  }
  return out;
}

export function v2HomeConfigureRelay(v: unknown): V2HomeConfigureRelayInput {
  const o = record(
    v,
    "configureRelay",
    [],
    ["relay_url", "relay_ca_pem", "allow_insecure_loopback", "enabled", "start_home"]
  );
  const out: V2HomeConfigureRelayInput = {};
  if (o.relay_url !== undefined) {
    out.relay_url = o.relay_url === null ? null : text(o.relay_url, "relay_url", 2048);
  }
  if (o.relay_ca_pem !== undefined) {
    out.relay_ca_pem =
      o.relay_ca_pem === null ? null : text(o.relay_ca_pem, "relay_ca_pem", MAX_CA_PEM_BYTES);
  }
  if (o.allow_insecure_loopback !== undefined) {
    out.allow_insecure_loopback = bool(o.allow_insecure_loopback, "allow_insecure_loopback");
  }
  if (o.enabled !== undefined) out.enabled = bool(o.enabled, "enabled");
  if (o.start_home !== undefined) out.start_home = bool(o.start_home, "start_home");
  return out;
}

export function v2HomePairingPayloadArgs(v: unknown): { ttl_secs?: number; start_home?: boolean } {
  if (v === undefined) return {};
  const o = record(v, "pairingPayload", [], ["ttl_secs", "start_home"]);
  const out: { ttl_secs?: number; start_home?: boolean } = {};
  if (o.ttl_secs !== undefined) out.ttl_secs = int(o.ttl_secs, "ttl_secs", 10, 120);
  if (o.start_home !== undefined) out.start_home = bool(o.start_home, "start_home");
  return out;
}

export function v2HomeDevicesArgs(v: unknown): {
  offset?: number;
  reconfirmation_offset?: number;
} {
  if (v === undefined) return {};
  const o = record(v, "homeDevices", [], ["offset", "reconfirmation_offset"]);
  const out: { offset?: number; reconfirmation_offset?: number } = {};
  if (o.offset !== undefined) out.offset = int(o.offset, "offset", 0, 100_000);
  if (o.reconfirmation_offset !== undefined) {
    out.reconfirmation_offset = int(o.reconfirmation_offset, "reconfirmation_offset", 0, 100_000);
  }
  return out;
}

export function v2HomeRevokeDeviceOptions(v: unknown): {
  expected_login_epoch?: string | null;
  expected_device_key?: string | null;
  target_source?: "home" | "account" | "both";
} {
  if (v === undefined || v === null) return {};
  const o = record(
    v,
    "revokeDeviceOptions",
    [],
    ["expected_login_epoch", "expected_device_key", "target_source"]
  );
  const out: {
    expected_login_epoch?: string | null;
    expected_device_key?: string | null;
    target_source?: "home" | "account" | "both";
  } = {};
  if (o.expected_login_epoch !== undefined) {
    out.expected_login_epoch =
      o.expected_login_epoch === null ? null : id(o.expected_login_epoch, "expected_login_epoch");
  }
  if (o.expected_device_key !== undefined) {
    if (o.expected_device_key === null) {
      out.expected_device_key = null;
    } else {
      const trimmed = text(o.expected_device_key, "expected_device_key", 128).trim();
      if (!trimmed) {
        throw new Error("expected_device_key must not be empty");
      }
      out.expected_device_key = trimmed;
    }
  }
  if (o.target_source !== undefined) {
    if (o.target_source !== "home" && o.target_source !== "account" && o.target_source !== "both") {
      throw new Error("target_source must be 'home', 'account', or 'both'");
    }
    if (out.expected_device_key === null && o.target_source === "both") {
      throw new Error("keyless device revocation cannot use target_source 'both'");
    }
    out.target_source = o.target_source;
  }
  return out;
}

export function v2AuthorizeAttemptId(v: unknown): string {
  return id(v, "attemptId");
}

// ------------------------------------------------------------------ Phase 6: Multi-Agent Teams

const V2_TEAM_LOOP_POLICIES: readonly V2TeamLoopPolicy[] = [
  "per_feature_review",
  "compete_and_select",
  "parallel_and_verify",
];

const V2_TEAM_DECISIONS: readonly V2TeamUserDecisionKind[] = [
  "continue_one_round",
  "finish_orchestration",
  "accept_candidate",
  "select_candidate",
  "reconcile_publish",
  "cancel",
];

const V2_PENDING_INPUT_ACTIONS: readonly V2PendingInputAction[] = ["migrate", "discard"];

const GIT_SHA = /^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$/;

function v2TeamLoopPolicy(v: unknown, name = "loop_policy"): V2TeamLoopPolicy {
  if (typeof v !== "string" || !(V2_TEAM_LOOP_POLICIES as readonly string[]).includes(v)) {
    throw new InvalidArgError(
      `${name} must be per_feature_review, compete_and_select or parallel_and_verify`
    );
  }
  return v as V2TeamLoopPolicy;
}

function v2TeamRoleBinding(v: unknown, roleName: string): V2RoleBindingInput {
  const o = record(v, `role_bindings.${roleName}`, [], ["alias", "harness", "model", "effort"]);
  const out: V2RoleBindingInput = {};
  if (o.alias !== undefined) out.alias = text(o.alias, `${roleName}.alias`, 64);
  if (o.harness !== undefined) out.harness = text(o.harness, `${roleName}.harness`, 64);
  if (o.model !== undefined) out.model = text(o.model, `${roleName}.model`, 160);
  if (o.effort !== undefined) out.effort = text(o.effort, `${roleName}.effort`, 32);
  if (!out.alias && !out.model && !out.harness) {
    throw new InvalidArgError(`role_bindings.${roleName} requires alias or harness/model`);
  }
  return out;
}

function v2TeamRoleBindingsMap(v: unknown): Record<string, V2RoleBindingInput> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new InvalidArgError("role_bindings must be an object");
  }
  const entries = Object.entries(v as Record<string, unknown>);
  if (entries.length > 16) {
    throw new InvalidArgError("role_bindings accepts at most 16 roles");
  }
  const out: Record<string, V2RoleBindingInput> = {};
  for (const [rawRole, rawSpec] of entries) {
    const role = id(rawRole, "role");
    out[role] = v2TeamRoleBinding(rawSpec, role);
  }
  return out;
}

function v2TeamFeatureInput(v: unknown, idx: number): V2TeamFeatureInput {
  const o = record(v, `features[${idx}]`, ["title"], ["feature_id", "description", "role"]);
  const out: V2TeamFeatureInput = {
    title: text(o.title, `features[${idx}].title`, 200),
  };
  if (o.feature_id !== undefined) out.feature_id = id(o.feature_id, `features[${idx}].feature_id`);
  if (o.description !== undefined) {
    out.description = text(o.description, `features[${idx}].description`, 4000);
  }
  if (o.role !== undefined) out.role = id(o.role, `features[${idx}].role`);
  return out;
}

export function v2TeamTemplatesListArgs(projectId: unknown): { project_id?: string } {
  if (projectId === undefined || projectId === null) return {};
  return { project_id: id(projectId, "projectId") };
}

export function v2TeamTemplateSave(v: unknown): V2TeamTemplateSaveInput {
  const o = record(
    v,
    "teamTemplateSave",
    ["project_id", "name", "role_bindings"],
    ["template_id", "description", "loop_policy", "max_review_rounds"]
  );
  const out: V2TeamTemplateSaveInput = {
    project_id: id(o.project_id, "project_id"),
    name: text(o.name, "name", 120),
    role_bindings: v2TeamRoleBindingsMap(o.role_bindings),
  };
  if (Object.keys(out.role_bindings).length === 0) {
    throw new InvalidArgError("role_bindings must not be empty");
  }
  if (o.template_id !== undefined) out.template_id = id(o.template_id, "template_id");
  if (o.description !== undefined) out.description = text(o.description, "description", 1000, true);
  if (o.loop_policy !== undefined) out.loop_policy = v2TeamLoopPolicy(o.loop_policy);
  if (o.max_review_rounds !== undefined) {
    out.max_review_rounds = int(o.max_review_rounds, "max_review_rounds", 1, 5);
  }
  return out;
}

export function v2TeamPlanParse(v: unknown): V2TeamPlanParseInput {
  const o = record(
    v,
    "teamPlanParse",
    ["project_id", "goal"],
    [
      "template_id",
      "loop_policy",
      "combo_test_cmd",
      "role_bindings",
      "features",
      "max_review_rounds",
      "budget_cap_usd",
      "target_branch",
    ]
  );
  const out: V2TeamPlanParseInput = {
    project_id: id(o.project_id, "project_id"),
    goal: text(o.goal, "goal", 8000),
  };
  if (o.template_id !== undefined) out.template_id = id(o.template_id, "template_id");
  if (o.loop_policy !== undefined) out.loop_policy = v2TeamLoopPolicy(o.loop_policy);
  if (o.combo_test_cmd !== undefined) {
    out.combo_test_cmd = text(o.combo_test_cmd, "combo_test_cmd", 1024);
  }
  if (o.role_bindings !== undefined) out.role_bindings = v2TeamRoleBindingsMap(o.role_bindings);
  if (o.features !== undefined) {
    if (!Array.isArray(o.features) || o.features.length > 32) {
      throw new InvalidArgError("features must be an array of at most 32 items");
    }
    out.features = o.features.map((f, i) => v2TeamFeatureInput(f, i));
  }
  if (o.max_review_rounds !== undefined) {
    out.max_review_rounds = int(o.max_review_rounds, "max_review_rounds", 1, 5);
  }
  if (o.budget_cap_usd !== undefined) {
    if (typeof o.budget_cap_usd !== "number" || !Number.isFinite(o.budget_cap_usd) || o.budget_cap_usd <= 0 || o.budget_cap_usd > 200) {
      throw new InvalidArgError("budget_cap_usd must be a finite number in (0, 200]");
    }
    out.budget_cap_usd = o.budget_cap_usd;
  }
  if (o.target_branch !== undefined) {
    out.target_branch = text(o.target_branch, "target_branch", 256);
  }
  return out;
}

export function v2TeamCreate(v: unknown): V2TeamCreateInput {
  const o = record(
    v,
    "teamCreate",
    ["project_id", "goal"],
    [
      "session_id",
      "template_id",
      "loop_policy",
      "combo_test_cmd",
      "role_bindings",
      "features",
      "max_review_rounds",
      "budget_cap_usd",
      "target_branch",
    ]
  );
  const { session_id, ...rest } = o;
  const parsed = v2TeamPlanParse(rest);
  const out: V2TeamCreateInput = { ...parsed };
  if (session_id !== undefined) out.session_id = id(session_id, "session_id");
  return out;
}

const V2_TEAM_RUN_STATUSES = [
  "planning",
  "awaiting_auth",
  "awaiting_approval",
  "running",
  "stopping",
  "awaiting_user",
  "awaiting_integration",
  "completed",
  "paused",
  "failed",
  "cancelled",
] as const;

export function v2TeamListArgs(v: unknown): {
  project_id?: string;
  session_id?: string;
  statuses?: V2TeamRunStatus[];
  offset?: number;
  cursor?: V2TeamListCursor;
  limit?: number;
} {
  if (v === undefined || v === null) return {};
  const o = record(
    v,
    "teamList",
    [],
    ["project_id", "session_id", "statuses", "offset", "cursor", "limit"]
  );
  const out: {
    project_id?: string;
    session_id?: string;
    statuses?: V2TeamRunStatus[];
    offset?: number;
    cursor?: V2TeamListCursor;
    limit?: number;
  } = {};
  if (o.project_id !== undefined) out.project_id = id(o.project_id, "project_id");
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  if (o.statuses !== undefined) {
    if (!Array.isArray(o.statuses) || o.statuses.length === 0 || o.statuses.length > 16) {
      throw new InvalidArgError("teamList.statuses must be a non-empty array of at most 16 statuses");
    }
    const parsed: V2TeamRunStatus[] = [];
    for (const item of o.statuses) {
      if (typeof item !== "string" || !(V2_TEAM_RUN_STATUSES as readonly string[]).includes(item)) {
        throw new InvalidArgError(`teamList.statuses contains unsupported status ${String(item)}`);
      }
      parsed.push(item as V2TeamRunStatus);
    }
    out.statuses = parsed;
  }
  if (o.offset !== undefined) out.offset = int(o.offset, "offset", 0, 1_000_000);
  if (o.cursor !== undefined) {
    const c = record(o.cursor, "teamList.cursor", ["created_at_ms", "team_id"], []);
    out.cursor = {
      created_at_ms: int(c.created_at_ms, "cursor.created_at_ms", 0, Number.MAX_SAFE_INTEGER),
      team_id: id(c.team_id, "cursor.team_id"),
    };
  }
  if (o.limit !== undefined) out.limit = int(o.limit, "limit", 1, 200);
  return out;
}

export function v2TeamWorkerMessagesOptions(v: unknown): {
  after_id?: number;
  limit?: number;
} {
  if (v === undefined || v === null) return {};
  const o = record(v, "teamWorkerMessages", [], ["after_id", "limit"]);
  const out: { after_id?: number; limit?: number } = {};
  if (o.after_id !== undefined) out.after_id = int(o.after_id, "after_id", 0, Number.MAX_SAFE_INTEGER);
  if (o.limit !== undefined) out.limit = int(o.limit, "limit", 1, 500);
  return out;
}

export function v2TeamResume(v: unknown): V2TeamResumeInput {
  const o = record(v, "teamResume", ["team_id"], ["role_bindings", "pending_input_action"]);
  const out: V2TeamResumeInput = {
    team_id: id(o.team_id, "team_id"),
  };
  if (o.role_bindings !== undefined) out.role_bindings = v2TeamRoleBindingsMap(o.role_bindings);
  if (o.pending_input_action !== undefined) {
    if (
      typeof o.pending_input_action !== "string" ||
      !(V2_PENDING_INPUT_ACTIONS as readonly string[]).includes(o.pending_input_action)
    ) {
      throw new InvalidArgError("pending_input_action must be migrate or discard");
    }
    out.pending_input_action = o.pending_input_action as V2PendingInputAction;
  }
  return out;
}

export function v2TeamUserDecision(v: unknown): V2TeamUserDecisionInput {
  const o = record(v, "teamUserDecision", ["team_id", "decision"], ["feature_id", "note"]);
  if (typeof o.decision !== "string" || !(V2_TEAM_DECISIONS as readonly string[]).includes(o.decision)) {
    throw new InvalidArgError(`decision must be one of ${V2_TEAM_DECISIONS.join(", ")}`);
  }
  const out: V2TeamUserDecisionInput = {
    team_id: id(o.team_id, "team_id"),
    decision: o.decision as V2TeamUserDecisionKind,
  };
  if (o.feature_id !== undefined) out.feature_id = id(o.feature_id, "feature_id");
  if (o.note !== undefined) out.note = text(o.note, "note", 2000, true);
  return out;
}

export const MAX_TEAM_INTEGRATION_DIFF_BYTES = 64 * 1024 * 1024;

export function v2TeamIntegrationDiff(v: unknown): V2TeamIntegrationDiffInput {
  const o = record(
    v,
    "teamIntegrationDiff",
    ["team_id", "candidate_sha"],
    ["offset", "limit"]
  );
  const out: V2TeamIntegrationDiffInput = {
    team_id: id(o.team_id, "team_id"),
    candidate_sha: matching(o.candidate_sha, "candidate_sha", GIT_SHA),
  };
  if (o.offset !== undefined) out.offset = int(o.offset, "offset", 0, MAX_TEAM_INTEGRATION_DIFF_BYTES);
  if (o.limit !== undefined) out.limit = int(o.limit, "limit", 1, 256 * 1024);
  return out;
}

export function v2TeamApproveIntegration(v: unknown): V2TeamApproveIntegrationInput {
  const o = record(
    v,
    "teamApproveIntegration",
    ["team_id", "candidate_sha", "expected_target_sha", "test_digest", "policy_version"],
    []
  );
  return {
    team_id: id(o.team_id, "team_id"),
    candidate_sha: matching(o.candidate_sha, "candidate_sha", GIT_SHA),
    expected_target_sha: matching(o.expected_target_sha, "expected_target_sha", GIT_SHA),
    test_digest: digest(o.test_digest, "test_digest"),
    policy_version: int(o.policy_version, "policy_version", 0, Number.MAX_SAFE_INTEGER),
  };
}

// ------------------------------------------------------------------ File & Picture Attachments (Feature 3)

export const MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024;
export const MAX_ATTACHMENT_B64_CHARS = Math.ceil((MAX_ATTACHMENT_BYTES * 4) / 3) + 64;
export const MAX_ATTACHMENTS_PER_TURN = 10;

const MIME_TOKEN = /^[a-z0-9][a-z0-9.+-]{0,62}\/[a-z0-9][a-z0-9.+_-]{0,62}$/i;

export function v2AttachmentKind(v: unknown): V2AttachmentKind {
  if (v === undefined) return "any";
  if (v === "any" || v === "image") return v;
  throw new InvalidArgError('kind must be "any" or "image"');
}

export function v2AttachmentFilename(v: unknown): string {
  const s = text(v, "filename", 512).trim();
  if (
    s.length === 0 ||
    s === "." ||
    s === ".." ||
    s.includes("/") ||
    s.includes("\\") ||
    hasControlChar(s)
  ) {
    throw new InvalidArgError("filename is malformed");
  }
  return s;
}

export function v2AttachmentMime(v: unknown): string | null {
  if (v === undefined || v === null || v === "") return null;
  const s = text(v, "mimeType", 128).split(";")[0]!.trim().toLowerCase();
  if (!MIME_TOKEN.test(s)) throw new InvalidArgError("mimeType is malformed");
  return s;
}

export function v2AttachmentDataB64(v: unknown): string {
  if (typeof v !== "string") throw new InvalidArgError("dataB64 must be a string");
  const trimmed = v.trim();
  if (trimmed.length === 0) throw new InvalidArgError("dataB64 is empty");
  if (trimmed.length > MAX_ATTACHMENT_B64_CHARS) {
    throw new InvalidArgError(`dataB64 exceeds ${MAX_ATTACHMENT_B64_CHARS} characters`);
  }
  return trimmed;
}

export function v2AttachmentListOptions(v: unknown): { turn_id?: string; staged_only?: boolean } {
  if (v === undefined || v === null) return {};
  const o = record(v, "attachmentListOptions", [], ["turnId", "stagedOnly"]);
  const out: { turn_id?: string; staged_only?: boolean } = {};
  if (o.turnId !== undefined) out.turn_id = id(o.turnId, "turnId");
  if (o.stagedOnly !== undefined) out.staged_only = bool(o.stagedOnly, "stagedOnly");
  return out;
}

export function v2AttachmentIds(v: unknown): string[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > MAX_ATTACHMENTS_PER_TURN) {
    throw new InvalidArgError(`attachmentIds must list 1..${MAX_ATTACHMENTS_PER_TURN} IDs`);
  }
  return v.map((item, idx) => id(item, `attachmentIds[${idx}]`));
}

// ------------------------------------------------------------------ Git Worktrees & GitHub (Feature 2)

const GIT_REMOTE = /^[A-Za-z0-9._-]{1,128}$/;
const GH_PR_STATES: readonly V2GithubPrStateFilter[] = ["open", "closed", "merged", "all"];
const GH_ISSUE_STATES: readonly V2GithubIssueStateFilter[] = ["open", "closed", "all"];
const GH_MERGE_METHODS: readonly V2GithubMergeMethod[] = ["merge", "squash", "rebase"];

function v2GitBranchName(v: unknown, name = "branch_name"): string {
  const b = matching(v, name, BRANCH);
  if (
    b.startsWith("-") ||
    b.startsWith("/") ||
    b.endsWith("/") ||
    b.endsWith(".") ||
    b.endsWith(".lock") ||
    b === "HEAD" ||
    b.includes("..") ||
    b.includes("//") ||
    b.includes("@{") ||
    hasControlChar(b)
  ) {
    throw new InvalidArgError(`${name} is malformed`);
  }
  return b;
}

function v2GitRef(v: unknown, name = "base_ref"): string {
  const r = text(v, name, 256);
  if (
    r !== r.trim() ||
    r.startsWith("-") ||
    r.includes("..") ||
    r.includes("@{") ||
    r.includes("\\") ||
    /\s/.test(r) ||
    hasControlChar(r)
  ) {
    throw new InvalidArgError(`${name} is malformed`);
  }
  return r;
}

export function v2GitWorktreeCreate(v: unknown): V2GitWorktreeCreateInput {
  const o = record(
    v,
    "worktreeCreate",
    ["project_id", "branch_name"],
    ["base_ref", "create_branch", "session_id"]
  );
  const out: V2GitWorktreeCreateInput = {
    project_id: id(o.project_id, "project_id"),
    branch_name: v2GitBranchName(o.branch_name, "branch_name"),
  };
  if (o.base_ref !== undefined && o.base_ref !== "") {
    out.base_ref = v2GitRef(o.base_ref, "base_ref");
  }
  if (o.create_branch !== undefined) out.create_branch = bool(o.create_branch, "create_branch");
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  return out;
}

export function v2GitWorktreeRemove(v: unknown): V2GitWorktreeRemoveInput {
  const o = record(
    v,
    "worktreeRemove",
    ["project_id", "worktree_path"],
    ["force", "delete_branch"]
  );
  const out: V2GitWorktreeRemoveInput = {
    project_id: id(o.project_id, "project_id"),
    worktree_path: v2DirPath(o.worktree_path, "worktree_path"),
  };
  if (o.force !== undefined) out.force = bool(o.force, "force");
  if (o.delete_branch !== undefined) out.delete_branch = bool(o.delete_branch, "delete_branch");
  return out;
}

export function v2GitWorktreeBind(
  sessionId: unknown,
  worktreePath: unknown
): { session_id: string; worktree_path: string | null } {
  return {
    session_id: id(sessionId, "sessionId"),
    worktree_path:
      worktreePath === null || worktreePath === undefined
        ? null
        : v2DirPath(worktreePath, "worktreePath"),
  };
}

export function v2GitCheckout(v: unknown): V2GitCheckoutInput {
  const o = record(
    v,
    "gitCheckout",
    ["project_id", "branch"],
    ["session_id", "create", "base_ref"]
  );
  const create = o.create === undefined ? false : bool(o.create, "create");
  const out: V2GitCheckoutInput = {
    project_id: id(o.project_id, "project_id"),
    branch: create ? v2GitBranchName(o.branch, "branch") : v2GitRef(o.branch, "branch"),
    create,
  };
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  if (o.base_ref !== undefined && o.base_ref !== "") {
    out.base_ref = v2GitRef(o.base_ref, "base_ref");
  }
  return out;
}

export function v2GitCommit(v: unknown): V2GitCommitInput {
  const o = record(
    v,
    "gitCommit",
    ["project_id", "message"],
    ["session_id", "stage_all", "paths"]
  );
  const msg = text(o.message, "message", 64 * 1024);
  if (msg.includes("\0")) throw new InvalidArgError("message contains NUL byte");
  const out: V2GitCommitInput = {
    project_id: id(o.project_id, "project_id"),
    message: msg,
  };
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  if (o.stage_all !== undefined) out.stage_all = bool(o.stage_all, "stage_all");
  if (o.paths !== undefined) {
    if (!Array.isArray(o.paths) || o.paths.length > 500) {
      throw new InvalidArgError("paths must be an array of at most 500 paths");
    }
    out.paths = o.paths.map((p, i) => relativePath(p, `paths[${i}]`));
  }
  return out;
}

export function v2GitPush(v: unknown): V2GitPushInput {
  const o = record(
    v,
    "gitPush",
    ["project_id"],
    ["session_id", "remote", "set_upstream"]
  );
  const out: V2GitPushInput = {
    project_id: id(o.project_id, "project_id"),
  };
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  if (o.remote !== undefined && o.remote !== "") {
    const remote = matching(o.remote, "remote", GIT_REMOTE);
    if (remote.startsWith("-")) throw new InvalidArgError("remote is malformed");
    out.remote = remote;
  }
  if (o.set_upstream !== undefined) out.set_upstream = bool(o.set_upstream, "set_upstream");
  return out;
}

export function v2GithubPrList(v: unknown): V2GithubPrListInput {
  const o = record(v, "githubPrList", ["project_id"], ["state", "limit"]);
  const out: V2GithubPrListInput = { project_id: id(o.project_id, "project_id") };
  if (o.state !== undefined) {
    if (typeof o.state !== "string" || !(GH_PR_STATES as readonly string[]).includes(o.state)) {
      throw new InvalidArgError("state must be open, closed, merged, or all");
    }
    out.state = o.state as V2GithubPrStateFilter;
  }
  if (o.limit !== undefined) out.limit = int(o.limit, "limit", 1, 100);
  return out;
}

export function v2GithubPrCreate(v: unknown): V2GithubPrCreateInput {
  const o = record(
    v,
    "githubPrCreate",
    ["project_id", "title"],
    ["session_id", "body", "base", "draft", "push_first"]
  );
  const title = text(o.title, "title", 512);
  if (title.includes("\0")) throw new InvalidArgError("title contains NUL byte");
  const out: V2GithubPrCreateInput = {
    project_id: id(o.project_id, "project_id"),
    title,
  };
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  if (o.body !== undefined) {
    const body = text(o.body, "body", 256 * 1024, true);
    if (body.includes("\0")) throw new InvalidArgError("body contains NUL byte");
    out.body = body;
  }
  if (o.base !== undefined && o.base !== "") out.base = v2GitBranchName(o.base, "base");
  if (o.draft !== undefined) out.draft = bool(o.draft, "draft");
  if (o.push_first !== undefined) out.push_first = bool(o.push_first, "push_first");
  return out;
}

const GH_HEAD_SHA = /^[0-9a-fA-F]{40}$/;

export function v2GithubPrMerge(v: unknown): V2GithubPrMergeInput {
  const o = record(
    v,
    "githubPrMerge",
    ["project_id", "number", "method", "head_sha"],
    ["delete_branch"]
  );
  if (
    typeof o.method !== "string" ||
    !(GH_MERGE_METHODS as readonly string[]).includes(o.method)
  ) {
    throw new InvalidArgError("method must be merge, squash, or rebase");
  }
  const out: V2GithubPrMergeInput = {
    project_id: id(o.project_id, "project_id"),
    number: int(o.number, "number", 1, 1_000_000_000),
    method: o.method as V2GithubMergeMethod,
    head_sha: matching(o.head_sha, "head_sha", GH_HEAD_SHA).toLowerCase(),
  };
  if (o.delete_branch !== undefined) out.delete_branch = bool(o.delete_branch, "delete_branch");
  return out;
}

export function v2GithubPrCheckout(v: unknown): V2GithubPrCheckoutInput {
  const o = record(
    v,
    "githubPrCheckout",
    ["project_id", "number"],
    ["as_worktree", "session_id"]
  );
  const out: V2GithubPrCheckoutInput = {
    project_id: id(o.project_id, "project_id"),
    number: int(o.number, "number", 1, 1_000_000_000),
  };
  if (o.as_worktree !== undefined) out.as_worktree = bool(o.as_worktree, "as_worktree");
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  return out;
}

export function v2GithubIssueList(v: unknown): V2GithubIssueListInput {
  const o = record(v, "githubIssueList", ["project_id"], ["state", "limit"]);
  const out: V2GithubIssueListInput = { project_id: id(o.project_id, "project_id") };
  if (o.state !== undefined) {
    if (
      typeof o.state !== "string" ||
      !(GH_ISSUE_STATES as readonly string[]).includes(o.state)
    ) {
      throw new InvalidArgError("state must be open, closed, or all");
    }
    out.state = o.state as V2GithubIssueStateFilter;
  }
  if (o.limit !== undefined) out.limit = int(o.limit, "limit", 1, 100);
  return out;
}

export function v2GithubChecks(v: unknown): V2GithubChecksInput {
  const o = record(v, "githubChecks", ["project_id"], ["pr_number", "session_id"]);
  const out: V2GithubChecksInput = { project_id: id(o.project_id, "project_id") };
  if (o.pr_number !== undefined) out.pr_number = int(o.pr_number, "pr_number", 1, 1_000_000_000);
  if (o.session_id !== undefined) out.session_id = id(o.session_id, "session_id");
  return out;
}

/** Strictly allows only `https://github.com/...` URLs without credentials or non-default port. */
export function v2GithubExternalUrl(raw: unknown): string {
  const s = text(raw, "url", 2048);
  if (hasControlChar(s)) throw new InvalidArgError("url contains control characters");
  let url: URL;
  try {
    url = new URL(s);
  } catch {
    throw new InvalidArgError("url is not a valid URL");
  }
  if (
    url.protocol !== "https:" ||
    url.hostname !== "github.com" ||
    url.port !== "" ||
    url.username !== "" ||
    url.password !== ""
  ) {
    throw new InvalidArgError("only https://github.com/ URLs may be opened");
  }
  return url.toString();
}
