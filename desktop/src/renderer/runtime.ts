import type {
  V2AliasResolution,
  V2EffortLevel,
  V2HarnessDescriptor,
  V2HarnessId,
  V2ModelDescriptor,
  V2ModelVerification,
  V2RuntimeCatalog,
  V2Project,
  V2Session,
} from "../shared/types";

/** The conversation shown when there is none. */
export const NO_SESSION = "";
/** The conversation every workspace starts with. It can be deleted like any other. */
export const SESSION = "main";

/** How certain it is that the account can use a model. */
export const VERIFICATIONS: Record<V2ModelVerification, { label: string; explain: string }> = {
  live: { label: "实时", explain: "刚刚由引擎自己列出" },
  cached: { label: "缓存", explain: "来自引擎最近一次为这个账号保存的列表" },
  unverified: {
    label: "未核实",
    explain: "引擎不提供列表。会按原样请求，不可用时会直接报错，不会换成别的模型",
  },
  unavailable: { label: "不可用", explain: "现在不能使用" },
};

export const modelLabel = (m: V2ModelDescriptor): string =>
  `${m.display_name}（${VERIFICATIONS[m.verification].label}）`;

/** Whether tasks of a project go through the broker with an API key, each one approved. */
export const isStrict = (
  p: Pick<V2Project, "sensitivity" | "subscription_mode"> | null | undefined
): boolean =>
  p?.sensitivity === "high_sensitivity" || p?.subscription_mode === "strict_per_task";

/** The engines that can work through the broker, which a sensitive project requires. */
export const STRICT_HARNESSES: V2HarnessId[] = ["codex", "claude"];

/** Whether an engine can be chosen in a project. With an API key nobody has to be signed in. */
export const canChoose = (h: V2HarnessDescriptor, strict: boolean): boolean =>
  h.installed && (strict ? STRICT_HARNESSES.includes(h.id) : h.authenticated);

/** What stands behind the name of an engine in a menu. */
export const harnessNote = (h: V2HarnessDescriptor, strict: boolean): string =>
  !h.installed
    ? "（未安装）"
    : strict && !STRICT_HARNESSES.includes(h.id)
      ? "（不支持高敏）"
      : h.authenticated
        ? ""
        : "（未登录）";

/**
 * The engine to use instead of one that a sensitive project cannot use, or null if the chosen
 * one can stay. One that is only missing or signed out stays: that is said where it is chosen.
 */
export function strictReplacement(
  catalog: V2RuntimeCatalog | null | undefined,
  engine: string,
  strict: boolean
): V2HarnessId | null {
  if (!strict || STRICT_HARNESSES.some((id) => id === engine)) return null;
  const usable = STRICT_HARNESSES.find((id) => catalog?.harnesses.some((h) => h.id === id && h.installed));
  return usable ?? STRICT_HARNESSES[0]!;
}

/** With an API key nobody has to be signed in, and then nothing can be said about a model. */
export function canUse(
  catalog: V2RuntimeCatalog | null | undefined,
  m: V2ModelDescriptor,
  strict: boolean
): boolean {
  const signedIn = catalog?.harnesses.find((h) => h.id === m.harness)?.authenticated ?? false;
  return m.available || (strict && !signedIn);
}

/** The model to offer first: the engine's own default if it can be used. */
export function usableModel(
  catalog: V2RuntimeCatalog | null | undefined,
  harness: string,
  strict: boolean
): V2ModelDescriptor | null {
  const usable = (catalog?.models ?? []).filter(
    (m) => m.harness === harness && canUse(catalog, m, strict)
  );
  const preferred = catalog?.harnesses.find((h) => h.id === harness)?.default_model;
  return usable.find((m) => m.model_id === preferred) ?? usable[0] ?? null;
}

export interface TaskRuntime {
  harness: V2HarnessId;
  model: V2ModelDescriptor | null;
  effort: V2EffortLevel | null;
}

/** What a worker task would run with: the choices of the form where they are still possible. */
export function taskRuntime(
  catalog: V2RuntimeCatalog | null,
  chosen: { engine: string; model: string; effort: string },
  strict: boolean
): TaskRuntime {
  const harness = chosen.engine as V2HarnessId;
  if (strictReplacement(catalog, harness, strict)) return { harness, model: null, effort: null };
  const model =
    chosen.model === ""
      ? usableModel(catalog, harness, strict)
      : // One that is gone is not replaced by another one: the user has to choose again.
        (catalog?.models.find(
          (m) => m.harness === harness && m.model_id === chosen.model && canUse(catalog, m, strict)
        ) ?? null);
  const effort = model?.effort_levels.find((e) => e === chosen.effort) ?? model?.default_effort ?? null;
  return { harness, model, effort };
}

export function describeResolution(res: V2AliasResolution): string {
  const target = `${res.harness} / ${res.model_id}${res.effort ? ` (${res.effort})` : ""}`;
  if (!res.available) {
    return `不可用（不会自动换成别的模型）→ ${target} · ${res.unavailable_reason ?? "未登录"}`;
  }
  if (res.verification === "unverified") return `未核实（按原样请求）→ ${target}`;
  return `可用（${VERIFICATIONS[res.verification].label}）→ ${target}`;
}

/** Conversations of the projects on screen. Those of an archived one have nowhere to work. */
export const visibleSessions = (projects: V2Project[], sessions: V2Session[]): V2Session[] =>
  sessions.filter((s) => projects.some((p) => p.project_id === s.project_id));

/**
 * Whether a message could not be sent yet: in a sensitive project an engine here has to answer it,
 * so that the user is asked before. A conversation that is still the Home's has none.
 */
export const needsRuntime = (project: V2Project | null, session: V2Session | null): boolean =>
  isStrict(project) && session !== null && session.runtime_version === 0;

export const NEEDS_RUNTIME =
  "高敏项目要先为这个对话选择引擎和模型，才能发送。之后每条消息都会先请你批准，再在本机执行。";

/** The conversation to show: the wanted one if it exists, else another one that does. */
export function pickSession(sessions: V2Session[], wanted: string | null): string {
  const has = (id: string | null) => sessions.some((s) => s.session_id === id);
  if (wanted && has(wanted)) return wanted;
  return has(SESSION) ? SESSION : (sessions[0]?.session_id ?? NO_SESSION);
}

const REFUSALS: Record<string, string> = {
  ERR_PROVIDER_NOT_INSTALLED: "这个引擎没有安装",
  ERR_PROVIDER_NOT_AUTHENTICATED: "这个引擎还没有登录，请先在「账号」中登录",
  ERR_MODEL_NOT_IN_CATALOG: "当前目录里没有这个模型",
  ERR_MODEL_UNAVAILABLE: "无法确认你的账号可以使用这个模型",
  ERR_MODEL_REQUIRED: "需要先选择模型",
  ERR_EFFORT_UNSUPPORTED: "这个模型不支持所选的思考深度",
  ERR_HARNESS_UNAVAILABLE: "这个引擎不能用于对话",
  ERR_V2_CONFLICT: "对话设置刚被改过，请再试一次",
  ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE:
    "没有读到这个引擎的订阅登录凭据（只有 API Key，或凭据只在系统钥匙串里），标准项目不能使用它",
  ERR_LOGIN_EXPIRED: "这个引擎的登录已过期，自动续期没有成功，请在「账号」中重新登录",
  ERR_STRICT_RUNTIME_REQUIRED: "高敏项目要先为这个对话选择引擎和模型，消息没有发送",
  ERR_LOGIN_EXPIRES_SOON:
    "这个引擎的登录马上到期，自动续期没有成功，请在「账号」中重新登录",
  ERR_POLICY_CHANGED: "项目的安全级别已改变，没有执行。仍然需要的话，请确认后重新发送",
  ERR_PROJECT_AMBIGUOUS: "有几个项目共用这个目录，无法确定按哪个安全级别执行。请只让其中一个使用它",
  ERR_PROJECT_MISMATCH: "这个目录不属于这个项目，没有执行",
  ERR_PROJECT_UNKNOWN: "不确定这个任务属于哪个项目，没有执行，请重新启动它",
  ERR_STRICT_UNSUPPORTED: "高敏项目不能使用这个引擎：它没有严格代理通道",
  ERR_STRICT_CREDENTIAL_MISSING: "高敏项目需要这个引擎的 API Key，本机还没有配置",
  ERR_STRICT_MODEL_UNPRICED: "高敏项目不能使用这个模型：没有它的价格，无法控制预算",
  ERR_STRICT_APPROVAL_REQUIRED: "高敏项目的任务需要先在窗口上方批准",
  ERR_APPROVAL_OUTDATED: "这次审批已经处理过，或项目策略已改变，没有执行",
  ERR_PROJECT_ARCHIVED: "这个项目已归档",
  ERR_SESSION_DELETED: "这个对话已删除",
  ERR_SESSION_BUSY: "这个对话的任务没有及时停下，没有删除，请稍后再试",
  ERR_TUNNEL_STILL_OPEN: "还有订阅连接没有断开，项目保持原来的安全级别，请稍后再试",
  ERR_APPROVAL_REJECTED: "你拒绝了这次执行",
  ERR_INTERRUPTED: "执行被中断，可以重新发送",
};

/** An error of wovrad in the user's words, with its code. */
export function refusalText(message: string): string {
  const code = Object.keys(REFUSALS).find((c) => message.includes(c));
  return code ? `${REFUSALS[code]}（${code}）` : message;
}

/**
 * A runtime-switch refusal remembered for one session, bound to the project policy version
 * and session runtime version under which it occurred. When either moves (e.g. switching a
 * project from standard to high-sensitivity), the stale refusal vanishes immediately.
 */
export interface BoundRuntimeError {
  message: string;
  policyVersion: number | null;
  runtimeVersion: number | null;
}

export function projectPolicyVersion(project: V2Project | null | undefined): number | null {
  if (!project) return null;
  return typeof project.policy_version === "number" ? project.policy_version : project.version;
}

export function bindRuntimeError(
  message: string,
  project: V2Project | null | undefined,
  session: V2Session | null | undefined
): BoundRuntimeError {
  return {
    message,
    policyVersion: projectPolicyVersion(project),
    runtimeVersion: session ? session.runtime_version : null,
  };
}

export function visibleRuntimeError(
  entry: BoundRuntimeError | null | undefined,
  project: V2Project | null | undefined,
  session: V2Session | null | undefined
): string | null {
  if (!entry) return null;
  const curPolicy = projectPolicyVersion(project);
  if (entry.policyVersion !== null && curPolicy !== null && entry.policyVersion !== curPolicy) {
    return null;
  }
  const curRuntime = session ? session.runtime_version : null;
  if (entry.runtimeVersion !== null && curRuntime !== null && entry.runtimeVersion !== curRuntime) {
    return null;
  }
  return entry.message;
}
