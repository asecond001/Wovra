import { refusalText } from "./runtime";

/** What the user can do about a failure right where it is shown. */
export type FailureAction = "login" | "model" | null;

export interface Failure {
  /** What happened and what to do, in one sentence. */
  text: string;
  action: FailureAction;
  /** The original message, for whoever opens the details. */
  detail: string;
}

const KNOWN: [codes: string[], text: string, action: FailureAction][] = [
  [["ERR_PROVIDER_NOT_INSTALLED"], "这台电脑没有安装所选的模型程序", "model"],
  [["ERR_PROVIDER_NOT_AUTHENTICATED"], "需要先登录账号", "login"],
  [["ERR_LOGIN_EXPIRED", "ERR_LOGIN_EXPIRES_SOON"], "账号登录已过期，需要重新登录", "login"],
  [["ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE"], "没有读到账号的登录信息，需要重新登录", "login"],
  [["ERR_STRICT_CREDENTIAL_MISSING"], "高敏项目需要先为这个账号配置 API Key", "login"],
  [["ERR_MODEL_NOT_IN_CATALOG", "ERR_MODEL_UNAVAILABLE"], "你的账号不能使用这个模型", "model"],
  [["ERR_MODEL_REQUIRED", "ERR_STRICT_RUNTIME_REQUIRED", "ERR_STRICT_MODEL_REQUIRED"], "需要先选择模型", "model"],
  [
    ["ERR_UNRESOLVED_ROLE_BINDING", "ERR_UNRESOLVED_MODEL_SLOT", "ERR_UNRESOLVED_REVIEWER", "ERR_UNRESOLVED"],
    "没有找到指定的模型",
    null,
  ],
  [["ERR_EFFORT_UNSUPPORTED"], "这个模型不支持所选的强度", "model"],
  [["ERR_HARNESS_UNAVAILABLE"], "这个模型不能用于对话", "model"],
  [["ERR_STRICT_UNSUPPORTED"], "高敏项目不能使用这个模型", "model"],
  [["ERR_STRICT_MODEL_UNPRICED"], "高敏项目不能使用这个模型，因为无法控制它的费用", "model"],
  [["ERR_PROVIDER_FAILED", "ERR_PROVIDER_START_FAILED"], "模型没有正常运行", null],
  [["ERR_PROVIDER_TIMEOUT"], "模型长时间没有回应", null],
  [["ERR_TEAM_STOPPING"], "协同正在停止，请稍后再试", null],
  [["ERR_TEAM_TERMINAL"], "这次协同已经结束", null],
  [
    ["ERR_TEAM_VERSION_CONFLICT", "ERR_TEAM_STATE_CONFLICT", "ERR_TEAM_STOP_VERSION_CONFLICT"],
    "协同状态刚刚改变，请再试一次",
    null,
  ],
  [["ERR_V2_CONFLICT"], "对话设置刚刚改过，请再试一次", null],
  [["ERR_POLICY_CHANGED"], "项目的安全设置已改变，没有执行", null],
  [["ERR_APPROVAL_REJECTED"], "你拒绝了这次执行", null],
  [["ERR_INTERRUPTED"], "执行被中断，可以重新发送", null],
  [["ERR_CAS_CONFLICT", "ERR_BASE_MOVED", "ERR_CANDIDATE_MISMATCH"], "目标分支有新的改动，没有发布", null],
  [["ERR_APPROVAL_BINDING_MISMATCH"], "内容在批准前发生了变化，没有发布，请重新查看变更", null],
  [["ERR_COMBO_TEST_REQUIRED"], "测试还没有通过，不能发布", null],
  [["ERR_DIFF_INCOMPLETE", "ERR_DIFF_TRUNCATED", "ERR_DIFF_DECODE_FAILED"], "变更内容没有完整读取，不能批准发布", null],
  [
    ["ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED", "ERR_PENDING_INPUT_REQUIRES_DECISION"],
    "还有补充说明没有执行，先选择怎样处理",
    null,
  ],
  [["ERR_ROLE_MODE_FORBIDDEN"], "这台设备不能发起或操作协同", null],
];

const CODES = /ERR_[A-Z0-9_]+/g;

/**
 * An error in the user's words. Codes and texts nobody translated stay in `detail`, so nothing
 * is lost and nothing internal is put in front of the user.
 */
export function describeFailure(raw: string, fallback = "没有完成"): Failure {
  const found: string[] = raw.match(CODES) ?? [];
  if (found.length > 0) {
    // One error often wraps another: the first that is known tells what to do.
    const known = found.map((code) => KNOWN.find(([codes]) => codes.includes(code))).find((k) => k !== undefined);
    if (known) return { text: known[1], action: known[2], detail: raw };
    const text = refusalText(raw);
    if (text !== raw) return { text: text.replace(/（ERR_[A-Z0-9_]+）$/, ""), action: null, detail: raw };
    return { text: fallback, action: null, detail: raw };
  }
  if (/not signed in|未登录|还没有登录/.test(raw)) return { text: "需要先登录账号", action: "login", detail: raw };
  // Written by Wovra for the user already, as opposed to what a program printed.
  const plain = raw.trim();
  const readable = plain.length > 0 && plain.length <= 120 && !plain.includes("\n") && /[\u4e00-\u9fff]/.test(plain);
  return { text: readable ? plain : fallback, action: null, detail: raw };
}
