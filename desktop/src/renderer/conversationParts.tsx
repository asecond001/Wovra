import type { ReactNode } from "react";
import type { V2RuntimeCatalog } from "../shared/types";
import { describeFailure, type FailureAction } from "./failures";

const ICONS = {
  arrowUp: "M8 12.75v-9.5M3.75 7.5 8 3.25l4.25 4.25",
  stop: "M4.75 4.75h6.5v6.5h-6.5z",
  plus: "M8 3.25v9.5M3.25 8h9.5",
  close: "m4.5 4.5 7 7m0-7-7 7",
  chevronDown: "m4.75 6.5 3.25 3.25 3.25-3.25",
  chevronRight: "m6.5 4.75 3.25 3.25-3.25 3.25",
  check: "m3.75 8.5 2.75 2.75 5.75-6.5",
  file: "M4 2.25h5L12 5.25v8.5H4zM9 2.25v3h3",
  folder: "M2.25 4.25h4l1.25 1.5h6.25v7H2.25z",
  branch: "M5 5.25v5.5M5 5.25a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3ZM5 13.75a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3ZM11 6.25a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3Zm0 0c0 2.5-6 1.75-6 4.5",
  team: "M6 7.25a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM2.5 12.75c0-2 1.5-3.25 3.5-3.25s3.5 1.25 3.5 3.25M10.5 7.25a1.75 1.75 0 1 0 0-3.5M11.25 9.5c1.5.25 2.5 1.4 2.5 3.25",
} as const;

export type IconName = keyof typeof ICONS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="cv-icon" viewBox="0 0 16 16" aria-hidden="true">
      <path d={ICONS[name]} />
    </svg>
  );
}

/** One sentence about something the user has to deal with, and what can be done about it. */
export function Notice({
  tone = "warn",
  detail,
  actions,
  children,
  ...rest
}: {
  tone?: "warn" | "danger" | "plain";
  detail?: string;
  actions?: ReactNode;
  children: ReactNode;
  role?: "alert" | "status";
  [data: `data-${string}`]: string | undefined;
}) {
  return (
    <div className="cv-notice" data-tone={tone} {...rest}>
      <div className="cv-notice-line">
        <span className="cv-notice-text">{children}</span>
        {actions && <span className="cv-notice-actions">{actions}</span>}
      </div>
      {detail && (
        <details className="cv-details">
          <summary>详情</summary>
          <pre>{detail}</pre>
        </details>
      )}
    </div>
  );
}

/** A failure in the user's words, the way out of it, and the original text on request. */
export function FailureNotice({
  raw,
  fallback,
  onLogin,
  onChooseModel,
  extra,
  ...rest
}: {
  raw: string;
  fallback?: string;
  onLogin?: () => void;
  onChooseModel?: () => void;
  extra?: ReactNode;
  [data: `data-${string}`]: string | undefined;
}) {
  const failure = describeFailure(raw, fallback);
  const go: Record<Exclude<FailureAction, null>, { label: string; run?: () => void }> = {
    login: { label: "登录", run: onLogin },
    model: { label: "选择模型", run: onChooseModel },
  };
  const next = failure.action && go[failure.action].run ? go[failure.action] : null;
  return (
    <Notice
      tone="danger"
      role="alert"
      detail={failure.detail !== failure.text ? failure.detail : undefined}
      actions={
        next || extra ? (
          <>
            {next && (
              <button type="button" className="cv-btn" data-action={`failure-${failure.action}`} onClick={next.run}>
                {next.label}
              </button>
            )}
            {extra}
          </>
        ) : undefined
      }
      {...rest}
    >
      {failure.text}
    </Notice>
  );
}

const EFFORTS: Record<string, string> = {
  none: "不思考",
  low: "低",
  medium: "中等",
  high: "高",
  xhigh: "超高",
  max: "最高",
};

export const effortLabel = (effort: string): string => EFFORTS[effort] ?? effort;

export const engineName = (catalog: V2RuntimeCatalog | null | undefined, harness: string): string =>
  catalog?.harnesses.find((h) => h.id === harness)?.display_name ?? harness;

/** The name a model is known by, or its engine's if no model was named. */
export function modelName(
  catalog: V2RuntimeCatalog | null | undefined,
  harness: string,
  model: string | null | undefined
): string {
  if (!model) return engineName(catalog, harness);
  return catalog?.models.find((m) => m.harness === harness && m.model_id === model)?.display_name ?? readableModelId(model);
}

/** Imported conversations keep model ids the catalog no longer lists. */
function readableModelId(id: string): string {
  const claude = /^claude-([a-z]+)-(\d{1,2})(?:-(\d{1,2}))?(?:-\d{8})?$/.exec(id);
  if (claude) {
    const family = claude[1]!;
    return `${family[0]!.toUpperCase()}${family.slice(1)} ${claude[2]}${claude[3] ? `.${claude[3]}` : ""}`;
  }
  const gpt = /^gpt-(\d+(?:\.\d+)?)$/.exec(id);
  return gpt ? `GPT ${gpt[1]}` : id;
}

export function runtimeLabel(
  catalog: V2RuntimeCatalog | null | undefined,
  runtime: { harness: string; model: string | null | undefined; effort?: string | null }
): string {
  const name = modelName(catalog, runtime.harness, runtime.model);
  return runtime.effort ? `${name} · ${effortLabel(runtime.effort)}` : name;
}

const ROLES: Record<string, string> = {
  lead: "规划",
  implementer: "实现",
  reviewer: "审查",
  frontend: "前端",
  backend: "后端",
  candidate_a: "方案 A",
  candidate_b: "方案 B",
};

export const roleName = (role: string): string => ROLES[role] ?? role;
