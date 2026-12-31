import type { V2ParsedTeamPlan, V2RuntimeCatalog } from "../shared/types";
import {
  blockedRoles,
  blockedSentence,
  ClampedText,
  FailureNotice,
  Notice,
  roleName,
  runtimeLabel,
} from "./conversationParts";
import { featureText, sharedGoal } from "./teamFeatures";

/** Before several models start working: what they will do, which ones, and what they can change. */
export function TeamPlanCard({
  unavailable,
  onTurnOff,
  plan,
  loading,
  error,
  createError,
  catalog,
  projectName,
  onRetry,
  onOpenAccounts,
}: {
  /** This device or conversation cannot start one. */
  unavailable: boolean;
  onTurnOff?: () => void;
  plan: V2ParsedTeamPlan | null;
  loading: boolean;
  error: string | null;
  createError: string | null;
  catalog: V2RuntimeCatalog | null;
  projectName: string | null;
  onRetry: () => void;
  onOpenAccounts?: () => void;
}) {
  if (unavailable) {
    return (
      <div className="cv-plan">
        <Notice
          role="alert"
          data-team-mode-blocked="true"
          actions={
            onTurnOff && (
              <button type="button" className="cv-btn" onClick={onTurnOff}>
                关闭协同
              </button>
            )
          }
        >
          这里不能发起协同
        </Notice>
      </div>
    );
  }

  const { blocked, accounts, canSignIn } = blockedRoles(catalog, plan ?? {});
  const goal = sharedGoal(plan?.features ?? []);
  const isBlocked = (role: string) => blocked.some((b) => b.roles.includes(role));

  if (!createError && !error && !plan && !loading) return null;
  return (
    <div className="cv-plan">
      {createError && <FailureNotice raw={createError} onLogin={onOpenAccounts} data-team-create-error="true" />}
      {loading && !plan && (
        <div className="cv-muted" role="status" data-team-preflight="loading">
          正在准备计划
        </div>
      )}
      {!loading && error && (
        <FailureNotice
          raw={error}
          fallback="没有生成计划"
          onLogin={onOpenAccounts}
          extra={
            <button type="button" className="cv-btn" data-action="retry-team-plan" onClick={onRetry}>
              重试
            </button>
          }
          data-team-preflight="error"
        />
      )}

      {plan && !error && (
        <div
          className="cv-plan-body"
          aria-busy={loading}
          data-team-preflight={loading ? "loading" : plan.preflight_ok ? "ok" : "blocked"}
        >
          {!plan.preflight_ok && (
            <Notice
              role="alert"
              actions={
                canSignIn &&
                onOpenAccounts && (
                  <button
                    type="button"
                    className="cv-btn"
                    data-action="preflight-open-accounts"
                    onClick={onOpenAccounts}
                  >
                    登录账号
                  </button>
                )
              }
            >
              {blockedSentence(accounts)}
            </Notice>
          )}
          {plan.features.length > 0 && (
            <div className="cv-plan-content">
              <div className="cv-role">
                内容
                {plan.features.length > 1 && <div>{plan.features.length} 项</div>}
              </div>
              <div className="cv-plan-scroll" data-plan-content="true" role="group" aria-label="内容" tabIndex={0}>
                {goal && <ClampedText text={goal} />}
                <ol className="cv-plan-items" data-numbered={goal ? "true" : undefined}>
                  {plan.features.map((f, i) => {
                    const { name, full, isCut } = featureText(f);
                    return (
                      <li key={i}>
                        {!isCut && name}
                        {full && <ClampedText text={full} />}
                      </li>
                    );
                  })}
                </ol>
              </div>
            </div>
          )}
          <dl className="cv-facts">
            <dt>模型</dt>
            <dd className="cv-roles">
              {Object.entries(plan.role_bindings)
                .filter(([role]) => !isBlocked(role))
                .map(([role, rb]) => (
                  <span key={role} data-preflight-role={role}>
                    <span className="cv-role">{roleName(role)}</span> {runtimeLabel(catalog, rb)}
                  </span>
                ))}
              {blocked.map((b) => (
                <span key={`blocked:${b.text}`} className="cv-role-blocked" data-preflight-unresolved={b.roles.join(" ")}>
                  <span className="cv-role">{b.roles.map(roleName).join("、")}</span> {b.text}
                </span>
              ))}
            </dd>
            <dt>范围</dt>
            <dd data-plan-scope="true">
              {projectName ? `${projectName} 的独立副本，` : "项目的独立副本，"}
              {plan.target_branch} 分支保持不变。
              {plan.requires_approval ? "每个任务和最后的发布都要你批准。" : "发布前要你批准。"}
            </dd>
            <dt>上限</dt>
            <dd data-plan-limit="true">
              每项最多审查 {plan.max_review_rounds} 轮，每个任务 ${plan.budget_cap_usd}
            </dd>
          </dl>
        </div>
      )}
    </div>
  );
}
