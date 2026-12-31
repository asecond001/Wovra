import { useEffect, useMemo, useState } from "react";
import type {
  V2PendingInputAction,
  V2RoleBindingInput,
  V2RuntimeCatalog,
  V2TeamFeature,
  V2TeamFeatureStatus,
  V2TeamRun,
  V2TeamRunStatus,
  V2TeamUserDecisionKind,
} from "../shared/types";
import {
  blockedRoles,
  blockedSentence,
  ClampedText,
  effortLabel,
  FailureNotice,
  Icon,
  Notice,
  roleName,
  runtimeLabel,
} from "./conversationParts";
import { useIme } from "./ime";
import { canChoose } from "./runtime";
import { featureNameUnder } from "./teamFeatures";
import {
  availableUserDecisions,
  buildTeamResumePayload,
  countReviewFindings,
  featureRoundLabel,
  formatResolvedTargetKey,
  inspectRebindSelections,
  isPendingInputActionRequiredError,
  isTeamTerminalStatus,
  parseWorkerReviewReport,
  planNeedsLoginAction,
  rebindComboKey,
  type ConfirmedRebindChoice,
  type ParsedReviewReport,
  type TeamSubstituteOption,
  type UserDecisionOption,
} from "./teamState";

export interface TeamOverviewCardProps {
  team: V2TeamRun;
  catalog: V2RuntimeCatalog | null;
  strict: boolean;
  busy: boolean;
  error: string | null;
  onOpenWorkersDrawer: (teamId: string, workerId?: string) => void;
  onOpenAccountsSettings: () => void;
  onJumpToHostBar: () => void;
  onViewApproval?: (teamId: string, kind: "strict" | "integration") => void;
  onInspectIntegrationDiff: (team: V2TeamRun) => void;
  onResumeTeam: (
    teamId: string,
    roleBindings?: Record<string, V2RoleBindingInput>,
    pendingInputAction?: V2PendingInputAction
  ) => Promise<void>;
  onUserDecision: (
    teamId: string,
    decision: V2TeamUserDecisionKind,
    featureId?: string,
    note?: string
  ) => Promise<void>;
  onCancelTeam: (teamId: string, reason?: string) => Promise<void>;
}

const STATUS: Record<V2TeamRunStatus, string> = {
  planning: "正在规划",
  awaiting_auth: "需要处理",
  awaiting_approval: "等待批准",
  running: "进行中",
  stopping: "正在停止",
  awaiting_user: "等待你决定",
  awaiting_integration: "等待批准发布",
  completed: "已完成",
  paused: "已暂停",
  failed: "没有完成",
  cancelled: "已停止",
};

type Tone = "ok" | "busy" | "warn" | "danger" | "idle";

const FEATURE: Record<V2TeamFeatureStatus, { label: string; tone: Tone }> = {
  pending: { label: "未开始", tone: "idle" },
  implementing: { label: "实现中", tone: "busy" },
  reviewing: { label: "审查中", tone: "busy" },
  fixing: { label: "修改中", tone: "busy" },
  passed: { label: "已通过", tone: "ok" },
  awaiting_user: { label: "等待你决定", tone: "warn" },
  failed: { label: "没有完成", tone: "danger" },
  cancelled: { label: "已停止", tone: "idle" },
};

const SEVERITY: Record<string, string> = { P0: "严重", P1: "重要", P2: "建议" };

const branchOf = (ref: string): string => ref.replace(/^refs\/heads\//, "");

/** `git diff --stat` in the user's words, or null if it says something else. */
function changeSize(stat: string): string | null {
  const files = /(\d+) files? changed/.exec(stat)?.[1];
  if (!files) return null;
  const added = /(\d+) insertions?/.exec(stat)?.[1] ?? "0";
  const removed = /(\d+) deletions?/.exec(stat)?.[1] ?? "0";
  return `${files} 个文件，+${added} −${removed}`;
}

/** What a decision does, named by what it does it to. */
function decisionLabel(d: UserDecisionOption, team: V2TeamRun): string {
  const at = team.features.findIndex((f) => f.feature_id === d.featureId);
  const name = at < 0 ? null : featureNameUnder(team.goal, team.features[at]!, at);
  switch (d.decision) {
    case "reconcile_publish":
      return "核对发布结果";
    case "select_candidate":
      return `选用「${name ?? "这个方案"}」`;
    case "continue_one_round":
      return name ? `再修改一轮「${name}」` : team.planning_completed ? "继续规划" : "重新规划";
    case "finish_orchestration":
      return "结束规划，开始下一步";
    case "accept_candidate":
      return `不再审查，采用「${name ?? "当前结果"}」`;
    default:
      return d.label;
  }
}

export function TeamOverviewCard({
  team,
  catalog,
  strict,
  busy,
  error,
  onOpenWorkersDrawer,
  onOpenAccountsSettings,
  onJumpToHostBar,
  onViewApproval,
  onInspectIntegrationDiff,
  onResumeTeam,
  onUserDecision,
  onCancelTeam,
}: TeamOverviewCardProps) {
  const terminal = isTeamTerminalStatus(team.status);

  const [confirmCancel, setConfirmCancel] = useState(false);
  const [decisionNote, setDecisionNote] = useState("");
  const [expandedReviewFeat, setExpandedReviewFeat] = useState<string | null>(null);
  const [rebindMap, setRebindMap] = useState<Record<string, ConfirmedRebindChoice | undefined>>({});
  const [pendingActionState, setPendingActionState] = useState<{
    action: V2PendingInputAction | "";
    comboKey: string;
  }>({ action: "", comboKey: "" });
  const [localResumeError, setLocalResumeError] = useState<string | null>(null);
  const noteIme = useIme();

  // Roles needing explicit rebind when in `awaiting_auth`
  const missingRoles = useMemo(() => {
    const roles = new Set<string>();
    for (const u of team.unresolved_roles ?? []) roles.add(u.role);
    for (const m of team.missing_providers ?? []) roles.add(m.role);
    return [...roles];
  }, [team.unresolved_roles, team.missing_providers]);

  const substituteOptions = useMemo<TeamSubstituteOption[]>(() => {
    if (!catalog) return [];
    const items: TeamSubstituteOption[] = [];
    for (const a of catalog.aliases) {
      const h = catalog.harnesses.find((x) => x.id === a.harness);
      if (strict && h && !canChoose(h, strict)) continue;
      const targetKey = formatResolvedTargetKey(a.harness, a.model_id, a.effort);
      items.push({
        value: `alias:${a.alias}`,
        label: `@${a.alias}（${runtimeLabel(catalog, { harness: a.harness, model: a.model_id, effort: a.effort })}）`,
        resolvedTargetKey: targetKey,
        // Pin concrete (harness, model, effort) so alias repointing mid-flight cannot silently swap targets!
        binding: {
          harness: a.harness,
          model: a.model_id,
          ...(a.effort ? { effort: a.effort } : {}),
        },
      });
    }
    for (const m of catalog.models) {
      const h = catalog.harnesses.find((x) => x.id === m.harness);
      if (strict && h && !canChoose(h, strict)) continue;
      const targetKey = formatResolvedTargetKey(m.harness, m.model_id, m.default_effort);
      items.push({
        value: `model:${m.harness}/${m.model_id}`,
        label: `${m.display_name || m.model_id}${m.default_effort ? ` · ${effortLabel(m.default_effort)}` : ""}`,
        resolvedTargetKey: targetKey,
        binding: {
          harness: m.harness,
          model: m.model_id,
          ...(m.default_effort ? { effort: m.default_effort } : {}),
        },
      });
    }
    return items;
  }, [catalog, strict]);

  const currentComboKey = useMemo(
    () => rebindComboKey(missingRoles, rebindMap, substituteOptions),
    [missingRoles, rebindMap, substituteOptions]
  );

  const rebindInspection = useMemo(
    () => inspectRebindSelections(missingRoles, rebindMap, substituteOptions),
    [missingRoles, rebindMap, substituteOptions]
  );

  // Round 3 P1 #2 (orig P1 #9): Bind rebind selections strictly to current recovery generation.
  const recoveryGenKey = `${team.team_id}:${team.version}:${team.status}`;
  useEffect(() => {
    setRebindMap({});
    setPendingActionState({ action: "", comboKey: "" });
    setLocalResumeError(null);
    setConfirmCancel(false);
  }, [recoveryGenKey]);

  // Any change to the resolved `(roles, harness/model/effort)` combination immediately clears prior pending_input_action!
  useEffect(() => {
    setPendingActionState({ action: "", comboKey: currentComboKey });
    setLocalResumeError(null);
  }, [currentComboKey]);

  const decisions = useMemo(() => availableUserDecisions(team), [team]);
  const pendingActionRequired =
    team.status === "awaiting_auth" &&
    (isPendingInputActionRequiredError(error) || isPendingInputActionRequiredError(team.error));
  const hasValidVisibleRebindChoice =
    rebindInspection.validChoiceCount > 0 && rebindInspection.invalidRoles.length === 0;
  const showPendingInputSelector =
    rebindInspection.invalidRoles.length === 0 &&
    (pendingActionRequired ||
      (hasValidVisibleRebindChoice && Boolean(team.planning_completed || team.needs_resume)));
  const displayedPendingAction: V2PendingInputAction | "" =
    pendingActionState.comboKey === currentComboKey ? pendingActionState.action : "";

  const handleResumeClick = async () => {
    const built = buildTeamResumePayload({
      visibleMissingRoles: missingRoles,
      rebindSelections: rebindMap,
      substituteOptions,
      pendingInputAction: pendingActionState.action,
      pendingInputSelectorVisible: showPendingInputSelector,
      pendingActionComboKey: pendingActionState.comboKey,
      currentComboKey,
      requirePendingInputAction: pendingActionRequired,
    });
    if (!built.ok) {
      setLocalResumeError(
        rebindInspection.invalidRoles.length > 0
          ? "所选的模型有变化，请重新确认"
          : "先选择怎样处理还没执行的补充说明"
      );
      return;
    }
    setLocalResumeError(null);
    await onResumeTeam(team.team_id, built.roleBindings, built.pendingInputAction);
  };

  const proposal = team.integration_proposal;
  const passed = team.features.filter((f) => f.status === "passed").length;
  const choices = decisions.filter((d) => d.decision !== "cancel");
  const { blocked, accounts } = blockedRoles(catalog, team);
  const targetName = (key: string | undefined) =>
    substituteOptions.find((o) => o.resolvedTargetKey === key && o.value.startsWith("model:"))?.label ?? key;

  const renderFeature = (feat: V2TeamFeature, index: number) => {
    const state = FEATURE[feat.status] ?? { label: feat.status, tone: "idle" as const };
    const review: ParsedReviewReport | null = feat.latest_review
      ? (parseWorkerReviewReport(feat.latest_review) ?? feat.latest_review)
      : null;
    const counts = countReviewFindings(review);
    const expanded = expandedReviewFeat === feat.feature_id;
    return (
      <li
        key={feat.feature_id}
        className="cv-feature"
        data-team-feature={feat.feature_id}
        data-feature-status={feat.status}
        data-feature-round={featureRoundLabel(feat)}
        data-feature-verdict={review?.verdict}
      >
        <div className="cv-feature-line">
          <span className="cv-feature-mark" data-tone={state.tone} aria-hidden="true">
            {state.tone === "ok" && <Icon name="check" />}
          </span>
          <span className="cv-feature-title">{featureNameUnder(team.goal, feat, index)}</span>
          {review && review.findings.length > 0 && (
            <button
              type="button"
              className="cv-quiet"
              data-action={`toggle-findings-${feat.feature_id}`}
              aria-expanded={expanded}
              onClick={() => setExpandedReviewFeat(expanded ? null : feat.feature_id)}
            >
              {counts.total} 条审查意见
            </button>
          )}
          <span className="cv-feature-state" data-tone={state.tone}>
            {state.label}
          </span>
        </div>
        {review && expanded && (
          <div className="cv-findings" data-feature-findings={feat.feature_id}>
            {review.findings.map((f, i) => (
              <div key={i} className="cv-finding">
                <div className="cv-step">
                  <span className="cv-severity" data-severity={f.severity}>
                    {SEVERITY[f.severity] ?? f.severity}
                  </span>
                  <code className="cv-ellipsis">
                    {f.file}
                    {f.line !== null && f.line !== undefined ? `:${f.line}` : ""}
                  </code>
                </div>
                <div>{f.issue}</div>
                {f.suggestion && <div className="cv-muted">建议：{f.suggestion}</div>}
              </div>
            ))}
            {review.findings_truncated && <div className="cv-muted">其余意见在详情中</div>}
          </div>
        )}
        {feat.error && <FailureNotice raw={feat.error} onLogin={onOpenAccountsSettings} />}
      </li>
    );
  };

  return (
    <section
      className="cv-team"
      data-team-overview={team.team_id}
      data-team-status={team.status}
      aria-label={`协同：${team.goal}`}
    >
      <div className="cv-team-head">
        <div className="cv-team-goal">
          <ClampedText text={team.goal} />
        </div>
        <span className="cv-muted" data-team-status-badge={team.status}>
          {STATUS[team.status] ?? team.status}
          {!terminal && team.features.length > 0 && ` ${passed}/${team.features.length}`}
        </span>
      </div>

      {!terminal && team.features.length > 0 && (
        <div
          className="cv-progress"
          role="progressbar"
          aria-label="进度"
          aria-valuemin={0}
          aria-valuemax={team.features.length}
          aria-valuenow={passed}
        >
          <span style={{ transform: `scaleX(${passed / team.features.length})` }} />
        </div>
      )}

      {team.features.length > 0 && (
        <ul className="cv-features" data-team-features="true">
          {team.features.map(renderFeature)}
        </ul>
      )}

      {team.status === "awaiting_auth" && (
        <div className="cv-todo" data-team-guide="awaiting_auth">
          <strong>{blockedSentence(accounts)}</strong>
          <ul className="cv-blocked">
            {blocked.map((b) => (
              <li key={b.text}>
                <span className="cv-role">{b.roles.map(roleName).join("、")}</span> {b.text}
              </li>
            ))}
          </ul>

          {missingRoles.length > 0 && (substituteOptions.length > 0 || rebindInspection.invalidRoles.length > 0) && (
            <div className="cv-rebind" data-team-rebind="true">
              {missingRoles.map((role) => {
                const chosen = rebindMap[role];
                const invalid = rebindInspection.invalidRoles.find((x) => x.role === role);
                const selectVal =
                  chosen && substituteOptions.some((o) => o.value === chosen.value) && !invalid
                    ? chosen.value
                    : "";
                return (
                  <div key={role} className="cv-field">
                    <label htmlFor={`rebind-${team.team_id}-${role}`}>{roleName(role)}</label>
                    <select
                      id={`rebind-${team.team_id}-${role}`}
                      className="cv-select"
                      data-rebind-role={role}
                      value={selectVal}
                      onChange={(e) => {
                        const nextVal = e.target.value;
                        const opt = substituteOptions.find((o) => o.value === nextVal);
                        setRebindMap((prev) => ({
                          ...prev,
                          [role]:
                            nextVal && opt
                              ? { value: nextVal, confirmedTargetKey: opt.resolvedTargetKey }
                              : undefined,
                        }));
                      }}
                    >
                      <option value="">使用原来的模型</option>
                      {substituteOptions.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                    {invalid && (
                      <button
                        type="button"
                        className="cv-btn"
                        data-action={`rebind-reset-${role}`}
                        onClick={() =>
                          setRebindMap((prev) => ({
                            ...prev,
                            [role]:
                              invalid.reason === "target_changed" && invalid.newTarget
                                ? { value: invalid.value, confirmedTargetKey: invalid.newTarget }
                                : undefined,
                          }))
                        }
                      >
                        {invalid.reason === "target_changed" ? "确认新模型" : "清除选择"}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {rebindInspection.invalidRoles.length > 0 && (
            <Notice role="alert" data-team-rebind-invalid="true">
              {rebindInspection.invalidRoles
                .map((item) =>
                  item.reason === "target_changed"
                    ? `${roleName(item.role)}所选的 ${item.value.replace(/^alias:/, "@").replace(/^model:/, "")} 现在是 ${targetName(item.newTarget)}，请确认`
                    : `${roleName(item.role)}所选的模型已不能使用，请重新选择`
                )
                .join("；")}
            </Notice>
          )}

          {showPendingInputSelector && (
            <div className="cv-field">
              <label htmlFor={`pending-action-${team.team_id}`}>还没执行的补充说明</label>
              <select
                id={`pending-action-${team.team_id}`}
                className="cv-select"
                data-select="pending-input-action"
                value={displayedPendingAction}
                onChange={(e) => {
                  setLocalResumeError(null);
                  setPendingActionState({
                    action: e.target.value as V2PendingInputAction | "",
                    comboKey: currentComboKey,
                  });
                }}
              >
                <option value="">请选择</option>
                <option value="migrate">交给新模型</option>
                <option value="discard">丢弃</option>
              </select>
            </div>
          )}

          {localResumeError && (
            <Notice role="alert" data-team-resume-error="true">
              {localResumeError}
            </Notice>
          )}

          <div className="cv-actions">
            {(planNeedsLoginAction(team.missing_providers) || team.missing_providers.length > 0) && (
              <button
                type="button"
                className="cv-btn"
                data-action="team-open-accounts"
                onClick={onOpenAccountsSettings}
              >
                登录账号
              </button>
            )}
            <button
              type="button"
              className="cv-btn"
              data-action="team-resume"
              disabled={busy}
              onClick={() => void handleResumeClick()}
            >
              继续
            </button>
          </div>
        </div>
      )}

      {team.status === "awaiting_approval" && (
        <div className="cv-todo" data-team-guide="awaiting_approval">
          <div className="cv-actions">
            <strong>有任务要你批准后才执行</strong>
            <span className="cv-spring" />
            <button
              type="button"
              className="cv-btn"
              data-action="team-jump-hostbar"
              onClick={() => (onViewApproval ? onViewApproval(team.team_id, "strict") : onJumpToHostBar())}
            >
              查看并批准
            </button>
          </div>
        </div>
      )}

      {(team.status === "awaiting_user" || team.status === "paused") && decisions.length > 0 && (
        <div className="cv-todo" data-team-guide="awaiting_user">
          <strong>{team.status === "paused" ? "协同已暂停，接下来怎么做" : "需要你决定接下来怎么做"}</strong>
          {team.error && <FailureNotice raw={team.error} onLogin={onOpenAccountsSettings} />}
          <input
            type="text"
            className="cv-input"
            data-input="team-decision-note"
            aria-label="补充说明"
            placeholder="补充说明"
            value={decisionNote}
            onChange={(e) => setDecisionNote(e.target.value)}
            {...noteIme.handlers}
          />
          <div className="cv-actions">
            {choices.map((d) => (
              <button
                key={`${d.decision}:${d.featureId ?? ""}`}
                type="button"
                className="cv-btn"
                data-team-decision={d.decision}
                data-team-decision-feature={d.featureId ?? undefined}
                disabled={busy}
                onClick={() => {
                  const note = decisionNote.trim() || undefined;
                  setDecisionNote("");
                  void onUserDecision(team.team_id, d.decision, d.featureId, note);
                }}
              >
                {decisionLabel(d, team)}
              </button>
            ))}
          </div>
        </div>
      )}

      {team.status === "awaiting_integration" && proposal && (
        <div className="cv-todo" data-team-guide="awaiting_integration">
          <strong>结果已就绪，等待你批准发布</strong>
          <dl className="cv-facts">
            <dt>发布到</dt>
            <dd>
              新分支 <code>{branchOf(proposal.candidate_branch)}</code>，{branchOf(proposal.target_branch)} 保持不变
            </dd>
            {changeSize(proposal.diff_stat) && (
              <>
                <dt>变更</dt>
                <dd>{changeSize(proposal.diff_stat)}</dd>
              </>
            )}
            <dt>测试</dt>
            <dd>{proposal.tests_run ? (proposal.tests_passed ? "已通过" : "没有通过") : "没有运行"}</dd>
          </dl>
          <div className="cv-actions">
            <button
              type="button"
              className="cv-btn"
              data-action="team-view-integration-diff"
              disabled={busy || !proposal.diff_complete}
              onClick={() => onInspectIntegrationDiff(team)}
            >
              查看变更
            </button>
            <button
              type="button"
              className="cv-btn"
              data-action="team-jump-hostbar"
              onClick={() => (onViewApproval ? onViewApproval(team.team_id, "integration") : onJumpToHostBar())}
            >
              去批准
            </button>
          </div>
        </div>
      )}

      {team.status === "completed" && (team.publish_receipt || proposal?.publish_ref) && (
        <div className="cv-published" data-team-guide="completed">
          已发布到新分支 <code>{branchOf(team.publish_receipt?.publish_ref ?? proposal?.publish_ref ?? "")}</code>
        </div>
      )}

      {team.status === "failed" && team.error && (
        <FailureNotice raw={team.error} onLogin={onOpenAccountsSettings} />
      )}
      {error && (
        <FailureNotice raw={error} fallback="操作没有成功" onLogin={onOpenAccountsSettings} data-team-error="true" />
      )}

      <div className="cv-team-foot">
        {confirmCancel ? (
          <>
            <span className="cv-notice-text">停止所有任务，并清除还没发布的改动？</span>
            <button
              type="button"
              className="cv-btn cv-danger"
              data-action="team-confirm-cancel"
              disabled={busy}
              onClick={() => {
                setConfirmCancel(false);
                void onCancelTeam(team.team_id, "cancelled from overview card");
              }}
            >
              停止协同
            </button>
            <button type="button" className="cv-btn" onClick={() => setConfirmCancel(false)}>
              继续进行
            </button>
          </>
        ) : (
          <>
            <button
              type="button"
              className="cv-quiet"
              data-action="team-open-workers"
              onClick={() => onOpenWorkersDrawer(team.team_id)}
            >
              查看详情
            </button>
            {!terminal && team.status !== "stopping" && (
              <button
                type="button"
                className="cv-quiet"
                data-action="team-cancel"
                disabled={busy}
                onClick={() => setConfirmCancel(true)}
              >
                停止
              </button>
            )}
          </>
        )}
      </div>
    </section>
  );
}
