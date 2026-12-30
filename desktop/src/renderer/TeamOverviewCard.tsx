import { useEffect, useMemo, useState } from "react";
import type {
  V2PendingInputAction,
  V2RoleBindingInput,
  V2RuntimeCatalog,
  V2TeamRun,
  V2TeamUserDecisionKind,
  V2TeamWorker,
} from "../shared/types";
import { useIme } from "./ime";
import { canChoose } from "./runtime";
import {
  availableUserDecisions,
  buildTeamResumePayload,
  countReviewFindings,
  FEATURE_STATUS_META,
  featureRoundLabel,
  formatResolvedTargetKey,
  inspectRebindSelections,
  isPendingInputActionRequiredError,
  isTeamTerminalStatus,
  loopPolicyLabel,
  parseWorkerReviewReport,
  planNeedsLoginAction,
  rebindComboKey,
  roleLabel,
  TEAM_STATUS_META,
  type ConfirmedRebindChoice,
  type ParsedReviewReport,
  type TeamSubstituteOption,
} from "./teamState";

export interface TeamOverviewCardProps {
  team: V2TeamRun;
  workers: V2TeamWorker[];
  catalog: V2RuntimeCatalog | null;
  strict: boolean;
  busy: boolean;
  error: string | null;
  onOpenWorkersDrawer: (teamId: string, workerId?: string) => void;
  onOpenAccountsSettings: () => void;
  onJumpToHostBar: () => void;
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

export function TeamOverviewCard({
  team,
  workers,
  catalog,
  strict,
  busy,
  error,
  onOpenWorkersDrawer,
  onOpenAccountsSettings,
  onJumpToHostBar,
  onInspectIntegrationDiff,
  onResumeTeam,
  onUserDecision,
  onCancelTeam,
}: TeamOverviewCardProps) {
  const statusMeta = TEAM_STATUS_META[team.status] ?? {
    label: team.status,
    tone: "idle" as const,
    active: false,
    terminal: false,
  };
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

  const teamWorkers = useMemo(
    () => workers.filter((w) => w.team_id === team.team_id),
    [workers, team.team_id]
  );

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
        label: `@${a.alias} (${a.harness} · ${a.model_id}${a.effort ? ` · ${a.effort}` : ""})`,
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
        label: `${m.harness} / ${m.display_name || m.model_id}`,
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
      setLocalResumeError(built.error);
      return;
    }
    setLocalResumeError(null);
    await onResumeTeam(team.team_id, built.roleBindings, built.pendingInputAction);
  };

  const roleEntries = Object.entries(team.role_bindings ?? {});
  const proposal = team.integration_proposal;

  return (
    <section
      className="team-overview-card"
      data-team-overview={team.team_id}
      data-team-status={team.status}
      aria-label={`多 Agent 协同总览 ${team.team_id}`}
    >
      <div className="team-overview-head">
        <div className="team-overview-title-row">
          <span
            className={`team-status-pill ${statusMeta.tone}`}
            data-team-status-badge={team.status}
          >
            <span className="team-pulse-dot" aria-hidden="true" />
            <span>{statusMeta.label}</span>
          </span>
          <span className="team-overview-goal">{team.goal}</span>
        </div>

        <div className="team-overview-actions">
          <button
            type="button"
            className="ghost v2-xs-btn"
            data-action="team-open-workers"
            onClick={() => onOpenWorkersDrawer(team.team_id)}
          >
            查看 Workers ({teamWorkers.length})
          </button>
          {!terminal &&
            (confirmCancel ? (
              <>
                <button
                  type="button"
                  className="v2-mini-btn danger"
                  data-action="team-confirm-cancel"
                  disabled={busy}
                  onClick={() => {
                    setConfirmCancel(false);
                    void onCancelTeam(team.team_id, "cancelled from overview card");
                  }}
                >
                  确认取消
                </button>
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  onClick={() => setConfirmCancel(false)}
                >
                  保留
                </button>
              </>
            ) : (
              <button
                type="button"
                className="ghost v2-xs-btn"
                data-action="team-cancel"
                disabled={busy}
                onClick={() => setConfirmCancel(true)}
              >
                取消协同
              </button>
            ))}
        </div>
      </div>

      <div className="team-overview-meta">
        <code>{team.team_id}</code>
        <span>策略：{loopPolicyLabel(team.loop_policy)}</span>
        <span>目标分支：{team.target_branch}</span>
        <span>修审上限：{team.max_review_rounds} 轮</span>
        {team.template_id && <span>模板：{team.template_id}</span>}
      </div>

      {roleEntries.length > 0 && (
        <div className="team-role-pills" data-team-role-bindings="true">
          {roleEntries.map(([role, rb]) => (
            <span key={role} className="team-role-pill" data-team-role={role}>
              <strong>{roleLabel(role)}</strong>
              <span>
                {rb.alias ? `@${rb.alias} · ` : ""}
                {rb.harness}/{rb.model}
                {rb.effort ? ` (${rb.effort})` : ""}
              </span>
            </span>
          ))}
        </div>
      )}

      {/* Per-Feature Pipeline Progress */}
      {team.features.length > 0 && (
        <div className="team-feature-list" data-team-features="true">
          {team.features.map((feat) => {
            const fMeta = FEATURE_STATUS_META[feat.status] ?? {
              label: feat.status,
              tone: "idle" as const,
            };
            const review: ParsedReviewReport | null = feat.latest_review
              ? (parseWorkerReviewReport(feat.latest_review) ?? feat.latest_review)
              : null;
            const counts = countReviewFindings(review);
            const implRb = team.role_bindings[feat.role] ?? team.role_bindings.implementer;
            const revRb = team.role_bindings.reviewer;
            const implDone =
              feat.status === "reviewing" ||
              feat.status === "passed" ||
              Boolean(feat.commit_sha);
            const reviewExpanded = expandedReviewFeat === feat.feature_id;

            return (
              <div
                key={feat.feature_id}
                className="team-feature-row"
                data-team-feature={feat.feature_id}
                data-feature-status={feat.status}
              >
                <div className="team-feature-top">
                  <div className="team-feature-title">
                    <span>{feat.title}</span>
                    <code className="v2-muted-note">{feat.feature_id}</code>
                  </div>
                  <div className="team-feature-badges">
                    <span className={`team-status-pill ${fMeta.tone}`}>{fMeta.label}</span>
                    <span className="v2-tag" data-feature-round={featureRoundLabel(feat)}>
                      {featureRoundLabel(feat)}
                    </span>
                    {review && (
                      <span
                        className={`v2-tag ${review.verdict === "PASS" ? "ok" : ""}`}
                        data-feature-verdict={review.verdict}
                      >
                        {review.verdict}
                      </span>
                    )}
                    {review && counts.p0 > 0 && (
                      <span className="team-severity-chip p0" data-severity="P0">
                        P0×{counts.p0}
                      </span>
                    )}
                    {review && counts.p1 > 0 && (
                      <span className="team-severity-chip p1" data-severity="P1">
                        P1×{counts.p1}
                      </span>
                    )}
                    {review && counts.p2 > 0 && (
                      <span className="team-severity-chip p2" data-severity="P2">
                        P2×{counts.p2}
                      </span>
                    )}
                  </div>
                </div>

                <div className="team-pipeline-steps">
                  <span
                    className={`team-pipe-node ${
                      feat.status === "implementing" || feat.status === "fixing"
                        ? "active"
                        : implDone
                          ? "done"
                          : ""
                    }`}
                  >
                    实现：{implRb ? implRb.alias || implRb.model : roleLabel(feat.role)}
                  </span>
                  <span aria-hidden="true">→</span>
                  <span
                    className={`team-pipe-node ${
                      feat.status === "reviewing"
                        ? "active"
                        : review?.verdict === "PASS"
                          ? "done"
                          : review?.verdict === "CHANGES_REQUESTED"
                            ? "warn"
                            : ""
                    }`}
                  >
                    审查：{revRb ? revRb.alias || revRb.model : "Reviewer"}
                  </span>
                  {feat.commit_sha && (
                    <span className="v2-muted-note">commit {feat.commit_sha.slice(0, 8)}</span>
                  )}
                  {feat.implementer_worker_id && (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      onClick={() =>
                        onOpenWorkersDrawer(team.team_id, feat.implementer_worker_id ?? undefined)
                      }
                    >
                      实现日志
                    </button>
                  )}
                  {feat.reviewer_worker_id && (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      onClick={() =>
                        onOpenWorkersDrawer(team.team_id, feat.reviewer_worker_id ?? undefined)
                      }
                    >
                      审查日志
                    </button>
                  )}
                  {review && review.findings.length > 0 && (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action={`toggle-findings-${feat.feature_id}`}
                      onClick={() =>
                        setExpandedReviewFeat(reviewExpanded ? null : feat.feature_id)
                      }
                    >
                      {reviewExpanded
                        ? "收起发现"
                        : `查看 ${counts.total} 项审查发现${review.findings_truncated ? "（已截断）" : ""}`}
                    </button>
                  )}
                </div>

                {review && (
                  <div className="v2-muted-note" data-feature-review-summary={feat.feature_id}>
                    {review.summary}
                    {review.verdict_overridden ? "（存在 P0/P1，系统已强制判为 CHANGES_REQUESTED）" : ""}
                    {review.findings_truncated
                      ? `（共 ${review.total_findings_count} 项发现，仅展示优先排序后的前 ${review.findings.length} 项）`
                      : ""}
                  </div>
                )}

                {review && reviewExpanded && review.findings.length > 0 && (
                  <div className="team-review-findings" data-feature-findings={feat.feature_id}>
                    {review.findings.map((finding, idx) => (
                      <div key={idx} className="team-finding-item">
                        <div className="team-finding-head">
                          <span
                            className={`team-severity-chip ${finding.severity.toLowerCase()}`}
                          >
                            {finding.severity}
                          </span>
                          <span className="team-finding-loc">
                            {finding.file}
                            {finding.line !== null && finding.line !== undefined
                              ? `:${finding.line}`
                              : ""}
                          </span>
                        </div>
                        <div>{finding.issue}</div>
                        {finding.suggestion && (
                          <div className="team-finding-suggestion">建议：{finding.suggestion}</div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {feat.error && (
                  <div className="v2-warn-line" role="alert">
                    {feat.error}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Status-specific guide: awaiting_auth */}
      {team.status === "awaiting_auth" && (
        <div className="team-guide-box" data-team-guide="awaiting_auth">
          <div className="team-guide-title">
            模型/登录预检拦截（系统绝不静默替换模型）
          </div>
          {team.error && <div className="v2-muted-note">{team.error}</div>}
          <ul className="team-preflight-issues">
            {(team.unresolved_roles ?? []).map((u, idx) => (
              <li key={`u-${idx}`}>
                <strong>{roleLabel(u.role)}</strong>
                {u.token ? ` (${u.token})` : ""}：{u.reason}
              </li>
            ))}
            {team.missing_providers.map((m, idx) => (
              <li key={`m-${idx}`}>
                <strong>{roleLabel(m.role)}</strong> → {m.alias ?? `${m.harness}/${m.model}`}：
                {m.reason}
              </li>
            ))}
          </ul>

          {missingRoles.length > 0 && (substituteOptions.length > 0 || rebindInspection.invalidRoles.length > 0) && (
            <div className="team-rebind-grid" data-team-rebind="true">
              {missingRoles.map((role) => {
                const chosen = rebindMap[role];
                const invalid = rebindInspection.invalidRoles.find((x) => x.role === role);
                const selectVal =
                  chosen && substituteOptions.some((o) => o.value === chosen.value) && !invalid
                    ? chosen.value
                    : "";
                return (
                  <div key={role} className="team-rebind-row">
                    <label htmlFor={`rebind-${team.team_id}-${role}`}>
                      {roleLabel(role)} 替补
                    </label>
                    <select
                      id={`rebind-${team.team_id}-${role}`}
                      className="v2-compact-select"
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
                      <option value="">保持原绑定（登录后直接恢复）</option>
                      {substituteOptions.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                    {invalid && (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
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
                        {invalid.reason === "target_changed" ? "确认新目标" : "清除失效选择"}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {rebindInspection.invalidRoles.length > 0 && (
            <div className="v2-warn-line" role="alert" data-team-rebind-invalid="true">
              {rebindInspection.invalidRoles
                .map((item) =>
                  item.reason === "target_changed"
                    ? `${roleLabel(item.role)} 已选替补 (${item.value}) 已指向新模型 ${item.newTarget}，请点击「确认新目标」或重选后再恢复`
                    : `${roleLabel(item.role)} 已选替补 (${item.value}) 已在最新目录/安全策略中失效，请重新选择或清除后再恢复`
                )
                .join("；")}
            </div>
          )}

          {showPendingInputSelector && (
            <div className="team-rebind-row">
              <label htmlFor={`pending-action-${team.team_id}`}>
                待处理输入策略{pendingActionRequired ? "（必选）" : ""}
              </label>
              <select
                id={`pending-action-${team.team_id}`}
                className="v2-compact-select"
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
                <option value="">
                  {pendingActionRequired
                    ? "请选择：迁移或丢弃未消费输入…"
                    : "默认不提交策略（存在未消费输入时将提示确认）"}
                </option>
                <option value="migrate">migrate（将未消费输入迁移到新绑定）</option>
                <option value="discard">discard（丢弃未消费旧输入）</option>
              </select>
            </div>
          )}

          {localResumeError && (
            <div className="v2-warn-line" role="alert" data-team-resume-error="true">
              {localResumeError}
            </div>
          )}

          <div className="team-preflight-actions">
            {(planNeedsLoginAction(team.missing_providers) ||
              team.missing_providers.length > 0) && (
              <button
                type="button"
                className="ghost v2-xs-btn"
                data-action="team-open-accounts"
                onClick={onOpenAccountsSettings}
              >
                前往订阅账号登录
              </button>
            )}
            <button
              type="button"
              className="primary v2-xs-btn"
              data-action="team-resume"
              disabled={busy}
              onClick={() => void handleResumeClick()}
            >
              {busy ? "恢复中…" : "恢复执行 (v2.team.resume)"}
            </button>
          </div>
        </div>
      )}

      {/* Status-specific guide: awaiting_approval */}
      {team.status === "awaiting_approval" && (
        <div className="team-guide-box" data-team-guide="awaiting_approval">
          <div className="team-guide-title">高敏项目逐任务审批等待中</div>
          <div className="v2-muted-note">
            当前 Worker 任务正在等待顶部安全条（HostBar）中的逐任务审批确认。
          </div>
          <div className="team-preflight-actions">
            <button
              type="button"
              className="primary v2-xs-btn"
              data-action="team-jump-hostbar"
              onClick={onJumpToHostBar}
            >
              定位顶部安全审批条 (F6)
            </button>
          </div>
        </div>
      )}

      {/* Status-specific guide: awaiting_user / paused */}
      {(team.status === "awaiting_user" || team.status === "paused") && decisions.length > 0 && (
        <div className="team-guide-box" data-team-guide="awaiting_user">
          <div className="team-guide-title">
            {team.status === "paused"
              ? "协同已暂停，等待你的决定"
              : "达到修审/编排边界，等待用户拍板"}
          </div>
          {team.error && <div className="v2-muted-note">{team.error}</div>}
          <input
            type="text"
            className="team-decision-note"
            data-input="team-decision-note"
            placeholder="可选：附带补充说明或纠偏备注…"
            value={decisionNote}
            onChange={(e) => setDecisionNote(e.target.value)}
            {...noteIme.handlers}
          />
          <div className="team-decision-bar">
            {decisions.map((d) => (
              <button
                key={`${d.decision}:${d.featureId ?? ""}`}
                type="button"
                className={
                  d.tone === "primary"
                    ? "primary v2-xs-btn"
                    : d.tone === "danger"
                      ? "v2-mini-btn danger"
                      : "ghost v2-xs-btn"
                }
                data-team-decision={d.decision}
                data-team-decision-feature={d.featureId ?? undefined}
                title={d.description}
                disabled={busy}
                onClick={() => {
                  const note = decisionNote.trim() || undefined;
                  setDecisionNote("");
                  void onUserDecision(team.team_id, d.decision, d.featureId, note);
                }}
              >
                {d.label}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Status-specific guide: awaiting_integration */}
      {team.status === "awaiting_integration" && proposal && (
        <div className="team-guide-box integration" data-team-guide="awaiting_integration">
          <div className="team-guide-title">
            候选集成就绪，待通过顶部 HostBar CAS 审批发布独立候选分支（目标分支与工作树保持不变）
          </div>
          <div className="team-overview-meta">
            <span>
              基线 <code>{proposal.target_branch}</code>（不变） ← 候选{" "}
              <code>{proposal.candidate_branch}</code>
            </span>
            <span>
              候选 SHA：<code>{proposal.candidate_sha.slice(0, 12)}</code>
            </span>
            <span>
              组合测试：
              {proposal.tests_run && proposal.tests_passed ? "已通过" : "未通过"}
              {proposal.test_digest ? ` (${proposal.test_digest.slice(0, 12)}…)` : ""}
            </span>
            {proposal.diff_stat && <span>变更：{proposal.diff_stat}</span>}
          </div>
          <div className="team-preflight-actions">
            <button
              type="button"
              className="primary v2-xs-btn"
              data-action="team-view-integration-diff"
              disabled={busy || !proposal.diff_complete}
              onClick={() => onInspectIntegrationDiff(team)}
            >
              查看完整集成 Diff
            </button>
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-jump-hostbar"
              onClick={onJumpToHostBar}
            >
              定位顶部审批条 (F6)
            </button>
          </div>
        </div>
      )}

      {/* Completed publish receipt */}
      {team.status === "completed" && (team.publish_receipt || proposal?.publish_ref) && (
        <div className="team-guide-box completed" data-team-guide="completed">
          <div className="team-guide-title">
            独立候选分支已发布完成（目标分支与工作树保持不变）
          </div>
          <div className="team-overview-meta">
            <span>
              发布引用：
              <code>{team.publish_receipt?.publish_ref ?? proposal?.publish_ref}</code>
            </span>
            <span>
              校验基线分支：
              <code>{team.publish_receipt?.target_branch ?? proposal?.target_branch}</code>
            </span>
            <span>
              提交：
              <code>
                {(team.publish_receipt?.candidate_sha ?? proposal?.merged_sha ?? "").slice(0, 12)}
              </code>
            </span>
          </div>
        </div>
      )}

      {team.status === "failed" && team.error && (
        <div className="v2-warn-line" role="alert">
          {team.error}
        </div>
      )}

      {error && (
        <div className="v2-warn-line" role="alert" data-team-error="true">
          {error}
        </div>
      )}
    </section>
  );
}
