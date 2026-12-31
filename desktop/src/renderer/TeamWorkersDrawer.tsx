import { useEffect, useMemo, useRef, useState } from "react";
import type {
  V2Project,
  V2RoleBindingInput,
  V2RuntimeCatalog,
  V2TeamLoopPolicy,
  V2TeamRun,
  V2TeamTemplate,
  V2TeamTemplateSaveInput,
  V2TeamWorker,
  V2TeamWorkerMessage,
} from "../shared/types";
import { useIme } from "./ime";
import { MarkdownView } from "./MarkdownView";
import { featureNameUnder } from "./teamFeatures";
import {
  buildWorkerScopeKey,
  classifyWorkerMessage,
  clearSteerDraftIfVersion,
  clearTemplateDraftIfMatching,
  countReviewFindings,
  defaultTemplateEditorDraft,
  describeTeamError,
  filterMessagesForWorker,
  LOOP_POLICY_META,
  loopPolicyLabel,
  parseWorkerReviewReport,
  roleLabel,
  TEAM_STATUS_META,
  validateTeamTemplateForm,
  WORKER_STATUS_META,
  type ParsedReviewReport,
  type TemplateEditorDraft,
  type VersionedSteerDraft,
} from "./teamState";

const WORKER_MSG_WINDOW_STEP = 120;

export interface TeamWorkersDrawerProps {
  project: V2Project | null;
  pairedRemote: boolean;
  teams: V2TeamRun[];
  teamsTruncated: boolean;
  loadingMoreTeams: boolean;
  teamsError: string | null;
  teamsSupplementError: string | null;
  selectedTeamId: string | null;
  workers: V2TeamWorker[];
  selectedWorkerId: string | null;
  messages: V2TeamWorkerMessage[];
  messagesOwnerWorkerId: string | null;
  messagesHasMoreAfter: boolean;
  messagesError: string | null;
  loadingMessages: boolean;
  templates: V2TeamTemplate[];
  catalog: V2RuntimeCatalog | null;
  busy: boolean;
  onSelectTeam: (teamId: string) => void;
  onSelectWorker: (workerId: string) => void;
  onRefreshTeam: (teamId: string) => Promise<void>;
  onRetryTeams: () => void;
  onLoadMoreTeams: () => void;
  onRetryMessages: (workerId: string) => void;
  onLoadMoreMessages: (workerId: string) => void;
  onSteerWorker: (workerId: string, message: string) => Promise<boolean>;
  onPauseWorker: (workerId: string, resume: boolean) => Promise<void>;
  onDiscardWorker: (workerId: string, reason?: string) => Promise<void>;
  onSaveTemplate: (input: V2TeamTemplateSaveInput) => Promise<V2TeamTemplate | null>;
  onDeleteTemplate: (templateId: string, projectId: string) => Promise<boolean>;
  onInspectIntegrationDiff: (team: V2TeamRun) => void;
  onInspectWorkspaceDiff: () => void;
  onViewApproval?: (teamId: string, kind: "strict" | "integration") => void;
  onOpenTeamConversation?: (teamId: string) => void;
  onStatus: (text: string) => void;
}

function findTeamOverviewCard(teamId: string): HTMLElement | null {
  const cards = Array.from(document.querySelectorAll<HTMLElement>("[data-team-overview]"));
  return cards.find((el) => el.dataset.teamOverview === teamId) ?? null;
}

export function TeamWorkersDrawer({
  project,
  pairedRemote,
  teams,
  teamsTruncated,
  loadingMoreTeams,
  teamsError,
  teamsSupplementError,
  selectedTeamId,
  workers,
  selectedWorkerId,
  messages,
  messagesOwnerWorkerId,
  messagesHasMoreAfter,
  messagesError,
  loadingMessages,
  templates,
  catalog,
  busy,
  onSelectTeam,
  onSelectWorker,
  onRefreshTeam,
  onRetryTeams,
  onLoadMoreTeams,
  onRetryMessages,
  onLoadMoreMessages,
  onSteerWorker,
  onPauseWorker,
  onDiscardWorker,
  onSaveTemplate,
  onDeleteTemplate,
  onInspectIntegrationDiff,
  onInspectWorkspaceDiff,
  onViewApproval,
  onOpenTeamConversation,
  onStatus,
}: TeamWorkersDrawerProps) {
  const [steerDrafts, setSteerDrafts] = useState<Record<string, VersionedSteerDraft>>({});
  const [steerSendingByKey, setSteerSendingByKey] = useState<Record<string, boolean>>({});
  const [steerErrorByKey, setSteerErrorByKey] = useState<Record<string, string | null>>({});
  const [confirmDiscardId, setConfirmDiscardId] = useState<string | null>(null);
  const [confirmDeleteTplId, setConfirmDeleteTplId] = useState<string | null>(null);
  const [showTemplateMgr, setShowTemplateMgr] = useState(false);
  const [visibleMsgLimit, setVisibleMsgLimit] = useState(WORKER_MSG_WINDOW_STEP);

  const [tplDraftsByProject, setTplDraftsByProject] = useState<
    Record<string, TemplateEditorDraft>
  >({});
  const [tplBusyByProject, setTplBusyByProject] = useState<Record<string, boolean>>({});
  const [tplErrorByProject, setTplErrorByProject] = useState<Record<string, string | null>>({});
  const tplSaveGenRef = useRef<Map<string, number>>(new Map());
  const liveProjectIdRef = useRef<string | null>(project?.project_id ?? null);
  liveProjectIdRef.current = project?.project_id ?? null;

  const activeProjectId = project?.project_id ?? null;
  const curTplDraft = activeProjectId
    ? (tplDraftsByProject[activeProjectId] ?? defaultTemplateEditorDraft())
    : defaultTemplateEditorDraft();
  const tplBusy = activeProjectId ? Boolean(tplBusyByProject[activeProjectId]) : false;
  const templateError = activeProjectId ? (tplErrorByProject[activeProjectId] ?? null) : null;

  const updateTplDraft = (patch: Partial<Omit<TemplateEditorDraft, "version">>) => {
    if (!activeProjectId) return;
    setTplDraftsByProject((prev) => {
      const cur = prev[activeProjectId] ?? defaultTemplateEditorDraft();
      return {
        ...prev,
        [activeProjectId]: { ...cur, ...patch, version: cur.version + 1 },
      };
    });
    setTplErrorByProject((prev) => ({ ...prev, [activeProjectId]: null }));
  };

  const steerIme = useIme();
  const tplIme = useIme();
  const msgEndRef = useRef<HTMLDivElement | null>(null);

  const activeTeam = useMemo(
    () => teams.find((t) => t.team_id === selectedTeamId) ?? teams[0] ?? null,
    [teams, selectedTeamId]
  );

  const teamWorkers = useMemo(
    () => (activeTeam ? workers.filter((w) => w.team_id === activeTeam.team_id) : []),
    [workers, activeTeam]
  );

  const activeWorker = useMemo(
    () => teamWorkers.find((w) => w.worker_id === selectedWorkerId) ?? teamWorkers[0] ?? null,
    [teamWorkers, selectedWorkerId]
  );

  const workerScopeKey = useMemo(
    () =>
      buildWorkerScopeKey(
        project?.project_id ?? null,
        activeTeam?.team_id ?? null,
        activeWorker?.worker_id ?? null
      ),
    [project?.project_id, activeTeam?.team_id, activeWorker?.worker_id]
  );

  const curSteerDraft = workerScopeKey
    ? (steerDrafts[workerScopeKey] ?? { text: "", version: 0 })
    : { text: "", version: 0 };
  const steerText = curSteerDraft.text;
  const steerSending = workerScopeKey ? Boolean(steerSendingByKey[workerScopeKey]) : false;
  const steerError = workerScopeKey ? (steerErrorByKey[workerScopeKey] ?? null) : null;

  // Strictly filter messages to active `(team_id, worker_id)` + matching owner.
  const ownedMessages = useMemo(
    () =>
      filterMessagesForWorker(
        messages,
        messagesOwnerWorkerId,
        activeTeam?.team_id ?? null,
        activeWorker?.worker_id ?? null
      ),
    [messages, messagesOwnerWorkerId, activeTeam?.team_id, activeWorker?.worker_id]
  );

  const hiddenOlderCount = Math.max(0, ownedMessages.length - visibleMsgLimit);
  const displayedMessages = useMemo(
    () => (hiddenOlderCount > 0 ? ownedMessages.slice(hiddenOlderCount) : ownedMessages),
    [ownedMessages, hiddenOlderCount]
  );

  useEffect(() => {
    setConfirmDiscardId(null);
    setVisibleMsgLimit(WORKER_MSG_WINDOW_STEP);
  }, [workerScopeKey]);

  useEffect(() => {
    setConfirmDeleteTplId(null);
  }, [activeProjectId, showTemplateMgr]);

  useEffect(() => {
    if (!confirmDeleteTplId) return;
    requestAnimationFrame(() => {
      document
        .querySelector<HTMLElement>("[data-confirm-delete-template]")
        ?.scrollIntoView({ block: "nearest" });
    });
  }, [confirmDeleteTplId]);

  useEffect(() => {
    msgEndRef.current?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [displayedMessages.length, workerScopeKey]);

  const aliasSuggestions = useMemo(
    () => (catalog?.aliases ?? []).map((a) => a.alias),
    [catalog]
  );

  const activeWorkerReport: ParsedReviewReport | null = useMemo(() => {
    if (!activeWorker || activeWorker.role !== "reviewer" || !activeWorker.report_json) {
      return null;
    }
    return parseWorkerReviewReport(activeWorker.report_json);
  }, [activeWorker]);

  const workerMeta = activeWorker
    ? (WORKER_STATUS_META[activeWorker.status] ?? {
        label: "未知",
        tone: "idle" as const,
        terminal: false,
      })
    : null;

  const teamMeta = activeTeam
    ? (TEAM_STATUS_META[activeTeam.status] ?? {
        label: "未知",
        tone: "idle" as const,
        active: false,
        terminal: false,
      })
    : null;

  const activeWorkerFeatureLabel = useMemo(() => {
    if (!activeTeam || !activeWorker?.feature_id) return null;
    const idx = activeTeam.features.findIndex((f) => f.feature_id === activeWorker.feature_id);
    if (idx < 0) return null;
    return featureNameUnder(activeTeam.goal, activeTeam.features[idx], idx);
  }, [activeTeam, activeWorker?.feature_id]);

  const [teamInCurrentConversation, setTeamInCurrentConversation] = useState(false);

  // Only inspect the DOM for in-conversation focus when the host did not provide `onOpenTeamConversation`.
  useEffect(() => {
    if (onOpenTeamConversation) {
      setTeamInCurrentConversation(false);
      return;
    }
    const teamId = activeTeam?.team_id ?? null;
    if (!teamId) {
      setTeamInCurrentConversation(false);
      return;
    }
    const check = () => {
      setTeamInCurrentConversation(Boolean(findTeamOverviewCard(teamId)));
    };
    check();
    const root = document.querySelector(".workbench-canvas") ?? document.body;
    const observer = new MutationObserver(check);
    observer.observe(root, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["data-active-session", "data-team-overview"],
    });
    return () => observer.disconnect();
  }, [activeTeam?.team_id, onOpenTeamConversation]);

  const handleOpenTeamConversation = (teamId: string) => {
    if (onOpenTeamConversation) {
      onOpenTeamConversation(teamId);
      return;
    }
    const card = findTeamOverviewCard(teamId);
    if (card) {
      card.scrollIntoView({ block: "center", behavior: "auto" });
      const btn = card.querySelector<HTMLElement>("button:not(:disabled)");
      (btn ?? card).focus();
    }
  };

  const canOpenTeamConversation = Boolean(onOpenTeamConversation) || teamInCurrentConversation;

  const canSteer = Boolean(
    activeWorker &&
      workerScopeKey &&
      !pairedRemote &&
      !workerMeta?.terminal &&
      activeWorker.status !== "stopping"
  );

  const updateSteerDraft = (nextText: string) => {
    if (!workerScopeKey) return;
    setSteerDrafts((prev) => {
      const cur = prev[workerScopeKey];
      return {
        ...prev,
        [workerScopeKey]: { text: nextText, version: (cur?.version ?? 0) + 1 },
      };
    });
  };

  const handleSendSteer = async () => {
    if (!activeWorker || !workerScopeKey || !canSteer || steerSending) return;
    const capturedKey = workerScopeKey;
    const capturedWorkerId = activeWorker.worker_id;
    const capturedVersion = curSteerDraft.version;
    const trimmed = curSteerDraft.text.trim();
    if (!trimmed) return;

    setSteerSendingByKey((prev) => ({ ...prev, [capturedKey]: true }));
    setSteerErrorByKey((prev) => ({ ...prev, [capturedKey]: null }));
    try {
      const ok = await onSteerWorker(capturedWorkerId, trimmed);
      if (ok) {
        setSteerDrafts((prev) => clearSteerDraftIfVersion(prev, capturedKey, capturedVersion));
      }
    } catch (err) {
      setSteerErrorByKey((prev) => ({ ...prev, [capturedKey]: describeTeamError(err) }));
    } finally {
      setSteerSendingByKey((prev) => ({ ...prev, [capturedKey]: false }));
    }
  };

  const handleSaveTemplate = async () => {
    if (!project || pairedRemote || tplBusy) return;
    const capturedProjectId = project.project_id;
    const capturedDraft = curTplDraft;
    const roleBindings: Record<string, V2RoleBindingInput> = {};
    if (capturedDraft.lead.trim()) roleBindings.lead = parseBindingText(capturedDraft.lead.trim());
    if (capturedDraft.impl.trim()) {
      roleBindings.implementer = parseBindingText(capturedDraft.impl.trim());
    }
    if (capturedDraft.reviewer.trim()) {
      roleBindings.reviewer = parseBindingText(capturedDraft.reviewer.trim());
    }

    const check = validateTeamTemplateForm({
      projectId: capturedProjectId,
      name: capturedDraft.name,
      description: capturedDraft.desc,
      loopPolicy: capturedDraft.policy,
      maxReviewRounds: capturedDraft.maxRounds,
      roleBindings,
    });
    if (!check.ok) {
      setTplErrorByProject((prev) => ({ ...prev, [capturedProjectId]: check.error }));
      return;
    }

    const saveGen = (tplSaveGenRef.current.get(capturedProjectId) ?? 0) + 1;
    tplSaveGenRef.current.set(capturedProjectId, saveGen);
    setTplBusyByProject((prev) => ({ ...prev, [capturedProjectId]: true }));
    setTplErrorByProject((prev) => ({ ...prev, [capturedProjectId]: null }));
    try {
      const saved = await onSaveTemplate(check.payload);
      const stillLatest = tplSaveGenRef.current.get(capturedProjectId) === saveGen;
      const stillSameProject = liveProjectIdRef.current === capturedProjectId;
      if (!stillLatest || !stillSameProject) return;
      if (saved) {
        setTplDraftsByProject((prev) =>
          clearTemplateDraftIfMatching(prev, capturedProjectId, capturedDraft.version)
        );
        onStatus(`已保存预设「${saved.name}」`);
      }
    } catch (err) {
      if (
        tplSaveGenRef.current.get(capturedProjectId) === saveGen &&
        liveProjectIdRef.current === capturedProjectId
      ) {
        setTplErrorByProject((prev) => ({ ...prev, [capturedProjectId]: describeTeamError(err) }));
      }
    } finally {
      if (tplSaveGenRef.current.get(capturedProjectId) === saveGen) {
        setTplBusyByProject((prev) => ({ ...prev, [capturedProjectId]: false }));
      }
    }
  };

  if (pairedRemote) {
    return (
      <div className="empty-state" data-team-drawer-disabled="paired-remote">
        <p>当前远程设备不支持在本地运行协同</p>
      </div>
    );
  }

  const visibleError = steerError || templateError;

  return (
    <div className="team-drawer" data-team-drawer="true">
      <div className="team-drawer-top">
        <div className="team-drawer-select-row">
          {teams.length > 0 ? (
            <select
              aria-label="选择协同任务"
              data-select="team-run"
              className="v2-compact-select"
              value={activeTeam?.team_id ?? ""}
              onChange={(e) => onSelectTeam(e.target.value)}
            >
              {teams.map((t) => (
                <option key={t.team_id} value={t.team_id}>
                  {t.goal.slice(0, 44)}
                </option>
              ))}
            </select>
          ) : (
            <span className="v2-muted-note" style={{ flex: 1 }}>
              协同
            </span>
          )}
          {activeTeam && (
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-refresh"
              disabled={busy}
              onClick={() => void onRefreshTeam(activeTeam.team_id)}
            >
              刷新
            </button>
          )}
          <button
            type="button"
            className={`ghost v2-xs-btn ${showTemplateMgr ? "active" : ""}`}
            data-action="team-toggle-templates"
            onClick={() => setShowTemplateMgr((v) => !v)}
          >
            预设
          </button>
        </div>

        {activeTeam && teamMeta && (
          <div
            className={`team-overall-bar ${teamMeta.tone}`}
            data-team-overall-status={activeTeam.status}
          >
            <div className="team-overall-head">
              <span className="v2-muted-note">协同状态</span>
              <span className={`team-status-pill ${teamMeta.tone}`}>
                {teamMeta.tone === "running" && (
                  <span className="team-pulse-dot" aria-hidden="true" />
                )}
                {teamMeta.label}
              </span>
              {activeTeam.features.length > 0 && (
                <span className="v2-muted-note">
                  {activeTeam.features.filter((f) => f.status === "passed").length}/
                  {activeTeam.features.length} 项完成
                </span>
              )}
            </div>
            {activeTeam.status === "awaiting_approval" && (
              <div className="team-overall-action">
                <span>需在顶部批准后继续</span>
                {onViewApproval && (
                  <button
                    type="button"
                    className="primary v2-xs-btn"
                    data-action="team-drawer-jump-approval"
                    onClick={() => onViewApproval(activeTeam.team_id, "strict")}
                  >
                    查看批准
                  </button>
                )}
              </div>
            )}
            {activeTeam.status === "awaiting_integration" && (
              <div className="team-overall-action">
                <span>结果已就绪，请先查看变更</span>
                <div className="team-overview-actions">
                  <button
                    type="button"
                    className={onViewApproval ? "ghost v2-xs-btn" : "primary v2-xs-btn"}
                    data-action="team-drawer-inspect-integration"
                    onClick={() => onInspectIntegrationDiff(activeTeam)}
                  >
                    查看变更
                  </button>
                  {onViewApproval && (
                    <button
                      type="button"
                      className="primary v2-xs-btn"
                      data-action="team-drawer-jump-approval"
                      onClick={() => onViewApproval(activeTeam.team_id, "integration")}
                    >
                      查看批准
                    </button>
                  )}
                </div>
              </div>
            )}
            {activeTeam.status === "awaiting_user" && (
              <div className="team-overall-action">
                <span>等待你在对话中确认</span>
                {canOpenTeamConversation && (
                  <button
                    type="button"
                    className="primary v2-xs-btn"
                    data-action="team-drawer-focus-overview"
                    onClick={() => handleOpenTeamConversation(activeTeam.team_id)}
                  >
                    去对话处理
                  </button>
                )}
              </div>
            )}
            {activeTeam.status === "awaiting_auth" && (
              <div className="team-overall-action">
                <span>部分成员需要登录或更换账号</span>
                {canOpenTeamConversation && (
                  <button
                    type="button"
                    className="primary v2-xs-btn"
                    data-action="team-drawer-focus-overview"
                    onClick={() => handleOpenTeamConversation(activeTeam.team_id)}
                  >
                    去对话处理
                  </button>
                )}
              </div>
            )}
          </div>
        )}

        {teamsTruncated && (
          <div className="v2-muted-note" data-team-list-truncated="true">
            <span>
              {teamsSupplementError
                ? "部分历史记录尚未加载，可重试或加载更多"
                : "还有更早的协同记录"}
            </span>{" "}
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-load-more-history"
              disabled={loadingMoreTeams}
              onClick={onLoadMoreTeams}
            >
              {loadingMoreTeams ? "加载中" : "加载更多"}
            </button>
          </div>
        )}

        {teamsSupplementError && (
          <div className="v2-warn-line" role="alert" data-team-supplement-error="true">
            <span>部分待处理记录加载失败</span>{" "}
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-retry-supplement"
              onClick={onRetryTeams}
            >
              重试
            </button>
            <details>
              <summary>详情</summary>
              <span>{teamsSupplementError}</span>
            </details>
          </div>
        )}

        {teamsError && (
          <div className="v2-warn-line" role="alert" data-team-list-error="true">
            <span>协同列表加载失败</span>{" "}
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-retry-list"
              onClick={onRetryTeams}
            >
              重试
            </button>
            <details>
              <summary>详情</summary>
              <span>{teamsError}</span>
            </details>
          </div>
        )}

        {showTemplateMgr && (
          <div className="team-template-editor" data-team-template-manager="true">
            <strong>协同预设</strong>
            <div className="team-template-list">
              {templates.map((tpl) => (
                <div
                  key={tpl.template_id}
                  className="team-template-item"
                  data-template-item={tpl.template_id}
                >
                  <div className="team-template-item-row">
                    <div>
                      <strong>{tpl.name}</strong>
                      {tpl.builtin && <span className="v2-tag">内置</span>}
                      <div className="v2-muted-note">
                        {loopPolicyLabel(tpl.loop_policy)} · {tpl.max_review_rounds} 轮 ·{" "}
                        {Object.entries(tpl.role_bindings)
                          .map(([r, b]) => `${roleLabel(r)} ${b.alias ?? b.model}`)
                          .join(" / ")}
                      </div>
                    </div>
                    {!tpl.builtin && project && confirmDeleteTplId !== tpl.template_id && (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        data-action={`delete-template-${tpl.template_id}`}
                        disabled={tplBusy}
                        onClick={() => setConfirmDeleteTplId(tpl.template_id)}
                      >
                        删除
                      </button>
                    )}
                  </div>
                  {!tpl.builtin && project && confirmDeleteTplId === tpl.template_id && (
                    <div
                      className="team-template-confirm"
                      role="alert"
                      data-confirm-delete-template={tpl.template_id}
                    >
                      <div>
                        确认从项目「{project.name}」删除预设「{tpl.name}」？此操作不可撤销，不会影响进行中或已完成的协同。
                      </div>
                      <div className="team-overview-actions">
                        <button
                          type="button"
                          className="v2-mini-btn danger"
                          data-action={`confirm-delete-template-${tpl.template_id}`}
                          disabled={tplBusy}
                          onClick={() => {
                            setConfirmDeleteTplId(null);
                            void onDeleteTemplate(tpl.template_id, project.project_id);
                          }}
                        >
                          确认删除
                        </button>
                        <button
                          type="button"
                          className="ghost v2-xs-btn"
                          data-action={`cancel-delete-template-${tpl.template_id}`}
                          onClick={() => setConfirmDeleteTplId(null)}
                        >
                          取消
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>

            {project && (
              <>
                <div className="team-template-field">
                  <label htmlFor="tpl-name">新建预设</label>
                  <input
                    id="tpl-name"
                    data-input="template-name"
                    placeholder="预设名称"
                    value={curTplDraft.name}
                    onChange={(e) => updateTplDraft({ name: e.target.value })}
                    {...tplIme.handlers}
                  />
                </div>
                <div className="team-template-field">
                  <label htmlFor="tpl-desc">说明</label>
                  <input
                    id="tpl-desc"
                    data-input="template-desc"
                    placeholder="可选"
                    value={curTplDraft.desc}
                    onChange={(e) => updateTplDraft({ desc: e.target.value })}
                    {...tplIme.handlers}
                  />
                </div>
                <div className="team-rebind-row">
                  <select
                    aria-label="协作方式"
                    data-select="template-policy"
                    className="v2-compact-select"
                    value={curTplDraft.policy}
                    onChange={(e) => updateTplDraft({ policy: e.target.value as V2TeamLoopPolicy })}
                  >
                    {(Object.keys(LOOP_POLICY_META) as V2TeamLoopPolicy[]).map((p) => (
                      <option key={p} value={p}>
                        {LOOP_POLICY_META[p].label}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="最多审查轮次"
                    data-select="template-max-rounds"
                    className="v2-compact-select"
                    value={curTplDraft.maxRounds}
                    onChange={(e) => updateTplDraft({ maxRounds: Number(e.target.value) })}
                  >
                    {[1, 2, 3, 4, 5].map((n) => (
                      <option key={n} value={n}>
                        最多 {n} 轮
                      </option>
                    ))}
                  </select>
                </div>
                <div className="team-rebind-row">
                  <input
                    aria-label="编排模型"
                    data-input="template-role-lead"
                    placeholder={`编排模型，如 ${aliasSuggestions[0] ?? "neon"}`}
                    value={curTplDraft.lead}
                    onChange={(e) => updateTplDraft({ lead: e.target.value })}
                    {...tplIme.handlers}
                  />
                  <input
                    aria-label="实现模型"
                    data-input="template-role-implementer"
                    placeholder="实现模型"
                    value={curTplDraft.impl}
                    onChange={(e) => updateTplDraft({ impl: e.target.value })}
                    {...tplIme.handlers}
                  />
                  <input
                    aria-label="审查模型"
                    data-input="template-role-reviewer"
                    placeholder="审查模型"
                    value={curTplDraft.reviewer}
                    onChange={(e) => updateTplDraft({ reviewer: e.target.value })}
                    {...tplIme.handlers}
                  />
                </div>
                <button
                  type="button"
                  className="primary v2-xs-btn"
                  data-action="save-team-template"
                  disabled={tplBusy || !curTplDraft.name.trim()}
                  onClick={() => void handleSaveTemplate()}
                >
                  {tplBusy ? "保存中" : "保存预设"}
                </button>
              </>
            )}
          </div>
        )}
      </div>

      {visibleError && (
        <div className="v2-warn-line" role="alert" data-team-drawer-error="true">
          {visibleError}
        </div>
      )}

      {!activeTeam ? (
        <div className="empty-state" data-team-empty="true">
          <p>暂无协同任务</p>
        </div>
      ) : (
        <>
          <div className="team-worker-strip" role="tablist" aria-label="协作成员">
            {teamWorkers.length === 0 ? (
              <span className="v2-muted-note">暂无成员</span>
            ) : (
              teamWorkers.map((w) => {
                const wm = WORKER_STATUS_META[w.status] ?? {
                  label: "未知",
                  tone: "idle" as const,
                  terminal: false,
                };
                const selected = activeWorker?.worker_id === w.worker_id;
                return (
                  <button
                    key={w.worker_id}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    className={`team-worker-tab ${selected ? "active" : ""}`}
                    data-team-worker-tab={w.worker_id}
                    data-worker-role={w.role}
                    data-worker-status={w.status}
                    onClick={() => onSelectWorker(w.worker_id)}
                  >
                    <span className={`team-worker-dot ${wm.tone}`} aria-hidden="true" />
                    <span>{w.name}</span>
                    <span className="v2-muted-note">{roleLabel(w.role)}</span>
                  </button>
                );
              })
            )}
          </div>

          {activeWorker && workerMeta && (
            <div className="team-worker-detail-head" data-active-worker={activeWorker.worker_id}>
              <div className="team-worker-detail-row">
                <strong>
                  {activeWorker.name} · {roleLabel(activeWorker.role)}
                </strong>
                <span className={`team-status-pill ${workerMeta.tone}`}>
                  {workerMeta.label}
                </span>
              </div>
              <div className="team-worker-meta-line">
                {activeWorkerFeatureLabel && <span>{activeWorkerFeatureLabel}</span>}
                <span>{activeWorker.model}</span>
                <span>
                  {activeWorker.workspace_mode === "read_only_snapshot" ? "只读" : "独立分支"}
                </span>
                {activeWorker.current_round > 0 && <span>第 {activeWorker.current_round} 轮</span>}
              </div>
              {(activeWorker.worktree_path || activeWorker.branch_name || activeWorker.worktree_expected_head) && (
                <details className="team-worker-worktree-details" data-worker-worktree="true">
                  <summary className="team-worker-worktree-summary">
                    <span>
                      分支与变更
                      {activeWorker.branch_name ? ` · ${activeWorker.branch_name}` : ""}
                    </span>
                  </summary>
                  <div className="team-worker-meta-line team-worker-worktree-body">
                    {activeWorker.branch_name && (
                      <span>
                        分支 <code>{activeWorker.branch_name}</code>
                      </span>
                    )}
                    {activeTeam.integration_proposal ? (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        data-action="team-inspect-integration-diff"
                        onClick={() => onInspectIntegrationDiff(activeTeam)}
                      >
                        查看集成变更
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        data-action="team-inspect-session-diff"
                        onClick={onInspectWorkspaceDiff}
                      >
                        查看项目变更
                      </button>
                    )}
                  </div>
                </details>
              )}
            </div>
          )}

          <div className="team-worker-messages" data-worker-messages={activeWorker?.worker_id ?? ""}>
            {messagesError && activeWorker && (
              <div className="v2-warn-line" role="alert" data-worker-messages-error="true">
                <span>消息加载失败</span>{" "}
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="worker-retry-messages"
                  onClick={() => onRetryMessages(activeWorker.worker_id)}
                >
                  重试
                </button>
                <details>
                  <summary>详情</summary>
                  <span>{messagesError}</span>
                </details>
              </div>
            )}

            {hiddenOlderCount > 0 && (
              <div className="team-msg-window-bar" data-worker-messages-window="true">
                <span className="v2-muted-note">
                  当前显示最近 {displayedMessages.length} 条
                </span>
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="worker-load-older-messages"
                  onClick={() => setVisibleMsgLimit((n) => n + WORKER_MSG_WINDOW_STEP)}
                >
                  显示更早 {Math.min(hiddenOlderCount, WORKER_MSG_WINDOW_STEP)} 条
                </button>
              </div>
            )}

            {loadingMessages && displayedMessages.length === 0 && (
              <div className="v2-muted-note">正在加载</div>
            )}
            {!loadingMessages &&
              !messagesError &&
              activeWorker &&
              displayedMessages.length === 0 &&
              !activeWorkerReport && (
                <div className="v2-muted-note">暂无输出</div>
              )}

            {displayedMessages.map((msg) => {
              const info = classifyWorkerMessage(msg, activeWorker?.role);
              return (
                <article
                  key={msg.id}
                  className={`team-msg-card ${info.kind}`}
                  data-worker-message-id={msg.id}
                  data-message-direction={msg.direction}
                >
                  <div className="team-msg-head">
                    <span>
                      <strong>{info.badge}</strong> · {msg.sender}
                    </span>
                    {msg.direction === "user_steer" && (
                      <span>{msg.consumed ? "已送达" : "待送达"}</span>
                    )}
                  </div>

                  {info.kind === "review" && info.review ? (
                    <StructuredReviewCard review={info.review} />
                  ) : (
                    <MarkdownView text={msg.content} />
                  )}
                </article>
              );
            })}

            {/* Always display authoritative reviewer report_json — never suppressed by heuristics */}
            {activeWorkerReport && (
              <article className="team-msg-card review" data-structured-review="report">
                <div className="team-msg-head">
                  <strong>审查结论</strong>
                  <span>{activeWorkerReport.verdict === "PASS" ? "通过" : "需修改"}</span>
                </div>
                <StructuredReviewCard review={activeWorkerReport} />
              </article>
            )}

            {messagesHasMoreAfter && activeWorker && (
              <div className="team-msg-window-bar" data-worker-messages-truncated="true">
                <span className="v2-muted-note">还有更多消息</span>
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="worker-load-more-messages"
                  disabled={loadingMessages}
                  onClick={() => onLoadMoreMessages(activeWorker.worker_id)}
                >
                  {loadingMessages ? "加载中" : "加载更多"}
                </button>
              </div>
            )}
            <div ref={msgEndRef} />
          </div>

          {activeWorker && workerMeta && (
            <div className="team-worker-controls" data-worker-controls={activeWorker.worker_id}>
              <div className="team-steer-row">
                <textarea
                  rows={2}
                  aria-label={`向 ${activeWorker.name} 发送指令`}
                  data-input="worker-steer"
                  placeholder={canSteer ? `向 ${activeWorker.name} 发送指令` : "已结束"}
                  disabled={!canSteer || steerSending}
                  value={steerText}
                  onChange={(e) => updateSteerDraft(e.target.value)}
                  {...steerIme.handlers}
                  onKeyDown={(e) => {
                    if (steerIme.isComposing(e)) return;
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      void handleSendSteer();
                    }
                  }}
                />
                <button
                  type="button"
                  className="primary v2-xs-btn"
                  data-action="worker-steer-send"
                  disabled={!canSteer || steerSending || !steerText.trim()}
                  onClick={() => void handleSendSteer()}
                >
                  {steerSending ? "发送中" : "发送"}
                </button>
              </div>

              {confirmDiscardId === activeWorker.worker_id && (
                <div className="host-note" role="alert">
                  <div>
                    确认停止并丢弃「{activeWorker.name}」的全部未合并改动？此操作不可撤销。
                  </div>
                  <div className="team-overview-actions">
                    <button
                      type="button"
                      className="v2-mini-btn danger"
                      data-action="worker-confirm-discard"
                      disabled={busy}
                      onClick={() => {
                        setConfirmDiscardId(null);
                        void onDiscardWorker(
                          activeWorker.worker_id,
                          "discarded from TeamWorkersDrawer"
                        );
                      }}
                    >
                      确认丢弃
                    </button>
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      onClick={() => setConfirmDiscardId(null)}
                    >
                      取消
                    </button>
                  </div>
                </div>
              )}

              <div className="team-worker-action-row">
                <div className="team-overview-actions">
                  {activeWorker.status === "paused" ? (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action="worker-resume"
                      disabled={busy}
                      onClick={() => void onPauseWorker(activeWorker.worker_id, true)}
                    >
                      继续 {activeWorker.name}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action="worker-pause"
                      disabled={busy || workerMeta.terminal || activeWorker.status === "stopping"}
                      onClick={() => void onPauseWorker(activeWorker.worker_id, false)}
                    >
                      暂停 {activeWorker.name}
                    </button>
                  )}

                  {!workerMeta.terminal &&
                    activeWorker.status !== "stopping" &&
                    confirmDiscardId !== activeWorker.worker_id && (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        data-action="worker-discard"
                        disabled={busy}
                        onClick={() => setConfirmDiscardId(activeWorker.worker_id)}
                      >
                        丢弃 {activeWorker.name} 的改动
                      </button>
                    )}
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function StructuredReviewCard({ review }: { review: ParsedReviewReport }) {
  const counts = countReviewFindings(review);
  return (
    <div className="team-review-card" data-structured-review="true">
      <div className="team-review-summary">
        <span
          className={`team-status-pill ${review.verdict === "PASS" ? "ok" : "warn"}`}
          data-review-verdict={review.verdict}
        >
          {review.verdict === "PASS" ? "通过" : "需修改"}
        </span>
        {review.verdict_overridden && (
          <span className="v2-muted-note">存在严重问题，需修改后重新审查</span>
        )}
        {counts.p0 > 0 && <span className="team-severity-chip p0">P0 ×{counts.p0}</span>}
        {counts.p1 > 0 && <span className="team-severity-chip p1">P1 ×{counts.p1}</span>}
        {counts.p2 > 0 && <span className="team-severity-chip p2">P2 ×{counts.p2}</span>}
      </div>
      <MarkdownView text={review.summary} />
      {review.findings_truncated && (
        <div className="v2-muted-note">
          共 {review.total_findings_count} 项问题，当前显示前 {review.findings.length} 项
        </div>
      )}
      {review.findings.length > 0 && (
        <div className="team-review-findings">
          {review.findings.map((f, idx) => (
            <div key={idx} className="team-finding-item" data-finding-severity={f.severity}>
              <div className="team-finding-head">
                <span className={`team-severity-chip ${f.severity.toLowerCase()}`}>
                  {f.severity}
                </span>
                <span className="team-finding-loc">
                  {f.file}
                  {f.line !== null && f.line !== undefined ? `:${f.line}` : ""}
                </span>
              </div>
              <div>{f.issue}</div>
              {f.suggestion && (
                <div className="team-finding-suggestion">建议：{f.suggestion}</div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function parseBindingText(raw: string): V2RoleBindingInput {
  const slash = raw.indexOf("/");
  if (slash > 0 && slash < raw.length - 1) {
    return {
      harness: raw.slice(0, slash).trim(),
      model: raw.slice(slash + 1).trim(),
    };
  }
  return { alias: raw.replace(/^@/, "") };
}
