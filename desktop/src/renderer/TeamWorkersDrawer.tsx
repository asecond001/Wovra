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
  onStatus,
}: TeamWorkersDrawerProps) {
  // P1 #8: Strictly isolate steer drafts, sending states, and errors per `(projectId, teamId, workerId)`.
  const [steerDrafts, setSteerDrafts] = useState<Record<string, VersionedSteerDraft>>({});
  const [steerSendingByKey, setSteerSendingByKey] = useState<Record<string, boolean>>({});
  const [steerErrorByKey, setSteerErrorByKey] = useState<Record<string, string | null>>({});
  const [confirmDiscardId, setConfirmDiscardId] = useState<string | null>(null);
  const [showTemplateMgr, setShowTemplateMgr] = useState(false);
  const [visibleMsgLimit, setVisibleMsgLimit] = useState(WORKER_MSG_WINDOW_STEP);

  // P1 #4: Strictly isolate template editor drafts, busy state, errors, and save generations per `projectId`!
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

  const curSteerDraft = workerScopeKey ? (steerDrafts[workerScopeKey] ?? { text: "", version: 0 }) : { text: "", version: 0 };
  const steerText = curSteerDraft.text;
  const steerSending = workerScopeKey ? Boolean(steerSendingByKey[workerScopeKey]) : false;
  const steerError = workerScopeKey ? (steerErrorByKey[workerScopeKey] ?? null) : null;

  // P1 #8: Strictly filter messages to the active `(team_id, worker_id)` + matching owner so
  // switching workers NEVER briefly renders Worker A's messages under Worker B's header.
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

  // P2 #2: Bounded DOM rendering window for live message streams.
  const hiddenOlderCount = Math.max(0, ownedMessages.length - visibleMsgLimit);
  const displayedMessages = useMemo(
    () => (hiddenOlderCount > 0 ? ownedMessages.slice(hiddenOlderCount) : ownedMessages),
    [ownedMessages, hiddenOlderCount]
  );

  // Clear local confirmation & reset message window when switching scope
  useEffect(() => {
    setConfirmDiscardId(null);
    setVisibleMsgLimit(WORKER_MSG_WINDOW_STEP);
  }, [workerScopeKey]);

  // Keep newest worker message in view
  useEffect(() => {
    msgEndRef.current?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [displayedMessages.length, workerScopeKey]);

  const aliasSuggestions = useMemo(
    () => (catalog?.aliases ?? []).map((a) => a.alias),
    [catalog]
  );

  // P2 #3: Trust ONLY the authoritative structured review report on a `reviewer` worker.
  const activeWorkerReport: ParsedReviewReport | null = useMemo(() => {
    if (!activeWorker || activeWorker.role !== "reviewer" || !activeWorker.report_json) {
      return null;
    }
    return parseWorkerReviewReport(activeWorker.report_json);
  }, [activeWorker]);

  const workerMeta = activeWorker
    ? (WORKER_STATUS_META[activeWorker.status] ?? {
        label: activeWorker.status,
        tone: "idle" as const,
        terminal: false,
      })
    : null;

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
        onStatus(`已保存项目协作预设：${saved.name}`);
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
        <p>当前处于远端副本模式（paired-remote），本地不运行多 Agent 协同编排。</p>
      </div>
    );
  }

  const visibleError = steerError || templateError;

  return (
    <div className="team-drawer" data-team-drawer="true">
      {/* Top Bar: Team Selector + Template Manager Toggle */}
      <div className="team-drawer-top">
        <div className="team-drawer-select-row">
          <select
            aria-label="选择协同团队"
            data-select="team-run"
            className="v2-compact-select"
            value={activeTeam?.team_id ?? ""}
            disabled={teams.length === 0}
            onChange={(e) => onSelectTeam(e.target.value)}
          >
            {teams.length === 0 ? (
              <option value="">当前项目暂无多 Agent 协同记录</option>
            ) : (
              teams.map((t) => {
                const st = TEAM_STATUS_META[t.status]?.label ?? t.status;
                return (
                  <option key={t.team_id} value={t.team_id}>
                    [{st}] {t.goal.slice(0, 36)} ({t.team_id})
                  </option>
                );
              })
            )}
          </select>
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
            预设模板 ({templates.length})
          </button>
        </div>

        {teamsTruncated && (
          <div className="v2-muted-note" data-team-list-truncated="true">
            <span>
              {teamsSupplementError
                ? "当前仅加载了部分历史记录，待处理/待发布团队补查未完成；请先重试补查或手动加载更多历史。"
                : "已加载最新历史及全项目全部进行中 / 待处理（含待批准发布）团队，仍有更早的已结束历史记录。"}
            </span>{" "}
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-load-more-history"
              disabled={loadingMoreTeams}
              onClick={onLoadMoreTeams}
            >
              {loadingMoreTeams ? "加载中…" : "加载更多历史"}
            </button>
          </div>
        )}

        {teamsSupplementError && (
          <div className="v2-warn-line" role="alert" data-team-supplement-error="true">
            <span>部分历史会话/待审批团队补查失败：{teamsSupplementError}</span>{" "}
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-retry-supplement"
              onClick={onRetryTeams}
            >
              重试补查
            </button>
          </div>
        )}

        {teamsError && (
          <div className="v2-warn-line" role="alert" data-team-list-error="true">
            <span>加载团队列表失败：{teamsError}</span>{" "}
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="team-retry-list"
              onClick={onRetryTeams}
            >
              重试
            </button>
          </div>
        )}

        {/* Template Manager Panel */}
        {showTemplateMgr && (
          <div className="team-template-editor" data-team-template-manager="true">
            <strong>协作预设模板管理</strong>
            <div className="team-template-list">
              {templates.map((tpl) => (
                <div
                  key={tpl.template_id}
                  className="team-template-item"
                  data-template-item={tpl.template_id}
                >
                  <div>
                    <strong>{tpl.name}</strong>
                    {tpl.builtin && <span className="v2-tag">内置</span>}
                    <div className="v2-muted-note">
                      {loopPolicyLabel(tpl.loop_policy)} · 上限 {tpl.max_review_rounds} 轮 ·{" "}
                      {Object.entries(tpl.role_bindings)
                        .map(([r, b]) => `${roleLabel(r)}=${b.alias ?? b.model}`)
                        .join(" / ")}
                    </div>
                  </div>
                  {!tpl.builtin && project && (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action={`delete-template-${tpl.template_id}`}
                      disabled={tplBusy}
                      onClick={() => void onDeleteTemplate(tpl.template_id, project.project_id)}
                    >
                      删除
                    </button>
                  )}
                </div>
              ))}
            </div>

            {project && (
              <>
                <div className="team-template-field">
                  <label htmlFor="tpl-name">新建项目预设名称（{project.name}）</label>
                  <input
                    id="tpl-name"
                    data-input="template-name"
                    placeholder="例如：Neon 实现 + Astra 严审"
                    value={curTplDraft.name}
                    onChange={(e) => updateTplDraft({ name: e.target.value })}
                    {...tplIme.handlers}
                  />
                </div>
                <div className="team-template-field">
                  <label htmlFor="tpl-desc">说明（可选）</label>
                  <input
                    id="tpl-desc"
                    data-input="template-desc"
                    placeholder="适用场景说明"
                    value={curTplDraft.desc}
                    onChange={(e) => updateTplDraft({ desc: e.target.value })}
                    {...tplIme.handlers}
                  />
                </div>
                <div className="team-rebind-row">
                  <select
                    aria-label="协作策略"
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
                    aria-label="最大修审轮次"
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
                    aria-label="Lead 模型"
                    data-input="template-role-lead"
                    placeholder={`Lead (${aliasSuggestions[0] ?? "neon"})`}
                    value={curTplDraft.lead}
                    onChange={(e) => updateTplDraft({ lead: e.target.value })}
                    {...tplIme.handlers}
                  />
                  <input
                    aria-label="实现者模型"
                    data-input="template-role-implementer"
                    placeholder="实现者 (neon 或 harness/model)"
                    value={curTplDraft.impl}
                    onChange={(e) => updateTplDraft({ impl: e.target.value })}
                    {...tplIme.handlers}
                  />
                  <input
                    aria-label="审查者模型"
                    data-input="template-role-reviewer"
                    placeholder="审查者 (astra 或 harness/model)"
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
                  {tplBusy ? "保存中…" : "保存为项目预设"}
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
          <p>暂无多 Agent 协同运行记录。</p>
          <p className="v2-muted-note">
            在下方输入框切换至「协同」模式，选择预设模板或直接输入「用 neon 实现 … 并用 astra 审查」即可启动。
          </p>
        </div>
      ) : (
        <>
          {/* Worker Strip */}
          <div className="team-worker-strip" role="tablist" aria-label="Team Workers">
            {teamWorkers.length === 0 ? (
              <span className="v2-muted-note">
                当前团队尚未创建 Worker（状态：{TEAM_STATUS_META[activeTeam.status]?.label ?? activeTeam.status}）
              </span>
            ) : (
              teamWorkers.map((w) => {
                const wm = WORKER_STATUS_META[w.status] ?? {
                  label: w.status,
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

          {/* Selected Worker Header + Metadata */}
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
                <span>
                  模型：{activeWorker.harness} / {activeWorker.model}
                  {activeWorker.effort ? ` (${activeWorker.effort})` : ""}
                </span>
                <span>
                  权限：{activeWorker.workspace_mode === "read_only_snapshot" ? "只读快照" : "隔离工作树"}
                </span>
                {activeWorker.feature_id && <span>Feature：{activeWorker.feature_id}</span>}
                {activeWorker.current_round > 0 && <span>轮次 R{activeWorker.current_round}</span>}
              </div>
              {(activeWorker.worktree_path || activeWorker.branch_name || activeWorker.worktree_expected_head) && (
                <details className="team-worker-worktree-details" data-worker-worktree="true">
                  <summary className="team-worker-worktree-summary">
                    <span>
                      工作树与 Diff
                      {activeWorker.branch_name ? ` · ${activeWorker.branch_name}` : ""}
                    </span>
                  </summary>
                  <div className="team-worker-meta-line team-worker-worktree-body">
                    {activeWorker.branch_name && (
                      <span>
                        分支：<code>{activeWorker.branch_name}</code>
                      </span>
                    )}
                    {activeWorker.worktree_expected_head && (
                      <span>
                        HEAD：<code>{activeWorker.worktree_expected_head.slice(0, 10)}</code>
                      </span>
                    )}
                    {activeWorker.worktree_path && (
                      <span title={activeWorker.worktree_path}>
                        worktree：<code>{activeWorker.worktree_path}</code>
                      </span>
                    )}
                    {activeTeam.integration_proposal ? (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        data-action="team-inspect-integration-diff"
                        onClick={() => onInspectIntegrationDiff(activeTeam)}
                      >
                        查看团队集成 Diff
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        data-action="team-inspect-session-diff"
                        title="打开当前会话所属项目工作区的 Git Diff（非该 Worker 独立 worktree）"
                        onClick={onInspectWorkspaceDiff}
                      >
                        查看会话工作区 Diff
                      </button>
                    )}
                  </div>
                </details>
              )}
            </div>
          )}

          {/* Selected Worker Message Stream */}
          <div className="team-worker-messages" data-worker-messages={activeWorker?.worker_id ?? ""}>
            {messagesError && activeWorker && (
              <div className="v2-warn-line" role="alert" data-worker-messages-error="true">
                <span>加载 Worker 消息失败：{messagesError}</span>{" "}
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="worker-retry-messages"
                  onClick={() => onRetryMessages(activeWorker.worker_id)}
                >
                  重试加载
                </button>
              </div>
            )}

            {hiddenOlderCount > 0 && (
              <div className="team-msg-window-bar" data-worker-messages-window="true">
                <span className="v2-muted-note">
                  当前仅展示最近 {displayedMessages.length} 条（共 {ownedMessages.length} 条）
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
              <div className="v2-muted-note">正在加载 Worker 时间线…</div>
            )}
            {!loadingMessages &&
              !messagesError &&
              activeWorker &&
              displayedMessages.length === 0 &&
              !activeWorkerReport && (
                <div className="v2-muted-note">该 Worker 暂无消息输出。</div>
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
                    <span>
                      #{msg.id}
                      {msg.direction === "user_steer"
                        ? msg.consumed
                          ? " · 已消费"
                          : " · 待注入"
                        : ""}
                    </span>
                  </div>

                  {info.kind === "review" && info.review ? (
                    <StructuredReviewCard review={info.review} />
                  ) : (
                    <MarkdownView text={msg.content} />
                  )}
                </article>
              );
            })}

            {/* P2 #3: Always display the authoritative `reviewer.report_json` — never suppressed by message heuristics */}
            {activeWorkerReport && (
              <article className="team-msg-card review" data-structured-review="report">
                <div className="team-msg-head">
                  <strong>权威审查报告 (report_json)</strong>
                  <span>{activeWorkerReport.verdict}</span>
                </div>
                <StructuredReviewCard review={activeWorkerReport} />
              </article>
            )}

            {messagesHasMoreAfter && activeWorker && (
              <div className="team-msg-window-bar" data-worker-messages-truncated="true">
                <span className="v2-muted-note">还有更多后续消息未加载（已达单批拉取上限）</span>
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="worker-load-more-messages"
                  disabled={loadingMessages}
                  onClick={() => onLoadMoreMessages(activeWorker.worker_id)}
                >
                  {loadingMessages ? "加载中…" : "继续加载后续消息"}
                </button>
              </div>
            )}
            <div ref={msgEndRef} />
          </div>

          {/* Bottom Intervention Controls (Steer + Pause/Resume + Discard) */}
          {activeWorker && workerMeta && (
            <div className="team-worker-controls" data-worker-controls={activeWorker.worker_id}>
              <div className="team-steer-row">
                <textarea
                  rows={2}
                  aria-label="向选中 Worker 发送纠偏消息"
                  data-input="worker-steer"
                  placeholder={
                    canSteer
                      ? `向 ${activeWorker.name} 发送纠偏指令 (Steer)，回车发送…`
                      : "该 Worker 已结束或正在停止，无法再发送纠偏"
                  }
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
                  {steerSending ? "发送中…" : "纠偏"}
                </button>
              </div>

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
                      继续 Worker
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action="worker-pause"
                      disabled={busy || workerMeta.terminal || activeWorker.status === "stopping"}
                      onClick={() => void onPauseWorker(activeWorker.worker_id, false)}
                    >
                      暂停 Worker
                    </button>
                  )}

                  {!workerMeta.terminal &&
                    activeWorker.status !== "stopping" &&
                    (confirmDiscardId === activeWorker.worker_id ? (
                      <>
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
                          确认丢弃改动
                        </button>
                        <button
                          type="button"
                          className="ghost v2-xs-btn"
                          onClick={() => setConfirmDiscardId(null)}
                        >
                          取消
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        data-action="worker-discard"
                        disabled={busy}
                        onClick={() => setConfirmDiscardId(activeWorker.worker_id)}
                      >
                        丢弃改动
                      </button>
                    ))}
                </div>
                <span className="v2-muted-note team-worker-id-label">
                  Worker ID: <code>{activeWorker.worker_id}</code>
                </span>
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
          {review.verdict}
        </span>
        {review.verdict_overridden && (
          <span className="v2-muted-note">（存在 P0/P1 已覆写为 CHANGES_REQUESTED）</span>
        )}
        {counts.p0 > 0 && <span className="team-severity-chip p0">P0×{counts.p0}</span>}
        {counts.p1 > 0 && <span className="team-severity-chip p1">P1×{counts.p1}</span>}
        {counts.p2 > 0 && <span className="team-severity-chip p2">P2×{counts.p2}</span>}
      </div>
      <MarkdownView text={review.summary} />
      {review.findings_truncated && (
        <div className="v2-muted-note">
          审查发现过多（共 {review.total_findings_count} 项），当前仅展示前 {review.findings.length} 项。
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
