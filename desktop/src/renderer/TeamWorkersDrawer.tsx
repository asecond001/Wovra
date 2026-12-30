import { useEffect, useMemo, useRef, useState } from "react";
import type {
  V2Project,
  V2ReviewReport,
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
  classifyWorkerMessage,
  countReviewFindings,
  describeTeamError,
  LOOP_POLICY_META,
  loopPolicyLabel,
  parseWorkerReviewReport,
  roleLabel,
  TEAM_STATUS_META,
  validateTeamTemplateForm,
  WORKER_STATUS_META,
} from "./teamState";

export interface TeamWorkersDrawerProps {
  project: V2Project | null;
  pairedRemote: boolean;
  teams: V2TeamRun[];
  selectedTeamId: string | null;
  workers: V2TeamWorker[];
  selectedWorkerId: string | null;
  messages: V2TeamWorkerMessage[];
  loadingMessages: boolean;
  templates: V2TeamTemplate[];
  catalog: V2RuntimeCatalog | null;
  busy: boolean;
  onSelectTeam: (teamId: string) => void;
  onSelectWorker: (workerId: string) => void;
  onRefreshTeam: (teamId: string) => Promise<void>;
  onSteerWorker: (workerId: string, message: string) => Promise<boolean>;
  onPauseWorker: (workerId: string, resume: boolean) => Promise<void>;
  onDiscardWorker: (workerId: string, reason?: string) => Promise<void>;
  onSaveTemplate: (input: V2TeamTemplateSaveInput) => Promise<V2TeamTemplate | null>;
  onDeleteTemplate: (templateId: string, projectId: string) => Promise<boolean>;
  onInspectIntegrationDiff: (team: V2TeamRun) => void;
  onInspectWorkspaceDiff: () => void;
  onStatus: (text: string) => void;
}

export function TeamWorkersDrawer({
  project,
  pairedRemote,
  teams,
  selectedTeamId,
  workers,
  selectedWorkerId,
  messages,
  loadingMessages,
  templates,
  catalog,
  busy,
  onSelectTeam,
  onSelectWorker,
  onRefreshTeam,
  onSteerWorker,
  onPauseWorker,
  onDiscardWorker,
  onSaveTemplate,
  onDeleteTemplate,
  onInspectIntegrationDiff,
  onInspectWorkspaceDiff,
  onStatus,
}: TeamWorkersDrawerProps) {
  const [steerText, setSteerText] = useState("");
  const [steerSending, setSteerSending] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [confirmDiscardId, setConfirmDiscardId] = useState<string | null>(null);
  const [showTemplateMgr, setShowTemplateMgr] = useState(false);

  // Custom template form state
  const [tplName, setTplName] = useState("");
  const [tplDesc, setTplDesc] = useState("");
  const [tplPolicy, setTplPolicy] = useState<V2TeamLoopPolicy>("per_feature_review");
  const [tplMaxRounds, setTplMaxRounds] = useState(3);
  const [tplLead, setTplLead] = useState("neon");
  const [tplImpl, setTplImpl] = useState("neon");
  const [tplReviewer, setTplReviewer] = useState("astra");
  const [tplBusy, setTplBusy] = useState(false);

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

  // Clear local confirmation/error when switching team or worker
  useEffect(() => {
    setConfirmDiscardId(null);
    setLocalError(null);
  }, [activeTeam?.team_id, activeWorker?.worker_id]);

  // Keep newest worker message in view
  useEffect(() => {
    msgEndRef.current?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [messages.length, activeWorker?.worker_id]);

  const aliasSuggestions = useMemo(
    () => (catalog?.aliases ?? []).map((a) => a.alias),
    [catalog]
  );

  const activeWorkerReport = useMemo(
    () => (activeWorker?.report_json ? parseWorkerReviewReport(activeWorker.report_json) : null),
    [activeWorker?.report_json]
  );

  const workerMeta = activeWorker
    ? (WORKER_STATUS_META[activeWorker.status] ?? {
        label: activeWorker.status,
        tone: "idle" as const,
        terminal: false,
      })
    : null;

  const canSteer = Boolean(
    activeWorker &&
      !pairedRemote &&
      !workerMeta?.terminal &&
      activeWorker.status !== "stopping"
  );

  const handleSendSteer = async () => {
    if (!activeWorker || !canSteer || steerSending) return;
    const trimmed = steerText.trim();
    if (!trimmed) return;
    setSteerSending(true);
    setLocalError(null);
    try {
      const ok = await onSteerWorker(activeWorker.worker_id, trimmed);
      if (ok) setSteerText("");
    } catch (err) {
      setLocalError(describeTeamError(err));
    } finally {
      setSteerSending(false);
    }
  };

  const handleSaveTemplate = async () => {
    if (!project || pairedRemote || tplBusy) return;
    const roleBindings: Record<string, V2RoleBindingInput> = {};
    if (tplLead.trim()) roleBindings.lead = parseBindingText(tplLead.trim());
    if (tplImpl.trim()) roleBindings.implementer = parseBindingText(tplImpl.trim());
    if (tplReviewer.trim()) roleBindings.reviewer = parseBindingText(tplReviewer.trim());

    const check = validateTeamTemplateForm({
      projectId: project.project_id,
      name: tplName,
      description: tplDesc,
      loopPolicy: tplPolicy,
      maxReviewRounds: tplMaxRounds,
      roleBindings,
    });
    if (!check.ok) {
      setLocalError(check.error);
      return;
    }
    setTplBusy(true);
    setLocalError(null);
    try {
      const saved = await onSaveTemplate(check.payload);
      if (saved) {
        setTplName("");
        setTplDesc("");
        onStatus(`已保存项目协作预设：${saved.name}`);
      }
    } catch (err) {
      setLocalError(describeTeamError(err));
    } finally {
      setTplBusy(false);
    }
  };

  if (pairedRemote) {
    return (
      <div className="empty-state" data-team-drawer-disabled="paired-remote">
        <p>当前处于远端副本模式（paired-remote），本地不运行多 Agent 协同编排。</p>
      </div>
    );
  }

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
                  <label htmlFor="tpl-name">新建项目预设名称</label>
                  <input
                    id="tpl-name"
                    data-input="template-name"
                    placeholder="例如：Neon 实现 + Astra 严审"
                    value={tplName}
                    onChange={(e) => setTplName(e.target.value)}
                    {...tplIme.handlers}
                  />
                </div>
                <div className="team-template-field">
                  <label htmlFor="tpl-desc">说明（可选）</label>
                  <input
                    id="tpl-desc"
                    data-input="template-desc"
                    placeholder="适用场景说明"
                    value={tplDesc}
                    onChange={(e) => setTplDesc(e.target.value)}
                    {...tplIme.handlers}
                  />
                </div>
                <div className="team-rebind-row">
                  <select
                    aria-label="协作策略"
                    data-select="template-policy"
                    className="v2-compact-select"
                    value={tplPolicy}
                    onChange={(e) => setTplPolicy(e.target.value as V2TeamLoopPolicy)}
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
                    value={tplMaxRounds}
                    onChange={(e) => setTplMaxRounds(Number(e.target.value))}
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
                    value={tplLead}
                    onChange={(e) => setTplLead(e.target.value)}
                    {...tplIme.handlers}
                  />
                  <input
                    aria-label="实现者模型"
                    data-input="template-role-implementer"
                    placeholder="实现者 (neon 或 harness/model)"
                    value={tplImpl}
                    onChange={(e) => setTplImpl(e.target.value)}
                    {...tplIme.handlers}
                  />
                  <input
                    aria-label="审查者模型"
                    data-input="template-role-reviewer"
                    placeholder="审查者 (astra 或 harness/model)"
                    value={tplReviewer}
                    onChange={(e) => setTplReviewer(e.target.value)}
                    {...tplIme.handlers}
                  />
                </div>
                <button
                  type="button"
                  className="primary v2-xs-btn"
                  data-action="save-team-template"
                  disabled={tplBusy || !tplName.trim()}
                  onClick={() => void handleSaveTemplate()}
                >
                  {tplBusy ? "保存中…" : "保存为项目预设"}
                </button>
              </>
            )}
          </div>
        )}
      </div>

      {localError && (
        <div className="v2-warn-line" role="alert" data-team-drawer-error="true">
          {localError}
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
                <div className="team-worker-meta-line" data-worker-worktree="true">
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
                      onClick={() => onInspectIntegrationDiff(activeTeam)}
                    >
                      查看集成 Diff
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      onClick={onInspectWorkspaceDiff}
                    >
                      查看变更
                    </button>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Selected Worker Message Stream */}
          <div className="team-worker-messages" data-worker-messages={activeWorker?.worker_id ?? ""}>
            {loadingMessages && messages.length === 0 && (
              <div className="v2-muted-note">正在加载 Worker 时间线…</div>
            )}
            {!loadingMessages && activeWorker && messages.length === 0 && !activeWorkerReport && (
              <div className="v2-muted-note">该 Worker 暂无消息输出。</div>
            )}
            {messages.map((msg) => {
              const info = classifyWorkerMessage(msg);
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

            {/* Structured review card from `worker.report_json` when not already inline JSON */}
            {activeWorkerReport &&
              !messages.some((m) => classifyWorkerMessage(m).kind === "review") && (
                <article className="team-msg-card review" data-structured-review="report">
                  <div className="team-msg-head">
                    <strong>结构化审查报告</strong>
                    <span>{activeWorkerReport.verdict}</span>
                  </div>
                  <StructuredReviewCard review={activeWorkerReport} />
                </article>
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
                  onChange={(e) => setSteerText(e.target.value)}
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
                <span className="v2-muted-note">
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

function StructuredReviewCard({ review }: { review: V2ReviewReport }) {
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
        {counts.p0 > 0 && <span className="team-severity-chip p0">P0×{counts.p0}</span>}
        {counts.p1 > 0 && <span className="team-severity-chip p1">P1×{counts.p1}</span>}
        {counts.p2 > 0 && <span className="team-severity-chip p2">P2×{counts.p2}</span>}
      </div>
      <MarkdownView text={review.summary} />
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
