import { useEffect, useMemo, useRef, useState } from "react";
import type {
  CreateTaskInput,
  DemoMode,
  GraphDetail,
  GraphNodeDetail,
  GraphSummary,
  M1Overview,
  V2Project,
  V2RuntimeCatalog,
} from "../shared/types";
import { errorText } from "./errors";
import { pendingBinding } from "./HostBar";
import "./panels.css";
import { nodeDiff, type DiffSource } from "./plugins";
import {
  canChoose,
  canUse,
  harnessNote,
  isStrict,
  strictReplacement,
  taskRuntime,
  VERIFICATIONS,
} from "./runtime";
import { collectTeamGraphIds, isTeamManagedGraph } from "./teamState";

export { collectTeamGraphIds, isTeamManagedGraph };

const EFFORT_LABELS: Record<string, string> = {
  none: "无",
  minimal: "极简",
  low: "低",
  medium: "中",
  high: "高",
  xhigh: "超高",
  max: "最高",
};

const effortLabel = (effort: string): string => EFFORT_LABELS[effort] ?? effort;

const LOG_CHUNK = 64 * 1024;

export interface TaskForm {
  title: string;
  prompt: string;
  paths: string;
  engine: string;
  /** Empty: the engine's default, which is then shown and sent by name. */
  model: string;
  effort: string;
  budget: string;
  branch: string;
  verify: string;
  combo: string;
}

export const EMPTY_TASK_FORM: TaskForm = {
  title: "",
  prompt: "",
  paths: "",
  engine: "codex",
  model: "",
  effort: "",
  budget: "20",
  branch: "",
  verify: "",
  combo: "",
};

/** Worth polling quickly. wovrad also reports "running" for a graph that is not started yet. */
export function isActive(g: GraphSummary): boolean {
  return g.status === "running" || g.status === "merging";
}

/** Its candidate was published; nothing about it can be changed any more. */
const isPublished = (g: GraphSummary) => g.status === "merged" || g.status === "handed_off";

type Tone = "ok" | "warn" | "err" | "run" | "idle";

/** Graph and node states share names. Green means finished, never merely "ready". */
const STATUS: Record<string, { text: string; tone: Tone }> = {
  running: { text: "运行中", tone: "run" },
  ready_to_integrate: { text: "待合并", tone: "run" },
  merging: { text: "合并中", tone: "run" },
  merged: { text: "已合并", tone: "ok" },
  handed_off: { text: "已移交", tone: "warn" },
  conflict: { text: "冲突", tone: "err" },
  failed: { text: "失败", tone: "err" },
  paused: { text: "已暂停", tone: "warn" },
  not_started: { text: "未启动", tone: "idle" },
  pending: { text: "未开始", tone: "idle" },
  queued: { text: "排队中", tone: "idle" },
  completed: { text: "已完成", tone: "ok" },
  discarded: { text: "已丢弃", tone: "idle" },
  blocked: { text: "已阻塞", tone: "warn" },
  reconciling: { text: "待核对", tone: "warn" },
};

export const describeStatus = (status: string): { text: string; tone: Tone } =>
  STATUS[status] ?? { text: "未知", tone: "idle" };

function nodeNotReadyText(node: GraphNodeDetail, kind: "变更" | "日志"): string {
  if (node.attempt_id === null) return kind === "变更" ? "尚未运行" : "暂无日志";
  if (node.status === "running") return kind === "变更" ? "尚无变更" : "尚无日志";
  return kind === "变更" ? "未产生变更" : "暂无日志";
}

function formatTime(ms: number): string {
  const mins = Math.floor((Date.now() - ms) / 60_000);
  if (mins >= 0 && mins < 1) return "刚刚";
  if (mins > 0 && mins < 60) return `${mins} 分钟前`;
  if (mins > 0 && mins < 24 * 60) return `${Math.floor(mins / 60)} 小时前`;
  return new Date(ms).toLocaleString("zh-CN", {
    month: "numeric",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

interface MoreRows {
  loading: boolean;
  done: boolean;
  load: () => void;
}

export function WorkersPanel({
  overview,
  graphs,
  more,
  pending,
  morePending,
  buddyId,
  summary,
  detail,
  busy,
  project,
  catalog,
  form,
  teamGraphIds,
  onForm,
  onSelect,
  onCreate,
  onDemo: _onDemo,
  onStart,
  onDiscard,
  onRetry,
  onVerify,
  onInspectDiff,
}: {
  overview: M1Overview;
  graphs: GraphSummary[];
  more: MoreRows;
  pending: GraphSummary[];
  morePending: MoreRows;
  buddyId: string;
  summary: GraphSummary | null;
  detail: GraphDetail | null;
  busy: boolean;
  project: V2Project | null;
  catalog: V2RuntimeCatalog | null;
  form: TaskForm;
  /** Graph IDs owned by multi-agent teams, excluded from standalone tasks. */
  teamGraphIds?: ReadonlySet<string>;
  onForm: (form: TaskForm) => void;
  onSelect: (graphId: string) => void;
  onCreate: (input: CreateTaskInput) => Promise<boolean>;
  onDemo: (mode: DemoMode) => void;
  onStart: (graphId: string) => void;
  onDiscard: (graphId: string, nodeId: string) => void;
  onRetry: (graphId: string, nodeId: string) => void;
  onVerify: (graphId: string) => void;
  onInspectDiff: (diff: DiffSource) => void;
}) {
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [discoveredTeamGraphIds, setDiscoveredTeamGraphIds] = useState<Set<string>>(() => new Set());
  const projectId = project?.project_id ?? null;
  const graphSignature = useMemo(
    () => `${graphs.map((g) => g.id).join(",")}|${pending.map((g) => g.id).join(",")}`,
    [graphs, pending]
  );

  // When host does not supply `teamGraphIds`, discover team-owned graph IDs from team workers
  // and pending team approvals for the current project (never guessing by title prefix).
  useEffect(() => {
    if (teamGraphIds !== undefined || !projectId) return;
    let cancelled = false;
    const discover = async () => {
      try {
        const [teamsRes, approvalsRes] = await Promise.all([
          window.wovra.v2TeamList({ project_id: projectId, limit: 20 }).catch(() => null),
          window.wovra.v2ListApprovals(false).catch(() => null),
        ]);
        if (cancelled) return;
        const activeTeams = (teamsRes?.teams ?? []).slice(0, 12);
        const detailResults = await Promise.all(
          activeTeams.map((t) => window.wovra.v2TeamGet(t.team_id).catch(() => null))
        );
        if (cancelled) return;
        const workers = detailResults.flatMap((r) => r?.workers ?? []);
        const approvals = approvalsRes?.approvals ?? [];
        setDiscoveredTeamGraphIds((prev) => {
          const next = collectTeamGraphIds({ workers, approvals, previous: prev });
          if (next.size === prev.size) return prev;
          return next;
        });
      } catch {
        // Ignore unavailable team endpoints (e.g. paired-remote mode).
      }
    };
    void discover();
    return () => {
      cancelled = true;
    };
  }, [teamGraphIds, projectId, graphSignature]);

  const effectiveTeamGraphIds = teamGraphIds ?? discoveredTeamGraphIds;
  const visibleGraphs = useMemo(
    () => graphs.filter((g) => !isTeamManagedGraph(g, effectiveTeamGraphIds)),
    [graphs, effectiveTeamGraphIds]
  );
  const visiblePending = useMemo(
    () => pending.filter((g) => !isTeamManagedGraph(g, effectiveTeamGraphIds)),
    [pending, effectiveTeamGraphIds]
  );
  const hiddenPendingCount = pending.length - visiblePending.length;
  const visiblePendingTotal = Math.max(
    visiblePending.length,
    overview.pending_graph_total - hiddenPendingCount
  );
  const visibleSummary =
    summary && !isTeamManagedGraph(summary, effectiveTeamGraphIds) ? summary : null;
  const shown = visibleSummary && detail?.id === visibleSummary.id ? detail : null;
  const notStarted = !!shown && !shown.started && visibleSummary?.status === "running";
  const graphTitle = visibleSummary?.title || "未命名任务";
  const hasTasks =
    visibleGraphs.length > 0 || visiblePending.length > 0 || visiblePendingTotal > 0;

  const handleCreateTask = async (input: CreateTaskInput): Promise<boolean> => {
    const ok = await onCreate(input);
    if (ok) setShowCreateForm(false);
    return ok;
  };

  return (
    <div className="wv wv-scroll">
      {!hasTasks && (
        <TaskSubmit
          overview={overview}
          buddyId={buddyId}
          form={form}
          onForm={onForm}
          busy={busy}
          project={project}
          catalog={catalog}
          onCreate={handleCreateTask}
        />
      )}

      {visiblePendingTotal > 0 && (
        <>
          <div className="wv-sec">
            <h3>待处理</h3>
            <span className="wv-count" data-tone="warn">
              {visiblePendingTotal}
            </span>
          </div>
          <div className="wv-list wv-scrollable" role="listbox" aria-label="待处理任务">
            {visiblePending.map((g) => (
              <GraphRow
                key={g.id}
                graph={g}
                pending
                selected={g.id === visibleSummary?.id}
                onSelect={onSelect}
              />
            ))}
          </div>
          {visiblePending.length < visiblePendingTotal && !morePending.done && (
            <button
              type="button"
              className="wv-btn wv-wide"
              data-action="more-pending"
              disabled={morePending.loading}
              onClick={morePending.load}
            >
              {morePending.loading ? "加载中" : "加载更多"}
            </button>
          )}
        </>
      )}

      {hasTasks && (
        <>
          <div className="wv-sec">
            <h3>任务列表</h3>
            <span className="wv-count">
              {visibleGraphs.length}
              {visibleGraphs.length > 0 && !more.done ? "+" : ""}
            </span>
            <button
              type="button"
              className={`wv-btn wv-sm ${showCreateForm ? "wv-primary" : ""}`}
              data-action="toggle-new-task"
              aria-expanded={showCreateForm}
              onClick={() => setShowCreateForm((v) => !v)}
            >
              {showCreateForm ? "收起" : "新建任务"}
            </button>
          </div>
          {showCreateForm && (
            <TaskSubmit
              overview={overview}
              buddyId={buddyId}
              form={form}
              onForm={onForm}
              busy={busy}
              project={project}
              catalog={catalog}
              onCreate={handleCreateTask}
            />
          )}
          <div className="wv-list wv-scrollable" role="listbox" aria-label="任务列表">
            {visibleGraphs.map((g) => (
              <GraphRow
                key={g.id}
                graph={g}
                selected={g.id === visibleSummary?.id}
                onSelect={onSelect}
              />
            ))}
          </div>
          {visibleGraphs.length > 0 && !more.done && (
            <button
              type="button"
              className="wv-btn wv-wide"
              data-action="more-graphs"
              disabled={more.loading}
              onClick={more.load}
            >
              {more.loading ? "加载中" : "加载更多"}
            </button>
          )}
        </>
      )}

      {visibleSummary && (
        <>
          <div className="wv-sec">
            <h3>任务详情</h3>
          </div>
          <div className="wv-card wv-stack" data-active-graph={visibleSummary.id}>
            <div className="wv-card-head">
              <div className="wv-title">{graphTitle}</div>
              <StatusPill status={notStarted ? "not_started" : visibleSummary.status} />
            </div>
            {(visibleSummary.target_ref || shown?.combo_test_cmd) && (
              <dl className="wv-kv">
                {visibleSummary.target_ref && (
                  <>
                    <dt>目标分支</dt>
                    <dd className="wv-mono">{visibleSummary.target_ref}</dd>
                  </>
                )}
                {shown && (
                  <>
                    <dt>组合测试</dt>
                    <dd className={shown.combo_test_cmd ? "wv-mono" : undefined}>
                      {shown.combo_test_cmd ?? "未配置"}
                    </dd>
                  </>
                )}
              </dl>
            )}

            {!visibleSummary.workspace_bound && (
              <div className="host-note" data-host="unbound">
                此任务属于目录 {visibleSummary.repo_path ?? "未知"}，当前仅可查看
              </div>
            )}
            {!shown && <div className="wv-note">正在加载详情</div>}
            {shown?.last_error && (
              <div className="host-note" data-host="graph-error">
                <details>
                  <summary>执行出错，查看详情</summary>
                  <span>{shown.last_error}</span>
                </details>
              </div>
            )}
            {shown?.nodes.map((n) => (
              <NodeCard
                key={`${visibleSummary.id}/${n.id}`}
                graph={shown}
                node={n}
                busy={busy}
                onDiscard={onDiscard}
                onRetry={onRetry}
                onInspectDiff={onInspectDiff}
              />
            ))}

            <div className="wv-actions">
              {notStarted && visibleSummary.workspace_bound && (
                <button
                  type="button"
                  className="wv-btn wv-primary"
                  disabled={busy}
                  onClick={() => onStart(visibleSummary.id)}
                >
                  启动 {graphTitle}
                </button>
              )}
              <button
                type="button"
                className="wv-btn"
                data-action="verify"
                disabled={
                  busy ||
                  !visibleSummary.workspace_bound ||
                  isActive(visibleSummary) ||
                  isPublished(visibleSummary)
                }
                onClick={() => onVerify(visibleSummary.id)}
              >
                {shown && !shown.combo_test_cmd
                  ? `生成「${graphTitle}」候选`
                  : `验证并生成「${graphTitle}」候选`}
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function StatusPill({ status, runs }: { status: string; runs?: number }) {
  const { text, tone } = describeStatus(status);
  return (
    <span className="wv-pill" data-tone={tone}>
      {text}
      {runs !== undefined && runs > 1 && ` ×${runs}`}
    </span>
  );
}

function GraphRow({
  graph: g,
  pending = false,
  selected,
  onSelect,
}: {
  graph: GraphSummary;
  pending?: boolean;
  selected: boolean;
  onSelect: (graphId: string) => void;
}) {
  const status = describeStatus(g.status);
  const label = g.title || "未命名任务";
  return (
    <button
      type="button"
      role="option"
      aria-selected={selected}
      {...(pending ? { "data-pending-graph": g.id } : { "data-graph": g.id })}
      className="wv-row"
      onClick={() => onSelect(g.id)}
    >
      <span className="wv-dot" data-tone={status.tone} />
      <span className="wv-row-main">
        <span className="graph-title">{label}</span>
        <span className="wv-note">
          {status.text} · <time>{formatTime(g.created_at_ms)}</time>
        </span>
      </span>
      <span className="wv-row-side">
        {pendingBinding(g) && (
          <span className="wv-pill" data-tone="warn">
            待批准
          </span>
        )}
        {g.failed_count > 0 && (
          <span className="wv-pill" data-tone="err">
            失败 {g.failed_count}
          </span>
        )}
        <span className="wv-pill">
          {g.completed_count}/{g.node_count}
        </span>
      </span>
    </button>
  );
}

interface NodeLog {
  attempt: string | null;
  ready: boolean;
  text: string;
  next: number;
  eof: boolean;
}

function NodeCard({
  graph,
  node,
  busy,
  onDiscard,
  onRetry,
  onInspectDiff,
}: {
  graph: GraphDetail;
  node: GraphNodeDetail;
  busy: boolean;
  onDiscard: (graphId: string, nodeId: string) => void;
  onRetry: (graphId: string, nodeId: string) => void;
  onInspectDiff: (diff: DiffSource) => void;
}) {
  const [stored, setLog] = useState<NodeLog | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const log = stored?.attempt === node.attempt_id ? stored : null;
  const [logError, setLogError] = useState<string | null>(null);
  const loading = useRef(false);
  const open = graph.workspace_bound && !isPublished(graph) && graph.status !== "merging";
  const nodeName = node.title || "子任务";

  useEffect(() => {
    setConfirmDiscard(false);
  }, [graph.id, node.id, node.status]);

  const loadLog = async () => {
    if (loading.current) return;
    loading.current = true;
    try {
      const chunk = await window.wovra.m1GetNodeLog(
        graph.id,
        node.id,
        node.attempt_id,
        log?.next ?? 0,
        LOG_CHUNK
      );
      setLog({
        attempt: node.attempt_id,
        ready: chunk.ready,
        text: (log?.text ?? "") + chunk.text,
        next: chunk.next_offset,
        eof: chunk.eof,
      });
      setLogError(null);
    } catch (err) {
      setLogError(errorText(err));
    } finally {
      loading.current = false;
    }
  };

  return (
    <div className="node-card wv-node wv-stack" data-node-card={node.id}>
      <div className="wv-card-head">
        <div className="wv-title">
          <span className="wv-dot" data-tone={describeStatus(node.status).tone} />
          {nodeName}
        </div>
        <StatusPill status={node.status} runs={node.run_count} />
      </div>
      {node.summary && <p className="wv-sub">{node.summary}</p>}
      {node.allowed_paths.length > 0 && (
        <div className="wv-tags">
          {node.allowed_paths.map((p) => (
            <span key={p} className="wv-tag wv-code">
              {p}
            </span>
          ))}
        </div>
      )}
      {node.status === "reconciling" && (
        <div className="host-note">
          上次执行结果未确认，重试「{nodeName}」将重新运行并预留预算
        </div>
      )}
      {confirmDiscard && (
        <div className="host-note" role="alert" data-confirm-discard={node.id}>
          <div>
            {node.status === "running"
              ? `确认停止并丢弃「${nodeName}」的全部未合并改动？此操作不可撤销。`
              : `确认丢弃「${nodeName}」的全部未合并改动？此操作不可撤销。`}
          </div>
          <div className="wv-actions">
            <button
              type="button"
              className="danger"
              data-action="confirm-discard"
              disabled={busy}
              onClick={() => {
                setConfirmDiscard(false);
                onDiscard(graph.id, node.id);
              }}
            >
              确认丢弃
            </button>
            <button
              type="button"
              className="host-secondary"
              onClick={() => setConfirmDiscard(false)}
            >
              取消
            </button>
          </div>
        </div>
      )}
      <div className="wv-actions">
        {node.diff && (
          <button
            type="button"
            className="wv-btn wv-sm"
            data-action="node-diff"
            onClick={() => onInspectDiff(nodeDiff(graph.id, node))}
          >
            查看变更
          </button>
        )}
        <button
          type="button"
          className="wv-btn wv-sm"
          data-action="node-log"
          onClick={() => void loadLog()}
        >
          {!log ? "查看日志" : log.eof ? "刷新日志" : "加载更多日志"}
        </button>
        {log && (
          <button type="button" className="wv-btn wv-sm" onClick={() => setLog(null)}>
            收起日志
          </button>
        )}
        {open && (node.status === "failed" || node.status === "reconciling") && (
          <button
            type="button"
            className="wv-btn wv-sm"
            data-action="retry"
            disabled={busy}
            onClick={() => onRetry(graph.id, node.id)}
          >
            重试 {nodeName}
          </button>
        )}
        {open && node.status !== "discarded" && !confirmDiscard && (
          <button
            type="button"
            className="wv-btn wv-sm wv-danger wv-push"
            data-action="discard"
            disabled={busy}
            onClick={() => setConfirmDiscard(true)}
          >
            {node.status === "running" ? `停止并丢弃 ${nodeName}` : `丢弃 ${nodeName}`}
          </button>
        )}
      </div>
      {node.attempt_id && !node.ready && (
        <div className="wv-note">{nodeNotReadyText(node, "变更")}</div>
      )}
      {logError && (
        <div className="wv-note" data-tone="err">
          <details>
            <summary>日志加载失败，查看详情</summary>
            <span>{logError}</span>
          </details>
        </div>
      )}
      {log && (
        <pre className="mini-pre wv-pre wv-scrollable">
          {log.text || (log.ready ? "暂无日志" : nodeNotReadyText(node, "日志"))}
        </pre>
      )}
    </div>
  );
}

function TaskSubmit({
  overview,
  buddyId,
  form,
  onForm,
  busy,
  project,
  onCreate,
  catalog,
}: {
  overview: M1Overview;
  buddyId: string;
  project: V2Project | null;
  catalog: V2RuntimeCatalog | null;
  form: TaskForm;
  onForm: (form: TaskForm) => void;
  busy: boolean;
  onCreate: (input: CreateTaskInput) => Promise<boolean>;
}) {
  const engines = (catalog?.harnesses ?? []).filter((h) => h.id !== "acp");
  const strict = isStrict(project);
  const runtime = taskRuntime(catalog, form, strict);
  const models = (catalog?.models ?? []).filter((m) => m.harness === form.engine);
  const engine = engines.find((h) => h.id === form.engine);
  const budget = Number(form.budget);
  const replacement = strictReplacement(catalog, form.engine, strict);
  const [replaced, setReplaced] = useState<{ from: string; to: string } | null>(null);
  const nameOf = (id: string) => engines.find((h) => h.id === id)?.display_name ?? id;

  useEffect(() => {
    if (!replacement) return;
    setReplaced({ from: form.engine, to: replacement });
    onForm({ ...form, engine: replacement, model: "", effort: "" });
  }, [replacement, form, onForm]);

  useEffect(() => {
    if (!strict) setReplaced(null);
  }, [strict]);

  const problem = !catalog
    ? "暂无可用模型"
    : !engine?.installed
      ? `${form.engine} 未安装`
      : !engine.authenticated && !strict
        ? `${engine.display_name} 尚未登录，请先在账号中登录`
        : !runtime.model
          ? "请选择可用模型"
          : strict && !(budget > 0 && budget <= 100)
            ? "预算上限须在 0 到 100 美元之间"
            : null;
  const paths = form.paths
    .split("\n")
    .map((p) => p.trim())
    .filter(Boolean);
  const complete = !!form.title.trim() && !!form.prompt.trim() && paths.length > 0;

  return (
    <form
      className="wv-card wv-stack"
      data-form="task"
      onSubmit={(e) => {
        e.preventDefault();
        if (busy || !complete || problem || !runtime.model) return;
        const [branch, verify, combo] = [form.branch, form.verify, form.combo].map((s) => s.trim());
        void onCreate({
          title: form.title.trim(),
          prompt: form.prompt.trim(),
          allowed_paths: paths,
          engine: form.engine,
          model: runtime.model.model_id,
          ...(runtime.effort ? { effort: runtime.effort } : {}),
          ...(strict ? { budget_usd: budget } : {}),
          ...(project ? { project_id: project.project_id } : {}),
          buddy_id: buddyId,
          ...(branch ? { target_branch: branch } : {}),
          ...(verify ? { verify_cmd: verify } : {}),
          ...(combo ? { combo_test_cmd: combo } : {}),
        }).then((ok) => {
          if (ok) {
            const { engine, model, effort, budget } = form;
            onForm({ ...EMPTY_TASK_FORM, engine, model, effort, budget });
          }
        });
      }}
    >
      <div className="wv-title">新建任务</div>
      <label className="wv-field">
        <span>标题</span>
        <input
          className="wv-input"
          value={form.title}
          maxLength={200}
          aria-label="任务标题"
          placeholder="任务名称"
          onChange={(e) => onForm({ ...form, title: e.target.value })}
        />
      </label>
      <label className="wv-field">
        <span>任务描述</span>
        <textarea
          className="wv-input"
          value={form.prompt}
          maxLength={20000}
          rows={3}
          aria-label="任务描述"
          placeholder="需要完成的内容"
          onChange={(e) => onForm({ ...form, prompt: e.target.value })}
        />
      </label>
      <label className="wv-field">
        <span>允许修改的路径</span>
        <textarea
          className="wv-input wv-code"
          value={form.paths}
          rows={2}
          aria-label="允许修改的路径"
          placeholder="每行一个路径"
          onChange={(e) => onForm({ ...form, paths: e.target.value })}
        />
      </label>
      <div className="wv-grid wv-2">
        <label className="wv-field">
          <span>验收命令</span>
          <input
            className="wv-input wv-code"
            value={form.verify}
            maxLength={1000}
            aria-label="验收命令"
            placeholder="可选"
            onChange={(e) => onForm({ ...form, verify: e.target.value })}
          />
        </label>
        <label className="wv-field">
          <span>组合测试命令</span>
          <input
            className="wv-input wv-code"
            value={form.combo}
            maxLength={1000}
            aria-label="组合测试命令"
            placeholder="合入前必需"
            onChange={(e) => onForm({ ...form, combo: e.target.value })}
          />
        </label>
        <label className="wv-field">
          <span>账号</span>
          <select
            className="wv-input"
            aria-label="账号"
            value={form.engine}
            onChange={(e) => onForm({ ...form, engine: e.target.value, model: "", effort: "" })}
          >
            {!engine && <option value={form.engine}>{form.engine}</option>}
            {engines.map((h) => (
              <option key={h.id} value={h.id} disabled={!canChoose(h, strict)}>
                {h.display_name}
                {harnessNote(h, strict)}
              </option>
            ))}
          </select>
        </label>
        <label className="wv-field">
          <span className="wv-label-row">
            模型
            {runtime.model && (
              <span
                className={`state-pill ${runtime.model.verification === "live" ? "ok" : ""}`}
                data-model-verification={runtime.model.verification}
              >
                {VERIFICATIONS[runtime.model.verification].label}
              </span>
            )}
          </span>
          <select
            className="wv-input"
            aria-label="任务模型"
            value={runtime.model?.model_id ?? ""}
            onChange={(e) => onForm({ ...form, model: e.target.value, effort: "" })}
          >
            {!runtime.model && (
              <option value="" disabled>
                {form.model ? `${form.model} 不可用` : "无可用模型"}
              </option>
            )}
            {models.map((m) => (
              <option key={m.model_id} value={m.model_id} disabled={!canUse(catalog, m, strict)}>
                {m.display_name}
              </option>
            ))}
          </select>
        </label>
        {strict && replaced?.to === form.engine && (
          <div className="wv-note wv-across" role="status" data-engine-replaced={replaced.from}>
            高敏项目不能使用 {nameOf(replaced.from)}，已切换为 {nameOf(replaced.to)}
          </div>
        )}
        {runtime.model && runtime.model.effort_levels.length > 0 && (
          <label className="wv-field">
            <span>思考深度</span>
            <select
              className="wv-input"
              aria-label="任务思考深度"
              value={runtime.effort ?? ""}
              onChange={(e) => onForm({ ...form, effort: e.target.value })}
            >
              {!runtime.effort && <option value="">默认</option>}
              {runtime.model.effort_levels.map((e) => (
                <option key={e} value={e}>
                  {effortLabel(e)}
                </option>
              ))}
            </select>
          </label>
        )}
        {strict && (
          <label className="wv-field">
            <span>预算上限</span>
            <input
              className="wv-input"
              type="number"
              min="0.01"
              max="100"
              step="0.01"
              aria-label="任务预算上限"
              placeholder="美元"
              value={form.budget}
              onChange={(e) => onForm({ ...form, budget: e.target.value })}
            />
          </label>
        )}
        <label className="wv-field">
          <span>目标分支</span>
          <input
            className="wv-input wv-code"
            value={form.branch}
            maxLength={200}
            aria-label="目标分支"
            placeholder="可选"
            onChange={(e) => onForm({ ...form, branch: e.target.value })}
          />
        </label>
      </div>
      {!form.combo.trim() && (
        <div className="wv-note">未填组合测试命令时，候选仅可查看，不能合并</div>
      )}
      {problem && (
        <div className="wv-note" data-tone="err" data-task-problem="true">
          {problem}
        </div>
      )}
      {strict && !problem && (
        <div className="wv-note">高敏项目提交后需批准才会执行</div>
      )}
      <button
        type="submit"
        className="wv-btn wv-primary wv-wide"
        disabled={busy || !complete || problem !== null}
      >
        {busy ? "提交中" : strict ? "提交待批准" : "创建任务"}
      </button>
      <div className="wv-note">
        {project ? `目标项目：${project.name} ` : "目标目录："}
        <span className="wv-mono" data-task-dir="true">
          {project?.repo_path ?? overview.workspace_dir}
        </span>
      </div>
    </form>
  );
}
