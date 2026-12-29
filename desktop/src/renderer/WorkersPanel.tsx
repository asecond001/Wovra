import { useEffect, useRef, useState } from "react";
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
import { nodeDiff, notReady, type DiffSource } from "./plugins";
import {
  canChoose,
  canUse,
  harnessNote,
  isStrict,
  strictReplacement,
  taskRuntime,
  VERIFICATIONS,
} from "./runtime";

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
  ready_to_integrate: { text: "待集成", tone: "run" },
  merging: { text: "合并中", tone: "run" },
  merged: { text: "已合并", tone: "ok" },
  handed_off: { text: "已移交", tone: "warn" },
  conflict: { text: "冲突", tone: "err" },
  failed: { text: "失败", tone: "err" },
  paused: { text: "已暂停", tone: "warn" },
  /** Not a wovrad state: it reports "running" for a graph nobody has started yet. */
  not_started: { text: "未启动", tone: "idle" },
  pending: { text: "未开始", tone: "idle" },
  queued: { text: "排队中", tone: "idle" },
  completed: { text: "已完成", tone: "ok" },
  discarded: { text: "已丢弃", tone: "idle" },
  blocked: { text: "被阻塞", tone: "warn" },
  reconciling: { text: "待核对", tone: "warn" },
};

/** A state this window does not know is shown under the name wovrad gave it. */
export const describeStatus = (status: string): { text: string; tone: Tone } =>
  STATUS[status] ?? { text: status, tone: "idle" };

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
  onForm,
  onSelect,
  onCreate,
  onDemo,
  onStart,
  onDiscard,
  onRetry,
  onVerify,
  onInspectDiff,
}: {
  overview: M1Overview;
  /** Everything known so far, newest first; may reach further back than the overview. */
  graphs: GraphSummary[];
  more: MoreRows;
  /** Graphs waiting for the user. */
  pending: GraphSummary[];
  morePending: MoreRows;
  buddyId: string;
  summary: GraphSummary | null;
  detail: GraphDetail | null;
  busy: boolean;
  /** Where a new task will run: the project on screen. */
  project: V2Project | null;
  /** The engines and models a new task can use. */
  catalog: V2RuntimeCatalog | null;
  form: TaskForm;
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
  const shown = summary && detail?.id === summary.id ? detail : null;
  const notStarted = !!shown && !shown.started && summary?.status === "running";
  return (
    <div className="wv wv-scroll">
      <TaskSubmit
        overview={overview}
        buddyId={buddyId}
        form={form}
        onForm={onForm}
        busy={busy}
        project={project}
        catalog={catalog}
        onCreate={onCreate}
      />

      <details className="wv-card">
        <summary>演练场景</summary>
        <div className="wv-actions">
          <button
            className="wv-btn"
            disabled={busy}
            data-demo="semantic_conflict"
            onClick={() => onDemo("semantic_conflict")}
          >
            双 Worker 语义冲突
          </button>
          <button
            className="wv-btn"
            disabled={busy}
            data-demo="clean_merge"
            onClick={() => onDemo("clean_merge")}
          >
            双 Worker 并发合并
          </button>
          <button
            className="wv-btn"
            disabled={busy || !overview.codex.available}
            data-demo="codex_live"
            onClick={() => onDemo("codex_live")}
          >
            Codex 隔离 Worker
          </button>
        </div>
      </details>

      {overview.pending_graph_total > 0 && (
        <>
          <div className="wv-sec">
            <h3>等待你处理</h3>
            <span className="wv-count" data-tone="warn">
              {overview.pending_graph_total}
            </span>
          </div>
          <div className="wv-list wv-scrollable" role="listbox" aria-label="等待处理的任务图">
            {pending.map((g) => (
              <GraphRow
                key={g.id}
                graph={g}
                pending
                selected={g.id === summary?.id}
                onSelect={onSelect}
              />
            ))}
          </div>
          {pending.length < overview.pending_graph_total && !morePending.done && (
            <button
              className="wv-btn wv-wide"
              data-action="more-pending"
              disabled={morePending.loading}
              onClick={morePending.load}
            >
              {morePending.loading ? "加载中…" : "加载更多待处理任务图"}
            </button>
          )}
        </>
      )}

      <div className="wv-sec">
        <h3>任务图历史</h3>
        <span className="wv-count">
          {graphs.length}
          {more.done ? "" : "+"}
        </span>
      </div>
      {graphs.length === 0 && <div className="wv-empty">还没有任务图，提交任务后会出现在这里</div>}
      <div className="wv-list wv-scrollable" role="listbox" aria-label="任务图历史">
        {graphs.map((g) => (
          <GraphRow key={g.id} graph={g} selected={g.id === summary?.id} onSelect={onSelect} />
        ))}
      </div>
      {!more.done && (
        <button
          className="wv-btn wv-wide"
          data-action="more-graphs"
          disabled={more.loading}
          onClick={more.load}
        >
          {more.loading ? "加载中…" : "加载更多任务图"}
        </button>
      )}

      {summary && (
        <>
          <div className="wv-sec">
            <h3>任务图详情</h3>
          </div>
          <div className="wv-card wv-stack" data-active-graph={summary.id}>
            <div className="wv-card-head">
              <div className="wv-title">{summary.title || summary.id}</div>
              <StatusPill status={notStarted ? "not_started" : summary.status} />
            </div>
            <dl className="wv-kv">
              <dt>目标引用</dt>
              <dd className="wv-mono">{summary.target_ref || "未报告"}</dd>
              <dt>基线</dt>
              <dd className="wv-mono">{summary.base_commit.slice(0, 8)}</dd>
              <dt>预算</dt>
              <dd>
                预留 {summary.budget_reserved} · 已用 {summary.budget_spent} · 上限{" "}
                {summary.budget_limit}
              </dd>
              {shown && (
                <>
                  <dt>组合测试</dt>
                  <dd className={shown.combo_test_cmd ? "wv-mono" : undefined}>
                    {shown.combo_test_cmd ?? "未配置（候选不能批准）"}
                  </dd>
                </>
              )}
            </dl>

            {!summary.workspace_bound && (
              <div className="host-note" data-host="unbound">
                这个任务图属于工作区以前绑定的目录（{summary.repo_path ?? "未知"}），现在只能查看。
              </div>
            )}
            {!shown && <div className="wv-note">正在加载任务图详情…</div>}
            {shown?.last_error && (
              <div className="host-note" data-host="graph-error">
                {shown.last_error}
              </div>
            )}
            {shown?.nodes.map((n) => (
              <NodeCard
                key={`${summary.id}/${n.id}`}
                graph={shown}
                node={n}
                busy={busy}
                onDiscard={onDiscard}
                onRetry={onRetry}
                onInspectDiff={onInspectDiff}
              />
            ))}

            <div className="wv-actions">
              {notStarted && summary.workspace_bound && (
                <button
                  className="wv-btn wv-primary"
                  disabled={busy}
                  onClick={() => onStart(summary.id)}
                >
                  启动
                </button>
              )}
              <button
                className="wv-btn"
                data-action="verify"
                disabled={
                  busy || !summary.workspace_bound || isActive(summary) || isPublished(summary)
                }
                onClick={() => onVerify(summary.id)}
              >
                {shown && !shown.combo_test_cmd ? "生成候选（无组合测试）" : "生成候选并跑组合测试"}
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
    <span className="wv-pill" data-tone={tone} title={status}>
      {text}
      {runs !== undefined && ` ×${runs}`}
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
  return (
    <button
      role="option"
      aria-selected={selected}
      {...(pending ? { "data-pending-graph": g.id } : { "data-graph": g.id })}
      className="wv-row"
      onClick={() => onSelect(g.id)}
    >
      <span className="wv-dot" data-tone={status.tone} />
      <span className="wv-row-main">
        <span className="graph-title" title={g.title || g.id}>
          {g.title || g.id}
        </span>
        <span className="wv-note">
          {status.text} ·{" "}
          <time title={new Date(g.created_at_ms).toLocaleString()}>{formatTime(g.created_at_ms)}</time>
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
        <span className="wv-pill" title="已完成 / 全部 Worker">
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
  // A log belongs to one attempt; the next attempt starts without one.
  const log = stored?.attempt === node.attempt_id ? stored : null;
  const [logError, setLogError] = useState<string | null>(null);
  const loading = useRef(false);
  const open = graph.workspace_bound && !isPublished(graph) && graph.status !== "merging";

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
          {node.title || node.id}
        </div>
        <StatusPill status={node.status} runs={node.run_count} />
      </div>
      {node.summary && <p className="wv-sub">{node.summary}</p>}
      <div className="wv-tags">
        {node.allowed_paths.map((p) => (
          <span key={p} className="wv-tag wv-code" title="允许修改的路径">
            {p}
          </span>
        ))}
        {node.candidate_sha && (
          <span className="wv-tag wv-code">
            <i>候选</i>
            {node.candidate_sha.slice(0, 12)}
          </span>
        )}
      </div>
      {node.status === "reconciling" && (
        <div className="host-note">
          上次执行的结果或费用无法确认。重试会再次调用引擎并重新预留预算。
        </div>
      )}
      <div className="wv-actions">
        {node.diff && (
          <button
            className="wv-btn wv-sm"
            data-action="node-diff"
            onClick={() => onInspectDiff(nodeDiff(graph.id, node))}
          >
            看 Diff
          </button>
        )}
        <button className="wv-btn wv-sm" data-action="node-log" onClick={() => void loadLog()}>
          {!log ? "看日志" : log.eof ? "加载新日志" : "继续加载日志"}
        </button>
        {log && (
          <button className="wv-btn wv-sm" onClick={() => setLog(null)}>
            收起日志
          </button>
        )}
        {open && (node.status === "failed" || node.status === "reconciling") && (
          <button
            className="wv-btn wv-sm"
            data-action="retry"
            disabled={busy}
            onClick={() => onRetry(graph.id, node.id)}
          >
            重试
          </button>
        )}
        {open && node.status !== "discarded" && (
          <button
            className="wv-btn wv-sm wv-danger wv-push"
            data-action="discard"
            disabled={busy}
            onClick={() => onDiscard(graph.id, node.id)}
          >
            {node.status === "running" ? "停止并丢弃" : "丢弃改动"}
          </button>
        )}
      </div>
      {node.attempt_id && !node.ready && <div className="wv-note">{notReady(node, "Diff")}</div>}
      {logError && (
        <div className="wv-note" data-tone="err">
          日志加载失败: {logError}
        </div>
      )}
      {log && (
        <pre className="mini-pre wv-pre wv-scrollable">
          {log.text || (log.ready ? "(日志为空)" : notReady(node, "日志"))}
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
  // The form outlives a change of project, and of its security level. An engine this one cannot use
  // does not stay chosen, and the user is told.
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
    ? "还没有读到可用的模型，暂时不能提交任务"
    : !engine?.installed
      ? `引擎 ${form.engine} 没有安装，暂时不能提交任务`
      : !engine.authenticated && !strict
        ? `引擎 ${engine.display_name} 还没有登录，请先在「账号」中登录`
        : !runtime.model
          ? "需要先选择一个可用的模型"
          : strict && !(budget > 0 && budget <= 100)
            ? "预算上限要大于 0，最多 100 美元"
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
          // What the note below the form says. It is not looked up again later.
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
      <div className="wv-title">提交任务</div>
      <label className="wv-field">
        <span>标题</span>
        <input
          className="wv-input"
          value={form.title}
          maxLength={200}
          aria-label="任务标题"
          placeholder="一句话说明要做什么"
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
          placeholder="要改什么、怎样算完成"
          onChange={(e) => onForm({ ...form, prompt: e.target.value })}
        />
      </label>
      <label className="wv-field">
        <span>
          允许修改的路径 <i>每行一个</i>
        </span>
        <textarea
          className="wv-input wv-code"
          value={form.paths}
          rows={2}
          aria-label="允许修改的路径"
          placeholder="例如 src/parser.rs"
          onChange={(e) => onForm({ ...form, paths: e.target.value })}
        />
      </label>
      <div className="wv-grid wv-2">
        <label className="wv-field" title="对每个 Worker 的结果运行">
          <span>
            验收命令 <i>可选</i>
          </span>
          <input
            className="wv-input wv-code"
            value={form.verify}
            maxLength={1000}
            aria-label="验收命令"
            placeholder="逐个 Worker 运行"
            onChange={(e) => onForm({ ...form, verify: e.target.value })}
          />
        </label>
        <label className="wv-field" title="对集成后的候选运行，例如 python3 -m unittest">
          <span>
            组合测试命令 <i>批准前必需</i>
          </span>
          <input
            className="wv-input wv-code"
            value={form.combo}
            maxLength={1000}
            aria-label="组合测试命令"
            placeholder="python3 -m unittest"
            onChange={(e) => onForm({ ...form, combo: e.target.value })}
          />
        </label>
        <label className="wv-field">
          <span>执行引擎</span>
          <select
            className="wv-input"
            aria-label="执行引擎"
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
        <label className="wv-field" title={runtime.model ? VERIFICATIONS[runtime.model.verification].explain : undefined}>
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
                {form.model ? `${form.model}（已不可用）` : "没有可用的模型"}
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
            高敏项目不能使用 {nameOf(replaced.from)}，执行引擎已改为 {nameOf(replaced.to)}。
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
                  {e}
                </option>
              ))}
            </select>
          </label>
        )}
        {strict && (
          <label className="wv-field" title="批准时会再次显示。按 API 用量估算，达到后任务停止">
            <span>
              预算上限 <i>美元</i>
            </span>
            <input
              className="wv-input"
              type="number"
              min="0.01"
              max="100"
              step="0.01"
              aria-label="任务预算上限"
              value={form.budget}
              onChange={(e) => onForm({ ...form, budget: e.target.value })}
            />
          </label>
        )}
        <label className="wv-field" title="只作为基线，不会移动这个分支">
          <span>
            基于的分支 <i>可选</i>
          </span>
          <input
            className="wv-input wv-code"
            value={form.branch}
            maxLength={200}
            aria-label="目标分支"
            placeholder="不会移动它"
            onChange={(e) => onForm({ ...form, branch: e.target.value })}
          />
        </label>
      </div>
      {!form.combo.trim() && (
        <div className="wv-note">没有组合测试命令时，候选只能查看，不能批准合并。</div>
      )}
      {problem && (
        <div className="wv-note" data-tone="err" data-task-problem="true">
          {problem}
        </div>
      )}
      {strict && !problem && (
        <div className="wv-note">这是高敏项目：提交后要在窗口上方批准，任务才会执行。</div>
      )}
      <button
        type="submit"
        className="wv-btn wv-primary wv-wide"
        disabled={busy || !complete || problem !== null}
      >
        {busy ? "处理中…" : strict ? "提交，等待批准" : "提交并启动"}
      </button>
      <div className="wv-note">
        {project ? `在项目「${project.name}」中执行：` : "在工作区中执行："}
        <span className="wv-mono" data-task-dir="true">
          {project?.repo_path ?? overview.workspace_dir}
        </span>
      </div>
    </form>
  );
}
