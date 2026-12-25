import { useRef, useState } from "react";
import type {
  CreateTaskInput,
  DemoMode,
  GraphDetail,
  GraphNodeDetail,
  GraphSummary,
  M1Overview,
} from "../shared/types";
import { errorText } from "./errors";
import { pendingBinding } from "./HostBar";
import { nodeDiff, notReady, type DiffSource } from "./plugins";

const LOG_CHUNK = 64 * 1024;

export interface TaskForm {
  title: string;
  prompt: string;
  paths: string;
  engine: string;
  branch: string;
  verify: string;
  combo: string;
}

export const EMPTY_TASK_FORM: TaskForm = {
  title: "",
  prompt: "",
  paths: "",
  engine: "codex",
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
  return (
    <div className="scroll-pane">
      <TaskSubmit
        overview={overview}
        buddyId={buddyId}
        form={form}
        onForm={onForm}
        busy={busy}
        onCreate={onCreate}
      />

      <details className="sub-card">
        <summary>演练场景</summary>
        <div className="worker-actions">
          <button disabled={busy} data-demo="semantic_conflict" onClick={() => onDemo("semantic_conflict")}>
            双 Worker 语义冲突
          </button>
          <button disabled={busy} data-demo="clean_merge" onClick={() => onDemo("clean_merge")}>
            双 Worker 并发合并
          </button>
          <button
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
          <div className="pane-title">等待你处理 ({overview.pending_graph_total})</div>
          <div className="graph-list" role="listbox" aria-label="等待处理的任务图">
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
              data-action="more-pending"
              disabled={morePending.loading}
              onClick={morePending.load}
            >
              {morePending.loading ? "加载中…" : "加载更多待处理任务图"}
            </button>
          )}
        </>
      )}

      <div className="pane-title">任务图历史 ({graphs.length}{more.done ? "" : "+"})</div>
      <div className="graph-list" role="listbox" aria-label="任务图历史">
        {graphs.length === 0 && <div className="meta">还没有任务图</div>}
        {graphs.map((g) => (
          <GraphRow key={g.id} graph={g} selected={g.id === summary?.id} onSelect={onSelect} />
        ))}
      </div>
      {!more.done && (
        <button data-action="more-graphs" disabled={more.loading} onClick={more.load}>
          {more.loading ? "加载中…" : "加载更多任务图"}
        </button>
      )}

      {summary && (
        <div className="sub-card" data-active-graph={summary.id}>
          <div className="kv-row">
            <strong>{summary.title || summary.id}</strong>
            <span className={`badge status-${summary.status}`}>{summary.status}</span>
          </div>
          <div className="meta">
            <span className="host-mono">{summary.target_ref}</span> @{" "}
            {summary.base_commit.slice(0, 8)} · 预算 预留{" "}
            {summary.budget_reserved} / 已用 {summary.budget_spent} / 上限 {summary.budget_limit}
            {shown && ` · 组合测试: ${shown.combo_test_cmd ?? "未配置（候选不能批准）"}`}
          </div>

          {!summary.workspace_bound && (
            <div className="host-note" data-host="unbound">
              这个任务图属于工作区以前绑定的目录（{summary.repo_path ?? "未知"}），现在只能查看。
            </div>
          )}
          {!shown && <div className="meta">正在加载任务图详情…</div>}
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

          <div className="bubble-actions">
            {shown && !shown.started && summary.workspace_bound && summary.status === "running" && (
              <button disabled={busy} onClick={() => onStart(summary.id)}>
                启动
              </button>
            )}
            <button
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
      )}
    </div>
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
  return (
    <button
      role="option"
      aria-selected={selected}
      {...(pending ? { "data-pending-graph": g.id } : { "data-graph": g.id })}
      className={`graph-item ${selected ? "selected" : ""}`}
      onClick={() => onSelect(g.id)}
    >
      <span className="graph-title">{g.title || g.id}</span>
      <span className="meta">
        {g.status} · {g.completed_count}/{g.node_count}
        {g.failed_count > 0 && ` · 失败 ${g.failed_count}`}
        {pendingBinding(g) && " · 待批准"} · {new Date(g.created_at_ms).toLocaleString()}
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
    <div className="node-card" data-node-card={node.id}>
      <div className="kv-row">
        <strong>{node.title || node.id}</strong>
        <span className={`badge status-${node.status}`}>
          {node.status} (×{node.run_count})
        </span>
      </div>
      <div className="meta">允许路径: {node.allowed_paths.join(", ")}</div>
      {node.candidate_sha && <div className="meta">候选: {node.candidate_sha.slice(0, 12)}</div>}
      {node.status === "reconciling" && (
        <div className="host-note">
          上次执行的结果或费用无法确认。重试会再次调用引擎并重新预留预算。
        </div>
      )}
      {node.summary && <div className="meta">{node.summary}</div>}
      <div className="bubble-actions">
        {node.diff && (
          <button data-action="node-diff" onClick={() => onInspectDiff(nodeDiff(graph.id, node))}>
            看 Diff
          </button>
        )}
        <button data-action="node-log" onClick={() => void loadLog()}>
          {!log ? "看日志" : log.eof ? "加载新日志" : "继续加载日志"}
        </button>
        {log && <button onClick={() => setLog(null)}>收起日志</button>}
        {open && (node.status === "failed" || node.status === "reconciling") && (
          <button data-action="retry" disabled={busy} onClick={() => onRetry(graph.id, node.id)}>
            重试
          </button>
        )}
        {open && node.status !== "discarded" && (
          <button
            className="danger"
            data-action="discard"
            disabled={busy}
            onClick={() => onDiscard(graph.id, node.id)}
          >
            {node.status === "running" ? "停止并丢弃" : "丢弃改动"}
          </button>
        )}
      </div>
      {node.attempt_id && !node.ready && <div className="meta">{notReady(node, "Diff")}</div>}
      {logError && <div className="meta">日志加载失败: {logError}</div>}
      {log && <pre className="mini-pre">{log.text || (log.ready ? "(日志为空)" : notReady(node, "日志"))}</pre>}
    </div>
  );
}

function TaskSubmit({
  overview,
  buddyId,
  form,
  onForm,
  busy,
  onCreate,
}: {
  overview: M1Overview;
  buddyId: string;
  form: TaskForm;
  onForm: (form: TaskForm) => void;
  busy: boolean;
  onCreate: (input: CreateTaskInput) => Promise<boolean>;
}) {
  const engineReady = form.engine === overview.codex.engine && overview.codex.available;
  const paths = form.paths
    .split("\n")
    .map((p) => p.trim())
    .filter(Boolean);
  const complete = !!form.title.trim() && !!form.prompt.trim() && paths.length > 0;

  return (
    <form
      className="sub-card task-form"
      data-form="task"
      onSubmit={(e) => {
        e.preventDefault();
        if (busy || !complete || !engineReady) return;
        const [branch, verify, combo] = [form.branch, form.verify, form.combo].map((s) => s.trim());
        void onCreate({
          title: form.title.trim(),
          prompt: form.prompt.trim(),
          allowed_paths: paths,
          engine: form.engine,
          buddy_id: buddyId,
          ...(branch ? { target_branch: branch } : {}),
          ...(verify ? { verify_cmd: verify } : {}),
          ...(combo ? { combo_test_cmd: combo } : {}),
        }).then((ok) => {
          if (ok) onForm({ ...EMPTY_TASK_FORM, engine: form.engine });
        });
      }}
    >
      <div className="sub-title">提交任务</div>
      <input
        value={form.title}
        maxLength={200}
        aria-label="任务标题"
        placeholder="标题"
        onChange={(e) => onForm({ ...form, title: e.target.value })}
      />
      <textarea
        value={form.prompt}
        maxLength={20000}
        rows={3}
        aria-label="任务描述"
        placeholder="任务描述：要改什么、怎样算完成"
        onChange={(e) => onForm({ ...form, prompt: e.target.value })}
      />
      <textarea
        value={form.paths}
        rows={2}
        aria-label="允许修改的路径"
        placeholder={"允许修改的路径，每行一个\n例如 src/parser.rs"}
        onChange={(e) => onForm({ ...form, paths: e.target.value })}
      />
      <input
        value={form.verify}
        maxLength={1000}
        aria-label="验收命令"
        placeholder="验收命令（可选，对每个 Worker 的结果运行）"
        onChange={(e) => onForm({ ...form, verify: e.target.value })}
      />
      <input
        value={form.combo}
        maxLength={1000}
        aria-label="组合测试命令"
        placeholder="组合测试命令，例如 python3 -m unittest"
        onChange={(e) => onForm({ ...form, combo: e.target.value })}
      />
      {!form.combo.trim() && (
        <div className="meta">没有组合测试命令时，候选只能查看，不能批准合并。</div>
      )}
      <div className="form-row">
        <select
          aria-label="执行引擎"
          value={form.engine}
          onChange={(e) => onForm({ ...form, engine: e.target.value })}
        >
          <option value={overview.codex.engine} disabled={!overview.codex.available}>
            {overview.codex.engine}
            {overview.codex.available ? "" : "（未安装）"}
          </option>
        </select>
        <input
          value={form.branch}
          maxLength={200}
          aria-label="目标分支"
          placeholder="基于的分支（可选，不会移动它）"
          onChange={(e) => onForm({ ...form, branch: e.target.value })}
        />
        <button type="submit" className="primary" disabled={busy || !complete || !engineReady}>
          {busy ? "处理中…" : "提交并启动"}
        </button>
      </div>
      {!engineReady && <div className="meta">引擎 {form.engine} 当前不可用，暂时不能提交任务</div>}
      <div className="meta">工作区: {overview.workspace_dir}</div>
    </form>
  );
}
