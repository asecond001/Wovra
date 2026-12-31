import type {
  DiffTarget,
  GraphDetail,
  GraphNodeDetail,
  PluginManifest,
  PluginPanelSpec,
} from "../shared/types";

/**
 * Host-side gate between workbench data and declarative panels (ADR §4.2).
 *
 * `projectPanel` is the only place that sees both the manifest and the graph. It hands
 * the pane a view holding just what the granted permissions and declared `data_source`
 * allow, so a panel without `subscribe` has no task or diff data to leak.
 */

const KNOWN_PERMISSIONS = ["subscribe", "openPanel", "createDraft", "privateStorage"];

/** M1 renders built-in manifests only; external installation stays closed. */
export const BUILTIN_PLUGINS: readonly string[] = ["wovra.worker-metrics"];

/** What the diff viewer opens, and where the rest of it can be read. */
export interface DiffSource {
  title: string;
  text: string;
  /**
   * `preview`: cut for display, the full text can be loaded. `incomplete`: wovrad itself does
   * not have all of it, so nothing on screen may claim to be the whole change. `not_ready`:
   * the attempt has produced nothing yet.
   */
  state: "complete" | "preview" | "incomplete" | "not_ready";
  totalBytes: number;
  target?: DiffTarget;
  /** Worker whose attempt `target` names. */
  nodeId?: string;
}

export const DIFF_NOT_READY = "尚无变更";

/** Why a task's latest attempt has no change or log to show. */
export function notReady(n: GraphNodeDetail, what: "Diff" | "日志" | "变更"): string {
  const label = what === "Diff" ? "变更" : what;
  if (n.attempt_id === null) return `尚未运行，暂无${label}`;
  return n.status === "running" ? `尚无${label}` : `本次未产生${label}`;
}

/**
 * Why the opened diff may not be shown any more, or null. A diff belongs to one candidate or
 * one attempt; it is never shown on behalf of the next one.
 */
export function outdatedReason(source: DiffSource, graph: GraphDetail | null): string | null {
  const { target, nodeId } = source;
  if (!target || graph?.id !== target.graphId) return null;
  if ("candidateId" in target) {
    return graph.integration?.candidate_id === target.candidateId
      ? null
      : "候选已变化，旧变更已丢弃，请从任务重新打开当前候选";
  }
  const node = graph.nodes.find((n) => n.id === nodeId);
  if (node?.attempt_id === target.attemptId) return null;
  return node && !node.ready
    ? `${notReady(node, "变更")}，上一次尝试的变更已丢弃`
    : "已有新的尝试，旧变更已丢弃，请从任务重新打开";
}

export type PanelView =
  | { kind: "refused"; reason: string }
  | { kind: "empty"; text: string }
  | {
      kind: "task-list";
      rows: { id: string; title: string; status: string; runs: number }[];
    }
  | {
      kind: "chart";
      reserved: number;
      limit: number;
      bars: { id: string; units: number; percent: number }[];
    }
  | {
      kind: "diff-card";
      cards: { id: string; files: string[]; source: DiffSource }[];
    }
  | { kind: "form" };

const refused = (reason: string): PanelView => ({ kind: "refused", reason });

/** Why the whole plugin may not show anything, or null when it may. */
export function pluginBlock(plugin: PluginManifest): string | null {
  if (!BUILTIN_PLUGINS.includes(plugin.id)) {
    return "外部扩展暂未开放，来源与签名校验开放前不会加载";
  }
  const unknown = plugin.permissions.filter((p) => !KNOWN_PERMISSIONS.includes(p));
  if (unknown.length > 0) return `包含未知权限：${unknown.join(", ")}`;
  if (!plugin.permissions.includes("openPanel")) return "未授予打开面板权限，无法显示";
  return null;
}

export function projectPanel(
  plugin: PluginManifest,
  panel: PluginPanelSpec,
  graph: GraphDetail | null
): PanelView {
  const blocked = pluginBlock(plugin);
  if (blocked) return refused(blocked);

  if (panel.kind === "form") {
    if (panel.data_source !== "m1.draft") {
      return refused(`表单不支持数据源 ${panel.data_source || "(空)"}`);
    }
    return plugin.permissions.includes("createDraft")
      ? { kind: "form" }
      : refused("未授予 createDraft 权限，表单不可用");
  }

  const source = {
    "task-list": "m1.active_graph.nodes",
    chart: "m1.active_graph.budget",
    "diff-card": "m1.active_graph.diffs",
  }[panel.kind];
  if (!source) return refused(`未知面板类型：${panel.kind}`);
  if (panel.data_source !== source) {
    return refused(`${panel.kind} 面板不支持数据源 ${panel.data_source || "(空)"}`);
  }
  if (!plugin.permissions.includes("subscribe")) {
    return refused("未授予 subscribe 权限，不提供任务数据");
  }
  if (!graph) return { kind: "empty", text: "尚无选中的任务" };

  switch (panel.kind) {
    case "task-list":
      return {
        kind: "task-list",
        rows: graph.nodes.map((n) => ({
          id: n.id,
          title: n.title,
          status: n.status,
          runs: n.run_count,
        })),
      };
    case "chart":
      return {
        kind: "chart",
        reserved: graph.budget_reserved,
        limit: graph.budget_limit,
        bars: graph.nodes.map((n) => ({
          id: n.id,
          units: n.budget_units,
          percent: Math.min(100, Math.round((n.budget_units / Math.max(1, graph.budget_limit)) * 100)),
        })),
      };
    default: {
      const cards = graph.nodes
        .filter((n) => n.diff.length > 0)
        .map((n) => ({
          id: n.id,
          files: n.changed_files,
          source: nodeDiff(graph.id, n),
        }));
      return cards.length > 0 ? { kind: "diff-card", cards } : { kind: "empty", text: "暂无候选变更" };
    }
  }
}

export function nodeDiff(graphId: string, n: GraphNodeDetail): DiffSource {
  return {
    title: n.title ? `${n.title} · 变更` : "任务变更",
    nodeId: n.id,
    text: n.diff,
    state: !n.diff_truncated ? "complete" : n.attempt_id ? "preview" : "incomplete",
    totalBytes: n.diff_total_bytes,
    ...(n.attempt_id ? { target: { graphId, attemptId: n.attempt_id } } : {}),
  };
}
