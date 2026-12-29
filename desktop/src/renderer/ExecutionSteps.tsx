import { useState } from "react";
import type { V2Turn } from "../shared/types";

export interface ExecutionStepItem {
  label: string;
  detail: string;
  tone?: "ok" | "info" | "warn" | "danger";
}

/** Builds structured execution step metadata from a V2Turn without inventing synthetic facts. */
export function buildTurnSteps(turn: V2Turn): ExecutionStepItem[] {
  const steps: ExecutionStepItem[] = [];
  if (turn.harness || turn.model) {
    steps.push({
      label: "运行引擎",
      detail: `${turn.harness ?? "默认"}${turn.model ? ` · ${turn.model}` : ""}${turn.effort ? ` (${turn.effort})` : ""}`,
      tone: "info",
    });
  }
  if (turn.handoff_id) {
    steps.push({
      label: "上下文交接",
      detail: `已附带交接包 ${turn.handoff_id.slice(0, 12)}`,
      tone: "ok",
    });
  }
  if (turn.resume_decision) {
    steps.push({
      label: "会话接续",
      detail: turn.resume_decision,
      tone: "info",
    });
  }
  if (turn.graph_id) {
    steps.push({
      label: "执行任务图",
      detail: turn.graph_id,
      tone: turn.status === "completed" ? "ok" : turn.status === "failed" ? "danger" : "info",
    });
  }
  if (turn.finished_at_ms !== null && turn.created_at_ms > 0) {
    const secs = Math.max(0, (turn.finished_at_ms - turn.created_at_ms) / 1000);
    steps.push({
      label: "耗时",
      detail: secs < 1 ? `${Math.round(secs * 1000)} ms` : `${secs.toFixed(1)} s`,
      tone: "ok",
    });
  }
  return steps;
}

/**
 * Collapsible execution process group capsule (collapsed by default, GPU-only disclosure motion).
 */
export function ExecutionSteps({
  turn,
  onOpenHandoff,
  onOpenGraph,
}: {
  turn: V2Turn;
  onOpenHandoff?: (handoffId: string) => void;
  onOpenGraph?: (graphId: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const steps = buildTurnSteps(turn);
  if (steps.length === 0) return null;

  const isRunning = turn.status === "running" || turn.status === "queued";
  const summaryLabel = isRunning
    ? `正在执行 · ${turn.harness ?? "引擎"}${turn.model ? ` · ${turn.model}` : ""}`
    : `执行过程 · ${steps.length} 项记录`;

  return (
    <div className="exec-steps" data-exec-steps={turn.turn_id}>
      <button
        type="button"
        className="exec-steps-toggle"
        aria-expanded={open}
        data-action="toggle-exec-steps"
        onClick={() => setOpen((v) => !v)}
      >
        <svg
          className="motion-chevron"
          data-open={open ? "true" : "false"}
          viewBox="0 0 16 16"
          aria-hidden="true"
        >
          <path d="M6 4l4 4-4 4" />
        </svg>
        <span className={`exec-steps-dot ${isRunning ? "running status-pulse" : turn.status}`} />
        <span className="exec-steps-summary">{summaryLabel}</span>
      </button>

      {open && (
        <div className="exec-steps-body motion-disclosure-panel">
          {steps.map((s, idx) => (
            <div key={idx} className="exec-step-row">
              <span className="exec-step-label">{s.label}</span>
              <span className="exec-step-detail">{s.detail}</span>
            </div>
          ))}
          <div className="exec-steps-actions">
            {turn.handoff_id && onOpenHandoff && (
              <button
                type="button"
                className="ghost v2-xs-btn"
                onClick={() => onOpenHandoff(turn.handoff_id!)}
              >
                查看交接包
              </button>
            )}
            {turn.graph_id && onOpenGraph && (
              <button
                type="button"
                className="ghost v2-xs-btn"
                onClick={() => onOpenGraph(turn.graph_id!)}
              >
                查看 Worker 变更
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/** Inline file change summary card in the timeline; clicking opens the right Diff drawer. */
export function InlineDiffCard({
  files,
  title,
  onOpenDiff,
}: {
  files: string[];
  title?: string;
  onOpenDiff: () => void;
}) {
  if (files.length === 0) return null;
  const shown = files.slice(0, 4);
  const extra = files.length - shown.length;
  return (
    <button
      type="button"
      className="inline-diff-card"
      data-action="open-inline-diff"
      onClick={onOpenDiff}
    >
      <span className="inline-diff-icon" aria-hidden="true">
        <svg viewBox="0 0 16 16">
          <path d="M4 2.5h5.5L13 6v7.5H4zM9.5 2.5V6H13" />
        </svg>
      </span>
      <span className="inline-diff-body">
        <strong>{title ?? `工作区变更 · ${files.length} 个文件`}</strong>
        <span className="inline-diff-files">
          {shown.join(" · ")}
          {extra > 0 ? ` 等 +${extra}` : ""}
        </span>
      </span>
      <span className="inline-diff-cta">查看 Diff →</span>
    </button>
  );
}
