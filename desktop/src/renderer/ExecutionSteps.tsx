import { useEffect, useState, type ReactNode } from "react";
import type { V2Turn } from "../shared/types";
import { Icon } from "./conversationParts";

/** One quiet line that opens what was done. Its content is only made while it is open. */
export function StepsDisclosure({
  id,
  summary,
  children,
}: {
  id: string;
  summary: string;
  children: () => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="cv-steps" data-exec-steps={id}>
      <button
        type="button"
        className="cv-steps-toggle"
        aria-expanded={open}
        data-action="toggle-exec-steps"
        onClick={() => setOpen((v) => !v)}
      >
        <span className="cv-ellipsis">{summary}</span>
        <span className="cv-steps-chevron motion-chevron" data-open={open ? "true" : "false"}>
          <Icon name="chevronRight" />
        </span>
      </button>
      {open && <div className="cv-steps-body motion-disclosure-panel">{children()}</div>}
    </div>
  );
}

/** Files each finished turn changed. They do not change any more, so they are asked for once. */
const filesOfGraph = new Map<string, string[]>();

function useTurnFiles(turn: V2Turn): string[] {
  const over = turn.status === "completed" || turn.status === "failed" || turn.status === "cancelled";
  const graphId = over ? turn.graph_id : null;
  const [, setLoaded] = useState(0);
  useEffect(() => {
    if (graphId === null || filesOfGraph.has(graphId)) return;
    let gone = false;
    window.wovra.m1GetGraph(graphId).then(
      (graph) => {
        filesOfGraph.set(graphId, [...new Set(graph.nodes.flatMap((n) => n.changed_files))]);
        if (!gone) setLoaded((n) => n + 1);
      },
      // The answer can be read without it.
      () => undefined
    );
    return () => {
      gone = true;
    };
  }, [graphId]);
  return (graphId !== null && filesOfGraph.get(graphId)) || [];
}

/** What a turn changed. Nothing is shown for one that changed nothing. */
export function ExecutionSteps({
  turn,
  onOpenGraph,
}: {
  turn: V2Turn;
  onOpenGraph?: (graphId: string) => void;
}) {
  const files = useTurnFiles(turn);
  if (files.length === 0) return null;
  return (
    <StepsDisclosure id={turn.turn_id} summary={`已编辑 ${files.length} 个文件`}>
      {() => (
        <>
          {files.map((f) => (
            <div key={f} className="cv-step">
              <span className="cv-step-name">编辑</span>
              <code className="cv-ellipsis">{f}</code>
            </div>
          ))}
          {onOpenGraph && (
            <button type="button" className="cv-btn" onClick={() => onOpenGraph(turn.graph_id!)}>
              查看变更
            </button>
          )}
        </>
      )}
    </StepsDisclosure>
  );
}

/** What has changed in the project and is not committed yet; opens the changes on the right. */
export function InlineDiffCard({ files, onOpenDiff }: { files: string[]; onOpenDiff: () => void }) {
  if (files.length === 0) return null;
  return (
    <button type="button" className="cv-changes" data-action="open-inline-diff" onClick={onOpenDiff}>
      <Icon name="file" />
      <span>{files.length} 个文件未提交</span>
      <span className="cv-spring" />
      <span className="cv-changes-open">查看变更</span>
      <Icon name="chevronRight" />
    </button>
  );
}
