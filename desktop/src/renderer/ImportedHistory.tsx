import { useEffect, useMemo, useRef, useState } from "react";
import type { V2Session } from "../shared/types";
import { FailureNotice } from "./conversationParts";
import { StepsDisclosure } from "./ExecutionSteps";
import {
  clipText,
  hasEarlier,
  HistoryReader,
  importedRows,
  importSourceLabel,
  type HistoryState,
  type ImportedPart,
  type ImportedRow,
  type ImportedStep,
} from "./importState";
import { MarkdownView } from "./MarkdownView";
import { sessionsOf } from "./workspace";

const TEXT_CHARS = 20_000;
const STEP_CHARS = 2_000;

export interface ImportedView {
  /** Name of the tool the conversation comes from; null if it began here. */
  label: string | null;
  rows: ImportedRow[];
  hasEarlier: boolean;
  loading: boolean;
  error: string | null;
  loadEarlier: () => void;
  reload: () => void;
}

/** The part of a conversation from before it was imported, from its end backwards. */
export function useImportedHistory(
  session: V2Session | null | undefined,
  onStatus: (text: string, level: "error" | "notice") => void
): ImportedView {
  const label = importSourceLabel(session?.imported_from);
  const sessionId = label ? session!.session_id : null;
  const status = useRef(onStatus);
  status.current = onStatus;
  const [state, setState] = useState<HistoryState | null>(null);
  const [reader] = useState(
    () =>
      new HistoryReader(window.wovra.v2ImportTurns, setState, (text, level) =>
        status.current(text, level)
      )
  );

  useEffect(() => {
    void reader.open(sessionId);
    if (sessionId === null) return;
    const stop = window.wovra.onV2Event((ev) => {
      if (ev.kind === "session.changed" && ev.payload?.action === "imported") {
        reader.changed(sessionsOf(ev.payload) ?? []);
      } else if (ev.kind === "stream.gap") {
        void reader.open(sessionId);
      }
    });
    return () => {
      stop();
      void reader.open(null);
    };
  }, [sessionId, reader]);

  // Until it is about this conversation it says nothing.
  const shown = state?.sessionId === sessionId ? state : null;
  const history = shown?.history ?? null;
  const rows = useMemo(() => importedRows(history), [history]);
  return {
    label,
    rows,
    hasEarlier: hasEarlier(history),
    loading: sessionId !== null && (shown?.loading ?? true),
    error: shown?.error ?? null,
    loadEarlier: () => void reader.earlier(),
    reload: () => reader.retry(),
  };
}

/** Says where this part comes from, and gets what is before it. */
export function ImportedHead({ view }: { view: ImportedView }) {
  return (
    <div
      className="cv-imported-head"
      data-imported-head="true"
      data-at-start={!view.loading && !view.error && !view.hasEarlier ? "true" : undefined}
    >
      <span data-imported-source={view.label}>导入自 {view.label}</span>
      {view.error ? (
        <FailureNotice
          raw={view.error}
          fallback="导入的历史没有加载出来"
          extra={
            <button type="button" className="cv-btn" data-action="retry-imported" onClick={view.reload}>
              重试
            </button>
          }
          data-imported-error="true"
        />
      ) : view.hasEarlier ? (
        <button
          type="button"
          className="cv-btn"
          data-action="load-earlier-imported"
          disabled={view.loading}
          onClick={view.loadEarlier}
        >
          {view.loading ? "加载中" : "加载更早"}
        </button>
      ) : (
        view.loading && <span role="status">加载中</span>
      )}
    </div>
  );
}

export function ImportedTail() {
  return (
    <div className="cv-divider" data-imported-tail="true">
      <span>以上为导入内容</span>
    </div>
  );
}

function ClippedText({ text, max, plain }: { text: string; max: number; plain?: boolean }) {
  const [whole, setWhole] = useState(false);
  const { text: part, cut } = whole ? { text, cut: 0 } : clipText(text, max);
  return (
    <>
      {plain ? <pre className="cv-output">{part}</pre> : <MarkdownView text={part} />}
      {cut > 0 && (
        <button type="button" className="cv-btn" onClick={() => setWhole(true)}>
          显示全部
        </button>
      )}
    </>
  );
}

function StepView({ step }: { step: ImportedStep }) {
  if (step.kind === "thinking") {
    return (
      <div className="cv-imported-step" data-step="thinking">
        <span className="cv-step-name">思考</span>
        <ClippedText text={step.text} max={STEP_CHARS} />
      </div>
    );
  }
  if (step.kind === "diff_summary") {
    return (
      <div className="cv-imported-step" data-step="diff">
        <span className="cv-step">
          <span className="cv-step-name">编辑</span>
          <code className="cv-ellipsis">{step.path}</code>
          <span className="tok-diff-add">+{step.added}</span>
          <span className="tok-diff-del">−{step.removed}</span>
        </span>
        {step.excerpt && <ClippedText text={step.excerpt} max={STEP_CHARS} plain />}
      </div>
    );
  }
  return (
    <div className="cv-imported-step" data-step="tool">
      <span className="cv-step">
        <span className="cv-step-name">使用</span>
        <code className="cv-ellipsis">{step.tool}</code>
        {step.is_error && <span className="cv-step-failed">失败</span>}
      </span>
      {step.input && <ClippedText text={step.input} max={STEP_CHARS} plain />}
      {step.output && <ClippedText text={step.output} max={STEP_CHARS} plain />}
    </div>
  );
}

/** What a group of steps did, in one line. */
function stepsLine(steps: ImportedStep[]): string {
  const files = new Set(steps.flatMap((s) => (s.kind === "diff_summary" ? [s.path] : []))).size;
  const tools = steps.filter((s) => s.kind === "tool_call_summary").length;
  const done = [
    ...(files > 0 ? [`已编辑 ${files} 个文件`] : []),
    ...(tools > 0 ? [`使用工具 ${tools} 次`] : []),
  ];
  return done.length > 0 ? done.join("，") : "思考过程";
}

/** One part of an imported turn, in the conversation as well as in the preview before. */
export function ImportedPartView({
  id,
  part,
}: {
  id: string;
  part: ImportedPart;
  /** Not shown any more; accepted until the preview stops passing it. */
  meta?: string;
}) {
  if (part.type === "steps") {
    return (
      <StepsDisclosure id={id} summary={stepsLine(part.steps)}>
        {() => part.steps.map((s, i) => <StepView key={i} step={s} />)}
      </StepsDisclosure>
    );
  }
  return (
    <div className={part.type === "user" ? "cv-user" : "cv-answer"}>
      <ClippedText text={part.text} max={TEXT_CHARS} />
    </div>
  );
}

export function ImportedRowView({ row }: { row: ImportedRow }) {
  return (
    <div data-imported-turn={row.turn.ordinal} data-imported-part={row.part.type}>
      <ImportedPartView id={row.key} part={row.part} />
    </div>
  );
}
