import { useEffect, useMemo, useRef, useState } from "react";
import type { V2Session } from "../shared/types";
import { StepsDisclosure } from "./ExecutionSteps";
import {
  clipText,
  hasEarlier,
  HistoryReader,
  importedRows,
  importSourceLabel,
  stepsSummary,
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
  totalTurns: number;
  hasEarlier: boolean;
  loading: boolean;
  error: string | null;
  loadEarlier: () => void;
  reload: () => void;
}

/** The part of a conversation from before it was imported, from its end backwards. */
export function useImportedHistory(
  session: V2Session | null | undefined,
  onStatus: (text: string) => void
): ImportedView {
  const label = importSourceLabel(session?.imported_from);
  const sessionId = label ? session!.session_id : null;
  const status = useRef(onStatus);
  status.current = onStatus;
  const [state, setState] = useState<HistoryState | null>(null);
  const [reader] = useState(
    () => new HistoryReader(window.wovra.v2ImportTurns, setState, (text) => status.current(text))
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
    totalTurns: history?.totalTurns ?? 0,
    hasEarlier: hasEarlier(history),
    loading: sessionId !== null && (shown?.loading ?? true),
    error: shown?.error ?? null,
    loadEarlier: () => void reader.earlier(),
    reload: () => reader.retry(),
  };
}

/** Says where this part comes from, and gets what is before it. */
export function ImportedHead({ view }: { view: ImportedView }) {
  const turns = new Set(view.rows.map((r) => r.turn.ordinal)).size;
  return (
    <div className="imported-head" data-imported-head="true">
      <span className="state-pill info" data-imported-source={view.label}>
        导入自 {view.label} · 已脱敏
      </span>
      <span className="v2-muted-note" data-imported-error={view.error ? "true" : undefined}>
        {view.error
          ? `导入历史读取失败：${view.error}`
          : view.rows.length === 0
            ? view.loading
              ? "正在读取导入历史…"
              : "没有可显示的导入内容"
            : view.hasEarlier
              ? `共 ${view.totalTurns} 轮，已显示最近 ${turns} 轮`
              : `共 ${view.totalTurns} 轮，已到开头`}
      </span>
      {view.error && (
        <button type="button" className="ghost v2-xs-btn" data-action="retry-imported" onClick={view.reload}>
          重试
        </button>
      )}
      {view.hasEarlier && (
        <button
          type="button"
          className="v2-mini-btn"
          data-action="load-earlier-imported"
          disabled={view.loading}
          onClick={view.loadEarlier}
        >
          {view.loading ? "加载中…" : "加载更早历史"}
        </button>
      )}
    </div>
  );
}

export function ImportedTail() {
  return (
    <div className="v2-switch-divider" data-imported-tail="true">
      <span className="v2-switch-dot" aria-hidden="true" />
      <span className="v2-switch-text">以上是导入的历史，从这里继续</span>
    </div>
  );
}

function ClippedText({ text, max, plain }: { text: string; max: number; plain?: boolean }) {
  const [whole, setWhole] = useState(false);
  const { text: part, cut } = whole ? { text, cut: 0 } : clipText(text, max);
  return (
    <>
      {plain ? <pre className="imported-pre">{part}</pre> : <MarkdownView text={part} />}
      {cut > 0 && (
        <button type="button" className="ghost v2-xs-btn" onClick={() => setWhole(true)}>
          还有 {cut.toLocaleString("zh-CN")} 个字符，显示全部
        </button>
      )}
    </>
  );
}

function StepView({ step }: { step: ImportedStep }) {
  if (step.kind === "thinking") {
    return (
      <div className="imported-step" data-step="thinking">
        <span className="exec-step-label">思考摘要</span>
        <ClippedText text={step.text} max={STEP_CHARS} />
      </div>
    );
  }
  if (step.kind === "diff_summary") {
    return (
      <div className="imported-step" data-step="diff">
        <span className="exec-step-label">
          文件变更 · {step.path} <span className="tok-diff-add">+{step.added}</span>{" "}
          <span className="tok-diff-del">−{step.removed}</span>
        </span>
        {step.excerpt && <ClippedText text={step.excerpt} max={STEP_CHARS} plain />}
      </div>
    );
  }
  return (
    <div className="imported-step" data-step="tool">
      <span className="exec-step-label">
        工具 · {step.tool}
        {step.is_error && <span className="imported-step-error"> · 出错</span>}
      </span>
      {step.input && <ClippedText text={step.input} max={STEP_CHARS} plain />}
      {step.output && <ClippedText text={step.output} max={STEP_CHARS} plain />}
    </div>
  );
}

/** One part of an imported turn, in the conversation as well as in the preview before. */
export function ImportedPartView({
  id,
  part,
  meta,
}: {
  id: string;
  part: ImportedPart;
  meta?: string;
}) {
  if (part.type === "steps") {
    return (
      <StepsDisclosure id={id} tone="completed" summary={`执行过程 · ${stepsSummary(part.steps)}`}>
        {() => part.steps.map((s, i) => <StepView key={i} step={s} />)}
      </StepsDisclosure>
    );
  }
  const isUser = part.type === "user";
  return (
    <div className={`tl-row ${isUser ? "tl-own" : ""}`}>
      <div className={`card block-card ${isUser ? "user" : "agent"}`}>
        <div className="card-meta">
          <strong>{isUser ? "你" : "助手"}</strong>
          {meta && <span>{meta}</span>}
        </div>
        <div className="card-body">
          <ClippedText text={part.text} max={TEXT_CHARS} />
        </div>
      </div>
    </div>
  );
}

export function ImportedRowView({ row }: { row: ImportedRow }) {
  const { ordinal, model, created_at_ms: at } = row.turn;
  const meta = [
    `第 ${ordinal + 1} 轮`,
    ...(row.part.type === "assistant" && model ? [model] : []),
    ...(at ? [new Date(at).toLocaleString("zh-CN", { dateStyle: "short", timeStyle: "short" })] : []),
  ].join(" · ");
  return (
    <div className="imported-row" data-imported-turn={ordinal} data-imported-part={row.part.type}>
      <ImportedPartView id={row.key} part={row.part} meta={meta} />
    </div>
  );
}
