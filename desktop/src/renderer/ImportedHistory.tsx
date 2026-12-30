import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { V2Session } from "../shared/types";
import { StepsDisclosure } from "./ExecutionSteps";
import {
  clipText,
  hasEarlier,
  importedRows,
  importErrorText,
  importSourceLabel,
  openEarlier,
  openHistory,
  stepsSummary,
  type ImportedHistory,
  type ImportedPart,
  type ImportedRow,
  type ImportedStep,
} from "./importState";
import { MarkdownView } from "./MarkdownView";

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

interface Stored {
  sessionId: string;
  history: ImportedHistory | null;
  error: string | null;
}

/** The part of a conversation from before it was imported, from its end backwards. */
export function useImportedHistory(
  session: V2Session | null | undefined,
  onStatus: (text: string) => void
): ImportedView {
  const label = importSourceLabel(session?.imported_from);
  const sessionId = label ? session!.session_id : null;
  const [stored, setStored] = useState<Stored | null>(null);
  const [loading, setLoading] = useState(false);
  /** Every read belongs to one number; what comes back for an older one is dropped. */
  const reads = useRef(0);
  const busy = useRef(false);
  const shown = stored?.sessionId === sessionId ? stored : null;
  const status = useRef(onStatus);
  status.current = onStatus;

  const open = useCallback(async (sid: string, notice?: string) => {
    const read = ++reads.current;
    const isWanted = () => read === reads.current;
    busy.current = true;
    setLoading(true);
    try {
      const history = await openHistory(window.wovra.v2ImportTurns, sid, isWanted);
      if (!isWanted()) return;
      setStored({ sessionId: sid, history, error: null });
      if (notice) status.current(notice);
    } catch (err) {
      if (isWanted()) setStored({ sessionId: sid, history: null, error: importErrorText(err) });
    } finally {
      if (isWanted()) {
        busy.current = false;
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (sessionId === null) return;
    void open(sessionId);
    const stop = window.wovra.onV2Event((ev) => {
      const { action, session_ids: ids, session_id: one } = ev.payload ?? {};
      const isImport = ev.kind === "session.changed" && action === "imported";
      if (isImport && (Array.isArray(ids) ? ids.includes(sessionId) : one === sessionId)) {
        void open(sessionId, "导入历史已更新，已从头重新读取");
      } else if (ev.kind === "stream.gap") {
        void open(sessionId);
      }
    });
    return () => {
      stop();
      reads.current += 1;
      busy.current = false;
      setLoading(false);
    };
  }, [sessionId, open]);

  const history = shown?.history ?? null;
  const loadEarlier = useCallback(() => {
    if (!history || !hasEarlier(history) || busy.current) return;
    const read = ++reads.current;
    const isWanted = () => read === reads.current;
    busy.current = true;
    setLoading(true);
    openEarlier(window.wovra.v2ImportTurns, history, isWanted)
      .then((next) => {
        if (!isWanted()) return;
        setStored({ sessionId: history.sessionId, history: next.history, error: null });
        if (next.reset) status.current("导入历史已更新，已从头重新读取");
      })
      .catch((err: unknown) => {
        if (isWanted()) status.current(`读取更早的导入历史失败: ${importErrorText(err)}`);
      })
      .finally(() => {
        if (!isWanted()) return;
        busy.current = false;
        setLoading(false);
      });
  }, [history]);

  const rows = useMemo(() => importedRows(history), [history]);
  return {
    label,
    rows,
    totalTurns: history?.totalTurns ?? 0,
    hasEarlier: hasEarlier(history),
    loading: sessionId !== null && loading,
    error: shown?.error ?? null,
    loadEarlier,
    reload: () => sessionId !== null && void open(sessionId),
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
      <span className="v2-muted-note">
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
        <button type="button" className="ghost v2-xs-btn" onClick={view.reload}>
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
