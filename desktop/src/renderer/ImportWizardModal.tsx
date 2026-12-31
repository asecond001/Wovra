import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type {
  V2ImportPreviewResult,
  V2ImportSourceApp,
  V2ImportState,
  V2Project,
} from "../shared/types";
import { ImportedPartView } from "./ImportedHistory";
import {
  checkAndTakeOver,
  filterScan,
  IMPORT_SOURCES,
  importErrorText,
  importSourceLabel,
  isClean,
  isSameState,
  levelLabel,
  listedSessions,
  outcomeOf,
  outdatedCheck,
  partsOf,
  pickOf,
  problemHint,
  problemLabel,
  readiness,
  readScan,
  refreshPicks,
  runImport,
  sessionToOpen,
  setPicked,
  toRecheck,
  unpick,
  wishOf,
  withoutConsent,
  withWish,
  triOf,
  withoutSource,
  wishInput,
  type Checked,
  type CheckedAll,
  type ImportReport,
  type Outcome,
  type PickedSession,
  type Picks,
  type ScanFilter,
  type ScanGroup,
  type ScanView,
  type SourcePaths,
  type StatusFilter,
  type Tri,
  type Wish,
  type Wishes,
} from "./importState";
import type { OpenProblem } from "./workspace";

type Step = "scan" | "preview" | "run";

const STEPS: { id: Step; label: string }[] = [
  { id: "scan", label: "选择来源" },
  { id: "preview", label: "选择对话" },
  { id: "run", label: "导入" },
];
const STATUS_FILTERS: { id: StatusFilter; label: string }[] = [
  { id: "all", label: "全部" },
  { id: "new", label: "未导入" },
  { id: "has_updates", label: "有更新" },
  { id: "imported", label: "已导入" },
];
const NO_FILTER: ScanFilter = { source: null, status: "all", query: "" };
/** Sessions of one project shown at first. */
const GROUP_ROWS = 50;
const SAMPLE_TURNS = 3;

const count = (n: number) => n.toLocaleString("zh-CN");
const day = (ms: number) => (ms ? new Date(ms).toLocaleDateString("zh-CN") : "");

function StatePill({ state }: { state: V2ImportState }) {
  if (state.status === "new") return <span className="state-pill">未导入</span>;
  if (state.status === "imported") return <span className="state-pill ok">已导入</span>;
  const more = state.new_turns + (state.extended_turns ?? 0);
  return <span className="state-pill info">有更新 +{more}</span>;
}

function TriCheck({
  tri,
  label,
  onChange,
  action,
}: {
  tri: Tri;
  label: string;
  onChange: (on: boolean) => void;
  action?: string;
}) {
  const ref = useRef<HTMLInputElement | null>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = tri === "some";
  }, [tri]);
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label={label}
      data-action={action}
      checked={tri === "all"}
      onChange={() => onChange(tri !== "all")}
    />
  );
}

/** Rows of one project, which can be chosen as a whole. Long ones are shown in parts. */
function Group({
  id,
  name,
  source,
  tri,
  total,
  onToggle,
  children,
}: {
  id: string;
  name: string;
  source: V2ImportSourceApp;
  tri: Tri;
  total: number;
  onToggle: (on: boolean) => void;
  children: (shown: number) => ReactNode;
}) {
  const [open, setOpen] = useState(true);
  const [shown, setShown] = useState(GROUP_ROWS);
  return (
    <div className="import-group" data-import-group={id}>
      <div className="import-group-head">
        <TriCheck
          tri={tri}
          label={`选择项目 ${name} 的全部对话`}
          action="import-toggle-project"
          onChange={onToggle}
        />
        <button
          type="button"
          className="import-group-toggle"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
        >
          <svg
            className="motion-chevron"
            data-open={open ? "true" : "false"}
            viewBox="0 0 16 16"
            width="16"
            height="16"
            aria-hidden="true"
          >
            <path d="M6 4.5 9.5 8 6 11.5" />
          </svg>
          <strong>{name}</strong>
        </button>
        <span className="v2-muted-note">
          {importSourceLabel(source)} · {total}
        </span>
      </div>
      {open && (
        <div className="import-rows">
          {children(shown)}
          {total > shown && (
            <button
              type="button"
              className="ghost v2-xs-btn"
              onClick={() => setShown((n) => n + 200)}
            >
              显示更多 ({total - shown})
            </button>
          )}
        </div>
      )}
    </div>
  );
}

type Sample = { key: string; page: V2ImportPreviewResult | null; error: string | null };

/** Preview of one conversation: source, target project, redaction state, and message sample first. */
function Detail({
  pick,
  checked,
  wish,
  projects,
  similar,
  onWish,
  onDrop,
  onStale,
  onRecheck,
}: {
  pick: PickedSession;
  checked: Checked | undefined;
  wish: Wish | undefined;
  projects: V2Project[];
  similar: PickedSession[];
  onWish: (keys: string[], wish: Wish | null) => void;
  onDrop: (picks: PickedSession[]) => void;
  onStale: () => void;
  onRecheck: () => void;
}) {
  const [offset, setOffset] = useState(0);
  const [sample, setSample] = useState<Sample | null>(null);
  const [forAll, setForAll] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);

  const [reads, setReads] = useState(0);
  const { key, source, path } = pick;
  const place = JSON.stringify(wishInput(wish));
  useEffect(() => {
    let left = false;
    setSample(null);
    window.wovra
      .v2ImportPreview({
        source,
        ...(path === undefined ? {} : { path }),
        idempotency_keys: [key],
        ...(JSON.parse(place) as object),
        limit: 1,
        sample_turns: SAMPLE_TURNS,
        turn_offset: offset,
      })
      .then((page) => !left && setSample({ key, page, error: null }))
      .catch((err: unknown) => !left && setSample({ key, page: null, error: importErrorText(err) }));
    return () => {
      left = true;
    };
  }, [key, source, path, place, offset, reads]);

  const read = sample?.page?.sessions[0];
  const isStale = read !== undefined && !isSameState(checked, read);
  const isMarked = checked?.problem?.code === "import_outdated";
  const stale = useRef(onStale);
  stale.current = onStale;
  useEffect(() => {
    if (isStale && !isMarked) stale.current();
  }, [isStale, isMarked]);

  const found = checked?.found;
  const target = found?.target;
  const problem = checked?.problem;
  const shown = isStale || isMarked ? undefined : read;
  const level = target ? levelLabel(target) : null;
  const notes = sample?.page?.warnings ?? [];
  const keys = forAll ? [...new Set([pick.key, ...similar.map((p) => p.key)])] : [pick.key];

  const chooseDir = async () => {
    try {
      const { path } = await window.wovra.v2PickProjectFolder();
      setPickError(null);
      if (path) onWish(keys, { kind: "dir", path });
    } catch (err) {
      setPickError(importErrorText(err));
    }
  };

  return (
    <div className="import-detail wv-scrollable" data-import-detail={pick.key}>
      <div className="import-detail-title">
        <strong>{pick.title}</strong>
        <div className="import-tags">
          <span className="state-pill">{importSourceLabel(pick.source)}</span>
          {found && <StatePill state={found.import_state} />}
          {found && (
            <span
              className={`state-pill ${found.session.redacted_secrets > 0 ? "ok" : ""}`}
              data-import-redacted={found.session.redacted_secrets}
            >
              {found.session.redacted_secrets > 0 ? "已脱敏" : "无需脱敏"}
            </span>
          )}
          <span className="v2-muted-note">{pick.turns} 轮</span>
        </div>
      </div>

      <section className="import-section" data-import-target={problem ? problem.code : "ok"}>
        <div className="import-section-title">目标项目</div>
        {!checked && <div className="v2-muted-note">正在检查</div>}
        {target && (
          <div className="import-target" data-import-worktree={target.worktree_path ? "true" : undefined}>
            <div className="import-target-head">
              <strong>{target.project_name}</strong>
              <span className="state-pill">{target.action === "new" ? "新建项目" : "已有项目"}</span>
              {level && (
                <span className="state-pill warn" data-import-level={level}>
                  {level}
                </span>
              )}
            </div>
            {level && <div className="v2-muted-note">高敏项目每条消息均需批准后执行</div>}
          </div>
        )}
        {problem && (
          <div className="import-problem" role="status" data-import-problem={problem.code}>
            <strong>{problemLabel(problem.code)}</strong>
            {problemHint(problem.code) && <span>{problemHint(problem.code)}</span>}
            {problem.code === "import_outdated" && (
              <button
                type="button"
                className="v2-mini-btn"
                data-action="import-recheck-one"
                onClick={() => {
                  setReads((n) => n + 1);
                  onRecheck();
                }}
              >
                重新检查
              </button>
            )}
          </div>
        )}
        {checked && problem?.code !== "not_found" && !isMarked && (
          <div className="import-assign">
            <select
              aria-label="指定目标项目"
              data-input="import-project"
              value={wish?.kind === "project" ? wish.projectId : ""}
              onChange={(e) =>
                onWish(keys, e.target.value ? { kind: "project", projectId: e.target.value } : null)
              }
            >
              <option value="">自动匹配项目</option>
              {projects.map((p) => (
                <option key={p.project_id} value={p.project_id}>
                  {p.name}
                  {levelLabel(p) ? ` · ${levelLabel(p)}` : ""}
                </option>
              ))}
            </select>
            <button type="button" className="v2-mini-btn" data-action="import-pick-dir" onClick={() => void chooseDir()}>
              选择文件夹
            </button>
            {problem?.code === "project_conflict" && found?.import_state.session_id && (
              <button
                type="button"
                className="v2-mini-btn"
                data-action="import-keep-project"
                onClick={() => onWish(keys, { kind: "keep" })}
              >
                留在原项目
              </button>
            )}
            {wish && (
              <button type="button" className="ghost v2-mini-btn" onClick={() => onWish(keys, null)}>
                恢复自动
              </button>
            )}
          </div>
        )}
        {wish?.kind === "dir" && <div className="v2-muted-note">已指定文件夹</div>}
        {wish?.kind === "keep" && <div className="v2-muted-note">已确认留在原项目</div>}
        {problem && (
          <div className="import-assign">
            <button
              type="button"
              className="v2-mini-btn"
              data-action="import-skip"
              onClick={() => onDrop(forAll ? [pick, ...similar] : [pick])}
            >
              跳过{forAll ? `这 ${similar.length + 1} 条` : "此对话"}
            </button>
          </div>
        )}
        {similar.length > 0 && (
          <label className="import-forall">
            <input
              type="checkbox"
              data-action="import-for-all"
              checked={forAll}
              onChange={(e) => setForAll(e.target.checked)}
            />
            同时应用于「{pick.projectName}」的另外 {similar.length} 条
          </label>
        )}
        {pickError && <div className="v2-warn-line">{pickError}</div>}
      </section>

      {((found?.session.warnings ?? []).length > 0 ||
        (found?.import_state.conflicting_turns ?? 0) > 0 ||
        notes.length > 0) && (
        <section className="import-section">
          {(found?.import_state.conflicting_turns ?? 0) > 0 && (
            <div className="v2-warn-line">
              {found!.import_state.conflicting_turns} 轮在来源中已修改，将保留原已导入内容
            </div>
          )}
          {(found?.session.warnings ?? []).map((w, i) => (
            <div key={i} className="v2-warn-line">
              {w}
            </div>
          ))}
          {notes.map((w, i) => (
            <div key={`page${i}`} className="v2-warn-line" data-import-page-warning="true">
              {w}
            </div>
          ))}
        </section>
      )}

      <section className="import-section" data-import-samples="true">
        <div className="import-section-title">
          消息预览
          <span className="import-pager">
            <button
              type="button"
              className="ghost v2-xs-btn"
              disabled={offset === 0 || !sample}
              onClick={() => setOffset((n) => Math.max(0, n - SAMPLE_TURNS))}
            >
              上一段
            </button>
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="import-sample-next"
              disabled={!shown || shown.next_turn_offset === null}
              onClick={() => setOffset(shown?.next_turn_offset ?? 0)}
            >
              下一段
            </button>
          </span>
        </div>
        {!sample && <div className="v2-muted-note">正在读取预览</div>}
        {(isStale || isMarked) && <div className="v2-muted-note">来源已变化，重新检查后可预览</div>}
        {sample?.error && <div className="v2-warn-line">{sample.error}</div>}
        {shown?.sample_turns.map((t) => (
          <div key={t.ordinal} className="import-sample" data-import-sample={t.ordinal}>
            {partsOf(t.blocks).map(({ at, part }) => (
              <ImportedPartView
                key={at}
                id={`sample:${t.ordinal}:${at}`}
                part={part}
                meta={`第 ${t.ordinal + 1} 轮`}
              />
            ))}
          </div>
        ))}
      </section>
    </div>
  );
}

const OUTCOMES: Record<Outcome, string> = {
  clean: "导入完成",
  partial: "部分导入完成",
  unknown: "部分结果未确认",
  nothing: "未导入任何对话",
};

const CANNOT_OPEN: Record<Exclude<OpenProblem["reason"], "failed">, string> = {
  gone: "该对话已不存在",
  elsewhere: "该对话已移至其他项目，请在侧栏打开",
  archived: "该对话已归档",
  project_archived: "该对话所属项目已归档",
};

interface ToOpen {
  sessionId: string;
  projectId: string;
}

function Report({
  report,
  running,
  recheck,
  problem,
  sessionTitles,
  onOpen,
}: {
  report: ImportReport;
  running: boolean;
  recheck: number;
  problem: { to: ToOpen; why: OpenProblem } | null;
  sessionTitles: ReadonlyMap<string, string>;
  onOpen: (to: ToOpen, restore?: boolean) => void;
}) {
  const r = report.receipt;
  const share = report.total === 0 ? 1 : report.done / report.total;
  const skipped = r.skipped_sessions.length + r.omitted_skipped_sessions;
  const unconfirmedFailures = report.failures.filter((f) => f.attempted);
  const hardFailures = report.failures.filter((f) => !f.attempted);
  const unconfirmedCount = unconfirmedFailures.reduce((sum, f) => sum + f.keys.length, 0);
  const failedCount = hardFailures.reduce((sum, f) => sum + f.keys.length, 0);
  const stats: [string, string, number][] = [
    ["created", "新增对话", r.created_sessions],
    ["updated", "更新对话", r.updated_sessions],
    ["skipped", "跳过", skipped],
    ...(unconfirmedCount > 0 ? ([["unconfirmed", "未确认", unconfirmedCount]] as [string, string, number][]) : []),
    ...(unconfirmedCount === 0 || failedCount > 0
      ? ([["failed", "失败", failedCount]] as [string, string, number][])
      : []),
  ];
  const [shown, setShown] = useState(GROUP_ROWS);
  const [shownSkipped, setShownSkipped] = useState(GROUP_ROWS);
  const listedSkipped = Math.min(shownSkipped, r.skipped_sessions.length);
  const outcome = outcomeOf(report);
  const noNewContent =
    !running &&
    outcome === "clean" &&
    r.created_sessions === 0 &&
    r.updated_sessions === 0 &&
    r.appended_turns === 0 &&
    r.extended_turns === 0;

  return (
    <div className="import-report wv-scrollable" data-import-report={running ? "running" : "done"}>
      <div className="import-progress-head">
        <strong data-import-outcome={running ? "running" : outcome}>
          {running ? "正在导入" : OUTCOMES[outcome]}
        </strong>
        <span className="v2-muted-note">
          {report.done} / {report.total}
        </span>
      </div>
      <div
        className="import-progress"
        role="progressbar"
        aria-label="导入进度"
        aria-valuemin={0}
        aria-valuemax={report.total}
        aria-valuenow={report.done}
      >
        <span style={{ transform: `scaleX(${share})` }} />
      </div>
      {noNewContent ? (
        <div className="import-no-new" data-import-no-new="true">
          没有新内容
        </div>
      ) : (
        <div className="import-stats">
          {stats.map(([id, label, n]) => (
            <div key={id} className="import-stat" data-import-stat={id}>
              <strong>{count(n)}</strong>
              <span>{label}</span>
            </div>
          ))}
        </div>
      )}
      {problem && (
        <div className="import-problem" role="alert" data-import-open-problem={problem.why.reason}>
          <strong>无法打开对话</strong>
          <span>
            {problem.why.reason === "failed"
              ? "读取对话位置失败，请重试"
              : CANNOT_OPEN[problem.why.reason]}
          </span>
          {(problem.why.reason === "archived" || problem.why.reason === "project_archived") && (
            <button
              type="button"
              className="v2-mini-btn"
              data-action="import-restore-open"
              onClick={() => onOpen(problem.to, true)}
            >
              恢复并打开
            </button>
          )}
          {problem.why.reason === "failed" && (
            <>
              <button
                type="button"
                className="v2-mini-btn"
                data-action="import-retry-open"
                onClick={() => onOpen(problem.to)}
              >
                重试
              </button>
              {problem.why.message && (
                <details>
                  <summary>详情</summary>
                  <span>{problem.why.message}</span>
                </details>
              )}
            </>
          )}
        </div>
      )}
      {!running && unconfirmedCount > 0 && (
        <div
          className="import-problem"
          role="alert"
          data-import-recheck={recheck}
          data-import-unconfirmed={unconfirmedCount}
        >
          <strong>有 {count(unconfirmedCount)} 条对话结果未确认</strong>
          <span>
            这些对话可能已经写入。请点击下方「重新检查」核对结果，已导入的内容不会重复。
          </span>
          <details>
            <summary>详情</summary>
            {unconfirmedFailures.map((f, i) => (
              <div key={i} className="import-failure-detail">
                <div>
                  {importSourceLabel(f.source)}：{f.message}
                </div>
                {f.titles.map((t, j) => (
                  <div key={j}>{t}</div>
                ))}
              </div>
            ))}
          </details>
        </div>
      )}
      {!running && recheck > 0 && unconfirmedCount === 0 && (
        <div className="import-problem" data-import-recheck={recheck}>
          <strong>有 {count(recheck)} 条对话未导入</strong>
          <span>点击下方「重新检查」核对并继续导入，已导入的内容不会重复</span>
        </div>
      )}
      {r.conflicting_turns > 0 && (
        <div className="import-problem" data-import-conflicts={r.conflicting_turns}>
          <strong>{count(r.conflicting_turns)} 轮在来源中已修改</strong>
          <span>已保留原导入内容</span>
        </div>
      )}
      {report.moved.length > 0 && (
        <div className="import-problem">
          <strong>{report.moved.length} 条对话的目标项目已变化</strong>
          <span>请在下方列表中确认位置</span>
        </div>
      )}
      {hardFailures.map((f, i) => (
        <div key={i} className="import-problem danger" data-import-failure="true">
          <strong>
            未执行 · {importSourceLabel(f.source)} · {f.titles.length} 条
          </strong>
          <span>本次导入已停止</span>
          <details>
            <summary>详情</summary>
            <div>{f.message}</div>
            {f.titles.map((t, j) => (
              <div key={j}>{t}</div>
            ))}
          </details>
        </div>
      ))}
      {skipped > 0 && (
        <section className="import-section" data-import-skipped={skipped}>
          <div className="import-section-title">已跳过 {skipped} 条</div>
          {r.skipped_sessions.slice(0, shownSkipped).map((s, i) => (
            <div key={i} className="import-skipped" data-import-code={s.code}>
              <span className="state-pill warn">{problemLabel(s.code)}</span>
              <span>
                <strong>{s.title ?? s.external_id ?? "未命名对话"}</strong>
                <span className="v2-muted-note">{problemHint(s.code) ?? s.reason}</span>
              </span>
            </div>
          ))}
          {r.skipped_sessions.length > listedSkipped && (
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="import-more-skipped"
              onClick={() => setShownSkipped((n) => n + 200)}
            >
              显示更多 ({count(r.skipped_sessions.length - listedSkipped)})
            </button>
          )}
          {r.omitted_skipped_sessions > 0 && (
            <div className="v2-muted-note">
              另有 {count(r.omitted_skipped_sessions)} 条未展开
            </div>
          )}
        </section>
      )}
      {r.warnings.length > 0 && (
        <details className="import-section" data-import-warnings={r.warnings.length}>
          <summary>{r.warnings.length} 条提示</summary>
          {r.warnings.map((w, i) => (
            <div key={i} className="v2-warn-line">
              {w}
            </div>
          ))}
        </details>
      )}
      {!running && r.sessions.length > 0 && (
        <section className="import-section">
          <div className="import-section-title">已导入的对话</div>
          {r.sessions.slice(0, shown).map((s) => (
            <div key={s.session_id} className="import-done-row">
              <span className="state-pill">{importSourceLabel(s.source)}</span>
              <span className="import-done-id">
                {sessionTitles.get(`${s.source}:${s.external_id}`) ?? s.external_id}
              </span>
              <span className="v2-muted-note">
                {s.action === "created"
                  ? "新导入"
                  : s.action === "updated"
                    ? "已更新"
                    : "无变化"}
              </span>
              <button
                type="button"
                className="ghost v2-xs-btn"
                onClick={() => onOpen({ sessionId: s.session_id, projectId: s.project_id })}
              >
                打开
              </button>
            </div>
          ))}
          {r.sessions.length + r.omitted_sessions > shown && (
            <button
              type="button"
              className="ghost v2-xs-btn"
              disabled={r.sessions.length <= shown}
              onClick={() => setShown((n) => n + 200)}
            >
              {r.sessions.length <= shown
                ? `另有 ${r.sessions.length + r.omitted_sessions - Math.min(shown, r.sessions.length)} 条，可在侧栏查看`
                : `显示更多 (${r.sessions.length - shown})`}
            </button>
          )}
        </section>
      )}
    </div>
  );
}

/**
 * Brings conversations of other tools into Wovra: choose source, choose conversations, import.
 * Stays mounted while closed so an in-progress import finishes cleanly.
 */
export function ImportWizardModal({
  open,
  projects,
  reduceMotion,
  onClose,
  onImported,
  onOpenSession,
  onStatus,
  hasHostApproval = false,
  onJumpToHostBar,
}: {
  open: boolean;
  projects: V2Project[];
  reduceMotion: boolean;
  onClose: () => void;
  onImported: () => Promise<void>;
  onOpenSession: (
    sessionId: string,
    projectId: string,
    restore: boolean,
    isWanted: () => boolean
  ) => Promise<OpenProblem | "not_wanted" | null>;
  onStatus: (text: string, level: "error" | "notice") => void;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
}) {
  const [step, setStep] = useState<Step>("scan");
  const [paths, setPaths] = useState<SourcePaths>({});
  const [view, setView] = useState<ScanView | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<ScanFilter>(NO_FILTER);
  const [picks, setPicks] = useState<Picks>(new Map());
  const [wishes, setWishes] = useState<Wishes>(new Map());
  const [checked, setChecked] = useState<CheckedAll>(new Map());
  const [checking, setChecking] = useState(false);
  const [focus, setFocus] = useState<string | null>(null);
  const [report, setReport] = useState<ImportReport | null>(null);
  const [running, setRunning] = useState(false);
  const [closing, setClosing] = useState(false);
  const [reset, setReset] = useState<ReadonlySet<string>>(new Set());
  const [openProblem, setOpenProblem] = useState<{ to: ToOpen; why: OpenProblem } | null>(null);
  const latest = useRef({ picks, wishes });
  latest.current = { picks, wishes };

  const choose = useCallback((next: { picks: Picks; wishes: Wishes }) => {
    latest.current = { picks: next.picks, wishes: next.wishes };
    setPicks(next.picks);
    setWishes(next.wishes);
  }, []);

  const scans = useRef(0);
  const checks = useRef(0);
  const stop = useRef(false);
  const opens = useRef(0);
  const closeTimer = useRef(0);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const openNow = useRef(open);
  openNow.current = open;

  // ---- step 1

  const scan = useCallback(async (at: SourcePaths, after: ScanView | null) => {
    const read = ++scans.current;
    setScanning(true);
    setError(null);
    try {
      const next = await readScan(window.wovra.v2ImportScan, at, after);
      if (read !== scans.current) return;
      setView(next);
      const now = refreshPicks(latest.current.picks, latest.current.wishes, next, at);
      choose(now);
      if (now.reset.length > 0) setReset((prev) => new Set([...prev, ...now.reset]));
    } catch (err) {
      if (read === scans.current) setError(importErrorText(err));
    } finally {
      if (read === scans.current) setScanning(false);
    }
  }, [choose]);

  useEffect(() => {
    if (open && step === "scan" && view === null && !scanning && error === null) void scan(paths, null);
  }, [open, step, view, scanning, error, paths, scan]);

  const changePath = (app: V2ImportSourceApp, path: string | null) => {
    const next = { ...paths };
    if (path === null) delete next[app];
    else next[app] = path;
    setPaths(next);
    const rest = withoutSource(latest.current.picks, latest.current.wishes, app);
    choose(rest);
    setChecked((prev) => new Map([...prev].filter(([key]) => rest.picks.has(key))));
    setFocus((prev) => (prev && rest.picks.has(prev) ? prev : null));
    setView(null);
    void scan(next, null);
  };

  const choosePath = async (app: V2ImportSourceApp, kind: "directory" | "file") => {
    try {
      const { path } = await window.wovra.v2PickImportPath(kind);
      if (path) changePath(app, path);
    } catch (err) {
      setError(importErrorText(err));
    }
  };

  const groups = useMemo(() => filterScan(view, filter), [view, filter]);
  const visible = useMemo(
    () => groups.flatMap((g) => g.sessions.map((s) => pickOf(g, s, paths))),
    [groups, paths]
  );
  const toggle = (items: PickedSession[], on: boolean) => {
    const now = latest.current;
    choose(on ? { ...now, picks: setPicked(now.picks, items, true) } : unpick(now.picks, now.wishes, items));
  };

  // ---- step 2

  const check = useCallback(async (of: PickedSession[], at: Wishes) => {
    const read = ++checks.current;
    setChecking(true);
    setError(null);
    try {
      await checkAndTakeOver(
        window.wovra.v2ImportPreview,
        of,
        at,
        () => (read === checks.current ? latest.current : null),
        ({ picks: nextPicks, wishes: nextWishes, known, again }) => {
          choose({ picks: nextPicks, wishes: nextWishes });
          setChecked((prev) => new Map([...prev, ...known]));
          if (again.length > 0) setReset((prev) => new Set([...prev, ...again]));
        }
      );
    } catch (err) {
      if (read === checks.current) setError(importErrorText(err));
    } finally {
      if (read === checks.current) setChecking(false);
    }
  }, [choose]);

  const toPreview = () => {
    setStep("preview");
    setChecked(new Map());
    setFocus((prev) => (prev && picks.has(prev) ? prev : ([...picks.keys()][0] ?? null)));
    void check([...picks.values()], wishes);
  };

  const recheck = (key: string) => {
    const rest = new Map(checked);
    rest.delete(key);
    setChecked(rest);
    const now = latest.current;
    const said = withoutConsent(now.wishes, [key]);
    choose({ ...now, wishes: said });
    void check([...now.picks.values()].filter((p) => !rest.has(p.key)), said);
  };

  const setWish = (keys: string[], wish: Wish | null) => {
    setReset((prev) => new Set([...prev].filter((k) => !keys.includes(k))));
    const now = latest.current;
    const next = withWish(now.picks, now.wishes, keys, wish);
    choose({ ...now, wishes: next });
    const rest = new Map(checked);
    keys.forEach((k) => rest.delete(k));
    setChecked(rest);
    void check([...now.picks.values()].filter((p) => !rest.has(p.key)), next);
  };

  const drop = (items: PickedSession[]) => {
    const next = unpick(latest.current.picks, latest.current.wishes, items);
    choose(next);
    setChecked((prev) => new Map([...prev].filter(([key]) => next.picks.has(key))));
    if (focus && !next.picks.has(focus)) setFocus([...next.picks.keys()][0] ?? null);
  };

  const { ready, blocked, unchecked } = useMemo(() => readiness(picks, checked), [picks, checked]);
  const chosen = useMemo(() => {
    const by = new Map<string, PickedSession[]>();
    for (const p of picks.values()) {
      const id = JSON.stringify([p.source, p.projectPath, p.projectName]);
      by.set(id, [...(by.get(id) ?? []), p]);
    }
    return [...by.entries()];
  }, [picks]);

  const focused = focus ? picks.get(focus) : undefined;
  const similar = useMemo(() => {
    if (!focused) return [];
    const code = checked.get(focused.key)?.problem?.code;
    if (!code) return [];
    return blocked.filter(
      (p) =>
        p.key !== focused.key &&
        p.source === focused.source &&
        p.projectPath === focused.projectPath &&
        p.projectName === focused.projectName &&
        checked.get(p.key)?.problem?.code === code
    );
  }, [focused, blocked, checked]);

  // ---- step 3

  const start = async () => {
    if (running || ready.length === 0) return;
    checks.current += 1;
    stop.current = false;
    setChecking(false);
    setError(null);
    setStep("run");
    setRunning(true);
    try {
      const done = await runImport(
        window.wovra.v2ImportExecute,
        picks,
        wishes,
        checked,
        setReport,
        () => stop.current
      );
      const { created_sessions: made, updated_sessions: grown } = done.receipt;
      const clean = isClean(done);
      if (!clean || !openNow.current) {
        onStatus(
          `${clean ? "导入完成" : "部分导入未完成"}：新增 ${made} 条，更新 ${grown} 条${
            openNow.current ? "" : "，可重新打开导入窗口查看"
          }`,
          clean ? "notice" : "error"
        );
      }
    } catch (err) {
      setError(importErrorText(err));
    } finally {
      await onImported();
      setRunning(false);
    }
  };

  const restart = () => {
    setStep("scan");
    setReport(null);
    opens.current += 1;
    choose({ picks: new Map(), wishes: new Map() });
    setChecked(new Map());
    setFocus(null);
    setView(null);
    setError(null);
    setReset(new Set());
    setOpenProblem(null);
  };

  const recheckReport = () => {
    if (!report) return;
    const some = toRecheck(report, picks);
    const said = withoutConsent(wishes, some.map((p) => p.key));
    opens.current += 1;
    choose({ picks: new Map(some.map((p) => [p.key, p])), wishes: said });
    setReport(null);
    setError(null);
    setOpenProblem(null);
    setChecked(new Map());
    setFocus(some[0]?.key ?? null);
    setStep("preview");
    void check(some, said);
  };

  const wasOpen = useRef(open);
  useEffect(() => {
    if (wasOpen.current && !open && step === "run" && !running) restart();
    wasOpen.current = open;
  });

  // ---- window & focus trap

  const requestClose = useCallback(() => {
    opens.current += 1;
    window.clearTimeout(closeTimer.current);
    if (reduceMotion) {
      onClose();
      return;
    }
    setClosing(true);
    closeTimer.current = window.setTimeout(() => {
      setClosing(false);
      onClose();
    }, 150);
  }, [onClose, reduceMotion]);

  useEffect(() => {
    if (!open) {
      opens.current += 1;
      window.clearTimeout(closeTimer.current);
      setClosing(false);
      return;
    }
    requestAnimationFrame(() => dialogRef.current?.focus());
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        if (document.activeElement?.closest(".host-stack")) return;
        e.preventDefault();
        requestClose();
      } else if (e.key === "Tab" && dialogRef.current?.contains(document.activeElement)) {
        const all = [
          ...dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not(:disabled), input:not(:disabled), select:not(:disabled), summary, [tabindex]:not([tabindex="-1"])'
          ),
        ];
        const [first, last] = [all[0], all[all.length - 1]];
        const at = document.activeElement;
        if (e.shiftKey && (at === first || at === dialogRef.current)) {
          e.preventDefault();
          last?.focus();
        } else if (!e.shiftKey && at === last) {
          e.preventDefault();
          first?.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(closeTimer.current);
      window.removeEventListener("keydown", onKey);
    };
  }, [open, requestClose]);

  const sessionTitles = useMemo(() => {
    const map = new Map<string, string>();
    for (const src of view?.sources ?? []) {
      for (const proj of src.projects) {
        for (const s of proj.sessions) {
          if (s.external_id && s.title) {
            map.set(`${src.source_app}:${s.external_id}`, s.title);
          }
        }
      }
    }
    for (const [key, c] of checked.entries()) {
      const s = c.found?.session;
      const src = picks.get(key)?.source;
      if (src && s?.external_id && s.title) {
        map.set(`${src}:${s.external_id}`, s.title);
      }
    }
    return map;
  }, [view, checked, picks]);

  if (!open) return null;

  const listed = listedSessions(view);
  const total = (view?.sources ?? []).reduce((n, s) => n + s.session_count, 0);
  const newest = report ? sessionToOpen(report.receipt) : null;
  const recheckCount = report ? toRecheck(report, picks).length : 0;

  const openSession = async (to: ToOpen, restore = false) => {
    const mine = ++opens.current;
    const isWanted = () => mine === opens.current && openNow.current;
    setOpenProblem(null);
    const why = await onOpenSession(to.sessionId, to.projectId, restore, isWanted);
    if (mine !== opens.current || why === "not_wanted") return;
    if (why) setOpenProblem({ to, why });
    else restart();
  };

  const renderScan = () => (
    <div className="import-body wv-scrollable" data-import-step="scan">
      <div className="import-sources">
        {IMPORT_SOURCES.map(({ id, label }) => {
          const src = view?.sources.find((s) => s.source_app === id);
          const custom = paths[id];
          return (
            <div
              key={id}
              className="import-source"
              data-import-source-card={id}
              data-detected={src?.detected ? "true" : "false"}
              data-has-sessions={src && src.session_count > 0 ? "true" : "false"}
              data-active={filter.source === id ? "true" : "false"}
            >
              <button
                type="button"
                className="import-source-main"
                aria-pressed={filter.source === id}
                onClick={() =>
                  setFilter((f) => ({ ...f, source: f.source === id ? null : id }))
                }
              >
                <div className="import-source-head">
                  <strong>{label}</strong>
                  {custom !== undefined && <span className="state-pill">自定义</span>}
                </div>
                <span className="import-source-count">
                  {src ? (src.detected ? `${count(src.session_count)} 条对话` : "未发现") : "正在查找"}
                </span>
              </button>
              <div className="import-source-actions">
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action={`import-dir-${id}`}
                  disabled={scanning}
                  onClick={() => void choosePath(id, "directory")}
                >
                  选文件夹
                </button>
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action={`import-file-${id}`}
                  disabled={scanning}
                  onClick={() => void choosePath(id, "file")}
                >
                  选文件
                </button>
                {custom !== undefined && (
                  <button
                    type="button"
                    className="ghost v2-xs-btn"
                    data-action={`import-default-${id}`}
                    disabled={scanning}
                    onClick={() => changePath(id, null)}
                  >
                    恢复默认
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {view?.outdated && (
        <div className="import-problem" role="alert" data-import-outdated="true">
          <strong>来源内容已变化</strong>
          <span>请重新扫描，已勾选的对话会保留</span>
          <button
            type="button"
            className="v2-mini-btn"
            data-action="import-rescan-outdated"
            disabled={scanning}
            onClick={() => void scan(paths, null)}
          >
            重新扫描
          </button>
        </div>
      )}

      <div className="import-toolbar">
        <input
          type="search"
          className="import-search"
          data-input="import-search"
          aria-label="搜索项目或对话"
          placeholder="搜索项目或对话"
          value={filter.query}
          onChange={(e) => setFilter((f) => ({ ...f, query: e.target.value }))}
        />
        <select
          aria-label="按状态筛选"
          data-input="import-status"
          value={filter.status}
          onChange={(e) => setFilter((f) => ({ ...f, status: e.target.value as StatusFilter }))}
        >
          {STATUS_FILTERS.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label}
            </option>
          ))}
        </select>
        <label className="import-forall">
          <TriCheck
            tri={visible.length === 0 ? "none" : triOf(visible.map((p) => p.key), (k) => picks.has(k))}
            label="全选当前对话"
            action="import-select-all"
            onChange={(on) => toggle(visible, on)}
          />
          全选
        </label>
        <button
          type="button"
          className="v2-mini-btn"
          data-action="import-rescan"
          disabled={scanning}
          onClick={() => void scan(paths, null)}
        >
          {scanning ? "扫描中" : "重新扫描"}
        </button>
      </div>

      <div className="import-list" data-import-list="true" aria-busy={scanning}>
        {groups.map((g: ScanGroup) => {
          const items = g.sessions.map((s) => pickOf(g, s, paths));
          return (
            <Group
              key={g.id}
              id={g.id}
              name={g.name}
              source={g.source}
              total={g.sessions.length}
              tri={triOf(items.map((p) => p.key), (k) => picks.has(k))}
              onToggle={(on) => toggle(items, on)}
            >
              {(shown) =>
                g.sessions.slice(0, shown).map((s, i) => (
                  <label key={s.idempotency_key} className="import-row" data-import-key={s.idempotency_key}>
                    <input
                      type="checkbox"
                      checked={picks.has(s.idempotency_key)}
                      onChange={(e) => toggle([items[i]], e.target.checked)}
                    />
                    <span className="import-row-title">{s.title}</span>
                    <StatePill state={s.import_state} />
                    <span className="import-row-meta">
                      {s.turn_count} 轮 · {day(s.updated_at_ms)}
                    </span>
                  </label>
                ))
              }
            </Group>
          );
        })}
        {!scanning && view && groups.length === 0 && (
          <div className="empty-state">
            {listed === 0 ? "未发现可导入的对话" : "没有匹配的对话"}
          </div>
        )}
        {scanning && !view && <div className="empty-state">正在查找对话</div>}
        {view && view.nextOffset !== null && !view.outdated && (
          <div className="import-more" data-import-truncated="true">
            <span className="v2-muted-note">
              已显示 {count(listed)} / {count(total)} 条
            </span>
            <button
              type="button"
              className="v2-mini-btn"
              data-action="import-load-more"
              disabled={scanning}
              onClick={() => void scan(paths, view)}
            >
              {scanning ? "加载中" : "加载更多"}
            </button>
          </div>
        )}
        {(view?.sources ?? []).some((s) => s.warnings.length > 0) && (
          <details className="import-section">
            <summary>扫描提示</summary>
            {view!.sources.flatMap((s) =>
              s.warnings.map((w, i) => (
                <div key={`${s.source_app}${i}`} className="v2-warn-line">
                  {importSourceLabel(s.source_app)}：{w}
                </div>
              ))
            )}
          </details>
        )}
      </div>
    </div>
  );

  const renderPreview = () => (
    <div className="import-preview" data-import-step="preview">
      <div className="import-chosen wv-scrollable" data-import-chosen="true">
        {chosen.map(([id, items]) => (
          <Group
            key={id}
            id={id}
            name={items[0].projectName}
            source={items[0].source}
            total={items.length}
            tri="all"
            onToggle={() => drop(items)}
          >
            {(shown) =>
              items.slice(0, shown).map((p) => {
                const c = checked.get(p.key);
                const target = c?.found?.target;
                const level = target ? levelLabel(target) : null;
                return (
                  <div
                    key={p.key}
                    className="import-row"
                    data-import-key={p.key}
                    data-active={p.key === focus ? "true" : "false"}
                  >
                    <input
                      type="checkbox"
                      aria-label={`选择 ${p.title}`}
                      checked
                      onChange={() => drop([p])}
                    />
                    <button
                      type="button"
                      className="import-row-open"
                      aria-current={p.key === focus ? "true" : undefined}
                      onClick={() => setFocus(p.key)}
                    >
                      <span className="import-row-title">{p.title}</span>
                      {!c ? (
                        <span className="state-pill">检查中</span>
                      ) : c.problem ? (
                        <span className="state-pill warn">{problemLabel(c.problem.code)}</span>
                      ) : (
                        <>
                          {level && (
                            <span className="state-pill warn" data-import-level={level}>
                              {level}
                            </span>
                          )}
                          <span className="state-pill ok import-row-target">
                            → {target?.project_name}
                          </span>
                        </>
                      )}
                    </button>
                  </div>
                );
              })
            }
          </Group>
        ))}
        {picks.size === 0 && <div className="empty-state">尚未选择对话</div>}
      </div>
      {focused ? (
        <Detail
          key={focused.key}
          pick={focused}
          checked={checked.get(focused.key)}
          wish={wishOf(focused, wishes)}
          projects={projects}
          similar={similar}
          onWish={setWish}
          onDrop={drop}
          onStale={() =>
            setChecked((prev) => {
              const c = prev.get(focused.key);
              return c ? new Map(prev).set(focused.key, outdatedCheck(c)) : prev;
            })
          }
          onRecheck={() => recheck(focused.key)}
        />
      ) : (
        <div className="import-detail" />
      )}
    </div>
  );

  return (
    <div
      className="modal-backdrop motion-backdrop"
      data-modal="import"
      data-closing={closing ? "true" : "false"}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) requestClose();
      }}
    >
      <div
        ref={dialogRef}
        className="import-modal motion-dialog"
        role="dialog"
        aria-label="导入对话"
        tabIndex={-1}
        data-closing={closing ? "true" : "false"}
      >
        <div className="import-head">
          <strong>导入对话</strong>
          <ol className="import-steps" aria-label="步骤">
            {STEPS.map((s, i) => (
              <li key={s.id} aria-current={s.id === step ? "step" : undefined}>
                <span>{i + 1}</span>
                {s.label}
              </li>
            ))}
          </ol>
          <div className="settings-head-actions">
            {hasHostApproval && onJumpToHostBar && (
              <button
                type="button"
                className="ghost modal-host-jump-btn"
                data-action="jump-to-hostbar"
                onClick={onJumpToHostBar}
              >
                待批准
              </button>
            )}
            <button
              type="button"
              className="icon-button"
              data-action="close-import"
              aria-label="关闭"
              title={running ? "关闭窗口，导入将在后台继续" : "关闭 (Esc)"}
              onClick={requestClose}
            >
              <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
                <path d="m4.5 4.5 7 7m0-7-7 7" />
              </svg>
            </button>
          </div>
        </div>

        {error && (
          <div className="import-problem danger import-error" role="alert" data-import-error="true">
            <details>
              <summary>操作失败，查看详情</summary>
              <span>{error}</span>
            </details>
            <button
              type="button"
              className="v2-mini-btn"
              onClick={() =>
                step === "preview"
                  ? void check(unchecked, wishes)
                  : step === "scan"
                    ? void scan(paths, null)
                    : setError(null)
              }
            >
              {step === "run" ? "关闭" : "重试"}
            </button>
          </div>
        )}

        {step !== "run" && [...reset].some((k) => picks.has(k)) && (
          <div className="import-problem import-error" role="status" data-import-reset="true">
            <span>
              {[...reset].filter((k) => picks.has(k)).length} 条对话的目标项目已重置，请重新确认
            </span>
            <button type="button" className="v2-mini-btn" onClick={() => setReset(new Set())}>
              知道了
            </button>
          </div>
        )}
        {step === "scan" && renderScan()}
        {step === "preview" && renderPreview()}
        {step === "run" && report && (
          <Report
            report={report}
            running={running}
            recheck={recheckCount}
            problem={openProblem}
            sessionTitles={sessionTitles}
            onOpen={(to, restore) => void openSession(to, restore)}
          />
        )}

        <div className="import-foot">
          <span className="import-foot-note" data-import-summary="true">
            {step === "scan" && `已选 ${picks.size} 条`}
            {step === "preview" &&
              (unchecked.length > 0
                ? `正在检查 ${picks.size - unchecked.length} / ${picks.size}`
                : `${ready.length} 条可导入${
                    blocked.length > 0 ? `，${blocked.length} 条待处理` : ""
                  }`)}
            {step === "run" && running && "关闭窗口后导入将在后台继续"}
          </span>
          {step === "scan" && (
            <button
              type="button"
              className="primary"
              data-action="import-to-preview"
              disabled={picks.size === 0}
              onClick={toPreview}
            >
              下一步
            </button>
          )}
          {step === "preview" && (
            <>
              <button
                type="button"
                className="ghost"
                data-action="import-back"
                onClick={() => {
                  checks.current += 1;
                  setChecking(false);
                  setError(null);
                  setStep("scan");
                }}
              >
                上一步
              </button>
              <button
                type="button"
                className="primary"
                data-action="import-start"
                disabled={checking || unchecked.length > 0 || ready.length === 0}
                onClick={() => void start()}
              >
                导入 {ready.length} 条
              </button>
            </>
          )}
          {step === "run" && running && (
            <button
              type="button"
              data-action="import-stop"
              onClick={() => {
                stop.current = true;
                onStatus("当前批次完成后停止导入", "notice");
              }}
            >
              停止
            </button>
          )}
          {step === "run" && !running && (
            <>
              <button type="button" className="ghost" data-action="import-again" onClick={restart}>
                继续导入
              </button>
              {newest && (
                <button
                  type="button"
                  className={recheckCount > 0 ? "ghost" : "primary"}
                  data-action="import-open-session"
                  onClick={() => void openSession(newest)}
                >
                  打开对话
                </button>
              )}
              {recheckCount > 0 && (
                <button
                  type="button"
                  className="primary"
                  data-action="import-recheck"
                  onClick={recheckReport}
                >
                  重新检查这 {count(recheckCount)} 条
                </button>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
