import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { EditorState, RangeSetBuilder, StateEffect, StateField } from "@codemirror/state";
import {
  Decoration,
  EditorView,
  lineNumbers,
  ViewPlugin,
  WidgetType,
  type DecorationSet,
  type ViewUpdate,
} from "@codemirror/view";
import { getStyleNonce } from "./cspNonce";
import {
  buildDiffIndex,
  lineIndexAtOffset,
  lowerBoundOffset,
  searchDiffIndex,
  sliceFileDiff,
  stepDiffMatch,
  WORKSPACE_SECTION_STAGED,
  WORKSPACE_SECTION_UNSTAGED,
  type DiffMatchRange,
  type DiffSearchResult,
} from "./diffIndex";
import type { DiffSource } from "./plugins";
import "./panels.css";

export interface Cm6RenderedProof {
  displayGen: number;
  candidateKey: string;
}

export interface CodeMirrorDiffViewerProps {
  title: string;
  diffText: string;
  state: DiffSource["state"];
  /** Size of the whole diff, as far as wovrad knows it. */
  totalBytes: number;
  /** Why the change shown was replaced by a newer one; `diffText` must be empty then. */
  outdated?: string | null;
  /** Untracked files when workspace has untracked additions (shown standalone or alongside tracked diff). */
  untrackedFiles?: string[];
  /** Total untracked files count before capping display at 200. */
  untrackedTotalCount?: number;
  /** Tracked non-untracked `status_short` lines when unified diff is empty (e.g. modified git submodule). */
  trackedStatusShort?: string[];
  /** Tracked `status_short` lines not covered by any unified diff header (mixed edits + submodule). */
  omittedTrackedStatusShort?: string[];
  /** Total changed entries reported by git status before truncation. */
  totalChangedCount?: number;
  /** True ONLY when workspace inspection verified 0 changed & 0 untracked with status_ok & !truncated. */
  cleanVerified?: boolean;
  /** Explicit warning when workspace diff failed, drifted, or hit truncation limits (P1 #2). */
  warning?: string | null;
  /** Optional proof token reported back ONLY once CodeMirror 6 actually mounts this full document in DOM. */
  renderToken?: Cm6RenderedProof | null;
  onEditorMountChange?: (mounted: Cm6RenderedProof | null) => void;
  onLoadFull?: () => void;
  onLoadSample?: () => void;
  onRefreshWorkspaceDiff?: () => void;
  loadingWorkspaceDiff?: boolean;
}

interface SearchOverlayState {
  froms: Int32Array;
  tos: Int32Array;
  activeRange: DiffMatchRange | null;
}

const EMPTY_SEARCH_OVERLAY: SearchOverlayState = {
  froms: new Int32Array(0),
  tos: new Int32Array(0),
  activeRange: null,
};

const setSearchOverlay = StateEffect.define<SearchOverlayState>();

const searchOverlayField = StateField.define<SearchOverlayState>({
  create: () => EMPTY_SEARCH_OVERLAY,
  update(value, tr) {
    for (const eff of tr.effects) {
      if (eff.is(setSearchOverlay)) return eff.value;
    }
    if (tr.docChanged) return EMPTY_SEARCH_OVERLAY;
    return value;
  },
});

const LINE_DECOS = {
  file: Decoration.line({ attributes: { class: "diff-line diff-meta wv-diff-file" } }),
  section: Decoration.line({ attributes: { class: "diff-line diff-meta diff-section-line" } }),
  meta: Decoration.line({ attributes: { class: "diff-line diff-meta" } }),
  hunk: Decoration.line({ attributes: { class: "diff-line diff-hunk" } }),
  add: Decoration.line({ attributes: { class: "diff-line diff-add" } }),
  del: Decoration.line({ attributes: { class: "diff-line diff-del" } }),
  plain: Decoration.line({ attributes: { class: "diff-line" } }),
};

class SectionHeaderWidget extends WidgetType {
  constructor(readonly label: string) {
    super();
  }
  eq(other: SectionHeaderWidget): boolean {
    return other.label === this.label;
  }
  toDOM(): HTMLElement {
    const el = document.createElement("span");
    el.className = "diff-section-heading";
    el.textContent = this.label;
    return el;
  }
}

const SECTION_REPLACE_UNSTAGED = Decoration.replace({
  widget: new SectionHeaderWidget("未暂存"),
});
const SECTION_REPLACE_STAGED = Decoration.replace({
  widget: new SectionHeaderWidget("已暂存"),
});

const MARK_HIT = Decoration.mark({ class: "cm-search-hit" });
const MARK_CURRENT = Decoration.mark({ class: "cm-search-hit cm-search-current" });

/** Computes diff line classes, localized section labels, and exact `[from, to)` search marks ONLY for visible CM6 ranges. */
function buildVisibleDecorations(view: EditorView): DecorationSet {
  const lineBuilder = new RangeSetBuilder<Decoration>();
  const doc = view.state.doc;
  const seenLines = new Set<number>();
  const replacedRanges: { from: number; to: number; deco: Decoration }[] = [];

  for (const { from, to } of view.visibleRanges) {
    let pos = from;
    while (pos <= to) {
      const line = doc.lineAt(pos);
      if (!seenLines.has(line.number)) {
        seenLines.add(line.number);
        const text = line.text;
        let deco = LINE_DECOS.plain;
        if (text === WORKSPACE_SECTION_UNSTAGED) {
          deco = LINE_DECOS.section;
          if (line.to > line.from) {
            replacedRanges.push({
              from: line.from,
              to: line.to,
              deco: SECTION_REPLACE_UNSTAGED,
            });
          }
        } else if (text === WORKSPACE_SECTION_STAGED) {
          deco = LINE_DECOS.section;
          if (line.to > line.from) {
            replacedRanges.push({
              from: line.from,
              to: line.to,
              deco: SECTION_REPLACE_STAGED,
            });
          }
        } else if (text.startsWith("diff --git")) deco = LINE_DECOS.file;
        else if (text.startsWith("+++") || text.startsWith("---")) deco = LINE_DECOS.meta;
        else if (text.startsWith("@@")) deco = LINE_DECOS.hunk;
        else if (text.startsWith("+")) deco = LINE_DECOS.add;
        else if (text.startsWith("-")) deco = LINE_DECOS.del;
        lineBuilder.add(line.from, line.from, deco);
      }
      if (line.to >= to || line.to >= doc.length) break;
      pos = line.to + 1;
    }
  }

  const search = view.state.field(searchOverlayField);
  const inlineDecos: { from: number; to: number; deco: Decoration }[] = [...replacedRanges];
  const overlapsReplaced = (f: number, t: number) =>
    replacedRanges.some((r) => f < r.to && t > r.from);

  if (search.froms.length > 0 || search.activeRange) {
    const active = search.activeRange;
    let activeAdded = false;

    for (const { from, to } of view.visibleRanges) {
      const startIdx = lowerBoundOffset(search.froms, Math.max(0, from - 64));
      for (let i = startIdx; i < search.froms.length; i++) {
        const mFrom = search.froms[i];
        if (mFrom > to) break;
        const mTo = Math.min(doc.length, search.tos[i]);
        if (mTo <= from || mTo <= mFrom || overlapsReplaced(mFrom, mTo)) continue;
        const isCurrent = active !== null && mFrom === active.from && mTo === active.to;
        if (isCurrent) activeAdded = true;
        inlineDecos.push({ from: mFrom, to: mTo, deco: isCurrent ? MARK_CURRENT : MARK_HIT });
      }
      if (
        active &&
        !activeAdded &&
        active.from <= to &&
        active.to >= from &&
        active.to > active.from &&
        !overlapsReplaced(active.from, Math.min(doc.length, active.to))
      ) {
        inlineDecos.push({
          from: active.from,
          to: Math.min(doc.length, active.to),
          deco: MARK_CURRENT,
        });
        activeAdded = true;
      }
    }
  }

  if (inlineDecos.length === 0) return lineBuilder.finish();
  inlineDecos.sort((a, b) => a.from - b.from || a.to - b.to);

  const merged = new RangeSetBuilder<Decoration>();
  const lineSet = lineBuilder.finish();
  const lineIter = lineSet.iter();
  let mi = 0;

  while (lineIter.value !== null || mi < inlineDecos.length) {
    const takeLine =
      lineIter.value !== null &&
      (mi >= inlineDecos.length || lineIter.from <= inlineDecos[mi].from);
    if (takeLine) {
      merged.add(lineIter.from, lineIter.to, lineIter.value!);
      lineIter.next();
    } else {
      const m = inlineDecos[mi++];
      merged.add(m.from, m.to, m.deco);
    }
  }
  return merged.finish();
}

const diffHighlightPlugin = ViewPlugin.fromClass(
  class {
    decorations: DecorationSet;
    constructor(view: EditorView) {
      this.decorations = buildVisibleDecorations(view);
    }
    update(update: ViewUpdate) {
      const overlayChanged = update.transactions.some((tr) =>
        tr.effects.some((e) => e.is(setSearchOverlay))
      );
      if (update.docChanged || update.viewportChanged || overlayChanged) {
        this.decorations = buildVisibleDecorations(update.view);
      }
    }
  },
  { decorations: (v) => v.decorations }
);

function normalizeDiffTitle(raw: string, stripStatusSuffix = false): string {
  let cleaned = raw
    .trim()
    .replace(/[（(]\s*读取不完整\s*[）)]/g, "")
    .replace(/[（(]\s*跟踪变更未在\s*unified\s*diff\s*展示\s*[）)]/gi, stripStatusSuffix ? "" : "（部分变更未显示）")
    .replace(/跟踪变更未在\s*unified\s*diff\s*展示/gi, stripStatusSuffix ? "" : "部分变更未显示")
    .replace(/^变更\s*Diff\s*查看器$/i, "变更")
    .replace(/变更\s*Diff\s*查看器/gi, "变更")
    .replace(/工作区\s*Diff/gi, "项目变更")
    .replace(/工作区变更/g, "项目变更")
    .replace(/工作区/g, "项目")
    .replace(/变更\s*Diff/gi, "变更")
    .replace(/\s*Diff$/i, "变更")
    .trim();
  if (stripStatusSuffix) {
    cleaned = cleaned.replace(/[（(]\s*部分变更未显示\s*[）)]/g, "").trim();
  }
  if (!cleaned || cleaned === "Diff") {
    return "变更";
  }
  return cleaned;
}

function normalizeOutdatedText(raw: string): string {
  return raw
    .replace(/当前尝试尚未产出\s*Diff。?/g, "尚无变更。")
    .replace(/这个\s*Worker\s*还没有运行，没有\s*Diff。?/g, "尚未运行，暂无变更。")
    .replace(/最近一次尝试没有留下\s*Diff。?/g, "最近一次尝试未产生变更。")
    .replace(/这个\s*Worker\s*已有新的尝试，旧\s*Diff\s*已丢弃。请从任务图重新打开。?/g, "已有新的尝试，旧变更已丢弃，请从任务重新打开。")
    .replace(/候选已变化，旧\s*Diff\s*已丢弃。请从任务图重新打开当前候选。?/g, "候选已变化，旧变更已丢弃，请从任务重新打开。")
    .replace(/上一次尝试的\s*Diff\s*已丢弃。?/g, "上一次尝试的变更已丢弃。")
    .replace(/Diff/g, "变更")
    .replace(/Worker/g, "任务");
}

/**
 * CodeMirror 6 Large Diff Viewer backed by Flat-String Index Search.
 *
 * Satisfies ADR-002 G2 (10 MiB / 100k lines, search + jump p95 <= 100ms),
 * passes per-document CSP nonce (`EditorView.cspNonce`) for 0 CSP violations,
 * and emits real DOM mount proof (`onEditorMountChange`) for merge approval safety.
 */
export function CodeMirrorDiffViewer({
  title,
  diffText,
  state,
  totalBytes: _totalBytes,
  outdated = null,
  untrackedFiles = [],
  untrackedTotalCount = untrackedFiles.length,
  trackedStatusShort = [],
  omittedTrackedStatusShort = [],
  totalChangedCount = trackedStatusShort.length + untrackedTotalCount,
  cleanVerified = false,
  warning = null,
  renderToken = null,
  onEditorMountChange,
  onLoadFull,
  onLoadSample: _onLoadSample,
  onRefreshWorkspaceDiff,
  loadingWorkspaceDiff = false,
}: CodeMirrorDiffViewerProps) {
  const effectiveText = outdated || state === "not_ready" ? "" : diffText;
  const fullIndex = useMemo(() => buildDiffIndex(effectiveText), [effectiveText]);

  const [filterMode, setFilterMode] = useState<"all" | "file">("all");
  const [selectedFileIdx, setSelectedFileIdx] = useState(0);
  const [untrackedExpanded, setUntrackedExpanded] = useState(false);

  const jumpLockRef = useRef<{ lineIndex: number; scrollTop: number } | null>(null);

  useEffect(() => {
    setFilterMode("all");
    setSelectedFileIdx(0);
    setUntrackedExpanded(false);
    jumpLockRef.current = null;
  }, [effectiveText, title]);

  const activeIndex = useMemo(() => {
    if (filterMode === "file" && fullIndex.files[selectedFileIdx]) {
      return buildDiffIndex(sliceFileDiff(fullIndex, selectedFileIdx));
    }
    return fullIndex;
  }, [filterMode, fullIndex, selectedFileIdx]);

  const cmDocText = useMemo(
    () =>
      activeIndex.text.endsWith("\n")
        ? activeIndex.text.slice(0, -1)
        : activeIndex.text,
    [activeIndex.text]
  );

  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const filesRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const [query, setQuery] = useState("");
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [searchResult, setSearchResult] = useState<DiffSearchResult | null>(null);
  const [searchSeq, setSearchSeq] = useState(0);
  const [activeMatchIdx, setActiveMatchIdx] = useState<number | null>(null);
  const [activeRange, setActiveRange] = useState<DiffMatchRange | null>(null);
  const [currentFileLine, setCurrentFileLine] = useState<number | undefined>(undefined);

  const syncFileForOffset = useCallback(
    (offset: number, view?: EditorView | null) => {
      if (filterMode === "file" || fullIndex.files.length === 0) return;
      const lineIdx = lineIndexAtOffset(fullIndex, offset);
      const hit =
        fullIndex.files.filter((f) => f.lineIndex <= lineIdx).pop() ?? fullIndex.files[0];
      if (hit) {
        setCurrentFileLine(hit.lineIndex);
        const idx = fullIndex.files.indexOf(hit);
        if (idx >= 0) setSelectedFileIdx(idx);
        if (view) {
          jumpLockRef.current = { lineIndex: hit.lineIndex, scrollTop: view.scrollDOM.scrollTop };
          requestAnimationFrame(() => {
            if (viewRef.current === view) {
              jumpLockRef.current = {
                lineIndex: hit.lineIndex,
                scrollTop: view.scrollDOM.scrollTop,
              };
              setCurrentFileLine(hit.lineIndex);
            }
          });
        }
      }
    },
    [filterMode, fullIndex]
  );

  const updateCurrentFileFromScroll = useCallback(
    (view: EditorView) => {
      if (filterMode === "file") {
        setCurrentFileLine(fullIndex.files[selectedFileIdx]?.lineIndex);
        return;
      }
      if (fullIndex.files.length === 0) {
        setCurrentFileLine(undefined);
        return;
      }
      const scroller = view.scrollDOM;
      if (
        jumpLockRef.current &&
        Math.abs(jumpLockRef.current.scrollTop - scroller.scrollTop) < 2
      ) {
        setCurrentFileLine(jumpLockRef.current.lineIndex);
        return;
      }
      jumpLockRef.current = null;
      const topBlock = view.lineBlockAtHeight(scroller.scrollTop);
      const topLine = lineIndexAtOffset(fullIndex, topBlock.from);
      const hit =
        fullIndex.files.filter((f) => f.lineIndex <= topLine).pop() ?? fullIndex.files[0];
      setCurrentFileLine(hit?.lineIndex);
    },
    [filterMode, fullIndex, selectedFileIdx]
  );

  const updateCurrentFileFromScrollRef = useRef(updateCurrentFileFromScroll);
  updateCurrentFileFromScrollRef.current = updateCurrentFileFromScroll;
  const onEditorMountChangeRef = useRef(onEditorMountChange);
  onEditorMountChangeRef.current = onEditorMountChange;
  const [editorMountedSeq, setEditorMountedSeq] = useState(0);

  useEffect(() => {
    jumpLockRef.current = null;
    const host = hostRef.current;
    if (!host || !cmDocText) {
      viewRef.current?.destroy();
      viewRef.current = null;
      setCurrentFileLine(undefined);
      onEditorMountChangeRef.current?.(null);
      return;
    }

    const scrollListener = EditorView.domEventHandlers({
      scroll(_event, view) {
        updateCurrentFileFromScrollRef.current(view);
        return false;
      },
    });

    const nonce = getStyleNonce();
    const extensions = [
      EditorState.readOnly.of(true),
      EditorView.editable.of(false),
      lineNumbers(),
      searchOverlayField,
      diffHighlightPlugin,
      scrollListener,
      ...(nonce ? [EditorView.cspNonce.of(nonce)] : []),
    ];

    let view: EditorView;
    try {
      const editorState = EditorState.create({ doc: cmDocText, extensions });
      view = new EditorView({ state: editorState, parent: host });
    } catch {
      viewRef.current = null;
      onEditorMountChangeRef.current?.(null);
      return;
    }
    view.scrollDOM.classList.add("diff-scroller", "wv-scrollable");
    viewRef.current = view;
    setEditorMountedSeq((s) => s + 1);
    setCurrentFileLine(
      filterMode === "file"
        ? fullIndex.files[selectedFileIdx]?.lineIndex
        : fullIndex.files[0]?.lineIndex
    );
    updateCurrentFileFromScrollRef.current(view);

    return () => {
      onEditorMountChangeRef.current?.(null);
      view.destroy();
      if (viewRef.current === view) viewRef.current = null;
    };
  }, [cmDocText]);

  // Emit real CM6 mount proof ONLY after EditorView is genuinely mounted in the DOM for the
  // full document (`filterMode === "all"`), and synchronously revoke it on unmount/doc switch.
  useEffect(() => {
    const view = viewRef.current;
    if (
      renderToken &&
      !outdated &&
      state === "complete" &&
      filterMode === "all" &&
      Boolean(cmDocText) &&
      Boolean(view && view.dom.isConnected)
    ) {
      onEditorMountChangeRef.current?.(renderToken);
    } else {
      onEditorMountChangeRef.current?.(null);
    }
    return () => {
      onEditorMountChangeRef.current?.(null);
    };
  }, [
    editorMountedSeq,
    cmDocText,
    outdated,
    state,
    filterMode,
    renderToken?.displayGen,
    renderToken?.candidateKey,
  ]);

  useEffect(() => {
    if (!query || activeIndex.lineCount === 0) {
      setSearchResult(null);
      setActiveMatchIdx(null);
      setActiveRange(null);
      setSearchSeq((s) => s + 1);
      viewRef.current?.dispatch({ effects: setSearchOverlay.of(EMPTY_SEARCH_OVERLAY) });
      return;
    }

    const res = searchDiffIndex(activeIndex, query, { caseSensitive });
    setSearchResult(res);
    const nextIdx: number | null = res.count > 0 ? 0 : null;
    const nextRange: DiffMatchRange | null =
      nextIdx !== null ? { from: res.froms[0], to: res.tos[0] } : null;
    setActiveMatchIdx(nextIdx);
    setActiveRange(nextRange);

    const view = viewRef.current;
    if (view) {
      const effects: StateEffect<unknown>[] = [
        setSearchOverlay.of({
          froms: res.froms,
          tos: res.tos,
          activeRange: nextRange,
        }),
      ];
      if (nextRange) {
        const pos = Math.min(view.state.doc.length, nextRange.from);
        effects.push(EditorView.scrollIntoView(pos, { y: "center" }));
      }
      view.dispatch({ effects });
      if (nextRange) {
        syncFileForOffset(nextRange.from, view);
      }
    }
    setSearchSeq((s) => s + 1);
  }, [query, caseSensitive, activeIndex, syncFileForOffset]);

  const stepMatch = useCallback(
    (direction: "next" | "prev") => {
      if (!searchResult || searchResult.totalMatches === 0) return;
      const view = viewRef.current;
      const next = stepDiffMatch(
        activeIndex,
        searchResult,
        { idx: activeMatchIdx, range: activeRange },
        direction
      );
      setActiveMatchIdx(next.idx);
      setActiveRange(next.range);
      if (view && next.range) {
        const pos = Math.min(view.state.doc.length, next.range.from);
        view.dispatch({
          effects: [
            setSearchOverlay.of({
              froms: searchResult.froms,
              tos: searchResult.tos,
              activeRange: next.range,
            }),
            EditorView.scrollIntoView(pos, { y: "center" }),
          ],
        });
        syncFileForOffset(next.range.from, view);
      }
      setSearchSeq((s) => s + 1);
    },
    [activeIndex, activeMatchIdx, activeRange, searchResult, syncFileForOffset]
  );

  const jumpToFile = useCallback(
    (fileIdx: number) => {
      const file = fullIndex.files[fileIdx];
      if (!file) return;
      setSelectedFileIdx(fileIdx);
      if (filterMode === "file") {
        setCurrentFileLine(file.lineIndex);
        return;
      }
      const view = viewRef.current;
      if (!view) return;
      const pos = Math.min(view.state.doc.length, file.fromOffset);
      view.dispatch({
        effects: EditorView.scrollIntoView(pos, { y: "start", yMargin: 0 }),
      });
      requestAnimationFrame(() => {
        if (viewRef.current === view) {
          jumpLockRef.current = { lineIndex: file.lineIndex, scrollTop: view.scrollDOM.scrollTop };
          setCurrentFileLine(file.lineIndex);
        }
      });
    },
    [filterMode, fullIndex.files]
  );

  useLayoutEffect(() => {
    const strip = filesRef.current;
    const chip = strip?.querySelector<HTMLElement>('[aria-current="true"]');
    if (!strip || !chip) return;
    const [s, c] = [strip.getBoundingClientRect(), chip.getBoundingClientRect()];
    if (c.left < s.left) strip.scrollLeft += c.left - s.left - 14;
    else if (c.right > s.right) strip.scrollLeft += c.right - s.right + 14;
  }, [currentFileLine]);

  const displayOutdated = outdated ? normalizeOutdatedText(outdated) : null;
  const showIncompleteBanner = !displayOutdated && (Boolean(warning) || state !== "complete");
  const bannerHasRetry =
    showIncompleteBanner &&
    ((Boolean(onLoadFull) && state !== "complete") ||
      (!onLoadFull && Boolean(onRefreshWorkspaceDiff)));
  const displayTitle = normalizeDiffTitle(title, showIncompleteBanner);
  const hasBothSections = useMemo(() => {
    let staged = false;
    let unstaged = false;
    for (const f of fullIndex.files) {
      if (f.section === "staged") staged = true;
      else if (f.section === "unstaged") unstaged = true;
      if (staged && unstaged) return true;
    }
    return false;
  }, [fullIndex.files]);
  const emptyLoadFailure =
    !outdated &&
    !loadingWorkspaceDiff &&
    activeIndex.lineCount === 0 &&
    trackedStatusShort.length === 0 &&
    totalChangedCount <= untrackedTotalCount &&
    untrackedFiles.length === 0 &&
    (state !== "complete" || Boolean(warning));
  const incompleteMessage =
    state === "not_ready"
      ? "尚无变更"
      : state === "preview"
        ? "当前仅显示部分变更，请加载全部后再审阅"
        : untrackedTotalCount > untrackedFiles.length
          ? `变更内容不完整：共 ${untrackedTotalCount} 个新文件，当前仅显示前 ${untrackedFiles.length} 个`
          : state === "incomplete"
            ? "变更内容不完整，当前未展示全部改动"
            : "变更读取未完成，请重试";

  return (
    <div
      className="wv diff-shell cm-diff-shell"
      data-lines={fullIndex.lineCount}
      data-visible-lines={activeIndex.lineCount}
      data-bytes={fullIndex.byteLength}
      data-diff-state={outdated ? "outdated" : state}
      data-diff-engine="codemirror6"
      data-diff-filter-mode={filterMode}
      data-search-query={searchResult?.query ?? ""}
      data-match-seq={searchSeq}
      onKeyDown={(e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "f") {
          e.preventDefault();
          searchInputRef.current?.focus();
          searchInputRef.current?.select();
        }
      }}
    >
      <div className="diff-header">
        <div className="wv-diff-title">
          <strong>{displayTitle}</strong>
          {fullIndex.lineCount > 0 && (
            <span
              className="wv-diff-stats"
              aria-label={`新增 ${fullIndex.added} 行，删除 ${fullIndex.removed} 行`}
            >
              <span className="wv-plus">+{fullIndex.added.toLocaleString()}</span>
              <span className="wv-minus">-{fullIndex.removed.toLocaleString()}</span>
            </span>
          )}
        </div>
        <div className="wv-actions">
          {fullIndex.files.length > 1 && (
            <button
              type="button"
              className={`wv-btn wv-sm ${filterMode === "file" ? "wv-primary" : ""}`}
              data-action="diff-filter-file"
              aria-pressed={filterMode === "file"}
              onClick={() => {
                if (filterMode === "all") {
                  const currentIdx = fullIndex.files.findIndex(
                    (f) => f.lineIndex === currentFileLine
                  );
                  if (currentIdx >= 0) setSelectedFileIdx(currentIdx);
                  setFilterMode("file");
                } else {
                  setFilterMode("all");
                }
              }}
            >
              {filterMode === "file" ? "全部文件" : "仅看当前文件"}
            </button>
          )}
          {onRefreshWorkspaceDiff && !bannerHasRetry && (
            <button
              type="button"
              className="wv-btn wv-sm"
              data-action="refresh-workspace-diff"
              disabled={loadingWorkspaceDiff}
              onClick={onRefreshWorkspaceDiff}
            >
              {loadingWorkspaceDiff ? "刷新中" : "刷新"}
            </button>
          )}
        </div>
      </div>

      {activeIndex.lineCount > 0 && (
        <div className="diff-search-bar" data-diff-search-bar="true">
          <input
            ref={searchInputRef}
            type="search"
            className="diff-search-input"
            data-input="diff-search"
            aria-label="搜索变更"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                stepMatch(e.shiftKey ? "prev" : "next");
              } else if (e.key === "Escape") {
                setQuery("");
              }
            }}
            placeholder="搜索"
          />
          <button
            type="button"
            className={`wv-btn wv-sm ${caseSensitive ? "wv-primary" : ""}`}
            aria-pressed={caseSensitive}
            aria-label="区分大小写"
            title="区分大小写"
            data-action="diff-search-case"
            onClick={() => setCaseSensitive((v) => !v)}
          >
            Aa
          </button>
          {searchResult && (
            <>
              <span
                className="diff-search-meta"
                data-diff-search-count={searchResult.totalMatches}
                data-diff-search-truncated={String(searchResult.truncated)}
                data-diff-search-exact={String(searchResult.totalExact)}
                data-diff-search-ms={searchResult.elapsedMs.toFixed(2)}
              >
                {searchResult.totalMatches === 0
                  ? "0 / 0"
                  : activeMatchIdx !== null
                    ? `${activeMatchIdx + 1} / ${
                        searchResult.totalExact
                          ? searchResult.totalMatches.toLocaleString()
                          : `${searchResult.count.toLocaleString()}+`
                      }`
                    : `超过 ${searchResult.count.toLocaleString()} 处`}
              </span>
              <button
                type="button"
                className="wv-btn wv-sm"
                data-action="diff-search-prev"
                disabled={searchResult.totalMatches === 0}
                onClick={() => stepMatch("prev")}
                aria-label="上一处"
                title="上一处"
              >
                <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
                  <path d="M4.5 9.5 8 6l3.5 3.5" />
                </svg>
              </button>
              <button
                type="button"
                className="wv-btn wv-sm"
                data-action="diff-search-next"
                disabled={searchResult.totalMatches === 0}
                onClick={() => stepMatch("next")}
                aria-label="下一处"
                title="下一处"
              >
                <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
                  <path d="M4.5 6.5 8 10l3.5-3.5" />
                </svg>
              </button>
            </>
          )}
        </div>
      )}

      {displayOutdated && (
        <div className="host-note" role="alert">
          {displayOutdated}
        </div>
      )}
      {!displayOutdated && (warning || state !== "complete") && (
        <div
          className="host-note"
          role="alert"
          data-diff-warning={warning ? "true" : undefined}
          data-diff-incomplete-empty={emptyLoadFailure ? "true" : undefined}
        >
          <div className="diff-note-row">
            <span>{incompleteMessage}</span>
            {onLoadFull && state !== "complete" && (
              <button type="button" data-action="load-full-diff" onClick={onLoadFull}>
                {state === "preview" ? "加载全部" : "重试"}
              </button>
            )}
            {!onLoadFull && onRefreshWorkspaceDiff && (
              <button
                type="button"
                data-action="refresh-workspace-diff"
                disabled={loadingWorkspaceDiff}
                onClick={onRefreshWorkspaceDiff}
              >
                重试
              </button>
            )}
          </div>
          {warning && (
            <details className="diff-warning-details">
              <summary>详情</summary>
              <div className="diff-warning-detail-body">{warning}</div>
            </details>
          )}
        </div>
      )}

      {fullIndex.files.length > 0 && (
        <div className="diff-files wv-scrollable" ref={filesRef}>
          {fullIndex.files.map((f, idx) => (
            <button
              key={`${f.section ?? "all"}:${f.lineIndex}`}
              type="button"
              className="chip wv-chip"
              data-diff-section={f.section ?? undefined}
              aria-current={
                filterMode === "file" ? idx === selectedFileIdx : f.lineIndex === currentFileLine
              }
              onClick={() => jumpToFile(idx)}
            >
              {hasBothSections && f.section === "staged" && (
                <span className="diff-section-tag">已暂存</span>
              )}
              {hasBothSections && f.section === "unstaged" && (
                <span className="diff-section-tag">未暂存</span>
              )}
              <span>{f.name}</span>
              <span className="wv-plus">+{f.added}</span>
              <span className="wv-minus">-{f.removed}</span>
            </button>
          ))}
        </div>
      )}

      {!outdated && activeIndex.lineCount > 0 && omittedTrackedStatusShort.length > 0 && (
        <div className="diff-untracked-inline" data-diff-omitted-tracked="true">
          <div className="diff-untracked-inline-head">
            <strong>另有 {omittedTrackedStatusShort.length} 项变更未展示差异</strong>
          </div>
          <div className="diff-untracked-chips">
            {omittedTrackedStatusShort.map((line) => (
              <code key={line}>{line}</code>
            ))}
          </div>
        </div>
      )}

      {!outdated && activeIndex.lineCount > 0 && untrackedFiles.length > 0 && (
        <div className="diff-untracked-inline" data-diff-untracked="true">
          <div className="diff-untracked-inline-head">
            <strong>
              另有 {untrackedTotalCount} 个新文件
              {untrackedTotalCount > untrackedFiles.length
                ? `，当前显示前 ${untrackedFiles.length} 个`
                : ""}
            </strong>
            {untrackedFiles.length > 12 && (
              <button
                type="button"
                className="wv-btn wv-sm"
                data-action="toggle-untracked-all"
                aria-expanded={untrackedExpanded}
                onClick={() => setUntrackedExpanded((v) => !v)}
              >
                {untrackedExpanded ? "收起" : "展开全部"}
              </button>
            )}
          </div>
          <div className="diff-untracked-chips">
            {(untrackedExpanded ? untrackedFiles : untrackedFiles.slice(0, 12)).map((f) => (
              <code key={f}>{f}</code>
            ))}
            {!untrackedExpanded && untrackedFiles.length > 12 && (
              <span className="wv-muted">还有 {untrackedTotalCount - 12} 项</span>
            )}
          </div>
        </div>
      )}

      <div className="cm-diff-mount-wrap">
        {outdated || state === "not_ready" ? null : activeIndex.lineCount === 0 ? (
          loadingWorkspaceDiff ? (
            <div className="wv-diff-empty" data-diff-loading="true">
              <span>正在加载变更</span>
            </div>
          ) : trackedStatusShort.length > 0 || totalChangedCount > untrackedTotalCount ? (
            <div className="wv-diff-empty" data-diff-tracked-summary="true">
              <strong>
                {showIncompleteBanner
                  ? `变更文件（${Math.max(trackedStatusShort.length, totalChangedCount - untrackedTotalCount)}）`
                  : `另有 ${Math.max(trackedStatusShort.length, totalChangedCount - untrackedTotalCount)} 项变更未展示差异`}
              </strong>
              <ul className="diff-untracked-list">
                {trackedStatusShort.map((line) => (
                  <li key={line}>
                    <code>{line}</code>
                  </li>
                ))}
              </ul>
              {untrackedFiles.length > 0 && (
                <>
                  <span>
                    另有 {untrackedTotalCount} 个新文件
                    {untrackedTotalCount > untrackedFiles.length
                      ? `，当前显示前 ${untrackedFiles.length} 个`
                      : ""}
                  </span>
                  <ul className="diff-untracked-list">
                    {untrackedFiles.map((f) => (
                      <li key={f}>
                        <code>{f}</code>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          ) : untrackedFiles.length > 0 ? (
            <div className="wv-diff-empty" data-diff-untracked="true">
              <strong>
                共 {untrackedTotalCount} 个新文件
                {untrackedTotalCount > untrackedFiles.length
                  ? `，当前显示前 ${untrackedFiles.length} 个`
                  : ""}
              </strong>
              <ul className="diff-untracked-list">
                {untrackedFiles.map((f) => (
                  <li key={f}>
                    <code>{f}</code>
                  </li>
                ))}
              </ul>
            </div>
          ) : emptyLoadFailure ? null : cleanVerified ? (
            <div className="wv-diff-empty" data-diff-clean="true">
              <span>没有变更</span>
            </div>
          ) : (
            <div className="wv-diff-empty" data-diff-idle="true">
              <span>没有变更</span>
            </div>
          )
        ) : (
          <div className="cm-diff-host" ref={hostRef} />
        )}
      </div>
    </div>
  );
}
