import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { EditorState, RangeSetBuilder, StateEffect, StateField } from "@codemirror/state";
import {
  Decoration,
  EditorView,
  lineNumbers,
  ViewPlugin,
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
  type DiffMatchRange,
  type DiffSearchResult,
} from "./diffIndex";
import { DIFF_NOT_READY, type DiffSource } from "./plugins";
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
  meta: Decoration.line({ attributes: { class: "diff-line diff-meta" } }),
  hunk: Decoration.line({ attributes: { class: "diff-line diff-hunk" } }),
  add: Decoration.line({ attributes: { class: "diff-line diff-add" } }),
  del: Decoration.line({ attributes: { class: "diff-line diff-del" } }),
  plain: Decoration.line({ attributes: { class: "diff-line" } }),
};

const MARK_HIT = Decoration.mark({ class: "cm-search-hit" });
const MARK_CURRENT = Decoration.mark({ class: "cm-search-hit cm-search-current" });

/** Computes diff line classes and exact `[from, to)` search marks ONLY for visible CM6 ranges. */
function buildVisibleDecorations(view: EditorView): DecorationSet {
  const lineBuilder = new RangeSetBuilder<Decoration>();
  const doc = view.state.doc;
  const seenLines = new Set<number>();

  for (const { from, to } of view.visibleRanges) {
    let pos = from;
    while (pos <= to) {
      const line = doc.lineAt(pos);
      if (!seenLines.has(line.number)) {
        seenLines.add(line.number);
        const text = line.text;
        let deco = LINE_DECOS.plain;
        if (text.startsWith("diff --git")) deco = LINE_DECOS.file;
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
  if (search.froms.length === 0 && !search.activeRange) {
    return lineBuilder.finish();
  }

  const marks: { from: number; to: number; deco: Decoration }[] = [];
  const active = search.activeRange;
  let activeAdded = false;

  for (const { from, to } of view.visibleRanges) {
    const startIdx = lowerBoundOffset(search.froms, Math.max(0, from - 64));
    for (let i = startIdx; i < search.froms.length; i++) {
      const mFrom = search.froms[i];
      if (mFrom > to) break;
      const mTo = Math.min(doc.length, search.tos[i]);
      if (mTo <= from || mTo <= mFrom) continue;
      const isCurrent = active !== null && mFrom === active.from && mTo === active.to;
      if (isCurrent) activeAdded = true;
      marks.push({ from: mFrom, to: mTo, deco: isCurrent ? MARK_CURRENT : MARK_HIT });
    }
    if (
      active &&
      !activeAdded &&
      active.from <= to &&
      active.to >= from &&
      active.to > active.from
    ) {
      marks.push({
        from: active.from,
        to: Math.min(doc.length, active.to),
        deco: MARK_CURRENT,
      });
      activeAdded = true;
    }
  }

  if (marks.length === 0) return lineBuilder.finish();
  marks.sort((a, b) => a.from - b.from || a.to - b.to);

  const merged = new RangeSetBuilder<Decoration>();
  const lineSet = lineBuilder.finish();
  const lineIter = lineSet.iter();
  let mi = 0;

  while (lineIter.value !== null || mi < marks.length) {
    const takeLine =
      lineIter.value !== null &&
      (mi >= marks.length || lineIter.from <= marks[mi].from);
    if (takeLine) {
      merged.add(lineIter.from, lineIter.to, lineIter.value!);
      lineIter.next();
    } else {
      const m = marks[mi++];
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

/**
 * CodeMirror 6 Large Diff Viewer backed by Flat-String Index Search.
 *
 * Satisfies ADR-002 G2 (10 MiB / 100k lines, search + jump p95 <= 100ms),
 * passes per-document CSP nonce (`EditorView.cspNonce`) for 0 CSP violations,
 * and supports per-file filtering and high-frequency (>50k) match navigation.
 */
export function CodeMirrorDiffViewer({
  title,
  diffText,
  state,
  totalBytes,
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
  onLoadSample,
  onRefreshWorkspaceDiff,
  loadingWorkspaceDiff = false,
}: CodeMirrorDiffViewerProps) {
  const effectiveText = outdated || state === "not_ready" ? "" : diffText;
  const fullIndex = useMemo(() => buildDiffIndex(effectiveText), [effectiveText]);

  // P2 #18: optional single-file filter view ("all" vs "file").
  const [filterMode, setFilterMode] = useState<"all" | "file">("all");
  const [selectedFileIdx, setSelectedFileIdx] = useState(0);

  // Reset file filter, expanded untracked list, and scroll jumpLock whenever a brand-new diff arrives (P2 #9).
  const [untrackedExpanded, setUntrackedExpanded] = useState(false);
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

  // CM6 doc text: uses normalized `\n` lines and trims only a single terminal LF so
  // CM6 offsets and line numbers match `activeIndex` 1:1.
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
  const jumpLockRef = useRef<{ lineIndex: number; scrollTop: number } | null>(null);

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
          // Lock the file highlight at the post-scroll position so `y: "center"` scrolling
          // doesn't snap `currentFileLine` back to the tail of the previous file above the match (P2 #14).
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

  // Mount / rebuild CodeMirror 6 view ONLY when `cmDocText` actually changes
  // (clicking a file chip in "all" mode scrolls in place without tearing down the editor!).
  useEffect(() => {
    // P2 #9: Always clear any previous document's jumpLock before mounting a new document.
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

  // P1 #1: Emit real CM6 mount proof ONLY after EditorView is genuinely mounted in the DOM for the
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

  // Run flat-string index search synchronously (no artificial 50ms debounce so real input-to-paint stays <= 100ms, P1 #4).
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
      // P2 #7: Step via `activeRange` adjacency without fabricating fake ordinals when `totalExact=false`.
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
          <strong>{title}</strong>
          {fullIndex.lineCount > 0 && (
            <>
              <span className="wv-pill" title="CodeMirror 6 虚拟化渲染 + 扁平索引检索">
                {state === "complete" ? "" : "已加载 "}
                {fullIndex.lineCount.toLocaleString()} 行
              </span>
              <span className="wv-pill">{(fullIndex.byteLength / 1024).toFixed(1)} KiB</span>
              <span
                className="wv-pill"
                aria-label={`新增 ${fullIndex.added} 行，删除 ${fullIndex.removed} 行`}
              >
                <span className="wv-plus">+{fullIndex.added.toLocaleString()}</span>
                <span className="wv-minus">-{fullIndex.removed.toLocaleString()}</span>
              </span>
            </>
          )}
        </div>
        <div className="wv-actions">
          {fullIndex.files.length > 1 && (
            <button
              type="button"
              className={`wv-btn wv-sm ${filterMode === "file" ? "wv-primary" : ""}`}
              data-action="diff-filter-file"
              aria-pressed={filterMode === "file"}
              title="切换查看全部文件或仅查看当前高亮文件"
              onClick={() => {
                if (filterMode === "all") {
                  // P2 #14: Lock onto the file currently highlighted by scroll/search (`currentFileLine`).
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
              {filterMode === "file" ? "显示全部文件" : "仅看当前文件"}
            </button>
          )}
          {onRefreshWorkspaceDiff && (
            <button
              type="button"
              className="wv-btn wv-sm"
              data-action="refresh-workspace-diff"
              disabled={loadingWorkspaceDiff}
              onClick={onRefreshWorkspaceDiff}
            >
              {loadingWorkspaceDiff ? "读取中…" : "工作区 Diff"}
            </button>
          )}
          {onLoadSample && (
            <button
              type="button"
              className="wv-btn wv-sm"
              data-action="load-sample-diff"
              onClick={onLoadSample}
            >
              加载 4,000 行长 Diff 样本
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
            aria-label="检索 Diff 内容"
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
            placeholder="扁平索引检索 (⌘F)…"
          />
          <button
            type="button"
            className={`wv-btn wv-sm ${caseSensitive ? "wv-primary" : ""}`}
            aria-pressed={caseSensitive}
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
              >
                {searchResult.totalMatches === 0
                  ? "0 / 0"
                  : activeMatchIdx !== null
                    ? `${activeMatchIdx + 1} / ${
                        searchResult.totalExact
                          ? searchResult.totalMatches.toLocaleString()
                          : `${searchResult.count.toLocaleString()}+`
                      }`
                    : `>${searchResult.count.toLocaleString()} 处 · 偏移 #${(activeRange?.from ?? 0).toLocaleString()}`}
              </span>
              <span
                className="diff-search-ms"
                data-diff-search-ms={searchResult.elapsedMs.toFixed(2)}
                title="扁平字符串索引检索耗时"
              >
                {searchResult.elapsedMs.toFixed(1)} ms
              </span>
              <button
                type="button"
                className="wv-btn wv-sm"
                data-action="diff-search-prev"
                disabled={searchResult.totalMatches === 0}
                onClick={() => stepMatch("prev")}
                aria-label="上一处匹配"
              >
                ↑
              </button>
              <button
                type="button"
                className="wv-btn wv-sm"
                data-action="diff-search-next"
                disabled={searchResult.totalMatches === 0}
                onClick={() => stepMatch("next")}
                aria-label="下一处匹配"
              >
                ↓
              </button>
            </>
          )}
        </div>
      )}

      {outdated && (
        <div className="host-note" role="alert">
          {outdated}
        </div>
      )}
      {!outdated && (warning || state !== "complete") && (
        <div className="host-note" role="alert" data-diff-warning={warning ? "true" : undefined}>
          {warning
            ? state === "incomplete"
              ? `Diff 不完整（不能仅据此完成审阅）：${warning}`
              : warning
            : state === "not_ready"
              ? DIFF_NOT_READY
              : state === "preview"
                ? `这里只显示了开头部分，完整 Diff 共 ${(totalBytes / 1024).toFixed(1)} KiB。`
                : "Diff 不完整：内容缺失或可能被截断，不能仅据此完成审阅。"}{" "}
          {onLoadFull && state !== "complete" && (
            <button data-action="load-full-diff" onClick={onLoadFull}>
              {state === "preview" ? "加载完整 Diff" : "重新加载"}
            </button>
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
              {f.section === "staged" ? "[已暂存] " : f.section === "unstaged" ? "[未暂存] " : ""}
              {f.name}
              <span className="wv-plus">+{f.added}</span>
              <span className="wv-minus">-{f.removed}</span>
            </button>
          ))}
        </div>
      )}

      {!outdated && activeIndex.lineCount > 0 && omittedTrackedStatusShort.length > 0 && (
        <div className="diff-untracked-inline" data-diff-omitted-tracked="true">
          <div className="diff-untracked-inline-head">
            <strong>
              另有 {omittedTrackedStatusShort.length} 项已跟踪变更未在 unified diff 中展示（如子模块或受限项）
            </strong>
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
              另有 {untrackedTotalCount} 个未跟踪新文件
              {untrackedTotalCount > untrackedFiles.length
                ? `（后端已截断，仅返回前 ${untrackedFiles.length} 个，剩余 ${untrackedTotalCount - untrackedFiles.length} 个）`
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
                {untrackedExpanded ? "收起" : `展开全部 (${untrackedFiles.length})`}
              </button>
            )}
          </div>
          <div className="diff-untracked-chips">
            {(untrackedExpanded ? untrackedFiles : untrackedFiles.slice(0, 12)).map((f) => (
              <code key={f}>{f}</code>
            ))}
            {!untrackedExpanded && untrackedFiles.length > 12 && (
              <span className="wv-muted">
                …还有 {untrackedTotalCount - 12} 项未展开
              </span>
            )}
          </div>
        </div>
      )}

      <div className="cm-diff-mount-wrap">
        {outdated || state === "not_ready" ? null : activeIndex.lineCount === 0 ? (
          loadingWorkspaceDiff ? (
            <div className="wv-diff-empty" data-diff-loading="true">
              <strong>正在读取工作区变更…</strong>
              <span>正在校验 Git 状态指纹与工作区 Diff，请稍候。</span>
            </div>
          ) : trackedStatusShort.length > 0 || totalChangedCount > untrackedTotalCount ? (
            <div className="wv-diff-empty" data-diff-tracked-summary="true">
              <strong>
                存在 {Math.max(trackedStatusShort.length, totalChangedCount - untrackedTotalCount)} 项跟踪变更未在 unified diff 中展示
              </strong>
              <span>
                例如已修改的 Git 子模块、模式变更或二进制文件；以下为 `git status` 原始状态条目：
              </span>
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
                    另有 {untrackedTotalCount} 个未跟踪新文件
                    {untrackedTotalCount > untrackedFiles.length
                      ? `（仅展示前 ${untrackedFiles.length} 个）`
                      : ""}
                    ：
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
                当前仅有 {untrackedTotalCount} 个未跟踪新文件
                {untrackedTotalCount > untrackedFiles.length
                  ? `（仅展示前 ${untrackedFiles.length} 个，剩余 ${untrackedTotalCount - untrackedFiles.length} 个）`
                  : ""}
              </strong>
              <span>Git 未跟踪文件不直接输出 unified diff，以下为受控工作区探测到的新增文件：</span>
              <ul className="diff-untracked-list">
                {untrackedFiles.map((f) => (
                  <li key={f}>
                    <code>{f}</code>
                  </li>
                ))}
              </ul>
            </div>
          ) : state !== "complete" || warning ? (
            <div className="wv-diff-empty" data-diff-incomplete-empty="true">
              <strong>无法确认工作区是否干净</strong>
              <span>{warning ?? "工作区 Diff 或 Git 状态读取不完整，请重试刷新。"}</span>
            </div>
          ) : cleanVerified ? (
            <div className="wv-diff-empty" data-diff-clean="true">
              <strong>工作区当前干净</strong>
              <span>未检测到未暂存、已暂存或未跟踪改动；可在任务图点「看 Diff」或加载长 Diff 样本。</span>
            </div>
          ) : (
            <div className="wv-diff-empty" data-diff-idle="true">
              <strong>还没有打开 Diff</strong>
              <span>点击「工作区 Diff」读取当前工作区变更，或在 Worker 任务图里查看候选 Diff。</span>
            </div>
          )
        ) : (
          <div className="cm-diff-host" ref={hostRef} />
        )}
      </div>
    </div>
  );
}
