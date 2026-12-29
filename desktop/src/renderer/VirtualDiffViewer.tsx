import { useLayoutEffect, useMemo, useRef, useState } from "react";
import "./panels.css";
import { DIFF_NOT_READY, type DiffSource } from "./plugins";

interface VirtualDiffViewerProps {
  title: string;
  diffText: string;
  state: DiffSource["state"];
  /** Size of the whole diff, as far as wovrad knows it. */
  totalBytes: number;
  /** Why the change shown was replaced by a newer one; `diffText` must be empty then. */
  outdated?: string | null;
  onLoadFull?: () => void;
  onLoadSample?: () => void;
}

const LINE_HEIGHT_PX = 20;
const OVERSCAN = 25;

/** A trailing newline ends the last line; it does not start another one. */
function splitLines(text: string): string[] {
  if (text === "") return [];
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

interface FileAnchor {
  name: string;
  lineIndex: number;
  added: number;
  removed: number;
}

/** Files and changed lines of a unified diff. Only lines inside a hunk are changes. */
function indexDiff(lines: string[]): { files: FileAnchor[]; added: number; removed: number } {
  const files: FileAnchor[] = [];
  let added = 0;
  let removed = 0;
  let inHunk = false;
  lines.forEach((line, lineIndex) => {
    if (line.startsWith("diff --git ")) {
      inHunk = false;
      files.push({ name: line.split(" b/")[1] || line, lineIndex, added: 0, removed: 0 });
    } else if (line.startsWith("@@")) {
      inHunk = true;
    } else if (inHunk && line.startsWith("+")) {
      added++;
      if (files.length > 0) files[files.length - 1].added++;
    } else if (inHunk && line.startsWith("-")) {
      removed++;
      if (files.length > 0) files[files.length - 1].removed++;
    }
  });
  return { files, added, removed };
}

export function VirtualDiffViewer({
  title,
  diffText,
  state,
  totalBytes,
  outdated = null,
  onLoadFull,
  onLoadSample,
}: VirtualDiffViewerProps) {
  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(480);

  const lines = useMemo(() => splitLines(diffText), [diffText]);
  const byteLength = useMemo(() => new TextEncoder().encode(diffText).length, [diffText]);
  const { files, added, removed } = useMemo(() => indexDiff(lines), [lines]);
  /** The last jump. A short last file cannot reach the top, yet it is the one asked for. */
  const [jump, setJump] = useState<{ lineIndex: number; top: number } | null>(null);
  const filesRef = useRef<HTMLDivElement | null>(null);

  // New content starts at the top, measured against the viewport it is actually shown in.
  useLayoutEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    el.scrollTop = 0;
    el.scrollLeft = 0;
    setScrollTop(0);
    setJump(null);
    setViewportH(el.clientHeight);
  }, [diffText]);

  useLayoutEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setViewportH(el.clientHeight));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const visibleCount = Math.ceil(viewportH / LINE_HEIGHT_PX) + OVERSCAN * 2;
  const startIdx = Math.min(
    Math.max(0, lines.length - visibleCount),
    Math.max(0, Math.floor(scrollTop / LINE_HEIGHT_PX) - OVERSCAN)
  );
  const endIdx = Math.min(lines.length, startIdx + visibleCount);

  const jumpToLine = (idx: number) => {
    const el = scrollerRef.current;
    if (!el) return;
    el.scrollTop = idx * LINE_HEIGHT_PX;
    setScrollTop(el.scrollTop);
    setJump({ lineIndex: idx, top: el.scrollTop });
  };

  const topLine = Math.floor(scrollTop / LINE_HEIGHT_PX);
  const currentFile =
    jump && jump.top === scrollTop
      ? jump.lineIndex
      : (files.filter((f) => f.lineIndex <= topLine).pop() ?? files[0])?.lineIndex;

  // Keeps the current file's chip in view without scrolling anything but the strip.
  useLayoutEffect(() => {
    const strip = filesRef.current;
    const chip = strip?.querySelector<HTMLElement>('[aria-current="true"]');
    if (!strip || !chip) return;
    const [s, c] = [strip.getBoundingClientRect(), chip.getBoundingClientRect()];
    if (c.left < s.left) strip.scrollLeft += c.left - s.left - 14;
    else if (c.right > s.right) strip.scrollLeft += c.right - s.right + 14;
  }, [currentFile]);

  return (
    <div
      className="wv diff-shell"
      data-lines={lines.length}
      data-bytes={byteLength}
      data-diff-state={outdated ? "outdated" : state}
    >
      <div className="diff-header">
        <div className="wv-diff-title">
          <strong>{title}</strong>
          {lines.length > 0 && (
            <>
              <span className="wv-pill" title="只渲染可见的行">
                {state === "complete" ? "" : "已加载 "}
                {lines.length.toLocaleString()} 行
              </span>
              <span className="wv-pill">{(byteLength / 1024).toFixed(1)} KiB</span>
              <span className="wv-pill" aria-label={`新增 ${added} 行，删除 ${removed} 行`}>
                <span className="wv-plus">+{added.toLocaleString()}</span>
                <span className="wv-minus">-{removed.toLocaleString()}</span>
              </span>
            </>
          )}
        </div>
        {onLoadSample && (
          <button className="wv-btn wv-sm" onClick={onLoadSample}>
            加载 4,000 行长 Diff 样本
          </button>
        )}
      </div>

      {outdated && (
        <div className="host-note" role="alert">
          {outdated}
        </div>
      )}
      {!outdated && state !== "complete" && (
        <div className="host-note" role="alert">
          {state === "not_ready"
            ? DIFF_NOT_READY
            : state === "preview"
              ? `这里只显示了开头部分，完整 Diff 共 ${(totalBytes / 1024).toFixed(1)} KiB。`
              : "Diff 不完整：wovrad 没有提供全部内容，不能据此完成审阅。"}{" "}
          {onLoadFull && (
            <button data-action="load-full-diff" onClick={onLoadFull}>
              {state === "preview" ? "加载完整 Diff" : "重新加载"}
            </button>
          )}
        </div>
      )}

      {files.length > 0 && (
        <div className="diff-files wv-scrollable" ref={filesRef}>
          {files.map((f) => (
            <button
              key={f.lineIndex}
              className="chip wv-chip"
              aria-current={f.lineIndex === currentFile}
              onClick={() => jumpToLine(f.lineIndex)}
            >
              {f.name}
              <span className="wv-plus">+{f.added}</span>
              <span className="wv-minus">-{f.removed}</span>
            </button>
          ))}
        </div>
      )}

      <div
        className="diff-scroller wv-scrollable"
        ref={scrollerRef}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      >
        {outdated || state === "not_ready" ? null : lines.length === 0 ? (
          <div className="wv-diff-empty">
            <strong>还没有打开 Diff</strong>
            <span>在 Worker 任务图里点「看 Diff」查看候选改动，或加载上方的长 Diff 样本。</span>
          </div>
        ) : (
          <div className="wv-diff-rows">
            <div style={{ height: startIdx * LINE_HEIGHT_PX }} />
            {lines.slice(startIdx, endIdx).map((line, offset) => {
              const lineNo = startIdx + offset + 1;
              return (
                <div key={lineNo} className={lineClass(line)} style={{ height: LINE_HEIGHT_PX }}>
                  <span className="diff-ln">{lineNo}</span>
                  <span className="diff-code">{line}</span>
                </div>
              );
            })}
            <div style={{ height: Math.max(0, (lines.length - endIdx) * LINE_HEIGHT_PX) }} />
          </div>
        )}
      </div>
    </div>
  );
}

function lineClass(line: string): string {
  if (line.startsWith("diff --git")) return "diff-line diff-meta wv-diff-file";
  if (line.startsWith("+++") || line.startsWith("---")) return "diff-line diff-meta";
  if (line.startsWith("@@")) return "diff-line diff-hunk";
  if (line.startsWith("+")) return "diff-line diff-add";
  if (line.startsWith("-")) return "diff-line diff-del";
  return "diff-line";
}
