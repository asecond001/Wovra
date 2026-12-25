import { useMemo, useRef, useState } from "react";

interface VirtualDiffViewerProps {
  title: string;
  diffText: string;
  onLoadSample?: () => void;
}

const LINE_HEIGHT_PX = 20;
const OVERSCAN = 25;

export function VirtualDiffViewer({ title, diffText, onLoadSample }: VirtualDiffViewerProps) {
  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(480);

  const lines = useMemo(() => (diffText ? diffText.split("\n") : []), [diffText]);
  const fileAnchors = useMemo(() => {
    const out: { name: string; lineIndex: number }[] = [];
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].startsWith("diff --git ")) {
        const parts = lines[i].split(" b/");
        out.push({ name: parts[1] || lines[i], lineIndex: i });
      }
    }
    return out;
  }, [lines]);

  const startIdx = Math.max(0, Math.floor(scrollTop / LINE_HEIGHT_PX) - OVERSCAN);
  const visibleCount = Math.ceil(viewportH / LINE_HEIGHT_PX) + OVERSCAN * 2;
  const endIdx = Math.min(lines.length, startIdx + visibleCount);

  const jumpToLine = (idx: number) => {
    const el = scrollerRef.current;
    if (el) {
      el.scrollTop = idx * LINE_HEIGHT_PX;
      setScrollTop(el.scrollTop);
    }
  };

  return (
    <div className="diff-shell">
      <div className="diff-header">
        <div>
          <strong>{title}</strong>
          <span className="meta">
            {" "}
            · {lines.length.toLocaleString()} 行 · {(diffText.length / 1024).toFixed(1)} KiB（虚拟滚动）
          </span>
        </div>
        {onLoadSample && (
          <button onClick={onLoadSample}>加载 4,000 行长 Diff 样本</button>
        )}
      </div>

      {fileAnchors.length > 0 && (
        <div className="diff-files">
          {fileAnchors.map((f) => (
            <button key={`${f.name}-${f.lineIndex}`} className="chip" onClick={() => jumpToLine(f.lineIndex)}>
              {f.name}
            </button>
          ))}
        </div>
      )}

      <div
        className="diff-scroller"
        ref={scrollerRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          setScrollTop(el.scrollTop);
          setViewportH(el.clientHeight);
        }}
      >
        {lines.length === 0 ? (
          <div className="empty-hint">暂无 Diff：可运行 Worker 任务图后查看候选改动，或点击上方加载 4,000 行长 Diff 样本。</div>
        ) : (
          <>
            <div style={{ height: startIdx * LINE_HEIGHT_PX }} />
            {lines.slice(startIdx, endIdx).map((line, offset) => {
              const lineNo = startIdx + offset + 1;
              let cls = "diff-line";
              if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git")) {
                cls += " diff-meta";
              } else if (line.startsWith("@@")) {
                cls += " diff-hunk";
              } else if (line.startsWith("+")) {
                cls += " diff-add";
              } else if (line.startsWith("-")) {
                cls += " diff-del";
              }
              return (
                <div key={lineNo} className={cls} style={{ height: LINE_HEIGHT_PX }}>
                  <span className="diff-ln">{lineNo}</span>
                  <span className="diff-code">{line}</span>
                </div>
              );
            })}
            <div style={{ height: Math.max(0, (lines.length - endIdx) * LINE_HEIGHT_PX) }} />
          </>
        )}
      </div>
    </div>
  );
}
