import { useEffect, useRef, useState, type ReactNode } from "react";
import { useSlidingIndicator } from "./motion";

export type DrawerTab = "diff" | "workers" | "terminal" | "plugin";

const DRAWER_TABS: { id: DrawerTab; label: string }[] = [
  { id: "diff", label: "变更 Diff" },
  { id: "workers", label: "Worker 协同" },
  { id: "terminal", label: "终端" },
  { id: "plugin", label: "扩展" },
];

export function RightDrawer({
  open,
  activeTab,
  widthPx,
  maxWidthPx,
  overlay = false,
  reduceMotion = false,
  diffCount,
  workerCount,
  onSelectTab,
  onClose,
  onResizeWidth,
  renderBody,
}: {
  open: boolean;
  activeTab: DrawerTab;
  widthPx: number;
  maxWidthPx: number;
  overlay?: boolean;
  reduceMotion?: boolean;
  diffCount: number;
  workerCount: number;
  onSelectTab: (tab: DrawerTab) => void;
  onClose: () => void;
  onResizeWidth: (width: number) => void;
  renderBody: (tab: DrawerTab) => ReactNode;
}) {
  const tabsRef = useRef<HTMLDivElement | null>(null);
  const draggingRef = useRef(false);

  // P2 #15: Mounted exit animation lifecycle (instant unmount when reduceMotion is true).
  const [rendered, setRendered] = useState(open);
  const [closing, setClosing] = useState(false);

  // P2 #10: Depend on `rendered`, `open`, `activeTab`, `widthPx`, and badge counts so
  // reopening the drawer on a different tab ALWAYS re-measures and aligns the sliding pill.
  const indicator = useSlidingIndicator(
    tabsRef,
    `${rendered}:${open}:${activeTab}:${widthPx}:${diffCount}:${workerCount}`
  );

  useEffect(() => {
    if (open) {
      setRendered(true);
      setClosing(false);
      return;
    }
    if (!rendered) return;
    if (reduceMotion) {
      setRendered(false);
      setClosing(false);
      return;
    }
    setClosing(true);
    const timer = window.setTimeout(() => {
      setRendered(false);
      setClosing(false);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [open, reduceMotion, rendered]);

  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      if (!draggingRef.current) return;
      const clampedMax = Math.max(300, Math.min(760, maxWidthPx));
      const next = Math.max(300, Math.min(clampedMax, window.innerWidth - e.clientX));
      onResizeWidth(Math.round(next));
    };
    const onUp = () => {
      if (draggingRef.current) {
        draggingRef.current = false;
        document.body.style.userSelect = "";
        document.body.style.cursor = "";
      }
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [onResizeWidth, maxWidthPx]);

  if (!rendered) return null;

  const clampedWidth = Math.max(300, Math.min(widthPx, Math.max(300, maxWidthPx)));

  return (
    <aside
      className="right-drawer workbench-drawer-wrap"
      data-right-drawer="true"
      data-drawer-tab={activeTab}
      data-overlay={overlay ? "true" : "false"}
      data-closing={closing ? "true" : "false"}
      style={{ width: `${clampedWidth}px` }}
      aria-label="右侧上下文抽屉"
    >
      <div
        className="drawer-resize-handle"
        role="separator"
        aria-orientation="vertical"
        aria-label="调整右侧抽屉宽度"
        onMouseDown={() => {
          draggingRef.current = true;
          document.body.style.userSelect = "none";
          document.body.style.cursor = "col-resize";
        }}
      />
      <div className="drawer-header">
        <div className="drawer-tabs motion-segmented" role="tablist" aria-label="右侧抽屉视图" ref={tabsRef}>
          <span className="motion-indicator" style={indicator} aria-hidden="true" />
          {DRAWER_TABS.map((t) => {
            const active = activeTab === t.id;
            const badge =
              t.id === "diff" && diffCount > 0
                ? diffCount
                : t.id === "workers" && workerCount > 0
                  ? workerCount
                  : 0;
            return (
              <button
                type="button"
                key={t.id}
                role="tab"
                aria-selected={active}
                data-tab={t.id}
                className={active ? "active" : ""}
                onClick={() => onSelectTab(t.id)}
              >
                <span>{t.label}</span>
                {badge > 0 && <span className="count-badge">{badge}</span>}
              </button>
            );
          })}
        </div>
        <button
          type="button"
          className="ghost drawer-close-btn"
          data-action="close-right-drawer"
          aria-label="收起右侧抽屉"
          title="收起抽屉"
          onClick={onClose}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="m4.75 4.75 6.5 6.5m0-6.5-6.5 6.5" />
          </svg>
        </button>
      </div>
      <div className="drawer-body" data-panel={activeTab}>
        {activeTab === "workers" && (
          <div className="drawer-slot-banner" data-slot="phase6-team">
            <span className="drawer-slot-title">多 Agent 协同视图</span>
            <span className="drawer-slot-sub">隔离 Worker 任务图 · 预留动态 Team 修审编排插槽</span>
          </div>
        )}
        {renderBody(activeTab)}
      </div>
    </aside>
  );
}
