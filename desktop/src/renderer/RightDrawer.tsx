import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useSlidingIndicator } from "./motion";
import { BUILTIN_PLUGINS } from "./plugins";

export type DrawerTab = "diff" | "team" | "workers" | "terminal" | "plugin";

const DRAWER_TABS: { id: DrawerTab; label: string }[] = [
  { id: "diff", label: "变更" },
  { id: "terminal", label: "终端" },
  { id: "team", label: "协同" },
  { id: "workers", label: "任务" },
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
  teamCount = 0,
  workerCount,
  hasNonBuiltinPlugins,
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
  teamCount?: number;
  workerCount: number;
  /** True when at least one non-builtin plugin (id not starting with `builtin.`) is present. */
  hasNonBuiltinPlugins?: boolean;
  onSelectTab: (tab: DrawerTab) => void;
  onClose: () => void;
  onResizeWidth: (width: number) => void;
  renderBody: (tab: DrawerTab) => ReactNode;
}) {
  const tabsRef = useRef<HTMLDivElement | null>(null);
  const draggingRef = useRef(false);

  const [rendered, setRendered] = useState(open);
  const [closing, setClosing] = useState(false);
  const [allowIndicatorTransition, setAllowIndicatorTransition] = useState(false);
  const [detectedNonBuiltinPlugins, setDetectedNonBuiltinPlugins] = useState(false);

  // Fallback detection only when the host shell has not yet wired `hasNonBuiltinPlugins`.
  useEffect(() => {
    if (!open || hasNonBuiltinPlugins !== undefined) return;
    let cancelled = false;
    const probe = () => {
      void window.wovra
        .m1Overview()
        .then((ov) => {
          if (!cancelled) {
            setDetectedNonBuiltinPlugins(
              (ov.plugins ?? []).some(
                (p) => !BUILTIN_PLUGINS.includes(p.id) && !p.id.startsWith("builtin.")
              )
            );
          }
        })
        .catch(() => {
          // Ignore when daemon is paired-remote or temporarily disconnected.
        });
    };
    probe();
    const timer = window.setInterval(probe, 600);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [open, hasNonBuiltinPlugins]);

  const showPluginTab =
    (hasNonBuiltinPlugins ?? detectedNonBuiltinPlugins) || activeTab === "plugin";

  const visibleTabs = useMemo(
    () =>
      DRAWER_TABS.filter((t) => {
        if (t.id === "diff" || t.id === "terminal") return true;
        if (t.id === "team") return teamCount > 0 || activeTab === "team";
        if (t.id === "workers") return workerCount > 0 || activeTab === "workers";
        return showPluginTab;
      }),
    [activeTab, showPluginTab, teamCount, workerCount]
  );

  const visibleTabIds = visibleTabs.map((t) => t.id).join(",");
  const indicator = useSlidingIndicator(
    tabsRef,
    `${rendered}:${open}:${activeTab}:${widthPx}:${diffCount}:${teamCount}:${workerCount}:${visibleTabIds}`
  );

  useEffect(() => {
    if (!rendered) {
      setAllowIndicatorTransition(false);
      return;
    }
    let raf2 = 0;
    const raf1 = window.requestAnimationFrame(() => {
      raf2 = window.requestAnimationFrame(() => {
        setAllowIndicatorTransition(true);
      });
    });
    return () => {
      window.cancelAnimationFrame(raf1);
      window.cancelAnimationFrame(raf2);
    };
  }, [rendered]);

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
      aria-label="右侧面板"
    >
      <div
        className="drawer-resize-handle"
        role="separator"
        aria-orientation="vertical"
        aria-label="调整面板宽度"
        onMouseDown={() => {
          draggingRef.current = true;
          document.body.style.userSelect = "none";
          document.body.style.cursor = "col-resize";
        }}
      />
      <div className="drawer-header">
        <div className="drawer-tabs motion-segmented" role="tablist" aria-label="面板标签" ref={tabsRef}>
          <span
            className="motion-indicator"
            style={allowIndicatorTransition ? indicator : { ...indicator, transition: "none" }}
            aria-hidden="true"
          />
          {visibleTabs.map((t) => {
            const active = activeTab === t.id;
            const badge =
              t.id === "diff" && diffCount > 0
                ? diffCount
                : t.id === "team" && teamCount > 0
                  ? teamCount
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
          aria-label="关闭面板"
          title="关闭面板"
          onClick={onClose}
        >
          <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
            <path d="m4.5 4.5 7 7m0-7-7 7" />
          </svg>
        </button>
      </div>
      <div className="drawer-body" data-panel={activeTab}>
        {renderBody(activeTab)}
      </div>
    </aside>
  );
}
