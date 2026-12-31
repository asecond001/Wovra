import { useEffect, useMemo, useRef, useState } from "react";
import type { V2OnboardingStatus, V2Project, V2Session } from "../shared/types";
import type { SettingsTab } from "./SettingsModal";

/** Conversations of one project shown at first. An import may bring thousands. */
const SESSION_ROWS = 100;

export function Sidebar({
  collapsed,
  closing = false,
  widthPx = 264,
  projects,
  sessions,
  activeSessionId,
  activeProjectId,
  onboarding = null,
  onToggleCollapse,
  onSelectSession,
  onAddProject,
  onCreateSession,
  onToggleSensitivity,
  onOpenPalette,
  onOpenSettings,
}: {
  collapsed: boolean;
  closing?: boolean;
  widthPx?: number;
  projects: V2Project[];
  sessions: V2Session[];
  activeSessionId: string;
  activeProjectId: string | null;
  onboarding?: V2OnboardingStatus | null;
  onToggleCollapse: () => void;
  onSelectSession: (sessionId: string) => void;
  onAddProject: () => void;
  onCreateSession: (projectId: string) => void;
  onToggleSensitivity: (project: V2Project) => void;
  onOpenPalette: () => void;
  onOpenSettings: (tab: SettingsTab) => void;
}) {
  const [collapsedProjects, setCollapsedProjects] = useState<Record<string, boolean>>({});
  const [shownRows, setShownRows] = useState<Record<string, number>>({});
  const [openMenuProjectId, setOpenMenuProjectId] = useState<string | null>(null);
  const menuWrapRef = useRef<HTMLDivElement | null>(null);

  const defaultProjectId = activeProjectId ?? projects[0]?.project_id ?? null;

  useEffect(() => {
    if (!openMenuProjectId) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuWrapRef.current && !menuWrapRef.current.contains(e.target as Node)) {
        setOpenMenuProjectId(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpenMenuProjectId(null);
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [openMenuProjectId]);

  const toggleProject = (projectId: string) => {
    setCollapsedProjects((prev) => ({ ...prev, [projectId]: !prev[projectId] }));
  };

  const byProject = useMemo(() => {
    const by = new Map<string, V2Session[]>();
    for (const s of sessions) {
      const of = by.get(s.project_id);
      if (of) of.push(s);
      else by.set(s.project_id, [s]);
    }
    return by;
  }, [sessions]);

  const accountDisplay =
    onboarding?.account?.display_name?.trim() ||
    onboarding?.account?.email?.trim() ||
    "";
  const accountLabel = accountDisplay || "账号";
  const accountInitial = accountDisplay ? accountDisplay.charAt(0).toUpperCase() : null;

  return (
    <aside
      className="cindy-sidebar workbench-sidebar-wrap"
      data-sidebar="true"
      data-collapsed={collapsed ? "true" : "false"}
      data-closing={closing ? "true" : "false"}
      style={{ width: `${widthPx}px` }}
      aria-label="项目与对话"
    >
      <div className="sidebar-topbar">
        <button
          type="button"
          className="icon-button sidebar-collapse-btn"
          data-action="toggle-sidebar"
          aria-label="收起侧栏"
          aria-pressed={!collapsed}
          title="收起侧栏 (⌘B)"
          onClick={onToggleCollapse}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <rect x="2" y="2.5" width="12" height="11" rx="2" />
            <path d="M6 2.5v11" />
          </svg>
        </button>
      </div>

      <nav className="sidebar-nav" aria-label="快捷入口">
        <button
          type="button"
          className="sidebar-nav-item"
          data-action="sidebar-new-chat"
          disabled={!defaultProjectId}
          onClick={() => defaultProjectId && onCreateSession(defaultProjectId)}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="M8 3.25v9.5M3.25 8h9.5" />
          </svg>
          <span>新对话</span>
        </button>
        <button
          type="button"
          className="sidebar-nav-item"
          data-action="open-command-palette"
          title="搜索 (⌘K)"
          onClick={onOpenPalette}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" />
          </svg>
          <span>搜索</span>
        </button>
      </nav>

      <div className="sidebar-tree wv-scrollable" data-project-tree="true">
        <div className="sidebar-section-head">
          <span>项目</span>
          <button
            type="button"
            className="sidebar-section-add"
            data-action="v2-add-project"
            aria-label="添加项目"
            title="添加项目"
            onClick={onAddProject}
          >
            <svg viewBox="0 0 16 16" aria-hidden="true">
              <path d="M8 3.25v9.5M3.25 8h9.5" />
            </svg>
          </button>
        </div>

        {projects.length === 0 && (
          <div className="sidebar-empty">
            <p>暂无项目</p>
            <button type="button" className="ghost" onClick={onAddProject}>
              添加项目
            </button>
          </div>
        )}

        {projects.map((proj) => {
          const own = byProject.get(proj.project_id) ?? [];
          const room = shownRows[proj.project_id] ?? SESSION_ROWS;
          // The active conversation is always kept visible regardless of list length.
          const projSessions = own.filter((s, i) => i < room || s.session_id === activeSessionId);
          const isHigh = proj.sensitivity === "high_sensitivity";
          const isClosed = Boolean(collapsedProjects[proj.project_id]);
          const menuOpen = openMenuProjectId === proj.project_id;

          return (
            <div
              key={proj.project_id}
              className="v2-project-group"
              data-project-id={proj.project_id}
              data-project-sensitivity={proj.sensitivity}
            >
              <div
                className="v2-project-row"
                data-menu-open={menuOpen ? "true" : "false"}
                ref={menuOpen ? menuWrapRef : undefined}
              >
                <button
                  type="button"
                  className="v2-project-toggle"
                  aria-expanded={!isClosed}
                  onClick={() => toggleProject(proj.project_id)}
                >
                  <span className="v2-project-name">{proj.name}</span>
                  <svg
                    className="motion-chevron"
                    data-open={!isClosed ? "true" : "false"}
                    viewBox="0 0 16 16"
                    aria-hidden="true"
                  >
                    <path d="M6 4.5 9.5 8 6 11.5" />
                  </svg>
                  {isHigh && (
                    <span className="v2-project-lock" aria-label="高敏感">
                      <svg viewBox="0 0 16 16" aria-hidden="true">
                        <rect x="3.5" y="7" width="9" height="6.5" rx="1.5" />
                        <path d="M5.5 7V5.25a2.5 2.5 0 0 1 5 0V7" />
                      </svg>
                    </span>
                  )}
                </button>

                <div className="v2-project-actions">
                  <button
                    type="button"
                    className="sidebar-row-icon-btn"
                    data-action={`v2-new-session-${proj.project_id}`}
                    aria-label="新对话"
                    title="新对话"
                    onClick={() => onCreateSession(proj.project_id)}
                  >
                    <svg viewBox="0 0 16 16" aria-hidden="true">
                      <path d="M8 3.5v9M3.5 8h9" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    className="sidebar-row-icon-btn"
                    data-action={`project-menu-${proj.project_id}`}
                    aria-label="更多"
                    title="更多"
                    aria-haspopup="menu"
                    aria-expanded={menuOpen}
                    onClick={() => setOpenMenuProjectId(menuOpen ? null : proj.project_id)}
                  >
                    <svg viewBox="0 0 16 16" aria-hidden="true">
                      <circle cx="3.5" cy="8" r="1" fill="currentColor" stroke="none" />
                      <circle cx="8" cy="8" r="1" fill="currentColor" stroke="none" />
                      <circle cx="12.5" cy="8" r="1" fill="currentColor" stroke="none" />
                    </svg>
                  </button>
                </div>

                {menuOpen && (
                  <div
                    className="sidebar-project-menu motion-popover"
                    role="menu"
                    data-project-menu={proj.project_id}
                  >
                    <button
                      type="button"
                      role="menuitem"
                      className="sidebar-menu-item"
                      onClick={() => {
                        setOpenMenuProjectId(null);
                        onCreateSession(proj.project_id);
                      }}
                    >
                      <span>新对话</span>
                    </button>
                    <button
                      type="button"
                      role="menuitemcheckbox"
                      aria-checked={isHigh}
                      className="sidebar-menu-item"
                      data-action="toggle-sensitivity"
                      data-sensitivity={proj.sensitivity}
                      onClick={() => {
                        setOpenMenuProjectId(null);
                        onToggleSensitivity(proj);
                      }}
                    >
                      <span>高敏感</span>
                      <span className={`sidebar-menu-switch ${isHigh ? "on" : ""}`} aria-hidden="true" />
                    </button>
                  </div>
                )}
              </div>

              {!isClosed && (
                <div className="v2-session-list">
                  {projSessions.map((sess) => {
                    const active = sess.session_id === activeSessionId;
                    const showStatus =
                      sess.status === "running" ||
                      sess.status === "waiting_approval" ||
                      sess.status === "error";
                    return (
                      <button
                        type="button"
                        key={sess.session_id}
                        className={`v2-session-item ${active ? "selected" : ""}`}
                        data-session-id={sess.session_id}
                        data-session-status={sess.status}
                        aria-current={active ? "true" : undefined}
                        onClick={() => onSelectSession(sess.session_id)}
                      >
                        <span className="v2-sess-title">{sess.title}</span>
                        {showStatus && (
                          <span
                            className={`v2-sess-dot ${sess.status}${sess.status === "running" ? " status-pulse" : ""}`}
                            aria-label={
                              sess.status === "running"
                                ? "运行中"
                                : sess.status === "waiting_approval"
                                  ? "等待批准"
                                  : "出错"
                            }
                          />
                        )}
                      </button>
                    );
                  })}
                  {own.length > room && (
                    <button
                      type="button"
                      className="ghost sidebar-more-btn"
                      data-action="sidebar-more-sessions"
                      onClick={() =>
                        setShownRows((prev) => ({ ...prev, [proj.project_id]: room + 200 }))
                      }
                    >
                      显示更多 ({(own.length - room).toLocaleString("zh-CN")})
                    </button>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      <div className="sidebar-footer">
        <button
          type="button"
          className="sidebar-account-btn"
          data-action="open-settings-accounts"
          data-left-tab="accounts"
          onClick={() => onOpenSettings("accounts")}
        >
          <span className="sidebar-avatar" aria-hidden="true">
            {accountInitial ?? (
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <circle cx="8" cy="5.5" r="2.5" />
                <path d="M3.25 13a4.75 4.75 0 0 1 9.5 0" />
              </svg>
            )}
          </span>
          <span className="sidebar-account-name">{accountLabel}</span>
        </button>

        <button
          type="button"
          className="sidebar-icon-btn"
          data-action="open-settings"
          title="设置 (⌘,)"
          aria-label="设置"
          onClick={() => onOpenSettings("appearance")}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <circle cx="8" cy="8" r="2.2" />
            <path d="M8 2.2v1.3m0 9v1.3M2.2 8h1.3m9 0h1.3M3.9 3.9l.95.95m6.3 6.3.95.95m0-8.2-.95.95m-6.3 6.3-.95.95" />
          </svg>
        </button>
      </div>
    </aside>
  );
}
