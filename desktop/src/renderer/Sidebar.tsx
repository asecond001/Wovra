import { useEffect, useMemo, useRef, useState } from "react";
import type { V2OnboardingStatus, V2Project, V2Session } from "../shared/types";
import { useIme } from "./ime";
import type { SettingsTab } from "./SettingsModal";

/** Conversations of one project shown at first. An import may bring thousands. */
const SESSION_ROWS = 100;

export interface ArchivedItems {
  projects: V2Project[];
  sessions: V2Session[];
}

export function Sidebar({
  collapsed,
  closing = false,
  widthPx = 264,
  projects,
  sessions,
  activeSessionId,
  activeProjectId,
  activeTeamSessionIds,
  onboarding = null,
  onToggleCollapse,
  onSelectSession,
  onAddProject,
  onOpenProjectChooser,
  onCreateSession,
  onCreateWorktreeSession,
  onToggleSensitivity,
  onRenameProject,
  onArchiveProject,
  onRenameSession,
  onArchiveSession,
  onLoadArchived,
  onRestoreProject,
  onRestoreSession,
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
  activeTeamSessionIds?: ReadonlySet<string>;
  onboarding?: V2OnboardingStatus | null;
  onToggleCollapse: () => void;
  onSelectSession: (sessionId: string) => void;
  onAddProject: () => void;
  onOpenProjectChooser?: () => void;
  onCreateSession: (projectId: string) => void;
  onCreateWorktreeSession?: (projectId: string, branchName: string) => Promise<boolean>;
  onToggleSensitivity: (project: V2Project) => void;
  onRenameProject?: (project: V2Project, name: string) => Promise<void> | void;
  onArchiveProject?: (project: V2Project) => Promise<void> | void;
  onRenameSession?: (session: V2Session, title: string) => Promise<void> | void;
  onArchiveSession?: (session: V2Session) => Promise<void> | void;
  onLoadArchived?: () => Promise<ArchivedItems>;
  onRestoreProject?: (project: V2Project) => Promise<void> | void;
  onRestoreSession?: (session: V2Session) => Promise<void> | void;
  onOpenPalette: () => void;
  onOpenSettings: (tab: SettingsTab) => void;
}) {
  const [collapsedProjects, setCollapsedProjects] = useState<Record<string, boolean>>({});
  const [shownRows, setShownRows] = useState<Record<string, number>>({});
  const [openMenuProjectId, setOpenMenuProjectId] = useState<string | null>(null);
  const [openMenuSessionId, setOpenMenuSessionId] = useState<string | null>(null);
  const [editingProjectId, setEditingProjectId] = useState<string | null>(null);
  const [editingSessionId, setEditingSessionId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState("");
  const [creatingWtProjectId, setCreatingWtProjectId] = useState<string | null>(null);
  const [newWtBranch, setNewWtBranch] = useState("");
  const [creatingWtBusy, setCreatingWtBusy] = useState(false);
  const [pendingArchive, setPendingArchive] = useState<
    | { kind: "session"; session: V2Session }
    | { kind: "project"; project: V2Project; activeCount: number }
    | null
  >(null);
  const [archivedOpen, setArchivedOpen] = useState(false);
  const [archivedLoading, setArchivedLoading] = useState(false);
  const [archivedItems, setArchivedItems] = useState<ArchivedItems>({ projects: [], sessions: [] });

  const menuWrapRef = useRef<HTMLDivElement | null>(null);
  const editIme = useIme();
  const wtIme = useIme();

  const submitNewWorktreeSession = async (projectId: string) => {
    const branch = newWtBranch.trim();
    if (!branch || !onCreateWorktreeSession || creatingWtBusy) return;
    setCreatingWtBusy(true);
    try {
      const ok = await onCreateWorktreeSession(projectId, branch);
      if (ok) {
        setCreatingWtProjectId(null);
        setNewWtBranch("");
      }
    } finally {
      setCreatingWtBusy(false);
    }
  };

  const defaultProjectId = activeProjectId ?? projects[0]?.project_id ?? null;
  const anyMenuOpen = Boolean(openMenuProjectId || openMenuSessionId);

  useEffect(() => {
    if (!anyMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuWrapRef.current && !menuWrapRef.current.contains(e.target as Node)) {
        setOpenMenuProjectId(null);
        setOpenMenuSessionId(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpenMenuProjectId(null);
        setOpenMenuSessionId(null);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [anyMenuOpen]);

  const refreshArchived = async () => {
    if (!onLoadArchived) return;
    setArchivedLoading(true);
    try {
      setArchivedItems(await onLoadArchived());
    } finally {
      setArchivedLoading(false);
    }
  };

  useEffect(() => {
    if (archivedOpen) void refreshArchived();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [archivedOpen, projects.length, sessions.length]);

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

  const isSessionBusy = (s: V2Session): boolean =>
    s.status === "running" ||
    s.status === "waiting_approval" ||
    Boolean(activeTeamSessionIds?.has(s.session_id));

  const commitProjectRename = async (proj: V2Project) => {
    const next = editDraft.trim();
    setEditingProjectId(null);
    if (!next || next === proj.name || !onRenameProject) return;
    await onRenameProject(proj, next);
  };

  const commitSessionRename = async (sess: V2Session) => {
    const next = editDraft.trim();
    setEditingSessionId(null);
    if (!next || next === sess.title || !onRenameSession) return;
    await onRenameSession(sess, next);
  };

  const requestArchiveProject = async (proj: V2Project) => {
    if (!onArchiveProject) return;
    const own = byProject.get(proj.project_id) ?? [];
    const activeCount = own.filter(isSessionBusy).length;
    if (activeCount > 0) {
      setPendingArchive({ kind: "project", project: proj, activeCount });
      return;
    }
    await onArchiveProject(proj);
    if (archivedOpen) void refreshArchived();
  };

  const requestArchiveSession = async (sess: V2Session) => {
    if (!onArchiveSession) return;
    if (isSessionBusy(sess)) {
      setPendingArchive({ kind: "session", session: sess });
      return;
    }
    await onArchiveSession(sess);
    if (archivedOpen) void refreshArchived();
  };

  const confirmPendingArchive = async () => {
    if (!pendingArchive) return;
    const target = pendingArchive;
    setPendingArchive(null);
    if (target.kind === "project" && onArchiveProject) {
      await onArchiveProject(target.project);
    } else if (target.kind === "session" && onArchiveSession) {
      await onArchiveSession(target.session);
    }
    if (archivedOpen) void refreshArchived();
  };

  const accountDisplay =
    onboarding?.account?.display_name?.trim() ||
    onboarding?.account?.email?.trim() ||
    "";
  const accountLabel = accountDisplay || "账号";
  const accountInitial = accountDisplay ? accountDisplay.charAt(0).toUpperCase() : null;

  const projectNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of projects) map.set(p.project_id, p.name);
    for (const p of archivedItems.projects) map.set(p.project_id, p.name);
    return map;
  }, [projects, archivedItems.projects]);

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
          <div className="sidebar-section-actions">
            {onOpenProjectChooser && (
              <button
                type="button"
                className="sidebar-section-add"
                data-action="open-project-chooser"
                aria-label="切换项目"
                title="切换项目"
                onClick={onOpenProjectChooser}
              >
                <svg viewBox="0 0 16 16" aria-hidden="true">
                  <path d="M2.25 4.5A1.5 1.5 0 0 1 3.75 3h2.6l1.4 1.5h4.5a1.5 1.5 0 0 1 1.5 1.5v5.5a1.5 1.5 0 0 1-1.5 1.5h-8.5a1.5 1.5 0 0 1-1.5-1.5v-7Z" />
                </svg>
              </button>
            )}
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
        </div>

        {pendingArchive && (
          <div className="sidebar-archive-confirm" data-archive-confirm={pendingArchive.kind} role="alert">
            <p className="sidebar-archive-confirm-text">
              {pendingArchive.kind === "session"
                ? `对话「${pendingArchive.session.title}」有任务正在运行，归档仅从列表隐藏，任务会在后台继续执行，可在「已归档」中恢复。`
                : `项目「${pendingArchive.project.name}」有 ${pendingArchive.activeCount} 个活跃对话，归档会取消待执行的消息并隐藏项目，可在「已归档」中恢复。`}
            </p>
            <div className="sidebar-archive-confirm-actions">
              <button
                type="button"
                className="ghost"
                data-action="cancel-archive-confirm"
                onClick={() => setPendingArchive(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="primary"
                data-action="confirm-archive"
                onClick={() => void confirmPendingArchive()}
              >
                确认归档
              </button>
            </div>
          </div>
        )}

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
          const editingProj = editingProjectId === proj.project_id;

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
                {editingProj ? (
                  <input
                    className="sidebar-inline-input"
                    data-input="sidebar-rename-project"
                    aria-label="重命名项目"
                    autoFocus
                    value={editDraft}
                    onChange={(e) => setEditDraft(e.target.value)}
                    {...editIme.handlers}
                    onBlur={() => void commitProjectRename(proj)}
                    onKeyDown={(e) => {
                      if (editIme.isComposing(e)) return;
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void commitProjectRename(proj);
                      } else if (e.key === "Escape") {
                        setEditingProjectId(null);
                      }
                    }}
                  />
                ) : (
                  <button
                    type="button"
                    className="v2-project-toggle"
                    aria-expanded={!isClosed}
                    title={proj.name}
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
                )}

                {!editingProj && (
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
                      onClick={() => {
                        setOpenMenuSessionId(null);
                        setOpenMenuProjectId(menuOpen ? null : proj.project_id);
                      }}
                    >
                      <svg viewBox="0 0 16 16" aria-hidden="true">
                        <circle cx="3.5" cy="8" r="1" fill="currentColor" stroke="none" />
                        <circle cx="8" cy="8" r="1" fill="currentColor" stroke="none" />
                        <circle cx="12.5" cy="8" r="1" fill="currentColor" stroke="none" />
                      </svg>
                    </button>
                  </div>
                )}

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
                    {onCreateWorktreeSession && (
                      <button
                        type="button"
                        role="menuitem"
                        className="sidebar-menu-item"
                        data-action="new-worktree-session"
                        onClick={() => {
                          setOpenMenuProjectId(null);
                          setCollapsedProjects((prev) => ({ ...prev, [proj.project_id]: false }));
                          setCreatingWtProjectId(proj.project_id);
                          setNewWtBranch("");
                        }}
                      >
                        <span>在工作树中新建对话</span>
                      </button>
                    )}
                    {onRenameProject && (
                      <button
                        type="button"
                        role="menuitem"
                        className="sidebar-menu-item"
                        data-action="rename-project"
                        onClick={() => {
                          setOpenMenuProjectId(null);
                          setEditingSessionId(null);
                          setEditDraft(proj.name);
                          setEditingProjectId(proj.project_id);
                        }}
                      >
                        <span>重命名</span>
                      </button>
                    )}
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
                    {onArchiveProject && (
                      <button
                        type="button"
                        role="menuitem"
                        className="sidebar-menu-item"
                        data-action="archive-project"
                        onClick={() => {
                          setOpenMenuProjectId(null);
                          void requestArchiveProject(proj);
                        }}
                      >
                        <span>归档</span>
                      </button>
                    )}
                  </div>
                )}
              </div>

              {!isClosed && (
                <div className="v2-session-list">
                  {creatingWtProjectId === proj.project_id && (
                    <div className="sidebar-wt-create" data-sidebar-wt-create={proj.project_id}>
                      <input
                        type="text"
                        className="sidebar-inline-input"
                        data-input="sidebar-worktree-branch"
                        aria-label="新工作树分支名"
                        placeholder="输入新分支名"
                        autoFocus
                        value={newWtBranch}
                        onChange={(e) => setNewWtBranch(e.target.value)}
                        {...wtIme.handlers}
                        onKeyDown={(e) => {
                          if (wtIme.isComposing(e)) return;
                          if (e.key === "Enter") {
                            e.preventDefault();
                            void submitNewWorktreeSession(proj.project_id);
                          } else if (e.key === "Escape") {
                            setCreatingWtProjectId(null);
                            setNewWtBranch("");
                          }
                        }}
                      />
                      <div className="sidebar-wt-create-actions">
                        <button
                          type="button"
                          className="ghost"
                          disabled={creatingWtBusy}
                          onClick={() => {
                            setCreatingWtProjectId(null);
                            setNewWtBranch("");
                          }}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="primary"
                          data-action="submit-sidebar-worktree"
                          disabled={creatingWtBusy || !newWtBranch.trim()}
                          onClick={() => void submitNewWorktreeSession(proj.project_id)}
                        >
                          创建
                        </button>
                      </div>
                    </div>
                  )}
                  {projSessions.map((sess) => {
                    const active = sess.session_id === activeSessionId;
                    const showStatus =
                      sess.status === "running" ||
                      sess.status === "waiting_approval" ||
                      sess.status === "error";
                    const sessMenuOpen = openMenuSessionId === sess.session_id;
                    const editingSess = editingSessionId === sess.session_id;
                    const hasSessionActions = Boolean(onRenameSession || onArchiveSession);

                    return (
                      <div
                        key={sess.session_id}
                        className="v2-session-row"
                        data-menu-open={sessMenuOpen ? "true" : "false"}
                        ref={sessMenuOpen ? menuWrapRef : undefined}
                      >
                        {editingSess ? (
                          <input
                            className="sidebar-inline-input"
                            data-input="sidebar-rename-session"
                            aria-label="重命名对话"
                            autoFocus
                            value={editDraft}
                            onChange={(e) => setEditDraft(e.target.value)}
                            {...editIme.handlers}
                            onBlur={() => void commitSessionRename(sess)}
                            onKeyDown={(e) => {
                              if (editIme.isComposing(e)) return;
                              if (e.key === "Enter") {
                                e.preventDefault();
                                void commitSessionRename(sess);
                              } else if (e.key === "Escape") {
                                setEditingSessionId(null);
                              }
                            }}
                          />
                        ) : (
                          <>
                            <button
                              type="button"
                              className={`v2-session-item ${active ? "selected" : ""}`}
                              data-session-id={sess.session_id}
                              data-session-status={sess.status}
                              aria-current={active ? "true" : undefined}
                              title={sess.title}
                              onClick={() => onSelectSession(sess.session_id)}
                            >
                              <span className="v2-sess-title">{sess.title}</span>
                              {sess.worktree_path && (
                                <span
                                  className="v2-sess-wt-badge"
                                  data-session-worktree-badge="true"
                                  title={`工作树：${sess.branch_name ?? sess.worktree_path}`}
                                >
                                  {sess.branch_name ?? "工作树"}
                                </span>
                              )}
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

                            {hasSessionActions && (
                              <button
                                type="button"
                                className="sidebar-row-icon-btn v2-session-menu-btn"
                                data-action={`session-menu-${sess.session_id}`}
                                aria-label="更多"
                                title="更多"
                                aria-haspopup="menu"
                                aria-expanded={sessMenuOpen}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setOpenMenuProjectId(null);
                                  setOpenMenuSessionId(sessMenuOpen ? null : sess.session_id);
                                }}
                              >
                                <svg viewBox="0 0 16 16" aria-hidden="true">
                                  <circle cx="3.5" cy="8" r="1" fill="currentColor" stroke="none" />
                                  <circle cx="8" cy="8" r="1" fill="currentColor" stroke="none" />
                                  <circle cx="12.5" cy="8" r="1" fill="currentColor" stroke="none" />
                                </svg>
                              </button>
                            )}
                          </>
                        )}

                        {sessMenuOpen && (
                          <div
                            className="sidebar-project-menu motion-popover"
                            role="menu"
                            data-session-menu={sess.session_id}
                          >
                            {onRenameSession && (
                              <button
                                type="button"
                                role="menuitem"
                                className="sidebar-menu-item"
                                data-action="rename-session-item"
                                onClick={() => {
                                  setOpenMenuSessionId(null);
                                  setEditingProjectId(null);
                                  setEditDraft(sess.title);
                                  setEditingSessionId(sess.session_id);
                                }}
                              >
                                <span>重命名</span>
                              </button>
                            )}
                            {onArchiveSession && (
                              <button
                                type="button"
                                role="menuitem"
                                className="sidebar-menu-item"
                                data-action="archive-session"
                                onClick={() => {
                                  setOpenMenuSessionId(null);
                                  void requestArchiveSession(sess);
                                }}
                              >
                                <span>归档</span>
                              </button>
                            )}
                          </div>
                        )}
                      </div>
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
                      展开其余 {own.length - room} 条
                    </button>
                  )}
                </div>
              )}
            </div>
          );
        })}

        {onLoadArchived && (
          <div className="sidebar-archived-section" data-archived-section="true">
            <button
              type="button"
              className="sidebar-archived-toggle"
              data-action="toggle-archived"
              aria-expanded={archivedOpen}
              onClick={() => setArchivedOpen((v) => !v)}
            >
              <span>已归档</span>
              <svg
                className="motion-chevron"
                data-open={archivedOpen ? "true" : "false"}
                viewBox="0 0 16 16"
                aria-hidden="true"
              >
                <path d="M6 4.5 9.5 8 6 11.5" />
              </svg>
            </button>

            {archivedOpen && (
              <div className="sidebar-archived-list" data-archived-list="true">
                {archivedLoading && <div className="sidebar-archived-empty">正在读取…</div>}
                {!archivedLoading &&
                  archivedItems.projects.length === 0 &&
                  archivedItems.sessions.length === 0 && (
                    <div className="sidebar-archived-empty">暂无已归档内容</div>
                  )}

                {archivedItems.projects.map((proj) => (
                  <div
                    key={proj.project_id}
                    className="sidebar-archived-row"
                    data-archived-project-id={proj.project_id}
                  >
                    <span className="sidebar-archived-name" title={proj.name}>
                      {proj.name}
                    </span>
                    {onRestoreProject && (
                      <button
                        type="button"
                        className="ghost sidebar-restore-btn"
                        data-action={`restore-project-${proj.project_id}`}
                        onClick={() => {
                          void Promise.resolve(onRestoreProject(proj)).then(() => refreshArchived());
                        }}
                      >
                        恢复
                      </button>
                    )}
                  </div>
                ))}

                {archivedItems.sessions.map((sess) => {
                  const pName = projectNames.get(sess.project_id);
                  return (
                    <div
                      key={sess.session_id}
                      className="sidebar-archived-row"
                      data-archived-session-id={sess.session_id}
                    >
                      <span
                        className="sidebar-archived-name"
                        title={pName ? `${pName} / ${sess.title}` : sess.title}
                      >
                        {sess.title}
                      </span>
                      {onRestoreSession && (
                        <button
                          type="button"
                          className="ghost sidebar-restore-btn"
                          data-action={`restore-session-${sess.session_id}`}
                          onClick={() => {
                            void Promise.resolve(onRestoreSession(sess)).then(() => refreshArchived());
                          }}
                        >
                          恢复
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="sidebar-footer">
        <button
          type="button"
          className="sidebar-account-btn"
          data-action="sidebar-account"
          onClick={() => onOpenSettings("accounts")}
        >
          <span className="sidebar-avatar" aria-hidden="true">
            {accountInitial ?? (
              <svg viewBox="0 0 16 16">
                <circle cx="8" cy="5.5" r="2.6" />
                <path d="M3.2 13.2a4.8 4.8 0 0 1 9.6 0" />
              </svg>
            )}
          </span>
          <span className="sidebar-account-name">{accountLabel}</span>
        </button>

        <button
          type="button"
          className="sidebar-icon-btn"
          data-action="open-settings"
          aria-label="设置"
          title="设置 (⌘,)"
          onClick={() => onOpenSettings("general")}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <circle cx="8" cy="8" r="2.2" />
            <path d="M8 2.2v1.4m0 8.8v1.4M2.2 8h1.4m8.8 0h1.4M3.9 3.9l1 1m6.2 6.2 1 1m0-8.2-1 1M4.9 11.1l-1 1" />
          </svg>
        </button>
      </div>
    </aside>
  );
}
