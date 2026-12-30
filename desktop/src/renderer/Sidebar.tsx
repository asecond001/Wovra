import { useMemo, useState } from "react";
import type {
  M3FleetStatus,
  PingInfo,
  V2HomeStatus,
  V2OnboardingStatus,
  V2PresenceStatus,
  V2Project,
  V2ProviderStatus,
  V2Session,
} from "../shared/types";
import { deriveSidebarHomePill } from "./onboardingState";
import type { SettingsTab } from "./SettingsModal";

/** Conversations of one project shown at first. An import may bring thousands. */
const SESSION_ROWS = 100;

function relativeTime(ms: number | null | undefined): string {
  if (!ms) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diffSec < 60) return "刚刚";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d`;
  return new Date(ms).toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" });
}

export function Sidebar({
  collapsed,
  closing = false,
  widthPx = 264,
  projects,
  sessions,
  activeSessionId,
  activeProjectId,
  providers,
  presence,
  fleet,
  ping,
  homeStatus = null,
  homeStatusError = null,
  onboarding = null,
  connected,
  connectionError,
  pendingProposals,
  onSelectSession,
  onAddProject,
  onCreateSession,
  onToggleSensitivity,
  onOpenPalette,
  onOpenSettings,
  onOpenImport,
}: {
  collapsed: boolean;
  closing?: boolean;
  widthPx?: number;
  projects: V2Project[];
  sessions: V2Session[];
  activeSessionId: string;
  activeProjectId: string | null;
  providers: V2ProviderStatus[];
  presence: V2PresenceStatus | null;
  fleet: M3FleetStatus | null;
  ping: PingInfo | null;
  homeStatus?: V2HomeStatus | null;
  homeStatusError?: string | null;
  onboarding?: V2OnboardingStatus | null;
  connected: boolean;
  connectionError: string | null;
  pendingProposals: number;
  onSelectSession: (sessionId: string) => void;
  onAddProject: () => void;
  onCreateSession: (projectId: string) => void;
  onToggleSensitivity: (project: V2Project) => void;
  onOpenPalette: () => void;
  onOpenSettings: (tab: SettingsTab) => void;
  onOpenImport: () => void;
}) {
  const [collapsedProjects, setCollapsedProjects] = useState<Record<string, boolean>>({});

  const authedCount = providers.filter((p) => p.authenticated).length;
  const m3ModeAlert =
    fleet?.home_mode === "restored_read_only" || fleet?.home_mode === "sealed";
  const defaultProjectId = activeProjectId ?? projects[0]?.project_id ?? null;

  const homePill = deriveSidebarHomePill({
    homeStatus,
    homeStatusError,
    onboarding,
    fleet,
    ping,
    connected,
    connectionError,
  });
  const homeTone = homePill.tone;
  const homeLabel = homePill.label;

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
  const [shownRows, setShownRows] = useState<Record<string, number>>({});

  return (
    <aside
      className="cindy-sidebar workbench-sidebar-wrap"
      data-sidebar="true"
      data-collapsed={collapsed ? "true" : "false"}
      data-closing={closing ? "true" : "false"}
      style={{ width: `${widthPx}px` }}
      aria-label="项目与对话导航"
    >
      <div className="sidebar-actions">
        <button
          type="button"
          className="sidebar-primary-btn"
          data-action="sidebar-new-chat"
          disabled={!defaultProjectId}
          onClick={() => defaultProjectId && onCreateSession(defaultProjectId)}
          title="在当前项目新建对话"
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="M8 3.25v9.5M3.25 8h9.5" />
          </svg>
          <span>新建对话</span>
        </button>
        <button
          type="button"
          className="sidebar-icon-btn"
          data-action="v2-add-project"
          title="打开本地 Git 项目"
          aria-label="打开项目"
          onClick={onAddProject}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <path d="M2 4.5A1.5 1.5 0 0 1 3.5 3h3l1.3 1.5h4.7A1.5 1.5 0 0 1 14 6v5.5a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 11.5z" />
          </svg>
        </button>
        <button
          type="button"
          className="sidebar-icon-btn"
          data-action="open-command-palette"
          title="全局搜索与命令 (⌘K)"
          aria-label="全局快捷搜索"
          onClick={onOpenPalette}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" />
          </svg>
        </button>
      </div>

      <div className="sidebar-search-hint">
        <button
          type="button"
          className="sidebar-search-trigger"
          data-action="open-command-palette-bar"
          onClick={onOpenPalette}
        >
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <circle cx="7" cy="7" r="4.25" />
            <path d="m10.3 10.3 2.95 2.95" />
          </svg>
          <span>搜索项目、对话或命令…</span>
          <kbd>⌘K</kbd>
        </button>
      </div>

      <div className="sidebar-tree wv-scrollable" data-project-tree="true">
        {projects.length === 0 && (
          <div className="sidebar-empty">
            <p>还没有项目</p>
            <button type="button" className="ghost" onClick={onAddProject}>
              + 打开本地项目
            </button>
          </div>
        )}
        {projects.map((proj) => {
          const own = byProject.get(proj.project_id) ?? [];
          const room = shownRows[proj.project_id] ?? SESSION_ROWS;
          // The one on screen is always there, however far down it is.
          const projSessions = own.filter((s, i) => i < room || s.session_id === activeSessionId);
          const isHigh = proj.sensitivity === "high_sensitivity";
          const isClosed = Boolean(collapsedProjects[proj.project_id]);
          return (
            <div
              key={proj.project_id}
              className="v2-project-group"
              data-project-id={proj.project_id}
            >
              <div className="v2-project-row">
                <button
                  type="button"
                  className="v2-project-toggle"
                  aria-expanded={!isClosed}
                  onClick={() => toggleProject(proj.project_id)}
                  title={proj.repo_path}
                >
                  <svg
                    className="motion-chevron"
                    data-open={!isClosed ? "true" : "false"}
                    viewBox="0 0 16 16"
                    aria-hidden="true"
                  >
                    <path d="M6 4.5 9.5 8 6 11.5" />
                  </svg>
                  <span className="v2-project-name">{proj.name}</span>
                </button>
                <button
                  type="button"
                  className={`v2-sens-chip ${isHigh ? "high" : "std"}`}
                  title={
                    isHigh
                      ? "高敏隔离（禁止订阅直连，点击切为标准）"
                      : "标准项目（顺滑订阅模式，点击切为高敏隔离）"
                  }
                  onClick={() => onToggleSensitivity(proj)}
                >
                  {isHigh ? "高敏" : "标准"}
                </button>
                <button
                  type="button"
                  className="ghost v2-xs-btn sidebar-plus-btn"
                  data-action={`v2-new-session-${proj.project_id}`}
                  title={`在 ${proj.name} 中新建对话`}
                  onClick={() => onCreateSession(proj.project_id)}
                >
                  +
                </button>
              </div>

              {!isClosed && (
                <div className="v2-session-list">
                  {projSessions.map((sess) => {
                    const active = sess.session_id === activeSessionId;
                    const stamp = relativeTime(sess.last_turn_at_ms ?? sess.updated_at_ms);
                    return (
                      <button
                        type="button"
                        key={sess.session_id}
                        className={`v2-session-item ${active ? "selected" : ""}`}
                        data-session-id={sess.session_id}
                        aria-current={active ? "true" : undefined}
                        onClick={() => onSelectSession(sess.session_id)}
                      >
                        <span
                          className={`v2-sess-dot ${sess.status}${sess.status === "running" ? " status-pulse" : ""}`}
                          aria-hidden="true"
                        />
                        <span className="v2-sess-title">{sess.title}</span>
                        <span className="v2-sess-time">{stamp || sess.harness}</span>
                      </button>
                    );
                  })}
                  {own.length > room && (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action="sidebar-more-sessions"
                      onClick={() =>
                        setShownRows((prev) => ({ ...prev, [proj.project_id]: room + 200 }))
                      }
                    >
                      还有 {(own.length - room).toLocaleString("zh-CN")} 个对话，继续显示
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
          className="sidebar-capsule"
          data-action="open-settings-devices"
          data-left-tab="devices"
          data-home-pill-tone={homeTone}
          title={homePill.detail}
          onClick={() => onOpenSettings(m3ModeAlert ? "fleet" : "devices")}
        >
          <span className={`sidebar-status-dot ${homeTone}${homeTone === "ok" ? "" : " status-pulse"}`} />
          <span className="sidebar-capsule-text">{homeLabel}</span>
          {homePill.showAlertBadge && <span className="count-badge warn">!</span>}
        </button>

        <button
          type="button"
          className="sidebar-capsule"
          data-action="open-import"
          title="导入 Claude Code / Codex / Lody / Cindy 的历史对话"
          onClick={onOpenImport}
        >
          <svg className="sidebar-import-icon" viewBox="0 0 16 16" aria-hidden="true">
            <path d="M8 2.5v7M5 6.75 8 9.75l3-3M2.75 10.5v1.75c0 .7.55 1.25 1.25 1.25h8c.7 0 1.25-.55 1.25-1.25V10.5" />
          </svg>
          <span className="sidebar-capsule-text">导入历史</span>
        </button>

        <div className="sidebar-footer-row">
          <button
            type="button"
            className="sidebar-account-btn"
            data-action="open-settings-accounts"
            data-left-tab="accounts"
            title="订阅账号、额度与模型别名"
            onClick={() => onOpenSettings("accounts")}
          >
            <span className="sidebar-avatar" aria-hidden="true">
              W
            </span>
            <span className="sidebar-account-meta">
              <span className="sidebar-account-name">账号与模型</span>
              <span className="sidebar-account-sub">
                {authedCount > 0 ? `${authedCount} 个引擎已登录` : "未登录订阅"}
                {presence?.active ? " · 在场" : ""}
              </span>
            </span>
          </button>

          <button
            type="button"
            className="sidebar-icon-btn"
            data-action="open-settings"
            title="统一设置中心（账号 / 设备 / 多机 / 记忆 / 外观）"
            aria-label="打开设置中心"
            onClick={() => onOpenSettings("appearance")}
          >
            <svg viewBox="0 0 16 16" aria-hidden="true">
              <circle cx="8" cy="8" r="2.2" />
              <path d="M8 2.2v1.3m0 9v1.3M2.2 8h1.3m9 0h1.3M3.9 3.9l.95.95m6.3 6.3.95.95m0-8.2-.95.95m-6.3 6.3-.95.95" />
            </svg>
            {pendingProposals > 0 && <span className="sidebar-dot-badge" aria-hidden="true" />}
          </button>
        </div>
      </div>
    </aside>
  );
}
