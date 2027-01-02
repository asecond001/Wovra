import { useEffect, useMemo, useRef, useState } from "react";
import type { V2ModelAlias, V2Project, V2Session } from "../shared/types";
import { useIme } from "./ime";
import type { DrawerTab } from "./RightDrawer";
import type { SettingsTab } from "./SettingsModal";

export interface PaletteItem {
  id: string;
  group: "对话" | "项目" | "模型" | "操作";
  title: string;
  subtitle?: string;
  keywords?: string;
  run: () => void;
}

export function CommandPalette({
  open,
  projects,
  sessions,
  aliases,
  reduceMotion,
  hasTeamActivity = false,
  onClose,
  onSelectSession,
  onCreateSession,
  onAddProject,
  onOpenProjectChooser,
  onSwitchAlias,
  onOpenDrawer,
  onOpenSettings,
  onToggleSidebar,
  hasHostApproval = false,
  onJumpToHostBar,
}: {
  open: boolean;
  projects: V2Project[];
  sessions: V2Session[];
  aliases: V2ModelAlias[];
  reduceMotion: boolean;
  hasTeamActivity?: boolean;
  onClose: () => void;
  onSelectSession: (sessionId: string) => void;
  onCreateSession: (projectId: string) => void;
  onAddProject: () => void;
  onOpenProjectChooser?: () => void;
  onSwitchAlias: (alias: V2ModelAlias) => void;
  onOpenDrawer: (tab: DrawerTab) => void;
  onOpenSettings: (tab: SettingsTab) => void;
  onToggleSidebar: () => void;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
}) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const [closing, setClosing] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeTimerRef = useRef(0);
  const ime = useIme();

  const finishClose = () => {
    window.clearTimeout(closeTimerRef.current);
    if (reduceMotion) {
      onClose();
      return;
    }
    setClosing(true);
    closeTimerRef.current = window.setTimeout(() => {
      setClosing(false);
      onClose();
    }, 150);
  };

  useEffect(() => {
    if (!open) {
      window.clearTimeout(closeTimerRef.current);
      setQuery("");
      setActiveIdx(0);
      setClosing(false);
      return;
    }
    requestAnimationFrame(() => inputRef.current?.focus());
    const onKey = (e: KeyboardEvent) => {
      if (ime.composing.current || e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        if (document.activeElement?.closest(".host-stack")) return;
        e.preventDefault();
        finishClose();
      } else if (e.key === "Tab" && dialogRef.current && dialogRef.current.contains(document.activeElement)) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])'
        );
        if (focusables.length > 0) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey && document.activeElement === first) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault();
            first.focus();
          }
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(closeTimerRef.current);
      window.removeEventListener("keydown", onKey);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, reduceMotion]);

  const items = useMemo<PaletteItem[]>(() => {
    const projectMap = new Map(projects.map((p) => [p.project_id, p]));
    const list: PaletteItem[] = [];

    for (const s of sessions) {
      const p = projectMap.get(s.project_id);
      list.push({
        id: `sess:${s.session_id}`,
        group: "对话",
        title: s.title,
        subtitle: p?.name,
        run: () => onSelectSession(s.session_id),
      });
    }

    for (const p of projects) {
      list.push({
        id: `proj:${p.project_id}`,
        group: "项目",
        title: `在 ${p.name} 中新对话`,
        subtitle: p.repo_path,
        run: () => onCreateSession(p.project_id),
      });
    }

    for (const a of aliases) {
      list.push({
        id: `alias:${a.alias}`,
        group: "模型",
        title: `@${a.alias}`,
        subtitle: `${a.model_id}${a.effort ? ` · ${a.effort}` : ""}`,
        keywords: `${a.harness} ${a.model_id}`,
        run: () => onSwitchAlias(a),
      });
    }

    if (onOpenProjectChooser) {
      list.push({
        id: "cmd:switch-project",
        group: "操作",
        title: "切换项目",
        keywords: "switch project chooser 切换 项目",
        run: onOpenProjectChooser,
      });
    }

    list.push(
      {
        id: "cmd:add-project",
        group: "操作",
        title: "添加项目",
        keywords: "add project folder git 项目",
        run: onAddProject,
      },
      {
        id: "cmd:drawer-diff",
        group: "操作",
        title: "打开变更",
        keywords: "diff changes 变更",
        run: () => onOpenDrawer("diff"),
      },
      {
        id: "cmd:drawer-terminal",
        group: "操作",
        title: "打开终端",
        keywords: "terminal shell 终端",
        run: () => onOpenDrawer("terminal"),
      }
    );

    if (hasTeamActivity) {
      list.push({
        id: "cmd:drawer-team",
        group: "操作",
        title: "打开协同",
        keywords: "team 协同",
        run: () => onOpenDrawer("team"),
      });
    }

    list.push(
      {
        id: "cmd:toggle-sidebar",
        group: "操作",
        title: "收起或展开侧栏",
        keywords: "sidebar 侧栏",
        run: onToggleSidebar,
      },
      {
        id: "cmd:settings-accounts",
        group: "操作",
        title: "账号设置",
        keywords: "account model 账号 模型",
        run: () => onOpenSettings("accounts"),
      },
      {
        id: "cmd:settings-devices",
        group: "操作",
        title: "设备设置",
        keywords: "device pair 设备 配对",
        run: () => onOpenSettings("devices"),
      },
      {
        id: "cmd:settings-memory",
        group: "操作",
        title: "记忆设置",
        keywords: "memory 记忆",
        run: () => onOpenSettings("memory"),
      },
      {
        id: "cmd:settings-appearance",
        group: "操作",
        title: "通用设置",
        keywords: "general appearance theme light dark 通用 外观 主题 浅色 深色",
        run: () => onOpenSettings("general"),
      }
    );

    const q = query.trim().toLowerCase();
    if (!q) return list.slice(0, 18);
    return list
      .filter((item) =>
        `${item.group} ${item.title} ${item.subtitle ?? ""} ${item.keywords ?? ""}`
          .toLowerCase()
          .includes(q)
      )
      .slice(0, 18);
  }, [
    projects,
    sessions,
    aliases,
    query,
    hasTeamActivity,
    onSelectSession,
    onCreateSession,
    onSwitchAlias,
    onAddProject,
    onOpenProjectChooser,
    onOpenDrawer,
    onOpenSettings,
    onToggleSidebar,
  ]);

  const safeIdx = items.length === 0 ? 0 : Math.min(activeIdx, items.length - 1);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  useEffect(() => {
    if (!open || items.length === 0) return;
    const activeEl = listRef.current?.querySelector<HTMLElement>('[aria-selected="true"]');
    activeEl?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [open, safeIdx, items.length]);

  if (!open) return null;

  const execute = (item: PaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };

  return (
    <div
      className="modal-backdrop motion-backdrop"
      data-modal="command-palette"
      data-closing={closing ? "true" : "false"}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) finishClose();
      }}
    >
      <div
        ref={dialogRef}
        className="palette-dialog motion-dialog"
        role="dialog"
        aria-label="搜索"
        data-closing={closing ? "true" : "false"}
      >
        <div className="palette-input-row">
          <svg viewBox="0 0 16 16" aria-hidden="true">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" />
          </svg>
          <input
            ref={inputRef}
            autoFocus
            data-input="command-palette"
            aria-label="搜索对话、项目或操作"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            {...ime.handlers}
            onKeyDown={(e) => {
              if (ime.isComposing(e)) return;
              if (e.key === "Escape") {
                e.preventDefault();
                finishClose();
              } else if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIdx((i) => (items.length ? (i + 1) % items.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIdx((i) => (items.length ? (i - 1 + items.length) % items.length : 0));
              } else if (e.key === "Enter") {
                e.preventDefault();
                execute(items[safeIdx]);
              }
            }}
            placeholder="搜索对话、项目或操作"
          />
          {hasHostApproval && onJumpToHostBar && (
            <button
              type="button"
              className="ghost modal-host-jump-btn"
              data-action="jump-to-hostbar"
              onClick={onJumpToHostBar}
            >
              待批准 (F6)
            </button>
          )}
          <kbd>ESC</kbd>
        </div>

        <div ref={listRef} className="palette-list wv-scrollable" role="listbox" aria-label="搜索结果">
          {items.length === 0 ? (
            <div className="palette-empty">无匹配结果</div>
          ) : (
            items.map((item, idx) => (
              <button
                type="button"
                key={item.id}
                role="option"
                aria-selected={idx === safeIdx}
                className={`palette-item ${idx === safeIdx ? "active" : ""}`}
                data-palette-item={item.id}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => execute(item)}
              >
                <span className="palette-group">{item.group}</span>
                <span className="palette-main">
                  <strong>{item.title}</strong>
                  {item.subtitle && <span>{item.subtitle}</span>}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
