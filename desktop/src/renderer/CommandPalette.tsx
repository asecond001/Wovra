import { useEffect, useMemo, useRef, useState } from "react";
import type { V2ModelAlias, V2Project, V2Session } from "../shared/types";
import { useIme } from "./ime";
import type { DrawerTab } from "./RightDrawer";
import type { SettingsTab } from "./SettingsModal";

export interface PaletteItem {
  id: string;
  group: "对话" | "项目" | "模型别名" | "命令";
  title: string;
  subtitle: string;
  run: () => void;
}

export function CommandPalette({
  open,
  projects,
  sessions,
  aliases,
  reduceMotion,
  onClose,
  onSelectSession,
  onCreateSession,
  onAddProject,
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
  onClose: () => void;
  onSelectSession: (sessionId: string) => void;
  onCreateSession: (projectId: string) => void;
  onAddProject: () => void;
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
      // P1 #8: Never close palette while IME composition is active!
      if (ime.composing.current || e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        if (document.activeElement?.closest(".host-stack")) return;
        e.preventDefault();
        finishClose();
      } else if (e.key === "Tab" && dialogRef.current && dialogRef.current.contains(document.activeElement)) {
        // P1 #9 / P2 #8: Trap Tab only while focus is inside the dialog so HostBar stays navigable after F6.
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
        subtitle: `${p?.name ?? s.project_id} · ${s.harness}${s.model ? ` · ${s.model}` : ""}`,
        run: () => onSelectSession(s.session_id),
      });
    }

    for (const p of projects) {
      list.push({
        id: `proj:${p.project_id}`,
        group: "项目",
        title: `在 ${p.name} 中新建对话`,
        subtitle: p.repo_path,
        run: () => onCreateSession(p.project_id),
      });
    }

    for (const a of aliases) {
      list.push({
        id: `alias:${a.alias}`,
        group: "模型别名",
        title: `切换到 @${a.alias}`,
        subtitle: `${a.harness} · ${a.model_id}${a.effort ? ` (${a.effort})` : ""}`,
        run: () => onSwitchAlias(a),
      });
    }

    list.push(
      {
        id: "cmd:add-project",
        group: "命令",
        title: "打开本地项目目录",
        subtitle: "添加 Git 仓库到工作区",
        run: onAddProject,
      },
      {
        id: "cmd:drawer-diff",
        group: "命令",
        title: "打开变更 Diff 抽屉",
        subtitle: "CodeMirror 6 大 Diff 与扁平索引检索",
        run: () => onOpenDrawer("diff"),
      },
      {
        id: "cmd:drawer-workers",
        group: "命令",
        title: "打开 Worker 协同抽屉",
        subtitle: "任务图、隔离 Worker 与组合测试",
        run: () => onOpenDrawer("workers"),
      },
      {
        id: "cmd:drawer-terminal",
        group: "命令",
        title: "打开交互式终端 (xterm.js)",
        subtitle: "本地受控 PTY 与只读安全命令",
        run: () => onOpenDrawer("terminal"),
      },
      {
        id: "cmd:toggle-sidebar",
        group: "命令",
        title: "折叠 / 展开左侧栏",
        subtitle: "切换专注工作模式",
        run: onToggleSidebar,
      },
      {
        id: "cmd:settings-accounts",
        group: "命令",
        title: "打开订阅账号与模型别名",
        subtitle: "登录 Claude / Codex / Antigravity 与额度",
        run: () => onOpenSettings("accounts"),
      },
      {
        id: "cmd:settings-devices",
        group: "命令",
        title: "打开设备与配对中心",
        subtitle: "管理远程设备、QR 邀请与审批",
        run: () => onOpenSettings("devices"),
      },
      {
        id: "cmd:settings-fleet",
        group: "命令",
        title: "打开多机 Fleet 与备份",
        subtitle: "查看 Runner 节点、备份校验与演练",
        run: () => onOpenSettings("fleet"),
      },
      {
        id: "cmd:settings-memory",
        group: "命令",
        title: "打开记忆中心",
        subtitle: "审核记忆提案与管理项目记忆",
        run: () => onOpenSettings("memory"),
      },
      {
        id: "cmd:settings-appearance",
        group: "命令",
        title: "打开外观与动效设置",
        subtitle: "主题切换、布局预设与 Reduce Motion",
        run: () => onOpenSettings("appearance"),
      }
    );

    const q = query.trim().toLowerCase();
    if (!q) return list.slice(0, 18);
    return list
      .filter((item) => `${item.group} ${item.title} ${item.subtitle}`.toLowerCase().includes(q))
      .slice(0, 18);
  }, [
    projects,
    sessions,
    aliases,
    query,
    onSelectSession,
    onCreateSession,
    onSwitchAlias,
    onAddProject,
    onOpenDrawer,
    onOpenSettings,
    onToggleSidebar,
  ]);

  // P2 #17: Clamp active index when items shrink and scroll highlighted option into view.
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
        aria-label="全局快捷搜索"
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
            aria-label="搜索项目、对话、模型或命令"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            {...ime.handlers}
            onKeyDown={(e) => {
              // P1 #8: Unified IME guard before all palette navigation/execution keys.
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
            placeholder="搜索项目、对话、@模型别名 或 命令…"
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
            <div className="palette-empty">没有匹配的项目、对话或命令</div>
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
                  <span>{item.subtitle}</span>
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
