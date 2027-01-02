import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { V2Project, V2Session } from "../shared/types";
import { useIme } from "./ime";
import {
  filterStartupProjects,
  rankStartupProjects,
  type StartupProjectSummary,
} from "./startupProjectState";

export interface StartupProjectChooserProps {
  open: boolean;
  modalSessionId: number;
  canDismiss: boolean;
  projects: V2Project[];
  sessions: V2Session[];
  lastProjectId: string | null;
  reduceMotion: boolean;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
  onSelectProject: (projectId: string) => Promise<boolean>;
  onAddProject: () => Promise<boolean>;
  onOpenImport?: () => void;
  onClose: (sessionId: number) => void;
}

export function StartupProjectChooser({
  open,
  modalSessionId,
  canDismiss,
  projects,
  sessions,
  lastProjectId,
  reduceMotion,
  hasHostApproval = false,
  onJumpToHostBar,
  onSelectProject,
  onAddProject,
  onOpenImport,
  onClose,
}: StartupProjectChooserProps) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const [busy, setBusy] = useState(false);
  const [closing, setClosing] = useState(false);

  const dialogRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const emptyOpenBtnRef = useRef<HTMLButtonElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const closeTimerRef = useRef(0);
  const mountedRef = useRef(true);
  const actionLockRef = useRef(false);
  const closingRef = useRef(false);
  const ime = useIme();

  const ranked = useMemo(
    () => rankStartupProjects(projects, sessions, lastProjectId),
    [projects, sessions, lastProjectId]
  );

  const filtered = useMemo(
    () => filterStartupProjects(ranked, query),
    [ranked, query]
  );

  const safeIdx = filtered.length === 0 ? 0 : Math.min(activeIdx, filtered.length - 1);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      window.clearTimeout(closeTimerRef.current);
    };
  }, []);

  const finishClose = useCallback(() => {
    if (closingRef.current) return;
    closingRef.current = true;
    window.clearTimeout(closeTimerRef.current);
    if (reduceMotion) {
      onClose(modalSessionId);
      return;
    }
    setClosing(true);
    closeTimerRef.current = window.setTimeout(() => {
      if (!mountedRef.current) return;
      closingRef.current = false;
      setClosing(false);
      onClose(modalSessionId);
    }, 150);
  }, [modalSessionId, onClose, reduceMotion]);

  const handleSelect = useCallback(
    async (item: StartupProjectSummary | undefined) => {
      if (!item || actionLockRef.current || closingRef.current) return;
      actionLockRef.current = true;
      setBusy(true);
      let succeeded = false;
      try {
        succeeded = await onSelectProject(item.projectId);
        if (!mountedRef.current) return;
        if (succeeded) {
          finishClose();
        }
      } finally {
        if (!succeeded) {
          actionLockRef.current = false;
          if (mountedRef.current) setBusy(false);
        }
      }
    },
    [finishClose, onSelectProject]
  );

  const handleOpenProject = useCallback(async () => {
    if (actionLockRef.current || closingRef.current) return;
    actionLockRef.current = true;
    setBusy(true);
    let added = false;
    try {
      added = await onAddProject();
      if (!mountedRef.current) return;
      if (added) {
        finishClose();
      }
    } finally {
      if (!added) {
        actionLockRef.current = false;
        if (mountedRef.current) setBusy(false);
      }
    }
  }, [finishClose, onAddProject]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  useEffect(() => {
    if (!open) {
      window.clearTimeout(closeTimerRef.current);
      setQuery("");
      setActiveIdx(0);
      setBusy(false);
      setClosing(false);
      actionLockRef.current = false;
      closingRef.current = false;
    }
  }, [open]);

  const isEmptyWorkspace = ranked.length === 0;

  useEffect(() => {
    if (!open) return;
    const raf = requestAnimationFrame(() => {
      if (inputRef.current) {
        inputRef.current.focus();
      } else if (emptyOpenBtnRef.current) {
        emptyOpenBtnRef.current.focus();
      } else {
        dialogRef.current?.focus();
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [open, isEmptyWorkspace]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (ime.composing.current || e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        if (document.activeElement?.closest(".host-stack")) return;
        if (actionLockRef.current || closingRef.current) return;
        if (canDismiss) {
          e.preventDefault();
          finishClose();
        } else if (query.length > 0) {
          e.preventDefault();
          setQuery("");
        }
        return;
      }
      if (e.key === "Tab" && dialogRef.current && dialogRef.current.contains(document.activeElement)) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])'
        );
        if (focusables.length > 0) {
          const first = focusables[0]!;
          const last = focusables[focusables.length - 1]!;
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
    return () => window.removeEventListener("keydown", onKey);
  }, [open, canDismiss, finishClose, ime.composing, query]);

  useEffect(() => {
    if (!open || filtered.length === 0) return;
    const activeEl = listRef.current?.querySelector<HTMLElement>('[aria-selected="true"]');
    activeEl?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [open, safeIdx, filtered.length]);

  if (!open) return null;

  return (
    <div
      className={
        canDismiss
          ? "modal-backdrop motion-backdrop"
          : "project-chooser-overlay motion-landing"
      }
      data-modal="project-chooser"
      data-can-dismiss={canDismiss ? "true" : "false"}
      data-closing={closing ? "true" : "false"}
      onMouseDown={(e) => {
        if (canDismiss && e.target === e.currentTarget && !busy) {
          finishClose();
        }
      }}
    >
      <div
        ref={dialogRef}
        className={
          canDismiss
            ? "project-chooser-card motion-dialog"
            : "project-chooser-card motion-landing-card"
        }
        role="dialog"
        aria-modal="true"
        aria-labelledby="project-chooser-title"
        data-closing={closing ? "true" : "false"}
        tabIndex={-1}
        onKeyDown={(e) => {
          if (ime.isComposing(e)) return;
          if (filtered.length > 0 && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            setActiveIdx((i) =>
              e.key === "ArrowDown"
                ? (i + 1) % filtered.length
                : (i - 1 + filtered.length) % filtered.length
            );
          } else if (
            e.key === "Enter" &&
            filtered.length > 0 &&
            (document.activeElement === inputRef.current ||
              document.activeElement === dialogRef.current)
          ) {
            e.preventDefault();
            void handleSelect(filtered[safeIdx]);
          }
        }}
      >
        <header className="project-chooser-head">
          <div className="project-chooser-title-wrap">
            {!canDismiss && (
              <svg className="brand-mark" viewBox="0 0 22 22" aria-hidden="true">
                <rect width="22" height="22" rx="6.5" />
                <path d="M5.5 7.5 8.25 14.5 11 8.75l2.75 5.75 2.75-7" />
              </svg>
            )}
            <h1 id="project-chooser-title" className="project-chooser-title">
              选择项目
            </h1>
          </div>

          <div className="project-chooser-head-actions">
            {hasHostApproval && onJumpToHostBar && (
              <button
                type="button"
                className="ghost modal-host-jump-btn"
                data-action="jump-to-hostbar"
                onClick={onJumpToHostBar}
              >
                待批准
              </button>
            )}
            {canDismiss && (
              <button
                type="button"
                className="icon-button"
                data-action="close-project-chooser"
                aria-label="关闭"
                title="关闭 (ESC)"
                disabled={busy}
                onClick={finishClose}
              >
                <svg viewBox="0 0 16 16" aria-hidden="true">
                  <path d="m4.5 4.5 7 7m0-7-7 7" />
                </svg>
              </button>
            )}
          </div>
        </header>

        {!isEmptyWorkspace && (
          <div className="project-chooser-search">
            <svg viewBox="0 0 16 16" aria-hidden="true">
              <circle cx="7" cy="7" r="4.5" />
              <path d="m10.5 10.5 3 3" />
            </svg>
            <input
              ref={inputRef}
              autoFocus
              type="text"
              data-input="project-chooser-search"
              aria-label="搜索项目"
              placeholder="搜索项目"
              value={query}
              disabled={busy}
              onChange={(e) => setQuery(e.target.value)}
              {...ime.handlers}
            />
            {query.length > 0 && (
              <button
                type="button"
                className="icon-button project-chooser-clear"
                data-action="project-chooser-clear-search"
                aria-label="清除搜索"
                title="清除搜索"
                onClick={() => {
                  setQuery("");
                  inputRef.current?.focus();
                }}
              >
                <svg viewBox="0 0 16 16" aria-hidden="true">
                  <path d="m4.5 4.5 7 7m0-7-7 7" />
                </svg>
              </button>
            )}
          </div>
        )}

        <div className="project-chooser-body">
          {isEmptyWorkspace ? (
            <div className="project-chooser-empty" data-project-chooser-empty="true">
              <svg className="project-chooser-empty-icon" viewBox="0 0 16 16" aria-hidden="true">
                <path d="M2.25 4.5A1.5 1.5 0 0 1 3.75 3h2.6l1.4 1.5h4.5a1.5 1.5 0 0 1 1.5 1.5v5.5a1.5 1.5 0 0 1-1.5 1.5h-8.5a1.5 1.5 0 0 1-1.5-1.5v-7Z" />
              </svg>
              <p className="project-chooser-empty-title">暂无项目</p>
              <button
                ref={emptyOpenBtnRef}
                type="button"
                className="primary"
                data-action="project-chooser-open-project"
                disabled={busy}
                onClick={() => void handleOpenProject()}
              >
                打开项目
              </button>
            </div>
          ) : filtered.length === 0 ? (
            <div className="project-chooser-empty" data-project-chooser-no-match="true">
              <p className="project-chooser-empty-title">无匹配项目</p>
            </div>
          ) : (
            <div
              ref={listRef}
              className="project-chooser-list wv-scrollable"
              role="listbox"
              aria-label="项目列表"
              data-project-chooser-list="true"
            >
              {filtered.map((item, idx) => {
                const selected = idx === safeIdx;
                return (
                  <button
                    key={item.projectId}
                    type="button"
                    role="option"
                    aria-selected={selected}
                    className={`project-chooser-item ${selected ? "active" : ""}`}
                    data-startup-project={item.projectId}
                    data-last-used={item.isLastUsed ? "true" : undefined}
                    disabled={busy}
                    onMouseEnter={() => setActiveIdx(idx)}
                    onFocus={() => setActiveIdx(idx)}
                    onClick={() => void handleSelect(item)}
                  >
                    <svg className="project-chooser-folder-icon" viewBox="0 0 16 16" aria-hidden="true">
                      <path d="M2.25 4.5A1.5 1.5 0 0 1 3.75 3h2.6l1.4 1.5h4.5a1.5 1.5 0 0 1 1.5 1.5v5.5a1.5 1.5 0 0 1-1.5 1.5h-8.5a1.5 1.5 0 0 1-1.5-1.5v-7Z" />
                    </svg>

                    <span className="project-chooser-item-main">
                      <span className="project-chooser-item-top">
                        <strong className="project-chooser-name" title={item.name}>
                          {item.name}
                        </strong>
                        {item.isHighSensitivity && (
                          <span
                            className="project-chooser-lock"
                            aria-label="高敏感"
                            title="高敏感"
                          >
                            <svg viewBox="0 0 16 16" aria-hidden="true">
                              <rect x="3.5" y="7" width="9" height="6.5" rx="1.5" />
                              <path d="M5.5 7V5.25a2.5 2.5 0 0 1 5 0V7" />
                            </svg>
                          </span>
                        )}
                        {item.isLastUsed && (
                          <span className="project-chooser-tag" data-project-chooser-last="true">
                            上次
                          </span>
                        )}
                      </span>
                      <span className="project-chooser-path" title={item.repoPath}>
                        {item.displayPath}
                      </span>
                    </span>

                    <span className="project-chooser-item-meta">
                      {item.defaultBranch && (
                        <span className="project-chooser-branch" title={item.defaultBranch}>
                          <svg viewBox="0 0 16 16" aria-hidden="true">
                            <circle cx="5" cy="4" r="1.5" />
                            <circle cx="5" cy="12" r="1.5" />
                            <circle cx="11" cy="6" r="1.5" />
                            <path d="M5 5.5v5M5 10c0-2 6-1.5 6-2.5" />
                          </svg>
                          <span>{item.defaultBranch}</span>
                        </span>
                      )}
                      <span className="project-chooser-count">{item.sessionCount} 个对话</span>
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {(!isEmptyWorkspace || onOpenImport) && (
          <footer className="project-chooser-foot">
            <div className="project-chooser-foot-left">
              {onOpenImport && (
                <button
                  type="button"
                  className="ghost"
                  data-action="project-chooser-open-import"
                  disabled={busy}
                  onClick={onOpenImport}
                >
                  导入历史对话
                </button>
              )}
            </div>
            <div className="project-chooser-foot-right">
              {!isEmptyWorkspace && (
                <button
                  type="button"
                  className="primary"
                  data-action="project-chooser-open-project"
                  disabled={busy}
                  onClick={() => void handleOpenProject()}
                >
                  打开项目
                </button>
              )}
            </div>
          </footer>
        )}
      </div>
    </div>
  );
}
