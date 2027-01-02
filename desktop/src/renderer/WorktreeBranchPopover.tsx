import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { V2GitBranch, V2GitWorktree, V2Session } from "../shared/types";
import { Icon } from "./conversationParts";
import { errorText } from "./errors";
import {
  buildWorktreeRemoveConfirm,
  describeGitError,
  filterBranches,
  shortWorktreeLabel,
  validateBranchNameInput,
  type WorktreeRemoveConfirm,
} from "./gitGithubState";
import { useIme } from "./ime";

export function WorktreeBranchPopover({
  projectId,
  sessionMeta,
  branchName,
  disabled = false,
  gitEventSeq = 0,
  onWorkspaceChanged,
}: {
  projectId: string | null;
  sessionMeta?: V2Session | null;
  branchName: string | null;
  disabled?: boolean;
  gitEventSeq?: number;
  onWorkspaceChanged?: () => Promise<void> | void;
  onStatus?: (text: string, level: "error" | "notice") => void;
}) {
  const anchorRef = useRef<HTMLButtonElement | null>(null);
  const popRef = useRef<HTMLDivElement | null>(null);
  const loadSeqRef = useRef(0);
  const scopeKeyRef = useRef("");
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [worktrees, setWorktrees] = useState<V2GitWorktree[]>([]);
  const [branches, setBranches] = useState<V2GitBranch[]>([]);
  const [branchFilter, setBranchFilter] = useState("");
  const [creatingWt, setCreatingWt] = useState(false);
  const [newWtBranch, setNewWtBranch] = useState("");
  const [newWtBase, setNewWtBase] = useState("");
  const [removeConfirm, setRemoveConfirm] = useState<WorktreeRemoveConfirm | null>(null);
  const [removeDeleteBranch, setRemoveDeleteBranch] = useState(false);

  const filterIme = useIme();
  const createIme = useIme();

  const hasWorktree = Boolean(sessionMeta?.worktree_path);
  const sessionId = sessionMeta?.session_id;
  const scopeKey = `${projectId ?? ""}:${sessionId ?? ""}`;

  // Invalidate in-flight requests and reset state when switching project/session.
  useEffect(() => {
    scopeKeyRef.current = scopeKey;
    loadSeqRef.current += 1;
    setWorktrees([]);
    setBranches([]);
    setError(null);
    setRemoveConfirm(null);
    setCreatingWt(false);
    setLoading(false);
  }, [scopeKey]);

  const loadData = useCallback(async () => {
    if (!projectId) return;
    const seq = ++loadSeqRef.current;
    const reqScope = scopeKey;
    setLoading(true);
    setError(null);
    try {
      const [wtRes, brRes] = await Promise.all([
        window.wovra.v2GitWorktreeList(projectId),
        window.wovra.v2GitBranches(projectId, sessionId),
      ]);
      if (loadSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setWorktrees(wtRes.worktrees);
      setBranches(brRes.branches);
    } catch (err) {
      if (loadSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setError(errorText(err));
    } finally {
      if (loadSeqRef.current === seq && scopeKeyRef.current === reqScope) {
        setLoading(false);
      }
    }
  }, [projectId, sessionId, scopeKey]);

  useEffect(() => {
    if (!open) {
      loadSeqRef.current += 1;
      setLoading(false);
      return;
    }
    void loadData();
  }, [open, loadData, gitEventSeq]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (busy) return;
      const target = e.target as Node;
      if (!popRef.current?.contains(target) && !anchorRef.current?.contains(target)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (
        filterIme.composing.current ||
        createIme.composing.current ||
        e.isComposing ||
        e.keyCode === 229 ||
        busy
      ) {
        return;
      }
      if (e.key === "Escape") {
        setOpen(false);
        anchorRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, busy, filterIme, createIme]);

  const localBranches = useMemo(() => branches.filter((b) => !b.is_remote), [branches]);
  const visibleBranches = useMemo(
    () => filterBranches(branches, branchFilter).slice(0, 40),
    [branches, branchFilter]
  );

  const trimmedQuery = branchFilter.trim();
  const exactBranchExists = useMemo(
    () => branches.some((b) => b.name === trimmedQuery),
    [branches, trimmedQuery]
  );
  const canCreateQueryBranch =
    trimmedQuery.length > 0 &&
    !exactBranchExists &&
    validateBranchNameInput(trimmedQuery) === null;

  const activeWtPath = sessionMeta?.worktree_path ?? null;

  const handleBindWorktree = async (wt: V2GitWorktree) => {
    if (!sessionId || busy || wt.is_team) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitWorktreeBindSession(sessionId, wt.is_main ? null : wt.path);
      await onWorkspaceChanged?.();
      setOpen(false);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCreateWorktree = async () => {
    if (!projectId || busy) return;
    const branchErr = validateBranchNameInput(newWtBranch.trim());
    if (branchErr) {
      setError(branchErr);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitWorktreeCreate({
        project_id: projectId,
        branch_name: newWtBranch.trim(),
        ...(newWtBase ? { base_ref: newWtBase } : {}),
        create_branch: true,
        ...(sessionId ? { session_id: sessionId } : {}),
      });
      setNewWtBranch("");
      setNewWtBase("");
      setCreatingWt(false);
      await onWorkspaceChanged?.();
      setOpen(false);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmRemove = async () => {
    if (!projectId || !removeConfirm || busy) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitWorktreeRemove({
        project_id: projectId,
        worktree_path: removeConfirm.worktree.path,
        force: removeConfirm.requiresForce,
        delete_branch: removeDeleteBranch,
      });
      setRemoveConfirm(null);
      setRemoveDeleteBranch(false);
      await loadData();
      await onWorkspaceChanged?.();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCheckout = async (branch: string, create = false) => {
    if (!projectId || busy) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitCheckout({
        project_id: projectId,
        ...(sessionId ? { session_id: sessionId } : {}),
        branch,
        create,
      });
      setBranchFilter("");
      await onWorkspaceChanged?.();
      setOpen(false);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  if (!branchName) return null;

  if (disabled || !projectId) {
    return (
      <span className="cv-tag" data-composer-branch="true">
        <Icon name="branch" />
        <span className="cv-ellipsis">{branchName}</span>
        {hasWorktree && <span className="cv-wt-pill">工作树</span>}
      </span>
    );
  }

  const parsedError = error ? describeGitError(error) : null;

  return (
    <div className="cv-menu-anchor">
      <button
        ref={anchorRef}
        type="button"
        className="cv-branch-btn"
        data-composer-branch="true"
        data-action="open-worktree-popover"
        aria-haspopup="dialog"
        aria-expanded={open}
        title={hasWorktree ? `工作树：${sessionMeta?.worktree_path}` : branchName}
        onClick={() => {
          setOpen((v) => !v);
          setRemoveConfirm(null);
          setError(null);
        }}
      >
        <Icon name="branch" />
        <span className="cv-ellipsis">{branchName}</span>
        {hasWorktree && <span className="cv-wt-pill">工作树</span>}
        <Icon name="chevronDown" />
      </button>

      {open && (
        <div
          ref={popRef}
          role="dialog"
          aria-label="分支与工作树"
          className="wt-popover motion-popover"
          data-worktree-popover="true"
        >
          <div className="wt-popover-body wv-scrollable">
            {parsedError && (
              <div className="wt-pop-error" role="alert">
                <div className="wt-pop-error-head">
                  <span>{parsedError.summary}</span>
                  <button
                    type="button"
                    className="cv-btn"
                    disabled={loading || busy}
                    onClick={() => void loadData()}
                  >
                    重试
                  </button>
                </div>
                {parsedError.detail !== parsedError.summary && (
                  <details>
                    <summary>详情</summary>
                    <pre>{parsedError.detail}</pre>
                  </details>
                )}
              </div>
            )}

            {removeConfirm && (
              <div className="wt-pop-confirm" role="alert" data-worktree-remove-confirm="true">
                <strong>确认删除工作树</strong>
                <ul className="wt-pop-confirm-lines">
                  {removeConfirm.lines.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
                {removeConfirm.worktree.branch && (
                  <label className="git-check-row">
                    <input
                      type="checkbox"
                      checked={removeDeleteBranch}
                      onChange={(e) => {
                        setRemoveDeleteBranch(e.target.checked);
                        setRemoveConfirm(
                          buildWorktreeRemoveConfirm(removeConfirm.worktree, e.target.checked)
                        );
                      }}
                    />
                    <span>同时删除本地分支 {removeConfirm.worktree.branch}</span>
                  </label>
                )}
                <div className="wt-pop-actions">
                  <button
                    type="button"
                    className="cv-btn"
                    disabled={busy}
                    onClick={() => {
                      setRemoveConfirm(null);
                      setRemoveDeleteBranch(false);
                    }}
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="cv-btn cv-danger"
                    data-action="confirm-remove-worktree"
                    disabled={busy}
                    onClick={() => void handleConfirmRemove()}
                  >
                    {removeConfirm.requiresForce ? "强制删除" : "删除"}
                  </button>
                </div>
              </div>
            )}

            <div className="wt-pop-sec-head">
              <span>工作树</span>
              <button
                type="button"
                className="cv-quiet"
                data-action="toggle-create-worktree"
                disabled={busy}
                onClick={() => {
                  setCreatingWt((v) => !v);
                  setError(null);
                }}
              >
                {creatingWt ? "收起" : "新建工作树"}
              </button>
            </div>

            {creatingWt && (
              <div className="wt-pop-form" data-create-worktree-form="true">
                <input
                  type="text"
                  className="wt-pop-input"
                  data-input="new-worktree-branch"
                  placeholder="新分支名"
                  value={newWtBranch}
                  onChange={(e) => setNewWtBranch(e.target.value)}
                  {...createIme.handlers}
                  onKeyDown={(e) => {
                    if (createIme.isComposing(e)) return;
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleCreateWorktree();
                    }
                  }}
                />
                <select
                  className="wt-pop-input"
                  aria-label="基础分支"
                  value={newWtBase}
                  onChange={(e) => setNewWtBase(e.target.value)}
                >
                  <option value="">基于当前分支</option>
                  {localBranches.map((b) => (
                    <option key={b.name} value={b.name}>
                      {b.name}
                    </option>
                  ))}
                </select>
                <div className="wt-pop-actions">
                  <button
                    type="button"
                    className="cv-btn"
                    disabled={busy}
                    onClick={() => setCreatingWt(false)}
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="cv-btn"
                    data-action="submit-create-worktree"
                    disabled={busy || !newWtBranch.trim()}
                    onClick={() => void handleCreateWorktree()}
                  >
                    创建并切换
                  </button>
                </div>
              </div>
            )}

            {loading && worktrees.length === 0 && (
              <div className="cv-muted">加载中</div>
            )}

            {worktrees.map((wt) => {
              const isSelected = wt.is_main ? !activeWtPath : activeWtPath === wt.path;
              return (
                <div key={wt.path} className="wt-pop-row" data-worktree-path={wt.path}>
                  <button
                    type="button"
                    className="cv-menu-item"
                    aria-selected={isSelected}
                    disabled={busy || !sessionId || wt.is_team}
                    title={wt.path}
                    onClick={() => void handleBindWorktree(wt)}
                  >
                    <span className="cv-ellipsis">{shortWorktreeLabel(wt)}</span>
                    {wt.is_team && <span className="cv-menu-detail">协同</span>}
                    {!wt.is_team && wt.dirty_unknown && (
                      <span className="cv-menu-detail">状态未知</span>
                    )}
                    {!wt.is_team && !wt.dirty_unknown && wt.dirty_count > 0 && (
                      <span className="cv-menu-detail">{wt.dirty_count} 变更</span>
                    )}
                    {isSelected && <Icon name="check" />}
                  </button>
                  {!wt.is_main && !wt.is_team && !wt.locked && (
                    <button
                      type="button"
                      className="cv-icon-btn"
                      aria-label={`删除 ${shortWorktreeLabel(wt)}`}
                      title="删除工作树"
                      disabled={busy}
                      onClick={() => {
                        setRemoveDeleteBranch(false);
                        setRemoveConfirm(buildWorktreeRemoveConfirm(wt, false));
                      }}
                    >
                      <Icon name="close" />
                    </button>
                  )}
                </div>
              );
            })}

            <div className="cv-menu-section">
              <div className="wt-pop-sec-head">
                <span>分支</span>
              </div>
              <input
                type="text"
                className="wt-pop-input"
                data-input="branch-filter"
                aria-label="筛选或新建分支"
                placeholder="筛选或输入新分支名"
                value={branchFilter}
                onChange={(e) => setBranchFilter(e.target.value)}
                {...filterIme.handlers}
              />

              {canCreateQueryBranch && (
                <button
                  type="button"
                  className="cv-menu-item"
                  data-action="create-and-checkout-branch"
                  disabled={busy}
                  onClick={() => void handleCheckout(trimmedQuery, true)}
                >
                  <Icon name="plus" />
                  <span className="cv-ellipsis">新建并切换 {trimmedQuery}</span>
                </button>
              )}

              {visibleBranches.map((b) => (
                <button
                  key={`${b.is_remote ? "r:" : "l:"}${b.name}`}
                  type="button"
                  className="cv-menu-item"
                  aria-selected={b.is_current}
                  disabled={busy || b.is_current}
                  onClick={() => void handleCheckout(b.name, false)}
                >
                  <span className="cv-ellipsis">{b.name}</span>
                  {b.is_remote && <span className="cv-menu-detail">远程</span>}
                  {b.is_current && <Icon name="check" />}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
