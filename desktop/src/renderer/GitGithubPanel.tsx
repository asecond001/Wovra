import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  V2GitBranch,
  V2GitSnapshot,
  V2GitWorktree,
  V2GithubCheckRun,
  V2GithubChecksSummary,
  V2GithubIssueSummary,
  V2GithubMergeMethod,
  V2GithubPrSummary,
  V2GithubStatus,
  V2Project,
  V2Session,
} from "../shared/types";
import { errorText } from "./errors";
import {
  buildGitPushConfirm,
  buildPrCreatePushConfirm,
  buildPrMergeConfirm,
  buildWorktreeRemoveConfirm,
  checkRunStatusTone,
  checksSummaryView,
  describeGitError,
  findCurrentBranchInfo,
  formatAheadBehind,
  formatIssueReference,
  mergeMethodLabel,
  prStateLabel,
  reviewDecisionLabel,
  shortWorktreeLabel,
  validateBranchNameInput,
  type GitPushConfirm,
  type PrCreatePushConfirm,
  type PrMergeConfirm,
  type WorktreeRemoveConfirm,
} from "./gitGithubState";
import { useIme } from "./ime";

export function GitGithubPanel({
  project,
  session,
  git,
  gitEventSeq = 0,
  onWorkspaceChanged,
  onCreateSessionInWorktree,
  onInsertReference,
}: {
  project: V2Project | null;
  session: V2Session | null;
  git: V2GitSnapshot | null;
  gitEventSeq?: number;
  onWorkspaceChanged: () => Promise<void> | void;
  onCreateSessionInWorktree: (
    projectId: string,
    worktreePath: string,
    branchName: string | null
  ) => Promise<void>;
  onInsertReference: (text: string) => void;
  onStatus?: (text: string, level: "error" | "notice") => void;
}) {
  const projectId = project?.project_id ?? null;
  const sessionId = session?.session_id;
  const scopeKey = `${projectId ?? ""}:${sessionId ?? ""}`;

  // Monotonic request sequence refs scoped to `(projectId, sessionId)` to discard stale responses.
  const scopeKeyRef = useRef(scopeKey);
  const gitReqSeqRef = useRef(0);
  const ghReqSeqRef = useRef(0);
  const checksReqSeqRef = useRef(0);

  const [worktrees, setWorktrees] = useState<V2GitWorktree[]>([]);
  const [branches, setBranches] = useState<V2GitBranch[]>([]);
  const [currentBranch, setCurrentBranch] = useState<string | null>(null);
  const [ghStatus, setGhStatus] = useState<V2GithubStatus | null>(null);
  const [prs, setPrs] = useState<V2GithubPrSummary[]>([]);
  const [issues, setIssues] = useState<V2GithubIssueSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [ghLoading, setGhLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Commit & sync state
  const [commitMsg, setCommitMsg] = useState("");
  const [stageAll, setStageAll] = useState(true);
  const [pushConfirm, setPushConfirm] = useState<GitPushConfirm | null>(null);

  // Worktree create & remove state
  const [showNewWt, setShowNewWt] = useState(false);
  const [newWtBranch, setNewWtBranch] = useState("");
  const [newWtBase, setNewWtBase] = useState("");
  const [wtRemoveConfirm, setWtRemoveConfirm] = useState<WorktreeRemoveConfirm | null>(null);
  const [wtDeleteBranch, setWtDeleteBranch] = useState(false);

  // GitHub UI state
  const [ghTab, setGhTab] = useState<"prs" | "issues">("prs");
  const [showCreatePr, setShowCreatePr] = useState(false);
  const [prTitle, setPrTitle] = useState("");
  const [prBody, setPrBody] = useState("");
  const [prBase, setPrBase] = useState("");
  const [prDraft, setPrDraft] = useState(false);
  const [prPushFirst, setPrPushFirst] = useState(true);
  const [prCreatePushConfirm, setPrCreatePushConfirm] = useState<PrCreatePushConfirm | null>(null);

  const [mergeConfirm, setMergeConfirm] = useState<PrMergeConfirm | null>(null);
  const [mergeMethod, setMergeMethod] = useState<V2GithubMergeMethod>("squash");
  const [mergeDeleteBranch, setMergeDeleteBranch] = useState(false);

  const [checksOpenForPr, setChecksOpenForPr] = useState<number | null>(null);
  const [checksData, setChecksData] = useState<{
    summary: V2GithubChecksSummary;
    checks: V2GithubCheckRun[];
  } | null>(null);
  const [checksLoading, setChecksLoading] = useState(false);

  const commitIme = useIme();
  const wtIme = useIme();
  const prTitleIme = useIme();
  const prBodyIme = useIme();

  // Immediately clear stale data & invalidate in-flight requests on scope change.
  useEffect(() => {
    scopeKeyRef.current = scopeKey;
    gitReqSeqRef.current += 1;
    ghReqSeqRef.current += 1;
    checksReqSeqRef.current += 1;
    setWorktrees([]);
    setBranches([]);
    setCurrentBranch(null);
    setGhStatus(null);
    setPrs([]);
    setIssues([]);
    setError(null);
    setPushConfirm(null);
    setWtRemoveConfirm(null);
    setMergeConfirm(null);
    setPrCreatePushConfirm(null);
    setChecksOpenForPr(null);
    setChecksData(null);
    setLoading(false);
    setGhLoading(false);
    setChecksLoading(false);
  }, [scopeKey]);

  const loadGitData = useCallback(async () => {
    if (!projectId) return;
    const seq = ++gitReqSeqRef.current;
    const reqScope = scopeKey;
    setLoading(true);
    setError(null);
    try {
      const [wtRes, brRes] = await Promise.all([
        window.wovra.v2GitWorktreeList(projectId),
        window.wovra.v2GitBranches(projectId, sessionId),
      ]);
      if (gitReqSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setWorktrees(wtRes.worktrees);
      setBranches(brRes.branches);
      setCurrentBranch(brRes.current);
    } catch (err) {
      if (gitReqSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setError(errorText(err));
    } finally {
      if (gitReqSeqRef.current === seq && scopeKeyRef.current === reqScope) {
        setLoading(false);
      }
    }
  }, [projectId, sessionId, scopeKey]);

  const loadGithubData = useCallback(async () => {
    if (!projectId) return;
    const seq = ++ghReqSeqRef.current;
    const reqScope = scopeKey;
    setGhLoading(true);
    try {
      const st = await window.wovra.v2GithubStatus(projectId, sessionId);
      if (ghReqSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setGhStatus(st);
      if (st.gh_installed && st.gh_authenticated && st.repo_slug) {
        const [prRes, issueRes] = await Promise.all([
          window.wovra
            .v2GithubPrList({ project_id: projectId, state: "open", limit: 30 })
            .catch(() => ({ project_id: projectId, repo_slug: st.repo_slug, prs: [] })),
          window.wovra
            .v2GithubIssueList({ project_id: projectId, state: "open", limit: 30 })
            .catch(() => ({ project_id: projectId, repo_slug: st.repo_slug, issues: [] })),
        ]);
        if (ghReqSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
        setPrs(prRes.prs);
        setIssues(issueRes.issues);
      } else {
        setPrs([]);
        setIssues([]);
      }
    } catch {
      if (ghReqSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setGhStatus(null);
      setPrs([]);
      setIssues([]);
    } finally {
      if (ghReqSeqRef.current === seq && scopeKeyRef.current === reqScope) {
        setGhLoading(false);
      }
    }
  }, [projectId, sessionId, scopeKey]);

  useEffect(() => {
    void loadGitData();
    void loadGithubData();
  }, [loadGitData, loadGithubData, gitEventSeq]);

  const activeBranchName = currentBranch ?? git?.branch ?? session?.branch_name ?? null;
  const activeBranchInfo = useMemo(
    () => findCurrentBranchInfo(branches, activeBranchName),
    [branches, activeBranchName]
  );
  const localBranches = useMemo(() => branches.filter((b) => !b.is_remote), [branches]);
  const aheadBehind = activeBranchInfo
    ? formatAheadBehind(activeBranchInfo.ahead, activeBranchInfo.behind)
    : null;
  const changedCount =
    (git?.total_changed_count ?? git?.changed_files.length ?? 0) +
    (git?.total_untracked_count ?? git?.untracked_files?.length ?? 0);

  // Enforce AGENTS.md: at most ONE primary button visible per view at any time.
  const anyConfirmOpen = Boolean(
    pushConfirm || wtRemoveConfirm || mergeConfirm || prCreatePushConfirm
  );
  const primarySlot: "confirm" | "new_wt" | "create_pr" | "commit" = anyConfirmOpen
    ? "confirm"
    : showCreatePr
      ? "create_pr"
      : showNewWt
        ? "new_wt"
        : "commit";

  const openExternal = async (url: string) => {
    try {
      await window.wovra.v2OpenExternalUrl(url);
    } catch (err) {
      setError(errorText(err));
    }
  };

  const handleCommit = async () => {
    if (!projectId || busy) return;
    const msg = commitMsg.trim();
    if (!msg) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitCommit({
        project_id: projectId,
        ...(sessionId ? { session_id: sessionId } : {}),
        message: msg,
        stage_all: stageAll,
      });
      setCommitMsg("");
      await loadGitData();
      await onWorkspaceChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const requestPush = () => {
    if (!project || !activeBranchName) return;
    setWtRemoveConfirm(null);
    setMergeConfirm(null);
    setPrCreatePushConfirm(null);
    setPushConfirm(
      buildGitPushConfirm({
        projectName: ghStatus?.repo_slug ?? project.name,
        branch: activeBranchName,
        ahead: activeBranchInfo?.ahead ?? 0,
        hasUpstream: Boolean(activeBranchInfo?.upstream),
      })
    );
  };

  const confirmPush = async () => {
    if (!projectId || !pushConfirm || busy) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitPush({
        project_id: projectId,
        ...(sessionId ? { session_id: sessionId } : {}),
        remote: pushConfirm.remote,
        set_upstream: pushConfirm.setUpstream,
      });
      setPushConfirm(null);
      await loadGitData();
      await loadGithubData();
      await onWorkspaceChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePull = async () => {
    if (!projectId || busy) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitPull(projectId, sessionId);
      await loadGitData();
      await onWorkspaceChanged();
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
      setShowNewWt(false);
      await loadGitData();
      await onWorkspaceChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleBindWorktree = async (wt: V2GitWorktree) => {
    if (!sessionId || busy || wt.is_team) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitWorktreeBindSession(sessionId, wt.is_main ? null : wt.path);
      await loadGitData();
      await onWorkspaceChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const confirmRemoveWorktree = async () => {
    if (!projectId || !wtRemoveConfirm || busy) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GitWorktreeRemove({
        project_id: projectId,
        worktree_path: wtRemoveConfirm.worktree.path,
        force: wtRemoveConfirm.requiresForce,
        delete_branch: wtDeleteBranch,
      });
      setWtRemoveConfirm(null);
      setWtDeleteBranch(false);
      await loadGitData();
      await onWorkspaceChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const executeCreatePr = async () => {
    if (!projectId || busy || !prTitle.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GithubPrCreate({
        project_id: projectId,
        ...(sessionId ? { session_id: sessionId } : {}),
        title: prTitle.trim(),
        body: prBody,
        ...(prBase ? { base: prBase } : {}),
        draft: prDraft,
        push_first: prPushFirst,
      });
      setPrTitle("");
      setPrBody("");
      setPrDraft(false);
      setPrCreatePushConfirm(null);
      setShowCreatePr(false);
      await loadGithubData();
      await loadGitData();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const requestCreatePr = () => {
    if (!prTitle.trim() || busy) return;
    if (prPushFirst) {
      setPushConfirm(null);
      setWtRemoveConfirm(null);
      setMergeConfirm(null);
      setPrCreatePushConfirm(
        buildPrCreatePushConfirm({
          repoSlug: ghStatus?.repo_slug ?? project?.name ?? "当前仓库",
          branch: activeBranchName ?? "当前分支",
          base: prBase || project?.default_branch || "默认分支",
          title: prTitle,
          draft: prDraft,
        })
      );
      return;
    }
    void executeCreatePr();
  };

  const openMergeConfirm = (pr: V2GithubPrSummary) => {
    setPushConfirm(null);
    setWtRemoveConfirm(null);
    setPrCreatePushConfirm(null);
    setMergeMethod("squash");
    setMergeDeleteBranch(false);
    setMergeConfirm(
      buildPrMergeConfirm({
        pr,
        repoSlug: ghStatus?.repo_slug ?? null,
        method: "squash",
        deleteBranch: false,
      })
    );
  };

  const confirmMergePr = async () => {
    if (!projectId || !mergeConfirm || busy) return;
    if (!mergeConfirm.pr.head_sha) {
      setError("ERR_PR_HEAD_SHA_REQUIRED: 缺少待合并提交哈希，请刷新后重试");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await window.wovra.v2GithubPrMerge({
        project_id: projectId,
        number: mergeConfirm.pr.number,
        method: mergeMethod,
        delete_branch: mergeDeleteBranch,
        head_sha: mergeConfirm.pr.head_sha,
      });
      setMergeConfirm(null);
      await loadGithubData();
      await loadGitData();
      await onWorkspaceChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCheckoutPrWorktree = async (pr: V2GithubPrSummary) => {
    if (!projectId || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await window.wovra.v2GithubPrCheckout({
        project_id: projectId,
        number: pr.number,
        as_worktree: true,
        ...(sessionId ? { session_id: sessionId } : {}),
      });
      await loadGitData();
      await loadGithubData();
      await onWorkspaceChanged();
      if (!sessionId && res.worktree_path) {
        await onCreateSessionInWorktree(projectId, res.worktree_path, res.branch);
      }
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const toggleChecks = async (prNumber: number) => {
    if (!projectId) return;
    if (checksOpenForPr === prNumber) {
      checksReqSeqRef.current += 1;
      setChecksOpenForPr(null);
      setChecksData(null);
      setChecksLoading(false);
      return;
    }
    const seq = ++checksReqSeqRef.current;
    const reqScope = scopeKey;
    setChecksOpenForPr(prNumber);
    setChecksData(null);
    setChecksLoading(true);
    try {
      const res = await window.wovra.v2GithubChecks({
        project_id: projectId,
        pr_number: prNumber,
        ...(sessionId ? { session_id: sessionId } : {}),
      });
      if (checksReqSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setChecksData({ summary: res.summary, checks: res.checks });
    } catch (err) {
      if (checksReqSeqRef.current !== seq || scopeKeyRef.current !== reqScope) return;
      setError(errorText(err));
      setChecksOpenForPr(null);
    } finally {
      if (checksReqSeqRef.current === seq && scopeKeyRef.current === reqScope) {
        setChecksLoading(false);
      }
    }
  };

  if (!project) {
    return (
      <div className="wv wv-scroll git-panel">
        <div className="wv-empty">请先选择项目</div>
      </div>
    );
  }

  const activeWtPath = session?.worktree_path ?? null;
  const parsedError = error ? describeGitError(error) : null;

  return (
    <div className="wv wv-scroll git-panel" data-git-github-panel="true">
      {parsedError && (
        <div className="git-confirm-box" data-tone="danger" role="alert">
          <span>{parsedError.summary}</span>
          {parsedError.detail !== parsedError.summary && (
            <details className="git-error-details">
              <summary>详情</summary>
              <pre>{parsedError.detail}</pre>
            </details>
          )}
          <div className="wv-actions">
            <button
              type="button"
              className="wv-btn wv-sm"
              disabled={loading || ghLoading || busy}
              onClick={() => {
                setError(null);
                void loadGitData();
                void loadGithubData();
              }}
            >
              重试
            </button>
            <button type="button" className="wv-btn wv-sm" onClick={() => setError(null)}>
              关闭
            </button>
          </div>
        </div>
      )}

      {/* Section 1: Commit & Sync */}
      <div className="wv-sec">
        <h3>提交与同步</h3>
        {aheadBehind && <span className="wv-pill">{aheadBehind}</span>}
        <button
          type="button"
          className="wv-btn wv-sm"
          disabled={loading || busy}
          onClick={() => {
            void loadGitData();
            void loadGithubData();
          }}
        >
          刷新
        </button>
      </div>

      <div className="wv-card wv-stack">
        <div className="git-head-row">
          <span className="git-branch-chip">
            <span>{activeBranchName ?? "无分支"}</span>
            {activeWtPath && (
              <span className="wv-pill" data-tone="run">
                工作树
              </span>
            )}
          </span>
          {changedCount > 0 && (
            <span className="wv-pill" data-tone="warn">
              {changedCount} 变更
            </span>
          )}
        </div>

        <input
          type="text"
          className="wv-input"
          data-input="git-commit-message"
          aria-label="提交说明"
          placeholder="输入提交说明"
          value={commitMsg}
          onChange={(e) => setCommitMsg(e.target.value)}
          {...commitIme.handlers}
          onKeyDown={(e) => {
            if (commitIme.isComposing(e)) return;
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void handleCommit();
            }
          }}
        />

        <label className="git-check-row">
          <input
            type="checkbox"
            checked={stageAll}
            onChange={(e) => setStageAll(e.target.checked)}
          />
          <span>暂存全部变更</span>
        </label>

        <div className="wv-actions">
          <button
            type="button"
            className={`wv-btn wv-sm${primarySlot === "commit" ? " wv-primary" : ""}`}
            data-action="git-commit"
            disabled={busy || !commitMsg.trim()}
            onClick={() => void handleCommit()}
          >
            提交
          </button>
          <button
            type="button"
            className="wv-btn wv-sm"
            data-action="git-push"
            disabled={busy || !activeBranchName}
            onClick={requestPush}
          >
            推送
          </button>
          <button
            type="button"
            className="wv-btn wv-sm"
            data-action="git-pull"
            disabled={busy || !activeBranchName}
            onClick={() => void handlePull()}
          >
            拉取
          </button>
        </div>

        {pushConfirm && (
          <div className="git-confirm-box" role="alert" data-git-push-confirm="true">
            <strong>确认推送</strong>
            <ul className="git-confirm-lines">
              {pushConfirm.lines.map((line, i) => (
                <li key={i}>{line}</li>
              ))}
            </ul>
            <div className="wv-actions">
              <button
                type="button"
                className="wv-btn wv-sm"
                disabled={busy}
                onClick={() => setPushConfirm(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="wv-btn wv-primary wv-sm"
                data-action="confirm-git-push"
                disabled={busy}
                onClick={() => void confirmPush()}
              >
                确认推送
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Section 2: Worktrees */}
      <div className="wv-sec">
        <h3>工作树</h3>
        <span className="wv-count">{worktrees.length}</span>
        <button
          type="button"
          className="wv-btn wv-sm"
          data-action="panel-new-worktree"
          disabled={busy}
          onClick={() => {
            setShowNewWt((v) => !v);
            setShowCreatePr(false);
          }}
        >
          {showNewWt ? "收起" : "新建工作树"}
        </button>
      </div>

      <div className="wv-card wv-stack">
        {showNewWt && (
          <div className="wv-stack" data-panel-create-worktree="true">
            <input
              type="text"
              className="wv-input"
              data-input="panel-worktree-branch"
              placeholder="新分支名"
              value={newWtBranch}
              onChange={(e) => setNewWtBranch(e.target.value)}
              {...wtIme.handlers}
              onKeyDown={(e) => {
                if (wtIme.isComposing(e)) return;
                if (e.key === "Enter") {
                  e.preventDefault();
                  void handleCreateWorktree();
                }
              }}
            />
            <select
              className="wv-input"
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
            <div className="wv-actions">
              <button
                type="button"
                className="wv-btn wv-sm"
                disabled={busy}
                onClick={() => setShowNewWt(false)}
              >
                取消
              </button>
              <button
                type="button"
                className={`wv-btn wv-sm${primarySlot === "new_wt" ? " wv-primary" : ""}`}
                disabled={busy || !newWtBranch.trim()}
                onClick={() => void handleCreateWorktree()}
              >
                创建
              </button>
            </div>
          </div>
        )}

        {wtRemoveConfirm && (
          <div
            className="git-confirm-box"
            data-tone="danger"
            role="alert"
            data-panel-wt-remove-confirm="true"
          >
            <strong>确认删除工作树</strong>
            <ul className="git-confirm-lines">
              {wtRemoveConfirm.lines.map((line, i) => (
                <li key={i}>{line}</li>
              ))}
            </ul>
            {wtRemoveConfirm.worktree.branch && (
              <label className="git-check-row">
                <input
                  type="checkbox"
                  checked={wtDeleteBranch}
                  onChange={(e) => {
                    setWtDeleteBranch(e.target.checked);
                    setWtRemoveConfirm(
                      buildWorktreeRemoveConfirm(wtRemoveConfirm.worktree, e.target.checked)
                    );
                  }}
                />
                <span>同时删除本地分支 {wtRemoveConfirm.worktree.branch}</span>
              </label>
            )}
            <div className="wv-actions">
              <button
                type="button"
                className="wv-btn wv-sm"
                disabled={busy}
                onClick={() => {
                  setWtRemoveConfirm(null);
                  setWtDeleteBranch(false);
                }}
              >
                取消
              </button>
              <button
                type="button"
                className="wv-btn wv-danger wv-sm"
                data-action="panel-confirm-remove-worktree"
                disabled={busy}
                onClick={() => void confirmRemoveWorktree()}
              >
                {wtRemoveConfirm.requiresForce ? "强制删除" : "删除"}
              </button>
            </div>
          </div>
        )}

        <div className="git-item-list">
          {worktrees.map((wt) => {
            const isCurrent = wt.is_main ? !activeWtPath : activeWtPath === wt.path;
            return (
              <div key={wt.path} className="git-item-card" data-worktree-item={wt.path}>
                <div className="git-item-top">
                  <div className="git-item-title">{shortWorktreeLabel(wt)}</div>
                  <div className="wv-tags">
                    {isCurrent && (
                      <span className="wv-pill" data-tone="run">
                        当前
                      </span>
                    )}
                    {wt.is_team && <span className="wv-pill">协同</span>}
                    {wt.locked && <span className="wv-pill">已锁定</span>}
                    {wt.dirty_unknown ? (
                      <span className="wv-pill" data-tone="warn">
                        状态未知
                      </span>
                    ) : (
                      wt.dirty_count > 0 && (
                        <span className="wv-pill" data-tone="warn">
                          {wt.dirty_count} 变更
                        </span>
                      )
                    )}
                    {wt.linked_session_ids.length > 0 && (
                      <span className="wv-pill">{wt.linked_session_ids.length} 对话</span>
                    )}
                  </div>
                </div>
                <div className="wv-sub wv-mono">{wt.path}</div>
                <div className="wv-actions">
                  {!isCurrent && sessionId && !wt.is_team && (
                    <button
                      type="button"
                      className="wv-btn wv-sm"
                      disabled={busy}
                      onClick={() => void handleBindWorktree(wt)}
                    >
                      切换
                    </button>
                  )}
                  {!wt.is_team && (
                    <button
                      type="button"
                      className="wv-btn wv-sm"
                      disabled={busy}
                      onClick={() =>
                        void onCreateSessionInWorktree(
                          project.project_id,
                          wt.is_main ? "" : wt.path,
                          wt.branch
                        )
                      }
                    >
                      新对话
                    </button>
                  )}
                  {!wt.is_main && !wt.is_team && !wt.locked && (
                    <button
                      type="button"
                      className="wv-btn wv-danger wv-sm"
                      disabled={busy}
                      onClick={() => {
                        setPushConfirm(null);
                        setMergeConfirm(null);
                        setPrCreatePushConfirm(null);
                        setWtDeleteBranch(false);
                        setWtRemoveConfirm(buildWorktreeRemoveConfirm(wt, false));
                      }}
                    >
                      删除
                    </button>
                  )}
                </div>
              </div>
            );
          })}
          {!loading && worktrees.length === 0 && <div className="wv-empty">暂无工作树</div>}
        </div>
      </div>

      {/* Section 3: GitHub */}
      {ghStatus?.repo_slug && (
        <>
          <div className="wv-sec">
            <h3>GitHub</h3>
            <span className="wv-sub wv-mono">{ghStatus.repo_slug}</span>
            <button
              type="button"
              className="wv-btn wv-sm"
              disabled={ghLoading || busy}
              onClick={() => void loadGithubData()}
            >
              刷新
            </button>
          </div>

          {!ghStatus.gh_installed ? (
            <div className="wv-card wv-actions">
              <span className="wv-sub">未检测到 GitHub CLI</span>
              <button
                type="button"
                className="wv-btn wv-sm wv-push"
                disabled={ghLoading}
                onClick={() => void loadGithubData()}
              >
                重试
              </button>
            </div>
          ) : !ghStatus.gh_authenticated ? (
            <div className="wv-card wv-actions">
              <span className="wv-sub">GitHub 未登录</span>
              <button
                type="button"
                className="wv-btn wv-sm wv-push"
                disabled={ghLoading}
                onClick={() => void loadGithubData()}
              >
                刷新
              </button>
            </div>
          ) : (
            <div className="wv-card wv-stack">
              {/* Current branch PR card */}
              {ghStatus.current_pr ? (
                <div className="git-item-card" data-current-pr={ghStatus.current_pr.number}>
                  <div className="git-item-top">
                    <div className="git-item-title">
                      #{ghStatus.current_pr.number} {ghStatus.current_pr.title}
                    </div>
                    <div className="wv-tags">
                      <span
                        className="wv-pill"
                        data-tone={prStateLabel(ghStatus.current_pr).tone}
                      >
                        {prStateLabel(ghStatus.current_pr).label}
                      </span>
                      {(() => {
                        const rev = reviewDecisionLabel(ghStatus.current_pr.review_decision);
                        return rev ? (
                          <span className="wv-pill" data-tone={rev.tone}>
                            {rev.label}
                          </span>
                        ) : null;
                      })()}
                      {(() => {
                        const ck = checksSummaryView(ghStatus.current_pr.checks_summary);
                        return ck ? (
                          <span className="wv-pill" data-tone={ck.tone}>
                            {ck.label}
                          </span>
                        ) : null;
                      })()}
                    </div>
                  </div>
                  <div className="wv-sub wv-mono">
                    {ghStatus.current_pr.head_ref} → {ghStatus.current_pr.base_ref}
                  </div>
                  <div className="wv-actions">
                    <button
                      type="button"
                      className="wv-btn wv-sm"
                      onClick={() => void openExternal(ghStatus.current_pr!.url)}
                    >
                      在 GitHub 打开
                    </button>
                    <button
                      type="button"
                      className="wv-btn wv-sm"
                      onClick={() => void toggleChecks(ghStatus.current_pr!.number)}
                    >
                      查看检查
                    </button>
                    {ghStatus.current_pr.state.toUpperCase() === "OPEN" && (
                      <button
                        type="button"
                        className="wv-btn wv-sm"
                        data-action="open-pr-merge-confirm"
                        disabled={busy}
                        onClick={() => openMergeConfirm(ghStatus.current_pr!)}
                      >
                        合并 PR
                      </button>
                    )}
                  </div>
                  {checksOpenForPr === ghStatus.current_pr.number && (
                    <ChecksListView
                      loading={checksLoading}
                      checks={checksData?.checks ?? []}
                      onOpenUrl={openExternal}
                    />
                  )}
                </div>
              ) : (
                <div className="wv-actions">
                  <button
                    type="button"
                    className="wv-btn wv-sm"
                    data-action="toggle-create-pr"
                    disabled={busy}
                    onClick={() => {
                      setShowCreatePr((v) => !v);
                      setShowNewWt(false);
                      setPrCreatePushConfirm(null);
                    }}
                  >
                    {showCreatePr ? "收起" : "创建 PR"}
                  </button>
                </div>
              )}

              {/* Create PR Form */}
              {showCreatePr && (
                <div className="wv-stack" data-create-pr-form="true">
                  <input
                    type="text"
                    className="wv-input"
                    data-input="pr-title"
                    placeholder="PR 标题"
                    value={prTitle}
                    onChange={(e) => setPrTitle(e.target.value)}
                    {...prTitleIme.handlers}
                  />
                  <textarea
                    className="wv-input"
                    data-input="pr-body"
                    rows={3}
                    placeholder="描述改动"
                    value={prBody}
                    onChange={(e) => setPrBody(e.target.value)}
                    {...prBodyIme.handlers}
                  />
                  <select
                    className="wv-input"
                    aria-label="目标分支"
                    value={prBase}
                    onChange={(e) => setPrBase(e.target.value)}
                  >
                    <option value="">默认目标分支</option>
                    {localBranches.map((b) => (
                      <option key={b.name} value={b.name}>
                        {b.name}
                      </option>
                    ))}
                  </select>
                  <label className="git-check-row">
                    <input
                      type="checkbox"
                      checked={prDraft}
                      onChange={(e) => setPrDraft(e.target.checked)}
                    />
                    <span>创建为草稿</span>
                  </label>
                  <label className="git-check-row">
                    <input
                      type="checkbox"
                      checked={prPushFirst}
                      onChange={(e) => {
                        setPrPushFirst(e.target.checked);
                        setPrCreatePushConfirm(null);
                      }}
                    />
                    <span>先推送当前分支</span>
                  </label>
                  <div className="wv-actions">
                    <button
                      type="button"
                      className="wv-btn wv-sm"
                      disabled={busy}
                      onClick={() => {
                        setShowCreatePr(false);
                        setPrCreatePushConfirm(null);
                      }}
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      className={`wv-btn wv-sm${primarySlot === "create_pr" ? " wv-primary" : ""}`}
                      data-action="submit-create-pr"
                      disabled={busy || !prTitle.trim()}
                      onClick={requestCreatePr}
                    >
                      提交 PR
                    </button>
                  </div>

                  {prCreatePushConfirm && (
                    <div
                      className="git-confirm-box"
                      role="alert"
                      data-pr-create-push-confirm="true"
                    >
                      <strong>确认推送并创建 PR</strong>
                      <ul className="git-confirm-lines">
                        {prCreatePushConfirm.lines.map((line, i) => (
                          <li key={i}>{line}</li>
                        ))}
                      </ul>
                      <div className="wv-actions">
                        <button
                          type="button"
                          className="wv-btn wv-sm"
                          disabled={busy}
                          onClick={() => setPrCreatePushConfirm(null)}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="wv-btn wv-primary wv-sm"
                          data-action="confirm-pr-create-push"
                          disabled={busy}
                          onClick={() => void executeCreatePr()}
                        >
                          确认推送并创建
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Merge PR Safety Confirmation */}
              {mergeConfirm && (
                <div
                  className="git-confirm-box"
                  data-tone="danger"
                  role="alert"
                  data-pr-merge-confirm="true"
                >
                  <strong>确认合并 PR</strong>
                  <ul className="git-confirm-lines">
                    {mergeConfirm.lines.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                  <select
                    className="wv-input"
                    aria-label="合并方式"
                    value={mergeMethod}
                    onChange={(e) => {
                      const next = e.target.value as V2GithubMergeMethod;
                      setMergeMethod(next);
                      setMergeConfirm(
                        buildPrMergeConfirm({
                          pr: mergeConfirm.pr,
                          repoSlug: mergeConfirm.repoSlug,
                          method: next,
                          deleteBranch: mergeDeleteBranch,
                        })
                      );
                    }}
                  >
                    {(["squash", "merge", "rebase"] as const).map((m) => (
                      <option key={m} value={m}>
                        {mergeMethodLabel(m)}
                      </option>
                    ))}
                  </select>
                  <label className="git-check-row">
                    <input
                      type="checkbox"
                      checked={mergeDeleteBranch}
                      onChange={(e) => {
                        setMergeDeleteBranch(e.target.checked);
                        setMergeConfirm(
                          buildPrMergeConfirm({
                            pr: mergeConfirm.pr,
                            repoSlug: mergeConfirm.repoSlug,
                            method: mergeMethod,
                            deleteBranch: e.target.checked,
                          })
                        );
                      }}
                    />
                    <span>合并后删除远程分支</span>
                  </label>
                  <div className="wv-actions">
                    <button
                      type="button"
                      className="wv-btn wv-sm"
                      disabled={busy}
                      onClick={() => setMergeConfirm(null)}
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      className="wv-btn wv-danger wv-sm"
                      data-action="confirm-pr-merge"
                      disabled={busy || !mergeConfirm.pr.head_sha}
                      onClick={() => void confirmMergePr()}
                    >
                      确认合并
                    </button>
                  </div>
                </div>
              )}

              {/* Subtabs: PR / 议题 */}
              <div className="git-head-row">
                <div className="git-subtabs" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={ghTab === "prs"}
                    className={`git-subtab ${ghTab === "prs" ? "active" : ""}`}
                    onClick={() => setGhTab("prs")}
                  >
                    PR ({prs.length})
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={ghTab === "issues"}
                    className={`git-subtab ${ghTab === "issues" ? "active" : ""}`}
                    onClick={() => setGhTab("issues")}
                  >
                    议题 ({issues.length})
                  </button>
                </div>
              </div>

              {ghTab === "prs" ? (
                <div className="git-item-list">
                  {prs.map((pr) => {
                    const ck = checksSummaryView(pr.checks_summary);
                    const rev = reviewDecisionLabel(pr.review_decision);
                    return (
                      <div key={pr.number} className="git-item-card" data-pr-item={pr.number}>
                        <div className="git-item-top">
                          <div className="git-item-title">
                            #{pr.number} {pr.title}
                          </div>
                          <div className="wv-tags">
                            {pr.is_draft && <span className="wv-pill">草稿</span>}
                            {rev && (
                              <span className="wv-pill" data-tone={rev.tone}>
                                {rev.label}
                              </span>
                            )}
                            {ck && (
                              <span className="wv-pill" data-tone={ck.tone}>
                                {ck.label}
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="wv-sub wv-mono">
                          {pr.head_ref} → {pr.base_ref}
                        </div>
                        <div className="wv-actions">
                          <button
                            type="button"
                            className="wv-btn wv-sm"
                            disabled={busy}
                            onClick={() => void handleCheckoutPrWorktree(pr)}
                          >
                            检出到工作树
                          </button>
                          <button
                            type="button"
                            className="wv-btn wv-sm"
                            onClick={() => void toggleChecks(pr.number)}
                          >
                            查看检查
                          </button>
                          <button
                            type="button"
                            className="wv-btn wv-sm"
                            onClick={() => void openExternal(pr.url)}
                          >
                            打开
                          </button>
                        </div>
                        {checksOpenForPr === pr.number && (
                          <ChecksListView
                            loading={checksLoading}
                            checks={checksData?.checks ?? []}
                            onOpenUrl={openExternal}
                          />
                        )}
                      </div>
                    );
                  })}
                  {!ghLoading && prs.length === 0 && <div className="wv-empty">暂无开放 PR</div>}
                </div>
              ) : (
                <div className="git-item-list">
                  {issues.map((issue) => (
                    <div
                      key={issue.number}
                      className="git-item-card"
                      data-issue-item={issue.number}
                    >
                      <div className="git-item-top">
                        <div className="git-item-title">
                          #{issue.number} {issue.title}
                        </div>
                      </div>
                      {issue.labels.length > 0 && (
                        <div className="wv-tags">
                          {issue.labels.map((l) => (
                            <span key={l} className="wv-tag">
                              {l}
                            </span>
                          ))}
                        </div>
                      )}
                      <div className="wv-actions">
                        <button
                          type="button"
                          className="wv-btn wv-sm"
                          data-action={`quote-issue-${issue.number}`}
                          onClick={() => onInsertReference(formatIssueReference(issue))}
                        >
                          引用到对话
                        </button>
                        <button
                          type="button"
                          className="wv-btn wv-sm"
                          onClick={() => void openExternal(issue.url)}
                        >
                          打开
                        </button>
                      </div>
                    </div>
                  ))}
                  {!ghLoading && issues.length === 0 && (
                    <div className="wv-empty">暂无开放议题</div>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}

function ChecksListView({
  loading,
  checks,
  onOpenUrl,
}: {
  loading: boolean;
  checks: V2GithubCheckRun[];
  onOpenUrl: (url: string) => Promise<void>;
}) {
  if (loading) return <div className="wv-sub">加载检查中…</div>;
  if (checks.length === 0) return <div className="wv-sub">暂无检查项</div>;
  return (
    <div className="git-checks-list">
      {checks.map((c, idx) => {
        const st = checkRunStatusTone(c.status, c.conclusion);
        return (
          <div key={`${c.name}-${idx}`} className="git-check-item">
            <span className="cv-ellipsis">{c.name}</span>
            <div className="wv-actions">
              <span className="wv-pill" data-tone={st.tone}>
                {st.label}
              </span>
              {c.details_url?.startsWith("https://github.com/") && (
                <button
                  type="button"
                  className="wv-btn wv-sm"
                  onClick={() => void onOpenUrl(c.details_url!)}
                >
                  打开
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
