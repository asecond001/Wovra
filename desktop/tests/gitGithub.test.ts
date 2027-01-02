import assert from "node:assert/strict";
import test from "node:test";
import {
  v2GitCheckout,
  v2GitCommit,
  v2GitPush,
  v2GitWorktreeBind,
  v2GitWorktreeCreate,
  v2GitWorktreeRemove,
  v2GithubExternalUrl,
  v2GithubPrCreate,
  v2GithubPrMerge,
} from "../src/main/validate";
import {
  appendReferenceToDraft,
  buildGitPushConfirm,
  buildPrCreatePushConfirm,
  buildPrMergeConfirm,
  buildWorktreeRemoveConfirm,
  checkRunStatusTone,
  checksSummaryView,
  describeGitError,
  filterBranches,
  formatAheadBehind,
  formatIssueReference,
  mergeMethodLabel,
  prStateLabel,
  reviewDecisionLabel,
  shortWorktreeLabel,
  validateBranchNameInput,
} from "../src/renderer/gitGithubState";
import type { V2GitBranch, V2GitWorktree, V2GithubPrSummary } from "../src/shared/types";

const sampleWt = (over: Partial<V2GitWorktree> = {}): V2GitWorktree => ({
  path: "/tmp/wovra/chat-worktrees/proj-1/feat-login-abcd",
  head_sha: "a".repeat(40),
  branch: "feat/login",
  detached: false,
  bare: false,
  locked: false,
  prunable: false,
  is_main: false,
  is_managed: true,
  is_team: false,
  dirty: false,
  dirty_count: 0,
  dirty_unknown: false,
  linked_session_ids: [],
  ...over,
});

const samplePr = (over: Partial<V2GithubPrSummary> = {}): V2GithubPrSummary => ({
  number: 42,
  title: "Add Git Worktree support",
  url: "https://github.com/asecond001/Wovra/pull/42",
  state: "OPEN",
  is_draft: false,
  base_ref: "main",
  head_ref: "feat/worktrees",
  head_sha: "b".repeat(40),
  mergeable: "MERGEABLE",
  review_decision: "APPROVED",
  author: "alice",
  updated_at: "2027-01-01T00:00:00Z",
  checks_summary: { total: 3, passed: 3, failed: 0, pending: 0 },
  ...over,
});

test("validateBranchNameInput accepts valid branch names and rejects unsafe refs", () => {
  assert.equal(validateBranchNameInput("feat/worktree-ui"), null);
  assert.equal(validateBranchNameInput("release/v0.3.2"), null);
  assert.notEqual(validateBranchNameInput(""), null);
  assert.notEqual(validateBranchNameInput("  feat/space"), null);
  assert.notEqual(validateBranchNameInput("-flag"), null);
  assert.notEqual(validateBranchNameInput("a..b"), null);
  assert.notEqual(validateBranchNameInput("branch.lock"), null);
  assert.notEqual(validateBranchNameInput("HEAD"), null);
  assert.notEqual(validateBranchNameInput("a//b"), null);
});

test("worktree removal confirmation includes exact path, branch, dirty count, dirty_unknown, and linked sessions", () => {
  const dirtyWt = sampleWt({
    dirty: true,
    dirty_count: 4,
    linked_session_ids: ["sess-1", "sess-2"],
  });
  const confirm = buildWorktreeRemoveConfirm(dirtyWt, true);
  assert.equal(confirm.requiresForce, true);
  assert.equal(confirm.deleteBranch, true);
  const joined = confirm.lines.join("\n");
  assert.ok(joined.includes(dirtyWt.path));
  assert.ok(joined.includes("feat/login"));
  assert.ok(joined.includes("4 项"));
  assert.ok(joined.includes("2 个"));
  assert.ok(joined.includes("同时删除本地分支 feat/login"));

  const unknownConfirm = buildWorktreeRemoveConfirm(sampleWt({ dirty_unknown: true }), false);
  assert.equal(unknownConfirm.requiresForce, true);
  assert.ok(unknownConfirm.lines.some((l) => l.includes("未能确认状态")));

  const cleanConfirm = buildWorktreeRemoveConfirm(sampleWt(), false);
  assert.equal(cleanConfirm.requiresForce, false);
  assert.ok(cleanConfirm.lines.some((l) => l.includes("0 项")));
});

test("git push and PR-create-with-push confirmations name exact targets and consequences", () => {
  const confirm = buildGitPushConfirm({
    projectName: "asecond001/Wovra",
    branch: "feat/worktrees",
    ahead: 2,
    hasUpstream: false,
  });
  assert.equal(confirm.setUpstream, true);
  const joined = confirm.lines.join("\n");
  assert.ok(joined.includes("asecond001/Wovra"));
  assert.ok(joined.includes("feat/worktrees → origin/feat/worktrees"));
  assert.ok(joined.includes("2 个"));
  assert.ok(joined.includes("自动创建远程跟踪分支"));

  const prPush = buildPrCreatePushConfirm({
    repoSlug: "asecond001/Wovra",
    branch: "feat/worktrees",
    base: "main",
    title: "Add worktree support",
    draft: true,
  });
  const prJoined = prPush.lines.join("\n");
  assert.ok(prJoined.includes("asecond001/Wovra"));
  assert.ok(prJoined.includes("feat/worktrees → origin/feat/worktrees"));
  assert.ok(prJoined.includes("feat/worktrees → main"));
  assert.ok(prJoined.includes("Add worktree support"));
  assert.ok(prJoined.includes("草稿 PR"));
});

test("PR merge confirmation names repo, PR number, head_sha, branches, method, and failed check warning", () => {
  const pr = samplePr({
    head_sha: "deadbeef1234567890abcdef1234567890abcdef",
    checks_summary: { total: 3, passed: 2, failed: 1, pending: 0 },
  });
  const confirm = buildPrMergeConfirm({
    pr,
    repoSlug: "asecond001/Wovra",
    method: "squash",
    deleteBranch: true,
  });
  const joined = confirm.lines.join("\n");
  assert.ok(joined.includes("asecond001/Wovra"));
  assert.ok(joined.includes("#42 Add Git Worktree support"));
  assert.ok(joined.includes("feat/worktrees → main"));
  assert.ok(joined.includes("deadbee"));
  assert.ok(joined.includes(mergeMethodLabel("squash")));
  assert.ok(joined.includes("1 项检查未通过"));
  assert.ok(joined.includes("删除远程分支 feat/worktrees"));
});

test("describeGitError maps internal error codes to concise Chinese summaries while keeping detail", () => {
  const active = describeGitError("ERR_SESSION_TURN_ACTIVE: session s1 has an active turn");
  assert.ok(active.summary.includes("正在执行任务"));
  assert.ok(active.detail.includes("ERR_SESSION_TURN_ACTIVE"));

  const team = describeGitError("ERR_WORKTREE_TEAM_OWNED: owned by team");
  assert.ok(team.summary.includes("协同任务"));

  const locked = describeGitError("ERR_WORKTREE_LOCKED: worktree is locked");
  assert.ok(locked.summary.includes("已锁定"));

  const mismatch = describeGitError("ERR_PR_HEAD_MISMATCH: expected aaaa");
  assert.ok(mismatch.summary.includes("新提交"));
});

test("formatting helpers for PR states, reviews, checks, ahead/behind, and issue quotes", () => {
  assert.equal(shortWorktreeLabel(sampleWt({ is_main: true })), "主目录");
  assert.equal(shortWorktreeLabel(sampleWt({ branch: "fix/bug" })), "fix/bug");
  assert.equal(formatAheadBehind(2, 1), "↑2 ↓1");
  assert.equal(formatAheadBehind(0, 0), null);

  assert.deepEqual(prStateLabel(samplePr({ is_draft: true })), { label: "草稿", tone: "muted" });
  assert.deepEqual(prStateLabel(samplePr({ state: "MERGED" })), { label: "已合并", tone: "run" });
  assert.deepEqual(reviewDecisionLabel("CHANGES_REQUESTED"), { label: "需修改", tone: "err" });
  assert.deepEqual(checksSummaryView({ total: 2, passed: 1, failed: 1, pending: 0 }), {
    label: "检查失败 1/2",
    tone: "err",
  });
  assert.deepEqual(checkRunStatusTone("COMPLETED", "SUCCESS"), { label: "通过", tone: "ok" });
  assert.deepEqual(checkRunStatusTone("IN_PROGRESS", null), { label: "运行中", tone: "warn" });

  const ref = formatIssueReference({ number: 7, title: "  Support PR checkout  " });
  assert.equal(ref, "#7 Support PR checkout");
  assert.equal(appendReferenceToDraft("", ref), "#7 Support PR checkout");
  assert.equal(
    appendReferenceToDraft("先看下这个问题", ref),
    "先看下这个问题\n#7 Support PR checkout"
  );

  const branches: V2GitBranch[] = [
    {
      name: "main",
      is_remote: false,
      is_current: true,
      upstream: "origin/main",
      ahead: 0,
      behind: 0,
      worktree_path: null,
    },
    {
      name: "feat/github",
      is_remote: false,
      is_current: false,
      upstream: null,
      ahead: 0,
      behind: 0,
      worktree_path: null,
    },
  ];
  assert.equal(filterBranches(branches, "git").length, 1);
  assert.equal(filterBranches(branches, "").length, 2);
});

test("IPC validators enforce strict Git/GitHub schemas, head_sha, and github.com-only external URLs", () => {
  assert.deepEqual(
    v2GitWorktreeCreate({ project_id: "proj-1", branch_name: "feat/wt", create_branch: true }),
    { project_id: "proj-1", branch_name: "feat/wt", create_branch: true }
  );
  assert.throws(() => v2GitWorktreeCreate({ project_id: "proj-1", branch_name: "-bad" }));
  assert.throws(() =>
    v2GitWorktreeRemove({ project_id: "proj-1", worktree_path: "/tmp/wt", force: "yes" })
  );
  assert.deepEqual(v2GitWorktreeBind("sess-1", null), {
    session_id: "sess-1",
    worktree_path: null,
  });
  assert.throws(() =>
    v2GitCommit({ project_id: "proj-1", message: "fix", paths: ["../escape"] })
  );
  assert.throws(() => v2GitPush({ project_id: "proj-1", remote: "-origin" }));
  assert.throws(() =>
    v2GitCheckout({ project_id: "proj-1", branch: "--detach", create: false })
  );
  assert.throws(() =>
    v2GithubPrMerge({ project_id: "proj-1", number: 10, method: "force", head_sha: "a".repeat(40) })
  );
  assert.throws(() =>
    v2GithubPrMerge({ project_id: "proj-1", number: 10, method: "squash" })
  );
  assert.throws(() =>
    v2GithubPrMerge({ project_id: "proj-1", number: 10, method: "squash", head_sha: "not-a-sha" })
  );
  assert.deepEqual(
    v2GithubPrMerge({
      project_id: "proj-1",
      number: 10,
      method: "squash",
      head_sha: "ABCDEF1234567890ABCDEF1234567890ABCDEF12",
    }),
    {
      project_id: "proj-1",
      number: 10,
      method: "squash",
      head_sha: "abcdef1234567890abcdef1234567890abcdef12",
    }
  );
  assert.deepEqual(
    v2GithubPrCreate({ project_id: "proj-1", title: "My PR", draft: true }),
    { project_id: "proj-1", title: "My PR", draft: true }
  );

  // External URL validation: ONLY https://github.com/...
  assert.equal(
    v2GithubExternalUrl("https://github.com/asecond001/Wovra/pull/42"),
    "https://github.com/asecond001/Wovra/pull/42"
  );
  assert.throws(() => v2GithubExternalUrl("http://github.com/asecond001/Wovra"));
  assert.throws(() => v2GithubExternalUrl("https://evil.com/github.com/x"));
  assert.throws(() => v2GithubExternalUrl("https://user:pass@github.com/a/b"));
  assert.throws(() => v2GithubExternalUrl("https://github.com:8443/a/b"));
  assert.throws(() => v2GithubExternalUrl("javascript:alert(1)"));
});
