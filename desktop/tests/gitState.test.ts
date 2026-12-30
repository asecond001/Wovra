import assert from "node:assert/strict";
import { test } from "node:test";
import {
  beginProjectGitRefresh,
  initialProjectGitState,
  matchesExpectedWorkDir,
  resolveProjectGitRefresh,
  verifyV2ResponseWorkDir,
  WORKSPACE_FILE_INDEX_LIMIT,
} from "../src/renderer/gitState";
import type { V2GitSnapshot } from "../shared/types";

const snap = (branch: string, changed: string[]): V2GitSnapshot => ({
  is_git_repo: true,
  git_root: "/repo",
  branch,
  head_sha: "abc1234",
  unborn_head: false,
  repo_identity: "local:0000000000000000",
  status_ok: true,
  status_error: null,
  status_digest: `d-${branch}`,
  diff_stat: "",
  changed_files: changed,
  status_short: changed.map((f) => ` M ${f}`),
  untracked_files: [],
  total_changed_count: changed.length,
  total_untracked_count: 0,
  truncated: false,
});

test("gitState isolates same project across different worktrees and rejects out-of-order refresh vs diff snapshots (P1 #4, P1 #5)", () => {
  let state = initialProjectGitState();

  // Session 1 in proj-1 on worktree-A starts seq 1
  state = beginProjectGitRefresh(state, "proj-1", "/repo/.wt/a", 1);
  state = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/a",
    seq: 1,
    git: snap("feat/a", ["a.ts"]),
    findStdout: "./a.ts\n./deleted.txt\n",
  });
  assert.equal(state.git?.branch, "feat/a");
  assert.deepEqual(state.files, ["a.ts", "deleted.txt"]);

  // P1 #5: Simulate `refreshProjectGit` (seq 2, slow: branch=old, contains deleted.txt)
  // racing against `loadWorkspaceDiff` (seq 3, fast: branch=new, deleted.txt removed).
  state = beginProjectGitRefresh(state, "proj-1", "/repo/.wt/a", 2);
  // Newer seq 3 finishes FIRST
  state = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/a",
    seq: 3,
    git: snap("new", ["a.ts"]),
    findStdout: "./a.ts\n",
  });
  assert.equal(state.git?.branch, "new");
  assert.deepEqual(state.files, ["a.ts"]);

  // Slower seq 2 finishes LATE -> MUST be rejected (branch stays "new" and "deleted.txt" NEVER returns!)
  state = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/a",
    seq: 2,
    git: snap("old", ["deleted.txt"]),
    findStdout: "./a.ts\n./deleted.txt\n",
  });
  assert.equal(state.git?.branch, "new");
  assert.equal(state.files.includes("deleted.txt"), false);

  // Switch to Session 2 in SAME project `proj-1` on worktree-B -> immediately clears stale branch & files!
  state = beginProjectGitRefresh(state, "proj-1", "/repo/.wt/b", 4);
  assert.equal(state.git, null);
  assert.deepEqual(state.files, []);
  assert.equal(state.worktreeDir, "/repo/.wt/b");

  // Out-of-order response from worktree-A is rejected cleanly
  const afterStale = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/a",
    seq: 5,
    git: snap("feat/a", ["stale.ts"]),
    findStdout: "./stale.ts\n",
  });
  assert.equal(afterStale.git, null);
  assert.deepEqual(afterStale.files, []);

  // Worktree-B resolves cleanly
  state = resolveProjectGitRefresh(afterStale, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/b",
    seq: 4,
    git: snap("feat/b", ["b.ts"]),
    findStdout: "./b.ts\n",
  });
  assert.equal(state.git?.branch, "feat/b");
  assert.deepEqual(state.files, ["b.ts"]);

  // Truncation flag triggers past 500 entries
  const bigFind = Array.from({ length: WORKSPACE_FILE_INDEX_LIMIT + 15 }, (_, i) => `./f${i}.ts`).join("\n");
  state = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/b",
    seq: 6,
    git: snap("feat/b", []),
    findStdout: bigFind,
  });
  assert.equal(state.files.length, WORKSPACE_FILE_INDEX_LIMIT);
  assert.equal(state.filesTruncated, true);
});

test("verifyV2ResponseWorkDir rejects missing/empty work_dir and mid-request worktree rebinds (Round 6 P2 #3)", () => {
  // 1. Missing work_dir on a succeeded v2 response with an expected worktree -> REJECTED
  const missing = verifyV2ResponseWorkDir({ work_dir: undefined }, "/repo/.wt/a");
  assert.equal(missing.ok, false);
  assert.equal(matchesExpectedWorkDir(undefined, "/repo/.wt/a"), false);

  // 2. Empty or whitespace-only work_dir -> REJECTED
  const empty = verifyV2ResponseWorkDir({ work_dir: "" }, "/repo/.wt/a");
  assert.equal(empty.ok, false);
  const blank = verifyV2ResponseWorkDir({ work_dir: "   " }, "/repo/.wt/a");
  assert.equal(blank.ok, false);

  // 3. Mid-request worktree rebind (expected /repo/.wt/a, backend ran in /repo/.wt/b) -> REJECTED
  const rebound = verifyV2ResponseWorkDir({ work_dir: "/repo/.wt/b" }, "/repo/.wt/a");
  assert.equal(rebound.ok, false);
  if (!rebound.ok) assert.equal(rebound.returned, "/repo/.wt/b");

  // 4. Exact match (ignoring trailing slash) -> ACCEPTED
  assert.equal(verifyV2ResponseWorkDir({ work_dir: "/repo/.wt/a/" }, "/repo/.wt/a").ok, true);

  // 5. Legacy no-project path (`expected = null`) stays compatible even without work_dir
  assert.equal(verifyV2ResponseWorkDir({ work_dir: undefined }, null).ok, true);
  assert.equal(matchesExpectedWorkDir(undefined, null), true);

  // 6. POSIX trailing-space paths are preserved and rejected bidirectionally (Round 7 P2 #2)
  assert.equal(matchesExpectedWorkDir("/repo/a ", "/repo/a"), false);
  assert.equal(matchesExpectedWorkDir("/repo/a", "/repo/a "), false);
  assert.equal(verifyV2ResponseWorkDir({ work_dir: "/repo/a " }, "/repo/a").ok, false);
  assert.equal(verifyV2ResponseWorkDir({ work_dir: "/repo/a" }, "/repo/a ").ok, false);
  assert.equal(matchesExpectedWorkDir("/repo/a /", "/repo/a "), true);

  // 7. POSIX literal trailing backslash is preserved; Windows drive paths normalize trailing `\` (Phase 3 P2 #1)
  assert.equal(matchesExpectedWorkDir("/repo/a\\", "/repo/a"), false);
  assert.equal(matchesExpectedWorkDir("/repo/a", "/repo/a\\"), false);
  assert.equal(matchesExpectedWorkDir("/repo/a\\/", "/repo/a\\"), true);
  assert.equal(matchesExpectedWorkDir("C:\\Users\\demo\\", "C:\\Users\\demo"), true);
  assert.equal(matchesExpectedWorkDir("C:\\", "C:\\"), true);
});
