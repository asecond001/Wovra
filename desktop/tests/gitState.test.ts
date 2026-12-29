import assert from "node:assert/strict";
import { test } from "node:test";
import {
  beginProjectGitRefresh,
  initialProjectGitState,
  resolveProjectGitRefresh,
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
