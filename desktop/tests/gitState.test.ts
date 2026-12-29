import assert from "node:assert/strict";
import { test } from "node:test";
import {
  beginProjectGitRefresh,
  initialProjectGitState,
  mergeGitStatusSnapshot,
  resolveProjectGitRefresh,
  WORKSPACE_FILE_INDEX_LIMIT,
} from "../src/renderer/gitState";
import type { V2GitSnapshot } from "../shared/types";

const snap = (branch: string, changed: string[]): V2GitSnapshot => ({
  branch,
  head_short: "abc1234",
  dirty: changed.length > 0,
  changed_files: changed,
  status_short: changed.map((f) => ` M ${f}`),
});

test("gitState isolates same project across different worktrees and drops out-of-order responses (P1 #6)", () => {
  let state = initialProjectGitState();

  // Session 1 in proj-1 on worktree-A starts gen 1
  state = beginProjectGitRefresh(state, "proj-1", "/repo/.wt/a", 1);
  state = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/a",
    generation: 1,
    git: snap("feat/a", ["a.ts"]),
    findStdout: "./a.ts\n./deleted_later.ts\n",
  });
  assert.equal(state.git?.branch, "feat/a");
  assert.deepEqual(state.files, ["a.ts", "deleted_later.ts"]);

  // Switch to Session 2 in SAME project `proj-1` on worktree-B -> immediately clears stale branch & files!
  state = beginProjectGitRefresh(state, "proj-1", "/repo/.wt/b", 2);
  assert.equal(state.git, null);
  assert.deepEqual(state.files, []);
  assert.equal(state.worktreeDir, "/repo/.wt/b");

  // Out-of-order response from worktree-A (gen 1) is rejected cleanly
  const afterStale = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/a",
    generation: 1,
    git: snap("feat/a", ["stale.ts"]),
    findStdout: "./stale.ts\n",
  });
  assert.equal(afterStale.git, null);
  assert.deepEqual(afterStale.files, []);

  // Worktree-B resolves cleanly (deleted files from A never leak into B)
  state = resolveProjectGitRefresh(afterStale, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/b",
    generation: 2,
    git: snap("feat/b", ["b.ts"]),
    findStdout: "./b.ts\n",
  });
  assert.equal(state.git?.branch, "feat/b");
  assert.deepEqual(state.files, ["b.ts"]);

  // Next refresh on worktree-B drops a deleted file wholesale (never merges stale `prev.files`)
  state = beginProjectGitRefresh(state, "proj-1", "/repo/.wt/b", 3);
  state = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/b",
    generation: 3,
    git: snap("feat/b", []),
    findStdout: "./only_remaining.ts\n",
  });
  assert.deepEqual(state.files, ["only_remaining.ts"]);

  // Truncation flag triggers past 500 entries
  state = beginProjectGitRefresh(state, "proj-1", "/repo/.wt/b", 4);
  const bigFind = Array.from({ length: WORKSPACE_FILE_INDEX_LIMIT + 15 }, (_, i) => `./f${i}.ts`).join("\n");
  state = resolveProjectGitRefresh(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/b",
    generation: 4,
    git: snap("feat/b", []),
    findStdout: bigFind,
  });
  assert.equal(state.files.length, WORKSPACE_FILE_INDEX_LIMIT);
  assert.equal(state.filesTruncated, true);

  // Older status merge cannot overwrite newer generation
  const afterOldMerge = mergeGitStatusSnapshot(state, {
    projectId: "proj-1",
    worktreeDir: "/repo/.wt/b",
    generation: 2,
    git: snap("old-branch", []),
  });
  assert.equal(afterOldMerge.git?.branch, "feat/b");
});
