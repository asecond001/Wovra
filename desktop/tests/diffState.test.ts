import assert from "node:assert/strict";
import { test } from "node:test";
import {
  WORKSPACE_SECTION_STAGED,
  WORKSPACE_SECTION_UNSTAGED,
} from "../src/renderer/diffIndex";
import {
  beginDiffRequestState,
  beginWorkspaceDiffState,
  cancelWorkspaceDiffState,
  initialDiffState,
  MAX_UNTRACKED_DISPLAY,
  resolveExplicitDiffState,
  resolveWorkspaceDiffState,
  setExplicitDiffState,
  switchDiffProjectState,
  WORKSPACE_DIFF_SAFE_LIMIT_BYTES,
} from "../src/renderer/diffState";

test("diffState shares generation across workspace, sample, and full candidate diffs (P1 #1)", () => {
  let s = initialDiffState("proj-a");
  // 1. Start workspace diff (gen 1)
  s = beginWorkspaceDiffState(s, "proj-a", 1);
  assert.equal(s.loading, true);

  // 2. Start sample diff (gen 2) before workspace resolves
  s = beginDiffRequestState(s, "proj-a", 2);
  // 3. Start candidate full diff (gen 3) before sample resolves
  s = beginDiffRequestState(s, "proj-a", 3);

  // Out-of-order returns: workspace (gen 1) and sample (gen 2) arrive AFTER gen 3 started
  const afterStaleWs = resolveWorkspaceDiffState(s, {
    projectId: "proj-a",
    generation: 1,
    projectName: "A",
    unstaged: { exit_code: 0, stdout: "diff --git a/stale b/stale\n+ws\n", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(afterStaleWs.source.text, "");
  assert.equal(afterStaleWs.loading, true);

  const afterStaleSample = resolveExplicitDiffState(afterStaleWs, {
    projectId: "proj-a",
    generation: 2,
    origin: "sample",
    source: { title: "样本", text: "diff --git a/sample b/sample\n", state: "complete", totalBytes: 28 },
  });
  assert.equal(afterStaleSample.source.text, "");
  assert.equal(afterStaleSample.loading, true);

  // Candidate full diff (gen 3) resolves cleanly
  const afterCandidate = resolveExplicitDiffState(afterStaleSample, {
    projectId: "proj-a",
    generation: 3,
    origin: "explicit",
    source: { title: "候选 Diff", text: "diff --git a/cand b/cand\n", state: "complete", totalBytes: 24 },
  });
  assert.equal(afterCandidate.loading, false);
  assert.equal(afterCandidate.origin, "explicit");
  assert.equal(afterCandidate.source.title, "候选 Diff");

  // Switching to proj-b resets non-target explicit/sample diffs so proj-b can auto-load immediately
  const switched = switchDiffProjectState(afterCandidate, "proj-b", 4);
  assert.equal(switched.projectId, "proj-b");
  assert.equal(switched.origin, "empty");
  assert.equal(switched.loading, false);
  assert.equal(switched.source.text, "");

  // Drawer close cancels in-flight request
  const startedB = beginWorkspaceDiffState(switched, "proj-b", 5);
  const cancelled = cancelWorkspaceDiffState(startedB, 6);
  assert.equal(cancelled.loading, false);
  const afterCancel = resolveWorkspaceDiffState(cancelled, {
    projectId: "proj-b",
    generation: 5,
    projectName: "B",
    unstaged: { exit_code: 0, stdout: "diff --git a/b b/b\n+late\n", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(afterCancel.source.text, "");

  // Immediate explicit diff cancels prior loading
  const explicit = setExplicitDiffState(
    startedB,
    { title: "显式 Diff", text: "diff --git a/c b/c\n", state: "complete", totalBytes: 18 },
    "proj-b",
    7
  );
  assert.equal(explicit.origin, "explicit");
  assert.equal(explicit.loading, false);
});

test("diffState enforces honesty for trailing spaces, staged/unstaged segments, status errors, untracked cap, and HEAD drift (P1 #2)", () => {
  // 1. Preserves trailing space AND segments unstaged + staged clearly
  let s = beginWorkspaceDiffState(initialDiffState("p1"), "p1", 1);
  const unstagedDiff = "diff --git a/a.py b/a.py\n@@ -1 +1 @@\n+x = 1   \n";
  const stagedDiff = "diff --git a/a.py b/a.py\n@@ -1 +1 @@\n+y = 2\n";
  const segmented = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 1,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: unstagedDiff, stderr: "" },
    staged: { exit_code: 0, stdout: stagedDiff, stderr: "" },
    untrackedFiles: ["brand_new.ts"],
    headBefore: "abc123",
    headAfter: "abc123",
  });
  assert.equal(segmented.source.state, "complete");
  assert.ok(segmented.source.text.includes(WORKSPACE_SECTION_UNSTAGED));
  assert.ok(segmented.source.text.includes(WORKSPACE_SECTION_STAGED));
  assert.ok(segmented.source.text.includes("+x = 1   \n"));
  // Untracked files remain visible alongside tracked diffs
  assert.deepEqual(segmented.untrackedFiles, ["brand_new.ts"]);

  // 2. Status failure with empty diffs MUST NOT claim clean (never fall back to empty cache!)
  s = beginWorkspaceDiffState(initialDiffState("p1"), "p1", 2);
  const statusFailed = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 2,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: null,
    statusError: "ERR_GIT_TIMEOUT",
  });
  assert.equal(statusFailed.origin, "workspace");
  assert.equal(statusFailed.source.state, "incomplete");
  assert.match(statusFailed.warning ?? "", /ERR_GIT_TIMEOUT/);

  // 3. Snapshot drift (headBefore !== headAfter) -> marked incomplete with drift warning
  s = beginWorkspaceDiffState(initialDiffState("p1"), "p1", 3);
  const drifted = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 3,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: unstagedDiff, stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
    headBefore: "aaa111",
    headAfter: "bbb222",
  });
  assert.equal(drifted.source.state, "incomplete");
  assert.match(drifted.warning ?? "", /HEAD 快照已变化/);

  // 4. Near 1 MiB truncation -> incomplete
  s = beginWorkspaceDiffState(initialDiffState("p1"), "p1", 4);
  const trunc = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 4,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "a".repeat(WORKSPACE_DIFF_SAFE_LIMIT_BYTES), stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(trunc.source.state, "incomplete");
  assert.match(trunc.warning ?? "", /1 MiB/);

  // 5. Over 200 untracked files -> caps display at 200 and warns with exact total
  s = beginWorkspaceDiffState(initialDiffState("p1"), "p1", 5);
  const manyUntracked = Array.from({ length: 245 }, (_, i) => `u_${i}.txt`);
  const capped = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 5,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: manyUntracked,
  });
  assert.equal(capped.untrackedFiles.length, MAX_UNTRACKED_DISPLAY);
  assert.equal(capped.untrackedTotalCount, 245);
  assert.match(capped.warning ?? "", /245/);
});
