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
  extractUnifiedDiffPaths,
  initialDiffState,
  MAX_UNTRACKED_DISPLAY,
  resolveExplicitDiffState,
  resolveWorkspaceDiffState,
  setExplicitDiffState,
  switchDiffProjectState,
  WORKSPACE_DIFF_SAFE_LIMIT_BYTES,
} from "../src/renderer/diffState";
import type { V2GitSnapshot } from "../shared/types";

const gitSnap = (overrides: Partial<V2GitSnapshot> = {}): V2GitSnapshot => ({
  is_git_repo: true,
  git_root: "/repo",
  branch: "main",
  head_sha: "abc1234",
  unborn_head: false,
  repo_identity: "local:0000000000000000",
  status_ok: true,
  status_error: null,
  status_digest: "digest-1",
  status_short: [],
  diff_stat: "",
  changed_files: [],
  untracked_files: [],
  total_changed_count: 0,
  total_untracked_count: 0,
  truncated: false,
  ...overrides,
});

test("diffState shares generation across workspace/sample/candidate AND clears target diffs on project switch (P1 #1, P1 #3)", () => {
  let s = initialDiffState("proj-a", "/repo-a");
  s = beginWorkspaceDiffState(s, "proj-a", 1, "/repo-a");
  s = beginDiffRequestState(s, "proj-a", 2, "/repo-a");
  s = beginDiffRequestState(s, "proj-a", 3, "/repo-a");

  // Out-of-order stale workspace (gen 1) and sample (gen 2) rejected while gen 3 is active
  const afterStaleWs = resolveWorkspaceDiffState(s, {
    projectId: "proj-a",
    worktreeDir: "/repo-a",
    generation: 1,
    projectName: "A",
    unstaged: { exit_code: 0, stdout: "diff --git a/stale b/stale\n+ws\n", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: gitSnap(),
    afterStatus: gitSnap(),
  });
  assert.equal(afterStaleWs.source.text, "");
  assert.equal(afterStaleWs.loading, true);

  const afterStaleSample = resolveExplicitDiffState(afterStaleWs, {
    projectId: "proj-a",
    worktreeDir: "/repo-a",
    generation: 2,
    origin: "sample",
    source: { title: "样本", text: "diff --git a/sample b/sample\n", state: "complete", totalBytes: 28 },
  });
  assert.equal(afterStaleSample.source.text, "");
  assert.equal(afterStaleSample.loading, true);

  // Target-bound candidate diff (gen 3) resolves cleanly on proj-a
  const afterCandidate = resolveExplicitDiffState(afterStaleSample, {
    projectId: "proj-a",
    worktreeDir: "/repo-a",
    generation: 3,
    origin: "explicit",
    source: {
      title: "候选 Diff",
      text: "diff --git a/cand b/cand\n",
      state: "complete",
      totalBytes: 24,
      target: { graphId: "g-a", candidateId: "c-a" },
    },
  });
  assert.equal(afterCandidate.loading, false);
  assert.equal(afterCandidate.origin, "explicit");
  assert.ok(afterCandidate.source.target);

  // P1 #3: Switching to proj-b MUST clear proj-a's target-bound explicit diff so proj-b can auto-load!
  const switched = switchDiffProjectState(afterCandidate, "proj-b", 4, "/repo-b");
  assert.equal(switched.projectId, "proj-b");
  assert.equal(switched.origin, "empty");
  assert.equal(switched.source.target, undefined);
  assert.equal(switched.source.text, "");

  // Late full-diff load from proj-a is strictly rejected on proj-b
  const afterCrossProject = resolveExplicitDiffState(switched, {
    projectId: "proj-a",
    worktreeDir: "/repo-a",
    generation: 4,
    origin: "explicit",
    source: {
      title: "误标 Diff",
      text: "diff --git a/a b/a\n",
      state: "complete",
      totalBytes: 18,
      target: { graphId: "g-a", candidateId: "c-a" },
    },
  });
  assert.equal(afterCrossProject.projectId, "proj-b");
  assert.equal(afterCrossProject.source.text, "");

  // Switching worktrees within the SAME project also resets cleanly (P1 #4)
  const wtExplicit = setExplicitDiffState(
    switched,
    { title: "WT1 Diff", text: "diff --git a/x b/x\n", state: "complete", totalBytes: 18 },
    "proj-b",
    5,
    "explicit",
    "/repo-b"
  );
  const wtSwitched = switchDiffProjectState(wtExplicit, "proj-b", 6, "/repo-b-wt2");
  assert.equal(wtSwitched.origin, "empty");
  assert.equal(wtSwitched.worktreeDir, "/repo-b-wt2");

  // Drawer close cancels in-flight request
  const startedB = beginWorkspaceDiffState(wtSwitched, "proj-b", 7, "/repo-b-wt2");
  const cancelled = cancelWorkspaceDiffState(startedB, 8);
  assert.equal(cancelled.loading, false);
});

test("diffState enforces structured status_digest drift, unborn head, status_error, and >200 truncation (P1 #1, P1 #2)", () => {
  // 1. Same file modified in BOTH working tree & staged + untracked files + matching digest -> complete
  let s = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 1, "/r");
  const unstagedDiff = "diff --git a/a.py b/a.py\n@@ -1 +1 @@\n+x = 1   \n";
  const stagedDiff = "diff --git a/a.py b/a.py\n@@ -1 +1 @@\n+y = 2\n";
  const snap = gitSnap({ untracked_files: ["brand_new.ts"], total_untracked_count: 1 });
  const segmented = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    worktreeDir: "/r",
    generation: 1,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: unstagedDiff, stderr: "" },
    staged: { exit_code: 0, stdout: stagedDiff, stderr: "" },
    beforeStatus: snap,
    afterStatus: snap,
  });
  assert.equal(segmented.source.state, "complete");
  assert.ok(segmented.source.text.includes(WORKSPACE_SECTION_UNSTAGED));
  assert.ok(segmented.source.text.includes(WORKSPACE_SECTION_STAGED));
  assert.ok(segmented.source.text.includes("+x = 1   \n"));
  assert.deepEqual(segmented.untrackedFiles, ["brand_new.ts"]);

  // 2. Unborn repo (`head_sha: null, unborn_head: true`) -> complete, NOT falsely flagged as HEAD error
  s = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 2, "/r");
  const unbornSnap = gitSnap({
    head_sha: null,
    unborn_head: true,
    status_digest: "unborn-digest",
    untracked_files: ["init.py"],
    total_untracked_count: 1,
  });
  const unbornRes = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 2,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: unbornSnap,
    afterStatus: unbornSnap,
  });
  assert.equal(unbornRes.source.state, "complete");
  assert.deepEqual(unbornRes.untrackedFiles, ["init.py"]);

  // 3. HEAD unchanged, but in-place staging/edit changed `status_digest` -> MUST flag drift (`incomplete`)!
  s = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 3, "/r");
  const drifted = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 3,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: unstagedDiff, stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: gitSnap({ head_sha: "same-head", status_digest: "digest-before" }),
    afterStatus: gitSnap({ head_sha: "same-head", status_digest: "digest-after" }),
  });
  assert.equal(drifted.source.state, "incomplete");
  assert.match(drifted.warning ?? "", /快照已变化/);

  // 4. Backend `status_ok: false` / RPC failure with empty diffs -> NEVER claims clean!
  s = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 4, "/r");
  const failedStatus = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 4,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: gitSnap({ status_ok: false, status_error: "fatal: index corrupt", status_digest: null }),
    afterStatus: gitSnap({ status_ok: false, status_error: "fatal: index corrupt", status_digest: null }),
  });
  assert.equal(failedStatus.origin, "workspace");
  assert.equal(failedStatus.source.state, "incomplete");
  assert.match(failedStatus.warning ?? "", /fatal: index corrupt/);

  // 5. Backend >200 untracked files (`truncated: true`, `total_untracked_count: 235`) -> incomplete + exact remaining count
  s = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 5, "/r");
  const truncSnap = gitSnap({
    untracked_files: Array.from({ length: MAX_UNTRACKED_DISPLAY }, (_, i) => `u_${i}.txt`),
    total_untracked_count: 235,
    total_changed_count: 235,
    truncated: true,
  });
  const truncUntracked = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 5,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: truncSnap,
    afterStatus: truncSnap,
  });
  assert.equal(truncUntracked.source.state, "incomplete");
  assert.equal(truncUntracked.statusTruncated, true);
  assert.equal(truncUntracked.untrackedFiles.length, MAX_UNTRACKED_DISPLAY);
  assert.equal(truncUntracked.untrackedTotalCount, 235);
  assert.match(truncUntracked.warning ?? "", /剩余 35 个/);

  // 6. Near 1 MiB diff truncation -> incomplete
  s = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 6, "/r");
  const bigDiff = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: 6,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "a".repeat(WORKSPACE_DIFF_SAFE_LIMIT_BYTES), stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: gitSnap(),
    afterStatus: gitSnap(),
  });
  assert.equal(bigDiff.source.state, "incomplete");
  assert.match(bigDiff.warning ?? "", /1 MiB/);
});

test("diffState strictly gates cleanVerified and preserves tracked non-unified/submodule changes (Round 4 P1 #1)", () => {
  // 1. Initial & loading states MUST NEVER claim cleanVerified
  const init = initialDiffState("p1", "/r");
  assert.equal(init.cleanVerified, false);
  const loading = beginWorkspaceDiffState(init, "p1", 1, "/r");
  assert.equal(loading.loading, true);
  assert.equal(loading.cleanVerified, false);

  // 2. Clean repo with status_ok=true, truncated=false, 0 changed, 0 untracked -> cleanVerified=true
  const cleanSnap = gitSnap({ total_changed_count: 0, total_untracked_count: 0 });
  const verifiedClean = resolveWorkspaceDiffState(loading, {
    projectId: "p1",
    worktreeDir: "/r",
    generation: 1,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: cleanSnap,
    afterStatus: cleanSnap,
  });
  assert.equal(verifiedClean.origin, "empty");
  assert.equal(verifiedClean.loading, false);
  assert.equal(verifiedClean.cleanVerified, true);

  // 3. Modified git submodule (empty unified diff, but total_changed_count=1 & status_short=[" M libs/sub"])
  // MUST NOT be marked clean or untracked-only!
  const subLoading = beginWorkspaceDiffState(verifiedClean, "p1", 2, "/r");
  const subSnap = gitSnap({
    status_short: [" M libs/sub"],
    changed_files: ["libs/sub"],
    total_changed_count: 1,
    total_untracked_count: 0,
  });
  const subRes = resolveWorkspaceDiffState(subLoading, {
    projectId: "p1",
    worktreeDir: "/r",
    generation: 2,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: subSnap,
    afterStatus: subSnap,
  });
  assert.equal(subRes.origin, "workspace");
  assert.equal(subRes.cleanVerified, false);
  assert.deepEqual(subRes.trackedStatusShort, [" M libs/sub"]);
  assert.equal(subRes.totalChangedCount, 1);
  assert.equal(subRes.untrackedFiles.length, 0);
  assert.match(subRes.source.title, /跟踪变更/);
});

test("diffState flags incomplete & lists omitted tracked items when normal file + submodule change together (Round 5 P1 #2)", () => {
  const mixedSnap = gitSnap({
    status_short: [" M a.txt", " M libs/sub"],
    changed_files: ["a.txt", "libs/sub"],
    total_changed_count: 2,
    total_untracked_count: 0,
  });
  const loading = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 10, "/r");
  const mixedRes = resolveWorkspaceDiffState(loading, {
    projectId: "p1",
    worktreeDir: "/r",
    generation: 10,
    projectName: "Demo",
    unstaged: {
      exit_code: 0,
      stdout: "diff --git a/a.txt b/a.txt\n@@ -1 +1 @@\n-old\n+new\n",
      stderr: "",
    },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: mixedSnap,
    afterStatus: mixedSnap,
  });
  assert.equal(mixedRes.origin, "workspace");
  assert.equal(mixedRes.source.state, "incomplete");
  assert.deepEqual(mixedRes.omittedTrackedStatusShort, [" M libs/sub"]);
  assert.match(mixedRes.warning ?? "", /1 项已跟踪变更未在 unified diff 中完整展示/);

  // When ALL tracked items ARE covered by unified diff, omittedTrackedStatusShort is empty and state is complete
  const coveredSnap = gitSnap({
    status_short: [" M a.txt"],
    changed_files: ["a.txt"],
    total_changed_count: 1,
    total_untracked_count: 0,
  });
  const loading2 = beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 11, "/r");
  const coveredRes = resolveWorkspaceDiffState(loading2, {
    projectId: "p1",
    worktreeDir: "/r",
    generation: 11,
    projectName: "Demo",
    unstaged: {
      exit_code: 0,
      stdout: "diff --git a/a.txt b/a.txt\n@@ -1 +1 @@\n-old\n+new\n",
      stderr: "",
    },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    beforeStatus: coveredSnap,
    afterStatus: coveredSnap,
  });
  assert.equal(coveredRes.source.state, "complete");
  assert.deepEqual(coveredRes.omittedTrackedStatusShort, []);
});

test("diffState cleanVerified rejects missing status_ok, before.truncated=true, and non-git directories (Round 5 P2 #3)", () => {
  // 1. Missing `status_ok` field -> MUST NOT be treated as ok or cleanVerified
  const missingStatusOk = { ...gitSnap(), status_ok: undefined } as unknown as V2GitSnapshot;
  const r1 = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 1, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 1,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: "", stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: missingStatusOk,
      afterStatus: missingStatusOk,
    }
  );
  assert.equal(r1.cleanVerified, false);
  assert.equal(r1.source.state, "incomplete");

  // 2. `before.truncated === true` (even if `after.truncated === false`) -> MUST NOT be cleanVerified
  const r2 = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 2, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 2,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: "", stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: gitSnap({ truncated: true }),
      afterStatus: gitSnap({ truncated: false }),
    }
  );
  assert.equal(r2.cleanVerified, false);
  assert.equal(r2.statusTruncated, true);
  assert.equal(r2.source.state, "incomplete");

  // 3. Non-Git directory (`is_git_repo: false`, `status_digest: null`) -> MUST NOT be cleanVerified
  const nonGit = gitSnap({
    is_git_repo: false,
    git_root: null,
    branch: null,
    head_sha: null,
    status_digest: null,
  });
  const r3 = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 3, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 3,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: "", stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: nonGit,
      afterStatus: nonGit,
    }
  );
  assert.equal(r3.cleanVerified, false);
  assert.equal(r3.source.state, "incomplete");
});

test("extractUnifiedDiffPaths ignores hunk body ---/+++ lines so omitted submodules cannot be spoofed (Round 6 P1 #1)", () => {
  // Deleting `-- libs/sub` produces `--- libs/sub` inside the @@ hunk;
  // adding `++ b/libs/sub` produces `+++ b/libs/sub` inside the @@ hunk.
  // Neither may EVER be mistaken for a file header covering submodule `libs/sub`!
  const spoofDiff = [
    "diff --git a/a.txt b/a.txt",
    "--- a/a.txt",
    "+++ b/a.txt",
    "@@ -1,2 +1,2 @@",
    "--- libs/sub",
    "+++ b/libs/sub",
    " context line",
    "",
  ].join("\n");

  const parsed = extractUnifiedDiffPaths(spoofDiff);
  assert.equal(parsed.uncertain, false);
  assert.equal(parsed.paths.has("a.txt"), true);
  assert.equal(parsed.paths.has("libs/sub"), false);

  const mixedSnap = gitSnap({
    status_short: [" M a.txt", " M libs/sub"],
    changed_files: ["a.txt", "libs/sub"],
    total_changed_count: 2,
    total_untracked_count: 0,
  });
  const res = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 1, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 1,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: spoofDiff, stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: mixedSnap,
      afterStatus: mixedSnap,
    }
  );
  assert.equal(res.source.state, "incomplete");
  assert.deepEqual(res.omittedTrackedStatusShort, [" M libs/sub"]);
});

test("diffState cleanVerified requires explicit zero counts on BEFORE snapshot too (Round 6 P2 #2)", () => {
  const cleanAfter = gitSnap({ total_changed_count: 0, total_untracked_count: 0 });

  // 1. `before.total_changed_count` missing -> cleanVerified=false
  const beforeMissingChanged = { ...gitSnap(), total_changed_count: undefined } as unknown as V2GitSnapshot;
  const r1 = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 1, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 1,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: "", stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: beforeMissingChanged,
      afterStatus: cleanAfter,
    }
  );
  assert.equal(r1.cleanVerified, false);

  // 2. `before.total_untracked_count` missing -> cleanVerified=false
  const beforeMissingUntracked = { ...gitSnap(), total_untracked_count: undefined } as unknown as V2GitSnapshot;
  const r2 = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 2, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 2,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: "", stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: beforeMissingUntracked,
      afterStatus: cleanAfter,
    }
  );
  assert.equal(r2.cleanVerified, false);

  // 3. `before.total_changed_count` non-zero (even with same digest & clean after) -> cleanVerified=false
  const beforeNonZero = gitSnap({ total_changed_count: 1, total_untracked_count: 0 });
  const r3 = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 3, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 3,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: "", stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: beforeNonZero,
      afterStatus: cleanAfter,
    }
  );
  assert.equal(r3.cleanVerified, false);
});

test("extractUnifiedDiffPaths preserves literal a/ on rename/copy and rejects ambiguous diff --git guessing (Round 7 P1 #1)", () => {
  // 1. Pure rename into literal directory `a/libs/sub` alongside omitted submodule `libs/sub`:
  // `rename to a/libs/sub` has NO git prefix and MUST NOT strip `a/` into `libs/sub`!
  const renameDiff = [
    "diff --git a/old b/a/libs/sub",
    "similarity index 100%",
    "rename from old",
    "rename to a/libs/sub",
    "",
  ].join("\n");
  const parsedRename = extractUnifiedDiffPaths(renameDiff);
  assert.equal(parsedRename.uncertain, false);
  assert.equal(parsedRename.paths.has("a/libs/sub"), true);
  assert.equal(parsedRename.paths.has("libs/sub"), false);

  const renameSnap = gitSnap({
    status_short: ["R  old -> a/libs/sub", " M libs/sub"],
    changed_files: ["a/libs/sub", "libs/sub"],
    total_changed_count: 2,
    total_untracked_count: 0,
  });
  const renameRes = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 1, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 1,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: "", stderr: "" },
      staged: { exit_code: 0, stdout: renameDiff, stderr: "" },
      beforeStatus: renameSnap,
      afterStatus: renameSnap,
    }
  );
  assert.equal(renameRes.source.state, "incomplete");
  assert.deepEqual(renameRes.omittedTrackedStatusShort, [" M libs/sub"]);

  // 2. Normal file named `"dir b/libs/sub"` modified alongside omitted submodule `libs/sub`:
  // `diff --git a/dir b/libs/sub b/dir b/libs/sub` MUST NOT guess `libs/sub` via `lastIndexOf(" b/")`!
  const spacePathDiff = [
    "diff --git a/dir b/libs/sub b/dir b/libs/sub",
    "--- a/dir b/libs/sub",
    "+++ b/dir b/libs/sub",
    "@@ -1 +1 @@",
    "-old",
    "+new",
    "",
  ].join("\n");
  const parsedSpace = extractUnifiedDiffPaths(spacePathDiff);
  assert.equal(parsedSpace.uncertain, false);
  assert.equal(parsedSpace.paths.has("dir b/libs/sub"), true);
  assert.equal(parsedSpace.paths.has("libs/sub"), false);

  const spaceSnap = gitSnap({
    status_short: [" M dir b/libs/sub", " M libs/sub"],
    changed_files: ["dir b/libs/sub", "libs/sub"],
    total_changed_count: 2,
    total_untracked_count: 0,
  });
  const spaceRes = resolveWorkspaceDiffState(
    beginWorkspaceDiffState(initialDiffState("p1", "/r"), "p1", 2, "/r"),
    {
      projectId: "p1",
      worktreeDir: "/r",
      generation: 2,
      projectName: "Demo",
      unstaged: { exit_code: 0, stdout: spacePathDiff, stderr: "" },
      staged: { exit_code: 0, stdout: "", stderr: "" },
      beforeStatus: spaceSnap,
      afterStatus: spaceSnap,
    }
  );
  assert.equal(spaceRes.source.state, "incomplete");
  assert.deepEqual(spaceRes.omittedTrackedStatusShort, [" M libs/sub"]);

  // 3. Ambiguous `diff --git` with NO `---`/`+++` or `rename`/`copy` headers -> uncertain=true & no guessed path
  const ambiguousModeOnly = [
    "diff --git a/dir b/libs/sub b/dir b/libs/sub",
    "old mode 100644",
    "new mode 100755",
    "",
  ].join("\n");
  const parsedAmb = extractUnifiedDiffPaths(ambiguousModeOnly);
  assert.equal(parsedAmb.uncertain, true);
  assert.equal(parsedAmb.paths.has("libs/sub"), false);
});
