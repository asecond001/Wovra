import assert from "node:assert/strict";
import { test } from "node:test";
import {
  beginWorkspaceDiffState,
  cancelWorkspaceDiffState,
  initialDiffState,
  resolveWorkspaceDiffState,
  setExplicitDiffState,
  switchDiffProjectState,
  WORKSPACE_DIFF_SAFE_LIMIT_BYTES,
} from "../src/renderer/diffState";

test("diffState cancels in-flight workspace loads on project switch and drawer close", () => {
  let s = initialDiffState("proj-a");
  s = beginWorkspaceDiffState(s, "proj-a");
  const genA = s.generation;
  assert.equal(s.loading, true);

  // Switching to proj-b atomically resets loading & increments generation
  const switched = switchDiffProjectState(s, "proj-b");
  assert.equal(switched.loading, false);
  assert.equal(switched.projectId, "proj-b");
  assert.ok(switched.generation > genA);

  // Late response from proj-a is rejected cleanly
  const afterLate = resolveWorkspaceDiffState(switched, {
    projectId: "proj-a",
    generation: genA,
    projectName: "A",
    unstaged: { exit_code: 0, stdout: "diff --git a/x b/x\n+stale\n", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(afterLate.source.text, "");
  assert.equal(afterLate.projectId, "proj-b");

  // Cancelling on drawer close resets loading and rejects late fill
  const startedB = beginWorkspaceDiffState(switched, "proj-b");
  const cancelled = cancelWorkspaceDiffState(startedB);
  assert.equal(cancelled.loading, false);
  const afterCancel = resolveWorkspaceDiffState(cancelled, {
    projectId: "proj-b",
    generation: startedB.generation,
    projectName: "B",
    unstaged: { exit_code: 0, stdout: "diff --git a/b b/b\n+late\n", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(afterCancel.source.text, "");

  // Explicit diff takes precedence and stops loading
  const explicit = setExplicitDiffState(
    startedB,
    { title: "候选 Diff", text: "diff --git a/c b/c\n", state: "complete", totalBytes: 18 },
    "proj-b"
  );
  assert.equal(explicit.origin, "explicit");
  assert.equal(explicit.loading, false);
});

test("diffState preserves real trailing spaces, detects truncation/errors, and surfaces untracked files", () => {
  let s = beginWorkspaceDiffState(initialDiffState("p1"), "p1");
  // Preserves trailing space on a diff line (must never trimEnd!)
  const withTrailingSpace = "diff --git a/a.py b/a.py\n@@ -1 +1 @@\n+x = 1   \n";
  const ok = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: s.generation,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: withTrailingSpace, stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(ok.source.state, "complete");
  assert.equal(ok.source.text, withTrailingSpace);

  // Near 1 MiB or [output truncated] -> MUST be marked incomplete with warning
  s = beginWorkspaceDiffState(initialDiffState("p1"), "p1");
  const huge = "a".repeat(WORKSPACE_DIFF_SAFE_LIMIT_BYTES);
  const trunc = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: s.generation,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: huge, stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(trunc.source.state, "incomplete");
  assert.match(trunc.warning ?? "", /1 MiB/);

  // Non-zero exit code -> MUST be marked incomplete, never "empty" or "complete"
  s = beginWorkspaceDiffState(initialDiffState("p1"), "p1");
  const failed = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: s.generation,
    projectName: "Demo",
    unstaged: { exit_code: 128, stdout: "", stderr: "fatal: not a git repo" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: [],
  });
  assert.equal(failed.source.state, "incomplete");
  assert.match(failed.warning ?? "", /fatal: not a git repo/);

  // Untracked files only -> preserves untracked list cleanly
  s = beginWorkspaceDiffState(initialDiffState("p1"), "p1");
  const untracked = resolveWorkspaceDiffState(s, {
    projectId: "p1",
    generation: s.generation,
    projectName: "Demo",
    unstaged: { exit_code: 0, stdout: "", stderr: "" },
    staged: { exit_code: 0, stdout: "", stderr: "" },
    untrackedFiles: ["new_file.ts"],
  });
  assert.deepEqual(untracked.untrackedFiles, ["new_file.ts"]);
  assert.match(untracked.source.title, /未跟踪/);
});
