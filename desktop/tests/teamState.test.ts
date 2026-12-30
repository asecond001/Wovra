import assert from "node:assert/strict";
import test from "node:test";
import * as validate from "../src/main/validate";
import { parseMarkdown } from "../src/renderer/markdown";
import {
  availableUserDecisions,
  canUseTeamMode,
  checkTeamIntegrationApproval,
  classifyWorkerMessage,
  countReviewFindings,
  describeTeamError,
  isScopedResponseFresh,
  mergeWorkerMessages,
  parseWorkerReviewReport,
  planBlockingSummary,
  readFullTeamIntegrationDiff,
  upsertTeamInList,
  upsertWorkerInList,
  validateTeamTemplateForm,
} from "../src/renderer/teamState";
import type {
  V2Project,
  V2TeamIntegrationDiffPage,
  V2TeamRun,
  V2TeamWorker,
  V2TeamWorkerMessage,
} from "../shared/types";

function mockTeam(overrides: Partial<V2TeamRun> = {}): V2TeamRun {
  return {
    team_id: "team-1",
    project_id: "proj-1",
    policy_version: 2,
    session_id: "sess-1",
    goal: "用 neon 实现 feature，用 astra 审查",
    template_id: null,
    loop_policy: "per_feature_review",
    combo_test_cmd: "true",
    selected_feature_id: null,
    role_bindings: {
      lead: { alias: "neon", harness: "antigravity", model: "gemini-4-neon-high", effort: "high" },
      implementer: { alias: "neon", harness: "antigravity", model: "gemini-4-neon-high", effort: "high" },
      reviewer: { alias: "astra", harness: "codex", model: "gpt-6.3-astra", effort: "high" },
    },
    features: [
      {
        feature_id: "feat-1",
        ord: 0,
        title: "Auth Module",
        description: "Implement auth",
        role: "implementer",
        status: "passed",
        current_round: 2,
        max_rounds: 3,
        implementer_worker_id: "w-impl",
        reviewer_worker_id: "w-rev",
        active_execution_id: null,
        base_sha: "a".repeat(40),
        commit_sha: "b".repeat(40),
        diff_ref: null,
        diff_stat: "1 file changed, 10 insertions(+)",
        test_log: null,
        latest_review: {
          verdict: "PASS",
          summary: "All blocking issues fixed.",
          findings: [
            {
              severity: "P2",
              file: "src/auth.ts",
              line: 14,
              issue: "Consider adding JSDoc",
              suggestion: "Add brief docstring",
            },
          ],
        },
        error: null,
        updated_at_ms: 1000,
      },
    ],
    max_review_rounds: 3,
    budget_cap_usd: 20,
    target_branch: "main",
    status: "running",
    missing_providers: [],
    integration_proposal: null,
    pending_merge: null,
    approval_id: null,
    needs_resume: false,
    error: null,
    version: 3,
    created_at_ms: 1000,
    updated_at_ms: 2000,
    finished_at_ms: null,
    ...overrides,
  };
}

function mockWorker(overrides: Partial<V2TeamWorker> = {}): V2TeamWorker {
  return {
    worker_id: "w-1",
    team_id: "team-1",
    feature_id: "feat-1",
    name: "Neon Impl",
    role: "implementer",
    harness: "antigravity",
    model: "gemini-4-neon-high",
    effort: "high",
    workspace_mode: "write_subset",
    worktree_path: "/tmp/wt/w-1",
    branch_name: "wovra/team-1/w-1",
    status: "running",
    current_round: 1,
    active_graph_id: "g-1",
    active_approval_id: null,
    stop_gen: 0,
    report_json: null,
    created_at_ms: 1000,
    updated_at_ms: 2000,
    ...overrides,
  };
}

test("teamState merges team/worker updates monotonically and deduplicates worker messages strictly by worker_id", () => {
  const tNew = mockTeam({ team_id: "team-1", version: 5, status: "awaiting_integration", updated_at_ms: 5000 });
  const tStale = mockTeam({ team_id: "team-1", version: 4, status: "running", updated_at_ms: 6000 });
  const list1 = upsertTeamInList([tNew], tStale);
  assert.equal(list1[0].version, 5);
  assert.equal(list1[0].status, "awaiting_integration");

  const tOther = mockTeam({ team_id: "team-2", version: 1, created_at_ms: 2000 });
  const list2 = upsertTeamInList(list1, tOther);
  assert.deepEqual(list2.map((t) => t.team_id), ["team-2", "team-1"]);

  // Terminal worker cannot regress back to running from a stale event
  const wDone = mockWorker({ worker_id: "w-1", status: "completed", updated_at_ms: 4000, stop_gen: 1 });
  const wOld = mockWorker({ worker_id: "w-1", status: "running", updated_at_ms: 5000, stop_gen: 1 });
  const wList = upsertWorkerInList([wDone], wOld);
  assert.equal(wList[0].status, "completed");

  // Worker messages deduplicate by id, sort ascending, and reject cross-worker messages
  const m1: V2TeamWorkerMessage = {
    id: 10,
    worker_id: "w-1",
    team_id: "team-1",
    direction: "lead_brief",
    sender: "lead",
    content: "Implement feature",
    consumed: true,
    created_at_ms: 100,
  };
  const m2: V2TeamWorkerMessage = {
    id: 12,
    worker_id: "w-1",
    team_id: "team-1",
    direction: "user_steer",
    sender: "user",
    content: "Use strict error codes",
    consumed: false,
    created_at_ms: 200,
  };
  const mForeign: V2TeamWorkerMessage = {
    id: 11,
    worker_id: "w-OTHER",
    team_id: "team-1",
    direction: "worker_output",
    sender: "worker",
    content: "MUST NOT BLEED",
    consumed: true,
    created_at_ms: 150,
  };
  const merged = mergeWorkerMessages("w-1", [m2, m1], [m1, mForeign]);
  assert.deepEqual(merged.messages.map((m) => m.id), [10, 12]);
  assert.equal(merged.maxId, 12);
});

test("teamState enforces async scope & generation isolation across project/session/team/worker switches", () => {
  assert.equal(
    isScopedResponseFresh({
      expectedScope: "proj-a:team-1",
      liveScope: "proj-a:team-1",
      requestGen: 3,
      latestGen: 3,
    }),
    true
  );
  assert.equal(
    isScopedResponseFresh({
      expectedScope: "proj-a:team-1",
      liveScope: "proj-b:team-1",
      requestGen: 3,
      latestGen: 3,
    }),
    false
  );
  assert.equal(
    isScopedResponseFresh({
      expectedScope: "proj-a:team-1",
      liveScope: "proj-a:team-1",
      requestGen: 2,
      latestGen: 3,
    }),
    false
  );
});

test("teamState parses structured Review JSON strictly and degrades malformed/prose/XSS safely", () => {
  const validRaw = JSON.stringify({
    verdict: "CHANGES_REQUESTED",
    summary: "Found 1 P1 and 1 P2 issue.",
    findings: [
      { severity: "P1", file: "lib.py", line: 12, issue: "Missing null guard", suggestion: "Check None" },
      { severity: "P2", file: "lib.py", line: 28, issue: "Rename var", suggestion: "" },
    ],
  });
  const parsed = parseWorkerReviewReport(validRaw);
  assert.ok(parsed);
  assert.equal(parsed.verdict, "CHANGES_REQUESTED");
  assert.deepEqual(countReviewFindings(parsed), { p0: 0, p1: 1, p2: 1, total: 2, blocking: 1 });

  // Fenced JSON also parses cleanly
  const fenced = "```json\n" + validRaw + "\n```";
  assert.equal(parseWorkerReviewReport(fenced)?.verdict, "CHANGES_REQUESTED");

  // Missing `findings`, invalid severity, or plain prose degrade safely to null
  assert.equal(parseWorkerReviewReport('{"verdict":"PASS","summary":"ok"}'), null);
  assert.equal(
    parseWorkerReviewReport('{"verdict":"PASS","summary":"ok","findings":[{"severity":"P9","file":"a","issue":"b"}]}'),
    null
  );
  assert.equal(parseWorkerReviewReport("Just a normal markdown summary."), null);

  // Classify steer & XSS payload in markdown message safely
  const xssMsg: V2TeamWorkerMessage = {
    id: 1,
    worker_id: "w-1",
    team_id: "team-1",
    direction: "worker_output",
    sender: "worker",
    content: '<img src=x onerror=alert(1)> [click](javascript:alert(2))',
    consumed: true,
    created_at_ms: 100,
  };
  const cls = classifyWorkerMessage(xssMsg);
  assert.equal(cls.kind, "markdown");
  // Safe markdown parser never produces raw HTML or javascript: hrefs
  const blocks = parseMarkdown(xssMsg.content);
  const serialized = JSON.stringify(blocks);
  assert.ok(!serialized.includes('"href":"javascript:'), "javascript: href must be blocked");
});

test("teamState enforces ADR-002 CAS binding, policy match, and full diff review before integration approval", () => {
  const candSha = "a".repeat(40);
  const targetSha = "b".repeat(40);
  const diffSha = "c".repeat(64);
  const project = {
    project_id: "proj-1",
    policy_version: 2,
  } as V2Project;

  const team = mockTeam({
    status: "awaiting_integration",
    policy_version: 2,
    integration_proposal: {
      target_branch: "main",
      candidate_branch: "wovra/cand/team-1",
      candidate_sha: candSha,
      expected_target_sha: targetSha,
      policy_version: 2,
      diff_stat: "1 file changed",
      diff_total_bytes: 512,
      diff_complete: true,
      diff_object_sha256: diffSha,
      tests_run: true,
      tests_passed: true,
      test_digest: "d".repeat(64),
    },
  });

  // Blocked before reviewing full diff
  const beforeDiff = checkTeamIntegrationApproval({ team, project, reviewedDiff: null });
  assert.equal(beforeDiff.ready, false);
  assert.equal(beforeDiff.diffReviewed, false);
  assert.match(beforeDiff.blockReason ?? "", /查看完整 Diff/);

  // Blocked if diff digest mismatches
  const wrongDigest = checkTeamIntegrationApproval({
    team,
    project,
    reviewedDiff: { teamId: "team-1", candidateSha: candSha, diffObjectSha256: "f".repeat(64), complete: true },
  });
  assert.equal(wrongDigest.ready, false);

  // Blocked if project policy_version drifted
  const policyDrifted = checkTeamIntegrationApproval({
    team,
    project: { ...project, policy_version: 3 },
    reviewedDiff: { teamId: "team-1", candidateSha: candSha, diffObjectSha256: diffSha, complete: true },
  });
  assert.equal(policyDrifted.ready, false);
  assert.match(policyDrifted.blockReason ?? "", /安全策略已变更/);

  // Blocked if combo tests failed
  const untested = checkTeamIntegrationApproval({
    team: {
      ...team,
      integration_proposal: { ...team.integration_proposal!, tests_passed: false },
    },
    project,
    reviewedDiff: { teamId: "team-1", candidateSha: candSha, diffObjectSha256: diffSha, complete: true },
  });
  assert.equal(untested.ready, false);
  assert.match(untested.blockReason ?? "", /组合测试未通过/);

  // Ready ONLY when all CAS fields + policy + exact reviewed diff match
  const ok = checkTeamIntegrationApproval({
    team,
    project,
    reviewedDiff: { teamId: "team-1", candidateSha: candSha, diffObjectSha256: diffSha, complete: true },
  });
  assert.equal(ok.ready, true);
  assert.deepEqual(ok.binding, {
    team_id: "team-1",
    candidate_sha: candSha,
    expected_target_sha: targetSha,
    test_digest: "d".repeat(64),
    policy_version: 2,
  });
});

test("teamState decodes multi-page UTF-8 integration diffs across chunk boundaries and rejects mid-read drift", async () => {
  const fullText = "diff --git a/你好.py b/你好.py\n+print('世界🚀')\n";
  const rawBytes = Buffer.from(fullText, "utf8");
  // Split right inside the multi-byte UTF-8 sequence of '世'
  const splitAt = rawBytes.indexOf(Buffer.from("世", "utf8")) + 1;
  const page1Bytes = rawBytes.subarray(0, splitAt);
  const page2Bytes = rawBytes.subarray(splitAt);
  const sha = "e".repeat(64);

  const pages: V2TeamIntegrationDiffPage[] = [
    {
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      expected_target_sha: "b".repeat(40),
      diff_object_sha256: sha,
      diff_complete: true,
      offset: 0,
      limit: 64,
      chunk_bytes: page1Bytes.length,
      total_bytes: rawBytes.length,
      has_more: true,
      next_offset: page1Bytes.length,
      chunk_b64: page1Bytes.toString("base64"),
    },
    {
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      expected_target_sha: "b".repeat(40),
      diff_object_sha256: sha,
      diff_complete: true,
      offset: page1Bytes.length,
      limit: 64,
      chunk_bytes: page2Bytes.length,
      total_bytes: rawBytes.length,
      has_more: false,
      next_offset: rawBytes.length,
      chunk_b64: page2Bytes.toString("base64"),
    },
  ];
  let idx = 0;
  const result = await readFullTeamIntegrationDiff(
    async () => pages[idx++],
    () => false
  );
  assert.ok(result);
  assert.equal(result.text, fullText);
  assert.equal(result.complete, true);
  assert.equal(result.totalBytes, rawBytes.length);

  // Mid-pagination digest drift throws explicit error
  let dIdx = 0;
  await assert.rejects(
    readFullTeamIntegrationDiff(
      async () =>
        dIdx++ === 0
          ? pages[0]
          : { ...pages[1], diff_object_sha256: "9".repeat(64) },
      () => false
    ),
    /ERR_DIFF_DIGEST_MISMATCH/
  );
});

test("teamState guards paired-remote, validates templates & IPC args, and maps user decisions/errors", () => {
  assert.equal(canUseTeamMode({ pairedRemote: true, projectId: "proj-1" }).allowed, false);
  assert.equal(canUseTeamMode({ pairedRemote: false, projectId: null }).allowed, false);
  assert.equal(canUseTeamMode({ pairedRemote: false, projectId: "proj-1" }).allowed, true);

  // Template form validation
  const badTpl = validateTeamTemplateForm({
    projectId: "proj-1",
    name: "   ",
    loopPolicy: "per_feature_review",
    maxReviewRounds: 3,
    roleBindings: { implementer: { alias: "neon" } },
  });
  assert.equal(badTpl.ok, false);

  const okTpl = validateTeamTemplateForm({
    projectId: "proj-1",
    name: "Neon + Astra",
    description: "标准修审流",
    loopPolicy: "per_feature_review",
    maxReviewRounds: 3,
    roleBindings: {
      lead: { alias: "neon" },
      implementer: { alias: "neon" },
      reviewer: { alias: "astra" },
    },
  });
  assert.equal(okTpl.ok, true);
  if (okTpl.ok) {
    assert.deepEqual(validate.v2TeamTemplateSave(okTpl.payload), okTpl.payload);
  }

  // IPC validation checks
  assert.throws(() =>
    validate.v2TeamApproveIntegration({
      team_id: "team-1",
      candidate_sha: "not-a-sha",
      expected_target_sha: "b".repeat(40),
      test_digest: "c".repeat(64),
      policy_version: 0,
    })
  );
  assert.equal(
    validate.v2TeamApproveIntegration({
      team_id: "team-1",
      candidate_sha: "a".repeat(40),
      expected_target_sha: "b".repeat(40),
      test_digest: "sha256:abcdef1234567890",
      policy_version: 0,
    }).policy_version,
    0
  );

  // User decisions for awaiting_user at max rounds
  const awaitingTeam = mockTeam({
    status: "awaiting_user",
    planning_completed: true,
    features: [
      {
        ...mockTeam().features[0],
        status: "awaiting_user",
        current_round: 3,
        max_rounds: 3,
      },
    ],
  });
  const decs = availableUserDecisions(awaitingTeam).map((d) => d.decision);
  assert.ok(decs.includes("continue_one_round"));
  assert.ok(decs.includes("accept_candidate"));
  assert.ok(decs.includes("cancel"));

  // Error description preserves exact backend error codes
  assert.match(describeTeamError("ERR_CAS_CONFLICT: target moved"), /CAS 冲突.*ERR_CAS_CONFLICT/);
  assert.match(describeTeamError("ERR_POLICY_CHANGED: stale policy"), /安全策略版本已变更/);

  // Plan blocking summary explicitly forbids silent fallback
  const summary = planBlockingSummary({
    project_id: "proj-1",
    goal: "用 ghost 实现",
    template_id: null,
    target_branch: "main",
    loop_policy: "per_feature_review",
    combo_test_cmd: null,
    max_review_rounds: 3,
    budget_cap_usd: 20,
    role_bindings: {},
    unresolved_roles: [{ role: "implementer", token: "ghost", reason: "unknown alias" }],
    features: [],
    preflight_ok: false,
    requires_approval: false,
    missing_providers: [],
  });
  assert.match(summary ?? "", /绝不会静默替换模型/);
});
