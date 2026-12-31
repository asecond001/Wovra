import assert from "node:assert/strict";
import { test } from "node:test";
import {
  BUILTIN_DARK,
  BUILTIN_LIGHT,
  contrastRatio,
  isLegacyBuiltinTheme,
  resolveTheme,
  themeProblem,
  themeStyle,
} from "../src/renderer/theme";
import { classifyStatusNotice } from "../src/renderer/App";
import {
  approvalBlock,
  describeActiveTask,
  formatAllowedPaths,
  formatDiffStatSummary,
  formatModelWithEffort,
  hasValidAllowedPaths,
  parseTeamStrictContext,
  parseUnifiedDiffSummary,
  prioritizeApproval,
  resolveActiveHostApproval,
  type HostApprovalQueueItem,
} from "../src/renderer/HostBar";
import type {
  GraphDetail,
  GraphSummary,
  ThemeConfig,
  V2Approval,
  V2Project,
  V2Session,
  V2TeamRun,
} from "../src/shared/types";

const LEGACY_MIDNIGHT: ThemeConfig = {
  ...BUILTIN_DARK,
  id: "wovra-midnight",
  name: "Wovra Midnight (Dark)",
  tokens: {
    bg_base: "#0E121A",
    bg_panel: "#151B26",
    bg_elevated: "#1C2434",
    fg_primary: "#ECF2FA",
    fg_muted: "#9BA9BF",
    border: "#283347",
    accent: "#4F7CFF",
    editor_bg: "#0B0F16",
    terminal_bg: "#090C12",
    terminal_fg: "#E2ECF8",
  },
};

const LEGACY_DAYLIGHT: ThemeConfig = {
  ...BUILTIN_LIGHT,
  id: "wovra-daylight",
  name: "Wovra Daylight (Light)",
  tokens: {
    bg_base: "#F5F7FB",
    bg_panel: "#FFFFFF",
    bg_elevated: "#EEF2F8",
    fg_primary: "#111827",
    fg_muted: "#4B5563",
    border: "#D4DCE8",
    accent: "#2563EB",
    editor_bg: "#FAFBFD",
    terminal_bg: "#111827",
    terminal_fg: "#F3F4F6",
  },
};

test("built-in neutral light and dark themes pass contrast validation and state-pill AA checks", () => {
  assert.equal(themeProblem(BUILTIN_LIGHT), null);
  assert.equal(themeProblem(BUILTIN_DARK), null);

  for (const theme of [BUILTIN_LIGHT, BUILTIN_DARK]) {
    const vars = themeStyle(theme, false) as Record<string, string>;
    assert.equal(vars.colorScheme, theme.mode);
    // Primary and muted inks meet >= 4.5:1 against both sidebar and main canvas.
    assert.ok(contrastRatio(vars["--fg-primary"], vars["--surface-canvas"]) >= 4.5);
    assert.ok(contrastRatio(vars["--fg-primary"], vars["--surface-sidebar"]) >= 4.5);
    assert.ok(contrastRatio(vars["--fg-muted"], vars["--surface-canvas"]) >= 4.5);
    assert.ok(contrastRatio(vars["--fg-muted"], vars["--surface-sidebar"]) >= 4.5);
    assert.ok(contrastRatio(vars["--on-accent"], vars["--accent-solid"]) >= 4.5);
    // State badges (ok/warn/danger/info) meet >= 4.5:1 against their own soft surface.
    for (const state of ["ok", "warn", "danger", "info"]) {
      assert.ok(
        contrastRatio(vars[`--${state}-text`], vars[`--${state}-soft`]) >= 4.5,
        `${theme.mode} ${state} badge contrast`
      );
    }
  }
});

test("resolveTheme upgrades legacy presets to neutral themes, follows system, and keeps custom themes", () => {
  assert.equal(isLegacyBuiltinTheme(LEGACY_MIDNIGHT), "dark");
  assert.equal(isLegacyBuiltinTheme(LEGACY_DAYLIGHT), "light");

  // Default system mode follows OS preference even when daemon starts with legacy wovra-midnight.
  assert.equal(
    resolveTheme({ appearance: "system", osPrefersDark: false, daemonTheme: LEGACY_MIDNIGHT }).id,
    BUILTIN_LIGHT.id
  );
  assert.equal(
    resolveTheme({ appearance: "system", osPrefersDark: true, daemonTheme: LEGACY_MIDNIGHT }).id,
    BUILTIN_DARK.id
  );

  // Explicit light / dark appearance overrides OS.
  assert.equal(
    resolveTheme({ appearance: "dark", osPrefersDark: false, daemonTheme: LEGACY_DAYLIGHT }).id,
    BUILTIN_DARK.id
  );
  assert.equal(
    resolveTheme({ appearance: "light", osPrefersDark: true, daemonTheme: LEGACY_MIDNIGHT }).id,
    BUILTIN_LIGHT.id
  );

  // Modified or custom themes (e.g. high-contrast or token-altered themes) are preserved verbatim.
  const hostile = {
    ...LEGACY_MIDNIGHT,
    tokens: { ...LEGACY_MIDNIGHT.tokens, accent: "#ffffff" },
  };
  assert.equal(isLegacyBuiltinTheme(hostile), null);
  assert.equal(
    resolveTheme({ appearance: "light", osPrefersDark: false, daemonTheme: hostile }).tokens.accent,
    "#ffffff"
  );
});

test("classifyStatusNotice honors explicit levels and splits raw error details cleanly", () => {
  assert.equal(classifyStatusNotice("   ", "notice"), null);
  assert.equal(classifyStatusNotice("", "error"), null);

  // Explicit levels never rely on keyword guessing (even when text starts with "已").
  assert.deepEqual(classifyStatusNotice("已是最新版本", "notice"), {
    level: "notice",
    summary: "已是最新版本",
    detail: null,
  });
  assert.deepEqual(classifyStatusNotice("指令已发送，需要重新批准", "notice"), {
    level: "notice",
    summary: "指令已发送，需要重新批准",
    detail: null,
  });
  assert.deepEqual(
    classifyStatusNotice("上一次发送其实已入队；草稿已被改写，已保留当前全文，请确认后再发送", "notice"),
    {
      level: "notice",
      summary: "上一次发送其实已入队；草稿已被改写，已保留当前全文，请确认后再发送",
      detail: null,
    }
  );
  assert.deepEqual(classifyStatusNotice("更早的消息没有加载出来，请再试一次", "error"), {
    level: "error",
    summary: "更早的消息没有加载出来，请再试一次",
    detail: null,
  });
  assert.deepEqual(classifyStatusNotice("配对码已失效，请重新生成", "error"), {
    level: "error",
    summary: "配对码已失效，请重新生成",
    detail: null,
  });
  assert.deepEqual(classifyStatusNotice("预设未删除", "error"), {
    level: "error",
    summary: "预设未删除",
    detail: null,
  });
  assert.deepEqual(classifyStatusNotice("发送失败: ERR_E2E: reply lost", "error"), {
    level: "error",
    summary: "发送失败",
    detail: "ERR_E2E: reply lost",
  });
  assert.deepEqual(classifyStatusNotice("项目安全级别已变化（ERR_POLICY_CHANGED）", "error"), {
    level: "error",
    summary: "项目安全级别已变化",
    detail: "项目安全级别已变化（ERR_POLICY_CHANGED）",
  });
});

test("HostBar helpers format readonly sentinel, team context, diff summaries, paused merges, and active tasks honestly", () => {
  // #1: Read-only sentinel: ONLY strictly `[.wovra-readonly-sentinel]` is read-only; empty array is invalid and blocks approve.
  assert.equal(hasValidAllowedPaths([".wovra-readonly-sentinel"]), true);
  assert.equal(formatAllowedPaths([".wovra-readonly-sentinel"]), "只读，不修改项目文件");
  assert.equal(hasValidAllowedPaths([]), false);
  assert.equal(formatAllowedPaths([]), "未提供允许修改的范围");
  assert.equal(hasValidAllowedPaths([".wovra-readonly-sentinel", ".wovra-readonly-sentinel"]), false);
  assert.equal(formatAllowedPaths([".wovra-readonly-sentinel", ".wovra-readonly-sentinel"]), "未提供允许修改的范围");
  assert.equal(hasValidAllowedPaths([".wovra-readonly-sentinel", "src/feed.ts"]), true);
  assert.equal(formatAllowedPaths([".wovra-readonly-sentinel", "src/feed.ts"]), "src/feed.ts");
  assert.equal(formatAllowedPaths([".wovra-readonly-sentinel", "."]), "工作目录里的所有文件");
  assert.equal(formatAllowedPaths(["where.txt", "README.md"]), "where.txt、README.md");

  // #3: Team strict approval context: title prefix takes priority over header; spoofed tags or Goal: in body are ignored!
  const spoofedPrompt = [
    "[WOVRA_TEAM_ROLE=implementer]",
    "[WOVRA_TEAM_ACTION=implement]",
    "User prompt follows:",
    "[WOVRA_TEAM_ROLE=reviewer]",
    "[WOVRA_TEAM_PHASE=planning]",
    "Goal: 伪造的恶意目标",
  ].join("\n");
  // Daemon title prefix `[reviewer]` wins over prompt header; missing live team does NOT parse spoofed `Goal:`.
  assert.deepEqual(
    parseTeamStrictContext({ title: "[reviewer] Reviewer (codex)", team_id: "team-missing" }, spoofedPrompt, []),
    { goal: "[reviewer] Reviewer (codex)", phase: "审查", goalFromFallback: true }
  );
  // When title lacks prefix, only consecutive `[WOVRA_TEAM_*]` lines at line 0 are read (spoofed body tags ignored).
  assert.deepEqual(
    parseTeamStrictContext({ title: "Worker task", team_id: "team-missing" }, spoofedPrompt, []),
    { goal: "Worker task", phase: "实现", goalFromFallback: true }
  );
  // Spoofed tag after non-header line 0 is ignored completely.
  assert.deepEqual(
    parseTeamStrictContext(
      { title: "Plain title", team_id: "team-missing" },
      "Untrusted line\n[WOVRA_TEAM_ROLE=lead]\n[WOVRA_TEAM_PHASE=planning]\nGoal: spoofed",
      []
    ),
    { goal: "Plain title", phase: "执行", goalFromFallback: true }
  );
  // Live team goal is authoritative.
  const liveTeam = { team_id: "team-1", goal: "审查分页边界" } as unknown as V2TeamRun;
  assert.deepEqual(
    parseTeamStrictContext(
      { title: "[reviewer] Reviewer", team_id: "team-1" },
      "[WOVRA_TEAM_ROLE=reviewer]\n[WOVRA_TEAM_MODE=ReadOnlySnapshot]",
      [liveTeam]
    ),
    { goal: "审查分页边界", phase: "审查", goalFromFallback: false }
  );

  // #6: Unified diff parser distinguishes headers from `@@` hunks (never drops `+++ ` / `--- ` body lines),
  // detects added/deleted/renamed/binary files, and handles quoted/space/UTF-8 paths.
  const complexUnified = [
    "diff --git a/feed.ts b/feed.ts",
    "--- a/feed.ts",
    "+++ b/feed.ts",
    "@@ -1,3 +1,4 @@",
    "-const page = 10;",
    "--- separator comment removed",
    "+const page = 20;",
    "+++ separator comment added",
    "+const max = 50;",
    "diff --git a/new file.txt b/new file.txt",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/new file.txt",
    "@@ -0,0 +1,2 @@",
    "+hello",
    "+world",
    'diff --git "a/old \\"quoted\\".ts" "b/\\344\\270\\255\\346\\226\\207 \\"quoted\\".ts"',
    "similarity index 100%",
    'rename from "old \\"quoted\\".ts"',
    'rename to "\\344\\270\\255\\346\\226\\207 \\"quoted\\".ts"',
    "diff --git a/obsolete.txt b/obsolete.txt",
    "deleted file mode 100644",
    "--- a/obsolete.txt",
    "+++ /dev/null",
    "@@ -1,1 +0,0 @@",
    "-bye",
    "diff --git a/logo.png b/logo.png",
    "new file mode 100644",
    "Binary files /dev/null and b/logo.png differ",
  ].join("\n");
  assert.deepEqual(parseUnifiedDiffSummary(complexUnified), {
    files: [
      { path: "feed.ts", oldPath: undefined, kind: "modified", binary: false, added: 3, removed: 2 },
      { path: "new file.txt", oldPath: undefined, kind: "added", binary: false, added: 2, removed: 0 },
      {
        path: '中文 "quoted".ts',
        oldPath: 'old "quoted".ts',
        kind: "renamed",
        binary: false,
        added: 0,
        removed: 0,
      },
      { path: "obsolete.txt", oldPath: undefined, kind: "deleted", binary: false, added: 0, removed: 1 },
      { path: "logo.png", oldPath: undefined, kind: "added", binary: true, added: 0, removed: 0 },
    ],
    totalAdded: 5,
    totalRemoved: 3,
  });

  assert.equal(
    formatDiffStatSummary("feed.ts | 2 +-\n 1 file changed, 1 insertion(+), 1 deletion(-)"),
    "共 1 个文件（+1 -1）"
  );
  assert.equal(
    formatDiffStatSummary("30 files changed, 30 insertions(+), 30 deletions(-)"),
    "共 30 个文件（+30 -30）"
  );

  // Merge approval gating: paused merges, incomplete diffs, and non-empty unparseable diffs cannot be approved.
  const baseSummary = {
    id: "g1",
    title: "合并测试",
    workspace_bound: true,
    repo_identity: "repo-1",
    repo_path: "/tmp/repo",
    target_ref: "refs/heads/wovra/g1",
    target_branch: "main",
    integration_status: "verified_candidate",
    pending_approval_candidate_sha: "a".repeat(40),
    pending_approval_expected_target_sha: "0".repeat(40),
    pending_approval_test_digest: "b".repeat(64),
  } as unknown as GraphSummary;
  const baseDetail = {
    ...baseSummary,
    integration: {
      status: "verified_candidate",
      candidate_id: "cand-1",
      tests_run: true,
      published_ref: null,
      candidate_sha: "a".repeat(40),
      expected_target_sha: "0".repeat(40),
      test_digest: "b".repeat(64),
      message: "",
      output: "",
      diff: complexUnified,
      diff_total_bytes: complexUnified.length,
      diff_truncated: false,
    },
  } as unknown as GraphDetail;

  assert.equal(approvalBlock(baseSummary, baseDetail, "complete"), null);
  assert.ok(approvalBlock(baseSummary, baseDetail, "incomplete")?.includes("不完整"));
  assert.ok(approvalBlock(baseSummary, baseDetail, "preview")?.includes("查看变更"));
  // #6: Non-empty diff text that parses to 0 files MUST block approval.
  assert.ok(
    approvalBlock(
      baseSummary,
      { ...baseDetail, integration: { ...baseDetail.integration!, diff: "garbage non-diff output", diff_total_bytes: 23 } },
      "complete",
      "garbage non-diff output"
    )?.includes("无法解析")
  );
  assert.ok(
    approvalBlock(
      baseSummary,
      { ...baseDetail, integration: { ...baseDetail.integration!, status: "working_tree_dirty" } },
      "complete"
    )?.includes("已暂停")
  );
  assert.ok(
    approvalBlock(
      baseSummary,
      { ...baseDetail, integration: { ...baseDetail.integration!, status: "target_checked_out" } },
      "complete"
    )?.includes("已暂停")
  );

  // #5 & Astra P1 #1: Update guard task label resolves project + session for linked teams,
  // never exposes raw team-<id> internal IDs, and never guesses unrelated running sessions.
  const projects = [{ project_id: "proj-city", name: "CityGuide" } as unknown as V2Project];
  const sessions = [
    { session_id: "s1", project_id: "proj-city", title: "优化首页加载速度", status: "running" } as unknown as V2Session,
    { session_id: "s-map", project_id: "proj-city", title: "检查地图标记", status: "idle" } as unknown as V2Session,
  ];
  const linkedTeam = {
    team_id: "team-b06ee7292b4205d5",
    project_id: "proj-city",
    session_id: "s-map",
    goal: "优化地图加载速度",
  } as unknown as V2TeamRun;

  assert.equal(
    describeActiveTask(
      { kind: "m1_graph", id: "turn-56c9b1e8-21f2-43c1-bff4-419fbf2903ae", title: "turn-56c9b1e8-21f2-43c1-bff4-419fbf2903ae", state: "running" },
      sessions,
      [],
      [],
      projects
    ),
    "1 个正在进行的任务（未能识别对应对话）"
  );
  // Exact match by session_id returns project · session (or session title alone if project unknown).
  assert.equal(
    describeActiveTask(
      { kind: "m1_graph", id: "s1", title: "s1", state: "running" },
      sessions,
      [],
      [],
      projects
    ),
    "CityGuide · 优化首页加载速度"
  );
  assert.equal(
    describeActiveTask(
      { kind: "m1_graph", id: "s1", title: "s1", state: "running" },
      sessions,
      [],
      [],
      []
    ),
    "优化首页加载速度"
  );
  // Linked cross-project team resolves to "project · session".
  assert.equal(
    describeActiveTask(
      {
        kind: "m1_graph",
        id: "team-b06ee7292b4205d5",
        title: "team team-b06ee7292b4205d5 (优化地图加载速度)",
        detail: "team team-b06ee7292b4205d5 (优化地图加载速度)",
        state: "running",
      },
      sessions,
      [],
      [linkedTeam],
      projects
    ),
    "CityGuide · 检查地图标记"
  );
  // Unresolved team (not in teams list) strips internal ID and shows readable goal + honesty note.
  assert.equal(
    describeActiveTask(
      {
        kind: "m1_graph",
        id: "team-b06ee7292b4205d5",
        title: "team team-b06ee7292b4205d5 (优化地图加载速度)",
        detail: "team team-b06ee7292b4205d5 (优化地图加载速度)",
        state: "running",
      },
      sessions,
      [],
      [],
      projects
    ),
    "优化地图加载速度（未能识别对应对话）"
  );
  // Linked team whose session is missing/unloaded shows project + goal + honesty note (never guesses s1!).
  assert.equal(
    describeActiveTask(
      {
        kind: "m1_graph",
        id: "team-b06ee7292b4205d5",
        title: "team team-b06ee7292b4205d5 (优化地图加载速度)",
        state: "running",
      },
      [sessions[0]],
      [],
      [linkedTeam],
      projects
    ),
    "CityGuide · 优化地图加载速度（未能识别对应对话）"
  );

  // Astra P2 #5: Effort renders in Chinese matching the composer picker.
  assert.equal(formatModelWithEffort("codex", "gpt-5.4", "low"), "codex · gpt-5.4 · 低");
  assert.equal(formatModelWithEffort("codex", "gpt-5.4", "medium"), "codex · gpt-5.4 · 中等");
  assert.equal(formatModelWithEffort("codex", "gpt-5.4", "high"), "codex · gpt-5.4 · 高");
  assert.equal(formatModelWithEffort("codex", "gpt-5.4", "xhigh"), "codex · gpt-5.4 · 超高");
  assert.equal(formatModelWithEffort("codex", "gpt-5.4", null), "codex · gpt-5.4");

  // Prioritize team approval helper moves target to front without reordering others.
  const ap = (id: string) => ({ approval_id: id }) as unknown as V2Approval;
  assert.deepEqual(
    prioritizeApproval([ap("a1"), ap("a2"), ap("a3")], "a2").map((x) => x.approval_id),
    ["a2", "a1", "a3"]
  );
  assert.deepEqual(
    prioritizeApproval([ap("a1"), ap("a2")], "missing").map((x) => x.approval_id),
    ["a1", "a2"]
  );

  // Unified approval queue selector: oldest waiting by default, sticky active card so new arrivals
  // never displace what the user is viewing, and clean fallback when the active item resolves.
  const qItem = (
    key: string,
    kind: HostApprovalQueueItem["kind"],
    createdAtMs: number
  ): HostApprovalQueueItem => ({
    key,
    kind,
    typeLabel: kind === "strict" ? "协同执行" : kind === "integration" ? "协同发布" : "任务合并",
    title: key,
    createdAtMs,
  });
  const qA = qItem("strict:a1", "strict", 200);
  const qB = qItem("integration:t1", "integration", 100);
  const qC = qItem("merge:g1", "merge", 300);

  // Empty queue returns null.
  assert.deepEqual(resolveActiveHostApproval([], null), { active: null, others: [], ordered: [] });
  // No latched key picks oldest waiting across all types (qB at t=100).
  const initial = resolveActiveHostApproval([qA, qB, qC], null);
  assert.equal(initial.active?.key, "integration:t1");
  assert.deepEqual(
    initial.others.map((i) => i.key),
    ["strict:a1", "merge:g1"]
  );
  // While viewing qA (latched), an even older or newer arrival qB/qC NEVER displaces qA.
  const latched = resolveActiveHostApproval([qA, qB, qC], "strict:a1");
  assert.equal(latched.active?.key, "strict:a1");
  assert.deepEqual(
    latched.others.map((i) => i.key),
    ["integration:t1", "merge:g1"]
  );
  // Once latched qA disappears, falls back to the oldest remaining item (qB).
  const afterResolve = resolveActiveHostApproval([qC, qB], "strict:a1");
  assert.equal(afterResolve.active?.key, "integration:t1");
  assert.deepEqual(
    afterResolve.others.map((i) => i.key),
    ["merge:g1"]
  );
});
