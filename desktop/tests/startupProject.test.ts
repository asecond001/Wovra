import assert from "node:assert/strict";
import test from "node:test";
import { classifyStatusNotice } from "../src/renderer/App";
import {
  filterStartupProjects,
  lastProjectStorageKey,
  lastSessionStorageKey,
  pickTargetSessionForProject,
  rankStartupProjects,
  readStoredLastSessionId,
  shortenProjectPath,
  shouldShowStartupProjectChooser,
} from "../src/renderer/startupProjectState";
import type { V2Project, V2Session } from "../src/shared/types";

function makeProject(overrides: Partial<V2Project> & { project_id: string }): V2Project {
  return {
    name: "Demo",
    repo_path: "/Users/alice/Projects/demo",
    git_root: "/Users/alice/Projects/demo",
    default_branch: "main",
    repo_identity: "git:demo",
    sensitivity: "standard",
    subscription_mode: "smooth_attended",
    default_harness: "codex",
    default_model: null,
    default_effort: null,
    sort_order: 0,
    collapsed: false,
    archived: false,
    version: 1,
    created_at_ms: 1_000,
    updated_at_ms: 1_000,
    ...overrides,
  };
}

function makeSession(
  overrides: Partial<V2Session> & { session_id: string; project_id: string }
): V2Session {
  return {
    title: "新对话",
    harness: "codex",
    model: null,
    effort: null,
    branch_name: "main",
    worktree_path: null,
    status: "idle",
    imported_from: null,
    external_session_id: null,
    archived: false,
    version: 1,
    runtime_version: 1,
    created_at_ms: 1_000,
    updated_at_ms: 1_000,
    last_turn_at_ms: null,
    ...overrides,
  };
}

test("shouldShowStartupProjectChooser triggers on cold start and respects Landing, paired-remote, and post-selection", () => {
  const defaultProject = makeProject({ project_id: "proj-default", name: "Wovra" });

  // Cold start in local Home mode with workspace ready
  assert.equal(
    shouldShowStartupProjectChooser({
      pairedRemote: false,
      workspaceKnown: true,
      landingWillShow: false,
      projects: [defaultProject],
      alreadyChosen: false,
    }),
    true
  );

  // Cold start with zero projects still shows chooser empty state
  assert.equal(
    shouldShowStartupProjectChooser({
      pairedRemote: false,
      workspaceKnown: true,
      landingWillShow: false,
      projects: [],
      alreadyChosen: false,
    }),
    true
  );

  // Does not open before workspace metadata is loaded
  assert.equal(
    shouldShowStartupProjectChooser({
      pairedRemote: false,
      workspaceKnown: false,
      landingWillShow: false,
      projects: [defaultProject],
      alreadyChosen: false,
    }),
    false
  );

  // Never opens in paired-remote mode
  assert.equal(
    shouldShowStartupProjectChooser({
      pairedRemote: true,
      workspaceKnown: true,
      landingWillShow: false,
      projects: [defaultProject],
      alreadyChosen: false,
    }),
    false
  );

  // Never stacks over Landing onboarding on fresh install
  assert.equal(
    shouldShowStartupProjectChooser({
      pairedRemote: false,
      workspaceKnown: true,
      landingWillShow: true,
      projects: [defaultProject],
      alreadyChosen: false,
    }),
    false
  );

  // Does not auto-reopen once user already chose a project in this app launch
  assert.equal(
    shouldShowStartupProjectChooser({
      pairedRemote: false,
      workspaceKnown: true,
      landingWillShow: false,
      projects: [defaultProject],
      alreadyChosen: true,
    }),
    false
  );
});

test("shortenProjectPath shortens home prefixes and deep nested paths across platforms", () => {
  assert.equal(shortenProjectPath("/Users/alice/Projects/Wovra"), "~/Projects/Wovra");
  assert.equal(shortenProjectPath("/Users/alice/"), "~");
  assert.equal(shortenProjectPath("/home/bob/work/app"), "~/work/app");
  assert.equal(shortenProjectPath("/home/bob"), "~");
  assert.equal(shortenProjectPath("C:\\Users\\alice\\src\\app\\"), "~\\src\\app");
  assert.equal(shortenProjectPath("C:\\Users\\alice"), "~");
  assert.equal(shortenProjectPath("/Users/alice/a/b/c/d/my-repo"), "~/…/d/my-repo");
  assert.equal(shortenProjectPath("/var/folders/xx/yy/zz/my-repo"), "/var/…/zz/my-repo");
  assert.equal(shortenProjectPath("D:\\work\\org\\team\\sub\\repo"), "D:\\…\\sub\\repo");
  assert.equal(shortenProjectPath("/"), "/");
  assert.equal(shortenProjectPath("C:\\"), "C:\\");
  assert.equal(shortenProjectPath("   "), "");
});

test("rankStartupProjects excludes archived projects/sessions, promotes lastProjectId, and orders by activity", () => {
  const projA = makeProject({
    project_id: "proj-a",
    name: "Alpha",
    repo_path: "/Users/alice/Projects/alpha",
    default_branch: "main",
    updated_at_ms: 2_000,
    sort_order: 2,
  });
  const projB = makeProject({
    project_id: "proj-b",
    name: "Beta",
    repo_path: "/Users/alice/Projects/beta",
    default_branch: "develop",
    sensitivity: "high_sensitivity",
    updated_at_ms: 3_000,
    sort_order: 1,
  });
  const projC = makeProject({
    project_id: "proj-c",
    name: "Gamma",
    repo_path: "/Users/alice/Projects/gamma",
    default_branch: "   ",
    updated_at_ms: 1_500,
    sort_order: 0,
  });
  const projArchived = makeProject({
    project_id: "proj-archived",
    name: "Old Archived",
    repo_path: "/Users/alice/Projects/old",
    archived: true,
    updated_at_ms: 99_000,
  });

  const sessions = [
    makeSession({ session_id: "s-a1", project_id: "proj-a", updated_at_ms: 5_000 }),
    makeSession({ session_id: "s-a2", project_id: "proj-a", updated_at_ms: 4_000, archived: true }),
    makeSession({ session_id: "s-c1", project_id: "proj-c", updated_at_ms: 8_000, last_turn_at_ms: 9_000 }),
    makeSession({ session_id: "s-c2", project_id: "proj-c", updated_at_ms: 7_000 }),
    makeSession({ session_id: "s-arch", project_id: "proj-archived", updated_at_ms: 100_000 }),
  ];

  // With lastProjectId = proj-b -> Beta promoted first even though Gamma has newer session activity
  const rankedWithLast = rankStartupProjects([projA, projB, projC, projArchived], sessions, "proj-b");
  assert.deepEqual(
    rankedWithLast.map((r) => r.projectId),
    ["proj-b", "proj-c", "proj-a"]
  );
  assert.equal(rankedWithLast[0]!.isLastUsed, true);
  assert.equal(rankedWithLast[0]!.isHighSensitivity, true);
  assert.equal(rankedWithLast[0]!.sessionCount, 0);
  assert.equal(rankedWithLast[0]!.defaultBranch, "develop");
  assert.equal(rankedWithLast[0]!.displayPath, "~/Projects/beta");

  assert.equal(rankedWithLast[1]!.isLastUsed, false);
  assert.equal(rankedWithLast[1]!.sessionCount, 2);
  assert.equal(rankedWithLast[1]!.lastActiveAtMs, 9_000);
  assert.equal(rankedWithLast[1]!.defaultBranch, null);

  assert.equal(rankedWithLast[2]!.sessionCount, 1); // archived session excluded
  assert.equal(rankedWithLast[2]!.lastActiveAtMs, 5_000);

  // When lastProjectId points to an archived or missing project, fall back to activity ranking
  const rankedNoMatch = rankStartupProjects(
    [projA, projB, projC, projArchived],
    sessions,
    "proj-archived"
  );
  assert.deepEqual(
    rankedNoMatch.map((r) => r.projectId),
    ["proj-c", "proj-a", "proj-b"]
  );
  assert.ok(rankedNoMatch.every((r) => r.isLastUsed === false));
});

test("rankStartupProjects handles empty lists, proj-default, and blank names cleanly", () => {
  assert.deepEqual(rankStartupProjects([], [], null), []);
  assert.deepEqual(
    rankStartupProjects([makeProject({ project_id: "proj-1", archived: true })], [], "proj-1"),
    []
  );

  const seed = makeProject({
    project_id: "proj-default",
    name: "   ",
    repo_path: "/Users/alice/Projects/MyRepo",
  });
  const unnamed = makeProject({
    project_id: "proj-empty",
    name: "",
    repo_path: "",
  });
  const ranked = rankStartupProjects([seed, unnamed], [], null);
  assert.equal(ranked.find((r) => r.projectId === "proj-default")?.name, "MyRepo");
  assert.equal(ranked.find((r) => r.projectId === "proj-empty")?.name, "未命名项目");
});

test("filterStartupProjects performs case-insensitive filtering by name and path without leaking internal IDs", () => {
  const ranked = rankStartupProjects(
    [
      makeProject({
        project_id: "proj-default",
        name: "新闻中心",
        repo_path: "/Users/alice/Projects/NewsHub",
      }),
      makeProject({
        project_id: "proj-2",
        name: "CityGuide",
        repo_path: "/Users/alice/Work/city-guide",
      }),
    ],
    [],
    "proj-default"
  );

  assert.equal(filterStartupProjects(ranked, "").length, 2);
  assert.equal(filterStartupProjects(ranked, "   ").length, 2);
  assert.deepEqual(
    filterStartupProjects(ranked, "city").map((r) => r.projectId),
    ["proj-2"]
  );
  assert.deepEqual(
    filterStartupProjects(ranked, "新闻").map((r) => r.projectId),
    ["proj-default"]
  );
  assert.deepEqual(
    filterStartupProjects(ranked, "~/projects/newshub").map((r) => r.projectId),
    ["proj-default"]
  );
  assert.deepEqual(
    filterStartupProjects(ranked, "/users/alice/work").map((r) => r.projectId),
    ["proj-2"]
  );
  // Internal IDs are not surfaced or matched
  assert.deepEqual(filterStartupProjects(ranked, "proj-default"), []);
});

test("pickTargetSessionForProject picks remembered session in project, else latest active, else null", () => {
  const sessions = [
    makeSession({ session_id: "s-a1", project_id: "proj-a", updated_at_ms: 2_000 }),
    makeSession({ session_id: "s-a2", project_id: "proj-a", updated_at_ms: 5_000 }),
    makeSession({ session_id: "s-a3", project_id: "proj-a", updated_at_ms: 9_000, archived: true }),
    makeSession({ session_id: "s-b1", project_id: "proj-b", updated_at_ms: 3_000, last_turn_at_ms: 8_000 }),
    makeSession({ session_id: "s-b2", project_id: "proj-b", updated_at_ms: 6_000 }),
    makeSession({ session_id: "s-c1", project_id: "proj-c", updated_at_ms: 4_000, archived: true }),
  ];

  // Prefers lastSessionId when it belongs to projectId and is active
  assert.equal(pickTargetSessionForProject(sessions, "proj-a", "s-a1")?.session_id, "s-a1");

  // Ignores archived lastSessionId and picks latest active session in projectId
  assert.equal(pickTargetSessionForProject(sessions, "proj-a", "s-a3")?.session_id, "s-a2");

  // Ignores lastSessionId belonging to another project and picks most recently active (considering last_turn_at_ms)
  assert.equal(pickTargetSessionForProject(sessions, "proj-b", "s-a1")?.session_id, "s-b1");

  // Returns null when project has only archived sessions or no sessions at all
  assert.equal(pickTargetSessionForProject(sessions, "proj-c", "s-c1"), null);
  assert.equal(pickTargetSessionForProject(sessions, "proj-empty", null), null);
});

test("lastProjectStorageKey and lastSessionStorageKey isolate keys per account and workspace", () => {
  const k1 = lastProjectStorageKey({ accountId: "local", workspace: "w1" });
  const k2 = lastProjectStorageKey({ accountId: "local", workspace: "w2" });
  const k3 = lastProjectStorageKey({ accountId: "work", workspace: "w1" });
  assert.notEqual(k1, k2);
  assert.notEqual(k1, k3);
  assert.notEqual(k2, k3);

  assert.equal(
    lastSessionStorageKey({ accountId: "local", workspace: "w1" }),
    'wovra.last-session/["local","w1"]'
  );
  // Safe in Node and when localStorage throws
  assert.equal(readStoredLastSessionId({ accountId: "local", workspace: "w1" }), null);
  const prevWindow = (globalThis as { window?: unknown }).window;
  try {
    (globalThis as { window?: unknown }).window = {
      localStorage: {
        getItem() {
          throw new Error("storage blocked");
        },
      },
    };
    assert.equal(readStoredLastSessionId({ accountId: "local", workspace: "w1" }), null);
  } finally {
    if (prevWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      (globalThis as { window?: unknown }).window = prevWindow;
    }
  }
});

test("startup project chooser error notices split into concise summary and expandable detail", () => {
  assert.deepEqual(
    classifyStatusNotice("打开项目失败: ERR_PROJECT_ARCHIVED", "error"),
    { level: "error", summary: "打开项目失败", detail: "ERR_PROJECT_ARCHIVED" }
  );
  assert.deepEqual(
    classifyStatusNotice("添加项目失败: permission denied", "error"),
    { level: "error", summary: "添加项目失败", detail: "permission denied" }
  );
});
