import assert from "node:assert/strict";
import { test } from "node:test";
import { describeChoice, groupConversations } from "../src/renderer/deviceChoice";

const session = (session_id: string, project_id: string, title: string, at = 1_000) => ({
  session_id,
  project_id,
  title,
  last_turn_at_ms: at,
  updated_at_ms: at,
});
const projects = [
  { project_id: "p1", name: "NewsHub" },
  { project_id: "p2", name: "PhotoMap" },
];
const sessions = [
  session("a", "p1", "检查地图"),
  session("b", "p2", "检查地图"),
  session("c", "p2", "导出", 1_000),
  session("d", "p2", "导出", 9_000_000),
];
const only = (...ids: string[]) => ({ all: false, sessions: ids, confirmAll: false });

test("conversations of the same name are told apart by their project", () => {
  const groups = groupConversations(sessions, projects, []);
  assert.deepEqual(groups.map((g) => [g.name, g.items.map((i) => i.id)]), [
    ["NewsHub", ["a"]],
    ["PhotoMap", ["b", "c", "d"]],
  ]);
  assert.equal(describeChoice(only("b"), groups), "PhotoMap「检查地图」");
  assert.equal(describeChoice(only("a", "b"), groups), "NewsHub「检查地图」、PhotoMap「检查地图」");
  assert.equal(describeChoice(only("a", "b", "c"), groups), "3 个对话，NewsHub 1 个、PhotoMap 2 个");
});

test("conversations of the same name in one project do not look the same", () => {
  const [, map] = groupConversations(sessions, projects, []);
  assert.notEqual(map.items[1].label, map.items[2].label);
});

test("what is allowed but not listed is neither dropped nor hidden", () => {
  const groups = groupConversations(sessions, projects, ["main", "a", "old"]);
  assert.deepEqual(groups.at(-1), {
    id: "",
    name: "不属于项目",
    items: [
      { id: "main", label: "主对话" },
      { id: "old", label: "old" },
    ],
  });
  assert.equal(describeChoice(only("main"), groups), "「主对话」");
  // Projects that could not be read cost the names only.
  assert.equal(groupConversations(sessions, [], [])[0].name, "其他项目");
});

test("nothing and everything are said as such", () => {
  const groups = groupConversations(sessions, projects, []);
  assert.equal(describeChoice(only(), groups), "没有选择对话");
  assert.equal(describeChoice({ ...only("a"), all: true }, groups), "全部对话，包括以后新建的对话");
});
