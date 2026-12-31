import assert from "node:assert/strict";
import test from "node:test";
import { featureNameUnder, featureText, isPlanFor, sharedGoal } from "../src/renderer/teamFeatures";

test("a title that was cut keeps the way to all of it", () => {
  const description = "请为文章列表补充一组分页回归测试。\n\n覆盖断网和重试。";
  assert.deepEqual(featureText({ title: "请为文章列表补", description }), {
    name: "请为文章列表补…",
    full: description,
    isCut: true,
  });
  assert.deepEqual(featureText({ title: "登录", description: "修复会话过期" }), {
    name: "登录",
    full: "修复会话过期",
    isCut: false,
  });
  assert.deepEqual(featureText({ title: "登录", description: "登录" }), { name: "登录", full: null, isCut: false });
});

test("numbered features are named in the user's language and the goal is told once", () => {
  const goal = "实现 2 个功能";
  const features = [1, 2].map((i) => ({ title: `Feature ${i}`, description: `Feature ${i} of: ${goal}` }));
  assert.deepEqual(features.map((f) => featureText(f).name), ["第 1 项", "第 2 项"]);
  assert.equal(features.every((f) => featureText(f).full === null), true);
  assert.equal(sharedGoal(features), goal);
  // What the user called "Feature 1" stays as it was written.
  assert.equal(featureText({ title: "Feature 1", description: "Feature 1" }).name, "Feature 1");
});

test("a feature that is the whole goal does not repeat it under the goal", () => {
  const goal = "请为文章列表补充测试";
  assert.equal(featureNameUnder(goal, { title: "请为文章", description: goal }, 0), "第 1 项");
  assert.equal(featureNameUnder(goal, { title: "登录", description: "登录" }, 0), "登录");
});

test("a plan belongs only to the text it was made for", () => {
  assert.equal(isPlanFor("实现登录", " 实现登录\n"), true);
  assert.equal(isPlanFor("实现登录", "实现登录和注册"), false);
  assert.equal(isPlanFor("用 [redacted] 推送，再测试", "用 ghp_0123456789 推送，再测试"), true);
  assert.equal(isPlanFor("用 [redacted] 推送，再测试", "用 ghp_0123456789 推送，再发布"), false);
  assert.equal(isPlanFor("a[redacted]b[redacted]c", "a1b2c"), true);
  assert.equal(isPlanFor("a[redacted]b[redacted]c", "a12c"), false);
});
