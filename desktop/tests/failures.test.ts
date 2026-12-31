import assert from "node:assert/strict";
import test from "node:test";
import { describeFailure } from "../src/renderer/failures";

test("a known failure is told in the user's words, with a way out, and keeps the original", () => {
  const raw = "没有切换：当前目录里没有这个模型（ERR_MODEL_NOT_IN_CATALOG）";
  assert.deepEqual(describeFailure(raw), { text: "你的账号不能使用这个模型", action: "model", detail: raw });
  assert.equal(describeFailure("ERR_LOGIN_EXPIRED: token").action, "login");
  assert.equal(describeFailure("provider is not signed in").action, "login");
});

test("no code or foreign output is put in front of the user", () => {
  for (const raw of ["ERR_SOMETHING_NEW: panic at 0x1", "exit status 3\nstack trace", "segfault", ""]) {
    const failure = describeFailure(raw, "没有完成");
    assert.equal(failure.text, "没有完成");
    assert.equal(failure.detail, raw);
  }
  // Translated by the shared table only: its code goes to the details as well.
  assert.equal(describeFailure("ERR_PROJECT_ARCHIVED: x").text, "这个项目已归档");
});

test("a sentence written for the user is shown as it is", () => {
  assert.equal(describeFailure("没有找到模型「abc」").text, "没有找到模型「abc」");
});

test("the cause is found inside an error that wraps it", () => {
  const raw = "ERR_PREFLIGHT_BLOCKED: ERR_PROVIDER_NOT_AUTHENTICATED: claude-code is not signed in";
  assert.equal(describeFailure(raw).action, "login");
});
