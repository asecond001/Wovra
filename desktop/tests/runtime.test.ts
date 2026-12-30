import assert from "node:assert/strict";
import { test } from "node:test";
import {
  bindRuntimeError,
  canChoose,
  describeResolution,
  harnessNote,
  modelLabel,
  needsRuntime,
  NO_SESSION,
  pickSession,
  refusalText,
  strictReplacement,
  taskRuntime,
  visibleRuntimeError,
  visibleSessions,
} from "../src/renderer/runtime";
import type {
  V2AliasResolution,
  V2HarnessDescriptor,
  V2ModelDescriptor,
  V2Project,
  V2RuntimeCatalog,
  V2Session,
} from "../src/shared/types";

const sessions = (...ids: string[]) => ids.map((session_id) => ({ session_id }) as V2Session);

test("only a conversation that exists is shown", () => {
  assert.equal(pickSession(sessions("a", "main", "b"), "b"), "b");
  assert.equal(pickSession(sessions("a", "main"), "gone"), "main");
  assert.equal(pickSession(sessions("a", "b"), "main"), "a", "main was deleted");
  assert.equal(pickSession([], "main"), NO_SESSION);
});

test("conversations of a project that is not shown are not offered", () => {
  const projects = [{ project_id: "p" }] as V2Project[];
  const all = [
    { session_id: "main", project_id: "archived" },
    { session_id: "a", project_id: "p" },
  ] as V2Session[];
  assert.deepEqual(visibleSessions(projects, all).map((s) => s.session_id), ["a"]);
  assert.equal(pickSession(visibleSessions(projects, all), "main"), "a");
  assert.equal(pickSession(visibleSessions([], all), "main"), NO_SESSION);
});

test("a sensitive project sends nothing before an engine is chosen", () => {
  const project = (sensitivity: string, subscription_mode: string) =>
    ({ sensitivity, subscription_mode }) as V2Project;
  const [none, chosen] = [0, 1].map((runtime_version) => ({ runtime_version }) as V2Session);
  const strict = project("high_sensitivity", "strict_per_task");
  assert.equal(needsRuntime(strict, none), true);
  assert.equal(needsRuntime(project("standard", "strict_per_task"), none), true);
  assert.equal(needsRuntime(strict, chosen), false);
  assert.equal(needsRuntime(project("standard", "smooth_attended"), none), false);
  assert.equal(needsRuntime(null, null), false);
});

const model = (model_id: string, verification: V2ModelDescriptor["verification"]) =>
  ({
    harness: "codex",
    model_id,
    display_name: model_id.toUpperCase(),
    verification,
    available: verification !== "unavailable",
    effort_levels: ["low", "high"],
    default_effort: "high",
  }) as V2ModelDescriptor;
const catalog = (authenticated: boolean) =>
  ({
    harnesses: [{ id: "codex", authenticated, default_model: "m2" }],
    models: [model("m1", "cached"), model("m2", "live"), model("m3", "unavailable")],
    aliases: [],
  }) as unknown as V2RuntimeCatalog;

test("a task always names the model it runs with, and never another than the chosen one", () => {
  const form = { engine: "codex", model: "", effort: "" };
  const got = taskRuntime(catalog(true), form, false);
  assert.deepEqual([got.model?.model_id, got.effort], ["m2", "high"]);
  assert.equal(taskRuntime(catalog(true), { ...form, model: "m1", effort: "low" }, false).effort, "low");
  assert.equal(taskRuntime(catalog(true), { ...form, model: "m3" }, false).model, null);
  assert.equal(taskRuntime(null, form, false).model, null);
  // With an API key nobody has to be signed in.
  assert.equal(taskRuntime(catalog(false), { ...form, model: "m3" }, true).model?.model_id, "m3");
  assert.equal(taskRuntime(catalog(true), { ...form, model: "m3" }, true).model, null);
});

test("a sensitive project offers and keeps only engines that work through the broker", () => {
  const harness = (id: string, installed: boolean, authenticated: boolean) =>
    ({ id, installed, authenticated }) as V2HarnessDescriptor;
  const all = [harness("antigravity", true, true), harness("codex", true, false), harness("claude", false, false)];
  assert.deepEqual(all.map((h) => canChoose(h, true)), [false, true, false]);
  assert.deepEqual(all.map((h) => canChoose(h, false)), [true, false, false]);
  assert.deepEqual(all.map((h) => harnessNote(h, true)), ["（不支持高敏）", "（未登录）", "（未安装）"]);
  assert.equal(harnessNote(all[0]!, false), "");

  const only = (...harnesses: V2HarnessDescriptor[]) =>
    ({ harnesses, models: [{ ...model("agy", "live"), harness: "antigravity" }], aliases: [] }) as V2RuntimeCatalog;
  assert.equal(strictReplacement(only(...all), "antigravity", true), "codex");
  assert.equal(strictReplacement(only(harness("claude", true, false)), "antigravity", true), "claude");
  assert.equal(strictReplacement(null, "antigravity", true), "codex");
  assert.equal(strictReplacement(only(...all), "claude", true), null);
  assert.equal(strictReplacement(only(...all), "antigravity", false), null);
  // Not even for the moment before the form follows.
  const form = { engine: "antigravity", model: "agy", effort: "" };
  assert.equal(taskRuntime(only(...all), form, true).model, null);
  assert.equal(taskRuntime(only(...all), form, false).model?.model_id, "agy");
});

test("how certain a model is has four names", () => {
  const labels = (["live", "cached", "unverified", "unavailable"] as const).map((v) =>
    modelLabel(model("m", v))
  );
  assert.deepEqual(labels, ["M（实时）", "M（缓存）", "M（未核实）", "M（不可用）"]);
  const alias = (over: Partial<V2AliasResolution>) =>
    describeResolution({
      harness: "claude",
      model_id: "claude-opus-5-6",
      effort: null,
      available: true,
      verification: "unverified",
      unavailable_reason: null,
      ...over,
    } as V2AliasResolution);
  assert.equal(alias({}), "未核实（按原样请求）→ claude / claude-opus-5-6");
  assert.match(alias({ verification: "live" }), /^可用（实时）/);
  assert.match(alias({ available: false, verification: "unavailable" }), /^不可用（不会自动换成别的模型）/);
});

test("refusals are explained with their code", () => {
  assert.match(refusalText("ERR_POLICY_DENIED: ERR_STRICT_UNSUPPORTED: x"), /严格代理通道（ERR_STRICT_UNSUPPORTED）/);
  assert.equal(refusalText("something else"), "something else");
});

test("runtime switch error clears immediately when project policy_version or session runtime_version changes", () => {
  const stdProject = { project_id: "p1", version: 1, policy_version: 1 } as V2Project;
  const highProject = { project_id: "p1", version: 2, policy_version: 2 } as V2Project;
  const s1 = { session_id: "s1", runtime_version: 3 } as V2Session;
  const s2 = { session_id: "s1", runtime_version: 4 } as V2Session;

  const err = bindRuntimeError("没有切换：未知模型", stdProject, s1);
  assert.equal(visibleRuntimeError(err, stdProject, s1), "没有切换：未知模型");
  // Policy switched (standard -> high_sensitivity): stale error immediately disappears
  assert.equal(visibleRuntimeError(err, highProject, s1), null);
  // Session runtime switched: stale error immediately disappears
  assert.equal(visibleRuntimeError(err, stdProject, s2), null);
  // Non-policy project edit (policy_version unchanged): error still shown
  const renamedProject = { project_id: "p1", version: 2, policy_version: 1 } as V2Project;
  assert.equal(visibleRuntimeError(err, renamedProject, s1), "没有切换：未知模型");
});
