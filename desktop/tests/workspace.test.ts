import assert from "node:assert/strict";
import { test } from "node:test";
import { openable, openWhenThere, sessionsOf, WorkspaceLists, type WorkspaceView } from "../src/renderer/workspace";
import type { V2Project, V2Session } from "../src/shared/types";

const project = (id: string, more: Partial<V2Project> = {}) =>
  ({ project_id: id, sort_order: 0, updated_at_ms: 1, archived: false, ...more }) as V2Project;
const session = (id: string, updated = 1, more: Partial<V2Session> = {}) =>
  ({ session_id: id, project_id: "p", updated_at_ms: updated, archived: false, title: id, ...more }) as V2Session;

/** A source whose answers are given by hand, so that they can come in any order. */
function world() {
  const asked: { ids?: string[]; answer: (s: V2Session[]) => Promise<void>; fail: () => Promise<void> }[] = [];
  const views: WorkspaceView[] = [];
  const errors: unknown[] = [];
  const settle = () => new Promise<void>((r) => setTimeout(r, 0));
  const lists = new WorkspaceLists(
    {
      projects: async () => [project("p")],
      sessions: (ids) =>
        new Promise((resolve, reject) =>
          asked.push({
            ids,
            answer: (s) => (resolve(s), settle()),
            fail: () => (reject(new Error("no")), settle()),
          })
        ),
    },
    (v) => views.push(v),
    (e) => errors.push(e)
  );
  const shown = () => views[views.length - 1].sessions.map((s) => s.title);
  return { lists, asked, views, errors, shown, settle };
}

test("a change reads only what it is about, and many at once are asked for together", async () => {
  const w = world();
  void w.lists.reload();
  await w.asked[0].answer([session("a", 1), session("b", 3)]);
  assert.deepEqual(w.shown(), ["b", "a"]);
  // An import tells of each of its parts while the first is still read.
  void w.lists.changed(["c"]);
  for (let n = 0; n < 40; n++) void w.lists.changed([`x${n}`, "b"]);
  assert.equal(w.asked.length, 2);
  await w.asked[1].answer([session("c", 5)]);
  assert.equal(w.asked.length, 3);
  assert.equal(w.asked[2].ids!.length, 41);
  await w.asked[2].answer([session("x0", 9)]);
  assert.deepEqual(w.shown(), ["x0", "c", "a"], "b is gone");
  assert.equal(w.asked.filter((a) => a.ids === undefined).length, 1, "nothing was read as a whole again");
});

test("no more are asked for than wovrad takes", async () => {
  const w = world();
  void w.lists.changed(Array.from({ length: 1_200 }, (_, n) => `s${n}`));
  for (let n = 0; n < 3; n++) await w.asked[n].answer([]);
  assert.deepEqual(w.asked.map((a) => a.ids!.length), [500, 500, 200]);
});

test("of two reads the one that began last counts, in whatever order they end", async () => {
  const w = world();
  void w.lists.reload();
  void w.lists.reload();
  await w.asked[1].answer([session("new")]);
  await w.asked[0].answer([session("old")]);
  assert.deepEqual(w.shown(), ["new"]);
});

test("a read of everything does not undo a change that was read after it began", async () => {
  const w = world();
  void w.lists.reload();
  await w.asked[0].answer([session("a"), session("b")]);
  void w.lists.reload();
  void w.lists.changed(["a", "b"]);
  await w.asked[2].answer([session("a", 2, { title: "a2" })]);
  await w.asked[1].answer([session("a"), session("b")]);
  assert.deepEqual(w.shown(), ["a2"]);
  // The other way round, a change from before says nothing against it.
  void w.lists.changed(["a"]);
  void w.lists.reload();
  await w.asked[4].answer([session("a", 3, { title: "a3" })]);
  await w.asked[3].answer([]);
  assert.deepEqual(w.shown(), ["a3"]);
});

test("after a failure the next change is read again", async () => {
  const w = world();
  void w.lists.changed(["a"]);
  await w.asked[0].fail();
  assert.equal(w.errors.length, 1);
  void w.lists.changed(["a"]);
  assert.equal(w.asked.length, 2);
  await assert.rejects(Promise.all([w.lists.reload(), w.asked[2].fail()]));
});

test("an event names its conversations, or does not", () => {
  assert.deepEqual(sessionsOf({ session_ids: ["a", "b"], session_id: "a" }), ["a", "b"]);
  assert.deepEqual(sessionsOf({ session_id: "a" }), ["a"]);
  for (const none of [undefined, {}, { session_ids: [] }, { session_ids: [1] }]) assert.equal(sessionsOf(none), null);
});

test("an imported conversation is opened only where it was imported to and can be seen", () => {
  const to = { sessionId: "a", projectId: "p" };
  assert.equal(openable(session("a"), project("p"), to), "ok");
  assert.equal(openable(session("a", 1, { archived: true }), project("p"), to), "archived");
  assert.equal(openable(session("a"), project("p", { archived: true }), to), "project_archived");
  assert.equal(openable(session("a", 1, { project_id: "q" }), project("p"), to), "elsewhere");
  assert.equal(openable(undefined, project("p"), to), "gone");
  assert.equal(openable(session("main"), project("p"), to), "gone", "never another one instead");
  assert.equal(openable(session("a"), undefined, to), "gone");
});

/** Every step waits until it is let go on. */
function opening(state: "ok" | "archived" | "project_archived", restore: boolean) {
  const did: string[] = [];
  const waiting: (() => void)[] = [];
  let isWanted = true;
  let now: "ok" | "archived" | "project_archived" = state;
  const step = <T,>(name: string, value: () => T) => () => {
    did.push(name);
    return new Promise<T>((resolve) => waiting.push(() => resolve(value())));
  };
  const result = openWhenThere(
    {
      look: step("look", () => now),
      restoreProject: step("restore project", () => void (now = "archived")),
      restoreSession: step("restore session", () => void (now = "ok")),
      isListed: step("list", () => true),
      show: () => void did.push("show"),
    },
    restore,
    () => isWanted
  );
  const next = async () => {
    waiting.shift()?.();
    await new Promise((r) => setTimeout(r, 0));
  };
  return { did, result, next, leave: () => (isWanted = false) };
}

test("an imported conversation that is not wanted any more is neither restored nor shown", async () => {
  const steps = ["look", "restore project", "look", "restore session", "look", "list", "show"];
  const all = opening("project_archived", true);
  for (let n = 0; n < steps.length; n++) await all.next();
  assert.equal(await all.result, null);
  assert.deepEqual(all.did, steps);
  // Left at each of the waits: nothing after it is done.
  for (let at = 0; at < steps.length - 1; at++) {
    const o = opening("project_archived", true);
    for (let n = 0; n < at; n++) await o.next();
    o.leave();
    await o.next();
    assert.equal(await o.result, "not_wanted");
    assert.deepEqual(o.did, steps.slice(0, at + 1));
  }
  const asked = opening("archived", false);
  await asked.next();
  assert.deepEqual([await asked.result, asked.did], [{ reason: "archived" }, ["look"]]);
});

test("of two that are opened only the last is shown, in whatever order the answers come", async () => {
  let latest = 0;
  const shown: string[] = [];
  const waiting: Record<string, () => void> = {};
  const open = (id: string) => {
    const mine = ++latest;
    return openWhenThere(
      {
        look: () => new Promise((r) => (waiting[id] = () => r("ok"))),
        restoreProject: async () => undefined,
        restoreSession: async () => undefined,
        isListed: async () => true,
        show: () => void shown.push(id),
      },
      false,
      () => mine === latest
    );
  };
  const [first, second] = [open("first"), open("second")];
  waiting.second();
  assert.equal(await second, null);
  waiting.first();
  assert.equal(await first, "not_wanted");
  assert.deepEqual(shown, ["second"]);
});
