import assert from "node:assert/strict";
import { test } from "node:test";
import { EventStream, FIRST_RETRY_MS, MAX_RETRY_MS } from "../src/main/eventStream";
import type { V2PushEvent } from "../src/shared/types";

const settle = () => new Promise((r) => setImmediate(r));
const event = (seq: number, kind = "x", instance_id = "one"): V2PushEvent => ({
  seq,
  kind,
  payload: {},
  at_ms: 0,
  instance_id,
});

function world() {
  const w = {
    asked: [] as [string, number][],
    got: [] as string[],
    waits: [] as number[],
    retry: null as (() => void) | null,
    refuse: false,
    push: (_ev: V2PushEvent) => {},
    drop: () => {},
    stream: null as unknown as EventStream,
  };
  w.stream = new EventStream({
    subscribe: async (instance, seq, onEvent, onClose) => {
      w.asked.push([instance, seq]);
      if (w.refuse) throw new Error("no daemon");
      w.push = onEvent;
      w.drop = onClose;
    },
    deliver: (ev) => void w.got.push(`${ev.kind}:${ev.seq}`),
    after: (ms, fn) => {
      w.waits.push(ms);
      w.retry = fn;
      return () => (w.retry = null);
    },
  });
  return w;
}

test("a broken stream says so and continues after the last event", async () => {
  const w = world();
  w.stream.start();
  assert.deepEqual(w.asked, [["", 0]]);
  w.push(event(4, "stream.ready"));
  w.push(event(5));
  w.push(event(6));
  w.drop();
  assert.deepEqual(w.got, ["stream.ready:4", "x:5", "x:6", "stream.interrupted:6"]);
  w.retry!();
  assert.deepEqual(w.asked[1], ["one", 6]);
  w.push(event(6, "stream.ready"));
  w.push(event(6)); // replayed twice
  w.push(event(7));
  assert.deepEqual(w.got.slice(4), ["stream.ready:6", "x:7"]);
});

test("retries wait longer each time, up to a limit, and tell the page once", async () => {
  const w = world();
  w.refuse = true;
  w.stream.start();
  for (let i = 0; i < 8; i++) {
    await settle();
    w.retry!();
  }
  await settle();
  assert.deepEqual(w.waits.slice(0, 3), [FIRST_RETRY_MS, FIRST_RETRY_MS * 2, FIRST_RETRY_MS * 4]);
  assert.equal(w.waits.at(-1), MAX_RETRY_MS);
  assert.deepEqual(w.got, ["stream.interrupted:0"]);
});

test("a restarted daemon counts from the beginning; its events are not taken for old ones", () => {
  const w = world();
  w.stream.start();
  w.push(event(90, "stream.ready"));
  w.push(event(91));
  w.drop();
  w.retry!();
  w.push(event(2, "stream.ready", "two"));
  w.push(event(2, "stream.gap", "two"));
  w.push(event(3, "x", "two"));
  assert.deepEqual(w.got.slice(-3), ["stream.ready:2", "stream.gap:2", "x:3"]);
});

test("late events of an old subscription are dropped", () => {
  const w = world();
  w.stream.start();
  const old = w.push;
  w.push(event(1, "stream.ready"));
  w.drop();
  w.retry!();
  old(event(2));
  assert.ok(!w.got.includes("x:2"));
  w.stream.stop();
  w.push(event(9));
  assert.ok(!w.got.includes("x:9"));
});
