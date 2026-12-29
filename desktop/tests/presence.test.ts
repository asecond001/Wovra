import assert from "node:assert/strict";
import { test } from "node:test";
import { PresenceMonitor, type PresenceUpdate } from "../src/main/presence";

function world(locked = false) {
  const w = {
    sent: [] as PresenceUpdate[],
    timers: new Set<() => void>(),
    systemLocked: locked,
    last: () => w.sent[w.sent.length - 1],
    beat: () => w.timers.forEach((fn) => fn()),
    monitor: null as unknown as PresenceMonitor,
  };
  w.monitor = new PresenceMonitor({
    report: async (u) => void w.sent.push(u),
    screenIsLocked: () => w.systemLocked,
    every: (_ms, fn) => {
      w.timers.add(fn);
      return () => w.timers.delete(fn);
    },
  });
  return w;
}

test("nothing is claimed before a connection, a window and focus exist", () => {
  const w = world();
  w.monitor.windowOpened();
  w.monitor.focusChanged(true);
  assert.equal(w.sent.length, 0, "no connection, no report");
  w.monitor.connected();
  assert.deepEqual(w.last(), { online: true, screen_locked: false, window_focused: true, renew: true });

  const other = world();
  other.monitor.connected();
  assert.deepEqual(other.last(), { online: false, screen_locked: false, window_focused: false, renew: false });
});

test("waking up does not unlock; only unlocking does", () => {
  const w = world();
  w.monitor.windowOpened();
  w.monitor.focusChanged(true);
  w.monitor.connected();
  w.monitor.locked();
  assert.deepEqual([w.last()!.screen_locked, w.last()!.renew], [true, false]);
  w.monitor.suspended();
  assert.equal(w.last()!.online, false);
  w.monitor.resumed();
  assert.deepEqual([w.last()!.online, w.last()!.screen_locked, w.last()!.renew], [true, true, false]);
  w.monitor.unlocked();
  assert.deepEqual([w.last()!.screen_locked, w.last()!.renew], [false, true]);
});

test("a lock that happened while asleep is found on waking", () => {
  const w = world();
  w.monitor.windowOpened();
  w.monitor.focusChanged(true);
  w.monitor.connected();
  w.monitor.suspended();
  w.systemLocked = true;
  w.monitor.resumed();
  assert.equal(w.last()!.screen_locked, true);
});

test("a reconnection does not claim an unlocked screen", () => {
  const w = world();
  w.monitor.windowOpened();
  w.monitor.focusChanged(true);
  w.monitor.connected();
  w.monitor.locked();
  w.monitor.disconnected();
  w.monitor.connected();
  assert.equal(w.last()!.screen_locked, true);
  assert.equal(w.last()!.renew, false);
});

test("the heartbeat renews only with focus, stops with the last window and comes back", async () => {
  const w = world();
  w.monitor.connected();
  w.monitor.windowOpened();
  w.monitor.focusChanged(true);
  let before = w.sent.length;
  w.beat();
  assert.equal(w.sent.length, before + 1);
  assert.equal(w.last()!.renew, true);

  w.monitor.focusChanged(false);
  before = w.sent.length;
  w.beat();
  assert.equal(w.sent.length, before, "an unattended window renews nothing");

  await w.monitor.windowsClosed();
  assert.equal(w.last()!.online, false);
  assert.equal(w.timers.size, 0);

  w.monitor.windowOpened();
  w.monitor.windowOpened();
  assert.equal(w.timers.size, 1, "one heartbeat, however many windows");
  w.monitor.focusChanged(true);
  assert.equal(w.last()!.renew, true);
});
