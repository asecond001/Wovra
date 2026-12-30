import assert from "node:assert/strict";
import { test } from "node:test";
import { plainText, PtyStore } from "../src/renderer/ptyStore";
import { clampPtySize } from "../src/renderer/TerminalPanel";
import type { V2PtyInfo, V2PushEvent } from "../src/shared/types";

const settle = () => new Promise((r) => setImmediate(r));
const b64 = (data: string | Uint8Array) => Buffer.from(data as string).toString("base64");

function world() {
  const w = {
    /** What wovrad has written so far, per terminal. */
    logs: new Map<string, Buffer>(),
    ptys: [] as V2PtyInfo[],
    attached: [] as string[],
    hold: null as Promise<void> | null,
    store: null as unknown as PtyStore,
    pty(id: string, project: string): V2PtyInfo {
      const info = { pty_id: id, project_id: project, alive: true, shell: "sh", cwd: `/${project}` };
      w.logs.set(id, Buffer.alloc(0));
      w.ptys.push(info as unknown as V2PtyInfo);
      return info as unknown as V2PtyInfo;
    },
    /** Output in wovrad; `deliver: false` loses the event. */
    output(id: string, data: string | Uint8Array, deliver = true): void {
      const log = w.logs.get(id)!;
      const bytes = Buffer.from(data as string);
      w.logs.set(id, Buffer.concat([log, bytes]));
      const project_id = w.ptys.find((p) => p.pty_id === id)!.project_id;
      if (deliver) {
        w.store.handle(event("pty.output", { pty_id: id, project_id, offset: log.length, data_b64: b64(bytes) }));
      }
    },
    text: (project: string) => w.store.view(project)?.text ?? "",
  };
  w.store = new PtyStore({
    list: async () => ({ ptys: w.ptys }),
    attach: async (id, project) => {
      w.attached.push(`${id}@${project}`);
      const log = w.logs.get(id)!;
      const pty = w.ptys.find((p) => p.pty_id === id)!;
      await w.hold;
      return { pty, scrollback_b64: b64(log), end_offset: log.length };
    },
  });
  return w;
}

const event = (kind: string, payload: Record<string, unknown>): V2PushEvent => ({
  seq: 1,
  kind,
  payload,
  at_ms: 0,
  instance_id: "one",
});

test("every project keeps its own terminal and output", async () => {
  const w = world();
  const [a, b] = [w.pty("p1", "alpha"), w.pty("p2", "beta")];
  await w.store.opened("alpha", a);
  await w.store.opened("beta", b);
  w.output("p1", "from alpha\n");
  w.output("p2", "from beta\n");
  assert.match(w.text("alpha"), /from alpha/);
  assert.doesNotMatch(w.text("alpha"), /from beta/);
  assert.match(w.text("beta"), /from beta/);
  assert.equal(w.store.view("gamma"), null);
  assert.equal(w.store.view(null), null);
});

test("output during the attach is shown once and in order", async () => {
  const w = world();
  const p = w.pty("p1", "alpha");
  w.output("p1", "early ");
  let release = () => {};
  w.hold = new Promise((r) => (release = r));
  const opened = w.store.opened("alpha", p);
  w.output("p1", "late ");
  release();
  await opened;
  w.output("p1", "end");
  assert.ok(w.text("alpha").endsWith("early late end"), w.text("alpha"));
});

test("a lost event is filled in from the scrollback", async () => {
  const w = world();
  await w.store.opened("alpha", w.pty("p1", "alpha"));
  w.output("p1", "one ");
  w.output("p1", "two ", false);
  w.output("p1", "three");
  await settle();
  assert.ok(w.text("alpha").endsWith("one two three"), w.text("alpha"));
});

test("a character split over two events is not broken", async () => {
  const w = world();
  await w.store.opened("alpha", w.pty("p1", "alpha"));
  const bytes = new TextEncoder().encode("中文");
  w.output("p1", bytes.slice(0, 4));
  w.output("p1", bytes.slice(4));
  assert.ok(w.text("alpha").endsWith("中文"), w.text("alpha"));
});

test("interruptions, gaps and exits are visible", async () => {
  const w = world();
  await w.store.opened("alpha", w.pty("p1", "alpha"));
  w.store.handle(event("stream.interrupted", {}));
  assert.match(w.text("alpha"), /输出流已中断/);
  w.output("p1", "meanwhile", false);
  w.store.handle(event("stream.gap", { reason: "lagged" }));
  await settle();
  await settle();
  assert.match(w.text("alpha"), /有一段输出没有收到[\s\S]*meanwhile/);
  w.store.handle(event("pty.exit", { pty_id: "p1", project_id: "alpha", exit_code: 3 }));
  assert.equal(w.store.view("alpha")!.pty.alive, false);
  assert.match(w.text("alpha"), /代码 3/);
});

test("after a restart of wovrad its old terminals are shown as ended", async () => {
  const w = world();
  await w.store.opened("alpha", w.pty("p1", "alpha"));
  w.ptys.length = 0;
  await w.store.sync();
  assert.equal(w.store.view("alpha")!.pty.alive, false);
});

test("a window that opens later finds the running terminal", async () => {
  const w = world();
  w.pty("p1", "alpha");
  w.logs.set("p1", Buffer.from("still here"));
  await w.store.sync();
  assert.equal(w.text("alpha"), "still here");
});

/** A store whose answers arrive when, and in the order in which, the test says. */
function manual() {
  type Wait<T> = { id: string; answer: (v: T) => void };
  const lists: Wait<{ ptys: V2PtyInfo[] }>[] = [];
  const attaches: Wait<{ pty: V2PtyInfo; scrollback_b64: string; end_offset: number }>[] = [];
  const store = new PtyStore({
    list: () => new Promise((answer) => lists.push({ id: "", answer })),
    attach: (id) => new Promise((answer) => attaches.push({ id, answer })),
  });
  const pty = (id: string, alive = true) =>
    ({ pty_id: id, project_id: "alpha", alive, shell: "sh", cwd: "/a", cols: 80, rows: 24 }) as V2PtyInfo;
  const attached = (n: number, text: string) =>
    attaches[n].answer({ pty: pty(attaches[n].id), scrollback_b64: b64(text), end_offset: text.length });
  const exit = (id: string) =>
    store.handle(event("pty.exit", { pty_id: id, project_id: "alpha", exit_code: 0 }));
  return { store, lists, attaches, pty, attached, exit, view: () => store.view("alpha") };
}

test("a terminal that has ended is not revived by an attach answered later", async () => {
  const w = manual();
  const opened = w.store.opened("alpha", w.pty("p1"));
  w.exit("p1");
  assert.equal(w.view()!.pty.alive, false);
  w.attached(0, "last words\n"); // the snapshot was taken before it ended and says "alive"
  await opened;
  assert.equal(w.view()!.pty.alive, false);
  assert.match(w.view()!.text, /last words\n\n\[终端已退出，代码 0\]\n$/);
});

test("nor by a list, nor when its end is known before its start", async () => {
  const w = manual();
  const sync = w.store.sync();
  w.exit("p1");
  w.lists[0].answer({ ptys: [w.pty("p1")] });
  await sync;
  assert.equal(w.view(), null);
  void w.store.opened("alpha", w.pty("p1"));
  assert.equal(w.view()!.pty.alive, false);
});

test("the answer to an earlier list changes nothing after a later one", async () => {
  const w = manual();
  const [early, late] = [w.store.sync(), w.store.sync()];
  w.lists[1].answer({ ptys: [w.pty("p2")] });
  await settle();
  w.attached(0, "two");
  await late;
  w.lists[0].answer({ ptys: [w.pty("p1")] });
  await early;
  assert.deepEqual([w.view()!.pty.pty_id, w.view()!.pty.alive, w.view()!.text], ["p2", true, "two"]);
  assert.equal(w.attaches.length, 1);
});

test("a terminal started after the list was asked for is not taken for ended", async () => {
  const w = manual();
  const sync = w.store.sync();
  void w.store.opened("alpha", w.pty("p1"));
  w.lists[0].answer({ ptys: [] });
  await sync;
  assert.equal(w.view()!.pty.alive, true);
});

test("an attach of a terminal that was replaced does not touch the new one", async () => {
  const w = manual();
  const first = w.store.opened("alpha", w.pty("p1"));
  w.store.closed("alpha");
  const second = w.store.opened("alpha", w.pty("p2"));
  w.attached(1, "new ");
  await second;
  w.attached(0, "old ");
  await first;
  assert.equal(w.view()!.pty.pty_id, "p2");
  assert.ok(w.view()!.text.endsWith("new "), w.view()!.text);
});

test("control sequences are not shown as text", () => {
  const prompt = "\u001b[1m\u001b[7m%\u001b[27m\u001b[1m\u001b[0m      \r \r\u001b]0;title\u0007\r\u001b[0mhome % \u001b[K\u001b[?2004h";
  assert.equal(plainText(prompt), "home % ");
  assert.equal(plainText("10%\r50%\r100%\r\ndone\r\n"), "100%\ndone\n");
  assert.equal(plainText("lx\bs"), "ls");
  assert.equal(plainText("cut off \u001b[3"), "cut off ");
});

test("gap banner stays until resync succeeds and clampPtySize matches IPC bounds (P2 #14)", async () => {
  let failAttach = false;
  const pty = { pty_id: "p1", project_id: "alpha", alive: true, shell: "sh", cwd: "/a", cols: 80, rows: 24 } as V2PtyInfo;
  const store = new PtyStore({
    list: async () => ({ ptys: [pty] }),
    attach: async () => {
      if (failAttach) throw new Error("transient attach failure");
      return { pty, scrollback_b64: b64("ok\n"), end_offset: 3 };
    },
  });
  await store.opened("alpha", pty);
  store.handle(event("stream.interrupted", {}));
  assert.ok(store.view("alpha")?.gapBanner);

  // stream.ready with failing attach MUST keep an explicit gap banner
  failAttach = true;
  store.handle(event("stream.ready", {}));
  await settle();
  await settle();
  assert.ok(store.view("alpha")?.gapBanner);

  // Once sync/attach succeeds cleanly, gap banner clears
  failAttach = false;
  await store.sync();
  assert.equal(store.view("alpha")?.gapBanner, null);

  // P2 #12: stream.gap MUST NOT prematurely claim "已自动重同步" before attach succeeds,
  // and a byte hole while attach fails preserves gap + contiguous offset until next sync backfills!
  let rejectNextAttach = false;
  const ptyB = { pty_id: "p2", project_id: "beta", alive: true, shell: "sh", cwd: "/beta" } as unknown as V2PtyInfo;
  let scrollbackB = "0123456789";
  const store2 = new PtyStore({
    list: async () => ({ ptys: [ptyB] }),
    attach: async () => {
      if (rejectNextAttach) throw new Error("ERR_TEMP_ATTACH");
      return { pty: ptyB, scrollback_b64: b64(scrollbackB), end_offset: scrollbackB.length };
    },
  });
  await store2.opened("beta", ptyB);
  assert.equal(store2.view("beta")?.gapBanner, null);

  // Emit stream.gap while attach fails -> banner MUST say syncing/failed, NEVER "已自动重同步"
  rejectNextAttach = true;
  store2.handle(event("stream.gap", { reason: "lagged" }));
  assert.doesNotMatch(store2.view("beta")?.gapBanner ?? "", /已自动重同步/);
  await settle();
  await settle();
  assert.ok(store2.view("beta")?.gapBanner);

  // Emit an out-of-order byte hole while attach fails -> MUST NOT render `c` prematurely (`acbc` bug, P2 #6)!
  // Receive `a` (0..1), miss `b` (1..2), receive `c` (2..3) while attach fails, then resync `abc` -> exact `"abc"`.
  const ptyC = { pty_id: "p3", project_id: "gamma", alive: true, shell: "sh", cwd: "/gamma" } as unknown as V2PtyInfo;
  let scrollbackC = "a";
  let failC = false;
  const store3 = new PtyStore({
    list: async () => ({ ptys: [ptyC] }),
    attach: async () => {
      if (failC) throw new Error("ERR_TEMP_ATTACH_C");
      return { pty: ptyC, scrollback_b64: b64(scrollbackC), end_offset: scrollbackC.length };
    },
  });
  await store3.opened("gamma", ptyC);
  store3.clear("gamma");
  assert.equal(store3.view("gamma")?.text, "");

  // Now miss `b` (offset 1) and deliver `c` (offset 2) while attach fails
  failC = true;
  scrollbackC = "abc";
  store3.handle(event("pty.output", { pty_id: "p3", project_id: "gamma", offset: 2, data_b64: b64("c") }));
  await settle();
  await settle();
  // Out-of-order `c` was NOT prematurely appended and gapBanner stays set
  assert.equal(store3.view("gamma")?.text, "");
  assert.ok(store3.view("gamma")?.gapBanner);

  // Subsequent sync succeeds -> backfills `bc` cleanly with ZERO `acbc` duplication!
  failC = false;
  await store3.sync();
  assert.equal(store3.view("gamma")?.gapBanner, null);
  assert.equal(store3.view("gamma")?.text, "bc");

  // Also test full `a` -> miss `b` -> `c` (attach fail) -> sync `abc` === exact `"abc"`!
  const ptyD = { pty_id: "p4", project_id: "delta", alive: true, shell: "sh", cwd: "/delta" } as unknown as V2PtyInfo;
  let scrollbackD = "";
  let failD = false;
  const store4 = new PtyStore({
    list: async () => ({ ptys: [ptyD] }),
    attach: async () => {
      if (failD) throw new Error("ERR_TEMP_ATTACH_D");
      return { pty: ptyD, scrollback_b64: b64(scrollbackD), end_offset: scrollbackD.length };
    },
  });
  await store4.opened("delta", ptyD);
  store4.clear("delta");
  scrollbackD = "a";
  store4.handle(event("pty.output", { pty_id: "p4", project_id: "delta", offset: 0, data_b64: b64("a") }));
  assert.equal(store4.view("delta")?.text, "a");
  failD = true;
  scrollbackD = "abc";
  store4.handle(event("pty.output", { pty_id: "p4", project_id: "delta", offset: 2, data_b64: b64("c") }));
  await settle();
  await settle();
  assert.equal(store4.view("delta")?.text, "a");
  assert.ok(store4.view("delta")?.gapBanner);
  failD = false;
  await store4.sync();
  assert.equal(store4.view("delta")?.gapBanner, null);
  assert.equal(store4.view("delta")?.text, "abc");

  assert.deepEqual(clampPtySize(5, 1), { cols: 20, rows: 5 });
  assert.deepEqual(clampPtySize(999, 500), { cols: 400, rows: 200 });
  assert.deepEqual(clampPtySize(120, 32), { cols: 120, rows: 32 });
});

test("ptyStore preserves contiguous prefix TextDecoder across multi-byte UTF-8 gap recovery (Round 4 P2 #6)", async () => {
  // `"你x"` in UTF-8 is 4 bytes: [0xE4, 0xBD, 0xA0, 0x78].
  // Byte 0 arrives -> bytes 1..2 are missed -> byte 3 arrives while attach fails ->
  // subsequent sync returns full bytes -> exact `"你x"` with ZERO U+FFFD replacement char!
  const fullBytes = Buffer.from("你x", "utf8");
  assert.equal(fullBytes.length, 4);
  const ptyU = { pty_id: "p-utf8", project_id: "utf8proj", alive: true, shell: "sh", cwd: "/u" } as unknown as V2PtyInfo;
  let scrollback = Buffer.alloc(0);
  let failAttach = false;
  const store = new PtyStore({
    list: async () => ({ ptys: [ptyU] }),
    attach: async () => {
      if (failAttach) throw new Error("ERR_TEMP_UTF8_ATTACH");
      return { pty: ptyU, scrollback_b64: scrollback.toString("base64"), end_offset: scrollback.length };
    },
  });
  await store.opened("utf8proj", ptyU);
  store.clear("utf8proj");

  // Deliver byte 0 (`0xE4`, incomplete leading byte of `你`)
  scrollback = fullBytes.subarray(0, 1);
  store.handle(
    event("pty.output", {
      pty_id: "p-utf8",
      project_id: "utf8proj",
      offset: 0,
      data_b64: fullBytes.subarray(0, 1).toString("base64"),
    })
  );
  assert.equal(store.view("utf8proj")?.text, "");

  // Miss bytes 1..2, deliver byte 3 (`0x78` = `'x'`) at offset 3 while attach fails
  failAttach = true;
  scrollback = fullBytes;
  store.handle(
    event("pty.output", {
      pty_id: "p-utf8",
      project_id: "utf8proj",
      offset: 3,
      data_b64: fullBytes.subarray(3, 4).toString("base64"),
    })
  );
  await settle();
  await settle();
  assert.ok(store.view("utf8proj")?.gapBanner);
  assert.equal(store.view("utf8proj")?.text.includes("\uFFFD"), false);

  // Now sync succeeds -> appends bytes 1..3 onto the preserved decoder state -> exact `"你x"`!
  failAttach = false;
  await store.sync();
  assert.equal(store.view("utf8proj")?.gapBanner, null);
  assert.equal(store.view("utf8proj")?.text, "你x");
  assert.equal(store.view("utf8proj")?.text.includes("\uFFFD"), false);
});
