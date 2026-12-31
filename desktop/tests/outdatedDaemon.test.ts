import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import protobuf from "protobufjs";
import { connectOrLaunchDaemon, type DaemonLaunchOptions } from "../src/main/localIpc";

declare const __DESKTOP__: string;
const PROTO = path.join(__DESKTOP__, "../crates/wovrad/proto/wovra/local/v1/local.proto");

interface Old {
  ping?: Record<string, unknown>;
  activeTasks?: unknown[];
  /** Answers `daemon.shutdown` with an error. */
  refuse?: string;
}

/** A daemon as of v0.1.1 on a real socket. A child process stands in for its PID. */
async function oldDaemon(t: TestContext, old: Old = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-old-"));
  const opts: DaemonLaunchOptions = {
    socketPath: path.join(dir, "d.sock"),
    dbPath: path.join(dir, "replica.db"),
    account: "local",
    workspace: "w1",
    workspaceDir: dir,
    daemonRoleMode: "embedded-home",
    daemonBinary: path.join(dir, "new-wovrad"),
    stateDir: null,
    protoPath: PROTO,
  };
  // The bundled daemon: that it was started at all is what the tests look for.
  fs.writeFileSync(opts.daemonBinary, "#!/bin/sh\necho NEW_DAEMON_STARTED >&2\nexit 1\n", { mode: 0o755 });
  const proc: ChildProcess = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
  const root = await protobuf.load(PROTO);
  const Request = root.lookupType("wovra.local.v1.LocalRequest");
  const Response = root.lookupType("wovra.local.v1.LocalResponse");
  const calls: { method: string; params: Record<string, unknown> }[] = [];
  const sockets = new Set<net.Socket>();

  const answer = (req: Record<string, any>): Record<string, unknown> => {
    if (req.ping) {
      return {
        ping: {
          pid: proc.pid,
          workspace: opts.workspace,
          dbPath: opts.dbPath,
          socketPath: opts.socketPath,
          workspaceDir: opts.workspaceDir,
          accountId: opts.account,
          ...old.ping,
        },
      };
    }
    const { method, paramsJson } = req.m1Call;
    calls.push({ method, params: JSON.parse(paramsJson) });
    const active = old.activeTasks ?? [];
    if (method === "daemon.update.preflight") {
      const status = {
        can_install: active.length === 0,
        active_tasks: active,
        daemon_instance_id: "old-1",
        daemon_pid: proc.pid,
      };
      return { m1Call: { resultJson: JSON.stringify(status) } };
    }
    if (old.refuse) return { error: { code: 6, message: old.refuse } };
    server.close();
    setTimeout(() => {
      for (const s of sockets) s.destroy();
      proc.kill("SIGKILL");
    }, 50);
    return { m1Call: { resultJson: JSON.stringify({ ok: true, shutting_down: true }) } };
  };
  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on("error", () => {});
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length > 0) {
        const reader = protobuf.Reader.create(buf);
        let req: Record<string, any>;
        try {
          req = Request.decodeDelimited(reader) as Record<string, any>;
        } catch {
          return; // half a frame
        }
        buf = buf.subarray(reader.pos);
        sock.write(Response.encodeDelimited(Response.create({ requestId: req.requestId, ...answer(req) })).finish());
      }
    });
  });
  await new Promise<void>((r) => server.listen(opts.socketPath, r));
  t.after(() => {
    for (const s of sockets) s.destroy();
    server.close();
    proc.kill("SIGKILL");
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const connect = (over: Partial<DaemonLaunchOptions> = {}) =>
    connectOrLaunchDaemon({ ...opts, ...over }).then(
      () => "connected",
      (e: unknown) => String(e)
    );
  const alive = () => proc.exitCode === null && proc.signalCode === null;
  return { connect, calls, alive };
}

const skip = process.platform === "win32" && "uses a Unix socket";

test("an idle outdated daemon is asked to exit and the bundled one is started", { skip }, async (t) => {
  const d = await oldDaemon(t);
  assert.match(await d.connect(), /ERR_DAEMON_UNAVAILABLE.*NEW_DAEMON_STARTED/);
  assert.deepEqual(d.calls, [
    { method: "daemon.update.preflight", params: {} },
    { method: "daemon.shutdown", params: { daemon_instance_id: "old-1", force_with_active_tasks: false } },
  ]);
  assert.equal(d.alive(), false);
});

test("an outdated daemon with active tasks keeps running", { skip }, async (t) => {
  const d = await oldDaemon(t, { activeTasks: [{ id: "g1" }] });
  assert.match(await d.connect(), /ERR_DAEMON_OUTDATED.*1 个任务未结束/);
  assert.deepEqual(d.calls.map((c) => c.method), ["daemon.update.preflight"]);
  assert.equal(d.alive(), true);
});

test("a task started after the check still stops the shutdown", { skip }, async (t) => {
  const d = await oldDaemon(t, { refuse: "ERR_ACTIVE_TASKS_RUNNING" });
  assert.match(await d.connect(), /ERR_DAEMON_OUTDATED.*手动结束.*ERR_ACTIVE_TASKS_RUNNING/);
  assert.equal(d.alive(), true);
});

test("an old daemon that is not ours to replace is left alone", { skip }, async (t) => {
  for (const [ping, over, want] of [
    [{ workspace: "other" }, {}, /ERR_DAEMON_MISMATCH.*workspace/],
    [{ accountId: "other" }, {}, /ERR_DAEMON_MISMATCH.*account/],
    [{ dbPath: "/elsewhere/replica.db" }, {}, /ERR_DAEMON_MISMATCH.*db_path/],
    [{ daemonRoleMode: "paired-remote" }, {}, /ERR_DAEMON_MISMATCH.*daemonRoleMode/],
    [{}, { daemonRoleMode: "paired-remote" }, /ERR_DAEMON_MISMATCH.*daemonRoleMode/],
    [{}, { externalDaemon: true }, /ERR_DAEMON_OUTDATED/],
  ] as [Record<string, unknown>, Partial<DaemonLaunchOptions>, RegExp][]) {
    const d = await oldDaemon(t, { ping });
    assert.match(await d.connect(over), want);
    assert.deepEqual(d.calls, []);
    assert.equal(d.alive(), true);
  }
});
