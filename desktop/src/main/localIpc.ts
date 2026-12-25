import net from "node:net";
import path from "node:path";
import fs from "node:fs";
import { spawn } from "node:child_process";
import protobuf from "protobufjs";
import type {
  BlockAuthor,
  BlockView,
  BubbleState,
  CancelOutcome,
  DraftSaved,
  FollowUpInput,
  PageView,
  PendingBubble,
  PingInfo,
  ReplicaStats,
  SendInput,
  StoredDraft,
} from "../shared/types";

const MAX_LOCAL_FRAME = 4 * 1024 * 1024;
const CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_TIMEOUT_MS = 10_000;

/** Transport-level failure with a stable code the UI and E2E can match on. */
export class LocalIpcError extends Error {
  constructor(
    readonly code:
      | "ERR_IPC_CLOSED"
      | "ERR_IPC_TIMEOUT"
      | "ERR_IPC_FRAME"
      | "ERR_DAEMON_MISMATCH"
      | "ERR_DAEMON_UNAVAILABLE",
    message: string
  ) {
    super(`${code}: ${message}`);
    this.name = "LocalIpcError";
  }
}

function encodeVarint(n: number): Buffer {
  const bytes: number[] = [];
  let v = n >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return Buffer.from(bytes);
}

function tryDecodeVarint(buf: Buffer): { value: number; used: number } | null {
  let value = 0;
  let shift = 0;
  for (let i = 0; i < Math.min(buf.length, 5); i++) {
    const b = buf[i];
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value: value >>> 0, used: i + 1 };
    }
    shift += 7;
  }
  if (buf.length >= 5) {
    throw new Error("Malformed varint length prefix from wovrad");
  }
  return null;
}

function toNum(v: unknown): number {
  if (typeof v === "number") return v;
  if (v && typeof (v as { toNumber?: () => number }).toNumber === "function") {
    return (v as { toNumber: () => number }).toNumber();
  }
  return Number(v ?? 0);
}

function mapAuthor(v: number): BlockAuthor {
  if (v === 1) return "user";
  if (v === 2) return "agent";
  return "unspecified";
}

function mapBubbleState(v: number): BubbleState {
  switch (v) {
    case 1:
      return "saved";
    case 2:
      return "sent";
    case 3:
      return "accepted";
    case 4:
      return "rejected";
    case 5:
      return "withdrawn";
    case 6:
      return "needsReview";
    default:
      return "saved";
  }
}

function mapCancelOutcome(v: number): CancelOutcome {
  if (v === 1) return "withdrawn";
  if (v === 2) return "queued";
  return "notFound";
}

function mapBubble(raw: Record<string, unknown>): PendingBubble {
  return {
    commandId: String(raw.commandId ?? ""),
    order: toNum(raw.order),
    session: String(raw.session ?? ""),
    task: String(raw.task ?? ""),
    text: String(raw.text ?? ""),
    state: mapBubbleState(toNum(raw.state)),
    dependsOn: String(raw.dependsOn ?? ""),
    taskRev: toNum(raw.taskRev),
    blockId: String(raw.blockId ?? ""),
    hasError: Boolean(raw.hasError),
    errorCode: toNum(raw.errorCode),
    errorMessage: String(raw.errorMessage ?? ""),
  };
}

function mapPing(resp: Record<string, unknown>): PingInfo {
  const p = resp.ping as Record<string, unknown>;
  return {
    pid: toNum(p.pid),
    workspace: String(p.workspace ?? ""),
    dbPath: String(p.dbPath ?? ""),
    socketPath: String(p.socketPath ?? ""),
  };
}

function m1Request(method: string, params: Record<string, unknown>): Record<string, unknown> {
  return { m1Call: { method, paramsJson: JSON.stringify(params) } };
}

function m1Result(resp: Record<string, unknown>): unknown {
  return JSON.parse(String((resp.m1Call as Record<string, unknown>).resultJson ?? "null"));
}

interface PendingCall {
  resolve: (resp: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

/**
 * Everything belonging to one socket lives here, so a late `close`/`error`/`data`
 * from an old socket can only ever touch its own buffer and its own requests.
 */
interface Connection {
  readonly gen: number;
  readonly socket: net.Socket;
  recvBuf: Buffer;
  readonly inflight: Map<number, PendingCall>;
  closed: boolean;
}

/** Issues one raw request on the connection being verified. */
export type HandshakeCall = (
  payload: Record<string, unknown>
) => Promise<Record<string, unknown>>;

/**
 * Unix domain socket client speaking varint length-prefixed `wovra.local.v1`
 * protobuf frames to `wovrad`. Lives exclusively in the Electron main process.
 *
 * `verifyPeer` runs on every new connection before any caller can use it: a daemon
 * that was replaced between two connects is checked again, not trusted from memory.
 */
export class LocalIpcClient {
  private root: protobuf.Root | null = null;
  private LocalRequest!: protobuf.Type;
  private LocalResponse!: protobuf.Type;
  private current: Connection | null = null;
  private connecting: Promise<Connection> | null = null;
  private connectionGen = 0;
  private nextId = 1;

  constructor(
    private readonly socketPath: string,
    private readonly protoPath: string,
    private readonly verifyPeer?: (call: HandshakeCall) => Promise<void>
  ) {}

  private async ensureProto(): Promise<void> {
    if (this.root) return;
    const root = await protobuf.load(this.protoPath);
    this.LocalRequest = root.lookupType("wovra.local.v1.LocalRequest");
    this.LocalResponse = root.lookupType("wovra.local.v1.LocalResponse");
    this.root = root;
  }

  async connect(): Promise<void> {
    await this.acquire();
  }

  /** Concurrent callers share one in-flight handshake. */
  private acquire(): Promise<Connection> {
    if (this.current && !this.current.closed) return Promise.resolve(this.current);
    if (this.connecting) return this.connecting;
    const attempt = this.openConnection(++this.connectionGen).finally(() => {
      if (this.connecting === attempt) this.connecting = null;
    });
    this.connecting = attempt;
    return attempt;
  }

  private async openConnection(gen: number): Promise<Connection> {
    await this.ensureProto();
    const socket = await new Promise<net.Socket>((resolve, reject) => {
      const sock = net.createConnection(this.socketPath);
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new LocalIpcError("ERR_IPC_TIMEOUT", `connect to ${this.socketPath} timed out`));
      }, CONNECT_TIMEOUT_MS);
      const onError = (err: Error) => {
        clearTimeout(timer);
        sock.destroy();
        reject(err);
      };
      sock.once("error", onError);
      sock.once("connect", () => {
        clearTimeout(timer);
        sock.off("error", onError);
        resolve(sock);
      });
    });

    const conn: Connection = {
      gen,
      socket,
      recvBuf: Buffer.alloc(0),
      inflight: new Map(),
      closed: false,
    };
    socket.on("data", (chunk: Buffer) => this.onData(conn, chunk));
    socket.on("error", (err) =>
      this.teardown(conn, new LocalIpcError("ERR_IPC_CLOSED", err.message))
    );
    socket.on("close", () =>
      this.teardown(conn, new LocalIpcError("ERR_IPC_CLOSED", "wovrad socket closed"))
    );

    try {
      await this.verifyPeer?.((payload) => this.request(conn, payload, DEFAULT_TIMEOUT_MS));
      if (gen !== this.connectionGen || conn.closed) {
        throw new LocalIpcError("ERR_IPC_CLOSED", "connection superseded during handshake");
      }
    } catch (err) {
      this.teardown(conn, new LocalIpcError("ERR_IPC_CLOSED", "handshake failed"));
      throw err;
    }
    this.current = conn;
    return conn;
  }

  close(): void {
    this.connectionGen++; // an attempt still handshaking must not install itself
    if (this.current) {
      this.teardown(this.current, new LocalIpcError("ERR_IPC_CLOSED", "client closed"));
    }
  }

  /** Ends one connection generation: drops its half frame and rejects only its requests. */
  private teardown(conn: Connection, err: Error): void {
    if (conn.closed) return;
    conn.closed = true;
    conn.recvBuf = Buffer.alloc(0);
    conn.socket.destroy();
    if (this.current === conn) this.current = null;
    const pending = [...conn.inflight.values()];
    conn.inflight.clear();
    for (const p of pending) {
      clearTimeout(p.timer);
      p.reject(err);
    }
  }

  private onData(conn: Connection, chunk: Buffer): void {
    if (conn.closed) return;
    conn.recvBuf = conn.recvBuf.length === 0 ? chunk : Buffer.concat([conn.recvBuf, chunk]);
    try {
      while (conn.recvBuf.length > 0) {
        const header = tryDecodeVarint(conn.recvBuf);
        if (!header) return;
        if (header.value > MAX_LOCAL_FRAME) {
          throw new Error(`frame of ${header.value} bytes exceeds the 4 MiB limit`);
        }
        const total = header.used + header.value;
        if (conn.recvBuf.length < total) return;
        const payload = conn.recvBuf.subarray(header.used, total);
        conn.recvBuf = conn.recvBuf.subarray(total);
        const obj = this.LocalResponse.toObject(this.LocalResponse.decode(payload), {
          longs: Number,
          enums: Number,
          bytes: Uint8Array,
          defaults: true,
          oneofs: true,
        }) as Record<string, unknown>;
        const reqId = toNum(obj.requestId);
        const pending = conn.inflight.get(reqId);
        if (!pending) continue;
        conn.inflight.delete(reqId);
        clearTimeout(pending.timer);
        pending.resolve(obj);
      }
    } catch (err) {
      this.teardown(conn, new LocalIpcError("ERR_IPC_FRAME", String((err as Error).message)));
    }
  }

  private async call(
    payload: Record<string, unknown>,
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<Record<string, unknown>> {
    return this.request(await this.acquire(), payload, timeoutMs);
  }

  private request(
    conn: Connection,
    payload: Record<string, unknown>,
    timeoutMs: number
  ): Promise<Record<string, unknown>> {
    const requestId = this.nextId++;
    const encoded = Buffer.from(
      this.LocalRequest.encode(this.LocalRequest.create({ requestId, ...payload })).finish()
    );
    if (encoded.length > MAX_LOCAL_FRAME) {
      return Promise.reject(new LocalIpcError("ERR_IPC_FRAME", "request exceeds the 4 MiB limit"));
    }
    if (conn.closed) {
      return Promise.reject(new LocalIpcError("ERR_IPC_CLOSED", "wovrad socket closed"));
    }
    return new Promise<Record<string, unknown>>((resolve, reject) => {
      // wovrad answers replica requests of one connection in order, so an overdue one may
      // be holding up everything behind it. Drop the generation; the next call reconnects.
      const timer = setTimeout(() => {
        conn.inflight.delete(requestId);
        const what = Object.keys(payload)[0];
        reject(
          new LocalIpcError(
            "ERR_IPC_TIMEOUT",
            `${what} got no reply in ${timeoutMs} ms; its outcome is unknown, refresh before retrying`
          )
        );
        this.teardown(
          conn,
          new LocalIpcError("ERR_IPC_CLOSED", `connection reset after ${what} timed out`)
        );
      }, timeoutMs);
      conn.inflight.set(requestId, {
        timer,
        reject,
        resolve: (resp) => {
          if (resp.body === "error") {
            const e = resp.error as Record<string, unknown>;
            reject(new Error(`wovrad error (${toNum(e.code)}): ${String(e.message ?? "")}`));
            return;
          }
          resolve(resp);
        },
      });
      conn.socket.write(Buffer.concat([encodeVarint(encoded.length), encoded]), (err) => {
        if (err) this.teardown(conn, new LocalIpcError("ERR_IPC_CLOSED", err.message));
      });
    });
  }

  async ping(): Promise<PingInfo> {
    return mapPing(await this.call({ ping: {} }));
  }

  async page(session: string, beforeOrd: number | null, limit: number): Promise<PageView> {
    const resp = await this.call({
      page: {
        session,
        hasBefore: beforeOrd !== null,
        beforeOrd: beforeOrd ?? 0,
        limit,
      },
    });
    const p = resp.page as Record<string, unknown>;
    const rawBlocks = (p.blocks as Record<string, unknown>[]) ?? [];
    const rawGaps = (p.gaps as Record<string, unknown>[]) ?? [];
    const blocks: BlockView[] = rawBlocks.map((b) => ({
      session: String(b.session ?? ""),
      blockId: String(b.blockId ?? ""),
      ord: toNum(b.ord),
      rev: toNum(b.rev),
      text: String(b.text ?? ""),
      sealed: Boolean(b.sealed),
      deleted: Boolean(b.deleted),
      author: mapAuthor(toNum(b.author)),
    }));
    return {
      blocks,
      gaps: rawGaps.map((g) => ({ start: toNum(g.start), end: toNum(g.end) })),
      locked: Boolean(p.locked),
      hasMore: Boolean(p.hasMore),
    };
  }

  async bubbles(session: string): Promise<PendingBubble[]> {
    const resp = await this.call({ bubbles: { session } });
    const b = resp.bubbles as Record<string, unknown>;
    const list = (b.bubbles as Record<string, unknown>[]) ?? [];
    return list.map(mapBubble);
  }

  async draft(session: string): Promise<StoredDraft> {
    const resp = await this.call({ draft: { session } });
    const d = resp.draft as Record<string, unknown>;
    return { text: d.hasDraft ? String(d.text ?? "") : null, version: toNum(d.version) };
  }

  /** Stores or clears the draft only while the stored one is still at `expectedVersion`. */
  async saveDraft(
    session: string,
    text: string | null,
    expectedVersion: number,
    supersede: string | null
  ): Promise<DraftSaved> {
    const resp = await this.call({
      saveDraft: {
        session,
        hasText: text !== null && text.length > 0,
        text: text ?? "",
        expectedVersion,
        ...(supersede === null ? {} : { supersedeCommandId: supersede }),
      },
    });
    const d = resp.saveDraft as Record<string, unknown>;
    return {
      applied: d.applied === true,
      alreadyQueued: d.alreadyQueued === true,
      text: d.hasDraft ? String(d.currentText ?? "") : null,
      version: toNum(d.version),
    };
  }

  async send(input: SendInput): Promise<PendingBubble> {
    const resp = await this.call({
      send: {
        commandId: input.commandId,
        session: input.session,
        task: input.task,
        text: input.text,
        budgetUnits: input.budgetUnits ?? 10,
        pinnedRunner: input.pinnedRunner ?? "",
        retrySafe: input.retrySafe ?? true,
        expectedDraftVersion: input.expectedDraftVersion,
      },
    });
    const b = (resp.bubble as Record<string, unknown>).bubble as Record<string, unknown>;
    return mapBubble(b);
  }

  async followUp(input: FollowUpInput): Promise<PendingBubble> {
    const hasRev = input.expectedRev !== undefined && input.expectedRev !== null;
    const resp = await this.call({
      followUp: {
        commandId: input.commandId,
        session: input.session,
        task: input.task,
        hasExpectedRev: hasRev,
        expectedRev: hasRev ? input.expectedRev : 0,
        text: input.text,
        expectedDraftVersion: input.expectedDraftVersion,
      },
    });
    const b = (resp.bubble as Record<string, unknown>).bubble as Record<string, unknown>;
    return mapBubble(b);
  }

  async cancel(submitCommandId: string, cancelCommandId: string): Promise<CancelOutcome> {
    const resp = await this.call({ cancel: { submitCommandId, cancelCommandId } });
    const c = resp.cancel as Record<string, unknown>;
    return mapCancelOutcome(toNum(c.outcome));
  }

  async scrub(): Promise<boolean> {
    const resp = await this.call({ scrub: {} });
    const s = resp.scrub as Record<string, unknown>;
    return Boolean(s.clean);
  }

  async stats(session: string): Promise<ReplicaStats> {
    const resp = await this.call({ stats: { session } });
    const s = resp.stats as Record<string, unknown>;
    return {
      presentBlocks: toNum(s.presentBlocks),
      maxOrd: toNum(s.maxOrd),
      gapCount: toNum(s.gapCount),
      pendingBubbles: toNum(s.pendingBubbles),
      hasDraft: Boolean(s.hasDraft),
      locked: Boolean(s.locked),
      ready: Boolean(s.ready),
      generation: toNum(s.generation),
      seq: toNum(s.seq),
      dbBytes: toNum(s.dbBytes),
      walBytes: toNum(s.walBytes),
      shmBytes: toNum(s.shmBytes),
    };
  }

  /** Returns the decoded JSON untyped; `contract.ts` turns it into typed values. */
  async m1Call(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<unknown> {
    return m1Result(await this.call(m1Request(method, params), timeoutMs));
  }
}

export interface DaemonLaunchOptions {
  socketPath: string;
  dbPath: string;
  account: string;
  workspace: string;
  workspaceDir: string;
  daemonBinary: string;
  /** Null: next to the replica. */
  stateDir: string | null;
  protoPath: string;
}

/** Identity the daemon proved during the handshake. */
export interface DaemonIdentity {
  pid: number;
  accountId: string;
  workspaceId: string;
  workspaceDir: string;
  dbPath: string;
  localDeviceId: string;
  /** Repository the workspace is bound to; empty if its directory is not one. */
  repoIdentity: string;
}

/**
 * Separate connections keep a long integration or terminal command, or the timeout that
 * ends one, from affecting draft saves and polling.
 */
export interface DaemonSession {
  /** Replica reads, drafts, outbox. */
  data: LocalIpcClient;
  /** Short M1 reads and writes. */
  m1: LocalIpcClient;
  /** Integration and terminal commands, which may run for minutes. */
  exec: LocalIpcClient;
  identity(): DaemonIdentity;
  close(): void;
}

function canonical(p: string): string {
  const abs = path.resolve(p);
  try {
    return fs.realpathSync.native(abs);
  } catch {
    return abs;
  }
}

/** Exported so the E2E run can check it against forged replies. */
export async function verifyDaemon(
  opts: DaemonLaunchOptions,
  call: HandshakeCall,
  /** What an earlier connection of the same session proved. */
  known: DaemonIdentity | null = null
): Promise<DaemonIdentity> {
  const pong = await call({ ping: {} });
  const ping = mapPing(pong);
  const ov = (m1Result(await call(m1Request("m1.overview", {}))) ?? {}) as Record<string, unknown>;

  const problems: string[] = [];
  const same = (label: string, got: unknown, want: string, isPath: boolean) => {
    if (typeof got !== "string" || got === "") {
      problems.push(`${label} 缺失`);
    } else if ((isPath ? canonical(got) : got) !== (isPath ? canonical(want) : want)) {
      problems.push(`${label}: 守护进程为 ${got}，本窗口需要 ${want}`);
    }
  };
  same("account", (pong.ping as Record<string, unknown>).accountId, opts.account, false);
  same("account_id", ov.account_id, opts.account, false);
  same("workspace", ping.workspace, opts.workspace, false);
  same("db_path", ping.dbPath, opts.dbPath, true);
  same("workspace_id", ov.workspace_id, opts.workspace, false);
  same("m1.db_path", ov.db_path, opts.dbPath, true);
  same("workspace_dir", ov.workspace_dir, opts.workspaceDir, true);
  // Empty means the directory is no Git repository; both replies must agree on that as well.
  const pingRepo = (pong.ping as Record<string, unknown>).repoIdentity;
  const repoIdentity = ov.repo_identity === null ? "" : ov.repo_identity;
  if (typeof pingRepo !== "string" || typeof repoIdentity !== "string") {
    problems.push("repo_identity 缺失");
  } else if (pingRepo !== repoIdentity) {
    problems.push(`repo_identity: ping 为 ${pingRepo || "空"}，overview 为 ${repoIdentity || "空"}`);
  } else if (known && known.repoIdentity !== repoIdentity) {
    problems.push(
      `repo_identity: 本窗口已连接的仓库为 ${known.repoIdentity || "空"}，现在变为 ${repoIdentity || "空"}`
    );
  }
  // Came together with conditional draft saves. An earlier wovrad would silently ignore the
  // condition and overwrite what another window stored.
  if (typeof ov.memory_revision !== "number") {
    problems.push("守护进程版本过旧，缺少 memory_revision；请退出它并使用新版本");
  }
  if (typeof ov.local_device_id !== "string" || !ov.local_device_id) {
    problems.push("local_device_id 缺失");
  }
  if (problems.length > 0) {
    throw new LocalIpcError(
      "ERR_DAEMON_MISMATCH",
      `${opts.socketPath} 上的 wovrad 不属于当前账户或工作区（${problems.join("；")}）`
    );
  }
  return {
    pid: ping.pid,
    accountId: opts.account,
    workspaceId: String(ov.workspace_id),
    workspaceDir: String(ov.workspace_dir),
    dbPath: ping.dbPath,
    localDeviceId: String(ov.local_device_id),
    repoIdentity: String(repoIdentity),
  };
}

function nobodyListening(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException)?.code;
  return code === "ENOENT" || code === "ECONNREFUSED";
}

/**
 * Connects to an existing `wovrad`, or launches it detached so it continues
 * running after the Electron UI window closes.
 *
 * A new daemon is started only when nothing is listening. A daemon that answers but
 * belongs to another workspace, or is slow, is reported and never displaced.
 */
export async function connectOrLaunchDaemon(opts: DaemonLaunchOptions): Promise<DaemonSession> {
  let identity: DaemonIdentity | null = null;
  const lane = () =>
    new LocalIpcClient(opts.socketPath, opts.protoPath, async (call) => {
      identity = await verifyDaemon(opts, call, identity);
    });
  const session: DaemonSession = {
    data: lane(),
    m1: lane(),
    exec: lane(),
    identity: () => {
      if (!identity) throw new LocalIpcError("ERR_DAEMON_UNAVAILABLE", "handshake not completed");
      return identity;
    },
    close: () => {
      session.data.close();
      session.m1.close();
      session.exec.close();
    },
  };

  try {
    await session.data.connect();
    return session;
  } catch (err) {
    if (!nobodyListening(err)) throw err;
  }

  if (!fs.existsSync(opts.daemonBinary)) {
    throw new LocalIpcError("ERR_DAEMON_UNAVAILABLE", `wovrad not found at ${opts.daemonBinary}`);
  }
  fs.mkdirSync(path.dirname(opts.socketPath), { recursive: true, mode: 0o700 });
  if (!fs.statSync(opts.workspaceDir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new LocalIpcError(
      "ERR_DAEMON_UNAVAILABLE",
      `workspace directory does not exist: ${opts.workspaceDir}`
    );
  }
  // A file rather than a pipe: wovrad outlives this app and must be able to keep writing.
  const logPath = `${opts.socketPath}.log`;
  const log = fs.openSync(logPath, "w", 0o600);
  const child = spawn(
    opts.daemonBinary,
    [
      ...["--socket", opts.socketPath, "--db", opts.dbPath],
      ...["--workspace", opts.workspace, "--account", opts.account],
      ...(opts.stateDir === null ? [] : ["--state-dir", opts.stateDir]),
    ],
    {
      detached: true,
      stdio: ["ignore", "ignore", log],
      cwd: opts.workspaceDir,
      env: { ...process.env, WOVRA_WORKSPACE_DIR: opts.workspaceDir },
    }
  );
  fs.closeSync(log);
  let failure: string | null = null;
  child.once("error", (e) => {
    failure = String(e);
  });
  // It refuses to start for reasons only the user can settle, such as a changed workspace.
  child.once("exit", (code) => {
    failure = `exited with ${code}`;
    try {
      failure = fs.readFileSync(logPath, "utf8").trim().slice(-2_000) || failure;
    } catch {
      // The log only adds detail.
    }
  });
  child.unref();

  const deadline = Date.now() + 8000;
  let lastErr: unknown;
  while (Date.now() < deadline && failure === null) {
    await new Promise((r) => setTimeout(r, 80));
    try {
      await session.data.connect();
      return session;
    } catch (e) {
      if (!nobodyListening(e)) throw e;
      lastErr = e;
    }
  }
  throw new LocalIpcError(
    "ERR_DAEMON_UNAVAILABLE",
    `wovrad did not come up on ${opts.socketPath}: ${failure ?? String(lastErr)}`
  );
}
