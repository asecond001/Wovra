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
  DaemonRoleMode,
  DraftSaved,
  FollowUpInput,
  PageView,
  PendingBubble,
  PingInfo,
  ReplicaStats,
  SendInput,
  StoredDraft,
  V2PushEvent,
} from "../shared/types";

const MAX_LOCAL_FRAME = 4 * 1024 * 1024;
const CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_TIMEOUT_MS = 10_000;
const OUTDATED_EXIT_TIMEOUT_MS = 15_000;

/** Transport-level failure with a stable code the UI and E2E can match on. */
export class LocalIpcError extends Error {
  constructor(
    readonly code:
      | "ERR_IPC_CLOSED"
      | "ERR_IPC_TIMEOUT"
      | "ERR_IPC_FRAME"
      | "ERR_IPC_AUTH"
      | "ERR_DAEMON_MISMATCH"
      | "ERR_DAEMON_OUTDATED"
      | "ERR_DAEMON_UNAVAILABLE",
    message: string
  ) {
    super(`${code}: ${message}`);
    this.name = "LocalIpcError";
  }
}

/** The configured binding still matches, but its verified daemon process has restarted. */
export class DaemonInstanceChangedError extends LocalIpcError {
  constructor(socketPath: string) {
    super("ERR_DAEMON_MISMATCH", `${socketPath} 上的 wovrad 已重启，请重新连接`);
  }
}

/**
 * An earlier release of wovrad (v0.1.1 and before) that serves exactly what this window needs.
 * It outlives the app that started it, so it is still there after the app has been updated.
 */
export class DaemonOutdatedError extends LocalIpcError {
  constructor(
    readonly pid: number,
    detail: string
  ) {
    super("ERR_DAEMON_OUTDATED", `后台仍在运行旧版 wovrad（PID ${pid}），${detail}`);
  }
}

const IPC_TOKEN_HEX = /^[0-9a-fA-F]{64}$/;

/** Validates a 64-hex Windows Named Pipe IPC bearer token without echoing its value. */
export function validateIpcAuthToken(raw: string): string {
  const token = raw.trim();
  if (!IPC_TOKEN_HEX.test(token)) {
    throw new LocalIpcError("ERR_IPC_AUTH", "IPC auth token must be a 64-character hex string");
  }
  return token.toLowerCase();
}

export function isWindowsNamedPipe(socketPath: string): boolean {
  return socketPath.startsWith("\\\\.\\pipe\\");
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
  const role = p.daemonRoleMode;
  return {
    pid: toNum(p.pid),
    accountId: String(p.accountId ?? ""),
    workspace: String(p.workspace ?? ""),
    dbPath: String(p.dbPath ?? ""),
    socketPath: String(p.socketPath ?? ""),
    daemonRoleMode:
      role === "embedded-home" || role === "standalone-home" || role === "paired-remote"
        ? role
        : null,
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
  private eventListener: ((ev: V2PushEvent) => void) | null = null;
  private eventsClosed: { conn: Connection; notify: () => void } | null = null;
  /** Called for every connection after the first one, e.g. after a timeout reset it. */
  onReconnected: (() => void) | null = null;
  private connectedOnce = false;

  constructor(
    private readonly socketPath: string,
    private readonly protoPath: string,
    private readonly verifyPeer?: (call: HandshakeCall) => Promise<void>,
    private readonly resolveAuthToken?: () => string | null
  ) {}

  private async ensureProto(): Promise<void> {
    if (this.root) return;
    const root = await protobuf.load(this.protoPath);
    this.LocalRequest = root.lookupType("wovra.local.v1.LocalRequest");
    this.LocalResponse = root.lookupType("wovra.local.v1.LocalResponse");
    // Cross-platform Windows Named Pipe auth_token (field 99 on LocalRequest).
    // Dynamically ensured so desktop works both before and after local.proto declares it;
    // omitted on macOS/Linux Unix sockets when no token is configured (zero wire change).
    if (!this.LocalRequest.fields["authToken"] && !this.LocalRequest.fields["auth_token"]) {
      this.LocalRequest.add(new protobuf.Field("authToken", 99, "string"));
    }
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
    if (this.connectedOnce) queueMicrotask(() => this.onReconnected?.());
    this.connectedOnce = true;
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
    if (this.eventsClosed?.conn === conn) {
      const { notify } = this.eventsClosed;
      this.eventsClosed = null;
      notify();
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
        if (reqId === 0 && obj.body === "event") {
          const raw = obj.event as Record<string, unknown> | undefined;
          if (raw && this.eventListener) {
            let parsedPayload: Record<string, unknown> = {};
            try {
              const dec = JSON.parse(String(raw.payloadJson ?? "{}"));
              if (dec && typeof dec === "object" && !Array.isArray(dec)) {
                parsedPayload = dec as Record<string, unknown>;
              }
            } catch {
              parsedPayload = {};
            }
            this.eventListener({
              seq: toNum(raw.seq),
              kind: String(raw.kind ?? ""),
              payload: parsedPayload,
              at_ms: toNum(raw.atMs),
              instance_id: String(raw.instanceId ?? ""),
            });
          }
          continue;
        }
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
    let authTokenField: Record<string, string> = {};
    if (this.resolveAuthToken) {
      let token: string | null;
      try {
        token = this.resolveAuthToken();
      } catch (err) {
        return Promise.reject(err);
      }
      if (token !== null) {
        try {
          authTokenField = { authToken: validateIpcAuthToken(token) };
        } catch (err) {
          return Promise.reject(err);
        }
      }
    }
    const encoded = Buffer.from(
      this.LocalRequest.encode(
        this.LocalRequest.create({ requestId, ...authTokenField, ...payload })
      ).finish()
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
      submitCommandId: b.submitCommandId ? String(b.submitCommandId) : null,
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

  /**
   * Subscribes this dedicated connection to wovrad's events, continuing after `sinceSeq` of
   * `instanceId`. `onClose` is called once when the connection ends after that.
   */
  async subscribeEvents(
    instanceId: string,
    sinceSeq: number,
    onEvent: (ev: V2PushEvent) => void,
    onClose: () => void
  ): Promise<void> {
    const conn = await this.acquire();
    this.eventListener = onEvent;
    await this.request(conn, { subscribeEvents: { instanceId, sinceSeq } }, DEFAULT_TIMEOUT_MS);
    if (conn.closed) throw new LocalIpcError("ERR_IPC_CLOSED", "wovrad socket closed");
    this.eventsClosed = { conn, notify: onClose };
  }
}

/** Select the role explicitly when starting a daemon, including on installs with an existing Home. */
export function resolveDaemonRoleMode(env: NodeJS.ProcessEnv): DaemonRoleMode {
  if (env.WOVRA_DAEMON_MODE === "paired-remote" || env.WOVRA_REMOTE_HOME_IDENTITY?.trim()) {
    return "paired-remote";
  }
  return env.WOVRA_DAEMON_MODE === "standalone-home" ? "standalone-home" : "embedded-home";
}

export interface DaemonLaunchOptions {
  socketPath: string;
  dbPath: string;
  account: string;
  workspace: string;
  workspaceDir: string;
  daemonRoleMode: DaemonRoleMode;
  daemonBinary: string;
  /** Null: next to the replica. */
  stateDir: string | null;
  protoPath: string;
  /** True only when explicitly connecting to an externally managed daemon (`WOVRA_EXTERNAL_DAEMON=1`). */
  externalDaemon?: boolean;
  /** Explicit 64-hex IPC token (only honoured when `externalDaemon === true`, never for self-spawned wovrad). */
  authToken?: string | null;
  /** Authoritative token file path(s) written by `wovrad` on Windows Named Pipe. */
  authTokenPaths?: string[];
}

/** Identity the daemon proved during the handshake. */
export interface DaemonIdentity {
  pid: number;
  daemonInstanceId: string;
  daemonRoleMode: DaemonRoleMode;
  accountId: string;
  workspaceId: string;
  workspaceDir: string;
  dbPath: string;
  /** The local M1 device is only present in Home modes. */
  localDeviceId: string | null;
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
  /** Short M1/V2 reads and writes. */
  m1: LocalIpcClient;
  /** Integration and terminal commands, which may run for minutes. */
  exec: LocalIpcClient;
  /** Dedicated push-event stream connection (`SubscribeEventsRequest`). */
  events: LocalIpcClient;
  identity(): DaemonIdentity;
  /**
   * PID of `wovrad` if this Electron process spawned it AND it has not yet exited;
   * cleared automatically on child `exit` event.
   */
  launchedPid(): number | null;
  /**
   * `daemon_instance_id` reported by the self-spawned `wovrad` in its startup ready JSON;
   * null for external/reused daemons or once the spawned child has exited.
   */
  launchedInstanceId(): string | null;
  /** Waits until the self-spawned `wovrad` child exits, returning true once confirmed gone. */
  waitForLaunchedExit(timeoutMs?: number): Promise<boolean>;
  close(): void;
}

/** Strips Windows verbatim drive prefix `\\?\` when followed by `X:\` so Rust `fs::canonicalize` paths match Node paths. */
function normalizeWindowsVerbatimDrive(p: string): string {
  return /^\\\\\?\\[A-Za-z]:\\/.test(p) ? p.slice(4) : p;
}

function canonical(p: string): string {
  const normalized = normalizeWindowsVerbatimDrive(p);
  const abs = path.resolve(normalized);
  try {
    return normalizeWindowsVerbatimDrive(fs.realpathSync.native(abs));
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
  const raw = pong.ping as Record<string, unknown> | undefined;
  const mismatch = (detail: string) => new LocalIpcError(
    "ERR_DAEMON_MISMATCH",
    `${opts.socketPath} 上的 wovrad 与本窗口的配置不匹配（${detail}）`
  );
  if (!raw) throw mismatch("缺少 Ping 响应");
  const ping = mapPing(pong);
  const role = ping.daemonRoleMode;
  const outdated =
    known === null &&
    !raw.daemonInstanceId &&
    // Before roles were reported, every daemon ran its own Home.
    (raw.daemonRoleMode ? role === opts.daemonRoleMode : opts.daemonRoleMode === "embedded-home");
  if (!outdated && (role !== opts.daemonRoleMode || (known && role !== known.daemonRoleMode))) {
    throw mismatch(`daemonRoleMode: 守护进程为 ${role ?? "未知"}，本窗口需要 ${opts.daemonRoleMode}`);
  }

  const problems: string[] = [];
  const same = (label: string, got: unknown, want: string, isPath: boolean) => {
    if (typeof got !== "string" || got === "") {
      problems.push(`${label} 缺失`);
    } else if ((isPath ? canonical(got) : got) !== (isPath ? canonical(want) : want)) {
      problems.push(`${label}: 守护进程为 ${got}，本窗口需要 ${want}`);
    }
  };
  same("account", raw.accountId, opts.account, false);
  same("workspace", ping.workspace, opts.workspace, false);
  same("db_path", ping.dbPath, opts.dbPath, true);
  same("workspace_dir", raw.workspaceDir, opts.workspaceDir, true);
  if (!Number.isInteger(ping.pid) || ping.pid <= 0) problems.push("pid 无效");
  if (outdated) {
    if (problems.length > 0) throw mismatch(problems.join("；"));
    throw new DaemonOutdatedError(ping.pid, "需要先退出它才能连接");
  }
  // Checked above, unless the daemon is outdated.
  if (role === null) throw mismatch("daemonRoleMode 缺失");
  const instanceId = raw.daemonInstanceId;
  if (typeof instanceId !== "string" || !instanceId.trim()) {
    throw mismatch("daemonInstanceId 缺失，请退出正在运行的守护进程并使用新版本");
  }
  const repoIdentity = raw.repoIdentity;
  if (typeof repoIdentity !== "string") throw mismatch("repo_identity 缺失");
  if (known && known.repoIdentity !== repoIdentity) {
    problems.push(`repo_identity: 本窗口已连接的仓库为 ${known.repoIdentity || "空"}，现在变为 ${repoIdentity || "空"}`);
  }
  if (problems.length > 0) throw mismatch(problems.join("；"));

  let localDeviceId: string | null = null;
  if (role === "paired-remote") {
    // Both are local reads. Fleet status can require a live remote Home.
    const status = (m1Result(await call(m1Request("m2.home.status", {}))) ?? {}) as Record<string, unknown>;
    same("m2.workspace", status.workspace, opts.workspace, false);
    same("m2.daemon_role_mode", status.daemon_role_mode, role, false);
    if (status.running !== false) problems.push("配对副本不能运行本地 Home");
    const stats = (await call({ stats: { session: "main" } })).stats as Record<string, unknown> | undefined;
    if (typeof stats?.ready !== "boolean" || typeof stats.locked !== "boolean") {
      problems.push("副本状态缺失");
    }
  } else {
    const ov = (m1Result(await call(m1Request("m1.overview", {}))) ?? {}) as Record<string, unknown>;
    same("account_id", ov.account_id, opts.account, false);
    same("workspace_id", ov.workspace_id, opts.workspace, false);
    same("m1.db_path", ov.db_path, opts.dbPath, true);
    same("m1.workspace_dir", ov.workspace_dir, opts.workspaceDir, true);
    // An empty identity denotes a workspace without a Git repository.
    if ((ov.repo_identity === null ? "" : ov.repo_identity) !== repoIdentity) {
      problems.push("Ping 和 M1 的 repo_identity 不一致");
    }
    if (typeof ov.memory_revision !== "number") {
      problems.push("守护进程版本过旧，缺少 memory_revision；请退出它并使用新版本");
    }
    if (typeof ov.local_device_id === "string" && ov.local_device_id) {
      localDeviceId = ov.local_device_id;
    } else {
      problems.push("local_device_id 缺失");
    }
  }
  if (problems.length > 0) throw mismatch(problems.join("；"));
  if (known) {
    if (known.localDeviceId !== localDeviceId) throw mismatch("本地设备标识发生变化");
    if (known.daemonInstanceId !== instanceId) throw new DaemonInstanceChangedError(opts.socketPath);
    if (known.pid !== ping.pid) throw mismatch("同一守护进程的 PID 发生变化");
  }
  return {
    pid: ping.pid,
    daemonInstanceId: instanceId,
    daemonRoleMode: role,
    accountId: opts.account,
    workspaceId: opts.workspace,
    workspaceDir: String(raw.workspaceDir),
    dbPath: ping.dbPath,
    localDeviceId,
    repoIdentity,
  };
}

function processGone(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "ESRCH";
  }
}

/**
 * Asks an outdated daemon of this very workspace to exit, so the bundled one can take over.
 * It checks for active tasks itself and refuses while there are any; it is never forced or killed.
 */
async function retireOutdatedDaemon(
  opts: DaemonLaunchOptions,
  pid: number,
  resolveToken: (() => string | null) | undefined
): Promise<void> {
  const client = new LocalIpcClient(
    opts.socketPath,
    opts.protoPath,
    async (call) => {
      const found = await verifyDaemon(opts, call).then(
        () => null,
        (err: unknown) => err
      );
      if (found instanceof DaemonOutdatedError && found.pid === pid) return;
      throw found ?? new DaemonInstanceChangedError(opts.socketPath);
    },
    resolveToken
  );
  try {
    const status = (await client.m1Call("daemon.update.preflight", {})) as Record<string, unknown> | null;
    const instanceId = status?.daemon_instance_id;
    if (typeof instanceId !== "string" || !instanceId || status?.daemon_pid !== pid) {
      throw new Error("daemon.update.preflight: 身份缺失或不一致");
    }
    const active = Array.isArray(status.active_tasks) ? status.active_tasks.length : 0;
    if (status.can_install !== true || active > 0) {
      throw new DaemonOutdatedError(pid, `且有 ${active} 个任务未结束；请等任务完成后重试`);
    }
    const reply = (await client.m1Call("daemon.shutdown", {
      daemon_instance_id: instanceId,
      force_with_active_tasks: false,
    })) as Record<string, unknown> | null;
    if (reply?.ok !== true || reply.shutting_down !== true) throw new Error("daemon.shutdown 被拒绝");
  } catch (err) {
    if (err instanceof LocalIpcError && err.code === "ERR_DAEMON_OUTDATED") throw err;
    const reason = String((err as Error)?.message ?? err);
    throw new DaemonOutdatedError(
      pid,
      `无法让它自动退出；请确认没有任务在运行，手动结束该进程后重试（${reason}）`
    );
  } finally {
    client.close();
  }
  const deadline = Date.now() + OUTDATED_EXIT_TIMEOUT_MS;
  while (!processGone(pid)) {
    if (Date.now() > deadline) {
      throw new DaemonOutdatedError(pid, "已请求它退出但尚未结束；请稍后重试，或手动结束该进程");
    }
    await new Promise((r) => setTimeout(r, 80));
  }
}

function nobodyListening(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException)?.code;
  return code === "ENOENT" || code === "ECONNREFUSED";
}

/** Parses the startup ready JSON line written to stdout by `wovrad`. */
export function parseDaemonReadyJson(raw: string): {
  ipcTokenPath: string | null;
  pid: number | null;
  daemonInstanceId: string | null;
} {
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (parsed.status !== "ready") continue;
      const tok =
        typeof parsed.ipc_token_path === "string" && parsed.ipc_token_path.trim().length > 0
          ? parsed.ipc_token_path.trim()
          : null;
      const pid = typeof parsed.pid === "number" && Number.isInteger(parsed.pid) ? parsed.pid : null;
      const daemonInstanceId =
        typeof parsed.daemon_instance_id === "string" && parsed.daemon_instance_id.trim().length > 0
          ? parsed.daemon_instance_id.trim()
          : null;
      return { ipcTokenPath: tok, pid, daemonInstanceId };
    } catch {
      // Partial line while daemon is still writing; retry on next poll.
    }
  }
  return { ipcTokenPath: null, pid: null, daemonInstanceId: null };
}

function readAuthToken(
  socketPath: string,
  allowExplicitToken: boolean,
  explicitToken: string | null | undefined,
  tokenPaths: readonly string[]
): string | null {
  if (allowExplicitToken && explicitToken && explicitToken.trim() !== "") {
    return validateIpcAuthToken(explicitToken);
  }
  for (const p of tokenPaths) {
    try {
      const raw = fs.readFileSync(p, "utf8");
      if (raw.trim().length > 0) return validateIpcAuthToken(raw);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") continue;
      throw new LocalIpcError(
        "ERR_IPC_AUTH",
        `failed to read IPC token: ${String((err as Error).message)}`
      );
    }
  }
  if (isWindowsNamedPipe(socketPath)) {
    throw new LocalIpcError(
      "ERR_IPC_AUTH",
      "Windows Named Pipe IPC requires a 64-hex auth token from wovrad ipc.token (or WOVRA_IPC_TOKEN with WOVRA_EXTERNAL_DAEMON=1)"
    );
  }
  return null;
}

/**
 * Connects to an existing `wovrad`, or launches it detached so it continues
 * running after the Electron UI window closes.
 *
 * A new daemon is started only when nothing is listening. A daemon that answers but
 * belongs to another workspace, or is slow, is reported and never displaced. Only an
 * outdated one of the same workspace is asked to exit, if it is idle.
 */
export async function connectOrLaunchDaemon(opts: DaemonLaunchOptions): Promise<DaemonSession> {
  let identity: DaemonIdentity | null = null;
  let spawnedPid: number | null = null;
  let spawnedInstanceId: string | null = null;
  let spawnedExited = false;
  const exitWaiters: Array<() => void> = [];
  // P1-7: Explicit WOVRA_IPC_TOKEN is only permitted when explicitly attaching to an external
  // daemon (`WOVRA_EXTERNAL_DAEMON=1`). Self-spawned `wovrad` ALWAYS reads the daemon's own
  // authoritative `ipc.token` file (preferring `ready.ipc_token_path`).
  let useExternalToken = opts.externalDaemon === true;
  const authoritativeTokenPaths: string[] = [...(opts.authTokenPaths ?? [])];

  const resolveToken =
    (useExternalToken && opts.authToken) ||
    authoritativeTokenPaths.length > 0 ||
    isWindowsNamedPipe(opts.socketPath)
      ? () =>
          readAuthToken(
            opts.socketPath,
            useExternalToken,
            opts.authToken,
            authoritativeTokenPaths
          )
      : undefined;

  const lane = () =>
    new LocalIpcClient(
      opts.socketPath,
      opts.protoPath,
      async (call) => {
        const verified = await verifyDaemon(opts, call, identity);
        identity ??= verified;
      },
      resolveToken
    );

  const waitForLaunchedExit = async (timeoutMs = 5_000): Promise<boolean> => {
    const pid = spawnedPid;
    if (spawnedExited || pid === null) return true;
    const isGone = () => {
      if (spawnedExited || spawnedPid === null) return true;
      try {
        process.kill(pid, 0);
        return false;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ESRCH") {
          spawnedExited = true;
          spawnedPid = null;
          spawnedInstanceId = null;
          return true;
        }
        return false;
      }
    };
    if (isGone()) return true;
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const done = (exited: boolean) => {
        if (settled) return;
        settled = true;
        clearInterval(poll);
        clearTimeout(timer);
        resolve(exited);
      };
      exitWaiters.push(() => done(true));
      const poll = setInterval(() => {
        if (isGone()) done(true);
      }, 60);
      const timer = setTimeout(() => done(isGone()), timeoutMs);
    });
  };

  const session: DaemonSession = {
    data: lane(),
    m1: lane(),
    exec: lane(),
    events: lane(),
    identity: () => {
      if (!identity) throw new LocalIpcError("ERR_DAEMON_UNAVAILABLE", "handshake not completed");
      return identity;
    },
    launchedPid: () => (spawnedExited ? null : spawnedPid),
    launchedInstanceId: () => (spawnedExited ? null : spawnedInstanceId),
    waitForLaunchedExit,
    close: () => {
      session.data.close();
      session.m1.close();
      session.exec.close();
      session.events.close();
    },
  };

  try {
    await session.data.connect();
    return session;
  } catch (err) {
    if (err instanceof DaemonOutdatedError && !opts.externalDaemon) {
      await retireOutdatedDaemon(opts, err.pid, resolveToken);
    } else if (!nobodyListening(err)) {
      throw err;
    }
  }

  if (opts.externalDaemon) {
    throw new LocalIpcError(
      "ERR_DAEMON_UNAVAILABLE",
      `WOVRA_EXTERNAL_DAEMON=1 is set, but no wovrad is listening on ${opts.socketPath}`
    );
  }

  if (!fs.existsSync(opts.daemonBinary)) {
    throw new LocalIpcError("ERR_DAEMON_UNAVAILABLE", `wovrad not found at ${opts.daemonBinary}`);
  }
  const namedPipe = isWindowsNamedPipe(opts.socketPath);
  if (!namedPipe) {
    fs.mkdirSync(path.dirname(opts.socketPath), { recursive: true, mode: 0o700 });
  }
  if (!fs.statSync(opts.workspaceDir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new LocalIpcError(
      "ERR_DAEMON_UNAVAILABLE",
      `workspace directory does not exist: ${opts.workspaceDir}`
    );
  }
  // Self-spawned wovrad MUST authenticate via its own generated ipc.token, never a stale env override.
  useExternalToken = false;

  // Files rather than pipes: wovrad outlives this app and must never hit SIGPIPE or block.
  const logDir = namedPipe ? (opts.stateDir ?? path.dirname(opts.dbPath)) : path.dirname(opts.socketPath);
  fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
  const logPath = namedPipe ? path.join(logDir, "wovrad.log") : `${opts.socketPath}.log`;
  const readyPath = namedPipe ? path.join(logDir, "wovrad.ready") : `${opts.socketPath}.ready`;
  const log = fs.openSync(logPath, "w", 0o600);
  const readyFd = fs.openSync(readyPath, "w", 0o600);
  const childEnv: NodeJS.ProcessEnv = { ...process.env, WOVRA_WORKSPACE_DIR: opts.workspaceDir };
  delete childEnv.WOVRA_IPC_TOKEN;
  delete childEnv.WOVRA_IPC_TOKEN_PATH;
  const child = spawn(
    opts.daemonBinary,
    [
      "--mode", opts.daemonRoleMode,
      ...["--socket", opts.socketPath, "--db", opts.dbPath],
      ...["--workspace", opts.workspace, "--account", opts.account],
      ...(opts.stateDir === null ? [] : ["--state-dir", opts.stateDir]),
    ],
    {
      detached: true,
      windowsHide: true,
      stdio: ["ignore", readyFd, log],
      cwd: opts.workspaceDir,
      env: childEnv,
    }
  );
  fs.closeSync(log);
  fs.closeSync(readyFd);
  spawnedPid = child.pid ?? null;
  let failure: string | null = null;
  child.once("error", (e) => {
    failure = String(e);
  });
  // P1-4: Clear launched record immediately whenever the spawned daemon exits on its own or via shutdown.
  child.once("exit", (code) => {
    spawnedExited = true;
    spawnedPid = null;
    spawnedInstanceId = null;
    for (const w of exitWaiters.splice(0)) w();
    if (!identity) {
      failure = `exited with ${code}`;
      try {
        failure = fs.readFileSync(logPath, "utf8").trim().slice(-2_000) || failure;
      } catch {
        // The log only adds detail.
      }
    }
  });
  child.unref();

  // Cold first-launch on Windows runs ACL hardening before binding the named pipe; give it
  // enough headroom so we don't time out prematurely and trigger a respawn loop.
  const deadline = Date.now() + (namedPipe ? 25_000 : 8_000);
  let lastErr: unknown;
  while (Date.now() < deadline && failure === null) {
    await new Promise((r) => setTimeout(r, 80));
    // Pick up authoritative `ipc_token_path` and `daemon_instance_id` emitted in wovrad's ready JSON.
    try {
      const readyRaw = fs.readFileSync(readyPath, "utf8");
      const info = parseDaemonReadyJson(readyRaw);
      if (info.daemonInstanceId) spawnedInstanceId = info.daemonInstanceId;
      if (info.ipcTokenPath && !authoritativeTokenPaths.includes(info.ipcTokenPath)) {
        authoritativeTokenPaths.unshift(info.ipcTokenPath);
      }
    } catch {
      // Ready line not written yet.
    }
    try {
      await session.data.connect();
      // Best-effort final read of ready JSON if connect succeeded before the loop read it.
      if (!spawnedInstanceId) {
        try {
          const info = parseDaemonReadyJson(fs.readFileSync(readyPath, "utf8"));
          if (info.daemonInstanceId) spawnedInstanceId = info.daemonInstanceId;
        } catch {
          // ignore
        }
      }
      return session;
    } catch (e) {
      // On Windows, wovrad may create the pipe slightly before writing ipc.token.
      const isTokenPending =
        namedPipe && e instanceof LocalIpcError && e.code === "ERR_IPC_AUTH";
      if (!nobodyListening(e) && !isTokenPending) throw e;
      lastErr = e;
    }
  }
  throw new LocalIpcError(
    "ERR_DAEMON_UNAVAILABLE",
    `wovrad did not come up on ${opts.socketPath}: ${failure ?? String(lastErr)}`
  );
}
