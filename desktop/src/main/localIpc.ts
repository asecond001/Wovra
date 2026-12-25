import net from "node:net";
import path from "node:path";
import fs from "node:fs";
import { spawn } from "node:child_process";
import protobuf from "protobufjs";
import type {
  BlockAuthor,
  BlockChange,
  BlockView,
  BubbleState,
  CancelOutcome,
  FollowUpInput,
  NextResult,
  PageView,
  PendingBubble,
  PingInfo,
  ReplicaStats,
  SendInput,
} from "../shared/types";

const MAX_LOCAL_FRAME = 4 * 1024 * 1024;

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

function mapChangeKind(v: number): BlockChange["kind"] {
  switch (v) {
    case 1:
      return "inserted";
    case 2:
      return "updated";
    case 3:
      return "deleted";
    case 4:
      return "evicted";
    default:
      return "updated";
  }
}

function mapNextKind(v: number): NextResult["kind"] {
  switch (v) {
    case 2:
      return "changed";
    case 3:
      return "behind";
    case 4:
      return "intent";
    case 5:
      return "locked";
    case 6:
      return "deviceRevoked";
    case 7:
      return "outdatedHome";
    default:
      return "idle";
  }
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

interface PendingCall {
  resolve: (resp: Record<string, unknown>) => void;
  reject: (err: Error) => void;
}

/**
 * Unix domain socket client speaking varint length-prefixed `wovra.local.v1`
 * protobuf frames to `wovrad`. Lives exclusively in the Electron main process.
 */
export class LocalIpcClient {
  private readonly socketPath: string;
  private readonly protoPath: string;
  private root: protobuf.Root | null = null;
  private LocalRequest!: protobuf.Type;
  private LocalResponse!: protobuf.Type;
  private socket: net.Socket | null = null;
  private recvBuf: Buffer = Buffer.alloc(0);
  private nextId = 1;
  private readonly inflight = new Map<number, PendingCall>();

  constructor(socketPath: string, protoPath: string) {
    this.socketPath = socketPath;
    this.protoPath = protoPath;
  }

  private async ensureProto(): Promise<void> {
    if (this.root) return;
    this.root = await protobuf.load(this.protoPath);
    this.LocalRequest = this.root.lookupType("wovra.local.v1.LocalRequest");
    this.LocalResponse = this.root.lookupType("wovra.local.v1.LocalResponse");
  }

  async connect(): Promise<void> {
    await this.ensureProto();
    if (this.socket && !this.socket.destroyed) return;
    await new Promise<void>((resolve, reject) => {
      const sock = net.createConnection(this.socketPath);
      const onError = (err: Error) => {
        sock.destroy();
        reject(err);
      };
      sock.once("error", onError);
      sock.once("connect", () => {
        sock.off("error", onError);
        this.socket = sock;
        sock.on("data", (chunk: Buffer) => this.onData(chunk));
        sock.on("error", (err) => this.failAll(err));
        sock.on("close", () => {
          this.socket = null;
          this.failAll(new Error("wovrad socket closed"));
        });
        resolve();
      });
    });
  }

  close(): void {
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
    this.failAll(new Error("LocalIpcClient closed"));
  }

  private failAll(err: Error): void {
    for (const [, p] of this.inflight) {
      p.reject(err);
    }
    this.inflight.clear();
  }

  private onData(chunk: Buffer): void {
    this.recvBuf = Buffer.concat([this.recvBuf, chunk]);
    while (this.recvBuf.length > 0) {
      const header = tryDecodeVarint(this.recvBuf);
      if (!header) return;
      if (header.value > MAX_LOCAL_FRAME) {
        this.failAll(new Error(`Frame ${header.value} exceeds MAX_LOCAL_FRAME`));
        this.socket?.destroy();
        return;
      }
      const total = header.used + header.value;
      if (this.recvBuf.length < total) return;
      const payload = this.recvBuf.subarray(header.used, total);
      this.recvBuf = this.recvBuf.subarray(total);
      const decoded = this.LocalResponse.decode(payload);
      const obj = this.LocalResponse.toObject(decoded, {
        longs: Number,
        enums: Number,
        bytes: Uint8Array,
        defaults: true,
        oneofs: true,
      }) as Record<string, unknown>;
      const reqId = toNum(obj.requestId);
      const pending = this.inflight.get(reqId);
      if (pending) {
        this.inflight.delete(reqId);
        pending.resolve(obj);
      }
    }
  }

  private async call(payloadObj: Record<string, unknown>): Promise<Record<string, unknown>> {
    await this.connect();
    const requestId = this.nextId++;
    const msg = this.LocalRequest.create({ requestId, ...payloadObj });
    const encoded = Buffer.from(this.LocalRequest.encode(msg).finish());
    const frame = Buffer.concat([encodeVarint(encoded.length), encoded]);

    return await new Promise<Record<string, unknown>>((resolve, reject) => {
      this.inflight.set(requestId, {
        resolve: (resp) => {
          if (resp.body === "error") {
            const e = resp.error as Record<string, unknown>;
            reject(new Error(`wovrad error (${toNum(e.code)}): ${String(e.message ?? "")}`));
            return;
          }
          resolve(resp);
        },
        reject,
      });
      this.socket!.write(frame, (err) => {
        if (err) {
          this.inflight.delete(requestId);
          reject(err);
        }
      });
    });
  }

  async ping(): Promise<PingInfo> {
    const resp = await this.call({ ping: {} });
    const p = resp.ping as Record<string, unknown>;
    return {
      pid: toNum(p.pid),
      workspace: String(p.workspace ?? ""),
      dbPath: String(p.dbPath ?? ""),
      socketPath: String(p.socketPath ?? ""),
    };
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

  async draft(session: string): Promise<string | null> {
    const resp = await this.call({ draft: { session } });
    const d = resp.draft as Record<string, unknown>;
    return d.hasDraft ? String(d.text ?? "") : null;
  }

  async saveDraft(session: string, text: string | null): Promise<void> {
    await this.call({
      saveDraft: {
        session,
        hasText: text !== null && text.length > 0,
        text: text ?? "",
      },
    });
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

  async connected(): Promise<Uint8Array> {
    const resp = await this.call({ connected: {} });
    const f = resp.frame as Record<string, unknown>;
    return new Uint8Array((f.frame as Uint8Array) ?? []);
  }

  async receive(frame: Uint8Array, viewportFirstOrd?: number | null): Promise<NextResult> {
    const hasVp = viewportFirstOrd !== undefined && viewportFirstOrd !== null;
    const resp = await this.call({
      receive: {
        frame,
        hasViewportFirstOrd: hasVp,
        viewportFirstOrd: hasVp ? viewportFirstOrd : 0,
      },
    });
    const n = resp.next as Record<string, unknown>;
    const rawChanges = (n.changes as Record<string, unknown>[]) ?? [];
    return {
      kind: mapNextKind(toNum(n.kind)),
      feed: String(n.feed ?? ""),
      session: String(n.session ?? ""),
      fullReload: Boolean(n.fullReload),
      itemsChanged: Boolean(n.itemsChanged),
      changes: rawChanges.map((c) => ({
        blockId: String(c.blockId ?? ""),
        ord: toNum(c.ord),
        rev: toNum(c.rev),
        kind: mapChangeKind(toNum(c.kind)),
        insertIndex: toNum(c.insertIndex),
        beforeViewport: Boolean(c.beforeViewport),
      })),
      anyBeforeViewport: Boolean(n.anyBeforeViewport),
      commandId: String(n.commandId ?? ""),
    };
  }

  async outgoing(activeSession: string | null, feeds: string[]): Promise<Uint8Array[]> {
    const resp = await this.call({
      outgoing: {
        activeSession: activeSession ?? "",
        feeds,
        tail: 40,
        pageSize: 200,
        maxCommands: 64,
      },
    });
    const f = resp.frames as Record<string, unknown>;
    const list = (f.frames as Uint8Array[]) ?? [];
    return list.map((b) => new Uint8Array(b));
  }

  async setViewport(session: string, firstVisibleOrd: number | null): Promise<void> {
    await this.call({
      setViewport: {
        session,
        hasFirstVisibleOrd: firstVisibleOrd !== null,
        firstVisibleOrd: firstVisibleOrd ?? 0,
      },
    });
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

  async m1Call<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const resp = await this.call({
      m1Call: {
        method,
        paramsJson: JSON.stringify(params),
      },
    });
    const m = resp.m1Call as Record<string, unknown>;
    return JSON.parse(String(m.resultJson ?? "{}")) as T;
  }
}

export interface DaemonLaunchOptions {
  socketPath: string;
  dbPath: string;
  workspace: string;
  daemonBinary: string;
  protoPath: string;
}

/**
 * Connects to an existing `wovrad`, or launches it detached so it continues
 * running after the Electron UI window closes.
 */
export async function connectOrLaunchDaemon(opts: DaemonLaunchOptions): Promise<LocalIpcClient> {
  const client = new LocalIpcClient(opts.socketPath, opts.protoPath);
  try {
    await client.ping();
    return client;
  } catch {
    // Not running yet: spawn detached so closing Electron never terminates wovrad.
    if (!fs.existsSync(opts.daemonBinary)) {
      throw new Error(`wovrad binary not found at ${opts.daemonBinary}`);
    }
    const dir = path.dirname(opts.socketPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const child = spawn(
      opts.daemonBinary,
      ["--socket", opts.socketPath, "--db", opts.dbPath, "--workspace", opts.workspace],
      { detached: true, stdio: "ignore" }
    );
    child.unref();

    const deadline = Date.now() + 8000;
    let lastErr: unknown;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 80));
      try {
        await client.ping();
        return client;
      } catch (e) {
        lastErr = e;
      }
    }
    throw new Error(`Timed out waiting for wovrad on ${opts.socketPath}: ${String(lastErr)}`);
  }
}
