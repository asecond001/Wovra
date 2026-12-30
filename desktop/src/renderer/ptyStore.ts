import type { V2PtyAttachment, V2PtyInfo, V2PushEvent } from "../shared/types";

const MAX_CHARS = 64 * 1024;

export interface PtyView {
  pty: V2PtyInfo;
  text: string;
  /** Monotonic total characters appended since the last reset (for incremental xterm.js streaming). */
  totalChars: number;
  /** Incremented whenever the terminal buffer is reset or cleared. */
  resetGen: number;
  /** Non-null when the event stream was interrupted or reported a gap for this terminal. */
  gapBanner: string | null;
}

interface Entry {
  view: PtyView;
  /** When it was put here, see `PtyStore.clock`. */
  since: number;
  /** Said once the output that is still being read is there. */
  farewell: string | null;
  /** Last contiguous byte offset received without an unresolved gap. */
  end: number;
  /** True when a gap or failed attach left missing bytes unresolved. */
  gapDirty: boolean;
  decoder: TextDecoder;
  /** Output that arrives while the scrollback is being read. */
  waiting: { offset: number; bytes: Uint8Array }[] | null;
}

export interface PtyDeps {
  list(): Promise<{ ptys: V2PtyInfo[] }>;
  attach(ptyId: string, projectId: string): Promise<V2PtyAttachment>;
}

export function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function encodeBase64(text: string): string {
  let bin = "";
  for (const b of new TextEncoder().encode(text)) bin += String.fromCharCode(b);
  return btoa(bin);
}

/**
 * What a plain text view can show of terminal output: without colours, cursor movement and
 * titles, and with the last version of a line that a program wrote over.
 */
export function plainText(raw: string): string {
  return raw
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\|$)/g, "") // window titles and links
    .replace(/\u001b\[[0-?]*[ -/]*(?:[@-~]|$)/g, "") // colours, cursor, modes
    .replace(/\u001b[ -/]*[0-~]?/g, "")
    .split("\n")
    .map((line) => {
      const last = line.replace(/\r+$/, "").split("\r").pop()!;
      let out = "";
      for (const c of last) out = c === "\b" ? out.slice(0, -1) : out + c;
      return out;
    })
    .join("\n");
}

/**
 * The terminal of every project, with its output. It lives outside the panel: a terminal keeps
 * running and collecting output while another project or tab is on screen, and coming back
 * shows it again. Output is placed by its byte offset, so nothing is shown twice, and a hole
 * makes it read the scrollback again instead of passing unnoticed.
 *
 * Answers may arrive late and in any order. One that a later one overtook, or whose terminal
 * was replaced meanwhile, changes nothing. A terminal that has ended never comes back.
 */
export class PtyStore {
  private readonly byProject = new Map<string, Entry>();
  private readonly listeners = new Set<() => void>();
  /** Terminals known to have ended. IDs are not used twice. */
  private readonly ended = new Set<string>();
  /** Counts requests and new entries, to tell which came first. */
  private clock = 0;
  private lastSync = 0;

  constructor(private readonly deps: PtyDeps) {}

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  view(projectId: string | null): PtyView | null {
    return (projectId !== null && this.byProject.get(projectId)?.view) || null;
  }

  /** Takes over a terminal that was just started for `projectId`. */
  async opened(projectId: string, pty: V2PtyInfo): Promise<void> {
    const entry = this.add(projectId, pty, `[已启动 ${pty.shell} · ${pty.cwd}]\n`);
    this.emit();
    await this.reload(projectId, entry);
  }

  /** Forgets a terminal the user closed. */
  closed(projectId: string): void {
    const entry = this.byProject.get(projectId);
    if (entry) this.ended.add(entry.view.pty.pty_id);
    if (this.byProject.delete(projectId)) this.emit();
  }

  clear(projectId: string): void {
    const entry = this.byProject.get(projectId);
    if (entry) {
      this.show(entry, {
        text: "",
        totalChars: 0,
        resetGen: entry.view.resetGen + 1,
        gapBanner: null,
      });
    }
  }

  note(projectId: string, text: string): void {
    const entry = this.byProject.get(projectId);
    if (entry) this.append(entry, `\n[${text}]\n`);
  }

  /** Compares with what wovrad has: after a (re)connection or lost events. */
  async sync(): Promise<void> {
    const asked = ++this.clock;
    const { ptys } = await this.deps.list();
    if (asked < this.lastSync) return;
    this.lastSync = asked;
    for (const entry of this.alive()) {
      // One that was started after the question cannot be in the answer.
      if (entry.since > asked) continue;
      if (!ptys.some((p) => p.alive && p.pty_id === entry.view.pty.pty_id)) {
        this.end(entry, "终端已结束：它不再由 wovrad 运行");
      }
    }
    await Promise.all(
      ptys
        .filter((p) => p.alive && p.project_id !== null && !this.ended.has(p.pty_id))
        .map(async (pty) => {
          const projectId = pty.project_id!;
          let entry = this.byProject.get(projectId);
          if (entry?.view.pty.alive && entry.view.pty.pty_id !== pty.pty_id) return;
          if (!entry?.view.pty.alive) {
            entry = this.add(projectId, pty, "");
          }
          await this.reload(projectId, entry);
        })
    );
  }

  handle(ev: V2PushEvent): void {
    if (ev.kind === "stream.interrupted") {
      for (const e of this.alive()) {
        e.gapDirty = true;
        this.show(e, { gapBanner: "实时输出流已中断，正在重新连接并校验滚动缓冲…" });
        this.append(e, "\n[输出流已中断，正在重新连接…]\n");
      }
    } else if (ev.kind === "stream.ready") {
      // Only clear gap banners after resyncing scrollback succeeds cleanly.
      if (this.alive().some((e) => e.gapDirty || e.view.gapBanner !== null)) {
        void this.sync().catch(() => undefined);
      }
    } else if (ev.kind === "stream.gap") {
      const why =
        ev.payload.reason === "instance_changed" ? "wovrad 已重启" : "有一段输出没有收到";
      for (const e of this.alive()) {
        e.gapDirty = true;
        // Never claim "已自动重同步" until `list` + `attach` actually succeed without loss (P2 #12).
        this.show(e, { gapBanner: `${why}，正在重同步终端缓冲…` });
        this.append(e, `\n[${why}，正在重新读取]\n`);
      }
      void this.sync().catch(() => undefined);
    } else if (ev.kind === "pty.output" || ev.kind === "pty.exit") {
      // Also one that is not known here yet: its start or the list may still be on the way.
      if (ev.kind === "pty.exit") this.ended.add(String(ev.payload.pty_id));
      const projectId = String(ev.payload.project_id ?? "");
      const entry = this.byProject.get(projectId);
      if (!entry || entry.view.pty.pty_id !== ev.payload.pty_id) return;
      if (ev.kind === "pty.output") {
        this.output(projectId, entry, Number(ev.payload.offset), decodeBase64(String(ev.payload.data_b64)));
      } else {
        this.end(entry, `终端已退出，代码 ${String(ev.payload.exit_code ?? "未知")}`);
      }
    }
  }

  private alive(): Entry[] {
    return [...this.byProject.values()].filter((e) => e.view.pty.alive);
  }

  private add(projectId: string, pty: V2PtyInfo, text: string): Entry {
    const prevGen = this.byProject.get(projectId)?.view.resetGen ?? 0;
    const entry: Entry = {
      view: {
        pty: this.current(pty),
        text,
        totalChars: text.length,
        resetGen: prevGen + 1,
        gapBanner: null,
      },
      since: ++this.clock,
      farewell: null,
      end: 0,
      gapDirty: false,
      decoder: new TextDecoder(),
      waiting: null,
    };
    this.byProject.set(projectId, entry);
    return entry;
  }

  /** What is known about a terminal, whatever an answer from earlier says. */
  private current(pty: V2PtyInfo): V2PtyInfo {
    return this.ended.has(pty.pty_id) ? { ...pty, alive: false } : pty;
  }

  private end(entry: Entry, why: string): void {
    this.ended.add(entry.view.pty.pty_id);
    this.show(entry, { pty: { ...entry.view.pty, alive: false } });
    // Its last output may still be on the way and belongs before this.
    if (entry.waiting) entry.farewell = why;
    else this.append(entry, `\n[${why}]\n`);
  }

  private output(projectId: string, entry: Entry, offset: number, bytes: Uint8Array): void {
    if (entry.waiting) {
      entry.waiting.push({ offset, bytes });
      return;
    }
    if (offset > entry.end) {
      void this.reload(projectId, entry, { offset, bytes });
      return;
    }
    const fresh = bytes.subarray(entry.end - offset);
    if (fresh.length === 0) return;
    entry.end += fresh.length;
    this.append(entry, entry.decoder.decode(fresh, { stream: true }));
  }

  private async reload(
    projectId: string,
    entry: Entry,
    first?: { offset: number; bytes: Uint8Array }
  ): Promise<void> {
    if (entry.waiting) return;
    const waiting = (entry.waiting = first ? [first] : []);
    let attachSucceeded = false;
    try {
      const got = await this.deps.attach(entry.view.pty.pty_id, projectId);
      if (this.byProject.get(projectId) !== entry) return;
      attachSucceeded = true;
      const scrollback = decodeBase64(got.scrollback_b64);
      const from = got.end_offset - scrollback.length;
      const missing = from > entry.end;
      if (got.end_offset > entry.end) {
        if (missing) {
          // Scrollback ring overtook `entry.end`: rebuild cleanly from snapshot with bumped resetGen
          // so xterm never mixes fragmented pre-gap/post-gap lines (P2 #6).
          entry.decoder = new TextDecoder();
          const rebuilt = `[更早的输出已不可用]\n${entry.decoder.decode(scrollback, { stream: true })}`.slice(
            -MAX_CHARS
          );
          entry.end = got.end_offset;
          this.show(entry, {
            text: rebuilt,
            totalChars: rebuilt.length,
            resetGen: entry.view.resetGen + 1,
          });
        } else {
          const fresh = scrollback.subarray(Math.max(0, entry.end - from));
          entry.end = got.end_offset;
          this.append(entry, entry.decoder.decode(fresh, { stream: true }));
        }
      }
      if (!got.pty.alive) this.ended.add(got.pty.pty_id);
      entry.gapDirty = missing;
      this.show(entry, {
        pty: this.current(got.pty),
        gapBanner: missing ? "更早的终端输出已不可用，以下为最新缓冲" : null,
      });
    } catch {
      // P2 #6: Preserve explicit gap state, last contiguous offset `entry.end`, AND the contiguous
      // prefix `TextDecoder` (do NOT reset `entry.decoder`, because `entry.end` did not move and
      // any leading byte of a split UTF-8 character at `entry.end` still belongs to the next sync!).
      entry.gapDirty = true;
      if (this.byProject.get(projectId) === entry && entry.view.pty.alive) {
        this.show(entry, { gapBanner: "终端滚动缓冲同步失败，存在未补齐的输出缺口" });
      }
    }
    entry.waiting = null;
    for (const w of waiting) {
      if (w.offset > entry.end) {
        // P2 #6: NEVER render an out-of-order chunk past `entry.end` (prevents `acbc` duplication),
        // and preserve `entry.decoder` so split multi-byte UTF-8 chars at `entry.end` decode intact
        // once resync backfills the missing bytes!
        entry.gapDirty = true;
        if (this.byProject.get(projectId) === entry && entry.view.pty.alive) {
          this.show(entry, {
            gapBanner: attachSucceeded
              ? "检测到终端输出缺口，部分输出未能补齐"
              : "终端滚动缓冲同步失败，存在未补齐的输出缺口",
          });
        }
        continue;
      }
      this.output(projectId, entry, w.offset, w.bytes);
    }
    if (entry.farewell !== null) {
      this.append(entry, `\n[${entry.farewell}]\n`);
      entry.farewell = null;
    }
  }

  private append(entry: Entry, text: string): void {
    if (text) {
      this.show(entry, {
        text: (entry.view.text + text).slice(-MAX_CHARS),
        totalChars: entry.view.totalChars + text.length,
      });
    }
  }

  private show(entry: Entry, change: Partial<PtyView>): void {
    entry.view = { ...entry.view, ...change };
    this.emit();
  }

  private emit(): void {
    for (const l of this.listeners) l();
  }
}
