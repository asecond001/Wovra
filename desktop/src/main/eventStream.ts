import type { V2PushEvent } from "../shared/types";

/**
 * Keeps one subscription to wovrad's events alive.
 *
 * It remembers the daemon instance and the number of the last event. A new subscription
 * continues from there; wovrad replays what was missed, or says with `stream.gap` that it
 * cannot. The page also hears when the stream breaks (`stream.interrupted`), so it never shows
 * old state as if it were live.
 */

export interface StreamDeps {
  /** Subscribes on the current connection. `onClose` fires once when that connection ends. */
  subscribe(
    instanceId: string,
    lastSeq: number,
    onEvent: (ev: V2PushEvent) => void,
    onClose: () => void
  ): Promise<void>;
  deliver(ev: V2PushEvent): void;
  after(ms: number, fn: () => void): () => void;
}

export const FIRST_RETRY_MS = 250;
export const MAX_RETRY_MS = 10_000;

export class EventStream {
  private running = false;
  private instanceId = "";
  private lastSeq = 0;
  private failures = 0;
  private interrupted = false;
  /** Raised with every subscription, so a late event of an old one is not taken for a new one. */
  private generation = 0;
  private cancelRetry: (() => void) | null = null;

  constructor(private readonly deps: StreamDeps) {}

  start(): void {
    if (this.running) return;
    this.running = true;
    this.subscribe();
  }

  /** Ends the stream. A later `start` continues where it stopped. */
  stop(): void {
    this.running = false;
    this.generation++;
    this.cancelRetry?.();
    this.cancelRetry = null;
  }

  private subscribe(): void {
    const gen = ++this.generation;
    const current = () => this.running && gen === this.generation;
    this.deps
      .subscribe(
        this.instanceId,
        this.lastSeq,
        (ev) => {
          if (current()) this.receive(ev);
        },
        () => {
          if (current()) this.lost();
        }
      )
      .catch(() => {
        if (current()) this.lost();
      });
  }

  private receive(ev: V2PushEvent): void {
    this.failures = 0;
    if (ev.kind === "stream.ready") {
      this.interrupted = false;
      // The number continues only within one instance. After a change, a gap follows.
      if (ev.instance_id !== this.instanceId) this.lastSeq = ev.seq;
      this.instanceId = ev.instance_id;
    } else if (ev.kind === "stream.gap") {
      this.lastSeq = ev.seq;
    } else if (ev.seq <= this.lastSeq) {
      return; // already delivered before the interruption
    } else {
      this.lastSeq = ev.seq;
    }
    this.deps.deliver(ev);
  }

  private lost(): void {
    this.generation++;
    if (!this.interrupted) {
      this.interrupted = true;
      this.deps.deliver({
        seq: this.lastSeq,
        kind: "stream.interrupted",
        payload: {},
        at_ms: Date.now(),
        instance_id: this.instanceId,
      });
    }
    const delay = Math.min(FIRST_RETRY_MS * 2 ** this.failures, MAX_RETRY_MS);
    this.failures++;
    this.cancelRetry = this.deps.after(delay, () => {
      this.cancelRetry = null;
      if (this.running) this.subscribe();
    });
  }
}
