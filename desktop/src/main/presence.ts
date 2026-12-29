/**
 * Whether the user is at this computer, as wovrad is told.
 *
 * Each fact is kept on its own, because none implies another: a computer that wakes up may
 * still show its lock screen, and one that is online may be locked. Only `unlocked()` ends a
 * lock. The lease is renewed only while every condition for it holds.
 */

export interface PresenceUpdate {
  online: boolean;
  screen_locked: boolean;
  window_focused: boolean;
  renew: boolean;
}

export interface PresenceFacts {
  /** A verified connection to wovrad exists. */
  connected: boolean;
  screenLocked: boolean;
  systemSuspended: boolean;
  windowFocused: boolean;
  /** The workbench has a window. Without one nobody is there to attend anything. */
  windowOpen: boolean;
}

export const HEARTBEAT_MS = 45_000;

export function presenceUpdate(f: PresenceFacts): PresenceUpdate {
  const online = f.connected && f.windowOpen && !f.systemSuspended;
  const window_focused = online && !f.screenLocked && f.windowFocused;
  return { online, screen_locked: f.screenLocked, window_focused, renew: window_focused };
}

export interface PresenceDeps {
  /** Sends one report over the current connection; never opens one. */
  report(update: PresenceUpdate): Promise<void>;
  /** Asks the system now. A lock may have happened while nothing could be received. */
  screenIsLocked(): boolean;
  every(ms: number, fn: () => void): () => void;
}

export class PresenceMonitor {
  private facts: PresenceFacts;
  private stopHeartbeat: (() => void) | null = null;

  constructor(private readonly deps: PresenceDeps) {
    this.facts = {
      connected: false,
      screenLocked: false,
      systemSuspended: false,
      windowFocused: false,
      windowOpen: false,
    };
  }

  get state(): Readonly<PresenceFacts> {
    return this.facts;
  }

  /** Starts the heartbeat; also when a window comes back after the last one was closed. */
  windowOpened(): void {
    if (this.deps.screenIsLocked()) this.facts.screenLocked = true;
    this.facts.windowOpen = true;
    this.stopHeartbeat ??= this.deps.every(HEARTBEAT_MS, () => {
      // Without focus there is nothing to renew. The lease runs out by itself.
      if (presenceUpdate(this.facts).renew) this.push();
    });
    this.push();
  }

  /** Takes the lease back before the connection goes. Resolves once wovrad has been told. */
  async windowsClosed(): Promise<void> {
    this.stopHeartbeat?.();
    this.stopHeartbeat = null;
    this.facts.windowOpen = false;
    this.facts.windowFocused = false;
    if (this.facts.connected) await this.deps.report(presenceUpdate(this.facts)).catch(() => undefined);
  }

  /** wovrad knows nothing about a new connection, so it gets the current state at once. */
  connected(): void {
    this.facts.connected = true;
    this.push();
  }

  disconnected(): void {
    this.facts.connected = false;
  }

  locked(): void {
    this.facts.screenLocked = true;
    this.push();
  }

  unlocked(): void {
    this.facts.screenLocked = false;
    this.push();
  }

  suspended(): void {
    this.facts.systemSuspended = true;
    this.push();
  }

  /** The computer runs again. Whether its screen is locked is another matter. */
  resumed(): void {
    this.facts.systemSuspended = false;
    if (this.deps.screenIsLocked()) this.facts.screenLocked = true;
    this.push();
  }

  focusChanged(focused: boolean): void {
    if (this.facts.windowFocused === focused) return;
    this.facts.windowFocused = focused;
    this.push();
  }

  private push(): void {
    if (this.facts.connected) void this.deps.report(presenceUpdate(this.facts)).catch(() => undefined);
  }
}
