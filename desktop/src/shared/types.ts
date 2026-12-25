export type BlockAuthor = "unspecified" | "user" | "agent";

export interface BlockView {
  session: string;
  blockId: string;
  ord: number;
  rev: number;
  text: string;
  sealed: boolean;
  deleted: boolean;
  author: BlockAuthor;
}

export interface OrdRange {
  start: number;
  end: number;
}

export interface PageView {
  blocks: BlockView[];
  gaps: OrdRange[];
  locked: boolean;
  hasMore: boolean;
}

export type BubbleState =
  | "saved"
  | "sent"
  | "accepted"
  | "rejected"
  | "withdrawn"
  | "needsReview";

export interface PendingBubble {
  commandId: string;
  order: number;
  session: string;
  task: string;
  text: string;
  state: BubbleState;
  dependsOn: string;
  taskRev: number;
  blockId: string;
  hasError: boolean;
  errorCode: number;
  errorMessage: string;
}

export interface SendInput {
  commandId: string;
  session: string;
  task: string;
  text: string;
  budgetUnits?: number;
  pinnedRunner?: string;
  retrySafe?: boolean;
}

export interface FollowUpInput {
  commandId: string;
  session: string;
  task: string;
  expectedRev?: number | null;
  text: string;
}

export type CancelOutcome = "withdrawn" | "queued" | "notFound";

export interface BlockChange {
  blockId: string;
  ord: number;
  rev: number;
  kind: "inserted" | "updated" | "deleted" | "evicted";
  insertIndex: number;
  beforeViewport: boolean;
}

export interface NextResult {
  kind:
    | "idle"
    | "changed"
    | "behind"
    | "intent"
    | "locked"
    | "deviceRevoked"
    | "outdatedHome";
  feed: string;
  session: string;
  fullReload: boolean;
  itemsChanged: boolean;
  changes: BlockChange[];
  anyBeforeViewport: boolean;
  commandId: string;
}

export interface PingInfo {
  pid: number;
  workspace: string;
  dbPath: string;
  socketPath: string;
}

export interface ReplicaStats {
  presentBlocks: number;
  maxOrd: number;
  gapCount: number;
  pendingBubbles: number;
  hasDraft: boolean;
  locked: boolean;
  ready: boolean;
  generation: number;
  seq: number;
  dbBytes: number;
  walBytes: number;
  shmBytes: number;
}

/** Fixed bridge exposed via Electron contextBridge (preload). */
export interface WovraBridge {
  ping(): Promise<PingInfo>;
  page(session: string, beforeOrd: number | null, limit: number): Promise<PageView>;
  bubbles(session: string): Promise<PendingBubble[]>;
  draft(session: string): Promise<string | null>;
  saveDraft(session: string, text: string | null): Promise<void>;
  send(input: SendInput): Promise<PendingBubble>;
  followUp(input: FollowUpInput): Promise<PendingBubble>;
  cancel(submitCommandId: string, cancelCommandId: string): Promise<CancelOutcome>;
  connected(): Promise<Uint8Array>;
  receive(frame: Uint8Array, viewportFirstOrd?: number | null): Promise<NextResult>;
  outgoing(activeSession: string | null, feeds: string[]): Promise<Uint8Array[]>;
  setViewport(session: string, firstVisibleOrd: number | null): Promise<void>;
  scrub(): Promise<boolean>;
  stats(session: string): Promise<ReplicaStats>;
}

declare global {
  interface Window {
    wovra: WovraBridge;
  }
}
