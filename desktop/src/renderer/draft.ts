import type { DraftSaved } from "../shared/types";

const DEBOUNCE_MS = 200;
const RETRY_MS = 2_000;
const MAX_CONFLICTS = 20;
const ENVELOPE = "wovra-draft/2\n";

/** One send whose outcome no window has confirmed yet. */
export interface PendingSend {
  commandId: string;
  task: string;
  followUp: string | null;
  /** The composer text exactly as it was when the send began. */
  text: string;
}

/** What a session's stored draft holds. */
export interface DraftDoc {
  /** Unconfirmed sends of any window. */
  sends: (PendingSend & {
    /** The user rewrote the text afterwards; if the send failed there is nothing to bring back. */
    replaced: boolean;
  })[];
  /** Text not yet sent, without the texts in `sends`. */
  text: string;
}

/**
 * `supersede` names a send the stored text replaces. In the same transaction wovrad makes sure
 * that it is never queued any more, or reports that it already was.
 */
export type SaveDraft = (
  text: string | null,
  expectedVersion: number,
  supersede: string | null
) => Promise<DraftSaved>;

/**
 * The draft and all unconfirmed sends share one stored value, so there is no moment at which
 * one is on disk without the other, and a window can store its draft without erasing the
 * record of another window's send. With nothing unconfirmed the draft is plain text.
 */
export function encodeDraft({ sends, text }: DraftDoc): string | null {
  if (sends.length > 0 || text.startsWith(ENVELOPE)) {
    return ENVELOPE + JSON.stringify({ sends, text });
  }
  return text === "" ? null : text;
}

export function decodeDraft(stored: string | null): DraftDoc {
  const plain = { sends: [], text: stored ?? "" };
  if (!stored?.startsWith(ENVELOPE)) return plain;
  try {
    const raw = JSON.parse(stored.slice(ENVELOPE.length)) as Partial<DraftDoc>;
    if (typeof raw.text !== "string" || !Array.isArray(raw.sends)) return plain;
    const valid = raw.sends.every(
      (s) =>
        typeof s.commandId === "string" && typeof s.task === "string" && typeof s.text === "string"
    );
    if (!valid) return plain;
    return {
      text: raw.text,
      sends: raw.sends.map((s) => ({
        commandId: s.commandId,
        task: s.task,
        followUp: typeof s.followUp === "string" ? s.followUp : null,
        text: s.text,
        replaced: s.replaced === true,
      })),
    };
  } catch {
    return plain; // not ours after all: show it rather than lose it
  }
}

/** The send a newly opened window takes over: it never arrived, and its text is still wanted. */
export function unfinishedSend(doc: DraftDoc, queued: ReadonlySet<string>): PendingSend | null {
  return doc.sends.find((s) => !queued.has(s.commandId) && !s.replaced) ?? null;
}

/**
 * Combines two edits of `base`. What one side removed (because it was sent, for example) stays
 * removed, and what either side wrote is kept.
 */
export function mergeText(base: string, mine: string, theirs: string): string {
  if (theirs === base || mine === theirs) return mine;
  if (mine === base) return theirs;
  if (mine.startsWith(base) && theirs.startsWith(base)) {
    // One may already contain the other, for example when only the reply to a save was lost.
    if (mine.startsWith(theirs)) return mine;
    if (theirs.startsWith(mine)) return theirs;
  }
  return (
    replaceBase(mine, base, theirs) ??
    replaceBase(theirs, base, mine) ??
    (theirs && mine ? `${theirs}\n${mine}` : theirs || mine)
  );
}

/** `text` with the unchanged `base` in it replaced, or null if `base` cannot be told apart. */
function replaceBase(text: string, base: string, replacement: string): string | null {
  if (base === "") return null;
  let at = text.startsWith(base) ? 0 : text.endsWith(base) ? text.length - base.length : -1;
  if (at < 0) {
    const line = text.indexOf(`\n${base}`);
    if (line < 0) return null;
    at = line + 1;
  }
  let before = text.slice(0, at);
  let after = text.slice(at + base.length);
  if (replacement === "") {
    // Do not leave the line break behind that set the removed part off.
    if (before === "" && after.startsWith("\n")) after = after.slice(1);
    else if (before.endsWith("\n") && !/^[^\n]/.test(after)) before = before.slice(0, -1);
  }
  return before + replacement + after;
}

/**
 * Exact location of an unconfirmed send's original text inside `DraftStore.value`.
 * Tracked across every user edit and remote merge; if any edit touches, replaces or
 * prepends directly onto `[start, end)`, the span is invalidated so we never search by
 * substring.
 */
interface TrackedSpan {
  start: number;
  end: number;
  /**
   * Single system-inserted `"\n"` that separated this span from another window's text
   * (never a newline typed by the user).
   */
  autoSep: "none" | "after" | "before";
}

/** Optional pre-edit selection range from the textarea, so select-all + same-prefix paste invalidates spans. */
export interface EditRange {
  start: number;
  end: number;
}

/** Minimal single contiguous replacement `[editStart, oldEnd) -> [editStart, newEnd)` from `oldText` to `newText`. */
function textEdit(
  oldText: string,
  newText: string,
  replaced?: EditRange
): { editStart: number; oldEnd: number; newEnd: number } {
  let start = 0;
  const minLen = Math.min(oldText.length, newText.length);
  while (start < minLen && oldText.charCodeAt(start) === newText.charCodeAt(start)) {
    start++;
  }
  let oldEnd = oldText.length;
  let newEnd = newText.length;
  while (
    oldEnd > start &&
    newEnd > start &&
    oldText.charCodeAt(oldEnd - 1) === newText.charCodeAt(newEnd - 1)
  ) {
    oldEnd--;
    newEnd--;
  }
  if (replaced && replaced.start < replaced.end) {
    const selStart = Math.max(0, Math.min(replaced.start, oldText.length));
    const selEnd = Math.max(selStart, Math.min(replaced.end, oldText.length));
    const mergedStart = Math.min(start, selStart);
    const mergedOldEnd = Math.max(oldEnd, selEnd);
    const mergedNewEnd = mergedOldEnd + (newText.length - oldText.length);
    return { editStart: mergedStart, oldEnd: mergedOldEnd, newEnd: mergedNewEnd };
  }
  return { editStart: start, oldEnd, newEnd };
}

/**
 * Updates a tracked span after replacing `[editStart, oldEnd)` with `[editStart, newEnd)`.
 * Returns null if the edit overlapped, replaced, or attached directly onto the start of the span.
 */
function advanceSpan(
  span: TrackedSpan,
  editStart: number,
  oldEnd: number,
  newEnd: number,
  newText: string,
  expectedText: string
): TrackedSpan | null {
  const delta = newEnd - oldEnd;
  let next: TrackedSpan;
  if (editStart >= span.end) {
    let autoSep = span.autoSep;
    if (autoSep === "after" && editStart === span.end) autoSep = "none";
    next = { start: span.start, end: span.end, autoSep };
  } else if (oldEnd < span.start) {
    next = { start: span.start + delta, end: span.end + delta, autoSep: span.autoSep };
  } else {
    return null;
  }
  if (
    next.start < 0 ||
    next.end > newText.length ||
    newText.slice(next.start, next.end) !== expectedText
  ) {
    return null;
  }
  if (next.autoSep === "after" && newText[next.end] !== "\n") {
    next = { ...next, autoSep: "none" };
  }
  if (next.autoSep === "before" && (next.start === 0 || newText[next.start - 1] !== "\n")) {
    next = { ...next, autoSep: "none" };
  }
  return next;
}

/** Removes only the tracked `[start, end)` span and, if present, a system-inserted separator newline. */
function removeSpan(text: string, span: TrackedSpan): string {
  const from =
    span.autoSep === "before" && span.start > 0 && text[span.start - 1] === "\n"
      ? span.start - 1
      : span.start;
  const to = span.autoSep === "after" && text[span.end] === "\n" ? span.end + 1 : span.end;
  return text.slice(0, from) + text.slice(to);
}

/**
 * Owns the composer text outside React so a window close can wait for it.
 *
 * Every write names the stored version it builds on. If another window wrote in between,
 * wovrad refuses, and the two texts are merged before trying again; nothing another window
 * was told is saved can be overwritten. `savedEdit` only moves after an accepted write, so
 * "clean" always means "on disk", not "scheduled".
 */
export class DraftStore {
  private value = "";
  private edit = 0;
  private savedEdit = 0;
  /** This window's unconfirmed send. While its text is untouched, `value` starts with it. */
  private own: PendingSend | null = null;
  /** The record of `own` is on disk. */
  private ownStored = false;
  /** `own.text` includes the stored text it was written on top of. */
  private ownHasBase = false;
  /** A newline separates the text of `own` from another window's text and belongs to neither. */
  private joined = false;
  /** Unconfirmed sends of other windows, carried along in every write. */
  private others: DraftDoc["sends"] = [];
  /** Sends that are over, so a stored record of them is dropped. */
  private readonly settled = new Set<string>();
  /** Sends whose text has already been taken out of `value`; each ID is stripped at most once. */
  private readonly consumed = new Set<string>();
  /** Those of them that were given up: their text went back into the draft. */
  private readonly returned = new Set<string>();
  /**
   * Given up, but wovrad does not know yet: another window, or a request still under way, could
   * queue them. Nothing is sent before this is empty.
   */
  private readonly toSupersede = new Map<string, PendingSend>();
  /**
   * Exact `[start, end)` location in `this.value` of each given-up command whose original text
   * has not been overwritten by the user. Absent means auto-removal is disabled for that ID.
   */
  private readonly spans = new Map<string, TrackedSpan>();
  /** The stored draft this window's text derives from. Null until it was read. */
  private stored: { version: number; doc: DraftDoc } | null = null;
  /**
   * The first attempt to store the record of `own`, until its outcome is known. It, or a later
   * one, may have arrived even if the reply did not.
   */
  private attempted: DraftDoc | null = null;
  private timer: number | null = null;
  private saving: Promise<void> | null = null;
  private composing = false;
  /** Changes to the text that wait for an open IME composition to end. */
  private afterComposition: (() => void)[] = [];
  private readonly listeners = new Set<() => void>();

  constructor(
    private readonly save: SaveDraft,
    /** Whether a send that wovrad knows was withdrawn, so that its text may be sent again. */
    private readonly wasWithdrawn: (send: PendingSend) => Promise<boolean>,
    private readonly onStatus: (text: string) => void
  ) {}

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };
  readonly getText = (): string => this.value;

  get dirty(): boolean {
    return this.edit !== this.savedEdit;
  }

  get pending(): PendingSend | null {
    return this.own;
  }

  /**
   * Installs the stored draft. `queued` names the sends wovrad already has. Text typed before
   * the draft arrived is kept after it.
   */
  restore(doc: DraftDoc, version: number, queued: ReadonlySet<string>): void {
    this.whenNotComposing(() => {
      if (this.stored) return;
      const typed = this.value;
      this.own = unfinishedSend(doc, queued);
      this.ownStored = this.own !== null;
      for (const s of doc.sends) {
        if (queued.has(s.commandId) || s.replaced) {
          this.settled.add(s.commandId);
          this.consumed.add(s.commandId);
        }
      }
      this.others = this.othersOf(doc);
      this.stored = { version, doc };
      this.value = (this.own?.text ?? "") + doc.text;
      this.joined = this.own !== null && doc.text === "" && typed !== "";
      if (typed) this.value += this.value ? `\n${typed}` : typed;
      if (encodeDraft(this.current()) !== encodeDraft(doc)) this.changed();
      else this.savedEdit = this.edit;
      this.emit();
    });
  }

  set(text: string, replaced?: EditRange): void {
    if (text === this.value) return;
    const prev = this.value;
    this.value = text;
    if (this.spans.size > 0) {
      const { editStart, oldEnd, newEnd } = textEdit(prev, text, replaced);
      for (const [id, span] of [...this.spans.entries()]) {
        const expected = this.toSupersede.get(id)?.text;
        const next =
          expected === undefined
            ? null
            : advanceSpan(span, editStart, oldEnd, newEnd, text, expected);
        if (next) this.spans.set(id, next);
        else this.spans.delete(id);
      }
    }
    this.changed();
    this.emit();
  }

  /**
   * Binds the current text to a command ID and waits until both are on disk. Nothing may be
   * sent before this resolves. Repeating it for the same command changes nothing.
   *
   * Resolves to null if another window has changed or sent the text this one is based on, or
   * if an earlier send of it did arrive: what is left is then in the composer, and the user
   * has to look at it first.
   */
  async beginSend(
    send: Omit<PendingSend, "text">
  ): Promise<(PendingSend & { expectedDraftVersion: number }) | null> {
    if (this.own?.commandId !== send.commandId) {
      this.own = { ...send, text: this.value };
      this.ownStored = false;
      this.ownHasBase = true;
      this.attempted = null;
      this.joined = false;
      this.changed();
    }
    await this.flush();
    if (this.own?.commandId !== send.commandId || !this.stored) return null;
    // wovrad may erase the stored value together with queueing the message, but only if there
    // is nothing else in it. Version 0 means "no draft", so it never matches a stored one.
    const onlyThis = this.stored.doc.text === "" && this.others.length === 0;
    return { ...this.own, expectedDraftVersion: onlyThis ? this.stored.version : 0 };
  }

  /**
   * The command is queued in wovrad: removes exactly the text that was sent. Anything typed
   * while the send was in flight stays, and a rewritten draft is left alone.
   */
  confirmSend(commandId: string): void {
    this.whenNotComposing(() => {
      if (this.own?.commandId !== commandId) return;
      this.value = this.rest();
      this.consumed.add(commandId);
      this.endSend(commandId);
      this.emit();
    });
  }

  /**
   * Gives the command up; its text stays in the composer and will be sent under a new ID. The
   * next write replaces its record and bars the old ID in one step, unless wovrad has already
   * said that the command is `over`.
   */
  forgetSend(commandId: string, over = false): void {
    if (this.own?.commandId !== commandId) return;
    if (this.value.startsWith(this.own.text)) {
      this.returned.add(commandId);
      if (!over) {
        const end = this.own.text.length;
        const autoSep = this.joined && this.value[end] === "\n" ? "after" : "none";
        this.spans.set(commandId, { start: 0, end, autoSep });
      }
    } else {
      this.consumed.add(commandId);
    }
    if (!over) this.toSupersede.set(commandId, this.own);
    this.endSend(commandId);
  }

  setComposing(composing: boolean): void {
    this.composing = composing;
    if (composing) return;
    for (const run of this.afterComposition.splice(0)) run();
  }

  /** Resolves once the current text is acknowledged; rejects if wovrad did not confirm. */
  async flush(): Promise<void> {
    if (this.timer !== null) window.clearTimeout(this.timer);
    this.timer = null;
    for (let conflicts = 0; this.saving || this.dirty; ) {
      const before = this.stored?.version;
      await (this.saving ??= this.writeOnce().finally(() => {
        this.saving = null;
      }));
      if (this.dirty && this.stored?.version !== before && ++conflicts > MAX_CONFLICTS) {
        throw new Error("另一窗口正在持续修改草稿");
      }
    }
  }

  private async writeOnce(): Promise<void> {
    if (!this.stored) throw new Error("已保存的草稿还没有读出，暂不覆盖");
    const { edit, own } = this;
    const doc = this.current();
    if (own && !this.ownStored) this.attempted ??= doc;
    const [given = null] = this.toSupersede.values();
    const result = await this.save(encodeDraft(doc), this.stored.version, given?.commandId ?? null);
    if (result.applied) {
      this.stored = { version: result.version, doc };
      this.attempted = null;
      this.savedEdit = edit;
      if (own && own === this.own) this.ownStored = true;
    }
    if (given && result.alreadyQueued) {
      let withdrawn: boolean;
      try {
        withdrawn = await this.wasWithdrawn(given);
      } catch (err) {
        if (!result.applied && own && own === this.own && !this.ownStored) {
          this.dropUnstoredOwn(own.commandId);
        }
        throw err;
      }
      await this.settledComposition();
      if (!withdrawn) this.consumeQueued(given);
      this.toSupersede.delete(given.commandId);
      this.spans.delete(given.commandId);
      if (!result.applied) {
        this.adopt(decodeDraft(result.text), result.version);
        if (withdrawn) this.edit++; // retry without supersede now that the old send is withdrawn
      } else if (!withdrawn || this.toSupersede.size > 0) {
        this.edit++;
      }
      return;
    }
    if (given && result.applied) {
      this.toSupersede.delete(given.commandId);
      this.spans.delete(given.commandId);
      this.returned.delete(given.commandId);
      if (this.toSupersede.size > 0) this.edit++; // one per write
      return;
    }
    if (!result.applied) {
      await this.settledComposition();
      this.adopt(decodeDraft(result.text), result.version);
    }
  }

  /** The text must not change under an open IME composition. */
  private settledComposition(): Promise<void> {
    return new Promise((done) => this.whenNotComposing(done));
  }

  private dropUnstoredOwn(commandId: string): void {
    this.settled.add(commandId);
    this.own = null;
    this.ownStored = false;
    this.ownHasBase = false;
    this.joined = false;
  }

  /** A send that was given up had arrived after all: its text must not be sent again. */
  private consumeQueued(sent: PendingSend): void {
    const firstTime = !this.consumed.has(sent.commandId);
    const span = this.spans.get(sent.commandId);
    this.consumed.add(sent.commandId);
    this.returned.delete(sent.commandId);
    this.spans.delete(sent.commandId);
    if (this.own) {
      // Written on top of the text that is gone now, and held back until this was known.
      this.dropUnstoredOwn(this.own.commandId);
    }
    if (firstTime && span && this.value.slice(span.start, span.end) === sent.text) {
      this.value = removeSpan(this.value, span);
      this.onStatus("上一次发送其实已入队，已从草稿中去掉这部分");
    } else if (firstTime) {
      // The user rewrote or replaced the original span while takeover was in flight:
      // keep the full current draft untouched rather than guessing by substring.
      this.onStatus("上一次发送其实已入队；草稿已被改写，已保留当前全文，请确认后再发送");
    } else {
      this.onStatus("上一次发送其实已入队，已从草稿中去掉这部分");
    }
    this.emit();
  }

  /** Another window wrote first: builds this window's changes on top of what it stored. */
  private adopt(doc: DraftDoc, version: number): void {
    const recorded = doc.sends.some((s) => s.commandId === this.own?.commandId);
    // A record that is there although no reply said so: one of the attempts did arrive.
    const known = recorded && !this.ownStored ? this.attempted : this.stored?.doc;
    const base = known ? this.draftIn(known) : "";
    const theirs = this.draftIn(doc);
    const before = this.value;
    if (this.own && this.ownStored && !recorded) {
      // Queued, or taken over by another window. Either way its text is no longer ours.
      this.value = this.rest();
      this.consumed.add(this.own.commandId);
      this.settled.add(this.own.commandId);
      this.own = null;
    }
    if (this.own && !recorded && this.ownHasBase && theirs !== base && theirs !== this.own.text) {
      // Not sent yet, and part of it was changed elsewhere or has already been sent there.
      this.settled.add(this.own.commandId);
      this.own = null;
    }
    this.ownStored = recorded;

    const rest = this.rest();
    let text = rest;
    if (!this.own || recorded || !this.ownHasBase || base === "") {
      text = mergeText(base, rest, theirs);
      if (theirs !== "") this.ownHasBase = false;
    }
    if (this.own && this.value.startsWith(this.own.text)) {
      if (text !== rest) this.joined = text !== "";
      this.value = this.own.text + (this.joined ? "\n" : "") + text;
    } else {
      this.value = text;
    }
    if (known) {
      for (const s of known.sends) {
        if (
          !s.replaced &&
          this.returned.has(s.commandId) &&
          !doc.sends.some((d) => d.commandId === s.commandId && !d.replaced)
        ) {
          this.consumed.add(s.commandId);
          this.returned.delete(s.commandId);
          this.spans.delete(s.commandId);
        }
      }
    }
    if (this.spans.size > 0 && this.value !== before) {
      const prepended = theirs && this.value === `${theirs}\n${before}` ? theirs.length + 1 : 0;
      const diff = prepended ? null : textEdit(before, this.value);
      for (const [id, span] of [...this.spans.entries()]) {
        const expected = this.toSupersede.get(id)?.text;
        if (expected === undefined) {
          this.spans.delete(id);
          continue;
        }
        if (prepended > 0) {
          const next: TrackedSpan = {
            start: span.start + prepended,
            end: span.end + prepended,
            autoSep: span.start === 0 && span.autoSep === "none" ? "before" : span.autoSep,
          };
          if (this.value.slice(next.start, next.end) === expected) this.spans.set(id, next);
          else this.spans.delete(id);
        } else if (diff) {
          const next = advanceSpan(span, diff.editStart, diff.oldEnd, diff.newEnd, this.value, expected);
          if (next) this.spans.set(id, next);
          else this.spans.delete(id);
        }
      }
    }
    this.others = this.othersOf(doc);
    this.stored = { version, doc };
    this.attempted = null;
    if (encodeDraft(this.current()) === encodeDraft(doc)) this.savedEdit = this.edit;
    else this.edit++;
    if (this.value !== before) {
      this.onStatus("另一窗口也改过这份草稿，已合并显示");
      this.emit();
    }
  }

  /** The unsent text of a stored draft, including sends this window has given up. */
  private draftIn(doc: DraftDoc): string {
    const back = doc.sends.filter((s) => this.returned.has(s.commandId) && !s.replaced);
    return back.map((s) => s.text).join("") + doc.text;
  }

  private othersOf(doc: DraftDoc): DraftDoc["sends"] {
    return doc.sends.filter(
      (s) => s.commandId !== this.own?.commandId && !this.settled.has(s.commandId)
    );
  }

  /** The composer text without the part that is being sent. */
  private rest(): string {
    if (!this.own || !this.value.startsWith(this.own.text)) return this.value;
    const rest = this.value.slice(this.own.text.length);
    return this.joined && rest.startsWith("\n") ? rest.slice(1) : rest;
  }

  private current(): DraftDoc {
    const mine = this.own
      ? [{ ...this.own, replaced: !this.value.startsWith(this.own.text) }]
      : [];
    return { sends: [...this.others, ...mine], text: this.rest() };
  }

  private endSend(commandId: string): void {
    this.settled.add(commandId);
    this.own = null;
    this.ownStored = false;
    this.joined = false;
    this.changed();
  }

  private whenNotComposing(run: () => void): void {
    if (this.composing) this.afterComposition.push(run);
    else run();
  }

  private changed(): void {
    this.edit++;
    this.schedule(DEBOUNCE_MS);
  }

  private schedule(ms: number): void {
    if (this.timer !== null) window.clearTimeout(this.timer);
    this.timer = window.setTimeout(() => {
      const t0 = performance.now();
      this.flush().then(
        () => this.onStatus(`草稿已落盘 (${(performance.now() - t0).toFixed(2)} ms)`),
        (err: unknown) => {
          this.onStatus(`草稿保存失败，稍后重试: ${String((err as Error)?.message ?? err)}`);
          this.schedule(RETRY_MS);
        }
      );
    }, ms);
  }

  private emit(): void {
    for (const l of this.listeners) l();
  }
}
