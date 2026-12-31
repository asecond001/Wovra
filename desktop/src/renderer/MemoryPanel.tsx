import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { M1Overview, MemoryEntry, MemoryScope, MemoryScopeInput, V2Project } from "../shared/types";
import { errorText } from "./errors";
import { usePages } from "./pages";
import { Confirm, Notice, Row, Section } from "./settingsUi";
import "./settings.css";

type ScopeKind = MemoryScopeInput["kind"];

export interface MemoryForm {
  scope: ScopeKind;
  title: string;
  content: string;
}

export const EMPTY_MEMORY_FORM: MemoryForm = { scope: "project", title: "", content: "" };

// Counted in bytes by wovrad, so Chinese text reaches them sooner.
const MAX_TITLE = 200;
const MAX_CONTENT = 8 * 1024;
const encoder = new TextEncoder();
const fits = (text: string, max: number, trimmed = true) =>
  encoder.encode(trimmed ? text.trim() : text).length <= max;

const TooLong = () => (
  <span className="set-note" data-tone="warn" data-memory-too-long>
    太长了，请精简
  </span>
);

/** Who a memory is for, in words. */
function describeScope(scope: MemoryScope, projects: Map<string, string>): string {
  switch (scope.kind) {
    case "user":
      return "所有项目";
    case "project":
      return projects.get(scope.project_id) ?? "其他项目";
    case "buddy_private":
      return `仅 ${scope.buddy_id}`;
    case "task_note":
      return "仅当前任务";
  }
}

/** The same scope as the main process takes it. Notes of a task have none and stay as they are. */
function scopeInput(scope: MemoryScope, workspaceId: string): MemoryScopeInput | null {
  switch (scope.kind) {
    case "user":
      return { kind: "user" };
    case "project":
      // What belongs to wovrad's own workspace is under no project ID.
      return scope.project_id === workspaceId
        ? { kind: "project" }
        : { kind: "project", project_id: scope.project_id };
    case "buddy_private":
      return { kind: "buddy_private", buddy_id: scope.buddy_id };
    case "task_note":
      return null;
  }
}

/**
 * Who asked to remember something. A name of the system account ("user:501") says only which
 * account the request came in under, not that its owner wrote it, so it is left out.
 */
const proposer = (by: string) => (/^user\b/.test(by) ? null : `${by} 想记住`);

/** The line breaks of `original`, which a text field turns into plain ones. */
const withLineBreaksOf = (original: string, text: string) =>
  original.includes("\r\n") && !/(^|[^\r])\n/.test(original)
    ? text.replace(/\r?\n/g, "\r\n")
    : text;

/** Everything of a memory that an edit must leave as it was. */
const kept = (m: Pick<MemoryEntry, "title" | "scope" | "policy" | "expires_at_ms">) =>
  JSON.stringify([m.title, m.scope, m.policy, m.expires_at_ms]);

/** How an edit ended when it was not simply saved. `at` is the memory it is shown with. */
interface EditProblem {
  at: string;
  text: string;
  detail?: string;
}

const isLong = (text: string) => text.length > 160 || text.split("\n").length > 3;

interface Expiring {
  expires_at_ms: number | null;
}

/** Earlier of two optional expiry times; null means never expires. */
function earlierExpiry(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.min(a, b);
}

/** wovrad stops returning an entry at this very moment, without any write or new revision. */
const isAlive = (e: Expiring): boolean => e.expires_at_ms === null || e.expires_at_ms > Date.now();

/** Timers stand still while the computer sleeps, so none is trusted for long. */
const MAX_TIMER_MS = 30_000;

/** Renders again as soon as the next of `entries` expires. */
function useExpiry(entries: Expiring[]): void {
  const [round, setRound] = useState(0);
  const next = Math.min(
    ...entries.filter(isAlive).map((e) => e.expires_at_ms ?? Number.POSITIVE_INFINITY)
  );
  useEffect(() => {
    if (next === Number.POSITIVE_INFINITY) return;
    const wait = Math.min(Math.max(next - Date.now(), 0), MAX_TIMER_MS);
    const timer = window.setTimeout(() => setRound((n) => n + 1), wait);
    return () => window.clearTimeout(timer);
  }, [next, round]);
}

/** Memory text this panel read on request, together with the state it was read under. */
interface Cache {
  key: string;
  /** Full text of shortened proposals, by the version it was read at. */
  fullText: Record<string, Expiring & { content: string; linked_memory_id: string | null }>;
  /** Whole memories that the overview shortens and the pages do not have yet. */
  memories: Record<string, MemoryEntry>;
}

const emptyCache = (key: string): Cache => ({ key, fullText: {}, memories: {} });

/**
 * wovrad's `memory_revision`, as far as this window knows it: from the overview or from a
 * reply that was read later. It says nothing outside the workspace it was read in.
 */
function useMemoryRevision(overview: M1Overview, refresh: () => Promise<unknown>) {
  const owner = JSON.stringify([
    overview.account_id,
    overview.workspace_id,
    overview.local_device_id,
  ]);
  const [seen, setSeen] = useState({ owner, revision: 0 });
  const revision = Math.max(overview.memory_revision, seen.owner === owner ? seen.revision : 0);
  const latest = useRef(revision);
  latest.current = revision;

  /** Call with the revision of every reply. False: the reply is older than what is known. */
  const isCurrent = useCallback(
    (read: number): boolean => {
      if (read < latest.current) return false;
      if (read > latest.current) {
        latest.current = read;
        setSeen({ owner, revision: read });
      }
      return true;
    },
    [owner]
  );
  // The overview lists memories as well, so it must not lag behind either.
  const behind = overview.memory_revision < revision;
  useEffect(() => {
    if (behind) refresh().catch(() => undefined); // the regular poll reports failures
  }, [behind, revision, refresh]);
  return { owner, revision, isCurrent };
}

export function MemoryPanel({
  overview,
  buddyId,
  project,
  form,
  onForm,
  refresh,
  onStatus,
}: {
  overview: M1Overview;
  buddyId: string;
  /** Whose notes the project scope means. */
  project: V2Project | null;
  form: MemoryForm;
  onForm: (form: MemoryForm) => void;
  refresh: () => Promise<unknown>;
  onStatus: (text: string, level: "error" | "notice") => void;
}) {
  const root = useRef<HTMLDivElement | null>(null);
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<{
    /** The whole memory as it was read when the edit began. */
    base: MemoryEntry;
    content: string;
    /** It was changed or deleted elsewhere since: nothing may be saved over that. */
    conflict: boolean;
  } | null>(null);
  const [problem, setProblem] = useState<EditProblem | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());

  // Cached text is shown only under the exact revision it was read in, so any change hides
  // it in the same render. The effect then frees it.
  const { owner, revision, isCurrent } = useMemoryRevision(overview, refresh);
  const view = JSON.stringify([owner, form.scope, buddyId, project?.project_id]);
  const keyAt = (rev: number) => `${rev}:${view}`;
  const cacheKey = keyAt(revision);
  const [cache, setCache] = useState<Cache>(() => emptyCache(cacheKey));
  const { fullText, memories: whole } = cache.key === cacheKey ? cache : emptyCache(cacheKey);
  const generation = useRef(0);
  const invalidate = () => {
    generation.current++;
    setCache(emptyCache(cacheKey));
  };
  useLayoutEffect(() => {
    setCache((prev) => (prev.key === cacheKey ? prev : emptyCache(cacheKey)));
  }, [cacheKey]);
  useLayoutEffect(() => {
    generation.current++; // replies under way belong to the scope or buddy that was left
  }, [view]);
  /** Runs a read and stores it, unless what it read may have changed or lost its place. */
  const readInto = async <T extends { memory_revision: number }>(
    read: Promise<T>,
    store: (cache: Cache, value: T) => Partial<Cache>
  ): Promise<T | null> => {
    const started = generation.current;
    const value = await read;
    if (started !== generation.current || !isCurrent(value.memory_revision)) return null;
    const key = keyAt(value.memory_revision);
    setCache((prev) => {
      const base = prev.key === key ? prev : emptyCache(key);
      return { ...base, ...store(base, value) };
    });
    return value;
  };

  /** Deleted here, but possibly still listed with text until the next overview arrives. */
  const [gone, setGone] = useState<ReadonlySet<string>>(new Set());
  const listMemories = useCallback(
    async (cursor: string | null) => {
      const page = await window.wovra.m1ListMemories(cursor);
      isCurrent(page.memory_revision); // a newer one changes the key below, which reads again
      return { items: page.memories.filter(isAlive), next: page.next_cursor };
    },
    [isCurrent]
  );
  const [expiries, setExpiries] = useState(0);
  const older = usePages(`${revision}:${expiries}:${owner}`, listMemories, onStatus);
  const listed = useMemo(() => {
    const byId = new Map(overview.memories.map((m) => [m.id, m]));
    // The overview shortens long texts and the pages do not, so of one version the whole text wins.
    for (const m of [...older.items, ...Object.values(whole)]) {
      const has = byId.get(m.id);
      if (!has || m.version > has.version || (m.version === has.version && has.content_truncated)) {
        byId.set(m.id, m);
      }
    }
    // Overview order first, then the older pages.
    return [...new Set([...overview.memories, ...older.items].map((m) => m.id))].map(
      (id) => byId.get(id)!
    );
  }, [older.items, overview.memories, whole]);
  const memories = listed.filter(isAlive);
  // Whether there is more than the overview shows is known only after asking for it.
  const { loadMore } = older;
  useEffect(() => {
    loadMore(new Set(overview.memories.map((m) => m.id)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revision, expiries, owner]);

  // Remember known memory expiries for this (owner, revision) so a deduplicated proposal
  // linked to an expiring memory still expires on time even after paged memories drop it.
  const knownMemoryExpiry = useRef<{ key: string; map: Map<string, number> }>({
    key: "",
    map: new Map(),
  });
  const revKey = `${owner}:${revision}`;
  if (knownMemoryExpiry.current.key !== revKey) {
    knownMemoryExpiry.current = { key: revKey, map: new Map() };
  }
  for (const m of [...overview.memories, ...older.items]) {
    if (m.expires_at_ms !== null) {
      const prev = knownMemoryExpiry.current.map.get(m.id) ?? null;
      knownMemoryExpiry.current.map.set(m.id, earlierExpiry(prev, m.expires_at_ms)!);
    }
  }
  const effectiveProposalExpiry = (p: {
    expires_at_ms: number | null;
    linked_memory_id: string | null;
  }): number | null => {
    const linked = p.linked_memory_id
      ? (knownMemoryExpiry.current.map.get(p.linked_memory_id) ?? null)
      : null;
    return earlierExpiry(p.expires_at_ms, linked);
  };
  const proposalRows = overview.proposals.map((p) => {
    const textKey = `${p.id}@${p.version}:${p.content_digest}`;
    const effective = earlierExpiry(
      effectiveProposalExpiry(p),
      fullText[textKey]?.expires_at_ms ?? null
    );
    const expired = !isAlive({ expires_at_ms: effective });
    return { p, textKey, effective, expired };
  });
  const pending = proposalRows.filter(({ p }) => p.status === "pending");

  // Expired text disappears with the render the timer causes; the effect then frees it.
  const fullTextExpiring = Object.values(fullText).map((t) => ({
    expires_at_ms: effectiveProposalExpiry(t),
  }));
  useExpiry([
    ...fullTextExpiring,
    ...listed,
    ...proposalRows.map((r) => ({ expires_at_ms: r.effective })),
  ]);
  const expiredCache = !fullTextExpiring.every(isAlive);
  const expiredPage = !older.items.every(isAlive);
  useEffect(() => {
    if (expiredCache) {
      setCache((prev) => ({
        ...prev,
        fullText: Object.fromEntries(
          Object.entries(prev.fullText).filter(([, t]) =>
            isAlive({ expires_at_ms: effectiveProposalExpiry(t) })
          )
        ),
      }));
    }
    if (expiredPage) setExpiries((n) => n + 1); // drops the pages and reads them again
  }, [expiredCache, expiredPage]);

  const scope = (): MemoryScopeInput =>
    form.scope === "user"
      ? { kind: "user" }
      : project
        ? { kind: "project", project_id: project.project_id }
        : { kind: "project" };

  const run = async (
    label: string,
    action: () => Promise<{ text: string; level: "error" | "notice" } | null>
  ) => {
    if (busy) return;
    setBusy(true);
    try {
      const done = await action();
      await refresh();
      if (done) onStatus(done.text, done.level);
    } catch (err) {
      // A version or digest conflict means the list on screen is stale: show the new one.
      await refresh().catch(() => undefined);
      onStatus(`${label}失败: ${errorText(err)}`, "error");
    } finally {
      setBusy(false);
    }
  };

  const setText = (patch: Partial<MemoryForm>) => onForm({ ...form, ...patch });

  /** Adds what the user wrote. They are the author, so asking them to approve it adds nothing. */
  const save = async (input: { scope: MemoryScopeInput; title: string; content: string }) => {
    invalidate();
    const p = await window.wovra.m1ProposeMemory(input);
    if (p.status === "pending") {
      await window.wovra.m1ApproveProposal(p.id, p.version, p.content_digest);
    }
    return p;
  };

  const add = () =>
    run("添加记忆", async () => {
      const content = form.content.trim();
      const p = await save({
        scope: scope(),
        title: form.title.trim() || content.split("\n")[0].slice(0, 40),
        content,
      });
      setText({ title: "", content: "" });
      setAdding(false);
      return p.status === "deduplicated" ? { text: "已有相同的记忆", level: "notice" } : null;
    });

  /** The whole memory as wovrad has it now, or null if there is none any more. */
  const findMemory = async (id: string) => {
    for (let cursor: string | null = null; ; ) {
      const page = await window.wovra.m1ListMemories(cursor);
      const entry = page.memories.find((m) => m.id === id && isAlive(m)) ?? null;
      if (entry?.content_truncated) throw new Error("没有读到全文");
      if (entry || page.next_cursor === null || page.next_cursor === cursor) {
        return { entry, memory_revision: page.memory_revision };
      }
      cursor = page.next_cursor;
    }
  };

  const toggle = async (m: MemoryEntry, show: boolean) => {
    if (show && m.content_truncated) {
      if (busy) return;
      setBusy(true);
      try {
        const read = await readInto(findMemory(m.id), (c, { entry }) => ({
          memories: entry ? { ...c.memories, [m.id]: entry } : c.memories,
        }));
        if (!read?.entry) {
          onStatus("内容刚刚变过，请重新查看", "notice");
          return;
        }
      } catch (err) {
        onStatus(`读取记忆失败: ${errorText(err)}`, "error");
        return;
      } finally {
        setBusy(false);
      }
    }
    setOpen((prev) => {
      const next = new Set(prev);
      if (show) next.add(m.id);
      else next.delete(m.id);
      return next;
    });
  };

  /** Starts from what wovrad has at this moment, never from what the list shows. */
  const startEdit = async (id: string) => {
    if (busy) return;
    setBusy(true);
    setConfirmDelete(null);
    setProblem(null);
    try {
      const { entry } = await findMemory(id);
      if (entry && !entry.policy) {
        setProblem({ at: id, text: "没有读到这条记忆的完整信息，暂时不能编辑" });
      } else if (entry) {
        setEditing({ base: entry, content: entry.content, conflict: false });
      } else {
        await refresh().catch(() => undefined);
        onStatus("这条记忆已在别处删除", "notice");
      }
    } catch (err) {
      setProblem({ at: id, text: "没有读到全文，暂时不能编辑，请重试", detail: errorText(err) });
    } finally {
      setBusy(false);
    }
  };

  /**
   * A memory cannot be changed in place: the new text is saved and read back first, and only then
   * the old one is deleted. Whatever fails on the way, the old one stays, and whoever ends up with
   * both is told so.
   */
  const replace = async (
    base: MemoryEntry,
    content: string
  ): Promise<{ closed: boolean; conflict?: boolean; problem?: EditProblem; done?: string }> => {
    const unsaved = (text: string, err?: unknown) => ({
      closed: false,
      problem: { at: base.id, text, detail: err === undefined ? undefined : errorText(err) },
    });
    const both = (text: string, err?: unknown) => ({ ...unsaved(text, err), closed: true });
    const same = (now: MemoryEntry | null) =>
      now !== null &&
      now.version === base.version &&
      kept(now) === kept(base) &&
      now.content === base.content;

    const target = scopeInput(base.scope, overview.workspace_id);
    if (!target || !base.policy) return unsaved("这条记忆不能修改");
    try {
      if (!same((await findMemory(base.id)).entry)) {
        return {
          ...unsaved("这条记忆已在别处修改或删除，没有保存。请复制需要的内容，取消后重新编辑"),
          conflict: true,
        };
      }
    } catch (err) {
      return unsaved("无法核对原来的内容，没有保存，请重试", err);
    }

    invalidate();
    let p;
    try {
      p = await window.wovra.m1ProposeMemory({
        scope: target,
        title: base.title,
        content,
        policy: base.policy,
      });
    } catch (err) {
      return unsaved("没有保存，原来的记忆还在，请重试", err);
    }
    if (p.status === "pending" && (kept(p) !== kept(base) || p.content !== content)) {
      await window.wovra.m1RejectProposal(p.id, p.version).catch(() => undefined);
      return unsaved("保存会改变这条记忆的使用范围，没有保存，原来的记忆还在");
    }
    if (p.status === "pending") {
      let failed: unknown = null;
      await window.wovra
        .m1ApproveProposal(p.id, p.version, p.content_digest)
        .catch((err: unknown) => (failed = err));
      try {
        // Also after an error, as the reply may have been all that was lost.
        p = await window.wovra.m1GetProposal(p.id);
      } catch (err) {
        return both("无法确认新内容是否已保存，这条旧内容没有删除。请核对，如有两条请删除一条", err);
      }
      if (p.status === "pending") {
        await window.wovra.m1RejectProposal(p.id, p.version).catch(() => undefined);
        return unsaved("没有保存，原来的记忆还在，请重试", failed ?? undefined);
      }
    }
    if (p.status === "deduplicated") {
      return unsaved(
        p.linked_memory_id === base.id
          ? "只有大小写或首尾空白不同，没有保存"
          : "已有相同的记忆，没有保存"
      );
    }

    const savedId = p.linked_memory_id;
    try {
      const saved = savedId ? (await findMemory(savedId)).entry : null;
      if (!saved || saved.content !== content || kept(saved) !== kept(base)) {
        return both("新内容没有完整保存，这条旧内容没有删除。请核对，如有两条请删除一条");
      }
      if (!same((await findMemory(base.id)).entry)) {
        return {
          closed: true,
          problem: {
            at: saved.id,
            text: "保存期间，原来的记忆在别处被修改或删除。新内容已另存为这一条，请核对",
          },
        };
      }
    } catch (err) {
      return both("新内容已保存但无法核对，这条旧内容没有删除。请核对后删除其中一条", err);
    }

    let failed: unknown;
    try {
      if ((await window.wovra.m1DeleteMemory(base.id)).logical_deleted) {
        setGone((prev) => new Set(prev).add(base.id));
        return { closed: true, done: "已修改记忆" };
      }
    } catch (err) {
      failed = err;
    }
    return both("新内容已另存为一条，这条旧内容没有删除。请删除不需要的一条", failed);
  };

  const change = async (base: MemoryEntry, draft: string) => {
    if (busy) return;
    setBusy(true);
    setProblem(null);
    try {
      const end = await replace(base, withLineBreaksOf(base.content, draft));
      await refresh().catch(() => undefined); // the regular poll reports failures
      if (end.closed) setEditing(null);
      else if (end.conflict) setEditing((prev) => prev && { ...prev, conflict: true });
      setProblem(end.problem ?? null);
    } finally {
      setBusy(false);
    }
  };

  const remove = (m: MemoryEntry) =>
    run("删除记忆", async () => {
      invalidate();
      setConfirmDelete(null);
      const r = await window.wovra.m1DeleteMemory(m.id);
      if (!r.logical_deleted) return { text: "记忆没有删除，请重试", level: "error" };
      setGone((prev) => new Set(prev).add(m.id));
      return r.wal_scrubbed ? null : { text: "已删除记忆，磁盘上的残留会稍后清除", level: "notice" };
    });

  const readFull = (id: string) =>
    run("读取记忆", async () => {
      const full = await readInto(
        window.wovra.m1GetProposal(id),
        (c, { id, version, content_digest, content, expires_at_ms, linked_memory_id }) => {
          const effective = effectiveProposalExpiry({ expires_at_ms, linked_memory_id });
          return {
            fullText: isAlive({ expires_at_ms: effective })
              ? {
                  ...c.fullText,
                  [`${id}@${version}:${content_digest}`]: {
                    content,
                    expires_at_ms: effective,
                    linked_memory_id,
                  },
                }
              : c.fullText,
          };
        }
      );
      return full ? null : { text: "内容刚刚变过，请重新查看", level: "notice" };
    });

  const [known, setKnown] = useState<V2Project[]>([]);
  useEffect(() => {
    let stale = false;
    window.wovra.v2ListProjects().then(
      (r) => {
        if (!stale) setKnown(r.projects);
      },
      () => undefined // the names stay general
    );
    return () => {
      stale = true;
    };
  }, []);
  const projects = new Map([
    [overview.workspace_id, project?.name ?? "当前项目"],
    ...known.map((p) => [p.project_id, p.name] as const),
    ...(project ? [[project.project_id, project.name] as const] : []),
  ]);
  const saved = memories.filter((m) => !m.deleted && !m.logical_deleted && !gone.has(m.id));
  // What is being edited stays, or a deletion elsewhere would take the user's own words along.
  const shown =
    editing && !saved.some((m) => m.id === editing.base.id) ? [editing.base, ...saved] : saved;
  // The list goes on changing after it appeared: rows are added and texts are read in full. It is
  // kept in view through all of that, until the user moves on.
  useEffect(() => {
    const panel = root.current;
    if (!problem || !panel) return;
    const show = () =>
      panel.querySelector("[data-memory-problem]")?.scrollIntoView({ block: "nearest" });
    const observer = new ResizeObserver(show);
    const stop = () => observer.disconnect();
    show();
    observer.observe(panel);
    const moves = ["wheel", "pointerdown", "keydown", "touchmove"];
    for (const type of moves) window.addEventListener(type, stop, { capture: true, passive: true });
    return () => {
      stop();
      for (const type of moves) window.removeEventListener(type, stop, { capture: true });
    };
  }, [problem]);
  const problemNotice = problem && (
    <Notice tone="error" data-memory-problem detail={problem.detail}>
      {problem.text}
    </Notice>
  );

  return (
    <div ref={root} className="set set-panel" data-panel="memory">
      {problem && !shown.some((m) => m.id === problem.at) && problemNotice}
      {pending.length > 0 && (
        <Section title="等待确认">
          {pending.map(({ p, textKey, expired }) => {
            const erased = expired || (p.linked_memory_id !== null && gone.has(p.linked_memory_id));
            const content = erased
              ? ""
              : p.content_truncated
                ? fullText[textKey]?.content
                : p.content;
            return (
              <Row
                key={p.id}
                label={erased ? "已过期" : p.title || "未命名"}
                note={[proposer(p.proposed_by), describeScope(p.scope, projects)]
                  .filter(Boolean)
                  .join(" · ")}
                data-proposal={p.id}
                below={
                  <>
                    <p className="set-text" data-memory-text>
                      {content ?? `${p.content}…`}
                    </p>
                    <div className="bubble-actions set-actions">
                      {content === undefined && (
                        <button
                          type="button"
                          className="set-btn"
                          disabled={busy}
                          onClick={() => void readFull(p.id)}
                        >
                          查看全文
                        </button>
                      )}
                      <button
                        type="button"
                        className="set-btn"
                        data-action="reject-proposal"
                        disabled={busy}
                        onClick={() =>
                          void run("拒绝", async () => {
                            invalidate();
                            await window.wovra.m1RejectProposal(p.id, p.version);
                            return null;
                          })
                        }
                      >
                        拒绝
                      </button>
                      <button
                        type="button"
                        className="set-btn"
                        data-action="approve-proposal"
                        disabled={busy || expired || !p.content_digest || content === undefined}
                        onClick={() =>
                          void run("保存记忆", async () => {
                            invalidate();
                            await window.wovra.m1ApproveProposal(p.id, p.version, p.content_digest);
                            return null;
                          })
                        }
                      >
                        记住
                      </button>
                    </div>
                  </>
                }
              />
            );
          })}
        </Section>
      )}

      <Section
        title={pending.length > 0 ? "已保存" : undefined}
        action={
          !adding && (
            <button
              type="button"
              className="set-btn"
              data-action="add-memory"
              onClick={() => setAdding(true)}
            >
              添加记忆
            </button>
          )
        }
      >
        {adding && (
          <div className="set-item">
            <div className="set-form">
              <label className="set-field">
                <span>内容</span>
                <textarea
                  rows={3}
                  data-memory-input="content"
                  value={form.content}
                  autoFocus
                  onChange={(e) => setText({ content: e.target.value })}
                />
                {!fits(form.content, MAX_CONTENT) && <TooLong />}
              </label>
              <label className="set-field">
                <span>标题，可不填</span>
                <input
                  data-memory-input="title"
                  value={form.title}
                  onChange={(e) => setText({ title: e.target.value })}
                />
                {!fits(form.title, MAX_TITLE) && <TooLong />}
              </label>
              <label className="set-field">
                <span>用于</span>
                <select
                  data-memory-input="scope"
                  value={form.scope === "user" ? "user" : "project"}
                  onChange={(e) => setText({ scope: e.target.value as ScopeKind })}
                >
                  <option value="project">{project?.name ?? "当前项目"}</option>
                  <option value="user">所有项目</option>
                </select>
              </label>
              <div className="set-actions">
                <button type="button" className="set-btn" onClick={() => setAdding(false)}>
                  取消
                </button>
                <button
                  type="button"
                  className="set-btn"
                  data-kind="primary"
                  data-action="save-memory"
                  disabled={
                    busy ||
                    !form.content.trim() ||
                    !fits(form.content, MAX_CONTENT) ||
                    !fits(form.title, MAX_TITLE)
                  }
                  onClick={() => void add()}
                >
                  添加
                </button>
              </div>
            </div>
          </div>
        )}
        {shown.length === 0 && !adding && (
          <div className="set-empty">{older.done ? "还没有记忆" : "正在加载…"}</div>
        )}
        {shown.map((m) => {
          const edited = editing?.base.id === m.id ? editing : null;
          const draft = edited ? edited.content : null;
          const confirming = confirmDelete === m.id;
          const long = m.content_truncated || isLong(m.content);
          const clamped = m.content_truncated || (long && !open.has(m.id));
          return (
            <Row
              key={m.id}
              label={m.title || "未命名"}
              note={describeScope(m.scope, projects)}
              data-memory={m.id}
              below={
                draft === null ? (
                  <>
                    {problem?.at === m.id && problemNotice}
                    <p className="set-text" data-memory-text data-clamp={clamped}>
                      {m.content_truncated ? `${m.content}…` : m.content}
                    </p>
                    {long && (
                      <button
                        type="button"
                        className="set-btn"
                        data-kind="plain"
                        aria-expanded={!clamped}
                        data-action="toggle-memory"
                        disabled={busy}
                        onClick={() => void toggle(m, clamped)}
                      >
                        {clamped ? "展开" : "收起"}
                      </button>
                    )}
                    {confirming && (
                      <Confirm
                        onCancel={() => setConfirmDelete(null)}
                        action={
                          <button
                            type="button"
                            className="set-btn"
                            data-kind="danger"
                            data-action="confirm-delete-memory"
                            disabled={busy}
                            onClick={() => void remove(m)}
                          >
                            删除
                          </button>
                        }
                      >
                        删除「{m.title || "未命名"}」？删除后无法找回。
                      </Confirm>
                    )}
                  </>
                ) : (
                  <div className="set-form">
                    <textarea
                      rows={5}
                      aria-label="记忆内容"
                      data-memory-input="edit"
                      value={draft}
                      autoFocus
                      onChange={(e) =>
                        setEditing((prev) => prev && { ...prev, content: e.target.value })
                      }
                    />
                    {!fits(draft, MAX_CONTENT, false) && <TooLong />}
                    {problem?.at === m.id && problemNotice}
                    <div className="set-actions">
                      <button
                        type="button"
                        className="set-btn"
                        onClick={() => {
                          setEditing(null);
                          setProblem(null);
                        }}
                      >
                        取消
                      </button>
                      <button
                        type="button"
                        className="set-btn"
                        data-kind="primary"
                        data-action="save-memory-edit"
                        disabled={
                          busy ||
                          !draft.trim() ||
                          edited!.conflict ||
                          !fits(draft, MAX_CONTENT, false) ||
                          withLineBreaksOf(edited!.base.content, draft) === edited!.base.content
                        }
                        onClick={() => void change(edited!.base, draft)}
                      >
                        保存
                      </button>
                    </div>
                  </div>
                )
              }
            >
              {/* Saving anew would drop an expiry, so a memory that has one is not edited. */}
              {draft === null &&
                m.expires_at_ms === null &&
                scopeInput(m.scope, overview.workspace_id) && (
                  <button
                    type="button"
                    className="set-btn"
                    data-action="edit-memory"
                    disabled={busy || editing !== null}
                    onClick={() => void startEdit(m.id)}
                  >
                    编辑
                  </button>
                )}
              {draft === null && !confirming && (
                <button
                  type="button"
                  className="set-btn"
                  data-action="delete-memory"
                  disabled={busy}
                  onClick={() => setConfirmDelete(m.id)}
                >
                  删除
                </button>
              )}
            </Row>
          );
        })}
      </Section>
      {!older.done && memories.length > 0 && (
        <button
          type="button"
          className="set-btn"
          data-kind="plain"
          data-action="more-memories"
          disabled={older.loading}
          onClick={() => older.loadMore(new Set(memories.map((m) => m.id)))}
        >
          加载更多
        </button>
      )}
    </div>
  );
}
