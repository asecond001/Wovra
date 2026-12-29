import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { M1Overview, MemoryEntry, MemoryScopeInput, V2Project } from "../shared/types";
import { errorText } from "./errors";
import { usePages } from "./pages";
import "./panels.css";

type ScopeKind = MemoryScopeInput["kind"];

export interface MemoryForm {
  scope: ScopeKind;
  title: string;
  content: string;
}

export const EMPTY_MEMORY_FORM: MemoryForm = { scope: "project", title: "", content: "" };

const SCOPE_NAME: Record<string, string> = {
  project: "项目域",
  buddy_private: "伙伴私密域",
  user: "用户域",
  task_note: "任务笔记",
};

const PROPOSAL_STATUS: Record<string, { text: string; tone: string }> = {
  pending: { text: "待审", tone: "warn" },
  approved: { text: "已批准", tone: "ok" },
  rejected: { text: "已拒绝", tone: "err" },
  tombstoned: { text: "已删除", tone: "idle" },
  deduplicated: { text: "已去重", tone: "idle" },
};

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
  results: MemoryEntry[] | null;
  /** Full text of shortened proposals, by the version it was read at. */
  fullText: Record<string, Expiring & { content: string; linked_memory_id: string | null }>;
}

const emptyCache = (key: string): Cache => ({ key, results: null, fullText: {} });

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
  onStatus: (text: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [keyword, setKeyword] = useState("");

  // Cached text is shown only under the exact revision it was read in, so any change hides
  // it in the same render. The effect then frees it.
  const { owner, revision, isCurrent } = useMemoryRevision(overview, refresh);
  const view = JSON.stringify([owner, form.scope, buddyId, project?.project_id]);
  const keyAt = (rev: number) => `${rev}:${view}`;
  const cacheKey = keyAt(revision);
  const [cache, setCache] = useState<Cache>(() => emptyCache(cacheKey));
  const { results: found, fullText } = cache.key === cacheKey ? cache : emptyCache(cacheKey);
  const results = found?.filter(isAlive) ?? null;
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
    const byId = new Map([...older.items, ...overview.memories].map((m) => [m.id, m]));
    // Overview order first, then the older pages.
    return [...new Set([...overview.memories, ...older.items].map((m) => m.id))].map(
      (id) => byId.get(id)!
    );
  }, [older.items, overview.memories]);
  const memories = listed.filter(isAlive);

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
  for (const m of [...overview.memories, ...older.items, ...(found ?? [])]) {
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
  const visibleProposals = proposalRows.filter(
    ({ p, expired }) => !expired || p.status === "pending" || p.status === "tombstoned"
  );

  // Expired text disappears with the render the timer causes; the effect then frees it.
  const fullTextExpiring = Object.values(fullText).map((t) => ({
    expires_at_ms: effectiveProposalExpiry(t),
  }));
  const cachedText = [...(found ?? []), ...fullTextExpiring];
  useExpiry([
    ...cachedText,
    ...listed,
    ...proposalRows.map((r) => ({ expires_at_ms: r.effective })),
  ]);
  const expiredCache = !cachedText.every(isAlive);
  const expiredPage = !older.items.every(isAlive);
  useEffect(() => {
    if (expiredCache) {
      setCache((prev) => ({
        ...prev,
        results: prev.results?.filter(isAlive) ?? null,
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
    form.scope === "buddy_private"
      ? { kind: "buddy_private", buddy_id: buddyId }
      : form.scope === "project" && project
        ? { kind: "project", project_id: project.project_id }
        : { kind: form.scope };

  const run = async (label: string, action: () => Promise<string>) => {
    if (busy) return;
    setBusy(true);
    try {
      const done = await action();
      await refresh();
      onStatus(done);
    } catch (err) {
      // A version or digest conflict means the list on screen is stale: show the new one.
      await refresh().catch(() => undefined);
      onStatus(`${label}失败: ${errorText(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const propose = () =>
    run("提交提案", async () => {
      const p = await window.wovra.m1ProposeMemory({
        scope: scope(),
        title: form.title.trim() || "未命名记忆提案",
        content: form.content.trim(),
      });
      onForm({ ...form, title: "", content: "" });
      return `记忆提案已提交（状态: ${p.status}）`;
    });

  const search = () =>
    run("检索记忆", async () => {
      const kw = keyword.trim();
      const found = await readInto(
        window.wovra.m1QueryMemory({ scope: scope(), ...(kw ? { keyword: kw } : {}) }),
        (_cache, { memories }) => ({ results: memories.filter(isAlive) })
      );
      return found
        ? `检索到 ${found.memories.filter(isAlive).length} 条记忆`
        : "检索期间记忆或所选域发生变化，结果已丢弃，请重新检索";
    });

  return (
    <div className="wv wv-scroll">
      <div className="wv-card wv-stack">
        <label className="wv-scope">
          <span className="wv-title">记忆域</span>
          <select
            className="wv-input"
            aria-label="记忆域"
            value={form.scope}
            onChange={(e) => onForm({ ...form, scope: e.target.value as ScopeKind })}
          >
            <option value="project">项目域 ({project?.name ?? overview.workspace_id})</option>
            <option value="buddy_private">伙伴私密域 ({buddyId})</option>
            <option value="user">用户域</option>
          </select>
          <span className="wv-note">三域互相隔离，提案与检索都只作用于所选域</span>
        </label>
        <hr className="wv-divider" />
        <div className="wv-halves">
          <div className="wv-stack">
            <h4 className="wv-h4">提交提案</h4>
            <input
              className="wv-input"
              value={form.title}
              maxLength={200}
              aria-label="提案标题"
              onChange={(e) => onForm({ ...form, title: e.target.value })}
              placeholder="标题，例如：合入前必须跑组合测试"
            />
            <div className="wv-inline">
              <input
                className="wv-input"
                value={form.content}
                maxLength={8000}
                aria-label="提案正文"
                onChange={(e) => onForm({ ...form, content: e.target.value })}
                placeholder="记忆正文"
              />
              <button
                className="wv-btn wv-primary"
                disabled={busy || !form.content.trim()}
                onClick={() => void propose()}
              >
                提议
              </button>
            </div>
            <div className="wv-note">重复内容会自动去重；你批准之后才会入库。</div>
          </div>
          <div className="wv-stack">
            <h4 className="wv-h4">检索记忆</h4>
            <div className="wv-inline">
              <input
                className="wv-input"
                value={keyword}
                maxLength={200}
                aria-label="检索关键词"
                onChange={(e) => setKeyword(e.target.value)}
                placeholder="关键词，可留空"
              />
              <button className="wv-btn" disabled={busy} onClick={() => void search()}>
                检索
              </button>
            </div>
            {results && (
              <div className="wv-results wv-scrollable" data-memory-results={results.length}>
                {results.length === 0 ? (
                  <div className="wv-note">没有匹配的记忆</div>
                ) : (
                  results.map((m) => (
                    <div key={m.id} className="wv-result">
                      <strong>{m.title}</strong>: {m.content}
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="wv-sec">
        <h3>记忆提案</h3>
        <span className="wv-count">{visibleProposals.length}</span>
        {overview.pending_proposal_total > 0 && (
          <span className="wv-count" data-tone="warn">
            待审 {overview.pending_proposal_total}
          </span>
        )}
      </div>
      {visibleProposals.length === 0 && <div className="wv-empty">还没有记忆提案</div>}
      {visibleProposals.map(({ p, textKey, expired }) => {
        const erased = expired || (p.linked_memory_id !== null && gone.has(p.linked_memory_id));
        const content = erased
          ? ""
          : p.content_truncated
            ? fullText[textKey]?.content
            : p.content;
        const status = PROPOSAL_STATUS[p.status] ?? { text: p.status, tone: "idle" };
        const body = content ?? `${p.content}…`;
        return (
          <div key={p.id} className="wv-card wv-stack" data-proposal={p.id}>
            <div className="wv-card-head">
              <div className="wv-title">
                {expired ? "(已过期)" : (!erased && p.title) || "(已清除)"}
              </div>
              <span className="wv-pill" data-tone={status.tone} title={p.status}>
                {status.text}
              </span>
            </div>
            {body && <p className="wv-text">{body}</p>}
            <div className="wv-tags">
              <span className="wv-tag wv-role" title={p.scope.kind}>
                {SCOPE_NAME[p.scope.kind] ?? p.scope.kind}
              </span>
              <span className="wv-tag">
                <i>来源</i>
                {p.source}
              </span>
              <span className="wv-tag">
                <i>提出者</i>
                {p.proposed_by}
              </span>
              <span className="wv-tag">v{p.version}</span>
              <span className="wv-tag wv-code">
                <i>摘要</i>
                {p.content_digest.slice(0, 16) || "无"}
              </span>
            </div>
            {p.status === "pending" && (
              <div className="bubble-actions wv-actions">
                {content === undefined && (
                  <button
                    className="wv-btn"
                    disabled={busy}
                    onClick={() =>
                      void run("读取提案", async () => {
                        const full = await readInto(
                          window.wovra.m1GetProposal(p.id),
                          (
                            c,
                            {
                              id,
                              version,
                              content_digest,
                              content,
                              expires_at_ms,
                              linked_memory_id,
                            }
                          ) => {
                            const effective = effectiveProposalExpiry({
                              expires_at_ms,
                              linked_memory_id,
                            });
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
                        return full ? "已显示提案全文" : "提案已变化，全文已丢弃";
                      })
                    }
                  >
                    查看全文
                  </button>
                )}
                <button
                  className="host-approve"
                  data-action="approve-proposal"
                  disabled={busy || expired || !p.content_digest || content === undefined}
                  onClick={() =>
                    void run("批准提案", async () => {
                      invalidate();
                      await window.wovra.m1ApproveProposal(p.id, p.version, p.content_digest);
                      return `已批准记忆提案「${p.title}」(v${p.version})`;
                    })
                  }
                >
                  批准入库
                </button>
                <button
                  className="wv-btn wv-danger"
                  disabled={busy}
                  onClick={() =>
                    void run("拒绝提案", async () => {
                      invalidate();
                      await window.wovra.m1RejectProposal(p.id, p.version);
                      return `已拒绝记忆提案「${p.title}」`;
                    })
                  }
                >
                  拒绝
                </button>
              </div>
            )}
          </div>
        );
      })}

      <div className="wv-sec">
        <h3>已入库记忆</h3>
        <span className="wv-count">
          {memories.length}
          {older.done ? "" : "+"}
        </span>
      </div>
      {memories.length === 0 && <div className="wv-empty">还没有记忆</div>}
      {memories.map((m) => {
        const deleted = m.deleted || m.logical_deleted || gone.has(m.id);
        return (
          <div key={m.id} className="wv-card wv-stack" data-memory={m.id}>
            <div className="wv-card-head">
              <div className="wv-title">
                {deleted ? "(已删除的记忆)" : m.title || "(无标题)"}
              </div>
              {!deleted && (
                <button
                  className="wv-btn wv-sm wv-danger"
                  data-action="delete-memory"
                  disabled={busy}
                  onClick={() =>
                    void run("删除记忆", async () => {
                      invalidate();
                      const r = await window.wovra.m1DeleteMemory(m.id);
                      if (!r.logical_deleted) return "记忆未被删除，请刷新后重试";
                      setGone((prev) => new Set(prev).add(m.id));
                      return r.wal_scrubbed
                        ? "记忆已删除，WAL 物理擦除完成"
                        : "记忆已逻辑删除，WAL 物理擦除尚未完成";
                    })
                  }
                >
                  墓碑删除
                </button>
              )}
            </div>
            {!deleted && <p className="wv-text">{m.content}</p>}
            <div className="wv-tags">
              <span className="wv-tag wv-role" title={m.scope.kind}>
                {SCOPE_NAME[m.scope.kind] ?? m.scope.kind}
              </span>
              <span className="wv-tag">v{m.version}</span>
            </div>
            {deleted && (
              <DeletionState memory={gone.has(m.id) ? { ...m, logical_deleted: true } : m} />
            )}
          </div>
        );
      })}

      {!older.done && (
        <button
          className="wv-btn wv-wide"
          data-action="more-memories"
          disabled={older.loading}
          onClick={() => older.loadMore(new Set(memories.map((m) => m.id)))}
        >
          {older.loading ? "加载中…" : "加载更多记忆"}
        </button>
      )}

      <div className="wv-sec">
        <h3>安全审计日志</h3>
      </div>
      {overview.audit_log.length === 0 ? (
        <div className="wv-empty">暂无审计记录</div>
      ) : (
        <div className="wv-card wv-flush">
          {overview.audit_log.slice(0, 40).map((a) => (
            <div key={a.id} className="wv-audit">
              <span className="wv-pill" data-tone={a.allowed ? "ok" : "err"}>
                {a.allowed ? "ALLOW" : "DENY"}
              </span>
              <div>
                <div className="wv-mono">
                  {a.actor} → {a.action} ({a.target})
                </div>
                <div className="wv-note">{a.reason}</div>
              </div>
              <time className="wv-note" title={new Date(a.at_ms).toLocaleString()}>
                {new Date(a.at_ms).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" })}
              </time>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** Unreadable and physically gone are different promises, so they are shown separately. */
function DeletionState({ memory }: { memory: MemoryEntry }) {
  return (
    <div className="wv-tags">
      <span className={`host-chip ${memory.logical_deleted ? "host-ok" : "host-error"}`}>
        {memory.logical_deleted ? "逻辑已删" : "逻辑删除未确认"}
      </span>
      <span className={`host-chip ${memory.wal_scrubbed ? "host-ok" : "host-warn"}`}>
        {memory.wal_scrubbed
          ? "WAL 物理擦除完成"
          : `WAL 物理擦除待完成${
              memory.pending_scrub_gen === null ? "" : `（第 ${memory.pending_scrub_gen} 代）`
            }`}
      </span>
    </div>
  );
}
