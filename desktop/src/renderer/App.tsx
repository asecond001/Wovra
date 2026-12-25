import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import type {
  BlockView,
  LayoutConfig,
  M1Overview,
  MemoryScope,
  OrdRange,
  PendingBubble,
  PingInfo,
  ReplicaStats,
  TaskGraph,
  ThemeConfig,
} from "../shared/types";
import { VirtualDiffViewer } from "./VirtualDiffViewer";
import { DeclarativePluginPane } from "./DeclarativePluginPane";

type RowItem =
  | { kind: "block"; key: string; block: BlockView }
  | { kind: "gap"; key: string; range: OrdRange }
  | { kind: "bubble"; key: string; bubble: PendingBubble };

const SESSION = "main";
const ROW_ESTIMATE_PX = 94;
const OVERSCAN = 12;

export function App() {
  const [ping, setPing] = useState<PingInfo | null>(null);
  const [stats, setStats] = useState<ReplicaStats | null>(null);
  const [overview, setOverview] = useState<M1Overview | null>(null);

  const [blocks, setBlocks] = useState<BlockView[]>([]);
  const [gaps, setGaps] = useState<OrdRange[]>([]);
  const [bubbles, setBubbles] = useState<PendingBubble[]>([]);
  const [hasMore, setHasMore] = useState(true);
  const [loadingPage, setLoadingPage] = useState(false);

  const [draft, setDraft] = useState("");
  const [isComposing, setIsComposing] = useState(false);
  const [followUpTask, setFollowUpTask] = useState<string | null>(null);
  const [status, setStatus] = useState("正在连接 wovrad (M1 工作台)…");

  const [selectedBuddyId, setSelectedBuddyId] = useState<string>("buddy-lead");
  const [activeGraphId, setActiveGraphId] = useState<string | null>(null);
  const [diffTitle, setDiffTitle] = useState<string>("长 Diff 查看器");
  const [diffText, setDiffText] = useState<string>("");

  // Memory proposal form
  const [memScopeKind, setMemScopeKind] = useState<"user" | "buddy_private" | "project">("project");
  const [memTitle, setMemTitle] = useState("");
  const [memContent, setMemContent] = useState("");

  // Scoped terminal state
  const [termInput, setTermInput] = useState("");
  const [termLog, setTermLog] = useState<string[]>([
    "Wovra 隔离工作区终端已就绪（支持中文 UTF-8，自动拒绝 /etc/passwd、~/.ssh 等宿主越权路径）",
  ]);

  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(480);
  const draftTimerRef = useRef<number | null>(null);

  const activeGraph: TaskGraph | null = useMemo(() => {
    if (!overview || overview.graphs.length === 0) return null;
    if (activeGraphId) {
      return overview.graphs.find((g) => g.id === activeGraphId) ?? overview.graphs[0];
    }
    return overview.graphs[0];
  }, [overview, activeGraphId]);

  const refreshM1 = useCallback(async () => {
    const ov = await window.wovra.m1Overview();
    setOverview(ov);
    if (!activeGraphId && ov.graphs.length > 0) {
      setActiveGraphId(ov.graphs[0].id);
    }
    return ov;
  }, [activeGraphId]);

  const refreshReplicaAux = useCallback(async () => {
    const [bList, st] = await Promise.all([
      window.wovra.bubbles(SESSION),
      window.wovra.stats(SESSION),
    ]);
    setBubbles(bList);
    setStats(st);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const t0 = performance.now();
        const [pInfo, page, bList, savedDraft, st, ov] = await Promise.all([
          window.wovra.ping(),
          window.wovra.page(SESSION, null, 60),
          window.wovra.bubbles(SESSION),
          window.wovra.draft(SESSION),
          window.wovra.stats(SESSION),
          window.wovra.m1Overview(),
        ]);
        if (cancelled) return;
        setPing(pInfo);
        setBlocks(page.blocks);
        setGaps(page.gaps);
        setHasMore(page.hasMore);
        setBubbles(bList);
        setStats(st);
        setOverview(ov);
        if (ov.graphs.length > 0) setActiveGraphId(ov.graphs[0].id);
        if (savedDraft) setDraft(savedDraft);
        setStatus(
          `已连接 wovrad (PID ${pInfo.pid}) · M1 就绪 · 首屏 60 块 ${(performance.now() - t0).toFixed(1)} ms`
        );
        requestAnimationFrame(() => {
          const el = scrollerRef.current;
          if (el) el.scrollTop = el.scrollHeight;
        });
      } catch (err) {
        if (!cancelled) setStatus(`连接失败: ${String(err)}`);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Poll active graph while running so live updates stream cleanly in UI.
  useEffect(() => {
    if (!activeGraph || activeGraph.status !== "running") return;
    const id = window.setInterval(() => {
      void refreshM1();
    }, 600);
    return () => window.clearInterval(id);
  }, [activeGraph, refreshM1]);

  const rows: RowItem[] = useMemo(() => {
    const out: RowItem[] = [];
    const minLoaded = blocks[0]?.ord ?? 0;
    const sortedGaps = [...gaps].sort((a, b) => a.start - b.start);
    let gi = 0;
    for (const b of blocks) {
      while (gi < sortedGaps.length && sortedGaps[gi].end < b.ord) {
        if (sortedGaps[gi].end + 1 >= minLoaded) {
          out.push({
            kind: "gap",
            key: `gap:${sortedGaps[gi].start}-${sortedGaps[gi].end}`,
            range: sortedGaps[gi],
          });
        }
        gi++;
      }
      out.push({ kind: "block", key: `blk:${b.ord}:${b.blockId}`, block: b });
    }
    while (gi < sortedGaps.length) {
      if (sortedGaps[gi].end + 1 >= minLoaded) {
        out.push({
          kind: "gap",
          key: `gap:${sortedGaps[gi].start}-${sortedGaps[gi].end}`,
          range: sortedGaps[gi],
        });
      }
      gi++;
    }
    for (const bub of bubbles) {
      out.push({ kind: "bubble", key: `bub:${bub.commandId}`, bubble: bub });
    }
    return out;
  }, [blocks, gaps, bubbles]);

  const loadOlderPage = useCallback(async () => {
    if (loadingPage || !hasMore || blocks.length === 0) return;
    setLoadingPage(true);
    try {
      const el = scrollerRef.current;
      const prevHeight = el?.scrollHeight ?? 0;
      const prevScrollTop = el?.scrollTop ?? 0;
      const t0 = performance.now();
      const page = await window.wovra.page(SESSION, blocks[0].ord, 60);
      setHasMore(page.hasMore);
      if (page.blocks.length > 0 || page.gaps.length > 0) {
        setBlocks((prev) => {
          const map = new Map<number, BlockView>();
          for (const b of page.blocks) map.set(b.ord, b);
          for (const b of prev) map.set(b.ord, b);
          return Array.from(map.values()).sort((a, b) => a.ord - b.ord);
        });
        setGaps((prev) => {
          const map = new Map<number, OrdRange>();
          for (const g of prev) map.set(g.start, g);
          for (const g of page.gaps) map.set(g.start, g);
          return Array.from(map.values()).sort((a, b) => a.start - b.start);
        });
        requestAnimationFrame(() => {
          if (el) {
            const delta = el.scrollHeight - prevHeight;
            el.scrollTop = prevScrollTop + Math.max(0, delta);
          }
        });
      }
      setStatus(`向上翻页 60 块耗时 ${(performance.now() - t0).toFixed(2)} ms`);
    } catch (err) {
      setStatus(`翻页失败: ${String(err)}`);
    } finally {
      setLoadingPage(false);
    }
  }, [blocks, hasMore, loadingPage]);

  const onDraftChange = (val: string) => {
    setDraft(val);
    if (draftTimerRef.current !== null) window.clearTimeout(draftTimerRef.current);
    draftTimerRef.current = window.setTimeout(async () => {
      const t0 = performance.now();
      await window.wovra.saveDraft(SESSION, val.length > 0 ? val : null);
      setStatus(`草稿已落盘 (${(performance.now() - t0).toFixed(2)} ms)`);
    }, 200);
  };

  const onSend = async () => {
    const text = draft.trim();
    if (!text) return;
    if (draftTimerRef.current !== null) window.clearTimeout(draftTimerRef.current);
    const t0 = performance.now();
    try {
      const suffix = Math.random().toString(36).slice(2, 10);
      if (followUpTask) {
        await window.wovra.followUp({
          commandId: `desk-fu-${suffix}`,
          session: SESSION,
          task: followUpTask,
          expectedRev: null,
          text,
        });
        setStatus(`追问已落盘 (${(performance.now() - t0).toFixed(2)} ms)`);
      } else {
        await window.wovra.send({
          commandId: `desk-cmd-${suffix}`,
          session: SESSION,
          task: `desk-task-${Date.now()}`,
          text,
          budgetUnits: 10,
          pinnedRunner: "",
          retrySafe: true,
        });
        setStatus(`待发气泡已落盘 (${(performance.now() - t0).toFixed(2)} ms)`);
      }
      setDraft("");
      setFollowUpTask(null);
      await refreshReplicaAux();
    } catch (err) {
      setStatus(`提交失败: ${String(err)}`);
    }
  };

  // M1 Actions
  const switchTheme = async (theme: ThemeConfig) => {
    const res = await window.wovra.m1SetTheme(JSON.stringify(theme));
    await refreshM1();
    setStatus(
      res.fell_back
        ? `主题对比度不达标已自动回退：${res.warning}`
        : `已切换主题：${res.theme.name}（对比度 ${res.contrast_ratio.toFixed(1)}:1）`
    );
  };

  const updateLayout = async (patch: Partial<LayoutConfig>) => {
    if (!overview) return;
    const next = { ...overview.layout, ...patch };
    await window.wovra.m1SetLayout(next);
    await refreshM1();
  };

  const switchLayoutPreset = async (presetId: string) => {
    const saved = await window.wovra.m1SetLayout({ preset_id: presetId });
    await refreshM1();
    setStatus(`已切换并持久化布局：${saved.name}`);
  };

  const launchDemoGraph = async (mode: "semantic_conflict" | "clean_merge" | "codex_live") => {
    try {
      const g = await window.wovra.m1SetupDemoGraph(mode, mode === "codex_live" ? 0 : 120);
      setActiveGraphId(g.id);
      await window.wovra.m1StartGraph(g.id);
      await refreshM1();
      setStatus(`已在 wovrad 后台启动任务图 ${g.id}（关闭窗口仍会继续执行）`);
    } catch (err) {
      setStatus(`启动任务图失败: ${String(err)}`);
    }
  };

  const integrateActive = async (approveMerge: boolean) => {
    if (!activeGraph) return;
    try {
      const res = await window.wovra.m1IntegrateGraph(activeGraph.id, approveMerge);
      await refreshM1();
      if (res.outcome.combined_diff) {
        setDiffTitle(`集成 Diff · ${activeGraph.id} (${res.outcome.status})`);
        setDiffText(res.outcome.combined_diff);
      }
      setStatus(`集成结果: ${res.outcome.status}`);
    } catch (err) {
      setStatus(`集成失败: ${String(err)}`);
    }
  };

  const discardWorker = async (nodeId: string) => {
    if (!activeGraph) return;
    await window.wovra.m1DiscardNode(activeGraph.id, nodeId);
    await refreshM1();
    setStatus(`已丢弃 Worker ${nodeId} 的改动`);
  };

  const submitMemoryProposal = async () => {
    if (!overview || !memContent.trim()) return;
    let scope: MemoryScope;
    if (memScopeKind === "user") scope = { kind: "user" };
    else if (memScopeKind === "buddy_private") {
      scope = { kind: "buddy_private", buddy_id: selectedBuddyId, device_id: overview.local_device_id };
    } else {
      scope = { kind: "project", project_id: "wovra" };
    }
    const prop = await window.wovra.m1ProposeMemory({
      id: `prop-${Date.now()}`,
      scope,
      title: memTitle.trim() || "未命名记忆提案",
      content: memContent.trim(),
      source: "lead_proposal",
      proposed_by: selectedBuddyId,
      allowed_models: ["codex"],
    });
    setMemTitle("");
    setMemContent("");
    await refreshM1();
    setStatus(`记忆提案已提交（状态: ${prop.status}）`);
  };

  const testUnauthorizedRead = async () => {
    if (!overview) return;
    try {
      await window.wovra.m1QueryMemory({
        caller: {
          actor_id: "untrusted-worker",
          is_user: false,
          device_id: "unknown-runner",
          buddy_id: "buddy-reviewer",
          project_id: "other-project",
          task_id: null,
          model: "unapproved-model",
          allow_user_scope: false,
          now_ms: Date.now(),
        },
        scope: { kind: "buddy_private", buddy_id: "buddy-lead", device_id: overview.local_device_id },
      });
      setStatus("警告：未拦截越权请求");
    } catch (err) {
      await refreshM1();
      setStatus(`越权记忆读取已拒绝并记入审计：${String(err)}`);
    }
  };

  const runTerminal = async (cmdOverride?: string) => {
    const cmd = (cmdOverride ?? termInput).trim();
    if (!cmd) return;
    setTermInput("");
    try {
      const out = await window.wovra.m1ExecTerminal(cmd);
      setTermLog((prev) => [
        ...prev.slice(-80),
        `$ ${cmd}`,
        ...(out.stdout ? [out.stdout.trimEnd()] : []),
        ...(out.stderr ? [`[stderr] ${out.stderr.trimEnd()}`] : []),
        `[exit ${out.exit_code}]`,
      ]);
    } catch (err) {
      await refreshM1();
      setTermLog((prev) => [...prev.slice(-80), `$ ${cmd}`, `[DENIED] ${String(err)}`]);
    }
  };

  const loadSampleLongDiff = async () => {
    const sample = await window.wovra.m1SampleLargeDiff(4000);
    setDiffTitle(`4,000 行长 Diff 样本（${(sample.bytes / 1024).toFixed(0)} KiB）`);
    setDiffText(sample.diff);
    await updateLayout({ active_center_tab: "diff" });
  };

  const theme = overview?.theme;
  const layout = overview?.layout;
  const themeStyle = useMemo<CSSProperties>(() => {
    if (!theme) return {};
    return {
      ["--bg-base" as string]: theme.tokens.bg_base,
      ["--bg-panel" as string]: theme.tokens.bg_panel,
      ["--bg-elevated" as string]: theme.tokens.bg_elevated,
      ["--fg-primary" as string]: theme.tokens.fg_primary,
      ["--fg-muted" as string]: theme.tokens.fg_muted,
      ["--border-color" as string]: theme.tokens.border,
      ["--accent" as string]: theme.tokens.accent,
      ["--editor-bg" as string]: theme.tokens.editor_bg,
      ["--terminal-bg" as string]: theme.tokens.terminal_bg,
      ["--terminal-fg" as string]: theme.tokens.terminal_fg,
      ["--font-ui" as string]: theme.fonts.ui,
      ["--font-code" as string]: theme.fonts.code,
      ["--font-term" as string]: theme.fonts.terminal,
    };
  }, [theme]);

  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_ESTIMATE_PX) - OVERSCAN);
  const visibleCount = Math.ceil(viewportH / ROW_ESTIMATE_PX) + OVERSCAN * 2;
  const endIdx = Math.min(rows.length, startIdx + visibleCount);
  const topPad = startIdx * ROW_ESTIMATE_PX;
  const bottomPad = Math.max(0, (rows.length - endIdx) * ROW_ESTIMATE_PX);

  const pendingProposals = overview?.proposals.filter((p) => p.status === "pending").length ?? 0;

  return (
    <div className="workbench" style={themeStyle}>
      {/* Host-fixed trust & security header (immutable by theme.json per ADR §4.2) */}
      <header className="topbar">
        <div className="topbar-left">
          <strong>Wovra M1 工作台</strong>
          <span className="host-trust-badge">
            wovrad PID {ping?.pid ?? "—"} · Sandbox+IPC 隔离 · Codex{" "}
            {overview?.codex.available ? overview.codex.version ?? "ready" : "offline"}
          </span>
        </div>

        <div className="topbar-controls">
          <div className="btn-group">
            {(overview?.layout_presets ?? []).map((p) => (
              <button
                key={p.preset_id}
                className={layout?.preset_id === p.preset_id ? "active" : ""}
                onClick={() => void switchLayoutPreset(p.preset_id)}
              >
                {p.name}
              </button>
            ))}
          </div>
          <select
            aria-label="主题选择"
            value={theme?.id ?? ""}
            onChange={(e) => {
              const target = overview?.theme_presets.find((t) => t.id === e.target.value);
              if (target) void switchTheme(target);
            }}
          >
            {(overview?.theme_presets ?? []).map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
          <button
            onClick={() => void updateLayout({ show_terminal: !(layout?.show_terminal ?? true) })}
          >
            {layout?.show_terminal ? "隐藏终端" : "显示终端"}
          </button>
        </div>
      </header>

      <div className="status-strip">{status}</div>

      {/* 3-column dockable body */}
      <div className="body-row">
        {(layout?.show_left ?? true) && (
          <aside className="pane left-pane" style={{ width: layout?.left_width_px ?? 240 }}>
            <div className="pane-title">伙伴与角色 (Buddy / Persona)</div>
            {(overview?.buddies ?? []).map((b) => {
              const persona = overview?.personas.find((p) => p.id === b.persona_id);
              return (
                <div
                  key={b.id}
                  className={`buddy-item ${selectedBuddyId === b.id ? "selected" : ""}`}
                  onClick={() => setSelectedBuddyId(b.id)}
                >
                  <div className="buddy-name">
                    <span className="dot" style={{ background: b.accent_hex }} />
                    {b.name}
                  </div>
                  <div className="meta">
                    {persona ? `${persona.name} v${persona.version} · ${persona.model_preference}` : b.title}
                  </div>
                </div>
              );
            })}

            <div className="pane-title" style={{ marginTop: 14 }}>
              引擎适配器 (Codex)
            </div>
            <div className="sub-card">
              <div className="kv-row">
                <span>引擎</span>
                <strong>{overview?.codex.engine ?? "codex"}</strong>
              </div>
              <div className="kv-row">
                <span>沙箱模式</span>
                <span className="meta">{overview?.codex.sandbox_mode ?? "workspace-write"}</span>
              </div>
              <div className="kv-row">
                <span>状态</span>
                <span className="meta">
                  {overview?.codex.available ? overview.codex.version ?? "已就绪" : "未找到"}
                </span>
              </div>
            </div>

            <div className="pane-title" style={{ marginTop: 14 }}>
              副本与扩展
            </div>
            <div className="sub-card">
              <div className="meta">
                本地块: {blocks.length} / {stats?.presentBlocks ?? 0} (缺页 {stats?.gapCount ?? 0})
              </div>
              <div className="meta">待审记忆提案: {pendingProposals}</div>
              <div className="meta">声明式扩展: {overview?.plugins.length ?? 0}</div>
              <button
                style={{ marginTop: 8, width: "100%" }}
                onClick={async () => {
                  const clean = await window.wovra.scrub();
                  await refreshReplicaAux();
                  setStatus(`Replica WAL Scrub: ${clean ? "已截断归零" : "有读占用"}`);
                }}
              >
                Scrub WAL
              </button>
            </div>
          </aside>
        )}

        {/* Center tabbed workspace */}
        <section className="pane center-pane">
          <div className="tabbar">
            <button
              className={layout?.active_center_tab === "session" ? "active" : ""}
              onClick={() => void updateLayout({ active_center_tab: "session" })}
            >
              会话时间线 (10万块)
            </button>
            <button
              className={layout?.active_center_tab === "diff" ? "active" : ""}
              onClick={() => void updateLayout({ active_center_tab: "diff" })}
            >
              长 Diff 查看器
            </button>
            <button
              className={layout?.active_center_tab === "memory" ? "active" : ""}
              onClick={() => void updateLayout({ active_center_tab: "memory" })}
            >
              记忆与提案 {pendingProposals > 0 ? `(${pendingProposals})` : ""}
            </button>
          </div>

          {layout?.active_center_tab === "diff" && (
            <VirtualDiffViewer
              title={diffTitle}
              diffText={diffText}
              onLoadSample={() => void loadSampleLongDiff()}
            />
          )}

          {layout?.active_center_tab === "memory" && (
            <div className="scroll-pane">
              <div className="sub-card">
                <div className="sub-title">提交记忆提案（三域隔离 + 自动去重 + 用户确认）</div>
                <div className="form-row">
                  <select
                    value={memScopeKind}
                    onChange={(e) => setMemScopeKind(e.target.value as "user" | "buddy_private" | "project")}
                  >
                    <option value="project">项目域 (project:wovra)</option>
                    <option value="buddy_private">伙伴私密域 (buddy_private)</option>
                    <option value="user">用户域 (user)</option>
                  </select>
                  <input
                    value={memTitle}
                    onChange={(e) => setMemTitle(e.target.value)}
                    placeholder="标题（例如：合入前必须跑组合测试）"
                  />
                </div>
                <div className="form-row">
                  <input
                    value={memContent}
                    onChange={(e) => setMemContent(e.target.value)}
                    placeholder="记忆正文（支持中文）"
                  />
                  <button className="primary" onClick={() => void submitMemoryProposal()}>
                    提议
                  </button>
                  <button className="danger" onClick={() => void testUnauthorizedRead()}>
                    演练越权拒绝
                  </button>
                </div>
              </div>

              <div className="pane-title">待审提案 ({overview?.proposals.length ?? 0})</div>
              {(overview?.proposals ?? []).map((p) => (
                <div key={p.id} className="sub-card">
                  <div className="kv-row">
                    <strong>{p.title || "(已清除)"}</strong>
                    <span className={`badge status-${p.status}`}>{p.status}</span>
                  </div>
                  <div className="meta">{p.content}</div>
                  {p.status === "pending" && (
                    <div className="bubble-actions">
                      <button
                        className="primary"
                        onClick={async () => {
                          await window.wovra.m1ApproveProposal(p.id);
                          await refreshM1();
                          setStatus(`已批准记忆提案 ${p.id}`);
                        }}
                      >
                        批准入库
                      </button>
                      <button
                        className="danger"
                        onClick={async () => {
                          await window.wovra.m1RejectProposal(p.id);
                          await refreshM1();
                        }}
                      >
                        拒绝
                      </button>
                    </div>
                  )}
                </div>
              ))}

              <div className="pane-title">已批准记忆 ({overview?.memories.length ?? 0})</div>
              {(overview?.memories ?? []).map((m) => (
                <div key={m.id} className="sub-card">
                  <div className="kv-row">
                    <strong>{m.title}</strong>
                    <button
                      className="danger"
                      onClick={async () => {
                        await window.wovra.m1DeleteMemory(m.id);
                        await refreshM1();
                        setStatus(`已墓碑删除记忆 ${m.id} 并执行 WAL Scrub`);
                      }}
                    >
                      墓碑删除
                    </button>
                  </div>
                  <div className="meta">
                    域: {m.scope.kind} · 允许模型: {m.allowed_models.join(", ") || "all"} · {m.content}
                  </div>
                </div>
              ))}

              <div className="pane-title">安全拒绝审计日志</div>
              {(overview?.audit_log ?? []).slice(0, 10).map((a) => (
                <div key={a.id} className="meta audit-line">
                  [{a.allowed ? "ALLOW" : "DENY"}] {a.actor} → {a.action} ({a.target}): {a.reason}
                </div>
              ))}
            </div>
          )}

          {(layout?.active_center_tab ?? "session") === "session" && (
            <div className="session-col">
              <div className="session-toolbar">
                <span className="meta">
                  session:main · 已载 {blocks.length} / {stats?.presentBlocks ?? 0} 块
                </span>
                <button onClick={() => void loadOlderPage()} disabled={!hasMore || loadingPage}>
                  向上翻页 (+60)
                </button>
              </div>
              <main
                className="timeline"
                ref={scrollerRef}
                onScroll={(e) => {
                  const el = e.currentTarget;
                  setScrollTop(el.scrollTop);
                  setViewportH(el.clientHeight);
                  if (el.scrollTop < 240 && hasMore && !loadingPage) {
                    void loadOlderPage();
                  }
                }}
              >
                <div style={{ height: topPad }} />
                {rows.slice(startIdx, endIdx).map((row) => {
                  if (row.kind === "gap") {
                    const count = row.range.end - row.range.start + 1;
                    return (
                      <div key={row.key} className="card gap-card">
                        <div className="card-meta">
                          缺页范围 #{row.range.start} – #{row.range.end}（缺失 {count} 块）
                        </div>
                        <div className="card-body">显式缺页展示 · 本机未缓存此区间</div>
                      </div>
                    );
                  }
                  if (row.kind === "bubble") {
                    const b = row.bubble;
                    return (
                      <div key={row.key} className="card bubble-card">
                        <div className="card-meta">
                          待发气泡 · {b.state.toUpperCase()} · task:{b.task}
                        </div>
                        <div className="card-body">{b.text}</div>
                        <div className="bubble-actions">
                          <button onClick={() => setFollowUpTask(b.task)}>追问</button>
                          <button
                            className="danger"
                            onClick={async () => {
                              const o = await window.wovra.cancel(
                                b.commandId,
                                `desk-cancel-${Date.now()}`
                              );
                              await refreshReplicaAux();
                              setStatus(`取消结果: ${o}`);
                            }}
                          >
                            取消
                          </button>
                        </div>
                      </div>
                    );
                  }
                  const b = row.block;
                  return (
                    <div key={row.key} className={`card block-card ${b.author}`}>
                      <div className="card-meta">
                        #{b.ord} · {b.author.toUpperCase()} · r{b.rev} ·{" "}
                        {b.deleted ? "DELETED" : b.sealed ? "SEALED" : "LIVE"}
                      </div>
                      <div className="card-body">
                        {b.deleted ? "（此块已删除 · 墓碑保留）" : b.text.slice(0, 500)}
                      </div>
                    </div>
                  );
                })}
                <div style={{ height: bottomPad }} />
              </main>

              {/* Chinese IME composition-safe composer */}
              <footer className="composer">
                {followUpTask && (
                  <div className="meta" style={{ marginBottom: 4 }}>
                    追问目标: {followUpTask}{" "}
                    <button onClick={() => setFollowUpTask(null)}>取消追问</button>
                  </div>
                )}
                <div className="composer-row">
                  <textarea
                    value={draft}
                    onChange={(e) => onDraftChange(e.target.value)}
                    onCompositionStart={() => setIsComposing(true)}
                    onCompositionEnd={() => setIsComposing(false)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !e.shiftKey && !isComposing) {
                        e.preventDefault();
                        void onSend();
                      }
                    }}
                    placeholder="输入中文或指令（IME 组合输入安全，回车发送、Shift+回车换行，实时落盘至 wovrad）..."
                    rows={2}
                  />
                  <button className="primary" onClick={() => void onSend()}>
                    发送
                  </button>
                </div>
              </footer>
            </div>
          )}
        </section>

        {/* Right pane: Multi-Worker DAG & Integrator / Declarative Plugin */}
        {(layout?.show_right ?? true) && (
          <aside className="pane right-pane" style={{ width: layout?.right_width_px ?? 360 }}>
            <div className="tabbar">
              <button
                className={(layout?.active_right_tab ?? "workers") === "workers" ? "active" : ""}
                onClick={() => void updateLayout({ active_right_tab: "workers" })}
              >
                双 Worker 任务图
              </button>
              <button
                className={layout?.active_right_tab === "plugin" ? "active" : ""}
                onClick={() => void updateLayout({ active_right_tab: "plugin" })}
              >
                声明式扩展
              </button>
            </div>

            {layout?.active_right_tab === "plugin" ? (
              <div className="scroll-pane">
                <DeclarativePluginPane
                  plugins={overview?.plugins ?? []}
                  activeGraph={activeGraph}
                  onInspectDiff={(t, d) => {
                    setDiffTitle(t);
                    setDiffText(d);
                    void updateLayout({ active_center_tab: "diff" });
                  }}
                />
              </div>
            ) : (
              <div className="scroll-pane">
                <div className="worker-actions">
                  <button className="primary" onClick={() => void launchDemoGraph("semantic_conflict")}>
                    演练：双 Worker 语义冲突
                  </button>
                  <button onClick={() => void launchDemoGraph("clean_merge")}>
                    演练：双 Worker 并发合并
                  </button>
                  <button onClick={() => void launchDemoGraph("codex_live")}>
                    启动 Codex 隔离 Worker
                  </button>
                </div>

                {activeGraph && (
                  <div className="sub-card">
                    <div className="kv-row">
                      <strong>{activeGraph.goal}</strong>
                      <span className={`badge status-${activeGraph.status}`}>
                        {activeGraph.status}
                      </span>
                    </div>
                    <div className="meta">
                      基线 {activeGraph.base_commit.slice(0, 8)} · 预算 {activeGraph.budget_reserved}/
                      {activeGraph.budget_total} · 组合测试: {activeGraph.combo_test_cmd ?? "无"}
                    </div>

                    {activeGraph.nodes.map((n) => (
                      <div key={n.id} className="node-card">
                        <div className="kv-row">
                          <strong>{n.title}</strong>
                          <span className={`badge status-${n.status}`}>
                            {n.status} (×{n.run_count})
                          </span>
                        </div>
                        <div className="meta">允许路径: {n.allowed_paths.join(", ")}</div>
                        {n.summary && <div className="meta">{n.summary}</div>}
                        <div className="bubble-actions">
                          {n.diff && (
                            <button
                              onClick={() => {
                                setDiffTitle(`Worker ${n.id} Diff`);
                                setDiffText(n.diff);
                                void updateLayout({ active_center_tab: "diff" });
                              }}
                            >
                              看 Diff
                            </button>
                          )}
                          {n.status === "completed" && (
                            <button className="danger" onClick={() => void discardWorker(n.id)}>
                              丢弃改动
                            </button>
                          )}
                        </div>
                      </div>
                    ))}

                    <div className="bubble-actions" style={{ marginTop: 10 }}>
                      <button onClick={() => void integrateActive(false)}>
                        仅跑组合测试（候选）
                      </button>
                      <button className="primary" onClick={() => void integrateActive(true)}>
                        批准并合并主分支
                      </button>
                    </div>

                    {activeGraph.integration && (
                      <div
                        className={`host-integration-box ${
                          activeGraph.integration.status === "semantic_conflict" ||
                          activeGraph.integration.status === "text_conflict"
                            ? "conflict"
                            : "ok"
                        }`}
                      >
                        <div>
                          <strong>集成结论: {activeGraph.integration.status}</strong>
                        </div>
                        {activeGraph.integration.output && (
                          <pre className="mini-pre">{activeGraph.integration.output}</pre>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </aside>
        )}
      </div>

      {/* Bottom Workspace-Scoped Terminal */}
      {(layout?.show_terminal ?? true) && (
        <section className="terminal-pane" style={{ height: layout?.terminal_height_px ?? 200 }}>
          <div className="terminal-bar">
            <span>隔离工作区终端 ({overview?.workspace_dir ?? "."})</span>
            <div className="actions">
              <button onClick={() => void runTerminal("printf '中文终端验证通过\\n' && pwd")}>
                测中文输出
              </button>
              <button className="danger" onClick={() => void runTerminal("cat /etc/passwd")}>
                测越权拒绝
              </button>
              <button onClick={() => setTermLog([])}>清空</button>
            </div>
          </div>
          <div className="terminal-out">
            {termLog.map((line, i) => (
              <div key={i}>{line}</div>
            ))}
          </div>
          <div className="terminal-input-row">
            <span className="meta">$</span>
            <input
              value={termInput}
              onChange={(e) => setTermInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void runTerminal();
              }}
              placeholder="输入工作区内命令（如 git status / ls / printf '你好'）..."
            />
            <button onClick={() => void runTerminal()}>执行</button>
          </div>
        </section>
      )}
    </div>
  );
}
