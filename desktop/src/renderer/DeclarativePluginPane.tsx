import type { PluginManifest, TaskGraph } from "../shared/types";

interface DeclarativePluginPaneProps {
  plugins: PluginManifest[];
  activeGraph: TaskGraph | null;
  onInspectDiff: (title: string, diff: string) => void;
}

/**
 * Declarative-only plugin host renderer (ADR §4.2):
 * renders task-list, chart, diff-card and form panels from validated `plugin.json`
 * without executing any untrusted JavaScript.
 */
export function DeclarativePluginPane({
  plugins,
  activeGraph,
  onInspectDiff,
}: DeclarativePluginPaneProps) {
  return (
    <div className="plugin-pane">
      {plugins.map((plugin) => (
        <div key={plugin.id} className="plugin-card">
          <div className="plugin-head">
            <strong>{plugin.name}</strong>
            <span className="meta">
              {plugin.id}@{plugin.version}
            </span>
          </div>
          <div className="meta" style={{ marginBottom: 8 }}>
            {plugin.description}
          </div>
          <div className="perm-row">
            {plugin.permissions.map((perm) => (
              <span key={perm} className="perm-pill">
                perm:{perm}
              </span>
            ))}
          </div>

          {plugin.panels.map((panel) => (
            <div key={panel.id} className="sub-card">
              <div className="sub-title">
                {panel.title} <span className="meta">({panel.kind})</span>
              </div>

              {panel.kind === "task-list" && (
                <div>
                  {!activeGraph ? (
                    <div className="meta">尚无活动任务图</div>
                  ) : (
                    activeGraph.nodes.map((n) => (
                      <div key={n.id} className="kv-row">
                        <span>{n.title}</span>
                        <span className={`badge status-${n.status}`}>
                          {n.status} · run×{n.run_count}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              )}

              {panel.kind === "chart" && (
                <div>
                  {!activeGraph ? (
                    <div className="meta">预算分布：0 / 0</div>
                  ) : (
                    <>
                      <div className="meta" style={{ marginBottom: 6 }}>
                        总预留 {activeGraph.budget_reserved} / {activeGraph.budget_total} units
                      </div>
                      {activeGraph.nodes.map((n) => {
                        const pct = Math.min(
                          100,
                          Math.round((n.budget_units / Math.max(1, activeGraph.budget_total)) * 100)
                        );
                        return (
                          <div key={n.id} className="bar-row">
                            <span className="meta">{n.id}</span>
                            <div className="bar-track">
                              <div className="bar-fill" style={{ width: `${pct}%` }} />
                            </div>
                            <span className="meta">{n.budget_units}u</span>
                          </div>
                        );
                      })}
                    </>
                  )}
                </div>
              )}

              {panel.kind === "diff-card" && (
                <div>
                  {!activeGraph ? (
                    <div className="meta">暂无候选 Diff</div>
                  ) : (
                    activeGraph.nodes
                      .filter((n) => n.diff.length > 0)
                      .map((n) => (
                        <div key={n.id} className="kv-row">
                          <span>
                            {n.id} ({n.changed_files.join(", ")})
                          </span>
                          <button onClick={() => onInspectDiff(`Worker ${n.id} Diff`, n.diff)}>
                            查看 Diff
                          </button>
                        </div>
                      ))
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      ))}
    </div>
  );
}
