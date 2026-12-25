import { useState } from "react";
import type { GraphDetail, PluginManifest } from "../shared/types";
import { pluginBlock, projectPanel, type DiffSource, type PanelView } from "./plugins";

interface DeclarativePluginPaneProps {
  plugins: PluginManifest[];
  graph: GraphDetail | null;
  /** Restricts the pane to the plugin named by the layout, when it names one. */
  pluginId: string | null;
  onInspectDiff: (diff: DiffSource) => void;
  onCreateDraft: (text: string) => void;
}

/**
 * Renders validated `plugin.json` panels without executing plugin code. Panels receive
 * only the view produced by `projectPanel`, never the graph itself.
 */
export function DeclarativePluginPane({
  plugins,
  graph,
  pluginId,
  onInspectDiff,
  onCreateDraft,
}: DeclarativePluginPaneProps) {
  const shown = pluginId ? plugins.filter((p) => p.id === pluginId) : plugins;
  const locked = plugins.filter((p) => !shown.includes(p));
  return (
    <div className="plugin-pane">
      <div className="host-note" data-host="plugin-policy">
        外部扩展安装已锁定：M1 仅展示内置清单，来源、签名与摘要校验开放前不接受外部安装。
      </div>
      {shown.length === 0 && (
        <div className="empty-hint">布局引用的扩展 {pluginId ?? ""} 未安装，此处保留占位。</div>
      )}
      {shown.map((plugin) => {
        const blocked = pluginBlock(plugin);
        return (
          <div key={plugin.id} className="plugin-card" data-plugin={plugin.id}>
            <div className="plugin-head">
              <strong>{plugin.name}</strong>
              <span className="meta">
                {plugin.id}@{plugin.version}
              </span>
            </div>
            <div className="meta">{plugin.description}</div>
            <div className="perm-row">
              {plugin.permissions.map((perm) => (
                <span key={perm} className="perm-pill">
                  已授权:{perm}
                </span>
              ))}
              {plugin.permissions.length === 0 && <span className="perm-pill">未授予任何权限</span>}
            </div>
            {blocked ? (
              <div className="host-note" data-host="plugin-refused">
                {blocked}
              </div>
            ) : (
              plugin.panels.map((panel) => (
                <div key={panel.id} className="sub-card" data-panel-kind={panel.kind}>
                  <div className="sub-title">
                    {panel.title} <span className="meta">({panel.kind})</span>
                  </div>
                  <Panel
                    view={projectPanel(plugin, panel, graph)}
                    onInspectDiff={onInspectDiff}
                    onCreateDraft={onCreateDraft}
                  />
                </div>
              ))
            )}
          </div>
        );
      })}
      {locked.length > 0 && (
        <div className="meta">另有 {locked.length} 个扩展未在此布局中打开</div>
      )}
    </div>
  );
}

function Panel({
  view,
  onInspectDiff,
  onCreateDraft,
}: {
  view: PanelView;
  onInspectDiff: DeclarativePluginPaneProps["onInspectDiff"];
  onCreateDraft: DeclarativePluginPaneProps["onCreateDraft"];
}) {
  switch (view.kind) {
    case "refused":
      return (
        <div className="host-note" data-host="plugin-refused">
          {view.reason}
        </div>
      );
    case "empty":
      return <div className="meta">{view.text}</div>;
    case "task-list":
      return view.rows.map((r) => (
        <div key={r.id} className="kv-row" data-plugin-task={r.id}>
          <span>{r.title}</span>
          <span className={`badge status-${r.status}`}>
            {r.status} · run×{r.runs}
          </span>
        </div>
      ));
    case "chart":
      return (
        <div>
          <div className="meta">
            总预留 {view.reserved} / {view.limit} units
          </div>
          {view.bars.map((b) => (
            <div key={b.id} className="bar-row">
              <span className="meta">{b.id}</span>
              <div className="bar-track">
                <div className="bar-fill" style={{ width: `${b.percent}%` }} />
              </div>
              <span className="meta">{b.units}u</span>
            </div>
          ))}
        </div>
      );
    case "diff-card":
      return view.cards.map((c) => (
        <div key={c.id} className="kv-row" data-plugin-diff={c.id}>
          <span>
            {c.id} ({c.files.join(", ")})
          </span>
          <button onClick={() => onInspectDiff(c.source)}>
            查看 Diff
          </button>
        </div>
      ));
    case "form":
      return <DraftForm onCreateDraft={onCreateDraft} />;
  }
}

/** The only thing a form may do is add text to the composer; sending stays with the user. */
function DraftForm({ onCreateDraft }: { onCreateDraft: (text: string) => void }) {
  const [text, setText] = useState("");
  return (
    <form
      className="form-row"
      onSubmit={(e) => {
        e.preventDefault();
        if (!text.trim()) return;
        onCreateDraft(text.trim());
        setText("");
      }}
    >
      <textarea
        value={text}
        maxLength={4000}
        rows={2}
        aria-label="扩展表单内容"
        onChange={(e) => setText(e.target.value)}
      />
      <button type="submit" disabled={!text.trim()}>
        填入草稿
      </button>
    </form>
  );
}
