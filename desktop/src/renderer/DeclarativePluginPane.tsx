import { useState } from "react";
import type { GraphDetail, PluginManifest } from "../shared/types";
import "./panels.css";
import { pluginBlock, projectPanel, type DiffSource, type PanelView } from "./plugins";
import { describeStatus } from "./WorkersPanel";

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
    <div className="wv plugin-pane wv-stack">
      <div className="host-note" data-host="plugin-policy">
        外部扩展安装已锁定：M1 仅展示内置清单，来源、签名与摘要校验开放前不接受外部安装。
      </div>
      {shown.length === 0 && (
        <div className="wv-empty">布局引用的扩展 {pluginId ?? ""} 未安装，此处保留占位。</div>
      )}
      {shown.map((plugin) => {
        const blocked = pluginBlock(plugin);
        return (
          <div key={plugin.id} className="wv-stack" data-plugin={plugin.id}>
            <div className="wv-card wv-stack">
              <div>
                <div className="wv-title">{plugin.name}</div>
                <div className="wv-mono wv-note">
                  {plugin.id}@{plugin.version}
                </div>
              </div>
              <p className="wv-sub">{plugin.description}</p>
              <div className="host-identity-box host-perm-row" aria-label="扩展权限" role="group">
                {plugin.permissions.map((perm) => (
                  <span key={perm} className="host-perm-pill">
                    已授权:{perm}
                  </span>
                ))}
                {plugin.permissions.length === 0 && (
                  <span className="host-perm-pill">未授予任何权限</span>
                )}
              </div>
            </div>
            {blocked ? (
              <div className="host-note" data-host="plugin-refused">
                {blocked}
              </div>
            ) : (
              plugin.panels.map((panel) => (
                <div key={panel.id} className="wv-card wv-stack" data-panel-kind={panel.kind}>
                  <div className="wv-title">
                    {panel.title} <span className="wv-mono wv-note">{panel.kind}</span>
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
        <div className="wv-note">另有 {locked.length} 个扩展未在此布局中打开</div>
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
      return <div className="wv-note">{view.text}</div>;
    case "task-list":
      return (
        <div className="wv-rows">
          {view.rows.map((r) => (
            <div key={r.id} className="wv-line" data-plugin-task={r.id}>
              <span>{r.title}</span>
              <span className="wv-pill" data-tone={describeStatus(r.status).tone} title={r.status}>
                {describeStatus(r.status).text} ×{r.runs}
              </span>
            </div>
          ))}
        </div>
      );
    case "chart":
      return (
        <>
          <div className="wv-note">
            总预留 {view.reserved} / {view.limit} units
          </div>
          <div className="wv-bars">
            {view.bars.map((b) => (
              <div key={b.id} className="bar-row">
                <span className="wv-mono">{b.id}</span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${b.percent}%` }} />
                </div>
                <span className="wv-mono">{b.units}u</span>
              </div>
            ))}
          </div>
        </>
      );
    case "diff-card":
      return (
        <div className="wv-rows">
          {view.cards.map((c) => (
            <div key={c.id} className="wv-line" data-plugin-diff={c.id}>
              <div>
                <div>{c.id}</div>
                <div className="wv-mono wv-note">{c.files.join(", ")}</div>
              </div>
              <button className="wv-btn wv-sm" onClick={() => onInspectDiff(c.source)}>
                查看 Diff
              </button>
            </div>
          ))}
        </div>
      );
    case "form":
      return <DraftForm onCreateDraft={onCreateDraft} />;
  }
}

/** The only thing a form may do is add text to the composer; sending stays with the user. */
function DraftForm({ onCreateDraft }: { onCreateDraft: (text: string) => void }) {
  const [text, setText] = useState("");
  return (
    <form
      className="wv-stack"
      onSubmit={(e) => {
        e.preventDefault();
        if (!text.trim()) return;
        onCreateDraft(text.trim());
        setText("");
      }}
    >
      <textarea
        className="wv-input"
        value={text}
        maxLength={4000}
        rows={2}
        aria-label="扩展表单内容"
        onChange={(e) => setText(e.target.value)}
      />
      <div className="wv-actions">
        <button type="submit" className="wv-btn" disabled={!text.trim()}>
          填入草稿
        </button>
      </div>
    </form>
  );
}
