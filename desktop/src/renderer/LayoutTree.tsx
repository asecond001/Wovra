import type { ReactNode } from "react";
import { activeTabOf, isNodeVisible } from "../shared/layout";
import type { LayoutConfig, LayoutNode, PanelRef, PanelType } from "../shared/types";

interface LayoutTreeProps {
  layout: LayoutConfig;
  renderPanel: (type: PanelType, pluginId: string | null) => ReactNode;
  tabLabel: (tab: PanelRef) => string;
  onActivate: (tab: PanelRef) => void;
}

/** Draws whatever Split / Tabs / Panel tree `layout.root` describes. */
export function LayoutTree(props: LayoutTreeProps) {
  return <div className="layout-root">{renderNode(props.layout.root, props)}</div>;
}

function renderNode(node: LayoutNode, props: LayoutTreeProps): ReactNode {
  const { layout, renderPanel, tabLabel, onActivate } = props;

  if (node.type === "split") {
    return (
      <div className={`split split-${node.direction}`} data-node={node.id}>
        {node.children.map((child, i) =>
          isNodeVisible(child, layout) ? (
            <div
              key={child.id}
              className="split-cell"
              data-ratio={node.ratios[i]}
              style={{ flexGrow: node.ratios[i] }}
            >
              {renderNode(child, props)}
            </div>
          ) : null
        )}
      </div>
    );
  }

  if (node.type === "tabs") {
    const active = activeTabOf(node);
    return (
      <section className="pane" data-node={node.id}>
        <div className="tabbar" role="tablist">
          {node.tabs.map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={t.id === active.id}
              data-tab={t.panel_type}
              className={t.id === active.id ? "active" : ""}
              onClick={() => onActivate(t)}
            >
              {tabLabel(t)}
            </button>
          ))}
        </div>
        <div className="panel-body" data-panel={active.panel_type}>
          {renderPanel(active.panel_type, active.plugin_id ?? null)}
        </div>
      </section>
    );
  }

  return (
    <section className="pane" data-node={node.id}>
      <div className="panel-body" data-panel={node.panel_type}>
        {renderPanel(node.panel_type, node.plugin_id ?? null)}
      </div>
    </section>
  );
}
