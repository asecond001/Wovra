import type { ReactNode } from "react";
import { activeTabOf, isNodeVisible } from "../shared/layout";
import type { LayoutConfig, LayoutNode, PanelRef, PanelType } from "../shared/types";

interface LayoutTreeProps {
  layout: LayoutConfig;
  renderPanel: (type: PanelType, pluginId: string | null) => ReactNode;
  /** Items waiting behind a tab; 0 shows no badge. */
  tabBadge: (tab: PanelRef) => number;
  onActivate: (tab: PanelRef) => void;
}

/** Draws whatever Split / Tabs / Panel tree `layout.root` describes. */
export function LayoutTree(props: LayoutTreeProps) {
  return <div className="layout-root">{renderNode(props.layout.root, props)}</div>;
}

function renderNode(node: LayoutNode, props: LayoutTreeProps): ReactNode {
  const { layout, renderPanel, tabBadge, onActivate } = props;

  if (node.type === "split") {
    // Hidden cells give their share to the others: grow factors below 1 would leave it empty.
    const shown = node.ratios.reduce(
      (sum, ratio, i) => (isNodeVisible(node.children[i], layout) ? sum + ratio : sum),
      0
    );
    return (
      <div className={`split split-${node.direction}`} data-node={node.id}>
        {node.children.map((child, i) =>
          isNodeVisible(child, layout) ? (
            <div
              key={child.id}
              className="split-cell"
              data-ratio={node.ratios[i]}
              style={{ flexGrow: node.ratios[i] / shown }}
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
          {node.tabs.map((t) => {
            const badge = tabBadge(t);
            return (
              <button
                key={t.id}
                role="tab"
                aria-selected={t.id === active.id}
                data-tab={t.panel_type}
                className={t.id === active.id ? "active" : ""}
                onClick={() => onActivate(t)}
              >
                <span className="tab-label">{t.title}</span>
                {badge > 0 && <span className="count-badge">{badge}</span>}
              </button>
            );
          })}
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
