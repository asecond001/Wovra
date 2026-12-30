import type { LayoutConfig, LayoutNode, PanelRef, PanelType } from "./types";

/**
 * `layout.json` contract shared by the main process (rejects bad writes) and the
 * renderer (falls back to safe mode on bad reads). Pure functions, no DOM or Node.
 */

export const PANEL_TYPES: readonly PanelType[] = [
  "buddies",
  "session",
  "diff",
  "memory",
  "workers",
  "plugin",
  "terminal",
];

const MAX_DEPTH = 6;
const MAX_NODES = 48;
const MAX_CHILDREN = 8;
const MIN_RATIO = 0.05;

/** Built-in layout used whenever the stored one is unusable. */
export const SAFE_LAYOUT: LayoutConfig = {
  schema_version: 1,
  preset_id: "buddy-chat",
  name: "安全模式",
  left_width_px: 250,
  right_width_px: 340,
  terminal_height_px: 210,
  show_left: true,
  show_right: true,
  show_terminal: true,
  active_center_tab: "session",
  active_right_tab: "workers",
  root: {
    type: "split",
    id: "root",
    direction: "vertical",
    ratios: [0.74, 0.26],
    children: [
      {
        type: "split",
        id: "main-row",
        direction: "horizontal",
        ratios: [0.2, 0.52, 0.28],
        children: [
          { type: "panel", id: "left-buddies", panel_type: "buddies", plugin_id: null },
          {
            type: "tabs",
            id: "center-tabs",
            active_tab: "session",
            tabs: [
              { id: "tab-session", title: "会话", panel_type: "session", plugin_id: null },
              { id: "tab-diff", title: "长 Diff", panel_type: "diff", plugin_id: null },
              { id: "tab-memory", title: "记忆与提案", panel_type: "memory", plugin_id: null },
            ],
          },
          {
            type: "tabs",
            id: "right-tabs",
            active_tab: "workers",
            tabs: [
              { id: "tab-workers", title: "Worker 任务图", panel_type: "workers", plugin_id: null },
              {
                id: "tab-plugin",
                title: "扩展面板",
                panel_type: "plugin",
                plugin_id: "wovra.worker-metrics",
              },
            ],
          },
        ],
      },
      { type: "panel", id: "bottom-term", panel_type: "terminal", plugin_id: null },
    ],
  },
};

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isLabel(v: unknown, max = 80): v is string {
  return typeof v === "string" && v.trim().length > 0 && v.length <= max;
}

function isPx(v: unknown, min: number, max: number): boolean {
  return typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;
}

/** Returns the reason a value is not a usable layout, or null when it is valid. */
export function layoutProblem(raw: unknown): string | null {
  if (!isObj(raw)) return "layout 不是对象";
  if (raw.schema_version !== 1) return `不支持的 schema_version: ${String(raw.schema_version)}`;
  if (!isLabel(raw.preset_id) || !isLabel(raw.name)) return "缺少 preset_id 或 name";
  if (!isPx(raw.left_width_px, 120, 800)) return "left_width_px 超出 120–800";
  if (!isPx(raw.right_width_px, 160, 1200)) return "right_width_px 超出 160–1200";
  if (!isPx(raw.terminal_height_px, 80, 1000)) return "terminal_height_px 超出 80–1000";
  for (const k of ["show_left", "show_right", "show_terminal"]) {
    if (typeof raw[k] !== "boolean") return `${k} 必须是布尔值`;
  }
  if (!isLabel(raw.active_center_tab) || !isLabel(raw.active_right_tab)) return "缺少活动标签";

  const ids = new Set<string>();
  const panels = new Set<string>();
  let nodes = 0;

  const claimId = (id: unknown): string | null => {
    if (!isLabel(id)) return "节点缺少 id";
    if (ids.has(id)) return `重复的节点 id: ${id}`;
    ids.add(id);
    return null;
  };
  const claimPanel = (type: unknown, pluginId: unknown): string | null => {
    if (!PANEL_TYPES.includes(type as PanelType)) return `未知面板类型: ${String(type)}`;
    if (pluginId !== undefined && pluginId !== null && !isLabel(pluginId, 128)) {
      return "plugin_id 无效";
    }
    const key = type === "plugin" ? `plugin:${String(pluginId ?? "")}` : String(type);
    if (panels.has(key)) return `面板重复出现: ${key}`;
    panels.add(key);
    return null;
  };

  const walk = (n: unknown, depth: number): string | null => {
    if (!isObj(n)) return "布局节点不是对象";
    if (depth > MAX_DEPTH) return `布局嵌套超过 ${MAX_DEPTH} 层`;
    if (++nodes > MAX_NODES) return `布局节点超过 ${MAX_NODES} 个`;
    const idErr = claimId(n.id);
    if (idErr) return idErr;

    if (n.type === "panel") return claimPanel(n.panel_type, n.plugin_id);

    if (n.type === "tabs") {
      const tabs = n.tabs;
      if (!Array.isArray(tabs) || tabs.length === 0 || tabs.length > MAX_CHILDREN) {
        return `标签组 ${String(n.id)} 的标签数量无效`;
      }
      for (const t of tabs as unknown[]) {
        if (!isObj(t)) return "标签不是对象";
        const err = claimId(t.id) ?? claimPanel(t.panel_type, t.plugin_id);
        if (err) return err;
        if (!isLabel(t.title)) return `标签 ${String(t.id)} 缺少标题`;
      }
      const active = n.active_tab;
      if (!(tabs as PanelRef[]).some((t) => tabMatches(t, String(active)))) {
        return `标签组 ${String(n.id)} 的 active_tab 不存在: ${String(active)}`;
      }
      return null;
    }

    if (n.type === "split") {
      if (n.direction !== "horizontal" && n.direction !== "vertical") {
        return `分屏 ${String(n.id)} 的方向无效`;
      }
      const { children, ratios } = n;
      if (!Array.isArray(children) || children.length === 0 || children.length > MAX_CHILDREN) {
        return `分屏 ${String(n.id)} 的子节点数量无效`;
      }
      if (!Array.isArray(ratios) || ratios.length !== children.length) {
        return `分屏 ${String(n.id)} 的比例数与子节点数不一致`;
      }
      let sum = 0;
      for (const r of ratios as unknown[]) {
        if (typeof r !== "number" || !Number.isFinite(r) || r < MIN_RATIO || r > 1) {
          return `分屏 ${String(n.id)} 的比例无效: ${String(r)}`;
        }
        sum += r;
      }
      if (Math.abs(sum - 1) > 0.02) return `分屏 ${String(n.id)} 的比例之和不是 1`;
      for (const c of children as unknown[]) {
        const err = walk(c, depth + 1);
        if (err) return err;
      }
      return null;
    }
    return `未知布局节点类型: ${String(n.type)}`;
  };

  return walk(raw.root, 1);
}

/** `active_tab` may name either the tab id or its panel type (both appear in presets). */
export function tabMatches(tab: PanelRef, active: string): boolean {
  return tab.id === active || tab.panel_type === active;
}

export function activeTabOf(node: Extract<LayoutNode, { type: "tabs" }>): PanelRef {
  return (
    node.tabs.find((t) => t.id === node.active_tab) ??
    node.tabs.find((t) => t.panel_type === node.active_tab) ??
    node.tabs[0]
  );
}

function mapTree(node: LayoutNode, f: (n: LayoutNode) => LayoutNode): LayoutNode {
  const next = f(node);
  return next.type === "split"
    ? { ...next, children: next.children.map((c) => mapTree(c, f)) }
    : next;
}

/** Activates the tab holding `panel` wherever it lives, keeping the legacy flat fields in step. */
export function activatePanel(layout: LayoutConfig, panel: PanelType, tabId?: string): LayoutConfig {
  const root = mapTree(layout.root, (n) => {
    if (n.type !== "tabs") return n;
    const hit = n.tabs.find((t) => (tabId ? t.id === tabId : t.panel_type === panel));
    // Keep the panel-type spelling the presets use, unless two tabs share that type.
    if (!hit) return n;
    const unique = n.tabs.filter((t) => t.panel_type === panel).length === 1;
    return { ...n, active_tab: unique ? panel : hit.id };
  });
  const next = { ...layout, root };
  if (panel === "session" || panel === "diff" || panel === "memory") next.active_center_tab = panel;
  if (panel === "workers" || panel === "plugin") {
    next.active_right_tab = panel;
    next.show_right = true;
  }
  if (panel === "terminal") next.show_terminal = true;
  return next;
}

export function isNodeVisible(node: LayoutNode, layout: LayoutConfig): boolean {
  if (node.type === "split") return node.children.some((c) => isNodeVisible(c, layout));
  if (node.type === "tabs") return node.tabs.some((t) => isPanelVisible(t.panel_type, layout));
  return isPanelVisible(node.panel_type, layout);
}

function isPanelVisible(type: PanelType, layout: LayoutConfig): boolean {
  if (type === "buddies") return layout.show_left;
  if (type === "workers" || type === "plugin") return layout.show_right;
  if (type === "terminal") return layout.show_terminal;
  return true;
}

/** True when `layout.root` contains a visible panel or tab of `panel`. */
export function layoutHasPanel(layout: LayoutConfig, panel: PanelType): boolean {
  const walk = (n: LayoutNode): boolean => {
    if (!isNodeVisible(n, layout)) return false;
    if (n.type === "panel") return n.panel_type === panel && isPanelVisible(n.panel_type, layout);
    if (n.type === "tabs") {
      return n.tabs.some((t) => t.panel_type === panel && isPanelVisible(t.panel_type, layout));
    }
    return n.children.some(walk);
  };
  return walk(layout.root);
}

/** True ONLY when `panel` exists in `layout.root`, is visible, AND (if inside tabs) is the active tab. */
export function layoutPanelIsActive(layout: LayoutConfig, panel: PanelType): boolean {
  const walk = (n: LayoutNode): boolean => {
    if (!isNodeVisible(n, layout)) return false;
    if (n.type === "panel") return n.panel_type === panel && isPanelVisible(n.panel_type, layout);
    if (n.type === "tabs") {
      const active = activeTabOf(n);
      return active.panel_type === panel && isPanelVisible(active.panel_type, layout);
    }
    return n.children.some(walk);
  };
  return walk(layout.root);
}

/**
 * Presets describe sizes and active tabs with flat fields, while their `root` is a shared
 * skeleton. Fold the flat fields into the tree once, when the preset is applied, so the
 * tree stays the only thing that drives rendering afterwards.
 */
export function presetToLayout(preset: LayoutConfig): LayoutConfig {
  const REF_W = 1360;
  const REF_H = 800;
  const clamp = (v: number) => Math.min(0.6, Math.max(MIN_RATIO, v));
  const round = (v: number) => Math.round(v * 1000) / 1000;

  const side = (n: LayoutNode): "left" | "right" | "terminal" | null => {
    if (n.type === "split") return null;
    const types = n.type === "panel" ? [n.panel_type] : n.tabs.map((t) => t.panel_type);
    if (types.every((t) => t === "buddies")) return "left";
    if (types.every((t) => t === "workers" || t === "plugin")) return "right";
    if (types.every((t) => t === "terminal")) return "terminal";
    return null;
  };

  const root = mapTree(preset.root, (n) => {
    if (n.type !== "split") return n;
    const fixed = n.children.map((c) => {
      const s = side(c);
      if (n.direction === "horizontal" && s === "left") return clamp(preset.left_width_px / REF_W);
      if (n.direction === "horizontal" && s === "right") return clamp(preset.right_width_px / REF_W);
      if (n.direction === "vertical" && s === "terminal") {
        return clamp(preset.terminal_height_px / REF_H);
      }
      return null;
    });
    const used = fixed.reduce<number>((a, v) => a + (v ?? 0), 0);
    const flexTotal = n.ratios.reduce((a, r, i) => a + (fixed[i] === null ? r : 0), 0);
    if (used === 0 || flexTotal === 0 || used > 0.9) return n;
    const ratios = n.ratios.map((r, i) => round(fixed[i] ?? (r / flexTotal) * (1 - used)));
    return ratios.every((r) => r >= MIN_RATIO) ? { ...n, ratios } : n;
  });

  let next: LayoutConfig = { ...preset, root };
  for (const p of [preset.active_center_tab, preset.active_right_tab]) {
    if (PANEL_TYPES.includes(p as PanelType)) {
      const shown = { show_right: next.show_right, show_terminal: next.show_terminal };
      next = { ...activatePanel(next, p as PanelType), ...shown };
    }
  }
  return next;
}
