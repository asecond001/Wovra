//! Desktop customization contracts: `theme.json`, `layout.json`, `plugin.json` (ADR §4.2).
//!
//! - `theme.json`: base -> semantic -> panel/editor/terminal tokens + WCAG contrast guard.
//! - `layout.json`: versioned Split / Tabs / Panel tree with 3 presets + safe-mode fallback.
//! - `plugin.json`: declarative extension manifest with strict permission allowlist.

use crate::error::{M1Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

// ------------------------------------------------------------------ theme.json

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeFonts {
    pub ui: String,
    pub body: String,
    pub code: String,
    pub terminal: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeSemanticTokens {
    pub bg_base: String,
    pub bg_panel: String,
    pub bg_elevated: String,
    pub fg_primary: String,
    pub fg_muted: String,
    pub border: String,
    pub accent: String,
    pub editor_bg: String,
    pub terminal_bg: String,
    pub terminal_fg: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeConfig {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub mode: String, // "dark" | "light" | "high-contrast"
    pub density: String, // "compact" | "comfortable"
    pub reduce_motion: bool,
    pub fonts: ThemeFonts,
    pub tokens: ThemeSemanticTokens,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeLoadResult {
    pub theme: ThemeConfig,
    pub fell_back: bool,
    pub warning: Option<String>,
    pub contrast_ratio: f64,
}

impl ThemeConfig {
    pub fn default_dark() -> Self {
        Self {
            schema_version: 1,
            id: "wovra-midnight".into(),
            name: "Wovra Midnight (Dark)".into(),
            mode: "dark".into(),
            density: "comfortable".into(),
            reduce_motion: false,
            fonts: ThemeFonts {
                ui: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'PingFang SC', sans-serif".into(),
                body: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'PingFang SC', sans-serif".into(),
                code: "'SF Mono', Menlo, Consolas, monospace".into(),
                terminal: "'SF Mono', Menlo, Consolas, monospace".into(),
            },
            tokens: ThemeSemanticTokens {
                bg_base: "#0E121A".into(),
                bg_panel: "#151B26".into(),
                bg_elevated: "#1C2434".into(),
                fg_primary: "#ECF2FA".into(),
                fg_muted: "#9BA9BF".into(),
                border: "#283347".into(),
                accent: "#4F7CFF".into(),
                editor_bg: "#0B0F16".into(),
                terminal_bg: "#090C12".into(),
                terminal_fg: "#E2ECF8".into(),
            },
        }
    }

    pub fn default_light() -> Self {
        Self {
            schema_version: 1,
            id: "wovra-daylight".into(),
            name: "Wovra Daylight (Light)".into(),
            mode: "light".into(),
            density: "comfortable".into(),
            reduce_motion: false,
            fonts: Self::default_dark().fonts,
            tokens: ThemeSemanticTokens {
                bg_base: "#F5F7FB".into(),
                bg_panel: "#FFFFFF".into(),
                bg_elevated: "#EEF2F8".into(),
                fg_primary: "#111827".into(),
                fg_muted: "#4B5563".into(),
                border: "#D4DCE8".into(),
                accent: "#2563EB".into(),
                editor_bg: "#FAFBFD".into(),
                terminal_bg: "#111827".into(),
                terminal_fg: "#F3F4F6".into(),
            },
        }
    }

    pub fn default_high_contrast() -> Self {
        Self {
            schema_version: 1,
            id: "wovra-high-contrast".into(),
            name: "Wovra High Contrast".into(),
            mode: "high-contrast".into(),
            density: "comfortable".into(),
            reduce_motion: true,
            fonts: Self::default_dark().fonts,
            tokens: ThemeSemanticTokens {
                bg_base: "#000000".into(),
                bg_panel: "#0A0A0A".into(),
                bg_elevated: "#161616".into(),
                fg_primary: "#FFFFFF".into(),
                fg_muted: "#D4D4D8".into(),
                border: "#71717A".into(),
                accent: "#60A5FA".into(),
                editor_bg: "#000000".into(),
                terminal_bg: "#000000".into(),
                terminal_fg: "#FFFFFF".into(),
            },
        }
    }

    pub fn builtins() -> Vec<Self> {
        vec![Self::default_dark(), Self::default_light(), Self::default_high_contrast()]
    }

    /// Parses and validates `theme.json`; falls back to default dark if WCAG contrast < 4.5:1.
    pub fn load_with_fallback(json_str: &str) -> ThemeLoadResult {
        let parsed: std::result::Result<ThemeConfig, _> = serde_json::from_str(json_str);
        match parsed {
            Ok(theme) => {
                let ratio = contrast_ratio(&theme.tokens.bg_panel, &theme.tokens.fg_primary)
                    .unwrap_or(0.0);
                let min_ratio = if theme.mode == "high-contrast" { 7.0 } else { 4.5 };
                if ratio < min_ratio {
                    let fb = Self::default_dark();
                    let fb_ratio = contrast_ratio(&fb.tokens.bg_panel, &fb.tokens.fg_primary)
                        .unwrap_or(15.0);
                    ThemeLoadResult {
                        theme: fb,
                        fell_back: true,
                        warning: Some(format!(
                            "theme contrast ratio {ratio:.2}:1 below required {min_ratio:.1}:1; reverted to safe default"
                        )),
                        contrast_ratio: fb_ratio,
                    }
                } else {
                    ThemeLoadResult { theme, fell_back: false, warning: None, contrast_ratio: ratio }
                }
            }
            Err(e) => {
                let fb = Self::default_dark();
                let fb_ratio =
                    contrast_ratio(&fb.tokens.bg_panel, &fb.tokens.fg_primary).unwrap_or(15.0);
                ThemeLoadResult {
                    theme: fb,
                    fell_back: true,
                    warning: Some(format!("invalid theme.json ({e}); reverted to safe default")),
                    contrast_ratio: fb_ratio,
                }
            }
        }
    }
}

pub fn contrast_ratio(hex_a: &str, hex_b: &str) -> Option<f64> {
    let la = relative_luminance(hex_a)?;
    let lb = relative_luminance(hex_b)?;
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    Some((hi + 0.05) / (lo + 0.05))
}

fn relative_luminance(hex: &str) -> Option<f64> {
    let s = hex.trim().strip_prefix('#')?;
    if s.len() != 6 {
        return None;
    }
    let ch = |i: usize| -> Option<f64> {
        let v = u8::from_str_radix(&s[i..i + 2], 16).ok()? as f64 / 255.0;
        Some(if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) })
    };
    Some(0.2126 * ch(0)? + 0.7152 * ch(2)? + 0.0722 * ch(4)?)
}

// ----------------------------------------------------------------- layout.json

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LayoutNode {
    Split {
        id: String,
        direction: String, // "horizontal" | "vertical"
        ratios: Vec<f64>,
        children: Vec<LayoutNode>,
    },
    Tabs {
        id: String,
        active_tab: String,
        tabs: Vec<PanelRef>,
    },
    Panel {
        id: String,
        panel_type: String, // "buddies" | "session" | "diff" | "memory" | "workers" | "plugin" | "terminal"
        plugin_id: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PanelRef {
    pub id: String,
    pub title: String,
    pub panel_type: String,
    pub plugin_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutConfig {
    pub schema_version: u32,
    pub preset_id: String,
    pub name: String,
    pub left_width_px: u32,
    pub right_width_px: u32,
    pub terminal_height_px: u32,
    pub show_left: bool,
    pub show_right: bool,
    pub show_terminal: bool,
    pub active_center_tab: String, // "session" | "diff" | "memory"
    pub active_right_tab: String,  // "workers" | "plugin"
    pub root: LayoutNode,
}

impl LayoutConfig {
    pub fn preset(id: &str) -> Self {
        match id {
            "multi-worker" => Self::multi_worker(),
            "code-review" => Self::code_review(),
            _ => Self::buddy_chat(),
        }
    }

    pub fn buddy_chat() -> Self {
        Self {
            schema_version: 1,
            preset_id: "buddy-chat".into(),
            name: "伙伴对话".into(),
            left_width_px: 250,
            right_width_px: 340,
            terminal_height_px: 210,
            show_left: true,
            show_right: true,
            show_terminal: true,
            active_center_tab: "session".into(),
            active_right_tab: "workers".into(),
            root: LayoutNode::Split {
                id: "root".into(),
                direction: "vertical".into(),
                ratios: vec![0.74, 0.26],
                children: vec![
                    LayoutNode::Split {
                        id: "main-row".into(),
                        direction: "horizontal".into(),
                        ratios: vec![0.20, 0.52, 0.28],
                        children: vec![
                            LayoutNode::Panel {
                                id: "left-buddies".into(),
                                panel_type: "buddies".into(),
                                plugin_id: None,
                            },
                            LayoutNode::Tabs {
                                id: "center-tabs".into(),
                                active_tab: "session".into(),
                                tabs: vec![
                                    PanelRef { id: "tab-session".into(), title: "会话".into(), panel_type: "session".into(), plugin_id: None },
                                    PanelRef { id: "tab-diff".into(), title: "长 Diff".into(), panel_type: "diff".into(), plugin_id: None },
                                    PanelRef { id: "tab-memory".into(), title: "记忆与提案".into(), panel_type: "memory".into(), plugin_id: None },
                                ],
                            },
                            LayoutNode::Tabs {
                                id: "right-tabs".into(),
                                active_tab: "workers".into(),
                                tabs: vec![
                                    PanelRef { id: "tab-workers".into(), title: "Worker 任务图".into(), panel_type: "workers".into(), plugin_id: None },
                                    PanelRef { id: "tab-plugin".into(), title: "扩展面板".into(), panel_type: "plugin".into(), plugin_id: Some("wovra.worker-metrics".into()) },
                                ],
                            },
                        ],
                    },
                    LayoutNode::Panel {
                        id: "bottom-term".into(),
                        panel_type: "terminal".into(),
                        plugin_id: None,
                    },
                ],
            },
        }
    }

    pub fn multi_worker() -> Self {
        let mut l = Self::buddy_chat();
        l.preset_id = "multi-worker".into();
        l.name = "多 Worker 总览".into();
        l.left_width_px = 210;
        l.right_width_px = 460;
        l.terminal_height_px = 230;
        l.active_center_tab = "session".into();
        l.active_right_tab = "workers".into();
        l
    }

    pub fn code_review() -> Self {
        let mut l = Self::buddy_chat();
        l.preset_id = "code-review".into();
        l.name = "代码评审".into();
        l.left_width_px = 200;
        l.right_width_px = 340;
        l.terminal_height_px = 180;
        l.active_center_tab = "diff".into();
        l.active_right_tab = "plugin".into();
        l
    }

    pub fn presets() -> Vec<Self> {
        vec![Self::buddy_chat(), Self::multi_worker(), Self::code_review()]
    }

    pub fn load_or_safe_mode(json_str: &str) -> (Self, bool) {
        match serde_json::from_str::<LayoutConfig>(json_str) {
            Ok(cfg) if cfg.schema_version == 1 => (cfg, false),
            _ => (Self::buddy_chat(), true),
        }
    }
}

// ----------------------------------------------------------------- plugin.json

pub const ALLOWED_PLUGIN_PERMISSIONS: &[&str] =
    &["subscribe", "openPanel", "createDraft", "privateStorage"];
pub const ALLOWED_PANEL_KINDS: &[&str] = &["task-list", "form", "chart", "diff-card"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginPanelSpec {
    pub id: String,
    pub title: String,
    /// Declarative only: "task-list" | "form" | "chart" | "diff-card"
    pub kind: String,
    pub data_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCommandSpec {
    pub id: String,
    pub title: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub api_range: String,
    pub source_digest: String,
    pub permissions: Vec<String>,
    pub panels: Vec<PluginPanelSpec>,
    pub commands: Vec<PluginCommandSpec>,
}

impl PluginManifest {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() || self.version.trim().is_empty() {
            return Err(M1Error::InvalidPlugin("plugin id and version are required".into()));
        }
        let allowed: BTreeSet<&str> = ALLOWED_PLUGIN_PERMISSIONS.iter().copied().collect();
        for perm in &self.permissions {
            if !allowed.contains(perm.as_str()) {
                return Err(M1Error::InvalidPlugin(format!(
                    "unknown or forbidden plugin permission: {perm}"
                )));
            }
        }
        let kinds: BTreeSet<&str> = ALLOWED_PANEL_KINDS.iter().copied().collect();
        for panel in &self.panels {
            if !kinds.contains(panel.kind.as_str()) {
                return Err(M1Error::InvalidPlugin(format!(
                    "unsupported declarative panel kind: {}",
                    panel.kind
                )));
            }
        }
        Ok(())
    }

    /// Rejects silent permission expansion across upgrades (ADR §4.2).
    pub fn check_upgrade_from(&self, old: &PluginManifest) -> Result<()> {
        self.validate()?;
        let old_set: BTreeSet<&str> = old.permissions.iter().map(String::as_str).collect();
        let added: Vec<&str> = self
            .permissions
            .iter()
            .map(String::as_str)
            .filter(|p| !old_set.contains(p))
            .collect();
        if !added.is_empty() {
            return Err(M1Error::InvalidPlugin(format!(
                "permission expansion {:?} requires explicit user approval; keeping previous version {}",
                added, old.version
            )));
        }
        Ok(())
    }

    pub fn builtin_worker_metrics() -> Self {
        Self {
            id: "wovra.worker-metrics".into(),
            version: "1.0.0".into(),
            name: "Worker 任务与预算面板".into(),
            description: "声明式扩展样例：展示隔离 Worker 进度、预算使用柱图与候选 Diff 卡片（无可执行脚本）".into(),
            api_range: "^1.0".into(),
            source_digest: "builtin-declarative-v1".into(),
            permissions: vec!["subscribe".into(), "openPanel".into()],
            panels: vec![
                PluginPanelSpec {
                    id: "worker-progress".into(),
                    title: "Worker 节点清单".into(),
                    kind: "task-list".into(),
                    data_source: "m1.active_graph.nodes".into(),
                },
                PluginPanelSpec {
                    id: "budget-chart".into(),
                    title: "预算预留分布".into(),
                    kind: "chart".into(),
                    data_source: "m1.active_graph.budget".into(),
                },
                PluginPanelSpec {
                    id: "candidate-diff-card".into(),
                    title: "集成候选 Diff 摘要".into(),
                    kind: "diff-card".into(),
                    data_source: "m1.active_graph.diffs".into(),
                },
            ],
            commands: vec![PluginCommandSpec {
                id: "open-worker-metrics".into(),
                title: "打开 Worker 指标扩展面板".into(),
                action: "openPanel:wovra.worker-metrics".into(),
            }],
        }
    }
}
