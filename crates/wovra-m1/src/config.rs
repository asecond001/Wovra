//! Desktop customization contracts: `theme.json`, `layout.json`, `plugin.json` (ADR §4.2).
//!
//! - `theme.json`: base -> semantic -> panel/editor/terminal tokens + WCAG contrast guard.
//! - `layout.json`: versioned Split / Tabs / Panel tree with 3 presets + safe-mode fallback.
//! - `plugin.json`: declarative extension manifest with strict permission allowlist.

use crate::{
    error::{ErrorCode, Result, fail},
    util::{clip, sha256_hex},
};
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
    /// Host state colours. Omitted ones are filled from the built-in theme of the same mode,
    /// and all are contrast-checked, so approval and failure states stay readable.
    #[serde(default)]
    pub approve_bg: Option<String>,
    #[serde(default)]
    pub approve_fg: Option<String>,
    #[serde(default)]
    pub success: Option<String>,
    #[serde(default)]
    pub warning: Option<String>,
    #[serde(default)]
    pub danger: Option<String>,
}

fn state_colors(mode: &str) -> [Option<String>; 5] {
    let c = match mode {
        "light" => ["#1D4ED8", "#FFFFFF", "#166534", "#92400E", "#B91C1C"],
        "high-contrast" => ["#1E3A8A", "#FFFFFF", "#4ADE80", "#FCD34D", "#FCA5A5"],
        _ => ["#1D4ED8", "#FFFFFF", "#4ADE80", "#FBBF24", "#F87171"],
    };
    c.map(|v| Some(v.to_owned()))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeConfig {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub mode: String,    // "dark" | "light" | "high-contrast"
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
        let [approve_bg, approve_fg, success, warning, danger] = state_colors("dark");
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
                approve_bg,
                approve_fg,
                success,
                warning,
                danger,
            },
        }
    }

    pub fn default_light() -> Self {
        let [approve_bg, approve_fg, success, warning, danger] = state_colors("light");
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
                approve_bg,
                approve_fg,
                success,
                warning,
                danger,
            },
        }
    }

    pub fn default_high_contrast() -> Self {
        let [approve_bg, approve_fg, success, warning, danger] = state_colors("high-contrast");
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
                approve_bg,
                approve_fg,
                success,
                warning,
                danger,
            },
        }
    }

    pub fn builtins() -> Vec<Self> {
        vec![Self::default_dark(), Self::default_light(), Self::default_high_contrast()]
    }

    /// Parses and validates `theme.json`; any problem yields the safe default plus a warning.
    pub fn load_with_fallback(json_str: &str) -> ThemeLoadResult {
        let parsed =
            serde_json::from_str::<ThemeConfig>(json_str).map_err(Into::into).and_then(|mut theme| {
                theme.fill_state_colors();
                theme.validate().map(|ratio| (theme, ratio))
            });
        match parsed {
            Ok((theme, ratio)) => {
                ThemeLoadResult { theme, fell_back: false, warning: None, contrast_ratio: ratio }
            }
            Err(e) => {
                let theme = Self::default_dark();
                let contrast_ratio = theme.validate().unwrap_or(0.0);
                ThemeLoadResult {
                    theme,
                    fell_back: true,
                    warning: Some(format!("{e}; reverted to the safe default theme")),
                    contrast_ratio,
                }
            }
        }
    }

    fn fill_state_colors(&mut self) {
        let [approve_bg, approve_fg, success, warning, danger] = state_colors(&self.mode);
        let t = &mut self.tokens;
        for (slot, default) in [
            (&mut t.approve_bg, approve_bg),
            (&mut t.approve_fg, approve_fg),
            (&mut t.success, success),
            (&mut t.warning, warning),
            (&mut t.danger, danger),
        ] {
            if slot.is_none() {
                *slot = default;
            }
        }
    }

    /// Checks every token and returns the primary text contrast ratio.
    pub fn validate(&self) -> Result<f64> {
        let bad = |why: String| fail(ErrorCode::InvalidTheme, why);
        if self.schema_version != 1 {
            return bad(format!("unsupported theme schema {}", self.schema_version));
        }
        if !matches!(self.mode.as_str(), "dark" | "light" | "high-contrast") {
            return bad("theme mode must be dark, light or high-contrast".into());
        }
        if !matches!(self.density.as_str(), "compact" | "comfortable") {
            return bad("theme density must be compact or comfortable".into());
        }
        if self.id.is_empty() || self.id.len() > 64 || self.name.is_empty() || self.name.len() > 128 {
            return bad("theme id or name has an invalid length".into());
        }
        let f = &self.fonts;
        for font in [&f.ui, &f.body, &f.code, &f.terminal] {
            // Font stacks are placed in CSS, so nothing may end the declaration.
            let safe = |c: char| c.is_alphanumeric() || matches!(c, ' ' | ',' | '\'' | '"' | '-' | '_' | '.');
            if font.trim().is_empty() || font.len() > 256 || !font.chars().all(safe) {
                return bad(format!("invalid font stack {:?}", clip(font, 60)));
            }
        }

        let t = &self.tokens;
        let opt = |v: &Option<String>| v.clone().unwrap_or_default();
        let (approve_bg, approve_fg) = (opt(&t.approve_bg), opt(&t.approve_fg));
        let (success, warning, danger) = (opt(&t.success), opt(&t.warning), opt(&t.danger));
        for (name, value) in [
            ("bg_base", &t.bg_base),
            ("bg_panel", &t.bg_panel),
            ("bg_elevated", &t.bg_elevated),
            ("fg_primary", &t.fg_primary),
            ("fg_muted", &t.fg_muted),
            ("border", &t.border),
            ("accent", &t.accent),
            ("editor_bg", &t.editor_bg),
            ("terminal_bg", &t.terminal_bg),
            ("terminal_fg", &t.terminal_fg),
            ("approve_bg", &approve_bg),
            ("approve_fg", &approve_fg),
            ("success", &success),
            ("warning", &warning),
            ("danger", &danger),
        ] {
            if relative_luminance(value).is_none() {
                return bad(format!("token {name} is not a #RRGGBB colour: {:?}", clip(value, 40)));
            }
        }
        let text = if self.mode == "high-contrast" { 7.0 } else { 4.5 };
        let mut pairs = vec![
            ("terminal_fg/terminal_bg", &t.terminal_fg, &t.terminal_bg, text),
            ("fg_primary/editor_bg", &t.fg_primary, &t.editor_bg, text),
            ("approve_fg/approve_bg", &approve_fg, &approve_bg, text),
            ("accent/bg_panel", &t.accent, &t.bg_panel, 3.0),
        ];
        for bg in [&t.bg_base, &t.bg_panel, &t.bg_elevated] {
            pairs.push(("fg_primary/background", &t.fg_primary, bg, text));
            pairs.push(("fg_muted/background", &t.fg_muted, bg, 4.5));
            pairs.push(("success/background", &success, bg, 4.5));
            pairs.push(("warning/background", &warning, bg, 4.5));
            pairs.push(("danger/background", &danger, bg, 4.5));
        }
        for (name, fg, bg, min) in pairs {
            let ratio = contrast_ratio(fg, bg).unwrap_or(0.0);
            if ratio < min {
                return bad(format!("contrast {name} is {ratio:.2}:1, below {min:.1}:1"));
            }
        }
        Ok(contrast_ratio(&t.fg_primary, &t.bg_panel).unwrap_or(0.0))
    }
}

pub fn contrast_ratio(hex_a: &str, hex_b: &str) -> Option<f64> {
    let la = relative_luminance(hex_a)?;
    let lb = relative_luminance(hex_b)?;
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    Some((hi + 0.05) / (lo + 0.05))
}

fn relative_luminance(hex: &str) -> Option<f64> {
    let digits = hex.strip_prefix('#')?.as_bytes();
    if digits.len() != 6 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let ch = |i: usize| -> f64 {
        let nibble = |b: u8| f64::from((b as char).to_digit(16).unwrap_or(0));
        let v = (nibble(digits[i]) * 16.0 + nibble(digits[i + 1])) / 255.0;
        if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    Some(0.2126 * ch(0) + 0.7152 * ch(2) + 0.0722 * ch(4))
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
                                    PanelRef {
                                        id: "tab-session".into(),
                                        title: "会话".into(),
                                        panel_type: "session".into(),
                                        plugin_id: None,
                                    },
                                    PanelRef {
                                        id: "tab-diff".into(),
                                        title: "长 Diff".into(),
                                        panel_type: "diff".into(),
                                        plugin_id: None,
                                    },
                                    PanelRef {
                                        id: "tab-memory".into(),
                                        title: "记忆与提案".into(),
                                        panel_type: "memory".into(),
                                        plugin_id: None,
                                    },
                                ],
                            },
                            LayoutNode::Tabs {
                                id: "right-tabs".into(),
                                active_tab: "workers".into(),
                                tabs: vec![
                                    PanelRef {
                                        id: "tab-workers".into(),
                                        title: "Worker 任务图".into(),
                                        panel_type: "workers".into(),
                                        plugin_id: None,
                                    },
                                    PanelRef {
                                        id: "tab-plugin".into(),
                                        title: "扩展面板".into(),
                                        panel_type: "plugin".into(),
                                        plugin_id: Some("wovra.worker-metrics".into()),
                                    },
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
            Ok(cfg) if cfg.validate().is_ok() => (cfg, false),
            _ => (Self::buddy_chat(), true),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |why: String| fail(ErrorCode::InvalidLayout, why);
        if self.schema_version != 1 {
            return bad(format!("unsupported layout schema {}", self.schema_version));
        }
        if self.preset_id.is_empty()
            || self.preset_id.len() > 64
            || self.name.is_empty()
            || self.name.len() > 128
        {
            return bad("layout preset or name has an invalid length".into());
        }
        for (name, value, range) in [
            ("left_width_px", self.left_width_px, 120..=800),
            ("right_width_px", self.right_width_px, 160..=1200),
            ("terminal_height_px", self.terminal_height_px, 80..=1000),
        ] {
            if !range.contains(&value) {
                return bad(format!("{name} {value} is outside {}..={}", range.start(), range.end()));
            }
        }
        if !matches!(self.active_center_tab.as_str(), "session" | "diff" | "memory") {
            return bad("active_center_tab is unknown".into());
        }
        if !matches!(self.active_right_tab.as_str(), "workers" | "plugin") {
            return bad("active_right_tab is unknown".into());
        }
        let mut ids = BTreeSet::new();
        self.root.validate(0, &mut ids)
    }
}

const PANEL_TYPES: &[&str] = &["buddies", "session", "diff", "memory", "workers", "plugin", "terminal"];
const MAX_LAYOUT_DEPTH: usize = 6;
const MAX_LAYOUT_NODES: usize = 48;

fn check_panel(panel_type: &str, plugin_id: Option<&str>) -> Result<()> {
    if !PANEL_TYPES.contains(&panel_type) {
        return fail(ErrorCode::InvalidLayout, format!("unknown panel type {:?}", clip(panel_type, 40)));
    }
    let known_plugin = plugin_id.is_some_and(|id| PluginManifest::builtin(id).is_some());
    if (panel_type == "plugin") != known_plugin || (plugin_id.is_some() && !known_plugin) {
        return fail(
            ErrorCode::InvalidLayout,
            "a plugin panel needs a built-in plugin id, other panels none",
        );
    }
    Ok(())
}

impl LayoutNode {
    fn validate(&self, depth: usize, ids: &mut BTreeSet<String>) -> Result<()> {
        let bad = |why: &str| fail(ErrorCode::InvalidLayout, why);
        let mut claim = |id: &str| -> Result<()> {
            if id.is_empty() || id.len() > 64 || !ids.insert(id.to_owned()) {
                return bad("layout node ids must be unique and 1..=64 bytes");
            }
            if ids.len() > MAX_LAYOUT_NODES { bad("layout has too many nodes") } else { Ok(()) }
        };
        if depth > MAX_LAYOUT_DEPTH {
            return bad("layout is nested too deeply");
        }
        match self {
            Self::Split { id, direction, ratios, children } => {
                claim(id)?;
                if !matches!(direction.as_str(), "horizontal" | "vertical") {
                    return bad("split direction must be horizontal or vertical");
                }
                if children.is_empty() || ratios.len() != children.len() {
                    return bad("split needs one ratio per child");
                }
                if !ratios.iter().all(|r| r.is_finite() && (0.05..=1.0).contains(r))
                    || (ratios.iter().sum::<f64>() - 1.0).abs() > 0.02
                {
                    return bad("split ratios must be at least 0.05 and add up to 1");
                }
                children.iter().try_for_each(|c| c.validate(depth + 1, ids))
            }
            Self::Tabs { id, active_tab, tabs } => {
                claim(id)?;
                for tab in tabs {
                    claim(&tab.id)?;
                    if tab.title.is_empty() || tab.title.len() > 128 {
                        return bad("tab titles must be 1..=128 bytes");
                    }
                    check_panel(&tab.panel_type, tab.plugin_id.as_deref())?;
                }
                if !tabs.iter().any(|t| t.id == *active_tab || t.panel_type == *active_tab) {
                    return bad("active_tab does not name one of the tabs");
                }
                Ok(())
            }
            Self::Panel { id, panel_type, plugin_id } => {
                claim(id)?;
                check_panel(panel_type, plugin_id.as_deref())
            }
        }
    }
}

// ----------------------------------------------------------------- plugin.json

pub const ALLOWED_PLUGIN_PERMISSIONS: &[&str] = &["subscribe", "openPanel", "createDraft", "privateStorage"];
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

/// Declarative plugin API implemented by this host.
pub const PLUGIN_API: (u32, u32) = (1, 0);

impl PluginManifest {
    /// The signed-off set shipped with this build. Nothing else can be active in M1.
    pub fn builtins() -> Vec<Self> {
        vec![Self::builtin_worker_metrics()]
    }

    pub fn builtin(id: &str) -> Option<Self> {
        Self::builtins().into_iter().find(|p| p.id == id)
    }

    /// Digest over everything except the digest field itself.
    pub fn computed_digest(&self) -> String {
        let mut bare = self.clone();
        bare.source_digest.clear();
        let body = serde_json::to_vec(&bare).unwrap_or_default();
        format!("sha256:{}", sha256_hex(&body))
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |why: String| fail(ErrorCode::PluginInvalid, why);
        if self.id.trim().is_empty() || self.version.trim().is_empty() {
            return bad("plugin id and version are required".into());
        }
        if let Some(perm) =
            self.permissions.iter().find(|p| !ALLOWED_PLUGIN_PERMISSIONS.contains(&p.as_str()))
        {
            return fail(
                ErrorCode::PluginPermissionDenied,
                format!("unknown or forbidden plugin permission {:?}", clip(perm, 60)),
            );
        }
        if let Some(panel) = self.panels.iter().find(|p| !ALLOWED_PANEL_KINDS.contains(&p.kind.as_str())) {
            return bad(format!("unsupported declarative panel kind {:?}", clip(&panel.kind, 60)));
        }
        if !self.panels.is_empty() && !self.permissions.iter().any(|p| p == "openPanel") {
            return fail(ErrorCode::PluginPermissionDenied, "panels need the openPanel permission");
        }
        if !api_compatible(&self.api_range) {
            return bad(format!(
                "plugin API {:?} does not match host API {}.{}",
                clip(&self.api_range, 40),
                PLUGIN_API.0,
                PLUGIN_API.1
            ));
        }
        if self.source_digest != self.computed_digest() {
            return bad("plugin digest does not match its contents".into());
        }
        Ok(())
    }

    /// Rejects silent permission expansion across upgrades (ADR §4.2).
    pub fn check_upgrade_from(&self, old: &PluginManifest) -> Result<()> {
        self.validate()?;
        let added: Vec<_> = self.permissions.iter().filter(|p| !old.permissions.contains(p)).collect();
        if !added.is_empty() {
            return fail(
                ErrorCode::PluginPermissionDenied,
                format!(
                    "permission expansion {added:?} needs explicit user approval; keeping {}",
                    old.version
                ),
            );
        }
        Ok(())
    }

    /// M1 accepts a manifest only if it is one of the built-ins, unchanged.
    pub fn check_install(&self) -> Result<()> {
        if let Some(builtin) = Self::builtin(&self.id) {
            if *self == builtin {
                return Ok(());
            }
            self.validate()?;
            return fail(
                ErrorCode::PluginBuiltinImmutable,
                format!("built-in plugin {} cannot be replaced", self.id),
            );
        }
        self.validate()?;
        fail(ErrorCode::PluginExternalDisabled, "external plugins are disabled in M1")
    }

    pub fn builtin_worker_metrics() -> Self {
        let mut plugin = Self {
            id: "wovra.worker-metrics".into(),
            version: "1.0.0".into(),
            name: "Worker 任务与预算面板".into(),
            description: "声明式扩展样例：展示隔离 Worker 进度、预算使用柱图与候选 Diff 卡片（无可执行脚本）"
                .into(),
            api_range: "^1.0".into(),
            source_digest: String::new(),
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
        };
        plugin.source_digest = plugin.computed_digest();
        plugin
    }
}

/// Supports the caret and exact forms used by `plugin.json`: `^1`, `^1.0`, `1.0`.
fn api_compatible(range: &str) -> bool {
    let (caret, version) = match range.strip_prefix('^') {
        Some(v) => (true, v),
        None => (false, range),
    };
    let parts: Option<Vec<u32>> = version.split('.').map(|p| p.parse().ok()).collect();
    match parts.as_deref() {
        Some([major]) => *major == PLUGIN_API.0,
        Some([major, minor] | [major, minor, _]) => {
            *major == PLUGIN_API.0 && if caret { *minor <= PLUGIN_API.1 } else { *minor == PLUGIN_API.1 }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn theme_with(token: &str, value: &str) -> ThemeLoadResult {
        let mut v = serde_json::to_value(ThemeConfig::default_dark()).unwrap();
        v["tokens"][token] = json!(value);
        ThemeConfig::load_with_fallback(&v.to_string())
    }

    #[test]
    fn builtin_themes_and_layouts_are_valid() {
        for t in ThemeConfig::builtins() {
            t.validate().unwrap_or_else(|e| panic!("{}: {e}", t.id));
        }
        for l in LayoutConfig::presets() {
            l.validate().unwrap();
        }
        for p in PluginManifest::builtins() {
            p.validate().unwrap();
            p.check_install().unwrap();
        }
    }

    #[test]
    fn malformed_colours_fall_back_without_panicking() {
        // "中文" is six bytes, which used to slice through a character boundary.
        for bad in
            ["#中文", "#中文字", "#ééé", "#12345", "#1234567", "123456", "#+1+1+1", "#GGGGGG", " #111111", ""]
        {
            let r = theme_with("bg_panel", bad);
            assert!(r.fell_back, "{bad:?}");
            assert!(r.warning.unwrap().contains("ERR_THEME_INVALID"));
            assert_eq!(r.theme, ThemeConfig::default_dark());
        }
    }

    #[test]
    fn every_text_and_state_colour_is_contrast_checked() {
        for token in ["fg_primary", "fg_muted", "terminal_fg", "success", "warning", "danger", "accent"] {
            assert!(theme_with(token, "#151B26").fell_back, "{token}");
        }
        assert!(theme_with("approve_bg", "#FFFFFF").fell_back);
        assert!(theme_with("editor_bg", "#ECF2FA").fell_back);

        // Themes written before the state colours existed still load and get safe ones.
        let mut v = serde_json::to_value(ThemeConfig::default_light()).unwrap();
        v["tokens"].as_object_mut().unwrap().retain(|k, _| {
            !["approve_bg", "approve_fg", "success", "warning", "danger"].contains(&k.as_str())
        });
        let r = ThemeConfig::load_with_fallback(&v.to_string());
        assert!(!r.fell_back, "{:?}", r.warning);
        assert_eq!(r.theme, ThemeConfig::default_light());

        v["fonts"]["ui"] = json!("x; } body { display: none");
        assert!(ThemeConfig::load_with_fallback(&v.to_string()).fell_back);
        v["fonts"]["ui"] = json!("'苹方', sans-serif");
        assert!(!ThemeConfig::load_with_fallback(&v.to_string()).fell_back);
    }

    #[test]
    fn broken_layout_trees_enter_safe_mode() {
        let good = serde_json::to_value(LayoutConfig::buddy_chat()).unwrap();
        let cases: [(&str, Value); 9] = [
            ("/schema_version", json!(2)),
            ("/left_width_px", json!(5)),
            ("/active_center_tab", json!("不存在")),
            ("/root/ratios", json!([0.5])),
            ("/root/ratios", json!([0.99, 0.01])),
            ("/root/direction", json!("diagonal")),
            ("/root/children/1/panel_type", json!("shell")),
            ("/root/children/1/id", json!("root")),
            ("/root/children/0/children/1/active_tab", json!("nope")),
        ];
        for (pointer, value) in cases {
            let mut broken = good.clone();
            *broken.pointer_mut(pointer).unwrap() = value;
            let (layout, safe_mode) = LayoutConfig::load_or_safe_mode(&broken.to_string());
            assert!(safe_mode, "{pointer}");
            assert_eq!(layout, LayoutConfig::buddy_chat());
        }
        assert!(!LayoutConfig::load_or_safe_mode(&good.to_string()).1);
    }

    #[test]
    fn only_unchanged_builtin_plugins_are_accepted() {
        let resign = |mut p: PluginManifest| {
            p.source_digest = p.computed_digest();
            p
        };
        let code = |p: PluginManifest| p.check_install().unwrap_err().code();
        let builtin = PluginManifest::builtin_worker_metrics();

        let mut p = builtin.clone();
        p.permissions.push("execShell".into());
        assert_eq!(code(resign(p)), ErrorCode::PluginPermissionDenied);
        let mut p = builtin.clone();
        p.name = "Impostor".into();
        assert_eq!(code(p.clone()), ErrorCode::PluginInvalid, "stale digest");
        assert_eq!(code(resign(p)), ErrorCode::PluginBuiltinImmutable);
        let mut p = builtin.clone();
        p.id = "example.external".into();
        assert_eq!(code(resign(p)), ErrorCode::PluginExternalDisabled);
        for range in ["^2.0", "^1.5", ">=1", "", "*"] {
            let mut p = builtin.clone();
            p.api_range = range.into();
            assert_eq!(code(resign(p)), ErrorCode::PluginInvalid, "{range}");
        }
        let mut p = builtin.clone();
        p.permissions.push("privateStorage".into());
        assert_eq!(
            resign(p).check_upgrade_from(&builtin).unwrap_err().code(),
            ErrorCode::PluginPermissionDenied
        );
    }
}
