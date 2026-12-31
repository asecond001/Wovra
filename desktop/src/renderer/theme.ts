import type { CSSProperties } from "react";
import type { ThemeConfig } from "../shared/types";
import { motionVars, resolveReduceMotion } from "./motion";

export type AppearanceMode = "light" | "dark" | "system";

export const APPEARANCE_STORAGE_KEY = "wovra.appearance";

const HEX = /^#[0-9a-fA-F]{6}$/;
const FONT = /^[\p{L}\p{N}\s,'"._-]{1,300}$/u;

const DEFAULT_FONTS = {
  ui: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Segoe UI", sans-serif',
  body: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Segoe UI", sans-serif',
  code: '"SF Mono", Menlo, Consolas, monospace',
  terminal: '"SF Mono", Menlo, Consolas, monospace',
};

/** Built-in neutral light theme (Claude Code / Lody inspired off-white & crisp white). */
export const BUILTIN_LIGHT: ThemeConfig = {
  schema_version: 1,
  id: "wovra-neutral-light",
  name: "浅色",
  mode: "light",
  density: "comfortable",
  reduce_motion: false,
  fonts: DEFAULT_FONTS,
  tokens: {
    bg_base: "#f5f5f4",
    bg_panel: "#ffffff",
    bg_elevated: "#ffffff",
    fg_primary: "#1a1a1a",
    fg_muted: "#666666",
    border: "#e5e5e4",
    accent: "#1f1f1f",
    editor_bg: "#fafafa",
    terminal_bg: "#181818",
    terminal_fg: "#ededec",
  },
};

/** Built-in neutral dark theme (matching charcoal hierarchy with zero cold-blue cast). */
export const BUILTIN_DARK: ThemeConfig = {
  schema_version: 1,
  id: "wovra-neutral-dark",
  name: "深色",
  mode: "dark",
  density: "comfortable",
  reduce_motion: false,
  fonts: DEFAULT_FONTS,
  tokens: {
    bg_base: "#171717",
    bg_panel: "#1f1f1f",
    bg_elevated: "#292929",
    fg_primary: "#ececec",
    fg_muted: "#9b9b9b",
    border: "#333333",
    accent: "#e5e5e5",
    editor_bg: "#161616",
    terminal_bg: "#121212",
    terminal_fg: "#ececec",
  },
};

const LEGACY_DARK_TOKENS: Record<keyof ThemeConfig["tokens"], string> = {
  bg_base: "#0e121a",
  bg_panel: "#151b26",
  bg_elevated: "#1c2434",
  fg_primary: "#ecf2fa",
  fg_muted: "#9ba9bf",
  border: "#283347",
  accent: "#4f7cff",
  editor_bg: "#0b0f16",
  terminal_bg: "#090c12",
  terminal_fg: "#e2ecf8",
};

const LEGACY_LIGHT_TOKENS: Record<keyof ThemeConfig["tokens"], string> = {
  bg_base: "#f5f7fb",
  bg_panel: "#ffffff",
  bg_elevated: "#eef2f8",
  fg_primary: "#111827",
  fg_muted: "#4b5563",
  border: "#d4dce8",
  accent: "#2563eb",
  editor_bg: "#fafbfd",
  terminal_bg: "#111827",
  terminal_fg: "#f3f4f6",
};

function tokensMatch(
  tokens: ThemeConfig["tokens"] | undefined,
  expected: Record<keyof ThemeConfig["tokens"], string>
): boolean {
  if (!tokens) return false;
  return (Object.keys(expected) as (keyof ThemeConfig["tokens"])[]).every(
    (k) => typeof tokens[k] === "string" && tokens[k].toLowerCase() === expected[k]
  );
}

/**
 * Identifies untouched legacy daemon preset themes so the UI upgrades them to the new neutral
 * light/dark palette while still honoring custom user themes, high-contrast themes, and modified tokens.
 */
export function isLegacyBuiltinTheme(theme: ThemeConfig | null | undefined): "dark" | "light" | null {
  if (!theme) return null;
  if (theme.id === "wovra-midnight" && tokensMatch(theme.tokens, LEGACY_DARK_TOKENS)) return "dark";
  if (theme.id === "wovra-daylight" && tokensMatch(theme.tokens, LEGACY_LIGHT_TOKENS)) return "light";
  return null;
}

export function readStoredAppearance(): AppearanceMode {
  if (typeof window === "undefined") return "system";
  try {
    const raw = window.localStorage.getItem(APPEARANCE_STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") return raw;
  } catch {
    // Ignore storage read errors.
  }
  return "system";
}

export function writeStoredAppearance(mode: AppearanceMode): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(APPEARANCE_STORAGE_KEY, mode);
  } catch {
    // Ignore storage write errors.
  }
}

export function resolveTheme({
  appearance,
  osPrefersDark,
  daemonTheme,
  respectLegacyDark = false,
  reduceMotionOverride = null,
}: {
  appearance: AppearanceMode;
  osPrefersDark: boolean;
  daemonTheme: ThemeConfig | null;
  respectLegacyDark?: boolean;
  reduceMotionOverride?: boolean | null;
}): ThemeConfig {
  const legacyKind = isLegacyBuiltinTheme(daemonTheme);
  let base: ThemeConfig;

  if (daemonTheme && legacyKind === null && daemonTheme.id !== BUILTIN_LIGHT.id && daemonTheme.id !== BUILTIN_DARK.id) {
    // Custom theme, high-contrast theme, or token-modified theme: respect verbatim.
    base = daemonTheme;
  } else if (appearance === "light") {
    base = BUILTIN_LIGHT;
  } else if (appearance === "dark") {
    base = BUILTIN_DARK;
  } else if (legacyKind === "light") {
    // Daemon preset was switched to light (non-default on daemon).
    base = BUILTIN_LIGHT;
  } else if (respectLegacyDark && legacyKind === "dark") {
    // Daemon preset was explicitly switched to dark.
    base = BUILTIN_DARK;
  } else {
    base = osPrefersDark ? BUILTIN_DARK : BUILTIN_LIGHT;
  }

  const reduce_motion = reduceMotionOverride ?? daemonTheme?.reduce_motion ?? base.reduce_motion;
  return reduce_motion === base.reduce_motion ? base : { ...base, reduce_motion };
}

function luminance(hex: string): number {
  const ch = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * ch(1) + 0.7152 * ch(3) + 0.0722 * ch(5);
}

export function contrastRatio(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

/** Returns why a theme cannot be applied, or null when every token is usable. */
export function themeProblem(theme: ThemeConfig): string | null {
  const t = theme.tokens;
  for (const [name, value] of Object.entries(t ?? {})) {
    if (typeof value !== "string" || !HEX.test(value)) return `颜色 ${name} 无效`;
  }
  for (const [name, value] of Object.entries(theme.fonts ?? {})) {
    if (typeof value !== "string" || !FONT.test(value)) return `字体 ${name} 无效`;
  }
  const pairs: [string, string, string][] = [
    ["正文/面板", t.fg_primary, t.bg_panel],
    ["正文/背景", t.fg_primary, t.bg_base],
    ["正文/卡片", t.fg_primary, t.bg_elevated],
    ["正文/编辑器", t.fg_primary, t.editor_bg],
    ["终端", t.terminal_fg, t.terminal_bg],
  ];
  for (const [name, fg, bg] of pairs) {
    if (contrastRatio(fg, bg) < 4.5) return `${name} 对比度低于 4.5:1`;
  }
  return null;
}

/** Moves `from` towards `to`; `share` 0 keeps `from`, 1 gives `to`. */
function mix(from: string, to: string, share: number): string {
  const ch = (i: number) => {
    const a = parseInt(from.slice(i, i + 2), 16);
    const b = parseInt(to.slice(i, i + 2), 16);
    return Math.round(a + (b - a) * share)
      .toString(16)
      .padStart(2, "0");
  };
  return `#${ch(1)}${ch(3)}${ch(5)}`;
}

function alpha(hex: string, opacity: number): string {
  const ch = (i: number) => parseInt(hex.slice(i, i + 2), 16);
  return `rgba(${ch(1)}, ${ch(3)}, ${ch(5)}, ${opacity})`;
}

/**
 * A fill for solid controls and the text on it. Medium accents are darkened a little until
 * white reads on them; light ones keep their color and carry black text.
 */
function solid(accent: string): { fill: string; ink: string } {
  if (contrastRatio(accent, "#ffffff") < 3) return { fill: accent, ink: "#000000" };
  return { fill: legible(accent, "#000000", ["#ffffff"]), ink: "#ffffff" };
}

/** Moves `color` towards `ink` only as far as text on every one of `surfaces` needs. */
function legible(color: string, ink: string, surfaces: string[]): string {
  for (let share = 0; share < 1; share += 0.05) {
    const candidate = mix(color, ink, share);
    if (surfaces.every((s) => contrastRatio(candidate, s) >= 4.5)) return candidate;
  }
  return ink;
}

/** Colors that carry a meaning keep their hue; only their lightness follows the theme. */
const STATE_HUES = { ok: "#10b981", warn: "#f59e0b", danger: "#ef4444", info: "#6366f1" };

/**
 * Maps a checked theme to CSS variables; null means the built-in neutral light theme.
 * All semantic variables are derived from the active theme's tokens. Host controls (`.host-*`)
 * read none of them.
 */
export function themeStyle(
  theme: ThemeConfig | null,
  osPrefersReduced = false
): CSSProperties {
  const { tokens: t, fonts, mode, reduce_motion } = theme ?? BUILTIN_LIGHT;
  const reduced = resolveReduceMotion(reduce_motion, osPrefersReduced);
  const light = luminance(t.bg_panel) > luminance(t.fg_primary);
  const strong = mode === "high-contrast";
  const { fill, ink } = solid(t.accent);

  /** A tint is used only while body text stays readable on it. */
  const tint = (surface: string, color: string, share: number) => {
    const tinted = mix(surface, color, share);
    return contrastRatio(t.fg_primary, tinted) >= 4.5 ? tinted : surface;
  };
  const card = mix(t.bg_panel, light ? t.bg_base : t.bg_elevated, light ? 0.65 : 0.55);
  const hover = tint(t.bg_panel, t.fg_primary, strong ? 0.16 : light ? 0.045 : 0.065);
  const accentSoft = tint(t.bg_panel, t.accent, strong ? 0.3 : light ? 0.08 : 0.14);
  const surfaces = [t.bg_base, t.bg_panel, card];

  const states = Object.entries(STATE_HUES).flatMap(([name, hue]) => {
    const soft = tint(t.bg_panel, hue, light ? 0.09 : 0.13);
    return [
      [`--${name}`, hue],
      [`--${name}-text`, legible(hue, t.fg_primary, [...surfaces, soft])],
      [`--${name}-soft`, soft],
      [`--${name}-line`, mix(t.bg_panel, hue, strong ? 0.9 : light ? 0.36 : 0.42)],
    ];
  });

  // A list of shadows may not contain `none`, so a flat theme gets one that draws nothing.
  const flat = "0 0 0 0 transparent";
  const shade = (opacity: number) => alpha("#000000", light ? opacity * 0.22 : opacity);
  return {
    colorScheme: light ? "light" : "dark",
    "--bg-base": t.bg_base,
    "--bg-panel": t.bg_panel,
    "--bg-elevated": t.bg_elevated,
    "--fg-primary": t.fg_primary,
    "--fg-muted": t.fg_muted,
    "--fg-faint": legible(mix(t.fg_muted, t.bg_panel, strong ? 0 : 0.18), t.fg_primary, surfaces),
    "--border-color": t.border,
    "--border-soft": strong ? t.border : mix(t.border, t.bg_panel, light ? 0.38 : 0.3),
    "--border-strong": mix(t.border, t.fg_primary, light ? 0.16 : 0.2),
    "--accent": t.accent,
    "--accent-solid": fill,
    "--accent-solid-hover": mix(fill, ink === "#ffffff" ? "#000000" : "#ffffff", 0.12),
    "--on-accent": ink,
    "--accent-text": legible(t.accent, t.fg_primary, [...surfaces, accentSoft]),
    "--accent-soft": accentSoft,
    "--accent-line": mix(t.bg_panel, t.accent, strong ? 1 : light ? 0.25 : 0.36),
    "--accent-ring": alpha(t.accent, strong ? 0.8 : light ? 0.16 : 0.24),
    "--surface-sidebar": t.bg_base,
    "--surface-canvas": t.bg_panel,
    "--surface-panel": t.bg_panel,
    "--surface-card": card,
    "--surface-raised": light ? t.bg_panel : t.bg_elevated,
    "--surface-subtle": tint(t.bg_panel, t.fg_primary, strong ? 0.1 : light ? 0.03 : 0.045),
    "--surface-hover": hover,
    "--surface-active": tint(t.bg_panel, t.fg_primary, strong ? 0.24 : light ? 0.08 : 0.11),
    "--surface-input": light ? t.bg_panel : t.bg_elevated,
    "--shadow-sm": strong ? flat : `0 1px 2px ${shade(0.22)}`,
    "--shadow-composer": strong
      ? flat
      : `0 1px 3px ${shade(0.16)}, 0 8px 24px -10px ${shade(0.32)}`,
    "--shadow-popover": strong
      ? flat
      : `0 2px 8px ${shade(0.24)}, 0 16px 40px -10px ${shade(0.45)}`,
    "--shadow-lg": strong
      ? flat
      : `0 4px 16px ${shade(0.24)}, 0 20px 48px -12px ${shade(0.5)}`,
    "--editor-bg": t.editor_bg,
    "--terminal-bg": t.terminal_bg,
    "--terminal-fg": t.terminal_fg,
    "--terminal-line": mix(t.terminal_bg, t.terminal_fg, strong ? 0.4 : 0.14),
    "--font-ui": fonts.ui,
    "--font-code": fonts.code,
    "--font-term": fonts.terminal,
    ...motionVars(reduced),
    ...Object.fromEntries(states),
  } as CSSProperties;
}
