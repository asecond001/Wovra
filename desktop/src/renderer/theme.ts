import type { CSSProperties } from "react";
import type { ThemeConfig } from "../shared/types";

const HEX = /^#[0-9a-fA-F]{6}$/;
const FONT = /^[\p{L}\p{N}\s,'"._-]{1,300}$/u;

function luminance(hex: string): number {
  const ch = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * ch(1) + 0.7152 * ch(3) + 0.0722 * ch(5);
}

function contrast(a: string, b: string): number {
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
    if (contrast(fg, bg) < 4.5) return `${name} 对比度低于 4.5:1`;
  }
  return null;
}

/** Maps a checked theme to CSS variables. Host controls (`.host-*`) read none of them. */
export function themeStyle(theme: ThemeConfig): CSSProperties {
  const t = theme.tokens;
  return {
    "--bg-base": t.bg_base,
    "--bg-panel": t.bg_panel,
    "--bg-elevated": t.bg_elevated,
    "--fg-primary": t.fg_primary,
    "--fg-muted": t.fg_muted,
    "--border-color": t.border,
    "--accent": t.accent,
    "--on-accent": contrast(t.accent, "#ffffff") >= contrast(t.accent, "#000000") ? "#ffffff" : "#000000",
    "--editor-bg": t.editor_bg,
    "--terminal-bg": t.terminal_bg,
    "--terminal-fg": t.terminal_fg,
    "--font-ui": theme.fonts.ui,
    "--font-code": theme.fonts.code,
    "--font-term": theme.fonts.terminal,
  } as CSSProperties;
}
