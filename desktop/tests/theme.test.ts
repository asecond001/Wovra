import assert from "node:assert/strict";
import { test } from "node:test";
import {
  BUILTIN_DARK,
  BUILTIN_LIGHT,
  contrastRatio,
  isLegacyBuiltinTheme,
  resolveTheme,
  themeProblem,
  themeStyle,
} from "../src/renderer/theme";
import { classifyStatusNotice } from "../src/renderer/App";
import type { ThemeConfig } from "../src/shared/types";

const LEGACY_MIDNIGHT: ThemeConfig = {
  ...BUILTIN_DARK,
  id: "wovra-midnight",
  name: "Wovra Midnight (Dark)",
  tokens: {
    bg_base: "#0E121A",
    bg_panel: "#151B26",
    bg_elevated: "#1C2434",
    fg_primary: "#ECF2FA",
    fg_muted: "#9BA9BF",
    border: "#283347",
    accent: "#4F7CFF",
    editor_bg: "#0B0F16",
    terminal_bg: "#090C12",
    terminal_fg: "#E2ECF8",
  },
};

const LEGACY_DAYLIGHT: ThemeConfig = {
  ...BUILTIN_LIGHT,
  id: "wovra-daylight",
  name: "Wovra Daylight (Light)",
  tokens: {
    bg_base: "#F5F7FB",
    bg_panel: "#FFFFFF",
    bg_elevated: "#EEF2F8",
    fg_primary: "#111827",
    fg_muted: "#4B5563",
    border: "#D4DCE8",
    accent: "#2563EB",
    editor_bg: "#FAFBFD",
    terminal_bg: "#111827",
    terminal_fg: "#F3F4F6",
  },
};

test("built-in neutral light and dark themes pass contrast validation and state-pill AA checks", () => {
  assert.equal(themeProblem(BUILTIN_LIGHT), null);
  assert.equal(themeProblem(BUILTIN_DARK), null);

  for (const theme of [BUILTIN_LIGHT, BUILTIN_DARK]) {
    const vars = themeStyle(theme, false) as Record<string, string>;
    assert.equal(vars.colorScheme, theme.mode);
    // Primary and muted inks meet >= 4.5:1 against both sidebar and main canvas.
    assert.ok(contrastRatio(vars["--fg-primary"], vars["--surface-canvas"]) >= 4.5);
    assert.ok(contrastRatio(vars["--fg-primary"], vars["--surface-sidebar"]) >= 4.5);
    assert.ok(contrastRatio(vars["--fg-muted"], vars["--surface-canvas"]) >= 4.5);
    assert.ok(contrastRatio(vars["--fg-muted"], vars["--surface-sidebar"]) >= 4.5);
    assert.ok(contrastRatio(vars["--on-accent"], vars["--accent-solid"]) >= 4.5);
    // State badges (ok/warn/danger/info) meet >= 4.5:1 against their own soft surface.
    for (const state of ["ok", "warn", "danger", "info"]) {
      assert.ok(
        contrastRatio(vars[`--${state}-text`], vars[`--${state}-soft`]) >= 4.5,
        `${theme.mode} ${state} badge contrast`
      );
    }
  }
});

test("resolveTheme upgrades legacy presets to neutral themes, follows system, and keeps custom themes", () => {
  assert.equal(isLegacyBuiltinTheme(LEGACY_MIDNIGHT), "dark");
  assert.equal(isLegacyBuiltinTheme(LEGACY_DAYLIGHT), "light");

  // Default system mode follows OS preference even when daemon starts with legacy wovra-midnight.
  assert.equal(
    resolveTheme({ appearance: "system", osPrefersDark: false, daemonTheme: LEGACY_MIDNIGHT }).id,
    BUILTIN_LIGHT.id
  );
  assert.equal(
    resolveTheme({ appearance: "system", osPrefersDark: true, daemonTheme: LEGACY_MIDNIGHT }).id,
    BUILTIN_DARK.id
  );

  // Explicit light / dark appearance overrides OS.
  assert.equal(
    resolveTheme({ appearance: "dark", osPrefersDark: false, daemonTheme: LEGACY_DAYLIGHT }).id,
    BUILTIN_DARK.id
  );
  assert.equal(
    resolveTheme({ appearance: "light", osPrefersDark: true, daemonTheme: LEGACY_MIDNIGHT }).id,
    BUILTIN_LIGHT.id
  );

  // Modified or custom themes (e.g. high-contrast or token-altered themes) are preserved verbatim.
  const hostile = {
    ...LEGACY_MIDNIGHT,
    tokens: { ...LEGACY_MIDNIGHT.tokens, accent: "#ffffff" },
  };
  assert.equal(isLegacyBuiltinTheme(hostile), null);
  assert.equal(
    resolveTheme({ appearance: "light", osPrefersDark: false, daemonTheme: hostile }).tokens.accent,
    "#ffffff"
  );
});

test("classifyStatusNotice suppresses normal success/timing messages and splits failure details", () => {
  assert.equal(classifyStatusNotice("已添加项目 NewsHub"), null);
  assert.equal(classifyStatusNotice("待发气泡已落盘 (2.41 ms)"), null);
  assert.equal(classifyStatusNotice("引导步骤 1/3"), null);
  assert.equal(classifyStatusNotice("就绪"), null);

  assert.deepEqual(classifyStatusNotice("发送失败: ERR_E2E: reply lost"), {
    summary: "发送失败",
    detail: "ERR_E2E: reply lost",
  });
  assert.deepEqual(classifyStatusNotice("草稿刚在别处改过或已发送，请确认后再发送"), {
    summary: "草稿刚在别处改过或已发送，请确认后再发送",
    detail: null,
  });
  assert.deepEqual(classifyStatusNotice("项目安全级别已变化（ERR_POLICY_CHANGED）"), {
    summary: "项目安全级别已变化",
    detail: "项目安全级别已变化（ERR_POLICY_CHANGED）",
  });
});
