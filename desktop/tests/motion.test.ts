import assert from "node:assert/strict";
import { test } from "node:test";
import { MOTION_TOKENS, motionVars, resolveReduceMotion } from "../src/renderer/motion";
import { themeStyle } from "../src/renderer/theme";
import type { ThemeConfig } from "../src/shared/types";

const sampleTheme = (reduce_motion: boolean): ThemeConfig => ({
  schema_version: 1,
  id: "midnight",
  name: "Wovra Midnight",
  mode: "dark",
  density: "comfortable",
  reduce_motion,
  fonts: {
    ui: "Inter, sans-serif",
    body: "Inter, sans-serif",
    code: "JetBrains Mono, monospace",
    terminal: "JetBrains Mono, monospace",
  },
  tokens: {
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
  },
});

test("motion tokens expose all 3 curves and 4 duration tiers when motion is enabled", () => {
  const vars = motionVars(false);
  assert.equal(vars["--ease-out-expo"], MOTION_TOKENS.easeOutExpo);
  assert.equal(vars["--ease-spring-subtle"], MOTION_TOKENS.easeSpringSubtle);
  assert.equal(vars["--ease-exit"], MOTION_TOKENS.easeExit);
  assert.equal(vars["--dur-micro"], "120ms");
  assert.equal(vars["--dur-ui"], "200ms");
  assert.equal(vars["--dur-layout"], "280ms");
  assert.equal(vars["--dur-exit"], "150ms");
  assert.equal(vars["--dur-ambient"], "1800ms");
  assert.equal(vars["--motion-slide-px"], "6px");
  assert.equal(vars["--motion-scale-from"], "0.97");
});

test("reduce_motion and OS prefers-reduced-motion collapse displacements to 0px and durations to 0ms", () => {
  assert.equal(resolveReduceMotion(false, false), false);
  assert.equal(resolveReduceMotion(true, false), true);
  assert.equal(resolveReduceMotion(false, true), true);

  const byTheme = themeStyle(sampleTheme(true), false) as Record<string, string>;
  assert.equal(byTheme["--dur-micro"], "0ms");
  assert.equal(byTheme["--dur-ui"], "0ms");
  assert.equal(byTheme["--dur-layout"], "0ms");
  assert.equal(byTheme["--dur-ambient"], "0ms");
  assert.equal(byTheme["--motion-slide-px"], "0px");
  assert.equal(byTheme["--motion-scale-from"], "1");

  const byOs = themeStyle(sampleTheme(false), true) as Record<string, string>;
  assert.equal(byOs["--dur-layout"], "0ms");
  assert.equal(byOs["--motion-slide-px"], "0px");
});
