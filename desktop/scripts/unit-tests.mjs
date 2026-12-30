#!/usr/bin/env node
// Runs tests/*.test.ts with Node's own test runner. esbuild (which Vite brings) bundles them.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));
const tests = readdirSync(path.join(root, "tests")).filter((f) => f.endsWith(".test.ts"));
const out = mkdtempSync(path.join(tmpdir(), "wovra-unit-"));
let status = 1;
try {
  await build({
    absWorkingDir: root,
    entryPoints: tests.map((f) => path.join("tests", f)),
    outdir: out,
    outExtension: { ".js": ".cjs" },
    bundle: true,
    platform: "node",
    format: "cjs",
    define: { __DESKTOP__: JSON.stringify(root) },
    logLevel: "warning",
  });
  const files = tests.map((f) => path.join(out, f.replace(/\.ts$/, ".cjs")));
  status = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit", cwd: root }).status ?? 1;
} finally {
  rmSync(out, { recursive: true, force: true });
}
process.exit(status);
