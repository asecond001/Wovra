import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

declare const __DESKTOP__: string;
const load = createRequire(path.join(__DESKTOP__, "package.json"));
const fuses = load("./scripts/fuses.cjs");
const { SENTINEL } = load("@electron/fuses/dist/constants");

test("the hook writes the fuses, and what it left out is found on reading back", async (t) => {
  // The runner reads results from this process's stdout; the line the hook logs there can garble them.
  const log = t.mock.method(console, "log", () => undefined);
  const dir = mkdtempSync(path.join(tmpdir(), "wovra-fuses-"));
  try {
    const app = path.join(dir, "win-unpacked");
    mkdirSync(app);
    const exe = path.join(app, "Wovra.exe");
    // A program as Electron ships it: version 1, eight fuses.
    const wire = Buffer.concat([Buffer.from(SENTINEL), Buffer.from([1, 8]), Buffer.from("10110010")]);
    writeFileSync(exe, Buffer.concat([Buffer.alloc(256), wire, Buffer.alloc(256)]));
    assert.deepEqual(fuses.packagedApps(dir), [exe]);
    assert.ok((await fuses.fuseProblems(exe)).length > 0);

    await load("./scripts/after-pack-fuses.cjs").default({
      electronPlatformName: "win32",
      appOutDir: app,
      packager: { appInfo: { productFilename: "Wovra" } },
    });
    assert.equal(log.mock.callCount(), 1);
    assert.deepEqual(await fuses.fuseProblems(exe), []);
    assert.equal(Object.keys(await fuses.readFuses(exe)).length, 6);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("package.json writes no fuses of its own", () => {
  const { build } = load("./package.json");
  assert.equal(build.electronFuses, undefined);
  assert.equal(build.afterPack, "scripts/after-pack-fuses.cjs");
});
