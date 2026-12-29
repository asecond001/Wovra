/**
 * The security fuses of the packaged app (ADR-002 G4/G5). This is the only place that names
 * them: `after-pack-fuses.cjs` writes them, and it and `verify-g5-shell.mjs` read them back.
 */
const { existsSync, readdirSync } = require("node:fs");
const path = require("node:path");
const { flipFuses, getCurrentFuseWire, FuseV1Options, FuseVersion } = require("@electron/fuses");
const { FuseState } = require("@electron/fuses/dist/constants");

/** The six the release gate requires. */
const REQUIRED_FUSES = {
  RunAsNode: false,
  EnableNodeOptionsEnvironmentVariable: false,
  EnableNodeCliInspectArguments: false,
  EnableEmbeddedAsarIntegrityValidation: true,
  OnlyLoadAppFromAsar: true,
  GrantFileProtocolExtraPrivileges: false,
};
const WRITTEN_FUSES = { ...REQUIRED_FUSES, EnableCookieEncryption: true };

async function writeFuses(binary) {
  const wire = Object.entries(WRITTEN_FUSES).map(([name, value]) => [FuseV1Options[name], value]);
  await flipFuses(binary, { version: FuseVersion.V1, ...Object.fromEntries(wire) });
}

/** Reads the required fuses from the program itself: `{ name: "on" | "off" | "missing" }`. */
async function readFuses(binary) {
  const wire = await getCurrentFuseWire(binary);
  return Object.fromEntries(
    Object.keys(REQUIRED_FUSES).map((name) => {
      const state = wire[FuseV1Options[name]];
      return [name, state === FuseState.ENABLE ? "on" : state === FuseState.DISABLE ? "off" : "missing"];
    })
  );
}

/** What differs from the required state. Empty when all six are right. */
async function fuseProblems(binary) {
  const found = await readFuses(binary);
  return Object.entries(REQUIRED_FUSES)
    .filter(([name, value]) => found[name] !== (value ? "on" : "off"))
    .map(([name, value]) => `${name} is ${found[name]}, expected ${value ? "on" : "off"}`);
}

/** Unpacked macOS and Windows apps that electron-builder left in `dist`. */
function packagedApps(dist) {
  if (!existsSync(dist)) return [];
  return readdirSync(dist, { withFileTypes: true })
    .filter((d) => d.isDirectory() && /^(mac|win)/.test(d.name))
    .flatMap((d) => {
      const dir = path.join(dist, d.name);
      const wanted = d.name.startsWith("mac") ? /\.app$/ : /^Wovra\.exe$/;
      return readdirSync(dir).filter((f) => wanted.test(f)).map((f) => path.join(dir, f));
    });
}

module.exports = { REQUIRED_FUSES, writeFuses, readFuses, fuseProblems, packagedApps };
