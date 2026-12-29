#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import fuses from "./fuses.cjs";

const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
const printer = ts.createPrinter({ removeComments: true });
const source = (file) => printer.printFile(ts.createSourceFile(file, read(file), ts.ScriptTarget.Latest));
const markup = (file) => read(file).replace(/<!--[\s\S]*?-->/g, "");
const manifest = JSON.parse(read("package.json"));
const lockfile = JSON.parse(read("package-lock.json"));
const windows = source("src/main/windows.ts");
const updater = source("src/main/updater.ts");
const session = source("src/main/session.ts");
const checks = [];

function check(id, passed, evidence, gap, severity = "BLOCKED") {
  checks.push({ id, status: passed ? "PASS" : severity, evidence: passed ? evidence : gap });
}

function ordered(code, fragments) {
  let offset = 0;
  for (const fragment of fragments) {
    const start = code.indexOf(fragment, offset);
    if (start < 0) return false;
    offset = start + fragment.length;
  }
  return true;
}

const build = manifest.build ?? {};
const mac = build.mac ?? {};
const win = build.win ?? {};
const electron = lockfile.packages?.["node_modules/electron"]?.version;
check("electron-manifest", Boolean(manifest.devDependencies?.electron && electron &&
    manifest.dependencies?.["electron-updater"] && build.appId && build.asar !== false &&
    mac.asar !== false && win.asar !== false && mac.hardenedRuntime === true &&
    mac.target?.some(({ target }) => target === "dmg") &&
    mac.target?.some(({ target }) => target === "zip") &&
    win.target?.some(({ target }) => target === "nsis")),
  `Lockfile pins Electron ${electron}; updater, ASAR, hardened runtime, DMG/ZIP and NSIS configured.`,
  "Electron/updater dependency, ASAR, hardened runtime or required release target is missing.");

const hook = read("scripts/after-pack-fuses.cjs");
check("electron-fuse-config", Object.keys(fuses.REQUIRED_FUSES).length === 6 &&
    build.electronFuses === undefined && build.afterPack === "scripts/after-pack-fuses.cjs" &&
    Boolean(manifest.devDependencies?.["@electron/fuses"]) &&
    ordered(hook, ["await writeFuses(binaryPath)", "codesign", "await fuseProblems(binaryPath)", "throw new Error("]),
  "The afterPack hook is the only writer of the fuses and reads all 6 back after signing; a mismatch fails the build.",
  "build.electronFuses writes the fuses a second time, or the afterPack hook, its read-back or @electron/fuses is missing.");

// Reads the programs themselves. `WOVRA_APP_DIST` points at another output directory.
const apps = fuses.packagedApps(process.env.WOVRA_APP_DIST || fileURLToPath(new URL("../dist", import.meta.url)));
const readBack = [];
for (const app of apps) {
  const problems = await fuses.fuseProblems(app).catch((err) => [err.message]);
  readBack.push(...problems.map((problem) => `${app}: ${problem}`));
}
if (apps.length > 0) {
  check("electron-fuse-readback", readBack.length === 0,
    `All 6 fuses read back as required from: ${apps.join(", ")}.`, readBack.join("; "));
}

const unit = spawnSync(process.execPath, [fileURLToPath(new URL("unit-tests.mjs", import.meta.url))],
  { encoding: "utf8", timeout: 120_000 });
check("desktop-unit-tests", unit.status === 0,
  `${/^\S+ pass (\d+)$/m.exec(unit.stdout)?.[1] ?? "All"} unit tests passed (presence, event stream, terminals, sign-in pages, fuses).`,
  `scripts/unit-tests.mjs failed: ${unit.stdout.slice(-2000)}${unit.stderr.slice(-1000)}`);

const preferences = /webPreferences:\s*\{([^}]*)\}/s.exec(windows)?.[1] ?? "";
check("renderer-isolation", [
  /\bsandbox:\s*true\b/, /\bcontextIsolation:\s*true\b/, /\bnodeIntegration:\s*false\b/,
  /\bwebSecurity:\s*true\b/, /\bwebviewTag:\s*false\b/, /\ballowRunningInsecureContent:\s*false\b/,
].every((rule) => rule.test(preferences)),
"BrowserWindow declares sandbox, context isolation, disabled Node integration and web security settings.",
"BrowserWindow webPreferences lost one or more isolation settings.");

const cspTags = [...markup("index.html").matchAll(/<meta\b[^>]*http-equiv=["']content-security-policy["'][^>]*>/gi)];
const policy = /\bcontent="([^"]*)"/i.exec(cspTags[0]?.[0] ?? "")?.[1] ?? "";
const directives = policy.split(";").map((value) => value.trim().replace(/\s+/g, " ")).filter(Boolean);
const expectedDirectives = [
  "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", "font-src 'self'",
  "connect-src 'none'", "object-src 'none'", "frame-src 'none'", "base-uri 'none'", "form-action 'none'",
];
check("renderer-csp", cspTags.length === 1 && directives.length === expectedDirectives.length &&
    expectedDirectives.every((directive) => directives.includes(directive)),
  "Renderer entry declares the strict CSP with local scripts/styles and no network, object, frame or form sources.",
  "Renderer entry CSP is missing or differs from the restricted policy.");

const navHooks = ["will-navigate", "will-frame-navigate", "will-redirect", "will-attach-webview"];
const harden = windows.slice(windows.indexOf("function harden("), windows.indexOf("function registerFlushHandler("));
const createWindow = windows.slice(windows.indexOf("function createWindow("));
const loadsHardenedEntry =
  ordered(createWindow, ["harden(win.webContents)", "win.loadURL(ENTRY_URL)"]) &&
  windows.includes('WOVRA_SCHEME = "wovra"') &&
  windows.includes("protocol.handle(WOVRA_SCHEME");
check("navigation-refusal", harden.includes("=> event.preventDefault()") &&
    navHooks.every((hook) => new RegExp(`wc\\.on\\(["']${hook}["'],\\s*deny\\)`).test(harden)) &&
    /setWindowOpenHandler\(\(\) => \(\{ action: ["']deny["'] \}\)\)/.test(harden) &&
    loadsHardenedEntry,
  "Workbench hardens the window before loading the wovra://app/ entry, denying navigation, redirects, webviews and new windows.",
  "Navigation refusal, popup refusal, or hardened wovra:// protocol entry loading is missing from the workbench window setup.");

const install = updater.slice(updater.indexOf("async installUpdate("));
check("updater-owned-daemon-drain", /\.m1Call\(["']daemon\.update\.preflight["']/.test(updater) &&
    /\.m1Call\(["']daemon\.shutdown["']/.test(session) && session.includes("await current.waitForLaunchedExit(") &&
    ordered(install, ["await this.runDaemonPreflight()", "isCurrentDaemonOwnedByUs(preflight)",
      "await flushAllOpenWindows()", "if (ownsDaemon)", "await this.runDaemonPreflight(true)", "setPaused(true)",
      "if (ownsDaemon)", "await shutdownLaunchedDaemonViaIpc(", "autoUpdater.quitAndInstall(false, true)"]) &&
    install.includes("this.runDaemonPreflight(false)") && install.includes("ERR_UPDATE_SHUTDOWN_FAILED"),
  "Source has preflight, draft flush, owned-daemon drain, reconnect pause, shutdown/exit confirmation, and rollback hooks.",
  "The preflight, owned-daemon drain/shutdown, exit confirmation or rollback source checks failed.");

check("updater-feed-and-digest", updater.includes("installUpdaterHttpsGuard(autoUpdater.netSession, isPackaged)") &&
    /if \(parsed\.protocol !== ["']https:["']\)/.test(updater) &&
    /createHash\(["']sha512["']\)/.test(updater) && updater.includes("gotSha512 !== manifest.sha512"),
  "Production HTTPS guard and development fixture SHA-512 comparison found. The digest compares against feed metadata.",
  "Production HTTPS enforcement or fixture digest comparison is missing.");

check("updater-macos-signature-source", updater.includes("this.cachedSignature = inspectMacBundleSignature(appBundle)") &&
    updater.includes("!this.cachedSignature.signed") && updater.includes("Authority=Developer ID Application:") &&
    updater.includes("Signature=adhoc") && /spawnSync\(["']codesign["']/.test(updater) &&
    updater.includes("autoUpdater.downloadUpdate()"),
  "App checks its Developer ID signature metadata and delegates production downloads to electron-updater. Signed update acceptance requires a packaged test.",
  "macOS signed-app guard or production updater delegation is missing.");

const publisher = win.azureSignOptions?.publisherName ?? win.signtoolOptions?.publisherName;
const publisherNames = Array.isArray(publisher) ? publisher : [publisher];
check("updater-windows-publisher-config", win.verifyUpdateCodeSignature !== false &&
    publisherNames.length > 0 && publisherNames.every((name) => typeof name === "string" && name.trim()),
  "Windows manifest declares update publisher identity. Verify generated app-update.yml and signed installer acceptance.",
  win.verifyUpdateCodeSignature === false ? "Windows update signature verification is explicitly disabled." :
    "No explicit Windows update publisher in package.json. Verify the certificate-derived publisher and signature enforcement in the generated app-update.yml.");

const entitlementsPath = "build/entitlements.mac.plist";
const plist = markup(entitlementsPath);
const dictionary = /<plist\b[^>]*>\s*<dict>([\s\S]*?)<\/dict>\s*<\/plist>\s*$/.exec(plist)?.[1] ?? "";
const entry = /<key>\s*([\w.-]+)\s*<\/key>\s*<(true|false)\s*(?:\/>|>\s*<\/\2>)/g;
const entries = [...dictionary.matchAll(entry)];
const enabled = new Set(entries.filter(([, , value]) => value === "true").map(([, key]) => key));
const booleanDictionary = entries.length > 0 && dictionary.replace(entry, "").trim() === "" &&
  new Set(entries.map(([, key]) => key)).size === entries.length;
const forbiddenEntitlements = [
  "com.apple.security.get-task-allow", "com.apple.security.cs.allow-dyld-environment-variables",
  "com.apple.security.cs.disable-executable-page-protection",
];
check("mac-entitlements-manifest", mac.entitlements === entitlementsPath && mac.entitlementsInherit === entitlementsPath &&
    booleanDictionary && !forbiddenEntitlements.some((key) => enabled.has(key)),
  "Manifest points to the audited main/helper plist with no enabled debugger, DYLD or executable-page exceptions.",
  "Entitlements manifest, flat Boolean plist audit or debugger, DYLD and executable-page flags require review.");
const relaxedEntitlements = [
  "com.apple.security.cs.allow-unsigned-executable-memory", "com.apple.security.cs.disable-library-validation",
].filter((key) => enabled.has(key));
check("mac-entitlement-exceptions", booleanDictionary && relaxedEntitlements.length === 0,
  "Neither high-risk hardened-runtime exception is enabled.",
  booleanDictionary ? `Enabled: ${relaxedEntitlements.join(", ")}. Try removing each in a signed build and record the result.` :
    "Could not audit hardened-runtime exceptions in the plist.", "WARN");

function probe(command, args) {
  return spawnSync(command, args, { encoding: "utf8", timeout: 10_000, windowsHide: true });
}

const platform = process.platform;
const identities = platform === "darwin" ? probe("/usr/bin/security", ["find-identity", "-v", "-p", "codesigning"]) : null;
check("mac-developer-id", identities?.status === 0 && /"Developer ID Application:/.test(identities.stdout),
  "Local keychain lists a valid Developer ID Application identity.",
  platform !== "darwin" ? "Requires a macOS signing host." : identities?.status === 0
    ? "No valid Developer ID Application identity in the local keychain."
    : "Could not verify Developer ID Application identities in the local keychain.");

const gatekeeper = platform === "darwin" ? probe("/usr/sbin/spctl", ["--status"]) : null;
check("mac-gatekeeper", gatekeeper?.status === 0 && /^assessments enabled\s*$/m.test(`${gatekeeper.stdout}\n${gatekeeper.stderr}`),
  "Gatekeeper assessments enabled on this Mac.",
  platform !== "darwin" ? "Requires the physical Mac used for release checks." :
    /assessments disabled/.test(`${gatekeeper.stdout}\n${gatekeeper.stderr}`)
      ? "Gatekeeper assessments are disabled on this Mac."
      : "Could not verify that Gatekeeper assessments are enabled.");

const winSigners = platform === "win32" ? probe("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", `
  $ErrorActionPreference = 'Stop'
  $now = Get-Date
  @(Get-ChildItem Cert:\\CurrentUser\\My, Cert:\\LocalMachine\\My -CodeSigningCert | Where-Object {
    $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now
  }).Count
`]) : null;
const signerCount = winSigners?.status === 0 && /^\d+$/.test(winSigners.stdout.trim()) ? Number(winSigners.stdout.trim()) : null;
check("windows-signing-certificate", signerCount > 0,
  "Local certificate stores list a current code-signing candidate with a private key. A Windows release signature still needs verification.",
  platform !== "win32" ? "Requires a Windows signing host or verified Windows signing service evidence." : signerCount === 0
    ? "No current code-signing certificate with a private key in the Windows personal stores."
    : "Could not verify Windows code-signing certificates with a private key.");

const totals = { PASS: 0, WARN: 0, BLOCKED: 0 };
for (const result of checks) totals[result.status]++;
console.log(JSON.stringify({
  scope: "Electron desktop source, manifest, and local signing prerequisites",
  platform,
  node: process.version,
  electron,
  enabledMacEntitlements: [...enabled],
  status: totals.BLOCKED ? "BLOCKED" : totals.WARN ? "WARN" : "PASS",
  totals,
  checks,
  pendingPackagedEvidence: [
    ...(apps.length > 0 ? [] : ["Electron fuse read-back: no packaged app in dist"]),
    "utilityProcess/MessagePortMain isolation in a release build",
    "macOS notarization, Windows installer signature, and update package signature validation",
    "Update metadata integrity, version floor, daemon/adapter compatibility and interrupted-update recovery",
    "Separate Tauri 2 G5 validation on both operating systems",
  ],
}, null, 2));

// Signing identities depend on the machine. These depend on the source and must hold everywhere.
const own = ["electron-fuse-config", "electron-fuse-readback", "desktop-unit-tests"];
if (checks.some(({ id, status }) => own.includes(id) && status !== "PASS")) process.exitCode = 1;
