#!/bin/sh
# Build and package Wovra Desktop for macOS (arm64 .dmg + .zip + latest-mac.yml)
# with bundled `wovrad`, `wovra`, and `local.proto` inside Wovra.app/Contents/Resources/.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
desktop="$root/desktop"
dist="$desktop/dist"

echo "=== Wovra macOS Packaging (arm64 DMG + ZIP + latest-mac.yml) ==="

# 1. Build Rust release binaries unless skipped with prebuilt binaries already present.
if [ "${WOVRA_SKIP_CARGO_BUILD:-0}" = "1" ] && [ -x "$root/target/release/wovrad" ] && [ -x "$root/target/release/wovra" ]; then
  echo "[1/5] Using existing target/release/wovrad & target/release/wovra (WOVRA_SKIP_CARGO_BUILD=1)"
else
  echo "[1/5] Building Rust release binaries (wovrad + wovra-cli)..."
  "$root/scripts/cargo" build --release -p wovrad -p wovra-cli
fi

for bin in wovrad wovra; do
  if [ ! -x "$root/target/release/$bin" ]; then
    echo "ERROR: expected executable binary at $root/target/release/$bin" >&2
    exit 1
  fi
done

# 2. Ensure offline icons exist.
echo "[2/5] Ensuring application icons..."
if [ ! -f "$desktop/build/icon.icns" ] || [ ! -f "$desktop/build/icon.png" ] || [ ! -f "$desktop/build/icon.ico" ]; then
  "$root/scripts/node" "$desktop/scripts/gen-icons.mjs"
fi

# 3. Typecheck and build desktop main + renderer.
echo "[3/5] Typechecking and building desktop..."
"$root/scripts/npm" --prefix "$desktop" run typecheck
"$root/scripts/npm" --prefix "$desktop" run build

# 4. Detect signing & notarization environment.
signed_mode="unsigned"
if [ -n "${CSC_LINK:-}" ] || [ -n "${CSC_NAME:-}" ]; then
  signed_mode="signed"
  if [ -n "${APPLE_API_KEY:-}" ] || [ -n "${APPLE_ID:-}" ]; then
    echo "[4/5] Code signing + Apple notarization env detected; packaging signed/notarized build..."
  else
    echo "[4/5] Code signing env detected (no APPLE_ID/APPLE_API_KEY notarization credentials); packaging signed build..."
  fi
else
  echo "[4/5] No CSC_LINK/CSC_NAME detected; packaging local unsigned arm64 build (CSC_IDENTITY_AUTO_DISCOVERY=false)."
  echo "      Note: unsigned local builds can be opened locally, while Squirrel.Mac in-app updates require a signed release."
  export CSC_IDENTITY_AUTO_DISCOVERY=false
fi

rm -rf "$dist"
export PATH="$root/.tools/node/bin:$PATH"
(
  cd "$desktop"
  "$root/scripts/npm" exec -- electron-builder --mac dmg zip --arm64 --publish never \
    -c.generateUpdatesFilesForAllChannels=true
)

# 5. Verify packaged app bundle, embedded binaries, proto, DMG, ZIP, and latest-mac.yml.
echo "[5/5] Verifying packaged artifacts..."
version=$("$root/scripts/node" -p "require('$desktop/package.json').version")
app_bundle="$dist/mac-arm64/Wovra.app"
dmg="$dist/Wovra-${version}-arm64.dmg"
zip_file="$dist/Wovra-${version}-arm64-mac.zip"
yml="$dist/latest-mac.yml"

for f in "$dmg" "$zip_file" "$yml"; do
  if [ ! -s "$f" ]; then
    echo "ERROR: expected non-empty artifact at $f" >&2
    ls -la "$dist" >&2 || true
    exit 1
  fi
done

for bin in wovrad wovra; do
  target="$app_bundle/Contents/Resources/bin/$bin"
  if [ ! -x "$target" ]; then
    echo "ERROR: embedded binary missing or not executable: $target" >&2
    exit 1
  fi
done

proto="$app_bundle/Contents/Resources/proto/wovra/local/v1/local.proto"
if [ ! -s "$proto" ]; then
  echo "ERROR: embedded local.proto missing: $proto" >&2
  exit 1
fi

# Verify latest-mac.yml: version, referenced filenames, exact byte sizes, and computed SHA-512!
"$root/scripts/node" - "$dist" "$yml" "$version" <<'VERIFY_YML'
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const [distDir, ymlPath, expectedVersion] = process.argv.slice(2);
const raw = fs.readFileSync(ymlPath, "utf8");
const lines = raw.split(/\r?\n/);

let version = null;
let topPath = null;
let topSha512 = null;
const files = [];
let cur = null;
let inFiles = false;

const unquote = (s) => {
  const t = s.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1);
  }
  return t;
};

for (const line of lines) {
  if (/^files:\s*$/.test(line)) {
    inFiles = true;
    continue;
  }
  if (/^\S/.test(line)) {
    inFiles = false;
    cur = null;
    const m = /^([A-Za-z0-9_]+):\s*(.+)$/.exec(line);
    if (!m) continue;
    if (m[1] === "version") version = unquote(m[2]);
    if (m[1] === "path") topPath = unquote(m[2]);
    if (m[1] === "sha512") topSha512 = unquote(m[2]);
    continue;
  }
  if (!inFiles) continue;
  const itemStart = /^\s+-\s+([A-Za-z0-9_]+):\s*(.+)$/.exec(line);
  if (itemStart) {
    cur = { [itemStart[1]]: unquote(itemStart[2]) };
    files.push(cur);
    continue;
  }
  const prop = /^\s+([A-Za-z0-9_]+):\s*(.+)$/.exec(line);
  if (prop && cur) {
    cur[prop[1]] = unquote(prop[2]);
  }
}

if (version !== expectedVersion) {
  throw new Error(`latest-mac.yml version mismatch: got ${version}, expected ${expectedVersion}`);
}
if (!topPath || !topSha512) {
  throw new Error("latest-mac.yml missing top-level path or sha512");
}
if (files.length === 0) {
  throw new Error("latest-mac.yml has no files entries");
}

const requiredUrls = new Set([
  `Wovra-${expectedVersion}-arm64-mac.zip`,
  `Wovra-${expectedVersion}-arm64.dmg`,
]);
const verifiedUrls = new Set();

const verifyArtifact = (relName, expectedSha512, expectedSize) => {
  if (relName.includes("..") || relName.includes("/") || relName.includes("\\")) {
    throw new Error(`unsafe filename in latest-mac.yml: ${relName}`);
  }
  const full = path.join(distDir, relName);
  const st = fs.statSync(full);
  if (expectedSize !== null && st.size !== expectedSize) {
    throw new Error(`${relName}: size mismatch (yml=${expectedSize}, disk=${st.size})`);
  }
  const actualSha512 = crypto.createHash("sha512").update(fs.readFileSync(full)).digest("base64");
  if (actualSha512 !== expectedSha512) {
    throw new Error(`${relName}: sha512 mismatch (yml=${expectedSha512}, actual=${actualSha512})`);
  }
  verifiedUrls.add(relName);
};

verifyArtifact(topPath, topSha512, null);
for (const entry of files) {
  if (!entry.url || !entry.sha512 || !entry.size) {
    throw new Error(`incomplete file entry in latest-mac.yml: ${JSON.stringify(entry)}`);
  }
  const sizeNum = Number(entry.size);
  if (!Number.isSafeInteger(sizeNum) || sizeNum <= 0) {
    throw new Error(`invalid size in latest-mac.yml for ${entry.url}: ${entry.size}`);
  }
  verifyArtifact(entry.url, entry.sha512, sizeNum);
}

for (const req of requiredUrls) {
  if (!verifiedUrls.has(req)) {
    throw new Error(`latest-mac.yml did not verify required artifact: ${req}`);
  }
}
console.log(`latest-mac.yml verified: version=${version}, ${files.length} artifacts matched exact size & SHA-512`);
VERIFY_YML

# Smoke-test embedded binaries directly from Wovra.app/Contents/Resources/bin/.
"$app_bundle/Contents/Resources/bin/wovrad" --help >/dev/null
"$app_bundle/Contents/Resources/bin/wovra" --help >/dev/null

echo "=== Packaging succeeded ($signed_mode) ==="
ls -lh "$dmg" "$zip_file" "$yml"
echo "Embedded binaries verified:"
ls -lh "$app_bundle/Contents/Resources/bin/wovrad" "$app_bundle/Contents/Resources/bin/wovra"
