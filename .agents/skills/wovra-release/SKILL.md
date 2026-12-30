---
name: wovra-release
description: Prepare, verify, package, and publish a Wovra release (synchronized Rust/Desktop/iOS version bumps, pre-release QA and packaged macOS smoke gates, iOS UniFFI sync, and GitHub Actions tag release). Use when cutting, verifying, or troubleshooting a Wovra release; do not use for ordinary feature development or unrelated repositories.
---

# Wovra Release

Standard procedure for cutting and publishing a Wovra release (`vX.Y.Z`) from the Wovra repository.

## Authorization & Safety Boundaries

- Preparing version bumps, running local test/verification gates, and running local packaging are safe when the user asks to prepare a release.
- **Require explicit user authorization before** `git push`, creating/pushing a `v*` tag (which triggers `.github/workflows/release.yml` and publishes a GitHub Release), or creating/overwriting GitHub Secrets or Keychain items.
- Never print `.p12`, `.p8`, base64 payloads, passwords, or tokens, and never commit secret files, `desktop/dist/`, `ios/Frameworks/WovraFFI.xcframework`, or generated `*.db` files.
- Always use the repo wrappers (`./scripts/cargo`, `./scripts/node`, `./scripts/npm`) so project-local `.tools/` toolchains are used automatically across machines.

## 1. Pre-Flight & Signing Readiness

Confirm the target version `X.Y.Z` (tag `vX.Y.Z`), ensure `git status` is clean, and inspect CI signing secrets before starting:

```sh
gh secret list --repo asecond001/Wovra
```

- **Recommended macOS signed + notarized CI config:** `MAC_CSC_LINK`, `MAC_CSC_KEY_PASSWORD`, `APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER`.
  - `.github/workflows/release.yml` also accepts `MAC_CSC_NAME` for signing and legacy Apple ID notarization (`APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID`); do not configure both notarization sets at once (both are validated, and `app-builder-lib` currently prefers Apple ID).
  - If macOS signing/notarization secrets are absent, `release.yml` still succeeds with an **unsigned/unnotarized** build and publishes the release — so for signed/notarized releases, verify the required secrets are present *before* tagging.
- **Windows signed CI** uses: `WIN_CSC_LINK`, `WIN_CSC_KEY_PASSWORD` (if absent, CI still builds an unsigned NSIS installer).
- Only read [references/signing-and-secrets.md](references/signing-and-secrets.md) when a required secret is missing, a certificate expired, or signing is being onboarded. Do not overwrite working CI secrets during routine releases.

## 2. Synchronized Version Bump (All 8 Files)

Update all 8 files to `X.Y.Z` in one commit. The `publish-release` CI job rejects any tag whose version differs from `desktop/package.json`, and Desktop E2E fails if `e2e.ts` expects an older version.

1. `Cargo.toml` — `[workspace.package] version = "X.Y.Z"`
2. `Cargo.lock` — sync internal workspace crate versions only (inspect the diff to verify zero unintended external dependency drift)
3. `desktop/package.json` — `"version": "X.Y.Z"`
4. `desktop/package-lock.json` — update both root `"version"` and `packages[""].version`
5. `desktop/src/main/updater.ts` — update the fallback version string in `currentVersion()`
6. `desktop/src/main/e2e.ts` — in `checkAutoUpdater()`, assert badge `"vX.Y.Z"`, point the local mock update feed to a strictly newer version (e.g. `X.Y.(Z+1)`), and keep `updaterTestHooks.currentVersion = undefined`
7. `scripts/gen-ios-xcodeproj.py` — update all 4 `MARKETING_VERSION = X.Y.Z;` entries (App Debug/Release, Tests Debug/Release)
8. `ios/Wovra.xcodeproj/project.pbxproj` — regenerate with `python3 scripts/gen-ios-xcodeproj.py` (or keep all 4 `MARKETING_VERSION` entries identical to the script)

## 3. Conditional iOS UniFFI Sync

Run this step whenever `crates/wovra-ffi` changed since the previous release tag:

```sh
sh scripts/build-xcframework.sh
```

- Commit the regenerated `ios/WovraApp/Generated/wovra_ffi.swift`; keep `ios/Frameworks/WovraFFI.xcframework` untracked (`.gitignore` excludes `/ios/Frameworks/`).
- Fresh checkouts lack the gitignored sample database referenced by `Wovra.xcodeproj`. If `ios/WovraApp/Resources/wovra-sample-100k.db` is missing, generate it before running `xcodebuild`:

```sh
./scripts/cargo run --release -p wovra-sim -- export-replica \
  --output ios/WovraApp/Resources/wovra-sample-100k.db \
  --blocks 100000 --gap 99851-99880
```

- Verify with `xcodebuild test` (scheme `Wovra` on an available iOS Simulator, `0 failed`) and an unsigned device-architecture build (`-sdk iphoneos CODE_SIGNING_ALLOWED=NO`).

## 4. Local Pre-Release Verification Gates

Run all four gates and fix any failures before merging or tagging.

### 4.1 Rust formatting, lint, and workspace tests

```sh
./scripts/cargo fmt --all -- --check
git diff --check
./scripts/cargo clippy --workspace --all-targets -- -D warnings
./scripts/cargo test --workspace -- --test-threads=2
```

### 4.2 Clean release binaries (zero test fixtures)

```sh
./scripts/cargo build --release -p wovrad -p wovra-cli
test "$(strings target/release/wovrad | grep -c WOVRA_TEST_FAKE)" -eq 0
```

**Critical invariant:** Never build `--features test-fixtures` into `target/release/wovrad`. Always compile the E2E fixture daemon into a temporary `--target-dir` and delete it afterward.

### 4.3 Desktop typecheck, build, unit tests, and isolated E2E

```sh
./scripts/npm --prefix desktop run typecheck
./scripts/npm --prefix desktop run build
./scripts/npm --prefix desktop run test:unit

e2e_target="$(mktemp -d /tmp/wovra-e2e-target.XXXXXX)"
./scripts/cargo build --release -p wovrad --features test-fixtures --target-dir "$e2e_target"
WOVRA_DAEMON_BIN="$e2e_target/release/wovrad" sh desktop/scripts/verify-desktop.sh
rm -rf "$e2e_target"
```

Confirm `WOVRA_DESKTOP_E2E={"ok":true,...,"failed":0}`, 0 CSP violations, and untouched host macOS Keychain settings.

### 4.4 macOS packaged bundle, G5 fuses, and isolated app smoke

Check whether a valid local `Developer ID Application` identity exists (`security find-identity -v -p codesigning`) and run **exactly one** of the two mutually exclusive packaging commands below:

- **Signed (preferred when a local `Developer ID Application` identity exists):** pass `CSC_NAME="<Name> (<TeamID>)"` **without** the `"Developer ID Application: "` prefix (electron-builder rejects `CSC_NAME` values that include the prefix) so Hardened Runtime and `desktop/build/entitlements.mac.plist` are verified under a real signature:
  ```sh
  CSC_NAME="<Name> (<TeamID>)" sh scripts/package-mac.sh && \
  codesign --verify --deep --strict --verbose=2 desktop/dist/mac-arm64/Wovra.app && \
  for t in desktop/dist/mac-arm64/Wovra.app \
           desktop/dist/mac-arm64/Wovra.app/Contents/Resources/bin/wovrad \
           desktop/dist/mac-arm64/Wovra.app/Contents/Resources/bin/wovra; do
    info="$(codesign -dvv "$t" 2>&1)" && \
      printf '%s\n' "$info" | grep -Eq '^Authority=Developer ID Application:' && \
      printf '%s\n' "$info" | grep -Eq 'flags=.*runtime' && \
      printf '%s\n' "$info" | grep -Eq '^TeamIdentifier=<TeamID>$' || exit 1
  done
  ```
- **Unsigned (only when no local Developer ID identity is installed):**
  ```sh
  sh scripts/package-mac.sh
  ```

Then run G5 fuse readback and isolated packaged app smoke on the resulting `desktop/dist/` before cleaning up:

```sh
WOVRA_APP_DIST=desktop/dist ./scripts/node desktop/scripts/verify-g5-shell.mjs
./scripts/node desktop/scripts/smoke-packaged-mac.mjs
rm -rf desktop/dist
```

Confirm:
- Signed local build (when `CSC_NAME` was used): `codesign --verify --deep --strict` exits 0, and `Wovra.app`, `wovrad`, and `wovra` all report `Authority=Developer ID Application:`, `flags=...runtime`, and the same `TeamIdentifier`.
- `verify-g5-shell.mjs`: `electron-fuse-config: PASS`, `electron-fuse-readback: PASS`, `desktop-unit-tests: PASS`, `mac-entitlements-manifest: PASS`, and check `mac-entitlement-exceptions` (if `desktop/build/entitlements.mac.plist` changed, verify under a real Developer ID signature).
- `smoke-packaged-mac.mjs`: `WOVRA_PACKAGED_SMOKE={"ok":true,...}` verifying `Info.plist` `CFBundleShortVersionString` and bundled `wovra --version` == `X.Y.Z`, bundled `wovrad` executable path + `0` `WOVRA_TEST_FAKE` strings + live RPC/PTY checks, `0` leftover processes, and untouched host Keychain.
- `desktop/dist` is removed and `git status -s` is clean.

## 5. Merge, Tag, Push & Verify GitHub Release

After explicit user authorization to publish:

1. Merge the verified release branch into `main` (prefer `--ff-only` when linear). If merging into `main` introduces any code change or non-fast-forward merge commit, re-run Section 4 verification on `main` before tagging. Confirm `git status -s` is empty, `main` HEAD is the exact verified commit, and `desktop/package.json` version equals `X.Y.Z`.
2. Create the annotated tag and atomically push both `refs/heads/main` and `refs/tags/vX.Y.Z` in a single interlocked command (`&&` + `--atomic`) so tag creation failure or a rejected `main` push stops immediately and never pushes a tag alone (`.github/workflows/release.yml` triggers on any `v*` tag regardless of `main` ancestry and `--clobber`s an existing release of the same tag):

```sh
git tag -a "vX.Y.Z" -m "Release vX.Y.Z" && \
  git push --atomic origin refs/heads/main "refs/tags/vX.Y.Z"
```

3. Monitor `.github/workflows/release.yml` (3 jobs: `macos-arm64`, `windows-x64`, `publish-release`):

```sh
gh run list --repo asecond001/Wovra --workflow release.yml --limit 3
gh run view <run-id> --repo asecond001/Wovra
gh release view "vX.Y.Z" --repo asecond001/Wovra
```

Confirm:
- `macos-arm64`: when releasing signed + notarized macOS builds, verify in the step logs that `Verify macOS signature & notarization` actually ran and passed `codesign --verify --deep --strict`, matching `TeamIdentifier`, `xcrun stapler validate`, and `spctl --assess` (rather than skipping because signing/notarization secrets were unset).
- `windows-x64`: passes Rust tests/clippy (`--exclude wovra-ffi`) and produces `Wovra-Setup-X.Y.Z.exe` + `latest.yml`.
- `publish-release`: verifies tag == `desktop/package.json` version and SHA-512/size of all artifacts in `latest-mac.yml` and `latest.yml`, and publishes `Wovra-X.Y.Z-arm64.dmg`, `Wovra-X.Y.Z-arm64-mac.zip`, `latest-mac.yml`, `Wovra-Setup-X.Y.Z.exe`, `latest.yml`, and `.blockmap` files.

## Failure Recovery

- If `macos-arm64` or `windows-x64` fails after tagging, fix on `main`. Prefer cutting a patch version `vX.Y.(Z+1)` if the release was already published; only delete/re-push an unpublished tag if the user explicitly approves.
- Never bypass failing signature, notarization, fuse, or test checks to force a release.
