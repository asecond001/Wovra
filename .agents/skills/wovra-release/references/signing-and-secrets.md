# Wovra Signing & CI Secrets Reference

Read this reference only when setting up a new signing host, rotating expired certificates/API keys, or onboarding Windows code signing. Do not overwrite working GitHub Secrets during routine releases.

## 1. Inspect Current Status

```sh
# GitHub Actions secrets configured on the repo (names & update timestamps only)
gh secret list --repo asecond001/Wovra

# Local macOS signing identities & Gatekeeper status
security find-identity -v -p codesigning
spctl --status
```

## 2. macOS Developer ID Signing (`MAC_CSC_LINK`, `MAC_CSC_KEY_PASSWORD`)

- **Required certificate type:** **`Developer ID Application`** (issued by Apple Developer Portal for distribution outside the Mac App Store).
- **Common trap:** Do **not** export or upload an `Apple Development` or `Apple Distribution` certificate — `codesign` / `release.yml` requires `Authority=Developer ID Application:` and `TeamIdentifier` consistency across `Wovra.app`, `wovrad`, and `wovra`.
- **Creating / installing locally:**
  1. Generate a CSR in Keychain Access (`Certificate Assistant -> Request a Certificate From a Certificate Authority`), upload it on Apple Developer Portal -> Certificates -> `+` -> **Developer ID Application**, and download the `.cer`.
  2. Import the `.cer` into `login.keychain-db` (`security import <file>.cer -k ~/Library/Keychains/login.keychain-db` or double-click).
  3. Confirm `security find-identity -v -p codesigning` lists a valid `"Developer ID Application: <Name> (<TeamID>)"` with matching private key.
- **Exporting for GitHub Actions:**
  1. In Keychain Access -> `login` -> `My Certificates`, select **`Developer ID Application: ...`** (expand it to verify the private key is attached), right-click -> **Export** as `.p12`, and set a strong password.
  2. Never print the base64 output or password to logs/chat. Upload directly via `gh secret set` after explicit user approval:

```sh
base64 -i /path/to/developer-id-application.p12 | tr -d '\n' | gh secret set MAC_CSC_LINK --repo asecond001/Wovra
# Then set MAC_CSC_KEY_PASSWORD interactively or via stdin without echoing to terminal history
```

## 3. Apple Notarization (`APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER`)

Recommended setup is App Store Connect API Key notarization (already wired in `.github/workflows/release.yml` `macos-arm64`):

1. In App Store Connect -> Users and Access -> Integrations -> App Store Connect API, create a Team Key with **Developer** (or App Manager / Admin) role and download `AuthKey_<KEY_ID>.p8` (one-time download).
2. Set the three GitHub Secrets:
   - `APPLE_API_KEY_P8`: full PEM contents of `AuthKey_<KEY_ID>.p8` (must include `-----BEGIN PRIVATE KEY-----`; `release.yml` also accepts legacy `APPLE_API_KEY` if it contains `BEGIN PRIVATE KEY`)
   - `APPLE_API_KEY_ID`: Key ID (`[A-Za-z0-9_-]+`)
   - `APPLE_API_ISSUER`: Issuer UUID from the API Keys page
3. `.github/workflows/release.yml` also accepts `MAC_CSC_NAME` as an alternative signing identity selector and Apple ID notarization (`APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID`):
   - It fails fast if notarization secrets are configured without `MAC_CSC_LINK`/`MAC_CSC_NAME`.
   - Do **not** configure both App Store Connect API Key and Apple ID notarization secrets simultaneously: `release.yml` validates both sets, and `app-builder-lib` currently prioritizes Apple ID when both are present.
   - If neither signing nor notarization secrets are set, `release.yml` falls back to an unsigned/unnotarized build and still publishes the release, so verify secret presence before tagging and confirm the CI `Verify macOS signature & notarization` log actually ran `codesign`, `xcrun stapler validate`, and `spctl --assess`.

## 4. Windows Code Signing (`WIN_CSC_LINK`, `WIN_CSC_KEY_PASSWORD` or Azure Trusted Signing)

- Until Windows signing is configured, `windows-x64` in `.github/workflows/release.yml` still builds and uploads an unsigned `Wovra-Setup-X.Y.Z.exe` + `latest.yml`.
- **Traditional `.pfx` / OV-EV certificate path:** set `WIN_CSC_LINK` (base64 `.pfx`) and `WIN_CSC_KEY_PASSWORD`, and configure `desktop/package.json` `build.win.signtoolOptions.publisherName` to match the certificate subject so `verify-g5-shell.mjs` (`updater-windows-publisher-config`) passes.
- **Azure Trusted Signing path:** configure `build.win.azureSignOptions` (including `publisherName`) in `desktop/package.json` and update `.github/workflows/release.yml` `windows-x64` with Azure OIDC / credentials.
- After enabling Windows signing, verify `signtool verify /pa` on the produced installer and confirm `app-update.yml` enforces publisher signature verification (`verifyUpdateCodeSignature !== false`).
