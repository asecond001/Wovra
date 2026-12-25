#!/bin/sh
# Builds (if needed), signs, and uploads Wovra to TestFlight using an
# App Store Connect API Key (.p8).
#
# Mode 1 (Manual Apple Distribution .p12 + App Store profile, no login keychain pollution):
#   ASC_KEY_PATH=/path/to/key.p8 ASC_KEY_ID=<id> ASC_ISSUER_ID=<issuer> \
#   APPLE_P12_PATH=/path/to/dist.p12 APPLE_P12_PASSWORD_FILE=/path/to/pass.txt \
#   APPLE_PROFILE_NAME="Wovra App Store" \
#   scripts/upload-testflight.sh
#
# Mode 2 (Xcode Cloud Signing, requires API Key with Cloud Signing permission):
#   ASC_KEY_PATH=/path/to/key.p8 ASC_KEY_ID=<id> ASC_ISSUER_ID=<issuer> \
#   scripts/upload-testflight.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
opts="$root/ios/ExportOptions.plist"
tmp_dir=$(mktemp -d)
cleanup() {
  if [ -n "${orig_keychains:-}" ]; then
    # shellcheck disable=SC2086
    security list-keychains -d user -s $orig_keychains 2>/dev/null || true
  fi
  if [ -n "${ephemeral_kc:-}" ]; then
    security delete-keychain "$ephemeral_kc" 2>/dev/null || true
  fi
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

if [ -n "${APPLE_P12_PATH:-}" ] && [ -n "${APPLE_P12_PASSWORD_FILE:-}" ]; then
  orig_keychains=$(security list-keychains -d user | tr -d '"' | tr '\n' ' ')
  ephemeral_kc="$tmp_dir/build.keychain-db"
  kc_pass=$(openssl rand -hex 24)
  export LEG_PASS=$(openssl rand -hex 24)
  export P12_PASS=$(tr -d '\r\n' < "$APPLE_P12_PASSWORD_FILE")

  openssl pkcs12 -in "$APPLE_P12_PATH" -nodes -passin env:P12_PASS -out "$tmp_dir/bundle.pem"
  openssl pkcs12 -export -in "$tmp_dir/bundle.pem" -out "$tmp_dir/legacy.p12" \
    -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -passout env:LEG_PASS
  rm -f "$tmp_dir/bundle.pem"

  security create-keychain -p "$kc_pass" "$ephemeral_kc"
  security set-keychain-settings -lut 1800 "$ephemeral_kc"
  security unlock-keychain -p "$kc_pass" "$ephemeral_kc"
  security import "$tmp_dir/legacy.p12" -k "$ephemeral_kc" -P "$LEG_PASS" \
    -T /usr/bin/codesign -T /usr/bin/security -T /usr/bin/productbuild >/dev/null
  rm -f "$tmp_dir/legacy.p12"
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kc_pass" "$ephemeral_kc" >/dev/null
  # shellcheck disable=SC2086
  security list-keychains -d user -s "$ephemeral_kc" $orig_keychains
  unset P12_PASS LEG_PASS

  archive="$root/ios/build/Wovra-Dist.xcarchive"
  export_dir="$root/ios/build/ExportDist"
  rm -rf "$archive" "$export_dir"
  mkdir -p "$export_dir"

  xcodebuild archive \
    -project "$root/ios/Wovra.xcodeproj" \
    -scheme Wovra \
    -configuration Release \
    -destination 'generic/platform=iOS' \
    -archivePath "$archive" \
    -derivedDataPath "$root/ios/build/DerivedDataDist" \
    DEVELOPMENT_TEAM=PLDKGC2B26 \
    CODE_SIGN_STYLE=Manual \
    CODE_SIGN_IDENTITY="Apple Distribution" \
    PROVISIONING_PROFILE_SPECIFIER="${APPLE_PROFILE_NAME:-Wovra App Store}" \
    OTHER_CODE_SIGN_FLAGS="--keychain $ephemeral_kc" \
    COMPILER_INDEX_STORE_ENABLE=NO

  xcodebuild -exportArchive \
    -archivePath "$archive" \
    -exportOptionsPlist "$opts" \
    -exportPath "$export_dir"

  ipa=$(find "$export_dir" -maxdepth 1 -name '*.ipa' | head -n 1)
  mkdir -p "$tmp_dir/keys"
  install -m 600 "$ASC_KEY_PATH" "$tmp_dir/keys/AuthKey_${ASC_KEY_ID}.p8"
  API_PRIVATE_KEYS_DIR="$tmp_dir/keys" \
    xcrun altool --upload-app --type ios --file "$ipa" \
      --apiKey "$ASC_KEY_ID" --apiIssuer "$ASC_ISSUER_ID" --output-format json
  exit 0
fi

archive="$root/ios/build/Wovra.xcarchive"
export_dir="$root/ios/build/Export"
if [ ! -d "$archive" ]; then
  xcodebuild archive \
    -project "$root/ios/Wovra.xcodeproj" \
    -scheme Wovra \
    -configuration Release \
    -destination 'generic/platform=iOS' \
    -archivePath "$archive" \
    -allowProvisioningUpdates
fi

exec xcodebuild -exportArchive \
  -archivePath "$archive" \
  -exportOptionsPlist "$opts" \
  -exportPath "$export_dir" \
  -allowProvisioningUpdates \
  -authenticationKeyPath "$ASC_KEY_PATH" \
  -authenticationKeyID "$ASC_KEY_ID" \
  -authenticationKeyIssuerID "$ASC_ISSUER_ID"
