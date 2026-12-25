#!/bin/sh
# Exports and uploads ios/build/Wovra.xcarchive to TestFlight using an
# App Store Connect API Key (.p8).
#
# Usage:
#   ASC_KEY_PATH=/path/to/AuthKey_XXXXXXXXXX.p8 \
#   ASC_KEY_ID=XXXXXXXXXX \
#   ASC_ISSUER_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
#   scripts/upload-testflight.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
archive="$root/ios/build/Wovra.xcarchive"
export_dir="$root/ios/build/Export"
opts="$root/ios/ExportOptions.plist"

if [ ! -d "$archive" ]; then
  echo "Archive not found at $archive; building Release archive first..." >&2
  xcodebuild archive \
    -project "$root/ios/Wovra.xcodeproj" \
    -scheme Wovra \
    -configuration Release \
    -destination 'generic/platform=iOS' \
    -archivePath "$archive" \
    -allowProvisioningUpdates
fi

if [ -n "${ASC_KEY_PATH:-}" ] && [ -n "${ASC_KEY_ID:-}" ] && [ -n "${ASC_ISSUER_ID:-}" ]; then
  exec xcodebuild -exportArchive \
    -archivePath "$archive" \
    -exportOptionsPlist "$opts" \
    -exportPath "$export_dir" \
    -allowProvisioningUpdates \
    -authenticationKeyPath "$ASC_KEY_PATH" \
    -authenticationKeyID "$ASC_KEY_ID" \
    -authenticationKeyIssuerID "$ASC_ISSUER_ID"
else
  echo "Tip: set ASC_KEY_PATH, ASC_KEY_ID, ASC_ISSUER_ID for headless upload, or open $archive in Xcode Organizer." >&2
  exec xcodebuild -exportArchive \
    -archivePath "$archive" \
    -exportOptionsPlist "$opts" \
    -exportPath "$export_dir" \
    -allowProvisioningUpdates
fi
