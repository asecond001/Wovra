#!/bin/sh
# Builds the dual-slice (iOS device arm64 + iOS Simulator arm64) XCFramework
# and regenerates UniFFI Swift bindings from crates/wovra-ffi.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out_swift="$root/ios/WovraApp/Generated"
out_headers="$root/target/wovra-ffi-headers"
out_xcfw="$root/ios/Frameworks/WovraFFI.xcframework"

export IPHONEOS_DEPLOYMENT_TARGET=17.0
if [ -x "$root/.tools/cargo/bin/cargo" ]; then
  export RUSTUP_HOME="$root/.tools/rustup"
  export CARGO_HOME="$root/.tools/cargo"
  export PATH="$root/.tools/cargo/bin:$PATH"
fi

echo "==> Building wovra-ffi host library + uniffi-bindgen"
"$root/scripts/cargo" build -p wovra-ffi --release --features bindgen

echo "==> Building wovra-ffi for aarch64-apple-ios (device)"
"$root/scripts/cargo" build -p wovra-ffi --release --target aarch64-apple-ios --lib

echo "==> Building wovra-ffi for aarch64-apple-ios-sim (simulator)"
"$root/scripts/cargo" build -p wovra-ffi --release --target aarch64-apple-ios-sim --lib

echo "==> Generating Swift bindings via uniffi-bindgen"
rm -rf "$out_swift" "$out_headers" "$out_xcfw"
mkdir -p "$out_swift" "$out_headers" "$root/ios/Frameworks"

"$root/target/release/uniffi-bindgen" generate \
  --library "$root/target/release/libwovra_ffi.dylib" \
  --language swift \
  --out-dir "$out_swift"

# The generator leaves spaces at the end of lines, which `git diff --check` refuses.
sed -i '' -e 's/[[:space:]]*$//' "$out_swift/wovra_ffi.swift"

cp "$out_swift/wovra_ffiFFI.h" "$out_headers/wovra_ffiFFI.h"
cp "$out_swift/wovra_ffiFFI.modulemap" "$out_headers/module.modulemap"
rm -f "$out_swift/wovra_ffiFFI.h" "$out_swift/wovra_ffiFFI.modulemap"

echo "==> Creating dual-slice WovraFFI.xcframework"
xcodebuild -create-xcframework \
  -library "$root/target/aarch64-apple-ios/release/libwovra_ffi.a" \
  -headers "$out_headers" \
  -library "$root/target/aarch64-apple-ios-sim/release/libwovra_ffi.a" \
  -headers "$out_headers" \
  -output "$out_xcfw"

echo "==> Verifying slices"
lipo -info "$out_xcfw/ios-arm64/libwovra_ffi.a"
lipo -info "$out_xcfw/ios-arm64-simulator/libwovra_ffi.a"
ls -la "$out_swift" "$out_xcfw"
