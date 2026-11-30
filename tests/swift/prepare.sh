#!/usr/bin/env bash
# Prepares tests/swift for `xcodebuild test` (job swift-glue), after
# `scripts/build-ios.sh aarch64-apple-ios-sim`. SwiftPM refuses sources, binary targets and
# resources outside the package folder, so the outputs of the build are copied in (never committed,
# see .gitignore). Nothing is generated here, nothing is downloaded.
#   out/OtakuCryptoNative.xcframework  -> Generated/OtakuCryptoNative.xcframework (simulator slice)
#   out/swift/*.swift                  -> Generated/swift/
#   out/include/*                      -> Generated/include/
#   upstream/bindings/matrix-sdk-crypto-ffi/fixtures/otaku/*.json (written by patches 0004 and 0006,
#   the same bytes as packages/crypto/fixtures of Otaku; the tests check their SHA-256 as the Rust
#   tests do)                          -> Tests/OtakuCryptoNativeTests/fixtures/
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$root/out"
fixtures="$root/upstream/bindings/matrix-sdk-crypto-ffi/fixtures/otaku"
generated="$here/Generated"
resources="$here/Tests/OtakuCryptoNativeTests/fixtures"
fail() { echo "$1" >&2; exit 1; }

[ -d "$out/OtakuCryptoNative.xcframework/ios-arm64-simulator/OtakuCryptoNative.framework" ] ||
  fail "no simulator slice in out/: run scripts/build-ios.sh aarch64-apple-ios-sim first"
ls "$out"/swift/*.swift >/dev/null 2>&1 || fail "no Swift glue in out/swift"
[ -f "$out/include/module.modulemap" ] || fail "no out/include/module.modulemap"

rm -rf "$generated" "$resources"
mkdir -p "$generated/swift" "$generated/include" "$resources"
cp -R "$out/OtakuCryptoNative.xcframework" "$generated/"
cp "$out"/swift/*.swift "$generated/swift/"
cp "$out"/include/* "$generated/include/"
for name in secrets-envelope-v1 recovery-envelope-v1 pin-escrow-envelope-v1 attachment-v2; do
  [ -f "$fixtures/$name.json" ] || fail "fixture $name.json missing: are the patches applied to upstream/?"
  cp "$fixtures/$name.json" "$resources/"
done
echo "glue: $(cd "$generated/swift" && ls -1 | tr '\n' ' ')"
echo "C modules: $(grep -Eo '^ *(explicit +)?module +[A-Za-z0-9_]+' "$generated/include/module.modulemap" | awk '{print $NF}' | tr '\n' ' ')"
