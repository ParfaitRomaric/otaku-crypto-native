#!/usr/bin/env bash
# Deterministic archive of a build: same input files = same archive bytes (sorted names, fixed
# owner and dates, gzip without name nor timestamp). Run on Ubuntu (GNU tar) by the release job,
# for the Android build and for the iOS build (Otaku ADR-0039 §1).
#   package.sh <android|ios> <version> <build dir holding out/ and SHA256SUMS.build>
# Output: dist/otaku-crypto-<platform>-<version>.tar.gz and its .sha256; the root folder of the
# archive is otaku-crypto-<platform>-<version>/ (read as such by the app: Gradle task on Android,
# packages/crypto/ios/fetch-binding.rb on iOS).
set -euo pipefail

platform="$1"
version="$2"
build="$3"
case "$platform" in android | ios) ;; *) echo "invalid platform: $platform" >&2; exit 1 ;; esac
# Same format as the tag checked by the workflow (no shell metacharacter can reach a path).
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-otaku\.[0-9]+)?$ ]] || {
  echo "invalid version: $version" >&2
  exit 1
}
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build="$(cd "$build" && pwd)"
name="otaku-crypto-${platform}-${version}"
mtime="@$(git -C "$here" log -1 --format=%ct)"

cd "$here"
rm -rf "dist/$name" "dist/$name.tar.gz" "dist/$name.tar.gz.sha256"
mkdir -p "dist/$name"
cp -R "$build/out/." "dist/$name/"
cp UPSTREAM.env "dist/$name/"
cp -R patches "dist/$name/"
cp "$build/SHA256SUMS.build" "dist/$name/"
# Fixed modes too: artifacts downloaded between jobs do not keep file permissions. The iOS
# framework binary is the only executable file (mode 0755, as written by build-ios.sh).
find "dist/$name" -type d -exec chmod 0755 {} +
find "dist/$name" -type f -exec chmod 0644 {} +
if [ "$platform" = ios ]; then
  chmod 0755 "dist/$name/OtakuCryptoNative.xcframework/ios-arm64/OtakuCryptoNative.framework/OtakuCryptoNative"
fi
tar --sort=name --mtime="$mtime" --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' \
  --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
  -C dist -cf - "$name" | gzip -n -9 >"dist/$name.tar.gz"
( cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256" )
cat "dist/$name.tar.gz.sha256"
