#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
stage=build/ios/ShiroInjector.app
rm -rf "$stage"
mkdir -p "$stage"
cp build/ios/ShiroInjector "$stage/ShiroInjector"
cp packaging/Info.plist "$stage/Info.plist"
cp LICENSE NOTICE THIRD_PARTY_NOTICES.md "$stage/"
cp -R LICENSES "$stage/"
printf 'APPL????' > "$stage/PkgInfo"
cp resources/generated/icons/*.png "$stage/"
cp resources/generated/launch/*.png "$stage/"
cp resources/generated/ui/*.png "$stage/"
cp resources/art/glyph-*.png "$stage/"
chmod 755 "$stage/ShiroInjector"
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/ShiroInjector"
bash scripts/verify_app.sh "$stage"
