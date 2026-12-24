#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode="${1:-signed}"
[[ "$mode" == signed || "$mode" == --unsigned ]] || { echo 'usage: package.sh [--unsigned]' >&2; exit 1; }
version=$(awk -F': ' '$1 == "Version" {print $2}' packaging/DEBIAN/control)
[[ "$version" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]] || { echo 'invalid package version' >&2; exit 1; }
stage=build/package-stage
rm -rf "$stage"
mkdir -p "$stage/Applications" "$stage/Library/LaunchDaemons" "$stage/usr/bin" \
         "$stage/usr/share/shiro-injector" "$stage/usr/share/doc/com.shiro.injector" "$stage/DEBIAN"
cp -R packaging/DEBIAN/. "$stage/DEBIAN/"
cp -R build/ios/ShiroInjector.app "$stage/Applications/"
cp build/ios/shiroinjectord build/ios/shiroinjectorctl build/ios/shiroinjectorkick "$stage/usr/bin/"
cp packaging/com.shiro.injector.daemon.plist "$stage/Library/LaunchDaemons/"
cp resources/roots.pem "$stage/usr/share/shiro-injector/roots.pem"
cp LICENSE NOTICE README.md THIRD_PARTY_NOTICES.md "$stage/usr/share/doc/com.shiro.injector/"
cp -R LICENSES "$stage/usr/share/doc/com.shiro.injector/"
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/DEBIAN/postinst" "$stage/DEBIAN/prerm" "$stage/DEBIAN/postrm" \
          "$stage/Applications/ShiroInjector.app/ShiroInjector" \
          "$stage/usr/bin/shiroinjectord" "$stage/usr/bin/shiroinjectorctl" "$stage/usr/bin/shiroinjectorkick"
if [[ "$mode" != --unsigned ]]; then
    signer="${SI_LDID:-${SI_TC:?set SI_TC to the ios toolchain bin directory}/ldid}"
    [[ -x "$signer" ]] || { echo "missing signer $signer" >&2; exit 1; }
    "$signer" -Spackaging/app-entitlements.plist "$stage/Applications/ShiroInjector.app/ShiroInjector"
    "$signer" -S "$stage/usr/bin/shiroinjectord"
    "$signer" -S "$stage/usr/bin/shiroinjectorctl"
    "$signer" -S "$stage/usr/bin/shiroinjectorkick"
fi
output="build/ShiroInjector-v${version}.deb"
[[ "$mode" != --unsigned ]] || output="build/ShiroInjector-v${version}-unsigned.deb"
output="${SI_PACKAGE_OUTPUT:-$output}"
dpkg-deb --root-owner-group -Zgzip --build "$stage" "$output" >/dev/null
"${SI_PYTHON:-python3}" scripts/verify_package.py "$output" "$mode"
printf '%s\n' "$output"
