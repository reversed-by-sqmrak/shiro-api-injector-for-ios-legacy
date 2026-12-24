#!/usr/bin/env bash
set -euo pipefail
stage="$1"
[ -f "$stage/Info.plist" ] || { echo "missing Info.plist" >&2; exit 1; }
[ -x "$stage/ShiroInjector" ] || { echo "missing app executable" >&2; exit 1; }
for icon in Icon.png Icon@2x.png Icon-72.png Icon-72@2x.png Icon-Small.png Icon-Small@2x.png Icon-60@2x.png Icon-76.png Icon-76@2x.png; do
    [ -f "$stage/$icon" ] || { echo "missing $icon" >&2; exit 1; }
done
for launch in Default.png Default@2x.png Default-568h@2x.png Default-Portrait~ipad.png Default-Portrait@2x~ipad.png Default-Landscape~ipad.png Default-Landscape@2x~ipad.png; do
    [ -f "$stage/$launch" ] || { echo "missing $launch" >&2; exit 1; }
done
