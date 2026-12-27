#!/usr/bin/env bash
# Unsigned distribution: no Apple identity, notarization or Gatekeeper claims.
set -euo pipefail
[[ "$(uname -s)" == Darwin ]] || { echo "macOS with hdiutil required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"
VERSION="$("$PYTHON" -c 'import sys;sys.path.insert(0,"app");import priv_manager;print(priv_manager.VERSION)')"
bash packaging/freeze.sh
APP="$ROOT/build/frozen/priv-manager.app"
"$PYTHON" packaging/runtime-metadata.py "$ROOT/build/macos-notices"
cp -R build/macos-notices/usr/priv-manager/licenses "$APP/Contents/Resources/"
cp NOTICE.md "$APP/Contents/Resources/"
mkdir -p dist
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT
ditto "$APP" "$STAGE/priv-manager.app"
cp NOTICE.md "$STAGE/"
ln -s /Applications "$STAGE/Applications"
DMG="$ROOT/dist/priv-manager-$VERSION-$(uname -m)-unsigned.dmg"
hdiutil create -volname priv-manager -srcfolder "$STAGE" -ov -format UDZO "$DMG"
(cd dist && shasum -a 256 "$(basename "$DMG")" > "$(basename "$DMG").sha256")
