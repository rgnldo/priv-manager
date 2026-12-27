#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]] || exit 1
PYTHON="${PYTHON:-python3}"
VERSION="$("$PYTHON" -c 'import sys;sys.path.insert(0,"app");import priv_manager;print(priv_manager.VERSION)')"
bash packaging/freeze.sh
APPDIR="$ROOT/build/priv-manager.AppDir"
[[ ! -e "$APPDIR" ]] || { echo "Use a clean build directory" >&2; exit 1; }
mkdir -p "$APPDIR/usr/priv-manager" dist
cp -a build/frozen/priv-manager/. "$APPDIR/usr/priv-manager/"
cp packaging/AppRun "$APPDIR/"
chmod +x "$APPDIR/AppRun"
cp packaging/priv-manager.desktop packaging/priv-manager.png "$APPDIR/"
ln -s priv-manager.png "$APPDIR/.DirIcon"
cp NOTICE.md "$APPDIR/"
"$PYTHON" packaging/runtime-metadata.py "$APPDIR"
TOOL="${APPIMAGETOOL:-$ROOT/build/appimagetool-x86_64.AppImage}"
if [[ ! -f "$TOOL" ]]; then
    curl --fail --location --retry 3 \
      https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage \
      --output "$TOOL"
fi
echo "e8c1169c4af66c3184d7ee110713d4be04befe671fa358e2c1591ee840553b03  $TOOL" | sha256sum --check
chmod +x "$TOOL"
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" "$APPDIR" \
    "$ROOT/dist/priv-manager-$VERSION-x86_64.AppImage"
(cd dist && sha256sum "priv-manager-$VERSION-x86_64.AppImage" > "priv-manager-$VERSION-x86_64.AppImage.sha256")
