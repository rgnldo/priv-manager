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
command -v zsyncmake >/dev/null || { echo "Instale zsync para gerar o índice de atualização do AppManager" >&2; exit 1; }
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" \
    -u "gh-releases-zsync|rgnldo|priv-manager|latest|*x86_64.AppImage.zsync" "$APPDIR" \
    "$ROOT/dist/priv-manager-$VERSION-x86_64.AppImage"
zsyncmake -u "https://github.com/rgnldo/priv-manager/releases/download/v$VERSION/priv-manager-$VERSION-x86_64.AppImage" \
    -o "$ROOT/dist/priv-manager-$VERSION-x86_64.AppImage.zsync" \
    "$ROOT/dist/priv-manager-$VERSION-x86_64.AppImage"
# AppManager 4.0.2 still requires the legacy SHA-1 header even though
# zsyncmake 0.8 writes File-Hash: SHA-256. Keep both; do not modify the
# binary checksum table after the blank line.
"$PYTHON" - "$ROOT/dist/priv-manager-$VERSION-x86_64.AppImage" <<'PY'
import hashlib
from pathlib import Path
import sys

image = Path(sys.argv[1])
index = Path(str(image) + ".zsync")
header, body = index.read_bytes().split(b"\n\n", 1)
# zsyncmake 0.6.2 (Ubuntu 22.04 runner) writes SHA-1 only; zsyncmake 0.8
# writes File-Hash: SHA-256 only. Accept either, and add SHA-1 when missing.
if b"\nSHA-1:" not in header and b"\nFile-Hash: SHA-256:" not in header:
    raise SystemExit("Cabeçalho zsync inesperado")
additions = b""
if b"\nSHA-1:" not in header:
    digest = hashlib.sha1(image.read_bytes()).hexdigest().encode()
    additions += b"\nSHA-1: " + digest
if b"\nFile-Hash: SHA-256:" not in header:
    digest = hashlib.sha256(image.read_bytes()).hexdigest().encode()
    additions += b"\nFile-Hash: SHA-256:" + digest
if additions:
    index.write_bytes(header + additions + b"\n\n" + body)
PY
# appimagetool may also write a relative-URL index in the working directory.
rm -f "$ROOT/priv-manager-$VERSION-x86_64.AppImage.zsync"
(cd dist && sha256sum "priv-manager-$VERSION-x86_64.AppImage" > "priv-manager-$VERSION-x86_64.AppImage.sha256")
