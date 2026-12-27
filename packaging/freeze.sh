#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"
EXTRA=()
if [[ "$(uname -s)" == Darwin ]]; then
    : "${MACOS_SIGNING_IDENTITY:?Developer ID Application identity required}"
    EXTRA=(--windowed --osx-bundle-identifier io.github.rgnldo.priv-manager
           --codesign-identity "$MACOS_SIGNING_IDENTITY"
           --osx-entitlements-file "$ROOT/packaging/entitlements.plist")
fi
"$PYTHON" -m PyInstaller --clean --noconfirm --onedir --name priv-manager \
    --paths "$ROOT/app" --hidden-import priv_manager \
    --collect-all fastapi --collect-all uvicorn --collect-all yaml \
    --distpath build/frozen --workpath build/pyinstaller --specpath build \
    "${EXTRA[@]}" packaging/entry.py
