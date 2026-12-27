#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"
EXTRA=()
if [[ "$(uname -s)" == Darwin ]]; then
    # No Developer ID identity or notarization; PyInstaller may apply the
    # technical ad-hoc signature required by the platform.
    EXTRA=(--windowed --osx-bundle-identifier io.github.rgnldo.priv-manager)
fi
"$PYTHON" -m PyInstaller --clean --noconfirm --onedir --name priv-manager \
    --paths "$ROOT/app" --hidden-import priv_manager \
    --collect-all fastapi --collect-all uvicorn --collect-all yaml \
    --distpath build/frozen --workpath build/pyinstaller --specpath build \
    "${EXTRA[@]}" packaging/entry.py
