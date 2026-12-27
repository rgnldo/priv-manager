#!/usr/bin/env bash
# Run on a macOS host with a Developer ID Application identity in its keychain.
set -euo pipefail
[[ "$(uname -s)" == Darwin ]] || { echo "macOS/Xcode tools required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
: "${MACOS_SIGNING_IDENTITY:?Developer ID Application identity required}"
: "${APPLE_API_KEY_FILE:?Path to App Store Connect API .p8 file required}"
: "${APPLE_API_KEY_ID:?API key ID required}"
: "${APPLE_API_ISSUER:?API issuer ID required}"
[[ "$MACOS_SIGNING_IDENTITY" == "Developer ID Application:"* ]] || {
    echo "Use Developer ID Application, not ad-hoc or Apple Development" >&2; exit 1;
}
PYTHON="${PYTHON:-python3}"
VERSION="$("$PYTHON" -c 'import sys;sys.path.insert(0,"app");import priv_manager;print(priv_manager.VERSION)')"
bash packaging/freeze.sh
APP="$ROOT/build/frozen/priv-manager.app"
"$PYTHON" packaging/runtime-metadata.py "$ROOT/build/macos-notices"
cp -R build/macos-notices/usr/priv-manager/licenses "$APP/Contents/Resources/"
cp NOTICE.md "$APP/Contents/Resources/"
codesign --force --sign "$MACOS_SIGNING_IDENTITY" --options runtime \
    --entitlements packaging/entitlements.plist --timestamp "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
mkdir -p dist
ZIP="$ROOT/build/priv-manager-notarization.zip"
ditto -c -k --keepParent "$APP" "$ZIP"
# Submission failures abort; no unsigned/ad-hoc DMG is published as signed.
xcrun notarytool submit "$ZIP" --key "$APPLE_API_KEY_FILE" \
    --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER" --wait
xcrun stapler staple "$APP"
xcrun stapler validate "$APP"
spctl --assess --type execute --verbose=2 "$APP"
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT
ditto "$APP" "$STAGE/priv-manager.app"
cp NOTICE.md "$STAGE/"
ln -s /Applications "$STAGE/Applications"
DMG="$ROOT/dist/priv-manager-$VERSION-$(uname -m).dmg"
hdiutil create -volname priv-manager -srcfolder "$STAGE" -ov -format UDZO "$DMG"
codesign --force --sign "$MACOS_SIGNING_IDENTITY" --timestamp "$DMG"
xcrun notarytool submit "$DMG" --key "$APPLE_API_KEY_FILE" \
    --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER" --wait
xcrun stapler staple "$DMG"
xcrun stapler validate "$DMG"
spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG"
(cd dist && shasum -a 256 "$(basename "$DMG")" > "$(basename "$DMG").sha256")
