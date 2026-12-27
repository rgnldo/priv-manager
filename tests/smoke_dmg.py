"""Smoke-test the unsigned macOS DMG without starting the web server."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    raise SystemExit("Execute este teste em um Mac.")

image = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="priv-manager-dmg-") as directory:
    mount = Path(directory) / "mounted"
    mount.mkdir()
    subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint",
                    str(mount), str(image)], check=True, capture_output=True, timeout=60)
    try:
        binary = mount / "priv-manager.app/Contents/MacOS/priv-manager"
        version = subprocess.run([str(binary), "--version"], check=True,
                                 capture_output=True, text=True, timeout=30).stdout
        assert "Priv Manager" in version, version
        catalog = subprocess.run([str(binary), "--catalog"], check=True,
                                 capture_output=True, text=True, timeout=30).stdout
        assert json.loads(catalog)["applications"]
    finally:
        subprocess.run(["hdiutil", "detach", str(mount)], check=True,
                       capture_output=True, timeout=60)
print("macOS DMG CLI smoke test passed.")
