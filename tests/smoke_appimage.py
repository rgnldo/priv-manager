"""Only inert CLI commands: no server, containers, VPN, DNS or host changes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

image = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(prefix="priv-manager-smoke-") as directory:
    env = os.environ.copy()
    env.update(HOME=directory, XDG_DATA_HOME=directory + "/data",
               XDG_CONFIG_HOME=directory + "/config", XDG_STATE_HOME=directory + "/state",
               XDG_CACHE_HOME=directory + "/cache", APPIMAGE_EXTRACT_AND_RUN="1")

    def run(*args):
        return subprocess.run([image, *args], env=env, check=True, capture_output=True,
                              text=True, timeout=60).stdout

    assert "Priv Manager" in run("--version")
    assert "--read-only" in run("--help")
    assert json.loads(run("--catalog"))["applications"]
    assert not (Path(directory) / "data/priv-manager/oci").exists()
print("AppImage inert CLI smoke test passed; no network services started.")
