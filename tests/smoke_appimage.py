"""Smoke-test CLI and the read-only launcher in a private temporary state.

The launcher check uses --read-only so the manager does not start TUN/DNS
monitors; it starts no containers and changes no host VPN, DNS, routes or proxies.
"""
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

image = str(Path(sys.argv[1]).resolve())
index = Path(image + ".zsync")
if index.exists():
    header, _ = index.read_bytes().split(b"\n\n", 1)
    digest = hashlib.sha1(Path(image).read_bytes()).hexdigest().encode()
    assert b"SHA-1: " + digest in header.splitlines()
    assert b"File-Hash: SHA-256:" in header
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

    # Browser-first session: loopback only, read-only, no browser is opened.
    first = run("--serve", "--read-only", "--no-country").strip()
    assert first.startswith("file://") and first.endswith("/state/priv-manager/open.html"), first
    status = json.loads(run("--status"))
    assert status["ok"] and status["read_only"] and status["app"] == "priv-manager"
    assert run("--serve", "--read-only", "--no-country").strip() == first
    run("--stop")
    log = (Path(directory) / "state/priv-manager/server.log").read_text()
    assert "Painel encerrado." in log, log
    try:
        run("--status")
    except subprocess.CalledProcessError as error:
        assert error.returncode == 1
    else:
        raise AssertionError("session still reported healthy after --stop")
print("AppImage CLI and read-only launcher smoke test passed.")
