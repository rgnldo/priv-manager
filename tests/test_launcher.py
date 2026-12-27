import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("priv_manager_entry", ROOT / "packaging/entry.py")
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "priv-manager"
        self.environment = patch.dict(os.environ, {"XDG_STATE_HOME": self.temp.name})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        command = [sys.executable, str(ROOT / "tests/fixture_panel.py"),
                   "--fixture-version", entry.app.VERSION]
        self.command_patch = patch.object(entry, "server_command", return_value=command)
        self.command_patch.start()
        self.addCleanup(self.command_patch.stop)
        self.addCleanup(self.cleanup_session)

    def invoke(self, *args):
        output = io.StringIO()
        with patch.object(sys, "argv", ["priv-manager", *args]), contextlib.redirect_stdout(output):
            result = entry.main()
        return result, output.getvalue()

    def cleanup_session(self):
        path = self.directory / "session.json"
        if path.exists():
            state = entry.load_state(path)
            if entry.health(state):
                self.invoke("--stop")

    def test_start_reopen_status_and_graceful_stop(self):
        code, output = self.invoke("--serve", "--read-only", "--no-country")
        self.assertEqual(code, 0)
        self.assertTrue(output.startswith("file://"))
        state = entry.load_state(self.directory / "session.json")
        self.assertNotIn(state["token"], output)
        code, second = self.invoke("--serve")
        self.assertEqual(output, second)
        self.assertEqual(entry.load_state(self.directory / "session.json")["identity"], state["identity"])
        code, status = self.invoke("--status")
        self.assertTrue(json.loads(status)["read_only"])
        self.assertNotIn(state["token"], status)
        self.assertEqual(self.invoke("--stop")[0], 0)
        self.assertEqual(self.invoke("--status")[0], 1)

    def test_default_launch_opens_browser_without_a_second_server(self):
        self.invoke("--serve")
        state = entry.load_state(self.directory / "session.json")
        with patch.object(entry, "open_panel") as browser:
            self.assertEqual(self.invoke()[0], 0)
            browser.assert_called_once_with(self.directory / "open.html")
        self.assertEqual(entry.load_state(self.directory / "session.json")["identity"], state["identity"])

    def test_sensitive_files_are_private(self):
        self.invoke("--serve")
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        for name in ("session.json", "open.html", "server.log"):
            self.assertEqual(stat.S_IMODE((self.directory / name).stat().st_mode), 0o600)

    def test_read_only_request_does_not_reuse_writable_session(self):
        self.invoke("--serve")
        with self.assertRaisesRegex(entry.app.Problem, "permite alterações"):
            self.invoke("--serve", "--read-only")

    def test_new_version_gracefully_replaces_old_session_and_preserves_read_only(self):
        old = entry.app.VERSION
        with patch.object(entry.app, "VERSION", "fixture-old"), \
             patch.object(entry, "server_command", return_value=[
                 sys.executable, str(ROOT / "tests/fixture_panel.py"),
                 "--fixture-version", "fixture-old",
             ]):
            self.invoke("--serve", "--read-only", "--no-country")
        before = entry.load_state(self.directory / "session.json")
        with patch.object(entry, "stop_session", wraps=entry.stop_session) as stop:
            self.invoke("--serve")
            stop.assert_called_once_with(before)
        after = entry.load_state(self.directory / "session.json")
        self.assertNotEqual(before["identity"], after["identity"])
        self.assertTrue(entry.health(after)["read_only"])
        self.assertTrue(after["no_country"])
        self.assertEqual(entry.health(after)["version"], old)

    def test_upgrade_refuses_to_start_if_tun_recovery_is_pending(self):
        with patch.dict(os.environ, {"XDG_DATA_HOME": self.temp.name}):
            root = Path(self.temp.name) / "priv-manager/oci"
            root.mkdir(parents=True)
            root.parent.chmod(0o700)
            (root / "transparent-tunnel.json").write_text("{}")
            with patch.object(entry, "start_session") as start:
                with self.assertRaisesRegex(entry.app.Problem, "recuperação de TUN/DNS pendente"):
                    self.invoke("--serve")
                start.assert_not_called()

    def test_stop_does_not_signal_unverified_process(self):
        with patch.object(entry, "health", return_value={}), patch.object(os, "kill") as kill:
            with self.assertRaises(entry.app.Problem):
                entry.stop_session({"identity": {"pid": os.getpid()}})
            kill.assert_not_called()

    def test_status_without_session_does_not_start_server(self):
        with patch.object(entry, "start_session") as start:
            self.assertEqual(self.invoke("--status")[0], 1)
            start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
