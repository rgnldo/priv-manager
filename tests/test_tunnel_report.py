"""Tunnel status semantics without touching the host network."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import priv_manager as app


class TunnelReportTests(unittest.TestCase):
    def test_active_session_is_ready_but_not_a_kill_switch(self):
        with tempfile.TemporaryDirectory() as directory:
            tunnel = app.TransparentTunnel.__new__(app.TransparentTunnel)
            tunnel.root = Path(directory)
            tunnel.installed = lambda scope: scope == app.FX_SCOPE
            tunnel.load = lambda: {
                "phase": "active", "scope": app.FX_SCOPE, "dev": "pmtfixture",
                "process": {"pid": 101}, "guard": {"pid": 102},
            }
            with patch.object(app, "MAC", False), patch.object(app, "tool", return_value=None), \
                 patch.object(app.Path, "is_char_device", return_value=False), \
                 patch.object(app, "proc_identity", side_effect=lambda pid: {"pid": pid}):
                report = tunnel.report()
            self.assertTrue(report["active"])
            self.assertTrue(report["ready"])
            self.assertIn("não há kill switch", report["reason"])

    def test_recovery_pending_is_not_ready(self):
        with tempfile.TemporaryDirectory() as directory:
            tunnel = app.TransparentTunnel.__new__(app.TransparentTunnel)
            tunnel.root = Path(directory)
            tunnel.installed = lambda scope: scope == app.FX_SCOPE
            tunnel.load = lambda: {"phase": "preparing", "scope": app.FX_SCOPE,
                                   "dev": "pmtfixture", "process": None, "guard": None}
            with patch.object(app, "MAC", False), patch.object(app, "tool", return_value=None), \
                 patch.object(app.Path, "is_char_device", return_value=False):
                report = tunnel.report()
            self.assertFalse(report["active"])
            self.assertFalse(report["ready"])


if __name__ == "__main__":
    unittest.main()
