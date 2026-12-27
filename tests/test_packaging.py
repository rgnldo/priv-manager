from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import priv_manager as app


class PackagingTests(unittest.TestCase):
    def test_frozen_worker_command_does_not_pass_python_flags(self):
        with patch.object(sys, "frozen", True, create=True):
            self.assertEqual(
                app.self_command("--tunnel-guard", "test-id"),
                [sys.executable, "--tunnel-guard", "test-id"],
            )

    def test_source_worker_keeps_isolated_python_flags(self):
        with patch.object(sys, "frozen", False, create=True):
            result = app.self_command("--dns-guard-worker", "test-token")
        self.assertEqual(result[:3], [sys.executable, "-I", "-B"])
        self.assertEqual(result[-2:], ["--dns-guard-worker", "test-token"])

    def test_bundled_runtime_does_not_bootstrap_python(self):
        with patch.object(sys, "frozen", True, create=True), patch.object(app, "run") as run:
            self.assertEqual(app.ensure_runtime(), Path(sys.executable))
            run.assert_not_called()

    def test_host_environment_drops_injected_library_and_proxy_settings(self):
        with patch.dict(app.os.environ, {"LD_LIBRARY_PATH": "/bundle", "HTTPS_PROXY": "http://example.invalid"}):
            env = app.clean_env()
        self.assertNotIn("LD_LIBRARY_PATH", env)
        self.assertNotIn("HTTPS_PROXY", env)

    def test_bundle_cannot_execute_shell_bootstrap(self):
        with patch.object(sys, "frozen", True, create=True), \
             patch.object(sys, "argv", ["priv-manager", "--install"]), \
             patch.object(app, "refuse_root"), patch.object(app.os, "execve") as execute:
            with self.assertRaises(app.Problem):
                app.main()
            execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
