"""Authentication boundary tests against a fake manager; no host operations."""
from pathlib import Path
import sys
import threading
import unittest

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import priv_manager as app


class FakeManager:
    mutex = threading.RLock()

    def state(self):
        return {"fixture": True}


class LocalApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app.make_app(
            FakeManager(), "http://testserver", "fixture-token", read_only=True,
        ))
        self.addCleanup(self.client.close)

    def test_root_serves_ui_with_restrictive_csp(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Priv Manager", response.text)
        self.assertIn("default-src 'none'", response.headers["content-security-policy"])

    def test_header_shows_svg_logo_mark(self):
        response = self.client.get("/")
        self.assertIn('class="logo" aria-hidden="true"><svg', response.text)
        self.assertNotIn('class="logo">P<', response.text)

    def test_unauthenticated_api_is_rejected(self):
        self.assertEqual(self.client.get("/api/state").status_code, 401)
        self.assertEqual(self.client.get("/api/health").status_code, 401)

    def test_authenticated_health_does_not_probe_manager(self):
        response = self.client.get("/api/health", headers={
            "Authorization": "Bearer fixture-token",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["app"], "priv-manager")
        self.assertTrue(response.json()["read_only"])

    def test_foreign_origin_is_rejected(self):
        response = self.client.get("/api/state", headers={
            "Authorization": "Bearer fixture-token", "Origin": "https://example.invalid",
        })
        self.assertEqual(response.status_code, 403)

    def test_authenticated_read_only_state(self):
        response = self.client.get("/api/state", headers={
            "Authorization": "Bearer fixture-token",
        })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["read_only"])
        self.assertTrue(response.json()["fixture"])

    def test_read_only_cannot_post(self):
        response = self.client.post("/api/operation", json={"action": "unused"}, headers={
            "Authorization": "Bearer fixture-token", "Origin": "http://testserver",
        })
        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main()
