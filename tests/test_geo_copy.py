"""Regression check for the scope of Tor country claims in the panel."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import priv_manager as app


class GeoCopyTests(unittest.TestCase):
    def test_tor_country_is_tied_to_the_probed_ip(self):
        source = (Path(__file__).resolve().parents[1] / "app/priv_manager.py").read_text()
        self.assertIn("Geolocalização estimada do IP testado", source)
        self.assertIn("IP '+esc(geo?.ip||seen.ip||'indisponível')", source)
        self.assertIn("Tor pode escolher outra saída para cada destino", source)

    def test_online_country_from_another_exit_is_not_attributed_to_probe(self):
        with patch.object(app, "exit_country", return_value=None), \
             patch.object(app, "country_cache", return_value=(None, "")), \
             patch.object(app, "ONLINE_COUNTRY", True), \
             patch.object(app, "country_sample", return_value={
                 "ip": "192.42.116.44", "country": "NL", "source": "country.is",
             }):
            geo, note = app.identify_country(Path("/unused"), 12345, "109.70.100.15")
        self.assertIsNone(geo)
        self.assertIn("outra saída", note)

    def test_online_country_for_same_probe_ip_is_retained(self):
        expected={"ip": "109.70.100.15", "country": "AT", "source": "country.is"}
        with patch.object(app, "exit_country", return_value=None), \
             patch.object(app, "country_cache", return_value=(None, "")), \
             patch.object(app, "ONLINE_COUNTRY", True), \
             patch.object(app, "country_sample", return_value=expected):
            geo, _ = app.identify_country(Path("/unused"), 12345, expected["ip"])
        self.assertEqual(geo, expected)

    def test_dbip_download_has_enough_time_for_arti(self):
        """Baixar ~4,5 MB pelo Arti levou ~31 s no teste real.

        O limite antigo (25/27 s) falhava sempre e deixava o painel sem
        bandeira/país no Arti até a próxima tentativa, uma hora depois.
        """
        captured = {}
        def fake_run(argv, timeout=30, check=True):
            captured["argv"] = list(argv)
            captured["timeout"] = timeout
            raise app.CurlFailure(28, "tempo esgotado no teste")
        with patch.object(app, "run", side_effect=fake_run), \
             patch.object(app, "tool", return_value="/usr/bin/curl"), \
             patch.object(app, "_GEO_RETRY", {}):
            data, _ = app.country_cache(Path("/tmp"), "185.220.101.177", 19150, retry=True)
        self.assertIsNone(data)
        argv = captured["argv"]
        self.assertGreaterEqual(int(argv[argv.index("--max-time") + 1]), 60)
        self.assertGreaterEqual(captured["timeout"], 60)

    def test_manual_country_retry_is_forwarded(self):
        with patch.object(app, "exit_country", return_value=None), \
             patch.object(app, "country_cache", return_value=(None, "")) as cache, \
             patch.object(app, "ONLINE_COUNTRY", False):
            app.identify_country(Path("/unused"), 19150, "8.8.8.8", retry=True)
        cache.assert_called_once_with(Path("/unused"), "8.8.8.8", 19150, retry=True)


if __name__ == "__main__":
    unittest.main()
