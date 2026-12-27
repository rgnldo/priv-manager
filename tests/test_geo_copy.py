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


if __name__ == "__main__":
    unittest.main()
