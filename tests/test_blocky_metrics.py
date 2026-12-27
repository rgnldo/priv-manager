"""Metrics parsing and panel behavior without containers or network changes."""
from collections import deque
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import priv_manager as app


class BlockyMetricsTests(unittest.TestCase):
    def test_labeled_series_and_cache_hits(self):
        raw = (b'blocky_query_total 20\n'
               b'blocky_client_response_total{response_type="blocked"} 4\n'
               b'blocky_client_response_total{response_type="resolved"} 16\n'
               b'blocky_cache_hits_total 3\n')
        self.assertEqual(app.metric_counts(raw), (20, 4, 3))

    def test_history_only_counts_deltas_from_same_blocky(self):
        samples = deque([(100.0, (20, 4, 3), "one"),
                         (120.0, (25, 5, 4), "one"),
                         (140.0, (2, 0, 0), "two")])
        result = app.dns_history(samples, 141.0, None, None, 3600, append=False)
        self.assertEqual(result["totals"], [5, 1, 1])
        self.assertIsNone(result["current"])

    def test_failed_operation_is_inline_not_an_interruption_popup(self):
        source = (Path(__file__).resolve().parents[1] / "app/priv_manager.py").read_text()
        self.assertNotIn("modal('Operação interrompida'", source)
        self.assertIn('id="banner" class="notice warn" role="alert"', source)

    def test_overview_requests_blocky_activity(self):
        source = (Path(__file__).resolve().parents[1] / "app/priv_manager.py").read_text()
        overview = source.split("else if(view==='overview'){", 1)[1].split("}else if(view==='dnsapps')", 1)[0]
        self.assertIn("activity()", overview)
        self.assertIn("['filterdns','connection','overview'].includes(view)", source)


if __name__ == "__main__":
    unittest.main()
