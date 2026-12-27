"""UX copy and control behavior checks for the embedded panel."""
from pathlib import Path
import unittest


SOURCE = (Path(__file__).resolve().parents[1] / "app/priv_manager.py").read_text()


class UxCopyTests(unittest.TestCase):
    def test_primary_pages_are_not_buried_in_overflow(self):
        top_nav = SOURCE.split("const topPages=", 1)[1].split(";", 1)[0]
        self.assertIn("['connection','Conexão']", top_nav)
        self.assertIn("['diagnosis','Diagnóstico']", top_nav)
        self.assertIn("['overview','Visão geral']", top_nav)
        self.assertNotIn("'Sistema'", top_nav)

    def test_apps_page_has_no_misleading_filter(self):
        self.assertNotIn('<option value="all">Todos</option>', SOURCE)
        self.assertIn("heading('Aplicativos DNS'", SOURCE)
        self.assertIn("const psiCard='psiphon'.includes", SOURCE)

    def test_theme_choice_persists_and_respects_system_preference(self):
        self.assertIn("localStorage.getItem('pm-theme')", SOURCE)
        self.assertIn("localStorage.setItem('pm-theme'", SOURCE)
        self.assertIn("prefers-color-scheme: light", SOURCE)
        self.assertIn('aria-pressed', SOURCE.split("id=\"theme\"", 1)[1][:120])

    def test_removed_filter_control_is_no_longer_bound(self):
        self.assertNotIn("$('filter').onchange", SOURCE)


if __name__ == "__main__":
    unittest.main()
