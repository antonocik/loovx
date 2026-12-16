"""GUI smoke test: skipped automatically when there is no display.

CI runs this under xvfb, so the whole window construction is exercised there.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

HAS_DISPLAY = bool(os.environ.get("DISPLAY")) or sys.platform in ("win32", "darwin")


@unittest.skipUnless(HAS_DISPLAY, "no display available")
class GuiSmokeTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory(prefix="vigil-gui-")
        os.environ["VIGIL_DATA_DIR"] = self._tmp.name
        for module in [name for name in sys.modules if name == "config"]:
            del sys.modules[module]
        from ui.app_window import VigilApp

        self.app = VigilApp()

    def tearDown(self) -> None:
        try:
            self.app._on_close()
        finally:
            self._tmp.cleanup()
            os.environ.pop("VIGIL_DATA_DIR", None)

    def test_window_builds_and_switches_pages(self) -> None:
        for key in ("dashboard", "scan", "quarantine", "whitelist", "history", "processes", "settings"):
            self.app._select_page(key)
            self.app.update()
        self.assertEqual(self.app.current_page, "settings")

    def test_statistics_reach_the_cards(self) -> None:
        self.app._refresh_dashboard()
        self.app.update()
        text = self.app.card_files.value_label.cget("text")
        self.assertTrue(text.replace(",", "").isdigit())


if __name__ == "__main__":
    unittest.main(verbosity=2)
