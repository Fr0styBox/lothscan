import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lothscan.cli import main


class QuickstartTests(unittest.TestCase):
    def test_demo_report_stays_offline(self):
        with tempfile.TemporaryDirectory() as tmp, patch("lothscan.cli.fetch", side_effect=AssertionError("network fetch")) as fetch_mock:
            report = Path(tmp) / "report.html"
            self.assertEqual(main(["--demo", "--format", "html", "--output", str(report)]), 0)
            self.assertIn("Offline fixture", report.read_text(encoding="utf-8"))
            fetch_mock.assert_not_called()
