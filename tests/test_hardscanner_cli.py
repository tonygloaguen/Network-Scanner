import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hardscanner.__main__ import enrich_result, main
from hardscanner.models import Host, ScanResult


class CliTests(unittest.TestCase):
    def test_demo_exports_without_network_or_tk(self):
        with tempfile.TemporaryDirectory() as temp, patch("hardscanner.__main__.run_scan") as scan:
            for suffix in ("html", "svg", "json", "csv"):
                path = Path(temp) / ("demo." + suffix)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["--demo", "--export", str(path)]), 0)
                self.assertGreater(path.stat().st_size, 100)
            scan.assert_not_called()
            report = json.loads((Path(temp) / "demo.json").read_text())
            self.assertEqual(report["profile"], "demo")

    def test_scan_requires_explicit_target(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            main(["--scan"])
        self.assertEqual(exc.exception.code, 2)

    def test_cache_does_not_confirm_silent_ip(self):
        report = ScanResult(targets=["192.0.2.0/24"], hosts=[Host("192.0.2.4", status="unconfirmed")])
        neighbors = [
            Host("192.0.2.4", status="observed", mac="02:00:00:00:00:04"),
            Host("198.51.100.1", status="observed"),
        ]
        with patch("hardscanner.__main__.read_neighbors", return_value=neighbors):
            enrich_result(report, [])
        self.assertEqual(len(report.hosts), 1)
        self.assertEqual(report.hosts[0].status, "observed")
        self.assertEqual(report.hosts[0].mac, neighbors[0].mac)


if __name__ == "__main__":
    unittest.main()
