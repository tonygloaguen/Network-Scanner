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
            for suffix in ("html", "svg", "json", "csv", "md", "markdown", "MD"):
                path = Path(temp) / ("demo." + suffix)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["--demo", "--export", str(path)]), 0)
                self.assertGreater(path.stat().st_size, 100)
            scan.assert_not_called()
            report = json.loads((Path(temp) / "demo.json").read_text())
            self.assertEqual(report["profile"], "demo")

    def test_import_json_exports_markdown_offline_and_preserves_exit_status(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            patch("hardscanner.__main__.run_scan") as scan,
            patch.dict("sys.modules", {"hardscanner.gui": None}),
        ):
            source = Path(temp) / "saved.json"
            target = Path(temp) / "saved.md"
            for partial, cancelled, exit_code in [(False, False, 0), (True, False, 2), (True, True, 130)]:
                with self.subTest(partial=partial, cancelled=cancelled):
                    result = ScanResult(
                        hosts=[Host("192.0.2.7", hostname="serveurtest")],
                        finished_at="2026-12-04T10:00:00+00:00",
                        partial=partial,
                        cancelled=cancelled,
                    )
                    source.write_text(json.dumps(result.to_dict()), encoding="utf-8")
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(main(["--import-json", str(source), "--export", str(target)]), exit_code)
                    report = target.read_text(encoding="utf-8")
                    self.assertIn("192.0.2.7", report)
                    self.assertIn("serveurtest", report)
                    self.assertEqual(json.loads(source.read_text(encoding="utf-8")), result.to_dict())
            scan.assert_not_called()

    def test_invalid_export_extension_is_explained_without_writing_a_file(self):
        with tempfile.TemporaryDirectory() as temp, patch("hardscanner.__main__.run_scan") as scan:
            path = Path(temp) / "report.unknown"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["--demo", "--export", str(path)]), 1)
            self.assertIn(".md", stderr.getvalue())
            self.assertFalse(path.exists())
            scan.assert_not_called()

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
        with patch("hardscanner.workflow.read_neighbors", return_value=neighbors):
            enrich_result(report, [])
        self.assertEqual(len(report.hosts), 1)
        self.assertEqual(report.hosts[0].status, "observed")
        self.assertEqual(report.hosts[0].mac, neighbors[0].mac)


if __name__ == "__main__":
    unittest.main()
