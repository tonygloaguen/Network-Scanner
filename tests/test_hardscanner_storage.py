"""Local persistence tests use temporary directories, never a user's home."""

import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from hardscanner.models import Host, ScanResult
from hardscanner.storage import (
    MAX_REPORT_BYTES,
    list_scans,
    load_scan,
    load_settings,
    save_scan,
    save_settings,
    state_directory,
)


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name) / "state"

    def result(self, **changes):
        result = ScanResult(
            hosts=[Host("192.168.1.1"), Host("192.168.1.2", status="observed")],
            targets=["192.168.1.0/24"],
            finished_at="2026-12-03T19:00:00+00:00",
        )
        return replace(result, **changes)

    def test_state_override_and_xdg_resolution_dont_create_files(self):
        with patch.dict(os.environ, {"HARDSCANNER_STATE_DIR": str(self.directory)}):
            self.assertEqual(state_directory(), self.directory)
            self.assertFalse(self.directory.exists())
        with (
            patch.dict(os.environ, {"HARDSCANNER_STATE_DIR": "", "XDG_STATE_HOME": str(self.directory)}),
            patch("hardscanner.storage.platform.system", return_value="Linux"),
        ):
            self.assertEqual(state_directory(), self.directory / "hardscanner")
            self.assertFalse(self.directory.exists())
        with (
            patch.dict(os.environ, {"HARDSCANNER_STATE_DIR": "", "LOCALAPPDATA": str(self.directory)}),
            patch("hardscanner.storage.platform.system", return_value="Windows"),
        ):
            self.assertEqual(state_directory(), self.directory / "HardScanner")
            self.assertFalse(self.directory.exists())
        with (
            patch.dict(os.environ, {"HARDSCANNER_STATE_DIR": "", "XDG_STATE_HOME": "relative-path"}),
            patch("hardscanner.storage.platform.system", return_value="Linux"),
            patch("hardscanner.storage.Path.home", return_value=self.directory),
        ):
            self.assertEqual(state_directory(), self.directory / ".local" / "state" / "hardscanner")

    def test_settings_whitelist_and_exact_types(self):
        path = save_settings(
            {
                "targets": "192.168.1.0/24",
                "profile": "thorough",
                "ports": "22,443",
                "nmap_path": "/usr/bin/nmap",
                "timeout": 900,
                "host_timeout": 0,
                "version_intensity": 7,
                "audit": True,
                "udp": "true",
                "os_detection": 1,
                "skip_discovery": False,
                "traceroute": True,
                "arbitrary": "ignored",
            },
            self.directory,
        )
        loaded = load_settings(self.directory)
        self.assertEqual(loaded["profile"], "thorough")
        self.assertEqual(loaded["version_intensity"], 7)
        self.assertEqual(loaded["host_timeout"], 0)
        self.assertNotIn("arbitrary", loaded)
        self.assertNotIn("udp", loaded)
        self.assertNotIn("os_detection", loaded)
        self.assertTrue(path.is_file())

    def test_bad_settings_never_block_loading(self):
        self.assertEqual(load_settings(self.directory), {})
        self.directory.mkdir()
        for content in ("{broken", "[]", '{"timeout":true,"profile":"other","version_intensity":10}', "null"):
            (self.directory / "settings.json").write_text(content, encoding="utf-8")
            self.assertEqual(load_settings(self.directory), {})
        (self.directory / "settings.json").write_bytes(b"\xff\xfe")
        self.assertEqual(load_settings(self.directory), {})

    def test_atomic_write_failure_keeps_previous_file_and_cleans_temp(self):
        path = save_settings({"targets": "192.168.1.1"}, self.directory)
        previous = path.read_bytes()
        with (
            patch("hardscanner.storage.os.replace", side_effect=OSError("replacement denied")),
            self.assertRaises(OSError),
        ):
            save_settings({"targets": "192.168.1.2"}, self.directory)
        self.assertEqual(path.read_bytes(), previous)
        self.assertEqual([p.name for p in self.directory.iterdir()], ["settings.json"])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_new_files_are_private(self):
        settings = save_settings({"audit": True}, self.directory)
        scan = save_scan(self.result(), self.directory)
        assert scan is not None
        self.assertEqual(stat.S_IMODE(settings.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(scan.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(scan.parent.stat().st_mode), 0o700)

    def test_scan_roundtrip_unique_names_and_sorted_metadata(self):
        first = save_scan(self.result(), self.directory)
        second = save_scan(self.result(cancelled=True), self.directory)
        assert first is not None and second is not None
        self.assertNotEqual(first, second)
        self.assertEqual(load_scan(first).to_dict(), self.result(started_at=load_scan(first).started_at).to_dict())
        summaries = list_scans(self.directory)
        self.assertEqual(summaries[0]["path"], str(second))
        self.assertEqual(summaries[0]["confirmed"], 1)
        self.assertTrue(summaries[0]["partial"])
        self.assertFalse(summaries[1]["partial"])

    def test_demo_does_not_create_state_or_history(self):
        self.assertIsNone(save_scan(self.result(profile="demo"), self.directory))
        self.assertFalse(self.directory.exists())
        self.assertEqual(list_scans(self.directory), [])

    def test_invalid_scan_is_not_written(self):
        with self.assertRaises(ValueError):
            save_scan(self.result(hosts=[Host("invalid IP")]), self.directory)
        self.assertFalse(self.directory.exists())

    def test_history_ignores_corruption_and_unknown_files(self):
        path = save_scan(self.result(), self.directory)
        assert path is not None
        (path.parent / "notes.json").write_text("{}", encoding="utf-8")
        path.write_text('{"hosts":[{"ip":"not-ip"}]}', encoding="utf-8")
        self.assertEqual(list_scans(self.directory), [])
        with self.assertRaises(ValueError):
            load_scan(path)

    def test_report_read_is_bounded(self):
        path = self.directory / "oversized.json"
        path.parent.mkdir()
        with path.open("wb") as stream:
            stream.truncate(MAX_REPORT_BYTES + 1)
        with self.assertRaises(ValueError):
            load_scan(path)

    def test_retention_only_removes_own_files_and_metadata_cannot_change_path(self):
        result = self.result(profile="../../outside", started_at="../../bad-name")
        first = save_scan(result, self.directory)
        assert first is not None
        unrelated = first.parent / "my-report.json"
        unrelated.write_text("keep", encoding="utf-8")
        for _ in range(31):
            save_scan(result, self.directory)
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "keep")
        self.assertFalse(first.exists())
        self.assertEqual(len(list_scans(self.directory)), 30)
        self.assertTrue(
            all(Path(item["path"]).parent == self.directory / "scans" for item in list_scans(self.directory))
        )

    def test_retention_preserves_new_scan_after_clock_moves_backwards(self):
        result = self.result()
        with patch("hardscanner.storage.datetime") as clock:
            clock.now.return_value = datetime(2099, 1, 1, tzinfo=timezone.utc)
            future_paths = [save_scan(result, self.directory) for _ in range(30)]
            clock.now.return_value = datetime(2026, 12, 3, tzinfo=timezone.utc)
            current = save_scan(result, self.directory)
        assert current is not None
        self.assertTrue(current.is_file())
        self.assertEqual(load_scan(current).to_dict(), result.to_dict())
        summaries = list_scans(self.directory)
        self.assertEqual(len(summaries), 30)
        self.assertIn(str(current), [item["path"] for item in summaries])
        self.assertEqual(sum(path is not None and path.exists() for path in future_paths), 29)

    @unittest.skipUnless(hasattr(os, "symlink"), "Symlinks unavailable")
    def test_symlinks_are_not_followed_by_history_or_settings_read(self):
        path = save_scan(self.result(), self.directory)
        assert path is not None
        external = Path(self.temporary.name) / "external.json"
        external.write_text(json.dumps(self.result().to_dict()), encoding="utf-8")
        path.unlink()
        try:
            path.symlink_to(external)
        except OSError:
            self.skipTest("Symlink creation unavailable")
        self.assertEqual(list_scans(self.directory), [])
        with self.assertRaises(ValueError):
            load_scan(path)
        settings = self.directory / "settings.json"
        settings.symlink_to(external)
        self.assertEqual(load_settings(self.directory), {})
        save_settings({"audit": True}, self.directory)
        self.assertFalse(settings.is_symlink())
        self.assertIn("hosts", json.loads(external.read_text(encoding="utf-8")))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Named pipes unavailable")
    def test_named_pipes_are_rejected_before_opening(self):
        path = Path(self.temporary.name) / "pipe.json"
        os.mkfifo(path)
        with self.assertRaises(ValueError):
            load_scan(path)

    @unittest.skipUnless(hasattr(os, "symlink"), "Symlinks unavailable")
    def test_history_does_not_follow_symlinked_state_directory(self):
        target = Path(self.temporary.name) / "actual"
        target.mkdir()
        try:
            self.directory.symlink_to(target, target_is_directory=True)
        except OSError:
            self.skipTest("Symlink creation unavailable")
        with self.assertRaises(ValueError):
            save_scan(self.result(), self.directory)
        self.assertEqual(load_settings(self.directory), {})
        self.assertEqual(list_scans(self.directory), [])


if __name__ == "__main__":
    unittest.main()
