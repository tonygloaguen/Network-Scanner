"""Nmap XML import metadata and model-validation regressions, without I/O."""

import unittest

from hardscanner.importing import import_nmap_xml
from hardscanner.models import ScanResult

_HOST = '<host><status state="up" reason="echo-reply"/><address addr="192.0.2.1" addrtype="ipv4"/></host>'


class NmapImportTests(unittest.TestCase):
    def test_successful_scan_preserves_utc_metadata_and_valid_hosts(self):
        result = import_nmap_xml(
            '<nmaprun start="1704067200">'
            + _HOST
            + '<runstats><finished time="1704067260" exit="success"/></runstats></nmaprun>'
        )
        self.assertEqual(result.started_at, "2024-01-01T00:00:00+00:00")
        self.assertEqual(result.finished_at, "2024-01-01T00:01:00+00:00")
        self.assertEqual(result.profile, "import")
        self.assertFalse(result.partial)
        self.assertEqual(result.hosts[0].ip, "192.0.2.1")
        self.assertEqual(result.hosts[0].status, "up")
        self.assertEqual(result.targets, [])
        self.assertIn("périmètre et couverture non déterminés", result.warnings[0])
        self.assertEqual(ScanResult.from_dict(result.to_dict()), result)

    def test_nmap_failure_preserves_completed_hosts_but_marks_partial(self):
        result = import_nmap_xml(
            "<nmaprun>"
            + _HOST
            + '<runstats><finished exit="error" errormsg="Interface unavailable"/></runstats></nmaprun>'
        )
        self.assertTrue(result.partial)
        self.assertEqual(len(result.hosts), 1)
        self.assertTrue(any("Interface unavailable" in warning for warning in result.warnings))

    def test_missing_completion_summary_is_partial(self):
        result = import_nmap_xml("<nmaprun>" + _HOST + "</nmaprun>")
        self.assertTrue(result.partial)
        self.assertEqual(result.started_at, "")
        self.assertEqual(result.finished_at, "")
        self.assertTrue(any("runstats/finished absent" in warning for warning in result.warnings))

    def test_unknown_completion_state_cannot_be_called_successful(self):
        result = import_nmap_xml('<nmaprun><runstats><finished time="1704067200"/></runstats></nmaprun>')
        self.assertTrue(result.partial)
        self.assertTrue(any("réussite du scan" in warning for warning in result.warnings))

    def test_timed_out_host_marks_otherwise_successful_scan_partial(self):
        result = import_nmap_xml(
            "<nmaprun>"
            + _HOST.replace("<host>", '<host timedout="true">')
            + '<runstats><finished exit="success"/></runstats></nmaprun>'
        )
        self.assertTrue(result.partial)
        self.assertTrue(result.hosts[0].timed_out)
        self.assertTrue(any("Délai hôte" in warning for warning in result.warnings))

    def test_invalid_timestamps_stay_empty_without_inventing_current_dates(self):
        for value in ("", "not-a-date", "nan", "inf", "-1", "99999999999999999999999"):
            with self.subTest(value=value):
                result = import_nmap_xml(
                    f'<nmaprun start="{value}"><runstats><finished time="{value}" exit="success"/></runstats></nmaprun>'
                )
                self.assertEqual(result.started_at, "")
                self.assertEqual(result.finished_at, "")

    def test_successful_empty_scan_is_accepted(self):
        result = import_nmap_xml('<nmaprun><runstats><finished time="1704067200" exit="success"/></runstats></nmaprun>')
        self.assertEqual(result.hosts, [])
        self.assertFalse(result.partial)

    def test_bad_xml_and_entities_are_rejected(self):
        for xml in (
            "<nmaprun><host>",
            "<unrelated/>",
            '<!DOCTYPE nmaprun [<!ENTITY x "hello">]><nmaprun/>',
        ):
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                import_nmap_xml(xml)

    def test_import_cannot_bypass_shared_model_limits(self):
        invalid_hosts = [
            _HOST + _HOST,
            _HOST.replace("</host>", '<os><osmatch name="Unknown" accuracy="1000"/></os></host>'),
            _HOST.replace(
                "</host>",
                '<ports><port portid="22" protocol="not-a-protocol"><state state="open"/></port></ports></host>',
            ),
        ]
        for host_xml in invalid_hosts:
            with self.subTest(host_xml=host_xml), self.assertRaises(ValueError):
                import_nmap_xml("<nmaprun>" + host_xml + "</nmaprun>")


if __name__ == "__main__":
    unittest.main()
