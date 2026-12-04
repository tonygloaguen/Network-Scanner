import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from hardscanner.models import Host, ScanOptions
from hardscanner.scanner import (
    _NmapStream,
    build_commands,
    parse_nmap_xml,
    resolve_nmap,
    run_scan,
    validate_ports,
    validate_targets,
)


def xml_host(status='reason="user-set"', ports="", extra=""):
    return (
        f'<nmaprun><host><status state="up" {status}/>'
        f'<address addr="192.0.2.10" addrtype="ipv4"/><ports>{ports}</ports>{extra}</host></nmaprun>'
    )


class TargetTests(unittest.TestCase):
    def test_normalizes_and_deduplicates(self):
        self.assertEqual(validate_targets("192.168.3.8/24, 192.168.3.1;192.168.3.0/25"), ["192.168.3.0/24"])

    def test_rejects_shell_and_nmap_options(self):
        for value in ("--script=vuln", "192.168.1.1;id", "example.com", "::1", "192.168.1.1$(id)"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_targets(value)

    def test_range_limit_counts_union(self):
        self.assertEqual(validate_targets("10.0.0.0/20 10.0.0.1"), ["10.0.0.0/20"])
        for value in ("10.0.0.0/19", "10.0.0.0/20 10.1.0.0/24"):
            with self.assertRaises(ValueError):
                validate_targets(value)

    def test_ports(self):
        self.assertEqual(validate_ports("22, 80,443,8000-8100,22"), "22,80,443,8000-8100")
        for value in ("0", "65536", "100-10", "22 --script vuln", "T:80", "80,"):
            with self.assertRaises(ValueError):
                validate_ports(value)


class CommandTests(unittest.TestCase):
    def test_default_version_intensity_and_no_host_deadline(self):
        command = build_commands(ScanOptions("192.0.2.1", ports="1-65535"), privileged=False)[0]
        self.assertNotIn("--host-timeout", command)
        self.assertNotIn("--version-light", command)
        self.assertEqual(command[command.index("--version-intensity") + 1], "7")

    def test_host_deadline_and_version_intensity_apply_to_both_protocols(self):
        options = ScanOptions("192.0.2.1", udp=True, host_timeout=600, version_intensity=9)
        for command in build_commands(options, privileged=True):
            self.assertEqual(command[command.index("--host-timeout") + 1], "600s")
            self.assertEqual(command[command.index("--version-intensity") + 1], "9")

    def test_all_option_types_and_ranges_are_checked(self):
        invalid: dict[str, list[object]] = {
            "host_timeout": [-1, 86401, True, "300"],
            "version_intensity": [-1, 10, True, 2.5, "7"],
            "timeout": [0, 86401, True, "900"],
            "profile": [[], 42],
            "nmap_path": ["", "nmap\x00", 1],
            "audit": [1, "false"],
            "udp": [1, None],
            "skip_discovery": [0, "true"],
            "os_detection": [1],
            "traceroute": ["false"],
        }
        for name, values in invalid.items():
            for value in values:
                options = ScanOptions("192.0.2.1")
                setattr(options, name, value)
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    build_commands(options, privileged=True)

    def test_thorough_scans_whole_target_without_ping(self):
        commands = build_commands(ScanOptions("192.0.2.0/24", profile="thorough"), privileged=False)
        self.assertEqual(len(commands), 1)
        self.assertIn("-Pn", commands[0])
        self.assertIn("192.0.2.0/24", commands[0])
        self.assertIn("-sT", commands[0])

    def test_no_privileged_flags_silently_removed(self):
        for flag in ("os_detection", "udp", "traceroute"):
            options = ScanOptions("192.0.2.1")
            setattr(options, flag, True)
            with self.assertRaises(ValueError):
                build_commands(options, privileged=False)

    def test_udp_has_separate_port_selection(self):
        commands = build_commands(ScanOptions("192.0.2.1", ports="443", udp=True), privileged=True)
        self.assertEqual(len(commands), 2)
        self.assertEqual(commands[0][commands[0].index("-p") + 1], "443")
        self.assertIn("53", commands[1][commands[1].index("-p") + 1].split(","))
        self.assertNotIn("-sT", commands[1])

    def test_audit_has_no_broad_vuln_category(self):
        command = build_commands(ScanOptions("192.0.2.1", audit=True), privileged=False)[0]
        scripts = command[command.index("--script") + 1].split(",")
        self.assertIn("smb-protocols", scripts)
        self.assertIn("smb-vuln-ms17-010", scripts)
        self.assertNotIn("vuln", scripts)

    def test_traceroute_uses_supported_scan_type(self):
        command = build_commands(ScanOptions("192.0.2.1", traceroute=True), privileged=True)[0]
        self.assertIn("-sS", command)
        self.assertNotIn("-sT", command)


class ParserTests(unittest.TestCase):
    def test_full_xml_rejects_more_than_4096_hosts(self):
        host = '<host><address addr="192.0.2.1" addrtype="ipv4"/></host>'
        with self.assertRaisesRegex(ValueError, "4 096 équipements"):
            parse_nmap_xml("<nmaprun>" + host * 4097 + "</nmaprun>")

    def test_user_set_does_not_confirm_host(self):
        ports = '<port protocol="tcp" portid="443"><state state="filtered" reason="no-response"/></port>'
        host = parse_nmap_xml(xml_host(ports=ports))[0]
        self.assertEqual(host.status, "unconfirmed")
        self.assertEqual(host.services[0].state, "filtered")

    def test_router_prohibition_does_not_confirm_host(self):
        ports = (
            '<port protocol="tcp" portid="443">'
            '<state state="filtered" reason="admin-prohibited" reason_ip="192.0.2.1"/></port>'
        )
        self.assertEqual(parse_nmap_xml(xml_host(ports=ports))[0].status, "unconfirmed")

    def test_closed_port_is_evidence(self):
        ports = '<port protocol="tcp" portid="443"><state state="closed" reason="conn-refused"/></port>'
        self.assertEqual(parse_nmap_xml(xml_host(ports=ports))[0].status, "up")

    def test_summary_closed_ports_are_evidence(self):
        ports = '<extraports state="closed" count="1000"><extrareasons reason="reset" count="1000"/></extraports>'
        self.assertEqual(parse_nmap_xml(xml_host(ports=ports))[0].status, "up")

    def test_summary_icmp_from_unknown_sender_does_not_confirm(self):
        ports = (
            '<extraports state="closed" count="20">'
            '<extrareasons reason="port-unreach" count="20" proto="udp"/></extraports>'
        )
        self.assertEqual(parse_nmap_xml(xml_host(ports=ports))[0].status, "unconfirmed")

    def test_host_timeout_is_retained_without_inventing_presence(self):
        host = parse_nmap_xml(xml_host().replace("<host>", '<host timedout="true">'))[0]
        self.assertTrue(host.timed_out)
        self.assertEqual(host.status, "unconfirmed")
        self.assertTrue(any("incomplet" in evidence for evidence in host.evidence))

    def test_structured_data_preserved(self):
        ports = """<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.25" tunnel="ssl"><cpe>cpe:/a:nginx:nginx:1.25</cpe></service>
        <script id="ssl-cert" output="certificate details"/></port>"""
        extra = """<hostnames><hostname name="server.lab"/></hostnames>
        <os><osmatch name="Linux" accuracy="97"><osclass type="general purpose"/></osmatch></os>
        <hostscript><script id="smb-protocols" output="3.1.1"/></hostscript>
        <trace><hop ttl="1" ipaddr="192.0.2.1" rtt="1.5"/></trace>"""
        host = parse_nmap_xml(xml_host(ports=ports, extra=extra))[0]
        self.assertEqual((host.status, host.hostname, host.os, host.os_accuracy), ("up", "server.lab", "Linux", 97))
        self.assertEqual(host.services[0].cpes, ["cpe:/a:nginx:nginx:1.25"])
        self.assertEqual(host.services[0].tunnel, "ssl")
        self.assertEqual(host.hops[0]["ipaddr"], "192.0.2.1")
        self.assertEqual(host.scripts["smb-protocols"], "3.1.1")

    def test_rejects_untrusted_xml_entities(self):
        with self.assertRaises(ValueError):
            parse_nmap_xml('<!DOCTYPE nmaprun [<!ENTITY x "hello">]><nmaprun/>')


class ExecutionTests(unittest.TestCase):
    def fake_nmap(self, folder, body):
        executable = Path(folder) / "fake-nmap"
        executable.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        executable.chmod(0o755)
        return str(executable)

    def streaming_nmap(self, folder, ending):
        return self.fake_nmap(
            folder,
            """import sys, time
from pathlib import Path
report = Path(sys.argv[sys.argv.index("-oX") + 1]).open("w")
report.write(
    '<nmaprun><host><status state="up" reason="syn-ack"/>'
    '<address addr="192.0.2.10" addrtype="ipv4"/>'
    '<hostnames><hostname name="original"/></hostnames>'
    '<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>'
    '<service name="https"/><script id="ssl-cert" output="original output"/></port></ports></host>'
)
report.flush()
"""
            + ending,
        )

    def test_delayed_xml_publishes_independent_cumulative_snapshots(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.streaming_nmap(
                folder,
                """time.sleep(0.5)
report.write(
    '<host><status state="up" reason="arp-response"/>'
    '<address addr="192.0.2.11" addrtype="ipv4"/></host></nmaprun>'
)
report.close()
""",
            )
            snapshots = []

            def receive(hosts):
                snapshots.append(hosts)
                if len(hosts) == 1:
                    hosts[0].hostname = "mutated callback snapshot"
                    hosts[0].services[0].scripts["ssl-cert"] = "mutated nested snapshot"

            result = run_scan(
                ScanOptions("192.0.2.10,192.0.2.11", nmap_path=program),
                lambda *_: None,
                threading.Event(),
                on_hosts=receive,
            )
            self.assertEqual([len(snapshot) for snapshot in snapshots], [1, 2])
            self.assertEqual(snapshots[1][0].hostname, "original")
            self.assertEqual(snapshots[1][0].services[0].scripts["ssl-cert"], "original output")
            self.assertEqual(result.hosts[0].hostname, "original")
            self.assertEqual(result.hosts[0].services[0].scripts["ssl-cert"], "original output")
            self.assertEqual([host.ip for host in result.hosts], ["192.0.2.10", "192.0.2.11"])
            self.assertFalse(result.partial)

    def test_cancellation_keeps_complete_host_from_first_stage(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.streaming_nmap(
                folder,
                """report.write(
    '<host><status state="up" reason="arp-response"/>'
    '<address addr="192.0.2.11" addrtype="ipv4"/>'
)
report.flush()
time.sleep(30)
""",
            )
            cancellation = threading.Event()
            result = run_scan(
                ScanOptions("192.0.2.10,192.0.2.11", nmap_path=program),
                lambda *_: None,
                cancellation,
                on_hosts=lambda _hosts: cancellation.set(),
            )
            self.assertTrue(result.cancelled)
            self.assertTrue(result.partial)
            self.assertEqual([host.ip for host in result.hosts], ["192.0.2.10"])

    def test_timeout_keeps_complete_host_from_first_stage(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.streaming_nmap(folder, "time.sleep(30)\n")
            result = run_scan(
                ScanOptions("192.0.2.10", nmap_path=program, timeout=1),
                lambda *_: None,
                threading.Event(),
            )
            self.assertFalse(result.cancelled)
            self.assertTrue(result.partial)
            self.assertEqual([host.ip for host in result.hosts], ["192.0.2.10"])

    def test_first_stage_error_keeps_previously_received_complete_host(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.streaming_nmap(folder, 'print("interrupted transport")\nsys.exit(1)\n')
            result = run_scan(ScanOptions("192.0.2.10", nmap_path=program), lambda *_: None, threading.Event())
            self.assertTrue(result.partial)
            self.assertEqual([host.ip for host in result.hosts], ["192.0.2.10"])
            self.assertTrue(any("interrupted transport" in item for item in result.warnings))

    def test_malformed_suffix_does_not_discard_completed_host(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.streaming_nmap(folder, "report.write('<broken></nmaprun>')\nreport.close()\n")
            result = run_scan(ScanOptions("192.0.2.10", nmap_path=program), lambda *_: None, threading.Event())
            self.assertTrue(result.partial)
            self.assertEqual([host.ip for host in result.hosts], ["192.0.2.10"])

    def test_fake_process_output_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.fake_nmap(
                folder,
                'import sys\nfrom pathlib import Path\nPath(sys.argv[sys.argv.index("-oX")+1]).write_text('
                '\'<nmaprun><host><status state="up" reason="arp-response"/>'
                '<address addr="192.0.2.10" addrtype="ipv4"/></host>'
                '<runstats><finished exit="success"/></runstats></nmaprun>\')\n',
            )
            events = []
            result = run_scan(
                ScanOptions("192.0.2.10", nmap_path=program), lambda *x: events.append(x), threading.Event()
            )
            self.assertEqual(result.hosts[0].status, "up")
            self.assertTrue(result.finished_at)
            self.assertTrue(events)

    def test_cancellation_reaps_process(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.fake_nmap(folder, "import time\ntime.sleep(30)\n")
            event = threading.Event()
            timer = threading.Timer(0.25, event.set)
            timer.start()
            try:
                result = run_scan(ScanOptions("192.0.2.10", nmap_path=program), lambda *_: None, event)
            finally:
                timer.cancel()
            self.assertTrue(result.cancelled)
            self.assertTrue(result.partial)
            self.assertEqual(result.hosts, [])

    def test_timeout_returns_warning(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.fake_nmap(folder, "import time\ntime.sleep(30)\n")
            result = run_scan(
                ScanOptions("192.0.2.10", nmap_path=program, timeout=1), lambda *_: None, threading.Event()
            )
            self.assertTrue(any("Délai maximum" in warning for warning in result.warnings))
            self.assertTrue(result.partial)

    def test_failed_second_stage_preserves_first_stage(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.fake_nmap(
                folder,
                """import sys
from pathlib import Path
if "-sU" in sys.argv:
    print("UDP unavailable")
    sys.exit(1)
Path(sys.argv[sys.argv.index("-oX")+1]).write_text(
    '<nmaprun><host><status state="up" reason="arp-response"/>'
    '<address addr="192.0.2.10" addrtype="ipv4"/></host></nmaprun>'
)
""",
            )
            with patch("hardscanner.scanner.is_privileged", return_value=True):
                result = run_scan(
                    ScanOptions("192.0.2.10", nmap_path=program, udp=True), lambda *_: None, threading.Event()
                )
            self.assertTrue(result.partial)
            self.assertEqual(result.hosts[0].status, "up")
            self.assertTrue(any("UDP unavailable" in warning for warning in result.warnings))
            self.assertEqual(len(result.commands), 2)

    def test_invalid_second_xml_preserves_first_stage(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.fake_nmap(
                folder,
                """import sys
from pathlib import Path
xml = (
    '<nmaprun><host><status state="up" reason="arp-response"/>'
    '<address addr="192.0.2.10" addrtype="ipv4"/></host></nmaprun>'
)
Path(sys.argv[sys.argv.index("-oX")+1]).write_text('broken XML' if '-sU' in sys.argv else xml)
""",
            )
            with patch("hardscanner.scanner.is_privileged", return_value=True):
                result = run_scan(
                    ScanOptions("192.0.2.10", nmap_path=program, udp=True), lambda *_: None, threading.Event()
                )
            self.assertTrue(result.partial)
            self.assertEqual(len(result.hosts), 1)

    def test_per_host_timeout_marks_result_partial(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.fake_nmap(
                folder,
                """import sys
from pathlib import Path
Path(sys.argv[sys.argv.index("-oX")+1]).write_text(
    '<nmaprun><host timedout="true"><status state="up" reason="arp-response"/>'
    '<address addr="192.0.2.10" addrtype="ipv4"/></host></nmaprun>'
)
""",
            )
            result = run_scan(ScanOptions("192.0.2.10", nmap_path=program), lambda *_: None, threading.Event())
            self.assertTrue(result.partial)
            self.assertTrue(result.hosts[0].timed_out)
            self.assertTrue(any("192.0.2.10" in warning for warning in result.warnings))

    def test_failed_process_has_actionable_error(self):
        with tempfile.TemporaryDirectory() as folder:
            program = self.fake_nmap(folder, 'import sys\nprint("Npcap unavailable")\nsys.exit(1)\n')
            with self.assertRaisesRegex(RuntimeError, "Npcap unavailable"):
                run_scan(ScanOptions("192.0.2.10", nmap_path=program), lambda *_: None, threading.Event())


class NmapResolutionTests(unittest.TestCase):
    def test_resolves_path_first(self):
        with patch("hardscanner.scanner.shutil.which", return_value="/custom/nmap"):
            self.assertEqual(resolve_nmap(), "/custom/nmap")

    def test_explicit_missing_path_never_silently_uses_fallback(self):
        with patch("hardscanner.scanner.shutil.which", return_value=None):
            self.assertIsNone(resolve_nmap("/missing/nmap"))

    def test_windows_standard_install_without_path(self):
        with tempfile.TemporaryDirectory() as folder:
            executable = Path(folder) / "Nmap" / "nmap.exe"
            executable.parent.mkdir()
            executable.touch()
            with (
                patch("hardscanner.scanner.sys.platform", "win32"),
                patch("hardscanner.scanner.shutil.which", return_value=None),
                patch.dict("os.environ", {"PROGRAMFILES": folder}),
            ):
                self.assertEqual(resolve_nmap(), str(executable))

    def test_macos_homebrew_install_without_path(self):
        with (
            patch("hardscanner.scanner.sys.platform", "darwin"),
            patch("hardscanner.scanner.shutil.which", return_value=None),
            patch("hardscanner.scanner.Path.is_file", return_value=True),
            patch("hardscanner.scanner.os.access", return_value=True),
        ):
            self.assertEqual(resolve_nmap(), "/opt/homebrew/bin/nmap")


class StreamingParserTests(unittest.TestCase):
    def test_incomplete_host_is_not_emitted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan.xml"
            parser = _NmapStream(path)
            path.write_text('<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>')
            received: list[Host] = []
            parser.read(received.append)
            self.assertEqual(received, [])
            with path.open("a") as output:
                output.write("</host>")
            parser.read(received.append)
            self.assertEqual(len(received), 1)
            parser.read(received.append)
            self.assertEqual(len(received), 1)

    def test_entity_declaration_split_between_reads_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan.xml"
            parser = _NmapStream(path)
            path.write_text("<!DOCTYPE nmaprun [<!ENT")
            parser.read(lambda _host: None)
            with path.open("a") as output:
                output.write('ITY attack "hello">]><nmaprun/>')
            with self.assertRaisesRegex(ValueError, "entités"):
                parser.read(lambda _host: None)

    def test_xml_size_is_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan.xml"
            path.write_text(" " * 129)
            with patch("hardscanner.scanner.MAX_XML_BYTES", 128), self.assertRaisesRegex(ValueError, "volumineux"):
                _NmapStream(path).read(lambda _host: None)

    def test_report_truncation_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan.xml"
            parser = _NmapStream(path)
            path.write_text("<nmaprun>")
            parser.read(lambda _host: None)
            path.write_text("")
            with self.assertRaisesRegex(ValueError, "tronqué"):
                parser.read(lambda _host: None)


if __name__ == "__main__":
    unittest.main()
