import copy
import csv
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from hardscanner.models import Finding, Host, Network, ScanResult, Service
from hardscanner.reporting import _groups, export_csv, export_html, export_json, export_svg, topology_svg


class ReportingTests(unittest.TestCase):
    def test_longest_known_prefix_wins(self):
        result = ScanResult(
            targets=["10.0.0.0/8"],
            networks=[Network("10.2.0.0/16"), Network("10.2.3.0/24")],
            hosts=[Host("10.2.3.5"), Host("10.2.9.4"), Host("192.168.8.4")],
        )
        groups = {name: [h.ip for h in hosts] for name, _, hosts in _groups(result)}
        self.assertEqual(groups["10.2.3.0/24"], ["10.2.3.5"])
        self.assertEqual(groups["10.2.0.0/16"], ["10.2.9.4"])
        self.assertEqual(groups["Réseau indéterminé"], ["192.168.8.4"])

    def test_no_invented_mask_for_single_host(self):
        result = ScanResult(targets=["192.168.1.4"], hosts=[Host("192.168.1.4")])
        self.assertEqual(_groups(result)[0][0], "Réseau indéterminé")
        self.assertNotIn("192.168.1.0/24", topology_svg(result))

    def test_svg_is_valid_xml_with_untrusted_names(self):
        malicious = '<script>alert("bad")</script>&\x00'
        result = ScanResult(hosts=[Host("10.0.0.1", hostname=malicious, os=malicious)])
        svg = topology_svg(result)
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertNotIn("<script>", svg)
        self.assertIn("&lt;script&gt;", svg)

    def test_html_escapes_all_remote_fields_and_retains_uncertain_counts(self):
        attack = '<img src=x onerror="alert(1)">'
        result = ScanResult(
            hosts=[
                Host(
                    "10.0.0.1",
                    status="unconfirmed",
                    hostname=attack,
                    services=[Service(443, product=attack, scripts={"ssl-cert": attack})],
                    findings=[Finding(attack, evidence=attack, recommendation=attack)],
                    scripts={attack: attack},
                )
            ],
            warnings=[attack],
            commands=[["nmap", attack]],
            cancelled=True,
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            export_html(result, path)
            output = path.read_text()
        self.assertNotIn("<img src=x", output)
        self.assertIn("&lt;img src=x", output)
        self.assertIn("Non confirmé", output)
        self.assertIn("Résultat partiel", output)
        self.assertNotIn('src="https://', output)

    def test_csv_excel_formula_mitigation_and_host_without_services(self):
        result = ScanResult(
            hosts=[
                Host(
                    "10.0.0.1",
                    hostname='=HYPERLINK("bad")',
                    vendor="   @SUM(1)",
                    services=[Service(80, product="+cmd")],
                ),
                Host("10.0.0.2"),
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            export_csv(result, path)
            raw = path.read_bytes()
            with path.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.reader(handle, delimiter=";"))
        self.assertNotIn(b"\r\r\n", raw, "CSV record separators must not be translated twice on Windows.")
        self.assertEqual(raw.count(b"\r\n"), 3)
        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[1][1].startswith("'="))
        self.assertTrue(rows[1][4].startswith("'"))
        self.assertEqual(rows[1][11], "'+cmd")
        self.assertEqual(rows[2][0], "10.0.0.2")
        self.assertEqual(len(rows[0]), len(rows[2]))

    def test_json_round_trip_and_svg_export(self):
        original = ScanResult(
            targets=["10.0.0.0/24"],
            hosts=[Host("10.0.0.1", services=[Service(22, version="9.8")], findings=[Finding("Test")])],
            networks=[Network("10.0.0.0/24")],
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            export_json(original, path)
            restored = ScanResult.from_dict(json.loads(path.read_text()))
            self.assertEqual(restored, original)
            path = Path(directory) / "map.svg"
            export_svg(original, path)
            ET.parse(path)

    def test_many_hosts_get_more_rows_not_overlapping_cards(self):
        result = ScanResult(targets=["10.0.0.0/24"], hosts=[Host(f"10.0.0.{i}") for i in range(1, 21)])
        root = ET.fromstring(topology_svg(result))
        self.assertGreater(int(root.attrib["height"]), 1000)
        cards = [node for node in root.iter() if node.tag.endswith("rect") and node.get("width") == "336"]
        self.assertEqual(len(cards), 20)
        positions = {(node.get("x"), node.get("y")) for node in cards}
        self.assertEqual(len(positions), 20)

    def test_identity_sources_and_hardware_are_distinct_and_escaped_in_all_exports(self):
        attack = '<script>alert("identity")</script>'
        host = Host(
            "10.0.0.1",
            os="Debian GNU/Linux",
            os_source=attack,
            hardware="Raspberry Pi (probable)",
            hardware_source=attack,
            services=[Service(22, os_type=attack)],
        )
        result = ScanResult(hosts=[host])
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            csv_path = Path(directory) / "report.csv"
            export_html(result, html_path)
            export_csv(result, csv_path)
            output = html_path.read_text()
            with csv_path.open(encoding="utf-8-sig", newline="") as handle:
                row = next(csv.DictReader(handle, delimiter=";"))
        svg = topology_svg(result)
        ET.fromstring(svg)
        for document in (output, svg):
            self.assertNotIn("<script>", document)
            self.assertIn("&lt;script&gt;", document)
            self.assertIn("Debian GNU/Linux", document)
            self.assertIn("Raspberry Pi (probable)", document)
            self.assertNotIn("0 %", document)
            self.assertNotIn("100 %", document)
        self.assertIn("Source du système", output)
        self.assertIn("Source du matériel", output)
        self.assertEqual(row["OS"], "Debian GNU/Linux")
        self.assertEqual(row["Correspondance empreinte Nmap (%)"], "")
        self.assertEqual(row["Source OS"], attack)
        self.assertEqual(row["Matériel estimé"], "Raspberry Pi (probable)")
        self.assertEqual(row["Source matériel"], attack)
        self.assertEqual(row["OS annoncé par le service"], attack)

    def test_fingerprint_percentage_and_csv_formula_protection_on_identity_fields(self):
        host = Host(
            "10.0.0.1",
            os="Linux 6.x",
            os_accuracy=96,
            os_source="Empreinte Nmap",
            hardware="=malicious()",
            hardware_source="@formula",
        )
        result = ScanResult(hosts=[host])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            export_csv(result, path)
            with path.open(encoding="utf-8-sig", newline="") as handle:
                row = next(csv.DictReader(handle, delimiter=";"))
        self.assertEqual(row["Correspondance empreinte Nmap (%)"], "96")
        self.assertEqual(row["Matériel estimé"], "'=malicious()")
        self.assertEqual(row["Source matériel"], "'@formula")
        self.assertIn("Nmap 96 %", topology_svg(result))

    def test_demo_svg_discloses_fictitious_data_without_changing_map_dimensions(self):
        result = ScanResult(hosts=[Host("10.0.0.1")])
        normal_svg = topology_svg(result)
        result.profile = "demo"
        demo_svg = topology_svg(result)
        self.assertIn("DÉMONSTRATION · DONNÉES FICTIVES", demo_svg)
        self.assertNotIn("DONNÉES FICTIVES", normal_svg)
        self.assertEqual(ET.fromstring(normal_svg).attrib, ET.fromstring(demo_svg).attrib)

    def test_partial_timeout_and_cached_neighbor_are_explicit(self):
        host = Host("10.0.0.1", status="observed")
        host.timed_out = True
        result = ScanResult(hosts=[host], finished_at="2026-12-03T18:00:00+00:00")
        result.partial = True
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            csv_path = Path(directory) / "report.csv"
            export_html(result, html_path)
            export_csv(result, csv_path)
            output = html_path.read_text()
            with csv_path.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.reader(handle, delimiter=";"))
        self.assertIn("Cache voisin", output)
        self.assertIn("Résultat partiel", output)
        self.assertIn("Inventaire incomplet pour cet équipement", output)
        self.assertEqual(rows[1][-2:], ["Oui", "Oui"])

    def test_shared_mac_exports_correlate_old_reports_without_mutating_identity(self):
        host = Host(
            "192.0.2.7",
            mac="02:00:00:00:00:01",
            vendor="Raspberry Pi Foundation",
            os="Linux (déclaré précédemment)",
            os_source="Source conservée",
            hardware="Raspberry Pi (interface réseau)",
            hardware_source="Constructeur MAC : Raspberry Pi Foundation ; modèle non déterminé",
            services=[Service(22, os_type="Other system")],
        )
        result = ScanResult(
            hosts=[host, Host("192.0.2.9", status="observed", mac="02-00-00-00-00-01")],
            finished_at="2026-12-03T18:00:00+00:00",
        )
        original = copy.deepcopy(result)
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            csv_path = Path(directory) / "report.csv"
            json_path = Path(directory) / "report.json"
            export_html(result, html_path)
            export_csv(result, csv_path)
            export_json(result, json_path)
            output = html_path.read_text()
            with csv_path.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle, delimiter=";"))
            restored = ScanResult.from_dict(json.loads(json_path.read_text()))
        svg = topology_svg(result)
        self.assertEqual(result, original, "Exporting must not mutate displayed observations.")
        self.assertEqual(restored.hosts[0].os, original.hosts[0].os)
        self.assertEqual(restored.hosts[0].os_source, original.hosts[0].os_source)
        self.assertEqual(restored.hosts[0].hardware, "")
        self.assertEqual(restored.hosts[0].mac_shared_with, ["192.0.2.9"])
        self.assertEqual(restored.hosts[0].mac_shared_count, 1)
        self.assertEqual(restored.hosts[1].status, "observed")
        self.assertIn("Constructeur MAC observé", output)
        self.assertNotIn("Nom / fabricant", output)
        for document in (output, svg):
            self.assertIn("MAC partagée · 2 IP observées", document)
            self.assertIn("192.0.2.9", document)
            self.assertIn("ni un conflit", document)
        self.assertIn("Cache voisin", output)
        self.assertIn("CACHE VOISIN", svg)
        self.assertEqual(rows[0]["MAC également observée pour"], "192.0.2.9")
        self.assertEqual(rows[0]["Nombre d’autres IP partageant la MAC"], "1")
        self.assertIn("ne permet pas d’identifier le matériel", rows[0]["Limite d’attribution MAC"])

    def test_shared_mac_metadata_escapes_vendor_and_has_bounded_peers(self):
        attack = '<script>alert("mac")</script>'
        result = ScanResult(hosts=[Host(f"192.0.2.{i}", mac="02:00:00:00:00:01", vendor=attack) for i in range(1, 41)])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            export_html(result, path)
            output = path.read_text()
            path = Path(directory) / "report.csv"
            export_csv(result, path)
            with path.open(encoding="utf-8-sig", newline="") as handle:
                row = next(csv.DictReader(handle, delimiter=";"))
        svg = topology_svg(result)
        ET.fromstring(svg)
        for document in (output, svg):
            self.assertIn("MAC partagée · 40 IP observées", document)
            self.assertNotIn("<script>", document)
            self.assertIn("&lt;script&gt;", document)
            self.assertIn("et 7 autre(s) IP", document)
        self.assertEqual(row["Nombre d’autres IP partageant la MAC"], "39")
        self.assertEqual(len(row["MAC également observée pour"].split(", ")), 32)
        self.assertIn("et 7 autre(s) IP", row["Limite d’attribution MAC"])

    def test_conflicting_printer_signals_are_prominent_without_losing_raw_fingerprint(self):
        from hardscanner.identity import identify_host, os_conflict_summary

        host = Host(
            "192.0.2.40",
            os="Linux 3.2 - 4.14",
            os_accuracy=100,
            os_source="Empreinte TCP/IP Nmap",
            services=[
                Service(631, name="ipp"),
                Service(
                    137,
                    protocol="udp",
                    name="netbios-ns",
                    product="Microsoft Windows netbios-ns",
                    os_type="Windows",
                    cpes=["cpe:/o:microsoft:windows"],
                ),
                Service(
                    161,
                    protocol="udp",
                    name="snmp",
                    product="HP ETHERNET MULTI-ENVIRONMENT",
                    scripts={"snmp-sysdescr": "HP ETHERNET MULTI-ENVIRONMENT"},
                ),
            ],
        )
        identify_host(host)
        summary = os_conflict_summary(host)
        self.assertIn("OS à confirmer", summary)
        self.assertIn("Linux", summary)
        self.assertIn("Windows", summary)
        self.assertIn("HP", host.hardware)
        result = ScanResult(hosts=[host])
        original = copy.deepcopy(result)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            export_html(result, path)
            output = path.read_text()
            path = Path(directory) / "report.csv"
            export_csv(result, path)
            with path.open(encoding="utf-8-sig", newline="") as handle:
                row = next(csv.DictReader(handle, delimiter=";"))
            path = Path(directory) / "report.json"
            export_json(result, path)
            restored = ScanResult.from_dict(json.loads(path.read_text()))
        svg = topology_svg(result)
        inventory = output.split("<h2>Inventaire</h2>", 1)[1].split("</table>", 1)[0]
        self.assertIn(summary, inventory)
        self.assertNotIn("Linux 3.2 - 4.14", inventory)
        self.assertIn("Observation OS conservée", output)
        self.assertIn("Linux 3.2 - 4.14", output)
        self.assertIn("correspondance d’empreinte Nmap : 100 %", output)
        ET.fromstring(svg)
        self.assertIn(summary, svg)
        self.assertIn("Observation OS conservée : Linux 3.2 - 4.14", svg)
        self.assertEqual(row["OS"], summary)
        self.assertEqual(row["Contradiction OS"], summary)
        self.assertEqual(row["Observation OS conservée"], "Linux 3.2 - 4.14")
        self.assertEqual(row["Correspondance empreinte Nmap (%)"], "100")
        self.assertEqual(restored.hosts[0].os, "Linux 3.2 - 4.14")
        self.assertEqual(restored.hosts[0].os_accuracy, 100)
        self.assertEqual(result, original)


if __name__ == "__main__":
    unittest.main()
