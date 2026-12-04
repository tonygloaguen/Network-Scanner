"""Markdown exports retain evidence and uncertainty without executable remote markup."""

import copy
import re
import tempfile
import unittest
from pathlib import Path

from hardscanner import __version__
from hardscanner.identity import identify_host
from hardscanner.models import Finding, Host, Network, ScanResult, Service
from hardscanner.reporting import export_markdown


class MarkdownReportingTests(unittest.TestCase):
    def render(self, result):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rapport.md"
            export_markdown(result, path)
            return path.read_text(encoding="utf-8")

    def test_inventory_evidence_versions_and_recommendations_are_preserved(self):
        proof = "VULNERABLE:\n  State: VULNERABLE\n  CVE-2026-12345"
        result = ScanResult(
            targets=["192.0.2.0/24"],
            profile="demo",
            started_at="2026-12-04T10:00:00+00:00",
            finished_at="2026-12-04T10:02:00+00:00",
            networks=[Network("192.0.2.0/24", "eth0", "192.0.2.1")],
            warnings=["Le réseau adjacent n’a pas répondu."],
            hosts=[
                Host(
                    "192.0.2.10",
                    hostname="serveur-école",
                    reason="syn-ack",
                    os="Debian GNU/Linux",
                    os_source="Bannière SSH",
                    services=[
                        Service(22, name="ssh", product="OpenSSH", version="9.6p1", extra="Debian"),
                        Service(137, protocol="udp", state="open|filtered", name="netbios-ns"),
                        Service(445, state="closed", name="microsoft-ds"),
                    ],
                    findings=[
                        Finding(
                            "Vulnérabilité signalée",
                            severity="high",
                            confidence="Signalé par Nmap, à confirmer",
                            source="Nmap / exemple",
                            port="22/tcp",
                            evidence=proof,
                            recommendation="Vérifier le correctif réellement installé.",
                            cves=["CVE-2026-12345"],
                        )
                    ],
                ),
                Host("192.0.2.2", status="observed"),
                Host("192.0.2.3", status="unconfirmed"),
                Host("192.0.2.4", status="down"),
            ],
        )
        output = self.render(result)
        for expected in [
            __version__,
            "DÉMONSTRATION · DONNÉES FICTIVES",
            "192.0.2.0/24",
            "serveur-école",
            "| Équipements confirmés | 1 |",
            "| Présences non confirmées | 3 |",
            "| Ports ouverts observés | 1 |",
            "| Points à examiner | 1 |",
            "Cache voisin",
            "Non confirmé",
            "Sans réponse",
            "OpenSSH 9.6p1 Debian",
            "open\\|filtered",
            "closed",
            "Debian GNU/Linux",
            "Bannière SSH",
            "Signalé par Nmap, à confirmer",
            "Nmap / exemple",
            proof,
            "Vérifier le correctif réellement installé.",
            "Références signalées",
            "Le réseau adjacent n’a pas répondu.",
            "## Réseaux connus",
        ]:
            self.assertIn(expected, output)
        self.assertNotIn("**Résultat partiel.**", output)
        self.assertLess(output.index("### 192.0.2.2"), output.index("### 192.0.2.10"))

    def test_empty_result_and_host_without_services_do_not_imply_a_clean_audit(self):
        result = ScanResult(finished_at="2026-12-04")
        output = self.render(result)
        self.assertIn("Aucun équipement observé", output)
        self.assertIn("| Équipements confirmés | 0 |", output)
        result.hosts = [Host("192.0.2.1")]
        output = self.render(result)
        self.assertIn("Aucun service observé. Cela ne démontre pas l’absence de service.", output)
        self.assertIn("ce n’est pas une certification d’absence de vulnérabilité", output)
        self.assertIn("Les versions sont celles exposées par les services", output)

    def test_each_partial_condition_is_disclosed(self):
        for cause in ("partial", "cancelled", "unfinished", "host_timeout"):
            with self.subTest(cause=cause):
                result = ScanResult(hosts=[Host("192.0.2.1")], finished_at="2026-12-04")
                if cause in {"partial", "cancelled"}:
                    setattr(result, cause, True)
                elif cause == "unfinished":
                    result.finished_at = ""
                else:
                    result.hosts[0].timed_out = True
                output = self.render(result)
                self.assertIn("**Résultat partiel.**", output)
                if cause == "host_timeout":
                    self.assertIn("**Inventaire incomplet pour cet équipement.**", output)
                if cause == "cancelled":
                    self.assertIn("**Analyse arrêtée avant son terme.**", output)

    def test_remote_markup_cannot_add_columns_links_images_or_headings(self):
        attack = '<img src=x onerror="bad()"> | ![image](https://evil)\n# forged *bold* `code` &\x00'
        host = Host(
            "192.0.2.1",
            hostname=attack,
            vendor=attack,
            os=attack,
            hardware=attack,
            hardware_source=attack,
            services=[Service(80, name=attack, product=attack, cpes=[attack])],
            findings=[Finding(attack, confidence=attack, recommendation=attack, source=attack)],
        )
        output = self.render(ScanResult(hosts=[host], warnings=[attack]))
        self.assertNotIn("<img", output)
        self.assertIn("&lt;img", output)
        self.assertNotIn("![image]", output)
        self.assertIn(r"\!\[image\]\(https\://evil\)", output)
        self.assertIn(r"\|", output)
        self.assertNotIn("\n# forged", output)
        self.assertNotIn("\x00", output)
        inventory = output.split("## Inventaire\n", 1)[1].split("## Détails et preuves\n", 1)[0]
        rows = [line for line in inventory.splitlines() if line.startswith("|")]
        self.assertEqual(len(rows), 3)
        self.assertEqual(len(re.findall(r"(?<!\\)\|", rows[-1])), 8)

    def test_backticks_in_evidence_scripts_and_commands_cannot_close_their_code_blocks(self):
        proof = 'First line\r\n```\r\n<script>alert(1)</script>\r\n``````\r\n![image](https://evil)'
        result = ScanResult(
            hosts=[
                Host(
                    "192.0.2.1",
                    evidence=[proof],
                    findings=[Finding("Test", evidence=proof)],
                    scripts={"host-script": proof},
                    services=[Service(80, scripts={"service-script": proof})],
                )
            ],
            commands=[["nmap", "```\n# injected"]],
        )
        output = self.render(result)
        normalized = proof.replace("\r\n", "\n")
        self.assertEqual(output.count("```````text\n" + normalized + "\n```````\n"), 4)
        self.assertIn("host-script", output)
        self.assertIn("80/tcp · service-script", output)
        self.assertIn("## Commandes exécutées", output)

    def test_os_conflicts_and_shared_mac_are_retained_without_mutating_the_result(self):
        host = Host(
            "192.0.2.7",
            mac="02:00:00:00:00:01",
            vendor="Raspberry Pi Foundation",
            os="Linux 3.2 - 4.14",
            os_accuracy=100,
            os_source="Empreinte TCP/IP Nmap",
            services=[
                Service(631, name="ipp"),
                Service(137, protocol="udp", name="netbios-ns", os_type="Windows"),
            ],
        )
        identify_host(host)
        result = ScanResult(hosts=[host, Host("192.0.2.9", status="observed", mac="02-00-00-00-00-01")])
        original = copy.deepcopy(result)
        output = self.render(result)
        self.assertEqual(result, original)
        self.assertIn("OS à confirmer", output)
        self.assertIn("Linux / Windows", output)
        self.assertIn("Observation OS conservée", output)
        self.assertIn("Linux 3.2 - 4.14", output)
        self.assertIn("100 %", output)
        self.assertIn("MAC partagée · 2 IP observées", output)
        self.assertIn("ne permet pas d’identifier le matériel de chaque IP", output)
        self.assertIn("ni un conflit", output)
        self.assertNotIn("Raspberry Pi (interface réseau)", output)

    def test_recommendations_and_apostrophes_remain_literal_paragraphs(self):
        for value, expected in [
            ("---", r"\---"),
            ("- faux constat", r"\- faux constat"),
            ("1. faux constat", r"1\. faux constat"),
            ("===", r"\==="),
            ("Contrôler l'accès à l'équipement.", "Contrôler l'accès à l'équipement."),
        ]:
            with self.subTest(value=value):
                result = ScanResult(hosts=[Host("192.0.2.1", findings=[Finding("Test", recommendation=value)])])
                output = self.render(result)
                self.assertIn("**Action proposée :**\n\n" + expected + "\n", output)


if __name__ == "__main__":
    unittest.main()
