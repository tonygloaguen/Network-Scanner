import copy
import unittest

from hardscanner.identity import NMAP_OS_SOURCE, identify_host
from hardscanner.models import Host, ScanOptions, ScanResult, Service
from hardscanner.scanner import _merge_hosts, build_commands, parse_nmap_xml


class IdentityTests(unittest.TestCase):
    def test_smb_declared_windows_and_fqdn_without_admin_fingerprint(self):
        host = Host(
            "192.0.2.10",
            scripts={
                "smb-os-discovery": (
                    "\n  OS: Windows Server 2019 Standard 17763\n  Computer name: SERVER\n  FQDN: server.lab.example\n"
                )
            },
        )
        identify_host(host)
        self.assertEqual(host.os, "Windows Server 2019 Standard 17763")
        self.assertIn("SMB", host.os_source)
        self.assertEqual(host.os_accuracy, 0)
        self.assertEqual(host.hostname, "server.lab.example")

    def test_blank_smb_os_does_not_consume_next_field(self):
        host = Host("192.0.2.10", scripts={"smb-os-discovery": "OS: \nComputer name: PC\n"})
        identify_host(host)
        self.assertEqual(host.os, "")
        self.assertEqual(host.hostname, "PC")

    def test_rdp_build_is_an_indication_without_inventing_windows_edition(self):
        host = Host(
            "192.0.2.10",
            services=[
                Service(
                    3389,
                    scripts={
                        "rdp-ntlm-info": "NetBIOS_Computer_Name: W16GA-SRV01\n"
                        "DNS_Computer_Name: w16ga-srv01.w2016.lab\nProduct_Version: 10.0.14393"
                    },
                )
            ],
        )
        identify_host(host)
        self.assertEqual(host.os, "Windows probable (NTLM 10.0.14393)")
        self.assertEqual(host.os_accuracy, 0)
        self.assertNotIn("2016", host.os)
        self.assertEqual(host.hostname, "w16ga-srv01.w2016.lab")
        self.assertIn("édition indéterminée", host.os_source)

    def test_unknown_rdp_build_and_bare_ports_are_not_windows(self):
        for value in ("", "0.0.0", "<unknown>", "10.0", "Windows"):
            host = Host(
                "192.0.2.10",
                services=[Service(445, name="microsoft-ds"), Service(3389, name="ms-wbt-server")],
                scripts={"rdp-ntlm-info": f"Product_Version: {value}"},
            )
            with self.subTest(value=value):
                identify_host(host)
                self.assertEqual(host.os, "")

    def test_samba_and_xrdp_are_not_mistaken_for_windows(self):
        host = Host(
            "192.0.2.10",
            services=[
                Service(445, product="Samba smbd", os_type="Unix"),
                Service(
                    3389, product="xrdp", os_type="Linux", scripts={"rdp-ntlm-info": "Product_Version: 10.0.14393"}
                ),
                Service(22, product="OpenSSH", extra="Ubuntu 3ubuntu0.7"),
            ],
        )
        identify_host(host)
        self.assertEqual(host.os, "Linux (Ubuntu probable)")
        self.assertEqual(host.os_accuracy, 0)
        self.assertNotIn("Windows", host.os)
        self.assertNotIn("3ubuntu", host.os)

    def test_samba_explicit_unix_declaration_wins_over_windows_compatible_protocol(self):
        host = Host(
            "192.0.2.10",
            scripts={"smb-os-discovery": "OS: Unix (Samba 4.19)", "rdp-ntlm-info": "Product_Version: 10.0.14393"},
        )
        identify_host(host)
        self.assertEqual(host.os, "Unix (Samba 4.19)")

    def test_fingerprint_retained_with_conflicting_protocol_evidence(self):
        host = Host(
            "192.0.2.10",
            os="Linux 5.4 - 6.1",
            os_accuracy=92,
            scripts={"smb-os-discovery": "OS: Windows Server 2019"},
        )
        identify_host(host)
        self.assertEqual((host.os, host.os_accuracy, host.os_source), ("Linux 5.4 - 6.1", 92, NMAP_OS_SOURCE))
        self.assertTrue(any("Indices divergents" in item and "Windows" in item for item in host.evidence))

    def test_explicit_smb_refines_weak_fingerprint_without_losing_its_evidence(self):
        host = Host(
            "192.0.2.10",
            os="Linux 3.x",
            os_accuracy=65,
            scripts={"smb-os-discovery": "OS: Windows Server 2022"},
        )
        identify_host(host)
        self.assertEqual((host.os, host.os_accuracy), ("Windows Server 2022", 0))
        self.assertIn("SMB", host.os_source)
        self.assertIn("Empreinte Nmap initiale : Linux 3.x (65 %) ; remplacée par la déclaration SMB.", host.evidence)
        first = copy.deepcopy(host)
        identify_host(host)
        self.assertEqual(first, host)

    def test_raspberry_pi_hardware_and_running_distribution_are_distinct(self):
        host = Host(
            "192.0.2.20",
            mac="DC:A6:32:00:00:01",
            vendor="Raspberry Pi Trading Ltd",
            services=[Service(22, product="OpenSSH", extra="Ubuntu 4ubuntu0.3", os_type="Linux")],
        )
        identify_host(host)
        self.assertEqual(host.hardware, "Raspberry Pi (interface réseau)")
        self.assertIn("Constructeur MAC", host.hardware_source)
        self.assertEqual(host.os, "Linux (Ubuntu probable)")
        self.assertNotIn("Raspberry Pi OS", host.os)

    def test_raspberry_hostname_is_only_weak_hardware_evidence(self):
        host = Host("192.0.2.20", hostname="raspberrypi.local")
        identify_host(host)
        self.assertEqual(host.os, "")
        self.assertEqual(host.hardware, "Raspberry Pi possible")
        self.assertIn("non confirmé", host.hardware_source)
        host.vendor = "Raspberry Pi Foundation"
        identify_host(host)
        self.assertEqual(host.hardware, "Raspberry Pi (interface réseau)")

    def test_application_cpe_is_not_an_os_but_os_cpe_is_used(self):
        host = Host("192.0.2.10", services=[Service(22, cpes=["cpe:/a:openbsd:openssh:9.6"])])
        identify_host(host)
        self.assertEqual(host.os, "")
        host.services[0].cpes.append("cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*")
        identify_host(host)
        self.assertEqual(host.os, "Windows server 2019")
        self.assertEqual(host.os_accuracy, 0)

    def test_closed_port_metadata_does_not_invent_identity(self):
        host = Host("192.0.2.10", services=[Service(445, state="closed", os_type="Windows")])
        identify_host(host)
        self.assertEqual(host.os, "")

    def test_enrichment_is_idempotent_and_preserves_non_identity_evidence(self):
        host = Host(
            "192.0.2.10",
            vendor="Raspberry Pi Foundation",
            services=[Service(22, product="OpenSSH", extra="Debian 1deb12u3", os_type="Linux")],
            evidence=["Réponse réseau observée par Nmap"],
        )
        identify_host(host)
        first = copy.deepcopy(host)
        identify_host(host)
        self.assertEqual(first, host)
        self.assertIn("Réponse réseau observée par Nmap", host.evidence)

    def test_merge_keeps_os_name_and_its_own_fingerprint_accuracy_together(self):
        old = Host("192.0.2.10", os="Windows 11", os_accuracy=98)
        incoming = Host("192.0.2.10", os="Linux 3.x", os_accuracy=85)
        merged = _merge_hosts([old], [incoming])[0]
        self.assertEqual((merged.os, merged.os_accuracy), ("Windows 11", 98))
        more_precise = Host("192.0.2.10", os="Windows 10 or 11", os_accuracy=100)
        merged = _merge_hosts([merged], [more_precise])[0]
        self.assertEqual((merged.os, merged.os_accuracy), ("Windows 10 or 11", 100))

    def test_udp_service_does_not_replace_tcp_fingerprint_with_wrong_percentage(self):
        old = Host("192.0.2.10", os="Windows 11", os_accuracy=98)
        incoming = identify_host(Host("192.0.2.10", services=[Service(161, protocol="udp", os_type="Linux")]))
        merged = _merge_hosts([old], [incoming])[0]
        self.assertEqual((merged.os, merged.os_accuracy), ("Windows 11", 98))
        self.assertTrue(any("Indices divergents" in item for item in merged.evidence))

    def test_old_reports_import_and_new_identity_fields_roundtrip(self):
        result = ScanResult.from_dict({"hosts": [{"ip": "192.0.2.10", "services": [{"port": 22}]}]})
        self.assertEqual(result.hosts[0].os_source, "")
        self.assertEqual(result.hosts[0].hardware, "")
        self.assertEqual(result.hosts[0].services[0].os_type, "")
        result.hosts[0].services[0].os_type = "Linux"
        identify_host(result.hosts[0])
        self.assertEqual(ScanResult.from_dict(result.to_dict()), result)
        for field in ("os_source", "hardware", "hardware_source"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [{"ip": "192.0.2.10", field: 42}]})


class IdentityAdapterTests(unittest.TestCase):
    def test_inventory_identity_queries_are_independent_of_audit(self):
        command = build_commands(ScanOptions("192.0.2.10"), privileged=False)[0]
        scripts = command[command.index("--script") + 1].split(",")
        self.assertEqual(scripts, ["smb-os-discovery", "rdp-ntlm-info", "nbstat"])
        self.assertNotIn("smb-vuln-ms17-010", scripts)
        self.assertNotIn(
            "--script", build_commands(ScanOptions("192.0.2.10", profile="discovery"), privileged=False)[0]
        )

    def test_explicit_os_detection_attempts_hosts_without_ideal_port_conditions(self):
        command = build_commands(ScanOptions("192.0.2.10", os_detection=True), privileged=True)[0]
        self.assertIn("-O", command)
        self.assertNotIn("--osscan-limit", command)
        self.assertNotIn("--osscan-guess", command)

    def test_udp_queries_use_only_named_identity_scripts(self):
        command = build_commands(ScanOptions("192.0.2.10", udp=True), privileged=True)[1]
        self.assertEqual(command[command.index("--script") + 1], "nbstat,snmp-info,snmp-sysdescr")

    def test_xml_service_ostype_and_structured_smb_fields_are_used(self):
        host = parse_nmap_xml(
            '<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="445"><state state="open"/>'
            '<service name="microsoft-ds" ostype="Windows"/></port></ports>'
            '<hostscript><script id="smb-os-discovery"><elem key="os">Windows Server 2022</elem>'
            '<elem key="server">SERVER</elem><elem key="fqdn">server.lab</elem></script></hostscript>'
            "</host></nmaprun>"
        )[0]
        self.assertEqual(host.services[0].os_type, "Windows")
        self.assertEqual(host.os, "Windows Server 2022")
        self.assertEqual(host.hostname, "server.lab")
        self.assertEqual(host.os_accuracy, 0)
        self.assertIn("SMB", host.os_source)


if __name__ == "__main__":
    unittest.main()
