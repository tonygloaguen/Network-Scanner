"""A visible MAC is an interface observation, not an endpoint hardware identity."""

import copy
import ipaddress
import json
import unittest
from unittest.mock import patch

from hardscanner.identity import correlate_mac_addresses, identify_host, identify_hosts, os_conflict_summary
from hardscanner.models import Host, ScanResult, Service
from hardscanner.scanner import _merge_hosts, parse_nmap_xml
from hardscanner.workflow import enrich_result


class SharedMacTests(unittest.TestCase):
    def test_equivalent_mac_formats_correlate_without_rewriting_observations(self):
        forms = ["30:C5:99:00:00:01", "30-c5-99-00-00-01", "30c599000001", "30c5.9900.0001"]
        hosts = [Host(f"192.0.2.{index + 1}", mac=mac, vendor="Interface vendor") for index, mac in enumerate(forms)]
        returned = identify_hosts(hosts)
        self.assertIs(returned, hosts)
        self.assertEqual(len(hosts), 4)
        self.assertEqual([host.mac for host in hosts], forms)
        self.assertTrue(all(host.vendor == "Interface vendor" for host in hosts))
        for host in hosts:
            self.assertEqual(host.mac_shared_with, [other.ip for other in hosts if other.ip != host.ip])
            self.assertEqual(host.mac_shared_count, 3)

    def test_shared_addresses_sort_numerically_and_exclude_self(self):
        hosts = [Host(f"192.0.2.{suffix}", mac="30:C5:99:00:00:01") for suffix in (100, 3, 12)]
        identify_hosts(hosts)
        self.assertEqual(hosts[1].mac_shared_with, ["192.0.2.12", "192.0.2.100"])
        self.assertEqual(hosts[0].mac_shared_with, ["192.0.2.3", "192.0.2.12"])

    def test_invalid_multicast_broadcast_and_zero_macs_do_not_correlate(self):
        for mac in (
            "",
            "not-a-mac",
            "30:C5:99:00:00",
            "30:C5:99:00:00:GG",
            "00:00:00:00:00:00",
            "FF:FF:FF:FF:FF:FF",
            "01:00:5E:00:00:01",
            "33:33:00:00:00:01",
        ):
            with self.subTest(mac=mac):
                hosts = [Host("192.0.2.1", mac=mac), Host("192.0.2.2", mac=mac)]
                identify_hosts(hosts)
                self.assertEqual([host.mac_shared_with for host in hosts], [[], []])

    def test_locally_administered_unicast_mac_remains_a_valid_observation(self):
        hosts = [Host("192.0.2.1", mac="02:00:00:00:00:01"), Host("192.0.2.2", mac="02:00:00:00:00:01")]
        identify_hosts(hosts)
        self.assertEqual(hosts[0].mac_shared_with, ["192.0.2.2"])

    def test_unconfirmed_or_down_metadata_does_not_create_shared_identity(self):
        hosts = [
            Host("192.0.2.1", mac="30:C5:99:00:00:01"),
            Host("192.0.2.2", status="unconfirmed", mac="30:C5:99:00:00:01"),
            Host("192.0.2.3", status="down", mac="30:C5:99:00:00:01"),
        ]
        identify_hosts(hosts)
        self.assertTrue(all(not host.mac_shared_with for host in hosts))
        self.assertEqual([host.status for host in hosts], ["up", "unconfirmed", "down"])

    def test_cache_observation_correlates_without_confirming_presence(self):
        hosts = [
            Host("192.0.2.1", mac="30:C5:99:00:00:01", reason="arp-response"),
            Host("192.0.2.2", status="observed", mac="30:C5:99:00:00:01", reason="Cache voisin"),
        ]
        identify_hosts(hosts)
        self.assertEqual(hosts[0].mac_shared_with, ["192.0.2.2"])
        self.assertEqual(hosts[1].mac_shared_with, ["192.0.2.1"])
        self.assertEqual((hosts[1].status, hosts[1].reason), ("observed", "Cache voisin"))

    def test_same_address_is_not_a_second_endpoint(self):
        hosts = [Host("192.0.2.1", mac="30:C5:99:00:00:01"), Host("192.0.2.1", mac="30:C5:99:00:00:01")]
        identify_hosts(hosts)
        self.assertEqual([host.mac_shared_with for host in hosts], [[], []])

    def test_shared_pi_interface_does_not_make_every_endpoint_a_raspberry_pi(self):
        pi = identify_host(Host("192.0.2.1", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Trading Ltd"))
        self.assertIn("Raspberry Pi", pi.hardware)
        windows = Host(
            "192.0.2.2",
            mac=pi.mac,
            vendor=pi.vendor,
            services=[Service(445, os_type="Windows")],
        )
        identify_hosts([pi, windows])
        self.assertEqual((pi.hardware, pi.hardware_source), ("", ""))
        self.assertEqual((windows.hardware, windows.hardware_source), ("", ""))
        self.assertEqual(windows.os, "Windows")
        self.assertEqual(windows.mac, pi.mac)
        self.assertEqual(windows.vendor, "Raspberry Pi Trading Ltd")
        self.assertTrue(any("MAC" in evidence for evidence in pi.evidence))
        self.assertFalse(any("Matériel : Raspberry Pi (interface réseau)" in evidence for evidence in pi.evidence))

    def test_standalone_enrichment_keeps_shared_context_and_is_idempotent(self):
        hosts = [
            Host("192.0.2.1", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation"),
            Host("192.0.2.2", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation"),
        ]
        identify_hosts(hosts)
        before = copy.deepcopy(hosts)
        identify_hosts(hosts)
        self.assertEqual(hosts, before)
        identify_host(hosts[0])
        self.assertEqual(hosts, before)

    def test_changed_group_clears_stale_sharing_and_restores_unique_mac_inference(self):
        hosts = [
            Host("192.0.2.1", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation"),
            Host("192.0.2.2", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation"),
        ]
        identify_hosts(hosts)
        hosts[1].mac = "DC:A6:32:00:00:02"
        identify_hosts(hosts)
        self.assertTrue(all(not host.mac_shared_with for host in hosts))
        self.assertTrue(all(host.hardware.startswith("Raspberry Pi") for host in hosts))
        after = copy.deepcopy(hosts)
        identify_hosts(hosts)
        self.assertEqual(hosts, after)

    def test_shared_mac_does_not_erase_declared_or_hostname_hardware(self):
        declared = Host(
            "192.0.2.1",
            mac="DC:A6:32:00:00:01",
            vendor="Raspberry Pi Foundation",
            hardware="Raspberry Pi 4",
            hardware_source="Déclaré par l'utilisateur",
        )
        named = Host("192.0.2.2", mac=declared.mac, vendor=declared.vendor, hostname="raspberrypi.local")
        identify_hosts([declared, named])
        self.assertEqual((declared.hardware, declared.hardware_source), ("Raspberry Pi 4", "Déclaré par l'utilisateur"))
        self.assertEqual(named.hardware, "Raspberry Pi possible")
        self.assertIn("Nom d’hôte", named.hardware_source)

    def test_large_shared_group_limits_peer_samples_and_serialized_size(self):
        # Benchmark addresses are synthetic only; no socket or scan is created.
        hosts = [
            Host(str(ip), mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation")
            for ip in ipaddress.ip_network("198.18.0.0/20")
        ]
        identify_hosts(hosts)
        self.assertEqual(len(hosts), 4096)
        for host in hosts:
            self.assertEqual(host.mac_shared_count, 4095)
            self.assertEqual(len(host.mac_shared_with), 32)
            self.assertNotIn(host.ip, host.mac_shared_with)
            self.assertEqual(host.mac_shared_with, sorted(host.mac_shared_with, key=ipaddress.IPv4Address))
            self.assertFalse(host.hardware)
        report = ScanResult(hosts=hosts)
        serialized = json.dumps(report.to_dict()).encode()
        self.assertLess(len(serialized), 32 * 1024 * 1024)
        restored = ScanResult.from_dict(json.loads(serialized))
        self.assertEqual(restored.hosts[-1].mac_shared_count, 4095)

    def test_count_alone_prevents_mac_hardware_inference(self):
        host = Host("192.0.2.1", vendor="Raspberry Pi Foundation", mac_shared_count=10)
        identify_host(host)
        self.assertFalse(host.hardware)
        self.assertEqual(host.mac_shared_count, 10)

    def test_correlation_for_reporting_does_not_reinfer_operating_system(self):
        host = Host("192.0.2.1", mac="30:C5:99:00:00:01", services=[Service(445, os_type="Windows")])
        other = Host("192.0.2.2", mac=host.mac)
        hosts = [host, other]
        self.assertIs(correlate_mac_addresses(hosts), hosts)
        self.assertEqual(host.mac_shared_count, 1)
        self.assertEqual(host.mac_shared_with, [other.ip])
        self.assertEqual((host.os, host.os_source, host.os_accuracy), ("", "", 0))


class SharedMacIntegrationTests(unittest.TestCase):
    def test_xml_import_correlates_distinct_hosts_without_merging_ips(self):
        nodes = "".join(
            f'<host><status state="up" reason="arp-response"/><address addr="192.0.2.{suffix}" addrtype="ipv4"/>'
            '<address addr="DC:A6:32:00:00:01" addrtype="mac" vendor="Raspberry Pi Foundation"/></host>'
            for suffix in (1, 2)
        )
        hosts = parse_nmap_xml(f"<nmaprun>{nodes}</nmaprun>")
        self.assertEqual([host.ip for host in hosts], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(hosts[0].mac_shared_with, ["192.0.2.2"])
        self.assertTrue(all(not host.hardware for host in hosts))

    def test_streaming_merge_revises_previously_unique_interface_identity(self):
        old = identify_host(Host("192.0.2.1", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation"))
        new = Host("192.0.2.2", mac=old.mac, vendor=old.vendor)
        hosts = _merge_hosts([old], [new])
        self.assertEqual(len(hosts), 2)
        self.assertEqual(hosts[0].mac_shared_with, ["192.0.2.2"])
        self.assertTrue(all(not host.hardware for host in hosts))

    def test_merge_changed_mac_drops_old_interface_vendor_and_derived_hardware(self):
        old = identify_host(Host("192.0.2.1", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation"))
        self.assertTrue(old.hardware)
        new = Host("192.0.2.1", mac="02:00:00:00:00:02")
        merged = _merge_hosts([old], [new])[0]
        self.assertEqual(merged.mac, new.mac)
        self.assertEqual((merged.vendor, merged.hardware, merged.hardware_source), ("", "", ""))

    def test_merge_equivalent_mac_format_preserves_its_known_vendor(self):
        old = Host("192.0.2.1", mac="DC:A6:32:00:00:01", vendor="Raspberry Pi Foundation")
        new = Host("192.0.2.1", mac="dc-a6-32-00-00-01")
        merged = _merge_hosts([old], [new])[0]
        self.assertEqual(merged.vendor, "Raspberry Pi Foundation")
        self.assertTrue(merged.hardware.startswith("Raspberry Pi"))

    def test_neighbor_enrichment_recomputes_sharing_without_promoting_cache_presence(self):
        up = Host("192.0.2.1", mac="30:C5:99:00:00:01")
        neighbor = Host("192.0.2.2", status="observed", mac=up.mac, reason="Cache voisin")
        result = ScanResult(targets=["192.0.2.0/24"], hosts=[up])
        with patch("hardscanner.workflow.read_neighbors", return_value=[neighbor]):
            enrich_result(result, [])
        self.assertEqual(up.mac_shared_with, ["192.0.2.2"])
        self.assertEqual(result.hosts[1].status, "observed")
        self.assertEqual(result.hosts[1].mac_shared_with, ["192.0.2.1"])

    def test_cache_can_fill_missing_mac_of_confirmed_host_without_changing_presence(self):
        up = Host("192.0.2.1", reason="syn-ack")
        neighbor = Host("192.0.2.1", status="observed", mac="02:00:00:00:00:01", reason="Cache voisin")
        result = ScanResult(targets=["192.0.2.0/24"], hosts=[up])
        with patch("hardscanner.workflow.read_neighbors", return_value=[neighbor]):
            enrich_result(result, [])
        self.assertEqual(up.mac, neighbor.mac)
        self.assertEqual((up.status, up.reason), ("up", "syn-ack"))
        self.assertTrue(any("cache" in item.casefold() for item in up.evidence))

    def test_cache_does_not_replace_mac_returned_by_scan(self):
        up = Host("192.0.2.1", mac="02:00:00:00:00:01")
        neighbor = Host("192.0.2.1", status="observed", mac="02:00:00:00:00:02")
        result = ScanResult(targets=["192.0.2.0/24"], hosts=[up])
        with patch("hardscanner.workflow.read_neighbors", return_value=[neighbor]):
            enrich_result(result, [])
        self.assertEqual(up.mac, "02:00:00:00:00:01")
        self.assertEqual(up.status, "up")

    def test_cancelled_result_still_correlates_but_never_reads_neighbor_cache(self):
        result = ScanResult(
            cancelled=True,
            hosts=[Host("192.0.2.1", mac="30:C5:99:00:00:01"), Host("192.0.2.2", mac="30:C5:99:00:00:01")],
        )
        with patch("hardscanner.workflow.read_neighbors") as cache:
            enrich_result(result, [])
        cache.assert_not_called()
        self.assertEqual(result.hosts[0].mac_shared_with, ["192.0.2.2"])

    def test_old_reports_default_to_empty_and_shared_addresses_roundtrip(self):
        result = ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1"}]})
        self.assertEqual(result.hosts[0].mac_shared_with, [])
        result.hosts[0].mac_shared_with = ["192.0.2.2", "192.0.2.3"]
        result.hosts[0].mac_shared_count = 2
        self.assertEqual(ScanResult.from_dict(result.to_dict()), result)

    def test_legacy_shared_peer_list_infers_count_when_count_field_is_absent(self):
        result = ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1", "mac_shared_with": ["192.0.2.2"]}]})
        self.assertEqual(result.hosts[0].mac_shared_count, 1)

    def test_shared_count_is_bounded_and_cannot_be_less_than_peer_sample(self):
        for count in (True, -1, 4096, "1", 0):
            with self.subTest(count=count), self.assertRaises(ValueError):
                ScanResult.from_dict(
                    {"hosts": [{"ip": "192.0.2.1", "mac_shared_with": ["192.0.2.2"], "mac_shared_count": count}]}
                )

    def test_shared_address_model_rejects_bad_types_duplicates_self_and_non_ipv4(self):
        for value in (
            "192.0.2.2",
            ["192.0.2.1"],
            ["192.0.2.2", "192.0.2.2"],
            ["::1"],
            [42],
            ["192.0.2.0/24"],
            [f"192.0.2.{index}" for index in range(2, 35)],
        ):
            with (
                self.subTest(value=value if not isinstance(value, list) or len(value) < 10 else "oversized"),
                self.assertRaises(ValueError),
            ):
                ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1", "mac_shared_with": value}]})


def _printer_host(print_service="ipp", print_port=631):
    return Host(
        "192.0.2.20",
        mac="30:C5:99:00:00:01",
        vendor="ASUSTek COMPUTER",
        os="Linux 3.2 - 4.14",
        os_accuracy=100,
        services=[
            Service(print_port, name=print_service),
            Service(137, protocol="udp", name="netbios-ns", product="Microsoft Windows netbios-ns", os_type="Windows"),
            Service(161, protocol="udp", name="snmp", scripts={"snmp-sysdescr": "HP ETHERNET MULTI-ENVIRONMENT"}),
        ],
    )


class PrinterIdentityAndConflictTests(unittest.TestCase):
    def test_service_hostname_is_retained_without_replacing_dns_name(self):
        for dns_name in ("", "printer.example.test"):
            xml = (
                '<nmaprun><host><address addr="192.0.2.20" addrtype="ipv4"/>'
                + (f'<hostnames><hostname name="{dns_name}"/></hostnames>' if dns_name else "")
                + '<ports><port protocol="udp" portid="137"><state state="open"/>'
                '<service name="netbios-ns" hostname="HPTEST"/></port></ports></host></nmaprun>'
            )
            with self.subTest(dns_name=dns_name):
                host = parse_nmap_xml(xml)[0]
                self.assertEqual(host.hostname, dns_name or "HPTEST")

    def test_hp_snmp_and_printing_identify_hardware_without_inventing_model_or_os(self):
        for service, port in (("ipp", 631), ("jetdirect", 9100)):
            with self.subTest(service=service):
                host = _printer_host(service, port)
                identify_host(host)
                self.assertEqual(host.hardware, "Équipement d’impression HP")
                self.assertIn("SNMP", host.hardware_source)
                self.assertEqual((host.os, host.os_accuracy), ("Linux 3.2 - 4.14", 100))
                self.assertNotIn("LaserJet", host.hardware)
                self.assertEqual(os_conflict_summary(host), "OS à confirmer : Linux / Windows (indices divergents)")

    def test_shared_asus_interface_does_not_remove_hp_service_identity(self):
        printer = _printer_host()
        another = Host("192.0.2.7", mac=printer.mac, vendor=printer.vendor)
        identify_hosts([printer, another])
        self.assertEqual(printer.mac_shared_with, [another.ip])
        self.assertEqual(printer.hardware, "Équipement d’impression HP")
        self.assertEqual(another.hardware, "")
        self.assertEqual(printer.vendor, "ASUSTek COMPUTER")
        before = copy.deepcopy(printer)
        identify_hosts([printer, another])
        self.assertEqual(printer, before)

    def test_ports_without_printing_service_names_do_not_prove_hp_printing_hardware(self):
        for service, port in (("", 631), ("", 9100), ("http", 631), ("http", 9100)):
            with self.subTest(service=service, port=port):
                host = _printer_host(service, port)
                identify_host(host)
                self.assertEqual(host.hardware, "")

    def test_hp_text_in_unrelated_http_output_does_not_prove_hp_printing_hardware(self):
        host = Host(
            "192.0.2.20",
            services=[Service(631, name="ipp"), Service(80, name="http", scripts={"http-title": "HP support"})],
        )
        identify_host(host)
        self.assertEqual(host.hardware, "")

    def test_closed_printing_port_and_snmp_without_hp_do_not_prove_hp_hardware(self):
        host = _printer_host()
        host.services[0].state = "closed"
        identify_host(host)
        self.assertEqual(host.hardware, "")
        host.services[0].state = "open"
        host.services[2].scripts["snmp-sysdescr"] = "Generic ETHERNET MULTI-ENVIRONMENT"
        identify_host(host)
        self.assertEqual(host.hardware, "")

    def test_declared_hardware_is_not_overwritten_by_hp_protocol_hints(self):
        host = _printer_host()
        host.hardware = "Imprimante atelier"
        host.hardware_source = "Déclaré par l'utilisateur"
        identify_host(host)
        self.assertEqual((host.hardware, host.hardware_source), ("Imprimante atelier", "Déclaré par l'utilisateur"))

    def test_netbios_banner_identifies_compatibility_without_claiming_windows_host(self):
        host = Host(
            "192.0.2.20",
            services=[Service(137, protocol="udp", name="netbios-ns", product="Microsoft Windows netbios-ns")],
        )
        identify_host(host)
        self.assertEqual(host.os, "Protocole NetBIOS compatible Windows")
        self.assertEqual(host.os_accuracy, 0)
        self.assertEqual(os_conflict_summary(host), "")
        host.os, host.os_accuracy = "Linux 3.2 - 4.14", 100
        identify_host(host)
        self.assertIn("Linux / Windows", os_conflict_summary(host))

    def test_conflict_summary_is_pure_and_preserves_original_estimate(self):
        host = _printer_host()
        before = copy.deepcopy(host)
        summary = os_conflict_summary(host)
        self.assertEqual(summary, "OS à confirmer : Linux / Windows (indices divergents)")
        self.assertEqual(host, before)

    def test_matching_linux_distribution_hints_do_not_create_conflict(self):
        host = Host(
            "192.0.2.20",
            os="Linux 5.4 - 6.1",
            os_accuracy=98,
            services=[Service(22, os_type="Linux", extra="Ubuntu 4ubuntu0.3", cpes=["cpe:/o:canonical:ubuntu_linux"])],
        )
        self.assertEqual(os_conflict_summary(host), "")

    def test_closed_metadata_and_application_cpes_do_not_create_conflict(self):
        host = Host(
            "192.0.2.20",
            os="Linux 5.4 - 6.1",
            os_accuracy=98,
            services=[
                Service(445, state="closed", os_type="Windows"),
                Service(80, cpes=["cpe:/a:microsoft:windows_backup"]),
            ],
        )
        self.assertEqual(os_conflict_summary(host), "")

    def test_conflicts_include_os_cpe_smb_and_rdp_sources(self):
        for services, scripts in (
            ([Service(445, cpes=["cpe:/o:microsoft:windows_10"])], {}),
            ([], {"smb-os-discovery": "OS: Windows Server 2022"}),
            ([Service(3389, scripts={"rdp-ntlm-info": "Product_Version: 10.0.22621"})], {}),
        ):
            with self.subTest(services=services, scripts=scripts):
                host = Host("192.0.2.20", os="Linux 5.4 - 6.1", os_accuracy=98, services=services, scripts=scripts)
                self.assertIn("Linux / Windows", os_conflict_summary(host))


if __name__ == "__main__":
    unittest.main()
