"""Discovery parsing regressions; no network access required."""

import json
import unittest
from unittest.mock import patch

from hardscanner.discovery import (
    detect_networks,
    parse_arp_neighbors,
    parse_linux_neighbors,
    parse_linux_networks,
    parse_macos_networks,
    parse_windows_networks,
    read_neighbors,
)


class DiscoveryTests(unittest.TestCase):
    def test_linux_preserves_route_masks_and_private_labs(self):
        addresses = json.dumps(
            [
                {
                    "ifname": "eth0",
                    "operstate": "UP",
                    "addr_info": [{"family": "inet", "local": "172.16.50.10", "prefixlen": 24}],
                },
                {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
            ]
        )
        routes = json.dumps(
            [
                {"dst": "default", "gateway": "172.16.50.1", "dev": "eth0"},
                {"dst": "172.16.50.0/24", "dev": "eth0"},
                {"dst": "10.20.0.0/23", "gateway": "172.16.50.1", "dev": "eth0"},
                {"dst": "192.168.10.32/28", "gateway": "172.16.50.2", "dev": "eth0"},
                {"dst": "224.0.0.0/4", "dev": "eth0"},
                {"dst": "169.254.0.0/16", "dev": "eth0"},
                {"dst": "10.99.0.0/16", "type": "blackhole"},
            ]
        )
        networks = parse_linux_networks(addresses, routes)
        self.assertEqual(
            {n.cidr for n in networks}, {"172.16.50.0/24", "10.20.0.0/23", "192.168.10.32/28", "169.254.0.0/16"}
        )
        self.assertEqual(networks[0].source, "interface")
        self.assertEqual(networks[0].gateway, "172.16.50.1")

    def test_windows_single_object_and_broadcast_routes(self):
        addresses = json.dumps(
            {
                "IPAddress": "192.168.4.38",
                "PrefixLength": 28,
                "InterfaceAlias": "Ethernet",
                "InterfaceIndex": 7,
                "AddressState": 4,
            }
        )
        routes = json.dumps(
            [
                {"DestinationPrefix": "0.0.0.0/0", "NextHop": "192.168.4.33", "InterfaceIndex": 7},
                {"DestinationPrefix": "192.168.4.32/28", "NextHop": "0.0.0.0", "InterfaceIndex": 7},
                {"DestinationPrefix": "192.168.4.47/32", "NextHop": "0.0.0.0", "InterfaceIndex": 7},
                {"DestinationPrefix": "172.16.50.0/23", "NextHop": "192.168.4.34", "InterfaceIndex": 7},
            ]
        )
        networks = parse_windows_networks(addresses, routes)
        self.assertEqual({n.cidr for n in networks}, {"192.168.4.32/28", "172.16.50.0/23"})
        self.assertEqual(networks[0].gateway, "192.168.4.33")
        self.assertTrue(all(n.interface == "Ethernet" for n in networks))

    def test_macos_hex_masks_and_abbreviated_routes(self):
        addresses = "en0: flags=8863\n\tinet 192.168.1.25 netmask 0xffffff00 broadcast 192.168.1.255\n"
        routes = (
            "Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGScg en0\n"
            "10.20/23 192.168.1.2 UGSc en0\n192.168.1 link#6 UCS en0\n127 127.0.0.1 UCS lo0\n"
        )
        networks = parse_macos_networks(addresses, routes)
        self.assertEqual({n.cidr for n in networks}, {"192.168.1.0/24", "10.20.0.0/23"})
        self.assertEqual(networks[0].gateway, "192.168.1.1")

    def test_neighbors_are_observations_not_live_hosts(self):
        hosts = parse_linux_neighbors(
            json.dumps(
                [
                    {"dst": "172.16.50.20", "lladdr": "02:11:22:33:44:55", "state": ["STALE"]},
                    {"dst": "172.16.50.21", "lladdr": "02:11:22:33:44:56", "state": ["REACHABLE"]},
                    {"dst": "172.16.50.22", "lladdr": "02:11:22:33:44:57", "state": ["FAILED"]},
                    {"dst": "172.16.50.23", "state": ["INCOMPLETE"]},
                ]
            )
        )
        self.assertEqual(len(hosts), 2)
        self.assertTrue(all(h.status == "observed" for h in hosts))
        self.assertTrue(all("non confirmée" in h.reason for h in hosts))

    def test_macos_point_to_point_interface(self):
        addresses = "utun4: flags=8051\n\tinet 172.16.80.2 --> 172.16.80.1 netmask 0xfffffffc\n"
        networks = parse_macos_networks(addresses, "")
        self.assertEqual(len(networks), 1)
        self.assertEqual(networks[0].cidr, "172.16.80.0/30")
        self.assertEqual(networks[0].interface, "utun4")

    def test_link_local_is_proposed_but_scan_size_is_still_validated(self):
        from hardscanner.scanner import validate_targets

        addresses = json.dumps([{"ifname": "eth1", "addr_info": [{"local": "169.254.10.2", "prefixlen": 16}]}])
        networks = parse_linux_networks(addresses, "[]")
        self.assertEqual([n.cidr for n in networks], ["169.254.0.0/16"])
        with self.assertRaises(ValueError):
            validate_targets(networks[0].cidr)
        self.assertEqual(validate_targets("169.254.10.0/24"), ["169.254.10.0/24"])
        neighbors = parse_linux_neighbors(
            json.dumps([{"dst": "169.254.10.20", "lladdr": "02:11:22:33:44:55", "state": ["STALE"]}])
        )
        self.assertEqual(neighbors[0].ip, "169.254.10.20")
        self.assertEqual(neighbors[0].status, "observed")

    def test_windows_and_bsd_arp_ignore_incomplete_and_multicast(self):
        text = """Interface : 192.168.1.42 --- 0x7
  192.168.1.1  00-11-22-33-44-55 dynamique
  224.0.0.22   01-00-5e-00-00-16 statique
? (192.168.1.2) at 2:1:2:3:4:5 on en0 ifscope [ethernet]
? (192.168.1.3) at (incomplete) on en0 ifscope [ethernet]
"""
        hosts = parse_arp_neighbors(text)
        self.assertEqual([h.ip for h in hosts], ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(hosts[1].mac, "02:01:02:03:04:05")

    def test_detection_uses_only_local_read_commands(self):
        with (
            patch("hardscanner.discovery.platform.system", return_value="Linux"),
            patch("hardscanner.discovery._read_command", return_value="[]") as read,
        ):
            self.assertEqual(detect_networks(), [])
            self.assertEqual(read_neighbors(), [])
        self.assertEqual(
            [call.args[0] for call in read.call_args_list],
            [
                ["ip", "-j", "-4", "addr", "show"],
                ["ip", "-j", "-4", "route", "show"],
                ["ip", "-j", "-4", "neigh", "show"],
            ],
        )

    def test_malformed_data_is_best_effort(self):
        self.assertEqual(parse_linux_networks("not json", "null"), [])
        self.assertEqual(parse_windows_networks("[]", "{}"), [])
        self.assertEqual(parse_linux_neighbors("bad"), [])
        self.assertEqual(parse_arp_neighbors("unavailable"), [])


if __name__ == "__main__":
    unittest.main()
