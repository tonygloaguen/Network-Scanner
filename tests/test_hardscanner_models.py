import copy
import unittest

from hardscanner.demo import demo_result
from hardscanner.models import Host, ScanResult, Service


class ModelValidationTests(unittest.TestCase):
    def test_roundtrip_preserves_fields_and_partial_flags(self):
        original = demo_result()
        original.partial = True
        original.hosts[0].timed_out = True
        self.assertEqual(ScanResult.from_dict(original.to_dict()).to_dict(), original.to_dict())

    def test_rejects_non_object_nested_values(self):
        fixtures = [
            {"hosts": [1]},
            {"hosts": [None]},
            {"hosts": [], "networks": [1]},
            {"hosts": [{"ip": "192.0.2.1", "services": [1]}]},
            {"hosts": [{"ip": "192.0.2.1", "findings": ["bad"]}]},
            {"hosts": [{"ip": "192.0.2.1", "hops": [None]}]},
        ]
        for value in fixtures:
            with self.subTest(value=value), self.assertRaises(ValueError):
                ScanResult.from_dict(value)

    def test_hostname_must_be_text(self):
        with self.assertRaisesRegex(ValueError, "hostname"):
            ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1", "hostname": 7}]})

    def test_boolean_fields_cannot_be_numeric_or_string(self):
        for value in (0, 1, "false", None):
            for field in ("partial", "cancelled"):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    ScanResult.from_dict({"hosts": [], field: value})
            with self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1", "timed_out": value}]})

    def test_status_and_ipv4_are_validated(self):
        for host in (
            {"ip": "invalid"},
            {"ip": "::1"},
            {"ip": 123},
            {"ip": "192.0.2.1", "status": "definitely-vulnerable"},
        ):
            with self.subTest(host=host), self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [host]})
        self.assertEqual(ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1"}]}).hosts[0].status, "unconfirmed")

    def test_ports_are_bounded_integers(self):
        for port in (0, 65536, "443", True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1", "services": [{"port": port}]}]})

    def test_invalid_network_or_gateway_rejected(self):
        for network in (
            {"cidr": "10.0.0.0/99"},
            {"cidr": "::/64"},
            {"cidr": "192.0.2.0/24", "gateway": "router.local"},
        ):
            with self.subTest(network=network), self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [], "networks": [network]})

    def test_unknown_fields_rejected(self):
        for data in ({"hosts": [], "surprise": 1}, {"hosts": [{"ip": "192.0.2.1", "surprise": 1}]}):
            with self.assertRaises(ValueError):
                ScanResult.from_dict(data)

    def test_host_limit_and_duplicates(self):
        with self.assertRaises(ValueError):
            ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1"}] * 4097})
        with self.assertRaisesRegex(ValueError, "même adresse"):
            ScanResult.from_dict({"hosts": [{"ip": "192.0.2.1"}] * 2})

    def test_lists_and_script_values_reject_wrong_types(self):
        for host in (
            {"ip": "192.0.2.1", "services": None},
            {"ip": "192.0.2.1", "scripts": {"script": {"output": "bad"}}},
            {"ip": "192.0.2.1", "evidence": "text"},
        ):
            with self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [host]})
        for key in ("warnings", "commands", "targets"):
            with self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [], key: "bad"})

    def test_input_is_not_mutated(self):
        data = ScanResult(hosts=[Host("192.0.2.1", services=[Service(22)])]).to_dict()
        before = copy.deepcopy(data)
        ScanResult.from_dict(data)
        self.assertEqual(before, data)

    def test_excessive_strings_and_invalid_confidence_rejected(self):
        for host in ({"ip": "192.0.2.1", "hostname": "x" * 4097}, {"ip": "192.0.2.1", "os_accuracy": 101}):
            with self.assertRaises(ValueError):
                ScanResult.from_dict({"hosts": [host]})


if __name__ == "__main__":
    unittest.main()
