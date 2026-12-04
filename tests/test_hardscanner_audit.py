import unittest

from hardscanner.audit import analyze_host
from hardscanner.models import Finding, Host, Service


class AuditTests(unittest.TestCase):
    def script_findings(self, output, name="test-vuln"):
        return analyze_host(Host("192.0.2.1", scripts={name: output}))

    def test_not_vulnerable_is_never_positive(self):
        for output in (
            "NOT VULNERABLE:\nState: NOT VULNERABLE\nCVE-2020-1234",
            "State: NOT VULNERABLE\nCVE-2020-1234",
            "VULNERABLE:\nState: NOT VULNERABLE\nCVE-2020-1234",
        ):
            with self.subTest(output=output):
                self.assertEqual(self.script_findings(output), [])

    def test_reference_banner_and_likely_are_not_confirmed(self):
        for output in (
            "See CVE-2020-1234; vulnerable servers may respond.",
            "Test checks whether server is VULNERABLE",
            "LIKELY VULNERABLE:\nState: LIKELY VULNERABLE\nCVE-2020-1234",
        ):
            with self.subTest(output=output):
                self.assertEqual(self.script_findings(output), [])
        host = Host("192.0.2.1", services=[Service(22, name="ssh", version="1.0")])
        self.assertEqual(analyze_host(host), [])

    def test_positive_state_preserves_evidence_and_uncertainty(self):
        output = "VULNERABLE:\n  Example defect\n  State: VULNERABLE\n  IDs: CVE:CVE-2020-1234"
        findings = self.script_findings(output)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cves, ["CVE-2020-1234"])
        self.assertEqual(findings[0].confidence, "Signalé par Nmap, à confirmer")
        self.assertEqual(findings[0].evidence, output)

    def test_mixed_blocks_do_not_attach_negative_cve(self):
        output = (
            "NOT VULNERABLE:\nState: NOT VULNERABLE\nCVE-2020-1111\n"
            "VULNERABLE:\nState: VULNERABLE\nCVE-2020-2222\n"
            "NOT VULNERABLE:\nState: NOT VULNERABLE\nCVE-2020-3333"
        )
        findings = self.script_findings(output)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cves, ["CVE-2020-2222"])

    def test_smb1_requires_positive_dialect(self):
        findings = self.script_findings(
            "dialects:\n NT LM 0.12 (SMBv1) [dangerous, but default]\n 3.1.1", "smb-protocols"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "SMBv1 accepté")
        self.assertEqual(findings[0].cves, [])
        for output in ("dialects:\n 3.1.1", "NT LM 0.12 (SMBv1) not supported", "SMBv1 disabled"):
            self.assertEqual(self.script_findings(output, "smb-protocols"), [])

    def test_signing_requirement(self):
        for state in ("enabled but not required", "disabled", "is disabled and not required!", "is disabled!"):
            findings = self.script_findings(f"3.1.1:\n Message signing {state}", "smb2-security-mode")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(self.script_findings("Message signing enabled and required", "smb2-security-mode"), [])

    def test_signing_disabled_preserves_actual_nmap_message(self):
        # Output literals from /usr/share/nmap/scripts/smb2-security-mode.nse.
        for line in ("Message signing is disabled and not required!", "Message signing is disabled!"):
            findings = self.script_findings("3.1.1:\n  " + line, "smb2-security-mode")
            self.assertEqual(findings[0].evidence, line)
            self.assertEqual(findings[0].title, "Signature SMB désactivée signalée")

    def test_cleartext_services_and_tls(self):
        host = Host("192.0.2.1", services=[Service(21, name="ftp"), Service(23, name="telnet")])
        findings = analyze_host(host)
        self.assertEqual(len(findings), 2)
        self.assertIn("n'a pas été vérifiée", findings[0].evidence)
        self.assertEqual(findings[1].port, "23/tcp")
        host.services = [Service(21, name="ftp", tunnel="ssl"), Service(23, name="telnet", state="filtered")]
        self.assertEqual(analyze_host(host), [])

    def test_port_number_alone_is_not_protocol_proof(self):
        host = Host("192.0.2.1", services=[Service(21), Service(23, name="ssh")])
        self.assertEqual(analyze_host(host), [])

    def test_analyze_is_pure(self):
        original = Finding("Existing finding")
        host = Host("192.0.2.1", services=[Service(23, name="telnet")], findings=[original])
        analyze_host(host)
        self.assertEqual(host.findings, [original])


if __name__ == "__main__":
    unittest.main()
