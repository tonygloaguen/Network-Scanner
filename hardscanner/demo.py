"""Deterministic, explicitly fictional data for exploring the application offline."""

from .audit import analyze_host
from .models import Host, Network, ScanResult, Service


def demo_result() -> ScanResult:
    result = ScanResult(
        targets=["192.168.10.0/24", "172.16.50.0/24"],
        networks=[
            Network("192.168.10.0/24", "eth0", "192.168.10.1"),
            Network("172.16.50.0/24", "eth0", "192.168.10.1", "route"),
        ],
        profile="demo",
        started_at="2026-12-03T17:00:00+00:00",
        finished_at="2026-12-03T17:02:00+00:00",
        warnings=[
            "DÉMONSTRATION : toutes ces données sont fictives. Aucun scan réseau n'a été exécuté.",
            "La carte montre l'appartenance IP aux réseaux, pas le câblage physique.",
        ],
        hosts=[
            Host(
                "192.168.10.1",
                reason="arp-response",
                hostname="passerelle.demo",
                vendor="Routeur de démonstration",
                mac="02:00:00:00:10:01",
                os="Linux (estimation)",
                os_accuracy=96,
                device_type="router",
                services=[
                    Service(53, name="domain", product="dnsmasq", version="2.90"),
                    Service(443, name="https", product="nginx", version="1.26", tunnel="ssl"),
                ],
            ),
            Host(
                "192.168.10.20",
                reason="syn-ack",
                hostname="poste-bureau.demo",
                vendor="PC de démonstration",
                os="Microsoft Windows 11",
                os_accuracy=98,
                services=[Service(445, name="microsoft-ds"), Service(3389, name="ms-wbt-server")],
                scripts={"smb2-security-mode": "3:1:1:\n  Message signing enabled but not required"},
            ),
            Host(
                "192.168.10.40",
                reason="arp-response",
                hostname="imprimante.demo",
                device_type="printer",
                services=[Service(80, name="http", product="Printer web interface"), Service(9100, name="jetdirect")],
            ),
            Host(
                "172.16.50.10",
                reason="syn-ack",
                hostname="win-01.demo",
                os="Microsoft Windows Server 2022",
                os_accuracy=94,
                services=[
                    Service(53, name="domain"),
                    Service(88, name="kerberos-sec"),
                    Service(389, name="ldap"),
                    Service(445, name="microsoft-ds"),
                ],
            ),
            Host(
                "172.16.50.20",
                reason="syn-ack",
                hostname="srv-linux.demo",
                os="Linux 6.x",
                os_accuracy=95,
                services=[
                    Service(22, name="ssh", product="OpenSSH", version="9.6p1"),
                    Service(80, name="http", product="Apache httpd", version="2.4.58"),
                ],
            ),
            Host(
                "172.16.50.30",
                reason="syn-ack",
                hostname="ancien-equipement.demo",
                device_type="network device",
                services=[Service(23, name="telnet"), Service(21, name="ftp")],
            ),
            Host(
                "172.16.50.99",
                status="unconfirmed",
                reason="user-set",
                services=[Service(443, state="filtered", name="https")],
            ),
        ],
    )
    for host in result.hosts:
        host.findings = analyze_host(host)
    return result
