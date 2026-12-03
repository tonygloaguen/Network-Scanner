"""Opt-in real Nmap integration against two local TCP ports only.

Run with HARDSCANNER_RUN_INTEGRATION=1. The target is a fixed loopback literal;
DNS, host discovery, UDP scanning, OS detection and traceroute are disabled.
The production identity script allowlist is retained, with no audit scripts.
The HTTP fixture does not read files, redirect requests, or access another host.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import threading
import unittest
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from hardscanner.models import Host, ScanOptions
from hardscanner.scanner import build_commands, run_scan

_LOOPBACK = "127.0.0.1"
_ENABLED = os.environ.get("HARDSCANNER_RUN_INTEGRATION") == "1"


class _LocalHandler(BaseHTTPRequestHandler):
    # Keep the standard BaseHTTP/0.6 Python/x.y fingerprint: an invented
    # Server: HardScannerTest/1.2 banner has no Nmap product/version signature.
    marker = "HardScannerTest/1.2"
    peers: list[str] = []

    def setup(self):
        super().setup()
        # Nmap waits on its initial NULL probe before trying HTTP. Closing an
        # idle connection within ~3 seconds is classified as "tcpwrapped".
        # This timeout exceeds both that threshold and the NULL probe wait.
        self.connection.settimeout(15)

    def handle(self):
        # Service probes may deliberately reset a connection after reading
        # enough bytes. Preserve tracebacks for every unexpected exception.
        with suppress(ConnectionError):
            super().handle()

    def _respond(self, body: bool):
        self.peers.append(self.client_address[0])
        payload = f"<html><title>{self.marker}</title><body>Loopback fixture only.</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.send_header("X-HardScanner-Test", self.marker)
        self.end_headers()
        if body:
            self.wfile.write(payload)

    def do_GET(self):
        self._respond(body=True)

    def do_HEAD(self):
        self._respond(body=False)

    def do_OPTIONS(self):
        self._respond(body=True)

    def log_message(self, _format, *args):
        pass


def _without_dns(options: ScanOptions):
    """Use the production command builder and disable only reverse DNS."""
    commands = build_commands(options)
    for command in commands:
        command.insert(1, "-n")
    return commands


@unittest.skipUnless(
    _ENABLED,
    "Real Nmap loopback integration is opt-in: set HARDSCANNER_RUN_INTEGRATION=1.",
)
class NmapLoopbackIntegrationTests(unittest.TestCase):
    def test_real_nmap_discovers_http_version_and_closed_port(self):
        executable = shutil.which("nmap")
        self.assertIsNotNone(executable, "Integration explicitly requested, but Nmap is not installed.")
        self.assertTrue(ipaddress.IPv4Address(_LOOPBACK).is_loopback)

        _LocalHandler.peers = []
        server = ThreadingHTTPServer((_LOOPBACK, 0), _LocalHandler)
        server.daemon_threads = True
        server.block_on_close = False
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        events: list[tuple[str, object]] = []
        snapshots: list[list[Host]] = []
        try:
            open_port = server.server_port
            # Ask the OS for a separate free port, then close it so Nmap can
            # observe a real connection refusal alongside the HTTP listener.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed_socket:
                closed_socket.bind((_LOOPBACK, 0))
                closed_port = closed_socket.getsockname()[1]
            self.assertNotEqual(open_port, closed_port)
            options = ScanOptions(
                targets=_LOOPBACK,
                ports=f"{open_port},{closed_port}",
                skip_discovery=True,
                timeout=45,
                host_timeout=0,
                version_intensity=7,
                nmap_path=executable or "nmap",
            )
            # No process, XML or parser mocks: the real installed Nmap runs.
            # Only -n is added to prevent reverse DNS traffic outside loopback.
            with patch("hardscanner.scanner.build_commands", side_effect=_without_dns):
                result = run_scan(
                    options,
                    lambda kind, payload: events.append((kind, payload)),
                    threading.Event(),
                    on_hosts=snapshots.append,
                )
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=3)

        self.assertFalse(worker.is_alive(), "The local fixture thread must be stopped.")
        self.assertFalse(result.cancelled)
        self.assertFalse(result.partial, result.warnings)
        self.assertEqual(result.targets, [_LOOPBACK])
        self.assertEqual([host.ip for host in result.hosts], [_LOOPBACK])
        host = result.hosts[0]
        self.assertEqual(host.status, "up")
        self.assertTrue(snapshots, "The real XML stream must publish its completed host.")
        self.assertEqual([item.ip for item in snapshots[-1]], [_LOOPBACK])
        self.assertIsNot(snapshots[-1][0], host, "Streaming snapshots must not share mutable result objects.")
        services = {(service.protocol, service.port): service for service in host.services}
        self.assertLessEqual(set(services), {("tcp", open_port), ("tcp", closed_port)})
        http_service = services[("tcp", open_port)]
        self.assertEqual(http_service.state, "open")
        self.assertEqual(http_service.name, "http")
        self.assertIn("BaseHTTP", http_service.product)
        self.assertEqual(http_service.version, "0.6")
        self.assertTrue(_LocalHandler.peers, "The HTTP fixture must have received a real Nmap request.")
        self.assertTrue(all(ipaddress.ip_address(peer).is_loopback for peer in _LocalHandler.peers))

        closed_service = services.get(("tcp", closed_port))
        if closed_service is not None:
            self.assertEqual(closed_service.state, "closed")
        else:
            # Nmap may compress its sole closed port into <extraports>; its
            # real console report still records the closed-state observation.
            logs = "\n".join(str(payload) for kind, payload in events if kind == "log")
            self.assertRegex(logs, rf"(?:{closed_port}/tcp\s+closed|1 closed tcp port)")

        self.assertEqual(len(result.commands), 1)
        command = result.commands[0]
        for flag in ("-sT", "-sV", "-Pn", "-n"):
            self.assertIn(flag, command)
        for flag in ("-sU", "--traceroute", "-O", "--top-ports"):
            self.assertNotIn(flag, command)
        self.assertEqual(command[command.index("--script") + 1], "smb-os-discovery,rdp-ntlm-info,nbstat")
        self.assertEqual(command[command.index("--script-timeout") + 1], "30s")
        self.assertEqual(set(command[command.index("-p") + 1].split(",")), {str(open_port), str(closed_port)})
        ip_targets = [part for part in command if re.fullmatch(r"\d+(?:\.\d+){3}(?:/\d+)?", part)]
        self.assertEqual(ip_targets, [_LOOPBACK], "The integration must never scan any LAN target.")


if __name__ == "__main__":
    unittest.main()
