"""Local network hints and neighbour caches, without sending discovery probes.

A route is a suggested target, not proof of reachability or permission to scan it.
Cached neighbours remain ``observed`` rather than ``up`` until a scan confirms them.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import subprocess
import sys
from dataclasses import asdict

from .models import Host, Network


def _read_command(command: list[str], warnings: list[str] | None = None) -> str:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if result.returncode == 0:
            return result.stdout
        message = result.stderr.strip() or f"code retour {result.returncode}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        message = str(exc)
    if warnings is not None:
        warnings.append(f"Lecture locale {command[0]} indisponible : {message[:300]}")
    return ""


def _records(text: str) -> list[dict]:
    try:
        value = json.loads(text.lstrip("\ufeff") or "[]")
    except (ValueError, TypeError):
        return []
    if isinstance(value, dict):
        return [value]
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _network(value: str) -> str:
    try:
        network = ipaddress.IPv4Network(value, strict=False)
        address = network.network_address
        if network.prefixlen == 0 or any(
            (
                address.is_loopback,
                address.is_multicast,
                address.is_unspecified,
                address.is_reserved,
            )
        ):
            return ""
        return str(network)
    except (ValueError, TypeError):
        return ""


def _address(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
        if any((address.is_loopback, address.is_multicast, address.is_unspecified, address.is_reserved)):
            return ""
        return str(address)
    except (ValueError, TypeError):
        return ""


def _deduplicate(networks: list[Network]) -> list[Network]:
    """Keep exact CIDRs; prefer a connected interface over its duplicate route."""
    unique: dict[str, Network] = {}
    for candidate in networks:
        if not candidate.cidr:
            continue
        previous = unique.get(candidate.cidr)
        if previous is None or (candidate.source == "interface" and previous.source != "interface"):
            unique[candidate.cidr] = candidate
    return sorted(
        unique.values(),
        key=lambda n: (
            n.source != "interface",
            int(ipaddress.IPv4Network(n.cidr).network_address),
            ipaddress.IPv4Network(n.cidr).prefixlen,
        ),
    )


def parse_linux_networks(address_text: str, route_text: str) -> list[Network]:
    addresses, routes = _records(address_text), _records(route_text)
    default_gateways = {
        str(row.get("dev", "")): _address(str(row.get("gateway", "")))
        for row in routes
        if row.get("dst") in ("default", "0.0.0.0/0")
    }
    networks: list[Network] = []
    for interface in addresses:
        if str(interface.get("operstate", "")).upper() == "DOWN":
            continue
        name = str(interface.get("ifname", ""))
        for address in interface.get("addr_info", []):
            if not isinstance(address, dict) or address.get("family", "inet") != "inet":
                continue
            cidr = _network(f"{address.get('local', '')}/{address.get('prefixlen', '')}")
            if cidr:
                gateway = default_gateways.get(name, "")
                if gateway and ipaddress.IPv4Address(gateway) not in ipaddress.IPv4Network(cidr):
                    gateway = ""
                networks.append(Network(cidr, name, gateway, "interface"))
    for route in routes:
        if route.get("type", "unicast") not in ("unicast", ""):
            continue
        if "linkdown" in route.get("flags", []):
            continue
        cidr = _network(str(route.get("dst", "")))
        if cidr:
            networks.append(Network(cidr, str(route.get("dev", "")), _address(str(route.get("gateway", ""))), "route"))
    return _deduplicate(networks)


def parse_windows_networks(address_text: str, route_text: str) -> list[Network]:
    addresses, routes = _records(address_text), _records(route_text)
    default_gateways = {
        str(row.get("InterfaceIndex", "")): _address(str(row.get("NextHop", "")))
        for row in routes
        if row.get("DestinationPrefix") == "0.0.0.0/0"
    }
    names = {str(row.get("InterfaceIndex", "")): str(row.get("InterfaceAlias", "")) for row in addresses}
    networks: list[Network] = []
    for row in addresses:
        # PowerShell serializes AddressState either by its name or enum number.
        if str(row.get("AddressState", "")).lower() in ("invalid", "tentative", "duplicate", "0", "1", "2"):
            continue
        cidr = _network(f"{row.get('IPAddress', '')}/{row.get('PrefixLength', '')}")
        if cidr:
            interface = str(row.get("InterfaceAlias", row.get("InterfaceIndex", "")))
            gateway = default_gateways.get(str(row.get("InterfaceIndex", "")), "")
            if gateway and ipaddress.IPv4Address(gateway) not in ipaddress.IPv4Network(cidr):
                gateway = ""
            networks.append(Network(cidr, interface, gateway, "interface"))
    for row in routes:
        cidr = _network(str(row.get("DestinationPrefix", "")))
        if not cidr:
            continue
        # Windows exposes broadcast host routes which are not useful scan targets.
        target = ipaddress.IPv4Network(cidr)
        if target.prefixlen == 32 and any(
            target.network_address == ipaddress.IPv4Network(n.cidr).broadcast_address
            and ipaddress.IPv4Network(n.cidr).prefixlen < 31
            for n in networks
        ):
            continue
        index = str(row.get("InterfaceIndex", ""))
        interface = str(row.get("InterfaceAlias", names.get(index, index)))
        networks.append(Network(cidr, interface, _address(str(row.get("NextHop", ""))), "route"))
    return _deduplicate(networks)


def _mac_route_cidr(destination: str) -> str:
    if destination == "default":
        return ""
    base, _, suffix = destination.partition("/")
    components = base.split(".")
    if not all(component.isdigit() for component in components) or len(components) > 4:
        return ""
    # BSD prints route network addresses in abbreviated form, e.g. 10.20/16.
    prefix = suffix or str(8 * len(components))
    return _network(".".join(components + ["0"] * (4 - len(components))) + "/" + prefix)


def parse_macos_networks(address_text: str, route_text: str) -> list[Network]:
    networks: list[Network] = []
    defaults: dict[str, str] = {}
    routes: list[Network] = []
    for line in route_text.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0] in ("Destination", "Routing", "Internet:"):
            continue
        destination, gateway, flags, interface = fields[:4]
        if destination == "default":
            defaults[interface] = _address(gateway)
            continue
        cidr = _mac_route_cidr(destination)
        if cidr and "R" not in flags and "B" not in flags:
            routes.append(Network(cidr, interface, _address(gateway), "route"))
    interface = ""
    for line in address_text.splitlines():
        match = re.match(r"^([^\s:]+):", line)
        if match:
            interface = match.group(1)
        match = re.search(r"\binet\s+([0-9.]+)(?:\s+-->\s+[0-9.]+)?\s+netmask\s+(\S+)", line)
        if not match:
            continue
        address, mask = match.groups()
        try:
            if mask.startswith("0x"):
                mask = str(ipaddress.IPv4Address(int(mask, 16)))
            cidr = _network(f"{address}/{mask}")
        except ValueError:
            continue
        if cidr:
            gateway = defaults.get(interface, "")
            if gateway and ipaddress.IPv4Address(gateway) not in ipaddress.IPv4Network(cidr):
                gateway = ""
            networks.append(Network(cidr, interface, gateway, "interface"))
    return _deduplicate(networks + routes)


def _powershell(script: str) -> list[str]:
    return [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + script,
    ]


def _detect_networks(warnings: list[str] | None = None) -> list[Network]:
    system = platform.system()
    if system == "Windows":
        addresses = _read_command(
            _powershell(
                "Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength,"
                "InterfaceAlias,InterfaceIndex,AddressState | ConvertTo-Json -Compress"
            ),
            warnings,
        )
        routes = _read_command(
            _powershell(
                "Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,"
                "InterfaceAlias,InterfaceIndex | ConvertTo-Json -Compress"
            ),
            warnings,
        )
        return parse_windows_networks(addresses, routes)
    if system == "Linux":
        return parse_linux_networks(
            _read_command(["ip", "-j", "-4", "addr", "show"], warnings),
            _read_command(["ip", "-j", "-4", "route", "show"], warnings),
        )
    if system == "Darwin":
        return parse_macos_networks(
            _read_command(["ifconfig"], warnings),
            _read_command(["netstat", "-rn", "-f", "inet"], warnings),
        )
    if warnings is not None:
        warnings.append(f"Détection des réseaux non disponible sur {system} ; saisir les cibles manuellement.")
    return []


def detect_networks() -> list[Network]:
    """Return local interfaces and explicit routes. Never starts a scan."""
    return _detect_networks()


def _normalize_mac(value: str) -> str:
    parts = value.replace("-", ":").split(":")
    if len(parts) != 6 or not all(re.fullmatch(r"[0-9a-fA-F]{1,2}", p) for p in parts):
        return ""
    result = ":".join(p.zfill(2).upper() for p in parts)
    if result in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or int(parts[0], 16) & 1:
        return ""
    return result


def _cached_host(address: str, mac: str, source: str) -> Host | None:
    address, mac = _address(address), _normalize_mac(mac)
    if not address or not mac:
        return None
    reason = f"Cache {source} local ; présence actuelle non confirmée"
    return Host(ip=address, mac=mac, status="observed", reason=reason, evidence=[reason])


def parse_linux_neighbors(text: str) -> list[Host]:
    result: dict[tuple[str, str], Host] = {}
    for row in _records(text):
        state = row.get("state", [])
        states = {str(s).upper() for s in state} if isinstance(state, list) else {str(state).upper()}
        if states & {"FAILED", "INCOMPLETE", "NOARP"}:
            continue
        host = _cached_host(str(row.get("dst", "")), str(row.get("lladdr", "")), "ARP/voisins")
        if host:
            result[(host.ip, host.mac)] = host
    return list(result.values())


def parse_arp_neighbors(text: str) -> list[Host]:
    """Parse Windows ``arp -a`` and BSD/macOS ``arp -an`` without localization."""
    result: dict[tuple[str, str], Host] = {}
    for line in text.splitlines():
        address = re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", line)
        mac = re.search(r"\b[\da-fA-F]{1,2}(?:[:-][\da-fA-F]{1,2}){5}\b", line)
        if address and mac:
            host = _cached_host(address.group(), mac.group(), "ARP")
            if host:
                result[(host.ip, host.mac)] = host
    return list(result.values())


def read_neighbors() -> list[Host]:
    """Read the existing cache only; no ping, ARP solicitation, or Nmap run."""
    system = platform.system()
    if system == "Linux":
        return parse_linux_neighbors(_read_command(["ip", "-j", "-4", "neigh", "show"]))
    if system == "Windows":
        return parse_arp_neighbors(_read_command(["arp", "-a"]))
    if system == "Darwin":
        return parse_arp_neighbors(_read_command(["arp", "-an"]))
    return []


def _is_privileged() -> bool:
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return bool(hasattr(os, "geteuid") and os.geteuid() == 0)


def detect_environment(requested_nmap: str = "nmap") -> dict:
    """Local diagnostics; never elevates privileges or sends network traffic."""
    warnings: list[str] = []
    from .scanner import resolve_nmap

    nmap_path = resolve_nmap(requested_nmap) or ""
    version = ""
    if nmap_path:
        output = _read_command([nmap_path, "--version"], warnings)
        version = output.splitlines()[0] if output else ""
    else:
        warnings.append("Nmap introuvable. Installer Nmap puis relancer HardScanner.")
    networks = _detect_networks(warnings)
    if not networks:
        warnings.append("Aucun réseau proposé automatiquement ; saisir une adresse ou un CIDR.")
    return {
        "nmap_path": nmap_path,
        "nmap_version": version,
        "privileged": _is_privileged(),
        "platform": platform.system(),
        "networks": [asdict(network) for network in networks],
        "warnings": warnings,
    }
