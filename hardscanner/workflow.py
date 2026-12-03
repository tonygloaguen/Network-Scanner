"""Shared result enrichment for the native interface and command line."""

import ipaddress

from .audit import analyze_host
from .discovery import read_neighbors
from .identity import identify_host
from .models import Network, ScanResult


def enrich_result(result: ScanResult, networks: list[Network]) -> ScanResult:
    result.networks = networks
    for host in result.hosts:
        identify_host(host)
        host.findings = analyze_host(host)
    if result.cancelled:
        return result
    targets = [ipaddress.ip_network(c) for c in result.targets]
    known = {h.ip: h for h in result.hosts}
    for neighbor in read_neighbors():
        if not any(ipaddress.ip_address(neighbor.ip) in n for n in targets):
            continue
        previous = known.get(neighbor.ip)
        if previous is None:
            result.hosts.append(neighbor)
            known[neighbor.ip] = neighbor
        elif previous.status != "up":
            previous.status = "observed"
            previous.mac = previous.mac or neighbor.mac
            previous.evidence += neighbor.evidence
            previous.evidence.append("Cache voisin local : cette observation ne confirme pas une présence actuelle.")
    for host in result.hosts:
        identify_host(host)
    return result
