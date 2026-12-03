"""Shared result enrichment for the native interface and command line."""

import ipaddress

from .audit import analyze_host
from .discovery import read_neighbors
from .identity import identify_hosts
from .models import Network, ScanResult


def enrich_result(result: ScanResult, networks: list[Network]) -> ScanResult:
    result.networks = networks
    identify_hosts(result.hosts)
    for host in result.hosts:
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
        else:
            # A confirmed TCP response may omit its MAC. Supplement that
            # metadata from the cache without replacing a fresh Nmap address
            # or treating a cached neighbor as an independent presence proof.
            if not previous.mac and neighbor.mac:
                previous.mac = neighbor.mac
                previous.vendor = neighbor.vendor
                previous.evidence += neighbor.evidence
                previous.evidence.append("Adresse MAC issue du cache voisin local ; identité matérielle non confirmée.")
            if previous.status != "up":
                previous.status = "observed"
                previous.evidence += neighbor.evidence
                previous.evidence.append(
                    "Cache voisin local : cette observation ne confirme pas une présence actuelle."
                )
    identify_hosts(result.hosts)
    return result
