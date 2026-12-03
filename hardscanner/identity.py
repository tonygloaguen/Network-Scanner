"""Correlate declared identities without treating ports or hardware as an OS.

Only Nmap TCP/IP fingerprints carry a numerical accuracy. Service banners and
protocol responses remain attributed indications, even when very specific.
"""

from __future__ import annotations

import re

from .models import Host, Service

NMAP_OS_SOURCE = "Empreinte TCP/IP Nmap"
_PREFIX = "Identification : "


def _field(output: str, *names: str) -> str:
    pattern = "|".join(re.escape(name) for name in names)
    match = re.search(rf"^[ \t]*(?:{pattern})[ \t]*:[ \t]*([^\r\n]*)", output, re.I | re.M)
    if not match:
        return ""
    value = match.group(1).strip()[:1000]
    return "" if value.lower() in {"unknown", "<unknown>", "n/a", "none", "-"} else value


def _family(value: str) -> str:
    value = value.lower()
    if "windows" in value:
        return "Windows"
    if any(word in value for word in ("linux", "ubuntu", "debian", "raspbian", "raspberry pi os", "centos", "fedora")):
        return "Linux"
    if "freebsd" in value:
        return "FreeBSD"
    if "openbsd" in value:
        return "OpenBSD"
    if "mac os" in value or "macos" in value or "darwin" in value:
        return "macOS"
    return ""


def _os_cpe(cpe: str) -> str:
    """Use OS CPEs only; application CPEs say nothing about their host OS."""
    if cpe.startswith("cpe:/o:"):
        parts = cpe[7:].split(":")
    elif cpe.startswith("cpe:2.3:o:"):
        parts = cpe[10:].split(":")
    else:
        return ""
    if len(parts) < 2:
        return ""
    vendor, product = parts[:2]
    version = parts[2] if len(parts) > 2 and parts[2] not in {"", "*", "-"} else ""
    if vendor == "microsoft" and product.startswith("windows"):
        name = product.replace("_", " ").capitalize()
    elif product == "linux_kernel":
        return f"Linux (noyau {version})" if version else "Linux"
    elif vendor in {"canonical", "debian", "freebsd", "openbsd", "apple", "redhat"}:
        name = product.replace("_", " ")
        if not _family(name) and vendor not in {"freebsd", "openbsd", "apple"}:
            name = f"Linux ({name})"
    else:
        return ""
    return f"{name} {version}".strip()[:1000]


def _service_candidates(service: Service) -> list[tuple[int, str, str]]:
    if service.state != "open":
        return []
    source = f"Service {service.port}/{service.protocol}"
    candidates = []
    # A distro suffix identifies the service's build environment, not a
    # verified host distribution or its release number.
    banner = " ".join((service.product, service.version, service.extra))
    for distro in ("Raspbian", "Ubuntu", "Debian", "Fedora", "CentOS", "Alpine"):
        if re.search(rf"\b{re.escape(distro)}\b", banner, re.I):
            candidates.append((65, f"Linux ({distro} probable)", f"{source} : bannière de distribution"))
            break
    for cpe in service.cpes:
        name = _os_cpe(cpe)
        if name:
            candidates.append((60, name, f"{source} : CPE système déclaré"))
    if service.os_type.strip():
        candidates.append((50, service.os_type.strip()[:1000], f"{source} : famille détectée par Nmap"))
    return candidates


def identify_host(host: Host) -> Host:
    """Enrich in place, keeping provenance and numerical confidence separate.

    This can be called again after TCP/UDP merging or neighbor enrichment.
    A fingerprint is retained, and conflicting protocol declarations are made
    explicit instead of inheriting its confidence percentage.
    """
    host.evidence = [item for item in host.evidence if not item.startswith(_PREFIX)]
    candidates: list[tuple[int, str, str]] = []
    scripts = dict(host.scripts)
    for service in host.services:
        if service.state == "open":
            scripts.update(service.scripts)
        candidates.extend(_service_candidates(service))

    smb = scripts.get("smb-os-discovery", "")
    declared = _field(smb, "OS", "os")
    if declared:
        candidates.append((90, declared, "SMB : système déclaré (smb-os-discovery)"))
    if not host.hostname:
        host.hostname = _field(smb, "FQDN", "fqdn") or _field(smb, "Computer name", "NetBIOS computer name", "server")

    rdp = scripts.get("rdp-ntlm-info", "")
    version = _field(rdp, "Product_Version")
    if re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,6}", version) and int(version.split(".", 1)[0]) >= 3:
        host.evidence.append(_PREFIX + f"RDP/NTLM déclare la version {version} ; édition Windows non déterminée")
        # xrdp/FreeRDP can implement Windows-compatible protocols on Unix.
        unix_rdp = any(re.search(r"\b(?:xrdp|freerdp)\b", s.product, re.I) for s in host.services)
        if not unix_rdp:
            candidates.append(
                (70, f"Windows probable (NTLM {version})", "RDP : version NTLM déclarée, édition indéterminée")
            )
    if not host.hostname:
        host.hostname = _field(rdp, "DNS_Computer_Name") or _field(rdp, "NetBIOS_Computer_Name")
    if not host.hostname:
        name = _field(scripts.get("nbstat", ""), "NetBIOS name", "server_name", "workstation_name")
        host.hostname = name.split(",", 1)[0].strip()

    snmp = scripts.get("snmp-sysdescr", "").strip()
    if snmp and _family(snmp):
        candidates.append((75, snmp.splitlines()[0][:1000], "SNMP : description système déclarée"))

    fingerprint = bool(host.os and (host.os_accuracy or host.os_source == NMAP_OS_SOURCE))
    if fingerprint and host.os_accuracy < 90 and declared:
        # Preserve the actual old percentage alongside its original label,
        # outside regenerated identity evidence so repeated enrichment keeps it.
        host.evidence.append(
            f"Empreinte Nmap initiale : {host.os} ({host.os_accuracy} %) ; remplacée par la déclaration SMB."
        )
        host.os, host.os_source, host.os_accuracy = declared, "SMB : système déclaré (smb-os-discovery)", 0
    elif fingerprint:
        host.os_source = NMAP_OS_SOURCE
    elif candidates:
        _, host.os, host.os_source = max(candidates, key=lambda candidate: candidate[0])
        host.os_accuracy = 0

    for _, name, source in candidates:
        family, selected_family = _family(name), _family(host.os)
        prefix = "Indices divergents — " if family and selected_family and family != selected_family else ""
        host.evidence.append(_PREFIX + f"{prefix}{source} : {name}")

    if "raspberry pi" in host.vendor.lower():
        host.hardware = "Raspberry Pi (interface réseau)"
        host.hardware_source = f"Constructeur MAC : {host.vendor[:1000]} ; modèle non déterminé"
    elif re.search(r"(?:^|[.\-_])raspberrypi(?:[.\-_]|\d|$)", host.hostname, re.I) and (
        not host.hardware or host.hardware_source.startswith("Nom d’hôte")
    ):
        host.hardware = "Raspberry Pi possible"
        host.hardware_source = "Nom d’hôte uniquement ; matériel non confirmé"
    if host.hardware:
        host.evidence.append(_PREFIX + f"Matériel : {host.hardware} — {host.hardware_source}")
    host.evidence = list(dict.fromkeys(host.evidence))
    return host
