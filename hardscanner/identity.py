"""Correlate declared identities without treating ports or hardware as an OS.

Only Nmap TCP/IP fingerprints carry a numerical accuracy. Service banners and
protocol responses remain attributed indications, even when very specific.
"""

from __future__ import annotations

import ipaddress
import re

from .models import Host, Service

NMAP_OS_SOURCE = "Empreinte TCP/IP Nmap"
_PREFIX = "Identification : "
_MAC_SOURCE = "Constructeur MAC :"
MAX_SHARED_PEERS = 32


def _normalized_mac(value: str) -> str:
    """Return a canonical unicast MAC without changing the observation itself."""
    value = value.strip()
    if not any(
        re.fullmatch(pattern, value, re.I)
        for pattern in (
            r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",
            r"(?:[0-9a-f]{2}-){5}[0-9a-f]{2}",
            r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}",
            r"[0-9a-f]{12}",
        )
    ):
        return ""
    compact = re.sub(r"[:.\-]", "", value).upper()
    if compact == "000000000000" or int(compact[:2], 16) & 1:
        return ""
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def correlate_mac_addresses(hosts: list[Host]) -> list[Host]:
    """Correlate visible MAC observations without reinterpreting their OS.

    A shared MAC can represent several addresses on one interface, a proxy,
    repeater or virtual network. It does not establish a physical connection,
    device manufacturer, address conflict, or current presence of cached hosts.
    """
    groups: dict[str, set[str]] = {}
    observed: dict[str, str] = {}
    for host in hosts:
        host.mac_shared_with = []
        host.mac_shared_count = 0
        if host.status not in {"up", "observed"}:
            continue
        mac = _normalized_mac(host.mac)
        if not mac:
            continue
        try:
            ip = str(ipaddress.IPv4Address(host.ip))
        except ValueError:
            continue
        groups.setdefault(mac, set()).add(ip)
        observed[ip] = mac
    ordered_groups = {mac: sorted(peers, key=ipaddress.IPv4Address) for mac, peers in groups.items()}
    for host in hosts:
        group_mac = observed.get(host.ip) if host.status in {"up", "observed"} else None
        if group_mac and len(ordered_groups[group_mac]) > 1:
            peers = ordered_groups[group_mac]
            host.mac_shared_count = len(peers) - 1
            # Bounded samples avoid quadratic-sized reports when a proxy ARP
            # gateway answers for every IP of a /20; the count remains exact.
            host.mac_shared_with = [peer for peer in peers[: MAX_SHARED_PEERS + 1] if peer != host.ip][
                :MAX_SHARED_PEERS
            ]
        _apply_shared_mac_safety(host)
    return hosts


def identify_hosts(hosts: list[Host]) -> list[Host]:
    """Correlate a complete snapshot before estimating each device's identity."""
    correlate_mac_addresses(hosts)
    for host in hosts:
        identify_host(host)
    return hosts


def _apply_shared_mac_safety(host: Host) -> None:
    """Keep raw MAC evidence while preventing it from becoming device identity."""
    host.evidence = [item for item in host.evidence if not item.startswith(_PREFIX + "MAC visible partagée")]
    count = max(host.mac_shared_count, len(host.mac_shared_with))
    if not count:
        return
    if host.hardware_source.startswith(_MAC_SOURCE):
        host.hardware, host.hardware_source = "", ""
        host.evidence = [item for item in host.evidence if not item.startswith(_PREFIX + "Matériel :")]
    peers = ", ".join(host.mac_shared_with[:12])
    remainder = count - min(12, len(host.mac_shared_with))
    if remainder:
        peers += (" et " if peers else "") + f"{remainder} autre(s) adresse(s)"
    host.evidence.append(
        _PREFIX + f"MAC visible partagée avec {peers}. Le fabricant MAC n'identifie pas chaque équipement. "
        "Répéteur, proxy ARP, interface virtuelle ou plusieurs IP sur une interface possibles ; "
        "aucun lien physique ni conflit IP déduit. "
        "Les observations de cache ne confirment pas la présence actuelle."
    )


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
    netbios = service.name.casefold() == "netbios-ns"
    netbios_windows = netbios and (
        "windows" in service.product.casefold()
        or _family(service.os_type) == "Windows"
        or any(_family(_os_cpe(cpe)) == "Windows" for cpe in service.cpes)
    )
    if netbios_windows:
        # Nmap's generic NetBIOS node-status signature may attach a Windows
        # OS/CPE to printers and Samba too. This is protocol compatibility.
        candidates.append(
            (
                35,
                "Protocole NetBIOS compatible Windows",
                f"{source} : compatibilité NetBIOS ; ne confirme pas le système Windows",
            )
        )
    # A distro suffix identifies the service's build environment, not a
    # verified host distribution or its release number.
    banner = " ".join((service.product, service.version, service.extra))
    for distro in ("Raspbian", "Ubuntu", "Debian", "Fedora", "CentOS", "Alpine"):
        if re.search(rf"\b{re.escape(distro)}\b", banner, re.I):
            candidates.append((65, f"Linux ({distro} probable)", f"{source} : bannière de distribution"))
            break
    for cpe in service.cpes:
        name = _os_cpe(cpe)
        if name and not (netbios_windows and _family(name) == "Windows"):
            candidates.append((60, name, f"{source} : CPE système déclaré"))
    if service.os_type.strip() and not (netbios_windows and _family(service.os_type) == "Windows"):
        candidates.append((50, service.os_type.strip()[:1000], f"{source} : famille détectée par Nmap"))
    return candidates


def _scripts_for(host: Host) -> dict[str, str]:
    scripts = dict(host.scripts)
    for service in host.services:
        if service.state == "open":
            scripts.update(service.scripts)
    return scripts


def _rdp_version(scripts: dict[str, str]) -> str:
    version = _field(scripts.get("rdp-ntlm-info", ""), "Product_Version")
    if re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,6}", version) and int(version.split(".", 1)[0]) >= 3:
        return version
    return ""


def _os_candidates(host: Host, scripts: dict[str, str]) -> list[tuple[int, str, str]]:
    candidates = [candidate for service in host.services for candidate in _service_candidates(service)]
    declared = _field(scripts.get("smb-os-discovery", ""), "OS", "os")
    if declared:
        candidates.append((90, declared, "SMB : système déclaré (smb-os-discovery)"))
    version = _rdp_version(scripts)
    unix_rdp = any(re.search(r"\b(?:xrdp|freerdp)\b", s.product, re.I) for s in host.services)
    if version and not unix_rdp:
        candidates.append(
            (70, f"Windows probable (NTLM {version})", "RDP : version NTLM déclarée, édition indéterminée")
        )
    snmp = scripts.get("snmp-sysdescr", "").strip()
    if snmp and _family(snmp):
        candidates.append((75, snmp.splitlines()[0][:1000], "SNMP : description système déclarée"))
    return candidates


def os_conflict_summary(host: Host) -> str:
    """Present conflicting family clues without changing the original results."""
    primary = _family(host.os)
    families = {family for _, name, _ in _os_candidates(host, _scripts_for(host)) if (family := _family(name))}
    if primary:
        families.add(primary)
    if len(families) < 2:
        return ""
    ordered = ([primary] if primary else []) + sorted(families - {primary})
    return "OS à confirmer : " + " / ".join(ordered) + " (indices divergents)"


def identify_host(host: Host) -> Host:
    """Enrich in place, keeping provenance and numerical confidence separate.

    This can be called again after TCP/UDP merging or neighbor enrichment.
    A fingerprint is retained, and conflicting protocol declarations are made
    explicit instead of inheriting its confidence percentage.
    """
    host.evidence = [item for item in host.evidence if not item.startswith(_PREFIX)]
    scripts = _scripts_for(host)
    candidates = _os_candidates(host, scripts)

    smb = scripts.get("smb-os-discovery", "")
    declared = _field(smb, "OS", "os")
    if not host.hostname:
        host.hostname = _field(smb, "FQDN", "fqdn") or _field(smb, "Computer name", "NetBIOS computer name", "server")

    rdp = scripts.get("rdp-ntlm-info", "")
    version = _rdp_version(scripts)
    if version:
        host.evidence.append(_PREFIX + f"RDP/NTLM déclare la version {version} ; édition Windows non déterminée")
    if not host.hostname:
        host.hostname = _field(rdp, "DNS_Computer_Name") or _field(rdp, "NetBIOS_Computer_Name")
    if not host.hostname:
        name = _field(scripts.get("nbstat", ""), "NetBIOS name", "server_name", "workstation_name")
        host.hostname = name.split(",", 1)[0].strip()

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

    _apply_shared_mac_safety(host)
    mac_derived = host.hardware_source.startswith(_MAC_SOURCE)
    if mac_derived and "raspberry pi" not in host.vendor.lower():
        host.hardware, host.hardware_source = "", ""
    can_infer_hardware = not host.hardware or mac_derived or host.hardware_source.startswith("Nom d’hôte")
    shared = host.mac_shared_count > 0 or bool(host.mac_shared_with)
    printing = next(
        (service for service in host.services if service.state == "open" and service.name in {"ipp", "jetdirect"}),
        None,
    )
    hp_description = re.search(r"\b(?:HP|Hewlett[ -]Packard)\b", scripts.get("snmp-sysdescr", ""), re.I)
    if printing is not None and hp_description and can_infer_hardware:
        host.hardware = "Équipement d’impression HP"
        host.hardware_source = (
            "SNMP : description HP déclarée ; "
            f"service d’impression {printing.name} ({printing.port}/{printing.protocol})"
        )
    elif "raspberry pi" in host.vendor.lower() and not shared and can_infer_hardware:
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
