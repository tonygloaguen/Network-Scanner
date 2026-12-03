"""Nmap adapter: bounded targets, explicit capabilities, evidence-based hosts."""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from .models import Host, ScanOptions, ScanResult, Service

MAX_ADDRESSES = 4096
AUDIT_SCRIPTS = (
    "smb-protocols",
    "smb2-security-mode",
    "ssl-cert",
    "http-security-headers",
    "ssh2-enum-algos",
    "smb-vuln-ms17-010",
)
UDP_PORTS = "53,67,68,69,123,137,138,161,162,500,514,520,631,1434,1900,4500,5353,5355,5683,11211"
RESPONSE_REASONS = {
    "arp-response",
    "echo-reply",
    "timestamp-reply",
    "address-mask-reply",
    "syn-ack",
    "reset",
    "conn-refused",
    "conn-accepted",
    "localhost-response",
    "udp-response",
    "sctp-init-ack",
    "sctp-abort",
    "proto-response",
}


def validate_targets(text: str) -> list[str]:
    """Accept only IPv4 literals/CIDRs; normalize and remove overlapping ranges."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Indiquez au moins une adresse IPv4 ou un réseau CIDR.")
    tokens = re.split(r"[\s,;]+", text.strip())
    if len(tokens) > MAX_ADDRESSES:
        raise ValueError("Trop de cibles ; limitez le scan à 4 096 adresses.")
    networks = []
    for token in tokens:
        if not re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", token):
            raise ValueError(f"Cible invalide : {token!r}. Utilisez une IPv4 ou un CIDR.")
        try:
            network = ipaddress.IPv4Network(token, strict=False)
        except ValueError as exc:
            raise ValueError(f"Adresse ou réseau invalide : {token!r}.") from exc
        if network.num_addresses > MAX_ADDRESSES:
            raise ValueError("Réseau trop grand : maximum 4 096 adresses par scan (/20).")
        networks.append(network)
    collapsed = list(ipaddress.collapse_addresses(networks))
    if sum(network.num_addresses for network in collapsed) > MAX_ADDRESSES:
        raise ValueError("Le total des réseaux dépasse 4 096 adresses.")
    return [str(n.network_address) if n.prefixlen == 32 else str(n) for n in collapsed]


def validate_ports(text: str) -> str:
    """Validate Nmap's numeric port subset without accepting Nmap switches."""
    if not isinstance(text, str):
        raise ValueError("Les ports doivent être une liste de nombres.")
    text = text.strip()
    if not text:
        return ""
    if len(text) > 40000:
        raise ValueError("Liste de ports trop longue.")
    normalized = []
    for item in text.split(","):
        item = item.strip()
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", item):
            raise ValueError("Ports invalides : exemple 22,80,443,8000-8100.")
        bounds = [int(value) for value in item.split("-")]
        if any(value < 1 or value > 65535 for value in bounds):
            raise ValueError("Les ports doivent être compris entre 1 et 65535.")
        if len(bounds) == 2 and bounds[0] > bounds[1]:
            raise ValueError("Une plage de ports doit être croissante.")
        normalized.append("-".join(str(value) for value in bounds))
    return ",".join(dict.fromkeys(normalized))


def is_privileged() -> bool:
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def build_commands(options: ScanOptions, privileged: bool | None = None) -> list[list[str]]:
    """Return reviewable argv arrays. XML/log destinations are added at execution."""
    targets = validate_targets(options.targets)
    ports = validate_ports(options.ports)
    if options.profile not in {"discovery", "inventory", "thorough"}:
        raise ValueError("Profil inconnu : discovery, inventory ou thorough attendu.")
    if not isinstance(options.timeout, int) or not 1 <= options.timeout <= 86400:
        raise ValueError("Le délai maximum doit être compris entre 1 et 86 400 secondes.")
    if not isinstance(options.nmap_path, str) or not options.nmap_path.strip():
        raise ValueError("Le chemin de Nmap est vide.")
    if privileged is None:
        privileged = is_privileged()
    required = []
    for enabled, label in (
        (options.os_detection, "détection du système"),
        (options.udp, "scan UDP"),
        (options.traceroute, "traceroute"),
    ):
        if enabled:
            required.append(label)
    if required and not privileged:
        raise ValueError("Droits administrateur requis pour : " + ", ".join(required) + ".")
    if options.profile == "discovery" and (required or options.audit or options.skip_discovery or ports):
        raise ValueError(
            "Le profil Découverte accepte uniquement les cibles ; utilisez Inventaire pour les options avancées."
        )
    base = [options.nmap_path, "--reason", "-T3", "--stats-every", "2s", "--max-retries", "2"]
    discovery = ["-PE", "-PS22,80,443,445,3389", "-PA80,443"] if privileged else ["-PS22,80,443,445,3389"]
    if options.profile == "discovery":
        return [base + ["-sn"] + discovery + targets]
    skip = options.skip_discovery or options.profile == "thorough"
    cmd = base + ["-sT", "-sV", "--version-light", "--host-timeout", "180s"]
    cmd += ["-Pn"] if skip else discovery
    cmd += ["-p", ports] if ports else ["--top-ports", "1000"]
    if options.os_detection:
        cmd += ["-O", "--osscan-limit"]
    if options.traceroute:
        # Nmap does not implement traceroute with a TCP connect scan.
        cmd[cmd.index("-sT")] = "-sS"
        cmd += ["--traceroute"]
    if options.audit:
        cmd += ["--script", ",".join(AUDIT_SCRIPTS), "--script-timeout", "30s"]
    commands = [cmd + targets]
    if options.udp:
        udp = base + ["-sU", "-sV", "--version-light", "--host-timeout", "180s", "-p", UDP_PORTS]
        udp += ["-Pn"] if skip else discovery
        commands.append(udp + targets)
    return commands


def _scripts(parent: ET.Element | None) -> dict[str, str]:
    if parent is None:
        return {}
    result = {}
    for script in parent.findall("script"):
        output = script.get("output", "")
        if not output:
            output = "\n".join(f"{item.get('key', '')}: {item.text or ''}".strip(": ") for item in script.iter("elem"))
        result[script.get("id", "unknown")] = output
    return result


def _integer(value: str | None, default: int = 0) -> int:
    try:
        return int(value or default)
    except (TypeError, ValueError):
        return default


def _has_response(host_node: ET.Element, host: Host) -> bool:
    """-Pn's user-set is an assumption, and filtered is not proof of a host."""
    status = host_node.find("status")
    if status is not None and status.get("reason", "") in RESPONSE_REASONS:
        return True
    if host.mac:
        return True
    for port in host_node.findall("ports/port"):
        state = port.find("state")
        if state is None:
            continue
        if state.get("reason_ip") not in {None, "", host.ip}:
            continue
        if state.get("state") == "open":
            return True
        if state.get("state") == "closed" and state.get("reason") in RESPONSE_REASONS | {"port-unreach"}:
            return True
    for extra in host_node.findall("ports/extraports"):
        if extra.get("state") != "closed":
            continue
        for reasons in extra.findall("extrareasons"):
            # Aggregated ICMP errors omit their sender. A router may produce them.
            if reasons.get("reason") in RESPONSE_REASONS and _integer(reasons.get("count")) > 0:
                return True
    return False


def parse_nmap_xml(xml: str) -> list[Host]:
    if len(xml) > 64 * 1024 * 1024:
        raise ValueError("Rapport XML trop volumineux (maximum 64 Mio).")
    if "<!ENTITY" in xml.upper():
        raise ValueError("Les entités XML ne sont pas acceptées.")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"Rapport Nmap XML incomplet ou invalide : {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Ce fichier n'est pas un rapport XML Nmap.")
    hosts = []
    for node in root.findall("host"):
        address = next((a for a in node.findall("address") if a.get("addrtype") == "ipv4"), None)
        if address is None:
            continue
        try:
            ip = str(ipaddress.IPv4Address(address.get("addr", "")))
        except ValueError:
            continue
        state = node.find("status")
        host = Host(ip=ip, reason=state.get("reason", "") if state is not None else "")
        host.timed_out = node.get("timedout", "false").lower() in {"true", "1"}
        names = node.findall("hostnames/hostname")
        host.hostname = names[0].get("name", "") if names else ""
        mac = next((a for a in node.findall("address") if a.get("addrtype") == "mac"), None)
        if mac is not None:
            host.mac, host.vendor = mac.get("addr", ""), mac.get("vendor", "")
        for port in node.findall("ports/port"):
            port_id = _integer(port.get("portid"))
            if not 1 <= port_id <= 65535:
                continue
            port_state, service = port.find("state"), port.find("service")
            values = service.attrib if service is not None else {}
            host.services.append(
                Service(
                    port=port_id,
                    protocol=port.get("protocol", "tcp"),
                    state=port_state.get("state", "unknown") if port_state is not None else "unknown",
                    name=values.get("name", ""),
                    product=values.get("product", ""),
                    version=values.get("version", ""),
                    extra=values.get("extrainfo", ""),
                    tunnel=values.get("tunnel", ""),
                    cpes=[c.text for c in service.findall("cpe") if c.text] if service is not None else [],
                    scripts=_scripts(port),
                )
            )
            if not host.device_type:
                host.device_type = values.get("devicetype", "")
        host.scripts = _scripts(node.find("hostscript"))
        matches = sorted(node.findall("os/osmatch"), key=lambda m: _integer(m.get("accuracy")), reverse=True)
        if matches:
            host.os = matches[0].get("name", "")
            host.os_accuracy = _integer(matches[0].get("accuracy"))
            osclass = matches[0].find("osclass")
            if osclass is not None:
                host.device_type = osclass.get("type", "") or host.device_type
        host.hops = [dict(hop.attrib) for hop in node.findall("trace/hop")]
        if _has_response(node, host):
            host.status = "up"
            host.evidence.append("Réponse réseau observée par Nmap")
        else:
            host.status = "unconfirmed"
            host.evidence.append("Aucune réponse prouvant la présence de cette adresse")
        if host.timed_out:
            host.evidence.append("Délai Nmap dépassé pour cet équipement ; inventaire incomplet")
        hosts.append(host)
    return hosts


def _merge_hosts(existing: list[Host], incoming: list[Host]) -> list[Host]:
    indexed = {host.ip: host for host in existing}
    for new in incoming:
        old = indexed.get(new.ip)
        if old is None:
            indexed[new.ip] = new
            continue
        if new.status == "up":
            old.status = "up"
            old.reason = new.reason
        for name in ("hostname", "mac", "vendor", "os", "device_type"):
            if getattr(new, name):
                setattr(old, name, getattr(new, name))
        old.os_accuracy = max(old.os_accuracy, new.os_accuracy)
        old.timed_out = old.timed_out or new.timed_out
        services = {(s.protocol, s.port): s for s in old.services}
        services.update({(s.protocol, s.port): s for s in new.services})
        old.services = sorted(services.values(), key=lambda s: (s.protocol, s.port))
        old.scripts.update(new.scripts)
        if new.hops:
            old.hops = new.hops
        old.evidence = list(dict.fromkeys(old.evidence + new.evidence))
        if old.status == "up":
            old.evidence = [e for e in old.evidence if not e.startswith("Aucune réponse")]
    return sorted(indexed.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip)))


def _terminate(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def _read_log(path: Path, position: int = 0, limit: int = 16000) -> tuple[str, int]:
    """Read newly appended log bytes, bounding memory even for noisy scripts."""
    with path.open("rb") as stream:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(position, size - limit))
        data = stream.read(limit)
        return data.decode("utf-8", errors="replace"), stream.tell()


def run_scan(options: ScanOptions, callback: Callable[[str, str], None], cancel_event: threading.Event) -> ScanResult:
    """Run without a shell or stdin. Cancellation/timeout always reap Nmap."""
    commands = build_commands(options)
    executable = shutil.which(options.nmap_path)
    if executable is None:
        raise RuntimeError("Nmap est introuvable. Installez Nmap ou renseignez son chemin complet.")
    result = ScanResult(targets=validate_targets(options.targets), profile=options.profile)
    deadline = time.monotonic() + options.timeout
    if not is_privileged():
        result.warnings.append("Mode sans privilèges : découverte TCP ; visibilité ARP/ICMP limitée.")
    if options.profile == "thorough" or options.skip_discovery:
        result.warnings.append(
            "Le mode sans ping teste chaque cible ; les adresses sans preuve restent non confirmées."
        )
    result.warnings.append(
        "Absence de réponse ≠ absence d'équipement. Le scan porte uniquement sur les ports sélectionnés."
    )
    completed_stages = 0
    try:
        with tempfile.TemporaryDirectory(prefix="hardscanner-") as temp:
            for index, command in enumerate(commands):
                if cancel_event.is_set():
                    result.cancelled = True
                    break
                if time.monotonic() >= deadline:
                    result.partial = True
                    result.warnings.append("Délai maximum global atteint ; étapes restantes non exécutées.")
                    break
                xml_path = Path(temp) / f"scan-{index}.xml"
                log_path = Path(temp) / f"scan-{index}.log"
                argv = [executable] + command[1:] + ["-oX", str(xml_path)]
                result.commands.append(command)
                callback("phase", f"Nmap : étape {index + 1}/{len(commands)}")
                callback("log", shlex.join(command))
                log_position = 0
                next_update = time.monotonic() + 1
                deadline_exceeded = False
                with log_path.open("wb") as log:
                    try:
                        process = subprocess.Popen(
                            argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, shell=False
                        )
                    except OSError as exc:
                        raise RuntimeError(f"Impossible de lancer Nmap : {exc}") from exc
                    try:
                        while process.poll() is None:
                            if time.monotonic() >= next_update:
                                update, log_position = _read_log(log_path, log_position)
                                if update.strip():
                                    callback("log", update)
                                next_update = time.monotonic() + 1
                            if cancel_event.wait(0.15):
                                result.cancelled = True
                                _terminate(process)
                                break
                            if time.monotonic() >= deadline:
                                _terminate(process)
                                deadline_exceeded = True
                                result.partial = True
                                result.warnings.append(
                                    "Délai maximum atteint ; résultats de cette étape indisponibles."
                                )
                                callback("log", result.warnings[-1])
                                break
                        process.wait()
                    finally:
                        _terminate(process)
                update, log_position = _read_log(log_path, log_position)
                if update.strip():
                    callback("log", update)
                log_text, _ = _read_log(log_path)
                if result.cancelled:
                    break
                if deadline_exceeded:
                    break
                if process.returncode:
                    raise RuntimeError(f"Nmap a échoué (code {process.returncode}).\n{log_text[-4000:]}")
                if not xml_path.exists():
                    raise RuntimeError("Nmap n'a produit aucun rapport XML.")
                if xml_path.stat().st_size > 64 * 1024 * 1024:
                    raise RuntimeError("Rapport XML trop volumineux (maximum 64 Mio). Réduisez le périmètre.")
                xml = xml_path.read_text(encoding="utf-8", errors="replace")
                root = ET.fromstring(xml)
                finished = root.find("runstats/finished")
                if finished is not None and finished.get("exit") == "error":
                    raise RuntimeError(f"Nmap : {finished.get('errormsg', 'erreur inconnue')}")
                result.hosts = _merge_hosts(result.hosts, parse_nmap_xml(xml))
                completed_stages += 1
                confirmed = sum(host.status == "up" for host in result.hosts)
                callback("phase", f"{confirmed} équipement(s) confirmé(s)")
    except (RuntimeError, ValueError, OSError, ET.ParseError) as exc:
        if not completed_stages:
            raise RuntimeError(str(exc)) from exc
        result.partial = True
        result.warnings.append(f"Étape Nmap interrompue ; résultats précédents conservés : {exc}")
        callback("log", result.warnings[-1])
    finally:
        result.finished_at = datetime.now(timezone.utc).isoformat()
    if result.cancelled:
        result.partial = True
        result.warnings.append("Analyse annulée ; seules les étapes déjà terminées sont conservées.")
    timed_out = [host.ip for host in result.hosts if host.timed_out]
    if timed_out:
        result.partial = True
        result.warnings.append(
            f"Inventaire incomplet : délai Nmap dépassé pour {len(timed_out)} équipement(s) : "
            + ", ".join(timed_out[:20])
            + ("…" if len(timed_out) > 20 else "")
        )
    return result
