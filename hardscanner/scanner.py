"""Nmap adapter: bounded targets, explicit capabilities, evidence-based hosts."""

from __future__ import annotations

import codecs
import copy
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
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import cast

from .identity import NMAP_OS_SOURCE, _normalized_mac, identify_hosts
from .models import Host, ScanOptions, ScanResult, Service

MAX_ADDRESSES = 4096
MAX_XML_BYTES = 64 * 1024 * 1024
XML_CHUNK_BYTES = 64 * 1024
IDENTITY_SCRIPTS = ("smb-os-discovery", "rdp-ntlm-info", "nbstat")
UDP_IDENTITY_SCRIPTS = ("nbstat", "snmp-info", "snmp-sysdescr")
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


def resolve_nmap(path: str = "nmap") -> str | None:
    """Find Nmap without replacing a misspelled explicit path with another binary."""
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        return None
    located = shutil.which(path)
    if located:
        return located
    if path.lower() not in {"nmap", "nmap.exe"}:
        return None
    candidates: list[Path] = []
    if sys.platform == "win32":
        roots = [
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.environ.get("PROGRAMW6432", ""),
        ]
        candidates = [Path(root) / "Nmap" / "nmap.exe" for root in dict.fromkeys(roots) if root]
    elif sys.platform == "darwin":
        candidates = [Path("/opt/homebrew/bin/nmap"), Path("/usr/local/bin/nmap")]
    for candidate in candidates:
        if candidate.is_file() and (sys.platform == "win32" or os.access(candidate, os.X_OK)):
            return str(candidate)
    return None


def build_commands(options: ScanOptions, privileged: bool | None = None) -> list[list[str]]:
    """Return reviewable argv arrays. XML/log destinations are added at execution."""
    if not isinstance(options, ScanOptions):
        raise ValueError("Les paramètres du scan sont invalides.")
    targets = validate_targets(options.targets)
    ports = validate_ports(options.ports)
    if not isinstance(options.profile, str) or options.profile not in {"discovery", "inventory", "thorough"}:
        raise ValueError("Profil inconnu : discovery, inventory ou thorough attendu.")
    if type(options.timeout) is not int or not 1 <= options.timeout <= 86400:
        raise ValueError("Le délai maximum doit être compris entre 1 et 86 400 secondes.")
    if type(options.host_timeout) is not int or not 0 <= options.host_timeout <= 86400:
        raise ValueError("Le délai par équipement doit être compris entre 0 et 86 400 secondes (0 = sans limite).")
    if type(options.version_intensity) is not int or not 0 <= options.version_intensity <= 9:
        raise ValueError("L'intensité de détection des versions doit être un entier entre 0 et 9.")
    if (
        not isinstance(options.nmap_path, str)
        or not options.nmap_path.strip()
        or "\0" in options.nmap_path
        or len(options.nmap_path) > 32767
    ):
        raise ValueError("Le chemin de Nmap est vide ou invalide.")
    for name in ("skip_discovery", "os_detection", "udp", "traceroute", "audit"):
        if type(getattr(options, name)) is not bool:
            raise ValueError(f"L'option {name} doit être un booléen true/false.")
    if privileged is None:
        privileged = is_privileged()
    elif type(privileged) is not bool:
        raise ValueError("L'état des privilèges doit être un booléen.")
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
    if options.host_timeout:
        base += ["--host-timeout", f"{options.host_timeout}s"]
    discovery = ["-PE", "-PS22,80,443,445,3389", "-PA80,443"] if privileged else ["-PS22,80,443,445,3389"]
    if options.profile == "discovery":
        return [base + ["-sn"] + discovery + targets]
    skip = options.skip_discovery or options.profile == "thorough"
    cmd = base + ["-sT", "-sV", "--version-intensity", str(options.version_intensity)]
    cmd += ["-Pn"] if skip else discovery
    cmd += ["-p", ports] if ports else ["--top-ports", "1000"]
    if options.os_detection:
        # An explicit request should also try hosts without both an open and
        # closed port. Nmap itself reports weaker matches with their accuracy.
        cmd += ["-O"]
    if options.traceroute:
        # Nmap does not implement traceroute with a TCP connect scan.
        cmd[cmd.index("-sT")] = "-sS"
        cmd += ["--traceroute"]
    scripts = IDENTITY_SCRIPTS + (AUDIT_SCRIPTS if options.audit else ())
    cmd += ["--script", ",".join(scripts), "--script-timeout", "30s"]
    commands = [cmd + targets]
    if options.udp:
        udp = base + ["-sU", "-sV", "--version-intensity", str(options.version_intensity), "-p", UDP_PORTS]
        udp += ["-Pn"] if skip else discovery
        udp += ["--script", ",".join(UDP_IDENTITY_SCRIPTS), "--script-timeout", "30s"]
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
    if len(xml) > MAX_XML_BYTES:
        raise ValueError("Rapport XML trop volumineux (maximum 64 Mio).")
    if "<!ENTITY" in xml.upper():
        raise ValueError("Les entités XML ne sont pas acceptées.")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"Rapport Nmap XML incomplet ou invalide : {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Ce fichier n'est pas un rapport XML Nmap.")
    host_nodes = root.findall("host")
    if len(host_nodes) > MAX_ADDRESSES:
        raise ValueError("Le rapport XML dépasse 4 096 équipements.")
    hosts = []
    for node in host_nodes:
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
            if not host.hostname:
                host.hostname = values.get("hostname", "")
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
                    os_type=values.get("ostype", ""),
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
            if not 0 <= host.os_accuracy <= 100:
                raise ValueError("La précision de l'empreinte Nmap doit être comprise entre 0 et 100.")
            host.os_source = NMAP_OS_SOURCE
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
    return identify_hosts(hosts)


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
        if new.mac:
            old_mac, new_mac = _normalized_mac(old.mac), _normalized_mac(new.mac)
            if old.mac and (not old_mac or old_mac != new_mac):
                # The manufacturer belongs to the observed MAC, not the IP.
                # Do not keep an old interface's vendor when its MAC changes.
                old.vendor = ""
                if old.hardware_source.startswith("Constructeur MAC :"):
                    old.hardware, old.hardware_source = "", ""
            old.mac = new.mac
            old.vendor = new.vendor or old.vendor
        elif new.vendor and not old.mac:
            old.vendor = new.vendor
        for name in ("hostname", "device_type", "hardware", "hardware_source"):
            if getattr(new, name):
                setattr(old, name, getattr(new, name))
        # Keep each fingerprint name paired with its own accuracy; a generic
        # UDP service estimate must not replace a TCP fingerprint at 98%.
        old_fingerprint = bool(old.os and (old.os_accuracy or old.os_source == NMAP_OS_SOURCE))
        new_fingerprint = bool(new.os and (new.os_accuracy or new.os_source == NMAP_OS_SOURCE))
        if new.os and (not old.os or (new_fingerprint and (not old_fingerprint or new.os_accuracy > old.os_accuracy))):
            old.os, old.os_accuracy, old.os_source = new.os, new.os_accuracy, new.os_source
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
    return identify_hosts(sorted(indexed.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip))))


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


class _NmapStream:
    """Consume only complete direct <host> children from an append-only XML file.

    Finished nodes are detached immediately. Both file size and event count are
    bounded; a pending/truncated host is never converted into an observation.
    """

    def __init__(self, path: Path):
        self.path = path
        self.position = 0
        self.parser: ET.XMLPullParser[ET.Element] = ET.XMLPullParser(events=("start", "end"))
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.security_tail = ""
        self.stack: list[ET.Element] = []
        self.host_count = 0

    def read(self, on_host: Callable[[Host], None], *, drain: bool = False) -> None:
        if not self.path.exists():
            return
        size = self.path.stat().st_size
        if size > MAX_XML_BYTES:
            raise ValueError("Rapport XML trop volumineux (maximum 64 Mio). Réduisez le périmètre.")
        if size < self.position:
            raise ValueError("Le rapport XML Nmap a été tronqué pendant sa lecture.")
        # A normal poll reads up to 1 MiB, then returns control to cancellation.
        # Once Nmap has exited, drain the remaining bytes within the same 64 MiB cap.
        remaining = MAX_XML_BYTES if drain else 16 * XML_CHUNK_BYTES
        with self.path.open("rb") as stream:
            stream.seek(self.position)
            while remaining:
                data = stream.read(min(XML_CHUNK_BYTES, remaining))
                if not data:
                    break
                self.position += len(data)
                if self.position > MAX_XML_BYTES:
                    raise ValueError("Rapport XML trop volumineux (maximum 64 Mio).")
                remaining -= len(data)
                text = self.decoder.decode(data)
                inspected = self.security_tail + text
                if "<!ENTITY" in inspected.upper():
                    raise ValueError("Les entités XML ne sont pas acceptées.")
                self.security_tail = inspected[-16:]
                self.parser.feed(text)
                events = cast(Iterator[tuple[str, ET.Element]], self.parser.read_events())
                for event, node in events:
                    if event == "start":
                        if not self.stack and node.tag != "nmaprun":
                            raise ValueError("Ce fichier n'est pas un rapport XML Nmap.")
                        self.stack.append(node)
                        continue
                    if len(self.stack) == 2:
                        if node.tag == "host":
                            self.host_count += 1
                            if self.host_count > MAX_ADDRESSES:
                                raise ValueError("Le rapport XML dépasse 4 096 équipements par étape.")
                            wrapper = ET.Element("nmaprun")
                            wrapper.append(node)
                            for host in parse_nmap_xml(ET.tostring(wrapper, encoding="unicode")):
                                on_host(host)
                        self.stack[0].remove(node)
                        node.clear()
                    self.stack.pop()


def run_scan(
    options: ScanOptions,
    callback: Callable[[str, str], None],
    cancel_event: threading.Event,
    *,
    on_hosts: Callable[[list[Host]], None] | None = None,
) -> ScanResult:
    """Run Nmap, publishing independent snapshots of fully received hosts.

    Nmap's XML is read while it grows. Aborted scans retain complete host nodes
    even during the first stage. Callbacks run on this function's calling thread.
    """
    commands = build_commands(options)
    executable = resolve_nmap(options.nmap_path)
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
                command = [executable] + command[1:]
                argv = command + ["-oX", str(xml_path)]
                result.commands.append(command)
                stage = "UDP" if "-sU" in command else "Découverte" if "-sn" in command else "TCP"
                callback("stage", f"{stage} · étape {index + 1}/{len(commands)}")
                callback("phase", f"Nmap : étape {index + 1}/{len(commands)}")
                callback("log", shlex.join(command))
                log_position = 0
                next_update = time.monotonic() + 1
                deadline_exceeded = False
                xml_stream = _NmapStream(xml_path)

                def refresh_hosts(*, drain: bool = False, stream: _NmapStream = xml_stream) -> None:
                    received: list[Host] = []
                    try:
                        stream.read(received.append, drain=drain)
                    finally:
                        # Preserve completed hosts preceding a malformed XML suffix.
                        if received:
                            result.hosts = _merge_hosts(result.hosts, received)
                            confirmed = sum(host.status == "up" for host in result.hosts)
                            callback("phase", f"{confirmed} équipement(s) confirmé(s) · analyse en cours")
                            if on_hosts is not None:
                                on_hosts(copy.deepcopy(result.hosts))

                with log_path.open("wb") as log:
                    try:
                        process = subprocess.Popen(
                            argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, shell=False
                        )
                    except OSError as exc:
                        raise RuntimeError(f"Impossible de lancer Nmap : {exc}") from exc
                    try:
                        while process.poll() is None:
                            refresh_hosts()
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
                                    "Délai maximum atteint ; seuls les équipements entièrement reçus sont conservés."
                                )
                                callback("log", result.warnings[-1])
                                break
                        process.wait()
                    finally:
                        _terminate(process)
                refresh_hosts(drain=True)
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
                if xml_path.stat().st_size > MAX_XML_BYTES:
                    raise RuntimeError("Rapport XML trop volumineux (maximum 64 Mio). Réduisez le périmètre.")
                xml = xml_path.read_text(encoding="utf-8", errors="replace")
                completed_hosts = parse_nmap_xml(xml)
                root = ET.fromstring(xml)
                finished = root.find("runstats/finished")
                if finished is not None and finished.get("exit") == "error":
                    raise RuntimeError(f"Nmap : {finished.get('errormsg', 'erreur inconnue')}")
                result.hosts = _merge_hosts(result.hosts, completed_hosts)
                completed_stages += 1
                confirmed = sum(host.status == "up" for host in result.hosts)
                callback("phase", f"{confirmed} équipement(s) confirmé(s)")
    except (RuntimeError, ValueError, OSError, ET.ParseError) as exc:
        if not completed_stages and not result.hosts:
            raise RuntimeError(str(exc)) from exc
        result.partial = True
        result.warnings.append(f"Étape Nmap interrompue ; équipements entièrement reçus conservés : {exc}")
        callback("log", result.warnings[-1])
    finally:
        result.finished_at = datetime.now(timezone.utc).isoformat()
    if result.cancelled:
        result.partial = True
        result.warnings.append("Analyse annulée ; seuls les équipements entièrement reçus sont conservés.")
    timed_out = [host.ip for host in result.hosts if host.timed_out]
    if timed_out:
        result.partial = True
        result.warnings.append(
            f"Inventaire incomplet : délai Nmap dépassé pour {len(timed_out)} équipement(s) : "
            + ", ".join(timed_out[:20])
            + ("…" if len(timed_out) > 20 else "")
        )
    return result
