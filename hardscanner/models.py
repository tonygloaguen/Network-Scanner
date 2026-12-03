"""Shared, serializable results; no GUI or scanner dependencies."""

import ipaddress
import re
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    cpes: list[str] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)
    tunnel: str = ""
    os_type: str = ""


@dataclass
class Finding:
    title: str
    severity: str = "info"
    confidence: str = "À vérifier"
    evidence: str = ""
    recommendation: str = ""
    source: str = ""
    port: str = ""
    cves: list[str] = field(default_factory=list)


@dataclass
class Host:
    ip: str
    status: str = "up"
    reason: str = ""
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os: str = ""
    os_accuracy: int = 0
    device_type: str = ""
    services: list[Service] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    hops: list[dict] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    timed_out: bool = False
    os_source: str = ""
    hardware: str = ""
    hardware_source: str = ""
    mac_shared_with: list[str] = field(default_factory=list)
    mac_shared_count: int = 0


@dataclass
class Network:
    cidr: str
    interface: str = ""
    gateway: str = ""
    source: str = "interface"


@dataclass
class ScanOptions:
    targets: str
    profile: str = "inventory"
    ports: str = ""
    skip_discovery: bool = False
    os_detection: bool = False
    udp: bool = False
    traceroute: bool = False
    audit: bool = False
    timeout: int = 900
    nmap_path: str = "nmap"
    host_timeout: int = 0
    version_intensity: int = 7


@dataclass
class ScanResult:
    targets: list[str] = field(default_factory=list)
    hosts: list[Host] = field(default_factory=list)
    networks: list[Network] = field(default_factory=list)
    commands: list[list[str]] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str = ""
    warnings: list[str] = field(default_factory=list)
    cancelled: bool = False
    profile: str = "inventory"
    partial: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: object) -> "ScanResult":
        """Validate the complete JSON before constructing any result for the GUI."""
        raw = _object(data, cls, "rapport")
        if "hosts" not in raw:
            raise ValueError("Ce fichier n'est pas un rapport HardScanner : hosts absent.")
        values = {
            key: value
            for key, value in raw.items()
            if key not in {"hosts", "networks", "commands", "targets", "warnings"}
        }
        for key in ("started_at", "finished_at", "profile"):
            if key in values:
                values[key] = _text(values[key], key, 100)
        for key in ("cancelled", "partial"):
            if key in values:
                values[key] = _boolean(values[key], key)
        values["targets"] = [_cidr(item, "cible") for item in _list(raw.get("targets", []), "targets", 4096)]
        values["warnings"] = _texts(raw.get("warnings", []), "warnings", 10000)
        values["commands"] = [
            _texts(command, "commande", 8192, 10000) for command in _list(raw.get("commands", []), "commands", 64)
        ]
        values["networks"] = [_network_from_dict(item) for item in _list(raw.get("networks", []), "networks", 4096)]
        values["hosts"] = [_host_from_dict(item) for item in _list(raw["hosts"], "hosts", 4096)]
        addresses = [host.ip for host in values["hosts"]]
        if len(set(addresses)) != len(addresses):
            raise ValueError("Le rapport contient plusieurs équipements pour la même adresse IPv4.")
        return cls(**values)


def _object(value, cls, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} : un objet JSON est attendu.")
    unknown = set(value) - {item.name for item in fields(cls)}
    if unknown:
        raise ValueError(f"{label} : champ non reconnu ({', '.join(map(str, unknown))}).")
    return dict(value)


def _text(value, label, limit=200000):
    if not isinstance(value, str) or len(value) > limit or "\0" in value:
        raise ValueError(f"{label} : texte invalide ou trop long (maximum {limit} caractères).")
    return value


def _list(value, label, limit):
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"{label} : liste attendue (maximum {limit} éléments).")
    return value


def _texts(value, label, limit=10000, text_limit=200000):
    return [_text(item, label, text_limit) for item in _list(value, label, limit)]


def _boolean(value, label):
    if type(value) is not bool:
        raise ValueError(f"{label} : booléen true/false attendu.")
    return value


def _number(value, label, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{label} : entier attendu entre {minimum} et {maximum}.")
    return value


def _ipv4(value, label):
    value = _text(value, label, 32)
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ValueError(f"{label} : adresse IPv4 invalide.") from exc


def _cidr(value, label):
    value = _text(value, label, 32)
    try:
        network = ipaddress.IPv4Network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"{label} : réseau IPv4 invalide.") from exc
    return str(network) if "/" in value else str(network.network_address)


def _scripts_from_dict(value, label):
    if not isinstance(value, dict) or len(value) > 4096:
        raise ValueError(f"{label} : dictionnaire de scripts attendu (maximum 4 096).")
    return {
        _text(key, "nom du script", 1024): _text(output, "résultat du script", 2000000) for key, output in value.items()
    }


def _network_from_dict(value):
    raw = _object(value, Network, "réseau")
    raw["cidr"] = _cidr(raw.get("cidr"), "réseau.cidr")
    for key in ("interface", "gateway", "source"):
        if key in raw:
            raw[key] = _text(raw[key], f"réseau.{key}", 4096)
    if raw.get("gateway"):
        raw["gateway"] = _ipv4(raw["gateway"], "passerelle")
    return Network(**raw)


def _service_from_dict(value):
    raw = _object(value, Service, "service")
    raw["port"] = _number(raw.get("port"), "service.port", 1, 65535)
    for key in ("protocol", "state", "name", "product", "version", "extra", "tunnel", "os_type"):
        if key in raw:
            raw[key] = _text(raw[key], f"service.{key}")
    if raw.get("protocol", "tcp") not in {"tcp", "udp", "sctp"}:
        raise ValueError("service.protocol : tcp, udp ou sctp attendu.")
    if raw.get("state", "open") not in {
        "open",
        "closed",
        "filtered",
        "unfiltered",
        "open|filtered",
        "closed|filtered",
        "unknown",
    }:
        raise ValueError("service.state : état de port non reconnu.")
    raw["cpes"] = _texts(raw.get("cpes", []), "CPE", 4096, 4096)
    raw["scripts"] = _scripts_from_dict(raw.get("scripts", {}), "service.scripts")
    return Service(**raw)


def _finding_from_dict(value):
    raw = _object(value, Finding, "observation")
    if "title" not in raw:
        raise ValueError("observation.title : champ obligatoire.")
    for key in ("title", "severity", "confidence", "evidence", "recommendation", "source", "port"):
        if key in raw:
            raw[key] = _text(raw[key], f"observation.{key}", 2000000)
    if raw.get("severity", "info") not in {"info", "low", "medium", "high", "critical"}:
        raise ValueError("observation.severity : niveau non reconnu.")
    raw["cves"] = _texts(raw.get("cves", []), "CVE", 4096, 100)
    if any(not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve, re.I) for cve in raw["cves"]):
        raise ValueError("Identifiant CVE invalide.")
    return Finding(**raw)


def _host_from_dict(value):
    raw = _object(value, Host, "équipement")
    raw["ip"] = _ipv4(raw.get("ip"), "équipement.ip")
    for key in (
        "status",
        "reason",
        "hostname",
        "mac",
        "vendor",
        "os",
        "device_type",
        "os_source",
        "hardware",
        "hardware_source",
    ):
        if key in raw:
            raw[key] = _text(raw[key], f"équipement.{key}", 4096)
    raw.setdefault("status", "unconfirmed")
    if raw["status"] not in {"up", "unconfirmed", "observed", "down"}:
        raise ValueError("équipement.status : statut non reconnu.")
    if "os_accuracy" in raw:
        raw["os_accuracy"] = _number(raw["os_accuracy"], "confiance OS", 0, 100)
    if "timed_out" in raw:
        raw["timed_out"] = _boolean(raw["timed_out"], "équipement.timed_out")
    raw["evidence"] = _texts(raw.get("evidence", []), "preuves", 10000)
    raw["mac_shared_with"] = [
        _ipv4(item, "équipement.mac_shared_with")
        for item in _list(raw.get("mac_shared_with", []), "équipement.mac_shared_with", 32)
    ]
    if len(set(raw["mac_shared_with"])) != len(raw["mac_shared_with"]) or raw["ip"] in raw["mac_shared_with"]:
        raise ValueError("équipement.mac_shared_with : adresses distinctes, différentes de l'équipement, attendues.")
    raw["mac_shared_count"] = _number(
        raw.get("mac_shared_count", len(raw["mac_shared_with"])), "équipement.mac_shared_count", 0, 4095
    )
    if raw["mac_shared_count"] < len(raw["mac_shared_with"]):
        raise ValueError("équipement.mac_shared_count : le total doit couvrir les adresses associées.")
    raw["scripts"] = _scripts_from_dict(raw.get("scripts", {}), "équipement.scripts")
    raw["services"] = [_service_from_dict(item) for item in _list(raw.get("services", []), "services", 65535)]
    raw["findings"] = [_finding_from_dict(item) for item in _list(raw.get("findings", []), "observations", 10000)]
    hops = []
    for hop in _list(raw.get("hops", []), "sauts", 512):
        if not isinstance(hop, dict) or set(hop) - {"ttl", "ipaddr", "rtt", "host"}:
            raise ValueError("saut : objet Nmap non valide.")
        validated = {_text(key, "champ du saut", 32): _text(item, "valeur du saut", 4096) for key, item in hop.items()}
        if validated.get("ipaddr"):
            validated["ipaddr"] = _ipv4(validated["ipaddr"], "saut.ipaddr")
        hops.append(validated)
    raw["hops"] = hops
    return Host(**raw)
