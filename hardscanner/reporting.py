"""Portable French reports and an honest logical network map (standard library)."""

from __future__ import annotations

import copy
import csv
import html
import io
import ipaddress
import json
import math
import re
import shlex
from pathlib import Path

from . import __version__
from .identity import correlate_mac_addresses, os_conflict_summary
from .models import Host, ScanResult, Service

SEVERITY_LABELS = {
    "critical": "Critique",
    "high": "Élevée",
    "medium": "Modérée",
    "low": "Faible",
    "info": "Information",
}
SEVERITY_COLORS = {"critical": "#b91c1c", "high": "#b91c1c", "medium": "#a16207", "low": "#2563eb", "info": "#64748b"}
STATUS_LABELS = {"up": "Confirmé", "unconfirmed": "Non confirmé", "down": "Sans réponse", "observed": "Cache voisin"}
_INVALID_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _report_result(result: ScanResult) -> ScanResult:
    # Older saved reports lack shared-MAC metadata. Correlate on a copy so
    # exporting never modifies the displayed result or its OS declarations.
    prepared = copy.deepcopy(result)
    correlate_mac_addresses(prepared.hosts)
    return prepared


def _escape(value: object) -> str:
    return html.escape(_INVALID_XML.sub("", str(value)), quote=True)


def _short(value: object, size: int = 39) -> str:
    text = str(value).replace("\n", " ").replace("\r", " ")
    return text if len(text) <= size else text[: size - 1] + "…"


def _ip_sort(host: Host) -> tuple:
    try:
        ip = ipaddress.ip_address(host.ip)
        return (ip.version, int(ip))
    except ValueError:
        return (9, host.ip)


def _os_observation_label(host: Host) -> str:
    label = host.os or "Système non identifié"
    if host.os and host.os_accuracy:
        label += f" — correspondance d’empreinte Nmap : {host.os_accuracy} %"
    return label


def _os_label(host: Host) -> str:
    return os_conflict_summary(host) or _os_observation_label(host)


def _os_source(host: Host) -> str:
    # Older reports have no explicit source; their percentage was a Nmap match.
    return host.os_source or ("Empreinte Nmap" if host.os_accuracy else "Source non enregistrée")


def _mac_notice(host: Host) -> str:
    if not host.mac_shared_count:
        return ""
    peers = ", ".join(host.mac_shared_with)
    remaining = host.mac_shared_count - len(host.mac_shared_with)
    if remaining > 0:
        peers += f" et {remaining} autre(s) IP"
    return (
        "Même MAC observée pour : "
        + peers
        + ". Le constructeur de cette MAC ne permet pas d’identifier le matériel de chaque IP. "
        "Un répéteur, un proxy ARP, une interface virtuelle ou plusieurs IP sur une même interface sont possibles ; "
        "cela ne prouve ni un lien physique ni un conflit d’adresses IP."
    )


def _groups(result: ScanResult) -> list[tuple[str, str, list[Host]]]:
    """Use only explicitly known prefixes. A guessed /24 is never a network fact."""
    known = {}
    for network in result.networks:
        try:
            parsed = ipaddress.ip_network(network.cidr, strict=False)
        except ValueError:
            continue
        if parsed.prefixlen:
            known[parsed] = " · ".join(filter(None, [network.interface, network.source]))
    for target in result.targets:
        if "/" not in target:
            continue
        try:
            parsed = ipaddress.ip_network(target, strict=False)
        except ValueError:
            continue
        if 0 < parsed.prefixlen < parsed.max_prefixlen:
            known.setdefault(parsed, "Périmètre demandé")
    buckets: dict[str, list[Host]] = {}
    descriptions = {str(n): desc for n, desc in known.items()}
    ordered = sorted(known, key=lambda n: (-n.prefixlen, n.version, int(n.network_address)))
    for host in sorted(result.hosts, key=_ip_sort):
        label = "Réseau indéterminé"
        try:
            address = ipaddress.ip_address(host.ip)
        except ValueError:
            address = None
        for prefix in ordered:
            if address is not None and address.version == prefix.version and address in prefix:
                label = str(prefix)
                break
        buckets.setdefault(label, []).append(host)
    return [(label, descriptions.get(label, "Masque réseau non observé"), hosts) for label, hosts in buckets.items()]


def topology_svg(result: ScanResult) -> str:
    """Return a self-contained SVG; edges are membership, never inferred cables."""
    result = _report_result(result)
    groups = _groups(result)
    width = 1120
    height = 188 + sum(95 + math.ceil(len(hosts) / 3) * 260 for _, _, hosts in groups)
    if not groups:
        height += 140
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} '
        f'{height}" role="img" aria-labelledby="map-title map-desc">',
        '<title id="map-title">HardScanner — carte logique des équipements</title>',
        '<desc id="map-desc">Les regroupements correspondent aux préfixes connus. Les traits indiquent une '
        "appartenance logique, pas un câblage physique.</desc>",
        '<rect width="100%" height="100%" rx="20" fill="#eef3f8"/>',
        '<rect width="1120" height="116" rx="20" fill="#112238"/>',
        '<rect y="90" width="1120" height="26" fill="#112238"/>',
        '<text x="34" y="42" fill="#5eead4" font-size="12" font-weight="700" letter-spacing="2" '
        'font-family="Arial,sans-serif">HARDSCANNER / INVENTAIRE RÉSEAU</text>',
        '<text x="34" y="77" fill="#ffffff" font-size="27" font-weight="700" font-family="Arial,sans-serif">'
        "Carte logique des équipements</text>",
        '<text x="34" y="145" fill="#526277" font-size="12" font-family="Arial,sans-serif">Traits = appartenance '
        "au réseau · Aucun lien physique n’est déduit · Orange = présence non confirmée</text>",
        '<text x="34" y="163" fill="#526277" font-size="11" font-family="Arial,sans-serif">Pourcentages = '
        "correspondances d’empreintes Nmap, sans garantie de version exacte du système</text>",
    ]
    if result.profile == "demo":
        parts.append(
            '<text x="1086" y="42" text-anchor="end" fill="#fde68a" font-size="12" '
            'font-weight="700" font-family="Arial,sans-serif">DÉMONSTRATION · DONNÉES FICTIVES</text>'
        )
    y = 177
    if not groups:
        parts.append(
            '<text x="34" y="210" fill="#526277" font-size="18" font-family="Arial,sans-serif">Aucun équipement '
            "dans ce résultat.</text>"
        )
    for label, description, hosts in groups:
        parts += [
            f'<text x="34" y="{y + 22}" fill="#112238" font-size="20" font-weight="700" '
            f'font-family="Arial,sans-serif">{_escape(label)}</text>',
            f'<text x="34" y="{y + 45}" fill="#526277" font-size="12" font-family="Arial,sans-serif">'
            f"{_escape(_short(description, 95))} · {len(hosts)} équipement(s)</text>",
        ]
        card_top = y + 71
        for index, host in enumerate(hosts):
            column, row = index % 3, index // 3
            x, cy = 34 + column * 358, card_top + row * 260
            confirmed = host.status == "up"
            accent = "#0f766e" if confirmed else "#b45309"
            status = STATUS_LABELS.get(host.status, host.status)
            if getattr(host, "timed_out", False):
                status += " · Scan incomplet"
            open_services = [s for s in host.services if s.state == "open"]
            ports = ", ".join(f"{s.port}/{s.protocol}" for s in open_services[:5]) or "Aucun port ouvert observé"
            if len(open_services) > 5:
                ports += f" +{len(open_services) - 5}"
            conflict = os_conflict_summary(host)
            os_text = conflict or host.os or "Système non identifié"
            if not conflict and host.os and host.os_accuracy:
                os_text += f" (empreinte Nmap {host.os_accuracy} %)"
            mac_label = (
                f"MAC partagée · {host.mac_shared_count + 1} IP observées"
                if host.mac_shared_count
                else "Constructeur MAC : " + (host.vendor or "Non identifié")
            )
            parts += [
                "<g><title>"
                + _escape(
                    f"{host.ip}\n{_os_label(host)}\nSource OS : {_os_source(host)}\n"
                    f"Observation OS conservée : {_os_observation_label(host)}\n"
                    f"Matériel : {host.hardware or 'Non identifié'}\n"
                    f"Source matériel : {host.hardware_source or 'Non observée'}\n"
                    f"MAC observée : {host.mac or 'Non observée'}\n"
                    f"Constructeur MAC observé : {host.vendor or 'Non identifié'}\n"
                    f"{_mac_notice(host)}"
                )
                + "</title>",
                f'<path d="M {x + 166} {cy - 16} V {cy}" stroke="#a8b8c9" stroke-width="2" stroke-dasharray="4 4"/>',
                f'<rect x="{x}" y="{cy}" width="336" height="234" rx="12" fill="#ffffff" stroke="#d5e0eb"/>',
                f'<rect x="{x}" y="{cy}" width="5" height="234" rx="2" fill="{accent}"/>',
                f'<text x="{x + 18}" y="{cy + 29}" fill="#112238" font-size="17" font-weight="700" '
                f'font-family="Arial,sans-serif">{_escape(host.ip)}</text>',
                f'<text x="{x + 18}" y="{cy + 50}" fill="#334155" font-size="12" font-family="Arial,sans-serif">'
                f"{_escape(_short(host.hostname or 'Nom non résolu', 43))}</text>",
                f'<text x="{x + 18}" y="{cy + 74}" fill="#526277" font-size="12" font-family="Arial,sans-serif">'
                f"{_escape(_short(os_text, 43))}</text>",
                f'<text x="{x + 18}" y="{cy + 92}" fill="#526277" font-size="10" font-family="Arial,sans-serif">'
                f"{_escape(_short('Source OS : ' + (_os_source(host) if host.os else 'Non observée'), 51))}</text>",
                f'<text x="{x + 18}" y="{cy + 116}" fill="#334155" font-size="12" font-family="Arial,sans-serif">'
                f"{_escape(_short('Matériel : ' + (host.hardware or 'Non identifié'), 43))}</text>",
                f'<text x="{x + 18}" y="{cy + 134}" fill="#526277" font-size="10" font-family="Arial,sans-serif">'
                f"{_escape(_short('Source : ' + (host.hardware_source or 'Non observée'), 51))}</text>",
                f'<text x="{x + 18}" y="{cy + 159}" fill="#526277" font-size="11" font-family="Arial,sans-serif">'
                f"{_escape(_short(mac_label, 47))}</text>",
                f'<text x="{x + 18}" y="{cy + 187}" fill="#526277" font-size="11" font-family="Arial,sans-serif">'
                f"{_escape(_short(ports, 47))}</text>",
                f'<text x="{x + 18}" y="{cy + 215}" fill="{accent}" font-size="11" font-weight="700" '
                f'font-family="Arial,sans-serif">{_escape(status.upper())} · {len(host.findings)} point(s) à '
                f"examiner</text>",
                "</g>",
            ]
        y += 95 + math.ceil(len(hosts) / 3) * 260
    parts.append("</svg>")
    return "\n".join(parts)


def _service_table(host: Host) -> str:
    rows = []
    for service in sorted(host.services, key=lambda s: (s.protocol, s.port)):
        version = " ".join(filter(None, [service.product, service.version, service.extra]))
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{_escape(v)}</td>"
                for v in [
                    f"{service.port}/{service.protocol}",
                    service.state,
                    service.name,
                    version,
                    service.os_type,
                    ", ".join(service.cpes),
                ]
            )
            + "</tr>"
        )
    if not rows:
        return '<p class="muted">Aucun service observé. Cela ne démontre pas l’absence de service.</p>'
    return (
        '<div class="table-scroll"><table><thead><tr><th>Port</th><th>État</th><th>Service</th><th>Produit / '
        "version observés</th><th>OS annoncé</th><th>CPE</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div>"
    )


def _host_details(host: Host, index: int) -> str:
    parts = [
        f'<details class="host" id="host-{index}" open><summary>{_escape(host.ip)} <span class="muted">'
        f"{_escape(host.hostname)}</span></summary>"
    ]
    if getattr(host, "timed_out", False):
        parts.append(
            '<aside class="warning"><strong>Inventaire incomplet pour cet équipement.</strong> Le délai Nmap par '
            "hôte a été atteint ; les services absents de ce rapport peuvent ne pas avoir été examinés.</aside>"
        )
    conflict = os_conflict_summary(host)
    if conflict:
        parts.append(
            '<aside class="warning"><strong>'
            + _escape(conflict)
            + ".</strong> Les réponses des services et l’empreinte ne désignent pas la même famille de système. "
            "L’observation initiale et son score sont conservés ci-dessous sans résoudre cette contradiction.</aside>"
        )
    parts.append(
        '<dl class="facts">'
        + "".join(
            f"<div><dt>{_escape(k)}</dt><dd>{_escape(v or 'Non observé')}</dd></div>"
            for k, v in [
                ("Présence", STATUS_LABELS.get(host.status, host.status)),
                ("Motif Nmap", host.reason),
                ("Adresse MAC", host.mac),
                ("Constructeur MAC observé", host.vendor),
                ("MAC également observée pour", ", ".join(host.mac_shared_with)),
                ("Autres IP partageant cette MAC", str(host.mac_shared_count) if host.mac_shared_count else ""),
                ("Système estimé", _os_label(host)),
                *([("Observation OS conservée", _os_observation_label(host))] if conflict else []),
                ("Source du système", _os_source(host) if host.os else ""),
                ("Matériel estimé", host.hardware),
                ("Source du matériel", host.hardware_source),
                ("Type", host.device_type),
            ]
        )
        + "</dl>"
    )
    if host.mac_shared_count:
        parts.append('<aside class="warning"><strong>MAC partagée.</strong> ' + _escape(_mac_notice(host)) + "</aside>")
    parts.append(_service_table(host))
    if host.evidence:
        parts.append(
            "<h4>Observations de présence et d’identité</h4><ul>"
            + "".join(f"<li>{_escape(item)}</li>" for item in host.evidence)
            + "</ul>"
        )
    if host.findings:
        parts.append("<h4>Points de sécurité</h4>")
        for finding in host.findings:
            color = SEVERITY_COLORS.get(finding.severity, "#64748b")
            parts.append(
                f'<section class="finding" style="border-left-color:{color}"><div class="finding-title"><strong>'
                f'{_escape(finding.title)}</strong><span style="color:{color}">'
                f'{_escape(SEVERITY_LABELS.get(finding.severity, finding.severity))}</span></div><p class="muted">'
                f"{_escape(finding.confidence)} · {_escape(finding.source)} {_escape(finding.port)}</p><pre>"
                f"{_escape(finding.evidence)}</pre><p><strong>Action proposée :</strong> "
                f"{_escape(finding.recommendation)}</p>"
            )
            if finding.cves:
                parts.append("<p><strong>Références signalées :</strong> " + _escape(", ".join(finding.cves)) + "</p>")
            parts.append("</section>")
    else:
        parts.append(
            '<p class="muted">Aucun point signalé dans ce résultat ; ce n’est pas une certification d’absence de '
            "vulnérabilité.</p>"
        )
    scripts = [(key, value) for key, value in host.scripts.items()]
    scripts += [
        (f"{service.port}/{service.protocol} · {key}", value)
        for service in host.services
        for key, value in service.scripts.items()
    ]
    if scripts:
        parts.append(
            "<details><summary>Sorties des scripts Nmap</summary>"
            + "".join(f"<h4>{_escape(key)}</h4><pre>{_escape(value)}</pre>" for key, value in scripts)
            + "</details>"
        )
    if host.hops:
        parts.append(
            "<details><summary>Sauts de routage observés</summary><pre>"
            + _escape(json.dumps(host.hops, ensure_ascii=False, indent=2))
            + '</pre><p class="muted">Un traceroute expose certains sauts de niveau 3, pas les commutateurs ni '
            "les liens physiques.</p></details>"
        )
    parts.append("</details>")
    return "".join(parts)


def _html_report(result: ScanResult) -> str:
    result = _report_result(result)
    confirmed = sum(host.status == "up" for host in result.hosts)
    uncertain = len(result.hosts) - confirmed
    services = sum(service.state == "open" for host in result.hosts for service in host.services)
    findings = sum(len(host.findings) for host in result.hosts)
    partial = (
        getattr(result, "partial", False)
        or result.cancelled
        or not result.finished_at
        or any(getattr(host, "timed_out", False) for host in result.hosts)
    )
    parts = [
        '<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width, initial-scale=1"><title>HardScanner — rapport réseau</title><style>',
        _CSS,
        '</style></head><body><header><div class="brand">HARDSCANNER <span>RAPPORT D’ANALYSE</span></div><h1>'
        "Votre réseau, plus lisible.</h1><p>Inventaire des équipements, services observés et points de sécurité "
        "à examiner.</p></header><main>",
    ]
    parts.append(
        '<section class="metadata"><div><strong>Périmètre :</strong> '
        + _escape(", ".join(result.targets) or "Non indiqué")
        + "</div><div><strong>Profil :</strong> "
        + _escape(result.profile)
        + "</div><div><strong>Début (UTC) :</strong> "
        + _escape(result.started_at)
        + "</div><div><strong>Fin (UTC) :</strong> "
        + _escape(result.finished_at or "Non terminée")
        + "</div></section>"
    )
    parts.append(
        '<section class="stats">'
        + "".join(
            f'<div class="stat"><strong>{number}</strong><span>{label}</span></div>'
            for number, label in [
                (confirmed, "Équipements confirmés"),
                (uncertain, "Présences non confirmées"),
                (services, "Ports ouverts observés"),
                (findings, "Points à examiner"),
            ]
        )
        + "</section>"
    )
    if partial:
        parts.append(
            '<aside class="warning"><strong>Résultat partiel.</strong> Une interruption, un délai atteint, une '
            "étape en erreur ou une fin non enregistrée limite la couverture. Les absences et les totaux ne "
            "décrivent pas un inventaire complet.</aside>"
        )
    if result.warnings:
        parts.append(
            '<aside class="warning"><strong>Observations de couverture</strong><ul>'
            + "".join(f"<li>{_escape(item)}</li>" for item in result.warnings)
            + "</ul></aside>"
        )
    parts.append(
        '<section class="panel"><h2>Carte du réseau</h2><p class="muted">Regroupements par préfixe connu. Cette '
        "carte représente l’appartenance logique des équipements ; elle ne reconstitue pas le câblage.</p><div "
        'class="map">' + topology_svg(result) + "</div></section>"
    )
    parts.append(
        '<section class="panel"><h2>Inventaire</h2><div class="table-scroll"><table><thead><tr><th>Adresse '
        "IP</th><th>Nom</th><th>Constructeur MAC observé</th><th>Présence</th><th>Système estimé</th>"
        "<th>Matériel estimé</th>"
        "<th>Ports ouverts</th><th>"
        "Points de sécurité</th></tr></thead><tbody>"
    )
    hosts = sorted(result.hosts, key=_ip_sort)
    for index, host in enumerate(hosts):
        parts.append(
            f'<tr><td><a href="#host-{index}">{_escape(host.ip)}</a></td><td>'
            f"{_escape(host.hostname or '—')}</td><td>{_escape(host.vendor or '—')}"
            + (
                f'<br><span class="mac-shared">MAC partagée · {host.mac_shared_count + 1} IP observées</span>'
                if host.mac_shared_count
                else ""
            )
            + "</td><td>"
            f"{_escape(STATUS_LABELS.get(host.status, host.status))}</td><td>"
            f'{_escape(_os_label(host))}<br><span class="muted">'
            f"{_escape(_os_source(host) if host.os else '')}</span></td><td>"
            f"{_escape(host.hardware or 'Non identifié')}</td><td>{sum(s.state == 'open' for s in host.services)}</td>"
            f"<td>{len(host.findings)}</td></tr>"
        )
    if not hosts:
        parts.append('<tr><td colspan="8">Aucun équipement observé dans ce résultat.</td></tr>')
    parts.append('</tbody></table></div></section><section class="panel"><h2>Détails et preuves</h2>')
    parts.extend(_host_details(host, index) for index, host in enumerate(hosts))
    parts.append(
        '</section><section class="panel"><h2>Portée de l’analyse</h2><ul><li>Les équipements silencieux, '
        "éteints, isolés ou bloqués par un pare-feu peuvent rester invisibles.</li><li>Le mode sans découverte "
        "préalable (-Pn) suppose la disponibilité d’une cible ; il ne constitue pas une preuve de présence.</li>"
        "<li>Un port filtré ou ouvert|filtré n’est pas compté comme ouvert.</li><li>Les versions sont celles "
        "exposées par les services. Une bannière ou un numéro de version ne prouve pas une vulnérabilité ; des "
        "correctifs peuvent être rétroportés.</li><li>Le système estimé provient d’une empreinte Nmap ou "
        "d’indices des services ; sa source est indiquée. Un pourcentage concerne uniquement une "
        "correspondance d’empreinte Nmap, pas une probabilité ni une garantie de version exacte.</li><li>Le matériel "
        "et le système sont "
        "distincts : identifier un Raspberry Pi ne permet pas de connaître sa distribution Linux. Un "
        "constructeur MAC décrit l’adresse observée, qui peut être celle d’un intermédiaire réseau. Une MAC "
        "partagée entre plusieurs IP ne prouve ni leur lien physique ni un conflit d’IP. Un nom d’hôte reste "
        "un indice déclaratif.</li><li>Les scripts "
        "choisis vérifient un périmètre limité. L’absence de résultat ne signifie pas l’absence de "
        "vulnérabilité.</li><li>Un réseau adjacent doit disposer d’une route et autoriser les sondes. ARP ne "
        "traverse pas les routeurs.</li></ul></section>"
    )
    if result.commands:
        parts.append(
            '<section class="panel"><details><summary>Commandes exécutées</summary>'
            + "".join(f"<pre>{_escape(shlex.join(command))}</pre>" for command in result.commands)
            + "</details></section>"
        )
    parts.append(
        "</main><footer>HardScanner · Rapport autonome · Les données de découverte et d’audit restent à "
        "interpréter dans leur contexte.</footer></body></html>"
    )
    return "".join(parts)


def export_html(result: ScanResult, path: str | Path) -> None:
    Path(path).write_text(_html_report(result), encoding="utf-8")


def _markdown_text(value: object) -> str:
    """Keep remote text literal in paragraphs, headings and GFM table cells."""
    text = " / ".join(_INVALID_XML.sub("", str(value)).splitlines()).replace("\t", " ").strip()
    # HTML entities are safe text, not raw tags. Escaping Markdown punctuation
    # also prevents remote names from becoming links, images or table columns.
    text = re.sub(r"([\\`*_{}\[\]()#+!|~:])", r"\\\1", text)
    # Recommendations can occupy a paragraph on their own. Keep a leading
    # list marker or separator literal without adding backslashes to all IPs.
    text = re.sub(r"^([-=])", r"\\\1", text)
    text = re.sub(r"^(\d{1,9})\.(?=\s|$)", r"\1\\.", text)
    return html.escape(text, quote=False)


def _markdown_code(value: object) -> str:
    """Preserve multiline evidence without letting its backticks close the block."""
    text = _INVALID_XML.sub("", str(value)).replace("\r\n", "\n").replace("\r", "\n")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}\n"


def _markdown_table(headers: list[str], rows: list[list[object]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend("| " + " | ".join(_markdown_text(value) for value in row) + " |" for row in rows)
    return "\n".join(lines) + "\n"


def _markdown_host(host: Host) -> str:
    parts = [f"### {_markdown_text(host.ip)}\n"]
    if host.timed_out:
        parts.append(
            "**Inventaire incomplet pour cet équipement.** Le délai Nmap par hôte a été atteint ; "
            "les services absents peuvent ne pas avoir été examinés.\n"
        )
    conflict = os_conflict_summary(host)
    if conflict:
        parts.append(
            f"**{_markdown_text(conflict)}.** Les indices se contredisent ; l’observation initiale et "
            "son score sont conservés sans résoudre cette contradiction.\n"
        )
    facts = [
        ("Nom", host.hostname),
        ("Présence", STATUS_LABELS.get(host.status, host.status)),
        ("Motif Nmap", host.reason),
        ("Adresse MAC", host.mac),
        ("Constructeur MAC observé", host.vendor),
        ("Système estimé", _os_label(host)),
        *([("Observation OS conservée", _os_observation_label(host))] if conflict else []),
        ("Source du système", _os_source(host) if host.os else ""),
        ("Matériel estimé", host.hardware),
        ("Source du matériel", host.hardware_source),
        ("Type", host.device_type),
    ]
    parts.append(
        "\n".join(f"- **{label} :** {_markdown_text(value or 'Non observé')}" for label, value in facts) + "\n"
    )
    if host.mac_shared_count:
        parts.append(
            f"**MAC partagée · {host.mac_shared_count + 1} IP observées.** {_markdown_text(_mac_notice(host))}\n"
        )
    parts.append("#### Services observés\n")
    if host.services:
        rows: list[list[object]] = [
            [
                f"{service.port}/{service.protocol}",
                service.state,
                service.name or "—",
                " ".join(filter(None, [service.product, service.version, service.extra])) or "—",
                service.tunnel or "—",
                service.os_type or "—",
                ", ".join(service.cpes) or "—",
            ]
            for service in sorted(host.services, key=lambda service: (service.protocol, service.port))
        ]
        parts.append(
            _markdown_table(["Port", "État", "Service", "Produit / version", "Tunnel", "OS annoncé", "CPE"], rows)
        )
    else:
        parts.append("Aucun service observé. Cela ne démontre pas l’absence de service.\n")
    if host.evidence:
        parts.append("#### Observations de présence et d’identité\n")
        parts.extend(_markdown_code(item) for item in host.evidence)
    parts.append("#### Points de sécurité\n")
    if host.findings:
        for finding in host.findings:
            parts.append(f"##### {_markdown_text(finding.title)}\n")
            parts.append(
                "\n".join(
                    f"- **{label} :** {_markdown_text(value or 'Non indiqué')}"
                    for label, value in [
                        ("Sévérité", SEVERITY_LABELS.get(finding.severity, finding.severity)),
                        ("Confiance", finding.confidence),
                        ("Source", finding.source),
                        ("Port", finding.port),
                    ]
                )
                + "\n"
            )
            parts += ["**Preuve :**\n", _markdown_code(finding.evidence or "Non enregistrée")]
            parts += ["**Action proposée :**\n", _markdown_text(finding.recommendation or "Non indiquée") + "\n"]
            if finding.cves:
                parts.append("**Références signalées :** " + _markdown_text(", ".join(finding.cves)) + "\n")
    else:
        parts.append(
            "Aucun point signalé dans ce résultat ; ce n’est pas une certification d’absence de vulnérabilité.\n"
        )
    scripts = list(host.scripts.items())
    scripts.extend(
        (f"{service.port}/{service.protocol} · {key}", value)
        for service in host.services
        for key, value in service.scripts.items()
    )
    if scripts:
        parts.append("#### Sorties des scripts Nmap\n")
        for name, output in scripts:
            parts += [f"**{_markdown_text(name)}**\n", _markdown_code(output)]
    if host.hops:
        parts += [
            "#### Sauts de routage observés\n",
            _markdown_code(json.dumps(host.hops, ensure_ascii=False, indent=2)),
            "Un traceroute expose certains sauts de niveau 3, pas les commutateurs ni les liens physiques.\n",
        ]
    return "\n".join(parts)


def _markdown_report(result: ScanResult) -> str:
    result = _report_result(result)
    hosts = sorted(result.hosts, key=_ip_sort)
    confirmed = sum(host.status == "up" for host in hosts)
    partial = result.partial or result.cancelled or not result.finished_at or any(host.timed_out for host in hosts)
    parts = [
        "# HardScanner — rapport réseau\n",
        "\n".join(
            f"- **{label} :** {_markdown_text(value)}"
            for label, value in [
                ("Version de l’application", __version__),
                ("Périmètre", ", ".join(result.targets) or "Non indiqué"),
                ("Profil", result.profile),
                ("Début (UTC)", result.started_at or "Non enregistré"),
                ("Fin (UTC)", result.finished_at or "Non terminée"),
            ]
        )
        + "\n",
    ]
    if result.profile == "demo":
        parts.append("**DÉMONSTRATION · DONNÉES FICTIVES.** Aucun scan réseau n’a été exécuté.\n")
    if partial:
        parts.append(
            "**Résultat partiel.** Une interruption, un délai atteint, une étape en erreur ou une fin non "
            "enregistrée limite la couverture. Les absences et les totaux ne décrivent pas un inventaire complet.\n"
        )
    if result.cancelled:
        parts.append("**Analyse arrêtée avant son terme.**\n")
    parts += [
        "## Synthèse\n",
        _markdown_table(
            ["Indicateur", "Nombre"],
            [
                ["Équipements confirmés", confirmed],
                ["Présences non confirmées", len(hosts) - confirmed],
                ["Ports ouverts observés", sum(service.state == "open" for host in hosts for service in host.services)],
                ["Points à examiner", sum(len(host.findings) for host in hosts)],
            ],
        ),
    ]
    if result.warnings:
        parts += [
            "## Observations de couverture\n",
            "\n".join(f"- {_markdown_text(item)}" for item in result.warnings) + "\n",
        ]
    if result.networks:
        parts += [
            "## Réseaux connus\n",
            _markdown_table(
                ["Préfixe", "Interface", "Passerelle", "Source"],
                [[network.cidr, network.interface, network.gateway, network.source] for network in result.networks],
            ),
            "Ces informations décrivent des préfixes et routes observés, pas le câblage physique.\n",
        ]
    parts.append("## Inventaire\n")
    if hosts:
        parts.append(
            _markdown_table(
                [
                    "Adresse IP",
                    "Nom",
                    "Présence",
                    "Système estimé",
                    "Matériel estimé",
                    "Ports ouverts",
                    "Points à examiner",
                ],
                [
                    [
                        host.ip,
                        host.hostname or "—",
                        STATUS_LABELS.get(host.status, host.status),
                        _os_label(host),
                        host.hardware or "Non identifié",
                        ", ".join(
                            f"{service.port}/{service.protocol}" for service in host.services if service.state == "open"
                        )
                        or "—",
                        len(host.findings),
                    ]
                    for host in hosts
                ],
            )
        )
        parts.append("## Détails et preuves\n")
        parts.extend(_markdown_host(host) for host in hosts)
    else:
        parts.append("Aucun équipement observé dans ce résultat.\n")
    parts += [
        "## Portée de l’analyse\n",
        "- Les équipements silencieux, éteints, isolés ou bloqués par un pare-feu peuvent rester invisibles.\n"
        "- Le mode sans découverte préalable (-Pn) suppose la disponibilité d’une cible ; ce n’est pas une preuve "
        "de présence. Un cache voisin ne confirme pas une présence actuelle.\n"
        "- Seul l’état `open` est compté comme ouvert ; `filtered` et `open|filtered` ne le sont pas.\n"
        "- Les versions sont celles exposées par les services. Une bannière ou une version ne prouve pas une "
        "vulnérabilité ; des correctifs peuvent être rétroportés.\n"
        "- Un pourcentage OS est une correspondance d’empreinte Nmap, pas une probabilité ni une garantie de "
        "version exacte. Les indices contradictoires restent à vérifier.\n"
        "- Le matériel et le système sont distincts : identifier un Raspberry Pi ne révèle pas sa distribution. "
        "Un constructeur MAC peut désigner un intermédiaire ; une MAC partagée ne prouve ni un lien physique "
        "ni un conflit d’IP. Les noms d’hôtes sont des indices déclaratifs.\n"
        "- Les contrôles portent sur un périmètre limité. L’absence de résultat ne signifie pas l’absence "
        "de vulnérabilité. Les références CVE signalées restent à confirmer.\n"
        "- Un réseau adjacent nécessite une route et l’autorisation des sondes. ARP ne traverse pas les routeurs.\n",
    ]
    if result.commands:
        parts.append("## Commandes exécutées\n")
        parts.extend(_markdown_code(shlex.join(command)) for command in result.commands)
    return "\n".join(parts)


def export_markdown(result: ScanResult, path: str | Path) -> None:
    """Write a standalone UTF-8 report without modifying the displayed observations."""
    Path(path).write_text(_markdown_report(result), encoding="utf-8")


def export_svg(result: ScanResult, path: str | Path) -> None:
    Path(path).write_text(topology_svg(result), encoding="utf-8")


def export_json(result: ScanResult, path: str | Path) -> None:
    result = _report_result(result)
    Path(path).write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _csv_safe(value: object) -> str:
    text = str(value)
    # Quote-leading cells are interpreted as text by spreadsheet applications.
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def export_csv(result: ScanResult, path: str | Path) -> None:
    """One host/service per row, retaining hosts with no observed service."""
    result = _report_result(result)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    partial = (
        getattr(result, "partial", False)
        or result.cancelled
        or not result.finished_at
        or any(getattr(h, "timed_out", False) for h in result.hosts)
    )
    writer.writerow(
        [
            "IP",
            "Nom",
            "Présence",
            "MAC",
            "Constructeur MAC observé",
            "OS",
            "Correspondance empreinte Nmap (%)",
            "Port",
            "Protocole",
            "État port",
            "Service",
            "Produit",
            "Version",
            "CPE",
            "Points de sécurité",
            "Source OS",
            "Matériel estimé",
            "Source matériel",
            "OS annoncé par le service",
            "MAC également observée pour",
            "Nombre d’autres IP partageant la MAC",
            "Limite d’attribution MAC",
            "Observation OS conservée",
            "Contradiction OS",
            "Délai hôte atteint",
            "Analyse partielle",
        ]
    )
    for host in sorted(result.hosts, key=_ip_sort):
        services: list[Service | None] = list(host.services) if host.services else [None]
        for service in services:
            row = [
                host.ip,
                host.hostname,
                STATUS_LABELS.get(host.status, host.status),
                host.mac,
                host.vendor,
                os_conflict_summary(host) or host.os,
                host.os_accuracy if host.os and host.os_accuracy else "",
            ]
            row += (
                [
                    service.port,
                    service.protocol,
                    service.state,
                    service.name,
                    service.product,
                    service.version,
                    ", ".join(service.cpes),
                ]
                if service
                else [""] * 7
            )
            row.append(" | ".join(finding.title for finding in host.findings))
            row.extend(
                [
                    _os_source(host) if host.os else "",
                    host.hardware,
                    host.hardware_source,
                    service.os_type if service else "",
                    ", ".join(host.mac_shared_with),
                    host.mac_shared_count,
                    _mac_notice(host),
                    host.os,
                    os_conflict_summary(host),
                ]
            )
            row.append("Oui" if getattr(host, "timed_out", False) else "Non")
            row.append("Oui" if partial else "Non")
            writer.writerow([_csv_safe(value) for value in row])
    # csv.writer already emits CRLF. Disable platform newline translation so
    # Windows does not turn each record separator into CRCRLF (an empty row).
    with Path(path).open("w", encoding="utf-8-sig", newline="") as destination:
        destination.write(stream.getvalue())


_CSS = """
:root{color-scheme:light;
--ink:#112238;
--muted:#526277;
--line:#dce5ee;
--teal:#0f766e}

*{box-sizing:border-box}
body{margin:0;
background:#eef3f8;
color:var(--ink);
font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}
header{background:#112238;
color:#fff;
padding:44px max(24px,calc((100vw - 1180px)/2));
border-bottom:5px solid #2dd4bf}
.brand{font-weight:800;
letter-spacing:2px;
color:#5eead4;
font-size:13px}
.brand span{margin-left:18px;
color:#a8b8c9;
font-weight:500;
letter-spacing:1px}
h1{font-size:clamp(28px,4vw,42px);
line-height:1.2;
margin:16px 0}
header p{color:#c3d1df;
margin:0}
main{max-width:1228px;
margin:auto;
padding:28px 24px}
h2{font-size:23px;
margin:0 0 12px}
h4{margin-bottom:8px}
.metadata{display:flex;
flex-wrap:wrap;
gap:8px 25px;
color:var(--muted);
font-size:13px;
margin:0 0 24px;
overflow-wrap:anywhere}
.stats{display:grid;
grid-template-columns:repeat(4,1fr);
gap:16px;
margin-bottom:24px}
.stat{background:#fff;
border:1px solid var(--line);
border-radius:14px;
padding:20px}
.stat strong{display:block;
color:var(--teal);
font-size:34px;
line-height:1.25}
.stat span{font-size:13px;
color:var(--muted)}
.panel{background:#fff;
border:1px solid var(--line);
border-radius:16px;
padding:26px;
margin:24px 0;
overflow:hidden}
.muted{color:var(--muted);
font-size:13px}
.mac-shared{display:inline-block;
color:#7a4916;
background:#fff7e8;
border-radius:5px;
padding:2px 6px;
margin-top:5px;
font-size:11px}
.warning{border:1px solid #f3d09c;
border-radius:12px;
background:#fff7e8;
padding:18px 22px;
color:#7a4916;
margin:16px 0}
.map{overflow:auto}
.map svg{width:100%;
height:auto;
min-width:650px;
display:block}
.table-scroll{overflow:auto}
table{width:100%;
border-collapse:collapse;
font-size:13px;
text-align:left}
th{background:#f4f7fa;
color:var(--muted);
font-weight:600;
white-space:nowrap}
th,td{padding:12px;
border-bottom:1px solid var(--line);
vertical-align:top}
td{overflow-wrap:anywhere}
a{color:var(--teal);
font-weight:650;
text-decoration:none}
a:hover{text-decoration:underline}
.host{border:1px solid var(--line);
border-radius:12px;
margin:15px 0;
padding:16px 20px;
scroll-margin-top:20px}
summary{cursor:pointer;
font-weight:700;
line-height:1.8}
summary .muted{margin-left:12px;
font-weight:400}
.facts{display:grid;
grid-template-columns:repeat(3,1fr);
gap:12px;
margin:18px 0}
.facts dt{font-size:11px;
text-transform:uppercase;
letter-spacing:.6px;
color:var(--muted)}
.facts dd{font-size:13px;
margin:3px 0;
overflow-wrap:anywhere}
.finding{border:1px solid var(--line);
border-left:4px solid;
border-radius:8px;
padding:14px 18px;
margin:12px 0}
.finding-title{display:flex;
justify-content:space-between;
gap:16px}
.finding p{font-size:13px;
margin:8px 0}
pre{white-space:pre-wrap;
overflow-wrap:anywhere;
background:#f4f7fa;
border-radius:8px;
padding:14px;
font:12px/1.6 ui-monospace,Consolas,monospace;
max-height:450px;
overflow:auto}
footer{max-width:1180px;
margin:0 auto 32px;
padding:0 24px;
color:var(--muted);
font-size:12px}
li{margin:5px 0}
li,pre{overflow-wrap:anywhere}
@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}
.panel{padding:18px}
.facts{grid-template-columns:repeat(2,1fr)}
.brand span{display:block;
margin:5px 0 0}
}
@media print{body{background:#fff}
header{padding:20px;
color:#112238;
background:#fff;
border-color:#0f766e}
header p,.brand,.brand span{color:#526277}
main{padding:10px 0}
.panel{break-inside:avoid;
padding:14px;
border:1px solid #ddd}
.host{break-inside:avoid}
.stats{gap:8px}
.stat{padding:12px}
.map svg{min-width:0}
pre{max-height:none}
.warning{background:#fff}
a{color:inherit}
}

"""
