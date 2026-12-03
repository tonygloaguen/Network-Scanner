"""Pure, validated imports of complete Nmap XML reports."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from .models import ScanResult
from .scanner import parse_nmap_xml


def _utc_epoch(value: str | None) -> str:
    """Nmap timestamps are integer Unix seconds; unavailable dates stay empty."""
    if value is None:
        return ""
    try:
        timestamp = int(value)
        if timestamp < 0:
            return ""
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return ""


def import_nmap_xml(xml: str) -> ScanResult:
    """Read hosts and completion metadata, then validate the shared JSON model.

    The original command line is deliberately not interpreted as a target list:
    imported coverage cannot be reconstructed reliably from an ``args`` string.
    This function performs no file access, neighbour lookup or network operation.
    """
    # This parser rejects entities, malformed XML, unsupported roots and too many
    # hosts before the second parse used only for the run's completion metadata.
    hosts = parse_nmap_xml(xml)
    root = ET.fromstring(xml)
    finished = root.find("runstats/finished")
    warnings = [
        "XML importé : périmètre et couverture non déterminés. Le résultat dépend des options du scan d'origine."
    ]
    partial = any(host.timed_out for host in hosts)
    if partial:
        warnings.append("Délai hôte atteint dans le XML : l'inventaire est partiel.")
    if finished is None:
        partial = True
        warnings.append("Résumé runstats/finished absent : la fin du scan Nmap n'est pas établie.")
    elif finished.get("exit") == "error":
        partial = True
        message = finished.get("errormsg", "").strip()
        warnings.append("Nmap signale une erreur : " + (message or "motif non précisé dans le XML."))
    elif finished.get("exit") != "success":
        partial = True
        warnings.append("État de fin Nmap absent ou non reconnu : la réussite du scan n'est pas établie.")

    result = ScanResult(
        hosts=hosts,
        profile="import",
        started_at=_utc_epoch(root.get("start")),
        finished_at=_utc_epoch(finished.get("time")) if finished is not None else "",
        warnings=warnings,
        partial=partial,
    )
    # Apply the same limits, field validation and duplicate-host checks as JSON
    # imports before the GUI renders data or offers to export it again.
    return ScanResult.from_dict(result.to_dict())
