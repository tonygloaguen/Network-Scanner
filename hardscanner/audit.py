"""Conservative observations from Nmap results, not a vulnerability database.

No rule infers a CVE from a banner or software version. NSE observations remain
claims made by the script and require confirmation. Script formats are documented
at https://nmap.org/nsedoc/lib/vulns.html and the respective script NSEDoc pages.
"""

from __future__ import annotations

import re

from .models import Finding, Host

_HEADER = re.compile(
    r"(?im)^[ \t|_]*(?P<state>NOT VULNERABLE|LIKELY VULNERABLE|VULNERABLE)"
    r"(?:[ \t]+\((?:DoS|Exploitable)\))?[ \t]*:[ \t]*$"
)
_STATE = re.compile(
    r"(?im)^[ \t|_]*State[ \t]*:[ \t]*"
    r"(?P<state>NOT VULNERABLE|LIKELY VULNERABLE|VULNERABLE)"
    r"(?:[ \t]+\((?:DoS|Exploitable)\))?[ \t]*$"
)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_NEGATION = re.compile(r"\b(?:not|no|disabled|unsupported|false|absent)\b", re.IGNORECASE)


def _nse_findings(script: str, output: str, port: str) -> list[Finding]:
    """Only a dedicated positive status line counts, never explanatory prose.

    Separate NSE report blocks so a negative test's CVE is not assigned to a
    neighbouring positive test. Unknown or contradictory states stay unclassified.
    Raw output remains available in the inventory for manual inspection.
    """
    headers = list(_HEADER.finditer(output))
    blocks: list[tuple[str, str]] = []
    if headers:
        for index, header in enumerate(headers):
            end = headers[index + 1].start() if index + 1 < len(headers) else len(output)
            blocks.append((header.group("state").upper(), output[header.start() : end].strip()))
    else:
        state_matches = list(_STATE.finditer(output))
        if len(state_matches) == 1:
            blocks.append((state_matches[0].group("state").upper(), output.strip()))

    results: list[Finding] = []
    for header_state, block in blocks:
        states = [match.group("state").upper() for match in _STATE.finditer(block)]
        if header_state != "VULNERABLE" or any(state != "VULNERABLE" for state in states):
            continue
        # A contradictory literal negative elsewhere is also treated as uncertain.
        if re.search(r"\b(?:NOT|LIKELY)[ \t]+VULNERABLE\b", block, re.IGNORECASE):
            continue
        cves = sorted({match.upper() for match in _CVE.findall(block)})
        results.append(
            Finding(
                title=f"Vulnérabilité signalée par {script}",
                severity="high",
                confidence="Signalé par Nmap, à confirmer",
                evidence=block,
                recommendation=(
                    "Vérifier le résultat sur l'équipement et dans l'avis de l'éditeur ; "
                    "contrôler les correctifs réellement installés avant de conclure."
                ),
                source=f"Nmap / {script}",
                port=port,
                cves=cves,
            )
        )
    return results


def _script_findings(script: str, output: str, port: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = [line.strip(" \t|_") for line in output.splitlines()]
    if script == "smb-protocols":
        dialects = [line for line in lines if re.search(r"\bNT LM 0\.12\b", line, re.I) and not _NEGATION.search(line)]
        if dialects:
            findings.append(
                Finding(
                    title="SMBv1 accepté",
                    severity="high",
                    confidence="Configuration observée",
                    evidence="\n".join(dialects),
                    recommendation=(
                        "Désactiver SMBv1 après vérification des dépendances ; "
                        "utiliser SMBv2/SMBv3 et restreindre les accès réseau."
                    ),
                    source="Nmap / smb-protocols",
                    port=port,
                )
            )
    if script == "smb2-security-mode":
        # Nmap 7.98 has two distinct disabled messages, including the
        # contradictory enabled=False/required=True negotiation state.
        weak = [
            line
            for line in lines
            if re.fullmatch(
                r"Message signing (?:enabled but not required|(?:is )?disabled(?: and not required)?!?)", line, re.I
            )
        ]
        if weak:
            disabled = any("disabled" in line.casefold() for line in weak)
            findings.append(
                Finding(
                    title="Signature SMB désactivée signalée" if disabled else "Signature SMB non obligatoire",
                    severity="medium",
                    confidence="Configuration observée",
                    evidence="\n".join(weak),
                    recommendation=(
                        "Exiger la signature SMB sur les clients et serveurs concernés, "
                        "après vérification de leur compatibilité."
                    ),
                    source="Nmap / smb2-security-mode",
                    port=port,
                )
            )
    findings.extend(_nse_findings(script, output, port))
    return findings


def analyze_host(host: Host) -> list[Finding]:
    """Return fresh findings without modifying the host or its existing findings.

    Absence of findings does not indicate absence of vulnerabilities. Closed,
    filtered and unconfirmed services do not establish service exposure.
    """
    findings: list[Finding] = []
    for service in host.services:
        if service.state != "open":
            continue
        port = f"{service.port}/{service.protocol}"
        name = service.name.casefold()
        has_tls = service.tunnel.casefold() in {"ssl", "tls"}
        if name == "telnet" and not has_tls:
            findings.append(
                Finding(
                    title="Telnet exposé sans tunnel TLS détecté",
                    severity="medium",
                    confidence="Service observé, configuration à vérifier",
                    evidence=f"{port} ouvert ; service identifié : {service.name}.",
                    recommendation="Remplacer Telnet par SSH et limiter l'accès d'administration.",
                    source="Inventaire Nmap",
                    port=port,
                )
            )
        elif name == "ftp" and not has_tls:
            findings.append(
                Finding(
                    title="FTP exposé : chiffrement à vérifier",
                    severity="medium",
                    confidence="À vérifier",
                    evidence=(
                        f"{port} ouvert ; service FTP détecté. "
                        "L'obligation de TLS explicite (AUTH TLS) n'a pas été vérifiée."
                    ),
                    recommendation=(
                        "Vérifier que les connexions et transferts non chiffrés sont refusés ; "
                        "préférer SFTP ou imposer FTPS."
                    ),
                    source="Inventaire Nmap",
                    port=port,
                )
            )
        for script, output in service.scripts.items():
            findings.extend(_script_findings(script, output, port))
    for script, output in host.scripts.items():
        findings.extend(_script_findings(script, output, ""))
    # One reported observation per evidence/source/port, even if a repeated NSE
    # block is present. Distinct affected ports keep separate findings.
    unique: list[Finding] = []
    seen: set[tuple[str, str, str, str]] = set()
    for finding in findings:
        key = (finding.title, finding.source, finding.port, finding.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique
