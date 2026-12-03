"""GUI by default; scripted scans and offline exports without importing Tk."""

import argparse
import json
import signal
import sys
import threading
from pathlib import Path

from . import __version__
from .audit import analyze_host
from .demo import demo_result
from .discovery import detect_environment, detect_networks, read_neighbors
from .models import ScanOptions, ScanResult
from .reporting import export_csv, export_html, export_json, export_svg
from .scanner import run_scan


def enrich_result(result, networks):
    """Attach local context, keeping cached observations distinct from replies."""
    import ipaddress

    result.networks = networks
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
        elif previous.status != "up":
            previous.status = "observed"
            previous.mac = previous.mac or neighbor.mac
            previous.evidence += neighbor.evidence
            previous.evidence.append("Cache voisin local : cette observation ne confirme pas une présence actuelle.")
    return result


def write_export(result, filename):
    exporters = {".html": export_html, ".svg": export_svg, ".json": export_json, ".csv": export_csv}
    path = Path(filename)
    if path.suffix.lower() not in exporters:
        raise ValueError("L'export doit se terminer par .html, .svg, .json ou .csv.")
    exporters[path.suffix.lower()](result, path)


def main(argv=None):
    parser = argparse.ArgumentParser(description="HardScanner — interface graphique et inventaire Nmap")
    parser.add_argument("--version", action="version", version=__version__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="Données fictives, aucune sonde réseau")
    mode.add_argument("--scan", action="store_true", help="Lancer un scan en ligne de commande")
    mode.add_argument("--list-networks", action="store_true", help="Lister interfaces et routes sans scan")
    mode.add_argument("--diagnose", action="store_true", help="Vérifier Nmap et les capacités locales")
    mode.add_argument("--import-json", metavar="PATH", help="Exporter un rapport JSON existant")
    parser.add_argument("--targets", help="IPv4 ou réseaux CIDR séparés par des virgules")
    parser.add_argument("--profile", choices=("discovery", "inventory", "thorough"), default="inventory")
    parser.add_argument("--ports", default="", help="Ports TCP, exemple 22,80,443 ou 1-65535")
    parser.add_argument("--no-ping", action="store_true", help="Tester les cibles sans découverte préalable")
    parser.add_argument("--os", action="store_true", help="Empreinte OS (administrateur)")
    parser.add_argument("--udp", action="store_true", help="20 ports UDP en complément (administrateur)")
    parser.add_argument("--traceroute", action="store_true", help="Sauts réseau (administrateur)")
    parser.add_argument("--audit", action="store_true", help="Contrôles NSE de configuration sélectionnés")
    parser.add_argument("--timeout", type=int, default=900, help="Durée maximale totale en secondes")
    parser.add_argument("--nmap-path", default="nmap", help="Chemin de l'exécutable Nmap")
    parser.add_argument("--export", metavar="PATH", help="Rapport HTML, SVG, JSON ou CSV")
    args = parser.parse_args(argv)
    if args.export and not (args.demo or args.scan or args.import_json):
        parser.error("--export nécessite --demo, --scan ou --import-json.")
    if args.targets and not args.scan:
        parser.error("--targets nécessite --scan.")
    try:
        if args.diagnose:
            print(json.dumps(detect_environment(), ensure_ascii=False, indent=2))
            return 0
        if args.list_networks:
            from dataclasses import asdict

            print(json.dumps([asdict(n) for n in detect_networks()], ensure_ascii=False, indent=2))
            return 0
        if args.import_json:
            if not args.export:
                parser.error("--import-json nécessite --export.")
            path = Path(args.import_json)
            if path.stat().st_size > 32 * 1024 * 1024:
                raise ValueError("Le rapport dépasse 32 Mio.")
            result = ScanResult.from_dict(json.loads(path.read_text(encoding="utf-8-sig")))
        elif args.demo and args.export:
            result = demo_result()
        elif args.scan:
            if not args.targets:
                parser.error("--scan nécessite --targets ; aucun réseau n'est scanné automatiquement.")
            options = ScanOptions(
                args.targets,
                profile=args.profile,
                ports=args.ports,
                skip_discovery=args.no_ping,
                os_detection=args.os,
                udp=args.udp,
                traceroute=args.traceroute,
                audit=args.audit,
                timeout=args.timeout,
                nmap_path=args.nmap_path,
            )
            cancel = threading.Event()
            previous_handler = signal.signal(signal.SIGINT, lambda *_: cancel.set())
            try:
                result = run_scan(options, lambda kind, text: print(text, file=sys.stderr), cancel)
            finally:
                signal.signal(signal.SIGINT, previous_handler)
            enrich_result(result, detect_networks())
        else:
            try:
                from .gui import launch
            except ImportError as exc:
                raise RuntimeError(
                    "Tkinter est indisponible pour ce Python. Essayez ./launch-hardscanner.sh ou installez python3-tk."
                ) from exc
            try:
                launch(demo=args.demo)
            except Exception as exc:
                import tkinter

                if isinstance(exc, tkinter.TclError):
                    raise RuntimeError(
                        "Écran graphique inaccessible. Lancez l'application depuis votre session bureau "
                        "ou utilisez --scan / --demo --export."
                    ) from exc
                raise
            return 0
        if args.export:
            write_export(result, args.export)
            print(f"Rapport enregistré : {args.export}")
        else:
            print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        if result.cancelled:
            return 130
        return 2 if getattr(result, "partial", False) else 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
