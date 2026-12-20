"""Native Tk interface. Only the Tk thread touches widgets."""

import ipaddress
import json
import queue
import shlex
import sys
import threading
import time
import tkinter as tk
from functools import partial
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from . import __version__
from .audit import analyze_host
from .demo import demo_result
from .discovery import detect_environment
from .elevation import PendingRestart, start_restart
from .identity import identify_hosts, os_conflict_summary
from .importing import import_nmap_xml
from .models import Host, Network, ScanOptions, ScanResult
from .reporting import export_csv, export_html, export_json, export_markdown, export_svg
from .scanner import build_commands, is_privileged, resolve_nmap, run_scan, validate_targets
from .storage import list_scans, load_scan, load_settings, save_scan, save_settings
from .workflow import enrich_result

BG = "#f3f6fa"
NAVY = "#10243a"
INK = "#18334c"
MUTED = "#52677c"
TEAL = "#007f83"
AMBER = "#a86208"
STATUS = {"up": "Confirmé", "unconfirmed": "Sans preuve", "observed": "Cache voisin", "down": "Sans réponse"}
PROFILES = {
    "Inventaire · services et versions": "inventory",
    "Découverte · rapide": "discovery",
    "Approfondi · sans ping préalable": "thorough",
}


def host_text(host) -> str:
    lines = [
        host.hostname or host.ip,
        "─" * 55,
        f"Adresse : {host.ip}  |  {STATUS.get(host.status, host.status)}",
        f"Preuve Nmap : {host.reason or 'non disponible'}",
        f"MAC observée : {host.mac or 'inconnue'}  |  Constructeur MAC : {host.vendor or 'inconnu'}",
        f"OS : {host.os or 'indéterminé'}" + (f" · empreinte Nmap {host.os_accuracy} %" if host.os_accuracy else ""),
        f"Source OS : {host.os_source or 'aucun indice exploitable'}",
        f"Matériel : {host.hardware or 'indéterminé'}",
        f"Source matériel : {host.hardware_source or 'aucun indice exploitable'}",
        f"Type indicatif : {host.device_type or 'indéterminé'}",
        "",
        "SERVICES / PORTS",
    ]
    conflict = os_conflict_summary(host)
    if conflict:
        lines[2:2] = [
            conflict,
            "Consultez les sources ci-dessous : une réponse de service ne certifie pas l'OS hôte.",
            "",
        ]
    if host.os_accuracy:
        lines += [
            "Le pourcentage indique la correspondance d'empreinte Nmap, pas une vérification de la version installée."
        ]
    if host.mac_shared_count:
        others = ", ".join(host.mac_shared_with)
        remaining = host.mac_shared_count - len(host.mac_shared_with)
        if remaining > 0:
            others += f" ; et {remaining} autre(s) IP"
        lines += [
            f"MAC partagée avec : {others}",
            "Le constructeur de cette MAC ne permet pas d'identifier le matériel de chaque IP. "
            "Relais, proxy ARP, interfaces virtuelles ou plusieurs IP sur une même interface sont possibles. "
            "Cela ne prouve ni un conflit IP ni un lien physique.",
        ]
    if host.timed_out:
        lines += ["ATTENTION : délai dépassé pour cet équipement, inventaire incomplet."]
    if host.evidence:
        lines += ["Preuves : " + " ; ".join(host.evidence), ""]
    for s in host.services:
        lines += [f"{s.port}/{s.protocol}  {s.state}  {s.name}  {s.product} {s.version} {s.extra}".strip()]
        lines += [f"  CPE : {c}" for c in s.cpes]
        for key, value in s.scripts.items():
            lines += [f"  {key}\n{value}"]
    if not host.services:
        lines += ["Aucun service identifié dans le périmètre analysé."]
    if host.scripts:
        lines += ["", "RÉSULTATS NSE"]
        lines += [f"{key}\n{value}" for key, value in host.scripts.items()]
    lines += ["", "POINTS À EXAMINER"]
    for f in host.findings:
        lines += [f"[{f.severity}] {f.title} — {f.confidence}", f.evidence, f.recommendation, ""]
    if not host.findings:
        lines += ["Aucun signal dans les contrôles réalisés. Cela ne garantit pas l'absence de faille."]
    if host.hops:
        lines += ["", "SAUTS OBSERVÉS", json.dumps(host.hops, ensure_ascii=False, indent=2)]
    return "\n".join(lines)


class Application:
    def __init__(
        self,
        root: tk.Tk,
        demo: bool = False,
        state_dir: Path | None = None,
        nmap_path: str | None = None,
        resume_settings: dict | None = None,
        resume_result: ScanResult | None = None,
    ):
        self.root = root
        self.state_dir = state_dir
        self.demo_session = demo
        self.settings = load_settings(state_dir)
        if resume_settings is not None:
            self.settings.update(resume_settings)
        if nmap_path:
            self.settings["nmap_path"] = nmap_path
        root.title(f"HardScanner {__version__} — Explorateur réseau" + (" · Administrateur" if is_privileged() else ""))
        root.geometry(f"{min(1440, root.winfo_screenwidth() - 40)}x{min(920, root.winfo_screenheight() - 80)}")
        root.minsize(1120, 680)
        root.configure(bg=BG)
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.cancel = threading.Event()
        self.worker: threading.Thread | None = None
        self.pending_restart: PendingRestart | None = None
        self.result = ScanResult()
        self.networks: list[Network] = []
        self.closing = False
        self.running = False
        self.scan_started = 0.0
        self.scan_timeout = 900
        self.scan_stage = "Préparation"
        self.live_lock = threading.Lock()
        self.live_hosts: list[Host] | None = None
        self.network_detection_running = False
        self.diagnostic: dict = {}
        self.sort_column = "ip"
        self.sort_reverse = False
        self.nmap_path = tk.StringVar(value=self.settings.get("nmap_path", "nmap"))
        self.host_timeout = tk.StringVar(value=str(self.settings.get("host_timeout", 0)))
        self.version_intensity = tk.StringVar(value=str(self.settings.get("version_intensity", 7)))
        self._style()
        self._build()
        if not demo:
            self._restore_settings()
        root.protocol("WM_DELETE_WINDOW", self._close)
        root.after(100, self._poll)
        if demo:
            self.load_demo()
        else:
            self._load_networks()
        if resume_result is not None:
            self.set_result(resume_result)
        if resume_settings is not None:
            self.state.set("Session administrateur prête · cliquez sur Lancer l'analyse")
            self._log(
                "Réglages et résultats restaurés. Aucun scan automatique. L'historique administrateur est séparé."
            )

    def _style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=INK, font=("DejaVu Sans", 10))
        style.configure("TButton", padding=(13, 9), font=("DejaVu Sans", 10))
        style.configure("Accent.TButton", background=TEAL, foreground="white", borderwidth=0)
        style.map("Accent.TButton", background=[("active", "#00696d"), ("disabled", "#8eaaaa")])
        style.configure("TCheckbutton", background=BG, foreground=INK, font=("DejaVu Sans", 10))
        style.configure(
            "Treeview",
            rowheight=32,
            background="white",
            fieldbackground="white",
            foreground=INK,
            borderwidth=0,
            font=("DejaVu Sans", 10),
        )
        style.configure(
            "Treeview.Heading", background="#e6edf4", foreground=INK, font=("DejaVu Sans", 10, "bold"), padding=(7, 9)
        )
        style.map("Treeview", background=[("selected", TEAL)], foreground=[("selected", "white")])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(20, 12), font=("DejaVu Sans", 10))
        style.map("TNotebook.Tab", background=[("selected", "white")], foreground=[("selected", TEAL)])
        style.configure("Horizontal.TProgressbar", background=TEAL, troughcolor="#dfebf1", borderwidth=0)

    def _build(self):
        sidebar = tk.Frame(self.root, bg=NAVY, width=260)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        tk.Label(sidebar, text="H / S", bg=NAVY, fg="#54ded1", font=("DejaVu Sans", 27, "bold")).pack(
            anchor="w", padx=26, pady=(30, 8)
        )
        tk.Label(sidebar, text="HardScanner", bg=NAVY, fg="white", font=("DejaVu Sans", 21, "bold")).pack(
            anchor="w", padx=26
        )
        tk.Label(sidebar, text="EXPLORATEUR RÉSEAU", bg=NAVY, fg="#9eb4c9", font=("DejaVu Sans", 9)).pack(
            anchor="w", padx=27, pady=(5, 28)
        )
        self.environment = tk.Label(
            sidebar,
            text="Moteur Nmap disponible" if resolve_nmap(self.nmap_path.get()) else "Nmap à installer pour scanner",
            wraplength=207,
            justify="left",
            bg="#1a354c",
            fg="#bcefe7",
            padx=14,
            pady=14,
            font=("DejaVu Sans", 10),
        )
        self.environment.pack(fill="x", padx=20)
        tk.Label(
            sidebar,
            text="Définir · Analyser · Explorer",
            bg=NAVY,
            fg="#dae5ef",
            justify="left",
            font=("DejaVu Sans", 11),
        ).pack(anchor="w", padx=26, pady=18)
        for title, action in [
            ("Réglages et diagnostic", self.preferences),
            ("Redémarrer en administrateur", self.restart_as_admin),
            ("Historique des analyses", self.open_history),
            ("Charger la démonstration", self.load_demo),
            ("Ouvrir un rapport JSON / XML", self.import_result),
            ("Exporter un rapport HTML", lambda: self.export("html")),
            ("Exporter un rapport Markdown", lambda: self.export("md")),
            ("Exporter la carte SVG", lambda: self.export("svg")),
            ("Exporter JSON / CSV", self.export_data),
        ]:
            tk.Button(
                sidebar,
                text=title,
                command=action,
                bg="#1b364e",
                fg="white",
                activebackground="#294b65",
                activeforeground="white",
                relief="flat",
                anchor="w",
                padx=12,
                pady=11,
                font=("DejaVu Sans", 9),
                cursor="hand2",
            ).pack(fill="x", padx=20, pady=4)
        tk.Label(
            sidebar,
            text=(
                "Les résultats reflètent les réponses\nvisibles depuis ce poste.\n\n"
                "Utilisez vos réseaux ou ceux\nque vous administrez."
            ),
            justify="left",
            bg=NAVY,
            fg="#9eb4c9",
            font=("DejaVu Sans", 9),
        ).pack(side="bottom", anchor="w", padx=25, pady=24)

        body = ttk.Frame(self.root, padding=(25, 20))
        body.pack(side="left", fill="both", expand=True)
        ttk.Label(body, text="Votre réseau, plus lisible.", font=("DejaVu Sans", 23, "bold")).pack(anchor="w")
        ttk.Label(body, text="Découverte · systèmes · services · contrôles de configuration", foreground=MUTED).pack(
            anchor="w", pady=(6, 16)
        )
        setup = ttk.Frame(body)
        setup.pack(fill="x")
        setup.columnconfigure(0, weight=3)
        setup.columnconfigure(1, weight=2)
        ttk.Label(setup, text="PÉRIMÈTRE IPv4", font=("DejaVu Sans", 9, "bold")).grid(row=0, column=0, sticky="w")
        ttk.Label(setup, text="PROFIL D'ANALYSE", font=("DejaVu Sans", 9, "bold")).grid(
            row=0, column=1, sticky="w", padx=(18, 0)
        )
        self.targets = tk.Text(
            setup,
            height=2,
            font=("DejaVu Sans Mono", 11),
            bg="white",
            fg=INK,
            relief="solid",
            bd=1,
            highlightthickness=0,
            padx=10,
            pady=8,
        )
        self.targets.grid(row=1, column=0, sticky="ew", pady=7)
        self.profile = tk.StringVar(value=next(iter(PROFILES)))
        self.profile_combo = ttk.Combobox(
            setup, textvariable=self.profile, values=list(PROFILES), state="readonly", width=37
        )
        self.profile_combo.grid(row=1, column=1, sticky="ew", padx=(18, 0))
        self.profile_combo.bind("<<ComboboxSelected>>", self._profile_changed)
        ttk.Label(
            setup,
            text="Ex. 192.168.1.0/24, 172.16.50.10 · 4 096 adresses maximum",
            foreground=MUTED,
            font=("DejaVu Sans", 9),
        ).grid(row=2, column=0, sticky="w")
        ttk.Button(setup, text="Ajouter un réseau détecté…", command=self.choose_network).grid(
            row=2, column=1, sticky="ew", padx=(18, 0)
        )
        options = ttk.Frame(body)
        options.pack(fill="x", pady=(15, 5))
        self.skip = tk.BooleanVar()
        self.os_detection = tk.BooleanVar()
        self.udp = tk.BooleanVar()
        self.trace = tk.BooleanVar()
        self.audit = tk.BooleanVar()
        self.option_checks = []
        for i, (label, var) in enumerate(
            [
                ("Tester même sans ping", self.skip),
                ("OS (admin)", self.os_detection),
                ("UDP (admin)", self.udp),
                ("Sauts (admin)", self.trace),
                ("Contrôles NSE", self.audit),
            ]
        ):
            check = ttk.Checkbutton(options, text=label, variable=var)
            if i in (1, 2, 3):
                check.configure(command=partial(self._admin_option_changed, var))
            check.grid(row=0, column=i, sticky="w", padx=(0, 14), pady=4)
            self.option_checks.append(check)
        tuning = ttk.Frame(body)
        tuning.pack(fill="x", pady=(5, 8))
        ttk.Label(tuning, text="Ports TCP :").pack(side="left")
        self.ports = tk.StringVar()
        self.ports_entry = ttk.Entry(tuning, textvariable=self.ports, width=20)
        self.ports_entry.pack(side="left", padx=8)
        ttk.Label(
            tuning, text="vide = 1 000 principaux · 1-65535 = tous", foreground=MUTED, font=("DejaVu Sans", 9)
        ).pack(side="left")
        ttk.Label(tuning, text="Durée max totale (s) :").pack(side="left", padx=(16, 5))
        self.timeout = tk.StringVar(value="900")
        ttk.Entry(tuning, textvariable=self.timeout, width=6).pack(side="left")
        self.profile_hint = tk.StringVar(
            value="L'inventaire recherche aussi les indices Windows SMB/RDP sans droits admin."
        )
        ttk.Label(body, textvariable=self.profile_hint, foreground=MUTED, font=("DejaVu Sans", 9), wraplength=950).pack(
            anchor="w", pady=(0, 8)
        )
        actions = ttk.Frame(body)
        actions.pack(fill="x", pady=(3, 12))
        self.start_button = ttk.Button(
            actions, text="Lancer l'analyse", style="Accent.TButton", command=self.start_scan
        )
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="Arrêter", command=self.stop_scan, state="disabled")
        self.stop_button.pack(side="left", padx=8)
        ttk.Button(actions, text="Voir la commande", command=self.preview).pack(side="left")
        self.progress = ttk.Progressbar(actions, mode="indeterminate", length=130)
        self.progress.pack(side="right", padx=(12, 0))
        self.state = tk.StringVar(value="Prêt · aucun scan lancé")
        ttk.Label(actions, textvariable=self.state, foreground=TEAL, wraplength=300).pack(side="right")

        cards = ttk.Frame(body)
        cards.pack(fill="x", pady=(0, 14))
        self.metrics = []
        for idx, (title, color) in enumerate(
            [
                ("ÉQUIPEMENTS CONFIRMÉS", TEAL),
                ("SERVICES OUVERTS", INK),
                ("POINTS À EXAMINER", AMBER),
                ("ADRESSES NON CONFIRMÉES", MUTED),
            ]
        ):
            cards.columnconfigure(idx, weight=1)
            card = tk.Frame(cards, bg="white", padx=15, pady=12)
            card.grid(row=0, column=idx, sticky="ew", padx=(0, 9 if idx < 3 else 0))
            value = tk.StringVar(value="—")
            self.metrics.append(value)
            tk.Label(card, textvariable=value, bg="white", fg=color, font=("DejaVu Sans", 25, "bold")).pack(anchor="w")
            tk.Label(card, text=title, bg="white", fg=MUTED, font=("DejaVu Sans", 8)).pack(anchor="w")
        self.tabs = ttk.Notebook(body)
        self.tabs.pack(fill="both", expand=True)
        equipment = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(equipment, text="Équipements")
        filterbar = ttk.Frame(equipment)
        filterbar.pack(fill="x", pady=(1, 8))
        ttk.Label(filterbar, text="Rechercher :").pack(side="left")
        self.query = tk.StringVar()
        self.query.trace_add("write", lambda *_: self._populate_hosts())
        ttk.Entry(filterbar, textvariable=self.query, width=32).pack(side="left", padx=8)
        ttk.Label(
            filterbar,
            text="Double-cliquez sur un équipement pour voir les preuves.",
            foreground=MUTED,
            font=("DejaVu Sans", 9),
        ).pack(side="left", padx=6)
        columns = [
            ("status", "Présence", 105),
            ("ip", "Adresse IP", 124),
            ("hostname", "Nom", 170),
            ("os", "Système estimé", 260),
            ("hardware", "Matériel estimé", 190),
            ("mac", "MAC observée", 155),
            ("vendor", "Constructeur MAC", 170),
            ("ports", "Ports ouverts", 160),
        ]
        self.hosts_tree = self._tree(equipment, columns)
        for key, title, _width in columns:
            self.hosts_tree.heading(key, text=title, command=lambda column=key: self._sort_hosts(column))
        self.hosts_tree.bind("<Double-1>", self.show_host)
        self.hosts_tree.bind("<Return>", self.show_host)
        self.hosts_tree.bind("<Control-c>", self.copy_selected_ip)
        self.hosts_tree.tag_configure("unconfirmed", foreground=MUTED)
        self.hosts_tree.tag_configure("observed", foreground=AMBER)

        topology = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(topology, text="Carte des réseaux")
        ttk.Label(
            topology,
            text="Liens logiques d'appartenance aux réseaux · le câblage physique n'est pas déduit.",
            foreground=MUTED,
        ).pack(anchor="w", pady=8)
        self.map_canvas = tk.Canvas(topology, bg="#eef3f8", highlightthickness=0)
        scroll = ttk.Scrollbar(topology, orient="vertical", command=self.map_canvas.yview)
        scroll.pack(side="right", fill="y")
        self.map_canvas.configure(yscrollcommand=scroll.set)
        self.map_canvas.pack(fill="both", expand=True)
        self.map_canvas.bind("<Configure>", lambda _: self._draw_map())
        checks = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(checks, text="Contrôles")
        ttk.Label(
            checks,
            text=(
                "Les signaux ci-dessous doivent être vérifiés. Une version ou un port ouvert ne prouve pas une faille."
            ),
            foreground=MUTED,
            wraplength=900,
        ).pack(anchor="w", pady=(2, 8))
        self.findings_tree = self._tree(
            checks,
            [
                ("ip", "Adresse IP", 125),
                ("severity", "Niveau", 90),
                ("title", "Observation", 380),
                ("confidence", "Confiance", 230),
            ],
        )
        self.findings_tree.bind("<Double-1>", self.show_finding)
        logs = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(logs, text="Journal & limites")
        if sys.platform.startswith("linux"):
            from .diagnostic import Diagnostic

            self.tabs.add(Diagnostic(self.tabs), text="Diagnostic")
        self.logs = tk.Text(
            logs, bg="white", fg=INK, font=("DejaVu Sans Mono", 10), wrap="word", relief="flat", state="disabled"
        )
        log_scroll = ttk.Scrollbar(logs, orient="vertical", command=self.logs.yview)
        log_scroll.pack(side="right", fill="y")
        self.logs.configure(yscrollcommand=log_scroll.set)
        self.logs.pack(fill="both", expand=True)
        self.footnote = tk.StringVar(value="Aucun résultat. Ajoutez un réseau ou explorez la démonstration.")
        ttk.Label(body, textvariable=self.footnote, foreground=MUTED, wraplength=1050, font=("DejaVu Sans", 9)).pack(
            anchor="w", pady=(10, 0)
        )

    def _tree(self, parent, columns):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="browse")
        for key, title, width in columns:
            tree.heading(key, text=title)
            tree.column(key, width=width, minwidth=75, stretch=True)
        vertical = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        vertical.pack(side="right", fill="y")
        horizontal.pack(side="bottom", fill="x")
        tree.pack(fill="both", expand=True)
        return tree

    def _log(self, text):
        self.logs.configure(state="normal")
        self.logs.insert("end", str(text) + "\n")
        if int(self.logs.index("end-1c").split(".")[0]) > 5000:
            self.logs.delete("1.0", "1000.0")
        self.logs.see("end")
        self.logs.configure(state="disabled")

    def _restore_settings(self):
        value = self.settings
        self.targets.insert("1.0", value.get("targets", ""))
        selected = next((label for label, key in PROFILES.items() if key == value.get("profile")), None)
        if selected:
            self.profile.set(selected)
        self.ports.set(value.get("ports", ""))
        self.timeout.set(str(value.get("timeout", 900)))
        for key, var in [
            ("skip_discovery", self.skip),
            ("os_detection", self.os_detection),
            ("udp", self.udp),
            ("traceroute", self.trace),
            ("audit", self.audit),
        ]:
            var.set(value.get(key, False))
        self._profile_changed()

    def _form_settings(self):
        value = {
            "targets": self.targets.get("1.0", "end").strip(),
            "profile": PROFILES[self.profile.get()],
            "ports": self.ports.get().strip(),
            "nmap_path": self.nmap_path.get().strip(),
            "skip_discovery": self.skip.get(),
            "os_detection": self.os_detection.get(),
            "udp": self.udp.get(),
            "traceroute": self.trace.get(),
            "audit": self.audit.get(),
        }
        for key, var in [
            ("timeout", self.timeout),
            ("host_timeout", self.host_timeout),
            ("version_intensity", self.version_intensity),
        ]:
            try:
                value[key] = int(var.get())
            except ValueError as exc:
                raise ValueError("Les durées et l'intensité des sondes doivent être des nombres entiers.") from exc
        return value

    def _save_preferences(self):
        if self.demo_session:
            return
        try:
            save_settings(self._form_settings(), self.state_dir)
        except (OSError, ValueError) as exc:
            self._log(f"Préférences non enregistrées : {exc}")

    def _profile_changed(self, _event=None):
        state = "disabled" if PROFILES[self.profile.get()] == "discovery" else "normal"
        for check in self.option_checks:
            check.configure(state=state)
        self.ports_entry.configure(state=state)
        self.profile_hint.set(
            "Découverte : présence uniquement. Choisissez Inventaire pour identifier systèmes et services."
            if state == "disabled"
            else "L'inventaire recherche aussi les indices Windows SMB/RDP sans droits admin."
        )

    def _admin_option_changed(self, selected):
        if selected.get() and not is_privileged() and not self._busy():
            self.restart_as_admin()

    def restart_as_admin(self, prefer_sudo=False):
        if self._busy():
            messagebox.showinfo(
                "Opération en cours", "Terminez ou arrêtez l'opération en cours avant de redémarrer.", parent=self.root
            )
            return
        if is_privileged():
            messagebox.showinfo(
                "Session administrateur", "Les droits administrateur sont déjà actifs.", parent=self.root
            )
            return
        if not messagebox.askyesno(
            "Redémarrer en administrateur ?",
            "La détection OS, l'UDP et les sauts nécessitent les droits administrateur.\n\n"
            "Redémarrer maintenant en conservant vos réglages et résultats ? "
            "Le système vous demandera votre mot de passe ; HardScanner ne le récupère pas.\n\n"
            "Aucun scan ne démarrera automatiquement. L'historique administrateur sera séparé.",
            parent=self.root,
        ):
            return
        try:
            settings = self._form_settings()
            self._save_preferences()
            self.pending_restart = start_restart(settings, self.result, prefer_sudo=prefer_sudo)
        except (OSError, ValueError, RuntimeError) as exc:
            messagebox.showerror("Redémarrage impossible", str(exc), parent=self.root)
            return
        self.start_button.configure(state="disabled")
        self.state.set("Authentification administrateur en cours…")
        self.root.after(150, self._poll_restart)

    def _poll_restart(self):
        pending = self.pending_restart
        if pending is None:
            return
        try:
            status = pending.poll()
        except (OSError, ValueError, RuntimeError) as exc:
            pending.error = f"Impossible de vérifier le redémarrage : {exc}. La session actuelle est conservée."
            status = "failed"
        if status == "pending":
            self.root.after(200, self._poll_restart)
            return
        error = pending.error
        try:
            pending.cleanup()
        except OSError as exc:
            self._log(f"Nettoyage des fichiers de reprise incomplet : {exc}")
        self.pending_restart = None
        if status == "ready":
            self.root.destroy()
            return
        self.start_button.configure(state="normal")
        self.state.set("Session standard conservée · redémarrage non effectué")
        self._log(error)
        messagebox.showwarning("Session standard conservée", error, parent=self.root)

    def preferences(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Réglages et diagnostic")
        dialog.geometry("780x490")
        frame = ttk.Frame(dialog, padding=22)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        ttk.Label(frame, text="Moteur et précision de l'analyse", font=("DejaVu Sans", 17, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 18)
        )
        ttk.Label(frame, text="Exécutable Nmap (nom ou chemin complet)").grid(row=1, column=0, sticky="w")
        executable = tk.StringVar(value=self.nmap_path.get())
        ttk.Entry(frame, textvariable=executable).grid(row=2, column=0, sticky="ew", pady=8)

        def browse():
            selected = filedialog.askopenfilename(parent=dialog, title="Choisir l'exécutable Nmap")
            if selected:
                executable.set(selected)

        ttk.Button(frame, text="Parcourir…", command=browse).grid(row=2, column=1, padx=(10, 0))
        ttk.Label(frame, text="Intensité de recherche des versions (0 à 9 ; standard : 7)").grid(
            row=3, column=0, sticky="w", pady=(8, 0)
        )
        intensity = tk.StringVar(value=self.version_intensity.get())
        ttk.Spinbox(frame, from_=0, to=9, textvariable=intensity, width=8).grid(row=3, column=1)
        ttk.Label(
            frame, text="Limite par équipement en secondes (0 = seule la limite globale s'applique)", wraplength=540
        ).grid(row=4, column=0, sticky="w", pady=14)
        per_host = tk.StringVar(value=self.host_timeout.get())
        ttk.Entry(frame, textvariable=per_host, width=8).grid(row=4, column=1)
        ttk.Label(
            frame,
            text="Les sondes plus précises prennent davantage de temps. La détection OS, UDP et les sauts "
            "nécessitent les droits administrateur. Sous Linux, leur sélection propose un redémarrage "
            "avec authentification système ; les indices SMB/RDP restent disponibles en session standard.",
            wraplength=700,
            foreground=MUTED,
        ).grid(row=5, column=0, columnspan=2, sticky="w", pady=10)

        def apply():
            try:
                version = int(intensity.get())
                host_limit = int(per_host.get())
                if not 0 <= version <= 9 or not 0 <= host_limit <= 86400:
                    raise ValueError("Choisissez une intensité de 0 à 9 et une durée de 0 à 86 400 secondes.")
                if resolve_nmap(executable.get().strip()) is None:
                    raise ValueError("Exécutable Nmap introuvable. Installez Nmap ou choisissez un chemin valide.")
            except ValueError as exc:
                messagebox.showerror("Réglages invalides", str(exc), parent=dialog)
                return
            self.nmap_path.set(executable.get().strip())
            self.host_timeout.set(str(host_limit))
            self.version_intensity.set(str(version))
            self._save_preferences()
            self._load_networks()
            dialog.destroy()

        ttk.Button(frame, text="Enregistrer", style="Accent.TButton", command=apply).grid(
            row=6, column=0, sticky="w", pady=15
        )
        ttk.Button(frame, text="Actualiser le diagnostic", command=self._load_networks).grid(row=6, column=1)
        ttk.Button(
            frame,
            text="Afficher le dernier diagnostic",
            command=lambda: self._text_window(
                "Diagnostic local",
                json.dumps(self.diagnostic, ensure_ascii=False, indent=2)
                if self.diagnostic
                else "Le diagnostic n'est pas encore disponible. Cliquez sur Actualiser.",
            ),
        ).grid(row=7, column=0, sticky="w")
        ttk.Button(
            frame,
            text="Redémarrer via sudo…",
            command=lambda: self.restart_as_admin(prefer_sudo=True),
        ).grid(row=7, column=1, padx=(10, 0))

    def open_history(self):
        if self._busy():
            return
        try:
            scans = list_scans(self.state_dir)
        except OSError as exc:
            messagebox.showerror("Historique inaccessible", str(exc), parent=self.root)
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Historique — les 30 dernières analyses")
        dialog.geometry("900x450")
        ttk.Label(
            dialog,
            text="Les scans réels sont enregistrés automatiquement, y compris les résultats partiels. "
            "Ouvrir un rapport ne relance aucun scan.",
            wraplength=850,
            padding=15,
        ).pack(anchor="w")
        tree = self._tree(
            dialog,
            [
                ("date", "Date (UTC)", 220),
                ("profile", "Profil", 140),
                ("confirmed", "Confirmés", 110),
                ("state", "État", 160),
            ],
        )
        for i, record in enumerate(scans):
            tree.insert(
                "",
                "end",
                iid=str(i),
                values=(
                    record["started_at"],
                    record["profile"],
                    record["confirmed"],
                    "Partiel" if record["partial"] else "Terminé",
                ),
            )

        def open_selected(_event=None):
            if self._busy():
                messagebox.showinfo("Analyse en cours", "Arrêtez l'analyse avant de changer de rapport.", parent=dialog)
                return
            if not tree.selection():
                return
            try:
                result = load_scan(scans[int(tree.selection()[0])]["path"])
                self.query.set("")
                self.set_result(result)
                dialog.destroy()
            except (OSError, ValueError) as exc:
                messagebox.showerror("Rapport illisible", str(exc), parent=dialog)

        tree.bind("<Double-1>", open_selected)
        ttk.Button(dialog, text="Ouvrir le rapport sélectionné", command=open_selected).pack(pady=12)
        if not scans:
            ttk.Label(dialog, text="Aucune analyse enregistrée pour le moment.").pack(pady=8)

    def _sort_hosts(self, column):
        self.sort_reverse = not self.sort_reverse if self.sort_column == column else False
        self.sort_column = column
        self._populate_hosts()

    def copy_selected_ip(self, _event=None):
        selected = self.hosts_tree.selection()
        if selected:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.hosts_tree.set(selected[0], "ip"))

    def _load_networks(self):
        if self.network_detection_running:
            return
        self.network_detection_running = True
        requested_nmap = self.nmap_path.get()

        def detect():
            try:
                self.events.put(("diagnostic", detect_environment(requested_nmap)))
            except Exception as exc:
                self.events.put(("log", f"Détection des réseaux indisponible : {exc}"))
            finally:
                self.events.put(("diagnostic_done", None))

        threading.Thread(target=detect, daemon=True).start()

    def choose_network(self):
        choices = list(self.networks)
        dialog = tk.Toplevel(self.root)
        dialog.title("Réseaux présents dans les interfaces et les routes")
        dialog.geometry("820x400")
        ttk.Label(
            dialog,
            text="Sélectionnez un réseau à ajouter. Une route ne garantit pas que tous ses équipements répondent.",
            wraplength=780,
            padding=12,
        ).pack(anchor="w")
        tree = self._tree(
            dialog,
            [
                ("cidr", "Réseau", 190),
                ("interface", "Interface", 150),
                ("gateway", "Passerelle", 150),
                ("source", "Source", 110),
            ],
        )
        for idx, n in enumerate(choices):
            tree.insert("", "end", iid=str(idx), values=(n.cidr, n.interface, n.gateway, n.source))

        def add():
            if tree.selection():
                n = choices[int(tree.selection()[0])]
                previous = self.targets.get("1.0", "end").strip()
                self.targets.delete("1.0", "end")
                self.targets.insert("1.0", previous + (", " if previous else "") + n.cidr)
                dialog.destroy()

        ttk.Button(dialog, text="Ajouter le réseau sélectionné", command=add).pack(pady=12)
        if not choices:
            ttk.Label(dialog, text="Aucun réseau disponible. Vous pouvez saisir un CIDR manuellement.").pack()

    def options(self):
        try:
            timeout = int(self.timeout.get())
            host_timeout = int(self.host_timeout.get())
            intensity = int(self.version_intensity.get())
        except ValueError as exc:
            raise ValueError("Les durées et l'intensité des sondes doivent être des nombres entiers.") from exc
        if not 10 <= timeout <= 86400:
            raise ValueError("Choisissez une durée entre 10 et 86 400 secondes.")
        discovery = PROFILES[self.profile.get()] == "discovery"
        return ScanOptions(
            self.targets.get("1.0", "end").strip(),
            profile=PROFILES[self.profile.get()],
            ports="" if discovery else self.ports.get().strip(),
            skip_discovery=False if discovery else self.skip.get(),
            os_detection=False if discovery else self.os_detection.get(),
            udp=False if discovery else self.udp.get(),
            traceroute=False if discovery else self.trace.get(),
            audit=False if discovery else self.audit.get(),
            timeout=timeout,
            nmap_path=self.nmap_path.get().strip(),
            host_timeout=host_timeout,
            version_intensity=intensity,
        )

    def preview(self):
        try:
            options = self.options()
            needs_admin = options.os_detection or options.udp or options.traceroute
            commands = build_commands(options, privileged=True if needs_admin else None)
            self._text_window(
                "Commandes prévues",
                ("Droits administrateur requis pour exécuter ces commandes.\n\n" if needs_admin else "")
                + "\n\n".join(shlex.join(c) for c in commands)
                + "\n\nLes chemins XML temporaires sont attribués au lancement. "
                "Les cibles sont validées avant exécution.",
            )
        except (ValueError, RuntimeError) as exc:
            messagebox.showerror("Paramètres à vérifier", str(exc), parent=self.root)

    def _busy(self):
        return self.pending_restart is not None or self.running or (self.worker is not None and self.worker.is_alive())

    def start_scan(self):
        if self._busy():
            return
        try:
            options = self.options()
            if (options.os_detection or options.udp or options.traceroute) and not is_privileged():
                build_commands(options, privileged=True)
                self.restart_as_admin()
                return
            build_commands(options)
            if resolve_nmap(options.nmap_path) is None:
                raise ValueError("Nmap est introuvable. Ouvrez Réglages et diagnostic pour choisir son exécutable.")
        except (ValueError, RuntimeError) as exc:
            messagebox.showerror("Analyse impossible", str(exc), parent=self.root)
            return
        self.cancel.clear()
        with self.live_lock:
            self.live_hosts = None
        self.running = True
        self.demo_session = False
        self._save_preferences()
        self.scan_started = time.monotonic()
        self.scan_timeout = options.timeout
        self.scan_stage = "Préparation"
        self.query.set("")
        self.result = ScanResult(
            targets=validate_targets(options.targets),
            networks=list(self.networks),
            profile=options.profile,
            partial=True,
        )
        self.set_result(self.result, live=True)
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.progress.start(15)
        self.state.set("Analyse en cours…")
        self._log("\nNouvelle analyse : " + options.targets)
        networks = list(self.networks)

        def on_hosts(hosts):
            # Only the newest snapshot is retained, preventing an unbounded UI queue.
            with self.live_lock:
                self.live_hosts = hosts

        def work():
            try:
                result = run_scan(
                    options, lambda kind, text: self.events.put((kind, text)), self.cancel, on_hosts=on_hosts
                )
                enrich_result(result, networks)
                try:
                    saved = save_scan(result, self.state_dir)
                    self.events.put(("log", f"Analyse enregistrée dans l'historique : {saved.name if saved else ''}"))
                except (OSError, ValueError) as exc:
                    result.warnings.append(f"Historique non enregistré : {exc}. L'export manuel reste disponible.")
                self.events.put(("result", result))
            except Exception as exc:
                self.events.put(("error", str(exc)))
            finally:
                self.events.put(("done", None))

        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def stop_scan(self):
        self.cancel.set()
        self.state.set("Arrêt demandé…")
        self.stop_button.configure(state="disabled")

    def _poll(self):
        with self.live_lock:
            hosts, self.live_hosts = self.live_hosts, None
        if hosts is not None and self.running:
            self.result.hosts = hosts
            for host in hosts:
                host.findings = analyze_host(host)
            self.set_result(self.result, live=True)
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "diagnostic":
                    self.diagnostic = payload
                    self.networks = [Network(**n) for n in payload["networks"]]
                    label = payload["nmap_version"] or "Nmap indisponible"
                    label += "\nAdministrateur" if payload["privileged"] else "\nSession standard"
                    self.environment.configure(text=label)
                    self._log(
                        f"{len(self.networks)} réseau(x) proposés depuis les interfaces/routes. Aucun scan automatique."
                    )
                    for warning in payload["warnings"]:
                        self._log(warning)
                    if not self.targets.get("1.0", "end").strip() and not self.running and not self.demo_session:
                        connected = [
                            n
                            for n in self.networks
                            if n.source == "interface" and ipaddress.ip_network(n.cidr).num_addresses <= 4096
                        ]
                        if len(connected) == 1:
                            self.targets.insert("1.0", connected[0].cidr)
                elif kind == "diagnostic_done":
                    self.network_detection_running = False
                elif kind == "result":
                    with self.live_lock:
                        self.live_hosts = None
                    self.set_result(payload)
                elif kind == "error":
                    self.state.set("Analyse échouée")
                    self._log("ERREUR : " + payload)
                    if not self.closing:
                        messagebox.showerror("L'analyse n'a pas abouti", payload, parent=self.root)
                elif kind == "done":
                    with self.live_lock:
                        self.live_hosts = None
                    self.running = False
                    self.progress.stop()
                    self.start_button.configure(state="normal")
                    self.stop_button.configure(state="disabled")
                elif kind == "stage":
                    self.scan_stage = str(payload)
                    self._log(payload)
                else:
                    self._log(payload)
                    if kind == "phase":
                        self.state.set(str(payload))
        except queue.Empty:
            pass
        if self.running and not self.cancel.is_set():
            elapsed = int(time.monotonic() - self.scan_started)
            self.state.set(
                f"{self.scan_stage} · {elapsed // 60:02}:{elapsed % 60:02} / "
                f"{self.scan_timeout // 60:02}:{self.scan_timeout % 60:02} · "
                f"{len(self.result.hosts)} IP · provisoire"
            )
        if self.closing and not self._busy():
            self.root.destroy()
            return
        self.root.after(100, self._poll)

    def load_demo(self):
        if self._busy():
            return
        result = demo_result()
        self.query.set("")
        self.set_result(result)

    def set_result(self, result, live=False):
        identify_hosts(result.hosts)
        self.result = result
        confirmed = [h for h in result.hosts if h.status == "up"]
        values = [
            len(confirmed),
            sum(s.state == "open" for h in confirmed for s in h.services),
            sum(len(h.findings) for h in result.hosts),
            sum(h.status != "up" for h in result.hosts),
        ]
        for metric, value in zip(self.metrics, values, strict=True):
            metric.set(str(value))
        if live:
            self.state.set("Analyse en cours · résultats provisoires")
        elif result.profile == "demo":
            self.state.set("DÉMONSTRATION · données fictives")
        elif result.cancelled:
            self.state.set("Analyse arrêtée · résultat partiel")
        elif getattr(result, "partial", False):
            self.state.set("Analyse partielle · voir le journal")
        else:
            self.state.set("Analyse terminée")
        self._populate_hosts()
        self.findings_tree.delete(*self.findings_tree.get_children())
        for i, host in enumerate(result.hosts):
            for j, finding in enumerate(host.findings):
                self.findings_tree.insert(
                    "", "end", iid=f"{i}:{j}", values=(host.ip, finding.severity, finding.title, finding.confidence)
                )
        if not live:
            for warning in result.warnings:
                self._log("NOTE : " + warning)
        self._draw_map()
        shared = sum(host.mac_shared_count > 0 for host in result.hosts)
        conflicts = sum(bool(os_conflict_summary(host)) for host in result.hosts)
        notes = []
        if live:
            notes.append("Résultats provisoires : d'autres équipements peuvent encore apparaître.")
        if shared:
            notes.append(f"{shared} IP avec MAC partagée : le constructeur MAC n'identifie pas chaque appareil.")
        if conflicts:
            notes.append(f"{conflicts} équipement(s) avec indices OS divergents : consultez les sources.")
        notes += result.warnings[:2]
        self.footnote.set(
            " | ".join(notes)
            or "OS : correspondances d'empreintes et indices, versions non certifiées. "
            "Le silence ne prouve pas l'absence."
        )

    def _populate_hosts(self):
        selected = self.hosts_tree.selection()
        selected_ip = self.hosts_tree.set(selected[0], "ip") if selected else None
        self.hosts_tree.delete(*self.hosts_tree.get_children())
        query = self.query.get().casefold()

        def sort_key(pair):
            host = pair[1]
            if self.sort_column == "ip":
                return int(ipaddress.IPv4Address(host.ip))
            if self.sort_column == "ports":
                return sum(s.state == "open" for s in host.services)
            return str(getattr(host, self.sort_column, "")).casefold()

        indexed = sorted(enumerate(self.result.hosts), key=sort_key, reverse=self.sort_reverse)
        for i, host in indexed:
            if query and query not in host_text(host).casefold():
                continue
            ports = ", ".join(f"{s.port}/{s.protocol}" for s in host.services if s.state == "open")
            system = host.os or ("Non recherché" if self.result.profile == "discovery" else "Indéterminé")
            if host.os_accuracy:
                system += f" (empreinte {host.os_accuracy} %)"
            system = os_conflict_summary(host) or system
            vendor = host.vendor or "Inconnu"
            if host.mac_shared_count:
                vendor += " [MAC partagée]"
            self.hosts_tree.insert(
                "",
                "end",
                iid=str(i),
                tags=(host.status,),
                values=(
                    STATUS.get(host.status, host.status),
                    host.ip,
                    host.hostname or "—",
                    system,
                    host.hardware or "—",
                    host.mac or "—",
                    vendor,
                    ports or "—",
                ),
            )
            if host.ip == selected_ip:
                self.hosts_tree.selection_set(str(i))

    def _draw_map(self):
        canvas = self.map_canvas
        canvas.delete("all")
        width = max(canvas.winfo_width(), 760)
        if not self.result.hosts:
            canvas.create_text(
                width / 2,
                100,
                text="La carte apparaîtra après l'analyse.\nExplorez aussi la démonstration.",
                fill=MUTED,
                font=("DejaVu Sans", 13),
                justify="center",
            )
            return
        networks = []
        for value in self.result.targets + [n.cidr for n in self.result.networks]:
            try:
                net = ipaddress.ip_network(value, strict=False)
                if net.prefixlen < 32 and net not in networks:
                    networks.append(net)
            except ValueError:
                pass
        networks.sort(key=lambda n: n.prefixlen, reverse=True)
        groups: dict[str, list[tuple[int, Host]]] = {}
        for i, host in enumerate(self.result.hosts):
            try:
                address = ipaddress.ip_address(host.ip)
                group = next((str(n) for n in networks if address in n), "Réseau indéterminé")
            except ValueError:
                group = "Adresse invalide"
            groups.setdefault(group, []).append((i, host))
        y = 24
        card_width = (width - 72) / 3
        for group, hosts in groups.items():
            canvas.create_rectangle(20, y, width - 20, y + 40, fill=NAVY, outline="")
            canvas.create_text(
                36,
                y + 20,
                text=f"{group}  /  {len(hosts)} adresse(s)",
                anchor="w",
                fill="white",
                font=("DejaVu Sans", 12, "bold"),
            )
            y += 65
            for index, (host_index, host) in enumerate(hosts):
                col, row = index % 3, index // 3
                x, top = 24 + col * (card_width + 12), y + row * 124
                tag = f"host-{host_index}"
                color = TEAL if host.status == "up" else AMBER
                canvas.create_rectangle(x, top, x + card_width, top + 102, fill="white", outline="#d9e3ec", tags=tag)
                canvas.create_rectangle(x, top, x + 4, top + 102, fill=color, outline="", tags=tag)
                canvas.create_text(
                    x + 16, top + 20, text=host.ip, anchor="w", fill=INK, font=("DejaVu Sans", 12, "bold"), tags=tag
                )
                label = host.hardware or host.hostname or host.device_type or "Équipement à identifier"
                canvas.create_text(
                    x + 16, top + 44, text=label[:30], anchor="w", fill=MUTED, font=("DejaVu Sans", 9), tags=tag
                )
                count = sum(s.state == "open" for s in host.services)
                canvas.create_text(
                    x + 16,
                    top + 76,
                    text=(
                        f"{STATUS.get(host.status, host.status)} · {count} service(s)"
                        + (" · MAC partagée" if host.mac_shared_count else "")
                    ),
                    anchor="w",
                    fill=color,
                    font=("DejaVu Sans", 9),
                    tags=tag,
                )

                def select_host(_event: tk.Event, selected_host: Host = host) -> None:
                    self._text_window(selected_host.hostname or selected_host.ip, host_text(selected_host))

                canvas.tag_bind(tag, "<Button-1>", select_host)
            y += ((len(hosts) + 2) // 3) * 124 + 15
        canvas.configure(scrollregion=(0, 0, width, y))

    def _text_window(self, title, content):
        window = tk.Toplevel(self.root)
        window.title(title)
        window.geometry("900x640")
        text = tk.Text(window, wrap="word", padx=20, pady=20, bg="white", fg=INK, font=("DejaVu Sans Mono", 10))
        scroll = ttk.Scrollbar(window, command=text.yview)
        scroll.pack(side="right", fill="y")
        text.configure(yscrollcommand=scroll.set)
        text.pack(fill="both", expand=True)
        text.insert("1.0", content)
        text.configure(state="disabled")

    def show_host(self, _event=None):
        if self.hosts_tree.selection():
            host = self.result.hosts[int(self.hosts_tree.selection()[0])]
            self._text_window(host.hostname or host.ip, host_text(host))

    def show_finding(self, _event=None):
        if self.findings_tree.selection():
            i, j = map(int, self.findings_tree.selection()[0].split(":"))
            finding = self.result.hosts[i].findings[j]
            self._text_window(
                finding.title,
                f"{finding.title}\n{finding.severity} · {finding.confidence}\n\n"
                f"Preuve :\n{finding.evidence}\n\nRecommandation :\n{finding.recommendation}"
                f"\n\nSource : {finding.source}",
            )

    def export(self, kind):
        if not self.result.hosts and not self.result.finished_at:
            messagebox.showinfo("Aucun résultat", "Lancez une analyse ou chargez la démonstration.", parent=self.root)
            return
        path = filedialog.asksaveasfilename(
            parent=self.root,
            defaultextension="." + kind,
            initialfile="hardscanner-demo." + kind if self.result.profile == "demo" else "hardscanner." + kind,
            filetypes=[("Markdown" if kind == "md" else kind.upper(), "*." + kind)],
        )
        if path:
            try:
                exporters = {
                    "html": export_html,
                    "svg": export_svg,
                    "json": export_json,
                    "csv": export_csv,
                    "md": export_markdown,
                }
                exporters[kind](self.result, path)
                self._log("Export enregistré : " + path)
                messagebox.showinfo("Export terminé", path, parent=self.root)
            except (OSError, ValueError) as exc:
                messagebox.showerror("Export impossible", str(exc), parent=self.root)

    def export_data(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Exporter les données")

        def export_selection(kind: str) -> None:
            dialog.destroy()
            self.export(kind)

        ttk.Button(dialog, text="JSON · rapport complet", command=lambda: export_selection("json")).pack(
            padx=30, pady=15
        )
        ttk.Button(dialog, text="CSV · inventaire tableur", command=lambda: export_selection("csv")).pack(
            padx=30, pady=15
        )

    def import_result(self):
        if self._busy():
            return
        path = filedialog.askopenfilename(parent=self.root, filetypes=[("Rapports", "*.json *.xml")])
        if not path:
            return
        try:
            if Path(path).stat().st_size > 32 * 1024 * 1024:
                raise ValueError("Le rapport dépasse la limite de 32 Mio.")
            content = Path(path).read_text(encoding="utf-8-sig")
            if Path(path).suffix.lower() == ".xml":
                result = import_nmap_xml(content)
                for host in result.hosts:
                    host.findings = analyze_host(host)
            else:
                result = ScanResult.from_dict(json.loads(content))
            self.query.set("")
            self.set_result(result)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            messagebox.showerror("Rapport illisible", str(exc), parent=self.root)

    def _close(self):
        if self.pending_restart is not None:
            messagebox.showinfo(
                "Authentification en cours",
                "Terminez ou annulez l'authentification dans la fenêtre système avant de fermer HardScanner.",
                parent=self.root,
            )
            return
        self._save_preferences()
        self.closing = True
        if self._busy():
            self.stop_scan()
        else:
            self.root.destroy()


def launch(demo=False, nmap_path=None, resume_settings=None, resume_result=None, ready_callback=None):
    root = tk.Tk()
    Application(root, demo=demo, nmap_path=nmap_path, resume_settings=resume_settings, resume_result=resume_result)
    root.update_idletasks()
    if ready_callback is not None:
        ready_callback()
    root.mainloop()
