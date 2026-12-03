"""Native Tk interface. Only the Tk thread touches widgets."""

import ipaddress
import json
import queue
import shlex
import shutil
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from .audit import analyze_host
from .demo import demo_result
from .discovery import detect_networks, read_neighbors
from .models import Host, Network, ScanOptions, ScanResult
from .reporting import export_csv, export_html, export_json, export_svg
from .scanner import build_commands, parse_nmap_xml, run_scan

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
        f"MAC : {host.mac or 'inconnue'}  |  Fabricant : {host.vendor or 'inconnu'}",
        f"OS : {host.os or 'indéterminé'}" + (f" · confiance {host.os_accuracy} %" if host.os_accuracy else ""),
        f"Type indicatif : {host.device_type or 'indéterminé'}",
        "",
        "SERVICES / PORTS",
    ]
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
    def __init__(self, root: tk.Tk, demo: bool = False):
        self.root = root
        root.title("HardScanner — Explorateur réseau")
        root.geometry("1440x920")
        root.minsize(1120, 740)
        root.configure(bg=BG)
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.cancel = threading.Event()
        self.worker: threading.Thread | None = None
        self.result = ScanResult()
        self.networks: list[Network] = []
        self.closing = False
        self._style()
        self._build()
        root.protocol("WM_DELETE_WINDOW", self._close)
        root.after(100, self._poll)
        if demo:
            self.load_demo()
        else:
            self._load_networks()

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
            text="Moteur Nmap disponible" if shutil.which("nmap") else "Nmap à installer pour scanner",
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
            text="1   Définir les réseaux\n\n2   Choisir l'analyse\n\n3   Explorer les résultats",
            bg=NAVY,
            fg="#dae5ef",
            justify="left",
            font=("DejaVu Sans", 11),
        ).pack(anchor="w", padx=26, pady=30)
        for title, action in [
            ("Charger la démonstration", self.load_demo),
            ("Ouvrir un rapport JSON / XML", self.import_result),
            ("Exporter un rapport HTML", lambda: self.export("html")),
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
        for i, (label, var) in enumerate(
            [
                ("Tester même sans ping", self.skip),
                ("OS (admin)", self.os_detection),
                ("UDP (admin)", self.udp),
                ("Sauts (admin)", self.trace),
                ("Contrôles NSE", self.audit),
            ]
        ):
            ttk.Checkbutton(options, text=label, variable=var).grid(row=0, column=i, sticky="w", padx=(0, 14), pady=4)
        tuning = ttk.Frame(body)
        tuning.pack(fill="x", pady=(5, 8))
        ttk.Label(tuning, text="Ports TCP :").pack(side="left")
        self.ports = tk.StringVar()
        ttk.Entry(tuning, textvariable=self.ports, width=20).pack(side="left", padx=8)
        ttk.Label(
            tuning, text="vide = 1 000 principaux · 1-65535 = tous", foreground=MUTED, font=("DejaVu Sans", 9)
        ).pack(side="left")
        ttk.Label(tuning, text="Durée max totale (s) :").pack(side="left", padx=(16, 5))
        self.timeout = tk.StringVar(value="900")
        ttk.Entry(tuning, textvariable=self.timeout, width=6).pack(side="left")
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
            ("os", "Système estimé", 170),
            ("vendor", "Fabricant", 120),
            ("ports", "Ports ouverts", 160),
        ]
        self.hosts_tree = self._tree(equipment, columns)
        self.hosts_tree.bind("<Double-1>", self.show_host)
        self.hosts_tree.bind("<Return>", self.show_host)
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
        self.logs.see("end")
        self.logs.configure(state="disabled")

    def _load_networks(self):
        def detect():
            try:
                self.events.put(("networks", detect_networks()))
            except Exception as exc:
                self.events.put(("log", f"Détection des réseaux indisponible : {exc}"))

        threading.Thread(target=detect, daemon=True).start()

    def choose_network(self):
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
        for idx, n in enumerate(self.networks):
            tree.insert("", "end", iid=str(idx), values=(n.cidr, n.interface, n.gateway, n.source))

        def add():
            if tree.selection():
                n = self.networks[int(tree.selection()[0])]
                previous = self.targets.get("1.0", "end").strip()
                self.targets.delete("1.0", "end")
                self.targets.insert("1.0", previous + (", " if previous else "") + n.cidr)
                dialog.destroy()

        ttk.Button(dialog, text="Ajouter le réseau sélectionné", command=add).pack(pady=12)
        if not self.networks:
            ttk.Label(dialog, text="Aucun réseau disponible. Vous pouvez saisir un CIDR manuellement.").pack()

    def options(self):
        try:
            timeout = int(self.timeout.get())
        except ValueError as exc:
            raise ValueError("La durée maximum doit être un nombre de secondes.") from exc
        if not 10 <= timeout <= 86400:
            raise ValueError("Choisissez une durée entre 10 et 86 400 secondes.")
        return ScanOptions(
            self.targets.get("1.0", "end").strip(),
            profile=PROFILES[self.profile.get()],
            ports=self.ports.get().strip(),
            skip_discovery=self.skip.get(),
            os_detection=self.os_detection.get(),
            udp=self.udp.get(),
            traceroute=self.trace.get(),
            audit=self.audit.get(),
            timeout=timeout,
        )

    def preview(self):
        try:
            commands = build_commands(self.options())
            self._text_window(
                "Commandes prévues",
                "\n\n".join(shlex.join(c) for c in commands)
                + "\n\nLes chemins XML temporaires sont attribués au lancement. "
                "Les cibles sont validées avant exécution.",
            )
        except (ValueError, RuntimeError) as exc:
            messagebox.showerror("Paramètres à vérifier", str(exc), parent=self.root)

    def _busy(self):
        return self.worker is not None and self.worker.is_alive()

    def start_scan(self):
        if self._busy():
            return
        try:
            options = self.options()
            build_commands(options)
        except (ValueError, RuntimeError) as exc:
            messagebox.showerror("Analyse impossible", str(exc), parent=self.root)
            return
        self.cancel.clear()
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.progress.start(15)
        self.state.set("Analyse en cours…")
        self._log("\nNouvelle analyse : " + options.targets)
        networks = list(self.networks)

        def work():
            try:
                result = run_scan(options, lambda kind, text: self.events.put((kind, text)), self.cancel)
                result.networks = networks
                for host in result.hosts:
                    host.findings = analyze_host(host)
                # Cached observations are retained separately and never called live hosts.
                targets = [ipaddress.ip_network(c) for c in result.targets]
                known = {h.ip: h for h in result.hosts}
                if not result.cancelled:
                    for host in read_neighbors():
                        if not any(ipaddress.ip_address(host.ip) in n for n in targets):
                            continue
                        previous = known.get(host.ip)
                        if previous is None:
                            result.hosts.append(host)
                            known[host.ip] = host
                        elif previous.status != "up":
                            previous.status = "observed"
                            previous.mac = previous.mac or host.mac
                            previous.evidence += host.evidence
                            previous.evidence.append(
                                "Cache voisin local : cette observation ne confirme pas une présence actuelle."
                            )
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
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "networks":
                    self.networks = payload
                    self._log(
                        f"{len(payload)} réseau(x) proposés depuis les interfaces/routes. Aucun scan automatique."
                    )
                elif kind == "result":
                    self.set_result(payload)
                elif kind == "error":
                    self.state.set("Analyse échouée")
                    self._log("ERREUR : " + payload)
                    if not self.closing:
                        messagebox.showerror("L'analyse n'a pas abouti", payload, parent=self.root)
                elif kind == "done":
                    self.progress.stop()
                    self.start_button.configure(state="normal")
                    self.stop_button.configure(state="disabled")
                else:
                    self._log(payload)
                    if kind == "phase":
                        self.state.set(str(payload))
        except queue.Empty:
            pass
        if self.closing and not self._busy():
            self.root.destroy()
            return
        self.root.after(100, self._poll)

    def load_demo(self):
        if self._busy():
            return
        result = demo_result()
        self.targets.delete("1.0", "end")
        self.targets.insert("1.0", ", ".join(result.targets))
        self.set_result(result)

    def set_result(self, result):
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
        if result.profile == "demo":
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
        for warning in result.warnings:
            self._log("NOTE : " + warning)
        self._draw_map()
        self.footnote.set(
            " | ".join(result.warnings[:2])
            or "Le silence d'une IP ne prouve pas son absence. OS estimés ; contrôles limités aux services visibles."
        )

    def _populate_hosts(self):
        self.hosts_tree.delete(*self.hosts_tree.get_children())
        query = self.query.get().casefold()
        for i, host in enumerate(self.result.hosts):
            if query and query not in host_text(host).casefold():
                continue
            ports = ", ".join(f"{s.port}/{s.protocol}" for s in host.services if s.state == "open")
            system = host.os or "Indéterminé"
            if host.os_accuracy:
                system += f" ({host.os_accuracy} %)"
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
                    host.vendor or "—",
                    ports or "—",
                ),
            )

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
                label = host.hostname or host.device_type or "Équipement à identifier"
                canvas.create_text(
                    x + 16, top + 44, text=label[:30], anchor="w", fill=MUTED, font=("DejaVu Sans", 9), tags=tag
                )
                count = sum(s.state == "open" for s in host.services)
                canvas.create_text(
                    x + 16,
                    top + 76,
                    text=f"{STATUS.get(host.status, host.status)} · {count} service(s)",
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
            filetypes=[(kind.upper(), "*." + kind)],
        )
        if path:
            try:
                {"html": export_html, "svg": export_svg, "json": export_json, "csv": export_csv}[kind](
                    self.result, path
                )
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
                result = ScanResult(
                    hosts=parse_nmap_xml(content),
                    profile="import",
                    warnings=[
                        "XML importé : périmètre et couverture non déterminés. "
                        "Le résultat dépend des options du scan d'origine."
                    ],
                )
                for host in result.hosts:
                    host.findings = analyze_host(host)
                result.partial = any(host.timed_out for host in result.hosts)
                if result.partial:
                    result.warnings.append("Délai hôte atteint dans le XML : l'inventaire est partiel.")
            else:
                result = ScanResult.from_dict(json.loads(content))
            self.set_result(result)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            messagebox.showerror("Rapport illisible", str(exc), parent=self.root)

    def _close(self):
        self.closing = True
        if self._busy():
            self.stop_scan()
        else:
            self.root.destroy()


def launch(demo=False):
    root = tk.Tk()
    Application(root, demo=demo)
    root.mainloop()
