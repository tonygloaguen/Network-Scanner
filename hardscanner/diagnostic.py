"""Read-only Linux checks. No shell, automatic repair or external AI."""

import http.client
import ipaddress
import json
import os
import queue
import re
import shlex
import subprocess
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText


def run(*args):
    try:
        p = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=8,
            text=True,
            errors="replace",
            env={**os.environ, "LC_ALL": "C"},
        )
        return p.returncode, (p.stdout + p.stderr).strip()[:24000]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, str(exc)


def gateway(routes):
    for line in routes.splitlines():
        if line.startswith("default via "):
            try:
                return str(ipaddress.IPv4Address(line.split()[2]))
            except (ValueError, IndexError):
                continue
    return None


def checks(domain="", runner=run):
    def check(title, cmd, advice, empty=False, optional=False):
        code, raw = runner(*cmd)
        status = "Info"
        if code:
            status = "Indisponible" if optional or code < 0 else "À vérifier"
        elif not raw and empty:
            status = "À vérifier"
        elif title == "Latence":
            status = "OK" if re.search(r"\b0% packet loss", raw) else "À vérifier"
        elif title == "Résolution":
            status = "OK"
        elif (
            (title == "Interfaces" and not re.search(r"(?m)^(?!lo\s)\S+\s+UP\s+", raw))
            or title == "Pare-feu"
            and not raw
        ):
            status = "À vérifier"
        return title, status, shlex.join(cmd), raw or "(aucune sortie)", advice

    yield check(
        "Interfaces",
        ["ip", "-br", "address"],
        "Vérifier le lien et l’adresse obtenue. Une interface virtuelle peut avoir un état UNKNOWN.",
    )
    route = check(
        "Route IPv4",
        ["ip", "-4", "route", "show", "default"],
        "Sans route par défaut, vérifier DHCP, VPN et passerelle. Un réseau isolé ou IPv6 peut fonctionner ainsi.",
        True,
    )
    yield route
    gw = gateway(route[3])
    if gw:
        yield check(
            "Latence",
            ["ping", "-n", "-c", "4", "-W", "1", gw],
            "Examiner les pertes et les temps aller-retour. Un filtrage ICMP peut empêcher la réponse.",
        )
    else:
        yield "Latence", "Ignoré", "—", "Aucune passerelle IPv4 explicite.", "Vérifier la route active."
    yield check(
        "DNS",
        ["resolvectl", "status"],
        "Comparer les serveurs et domaines de chaque lien avec la configuration attendue.",
        optional=True,
    )
    if domain:
        yield check(
            "Résolution",
            ["getent", "ahosts", domain],
            "La résolution système inclut /etc/hosts. Vérifier le nom et les DNS du VPN.",
            True,
        )
    yield check(
        "Écoutes",
        ["ss", "-lntup"],
        "Comparer les adresses aux services attendus. Les processus des autres utilisateurs peuvent être masqués.",
    )
    yield check(
        "Pare-feu",
        ["nft", "list", "ruleset"],
        "Lecture souvent réservée à root. Si nécessaire, consulter sudo nft list ruleset dans un terminal.",
        optional=True,
    )
    yield check(
        "Docker",
        ["docker", "network", "ls"],
        "Vérifier le contexte Docker et les réseaux attendus. Docker est facultatif.",
        optional=True,
    )
    yield check(
        "Journal",
        [
            "journalctl",
            "--no-pager",
            "-q",
            "-b",
            "-p",
            "warning",
            "-u",
            "NetworkManager",
            "-u",
            "systemd-networkd",
            "-n",
            "30",
        ],
        "Comparer les avertissements récents à l’heure de la panne. La visibilité dépend des droits.",
        optional=True,
    )


def ollama(path, data=None):
    con = http.client.HTTPConnection("127.0.0.1", 11434, timeout=90)
    try:
        con.request(
            "GET" if data is None else "POST",
            path,
            None if data is None else json.dumps(data),
            {"Content-Type": "application/json"},
        )
        res = con.getresponse()
        if res.status != 200:
            raise ValueError(f"Ollama HTTP {res.status}")
        return json.loads(res.read(1000000))
    finally:
        con.close()


def interpret(rows, model):
    # Exclude raw journals, names, rules, addresses and process listings.
    summary = [(r[0], r[1]) for r in rows]
    models = {
        m["name"]
        for m in ollama("/api/tags")["models"]
        if not m.get("remote_host") and not m.get("remote_model") and "cloud" not in m["name"].lower()
    }
    if not model:
        model = next((m for m in sorted(models) if m.startswith("qwen")), "")
    if not model or model not in models:
        raise ValueError("Indiquez un modèle local installé parmi " + (", ".join(sorted(models)) or "aucun"))
    prompt = (
        "En français, propose trois vérifications réseau Linux sans modification. "
        "Info signifie collecte uniquement. Indisponible ne prouve aucune panne. "
        "Distingue faits et hypothèses. Voici les états : " + json.dumps(summary, ensure_ascii=False)
    )
    return ollama("/api/generate", {"model": model, "prompt": prompt, "stream": False})["response"]


def report(rows):
    return "\n\n".join(f"{name} · {state}\n$ {cmd}\n{raw}\n\n{tip}" for name, state, cmd, raw, tip in rows)


class Diagnostic(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent, padding=12)
        self.events: queue.Queue = queue.Queue()
        self.rows = []
        self.state_text = tk.StringVar(self, "Prêt • Lecture seule • Aucun envoi automatique à l’IA")
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Nom DNS facultatif").pack(side="left")
        self.domain = ttk.Entry(top, width=23)
        self.domain.pack(side="left", padx=6)
        self.start = ttk.Button(top, text="Lancer le diagnostic", command=self.scan)
        self.start.pack(side="left")
        self.save = ttk.Button(top, text="Exporter TXT", command=self.export, state="disabled")
        self.save.pack(side="right")
        ttk.Label(self, textvariable=self.state_text, foreground="#08776d").pack(anchor="w", pady=8)
        bottom = ttk.Frame(self)
        bottom.pack(side="bottom", fill="x", pady=6)
        ttk.Label(bottom, text="Ollama facultatif • modèle (vide = Qwen local)").pack(side="left")
        self.model = ttk.Entry(bottom, width=18)
        self.model.pack(side="left", padx=6)
        self.ai = ttk.Button(bottom, text="Analyser les statuts", command=self.analyze, state="disabled")
        self.ai.pack(side="left")
        self.table = ttk.Treeview(self, columns=("name", "state"), show="headings", selectmode="browse", height=10)
        for key, title in (("name", "Contrôle"), ("state", "Résultat")):
            self.table.heading(key, text=title)
            self.table.column(key, width=114, stretch=False)
        self.table.tag_configure("À vérifier", foreground="#b74a08")
        self.table.tag_configure("OK", foreground="#08776d")
        self.table.pack(side="left", fill="y")
        self.table.bind("<<TreeviewSelect>>", self.show)
        self.detail = ScrolledText(
            self, wrap="word", width=40, height=10, padx=14, pady=12, bg="#f4f8fa", fg="#18344b", relief="flat"
        )
        self.detail.pack(fill="both", expand=True, padx=(8, 0))
        self.write(
            "Sélectionnez une ligne pour voir la commande, le résultat et la piste de diagnostic.\n\n"
            "Quatre pings vers la passerelle IPv4. La résolution du nom facultatif utilise votre système. "
            "L’export contient des données réseau sensibles. L’IA reçoit uniquement les intitulés et statuts."
        )

    def write(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", text)
        self.detail.configure(state="disabled")

    def show(self, *_):
        sel = self.table.selection()
        if sel:
            self.write(report([self.rows[int(sel[0])]]))

    def scan(self):
        domain = self.domain.get().strip()
        if domain and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", domain):
            return messagebox.showerror("DNS", "Nom d’hôte invalide.", parent=self)
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        self.date = datetime.now().astimezone().isoformat(timespec="seconds")
        self.write("Collecte en cours…")
        self.work(lambda: checks(domain), "Diagnostic en cours…")

    def analyze(self):
        model = self.model.get().strip()
        rows = [r for r in self.rows if r[0] != "Ollama"]

        def generate():
            yield "Ollama", "Avis IA", "API locale", interpret(rows, model), "Hypothèses à vérifier avant toute action."

        self.work(generate, "Analyse locale en cours…")

    def work(self, source, status):
        for button in (self.start, self.save, self.ai):
            button.configure(state="disabled")
        self.state_text.set(status)

        def worker():
            try:
                for row in source():
                    self.events.put(row)
            except Exception as exc:
                self.events.put(str(exc))
            finally:
                self.events.put(None)

        threading.Thread(target=worker, daemon=True).start()
        self.after(80, self.poll)

    def poll(self):
        while not self.events.empty():
            item = self.events.get()
            if item is None:
                self.start.configure(state="normal")
                if self.rows:
                    self.save.configure(state="normal")
                    self.ai.configure(state="normal")
                count = sum(r[1] == "À vérifier" for r in self.rows)
                self.state_text.set(f"{self.date}   •   {count} à vérifier   •   Info = données brutes à examiner")
                return
            if isinstance(item, str):
                messagebox.showerror("Diagnostic", item, parent=self)
                continue
            idx = str(len(self.rows))
            self.rows.append(item)
            self.table.insert("", "end", iid=idx, values=item[:2], tags=(item[1],))
            if idx == "0" or item[0] == "Ollama":
                self.table.selection_set(idx)
                self.table.see(idx)
        self.after(80, self.poll)

    def export(self):
        target = filedialog.asksaveasfilename(parent=self, defaultextension=".txt", initialfile="diagnostic.txt")
        if target:
            try:
                Path(target).write_text(self.date + "\n\n" + report(self.rows), encoding="utf-8")
            except OSError as exc:
                messagebox.showerror("Export", str(exc), parent=self)


if __name__ == "__main__":
    root = tk.Tk()
    root.title("HardScanner • Diagnostic réseau")
    root.geometry("1000x540")
    Diagnostic(root).pack(fill="both", expand=True)
    root.mainloop()
