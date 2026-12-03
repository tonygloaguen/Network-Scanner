#!/usr/bin/env python3
"""Prepare a portable HardScanner environment without pip or network access."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
MIN_VERSION = (3, 10)
PROBE_CODE = """import json, sys
try:
    import tkinter
    tk_available = True
except ImportError:
    tk_available = False
print(json.dumps({"version": list(sys.version_info[:3]),
                  "executable": sys.executable, "tk": tk_available}))
"""


class InstallationError(RuntimeError):
    """A prerequisite is missing or an existing environment needs attention."""


@dataclass(frozen=True)
class PythonInfo:
    command: tuple[str, ...]
    executable: str
    version: tuple[int, ...]
    tkinter: bool

    @property
    def compatible(self) -> bool:
        return self.version >= MIN_VERSION and self.tkinter


def environment_python(project: Path) -> Path:
    if sys.platform == "win32":
        return project / ".venv" / "Scripts" / "python.exe"
    return project / ".venv" / "bin" / "python"


def probe_python(command: tuple[str, ...]) -> PythonInfo | None:
    """Import Tk without opening a window, so installation works without a display."""
    try:
        process = subprocess.run(
            [*command, "-c", PROBE_CODE],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if process.returncode:
            return None
        data = json.loads(process.stdout)
        version = data.get("version")
        executable = data.get("executable")
        tkinter = data.get("tk")
        if (
            not isinstance(version, list)
            or len(version) != 3
            or not all(type(number) is int for number in version)
            or not isinstance(executable, str)
            or not executable
            or type(tkinter) is not bool
        ):
            return None
        return PythonInfo(command, executable, tuple(version), tkinter)
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError):
        return None


def python_candidates() -> list[tuple[str, ...]]:
    candidates = [(sys.executable,)]
    if sys.platform == "win32":
        candidates += [("py", "-3"), ("python",)]
    else:
        candidates += [("/usr/bin/python3",), ("python3",)]
    return list(dict.fromkeys(command for command in candidates if command[0]))


def choose_python() -> PythonInfo:
    for command in python_candidates():
        info = probe_python(command)
        if info and info.compatible:
            return info
    raise InstallationError(
        "Python 3.10 ou plus récent avec Tkinter est introuvable. "
        "Ubuntu/Debian : installez python3-tk et python3-venv. "
        "Windows : installez Python avec Tcl/Tk, puis relancez cet installateur."
    )


def inspect_environment(project: Path) -> PythonInfo | None:
    """Never replace an existing environment implicitly, including a broken symlink."""
    folder = project / ".venv"
    if not folder.exists() and not folder.is_symlink():
        return None
    executable = environment_python(project)
    info = probe_python((str(executable),)) if executable.is_file() else None
    if not info or not info.compatible:
        raise InstallationError(
            f"L'environnement {folder} existe mais n'a pas Python ≥ 3.10 et Tkinter utilisables. "
            "Il n'a pas été modifié. Renommez-le ou supprimez-le après vérification, puis relancez l'installation."
        )
    return info


def find_nmap() -> str | None:
    found = shutil.which("nmap")
    if found:
        return found
    if sys.platform == "win32":
        roots = [os.environ.get(name) for name in ("ProgramFiles", "ProgramFiles(x86)")]
        candidates = [Path(root) / "Nmap" / "nmap.exe" for root in roots if root]
        local = os.environ.get("LOCALAPPDATA")
        if local:
            candidates.append(Path(local) / "Programs" / "Nmap" / "nmap.exe")
    else:
        candidates = [Path("/usr/local/bin/nmap"), Path("/opt/homebrew/bin/nmap"), Path("/usr/bin/nmap")]
    return next((str(path) for path in candidates if path.is_file()), None)


def _desktop_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def desktop_exec_argument(path: Path) -> str:
    """Quote an Exec argument using Desktop Entry rules, not shell single quotes.

    Exec quoting is followed by desktop string escaping; a literal backslash
    therefore needs four backslashes in the file. Percent signs are field codes
    and must be doubled, even inside a quoted argument.
    """
    value = str(path).replace("%", "%%")
    escaped = "".join("\\" + char if char in '\\"`$' else char for char in value)
    return '"' + _desktop_value(escaped) + '"'


def desktop_entry(project: Path) -> str:
    project = project.resolve()
    return (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=HardScanner\n"
        "Comment=Inventaire et cartographie des réseaux\n"
        f"Exec={desktop_exec_argument(project / 'launch-hardscanner.sh')}\n"
        f"Path={_desktop_value(str(project))}\n"
        "Icon=network-workgroup\n"
        "Terminal=false\n"
        "StartupNotify=true\n"
        "Categories=Network;System;\n"
    )


def user_shortcut_path() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME", "")
    root = Path(xdg) if xdg and Path(xdg).is_absolute() else Path.home() / ".local" / "share"
    return root / "applications" / "hardscanner.desktop"


def write_shortcut(project: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(desktop_entry(project), encoding="utf-8")
    destination.chmod(destination.stat().st_mode | stat.S_IXUSR)


def install_environment(project: Path) -> PythonInfo:
    existing = inspect_environment(project)
    if existing:
        print(f"Environnement existant conservé : {existing.executable}")
        return existing
    selected = choose_python()
    command = [*selected.command, "-m", "venv", "--without-pip", str(project / ".venv")]
    try:
        process = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallationError(f"Création de .venv impossible : {exc}") from exc
    if process.returncode:
        details = (process.stderr or process.stdout).strip()
        raise InstallationError(
            "Création de .venv impossible. Vérifiez que le module venv est installé "
            f"(Ubuntu/Debian : python3-venv). Aucune dépendance n'a été téléchargée.\n{details}"
        )
    result = inspect_environment(project)
    if result is None:
        raise InstallationError("La création de .venv n'a produit aucun environnement utilisable.")
    print(f"Environnement créé sans pip ni téléchargement : {result.executable}")
    return result


def print_prerequisites(nmap: str | None) -> None:
    if nmap:
        print(f"Nmap détecté : {nmap}")
    else:
        print("Nmap absent : la démonstration et les rapports restent utilisables.")
    if sys.platform == "win32":
        print("Pour scanner sous Windows : installez Nmap avec Npcap depuis https://nmap.org/download.html.")
    elif not nmap:
        print("Ubuntu/Debian : installez nmap ; macOS : installez Nmap depuis son site ou votre gestionnaire habituel.")


def main(argv: list[str] | None = None, project_dir: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description="Installer HardScanner localement, sans pip ni téléchargement.")
    parser.add_argument("--check", action="store_true", help="Vérifier uniquement, sans créer ni modifier de fichier")
    parser.add_argument("--desktop", action="store_true", help="Ajouter aussi un raccourci au menu utilisateur Linux")
    args = parser.parse_args(argv)
    if args.check and args.desktop:
        parser.error("--check ne peut pas être combiné avec --desktop : aucune écriture en mode vérification.")
    if args.desktop and not sys.platform.startswith("linux"):
        parser.error("--desktop est disponible uniquement sous Linux.")
    project = (project_dir or PROJECT_DIR).resolve()
    try:
        if args.check:
            info = inspect_environment(project) or choose_python()
            print(f"Python utilisable : {info.executable} ({'.'.join(map(str, info.version))}) ; Tkinter disponible.")
            print("Vérification seule : aucun fichier créé ni modifié.")
        else:
            install_environment(project)
            if sys.platform.startswith("linux"):
                launcher = project / "launch-hardscanner.sh"
                launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR)
                shortcut = project / "HardScanner.desktop"
                write_shortcut(project, shortcut)
                print(f"Raccourci local : {shortcut}")
                if args.desktop:
                    shortcut = user_shortcut_path()
                    write_shortcut(project, shortcut)
                    print(f"Raccourci du menu utilisateur : {shortcut}")
            launcher_name = "launch-hardscanner.bat" if sys.platform == "win32" else "launch-hardscanner.sh"
            print(f"Lancez HardScanner avec : {project / launcher_name}")
        print_prerequisites(find_nmap())
        return 0
    except (InstallationError, OSError) as exc:
        print(f"Installation impossible : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
