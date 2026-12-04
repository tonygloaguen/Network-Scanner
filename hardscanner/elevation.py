"""Explicit Linux administrator restart, with a private one-shot GUI handoff.

Authentication belongs to polkit or sudo, never to this application. The original
window must only close after ``PendingRestart.poll()`` returns ``ready``. Nothing
in this module starts a scan or installs a privileged service or policy.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Literal

from .models import ScanOptions, ScanResult
from .scanner import build_commands, is_privileged

MAX_HANDOFF_BYTES = 34 * 1024 * 1024
RESTART_TIMEOUT = 300
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DISPLAY_KEYS = {"DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"}
LAUNCH_ENV_KEYS = DISPLAY_KEYS | {
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TERM",
}


def _validate_settings(settings: object) -> dict:
    if not isinstance(settings, dict) or set(settings) - {item.name for item in fields(ScanOptions)}:
        raise ValueError("Réglages de redémarrage invalides.")
    if "targets" not in settings:
        raise ValueError("Le champ cible est absent des réglages de redémarrage.")
    options = ScanOptions(**settings)
    # Checking an admin option is allowed before choosing a network. Validation
    # uses a placeholder only; the original blank field is retained, never scanned.
    target = options.targets if isinstance(options.targets, str) and options.targets.strip() else "127.0.0.1"
    if not isinstance(options.targets, str):
        raise ValueError("La cible du redémarrage doit être un texte.")
    build_commands(replace(options, targets=target), privileged=True)
    return dict(settings)


def _display_environment() -> dict[str, str]:
    result = {key: os.environ[key] for key in DISPLAY_KEYS if os.environ.get(key)}
    if "XAUTHORITY" not in result:
        candidate = Path.home() / ".Xauthority"
        if candidate.is_file():
            result["XAUTHORITY"] = str(candidate)
    return result


def _launch_environment() -> dict[str, str]:
    result = {key: value for key, value in os.environ.items() if key in LAUNCH_ENV_KEYS}
    result["PATH"] = SYSTEM_PATH
    return result


def restart_command(handoff: Path, *, prefer_sudo: bool = False) -> list[str]:
    """Build argv, never shell text; root authentication is still required."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError(
            "Le relancement automatique en administrateur est disponible sous Linux. "
            "Sur les autres systèmes, relancez HardScanner en administrateur depuis le système."
        )
    command = [
        str(Path(sys.executable).absolute()),
        "-I",
        str(Path(__file__).with_name("_elevated.py").absolute()),
        "--handoff",
        str(handoff.absolute()),
    ]
    pkexec = None if prefer_sudo else shutil.which("pkexec", path=SYSTEM_PATH)
    if pkexec:
        # Without a desktop agent, fail visibly instead of attempting to read a
        # password from the GUI's nonexistent standard input.
        return [pkexec, "--disable-internal-agent", *command]
    sudo = shutil.which("sudo", path=SYSTEM_PATH)
    if sudo:
        for terminal, arguments in (
            ("gnome-terminal", ["--wait", "--"]),
            ("konsole", ["--nofork", "-e"]),
            ("xfce4-terminal", ["--disable-server", "-x"]),
            ("mate-terminal", ["--disable-factory", "-x"]),
            ("xterm", ["-e"]),
        ):
            executable = shutil.which(terminal, path=SYSTEM_PATH)
            if executable:
                return [executable, *arguments, sudo, "--", *command]
    raise RuntimeError(
        "Authentification administrateur indisponible : installez pkexec avec un agent polkit, "
        "ou sudo et un terminal compatible (GNOME Terminal, Konsole, Xfce, MATE ou xterm)."
    )


@dataclass
class PendingRestart:
    """A pending launch; cleanup removes only handoff files, never kills the GUI."""

    directory: Path
    process: subprocess.Popen
    started_at: float
    error: str = ""
    used_pkexec: bool = False
    returncode: int | None = None
    _status: Literal["pending", "ready", "failed"] = "pending"

    def poll(self) -> Literal["pending", "ready", "failed"]:
        if self._status != "pending":
            return self._status
        ready = self.directory / "ready"
        try:
            complete = stat.S_ISREG(ready.lstat().st_mode)
        except OSError:
            complete = False
        if complete:
            self._status = "ready"
            return self._status
        self.returncode = self.process.poll()
        if self.returncode is not None:
            self.error = (
                "Relancement annulé ou refusé, ou nouvel écran inaccessible. "
                "La fenêtre actuelle et ses résultats sont conservés. "
                "Si aucune demande de mot de passe n'est apparue, vérifiez l'agent polkit de votre session."
            )
            self._status = "failed"
        elif time.monotonic() - self.started_at >= RESTART_TIMEOUT:
            self.error = (
                "Le relancement n'a pas été confirmé après cinq minutes. "
                "Fermez la demande d'authentification restante avant de réessayer ; "
                "la fenêtre actuelle est conservée."
            )
            self._status = "failed"
        return self._status

    def cleanup(self) -> None:
        # Called after ready/failed. Deleting the handoff also prevents a late
        # authentication approval from starting a stale session after a timeout.
        shutil.rmtree(self.directory, ignore_errors=True)


def start_restart(settings: dict, result: ScanResult | None = None, *, prefer_sudo: bool = False) -> PendingRestart:
    """Call only after an explicit user confirmation, and never during a scan."""
    if is_privileged():
        raise RuntimeError("HardScanner dispose déjà des droits administrateur.")
    settings = _validate_settings(settings)
    validated_result = ScanResult.from_dict(result.to_dict()).to_dict() if result is not None else None
    directory = Path(tempfile.mkdtemp(prefix="hardscanner-admin-"))
    try:
        if os.name == "posix":
            directory.chmod(0o700)
        handoff = directory / "handoff.json"
        command = restart_command(handoff, prefer_sudo=prefer_sudo)
        payload = json.dumps(
            {"version": 1, "settings": settings, "result": validated_result, "display": _display_environment()},
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        if len(payload) > MAX_HANDOFF_BYTES:
            raise ValueError("Les résultats sont trop volumineux pour le relancement (maximum 34 Mio).")
        descriptor = os.open(handoff, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
        # No password is ever collected, recorded or supplied on stdin.
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=_launch_environment(),
            start_new_session=True,
        )
        return PendingRestart(directory, process, time.monotonic(), used_pkexec=Path(command[0]).name == "pkexec")
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise


@dataclass
class ResumeState:
    settings: dict
    result: ScanResult | None
    display: dict[str, str]
    directory_fd: int

    def signal_ready(self) -> None:
        """Call once, only after the new window and restored widgets exist."""
        descriptor = os.open(
            "ready", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.directory_fd
        )
        os.close(descriptor)

    def close(self) -> None:
        if self.directory_fd >= 0:
            os.close(self.directory_fd)
            self.directory_fd = -1


def read_handoff(path: Path, expected_uid: int) -> ResumeState:
    """Read through private directory/file descriptors, rejecting links and pipes."""
    if path.name != "handoff.json" or not path.is_absolute():
        raise ValueError("Chemin de reprise invalide.")
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_info = os.fstat(directory_fd)
        if directory_info.st_uid != expected_uid or stat.S_IMODE(directory_info.st_mode) != 0o700:
            raise ValueError("Le dossier de reprise doit être privé et appartenir à l'utilisateur initial.")
        descriptor = os.open("handoff.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != expected_uid
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
                or info.st_size > MAX_HANDOFF_BYTES
            ):
                raise ValueError("Le fichier de reprise doit être un JSON privé de taille limitée.")
            content = stream.read(MAX_HANDOFF_BYTES + 1)
        if len(content) > MAX_HANDOFF_BYTES:
            raise ValueError("Fichier de reprise trop volumineux.")
        payload = json.loads(content.decode("utf-8"))
        if (
            not isinstance(payload, dict)
            or set(payload) != {"version", "settings", "result", "display"}
            or type(payload["version"]) is not int
            or payload["version"] != 1
        ):
            raise ValueError("Format de reprise invalide.")
        settings = _validate_settings(payload["settings"])
        result = ScanResult.from_dict(payload["result"]) if payload["result"] is not None else None
        display = payload["display"]
        if not isinstance(display, dict) or set(display) - DISPLAY_KEYS:
            raise ValueError("Environnement graphique de reprise invalide.")
        for key, value in display.items():
            if not isinstance(value, str) or "\0" in value or len(value) > 4096:
                raise ValueError("Valeur d'environnement graphique invalide.")
            if key in {"XAUTHORITY", "XDG_RUNTIME_DIR"} and not Path(value).is_absolute():
                raise ValueError("Le chemin graphique doit être absolu.")
        return ResumeState(settings, result, display, directory_fd)
    except BaseException:
        os.close(directory_fd)
        raise


def elevated_main(argv: list[str] | None = None) -> int:
    """Private bootstrap entry; no public privileged execution API is installed."""
    import argparse
    import pwd

    parser = argparse.ArgumentParser(description="Reprise interne HardScanner")
    parser.add_argument("--handoff", required=True, type=Path)
    args = parser.parse_args(argv)
    state = None
    try:
        if not is_privileged():
            raise RuntimeError("La reprise administrateur nécessite l'authentification du système.")
        original_uid = os.environ.get("PKEXEC_UID") or os.environ.get("SUDO_UID", "")
        if not original_uid.isascii() or not original_uid.isdecimal():
            raise ValueError("Utilisateur initial non identifié par polkit ou sudo.")
        state = read_handoff(args.handoff, int(original_uid))
        root_account = pwd.getpwuid(0)
        clean_environment = {
            "HOME": root_account.pw_dir,
            "USER": root_account.pw_name,
            "LOGNAME": root_account.pw_name,
            "PATH": SYSTEM_PATH,
            "LANG": "C.UTF-8",
            **state.display,
        }
        os.environ.clear()
        os.environ.update(clean_environment)
        # Root preferences/history deliberately stay under root's home, rather
        # than leaving root-owned files in the original user's state directory.
        from .gui import launch

        launch(resume_settings=state.settings, resume_result=state.result, ready_callback=state.signal_ready)
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, RecursionError, UnicodeError) as exc:
        print(f"Relancement administrateur impossible : {exc}", file=sys.stderr)
        return 1
    finally:
        if state is not None:
            with suppress(OSError):
                state.close()
