"""Private local GUI preferences and scan history; no network operations.

History filenames are generated internally, never from targets or hostnames.
Only files with the application's exact filename pattern enter retention.
"""

from __future__ import annotations

import json
import os
import platform
import re
import stat
import tempfile
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .models import ScanResult

MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_SETTINGS_BYTES = 256 * 1024
HISTORY_RETENTION = 30
HISTORY_LIST_LIMIT = 50
_SCAN_NAME = re.compile(r"scan-\d{8}T\d{12}Z-[0-9a-f]{32}\.json\Z")
_TEXT_LIMITS = {"targets": 100000, "ports": 40000, "nmap_path": 4096}
_INTEGER_LIMITS = {"timeout": (1, 86400), "host_timeout": (0, 86400), "version_intensity": (0, 9)}
_BOOLEAN_KEYS = {"skip_discovery", "os_detection", "udp", "traceroute", "audit"}


def state_directory() -> Path:
    """Return the state location without creating directories or reading files."""
    override = os.environ.get("HARDSCANNER_STATE_DIR", "").strip()
    if override:
        return Path(override).expanduser().absolute()
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        return (Path(base) if base else Path.home() / "AppData" / "Local") / "HardScanner"
    base = os.environ.get("XDG_STATE_HOME", "").strip()
    # XDG paths must be absolute; a relative value is ignored per the convention.
    root = Path(base) if base and Path(base).is_absolute() else Path.home() / ".local" / "state"
    return root / "hardscanner"


def _directory(directory: Path | None) -> Path:
    return Path(directory).expanduser().absolute() if directory is not None else state_directory()


def _ensure_directory(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Le dossier d'état ne doit pas être un lien symbolique : {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir():
        raise ValueError(f"Le chemin d'état n'est pas un dossier : {path}")


def _settings(values: object) -> dict:
    if not isinstance(values, dict):
        return {}
    selected: dict[str, str | int | bool] = {}
    for key, limit in _TEXT_LIMITS.items():
        value = values.get(key)
        if isinstance(value, str) and len(value) <= limit and "\0" not in value:
            selected[key] = value
    profile = values.get("profile")
    if isinstance(profile, str) and profile in {"inventory", "discovery", "thorough"}:
        selected["profile"] = profile
    for key, (minimum, maximum) in _INTEGER_LIMITS.items():
        value = values.get(key)
        if type(value) is int and minimum <= value <= maximum:
            selected[key] = value
    for key in _BOOLEAN_KEYS:
        if type(values.get(key)) is bool:
            selected[key] = values[key]
    return selected


def _read_json(path: Path, maximum: int) -> object:
    """Bound the actual read too, so a file growing after stat cannot evade it."""
    # Check before opening, in particular to avoid blocking on a named pipe.
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Un fichier JSON ordinaire, sans lien symbolique, est attendu.")
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Un fichier JSON ordinaire est attendu.")
        if info.st_size > maximum:
            raise ValueError(f"Le fichier dépasse la limite de {maximum // (1024 * 1024) or 1} Mio.")
        payload = stream.read(maximum + 1)
    if len(payload) > maximum:
        raise ValueError("Le fichier JSON dépasse la taille maximale autorisée.")
    return json.loads(payload.decode("utf-8-sig"))


def _atomic_json(path: Path, values: object, maximum: int) -> None:
    payload = (json.dumps(values, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if len(payload) > maximum:
        raise ValueError("Les données dépassent la taille maximale autorisée.")
    _ensure_directory(path.parent)
    descriptor, temporary = tempfile.mkstemp(prefix=".hardscanner-", suffix=".tmp", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        # mkstemp is private by default; make that guarantee explicit on POSIX.
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Replacing a symlink replaces the link itself; it never follows its target.
        os.replace(temporary_path, path)
    finally:
        if descriptor != -1:
            os.close(descriptor)
        temporary_path.unlink(missing_ok=True)


def load_settings(directory: Path | None = None) -> dict:
    """Malformed, inaccessible or absent preferences never block application start."""
    try:
        root = _directory(directory)
        if root.is_symlink():
            return {}
        return _settings(_read_json(root / "settings.json", MAX_SETTINGS_BYTES))
    except (OSError, ValueError, UnicodeError, RecursionError):
        return {}


def save_settings(settings: dict, directory: Path | None = None) -> Path:
    """Write only supported GUI preferences, using an atomic private replacement."""
    path = _directory(directory) / "settings.json"
    _atomic_json(path, _settings(settings), MAX_SETTINGS_BYTES)
    return path


def _history_paths(directory: Path) -> list[Path]:
    history = directory / "scans"
    if directory.is_symlink() or history.is_symlink():
        return []
    try:
        return sorted(
            (
                path
                for path in history.iterdir()
                if _SCAN_NAME.fullmatch(path.name) and not path.is_symlink() and path.is_file()
            ),
            key=lambda path: path.name,
            reverse=True,
        )
    except OSError:
        return []


def save_scan(result: ScanResult, directory: Path | None = None) -> Path | None:
    """Save a validated snapshot; demo data never enters automatic history.

    The new snapshot and the 29 newest other snapshots are retained, even if the
    system clock moved backwards. Unrelated files and symlinks are never removed.
    """
    if not isinstance(result, ScanResult):
        raise ValueError("Un résultat HardScanner est attendu.")
    validated = ScanResult.from_dict(result.to_dict())
    if validated.profile == "demo":
        return None
    root = _directory(directory)
    _ensure_directory(root)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = root / "scans" / f"scan-{stamp}-{uuid4().hex}.json"
    _atomic_json(path, validated.to_dict(), MAX_REPORT_BYTES)
    other_snapshots = [candidate for candidate in _history_paths(root) if candidate != path]
    for old in other_snapshots[HISTORY_RETENTION - 1 :]:
        # A retention failure should not hide a successfully saved new scan.
        with suppress(OSError):
            old.unlink()
    return path


def load_scan(path: Path | str) -> ScanResult:
    """Load a report of at most 32 MiB, validated before any GUI use."""
    try:
        values = _read_json(Path(path), MAX_REPORT_BYTES)
        return ScanResult.from_dict(values)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("Le fichier d'historique JSON est illisible.") from exc


def list_scans(directory: Path | None = None) -> list[dict]:
    """Recent valid automatic snapshots, newest first; corrupted entries skipped."""
    summaries = []
    for path in _history_paths(_directory(directory)):
        try:
            result = load_scan(path)
        except (OSError, ValueError, TypeError, RecursionError):
            continue
        if result.profile == "demo":
            continue
        summaries.append(
            {
                "path": str(path.absolute()),
                "name": path.name,
                "started_at": result.started_at,
                "profile": result.profile,
                "confirmed": sum(host.status == "up" for host in result.hosts),
                "partial": result.partial or result.cancelled or not result.finished_at,
            }
        )
        if len(summaries) >= HISTORY_LIST_LIMIT:
            break
    return summaries
