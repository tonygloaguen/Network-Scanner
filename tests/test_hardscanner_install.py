"""Installer and launcher checks: no packages, network or user-home writes."""

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("hardscanner_installer", PROJECT / "install-hardscanner.py")
assert SPEC is not None and SPEC.loader is not None
installer = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = installer
SPEC.loader.exec_module(installer)


def python_info(executable="test-python", version=(3, 12, 0), tkinter=True):
    return installer.PythonInfo((executable,), executable, version, tkinter)


class PythonSelectionTests(unittest.TestCase):
    def test_selects_system_python_when_custom_python_lacks_tk(self):
        candidates = [("custom-python",), ("system-python",)]
        with (
            patch.object(installer, "python_candidates", return_value=candidates),
            patch.object(installer, "probe_python", side_effect=[python_info(tkinter=False), python_info("system")]),
        ):
            self.assertEqual(installer.choose_python().executable, "system")

    def test_rejects_old_python_and_missing_tk(self):
        with (
            patch.object(installer, "python_candidates", return_value=[("old",), ("no-tk",)]),
            patch.object(
                installer, "probe_python", side_effect=[python_info(version=(3, 9, 20)), python_info(tkinter=False)]
            ),
            self.assertRaises(installer.InstallationError),
        ):
            installer.choose_python()

    def test_probe_imports_tk_without_opening_a_window(self):
        response = subprocess.CompletedProcess(
            ["python"], 0, json.dumps({"version": [3, 12, 3], "executable": "/test/python", "tk": True}), ""
        )
        with patch.object(installer.subprocess, "run", return_value=response) as run:
            result = installer.probe_python(("python",))
        self.assertTrue(result.compatible)
        self.assertIn("import tkinter", run.call_args.args[0][-1])
        self.assertNotIn("Tk()", run.call_args.args[0][-1])

    def test_probe_rejects_malformed_results_and_errors(self):
        for output in ("invalid JSON", "[]", '{"version": [3, true, 0], "executable": "p", "tk": true}'):
            with (
                self.subTest(output=output),
                patch.object(installer.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output, "")),
            ):
                self.assertIsNone(installer.probe_python(("python",)))
        with patch.object(installer.subprocess, "run", side_effect=OSError("missing")):
            self.assertIsNone(installer.probe_python(("python",)))


class InstallationTests(unittest.TestCase):
    def test_existing_incompatible_environment_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as folder:
            project = Path(folder)
            executable = installer.environment_python(project)
            executable.parent.mkdir(parents=True)
            executable.write_text("existing environment", encoding="utf-8")
            with (
                patch.object(installer, "probe_python", return_value=python_info(tkinter=False)),
                patch.object(installer.subprocess, "run") as run,
                self.assertRaises(installer.InstallationError),
            ):
                installer.install_environment(project)
            run.assert_not_called()
            self.assertEqual(executable.read_text(encoding="utf-8"), "existing environment")

    def test_existing_valid_environment_is_reused(self):
        existing = python_info()
        with (
            patch.object(installer, "inspect_environment", return_value=existing),
            patch.object(installer.subprocess, "run") as run,
            redirect_stdout(io.StringIO()),
        ):
            self.assertIs(installer.install_environment(Path("project")), existing)
        run.assert_not_called()

    def test_creation_uses_venv_without_pip_and_rechecks_environment(self):
        selected = python_info()
        created = python_info("project/.venv/python")
        with (
            patch.object(installer, "inspect_environment", side_effect=[None, created]) as inspect,
            patch.object(installer, "choose_python", return_value=selected),
            patch.object(installer.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run,
            redirect_stdout(io.StringIO()),
        ):
            self.assertIs(installer.install_environment(Path("project")), created)
        self.assertEqual(inspect.call_count, 2)
        self.assertEqual(
            run.call_args.args[0], ["test-python", "-m", "venv", "--without-pip", str(Path("project/.venv"))]
        )

    def test_failed_creation_returns_actionable_error(self):
        with (
            patch.object(installer, "inspect_environment", return_value=None),
            patch.object(installer, "choose_python", return_value=python_info()),
            patch.object(
                installer.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "venv unavailable")
            ),
            self.assertRaisesRegex(installer.InstallationError, "python3-venv"),
        ):
            installer.install_environment(Path("project"))

    def test_check_is_read_only_even_when_environment_is_absent(self):
        with tempfile.TemporaryDirectory() as folder:
            project = Path(folder)
            with (
                patch.object(installer, "choose_python", return_value=python_info()),
                patch.object(installer, "find_nmap", return_value=None),
                patch.object(installer, "install_environment") as install,
                patch.object(installer, "write_shortcut") as shortcut,
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(installer.main(["--check"], project), 0)
            install.assert_not_called()
            shortcut.assert_not_called()
            self.assertEqual(list(project.iterdir()), [])

    def test_check_rejects_an_existing_broken_environment_without_writes(self):
        with tempfile.TemporaryDirectory() as folder:
            project = Path(folder)
            (project / ".venv").mkdir()
            with redirect_stderr(io.StringIO()):
                self.assertEqual(installer.main(["--check"], project), 1)
            self.assertEqual(list(project.iterdir()), [project / ".venv"])

    def test_user_shortcut_requires_explicit_flag(self):
        with tempfile.TemporaryDirectory() as folder:
            project = Path(folder)
            (project / "launch-hardscanner.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            for arguments, expected_calls in (([], 1), (["--desktop"], 2)):
                with (
                    self.subTest(arguments=arguments),
                    patch.object(installer.sys, "platform", "linux"),
                    patch.object(installer, "install_environment", return_value=python_info()),
                    patch.object(installer, "find_nmap", return_value=None),
                    patch.object(installer, "user_shortcut_path", return_value=project / "user-menu.desktop"),
                    patch.object(installer, "write_shortcut") as shortcut,
                    redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(installer.main(arguments, project), 0)
                self.assertEqual(shortcut.call_count, expected_calls)

    def test_check_desktop_combination_is_rejected(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            installer.main(["--check", "--desktop"])
        self.assertEqual(caught.exception.code, 2)


class ShortcutTests(unittest.TestCase):
    def test_exec_quotes_reserved_characters_and_percent_field_codes(self):
        # A PurePosixPath keeps this test deterministic on Windows too.
        from pathlib import PurePosixPath

        encoded = installer.desktop_exec_argument(PurePosixPath('/tmp/Projet "A" $cash `cmd` 100%\\name/start.sh'))
        self.assertTrue(encoded.startswith('"') and encoded.endswith('"'))
        self.assertIn('\\\\"A\\\\"', encoded)
        self.assertIn("\\\\$cash", encoded)
        self.assertIn("\\\\`cmd\\\\`", encoded)
        self.assertIn("100%%\\\\\\\\name", encoded)

    def test_desktop_file_is_absolute_and_does_not_open_a_terminal(self):
        with tempfile.TemporaryDirectory(prefix="hardscanner space ") as folder:
            project = Path(folder)
            destination = project / "HardScanner.desktop"
            installer.write_shortcut(project, destination)
            text = destination.read_text(encoding="utf-8")
            self.assertIn("Terminal=false\n", text)
            self.assertIn(
                f"Exec={installer.desktop_exec_argument(project.resolve() / 'launch-hardscanner.sh')}\n", text
            )
            self.assertIn("Icon=network-workgroup", text)

    def test_relative_xdg_data_home_is_ignored(self):
        with (
            patch.dict(installer.os.environ, {"XDG_DATA_HOME": "relative"}),
            patch.object(installer.Path, "home", return_value=Path("/test-home")),
        ):
            self.assertEqual(
                installer.user_shortcut_path(), Path("/test-home/.local/share/applications/hardscanner.desktop")
            )


class NmapDetectionTests(unittest.TestCase):
    def test_path_executable_is_preferred(self):
        with patch.object(installer.shutil, "which", return_value="/path/nmap"):
            self.assertEqual(installer.find_nmap(), "/path/nmap")

    def test_windows_standard_installation_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            nmap = Path(folder) / "Nmap" / "nmap.exe"
            nmap.parent.mkdir()
            nmap.touch()
            with (
                patch.object(installer.sys, "platform", "win32"),
                patch.object(installer.shutil, "which", return_value=None),
                patch.dict(installer.os.environ, {"ProgramFiles": folder}, clear=True),
            ):
                self.assertEqual(installer.find_nmap(), str(nmap))


@unittest.skipIf(os.name == "nt", "POSIX shell launcher; Windows launcher is exercised by the Windows CI job")
class ShellLauncherTests(unittest.TestCase):
    def test_headless_modes_do_not_require_tk_and_preserve_exit_code(self):
        shell = shutil.which("sh")
        if shell is None:
            self.skipTest("Shell POSIX indisponible")
        with tempfile.TemporaryDirectory() as folder:
            project = Path(folder)
            launcher = project / "launch-hardscanner.sh"
            launcher.write_text((PROJECT / launcher.name).read_text(encoding="utf-8"), encoding="utf-8")
            executable = project / ".venv" / "bin" / "python"
            executable.parent.mkdir(parents=True)
            executable.write_text(
                '#!/bin/sh\nif [ "$1" = "-c" ]; then\n'
                '  case "$2" in *tkinter*) exit 99;; esac\n  exit 0\nfi\n'
                'printf "%s\\n" "$@"\nexit 17\n',
                encoding="utf-8",
            )
            executable.chmod(0o755)
            for arguments in (
                ["--scan", "--targets", "192.0.2.1"],
                ["--demo", "--export", "report.html"],
                ["--diagnose"],
                ["--help"],
                ["--demo", "--export=report.html"],
            ):
                with self.subTest(arguments=arguments):
                    result = subprocess.run(
                        [shell, str(launcher), *arguments], capture_output=True, text=True, timeout=10, check=False
                    )
                    self.assertEqual(result.returncode, 17)
                    self.assertEqual(result.stdout.splitlines(), ["-m", "hardscanner", *arguments])


if __name__ == "__main__":
    unittest.main()
