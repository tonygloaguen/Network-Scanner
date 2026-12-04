"""Administrator restart tests never authenticate or execute a privileged process."""

import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

from hardscanner.elevation import (
    DISPLAY_KEYS,
    MAX_HANDOFF_BYTES,
    RESTART_TIMEOUT,
    PendingRestart,
    elevated_main,
    read_handoff,
    restart_command,
    start_restart,
)
from hardscanner.models import Host, ScanResult


class RestartCommandTests(unittest.TestCase):
    def test_prefers_pkexec_without_shell_or_inherited_python_environment(self):
        with (
            patch("hardscanner.elevation.sys.platform", "linux"),
            patch("hardscanner.elevation.shutil.which", side_effect=lambda name, **_: f"/usr/bin/{name}"),
            patch("hardscanner.elevation.sys.executable", "/project with spaces/.venv/bin/python"),
        ):
            command = restart_command(Path("/tmp/private/handoff.json"))
        self.assertEqual(
            command[:4], ["/usr/bin/pkexec", "--disable-internal-agent", "/project with spaces/.venv/bin/python", "-I"]
        )
        self.assertEqual(command[-2:], ["--handoff", str(Path("/tmp/private/handoff.json").absolute())])
        self.assertNotIn("-E", command)
        self.assertNotIn("sh", command)

    def test_sudo_fallback_waits_for_terminal_child(self):
        available = {"sudo", "gnome-terminal"}
        with (
            patch("hardscanner.elevation.sys.platform", "linux"),
            patch(
                "hardscanner.elevation.shutil.which",
                side_effect=lambda name, **_: f"/usr/bin/{name}" if name in available else None,
            ),
        ):
            command = restart_command(Path("/tmp/private/handoff.json"))
        self.assertEqual(command[:5], ["/usr/bin/gnome-terminal", "--wait", "--", "/usr/bin/sudo", "--"])

    def test_unavailable_authentication_is_actionable(self):
        with (
            patch("hardscanner.elevation.sys.platform", "linux"),
            patch("hardscanner.elevation.shutil.which", return_value=None),
            self.assertRaisesRegex(RuntimeError, "pkexec"),
        ):
            restart_command(Path("/tmp/private/handoff.json"))

    def test_explicit_sudo_retry_skips_installed_pkexec(self):
        available = {"pkexec", "sudo", "xterm"}
        with (
            patch("hardscanner.elevation.sys.platform", "linux"),
            patch(
                "hardscanner.elevation.shutil.which",
                side_effect=lambda name, **_: f"/usr/bin/{name}" if name in available else None,
            ),
        ):
            command = restart_command(Path("/tmp/private/handoff.json"), prefer_sudo=True)
        self.assertEqual(command[:4], ["/usr/bin/xterm", "-e", "/usr/bin/sudo", "--"])
        self.assertNotIn("/usr/bin/pkexec", command)

    def test_non_linux_fails_without_executing_anything(self):
        with (
            patch("hardscanner.elevation.sys.platform", "win32"),
            patch("hardscanner.elevation.shutil.which") as locate,
            self.assertRaisesRegex(RuntimeError, "Linux"),
        ):
            restart_command(Path("/tmp/private/handoff.json"))
        locate.assert_not_called()


@unittest.skipUnless(os.name == "posix", "Private Linux handoff permissions")
class RestartHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name) / "hardscanner-admin-test"
        self.directory.mkdir(mode=0o700)
        self.handoff = self.directory / "handoff.json"
        self.payload: dict[str, Any] = {
            "version": 1,
            "settings": {"targets": "192.168.10.0/24", "os_detection": True, "timeout": 120},
            "result": ScanResult(hosts=[Host("192.168.10.15", hostname="existing")]).to_dict(),
            "display": {"DISPLAY": ":0", "XAUTHORITY": "/run/user/1000/auth"},
        }
        self.write_payload()

    def write_payload(self):
        self.handoff.write_text(json.dumps(self.payload), encoding="utf-8")
        self.handoff.chmod(0o600)

    def test_roundtrip_preserves_form_and_results_without_starting_scan(self):
        state = read_handoff(self.handoff, os.getuid())
        self.addCleanup(state.close)
        self.assertEqual(state.settings, self.payload["settings"])
        assert state.result is not None
        self.assertEqual(state.result.hosts[0].hostname, "existing")
        self.assertEqual(state.display["DISPLAY"], ":0")
        self.assertFalse((self.directory / "ready").exists())
        state.signal_ready()
        self.assertTrue((self.directory / "ready").is_file())
        with self.assertRaises(FileExistsError):
            state.signal_ready()

    def test_empty_targets_are_preserved_before_network_selection(self):
        self.payload["settings"]["targets"] = ""
        self.write_payload()
        state = read_handoff(self.handoff, os.getuid())
        self.addCleanup(state.close)
        self.assertEqual(state.settings["targets"], "")

    def test_wrong_owner_and_nonprivate_modes_rejected(self):
        with self.assertRaises(ValueError):
            read_handoff(self.handoff, os.getuid() + 1)
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            read_handoff(self.handoff, os.getuid())
        self.directory.chmod(0o700)
        self.handoff.chmod(0o644)
        with self.assertRaises(ValueError):
            read_handoff(self.handoff, os.getuid())

    def test_symlink_hardlink_and_pipe_are_rejected_without_blocking(self):
        original = self.directory / "original.json"
        self.handoff.rename(original)
        self.handoff.symlink_to(original)
        with self.assertRaises(OSError):
            read_handoff(self.handoff, os.getuid())
        self.handoff.unlink()
        os.link(original, self.handoff)
        with self.assertRaises(ValueError):
            read_handoff(self.handoff, os.getuid())
        self.handoff.unlink()
        os.mkfifo(self.handoff, mode=0o600)
        with self.assertRaises(ValueError):
            read_handoff(self.handoff, os.getuid())

    def test_extra_fields_invalid_results_and_environment_are_rejected(self):
        for key, value in (
            ("destination", "/etc/anything"),
            ("version", True),
            ("result", {"hosts": [{"ip": "invalid"}]}),
            ("display", {"PYTHONPATH": "/tmp/modules"}),
            ("display", {"XAUTHORITY": "relative"}),
            ("display", {"DISPLAY": "x\x00y"}),
            ("settings", {"targets": "127.0.0.1", "ports": "--script=all"}),
            ("settings", {"targets": [], "os_detection": True}),
        ):
            with self.subTest(key=key, value=value):
                previous = dict(self.payload)
                self.payload[key] = value
                self.write_payload()
                with self.assertRaises(ValueError):
                    read_handoff(self.handoff, os.getuid())
                self.payload = previous

    def test_oversized_handoff_is_rejected(self):
        with self.handoff.open("wb") as stream:
            stream.truncate(MAX_HANDOFF_BYTES + 1)
        with self.assertRaises(ValueError):
            read_handoff(self.handoff, os.getuid())

    def test_launch_sanitizes_environment_and_uses_private_files(self):
        process = Mock()
        process.poll.return_value = None
        with (
            patch("hardscanner.elevation.is_privileged", return_value=False),
            patch("hardscanner.elevation.restart_command", return_value=["/usr/bin/pkexec", "python"]),
            patch("hardscanner.elevation.subprocess.Popen", return_value=process) as popen,
            patch.dict(
                os.environ,
                {
                    "DISPLAY": ":0",
                    "PYTHONPATH": "/bad",
                    "PYTHONHOME": "/bad",
                    "LD_PRELOAD": "/bad.so",
                    "HARDSCANNER_STATE_DIR": "/user/state",
                    "XDG_STATE_HOME": "/user/state",
                },
            ),
        ):
            pending = start_restart(self.payload["settings"], ScanResult(hosts=[Host("127.0.0.1")]))
        self.addCleanup(pending.cleanup)
        self.assertEqual(stat.S_IMODE(pending.directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((pending.directory / "handoff.json").stat().st_mode), 0o600)
        kwargs = popen.call_args.kwargs
        self.assertNotIn("shell", kwargs)
        for key in ("PYTHONPATH", "PYTHONHOME", "LD_PRELOAD", "HARDSCANNER_STATE_DIR", "XDG_STATE_HOME"):
            self.assertNotIn(key, kwargs["env"])
        self.assertEqual(kwargs["env"]["DISPLAY"], ":0")
        self.assertEqual(pending.poll(), "pending")
        self.assertTrue(pending.directory.is_dir())

    def test_launch_failure_cleans_temporary_handoff(self):
        directory = Path(self.temporary.name) / "failed-launch"
        directory.mkdir(mode=0o700)
        with (
            patch("hardscanner.elevation.is_privileged", return_value=False),
            patch("hardscanner.elevation.tempfile.mkdtemp", return_value=str(directory)),
            patch("hardscanner.elevation.restart_command", return_value=["unused"]),
            patch("hardscanner.elevation.subprocess.Popen", side_effect=OSError("failed")),
            self.assertRaises(OSError),
        ):
            start_restart(self.payload["settings"])
        self.assertFalse(directory.exists())

    def test_ready_wins_even_if_child_has_already_exited(self):
        process = Mock()
        process.poll.return_value = 0
        pending = PendingRestart(self.directory, process, time.monotonic())
        (self.directory / "ready").touch(mode=0o600)
        self.assertEqual(pending.poll(), "ready")
        pending.cleanup()
        self.assertEqual(pending.poll(), "ready")
        process.terminate.assert_not_called()
        process.kill.assert_not_called()

    def test_cancel_or_authentication_failure_never_reports_ready(self):
        for returncode in (0, 1, 126, 127):
            process = Mock()
            process.poll.return_value = returncode
            pending = PendingRestart(self.directory, process, time.monotonic())
            self.assertEqual(pending.poll(), "failed")
            self.assertEqual(pending.returncode, returncode)
            self.assertIn("conservés", pending.error)
            self.assertTrue(self.handoff.exists())

    def test_timeout_keeps_parent_responsible_and_invalidates_late_handoff(self):
        process = Mock()
        process.poll.return_value = None
        pending = PendingRestart(self.directory, process, time.monotonic() - RESTART_TIMEOUT - 1)
        self.assertEqual(pending.poll(), "failed")
        self.assertIn("cinq minutes", pending.error)
        pending.cleanup()
        self.assertFalse(self.handoff.exists())
        process.terminate.assert_not_called()

    def test_bootstrap_refuses_unprivileged_or_unauthenticated_execution(self):
        with patch("hardscanner.elevation.is_privileged", return_value=False):
            self.assertEqual(elevated_main(["--handoff", str(self.handoff)]), 1)
        with (
            patch("hardscanner.elevation.is_privileged", return_value=True),
            patch.dict(os.environ, {}, clear=True),
        ):
            self.assertEqual(elevated_main(["--handoff", str(self.handoff)]), 1)

    def test_bootstrap_restores_only_display_and_root_home_then_signals_ready(self):
        observed: dict[str, str] = {}

        def fake_launch(**kwargs):
            observed.update(os.environ)
            self.assertEqual(kwargs["resume_settings"], self.payload["settings"])
            self.assertEqual(kwargs["resume_result"].hosts[0].hostname, "existing")
            self.assertFalse((self.directory / "ready").exists())
            kwargs["ready_callback"]()

        with (
            patch("hardscanner.elevation.is_privileged", return_value=True),
            patch.dict(
                os.environ,
                {
                    "SUDO_UID": str(os.getuid()),
                    "HOME": "/user/home",
                    "HARDSCANNER_STATE_DIR": "/user/state",
                    "XDG_STATE_HOME": "/user/state",
                    "LD_PRELOAD": "bad.so",
                    "PYTHONPATH": "/bad",
                },
                clear=True,
            ),
            patch.dict(sys.modules, {"hardscanner.gui": SimpleNamespace(launch=fake_launch)}),
            patch("pwd.getpwuid", return_value=SimpleNamespace(pw_dir="/root", pw_name="root")),
        ):
            self.assertEqual(elevated_main(["--handoff", str(self.handoff)]), 0)
        self.assertEqual(observed["HOME"], "/root")
        self.assertEqual(observed["DISPLAY"], ":0")
        self.assertEqual(set(observed) - DISPLAY_KEYS, {"HOME", "USER", "LOGNAME", "LANG", "PATH"})
        self.assertTrue((self.directory / "ready").exists())


if __name__ == "__main__":
    unittest.main()
