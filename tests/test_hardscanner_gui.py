"""Run under a graphical session or xvfb-run; never scan the network."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar
from unittest.mock import Mock, patch

if TYPE_CHECKING:
    import tkinter as tk

    from hardscanner.gui import Application


@unittest.skipUnless(os.environ.get("DISPLAY") or os.name == "nt", "Graphical display required")
class GuiTests(unittest.TestCase):
    root: ClassVar[tk.Tk]
    application_class: ClassVar[type[Application]]

    @classmethod
    def setUpClass(cls):
        try:
            import tkinter as tk

            from hardscanner.gui import Application
        except ImportError as exc:
            if os.environ.get("HARDSCANNER_REQUIRE_GUI") == "1":
                raise
            raise unittest.SkipTest(f"Tk unavailable: {exc}") from exc
        try:
            cls.root = tk.Tk()
        except tk.TclError as exc:
            if os.environ.get("HARDSCANNER_REQUIRE_GUI") == "1":
                raise
            raise unittest.SkipTest(f"Tk display unavailable: {exc}") from exc
        cls.application_class = Application
        cls.addClassCleanup(cls._destroy_root, cls.root)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = self.application_class(self.root, demo=True, state_dir=Path(self.temp.name))
        self.root.update_idletasks()

    @staticmethod
    def _clear_root(root):
        # Share one interpreter, as a real application does. Recreating many
        # Tcl interpreters in a Windows process can fail to reload init.tcl.
        for pending in root.tk.splitlist(root.tk.call("after", "info")):
            root.after_cancel(pending)
        for child in root.winfo_children():
            child.destroy()

    @classmethod
    def _destroy_root(cls, root):
        cls._clear_root(root)
        root.destroy()

    def tearDown(self):
        self.app.cancel.set()
        if self.app.worker:
            self.app.worker.join(timeout=3)
        self._clear_root(self.root)

    def test_demo_renders_table_map_and_filter(self):
        self.assertEqual(len(self.app.hosts_tree.get_children()), 7)
        self.assertEqual(self.app.targets.get("1.0", "end").strip(), "")
        self.assertEqual(self.app.metrics[0].get(), "6")
        self.assertGreater(len(self.app.map_canvas.find_all()), 10)
        self.app.query.set("srv-linux")
        self.assertEqual(len(self.app.hosts_tree.get_children()), 1)

    def test_export_and_invalid_import_keeps_current_result(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.html"
            with (
                patch("hardscanner.gui.filedialog.asksaveasfilename", return_value=str(path)),
                patch("hardscanner.gui.messagebox.showinfo"),
            ):
                self.app.export("html")
            self.assertTrue(path.exists())
            bad = Path(temp) / "bad.json"
            bad.write_text(json.dumps({"hosts": [1]}))
            before = self.app.result
            with (
                patch("hardscanner.gui.filedialog.askopenfilename", return_value=str(bad)),
                patch("hardscanner.gui.messagebox.showerror") as error,
            ):
                self.app.import_result()
            error.assert_called_once()
            self.assertIs(self.app.result, before)

    def test_markdown_export_button_saves_current_result(self):
        import tkinter as tk

        widgets: list[tk.Misc] = [self.root]
        buttons: list[tk.Button] = []
        while widgets:
            widget = widgets.pop()
            widgets.extend(widget.winfo_children())
            if isinstance(widget, tk.Button) and widget.cget("text") == "Exporter un rapport Markdown":
                buttons.append(widget)
        self.assertEqual(len(buttons), 1)
        path = Path(self.temp.name) / "report.md"
        before = self.app.result.to_dict()
        with (
            patch("hardscanner.gui.filedialog.asksaveasfilename", return_value=str(path)) as save,
            patch("hardscanner.gui.messagebox.showinfo") as info,
            patch("hardscanner.gui.run_scan") as scan,
        ):
            buttons[0].invoke()
        self.assertEqual(save.call_args.kwargs["defaultextension"], ".md")
        self.assertEqual(save.call_args.kwargs["initialfile"], "hardscanner-demo.md")
        self.assertEqual(save.call_args.kwargs["filetypes"], [("Markdown", "*.md")])
        self.assertIn(self.app.result.hosts[0].ip, path.read_text(encoding="utf-8"))
        self.assertEqual(self.app.result.to_dict(), before)
        info.assert_called_once()
        scan.assert_not_called()

    def test_cancelling_markdown_save_preserves_current_result(self):
        before = self.app.result.to_dict()
        with (
            patch("hardscanner.gui.filedialog.asksaveasfilename", return_value=""),
            patch("hardscanner.gui.export_markdown") as export,
            patch("hardscanner.gui.messagebox.showinfo") as info,
        ):
            self.app.export("md")
        export.assert_not_called()
        info.assert_not_called()
        self.assertEqual(self.app.result.to_dict(), before)

    def test_sort_copy_and_discovery_options(self):
        self.app._sort_hosts("ip")
        first = self.app.hosts_tree.get_children()[0]
        self.app.hosts_tree.selection_set(first)
        self.app.copy_selected_ip()
        self.assertEqual(self.root.clipboard_get(), self.app.hosts_tree.set(first, "ip"))
        self.app.targets.insert("1.0", "192.0.2.0/24")
        self.app.audit.set(True)
        self.app.ports.set("80")
        self.app.profile.set("Découverte · rapide")
        self.app._profile_changed()
        self.assertEqual(str(self.app.ports_entry["state"]), "disabled")
        self.assertFalse(self.app.options().audit)
        self.assertEqual(self.app.options().ports, "")

    def test_preferences_are_restored_without_starting_a_scan(self):
        from hardscanner.gui import Application

        self.app.demo_session = False
        self.app.targets.insert("1.0", "192.0.2.0/24")
        self.app.host_timeout.set("45")
        self.app.version_intensity.set("8")
        self.app._save_preferences()
        self._clear_root(self.root)
        with patch.object(Application, "_load_networks"), patch("hardscanner.gui.run_scan") as scan:
            self.app = Application(self.root, state_dir=Path(self.temp.name))
            self.assertEqual(self.app.targets.get("1.0", "end").strip(), "192.0.2.0/24")
            self.assertEqual(self.app.options().host_timeout, 45)
            self.assertEqual(self.app.options().version_intensity, 8)
            scan.assert_not_called()

    def test_admin_checkbox_can_decline_restart_without_losing_results(self):
        before = self.app.result
        with (
            patch("hardscanner.gui.is_privileged", return_value=False),
            patch("hardscanner.gui.messagebox.askyesno", return_value=False) as question,
            patch("hardscanner.gui.start_restart") as restart,
            patch("hardscanner.gui.run_scan") as scan,
            patch.object(self.root, "destroy") as destroy,
        ):
            self.app.option_checks[1].invoke()
            self.assertTrue(self.app.os_detection.get())
            question.assert_called_once()
            self.app.option_checks[1].invoke()
            self.assertFalse(self.app.os_detection.get())
            question.assert_called_once()  # Unchecking must not ask for elevation.
            restart.assert_not_called()
            scan.assert_not_called()
            destroy.assert_not_called()
        self.assertIs(self.app.result, before)
        self.assertIsNone(self.app.pending_restart)

    def test_admin_checkbox_does_not_restart_an_existing_admin_session(self):
        with (
            patch("hardscanner.gui.is_privileged", return_value=True),
            patch("hardscanner.gui.messagebox.askyesno") as question,
            patch("hardscanner.gui.start_restart") as restart,
        ):
            self.app.option_checks[2].invoke()
            self.assertTrue(self.app.udp.get())
            question.assert_not_called()
            restart.assert_not_called()

    def test_start_with_admin_options_offers_restart_instead_of_scan_error(self):
        self.app.targets.insert("1.0", "192.0.2.0/24")
        self.app.os_detection.set(True)
        before = self.app.result
        with (
            patch("hardscanner.gui.is_privileged", return_value=False),
            patch("hardscanner.gui.messagebox.askyesno", return_value=False) as question,
            patch("hardscanner.gui.messagebox.showerror") as error,
            patch("hardscanner.gui.run_scan") as scan,
        ):
            self.app.start_scan()
            question.assert_called_once()
            error.assert_not_called()
            scan.assert_not_called()
        self.assertIs(self.app.result, before)
        self.assertFalse(self.app.running)

    def test_failed_authentication_keeps_original_window_and_settings(self):
        self.app.targets.insert("1.0", "192.0.2.0/24")
        self.app.os_detection.set(True)
        self.app.version_intensity.set("8")
        before = self.app.result
        pending = Mock()
        pending.poll.side_effect = ["pending", "failed"]
        pending.error = "Authentification annulée."
        with (
            patch("hardscanner.gui.is_privileged", return_value=False),
            patch("hardscanner.gui.messagebox.askyesno", return_value=True),
            patch("hardscanner.gui.start_restart", return_value=pending) as restart,
            patch("hardscanner.gui.messagebox.showwarning") as warning,
            patch.object(self.root, "destroy") as destroy,
        ):
            self.app.restart_as_admin()
            settings, result = restart.call_args.args
            self.assertEqual(settings["targets"], "192.0.2.0/24")
            self.assertEqual(settings["version_intensity"], 8)
            self.assertTrue(settings["os_detection"])
            self.assertIs(result, before)
            self.assertTrue(self.app._busy())
            self.assertEqual(str(self.app.start_button["state"]), "disabled")
            self.app._poll_restart()
            destroy.assert_not_called()
            pending.cleanup.assert_not_called()
            self.app._poll_restart()
            pending.cleanup.assert_called_once()
            warning.assert_called_once()
            destroy.assert_not_called()
        self.assertIs(self.app.result, before)
        self.assertIsNone(self.app.pending_restart)
        self.assertFalse(self.app._busy())
        self.assertEqual(str(self.app.start_button["state"]), "normal")
        self.assertEqual(self.app.targets.get("1.0", "end").strip(), "192.0.2.0/24")

    def test_restart_closes_original_window_only_after_child_is_ready(self):
        pending = Mock()
        pending.poll.side_effect = ["pending", "ready"]
        pending.error = ""
        self.app.pending_restart = pending
        with patch.object(self.root, "destroy") as destroy:
            self.app._poll_restart()
            destroy.assert_not_called()
            self.app._poll_restart()
            destroy.assert_called_once()
            self.app._poll_restart()
            destroy.assert_called_once()
        pending.cleanup.assert_called_once()
        self.assertIsNone(self.app.pending_restart)

    def test_sudo_preference_button_selects_terminal_authentication(self):
        from tkinter import ttk

        pending = Mock()
        with (
            patch("hardscanner.gui.is_privileged", return_value=False),
            patch("hardscanner.gui.messagebox.askyesno", return_value=True),
            patch("hardscanner.gui.start_restart", return_value=pending) as restart,
        ):
            self.app.preferences()
            buttons = []
            children = list(self.root.winfo_children())
            while children:
                widget = children.pop()
                children.extend(widget.winfo_children())
                if isinstance(widget, ttk.Button) and widget.cget("text") == "Redémarrer via sudo…":
                    buttons.append(widget)
            self.assertEqual(len(buttons), 1)
            buttons[0].invoke()
            restart.assert_called_once()
            self.assertEqual(restart.call_args.kwargs, {"prefer_sudo": True})
            self.assertIs(self.app.pending_restart, pending)

    def test_restart_poll_and_cleanup_errors_release_the_original_interface(self):
        pending = Mock()
        pending.poll.side_effect = OSError("handoff unreadable")
        pending.cleanup.side_effect = OSError("cleanup unavailable")
        pending.error = ""
        self.app.pending_restart = pending
        self.app.start_button.configure(state="disabled")
        before = self.app.result
        with (
            patch("hardscanner.gui.messagebox.showwarning") as warning,
            patch.object(self.root, "destroy") as destroy,
        ):
            self.app._poll_restart()
            warning.assert_called_once()
            self.assertIn("handoff unreadable", warning.call_args.args[1])
            destroy.assert_not_called()
        pending.cleanup.assert_called_once()
        self.assertIsNone(self.app.pending_restart)
        self.assertFalse(self.app._busy())
        self.assertIs(self.app.result, before)
        self.assertEqual(str(self.app.start_button["state"]), "normal")

    def test_resumed_admin_session_restores_form_and_result_without_scanning(self):
        from hardscanner.gui import Application

        before = self.app.result
        settings = {
            "targets": "192.0.2.0/24",
            "profile": "thorough",
            "ports": "22,445,3389",
            "os_detection": True,
            "udp": True,
            "traceroute": True,
            "audit": True,
            "skip_discovery": True,
            "timeout": 1200,
            "host_timeout": 45,
            "version_intensity": 9,
            "nmap_path": "nmap",
        }
        self._clear_root(self.root)
        with (
            patch.object(Application, "_load_networks"),
            patch("hardscanner.gui.is_privileged", return_value=True),
            patch("hardscanner.gui.run_scan") as scan,
            patch("hardscanner.gui.start_restart") as restart,
        ):
            self.app = Application(
                self.root, state_dir=Path(self.temp.name), resume_settings=settings, resume_result=before
            )
            self.assertEqual(self.app._form_settings(), settings)
            self.assertIs(self.app.result, before)
            self.assertEqual(len(self.app.hosts_tree.get_children()), len(before.hosts))
            self.assertIn("Administrateur", self.root.title())
            scan.assert_not_called()
            restart.assert_not_called()
        self.assertFalse(self.app.running)

    def test_discovery_and_hardware_identity_are_explained_separately(self):
        from hardscanner.gui import host_text
        from hardscanner.models import Host, ScanResult

        unknown = Host("192.0.2.2")
        raspberry = Host(
            "192.0.2.3",
            os="Linux 6.x",
            os_accuracy=98,
            os_source="Empreinte TCP/IP Nmap",
            vendor="Raspberry Pi Trading Ltd",
            hardware="Raspberry Pi (fabricant MAC)",
            hardware_source="Fabricant de l'adresse MAC",
        )
        self.app.set_result(ScanResult(profile="discovery", hosts=[unknown, raspberry]))
        self.assertEqual(self.app.hosts_tree.set("0", "os"), "Non recherché")
        self.assertIn("Raspberry Pi", self.app.hosts_tree.set("1", "hardware"))
        self.assertIn("Linux", self.app.hosts_tree.set("1", "os"))
        details = host_text(raspberry)
        self.assertIn("Source OS :", details)
        self.assertIn("Source matériel :", details)
        self.assertIn("empreinte Nmap 98 %", details)
        self.assertNotIn("Raspberry Pi OS", details)

    def test_shared_mac_does_not_merge_hosts_or_identify_both_as_raspberry_pi(self):
        from hardscanner.gui import host_text
        from hardscanner.models import Host, ScanResult

        hosts = [
            Host(
                "192.0.2.7",
                mac="DC:A6:32:00:00:01",
                vendor="Raspberry Pi Trading Ltd",
                os="Linux 6.x",
                os_accuracy=98,
            ),
            Host(
                "192.0.2.20",
                mac="dc:a6:32:00:00:01",
                vendor="Raspberry Pi Trading Ltd",
                status="observed",
            ),
        ]
        self.app.set_result(ScanResult(hosts=hosts))
        self.assertEqual(len(self.app.hosts_tree.get_children()), 2)
        self.assertEqual(self.app.metrics[0].get(), "1")
        self.assertEqual(self.app.hosts_tree.heading("mac", "text"), "MAC observée")
        self.assertEqual(self.app.hosts_tree.heading("vendor", "text"), "Constructeur MAC")
        self.assertEqual(hosts[0].mac_shared_with, ["192.0.2.20"])
        self.assertEqual(hosts[1].mac_shared_with, ["192.0.2.7"])
        for index, host in enumerate(hosts):
            self.assertEqual(host.hardware, "")
            self.assertEqual(host.mac_shared_count, 1)
            self.assertEqual(self.app.hosts_tree.set(str(index), "mac"), host.mac)
            self.assertIn("MAC partagée", self.app.hosts_tree.set(str(index), "vendor"))
            self.assertIn("Raspberry Pi Trading Ltd", self.app.hosts_tree.set(str(index), "vendor"))
        self.assertEqual(self.app.hosts_tree.set("1", "status"), "Cache voisin")
        self.assertIn("empreinte", self.app.hosts_tree.set("0", "os"))
        details = host_text(hosts[0])
        self.assertIn("Constructeur MAC", details)
        self.assertIn("192.0.2.20", details)
        self.assertIn("MAC partagée", details)
        self.assertEqual(hosts[0].mac, "DC:A6:32:00:00:01")
        self.app.query.set("192.0.2.20")
        self.assertEqual(len(self.app.hosts_tree.get_children()), 2)

    def test_live_progress_keeps_stage_original_deadline_and_provisional_status(self):
        from hardscanner.models import Host, ScanResult

        ready = threading.Event()
        host = Host("127.0.0.1", reason="syn-ack")

        def fake_scan(options, callback, cancel_event, *, on_hosts):
            callback("stage", "UDP · étape 2/2")
            on_hosts([host])
            ready.set()
            cancel_event.wait(5)
            return ScanResult(
                targets=["127.0.0.1"], hosts=[host], cancelled=True, partial=True, finished_at="2026-12-03T17:00:00Z"
            )

        self.app.targets.insert("1.0", "127.0.0.1")
        self.app.timeout.set("900")
        with (
            patch("hardscanner.gui.run_scan", side_effect=fake_scan),
            patch("hardscanner.gui.resolve_nmap", return_value="nmap"),
        ):
            self.app.start_scan()
            self.assertTrue(ready.wait(1))
            self.app.timeout.set("9999")  # Editing the next scan must not change this scan's deadline.
            deadline = time.monotonic() + 2
            while "UDP" not in self.app.state.get() and time.monotonic() < deadline:
                self.root.update()
                time.sleep(0.01)
            self.app.events.put(("phase", "1 équipement confirmé · analyse en cours"))
            self.app._poll()
            self.assertIn("UDP", self.app.state.get())
            self.assertIn("2/2", self.app.state.get())
            self.assertIn("15:00", self.app.state.get())
            self.assertIn("provisoire", self.app.state.get())
            self.assertNotIn("Analyse terminée", self.app.state.get())
            self.assertEqual(self.app.metrics[0].get(), "1")
            self.app.stop_scan()
            deadline = time.monotonic() + 3
            while self.app._busy() and time.monotonic() < deadline:
                self.root.update()
                time.sleep(0.01)
        self.assertFalse(self.app._busy())
        self.assertTrue(self.app.result.cancelled)

    def test_conflicting_windows_service_does_not_hide_linux_fingerprint_or_printer_identity(self):
        from hardscanner.gui import host_text
        from hardscanner.models import Host, ScanResult, Service

        host = Host(
            "192.0.2.20",
            hostname="HPTEST",
            os="Linux 3.2 - 4.14",
            os_accuracy=100,
            services=[
                Service(631, name="ipp"),
                Service(
                    137,
                    protocol="udp",
                    name="netbios-ns",
                    product="Microsoft Windows netbios-ns",
                    os_type="Windows",
                    cpes=["cpe:/o:microsoft:windows"],
                ),
                Service(
                    161,
                    protocol="udp",
                    name="snmp",
                    scripts={"snmp-sysdescr": "HP ETHERNET MULTI-ENVIRONMENT,MODEL:OfficeJet Test,S/N:TEST"},
                ),
            ],
        )
        self.app.set_result(ScanResult(hosts=[host]))
        displayed_os = self.app.hosts_tree.set("0", "os")
        self.assertIn("OS à confirmer", displayed_os)
        self.assertIn("Linux", displayed_os)
        self.assertIn("Windows", displayed_os)
        self.assertIn("indices divergents", displayed_os)
        self.assertEqual(self.app.hosts_tree.set("0", "hardware"), "Équipement d’impression HP")
        self.assertEqual((host.os, host.os_accuracy), ("Linux 3.2 - 4.14", 100))
        details = host_text(host)
        self.assertIn("Linux 3.2 - 4.14", details)
        self.assertIn("empreinte Nmap 100 %", details)
        self.assertIn("Microsoft Windows netbios-ns", details)
        self.assertIn("Équipement d’impression HP", details)

    def test_live_result_and_cancellation_are_saved(self):
        from hardscanner.models import Host, ScanResult, Service
        from hardscanner.storage import list_scans

        host = Host("127.0.0.1", reason="syn-ack", services=[Service(8080, name="http")])
        ready = threading.Event()

        def fake_scan(options, callback, cancel_event, *, on_hosts):
            on_hosts([host])
            ready.set()
            cancel_event.wait(5)
            return ScanResult(
                targets=["127.0.0.1"],
                hosts=[host],
                cancelled=cancel_event.is_set(),
                partial=True,
                finished_at="2026-12-03T17:00:00+00:00",
            )

        self.app.targets.insert("1.0", "127.0.0.1")
        with (
            patch("hardscanner.gui.run_scan", side_effect=fake_scan),
            patch("hardscanner.gui.resolve_nmap", return_value="nmap"),
        ):
            self.app.start_scan()
            self.assertTrue(ready.wait(1))
            deadline = time.monotonic() + 2
            while self.app.metrics[0].get() != "1" and time.monotonic() < deadline:
                self.root.update()
                time.sleep(0.01)
            self.assertEqual(self.app.metrics[0].get(), "1")
            self.assertTrue(self.app.running)
            self.app.stop_scan()
            deadline = time.monotonic() + 3
            while self.app._busy() and time.monotonic() < deadline:
                self.root.update()
                time.sleep(0.01)
            self.assertFalse(self.app._busy())
        self.assertTrue(self.app.result.cancelled)
        self.assertEqual(len(self.app.result.hosts), 1)
        records = list_scans(Path(self.temp.name))
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["partial"])


if __name__ == "__main__":
    unittest.main()
