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
from unittest.mock import patch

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
