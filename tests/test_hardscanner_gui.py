"""Run under a graphical session or xvfb-run; never scan the network."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


@unittest.skipUnless(os.environ.get("DISPLAY") or os.name == "nt", "Graphical display required")
class GuiTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk

            from hardscanner.gui import Application
        except ImportError as exc:
            self.skipTest(f"Tk unavailable: {exc}")
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk display unavailable: {exc}")
        self.addCleanup(self.root.destroy)
        self.app = Application(self.root, demo=True)
        self.root.update_idletasks()

    def test_demo_renders_table_map_and_filter(self):
        self.assertEqual(len(self.app.hosts_tree.get_children()), 7)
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


if __name__ == "__main__":
    unittest.main()
