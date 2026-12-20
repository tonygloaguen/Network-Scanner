import os
import time
import unittest
from unittest.mock import patch

from hardscanner import diagnostic as d


def fake(*cmd):
    return {
        "ip": (0, "default via 192.0.2.1 dev eth0" if "-4" in cmd else "eth0 UP 192.0.2.2/24"),
        "ping": (0, "50% packet loss"),
        "nft": (1, "permission denied"),
    }.get(cmd[0], (0, "data"))


class TestDiagnostic(unittest.TestCase):
    def test_partial(self):
        rows = list(d.checks("localhost", fake))
        self.assertEqual(len(rows), 10)
        self.assertEqual(rows[2][1], "À vérifier")
        self.assertIn("192.0.2.1", rows[2][2])
        self.assertEqual(dict((r[0], r[1]) for r in rows)["Pare-feu"], "Indisponible")
        self.assertIn("permission denied", d.report(rows))

    def test_absent_target(self):
        calls = []

        def execute(*args):
            calls.append(args)
            if args[-1] == "default":
                return 0, "default via 192.168.20.1 dev eth0"
            if "get" in args:
                return 0, "192.168.20.7 dev eth0"
            if "neigh" in args:
                return 0, "192.168.20.7 dev eth0 FAILED"
            if args[0] == "ping":
                return (0, "0% packet loss") if args[-1] == "192.168.20.1" else (1, "100% packet loss")
            return fake(*args)

        results = {r[0]: r[1] for r in d.checks("192.168.20.7", execute)}
        self.assertEqual([a[-1] for a in calls if a[0] == "ping"], ["192.168.20.1", "192.168.20.7"])
        self.assertFalse(any(a[0] == "getent" for a in calls))
        self.assertEqual(results["Ping passerelle"], "OK")
        self.assertEqual(results["Ping cible"], "Sans réponse")
        self.assertEqual(results["ARP cible"], "À vérifier")

    def test_name(self):
        def execute(*args):
            return (0, "192.0.2.9 STREAM demo") if args[0] == "getent" else fake(*args)

        rows = {r[0]: r for r in d.checks("demo.local", execute)}
        self.assertTrue(rows["Ping cible"][2].endswith("192.0.2.9"))
        self.assertNotIn("ARP cible", rows)
        for value in ("192.168.20.999", "--help", "a;id"):
            self.assertFalse(d.valid_target(value))

    def test_missing(self):
        rows = list(d.checks(runner=lambda *args: (-1, "missing")))
        self.assertEqual(rows[2][1], "Ignoré")
        self.assertIsNone(d.gateway("default via bad"))
        self.assertEqual(d.run("/missing-hardscanner-executable")[0], -1)

    @patch.object(d, "ollama")
    def test_private(self, api):
        api.side_effect = [{"models": [{"name": "qwen2.5:latest"}]}, {"response": "ok"}]
        self.assertEqual(d.interpret(list(d.checks("private.local", fake)), ""), "ok")
        prompt = api.call_args.args[1]["prompt"]
        self.assertNotIn("192.0.2", prompt)
        self.assertNotIn("private.local", prompt)

    @patch.object(d, "ollama")
    def test_cloud(self, api):
        api.return_value = {"models": [{"name": "qwen:cloud"}]}
        with self.assertRaises(ValueError):
            d.interpret([], "qwen:cloud")
        api.assert_called_once()

    @unittest.skipUnless(os.environ.get("DISPLAY"), "X11 requis")
    def test_gui(self):
        root = d.tk.Tk()
        self.addCleanup(root.destroy)
        tab = d.Diagnostic(root)
        tab.pack()
        with patch.object(d, "checks", return_value=list(d.checks(runner=fake))):
            tab.start.invoke()
            end = time.monotonic() + 3
            while tab.start.instate(["disabled"]) and time.monotonic() < end:
                root.update()
                time.sleep(0.01)
            self.assertEqual(len(tab.rows), 8)
            self.assertFalse(tab.save.instate(["disabled"]))
