import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class AdviceTests(unittest.TestCase):
    def setUp(self):
        module = runpy.run_path(str(ROOT / "scripts/heimgewebe_openai.py"))
        self.main = module["main"]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name).resolve()
        self.client = home / ".local/bin/heimgewebe-openai"
        self.client.parent.mkdir(parents=True)
        self.client.write_text("def subscription(prompt): return 'abo:' + prompt\n"
                               "def answer(prompt): return 'api:' + prompt\n")
        self.client.chmod(0o700)
        self.config = home / ".config/heimgewebe/operator-entry.v1.json"
        self.config.parent.mkdir(parents=True)
        self.config.write_bytes((ROOT / "manifest/operator-entry.v1.json").read_bytes())
        self.main.__globals__["CLIENT_HASH"] = hashlib.sha256(self.client.read_bytes()).hexdigest()
        home_patch = patch.object(Path, "home", return_value=home)
        home_patch.start()
        self.addCleanup(home_patch.stop)

    def test_subscription_on_unknown_billing(self):
        with patch("sys.stdin", io.StringIO("Hallo")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.main(["advise"]), 0)
            self.assertEqual(out.getvalue(), "abo:Hallo\n")

    def test_no_payment_or_command_arguments(self):
        for args in (["purchase"], ["auto_top_up"], ["advise", "--url"]):
            with self.assertRaises(SystemExit):
                self.main(args)

    def test_no_replaced_client(self):
        self.client.write_text("raise AssertionError()")
        with self.assertRaises(ValueError):
            self.main(["doctor"])

    def test_no_relaxed_policy(self):
        data = json.loads(self.config.read_text())
        data["costPolicy"]["forbidden"].remove("auto_top_up")
        self.config.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            self.main(["doctor"])

    def test_billing_routes(self):
        file = self.client.parents[2] / ".local/state/heimgewebe/personal-billing.json"
        file.parent.mkdir(parents=True)
        proof = dict(observed_at_unix=100000, client_sha256=self.main.__globals__["CLIENT_HASH"],
                     organization="Personal", plan="Free trial", subscription_linked=True,
                     payment_plan=False, origin="https://platform.openai.com")
        cases = [
            ({}, "api"), ({"payment_plan": True}, "abo"), ({"payment_plan": 0}, "abo"),
            ({"organization": "other"}, "abo"), ({"subscription_linked": False}, "abo"),
            ({"observed_at_unix": 100001}, "abo"), ({"observed_at_unix": 13600}, "abo"),
            ({"client_sha256": "wrong"}, "abo"), ({"plan": "Paid"}, "abo"),
        ]
        for change, expected in cases:
            with self.subTest(change=change), patch("time.time", return_value=100000):
                file.write_text(json.dumps({**proof, **change}))
                file.chmod(0o600)
                with patch("sys.stdin", io.StringIO("ok")), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(self.main(["advise"]), 0)
                    self.assertEqual(out.getvalue(), expected + ":ok\n")
        file.write_text(json.dumps(proof))
        with patch("time.time", return_value=100000):
            for value, mode in (("bad", 0o600), (json.dumps(proof), 0o644)):
                file.write_text(value)
                file.chmod(mode)
                self.assertFalse(self.main.__globals__["recent_free_plan"](self.client.parents[2]))
