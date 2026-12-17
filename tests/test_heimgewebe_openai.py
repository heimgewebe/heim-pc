import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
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
        self.home = home
        self.client = home / ".local/lib/heimgewebe/openai_transport.py"
        self.client.parent.mkdir(parents=True)
        self.client.write_text("def subscription(prompt): return 'abo:' + prompt\n"
                               "def answer(prompt): return 'api:' + prompt\n")
        self.client.chmod(0o600)
        self.config = home / ".config/heimgewebe/operator-entry.v1.json"
        self.config.parent.mkdir(parents=True)
        self.config.write_bytes((ROOT / "manifest/operator-entry.v1.json").read_bytes())
        self.installed_hash = module["CLIENT_HASH"]
        self.main.__globals__["CLIENT_HASH"] = hashlib.sha256(self.client.read_bytes()).hexdigest()
        home_patch = patch.object(Path, "home", return_value=home)
        home_patch.start()
        self.addCleanup(home_patch.stop)
        self.proof = dict(observed_at_unix=100000, client_sha256=self.main.__globals__["CLIENT_HASH"],
                     source=["bsid2_" + c * 64 for c in "ab"], worker_id="c" * 20,
                     organization="Personal", plan="Free trial", subscription_linked=True,
                     payment_plan=False, origin="https://platform.openai.com")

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
        file = self.home / ".local/state/heimgewebe/personal-billing.json"
        file.parent.mkdir(parents=True)
        cases = [
            ({}, "api"), ({"payment_plan": True}, "abo"), ({"payment_plan": 0}, "abo"),
            ({"organization": "other"}, "abo"), ({"subscription_linked": False}, "abo"),
            ({"observed_at_unix": 100001}, "abo"), ({"observed_at_unix": 13600}, "abo"),
            ({"worker_id": ""}, "abo"), ({"source": None}, "abo"),
            ({"source": ["bsid2_" + "a" * 64] * 2}, "abo"), ({"source": [0, 1]}, "abo"),
            ({"client_sha256": "wrong"}, "abo"), ({"plan": "Paid"}, "abo"),
        ]
        for change, expected in cases:
            with self.subTest(change=change), patch("time.time", return_value=100000):
                file.write_text(json.dumps({**self.proof, **change}))
                file.chmod(0o600)
                with patch("sys.stdin", io.StringIO("ok")), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(self.main(["advise"]), 0)
                    self.assertEqual(out.getvalue(), expected + ":ok\n")
        file.write_text(json.dumps(self.proof))
        with patch("time.time", return_value=100000):
            for value, mode in (("bad", 0o600), (json.dumps(self.proof), 0o644)):
                file.write_text(value)
                file.chmod(mode)
                self.assertFalse(self.main.__globals__["recent_free_plan"](self.home))

    def test_waiting_for_stdin_cannot_extend_free_plan(self):
        class Delayed(io.StringIO):
            def read(self, size):
                clock.return_value += 86400
                return super().read(size)

        file = self.home / ".local/state/heimgewebe/personal-billing.json"
        file.parent.mkdir(parents=True)
        file.write_text(json.dumps(self.proof))
        file.chmod(0o600)
        with patch("time.time", return_value=100000) as clock, patch("sys.stdin", Delayed("ok")):
            self.assertTrue(self.main.__globals__["recent_free_plan"](self.home))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(self.main(["advise"]), 0)
                self.assertEqual(out.getvalue(), "abo:ok\n")

    def test_no_executable_transport_or_symlink(self):
        self.client.chmod(0o700)
        with self.assertRaises(ValueError):
            self.main(["doctor"])
        self.client.chmod(0o600)
        old = self.client.rename(self.client.with_suffix(".old"))
        self.client.symlink_to(old)
        with self.assertRaises(ValueError):
            self.main(["doctor"])

    def test_missing_hard_stop(self):
        for key in ("requireHardBudget", "billingStateMustBeVerifiedBeforeInference"):
            original = json.loads((ROOT / "manifest/operator-entry.v1.json").read_text())
            original["costPolicy"][key] = False
            self.config.write_text(json.dumps(original))
            with self.assertRaises(ValueError):
                self.main(["doctor"])

    def test_direct_command_and_explicit_entry_use_same_policy(self):
        entry = self.home / "heimgewebe-openai"
        script = self.home / "entry.py"
        source = (ROOT / "scripts/heimgewebe_openai.py").read_text()
        script.write_text(source.replace(self.installed_hash, self.proof["client_sha256"]))
        script.chmod(0o700)
        entry.symlink_to(script)
        for args in ([], ["advise"], ["auto_top_up"], ["purchase"]):
            result = subprocess.run([entry, *args], env={"HOME": str(self.home),
                                    "PATH": os.environ["PATH"]},
                                    input="ok", text=True, capture_output=True, timeout=5)
            if args in ([], ["advise"]):
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "abo:ok\n")
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
