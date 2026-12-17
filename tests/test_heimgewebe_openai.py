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
                               "def answer(prompt): raise AssertionError('no verified billing')\n")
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
