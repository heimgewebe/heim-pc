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

    def test_direct_without_worker_or_probe(self):
        with patch("subprocess.run") as run:
            self.assertEqual(self.advice(), "api:ok\n")
            with patch.dict(os.environ, HEIMGEWEBE_BILLING_WORKER="a" * 20):
                self.assertEqual(self.advice(), "api:ok\n")
            run.assert_not_called()

    def test_old_or_unrecognized_contract_stays_on_subscription(self):
        data = json.loads(self.config.read_text())
        policy = data["costPolicy"]
        exception = policy.pop("billingVerificationExceptions")
        self.config.write_text(json.dumps(data))
        self.assertEqual(self.advice(), "abo:ok\n")
        for value in ({}, {"all": True}, {**exception, "metered": True}, None):
            policy["billingVerificationExceptions"] = value
            self.config.write_text(json.dumps(data))
            with self.subTest(value=value):
                self.assertEqual(self.advice(), "abo:ok\n")

    def test_reject_sensitive_input_before_transport_selection(self):
        assist = runpy.run_path(str(ROOT / "scripts/heimgewebe_assist.py"))
        direct = self.main.__globals__["SECRET"]
        self.assertEqual((direct.pattern, direct.flags),
                         (assist["SECRET"].pattern, assist["SECRET"].flags))
        with patch.dict(self.main.__globals__, check=unittest.mock.Mock()) as env:
            for value in ("password=demo", '{"token":"demo"}', "authorization: Bearer demo",
                          "https://user:demo@example.org", "x\x00y", "界" * 11000):
                with self.subTest(value=value), self.assertRaises(SystemExit):
                    self.advice(value)
            env["check"].assert_not_called()
        self.assertEqual(self.advice("How do I reset my password?"),
                         "api:How do I reset my password?\n")

    def test_no_payment_or_command_arguments(self):
        for args in (["purchase"], ["auto_top_up"], ["advise", "--url"]):
            with self.assertRaises(SystemExit):
                self.main(args)

    def test_no_replaced_client(self):
        self.client.write_text("raise AssertionError()")
        with self.assertRaises(ValueError):
            self.main(["doctor"])

    def test_no_relaxed_policy(self):
        original = self.config.read_text()
        for forbidden in ("auto_top_up", "prepaid_credit_purchase", "pay_as_you_go",
                          "metered_api_key_usage", "subscription_purchase_or_upgrade"):
            data = json.loads(original)
            data["costPolicy"]["forbidden"].remove(forbidden)
            self.config.write_text(json.dumps(data))
            with self.subTest(forbidden=forbidden), self.assertRaises(ValueError):
                self.advice()

    def advice(self, prompt="ok"):
        with patch("sys.stdin", io.StringIO(prompt)), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.main(["advise"]), 0)
            return out.getvalue()

    def test_historical_receipt_is_never_opened(self):
        file = self.home / ".local/state/heimgewebe/personal-billing.json"
        file.parent.mkdir(parents=True)
        file.write_text("obsolete")
        opened = os.open

        def guard(path, *args, **kwargs):
            self.assertNotEqual(Path(path), file)
            return opened(path, *args, **kwargs)

        with patch("os.open", side_effect=guard):
            self.assertEqual(self.advice(), "api:ok\n")
        self.assertEqual(file.read_text(), "obsolete")

    def test_doctor_is_local(self):
        with patch("subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.main(["doctor"]), 0)
            report = json.loads(out.getvalue())
            self.assertIs(report["billing_probe"], False)
            self.assertEqual(report["route"], "responses_then_subscription")
            run.assert_not_called()

    def test_check_after_input_and_no_empty_request(self):
        config = self.config

        class Delayed(io.StringIO):
            def read(self, size):
                data = json.loads(config.read_text())
                data["costPolicy"]["defaultBudgetUsd"] = 1
                config.write_text(json.dumps(data))
                return super().read(size)

        with self.assertRaises(SystemExit):
            self.advice(" ")
        with patch("sys.stdin", Delayed("ok")), self.assertRaises(ValueError):
            self.main(["advise"])

    def test_no_automatic_budget_escalation(self):
        for key, value in (("priorBudgetAuthorizationsCarryForward", True),
                           ("humanAuthorizationRequiredForAnyNonzeroIncrementalCost", False)):
            data = json.loads((ROOT / "manifest/operator-entry.v1.json").read_text())
            data["costPolicy"][key] = value
            self.config.write_text(json.dumps(data))
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.advice()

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
        script.write_text(source.replace(self.installed_hash, self.main.__globals__["CLIENT_HASH"]))
        script.chmod(0o700)
        entry.symlink_to(script)
        for args in ([], ["advise"], ["auto_top_up"], ["purchase"]):
            result = subprocess.run([entry, *args], env={"HOME": str(self.home),
                                    "PATH": os.environ["PATH"]},
                                    input="ok", text=True, capture_output=True, timeout=5)
            if args in ([], ["advise"]):
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "api:ok\n")
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
