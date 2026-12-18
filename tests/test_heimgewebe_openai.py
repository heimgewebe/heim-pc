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
        worker = patch.dict(os.environ, HEIMGEWEBE_BILLING_WORKER="")
        worker.start()
        self.addCleanup(worker.stop)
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

    def advice(self, prompt="ok"):
        with patch("sys.stdin", io.StringIO(prompt)), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.main(["advise"]), 0)
            return out.getvalue()

    def test_even_current_file_never_authorizes_or_changes(self):
        file = self.home / ".local/state/heimgewebe/personal-billing.json"
        file.parent.mkdir(parents=True)
        file.write_text(json.dumps(self.proof))
        file.chmod(0o600)
        stamp = file.stat().st_mtime_ns
        with patch("time.time", return_value=100000), patch("subprocess.run") as run:
            self.assertEqual(self.advice(), "abo:ok\n")
            run.assert_not_called()
        self.assertEqual(file.read_text(), json.dumps(self.proof))
        self.assertEqual(file.stat().st_mtime_ns, stamp)

    def test_only_after_valid_demand_and_never_reuse(self):
        events = []

        class Delayed(io.StringIO):
            def read(self, size):
                events.append("input")
                return super().read(size)

        def probe():
            events.append("check")
            return events.count("check") == 1

        with patch.dict(self.main.__globals__, on_demand=probe):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.main(["doctor"])
                self.assertEqual(json.loads(out.getvalue())["billing_verification"], "on_demand")
            with self.assertRaises(SystemExit):
                self.advice(" ")
            self.assertFalse(events)
            with patch("sys.stdin", Delayed("ok")), contextlib.redirect_stdout(io.StringIO()) as out:
                self.main(["advise"])
                self.assertEqual(out.getvalue(), "api:ok\n")
            self.assertEqual(self.advice(), "abo:ok\n")
            self.assertEqual(events, ["input", "check", "check"])

    def test_policy_rechecked_after_verification(self):
        def changed():
            self.client.write_text("raise AssertionError()")
            return True

        with patch.dict(self.main.__globals__, on_demand=changed), self.assertRaises(ValueError):
            self.advice()

    def test_bounded_probe_isolated_and_fails_closed(self):
        worker = self.proof["worker_id"]
        package = "/nix/store/" + "a" * 32 + "-grabowski-operator-12345678"
        unit = ("{ path=" + package + "/bin/grabowski-operator ; argv[]=operator ; }").encode()

        def output(data):
            return subprocess.CompletedProcess([], 0, stdout=data)

        with patch.dict(os.environ, HEIMGEWEBE_BILLING_WORKER=worker, OPENAI_API_KEY="excluded"):
            for value, expected in [(output(b"verified\n"), "api"), (output(b"yes"), "abo"),
                                    (subprocess.TimeoutExpired("probe", 90), "abo"),
                                    (subprocess.CalledProcessError(1, "probe"), "abo")]:
                with patch("subprocess.run", side_effect=[output(unit), value]) as run:
                    self.assertEqual(self.advice("confidential"), expected + ":confidential\n")
                    args, kwargs = run.call_args
                    self.assertEqual(args[0][:4], [package + "/bin/python3", "-I", "-B", "-c"])
                    self.assertEqual(args[0][-1], worker)
                    self.assertNotIn("confidential", repr(run.call_args))
                    self.assertNotIn("OPENAI_API_KEY", kwargs["env"])
                    self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
                    self.assertTrue(kwargs["check"])
            with patch("subprocess.run", return_value=output(b"{ path=/tmp/untrusted ; }")) as run:
                self.assertEqual(self.advice(), "abo:ok\n")
                run.assert_called_once()

    def test_browser_contract(self):
        module = self.main.__globals__
        worker = self.proof["worker_id"]
        overview = ["Personal", "Billing", "Free trial", "API credit balance", "72,00 $",
                    "Add payment details", module["NO_PAYMENT"], "ChatGPT subscription linked",
                    module["LINKED"]]
        methods = ["Personal", "Billing", "Payment methods", "You have not started a billing plan yet"]
        link = dict(role="link", name=module["PAYMENTS"], element_id="methods")

        def verify(final=overview, payment=methods, change=None, links=None, loading=False):
            calls = []
            deferred = set()

            def semantic(**kwargs):
                index = len(calls)
                pending = (index == 3 and (loading or methods[-1] not in payment)
                           or index == 6 and "API credit balance" not in final)
                waiting = pending and index not in deferred
                if waiting:
                    deferred.add(index)
                else:
                    calls.append(kwargs)
                self.assertEqual(kwargs["worker_id"], worker)
                page = dict(worker_id=worker, observed_at_unix=100000, ready_state="complete",
                            snapshot_id="bsid2_" + str(index) * 64, elements=[])
                if index in (0, 3, 6):
                    self.assertEqual(kwargs["observation_filter"],
                                     {"role": "text", "expected_origin": self.proof["origin"]})
                    labels = {0: overview, 3: payment, 6: final}[index]
                    if waiting:
                        labels = ["Loading"]
                    page.update(elements=[dict(role="text", name=s) for s in labels],
                                text_coverage=dict(inspected=len(labels), truncated=False, unverified=0))
                if index == 1:
                    page["elements"] = [link] if links is None else links
                if index == 2:
                    self.assertEqual(kwargs["action_kind"], "activate")
                    self.assertEqual(kwargs["element_id"], "methods")
                if index == 5:
                    self.assertEqual(kwargs["action_kind"], "navigate")
                    self.assertEqual(kwargs["navigation_target"], self.proof["origin"] +
                                     "/settings/organization/billing/overview")
                if index == 6 and change:
                    page.update(change)
                return dict(ok=True, worker_id=worker, observation=page)

            with patch("time.time", return_value=100000), patch("time.sleep"):
                return module["verify_session"](semantic, worker)

        self.assertTrue(verify())
        self.assertTrue(verify(loading=True))
        for label in overview:
            with self.subTest(label=label):
                try:
                    self.assertFalse(verify(final=[s for s in overview if s != label]))
                except ValueError:
                    self.assertIn(label, ("Personal", "Billing"))
        for amount in ("0,00 $", "$0.00", "-1,00 $", "unknown"):
            self.assertFalse(verify(final=[amount if s == "72,00 $" else s for s in overview]))
        self.assertFalse(verify(payment=methods[:-1]))
        self.assertFalse(verify(final=overview + ["Auto recharge"]))
        self.assertFalse(verify(final=overview + ["API credit balance"]))
        self.assertFalse(verify(change={"snapshot_id": "bsid2_" + "3" * 64}))
        for change in (dict(worker_id="d" * 20), dict(observed_at_unix=99999),
                       dict(observed_at_unix=100001), dict(ready_state="loading"),
                       dict(text_coverage=dict(truncated=True, inspected=4, unverified=0))):
            with self.assertRaises(ValueError):
                verify(change=change)
        with self.assertRaises(ValueError):
            verify(change={"text_coverage": dict(inspected=0, truncated=False, unverified=0)})
        with self.assertRaises(ValueError):
            verify(links=[link, link])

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
