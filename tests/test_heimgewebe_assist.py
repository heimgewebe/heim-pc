"""No provider calls or external execution in unit tests."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("assist", ROOT / "scripts/heimgewebe_assist.py")
assist = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assist)
CASES = '[{"args":[4,5],"expected":20}]'


class AssistTest(unittest.TestCase):
    def invoke(self, argv, stdin=""):
        out = io.StringIO()
        with patch("sys.stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out):
            self.assertEqual(0, assist.main(argv))
        return json.loads(out.getvalue())

    def test_inventory_and_dry_run(self):
        with patch.object(assist.subprocess, "run") as client:
            self.assertEqual(16, len(self.invoke(["modes"])))
            for name in assist.MODES:
                self.assertFalse(self.invoke([name, "test", "--dry-run"])["sent"])
            client.assert_not_called()

    def test_need_selects_one_step(self):
        for need, step in {"risk":"review","fault":"debug","edge":"test","tradeoff":"design","alternative":"code","synthesis":"summary","structured":"extract"}.items():
            with self.subTest(need=need), patch.object(assist, "ask", return_value='{"ok": true}') as ask:
                report = self.invoke(["auto", "example", "--need", need, "--public", "--json"])
                self.assertEqual(report["steps"], [step])
                ask.assert_called_once_with(step, "example", "")

    def test_local_or_unapproved_never_calls_client(self):
        with patch.object(assist.subprocess, "run") as client:
            for need in ("routine", "status", "covered", "deterministic", "unclear", "unknown"):
                report = self.invoke(["auto", "--need", need, "--public", "--json"])
                self.assertEqual(report["decision"], "local")
                self.assertFalse(report["sent"])
            report = self.invoke(["auto", "--need", "fault", "--json"], "private")
            self.assertFalse(report["sent"])
            client.assert_not_called()

    def test_no_chain_or_sensitive_context_for_automatic_requests(self):
        with patch.object(assist.subprocess, "run") as client, contextlib.redirect_stderr(io.StringIO()):
            for args in (["review"], ["auto", "--then", "test"]):
                with self.assertRaises(SystemExit):
                    self.invoke(args + ["--need", "risk", "--public"], "data")
            with self.assertRaises(ValueError):
                self.invoke(["auto", "--need", "risk", "--public"], "token=example")
            client.assert_not_called()

    def test_public_and_bounds(self):
        with patch.object(assist.subprocess, "run") as client, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.invoke(["code", "test"])
            for value in ("token=demo", '{"password":"demo"}', "x"*16001, "ä"*16000+"ä", "a\\b"+chr(0)):
                with self.assertRaises(ValueError):
                    self.invoke(["ask", "--public"], value)
            with self.assertRaises(SystemExit):
                self.invoke(["plan", "task", "--then", "code", "--then", "test",
                             "--then", "review", "--public"])
            client.assert_not_called()

    def test_chain_bound_to_client(self):
        with patch.object(assist.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, stdout=x) for x in ("plan result", "code result", "review")
        ]) as client:
            report = self.invoke(["plan", "multiply", "--then", "code", "--then", "review",
                                  "--public", "--json"])
            self.assertEqual(report["result"], "review")
            self.assertFalse(report["applied"])
            self.assertEqual(client.call_count, 3)
            for call in client.call_args_list:
                self.assertEqual(call.args[0], assist.CLIENT + ["advise"])
            self.assertIn("plan result", client.call_args_list[1].kwargs["input"])
            self.assertIn("code result", client.call_args_list[2].kwargs["input"])

    def test_stop_on_provider_failure(self):
        with patch.object(assist.subprocess, "run", side_effect=subprocess.TimeoutExpired("client", 240)) as client:
            with self.assertRaises(subprocess.TimeoutExpired):
                self.invoke(["code", "test", "--public", "--then", "review"])
            self.assertEqual(client.call_count, 1)

    def test_build_repair_and_no_test_leak(self):
        with patch.object(assist, "sandbox_command", return_value=["sandbox"]), \
                patch.object(assist, "run_cases", side_effect=["passed", "mismatch", "passed"]), \
                patch.object(assist, "ask", side_effect=["bad", "def solve(a,b): return a*b"]) as ask:
            report = self.invoke(["build", "multiply", "--public", "--json", "--cases-json", CASES])
            self.assertEqual(["mismatch", "passed"], report["checks"])
            self.assertFalse(report["applied"])
            self.assertNotIn("expected", str(ask.call_args_list))
            self.assertNotIn("20", str(ask.call_args_list))

    def test_sandbox_required_before_provider(self):
        with patch.object(assist, "sandbox_command", return_value=[]), \
                patch.object(assist, "run_cases", return_value="runtime_error"), \
                patch.object(assist, "ask") as ask:
            with self.assertRaises(RuntimeError):
                self.invoke(["build", "task", "--public", "--cases-json", CASES])
            ask.assert_not_called()

    def test_reject_bad_candidates(self):
        with patch.object(assist, "sandbox_command", return_value=[]), \
                patch.object(assist, "run_cases", side_effect=["passed", "mismatch", "mismatch"]), \
                patch.object(assist, "ask", return_value="wrong") as ask:
            with self.assertRaises(SystemExit):
                self.invoke(["build", "task", "--public", "--cases-json", CASES])
            self.assertEqual(2, ask.call_count)

    def test_comparison_outside_child(self):
        def fake(cmd, **kwargs):
            self.assertEqual(json.loads(kwargs["input"]), ["candidate", [[4, 5]]])
            kwargs["stdout"].write(b"[true]")
            return subprocess.CompletedProcess(cmd, 0)
        with patch.object(assist.subprocess, "run", side_effect=fake):
            self.assertEqual("mismatch", assist.run_cases([], "candidate", json.loads(CASES)))

    def test_no_empty_acceptance(self):
        with self.assertRaises(ValueError):
            self.invoke(["build", "task", "--public", "--cases-json", "[]"])
