import contextlib
from concurrent.futures import ThreadPoolExecutor
from email.utils import formatdate
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


# Magic's seat-client.test.mjs pins the same value for the text which its adapter sends.
SEAT_INSTRUCTIONS_SHA256 = "05ce8a0d94323cb6eb97f2ec4de05565a838982540d5f46b773554ab2b57e74b"
SEAT_REASONED_INSTRUCTIONS_SHA256 = "d37bfdfbdeaa1be0b5edb923dbbb9dcb5864186b00bb4cd6a3479baa091c5956"
SEAT_TIMING_INSTRUCTIONS_SHA256 = "845382ec195ccacd3547f749e1f434322b83c2b7daa5952e814c22efe6e8c227"
SEAT_EXPLAINED_INSTRUCTIONS_SHA256 = "ffc4853171b750a06e650c516a0b3bfff490a225b4adefae79da1dc9b29d0267"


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
        self.admission_path = self.config.with_name("openai-personal-seat-admission.v1.json")
        self.admission = {"schema_version": 1, "source": "owner_confirmation",
                          "evidence_ref": "fixture-only", "confirmed_at_unix": int(time.time()),
                          "expires_at_unix": int(time.time()) + 600,
                          "no_purchased_credits": True, "no_api_payment_method": True,
                          "auto_recharge_off": True, "max_requests": 8, "max_requests_per_game": 8}
        self.admission_path.write_text(json.dumps(self.admission))
        self.admission_path.chmod(0o600)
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

    def seat_body(self):
        data = {"game": "fixture-game", "seat": "Ada", "hand": [{"name": "Forest"}],
                "view": {"players": [{"you": True, "id": "Ada"}, {"id": "B"}], "stack": []},
                "prompt": {"id": "p1", "answer": [{"type": "act", "actionId": "<id>"}, {"type": "pass"}],
                           "input": {"actions": [{"id": "cast-1"}, {"id": "cast-2"}]}}}
        return {"model": "gpt-6-luna", "reasoning": {"effort": "none"}, "instructions": self.main.__globals__["SEAT_INSTRUCTIONS"],
                "input": json.dumps(data), "store": False, "tools": [], "max_output_tokens": 1024,
                "text": {"format": {"type": "json_schema", "name": "manabrew_seat_decision", "strict": True,
                                    "schema": {"type": "object",
                                               "properties": {"prompt": {"type": "string", "enum": ["p1"]},
                                                              "answer": {"anyOf": [
                                                                  self.form("act", actionId={"type": "string", "enum": ["cast-1", "cast-2"]}),
                                                                  self.form("pass", exhaustStack={"type": "boolean"})]}},
                                               "required": ["prompt", "answer"],
                                               "additionalProperties": False}}}}

    @staticmethod
    def form(kind, **fields):
        return {"type": "object", "properties": {"type": {"type": "string", "enum": [kind]}, **fields},
                "required": ["type", *fields], "additionalProperties": False}

    def seat_call(self, body):
        envelope = {"admission_id": self.admission_id(),
                    "body": body}
        with patch("sys.stdin", io.StringIO(json.dumps(envelope))), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.main(["seat-responses"]), 0)
            return json.loads(out.getvalue())

    def seat_transport(self, effect, effort="none"):
        # Exact shipping transport boundary without live credential/network.
        self.client.write_text(
            "import urllib.error, io\n"
            "API = 'fixture'\n"
            "def post(url, body, credential):\n"
            "    assert url == API and body['store'] is False and body['model'] == 'gpt-6-luna' and body['reasoning'] == {'effort': '%s'}\n" % effort +
            "    if body['text']['format']['name']=='manabrew_table_chat': assert 'fixture-game' not in body['input'] and body['tools']==[]\n"
            "    else: assert 'fixture-game' in body['input']\n"
            "    assert credential == 'fixture'\n"
            + effect +
            "\ndef subscription(prompt): raise AssertionError('no subscription fallback')\n"
            "def answer(prompt):\n"
            "    try: return post(API, {'model': 'gpt-5.4-nano'}, 'fixture')\n"
            "    except urllib.error.HTTPError: return subscription(prompt)\n")
        self.main.__globals__["CLIENT_HASH"] = hashlib.sha256(self.client.read_bytes()).hexdigest()

    def test_seat_transport_returns_only_wire_contract(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {'input_tokens': 2}, 'other':'omitted'}\n")
        self.assertEqual(self.seat_call(self.seat_body()),
                         {"status": "completed", "output": [], "usage": {"input_tokens": 2}})

    def test_seat_grant_exhaustion_and_ambiguous_failure_never_fallback(self):
        for effect, code in (
                ('    raise urllib.error.HTTPError(url,429,\'fixture\',None,io.BytesIO(b\'{"error":{"code":"credit_balance_exhausted"}}\'))\n',
                 "credit_balance_exhausted"),
                ("    raise urllib.error.HTTPError(url,429,'fixture',None,io.BytesIO(b'{}'))\n", "provider_transient"),
                ("    raise TimeoutError('secret-not-for-output')\n", "provider_transient")):
            with self.subTest(code=code):
                self.seat_transport(effect)
                self.assertEqual(self.seat_call(self.seat_body()), {"error": code})

    def test_seat_private_policy_and_schema_fail_closed(self):
        self.seat_transport("    raise AssertionError('must never send invalid request')\n")
        for key, value in (("tools", [{"type": "web_search"}]), ("store", True),
                           ("model", "different"), ("max_output_tokens", 2048), ("instructions", "different")):
            body = self.seat_body()
            body[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.seat_call(body)
        body = self.seat_body()
        data = json.loads(body["input"])
        data["view"]["players"][1]["hand"] = ["foreign"]
        body["input"] = json.dumps(data)
        with self.assertRaises(ValueError):
            self.seat_call(body)
        data = json.loads(self.config.read_text())
        data["costPolicy"]["billingVerificationExceptions"].pop("openaiPersonalSeatResponses")
        self.config.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            self.seat_call(self.seat_body())

    def test_seat_doctor_is_local_and_explicit(self):
        with patch("subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.main(["seat-doctor"]), 0)
            report = json.loads(out.getvalue())
            self.assertEqual(report, {"client_verified": True, "billing_probe": False,
                                      "route": "nonpaying_personal_no_fallback", "model": "gpt-6-luna",
                                      "reasoning_effort": "none", "seat_contract": 2, "seat_contracts": [1, 2, 3, 4, 5, 6], "cost_basis": "current_nonpaying_personal_prerequisite",
                                      "admission": {"id": self.admission_id(),
                                                    "expires_at_unix": self.admission["expires_at_unix"],
                                                    "max_requests": 8, "max_requests_per_game": 8}})
            run.assert_not_called()
        self.client.write_text("changed")
        with self.assertRaises(ValueError):
            self.main(["seat-doctor"])

    def test_seat_wrong_pinned_model_stops_before_post(self):
        self.seat_transport("    raise AssertionError('must never send wrong model')\n")
        self.client.write_text(self.client.read_text().replace("gpt-5.4-nano", "wrong"))
        self.main.__globals__["CLIENT_HASH"] = hashlib.sha256(self.client.read_bytes()).hexdigest()
        self.assertEqual(self.seat_call(self.seat_body()), {"error": "transport_refused"})

    def test_native_token_cards_not_confused_with_credentials(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        body = self.seat_body()
        data = json.loads(body["input"])
        data["view"]["players"][1]["battlefield"] = [{"name": "Banana", "token": True}]
        body["input"] = json.dumps(data)
        self.assertEqual(self.seat_call(body)["status"], "completed")
        data["view"]["players"][1]["battlefield"][0]["token"] = "fixture-secret"
        body["input"] = json.dumps(data)
        with self.assertRaises(ValueError):
            self.seat_call(body)

    def test_existing_hakbal_card_rules_text_not_a_credential(self):
        # Actual card in the existing Hakbal deck; official Foundations
        # release notes give the token reminder used by this card.
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        body = self.seat_body()
        data = json.loads(body["input"])
        data["hand"].append({"name": "An Offer You Can't Refuse",
                             "text": "{T}, Sacrifice this token: Add one mana of any color."})
        body["input"] = json.dumps(data)
        self.assertEqual(self.seat_call(body)["status"], "completed")
        for value in ("token: fixture-secret", "access_token=fixture-secret", "authorization: Bearer fixture-secret"):
            data["hand"][-1]["text"] = value
            body["input"] = json.dumps(data)
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.seat_call(body)

    def test_extra_top_level_view_and_prompt_fields_rejected(self):
        self.seat_transport("    raise AssertionError('must never send extra private fields')\n")
        for section in ("view", "prompt"):
            body = self.seat_body()
            data = json.loads(body["input"])
            data[section]["private"] = ["foreign"]
            body["input"] = json.dumps(data)
            with self.subTest(section=section), self.assertRaises(ValueError):
                self.seat_call(body)

    def test_own_answers_and_refusal_are_the_only_extra_context(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        own = {"prompt": "payManaCost", "answer": {"type": "act", "actionId": "untap:1"}, "action": "undoMana: Forest"}
        refusal = {"answer": '{"type":"act"}', "reason": "action not offered: undefined"}
        for extra, accepted in (
                ({"recent": [own], "rejected": refusal}, True), ({"recent": [own] * 8}, True),
                ({"recent": [own] * 9}, False), ({"recent": own}, False), ({"recent": ["free text"]}, False),
                ({"recent": [{**own, "hand": ["foreign"]}]}, False), ({"rejected": "free text"}, False),
                ({"rejected": {**refusal, "library": "foreign"}}, False), ({"rejected": {"reason": "x"}}, False),
                ({"rejected": {**refusal, "answer": "token: fixture-secret"}}, False),
                ({"history": []}, False)):
            body = self.seat_body()
            body["input"] = json.dumps({**json.loads(body["input"]), **extra})
            with self.subTest(extra=str(extra)[:80]):
                if accepted:
                    self.assertEqual(self.seat_call(body)["status"], "completed")
                else:
                    with self.assertRaises(ValueError):
                        self.seat_call(body)

    def decision_view(self, **change):
        # The second contract, as Magic's seat-openai.mjs sends it.
        body = self.seat_body()
        body["instructions"] = self.main.__globals__["SEAT_CONTRACTS"][2]
        data = json.loads(body["input"])
        data["view"]["activePlaneNames"] = ["Bant"]
        data["view"]["players"][1]["battlefield"] = [{"id": "c1", "name": "Mouse", "face": "Mouse #2", "token": True}]
        body["input"] = json.dumps({
            **data, "revision": "0a1b2c3d-7",
            "cards": [{"name": "Mouse", "face": "Mouse #2", "types": "Creature", "keywords": ["Flying"], "text": "Flying"},
                      {"name": "Forest", "types": "Land", "textOmitted": True}],
            "known": [{"zone": "hand", "id": "c2", "name": "Forest", "ownerId": "B"}],
            "log": [{"turn": 3, "step": "main1", "text": "B cast Mouse"}], "omitted": ["recent"], **change})
        return body

    def test_both_seat_contracts_are_accepted_but_never_mixed(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        instructions = self.decision_view()["instructions"]
        self.assertEqual(hashlib.sha256(instructions.encode()).hexdigest(), SEAT_INSTRUCTIONS_SHA256)
        for body in (self.seat_body(), self.decision_view()):
            self.assertEqual(self.seat_call(body)["status"], "completed")
        self.seat_transport("    raise AssertionError('must never send a mixed contract')\n")
        for body in ({**self.decision_view(), "instructions": self.seat_body()["instructions"]},
                     {**self.seat_body(), "instructions": instructions}):
            with self.assertRaises(ValueError):
                self.seat_call(body)

    def test_only_the_reasoned_contracts_may_reason_a_little(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n", effort="low")
        for number, digest in ((3, SEAT_REASONED_INSTRUCTIONS_SHA256), (4, SEAT_TIMING_INSTRUCTIONS_SHA256)):
            text = self.main.__globals__["SEAT_CONTRACTS"][number]
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), digest)
            reasoned = {**self.decision_view(), "instructions": text, "reasoning": {"effort": "low"}}
            self.assertEqual(self.seat_call(reasoned)["status"], "completed")
        self.seat_transport("    raise AssertionError('must never send another effort')\n")
        for body in ({**reasoned, "reasoning": {"effort": "none"}}, {**reasoned, "reasoning": {"effort": "high"}},
                     {**self.decision_view(), "reasoning": {"effort": "low"}}, {**self.seat_body(), "reasoning": {"effort": "low"}}):
            with self.assertRaises(ValueError):
                self.seat_call(body)

    def explained(self, kind="chooseAction", reason=True, contract=5, **change):
        body = self.decision_view(**change)
        body["instructions"] = self.main.__globals__["SEAT_CONTRACTS"][contract]
        body["reasoning"] = {"effort": "medium" if contract == 6 else "low"}
        data = json.loads(body["input"])
        data["prompt"]["input"]["type"] = kind
        body["input"] = json.dumps(data)
        if reason:
            schema = body["text"]["format"]["schema"]
            schema["properties"] = {"prompt": schema["properties"]["prompt"], "reason": {"type": "string"},
                                    "answer": schema["properties"]["answer"]}
            schema["required"] = ["prompt", "reason", "answer"]
        return body

    def test_medium_reuses_contract_five_text_schema_and_output_bound(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n", effort="medium")
        body = self.explained(contract=6)
        self.assertEqual(body, {**self.explained(), "reasoning": {"effort": "medium"}})
        self.assertEqual(body["max_output_tokens"], 1024)
        for accepted in (body, self.explained("chooseAttackers", contract=6),
                         self.explained("payManaCost", reason=False, contract=6)):
            self.assertEqual(self.seat_call(accepted)["status"], "completed")
        self.seat_transport("    raise AssertionError('must never send an unqualified pair')\n")
        for refused in ({**self.explained(contract=4, reason=False), "reasoning": {"effort": "medium"}},
                        {**body, "reasoning": {"effort": "high"}}, {**body, "max_output_tokens": 1025},
                        self.explained(contract=6, reason=False)):
            with self.assertRaises(ValueError):
                self.seat_call(refused)

    def test_public_reason_belongs_to_the_newest_contract_and_three_decisions(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n", effort="low")
        body = self.explained()
        self.assertEqual(hashlib.sha256(body["instructions"].encode()).hexdigest(), SEAT_EXPLAINED_INSTRUCTIONS_SHA256)
        own = {"prompt": "chooseAction", "answer": {"type": "pass"}, "reason": "Nothing useful to do."}
        for accepted in (body, self.explained("chooseAttackers"), self.explained("chooseBlockers"),
                         self.explained("payManaCost", reason=False), self.explained(recent=[own])):
            self.assertEqual(self.seat_call(accepted)["status"], "completed")
        self.seat_transport("    raise AssertionError('must never send this reason')\n", effort="low")
        other = self.explained()
        other["text"]["format"]["schema"]["properties"]["reason"]["description"] = "free text"
        for refused in (other, self.explained(reason=False), self.explained("payManaCost"), self.explained(contract=4),
                        self.explained(reason=False, contract=4, recent=[own]),
                        self.explained(recent=[{**own, "hand": ["foreign"]}]),
                        self.explained(recent=[{**own, "reason": "api_key: fixture-secret"}])):
            with self.assertRaises(ValueError):
                self.seat_call(refused)

    def test_decision_view_carries_nothing_but_its_own_fields(self):
        self.seat_transport("    raise AssertionError('must never send another view')\n")
        known = {"zone": "hand", "id": "c2", "name": "Forest", "ownerId": "B"}
        for change in ({"cards": {}}, {"cards": [{"types": "Land"}]}, {"cards": [{"name": "Forest", "owner": "foreign"}]},
                       {"cards": [{"name": "Forest", "text": "api_key: fixture-secret"}]},
                       {"known": [{**known, "zone": "sideboard"}]}, {"known": [{"zone": "hand", "name": "Forest"}]},
                       {"known": "Forest"}, {"log": ["free text"]}, {"log": [{"text": "x", "chat": "foreign"}]},
                       {"log": [{"text": "x"}] * 21}, {"omitted": ["hand"]}, {"revision": 7}, {"journal": []}):
            with self.subTest(change=str(change)[:80]), self.assertRaises(ValueError):
                self.seat_call(self.decision_view(**change))

    def test_answer_schema_only_selects_from_its_own_prompt(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        ids = {"type": "string", "enum": ["cast-2"]}
        body = self.seat_body()
        choices = body["text"]["format"]["schema"]["properties"]["answer"]
        choices["anyOf"] = [self.form("act", actionId=ids), self.form("pass", until={
            "type": "object", "properties": {"playerId": {"type": "string", "enum": ["B"]},
                                             "phase": {"type": "string", "enum": ["main2"]}},
            "required": ["playerId", "phase"], "additionalProperties": False}),
            self.form("act", chosen={"type": "array", "items": ids, "minItems": 0, "maxItems": 1},
                      damage={"type": "integer", "minimum": 0, "maximum": 3})]
        self.assertEqual(self.seat_call(body)["status"], "completed")
        self.seat_transport("    raise AssertionError('must never send another schema')\n")
        act = self.form("act", actionId=ids)
        for wrong in ([], [self.form("cancel")], [self.form("act", actionId={"type": "string", "enum": ["foreign"]})],
                      [self.form("act", actionId={"type": "string", "enum": []})],
                      [self.form("act", actionId={"type": "string"})],
                      [self.form("act", chosen={"type": "array", "items": {"type": "string"}, "maxItems": 1})],
                      [self.form("act", actionId={**ids, "description": "free text"})],
                      [self.form("act", actionId={"$ref": "#"})], [self.form("act", foreign=ids)],
                      [self.form("act", damage={"type": "integer", "minimum": "0"})],
                      [{**act, "additionalProperties": True}], [{**act, "required": ["type"]}],
                      [{**act, "description": "free text"}], [ids], [act] * 9, {"act": act}, "act"):
            body = self.seat_body()
            body["text"]["format"]["schema"]["properties"]["answer"] = {"anyOf": wrong}
            with self.subTest(wrong=str(wrong)[:90]), self.assertRaises(ValueError):
                self.seat_call(body)
        body = self.seat_body()
        body["text"]["format"]["schema"]["properties"]["answer"]["description"] = "free text"
        with self.assertRaises(ValueError):
            self.seat_call(body)
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        body = self.seat_body()
        body["text"]["format"]["schema"]["properties"]["answer"] = {"anyOf": [
            self.form("act", chosen={"type": "array", "items": {"type": "string"}, "minItems": 0, "maxItems": 0})]}
        self.assertEqual(self.seat_call(body)["status"], "completed")
        body = self.seat_body()
        data = json.loads(body["input"])
        data["prompt"]["input"]["actions"] = [{"id": f"cast-{n}"} for n in range(401)]
        body["input"] = json.dumps(data)
        body["text"]["format"]["schema"]["properties"]["answer"] = {"anyOf": [self.form("act", actionId={"type": "string"})]}
        self.assertEqual(self.seat_call(body)["status"], "completed")
        self.seat_transport("    raise AssertionError('must never send another schema')\n")
        for forms in (["pass"], [{}], [{"type": 1}]):
            body = self.seat_body()
            data = json.loads(body["input"])
            data["prompt"]["answer"] = forms
            body["input"] = json.dumps(data)
            with self.subTest(forms=forms), self.assertRaises(ValueError):
                self.seat_call(body)

    def test_current_run_admission_required_and_bound(self):
        self.seat_transport("    raise AssertionError('must never send invalid admission')\n")
        for key, value in (("auto_recharge_off", False), ("no_purchased_credits", False),
                           ("expires_at_unix", int(time.time()) - 1), ("max_requests", 1001)):
            data = {**self.admission, key: value}
            self.admission_path.write_text(json.dumps(data))
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.seat_call(self.seat_body())
        self.admission_path.write_text(json.dumps(self.admission))
        with patch("sys.stdin", io.StringIO(json.dumps({"admission_id": "wrong", "body": self.seat_body()}))):
            with self.assertRaises(ValueError):
                self.main(["seat-responses"])
        self.admission_path.unlink()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.main(["seat-doctor"])
            self.assertIsNone(json.loads(out.getvalue())["admission"])

    def admission_id(self):
        record = json.loads(self.admission_path.read_text())
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        return hashlib.sha256(canonical).hexdigest()

    def seat_subprocess(self):
        # Actual new interpreter, isolated HOME and pinned synthetic provider.
        entry = self.home / "seat-test-entry.py"
        script = (ROOT / "scripts/heimgewebe_openai.py").read_text()
        entry.write_text(script.replace(self.installed_hash, self.main.__globals__["CLIENT_HASH"]))
        return entry

    def test_native_cap_one_survives_restart_and_formatting(self):
        self.admission["max_requests"] = self.admission["max_requests_per_game"] = 1
        self.admission_path.write_text(json.dumps(self.admission))
        calls = self.home / "calls"
        self.seat_transport(f"    with open({str(calls)!r}, 'a') as log: log.write('sent\\n')\n"
                            "    raise TimeoutError('synthetic unknown delivery')\n")
        entry = self.seat_subprocess()
        original_id = self.admission_id()
        env = {"HOME": str(self.home), "PATH": os.environ["PATH"]}
        envelope = json.dumps({"admission_id": original_id, "body": self.seat_body()})
        first = subprocess.run([sys.executable, "-I", entry, "seat-responses"], input=envelope,
                               env=env, text=True, capture_output=True, timeout=5, check=True)
        self.assertEqual(json.loads(first.stdout), {"error": "provider_transient"})
        # Same factual admission with new formatting must not reset cap.
        self.admission_path.write_text(json.dumps(self.admission, indent=2, sort_keys=True))
        self.assertEqual(self.admission_id(), original_id)
        second = subprocess.run([sys.executable, "-I", entry, "seat-responses"], input=envelope,
                                env=env, text=True, capture_output=True, timeout=5, check=True)
        self.assertEqual(json.loads(second.stdout), {"error": "run_limit"})
        self.assertEqual(calls.read_text(), "sent\n")

    def test_native_cap_one_concurrent_consumers_only_one_post(self):
        self.admission["max_requests"] = self.admission["max_requests_per_game"] = 1
        self.admission_path.write_text(json.dumps(self.admission))
        calls = self.home / "calls"
        self.seat_transport(f"    with open({str(calls)!r}, 'a') as log: log.write('sent\\n')\n"
                            "    import time; time.sleep(0.15)\n"
                            "    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        entry = self.seat_subprocess()
        env = {"HOME": str(self.home), "PATH": os.environ["PATH"]}
        envelope = json.dumps({"admission_id": self.admission_id(), "body": self.seat_body()})
        def run():
            result = subprocess.run([sys.executable, "-I", entry, "seat-responses"],
                                    input=envelope, env=env, text=True, capture_output=True,
                                    timeout=5, check=True)
            return json.loads(result.stdout)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(run) for _ in range(2)]
            results = [job.result() for job in jobs]
        self.assertEqual(sum(r.get("status") == "completed" for r in results), 1)
        self.assertEqual(sum(r.get("error") == "run_limit" for r in results), 1)
        self.assertEqual(calls.read_text(), "sent\n")

    def test_native_per_game_and_total_caps_and_no_plan_evidence(self):
        self.admission.pop("auto_recharge_off")
        self.admission["no_active_billing_plan"] = True
        self.admission["source"] = "native_billing_evidence"
        self.admission["max_requests"] = 2
        self.admission["max_requests_per_game"] = 1
        self.admission_path.write_text(json.dumps(self.admission))
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        body = self.seat_body()
        self.assertEqual(self.seat_call(body)["status"], "completed")
        self.assertEqual(self.seat_call(body), {"error": "game_limit"})
        data = json.loads(body["input"])
        data["game"] = "fixture-game-2"
        body["input"] = json.dumps(data)
        self.assertEqual(self.seat_call(body)["status"], "completed")
        self.assertEqual(self.seat_call(body), {"error": "run_limit"})

    def standing_admission(self):
        record = dict(self.admission)
        record.pop("expires_at_unix")
        record.pop("auto_recharge_off")
        record.update(schema_version=2, source="native_billing_evidence",
                      no_active_billing_plan=True, confirmed_at_unix=1,
                      standing_authorized_at_unix=2,
                      transport_sha256=self.main.__globals__["CLIENT_HASH"],
                      max_requests=1, max_requests_per_game=1)
        self.admission_path.write_text(json.dumps(record))
        return record

    def test_standing_admission_survives_expiry_and_limits_each_distinct_game(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        record = self.standing_admission()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.main(["seat-doctor"])
        admitted = json.loads(out.getvalue())["admission"]
        self.assertTrue(admitted["standing"])
        self.assertGreater(admitted["expires_at_unix"], time.time())
        body = self.seat_body()
        self.assertEqual(self.seat_call(body)["status"], "completed")
        self.admission_path.write_text(json.dumps(record, indent=2))
        self.assertEqual(self.seat_call(body), {"error": "run_limit"})
        data = json.loads(body["input"])
        data["game"] = "fixture-game-2"
        body["input"] = json.dumps(data)
        self.assertEqual(self.seat_call(body)["status"], "completed")
        self.assertEqual(self.seat_call(body), {"error": "run_limit"})

    def test_standing_admission_revocation_or_route_change_prevents_send(self):
        sent = self.counting_transport()
        record = self.standing_admission()
        for key, value in (("transport_sha256", "0" * 64),
                           ("no_active_billing_plan", False),
                           ("no_purchased_credits", False),
                           ("no_api_payment_method", False),
                           ("standing_authorized_at_unix", int(time.time()) + 600),
                           ("source", "owner_confirmation")):
            self.admission_path.write_text(json.dumps({**record, key: value}))
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.seat_call(self.seat_body())
        self.admission_path.write_text(json.dumps(record))
        envelope = {"admission_id": self.admission_id(), "body": self.seat_body()}
        self.admission_path.unlink()
        self.assertEqual(self.seat_run(envelope), {"error": "admission_refused"})
        self.assertEqual(sent(), 0)

    def chat_envelope(self, game="fixture-game"):
        line = {"from": "Alex", "text": "@Ada Was meinst du?", "at": 42}
        return {"admission_id": self.admission_id(), "game": game, "public": {
            "name": "Ada", "line": line, "turn": 3, "step": "main1",
            "players": [{"name": "Ada", "life": 38}, {"name": "Alex", "life": 40}],
            "messages": [line]}}

    def chat_admission(self):
        record = self.standing_admission()
        record.update(max_requests=20, max_requests_per_game=20)
        self.admission_path.write_text(json.dumps(record))
        return record

    def test_public_chat_native_route_and_shared_game_budget(self):
        reply = {"status": "completed", "output": [{"type": "message", "role": "assistant",
                 "content": [{"type": "output_text", "text": json.dumps({"text": "Mal sehen!"})}]}],
                 "usage": {"input_tokens": 12, "output_tokens": 4}, "other": "not returned"}
        sent = self.counting_transport(
            "    import json\n"
            "    if body['text']['format']['name']=='manabrew_table_chat':\n"
            "        assert set(json.loads(body['input']))=={'name','turn','step','players','line','messages'}\n"
            "        assert 'at' not in json.loads(body['input'])['line']\n"
            "        assert body['max_output_tokens']==192 and not body['tools']\n"
            f"        return {reply!r}\n"
            "    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        record = self.chat_admission()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.main(["seat-doctor"])
        # A seat which knows only the first contract still finds it.
        report = json.loads(out.getvalue())
        self.assertEqual((report["chat_contract"], report["chat_contracts"]), (1, [1, 2, 3]))
        e = self.chat_envelope()
        self.assertEqual(self.seat_run(e, command="seat-chat"),
                         {"status": "completed", "text": "Mal sehen!", "usage": reply["usage"]})
        self.assertEqual(self.seat_run(e, command="seat-chat")["status"], "completed")
        self.assertEqual(self.seat_run(e, command="seat-chat"), {"error": "chat_limit"})
        # Reformatting and new interpreters do not reset the chat cap.
        self.admission_path.write_text(json.dumps(record, indent=2))
        self.assertEqual(self.seat_run(e, command="seat-chat"), {"error": "chat_limit"})
        self.assertEqual(self.seat_call(self.seat_body())["status"], "completed")
        self.assertEqual(sent(), 3)
        root = self.home / ".local/state/heimgewebe/openai-seat-attempts"
        counters = list(root.glob("*.json"))
        self.assertEqual(len(counters), 1)
        counter = json.loads(counters[0].read_text())
        self.assertEqual((counter["total"], counter["chat_attempts"]), (3, 2))
        # A distinct game has independent limit but the same standing grant.
        self.assertEqual(self.seat_run(self.chat_envelope("fixture-game-2"), command="seat-chat")["status"], "completed")

    def test_public_chat_rejects_private_fields_wrong_scope_and_unadmitted_calls(self):
        sent = self.counting_transport()
        # V1 temporary admission does not permit conversations.
        self.assertEqual(self.seat_run(self.chat_envelope(), command="seat-chat"), {"error": "admission_refused"})
        self.chat_admission()
        for key, value in (("hand", ["secret card"]), ("prompt", {"id": "x"}),
                           ("name", "Someone else"),
                           ("players", [{"name": "Alex", "life": 40, "hand": []}]),
                           ("line", {"from": "Alex", "text": "@Dot not Ada", "at": 1}),
                           ("line", {"from": "Ada", "text": "@Ada self", "at": 1}),
                           ("line", {"from": "Alex", "text": "@Ada password: fixture", "at": 1}),
                           ("messages", [{"from": "Alex", "text": "x"*1001, "at": 1}])):
            e = self.chat_envelope()
            e["public"][key] = value
            with self.subTest(key=key):
                self.assertEqual(self.seat_run(e, command="seat-chat"), {"error": "request_refused"})
        e = self.chat_envelope()
        e["admission_id"] = "b"*64
        self.assertEqual(self.seat_run(e, command="seat-chat"), {"error": "admission_refused"})
        self.assertEqual(sent(), 0)

    def chat_table(self, **change):
        e = self.chat_envelope()
        e["public"].update({
            "players": [{"name": "Ada", "life": 38, "hand": 4, "battlefield": []},
                        {"name": "Alex", "life": 40, "hand": 2, "battlefield": [
                            {"name": "Eldrazi Spawn", "count": 2, "pt": "0/1", "tapped": True, "counters": {"+1/+1": 1}}]}],
            "cards": [{"name": "Eldrazi Spawn", "types": "Token Creature", "keywords": ["Reach"],
                       "text": "Sacrifice this token: Add {C}."}],
            "log": [{"turn": 3, "step": "main1", "text": "Alex cast Awakening Zone"}], **change})
        return e

    def test_public_table_reaches_the_model_without_local_ids(self):
        sent = self.counting_transport(
            "    import json\n"
            "    public = json.loads(body['input'])\n"
            "    assert set(public)=={'name','turn','step','players','line','messages','cards','log'}\n"
            "    assert public['log'][0]['text']=='Alex cast Awakening Zone' and public['players'][1]['hand']==2\n"
            "    assert 'fixture-game' not in body['input'] and 'at' not in public['line']\n"
            "    assert 'log lists the latest public events' in body['instructions']\n"
            "    assert 'The player called Ada is you' in body['instructions']\n"
            "    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        self.chat_admission()
        self.assertNotEqual(self.seat_run(self.chat_table(), command="seat-chat"), {"error": "request_refused"})
        self.assertEqual(sent(), 1)

    def test_public_table_refuses_private_malformed_and_oversized_data(self):
        sent = self.counting_transport()
        self.chat_admission()
        [ada, alex] = self.chat_table()["public"]["players"]
        event, card = {"turn": 3, "text": "x"}, {"name": "Forest"}
        for change in ({"players": [{**ada, "hand": ["secret card"]}, alex]},
                       {"players": [{**ada, "library": []}, alex]},
                       {"players": [{"name": "Ada", "life": 38}]},
                       {"players": [{**alex, "battlefield": [{"id": "engine-card-7", "name": "Forest"}]}]},
                       {"players": [{**alex, "battlefield": [{"name": "Forest", "faceDown": True}]}]},
                       {"players": [{**alex, "battlefield": [{"name": "Forest", "pt": "secret"}]}]},
                       {"players": [{**alex, "battlefield": [{"name": "Forest", "counters": {"a: b": 1}}]}]},
                       {"known": []}, {"prompt": {}}, {"log": "text"}, {"log": [event] * 21},
                       {"log": [{**event, "playerId": "player-1"}]}, {"log": [{**event, "turn": "3"}]},
                       {"log": [{**event, "text": "a\nb"}]}, {"cards": [card] * 81},
                       {"cards": [{**card, "flavorText": "lore"}]}, {"cards": [{**card, "text": "password: fixture"}]},
                       {"cards": [{**card, "text": "token=fixture"}]}, {"log": [{**event, "text": "Access token: fixture"}]},
                       {"cards": [{**card, "text": "x" * 1900}] * 10}):
            with self.subTest(change=str(change)[:80]):
                self.assertEqual(self.seat_run(self.chat_table(**change), command="seat-chat"), {"error": "request_refused"})
        e = self.chat_table()
        del e["public"]["cards"]
        self.assertEqual(self.seat_run(e, command="seat-chat"), {"error": "request_refused"})
        self.assertEqual(sent(), 0)

    def chat_decisions(self, own=None, **change):
        e = self.chat_table()
        [ada, alex] = e["public"]["players"]
        e["public"].update({
            "players": [{**ada, "you": True, "command": [{"name": "Hakbal, Surging Soul", "tax": 2}]}, {**alex, "asks": True}],
            "decisions": [{"turn": 3, "step": "main1", "ownTurn": True, "did": "Cast Farseek for {1}{G}", "mana": 4,
                           "instead": ["Cast Hakbal, Surging Soul for {1}{G}{U}"], "reason": "More lands first.",
                           "result": ["Ada cast Farseek"], **(own or {})}], **change})
        return e

    def test_own_decisions_reach_the_model_with_their_own_rules(self):
        sent = self.counting_transport(
            "    import json\n"
            "    public = json.loads(body['input'])\n"
            "    assert public['decisions'][0]['instead']==['Cast Hakbal, Surging Soul for {1}{G}{U}']\n"
            "    assert public['players'][0]['you'] is True and public['players'][1]['asks'] is True\n"
            "    assert 'never invent a motive' in body['instructions']\n"
            "    assert 'The player marked you true is you' in body['instructions']\n"
            "    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        self.chat_admission()
        self.assertNotEqual(self.seat_run(self.chat_decisions(), command="seat-chat"), {"error": "request_refused"})
        self.assertEqual(sent(), 1)

    def test_own_decisions_refuse_private_malformed_and_oversized_data(self):
        sent = self.counting_transport()
        self.chat_admission()
        [ada, alex] = self.chat_decisions()["public"]["players"]
        own = self.chat_decisions()["public"]["decisions"][0]
        for e in (*(self.chat_decisions(own=wrong) for wrong in (
                        {"promptId": 7}, {"about": ["x"]}, {"hand": ["secret card"]}, {"turn": "3"}, {"mana": "4"}, {"ownTurn": False},
                        {"instead": "text"}, {"instead": ["x"] * 5}, {"result": [{"id": "x"}]}, {"did": None},
                        {"reason": "password: fixture"}, {"reason": "a\nb"}, {"reason": "x" * 2001})),
                  *(self.chat_decisions(**wrong) for wrong in (
                        {"decisions": {}}, {"decisions": [own] * 9}, {"decisions": [{"turn": 3}]},
                        {"decisions": [{**own, "reason": "x" * 1900}] * 8},
                        {"players": [{**ada, "you": False}, alex]}, {"players": [ada, {**alex, "you": True}]},
                        {"players": [{key: value for key, value in ada.items() if key != "you"}, alex]},
                        {"players": [ada, {**alex, "asks": "yes"}]}, {"players": [{**ada, "command": [{"id": "x"}]}, alex]},
                        {"players": [{**ada, "command": [{"name": "Hakbal", "tax": "2"}]}, alex]})),
                  self.chat_table(players=[ada, alex])):
            with self.subTest(public=str(e["public"])[:200]):
                self.assertEqual(self.seat_run(e, command="seat-chat"), {"error": "request_refused"})
        self.assertEqual(sent(), 0)

    def test_chat_reply_invalid_is_safe_and_usage_retained(self):
        validate = self.main.__globals__["public_chat_response"]
        for value in ({"text": "a"*501}, {"text": "password: fixture"},
                      {"text": "reply", "tool": "extra"}, {"text": "line\nbreak"}):
            response = {"status": "completed", "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "output_text", "text": json.dumps(value)}]}],
                        "usage": {"input_tokens": 12}}
            with self.subTest(value=value):
                self.assertEqual(validate(response), {"error": "chat_reply_invalid", "usage": {"input_tokens": 12}})

    def test_public_chat_error_envelopes_and_malformed_usage_never_escape(self):
        validate = self.main.__globals__["public_chat_response"]
        for malformed in (None, [], ["error"], "error", 42, False):
            with self.subTest(malformed=malformed):
                self.assertEqual(validate(malformed), {"error": "chat_reply_invalid", "usage": None})
        usage = {"input_tokens": 12, "output_tokens": 4, "total_tokens": 16}
        private = {"output": [{"type": "reasoning", "text": "PRIVATE"}], "reasoning": "PRIVATE",
                   "usage": {**usage, "private": "PRIVATE"}, "detail": "PRIVATE"}
        for error in ("credit_balance_exhausted", "provider_transient", "model_unavailable",
                      "provider_unavailable", "transport_refused"):
            self.assertEqual(validate({**private, "error": error}), {"error": error, "usage": usage})
        for error in ({"message": "PRIVATE"}, ["PRIVATE"], "unrecognized PRIVATE", False):
            self.assertEqual(validate({**private, "error": error}),
                             {"error": "chat_reply_invalid", "usage": usage})
        complete = {**private, "error": None, "status": "completed", "output": [
            {"type": "reasoning", "text": "PRIVATE"},
            {"type": "message", "role": "assistant", "content": [
                {"type": "output_text", "text": json.dumps({"text": "Guter Zug!"})}]}]}
        self.assertEqual(validate(complete), {"status": "completed", "text": "Guter Zug!", "usage": usage})
        self.assertEqual(validate({**complete, "usage": {"input_tokens": True, "output_tokens": -1,
                         "total_tokens": "PRIVATE"}}),
                         {"status": "completed", "text": "Guter Zug!", "usage": None})

    def test_public_chat_malformed_provider_results_keep_counter_and_next_decision(self):
        sent = self.counting_transport(
            "    if body['text']['format']['name'] == 'manabrew_table_chat':\n"
            "        if 'malformed-public' in body['input']: return None\n"
            "        return {'status': 'incomplete', 'output': [{'type': 'reasoning', 'text': 'PRIVATE'}],"
            " 'usage': {'input_tokens': 12, 'output_tokens': 4, 'total_tokens': 16, 'private': 'PRIVATE'}}\n"
            "    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        self.chat_admission()
        malformed = self.chat_envelope()
        # Game IDs never enter the provider body, so select via public text.
        malformed["public"]["line"]["text"] = "@Ada malformed-public"
        self.assertEqual(self.seat_run(malformed, command="seat-chat"),
                         {"error": "provider_unavailable"})
        self.assertEqual(self.seat_run(self.chat_envelope(), command="seat-chat"),
                         {"error": "chat_reply_invalid", "usage": {
                             "input_tokens": 12, "output_tokens": 4, "total_tokens": 16}})
        self.assertEqual(self.seat_call(self.seat_body())["status"], "completed")
        self.assertEqual(sent(), 3)
        root = self.home / ".local/state/heimgewebe/openai-seat-attempts"
        counters = list(root.glob("*.json"))
        self.assertEqual(len(counters), 1)
        counter = json.loads(counters[0].read_text())
        self.assertEqual((counter["total"], counter["chat_attempts"]), (3, 2))

    def test_native_chat_provider_grant_exhaustion_no_fallback(self):
        self.seat_transport("    raise urllib.error.HTTPError(url,429,'fixture',None,io.BytesIO(b'{\"error\":{\"code\":\"credit_balance_exhausted\"}}'))\n")
        self.chat_admission()
        self.assertEqual(self.seat_run(self.chat_envelope(), command="seat-chat"),
                         {"error": "credit_balance_exhausted"})

    def test_corrupted_counter_fails_closed(self):
        self.seat_transport("    return {'status': 'completed', 'output': [], 'usage': {}}\n")
        body = self.seat_body()
        self.assertEqual(self.seat_call(body)["status"], "completed")
        state = self.home / ".local/state/heimgewebe/openai-seat-attempts" / (self.admission_id() + ".json")
        state.write_text("{}")
        with self.assertRaises(ValueError):
            self.seat_call(body)

    def seat_run(self, envelope, entry=None, command="seat-responses"):
        # The installed command as the seat adapter calls it.
        result = subprocess.run([sys.executable, "-I", entry or self.seat_subprocess(), command],
                                input=envelope if isinstance(envelope, str) else json.dumps(envelope),
                                env={"HOME": str(self.home), "PATH": os.environ["PATH"]},
                                text=True, capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        return json.loads(result.stdout)

    def counting_transport(self, effect="    return {'status': 'completed', 'output': [], 'usage': {}}\n"):
        calls = self.home / "calls"
        calls.write_text("")
        self.seat_transport(f"    with open({str(calls)!r}, 'a') as log: log.write('sent\\n')\n" + effect)
        return lambda: calls.read_text().count("sent")

    def counter(self, suffix=".json"):
        return self.home / ".local/state/heimgewebe/openai-seat-attempts" / (self.admission_id() + suffix)

    def test_every_refusal_before_dispatch_is_typed_and_never_sent(self):
        sent = self.counting_transport()
        good = {"admission_id": self.admission_id(), "body": self.seat_body()}
        self.assertEqual(self.seat_run("not json"), {"error": "request_refused"})
        self.assertEqual(self.seat_run({**good, "extra": 1}), {"error": "request_refused"})
        secret = self.seat_body()
        data = json.loads(secret["input"])
        data["hand"][0]["text"] = "authorization: Bearer fixture-secret"
        secret["input"] = json.dumps(data)
        self.assertEqual(self.seat_run({**good, "body": secret}), {"error": "request_refused"})
        self.assertEqual(self.seat_run({**good, "admission_id": "b" * 64}), {"error": "admission_refused"})
        expired = {**self.admission, "confirmed_at_unix": 1, "expires_at_unix": 2}
        self.admission_path.write_text(json.dumps(expired))
        self.assertEqual(self.seat_run(good), {"error": "admission_refused"})
        self.admission_path.unlink()
        self.assertEqual(self.seat_run(good), {"error": "admission_refused"})
        self.admission_path.write_text(json.dumps(self.admission))
        self.admission_path.chmod(0o600)
        policy = self.config.read_text()
        self.config.write_text(policy.replace("nonpaying_personal_no_fallback", "changed"))
        self.assertEqual(self.seat_run(good), {"error": "policy_refused"})
        self.config.write_text(policy)
        self.assertEqual(sent(), 0)
        self.assertEqual(self.seat_run(good)["status"], "completed")
        self.counter().write_text("{}")
        self.assertEqual(self.seat_run(good), {"error": "counter_refused"})
        self.assertEqual(sent(), 1)

    def test_transport_that_never_posts_is_a_refusal_and_never_the_subscription(self):
        self.seat_transport("    raise AssertionError('unreachable')\n")
        self.client.write_text(self.client.read_text().split("def answer")[0]
                               + "def answer(prompt): raise OSError('no credential')\n")
        self.main.__globals__["CLIENT_HASH"] = hashlib.sha256(self.client.read_bytes()).hexdigest()
        self.assertEqual(self.seat_call(self.seat_body()), {"error": "transport_refused"})

    def test_lost_counter_of_a_used_admission_fails_closed(self):
        self.admission["max_requests"] = self.admission["max_requests_per_game"] = 1
        self.admission_path.write_text(json.dumps(self.admission))
        sent = self.counting_transport("    raise TimeoutError('unknown delivery')\n")
        call = {"admission_id": self.admission_id(), "body": self.seat_body()}
        self.assertEqual(self.seat_run(call), {"error": "provider_transient"})
        self.assertEqual(self.seat_run(call), {"error": "run_limit"})
        self.counter().unlink()
        for _ in range(2):
            self.assertEqual(self.seat_run(call), {"error": "counter_refused"})
        self.assertFalse(self.counter().exists())
        self.assertEqual(sent(), 1)

    def test_crash_during_first_use_neither_locks_nor_resets_the_admission(self):
        self.admission["max_requests"] = self.admission["max_requests_per_game"] = 2
        self.admission_path.write_text(json.dumps(self.admission))
        sent = self.counting_transport()
        reserve = self.main.__globals__["reserve_seat_attempt"]
        # Killed after creating the lock: nothing was counted and nothing was sent.
        with patch("os.replace", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            reserve(self.home, self.admission_id(), "fixture-game")
        self.assertEqual(self.counter(".lock").read_bytes(), b"")
        self.assertFalse(self.counter().exists())
        # Killed after the counter and before the mark: the count stays.
        fsync, seen = os.fsync, []
        def killed(fd):
            seen.append(fd)
            if len(seen) == 2:
                raise KeyboardInterrupt
            fsync(fd)
        with patch("os.fsync", side_effect=killed), self.assertRaises(KeyboardInterrupt):
            reserve(self.home, self.admission_id(), "fixture-game")
        self.assertEqual(json.loads(self.counter().read_text())["total"], 1)
        self.assertEqual(sent(), 0)
        call = {"admission_id": self.admission_id(), "body": self.seat_body()}
        self.assertEqual(self.seat_run(call)["status"], "completed")
        self.assertEqual(self.seat_run(call), {"error": "run_limit"})
        self.assertEqual(self.counter(".lock").read_bytes(), b"1")
        self.assertEqual(sent(), 1)

    def test_replaced_lock_is_refused_while_waiting(self):
        reserve = self.main.__globals__["reserve_seat_attempt"]
        self.assertIsNone(reserve(self.home, self.admission_id(), "fixture-game"))
        flock = fcntl.flock

        def replaced(fd, operation):
            flock(fd, operation)
            self.counter(".lock").unlink()
            self.counter(".lock").write_text("")

        with patch("fcntl.flock", side_effect=replaced), self.assertRaises(ValueError) as caught:
            reserve(self.home, self.admission_id(), "fixture-game")
        self.assertIn("replaced", str(caught.exception))
        self.assertEqual(json.loads(self.counter().read_text())["total"], 1)

    def test_eight_first_uses_at_once_share_one_new_counter(self):
        self.admission["max_requests"] = self.admission["max_requests_per_game"] = 3
        self.admission_path.write_text(json.dumps(self.admission))
        sent = self.counting_transport()
        call = {"admission_id": self.admission_id(), "body": self.seat_body()}
        entry = self.seat_subprocess()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.seat_run(call, entry), range(8)))
        self.assertEqual(sum(reply.get("status") == "completed" for reply in results), 3)
        self.assertEqual(results.count({"error": "run_limit"}), 5)
        self.assertEqual(sent(), 3)

    def provider_error(self, status, detail, headers=None):
        body = json.dumps({"error": detail}).encode()
        self.seat_transport("    from email.message import Message\n"
                            "    headers = Message()\n"
                            f"    for key, value in {headers or {}!r}.items(): headers[key] = value\n"
                            f"    raise urllib.error.HTTPError(url, {status}, 'fixture', headers, io.BytesIO({body!r}))\n")
        return self.seat_call(self.seat_body())

    def test_exhausted_credit_and_spend_limits_are_final(self):
        self.admission["max_requests"] = self.admission["max_requests_per_game"] = 20
        self.admission_path.write_text(json.dumps(self.admission))
        for detail in ({"code": "organization_spend_limit_exceeded"}, {"code": "project_spend_limit_exceeded"},
                       {"code": "api_key_spend_limit_exceeded"}, {"code": "organization_usage_limit_exceeded"},
                       {"code": None, "type": "insufficient_quota"}):
            with self.subTest(detail=detail):
                self.assertEqual(self.provider_error(429, detail), {"error": "credit_balance_exhausted"})
        self.assertEqual(self.provider_error(404, {"code": "model_not_found"}), {"error": "model_unavailable"})
        self.assertEqual(self.provider_error(401, {"code": "invalid_api_key"}), {"error": "provider_unavailable"})

    def test_provider_retry_instruction_is_passed_on(self):
        self.admission["max_requests"] = self.admission["max_requests_per_game"] = 20
        self.admission_path.write_text(json.dumps(self.admission))
        slow = {"code": "slow_down", "type": "rate_limit_error"}
        for headers, hint in (({"Retry-After": "7"}, {"retry_after_ms": 7001}),
                              ({"Retry-After": "7", "Retry-After-Ms": "250"}, {"retry_after_ms": 251}),
                              ({"x-should-retry": "false"}, {"retry": False}),
                              ({"Retry-After": "9e99"}, {"retry": False}),
                              ({"Retry-After": "nan"}, {}), ({"Retry-After": "soon"}, {})):
            with self.subTest(headers=headers):
                self.assertEqual(self.provider_error(503, slow, headers), {"error": "provider_transient", **hint})
        later = formatdate(time.time() + 30, usegmt=True)
        self.assertTrue(25_000 < self.provider_error(429, slow, {"Retry-After": later})["retry_after_ms"] <= 30_001)

    def test_reply_cut_off_in_its_body_is_transient(self):
        for effect in ("    import http.client; raise http.client.IncompleteRead(b'{', 20)\n",
                       "    import http.client; raise http.client.RemoteDisconnected('gone')\n",
                       "    import json; return json.loads('{\"status\": \"compl')\n",
                       "    class Broken(io.BytesIO):\n"
                       "        def read(self, *_):\n"
                       "            import http.client; raise http.client.IncompleteRead(b'')\n"
                       "    raise urllib.error.HTTPError(url, 503, 'fixture', None, Broken())\n"):
            with self.subTest(effect=effect):
                self.seat_transport(effect)
                self.assertEqual(self.seat_call(self.seat_body()), {"error": "provider_transient"})
