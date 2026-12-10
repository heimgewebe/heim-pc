"""No-effect tests for the existing executor's exact manager dispatch."""
import io
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import test_nixos_day2_provenance as fixtures

from scripts import managed_nix
from scripts import nixos_day2_dispatch as dispatch
from scripts import nixos_day2_provenance as provenance


class ManagerDispatchTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ProvenanceTests()
        self.fixture.setUp()
        self.f = self.fixture
        self.readers = {
            "api": self.f.api,
            "path_info": lambda _: self.f.paths,
            "embedded_revision": lambda _: self.f.source,
            "attest": self.f.attest,
        }

    def prepare(self, authority=None, **overrides):
        authority = self.f.activation_authority() if authority is None else authority
        arguments = {
            "expected_authority_sha256": managed_nix.sha256_json(authority),
            "reserved_target": "host:heim-pc",
            "now": lambda: "2026-09-04T07:30:00Z",
        }
        arguments.update(overrides)
        with (
            patch.object(provenance, "_live_readers", return_value=self.readers),
            patch.object(dispatch, "_current_closure", return_value=authority["prior_closure"]),
            patch.object(dispatch, "_immutable_executable", side_effect=lambda path, _: str(path)),
        ):
            return dispatch.prepare_next_boot_dispatch(
                self.f.raw, provenance._json_bytes(authority), **arguments
            )

    def test_exact_verified_target_and_manager_lifecycle(self):
        result = self.prepare()
        self.assertEqual(self.f.calls[0], self.f.calls[-1])
        self.assertFalse(result["activation_authorized"])
        self.assertFalse(result["effect_started"])
        self.assertFalse(result["provenance"]["activation_authorized"])
        argv = result["argv"]
        self.assertEqual(str(Path(self.f.activation_authority()["prior_closure"]) / "sw/bin/systemd-run"), argv[0])
        self.assertEqual("/", result["cwd"])
        self.assertEqual(3600, result["timeout_seconds"])
        self.assertEqual(
            str(Path(self.f.closure) / "sw/bin/heim-pc-nixos-activation-executor"),
            argv[argv.index("--") + 1],
        )
        self.assertEqual(f"heim-pc-nixos-day2-{result['request_id']}.service", result["unit"])
        self.assertIn(f"--unit={result['unit']}", argv)
        for setting in (
            "Type=exec", "Slice=system.slice", "Restart=no", "KillMode=mixed",
            "RuntimeMaxSec=infinity", "TimeoutStopSec=infinity",
        ):
            self.assertIn("--property=" + setting, argv)
        files = json.loads(argv[argv.index("--request-bundle-json") + 1])
        self.assertEqual(self.f.receipt, files["build-receipt.json"])
        for name, flag in (
            ("build-receipt.json", "--expected-build-receipt-sha256"),
            ("authority.json", "--expected-authority-sha256"),
            ("plan.json", "--expected-plan-sha256"),
        ):
            self.assertEqual(managed_nix.sha256_json(files[name]), argv[argv.index(flag) + 1])
        self.assertEqual("host:heim-pc", argv[argv.index("--expected-target") + 1])
        readback = list(argv[:argv.index("--request-bundle-json")])
        readback[readback.index("execute-activation")] = "read-staging-receipt"
        self.assertEqual(readback, result["readback_argv"])
        self.assertNotIn("--request-bundle-json", result["readback_argv"])
        self.assertEqual(result["request_id"], self.prepare()["request_id"])

    def test_target_digest_expiry_and_provenance_rejected(self):
        for overrides in (
            {"reserved_target": "host:other"},
            {"expected_authority_sha256": "f" * 64},
            {"now": lambda: "2026-09-04T08:00:00Z"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(
                (managed_nix.ManagedNixError, provenance.ProvenanceError)
            ):
                self.prepare(**overrides)
        self.assertEqual([], self.f.calls)
        self.f.branch["protected"] = False
        with self.assertRaisesRegex(provenance.ProvenanceError, "protected main"):
            self.prepare()

    def test_no_caller_projected_proof_and_no_oversized_argv(self):
        with self.assertRaises(TypeError):
            self.prepare(verified_provenance={})
        with patch.object(dispatch, "MAX_ARGV_BYTES", 128):
            with self.assertRaisesRegex(provenance.ProvenanceError, "argv bound"):
                self.prepare()
        with patch.object(dispatch, "MAX_TARGET_BYTES", 128):
            with self.assertRaisesRegex(provenance.ProvenanceError, "target bound"):
                self.prepare()

    def test_unavailable_executable_does_not_make_dispatch(self):
        authority = self.f.activation_authority()
        with (
            patch.object(provenance, "_live_readers", return_value=self.readers),
            patch.object(dispatch, "_current_closure", return_value=authority["prior_closure"]),
            patch.object(dispatch, "_immutable_executable", side_effect=OSError("unavailable")),
        ):
            with self.assertRaisesRegex(OSError, "unavailable"):
                dispatch.prepare_next_boot_dispatch(
                    self.f.raw, provenance._json_bytes(authority),
                    expected_authority_sha256=managed_nix.sha256_json(authority),
                    reserved_target="host:heim-pc",
                    now=lambda: "2026-09-04T07:30:00Z",
                )


    def test_prior_closure_drift_rejects_before_executable_resolution(self):
        authority = self.f.activation_authority()
        with (
            patch.object(provenance, "_live_readers", return_value=self.readers),
            patch.object(dispatch, "_current_closure", return_value=self.f.closure),
            patch.object(dispatch, "_immutable_executable") as resolve,
        ):
            with self.assertRaisesRegex(provenance.ProvenanceError, "prior closure"):
                dispatch.prepare_next_boot_dispatch(
                    self.f.raw, provenance._json_bytes(authority),
                    expected_authority_sha256=managed_nix.sha256_json(authority),
                    reserved_target="host:heim-pc", now=lambda: "2026-09-04T07:30:00Z",
                )
            resolve.assert_not_called()


    def test_cli_preserves_raw_receipt_and_is_preparation_only(self):
        raw_receipt = " {\n  \"receipt\": true\n}\n"
        raw_authority = "{\"authority\": true}\n"
        request = {
            "receipt_text": raw_receipt,
            "authority_text": raw_authority,
            "expected_authority_sha256": "a" * 64,
            "reserved_target": "host:heim-pc",
        }
        result = {"activation_authorized": False, "effect_started": False}
        stdout = io.StringIO()
        with (
            patch("sys.argv", ["nixos_day2_dispatch.py"]),
            patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode()))),
            patch("sys.stdout", stdout),
            patch.object(dispatch, "prepare_next_boot_dispatch", return_value=result) as prepare,
        ):
            self.assertEqual(0, dispatch.main())
        prepare.assert_called_once()
        self.assertEqual((raw_receipt.encode(), raw_authority.encode()), prepare.call_args.args)
        self.assertEqual("a" * 64, prepare.call_args.kwargs["expected_authority_sha256"])
        self.assertEqual("host:heim-pc", prepare.call_args.kwargs["reserved_target"])
        self.assertEqual(result, json.loads(stdout.getvalue()))

    def test_cli_rejects_extra_fields_and_duplicate_keys_before_preparation(self):
        for raw in (b'{"receipt_text":"x","receipt_text":"y"}', b'{"activation_authorized":true}', b'[]'):
            with (
                self.subTest(raw=raw),
                patch("sys.argv", ["nixos_day2_dispatch.py"]),
                patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(raw))),
                patch("sys.stderr", io.StringIO()),
                patch.object(dispatch, "prepare_next_boot_dispatch") as prepare,
            ):
                self.assertEqual(1, dispatch.main())
                prepare.assert_not_called()


class PostbootDispatchTests(unittest.TestCase):
    """The root observer, not this compiler, establishes the boot proof."""

    def setUp(self):
        self.f = fixtures.ProvenanceTests()
        self.f.setUp()

    def staged(self):
        plan = "1" * 64
        receipt = {
            "schema_version": 1,
            "kind": "heim_pc.nixos_activation_runtime_execution_v1",
            "result": "executed", "operation": "activation", "mode": "next-boot",
            "target": "host:heim-pc", "next_boot_staged": True, "boot_proven": False,
            "system_closure": self.f.closure, "plan_sha256": plan,
            "request_id": "activate-" + plan[:48],
            "staging_boot_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }
        receipt["receipt_sha256"] = dispatch.executor._sha256_json(receipt)
        return receipt

    def observe(self, receipt=None, *, boot_ids=None, current=None, booted=None, **kwargs):
        receipt = self.staged() if receipt is None else receipt
        boot_ids = boot_ids or ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"] * 2
        arguments = {
            "expected_staging_receipt_sha256": managed_nix.sha256_json(receipt),
            "reserved_target": "host:heim-pc",
        }
        arguments.update(kwargs)
        with (
            patch.object(dispatch.executor, "_read_boot_id", side_effect=boot_ids),
            patch.object(dispatch, "_current_closure", return_value=current or self.f.closure),
            patch.object(dispatch.executor, "_resolve_link", return_value=booted or self.f.closure),
            patch.object(dispatch, "_immutable_executable", side_effect=lambda path, _: str(path)),
        ):
            return dispatch.prepare_postboot_observation_dispatch(
                provenance._json_bytes(receipt), **arguments
            )

    def test_exact_postboot_observer_from_retained_receipt(self):
        receipt = self.staged()
        result = self.observe(receipt)
        argv = result["argv"]
        self.assertEqual(receipt["request_id"], result["request_id"])
        self.assertEqual(str(Path(self.f.closure) / "sw/bin/systemd-run"), argv[0])
        self.assertEqual(
            str(Path(self.f.closure) / "sw/bin/heim-pc-nixos-activation-executor"),
            argv[argv.index("--") + 1],
        )
        self.assertEqual("observe-next-boot", argv[argv.index("--") + 2])
        self.assertEqual(managed_nix.sha256_json(receipt), argv[argv.index("--expected-staging-receipt-sha256") + 1])
        self.assertEqual({"staging-receipt.json": receipt}, json.loads(argv[argv.index("--request-bundle-json") + 1]))
        self.assertEqual("host:heim-pc", argv[argv.index("--expected-target") + 1])
        for nonclaim in ("activation_authorized", "effect_started",
                         "boot_identity_established", "persistent_promotion_authorized"):
            self.assertIs(result[nonclaim], False)

    def test_postboot_rejects_stale_boot_drift_and_wrong_closure(self):
        prior = self.f.activation_authority()["prior_closure"]
        for overrides in (
            {"boot_ids": ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"]},
            {"boot_ids": ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "cccccccc-cccc-cccc-cccc-cccccccccccc"]},
            {"current": prior}, {"booted": prior},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(provenance.ProvenanceError):
                self.observe(**overrides)

    def test_postboot_rejects_wrong_digest_target_and_request(self):
        for overrides in (
            {"expected_staging_receipt_sha256": "f" * 64},
            {"reserved_target": "host:other"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(
                (provenance.ProvenanceError, dispatch.executor.RuntimeExecutorError)
            ):
                self.observe(**overrides)
        for key, value in (("request_id", "activate-" + "2" * 48), ("boot_proven", True),
                           ("target", "host:other"), ("next_boot_staged", False)):
            receipt = self.staged()
            receipt[key] = value
            receipt.pop("receipt_sha256")
            receipt["receipt_sha256"] = dispatch.executor._sha256_json(receipt)
            with self.subTest(key=key), self.assertRaises(provenance.ProvenanceError):
                self.observe(receipt)
        receipt = self.staged()
        receipt["receipt_sha256"] = "f" * 64
        with self.assertRaisesRegex(provenance.ProvenanceError, "self digest"):
            self.observe(receipt)

    def test_postboot_cli_preserves_receipt_and_is_preparation_only(self):
        raw = " {\n  \"receipt\": true\n}\n"
        request = {"staging_receipt_text": raw, "expected_staging_receipt_sha256": "a" * 64,
                   "reserved_target": "host:heim-pc"}
        result = {"boot_identity_established": False, "effect_started": False}
        stdout = io.StringIO()
        with (
            patch("sys.argv", ["nixos_day2_dispatch.py", "prepare-observation"]),
            patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode()))),
            patch("sys.stdout", stdout),
            patch.object(dispatch, "prepare_postboot_observation_dispatch", return_value=result) as prepare,
        ):
            self.assertEqual(0, dispatch.main())
        prepare.assert_called_once_with(raw.encode(), expected_staging_receipt_sha256="a" * 64,
                                        reserved_target="host:heim-pc")
        self.assertEqual(result, json.loads(stdout.getvalue()))


class ApprovedPromotionDispatchTests(unittest.TestCase):
    def setUp(self):
        import test_nixos_day2_activation as activation_fixtures
        self.f = activation_fixtures
        self.build = self.f.build_receipt()
        self.boot_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        self.staging_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        plan_digest = "1" * 64
        candidate = "nixos-generation-42.conf"
        before = self.f.persistent_boot_state()
        after = dict(before, profile=self.f.CLOSURE, oneshot=candidate)
        state = dict(after, current=self.f.CLOSURE, booted=self.f.CLOSURE, oneshot=None)
        self.staging = {
            "schema_version": 1,
            "kind": "heim_pc.nixos_activation_runtime_execution_v1",
            "result": "executed", "operation": "activation", "mode": "next-boot",
            "target": dispatch.TARGET, "next_boot_staged": True, "boot_proven": False,
            "system_closure": self.f.CLOSURE, "prior_closure": self.f.PRIOR,
            "source_revision": self.f.REVISION, "plan_sha256": plan_digest,
            "build_receipt_sha256": managed_nix.sha256_json(self.build),
            "request_id": "activate-" + plan_digest[:48], "staging_boot_id": self.staging_id,
            "candidate_entry": candidate, "boot_state_before": before, "boot_state_after": after,
        }
        self.seal(self.staging)
        state_digest = dispatch.executor.persistent_state_sha256(target=dispatch.TARGET, boot_state=state)
        self.observation = {
            "schema_version": 1, "kind": "heim_pc.nixos_next_boot_observation_v1",
            "result": "observed", "request_id": self.staging["request_id"],
            "staging_request_id": self.staging["request_id"], "target": dispatch.TARGET,
            "staging_receipt_sha256": managed_nix.sha256_json(self.staging),
            "system_closure": self.f.CLOSURE, "staging_boot_id": self.staging_id,
            "observed_boot_id": self.boot_id, "boot_identity_established": True,
            "persistent_promotion_authorized": False, "selected_entry": candidate,
            "boot_state": state, "persistent_state_kind": dispatch.executor.PERSISTENT_STATE_KIND,
            "persistent_state_sha256": state_digest, "observed_at": self.f.NOW,
        }
        self.seal(self.observation)
        self.authority = dict(self.f.persistent_authority(self.build), target=dispatch.TARGET,
                              prior_persistent_state_sha256=state_digest)

    @staticmethod
    def seal(receipt):
        receipt.pop("receipt_sha256", None)
        receipt["receipt_sha256"] = managed_nix.sha256_json(receipt)

    def prepare(self, *, boot_ids=None, current=None, **overrides):
        kwargs = dict(
            expected_authority_sha256=managed_nix.sha256_json(self.authority),
            expected_source_artifact_sha256=self.f.SOURCE_ARTIFACT_DIGEST,
            expected_staging_receipt_sha256=managed_nix.sha256_json(self.staging),
            expected_observation_sha256=managed_nix.sha256_json(self.observation),
            reserved_target=dispatch.TARGET, now=lambda: self.f.NOW,
        )
        kwargs.update(overrides)
        with (
            patch.object(dispatch.executor, "_read_boot_id", side_effect=boot_ids or [self.boot_id]*2),
            patch.object(dispatch, "_current_closure", return_value=current or self.f.CLOSURE),
            patch.object(dispatch.executor, "_resolve_link", return_value=self.f.CLOSURE),
            patch.object(dispatch, "_immutable_executable", side_effect=lambda path, _: str(path)),
        ):
            return dispatch.prepare_approved_promotion_dispatch(
                *(provenance._json_bytes(x) for x in
                  (self.build, self.authority, self.staging, self.observation)), **kwargs
            )

    def test_exact_promotion_bundle_is_preparation_only(self):
        result = self.prepare()
        argv = result["argv"]
        self.assertEqual("execute-persistent-promotion", argv[argv.index("--")+2])
        expected_readback = argv[:argv.index("--request-bundle-json")]
        expected_readback[expected_readback.index("execute-persistent-promotion")] = "read-promotion-receipt"
        self.assertEqual(expected_readback, result["readback_argv"])
        self.assertNotIn("--request-bundle-json", result["readback_argv"])

        self.assertEqual(str(Path(self.f.CLOSURE)/"sw/bin/systemd-run"), argv[0])
        bundle = json.loads(argv[argv.index("--request-bundle-json")+1])
        self.assertEqual(self.staging, bundle["staging-receipt.json"])
        for name, flag in (("build-receipt.json", "--expected-build-receipt-sha256"),
                           ("authority.json", "--expected-authority-sha256"),
                           ("plan.json", "--expected-plan-sha256"),
                           ("staging-receipt.json", "--expected-staging-receipt-sha256")):
            self.assertEqual(managed_nix.sha256_json(bundle[name]), argv[argv.index(flag)+1])
        self.assertEqual(self.boot_id, argv[argv.index("--expected-observed-boot-id")+1])
        self.assertEqual(self.prepare()["request_id"], result["request_id"])
        for key in ("activation_authorized", "persistent_promotion_authorized",
                    "functional_acceptance_established", "effect_started"):
            self.assertIs(result[key], False)

    def test_rejects_external_digest_target_boot_and_freshness_mismatch(self):
        for overrides in (
            {"expected_authority_sha256": "f"*64},
            {"expected_source_artifact_sha256": "f"*64},
            {"expected_staging_receipt_sha256": "f"*64},
            {"expected_observation_sha256": "f"*64},
            {"reserved_target": "host:other"},
            {"boot_ids": [self.staging_id]},
            {"boot_ids": [self.boot_id, self.staging_id]},
            {"current": self.f.PRIOR},
            {"now": lambda: "2026-10-04T09:10:00Z"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(
                (provenance.ProvenanceError, dispatch.executor.RuntimeExecutorError,
                 managed_nix.ManagedNixError)
            ):
                self.prepare(**overrides)

    def test_rejects_resealed_wrong_observation_or_persistent_state(self):
        original = dict(self.observation)
        for key, value in (
            ("staging_request_id", "unrelated"),
            ("staging_receipt_sha256", "f"*64),
            ("selected_entry", "nixos-other.conf"),
            ("persistent_state_sha256", "f"*64),
            ("persistent_promotion_authorized", True),
        ):
            self.observation = dict(original, **{key: value})
            self.seal(self.observation)
            with self.subTest(key=key), self.assertRaises(provenance.ProvenanceError):
                self.prepare()

    def test_promotion_cli_does_not_accept_claimed_functional_acceptance(self):
        request = {
            "receipt_text": "{}", "authority_text": "{}", "staging_receipt_text": "{}",
            "observation_text": "{}", "expected_authority_sha256": "a"*64,
            "expected_source_artifact_sha256": "b"*64,
            "expected_staging_receipt_sha256": "c"*64, "expected_observation_sha256": "d"*64,
            "reserved_target": dispatch.TARGET, "functional_acceptance_established": True,
        }
        with (
            patch("sys.argv", ["nixos_day2_dispatch.py", "prepare-promotion"]),
            patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode()))),
            patch("sys.stderr", io.StringIO()),
            patch.object(dispatch, "prepare_approved_promotion_dispatch") as prepare,
        ):
            self.assertEqual(1, dispatch.main())
            prepare.assert_not_called()


    def promotion_receipt(self):
        plan = "3" * 64
        receipt = {
            "schema_version": 1, "kind": "heim_pc.nixos_activation_runtime_execution_v1",
            "result": "executed", "operation": "persistent-promotion",
            "mode": "boot-critical-approved", "target": dispatch.TARGET,
            "named_approved_promoted": True, "profile_mutated": False,
            "transaction_gc_roots_released": True, "plan_sha256": plan,
            "request_id": "promote-" + plan[:48], "system_closure": self.f.CLOSURE,
            "boot_id": self.boot_id,
        }
        self.seal(receipt)
        return receipt

    def promotion_readback(self, receipt=None, *, boot_ids=None, **overrides):
        receipt = self.promotion_receipt() if receipt is None else receipt
        kwargs = dict(expected_promotion_receipt_sha256=managed_nix.sha256_json(receipt),
                      expected_plan_sha256=receipt["plan_sha256"], reserved_target=dispatch.TARGET)
        kwargs.update(overrides)
        with (
            patch.object(dispatch.executor, "_read_boot_id", side_effect=boot_ids or [self.boot_id]*2),
            patch.object(dispatch, "_current_closure", return_value=self.f.CLOSURE),
            patch.object(dispatch.executor, "_resolve_link", return_value=self.f.CLOSURE),
            patch.object(dispatch, "_immutable_executable", side_effect=lambda path, _: str(path)),
        ):
            return dispatch.prepare_approved_promotion_observation_dispatch(
                provenance._json_bytes(receipt), **kwargs
            )

    def test_promotion_readback_binds_retained_receipt_and_distinct_request(self):
        receipt = self.promotion_receipt()
        result = self.promotion_readback(receipt)
        argv = result["argv"]
        self.assertEqual("observe-approved-promotion", argv[argv.index("--")+2])
        self.assertEqual(receipt, json.loads(argv[argv.index("--promotion-receipt-json")+1]))
        self.assertEqual(managed_nix.sha256_json(receipt),
                         argv[argv.index("--expected-promotion-receipt-sha256")+1])
        self.assertEqual(receipt["plan_sha256"], argv[argv.index("--expected-plan-sha256")+1])
        self.assertNotEqual(receipt["request_id"], result["request_id"])
        self.assertEqual(result["request_id"], self.promotion_readback(receipt)["request_id"])
        self.assertIs(result["effect_started"], False)
        self.assertIs(result["final_persistent_promotion_receipt_established"], False)

    def test_promotion_readback_rejects_mismatch_and_boot_drift(self):
        for overrides in (
            {"expected_plan_sha256": "f"*64},
            {"expected_promotion_receipt_sha256": "f"*64},
            {"reserved_target": "host:other"},
            {"boot_ids": [self.staging_id]},
            {"boot_ids": [self.boot_id, self.staging_id]},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(
                (provenance.ProvenanceError, dispatch.executor.RuntimeExecutorError)
            ):
                self.promotion_readback(**overrides)
        receipt = self.promotion_receipt()
        receipt["named_approved_promoted"] = False
        self.seal(receipt)
        with self.assertRaises(provenance.ProvenanceError):
            self.promotion_readback(receipt)

    def test_promotion_readback_cli_preserves_raw_receipt(self):
        raw = ' { "receipt": true } '
        request = dict(promotion_receipt_text=raw, expected_promotion_receipt_sha256="a"*64,
                       expected_plan_sha256="b"*64, reserved_target=dispatch.TARGET)
        result = {"effect_started": False}
        stdout = io.StringIO()
        with (
            patch("sys.argv", ["nixos_day2_dispatch.py", "prepare-promotion-observation"]),
            patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode()))),
            patch("sys.stdout", stdout),
            patch.object(dispatch, "prepare_approved_promotion_observation_dispatch",
                         return_value=result) as prepare,
        ):
            self.assertEqual(0, dispatch.main())
        prepare.assert_called_once_with(raw.encode(), expected_promotion_receipt_sha256="a"*64,
                                        expected_plan_sha256="b"*64, reserved_target=dispatch.TARGET)
        self.assertEqual(result, json.loads(stdout.getvalue()))


if __name__ == "__main__":
    unittest.main()
