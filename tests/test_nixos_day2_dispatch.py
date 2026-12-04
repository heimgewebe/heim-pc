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


if __name__ == "__main__":
    unittest.main()