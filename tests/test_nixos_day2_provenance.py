"""Verify the exact hosted signer and the independent local consumer."""
import copy
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml
from test_managed_nix import PRIOR, _native_evidence_fixture

from scripts import managed_nix
from scripts import nixos_day2_provenance as provenance

ROOT = Path(__file__).resolve().parents[1]
REPO = provenance.REPO


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        native, lifecycle = _native_evidence_fixture()
        self.receipt = managed_nix.make_native_build_receipt(native, lifecycle, native)
        self.raw = provenance._json_bytes(self.receipt)
        self.revision = self.receipt["source_revision"]
        self.closure = self.receipt["system_closure"]
        self.paths = {
            self.closure: {
                "narHash": native["closure"]["nar_hash"], "narSize": 10,
                "references": ["/nix/store/" + "a" * 32 + "-dependency"],
            },
            "/nix/store/" + "a" * 32 + "-dependency": {
                "narHash": "sha256-" + "B" * 43 + "=", "narSize": 2,
                "references": [],
            },
        }
        self.branch = {"protected": True, "commit": {"sha": self.revision}}
        self.run = {
            "id": 123, "run_attempt": 1, "head_sha": self.revision,
            "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
            "event": "merge_group", "workflow_id": provenance.WORKFLOW_ID,
            "path": provenance.WORKFLOW, "head_branch": "gh-readonly-queue/main/pr-1-" + "b" * 40,
            "status": "completed", "conclusion": "success",
        }
        self.runs = {"total_count": 1, "workflow_runs": [self.run]}
        jobs = []
        for i, name in enumerate(("detect", "nix", "live-system", "attest-day2"), 100):
            step = {"live-system": provenance.BUILD_STEP, "attest-day2": provenance.SIGN_STEP}.get(name)
            jobs.append({
                "id": i, "name": name, "head_sha": self.revision,
                "run_id": 123, "run_attempt": 1, "status": "completed",
                "conclusion": "skipped" if name == "nix" else "success",
                "steps": [{"name": step, "status": "completed", "conclusion": "success"}] if step else [],
            })
        self.jobs = {"total_count": 4, "jobs": jobs}
        self.calls = []
        self.report = None
        self.verified = None
        self.signed_material = None
        self.source = self.revision
        self.comparison = {
            "status": "ahead",
            "base_commit": {"sha": self.revision},
            "merge_base_commit": {"sha": self.revision},
        }

    def api(self, path):
        self.calls.append(path)
        if path.endswith("branches/main"):
            return copy.deepcopy(self.branch)
        if "/compare/" in path:
            return copy.deepcopy(self.comparison)
        if path.endswith("per_page=100") and "/jobs?" in path:
            return copy.deepcopy(self.jobs)
        return copy.deepcopy(self.runs)

    def attest(self, material, predicate):
        self.report = json.loads(material)
        if self.signed_material is not None and self.signed_material != material:
            raise provenance.ProvenanceError("subject digest mismatch")
        if self.verified is None:
            self.verified = [{
                "verificationResult": {"statement": {
                    "predicateType": provenance.PREDICATE,
                    "predicate": copy.deepcopy(predicate),
                }},
            }]
        return self.verified

    def verify(self, **kwargs):
        return provenance.verify(
            self.raw, api=self.api, path_info=lambda _: self.paths,
            embedded_revision=lambda _: self.source, attest=self.attest, **kwargs,
        )

    def activation_authority(self, **overrides):
        authority = {
            "schema_version": 1,
            "kind": "heim_pc.nixos_activation_authority",
            "effect_class": "activation",
            "mode": "next-boot",
            "source_revision": self.revision,
            "system_closure": self.closure,
            "target": "host:heim-pc",
            "build_receipt_sha256": managed_nix.sha256_json(self.receipt),
            "prior_closure": PRIOR,
            "recovery_path": "retain-approved-and-recovery",
            "issued_at": "2026-09-04T07:00:00Z",
            "expires_at": "2026-09-04T08:00:00Z",
        }
        authority.update(overrides)
        return authority

    def prepare_activation(self, authority=None, **overrides):
        value = self.activation_authority() if authority is None else authority
        arguments = {
            "expected_authority_sha256": managed_nix.sha256_json(value),
            "expected_target": "host:heim-pc",
            "now": lambda: "2026-09-04T07:30:00Z",
            "api": self.api,
            "path_info": lambda _: self.paths,
            "embedded_revision": lambda _: self.source,
            "attest": self.attest,
        }
        arguments.update(overrides)
        return provenance.prepare_verified_activation_request(
            self.raw, provenance._json_bytes(value), **arguments
        )

    def test_prepared_request_reuses_executor_contract_and_exact_provenance(self):
        value = self.activation_authority()
        request, verified = self.prepare_activation(value)
        self.assertEqual(
            {"expected_build_receipt_sha256", "expected_authority_sha256",
             "expected_plan_sha256", "expected_target", "request_bundle"},
            set(request),
        )
        files = request["request_bundle"]
        self.assertEqual({"build-receipt.json", "authority.json", "plan.json"}, set(files))
        self.assertEqual(self.receipt, files["build-receipt.json"])
        self.assertEqual(value, files["authority.json"])
        for name, argument in (
            ("build-receipt.json", "expected_build_receipt_sha256"),
            ("authority.json", "expected_authority_sha256"),
            ("plan.json", "expected_plan_sha256"),
        ):
            self.assertEqual(managed_nix.sha256_json(files[name]), request[argument])
        self.assertEqual(provenance._sha(self.raw), verified["build_receipt_sha256"])
        self.assertNotEqual(verified["build_receipt_sha256"], request["expected_build_receipt_sha256"])
        self.assertFalse(verified["activation_authorized"])
        self.assertEqual(
            files["plan.json"],
            managed_nix.authorize_activation_plan_execution(
                files["build-receipt.json"], files["authority.json"], files["plan.json"],
                expected_authority_sha256=request["expected_authority_sha256"],
                expected_target=request["expected_target"], now="2026-09-04T07:30:00Z",
            ),
        )

    def test_preparation_does_not_invent_external_authority_or_target(self):
        for overrides in (
            {"expected_authority_sha256": "f" * 64},
            {"expected_target": "host:other"},
            {"now": lambda: "2026-09-04T08:00:00Z"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(managed_nix.ManagedNixError):
                self.prepare_activation(**overrides)
        self.assertEqual([], self.calls)

    def test_preparation_rejects_wrong_build_binding_and_boot_mode_before_proof(self):
        for value in (
            self.activation_authority(build_receipt_sha256="f" * 64),
            self.activation_authority(mode="test"),
            self.activation_authority(source_revision="f" * 40),
        ):
            with self.subTest(authority=value), self.assertRaises(managed_nix.ManagedNixError):
                self.prepare_activation(value)
        self.assertEqual([], self.calls)

    def test_preparation_requires_fresh_independent_proof(self):
        self.branch["protected"] = False
        with self.assertRaisesRegex(provenance.ProvenanceError, "protected main"):
            self.prepare_activation()
        self.branch["protected"] = True
        self.signed_material = b"not the signed subject"
        with self.assertRaisesRegex(provenance.ProvenanceError, "subject digest"):
            self.prepare_activation()

    def test_preparation_rechecks_authority_after_verification(self):
        times = iter(("2026-09-04T07:59:59Z", "2026-09-04T08:00:00Z"))
        with self.assertRaisesRegex(managed_nix.ManagedNixError, "expired"):
            self.prepare_activation(now=lambda: next(times))
        self.assertIsNotNone(self.report)

    def test_preparation_never_accepts_precomputed_caller_provenance(self):
        result = self.verify()
        with self.assertRaises(TypeError):
            self.prepare_activation(verified_provenance=result)

    def test_exact_signed_observation_binds_local_receipt_without_activation_authority(self):
        result = self.verify()
        self.assertEqual(self.revision, result["source_revision"])
        self.assertEqual(self.closure, result["system_closure"])
        self.assertEqual(provenance._sha(self.raw), result["build_receipt_sha256"])
        self.assertEqual(2, result["closure_path_count"])
        self.assertEqual(102, result["build_job_id"])
        self.assertEqual(103, result["attestation_job_id"])
        self.assertFalse(result["activation_authorized"])
        self.assertFalse(self.report["activation_authorized"])
        self.assertEqual(self.calls[0], self.calls[-1])

    def test_booted_ancestor_reverification_does_not_weaken_staging(self):
        head = "c" * 40
        self.branch["commit"]["sha"] = head
        with self.assertRaisesRegex(provenance.ProvenanceError, "protected main"):
            self.verify()
        with self.assertRaisesRegex(provenance.ProvenanceError, "protected main"):
            self.prepare_activation()
        self.assertFalse(any("/compare/" in call for call in self.calls))
        self.calls.clear()
        verified = self.verify(booted_closure=self.closure)
        self.assertEqual(self.revision, verified["source_revision"])
        self.assertFalse(verified["activation_authorized"])
        endpoint = f"repos/{REPO}/compare/{self.revision}...{head}"
        self.assertEqual(2, self.calls.count(endpoint))

    def test_booted_ancestor_rejects_nonbooted_unprotected_or_unmerged(self):
        self.branch["commit"]["sha"] = "c" * 40
        with self.assertRaisesRegex(provenance.ProvenanceError, "booted closure"):
            self.verify(booted_closure=PRIOR)
        self.branch["protected"] = False
        with self.assertRaisesRegex(provenance.ProvenanceError, "protected main"):
            self.verify(booted_closure=self.closure)
        self.branch["protected"] = True
        for changes in (
            {"status": "diverged"}, {"status": "behind"},
            {"base_commit": {"sha": "d" * 40}},
            {"merge_base_commit": {"sha": "d" * 40}},
        ):
            with self.subTest(changes=changes):
                original = self.comparison
                self.comparison = {**original, **changes}
                with self.assertRaisesRegex(provenance.ProvenanceError, "protected main"):
                    self.verify(booted_closure=self.closure)
                self.comparison = original

    def test_booted_ancestor_rechecks_protected_ancestry_after_signature(self):
        self.branch["commit"]["sha"] = "c" * 40
        original_attest = self.attest

        def attest(material, predicate):
            result = original_attest(material, predicate)
            self.comparison["merge_base_commit"]["sha"] = "d" * 40
            return result

        self.attest = attest
        with self.assertRaisesRegex(provenance.ProvenanceError, "changed during"):
            self.verify(booted_closure=self.closure)

    def test_live_booted_ancestor_rejects_boot_identity_drift(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_bytes(self.raw)
            with patch.object(provenance, "_boot_identity",
                              side_effect=[(self.closure, "boot-a"), (self.closure, "boot-b")]), \
                 patch.object(provenance, "_live_readers", return_value={
                     "api": self.api, "path_info": lambda _: self.paths,
                     "embedded_revision": lambda _: self.source, "attest": self.attest,
                 }):
                with self.assertRaisesRegex(provenance.ProvenanceError, "boot identity changed"):
                    provenance.verify_live(path, booted_ancestor=True)

    def test_main_dispatch_recovers_after_documentation_only_group(self):
        old = copy.deepcopy(self.run)
        self.run.update(id=124, event="workflow_dispatch", head_branch="main")
        self.runs = {"total_count": 2, "workflow_runs": [old, self.run]}
        for job in self.jobs["jobs"]:
            job["run_id"] = 124
        result = self.verify()
        self.assertEqual(124, result["run_id"])
        self.assertEqual("refs/heads/main",
                         self.verified[0]["verificationResult"]["statement"]["predicate"]["source_ref"])
        self.assertFalse(result["activation_authorized"])
        # The existing optional manual proof matrix may also complete; it is
        # not required for the explicit Day2-only on-demand dispatch.
        self.jobs["jobs"][1]["conclusion"] = "success"
        self.assertEqual(124, self.verify()["run_id"])

    def test_dispatch_from_non_main_or_unsigned_is_not_provenance(self):
        self.run.update(event="workflow_dispatch", head_branch="topic")
        with self.assertRaises(provenance.ProvenanceError):
            self.verify()
        self.run["head_branch"] = "main"
        self.jobs["jobs"][3]["conclusion"] = "skipped"
        with self.assertRaises(provenance.ProvenanceError):
            self.verify()

    def test_rejects_source_or_run_mismatch(self):
        for field, value in (
            ("event", "pull_request"), ("head_sha", "c" * 40),
            ("workflow_id", 9), ("head_branch", "main"), ("conclusion", "failure"),
            ("head_repository", {"full_name": "other/repo"}),
        ):
            with self.subTest(field=field):
                old = self.run[field]
                self.run[field] = value
                with self.assertRaises(provenance.ProvenanceError):
                    self.verify()
                self.run[field] = old

    def test_rejects_incomplete_jobs_or_unsigned_log(self):
        self.jobs["jobs"].pop()
        self.jobs["total_count"] = 3
        with self.assertRaisesRegex(provenance.ProvenanceError, "job set"):
            self.verify()
        self.assertIsNone(self.report)

    def test_rejects_skipped_signer_and_foreign_attempt(self):
        for field, value in (("conclusion", "skipped"), ("run_attempt", 2)):
            with self.subTest(field=field):
                job = self.jobs["jobs"][3]
                old = job[field]
                job[field] = value
                with self.assertRaises(provenance.ProvenanceError):
                    self.verify()
                job[field] = old

    def test_rejects_unprotected_or_changed_main(self):
        self.branch["protected"] = False
        with self.assertRaisesRegex(provenance.ProvenanceError, "protected main"):
            self.verify()

    def test_rejects_mismatched_local_revision_or_nar(self):
        self.source = "c" * 40
        with self.assertRaisesRegex(provenance.ProvenanceError, "source revision"):
            self.verify()
        self.source = self.revision
        self.paths[self.closure]["narHash"] = "sha256-" + "C" * 43 + "="
        with self.assertRaisesRegex(provenance.ProvenanceError, "NAR hash"):
            self.verify()

    def test_rejects_transitive_manifest_drift(self):
        self.verify()
        self.signed_material = provenance._json_bytes(self.report)
        self.paths["/nix/store/" + "a" * 32 + "-dependency"]["narSize"] += 1
        with self.assertRaisesRegex(provenance.ProvenanceError, "subject digest"):
            self.verify()

    def test_rejects_wrong_or_ambiguous_verified_predicate(self):
        self.verify()
        original = copy.deepcopy(self.verified)
        for field, value in (("run_id", 124), ("activation_authorized", True),
                             ("observation_sha256", "d" * 64), ("schema_version", True)):
            with self.subTest(field=field):
                self.verified = copy.deepcopy(original)
                self.verified[0]["verificationResult"]["statement"]["predicate"][field] = value
                with self.assertRaisesRegex(provenance.ProvenanceError, "unique exact"):
                    self.verify()
        self.verified = original + copy.deepcopy(original)
        with self.assertRaisesRegex(provenance.ProvenanceError, "unique exact"):
            self.verify()

    def test_actual_producer_output_reaches_signing_job(self):
        workflow_text = (ROOT / provenance.WORKFLOW).read_text()
        workflow = yaml.safe_load(workflow_text)
        self.assertEqual(
            "$" + "{{ steps.live-build.outputs.observation }}",
            workflow["jobs"]["live-system"]["outputs"]["observation"],
        )
        self.assertEqual(
            "$" + "{{ needs.live-system.outputs.observation }}",
            workflow["jobs"]["attest-day2"]["steps"][0]["env"]["OBSERVATION"],
        )
        start = workflow_text.index("          # A wrong embedded revision")
        script = textwrap.dedent(workflow_text[start:])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            revision_file = Path(directory) / "etc/heim-pc/source-revision"
            revision_file.parent.mkdir(parents=True)
            revision_file.write_text(self.revision + "\n")
            # Exercise the actual shell environment transfer; the stub stands
            # in only for the already separately tested path-info producer.
            stub = (
                'python3() { test "$DAY2_OBSERVATION_OUTPUT" = "$GITHUB_OUTPUT" '
                '&& printf "observation=transferred\\n" >> "$DAY2_OBSERVATION_OUTPUT"; }\n'
            )
            result = subprocess.run(
                ["bash", "-eu", "-o", "pipefail", "-c", stub + script],
                check=False,
                env=dict(os.environ, closure=directory, EXPECTED_SOURCE_REVISION=self.revision,
                         GITHUB_OUTPUT=str(output)), capture_output=True, text=True,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("observation=transferred\n", output.read_text())
            self.assertNotIn("::warning::", result.stdout)

    def test_hosted_signer_exact_script_matches_consumer(self):
        self.verify()
        workflow = yaml.safe_load((ROOT / provenance.WORKFLOW).read_text())
        signer = workflow["jobs"]["attest-day2"]
        build = workflow["jobs"]["live-system"]
        self.assertEqual("live-system", signer["needs"])
        self.assertIn("github.event_name == 'merge_group'", signer["if"])
        self.assertIn("github.event.merge_group.base_ref == 'refs/heads/main'", signer["if"])
        self.assertIn("github.event_name == 'workflow_dispatch'", signer["if"])
        self.assertIn("github.ref == 'refs/heads/main'", signer["if"])
        self.assertIn("!inputs.day2_provenance_only", workflow["jobs"]["nix"]["if"])
        # PyYAML's YAML 1.1 parser treats the unquoted 'on' key as True.
        event_config = workflow.get("on", workflow.get(True))
        self.assertFalse(event_config["workflow_dispatch"]["inputs"]["day2_provenance_only"]["default"])
        self.assertNotIn("id-token", build["permissions"])
        self.assertNotIn("attestations", build["permissions"])
        self.assertEqual("write", signer["permissions"]["id-token"])
        self.assertEqual("write", signer["permissions"]["attestations"])
        self.assertEqual(provenance.PREDICATE, signer["steps"][1]["with"]["predicate-type"])
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", "-eu", "-o", "pipefail", "-c", signer["steps"][0]["run"]],
                check=False,
                env=dict(os.environ, OBSERVATION=json.dumps(self.report),
                         RUNNER_TEMP=directory, GITHUB_SHA=self.revision,
                         GITHUB_REF="refs/heads/" + self.run["head_branch"],
                         GITHUB_EVENT_NAME="merge_group",
                         GITHUB_RUN_ID=str(self.run["id"]), GITHUB_RUN_ATTEMPT="1"),
                capture_output=True, text=True,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            material = (Path(directory) / "day2-build-observation.json").read_bytes()
            predicate = json.loads((Path(directory) / "day2-build-predicate.json").read_bytes())
            self.assertEqual(provenance._json_bytes(self.report), material)
            self.assertEqual(provenance._predicate(self.run, material), predicate)
            bad = dict(self.report, source_revision="e" * 40)
            result = subprocess.run(
                ["bash", "-eu", "-o", "pipefail", "-c", signer["steps"][0]["run"]],
                check=False,
                env=dict(os.environ, OBSERVATION=json.dumps(bad),
                         RUNNER_TEMP=directory, GITHUB_SHA=self.revision,
                         GITHUB_REF="refs/heads/" + self.run["head_branch"],
                         GITHUB_EVENT_NAME="merge_group",
                         GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1"),
                capture_output=True, text=True,
            )
            self.assertNotEqual(0, result.returncode)

            # Exercise the actual on-demand signer script, not a separate
            # reconstruction of its source/event/ref policy.
            self.run.update(id=124, event="workflow_dispatch", head_branch="main")
            for event, ref, expected in (
                ("workflow_dispatch", "refs/heads/main", 0),
                ("workflow_dispatch", "refs/heads/topic", 1),
                ("pull_request", "refs/heads/main", 1),
                ("merge_group", "refs/heads/main", 1),
            ):
                with self.subTest(event=event, ref=ref):
                    result = subprocess.run(
                        ["bash", "-eu", "-o", "pipefail", "-c", signer["steps"][0]["run"]],
                        check=False,
                        env=dict(os.environ, OBSERVATION=json.dumps(self.report),
                                 RUNNER_TEMP=directory, GITHUB_SHA=self.revision,
                                 GITHUB_EVENT_NAME=event, GITHUB_REF=ref,
                                 GITHUB_RUN_ID="124", GITHUB_RUN_ATTEMPT="1"),
                        capture_output=True, text=True,
                    )
                    self.assertEqual(expected, result.returncode, result.stderr)
                    if expected == 0:
                        predicate = json.loads((Path(directory) / "day2-build-predicate.json").read_bytes())
                        self.assertEqual(provenance._predicate(self.run, material), predicate)
