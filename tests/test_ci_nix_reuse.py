"""Exercise the exact Main reuse selector, not a copy of its logic."""
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
REPO = "heimgewebe/heim-pc"
SHA = "a" * 40
BUILD = "Build deployed live closure and execute both systemd VM proofs"
STEP_NAMES = (
    "Verify source identity",
    "Check canonical lock projection",
    "Evaluate live trust and lifecycle contracts",
    BUILD,
)


def proof():
    run = {
        "id": 123, "run_attempt": 1, "head_sha": SHA,
        "repository": {"full_name": REPO},
        "head_repository": {"full_name": REPO},
        "event": "merge_group", "workflow_id": 351684660,
        "path": ".github/workflows/heim-pc-nix.yml",
        "head_branch": "gh-readonly-queue/main/pr-1-" + "b" * 40,
        "status": "completed", "conclusion": "success",
    }
    jobs = [
        {
            "name": name, "head_sha": SHA, "run_id": 123, "run_attempt": 1,
            "status": "completed",
            "conclusion": "skipped" if name == "nix" else "success",
            "steps": [
                {"name": step, "status": "completed", "conclusion": "success"}
                for step in STEP_NAMES
            ] if name == "live-system" else [],
        }
        for name in ("detect", "live-system", "nix")
    ]
    return {"total_count": 1, "workflow_runs": [run]}, {"total_count": 3, "jobs": jobs}


class ExactMergeGroupReuseTests(unittest.TestCase):
    def select(self, runs, jobs, *, event="push", repo=REPO,
               ref="refs/heads/main", sha=SHA, failed=False):
        workflow = (ROOT / ".github/workflows/heim-pc-nix.yml").read_text()
        selector = workflow.split("- name: Select exact merge-group build reuse\n", 1)[1]
        script = textwrap.dedent(selector.split("\n      - name:", 1)[0].split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            responses = [
                subprocess.CompletedProcess([], 0, r if isinstance(r, str) else json.dumps(r), "")
                for r in (runs, jobs)
            ]
            with patch.dict(os.environ, {
                "EVENT_NAME": event, "REPOSITORY": repo, "REF_NAME": ref,
                "HEAD_SHA": sha, "GITHUB_OUTPUT": str(output),
            }), patch("subprocess.run", side_effect=(
                subprocess.TimeoutExpired("gh", 10) if failed else responses
            )) as api, patch("sys.stdout", new_callable=io.StringIO):
                exec(compile(script, "<workflow reuse selector>", "exec"), {})
            return output.read_text().strip(), [call.args[0] for call in api.call_args_list]

    def test_complete_exact_full_group(self):
        result, calls = self.select(*proof())
        self.assertEqual("reuse=true", result)
        self.assertEqual([
            ["gh", "api", f"repos/{REPO}/actions/runs?head_sha={SHA}&per_page=30"],
            ["gh", "api", f"repos/{REPO}/actions/runs/123/attempts/1/jobs?per_page=100"],
        ], calls)

    def test_never_reuse_other_contexts(self):
        for kwargs in (
            {"event": "pull_request"}, {"event": "merge_group"},
            {"event": "workflow_dispatch"}, {"repo": "other/heim-pc"},
            {"ref": "refs/heads/topic"}, {"sha": "invalid"},
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(("reuse=false", []), self.select(*proof(), **kwargs))

    def test_wrong_run_or_incomplete_inventory_falls_back(self):
        mutations = {
            "head_sha": "c" * 40, "repository": {"full_name": "other/repo"},
            "head_repository": {"full_name": "other/repo"}, "event": "push",
            "workflow_id": 1, "path": ".github/workflows/other.yml",
            "head_branch": "gh-readonly-queue/other/pr-1", "status": "in_progress",
            "conclusion": "failure", "id": True, "run_attempt": 0,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                runs, jobs = proof()
                runs["workflow_runs"][0][field] = value
                self.assertEqual("reuse=false", self.select(runs, jobs)[0])
        runs, jobs = proof()
        runs["total_count"] = 2
        self.assertEqual("reuse=false", self.select(runs, jobs)[0])
        runs, jobs = proof()
        runs["workflow_runs"].append(copy.deepcopy(runs["workflow_runs"][0]))
        runs["total_count"] = 2
        self.assertEqual("reuse=false", self.select(runs, jobs)[0])
        self.assertEqual("reuse=false", self.select("invalid JSON", jobs)[0])
        self.assertEqual("reuse=false", self.select(*proof(), failed=True)[0])

    def test_skipped_failed_missing_or_ambiguous_build_is_not_proof(self):
        for field, value in (
            ("head_sha", "c" * 40), ("run_id", 124), ("run_attempt", 2),
            ("status", "in_progress"), ("conclusion", "failure"),
        ):
            with self.subTest(field=field):
                runs, jobs = proof()
                jobs["jobs"][1][field] = value
                self.assertEqual("reuse=false", self.select(runs, jobs)[0])
        for outcome in ("skipped", "failure", "cancelled"):
            with self.subTest(outcome=outcome):
                runs, jobs = proof()
                jobs["jobs"][1]["steps"][-1]["conclusion"] = outcome
                self.assertEqual("reuse=false", self.select(runs, jobs)[0])
        for operation in ("missing", "duplicate", "truncated", "missing-job", "detect-failed"):
            with self.subTest(operation=operation):
                runs, jobs = proof()
                if operation == "missing":
                    jobs["jobs"][1]["steps"].pop()
                elif operation == "duplicate":
                    jobs["jobs"][1]["steps"].append(copy.deepcopy(jobs["jobs"][1]["steps"][-1]))
                elif operation == "truncated":
                    jobs["total_count"] = 4
                elif operation == "missing-job":
                    jobs["jobs"].pop()
                    jobs["total_count"] = 2
                else:
                    jobs["jobs"][0]["conclusion"] = "failure"
                self.assertEqual("reuse=false", self.select(runs, jobs)[0])

    def test_every_job_identity_and_optional_nix_conclusion(self):
        for job_index in (0, 1, 2):
            for field, value in (
                ("head_sha", "c" * 40), ("run_id", 124), ("run_attempt", 2),
                ("status", "in_progress"),
            ):
                with self.subTest(job=job_index, field=field):
                    runs, jobs = proof()
                    jobs["jobs"][job_index][field] = value
                    self.assertEqual("reuse=false", self.select(runs, jobs)[0])
        for conclusion in ("success", "failure", "cancelled"):
            with self.subTest(nix_conclusion=conclusion):
                runs, jobs = proof()
                jobs["jobs"][2]["conclusion"] = conclusion
                self.assertEqual("reuse=false", self.select(runs, jobs)[0])

    def test_microvm_eval_preserves_existing_step_and_fails_closed(self):
        workflow = (ROOT / ".github/workflows/heim-pc-nix.yml").read_text()
        step = workflow.split("- name: Evaluate live trust and lifecycle contracts\n", 1)[1]
        step = step.split("\n      - name:", 1)[0]
        self.assertIn("needs.detect.result != 'success'", step)
        self.assertIn("needs.detect.outputs.control_changed != 'false'", step)
        self.assertIn("needs.detect.outputs.nix_changed != 'false'", step)
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        for evaluate, fail in (("false", False), ("true", False), ("true", True), ("", False)):
            with self.subTest(evaluate=evaluate, fail=fail):
                result = subprocess.run(
                    ["bash", "-eu", "-o", "pipefail", "-c",
                     'nix() { printf "%s\\n" "$*"; '
                     'if test "$FAIL_MICROVM" = yes && [[ "$*" == *agent-microvm.drvPath* ]]; '
                     'then return 19; fi; }\n' + script],
                    env=dict(os.environ, EVALUATE_MICROVM=evaluate,
                             FAIL_MICROVM="yes" if fail else "no"),
                    text=True, capture_output=True, check=False,
                )
                calls = result.stdout.splitlines()
                self.assertEqual(19 if fail else 0, result.returncode, result.stderr)
                self.assertEqual(2 if evaluate == "false" else 3, len(calls))
                self.assertIn("supply-chain-trust.drvPath", calls[0])
                self.assertIn("nix-lifecycle-contract.drvPath", calls[1])
                if evaluate != "false":
                    self.assertIn("eval --no-update-lock-file", calls[2])
                    self.assertIn("p.agent-microvm.drvPath", calls[2])
                    self.assertIn("p.agent-vsock-proof-microvm.drvPath", calls[2])
                    self.assertIn(".#packages.x86_64-linux", calls[2])
                    self.assertNotIn("build", calls[2])

    def test_fresh_checks_and_conservative_build_condition_remain(self):
        workflow = (ROOT / ".github/workflows/heim-pc-nix.yml").read_text()
        live = workflow.split("  live-system:\n", 1)[1]
        before, build = live.split("- name: " + BUILD, 1)
        for step in STEP_NAMES[:-1]:
            self.assertIn("- name: " + step, before)
        self.assertIn("actions: read", before)
        self.assertIn("steps.reuse.outputs.reuse != 'true' &&", build)
        self.assertIn("needs.detect.result != 'success'", build)
        self.assertIn("needs.detect.outputs.control_changed != 'false'", build)
        self.assertIn("needs.detect.outputs.nix_changed != 'false'", build)
        self.assertIn("systemd-analyze", build)
        self.assertIn("grabowski-headless-systemd-vm-proof", build)
        self.assertIn("nixer-headless-systemd-vm-proof", build)
        self.assertIn(".#checks.x86_64-linux.commonthing-recovery-systemd", build)


class BuildObservationTests(unittest.TestCase):
    @staticmethod
    def observation():
        workflow = (ROOT / ".github/workflows/heim-pc-nix.yml").read_text()
        start = workflow.index("          # A wrong embedded revision")
        return textwrap.dedent(workflow[start:].split("\n      - name:", 1)[0])

    def test_revision_integrity_is_not_optional_diagnostics(self):
        for revision, exit_code, expected, invoked in (
            (SHA, 0, "python-invoked", True),
            (SHA, 1, "::warning::CI build observation unavailable", True),
            ("b" * 40, 0, "::error::Built closure embedded revision mismatch", False),
            (None, 0, "::error::Built closure source revision unavailable", False),
        ):
            with self.subTest(revision=revision, exit_code=exit_code):
                with tempfile.TemporaryDirectory() as directory:
                    revision_file = Path(directory) / "etc/heim-pc/source-revision"
                    if revision is not None:
                        revision_file.parent.mkdir(parents=True)
                        revision_file.write_text(revision + "\n")
                    result = subprocess.run(
                        ["bash", "-eu", "-o", "pipefail", "-c",
                         'python3() { echo python-invoked; return "$OBSERVATION_EXIT"; }\n'
                         + self.observation()],
                        env=dict(os.environ, closure=directory,
                                 EXPECTED_SOURCE_REVISION=SHA,
                                 OBSERVATION_EXIT=str(exit_code)),
                        text=True, capture_output=True, check=False,
                    )
                self.assertEqual(0 if invoked else 1, result.returncode)
                self.assertIn(expected, result.stdout)
                self.assertEqual(invoked, "python-invoked" in result.stdout)
                if not invoked:
                    self.assertNotIn("::warning::", result.stdout)

    def test_actual_observation_payload(self):
        from scripts.nixos_production_install import closure_manifest_metadata

        script = self.observation().split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        closure = "/nix/store/" + "a" * 32 + "-system"
        nar_hash = "sha256-" + "A" * 43 + "="
        paths = {closure: {"narHash": nar_hash, "narSize": 10, "references": []}}
        with patch("sys.argv", ["-", closure, SHA]), patch(
            "subprocess.check_output", return_value=json.dumps(paths).encode()
        ) as path_info, patch("sys.stdout", new_callable=io.StringIO) as stdout:
            exec(compile(script, "<workflow build observation>", "exec"), {})
            marker, payload = stdout.getvalue().strip().split("=", 1)
        self.assertEqual("HEIM_PC_CI_BUILD_OBSERVATION_V1", marker)
        self.assertEqual({
            **closure_manifest_metadata(paths),
            "schema_version": 1,
            "kind": "heim_pc.ci_build_observation",
            "source_revision": SHA,
            "system_closure": closure,
            "nar_hash": nar_hash,
            "activation_authorized": False,
        }, json.loads(payload))
        path_info.assert_called_once_with(
            ["nix", "path-info", "--json", "--recursive", closure], timeout=120
        )


class QueueAdmissionTests(unittest.TestCase):
    BASE = "b" * 40

    @staticmethod
    def rules():
        identity = {
            "ruleset_id": 21590094,
            "ruleset_source_type": "Repository",
            "ruleset_source": REPO,
        }
        return [
            dict(identity, type="merge_queue", parameters={
                "grouping_strategy": "ALLGREEN", "merge_method": "MERGE",
            }),
            dict(identity, type="required_status_checks", parameters={
                "strict_required_status_checks_policy": True,
                "do_not_enforce_on_create": False,
                "required_status_checks": [
                    {"context": name, "integration_id": 15368}
                    for name in ("validate", "guard / verify", "smoke / verify", "live-system")
                ],
            }),
        ]

    def select(self, *, env=None, rules=None, base=None, diff_rc=0, failed=False,
               git_checkout=None):
        workflow = (ROOT / ".github/workflows/heim-pc-nix.yml").read_text()
        selector = workflow.split("- name: Select lightweight PR queue admission\n", 1)[1]
        script = textwrap.dedent(selector.split("\n  nix:", 1)[0].split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            variables = {
                "EVENT_NAME": "pull_request", "REPOSITORY": REPO, "BASE_REF": "main",
                "HEAD_REPOSITORY": REPO, "BASE_SHA": self.BASE, "HEAD_SHA": SHA,
                "GITHUB_OUTPUT": str(output),
            }
            variables.update(env or {})
            responses = [
                subprocess.CompletedProcess([], 0, json.dumps({
                    "object": {"sha": self.BASE if base is None else base}
                }), ""),
                subprocess.CompletedProcess([], diff_rc, "", ""),
                subprocess.CompletedProcess([], 0, json.dumps(
                    self.rules() if rules is None else rules
                ), ""),
            ]
            real_run = subprocess.run
            response_iter = iter(responses)

            def dispatch(argv, **kwargs):
                if failed:
                    raise subprocess.TimeoutExpired("gh", 10)
                response = next(response_iter)
                if git_checkout is not None and argv[0] == "git":
                    return real_run(argv, cwd=git_checkout, **kwargs)
                return response

            with patch.dict(os.environ, variables), patch(
                "subprocess.run", side_effect=dispatch
            ) as api, patch("sys.stdout", new_callable=io.StringIO):
                exec(compile(script, "<workflow admission selector>", "exec"), {})
            return output.read_text().strip(), [call.args[0] for call in api.call_args_list]

    def test_exact_queued_main_pr_admission(self):
        result, calls = self.select()
        self.assertEqual("admission=true", result)
        self.assertEqual([
            ["gh", "api", f"repos/{REPO}/git/ref/heads/main"],
            ["git", "diff", "--quiet", "--no-renames", self.BASE, SHA, "--",
             ".github/workflows", ".github/grabowski-required-checks.json",
             "scripts/ci", "tests/test_ci_nix_reuse.py", "tests/test_nix_changed.py"],
            ["gh", "api", f"repos/{REPO}/rules/branches/main?per_page=100"],
        ], calls)

    def test_squash_queue_admission(self):
        rules = self.rules()
        rules[0]["parameters"]["merge_method"] = "SQUASH"
        self.assertEqual("admission=true", self.select(rules=rules)[0])

    def test_never_admit_other_contexts(self):
        for env in (
            {"EVENT_NAME": "merge_group"}, {"EVENT_NAME": "push"},
            {"EVENT_NAME": "workflow_dispatch"}, {"REPOSITORY": "other/repo"},
            {"BASE_REF": "other"}, {"HEAD_REPOSITORY": "fork/repo"},
            {"BASE_SHA": "invalid"}, {"HEAD_SHA": "invalid"}, {"HEAD_SHA": self.BASE},
        ):
            with self.subTest(env=env):
                self.assertEqual(("admission=false", []), self.select(env=env))

    def test_base_control_and_api_failures_require_full_build(self):
        for kwargs in (
            {"base": "c" * 40}, {"diff_rc": 1}, {"diff_rc": 128}, {"failed": True},
            {"rules": []}, {"rules": {"bad": True}}, {"rules": [None]},
            {"rules": self.rules() * 50},
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual("admission=false", self.select(**kwargs)[0])

    def test_invalid_rules_require_full_build(self):
        for case in ("no-queue", "duplicate-queue", "no-checks", "wrong-id", "wrong-source",
                     "wrong-method", "wrong-grouping", "loose-checks", "creation-exempt",
                     "missing-check", "wrong-integration"):
            rules = self.rules()
            with self.subTest(case=case):
                if case == "no-queue":
                    rules.pop(0)
                elif case == "duplicate-queue":
                    rules.append(copy.deepcopy(rules[0]))
                elif case == "no-checks":
                    rules.pop(1)
                elif case == "wrong-id":
                    rules[0]["ruleset_id"] = 1
                elif case == "wrong-source":
                    rules[0]["ruleset_source"] = "other/repo"
                elif case == "wrong-method":
                    rules[0]["parameters"]["merge_method"] = "REBASE"
                elif case == "wrong-grouping":
                    rules[0]["parameters"]["grouping_strategy"] = "HEADGREEN"
                elif case == "loose-checks":
                    rules[1]["parameters"]["strict_required_status_checks_policy"] = False
                elif case == "creation-exempt":
                    rules[1]["parameters"]["do_not_enforce_on_create"] = True
                elif case == "missing-check":
                    rules[1]["parameters"]["required_status_checks"].pop()
                else:
                    rules[1]["parameters"]["required_status_checks"][-1]["integration_id"] = 1
                self.assertEqual("admission=false", self.select(rules=rules)[0])

    def test_actual_git_history_is_required_for_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "full"
            repo.mkdir()

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid",
                     "-c", "commit.gpgSign=false", *args], cwd=repo, text=True
                ).strip()

            git("init", "-q")
            (repo / "README.md").write_text("base\n")
            git("add", "README.md")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (repo / "flake.nix").write_text("{}\n")
            git("add", "flake.nix")
            git("commit", "-qm", "Nix change")
            head = git("rev-parse", "HEAD")
            env = {"BASE_SHA": base, "HEAD_SHA": head}
            self.assertEqual("admission=true", self.select(
                env=env, base=base, git_checkout=repo
            )[0])
            shallow = Path(directory) / "shallow"
            git("clone", "-q", "--depth=1", repo.as_uri(), str(shallow))
            self.assertEqual("admission=false", self.select(
                env=env, base=base, git_checkout=shallow
            )[0])

    def test_workflow_keeps_full_merge_group_and_fresh_checks(self):
        workflow = (ROOT / ".github/workflows/heim-pc-nix.yml").read_text()
        detect = workflow.split("  detect:\n", 1)[1].split("\n  nix:", 1)[0]
        live = workflow.split("  live-system:\n", 1)[1]
        before, admission = detect.split("- name: Select lightweight PR queue admission", 1)
        self.assertIn("fetch-depth: 0", before)
        self.assertIn("Verify detector source identity", before)
        self.assertIn("admission: ${{ steps.admission.outputs.admission }}", before)
        self.assertIn("github.event_name == 'pull_request'", admission)
        self.assertIn("steps.control.outputs.control_changed == 'false'", admission)
        self.assertIn("steps.changes.outputs.nix_changed == 'true'", admission)
        self.assertNotIn("Select lightweight PR queue admission", live)
        before_build, build = live.split("- name: " + BUILD, 1)
        self.assertIn("Evaluate live trust and lifecycle contracts", before_build)
        self.assertIn("(needs.detect.result != 'success' || needs.detect.outputs.admission != 'true') &&", build)


if __name__ == "__main__":
    unittest.main()
