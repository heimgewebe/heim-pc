import unittest
from unittest import mock

from scripts.ci import nix_changed


class T(unittest.TestCase):
    def test_relevant_paths_require_heavy_nix_ci(self):
        for path in (
            ".github/workflows/heim-pc-nix.yml",
            "config/home-hygiene.v1.json",
            "config/memory-pressure-guard.v1.json",
            "config/storage-pressure.v1.json",
            ".github/grabowski-required-checks.json",
            "scripts/ci/check_flake_lock.py",
            "config/managed-build.v1.json",
            "scripts/managed_nix.py",
            "tests/test_managed_nix.py",
            "tests/test_nixos_system_source.py",
            "flake.nix",
            "flake.lock",
            "nixos/system/flake.nix",
            "nixos/production/trust-contract-v1.json",
            "scripts/ci/check_pinned_nix_find_contract.py",
            "scripts/ci/nix_changed.py",
            "scripts/grabowski_memory_guard.py",
            "scripts/grabowski_source_pin.py",
            "scripts/home_hygiene.py",
            "scripts/managed_build.py",
            "scripts/memory_pressure_snapshot.py",
            "scripts/pytest_temp_gc.py",
            "scripts/storage_inventory.py",
            "scripts/storage_pressure_watch.py",
            "scripts/nixos_production_install.py",
            "scripts/ethernet_drop_diagnostics.py",
            "scripts/ethernet_drop_reasons.bt",
        ):
            with self.subTest(path=path):
                self.assertTrue(nix_changed.path_requires_nix(path))

    def test_direct_nixos_module_script_inputs_require_heavy_ci(self):
        # The detector runs from the trusted base, not from proposed code.
        # Keep its explicit path inventory aligned with direct module inputs.
        import re
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        pattern = re.compile(r"(?:\.\./)+scripts/([A-Za-z0-9_]+\.(?:py|bt))\b")
        inputs = set()
        for module in (root / "nixos/system").rglob("*.nix"):
            inputs.update("scripts/" + name for name in pattern.findall(
                module.read_text(encoding="utf-8")
            ))
        self.assertIn("scripts/incident_recorder.py", inputs)
        self.assertIn("scripts/network_link_diagnostics.py", inputs)
        self.assertIn("scripts/ethernet_drop_diagnostics.py", inputs)
        self.assertIn("scripts/ethernet_drop_reasons.bt", inputs)
        missing = sorted(path for path in inputs if not nix_changed.path_requires_nix(path))
        self.assertEqual(missing, [], "direct Nix module inputs missing from CI detector")

    def test_signed_cache_controls_cannot_skip_nix_ci(self):
        for path in (
            ".github/workflows/heim-pc-nix-cache-publish.yml",
            "scripts/ci/check_nix_cache_signature_rejection.sh",
            "tests/test_ci_nix_cache.py",
            "tests/test_nix_changed.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(nix_changed.path_requires_nix(path))
                self.assertTrue(nix_changed.changed_paths_require_nix([path]))

    def test_unrelated_paths_skip_heavy_nix_ci(self):
        for path in (
            "README.md",
            "architecture/runaway-guard.md",
            "tests/test_memory_pressure_guard.py",
            "docs/notes.md",
        ):
            with self.subTest(path=path):
                self.assertFalse(nix_changed.path_requires_nix(path))

    def test_nixos_documentation_only_skips_heavy_nix_ci(self):
        docs = [
            "nixos/RESTIC-INDEPENDENT-RECOVERY.md",
            "nixos/system/README.md",
            "nixos/RECOVERY-AND-2611-EXECUTION-PLAN-20261109.md",
        ]
        for path in docs:
            with self.subTest(path=path):
                self.assertFalse(nix_changed.path_requires_nix(path))
        self.assertFalse(nix_changed.changed_paths_require_nix(docs))
        with mock.patch.object(nix_changed, "_changed_paths", return_value=docs):
            required, reason = nix_changed.detect("pull_request", "a" * 40, "b" * 40)
        self.assertFalse(required)
        self.assertIn("no Nix-relevant change", reason)

    def test_nixos_docs_do_not_hide_real_nix_changes(self):
        doc = "nixos/system/README.md"
        for changed in (
            "nixos/system/modules/networking.nix",
            "nixos/production/trust-contract-v1.json",
            "scripts/nixos_day2_activation.py",
        ):
            with self.subTest(changed=changed):
                self.assertTrue(nix_changed.changed_paths_require_nix([doc, changed]))

    def test_large_changeset_has_no_github_path_filter_file_limit(self):
        paths = [f"docs/generated-{index}.md" for index in range(5000)]
        paths.append("nixos/system/modules/networking.nix")
        self.assertTrue(nix_changed.changed_paths_require_nix(paths))

    def test_unknown_git_comparison_fails_open_to_heavy_nix_ci(self):
        with mock.patch.object(nix_changed, "_changed_paths", return_value=None):
            required, reason = nix_changed.detect("pull_request", "a" * 40, "b" * 40)
        self.assertTrue(required)
        self.assertIn("fail-open", reason)

    def test_known_unrelated_comparison_skips_heavy_nix_ci(self):
        with mock.patch.object(
            nix_changed,
            "_changed_paths",
            return_value=["README.md", "architecture/runaway-guard.md"],
        ):
            required, reason = nix_changed.detect("pull_request", "a" * 40, "b" * 40)
        self.assertFalse(required)
        self.assertIn("no Nix-relevant change", reason)


    def test_merge_group_compares_exact_base_and_integration_tree(self):
        base, head = "a" * 40, "b" * 40
        result = mock.Mock(returncode=0, stdout=b"nixos/system/modules/networking.nix\0")
        with mock.patch.object(nix_changed, "_commit_exists", return_value=True):
            with mock.patch.object(nix_changed.subprocess, "run", return_value=result) as run:
                required, _ = nix_changed.detect("merge_group", base, head)
        self.assertTrue(required)
        self.assertIn(f"{base}..{head}", run.call_args.args[0])
        self.assertNotIn(f"{base}...{head}", run.call_args.args[0])

    def test_merge_group_unknown_base_cannot_skip_heavy_ci(self):
        with mock.patch.object(nix_changed, "_commit_exists", return_value=False):
            required, reason = nix_changed.detect("merge_group", "", "b" * 40)
        self.assertTrue(required)
        self.assertIn("fail-open", reason)

    def test_all_required_workflows_trigger_on_merge_group(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[1] / ".github" / "workflows"
        for name in ("heim-pc-nix.yml", "heim-pc-validate.yml", "wgx-guard.yml", "wgx-smoke.yml"):
            with self.subTest(name=name):
                workflow = (root / name).read_text(encoding="utf-8")
                self.assertIn("  merge_group:\n    types: [checks_requested]", workflow)

    def test_prototype_ci_is_manual_and_live_ci_handles_review_ready(self):
        # The old ISO/storage matrix is optional, not an automatic second build.
        from pathlib import Path

        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "heim-pc-nix.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "types: [opened, reopened, synchronize, ready_for_review]",
            workflow,
        )
        prototype_header = workflow.split("\n  nix:\n", 1)[1].split("\n    steps:\n", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", prototype_header)
        live = workflow.split("\n  live-system:\n", 1)[1]
        self.assertIn("    if: always()", live.split("\n    steps:\n", 1)[0])
        self.assertIn(
            "(github.event_name != 'pull_request' || !github.event.pull_request.draft) &&",
            live,
        )
        self.assertIn("needs.detect.result != 'success'", live)
        self.assertIn("needs.detect.outputs.nix_changed != 'false'", live)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("branches: [ main ]", workflow)


if __name__ == "__main__":
    unittest.main()
