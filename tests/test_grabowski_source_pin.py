"""Offline contract tests for the source-only Grabowski pin updater."""
from __future__ import annotations

import importlib.util
import io
import json
from copy import deepcopy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/grabowski_source_pin.py"
SPEC = importlib.util.spec_from_file_location("grabowski_source_pin", SCRIPT)
assert SPEC and SPEC.loader
pin = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = pin
SPEC.loader.exec_module(pin)

OLD = "1234567890abcdef1234567890abcdef12345678"
NEW = "abcdef1234567890abcdef1234567890abcdef12"
LOCK = b"example runtime lock\n"
CONTRACT = b'{"mode":"module"}\n'


def archive(revision, lock=LOCK, contract=CONTRACT, duplicate=False):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        entries = [(pin.LOCK_PATH, lock), (pin.CONTRACT_PATH, contract)]
        if duplicate:
            entries.append((pin.CONTRACT_PATH, contract))
        for path, content in entries:
            member = tarfile.TarInfo(f"grabowski-{revision}/{path}")
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))
    return data.getvalue()


def fixture_files(revision, data, contract=CONTRACT):
    release = pin.release_id(revision, pin.digest(LOCK), pin.digest(contract))
    tokens = (release, revision, revision[:8], pin.sri(data), pin.digest(LOCK))
    files = {}
    for path, counts in pin.SITES.items():
        remaining = list(counts)
        parts = []
        if path == pin.OPERATOR:
            for index, name in ((0, "releaseId"), (1, "sourceRevision"), (3, "hash"), (4, "lockSha256")):
                parts.append(f'  {name} = "{tokens[index]}";\n')
                remaining[index] -= 1
        for token, count in zip(tokens, remaining):
            parts.extend(f"{token}\n" for _ in range(count))
        files[path] = "".join(parts)
    return files


def entrypoint_contract():
    return {"schema_version": 4, "mode": "module", "module": "grabowski_operator",
            "source": "src/grabowski_runtime.py", "expected_tools": ["one", "two"],
            "runtime_assets": [{"source": "config/a.json", "destination": "config/a.json"}],
            "spawn_dependencies": [{"kind": "python_module", "launcher_module": "grabowski_tasks",
                                    "spawned_module": "grabowski_worker_process"}],
            "supporting_sources": [
                {"module": "grabowski_tasks", "source": "src/grabowski_tasks.py"},
                {"module": "grabowski_operator_core", "source": "src/grabowski_operator.py"},
            ]}


def contract_bytes(contract):
    return json.dumps(contract, sort_keys=True).encode()


class SourcePinTests(unittest.TestCase):
    def setUp(self):
        self.old = archive(OLD)
        self.new = archive(NEW)
        self.files = fixture_files(OLD, self.old)

    def test_exact_source_only_update(self):
        result = pin.prepare(self.files, self.old, NEW, self.new)
        self.assertEqual(result, fixture_files(NEW, self.new))
        patch = pin.render_patch(self.files, result)
        self.assertEqual(patch.count("\n--- a/") + patch.startswith("--- a/"), 7)

    def test_operator_projection_matches_full_projection_without_system_pins(self):
        files = {path: self.files[path] for path in pin.OPERATOR_SITES}
        expected = pin.prepare(self.files, self.old, NEW, self.new)
        actual = pin.prepare_operator(files, self.old, NEW, self.new)
        self.assertEqual(set(actual), {
            pin.OPERATOR, "nixos/system/modules/grabowski-nixos-integrity.py",
        })
        self.assertEqual(actual, {path: expected[path] for path in files})
        self.assertEqual(pin.prepare_operator(files, self.old, OLD, self.old), files)
        with self.assertRaisesRegex(ValueError, "file set changed"):
            pin.prepare_operator(self.files, self.old, NEW, self.new)

    def test_operator_projection_preserves_identity_and_topology_checks(self):
        files = {path: self.files[path] for path in pin.OPERATOR_SITES}
        for data in (archive(NEW, lock=b"changed"), archive(NEW, contract=b"changed")):
            with self.assertRaisesRegex(ValueError, "lock or entrypoint changed"):
                pin.prepare_operator(files, self.old, NEW, data)
        with self.assertRaisesRegex(ValueError, "does not match pinned hash"):
            pin.prepare_operator(files, self.old + b"x", NEW, self.new)
        with self.assertRaisesRegex(ValueError, "topology drift"):
            pin.prepare_operator({**files, pin.OPERATOR: files[pin.OPERATOR] + OLD},
                                 self.old, NEW, self.new)

    def test_additive_operator_inventory_uses_actual_new_contract_digest(self):
        old = entrypoint_contract()
        new = deepcopy(old)
        new["supporting_sources"].insert(1, {"module": "grabowski_chronik_outbox_release",
                                             "source": "src/grabowski_chronik_outbox_release.py"})
        old_raw, new_raw = contract_bytes(old), contract_bytes(new)
        original, candidate = archive(OLD, contract=old_raw), archive(NEW, contract=new_raw)
        files = fixture_files(OLD, original, old_raw)
        projected = pin.prepare_operator({p: files[p] for p in pin.OPERATOR_SITES},
                                         original, NEW, candidate)
        expected = fixture_files(NEW, candidate, new_raw)
        self.assertEqual(projected, {p: expected[p] for p in pin.OPERATOR_SITES})
        self.assertEqual(pin.read_pin(projected).release,
                         pin.release_id(NEW, pin.digest(LOCK), pin.digest(new_raw)))
        with self.assertRaisesRegex(ValueError, "lock or entrypoint changed"):
            pin.prepare(files, original, NEW, candidate)

    def test_internal_additions_cannot_change_existing_mappings_or_system_fields(self):
        old = entrypoint_contract()
        added = {"module": "grabowski_internal", "source": "src/grabowski_internal.py"}
        new = deepcopy(old)
        new["supporting_sources"].append(added)
        self.assertTrue(pin.compatible_contracts(contract_bytes(old), contract_bytes(new)))
        variants = []
        for field, value in (("schema_version", 4.0), ("expected_tools", ["one", "two", "three"]),
                             ("runtime_assets", []), ("spawn_dependencies", [])):
            variant = deepcopy(new)
            variant[field] = value
            variants.append(variant)
        for mapping in ({"module": "grabowski_nixos_integrity", "source": "src/grabowski_nixos_integrity.py"},
                        {"module": "grabowski_runtime", "source": "src/grabowski_runtime.py"},
                        {"module": "grabowski_transport_ingress", "source": "src/grabowski_transport_ingress.py"},
                        {"module": "grabowski_external_connector_gateway", "source": "src/grabowski_external_connector_gateway.py"},
                        {"module": "json", "source": "src/json.py"},
                        {"module": "grabowski_alias", "source": "src/other.py"},
                        {"module": "grabowski_tasks", "source": "src/grabowski_tasks.py"}):
            variant = deepcopy(old)
            variant["supporting_sources"].append(mapping)
            variants.append(variant)
        variant = deepcopy(new)
        variant["supporting_sources"].pop(0)
        variants.append(variant)
        variant = deepcopy(new)
        variant["supporting_sources"][0]["source"] = "src/grabowski_other.py"
        variants.append(variant)
        variant = deepcopy(new)
        variant["supporting_sources"].reverse()
        variants.append(variant)
        for variant in variants:
            with self.subTest(variant=variant):
                self.assertFalse(pin.compatible_contracts(contract_bytes(old), contract_bytes(variant)))
        self.assertFalse(pin.compatible_contracts(contract_bytes(new), contract_bytes(old)))

    def test_current_pin_noop(self):
        self.assertEqual(pin.prepare(self.files, self.old, OLD, self.old), self.files)
        self.assertEqual(pin.render_patch(self.files, self.files), "")

    def test_lock_change_refused(self):
        with self.assertRaisesRegex(ValueError, "lock or entrypoint changed"):
            pin.prepare(self.files, self.old, NEW, archive(NEW, lock=b"changed"))

    def test_entrypoint_change_refused(self):
        with self.assertRaisesRegex(ValueError, "lock or entrypoint changed"):
            pin.prepare(self.files, self.old, NEW, archive(NEW, contract=b"changed"))

    def test_archive_hash_mismatch_refused(self):
        with self.assertRaisesRegex(ValueError, "does not match pinned hash"):
            pin.prepare(self.files, self.old + b"x", NEW, self.new)

    def test_revision_mismatch_refused(self):
        with self.assertRaisesRegex(ValueError, "exact revision-bound"):
            pin.prepare(self.files, self.old, NEW, self.old)

    def test_duplicate_identity_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            pin.archive_identity(archive(NEW, duplicate=True), NEW)

    def test_missing_pin_consumer_refused(self):
        changed = dict(self.files)
        del changed[pin.OPERATOR]
        with self.assertRaisesRegex(ValueError, "file set changed"):
            pin.prepare(changed, self.old, NEW, self.new)

    def test_pin_topology_drift_refused(self):
        changed = dict(self.files)
        changed["nixos/system/flake.nix"] += OLD + "\n"
        with self.assertRaisesRegex(ValueError, "topology drift"):
            pin.prepare(changed, self.old, NEW, self.new)

    def test_git_patch_applies_exactly(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", directory], check=True)
            for path, content in self.files.items():
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
            expected = pin.prepare(self.files, self.old, NEW, self.new)
            patch = pin.render_patch(self.files, expected)
            for options in (["--check"], []):
                subprocess.run(["git", "apply", *options, "-"], cwd=root, input=patch, text=True, check=True)
            self.assertEqual({path: (root / path).read_text() for path in pin.SITES}, expected)

    def test_staged_edit_hidden_by_worktree_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                subprocess.run(["git", *args], cwd=root, check=True)
            git("init", "-q")
            target = root / pin.OPERATOR
            target.parent.mkdir(parents=True)
            original = self.files[pin.OPERATOR]
            target.write_text(original)
            git("add", pin.OPERATOR)
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
            pin.require_clean_pin_files(root)
            target.write_text(original + "# staged edit\n")
            git("add", pin.OPERATOR)
            target.write_text(original)
            git("diff", "--quiet", "HEAD", "--", pin.OPERATOR)
            with self.assertRaises(subprocess.CalledProcessError):
                pin.require_clean_pin_files(root)

    def test_same_revision_archive_change_refused(self):
        with self.assertRaisesRegex(ValueError, "archive bytes changed"):
            pin.prepare(self.files, self.old, OLD, self.old + b"\x00")


if __name__ == "__main__":
    unittest.main()
