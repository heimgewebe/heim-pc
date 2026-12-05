"""Offline contract tests for the source-only Grabowski pin updater."""
from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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


def fixture_files(revision, data):
    release = pin.release_id(revision, pin.digest(LOCK), pin.digest(CONTRACT))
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


    def test_build_operator_projects_only_scratch_tree(self):
        exported = io.BytesIO()
        with tarfile.open(fileobj=exported, mode="w") as tar:
            for name, value in self.files.items():
                data = value.encode()
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        target = Path("/nix/store/" + "a" * 32 + "-grabowski-operator-" + NEW[:8])
        manifest = target / "share/grabowski/nixos-release.json"
        launcher = target / "bin/grabowski-operator"
        original_read = Path.read_text
        original_file = Path.is_file
        scratch_paths = []
        expected = fixture_files(NEW, self.new)

        def command(argv, **kwargs):
            if argv == ["git", "rev-parse", "HEAD"]:
                return OLD + "\n"
            if argv == ["git", "archive", OLD]:
                return exported.getvalue()
            scratch = kwargs["cwd"]
            scratch_paths.append(scratch)
            self.assertEqual(argv, ["nix", "build", "--no-link", "--print-out-paths",
                                   "--no-write-lock-file",
                                   f"path:{scratch}#grabowski-operator-pinned"])
            self.assertEqual({name: original_read(scratch / name) for name in pin.SITES}, expected)
            return str(target) + "\n"

        def read(path, *args, **kwargs):
            if path == manifest:
                return json.dumps({"source_revision": NEW,
                                   "release_id": pin.read_pin(expected).release,
                                   "runtime_lock_sha256": pin.digest(LOCK)})
            return original_read(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch.object(pin, "main_revision", side_effect=[OLD, NEW, NEW]),
                  patch.object(pin, "require_clean_pin_files"),
                  patch.object(pin, "download_archive", side_effect=[self.old, self.new]),
                  patch.object(pin.subprocess, "check_output", side_effect=command),
                  patch.object(Path, "read_text", read),
                  patch.object(Path, "is_file", lambda p: p == launcher or original_file(p))):
                self.assertEqual(pin.build_operator(root), target)
            self.assertEqual(list(root.iterdir()), [])
            self.assertEqual(len(scratch_paths), 1)
            self.assertFalse(scratch_paths[0].exists())

    def test_build_operator_refuses_nonprotected_recipe(self):
        with (patch.object(pin, "main_revision", return_value=NEW),
              patch.object(pin.subprocess, "check_output", return_value=OLD + "\n") as command):
            with self.assertRaisesRegex(ValueError, "exact protected Heim-PC main"):
                pin.build_operator(Path("/unused"))
            command.assert_called_once()


if __name__ == "__main__":
    unittest.main()