"""Pure tests for the disposable-VM service release proof."""
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

MODULE = Path(__file__).resolve().parents[1] / "nixos/system/modules/grabowski-service-release.py"
SPEC = importlib.util.spec_from_file_location("service_release", MODULE)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)

BASE = "/nix/store/" + "a" * 32 + "-grabowski-operator-aaaaaaaa"
ALT = "/nix/store/" + "b" * 32 + "-grabowski-operator-bbbbbbbb"
BASE_ID = "aaaaaaaa-nixos-lock" + "1" * 12 + "-contract" + "2" * 12
ALT_ID = BASE_ID.replace("aaaaaaaa", "bbbbbbbb")


class ReleaseBindingTests(unittest.TestCase):
    def fixture(self, scope):
        return {
            unit: "[Unit]\nDescription=Test\n[Service]\n" +
            "\n".join(f"{key}={BASE}/bin/python3 {BASE_ID}" for key in sorted(keys)) + "\n"
            for unit, keys in release.UNITS[scope].items()
        }

    def render(self, scope, units):
        return release.render_bindings(scope, units, BASE, ALT, BASE_ID, ALT_ID)

    def test_exact_system_and_user_units(self):
        for scope in release.UNITS:
            with self.subTest(scope=scope):
                result = self.render(scope, self.fixture(scope))
                self.assertEqual(set(result), set(release.UNITS[scope]))
                for text in result.values():
                    self.assertIn(ALT, text)
                    self.assertIn(ALT_ID, text)
                    self.assertNotIn(BASE, text)
                    self.assertNotIn(BASE_ID, text)
                    self.assertNotIn("Environment=\n", text)

    def test_missing_unit_rejected(self):
        units = self.fixture("system")
        units.pop("grabowski-operator.service")
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.render("system", units)

    def test_new_directive_rejected(self):
        units = self.fixture("system")
        units["grabowski-operator.service"] += f"ExecStop={BASE}/bin/python3\n"
        with self.assertRaisesRegex(ValueError, "unexpected version binding"):
            self.render("system", units)

    def test_missing_directive_rejected(self):
        units = self.fixture("system")
        units["grabowski-operator.service"] = "[Service]\nExecStart=" + BASE + "\n"
        with self.assertRaisesRegex(ValueError, "missing version binding"):
            self.render("system", units)

    def test_duplicate_directive_rejected(self):
        units = self.fixture("system")
        units["grabowski-operator.service"] += f"ExecStart={BASE}/bin/python3\n"
        with self.assertRaisesRegex(ValueError, "unexpected version binding"):
            self.render("system", units)

    def test_wrong_section_rejected(self):
        units = self.fixture("user")
        units["grabowski-client-snapshot-refresh.service"] = "[Unit]\nExecStart=" + BASE
        with self.assertRaisesRegex(ValueError, "unexpected version binding"):
            self.render("user", units)

    def test_unversioned_sibling_of_reset_directive_rejected(self):
        for directive in ("ExecStart", "ExecStartPre", "ExecStartPost"):
            unit = next(unit for unit, keys in release.UNITS["system"].items()
                        if directive in keys)
            for before in (False, True):
                with self.subTest(directive=directive, before=before):
                    units = self.fixture("system")
                    sibling = f"{directive}=/nix/store/coreutils/bin/true\n"
                    if before:
                        units[unit] = units[unit].replace("[Service]\n", "[Service]\n" + sibling)
                    else:
                        units[unit] += sibling
                    with self.assertRaisesRegex(ValueError, "unversioned reset directive"):
                        self.render("system", units)


@contextmanager
def root_owned_metadata(*, uid=0):
    """Use real paths, bytes, modes and inode identity; simulate only owner UID."""
    original_lstat, original_fstat = Path.lstat, os.fstat

    def owner(result):
        fields = list(result)
        fields[4] = uid
        return os.stat_result(fields)

    with mock.patch.object(Path, "lstat", lambda path: owner(original_lstat(path))), \
         mock.patch.object(os, "fstat", lambda fd: owner(original_fstat(fd))):
        yield


class SelectionTests(unittest.TestCase):
    def test_marker_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            path = parent / "selection"
            path.write_text(ALT_ID + "\n")
            with root_owned_metadata():
                self.assertTrue(release.read_selection(path, ALT_ID))
                for content in (BASE_ID + "\n", ALT_ID, ALT_ID + "\nextra",
                                ALT_ID + "\n" + "x" * 200):
                    with self.subTest(content=content[:80]):
                        path.write_text(content)
                        self.assertFalse(release.read_selection(path, ALT_ID))
                path.write_text(ALT_ID + "\n")
                path.chmod(0o666)
                self.assertFalse(release.read_selection(path, ALT_ID))
                path.chmod(0o644)
                parent.chmod(0o775)
                self.assertFalse(release.read_selection(path, ALT_ID))
                parent.chmod(0o700)
                link = parent / "symlink"
                link.symlink_to(path)
                self.assertFalse(release.read_selection(link, ALT_ID))
                self.assertFalse(release.read_selection(parent / "absent", ALT_ID))
            with root_owned_metadata(uid=1000):
                self.assertFalse(release.read_selection(path, ALT_ID))


class CompatiblePairTests(unittest.TestCase):
    def test_pair_identity_and_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / Path(BASE).name
            alt = root / Path(ALT).name
            docs = []
            for package, identity, head in ((base, BASE_ID, "a" * 40),
                                             (alt, ALT_ID, "b" * 40)):
                doc = {"schema_version": 1, "release_id": identity,
                       "repo_head": head, "runtime_lock_sha256": "1" * 64,
                       "entrypoint_contract_sha256": "2" * 64}
                docs.append(doc)
                manifest = package / release.MANIFEST
                manifest.parent.mkdir(parents=True)
                manifest.write_text(json.dumps(doc))
                schema = package / release.SCHEMA
                schema.parent.mkdir(parents=True)
                schema.write_bytes(b"fixture-schema")
            pattern = re.compile(re.escape(str(root)) +
                                 r"/[0-9a-z]{32}-grabowski-operator-[0-9a-f]{8}\Z")
            with root_owned_metadata(), mock.patch.object(release, "STORE_PACKAGE", pattern):
                self.assertEqual(release.compatible_pair(base, alt), (BASE_ID, ALT_ID))
                for field, value in (("runtime_lock_sha256", "3" * 64),
                                     ("entrypoint_contract_sha256", "4" * 64),
                                     ("release_id", BASE_ID), ("repo_head", "c" * 40),
                                     ("release_id", None)):
                    with self.subTest(field=field, value=value):
                        (alt / release.MANIFEST).write_text(json.dumps({**docs[1], field: value}))
                        with self.assertRaises(ValueError):
                            release.compatible_pair(base, alt)
                (alt / release.MANIFEST).write_text(json.dumps(docs[1]))
                with self.assertRaisesRegex(ValueError, "two different releases"):
                    release.compatible_pair(base, base)
                (alt / release.SCHEMA).write_bytes(b"different-schema")
                with self.assertRaisesRegex(ValueError, "root-anchored schema"):
                    release.compatible_pair(base, alt)
                with self.assertRaisesRegex(ValueError, "canonical operator"):
                    release.compatible_pair(base, root / "not-a-package")


if __name__ == "__main__":
    unittest.main()
