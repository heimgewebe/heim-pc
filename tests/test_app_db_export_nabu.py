"""Exercise the existing exporter using synthetic data, never live apps."""
import ast
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/heimgewebe_app_db_export.py"


class NabuExportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        home = Path(temporary.name)
        self.appdir = home / "apps"
        self.root = home / "backups"
        self.root.mkdir()
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.source = self.appdir / "home-assistant/.storage/nabu_memory/turns.sqlite3"
        self.source.parent.mkdir(parents=True)
        # Reuse the production function bodies. The old script also executes
        # its app-export orchestration at module level; never import that.
        namespace = dict(
            APPDIR=self.appdir, ROOT=self.root, STAGE=self.stage,
            Path=Path, os=os, sqlite3=sqlite3, time=time,
            tempfile=tempfile, shutil=shutil, hashlib=hashlib, json=json, dt=dt,
        )
        tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
        names = {"sqlite_export", "check_sqlite", "publish", "nabu_memory_export"}
        functions = [node for node in tree.body
                     if isinstance(node, ast.FunctionDef) and node.name in names]
        self.assertEqual({node.name for node in functions}, names)
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(SOURCE), "exec"), namespace)
        self.export = namespace["nabu_memory_export"]

    def seed(self, *, orphan=False):
        with sqlite3.connect(self.source) as db:
            db.executescript(
                "CREATE TABLE turns(id INTEGER PRIMARY KEY);"
                "CREATE TABLE personal_memory(id INTEGER REFERENCES turns(id));"
                "INSERT INTO turns VALUES (1);"
            )
            db.execute("INSERT INTO personal_memory VALUES (?)", (2 if orphan else 1,))
        self.source.chmod(0o600)

    def verify_export(self, generation):
        folder = self.root / "nabu-memory" / generation
        db_path = folder / "nabu-memory.sqlite3"
        manifest = json.loads((folder / "manifest.json").read_text())
        self.assertEqual(set(manifest["files"]), {db_path.name})
        record = manifest["files"][db_path.name]
        self.assertEqual(record["bytes"], db_path.stat().st_size)
        self.assertEqual(record["sha256"], hashlib.sha256(db_path.read_bytes()).hexdigest())
        self.assertEqual(db_path.stat().st_mode & 0o077, 0)
        self.assertEqual(folder.stat().st_mode & 0o077, 0)
        with sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True) as db:
            self.assertEqual(db.execute("PRAGMA quick_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            return db.execute("SELECT id FROM turns ORDER BY id").fetchall()

    def test_private_export_and_previous_generation(self):
        self.seed()
        self.export()
        self.assertEqual(self.verify_export("current"), [(1,)])
        with sqlite3.connect(self.source) as db:
            db.execute("INSERT INTO turns VALUES (2)")
        self.export()
        self.assertEqual(self.verify_export("current"), [(1,), (2,)])
        self.assertEqual(self.verify_export("previous"), [(1,)])
        self.assertEqual(list((self.root / "nabu-memory").glob(".pending-*")), [])
        self.assertTrue(self.stage.is_dir())  # no effect on other products

    def test_absent_optional_source_does_not_create_backup(self):
        self.export()
        self.assertFalse((self.root / "nabu-memory").exists())

    def test_missing_source_retains_previous_success(self):
        self.seed()
        self.export()
        self.source.unlink()
        with self.assertRaisesRegex(RuntimeError, "source missing"):
            self.export()
        self.assertEqual(self.verify_export("current"), [(1,)])

    def test_foreign_key_failure_retains_current(self):
        self.seed()
        self.export()
        with sqlite3.connect(self.source) as db:
            db.execute("INSERT INTO personal_memory VALUES (2)")
        with self.assertRaisesRegex(RuntimeError, "foreign key check failed"):
            self.export()
        self.assertEqual(self.verify_export("current"), [(1,)])
        self.assertEqual(list((self.root / "nabu-memory").glob(".pending-*")), [])

    def test_nonprivate_source_refused(self):
        self.seed()
        self.source.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "must remain private"):
            self.export()
        self.assertFalse((self.root / "nabu-memory").exists())

    def test_source_symlink_refused(self):
        self.seed()
        real = self.source.with_suffix(".real")
        self.source.rename(real)
        self.source.symlink_to(real)
        with self.assertRaisesRegex(RuntimeError, "must not be a symlink"):
            self.export()
        self.assertFalse((self.root / "nabu-memory").exists())


if __name__ == "__main__":
    unittest.main()
