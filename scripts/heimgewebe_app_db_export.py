#!/usr/bin/env python3
"""Consistent local application database exports for the existing Restic home backup."""
from __future__ import annotations
import datetime as dt
import time
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path.home() / ".local/share/heimgewebe/app-backups"
ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
os.chmod(ROOT, 0o700)
STAGE = Path(tempfile.mkdtemp(prefix=".pending-", dir=ROOT))
APPDIR = Path.home() / ".local/share/heimgewebe"
PAPERLESS = "heimgewebe-paperless_paperless-web_1"

def run(argv, *, output=None):
    result = subprocess.run(argv, stdin=None, stdout=output or subprocess.DEVNULL,
                            stderr=subprocess.PIPE, check=False, timeout=600)
    if result.returncode:
        raise RuntimeError(f"command failed ({argv[0]} {argv[1]}), rc={result.returncode}")
    return result

def pg_export(title, container, username, db):
    destination = STAGE / f"{title}.pgcustom"
    with destination.open("wb") as out:
        run(["podman", "exec", container, "pg_dump", "-U", username, "-Fc", db], output=out)
    if destination.stat().st_size < 1024 or destination.open("rb").read(5) != b"PGDMP":
        raise RuntimeError(f"{title} archive missing PostgreSQL signature")

def sqlite_export(title, source, *, stage=STAGE):
    if not source.is_file():
        raise RuntimeError(f"{title} source missing")
    dest = stage / f"{title}.sqlite3"
    uri = "file:" + str(source) + "?mode=ro"
    deadline = time.monotonic() + 60
    def progress(status, remaining, total):
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{title} SQLite backup exceeded 60 seconds")
    original = sqlite3.connect(uri, uri=True, timeout=5)
    try:
        copy = sqlite3.connect(dest, timeout=5)
        try:
            original.backup(copy, pages=128, progress=progress, sleep=0.1)
        finally:
            copy.close()
    finally:
        original.close()
    check_sqlite(dest)

def check_sqlite(path):
    with sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True) as con:
        if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("SQLite quick_check failed")

def paperless_export():
    remote = "/usr/src/paperless/export/heimgewebe-consistent-db.sqlite3"
    script = (
        "import sqlite3; "
        "a=sqlite3.connect('file:/usr/src/paperless/data/db.sqlite3?mode=ro',uri=True); "
        f"b=sqlite3.connect('{remote}'); "
        "a.backup(b); b.close(); a.close()"
    )
    try:
        run(["podman", "exec", PAPERLESS, "python3", "-c", script])
        run(["podman", "cp", PAPERLESS + ":" + remote, str(STAGE / "paperless.sqlite3")])
    finally:
        subprocess.run(["podman", "exec", PAPERLESS, "rm", "-f", remote],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    check_sqlite(STAGE / "paperless.sqlite3")

def penpot_assets():
    destination = STAGE / "penpot-assets.tar"
    run(["podman", "volume", "export", "-o", str(destination),
         "heimgewebe-penpot_penpot_assets"])
    with tarfile.open(destination) as archive:
        for _ in archive:
            pass

def publish(stage=STAGE, root=ROOT, *, scope="seven application databases and Penpot object assets",
            external_media="Existing Restic home sources must also include Immich/Paperless/Readeck/Audiobookshelf media."):
    # Online SQLite backup connections have closed. Their zero-byte WAL and
    # shared-memory sidecars are transient, not part of a restore set.
    for database in stage.glob("*.sqlite3"):
        wal = Path(str(database) + "-wal")
        shm = Path(str(database) + "-shm")
        if wal.exists():
            if wal.stat().st_size:
                raise RuntimeError("non-empty SQLite WAL after snapshot validation")
            wal.unlink()
        if shm.exists():
            shm.unlink()
    files = sorted(p for p in stage.iterdir() if p.is_file())
    manifest = {
        "schema_version": 1,
        "kind": "heimgewebe.app_database_export",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "scope": scope,
        "external_media": external_media,
        "files": {p.name: {"bytes": p.stat().st_size,
                            "sha256": hashlib.file_digest(p.open("rb"), "sha256").hexdigest()}
                  for p in files},
    }
    (stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    current, previous = root / "current", root / "previous"
    if current.is_symlink() or previous.is_symlink():
        raise RuntimeError("backup destination must not be a symlink")
    if previous.exists():
        shutil.rmtree(previous)
    if current.exists():
        current.rename(previous)
    stage.rename(current)
    print("app_db_export_complete files=" + str(len(files)) + " location=" + str(current))

def music_assistant_export():
    # MA deliberately holds exclusive SQLite locks. Take one atomic Btrfs
    # snapshot of its own data subvolume; SQLite replays WAL only in the
    # private writable snapshot, never against the running server.
    source = APPDIR / "music-assistant"
    if source.is_symlink() or not source.is_dir() or source.stat().st_ino != 256:
        raise RuntimeError("Music Assistant data path is not a Btrfs subvolume")
    root = ROOT / "music-assistant"
    if root.is_symlink():
        raise RuntimeError("Music Assistant backup root must not be a symlink")
    root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    stage = Path(tempfile.mkdtemp(prefix=".pending-", dir=root))
    snapshot = stage / "source-snapshot"
    try:
        run(["btrfs", "subvolume", "snapshot", str(source), str(snapshot)])
        if snapshot.is_symlink() or snapshot.stat().st_ino != 256:
            raise RuntimeError("Music Assistant snapshot identity invalid")
        sqlite_export("music-assistant-library", snapshot / "library.db", stage=stage)
        sqlite_export("music-assistant-auth", snapshot / "auth.db", stage=stage)
        # Own writable snapshot: regular rmtree/rmdir also works without
        # user_subvol_rm_allowed. No privileged deletion or mount change.
        shutil.rmtree(snapshot)
        publish(stage, root, scope="two Music Assistant databases from one Btrfs snapshot",
                external_media="Existing Restic home backup must also retain Music Assistant settings and media.")
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def nabu_memory_export():
    # NABU memory is opt-in and has its own lifecycle. Never make the
    # established application backup set depend on this optional database.
    source = APPDIR / "home-assistant/.storage/nabu_memory/turns.sqlite3"
    root = ROOT / "nabu-memory"
    if root.is_symlink() or source.is_symlink() or source.parent.is_symlink():
        raise RuntimeError("NABU memory backup path must not be a symlink")
    if not source.exists():
        if root.exists():
            raise RuntimeError("NABU memory source missing; last backup retained")
        print("nabu_memory_export_skipped: source absent")
        return
    if (not source.is_file() or source.stat().st_uid != os.getuid()
            or source.stat().st_mode & 0o077
            or source.parent.stat().st_mode & 0o077):
        raise RuntimeError("NABU memory database must remain private")
    root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    stage = Path(tempfile.mkdtemp(prefix=".pending-", dir=root))
    try:
        sqlite_export("nabu-memory", source, stage=stage)
        with sqlite3.connect((stage / "nabu-memory.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise RuntimeError("NABU memory foreign key check failed")
        publish(stage, root, scope="NABU conversation and personal memory",
                external_media="Existing Restic home backup must also retain Home Assistant configuration.")
    finally:
        if stage.exists():
            shutil.rmtree(stage)


try:
    pg_export("penpot", "heimgewebe-penpot_penpot-postgres_1", "penpot", "penpot")
    pg_export("immich", "immich_postgres", "postgres", "immich")
    sqlite_export("audiobookshelf", APPDIR / "audiobookshelf/config/absdatabase.sqlite")
    sqlite_export("readeck", APPDIR / "readeck/data/data/db.sqlite3")
    paperless_export()
    sqlite_export("home-assistant", APPDIR / "home-assistant/home-assistant_v2.db")
    sqlite_export("filebrowser", APPDIR / "filebrowser/database.sqlite")
    penpot_assets()
    publish()
    # The existing set is published first. Independent products retain their
    # last successful snapshots and cannot prevent each other's export.
    errors = []
    for export in (music_assistant_export, nabu_memory_export):
        try:
            export()
        except Exception as exc:
            errors.append(export.__name__ + ': ' + str(exc))
    if errors:
        raise RuntimeError('; '.join(errors))
except Exception as exc:
    print("app_db_export_failed: " + str(exc), file=sys.stderr)
    sys.exit(1)
finally:
    if STAGE.exists():
        shutil.rmtree(STAGE)
