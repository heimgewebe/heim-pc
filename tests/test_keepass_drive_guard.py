import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "keepass_drive_guard.py"
FILE_ID = "test-daily-drive-file"
FOLDER_ID = "test-keepass-folder"
NAME = "Passwörter.kdbx"
FIRST_TIME = "2024-01-01T10:00:00.471Z"
LATER_TIME = "2024-01-01T10:05:00.325Z"


RCLONE = r"""
import json, os, sys
from pathlib import Path

root = Path(os.environ["KEEPASS_TEST_DIR"])
spec = json.loads((root / "spec.json").read_bytes())
events = root / "events"
args = sys.argv[1:]
assert args[:11] == ["--config", str(root / "mock-rclone.conf"), "--ask-password=false",
                     "--retries", "1", "--low-level-retries", "1",
                     "--log-level", "ERROR", "--log-file=", "--syslog=false"]
args = args[11:]

def record(name):
    with events.open("a") as out:
        print(name, file=out)

if args[:3] == ["backend", "query", "gdrive:"]:
    assert len(args) == 4 and "trashed = false" in args[3]
    if "name = 'KeePass'" in args[3]:
        record("folder")
        assert "'root' in parents" in args[3]
        if spec.get("fail") == "folder":
            sys.exit(7)
        if spec.get("fail") == "incomplete-folder":
            print("ERROR: search result INCOMPLETE", file=sys.stderr)
        print(json.dumps(spec["folders"]))
    else:
        assert "name = 'Passwörter.kdbx'" in args[3] and "'test-keepass-folder' in parents" in args[3]
        reads = events.read_text().splitlines().count("metadata")
        record("metadata")
        versions = spec["versions"]
        rows = versions[min(reads, len(versions) - 1)]
        if "touch" in events.read_text().splitlines():
            rows = spec.get("post_touch", [dict(rows[0], modifiedTime=(root / "touch-time").read_text())])
        if spec.get("fail") == "incomplete-file":
            print("ERROR: search result INCOMPLETE", file=sys.stderr)
        print(json.dumps(rows))
elif args[:3] == ["backend", "copyid", "gdrive:"]:
    record("download")
    assert args[3] == "test-daily-drive-file"
    assert args[5:] == ["--max-transfer", "16777217B", "--cutoff-mode", "hard"]
    target = Path(args[4])
    assert target.is_relative_to(root / "runtime") and target.name == "snapshot.kdbx"
    if spec.get("fail") == "download":
        sys.exit(7)
    target.write_bytes((root / "download.kdbx").read_bytes())
elif args[:2] == ["touch", "gdrive:Passwörter.kdbx"]:
    assert args[2:-1] == [
        "--no-create", "--recursive=false", "--exclude", "**", "--drive-root-folder-id", "test-keepass-folder",
        "--drive-skip-shortcuts=true", "--drive-skip-gdocs=true", "--timestamp",
    ]
    record("touch")
    if spec.get("fail") == "touch":
        sys.exit(7)
    (root / "touch-time").write_text(args[-1] + "Z")
else:
    raise AssertionError("unexpected rclone command")
"""

SSH = r"""
import json, os, shlex, subprocess, sys
from pathlib import Path

root = Path(os.environ["KEEPASS_TEST_DIR"])
spec = json.loads((root / "spec.json").read_bytes())
with (root / "events").open("a") as out:
    print("backup", file=out)
assert sys.argv[1:-1] == [
    "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
    "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes", "commonserver",
]
if spec.get("fail") == "ssh":
    sys.exit(255)
if spec.get("fail") == "receipt":
    print("unverified")
    sys.exit(0)
args = shlex.split(sys.argv[-1])
assert args[:2] == ["sh", "-c"] and args[3] == "sh" and len(args) == 6
production_directory = 'directory="$HOME/.local/share/heimgewebe/keepass-backups/alltag"'
assert args[2].count(production_directory) == 1
args[2] = args[2].replace(production_directory, "directory=" + shlex.quote(str(root / "commonserver")))
data = sys.stdin.buffer.read()
if spec.get("fail") == "transport-data":
    data += b"extra"
sys.exit(subprocess.run(args, input=data, check=False).returncode)
"""


def kdbx(tag):
    header = bytes.fromhex("03d9a29a67fb4bb501000400")
    for field in (2, 3, 4, 7, 11):
        header += struct.pack("<BI", field, 8) + bytes([field]) * 8
    header += struct.pack("<BI", 0, 4) + b"\r\n\r\n"
    payload = (b"synthetic " + tag) * 64
    return (
        header + hashlib.sha256(header).digest() + b"\x01" * 64
        + struct.pack("<I", len(payload)) + payload + b"\x01" * 32 + struct.pack("<I", 0)
    )


def metadata(data, mtime):
    return {
        "id": FILE_ID,
        "parents": [FOLDER_ID],
        "name": NAME,
        "mimeType": "application/octet-stream",
        "size": str(len(data)),
        "sha256Checksum": hashlib.sha256(data).hexdigest(),
        "modifiedTime": mtime,
    }


@pytest.fixture
def lab(tmp_path):
    for name in ("bin", "runtime", "state", "commonserver"):
        (tmp_path / name).mkdir(mode=0o700)
    for name, script in (("rclone", RCLONE), ("ssh", SSH)):
        path = tmp_path / "bin" / name
        path.write_text(f"#!{sys.executable}\n{script}")
        path.chmod(0o700)
    binding = tmp_path / "keepass-drive-guard.id"
    binding.write_text(FILE_ID + "\n")
    binding.chmod(0o600)
    env = {
        **os.environ,
        "KEEPASS_TEST_DIR": str(tmp_path),
        "STATE_DIRECTORY": str(tmp_path / "state"),
        "RUNTIME_DIRECTORY": str(tmp_path / "runtime"),
        "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
    }

    def run(data, mtime=FIRST_TIME, *, versions=None, **options):
        spec = {
            "folders": [{"id": FOLDER_ID, "name": "KeePass", "mimeType": "application/vnd.google-apps.folder"}],
            "versions": versions if versions is not None else [[metadata(data, mtime)]],
            **options,
        }
        (tmp_path / "spec.json").write_text(json.dumps(spec))
        (tmp_path / "download.kdbx").write_bytes(data)
        (tmp_path / "events").write_text("")
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(binding), str(tmp_path / "mock-rclone.conf")],
            capture_output=True, text=True, env=env, timeout=15, check=False,
        )

    return SimpleNamespace(
        run=run,
        binding=binding,
        state=tmp_path / "state" / "last-verified.json",
        runtime=tmp_path / "runtime",
        archive=tmp_path / "commonserver",
        events=lambda: (tmp_path / "events").read_text().splitlines(),
    )


def archive_name(data):
    return hashlib.sha256(data).hexdigest() + ".kdbx"


def good(result):
    assert result.returncode == 0, result.stderr
    assert not result.stderr


def failed(result, message):
    assert result.returncode == 1
    assert message in result.stderr
    assert not result.stdout
    assert FILE_ID not in result.stderr and "synthetic" not in result.stderr


def test_baseline_and_same_hash_do_not_repeat(lab):
    data = kdbx(b"first")
    good(lab.run(data))
    snapshot = lab.archive / archive_name(data)
    assert snapshot.read_bytes() == data
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    assert stat.S_IMODE(lab.state.stat().st_mode) == 0o600
    assert not list(lab.runtime.iterdir())
    assert lab.events() == ["folder", "metadata", "download", "folder", "metadata",
                            "backup", "folder", "metadata"]
    state = lab.state.stat()
    good(lab.run(data))
    assert lab.events() == ["folder", "metadata"]
    assert lab.state.stat().st_ino == state.st_ino
    good(lab.run(data, LATER_TIME))
    assert lab.events() == ["folder", "metadata", "folder", "metadata"]
    assert json.loads(lab.state.read_bytes())["mtime"] == LATER_TIME
    failed(lab.run(data, FIRST_TIME), "metadata regressed")
    assert json.loads(lab.state.read_bytes())["mtime"] == LATER_TIME


def test_changed_hash_with_newer_timestamp_needs_no_touch(lab):
    first, second = kdbx(b"first"), kdbx(b"second")
    good(lab.run(first))
    good(lab.run(second, LATER_TIME))
    assert "touch" not in lab.events()
    assert json.loads(lab.state.read_bytes())["mtime"] == LATER_TIME
    assert (lab.archive / archive_name(first)).read_bytes() == first
    assert (lab.archive / archive_name(second)).read_bytes() == second


@pytest.mark.parametrize("mtime", [FIRST_TIME, "2024-01-01T09:00:00Z"])
def test_stale_timestamp_is_corrected_after_backup(lab, mtime):
    first, second = kdbx(b"first"), kdbx(b"second")
    good(lab.run(first))
    good(lab.run(second, mtime))
    assert lab.events()[-6:] == ["backup", "folder", "metadata", "touch", "folder", "metadata"]
    saved = json.loads(lab.state.read_bytes())
    assert saved["mtime"] > FIRST_TIME
    assert saved["sha256"] == metadata(second, mtime)["sha256Checksum"]
    assert (lab.archive / archive_name(second)).read_bytes() == second


def test_clock_that_cannot_advance_state_never_touches_drive(lab):
    first, second = kdbx(b"first"), kdbx(b"second")
    good(lab.run(first, "2099-01-01T00:00:00Z"))
    saved = lab.state.read_bytes()
    failed(lab.run(second), "system clock cannot safely advance")
    assert "touch" not in lab.events()
    assert lab.state.read_bytes() == saved
    assert (lab.archive / archive_name(second)).read_bytes() == second


@pytest.mark.parametrize("stage", ["download", "before-touch"])
def test_metadata_race_preserves_state_and_old_snapshot(lab, stage):
    first, second, racing = (kdbx(tag) for tag in (b"first", b"second", b"racing"))
    good(lab.run(first))
    previous = lab.state.read_bytes()
    stable = [metadata(second, FIRST_TIME)]
    changed = [metadata(racing, LATER_TIME)]
    versions = [stable, changed] if stage == "download" else [stable, stable, changed]
    failed(lab.run(second, versions=versions), "changed")
    assert "touch" not in lab.events()
    assert ("backup" in lab.events()) == (stage == "before-touch")
    assert (lab.archive / archive_name(first)).read_bytes() == first
    assert lab.state.read_bytes() == previous


@pytest.mark.parametrize("change", ["id", "hash", "unchanged-time"])
def test_touch_readback_mismatch_keeps_verified_snapshots_and_old_state(lab, change):
    first, second = kdbx(b"first"), kdbx(b"second")
    good(lab.run(first))
    saved = lab.state.read_bytes()
    readback = metadata(second, FIRST_TIME)
    if change == "id":
        readback["id"] = "different-object"
    elif change == "hash":
        readback["sha256Checksum"] = hashlib.sha256(first).hexdigest()
    failed(lab.run(second, post_touch=[readback]), "Drive ")
    assert lab.events().count("touch") == 1
    assert lab.state.read_bytes() == saved
    assert {p.name for p in lab.archive.iterdir()} == {archive_name(first), archive_name(second)}


def test_stale_download_cannot_advance_state(lab):
    old, new = kdbx(b"old"), kdbx(b"new")
    good(lab.run(old))
    saved = lab.state.read_bytes()
    failed(lab.run(old, versions=[[metadata(new, FIRST_TIME)]]), "downloaded bytes")
    assert "backup" not in lab.events() and "touch" not in lab.events()
    assert lab.state.read_bytes() == saved


@pytest.mark.parametrize(("invalid", "message"), [
    (lambda data: data[:100], "outside the configured bounds"),
    (lambda data: b"x" + data[1:], "structurally valid KDBX4"),
    (lambda data: data[:20] + b"x" + data[21:], "structurally valid KDBX4"),
    (lambda data: data[:-16], "structurally valid KDBX4"),
])
def test_bad_structure_or_small_file_is_never_backed_up(lab, invalid, message):
    failed(lab.run(invalid(kdbx(b"first"))), message)
    assert not list(lab.archive.iterdir())
    assert not lab.state.exists()


def test_size_is_bounded_before_and_during_download(lab):
    data = kdbx(b"first")
    too_large = dict(metadata(data, FIRST_TIME), size=str(16 * 1024 * 1024 + 1))
    failed(lab.run(data, versions=[[too_large]]), "outside the configured bounds")
    assert "download" not in lab.events()
    failed(lab.run(data + b"x" * 100, versions=[[metadata(data, FIRST_TIME)]]), "downloaded bytes")
    assert "backup" not in lab.events()
    assert not list(lab.runtime.iterdir())


@pytest.mark.parametrize(("stage", "message"), [
    ("folder", "metadata query failed"),
    ("incomplete-folder", "metadata query returned errors"),
    ("incomplete-file", "metadata query returned errors"),
    ("download", "download failed"),
    ("ssh", "Commonserver backup failed (exit 255)"),
    ("receipt", "verification receipt does not match"),
    ("transport-data", "Commonserver backup failed"),
    ("touch", "timestamp update failed"),
])
def test_failures_preserve_verified_state(lab, stage, message):
    first, second = kdbx(b"first"), kdbx(b"second")
    good(lab.run(first))
    saved = lab.state.read_bytes()
    failed(lab.run(second, fail=stage), message)
    assert lab.state.read_bytes() == saved
    expected = {archive_name(first), archive_name(second)} if stage == "touch" else {archive_name(first)}
    assert {p.name for p in lab.archive.iterdir()} == expected


@pytest.mark.parametrize("existing", ["correct", "bad-content", "bad-permissions", "symlink", "directory"])
def test_existing_backup_is_never_replaced(lab, existing):
    data = kdbx(b"first")
    target = lab.archive / archive_name(data)
    if existing == "directory":
        target.mkdir()
    elif existing == "symlink":
        target.symlink_to(lab.binding)
    else:
        target.write_bytes(b"x" * len(data) if existing == "bad-content" else data)
        target.chmod(0o644 if existing == "bad-permissions" else 0o600)
    before = target.lstat()
    result = lab.run(data)
    after = target.lstat()
    assert (before.st_ino, before.st_mode, before.st_mtime_ns) == (after.st_ino, after.st_mode, after.st_mtime_ns)
    assert list(lab.archive.iterdir()) == [target]
    if existing == "correct":
        good(result)
    else:
        failed(result, "Commonserver backup failed")
        assert not lab.state.exists()


@pytest.mark.parametrize("case", ["missing", "insecure", "corrupt", "wrong-id", "duplicate-fields", "symlink"])
def test_binding_and_state_fall_closed_before_network(lab, case):
    data = kdbx(b"first")
    good(lab.run(data))
    if case == "insecure":
        lab.binding.chmod(0o644)
    elif case == "missing":
        lab.binding.unlink()
    elif case == "corrupt":
        lab.state.write_text("{")
    elif case == "wrong-id":
        lab.binding.write_text("test-some-other-drive-file\n")
    elif case == "duplicate-fields":
        lab.state.write_bytes(lab.state.read_bytes().replace(b"{", b'{"version": 1, '))
    else:
        lab.state.unlink()
        lab.state.symlink_to(lab.binding)
    result = lab.run(data)
    failed(result, "KeePass Drive guard:")
    assert not lab.events()


@pytest.mark.parametrize("case", ["duplicate-id", "duplicate-name", "wrong-id", "shortcut", "missing-hash", "duplicate-folder"])
def test_drive_identity_and_hash_are_required_before_download(lab, case):
    data = kdbx(b"first")
    file = metadata(data, FIRST_TIME)
    rows = [file]
    options = {}
    if case == "duplicate-id":
        rows.append(dict(file))
    elif case == "duplicate-name":
        rows.append(dict(file, id="different-object"))
    elif case == "wrong-id":
        file["id"] = "different-object"
    elif case == "shortcut":
        file["mimeType"] = "application/vnd.google-apps.shortcut"
    elif case == "missing-hash":
        del file["sha256Checksum"]
    else:
        folder = {"id": FOLDER_ID, "name": "KeePass", "mimeType": "application/vnd.google-apps.folder"}
        options["folders"] = [folder, dict(folder, id="different-folder")]
    failed(lab.run(data, versions=[rows], **options), "KeePass Drive guard:")
    assert "download" not in lab.events()
    assert not list(lab.archive.iterdir())
    assert not lab.state.exists()
