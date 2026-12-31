#!/usr/bin/env python3
"""Protect the encrypted daily vault using Drive metadata and an off-host snapshot."""

import fcntl
import hashlib
import json
import os
import re
import shlex
import stat
import struct
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path


REMOTE = "gdrive:"
FOLDER = "KeePass"
FILENAME = "Passwörter.kdbx"
MIN_SIZE = 512
MAX_SIZE = 16 * 1024 * 1024
MAX_HEADER = 64 * 1024
DRIVE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
SHA256 = re.compile(r"[0-9a-f]{64}")
DRIVE_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z")

# Commonserver already owns this private directory. Only the staging file is
# removed. A hard link publishes a fully verified file without replacing anything.
PUBLISH_BACKUP = r"""
set -eu
umask 077
digest=$1
size=$2
directory="$HOME/.local/share/heimgewebe/keepass-backups/alltag"
cd -P "$directory"
[ "$PWD" = "$directory" ]
uid=$(id -u)
[ "$(stat -c '%u:%a' -- .)" = "$uid:700" ]
target="$digest.kdbx"
verify() {
    [ ! -L "$1" ] && [ -f "$1" ] &&
        [ "$(stat -c '%u:%a:%s' -- "$1")" = "$uid:600:$size" ] &&
        [ "$(sha256sum < "$1")" = "$digest  -" ]
}
if [ ! -e "$target" ] && [ ! -L "$target" ]; then
    tmp=$(mktemp .incoming.XXXXXXXX)
    trap 'unlink -- "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    head -c "$((size + 1))" > "$tmp"
    verify "$tmp"
    sync -- "$tmp"
    # A concurrent publisher may have won. Verify its file below as well.
    ln -T -- "$tmp" "$target" || :
fi
verify "$target"
sync -- "$target" .
printf '%s\n' "$digest"
"""


class GuardError(Exception):
    pass


@dataclass(frozen=True)
class Version:
    drive_id: str
    folder_id: str
    size: int
    sha256: str
    mtime: datetime


def read_private(path, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise GuardError("binding or state file is not a private regular file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise GuardError("binding or state file exceeds its limit")
    return data


def read_binding(path):
    try:
        value = read_private(path, 129).decode("ascii").removesuffix("\n")
    except (FileNotFoundError, UnicodeError):
        raise GuardError("expected Drive file ID is missing or invalid") from None
    if not DRIVE_ID.fullmatch(value):
        raise GuardError("expected Drive file ID is invalid")
    return value


def parse_mtime(value):
    if not isinstance(value, str) or not DRIVE_TIME.fullmatch(value):
        raise ValueError("invalid Drive modification time")
    return datetime.fromisoformat(value)


def encode_state(version):
    return (json.dumps({
        "version": 1,
        "drive_id": version.drive_id,
        "folder_id": version.folder_id,
        "size": version.size,
        "sha256": version.sha256,
        "mtime": version.mtime.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    }, sort_keys=True) + "\n").encode("ascii")


def read_state(path, expected_id):
    try:
        data = read_private(path, 1024)
    except FileNotFoundError:
        return None
    try:
        saved = json.loads(data)
        version = Version(
            saved["drive_id"], saved["folder_id"], saved["size"],
            saved["sha256"], parse_mtime(saved["mtime"]),
        )
        if (
            version.drive_id != expected_id
            or not DRIVE_ID.fullmatch(version.folder_id)
            or type(version.size) is not int
            or not MIN_SIZE <= version.size <= MAX_SIZE
            or not SHA256.fullmatch(version.sha256)
            or data != encode_state(version)
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise GuardError("saved state is invalid or belongs to a different Drive file") from None
    return version


def write_state(path, directory_fd, version):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".state-", delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(encode_state(version))
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temp, path)
            os.fsync(directory_fd)
        finally:
            temp.unlink(missing_ok=True)


def run_command(command, stage, data=b"", *, require_clean_stderr=False):
    try:
        result = subprocess.run(
            command, input=data, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if require_clean_stderr else subprocess.DEVNULL,
            timeout=30, check=False,
        )
    except subprocess.TimeoutExpired:
        raise GuardError(f"{stage} timed out") from None
    except OSError:
        raise GuardError(f"{stage} could not start") from None
    if result.returncode:
        raise GuardError(f"{stage} failed (exit {result.returncode})")
    if result.stderr:
        raise GuardError(f"{stage} returned errors alongside its results")
    return result.stdout


def query_one(rclone, expression, name):
    # Query the literal name without rclone's path resolution or shortcut dereferencing.
    # Drive can report an incomplete search on stderr while rclone exits zero.
    raw = run_command(
        [*rclone, "backend", "query", REMOTE, expression], "Drive metadata query",
        require_clean_stderr=True,
    )
    try:
        entries = json.loads(raw)
    except ValueError:
        raise GuardError("Drive metadata response is invalid") from None
    if not isinstance(entries, list) or len(entries) != 1:
        raise GuardError("Drive name is missing or ambiguous")
    entry = entries[0]
    if (
        not isinstance(entry, dict)
        or entry.get("name") != name
        or entry.get("trashed", False) is not False
        or not isinstance(entry.get("id"), str)
        or not DRIVE_ID.fullmatch(entry["id"])
    ):
        raise GuardError("Drive object metadata does not match the requested name")
    return entry


def observe(rclone, expected_id):
    folder = query_one(rclone, f"'root' in parents and name = '{FOLDER}' and trashed = false", FOLDER)
    if folder.get("mimeType") != "application/vnd.google-apps.folder":
        raise GuardError("KeePass path is not a real Drive folder")
    folder_id = folder["id"]
    decomposed_name = unicodedata.normalize("NFD", FILENAME)
    file = query_one(
        rclone,
        f"'{folder_id}' in parents and trashed = false "
        f"and (name = '{FILENAME}' or name = '{decomposed_name}')",
        FILENAME,
    )
    kind = file.get("mimeType")
    if (
        file["id"] != expected_id
        or file.get("parents") != [folder_id]
        or not isinstance(kind, str)
        or not kind
        or kind.startswith("application/vnd.google-apps.")
    ):
        raise GuardError("Drive file identity, parent or type does not match the binding")
    try:
        raw_size = file["size"]
        sha256 = file["sha256Checksum"]
        mtime = parse_mtime(file["modifiedTime"])
        if not re.fullmatch(r"[1-9][0-9]{0,18}", raw_size) or not SHA256.fullmatch(sha256):
            raise ValueError
        size = int(raw_size)
    except (KeyError, TypeError, ValueError):
        raise GuardError("Drive size, SHA-256 or modification time is invalid") from None
    if not MIN_SIZE <= size <= MAX_SIZE:
        raise GuardError("Drive file size is outside the configured bounds")
    return Version(expected_id, folder_id, size, sha256, mtime)


def valid_kdbx4(data):
    """Check public header integrity and encrypted block framing without a key."""
    if data[:8] != bytes.fromhex("03d9a29a67fb4bb5") or data[10:12] != b"\x04\x00":
        return False
    end = min(MAX_HEADER, len(data) - 64)
    fields = set()
    offset = 12
    while offset + 5 <= end:
        field, length = struct.unpack_from("<BI", data, offset)
        start = offset + 5
        offset = start + length
        if offset > end or field in fields:
            return False
        if field == 0:
            if data[start:offset] != b"\r\n\r\n" or not {2, 3, 4, 7, 11} <= fields:
                return False
            break
        fields.add(field)
    else:
        return False
    if hashlib.sha256(data[:offset]).digest() != data[offset:offset + 32]:
        return False

    offset += 64  # Stored header hash and header HMAC
    payload_start = offset
    while offset + 36 <= len(data):
        length, = struct.unpack_from("<I", data, offset + 32)
        if length == 0:
            return offset > payload_start and offset + 36 == len(data)
        offset += 36 + length
    return False


def download(rclone, version):
    with tempfile.TemporaryDirectory(dir=os.environ["RUNTIME_DIRECTORY"]) as temp:
        path = Path(temp) / "snapshot.kdbx"
        # A local destination and copy by ID bypass FUSE and path substitution.
        run_command([
            *rclone, "backend", "copyid", REMOTE, version.drive_id, str(path),
            "--max-transfer", f"{MAX_SIZE + 1}B", "--cutoff-mode", "hard",
        ], "Drive download")
        with path.open("rb") as stream:
            data = stream.read(version.size + 1)
    if len(data) != version.size or hashlib.sha256(data).hexdigest() != version.sha256:
        raise GuardError("downloaded bytes do not match Drive size and SHA-256")
    if not valid_kdbx4(data):
        raise GuardError("download is not a structurally valid KDBX4 file")
    return data


def backup(version, data):
    receipt = run_command([
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes",
        "commonserver", shlex.join(["sh", "-c", PUBLISH_BACKUP, "sh", version.sha256, str(version.size)]),
    ], "Commonserver backup", data)
    if receipt != (version.sha256 + "\n").encode("ascii"):
        raise GuardError("Commonserver backup verification receipt does not match")


def guard(rclone, binding, state_path, directory_fd):
    expected_id = read_binding(binding)
    previous = read_state(state_path, expected_id)
    current = observe(rclone, expected_id)
    if previous and current.folder_id != previous.folder_id:
        raise GuardError("Drive folder changed since the last verified backup")
    if previous and current.sha256 == previous.sha256:
        if current.size != previous.size or current.mtime < previous.mtime:
            raise GuardError("Drive metadata regressed for the same SHA-256")
        if current.mtime == previous.mtime:
            return
        if observe(rclone, expected_id) != current or read_binding(binding) != expected_id:
            raise GuardError("Drive binding or metadata changed while confirming the new timestamp")
        write_state(state_path, directory_fd, current)
        return

    data = download(rclone, current)
    if observe(rclone, expected_id) != current:
        raise GuardError("Drive metadata changed during download")
    if read_binding(binding) != expected_id:
        raise GuardError("Drive binding changed during download")
    backup(current, data)
    if read_binding(binding) != expected_id or observe(rclone, expected_id) != current:
        raise GuardError("Drive binding or metadata changed after backup")

    touched = previous is not None and current.mtime <= previous.mtime
    if touched:
        now = datetime.now(timezone.utc)
        target = now.replace(microsecond=now.microsecond // 1000 * 1000)
        if target <= previous.mtime:
            raise GuardError("system clock cannot safely advance the Drive timestamp")
        # rclone has no conditional touch. Pin the verified parent and compare
        # identity, content and timestamp after the call. If the file path
        # becomes a directory, the filter prevents touch from walking its files.
        run_command([
            *rclone, "touch", REMOTE + FILENAME, "--no-create", "--recursive=false", "--exclude", "**",
            "--drive-root-folder-id", current.folder_id, "--drive-skip-shortcuts=true",
            "--drive-skip-gdocs=true", "--timestamp",
            target.replace(tzinfo=None).isoformat(timespec="milliseconds"),
        ], "Drive timestamp update")
        after = observe(rclone, expected_id)
        if after != replace(current, mtime=target):
            raise GuardError("Drive timestamp update did not return the expected object version")
        current = after

    if read_binding(binding) != expected_id:
        raise GuardError("Drive binding changed before committing state")
    write_state(state_path, directory_fd, current)
    if touched:
        print("KeePass Drive snapshot verified on Commonserver. Drive timestamp advanced.")
    else:
        print("KeePass Drive snapshot verified on Commonserver.")


def main(binding, drive_config):
    os.umask(0o077)
    rclone = [
        "rclone", "--config", drive_config, "--ask-password=false",
        "--retries", "1", "--low-level-retries", "1",
        "--log-level", "ERROR", "--log-file=", "--syslog=false",
    ]
    try:
        state_dir = Path(os.environ["STATE_DIRECTORY"])
        fd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
                raise GuardError("state directory is not private")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            guard(rclone, Path(binding), state_dir / "last-verified.json", fd)
        finally:
            os.close(fd)
    except GuardError as error:
        print(f"KeePass Drive guard: {error}", file=sys.stderr)
        return 1
    except (KeyError, OSError):
        print("KeePass Drive guard: private local storage unavailable or locked", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
