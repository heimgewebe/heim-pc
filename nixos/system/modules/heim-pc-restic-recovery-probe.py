#!/usr/bin/env python3
"""Root-owned, fixed-argument NixOS Restic restore proof (no caller-provided paths)."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

MOUNT = Path("/var/lib/heim-pc-backup")
REPO = MOUNT / "restic" / "heim-pc"
PASSWORD = Path("/persist/secrets/restic/heim-pc-password")
STATE = Path("/var/lib/heim-pc-restic-recovery-probe")
PROOF = STATE / "proof.json"
BACKUP_UUID = "9b626294-7913-4be0-88fa-96b314e96ee5"
REPOSITORY_ID = "85ee278eeb58f42c26745796cb7b23239d4c7c01f5f4d00f2c10e216cefa4972"
HOST = "heim-pc-nixos"
TAG = "nixos-seagate"
SOURCE = "/persist/secrets/restic/heim-pc-excludes"
MAX_AGE_SECONDS = 24 * 3600
CHECK_PARTS = 10
CHECK_CURSOR = STATE / "check-cursor.json"
COMMONTHING_ARCHIVE = Path("/home/alex/merges/weltgewebe-production-backups")
COMMONTHING_PROOF_NAME = "commonthing-artifact-proof.json"
COMMONTHING_METADATA_MAX_BYTES = 4096
COMMONTHING_CIPHER_MAX_BYTES = 2 * 1024**3
COMMONTHING_DISK_RESERVE_BYTES = 1024**3
COMMONTHING_MAX_AGE_SECONDS = 48 * 3600


def _command(argv: list[str], *, timeout: int = 300, binary: bool = False):
    outcome = subprocess.run(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=not binary, timeout=timeout, check=False,
    )
    if outcome.returncode != 0:
        raise RuntimeError(f"root recovery command failed: {Path(argv[0]).name} (exit {outcome.returncode})")
    return outcome.stdout


def _restic(*argv: str, timeout: int = 300, binary: bool = False):
    return _command(
        ["restic", "--repo", str(REPO), "--password-file", str(PASSWORD), *argv],
        timeout=timeout, binary=binary,
    )


def _mount_identity() -> str:
    if REPO.is_symlink() or not REPO.is_dir():
        raise RuntimeError("native backup repository missing or symlinked")
    lines = _command([
        "findmnt", "-rn", "-T", str(MOUNT), "-t", "ext4",
        "-o", "TARGET,SOURCE,FSTYPE",
    ]).splitlines()
    fields = [line.split() for line in lines if line.strip()]
    if len(fields) != 1 or len(fields[0]) != 3:
        raise RuntimeError("native backup mount identity is ambiguous")
    target, device, fstype = fields[0]
    if target != str(MOUNT) or not device.startswith("/dev/") or fstype != "ext4":
        raise RuntimeError("native backup mount identity mismatch")
    uuid = _command(["lsblk", "-ndo", "UUID", device]).strip()
    if uuid != BACKUP_UUID:
        raise RuntimeError("native backup UUID mismatch")
    config = json.loads(_restic("cat", "config", "--no-cache", "--no-lock"))
    if not isinstance(config, dict) or config.get("id") != REPOSITORY_ID:
        raise RuntimeError("native backup Restic repository ID mismatch")
    return device


def _snapshot(now: int) -> tuple[str, int]:
    rows = json.loads(_restic("snapshots", "--json", "--host", HOST, "--tag", TAG))
    if not isinstance(rows, list):
        raise RuntimeError("native backup snapshot listing is invalid")
    candidates = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        full_id = item.get("id")
        paths = item.get("paths")
        tags = item.get("tags")
        if (not isinstance(full_id, str) or not re.fullmatch(r"[0-9a-f]{64}", full_id)
                or item.get("hostname") != HOST or not isinstance(paths, list)
                or not isinstance(tags, list) or TAG not in tags
                or not {"/etc", "/persist", "/home/alex"}.issubset(
                    {p for p in paths if isinstance(p, str)})
                or not isinstance(item.get("time"), str)):
            continue
        try:
            at = int(datetime.fromisoformat(
                item["time"].replace("Z", "+00:00")).astimezone(timezone.utc).timestamp())
        except (ValueError, OverflowError):
            continue
        if 0 <= now - at <= MAX_AGE_SECONDS:
            candidates.append((at, full_id))
    if not candidates:
        raise RuntimeError("no fresh complete native backup snapshot")
    return max(candidates)[1], max(candidates)[0]


def _read_regular_restored(stage: str, source: str, expected_size: int, *,
                           digest_only: bool = False) -> bytes | str:
    # O_NOFOLLOW on every path segment: a symlink restored from an otherwise
    # valid snapshot must not make the root reader leave its private stage.
    parts = source.split("/")[1:]
    if not source.startswith("/") or not parts or any(part in ("", ".", "..") for part in parts):
        raise RuntimeError("root-owned Restic restore path is invalid")
    parent_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child_fd = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=parent_fd,
            )
            os.close(parent_fd)
            parent_fd = child_fd
        file_fd = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=parent_fd,
        )
        try:
            metadata = os.fstat(file_fd)
            if (not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_size != expected_size
                    or metadata.st_nlink != 1):
                raise RuntimeError("root-owned Restic restore type or size mismatch")
            remaining = expected_size
            chunks: list[bytes] = []
            digest = hashlib.sha256()
            while remaining:
                chunk = os.read(file_fd, min(remaining, 1024 * 1024))
                if not chunk:
                    raise RuntimeError("root-owned Restic restore ended early")
                if digest_only:
                    digest.update(chunk)
                else:
                    chunks.append(chunk)
                remaining -= len(chunk)
            after = os.fstat(file_fd)
            if (os.read(file_fd, 1) or
                    (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns, metadata.st_nlink)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)):
                raise RuntimeError("root-owned Restic restore changed during read")
            return digest.hexdigest() if digest_only else b"".join(chunks)
        finally:
            os.close(file_fd)
    except OSError as exc:
        raise RuntimeError("root-owned Restic restore type or size mismatch") from exc
    finally:
        os.close(parent_fd)


def _read_regular_restored_bytes(stage: str, source: str, expected_size: int) -> bytes:
    result = _read_regular_restored(stage, source, expected_size)
    assert isinstance(result, bytes)
    return result


def _restore_digest(snapshot_id: str) -> str:
    rows = [_line for _line in _restic(
        "ls", "--json", snapshot_id, SOURCE).splitlines() if _line.strip()]
    entries = [json.loads(row) for row in rows]
    matching = [item for item in entries if isinstance(item, dict)
                and item.get("message_type") == "node"
                and item.get("path") == SOURCE and item.get("type") == "file"
                and isinstance(item.get("size"), int)
                and not isinstance(item.get("size"), bool)
                and 0 < item["size"] <= 65536]
    if len(matching) != 1:
        raise RuntimeError("native backup probe file missing or unsafe")
    size = matching[0]["size"]
    with tempfile.TemporaryDirectory(prefix="root-restic-restore-", dir=str(STATE)) as stage:
        _restic("restore", snapshot_id, "--target", stage,
                "--include", SOURCE, "--verify", timeout=1200)
        restored_sha = hashlib.sha256(
            _read_regular_restored_bytes(stage, SOURCE, size)
        ).hexdigest()
        # Never log or publish the content of the root-only probe file.
        dump = _restic("dump", snapshot_id, SOURCE, timeout=300, binary=True)
        if len(dump) != size or hashlib.sha256(dump).hexdigest() != restored_sha:
            raise RuntimeError("restored bytes differ from independent Restic dump")
        return restored_sha



class CommonthingUnavailable(RuntimeError):
    """Expected product-data absence or incompatibility, not a Restic failure."""


def _commonthing_kv(raw: bytes) -> dict[str, str]:
    if not 1 <= len(raw) <= COMMONTHING_METADATA_MAX_BYTES:
        raise CommonthingUnavailable("Commonthing recovery metadata exceeds bounds")
    fields: dict[str, str] = {}
    try:
        lines = raw.decode("ascii").removesuffix("\n").split("\n")
    except UnicodeError as exc:
        raise CommonthingUnavailable("Commonthing recovery metadata is not ASCII") from exc
    for line in lines:
        key, sep, value = line.partition("=")
        if (not sep or not re.fullmatch(r"[a-z][a-z0-9_]*", key) or key in fields
                or not value or any(not 32 <= ord(ch) <= 126 for ch in value)):
            raise CommonthingUnavailable("Commonthing recovery metadata is malformed")
        fields[key] = value
    return fields


def _commonthing_stamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError) as exc:
        raise CommonthingUnavailable("Commonthing recovery timestamp is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CommonthingUnavailable("Commonthing recovery timestamp lacks timezone")
    return parsed.astimezone(timezone.utc)


def _commonthing_fields(record: dict[str, str], expected: dict[str, str]) -> None:
    if any(record.get(key) != value for key, value in expected.items()):
        raise CommonthingUnavailable("Commonthing recovery metadata binding mismatch")


def _commonthing_restic(*args: str, timeout: int) -> str:
    """An exhausted product time budget is not a repository integrity error."""
    try:
        return _restic(*args, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise CommonthingUnavailable("Commonthing restore command timed out") from exc


def _cleanup_commonthing_stages() -> None:
    # Only this fixed oneshot owns the private, root-owned stage directories.
    # Refuse unsafe candidates; never follow links or remove a generic path.
    if not shutil.rmtree.avoids_symlink_attacks:
        raise CommonthingUnavailable("safe Commonthing stage cleanup unavailable")
    for path in STATE.glob("commonthing-restic-restore-*"):
        if not re.fullmatch(r"commonthing-restic-restore-[a-z0-9_]{8}", path.name):
            continue
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            continue
        try:
            shutil.rmtree(path)
        except OSError as exc:
            raise CommonthingUnavailable("Commonthing stale stage cleanup failed") from exc


def _commonthing_snapshot_size(snapshot: str, path: str, maximum: int) -> int:
    entries = [json.loads(row) for row in _commonthing_restic(
        "ls", "--json", snapshot, path, timeout=30
    ).splitlines() if row.strip()]
    matching = [item for item in entries if isinstance(item, dict)
                and item.get("message_type") == "node" and item.get("path") == path]
    if (len(matching) != 1 or matching[0].get("type") != "file"
            or type(matching[0].get("size")) is not int
            or not 1 <= matching[0]["size"] <= maximum):
        raise CommonthingUnavailable("Commonthing snapshot artifact absent, unsafe or oversized")
    return matching[0]["size"]


def _restore_commonthing_artifacts(
    snapshot: str, snapshot_time: int, invocation: str,
) -> dict[str, object]:
    """Restore four fixed Commonthing artifacts from the already bound snapshot.

    Restore only encrypted backup bytes and nonsecret metadata. The separate
    PostgreSQL restore must prove decryption/import of the identical bytes;
    this root-only service never needs that private identity.
    """
    if (not re.fullmatch(r"[0-9a-f]{64}", snapshot)
            or not re.fullmatch(r"[0-9a-f]{32}", invocation)):
        raise RuntimeError("Commonthing snapshot or backup invocation identity invalid")
    snapshot_at = datetime.fromtimestamp(snapshot_time, timezone.utc)
    if not 0 <= time.time() - snapshot_time <= MAX_AGE_SECONDS:
        raise CommonthingUnavailable("Commonthing snapshot is not fresh")
    _cleanup_commonthing_stages()
    pull_path = str(COMMONTHING_ARCHIVE / "latest-pull.receipt")
    pull_size = _commonthing_snapshot_size(snapshot, pull_path, COMMONTHING_METADATA_MAX_BYTES)
    if shutil.disk_usage(STATE).free < COMMONTHING_DISK_RESERVE_BYTES + pull_size:
        raise CommonthingUnavailable("Commonthing restore disk reserve unavailable")
    with tempfile.TemporaryDirectory(prefix="commonthing-restic-restore-", dir=str(STATE)) as private:
        # The outer 0700 root-owned directory is never a Restic target;
        # restored directory metadata cannot make its contents user-writable.
        stage = str(Path(private) / "restore")
        Path(stage).mkdir(mode=0o700)
        # The filename is selected from the restored snapshot's receipt, never
        # from a mutable live user directory. Validate it before any inclusion.
        _commonthing_restic("restore", snapshot, "--target", stage, "--include", pull_path,
                            "--verify", timeout=60)
        pull_raw = _read_regular_restored_bytes(stage, pull_path, pull_size)
        pull = _commonthing_kv(pull_raw)
        cipher_name = pull.get("file", "")
        if (len(cipher_name) > 200 or ".." in cipher_name
                or not re.fullmatch(r"weltgewebe-postgres-[A-Za-z0-9._-]+\.sql\.gz\.age", cipher_name)):
            raise CommonthingUnavailable("Commonthing restored backup filename invalid")
        cipher_sha = pull.get("sha256", "")
        plain_sha = pull.get("plaintext_sha256", "")
        if not (re.fullmatch(r"[0-9a-f]{64}", cipher_sha)
                and re.fullmatch(r"[0-9a-f]{64}", plain_sha)):
            raise CommonthingUnavailable("Commonthing recovery digest invalid")
        _commonthing_fields(pull, {
            "contract": "weltgewebe-offhost-backup-pull-v2",
            "remote_host": "commonserver-backup", "encryption": "age", "result": "ok",
        })
        pulled_at = _commonthing_stamp(pull.get("pulled_at", ""))
        if not 0 <= (snapshot_at - pulled_at).total_seconds() <= COMMONTHING_MAX_AGE_SECONDS:
            raise CommonthingUnavailable("Commonthing restored pull is stale or newer than snapshot")
        plain_name = cipher_name.removesuffix(".age")
        stem = plain_name.removesuffix(".sql.gz")
        cipher_path = str(COMMONTHING_ARCHIVE / cipher_name)
        age_path = str(COMMONTHING_ARCHIVE / (stem + ".age.sha256.manifest"))
        plain_path = str(COMMONTHING_ARCHIVE / (stem + ".sha256.manifest"))
        sizes = {
            cipher_path: _commonthing_snapshot_size(snapshot, cipher_path, COMMONTHING_CIPHER_MAX_BYTES),
            age_path: _commonthing_snapshot_size(snapshot, age_path, COMMONTHING_METADATA_MAX_BYTES),
            plain_path: _commonthing_snapshot_size(snapshot, plain_path, COMMONTHING_METADATA_MAX_BYTES),
        }
        if shutil.disk_usage(STATE).free < COMMONTHING_DISK_RESERVE_BYTES + sum(sizes.values()):
            raise CommonthingUnavailable("Commonthing restore disk reserve unavailable")
        _commonthing_restic("restore", snapshot, "--target", stage,
                            "--include", cipher_path, "--include", age_path, "--include", plain_path,
                            "--verify", timeout=240)
        age_raw = _read_regular_restored_bytes(stage, age_path, sizes[age_path])
        plain_raw = _read_regular_restored_bytes(stage, plain_path, sizes[plain_path])
        age, plain = _commonthing_kv(age_raw), _commonthing_kv(plain_raw)
        _commonthing_fields(age, {
            "contract": "weltgewebe-postgres-backup-age-v1",
            "file": cipher_name, "sha256": cipher_sha, "bytes": str(sizes[cipher_path]),
            "format": "age-encryption.org/v1", "plaintext_file": plain_name,
            "plaintext_sha256": plain_sha, "recipients": pull.get("recipients", ""),
        })
        _commonthing_fields(plain, {
            "contract": "weltgewebe-postgres-backup-v1", "file": plain_name,
            "sha256": plain_sha,
            "tables": "domain_accounts,domain_nodes,domain_edges,sessions,passkey_credentials,_sqlx_migrations",
        })
        if not pull.get("recipients") or not re.fullmatch(r"[1-9][0-9]{0,17}", plain.get("bytes", "")):
            raise CommonthingUnavailable("Commonthing recovery manifest fields invalid")
        for field in ("publication_sequence", "git_commit"):
            if age.get(field) != plain.get(field):
                raise CommonthingUnavailable("Commonthing recovery manifest identity mismatch")
        if ("publication_sequence" in age
                and not re.fullmatch(r"[1-9][0-9]{0,17}", age["publication_sequence"])):
            raise CommonthingUnavailable("Commonthing recovery publication sequence invalid")
        if "git_commit" in age and not re.fullmatch(r"[0-9a-f]{40}", age["git_commit"]):
            raise CommonthingUnavailable("Commonthing recovery source identity invalid")
        created_at = _commonthing_stamp(age.get("created_at", ""))
        observed_at = datetime.now(timezone.utc)
        if (created_at != _commonthing_stamp(plain.get("created_at", ""))
                or not created_at <= pulled_at <= snapshot_at <= observed_at
                or (observed_at - created_at).total_seconds() > COMMONTHING_MAX_AGE_SECONDS):
            raise CommonthingUnavailable("Commonthing restored backup chronology or freshness invalid")
        actual_cipher_sha = _read_regular_restored(
            stage, cipher_path, sizes[cipher_path], digest_only=True,
        )
        if actual_cipher_sha != cipher_sha:
            raise CommonthingUnavailable("Commonthing restored ciphertext digest mismatch")
        restored_files = [
            {"archive_path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            for path, raw in ((pull_path, pull_raw), (age_path, age_raw), (plain_path, plain_raw))
        ]
        restored_files.append({
            "archive_path": cipher_path, "bytes": sizes[cipher_path], "sha256": actual_cipher_sha,
        })
        return {
            "schema_version": 2, "kind": "commonthing.restic-artifact-restore.v2",
            "result": "pass", "host": "heim-pc", "root_execution": True,
            "repository": str(REPO), "repository_id": REPOSITORY_ID,
            "backup_uuid": BACKUP_UUID, "snapshot_host": HOST, "snapshot_tag": TAG,
            "backup_invocation_id": invocation, "snapshot_id": snapshot,
            "snapshot_created_at": snapshot_at.isoformat(),
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "restore_mode": "isolated-restic-to-disposable-directory",
            "restic_restore_exit_code": 0, "verified_by": "restic-restore-verify-sha256",
            "source_latest_age_pull_receipt_sha256": hashlib.sha256(pull_raw).hexdigest(),
            "restored_files": sorted(restored_files, key=lambda row: row["archive_path"]),
        }



def _journal_backup_run(*, allow_pending: bool = False) -> tuple[str, int, int, int, int]:
    """Recover the latest completed backup from trusted journal evidence.

    Only the final recovery recheck may tolerate a later backup invocation
    which has started but has not yet saved a new snapshot. Initial admission
    still requires a completed systemd backup via _backup_timer_ready.
    """
    service = "restic-backups-heim-pc.service"

    def journal_rows(selector: str) -> list[dict[str, object]]:
        raw = _command(["journalctl", "--system", "--no-pager",
                        "--output=json", "-n", "300", selector], timeout=30)
        try:
            rows = [json.loads(line) for line in raw.splitlines()]
        except (ValueError, TypeError) as exc:
            raise RuntimeError("native Restic journal is malformed") from exc
        if any(not isinstance(row, dict) for row in rows):
            raise RuntimeError("native Restic journal is malformed")
        return rows

    markers = {
        "Starting " + service + "...": ("start", "7d4958e842da4a758f6c1cdc7b36dcc5"),
        "Finished " + service + ".": ("finish", "39f53479d3a045ac8e11786248231fbf"),
    }
    timeline: list[tuple[str, str, int, int]] = []
    for row in journal_rows("UNIT=" + service):
        if (row.get("_PID") != "1" or row.get("_SYSTEMD_UNIT") != "init.scope"
                or row.get("UNIT") != service):
            continue
        message = row.get("MESSAGE")
        marker = markers.get(message) if isinstance(message, str) else None
        if marker is not None and row.get("MESSAGE_ID") == marker[1]:
            kind = marker[0]
        elif isinstance(message, str) and (
                message.startswith("Failed to start " + service)
                or message.startswith(service + ": Failed with result")):
            kind = "failed"
        else:
            continue
        boot = row.get("_BOOT_ID")
        real = row.get("__REALTIME_TIMESTAMP")
        mono = row.get("__MONOTONIC_TIMESTAMP")
        if (not isinstance(boot, str) or not re.fullmatch(r"[0-9a-f]{32}", boot)
                or not isinstance(real, str) or not re.fullmatch(r"[0-9]{1,20}", real)
                or not isinstance(mono, str) or not re.fullmatch(r"[0-9]{1,20}", mono)):
            raise RuntimeError("native Restic journal timestamp identity invalid")
        timeline.append((kind, boot, int(real), int(mono)))
    pending = None
    if allow_pending and timeline and timeline[-1][0] == "start":
        pending = timeline.pop()
    if len(timeline) < 2 or [item[0] for item in timeline[-2:]] != ["start", "finish"]:
        raise RuntimeError("native Restic journal has no latest successful backup run")
    started, finished = timeline[-2:]
    if pending is not None:
        if (pending[2] <= finished[2]
                or pending[1] == finished[1] and pending[3] <= finished[3]):
            raise RuntimeError("native Restic pending backup interval is invalid")
        fields = ("LoadState", "ActiveState", "Result", "ExecMainCode",
                  "ExecMainStatus", "InvocationID", "ExecMainStartTimestamp")
        output = _command([
            "systemctl", "--timestamp=unix", "show",
            *[part for key in fields for part in ("-p", key)], service,
        ])
        values: dict[str, str] = {}
        for line in output.splitlines():
            key, sep, value = line.partition("=")
            if not sep or key not in fields or key in values:
                raise RuntimeError("native Restic pending unit state is ambiguous")
            values[key] = value
        start = values.get("ExecMainStartTimestamp", "")
        if (set(values) != set(fields) or values["LoadState"] != "loaded"
                or values["ActiveState"] != "activating"
                or values["Result"] != "success"
                or values["ExecMainCode"] != "0" or values["ExecMainStatus"] != "0"
                or re.fullmatch(r"[0-9a-f]{32}", values["InvocationID"]) is None
                or re.fullmatch(r"@[0-9]+", start) is None
                or abs(int(start[1:]) * 1_000_000 - pending[2]) > 3_000_000):
            raise RuntimeError("native Restic pending backup has no trusted active invocation")
    if (started[1] != finished[1] or not started[2] < finished[2]
            or not started[3] < finished[3]
            or not 0 <= int(time.time()) - finished[2] // 1_000_000 <= MAX_AGE_SECONDS):
        raise RuntimeError("native Restic journal backup interval invalid")
    invocations: list[str] = []
    for row in journal_rows("_SYSTEMD_UNIT=" + service):
        message = row.get("MESSAGE")
        if (not isinstance(message, str)
                or re.fullmatch(r"snapshot [0-9a-f]{8,64} saved", message) is None):
            continue
        if pending is not None and row.get("_BOOT_ID") == pending[1]:
            stamp = row.get("__REALTIME_TIMESTAMP")
            if not isinstance(stamp, str) or re.fullmatch(r"[0-9]{1,20}", stamp) is None:
                raise RuntimeError("native Restic newer snapshot has invalid journal time")
            if int(stamp) > finished[2]:
                raise RuntimeError("native Restic newer snapshot saved during recovery")
        if row.get("_BOOT_ID") != started[1]:
            continue
        real = row.get("__REALTIME_TIMESTAMP")
        mono = row.get("__MONOTONIC_TIMESTAMP")
        invocation = row.get("_SYSTEMD_INVOCATION_ID")
        if (not isinstance(real, str) or re.fullmatch(r"[0-9]{1,20}", real) is None
                or not isinstance(mono, str) or re.fullmatch(r"[0-9]{1,20}", mono) is None
                or not isinstance(invocation, str)
                or re.fullmatch(r"[0-9a-f]{32}", invocation) is None):
            raise RuntimeError("native Restic journal snapshot identity invalid")
        if (started[2] <= int(real) <= finished[2]
                and started[3] <= int(mono) <= finished[3]):
            invocations.append(invocation)
    if len(invocations) != 1:
        raise RuntimeError("native Restic journal has no unique backed-up invocation")
    return (invocations[0], started[2] // 1_000_000, finished[2] // 1_000_000,
            started[3], finished[3])


def _backup_timer_ready() -> tuple[str, int, int, int, int]:
    """Identify one completed successful service invocation, not stale unit defaults."""
    for operation in ("is-enabled", "is-active"):
        _command(["systemctl", operation, "--quiet", "restic-backups-heim-pc.timer"])
    properties = (
        "LoadState", "Result", "ExecMainStatus", "ExecMainCode",
        "ExecMainStartTimestamp", "ExecMainExitTimestamp",
        "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic",
        "InvocationID",
    )
    output = _command([
        "systemctl", "--timestamp=unix", "show",
        *[part for key in properties for part in ("-p", key)],
        "restic-backups-heim-pc.service",
    ])
    values: dict[str, str] = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in properties or key in values:
            raise RuntimeError("native Restic system backup service has not succeeded")
        values[key] = value
    if (set(values) == set(properties) and values["LoadState"] == "loaded"
            and values["Result"] == "success" and values["ExecMainStatus"] == "0"
            and values["ExecMainCode"] == "0" and values["InvocationID"] == ""
            and values["ExecMainStartTimestamp"] == ""
            and values["ExecMainExitTimestamp"] == ""
            and values["ExecMainStartTimestampMonotonic"] == "0"
            and values["ExecMainExitTimestampMonotonic"] == "0"):
        # systemd GC erases oneshot run properties; the trusted journal survives.
        return _journal_backup_run()
    if (
        set(values) != set(properties)
        or values["LoadState"] != "loaded"
        or values["Result"] != "success"
        or values["ExecMainStatus"] != "0"
        or values["ExecMainCode"] != "1"
        or re.fullmatch(r"[0-9a-f]{32}", values["InvocationID"]) is None
    ):
        raise RuntimeError("native Restic system backup service has not succeeded")
    for key in ("ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic"):
        if re.fullmatch(r"[0-9]+", values[key]) is None:
            raise RuntimeError("native Restic system backup service has not succeeded")
    try:
        started_mono = int(values["ExecMainStartTimestampMonotonic"])
        exited_mono = int(values["ExecMainExitTimestampMonotonic"])
        # --timestamp=unix produces @<seconds>; empty/n/a timestamps fail closed.
        if (re.fullmatch(r"@[0-9]+", values["ExecMainStartTimestamp"]) is None
                or re.fullmatch(r"@[0-9]+", values["ExecMainExitTimestamp"]) is None):
            raise ValueError("missing unix timestamps")
        started = int(values["ExecMainStartTimestamp"][1:])
        exited = int(values["ExecMainExitTimestamp"][1:])
    except ValueError as exc:
        raise RuntimeError("native Restic system backup service has not succeeded") from exc
    if not (0 < started_mono < exited_mono
            and 0 < started <= exited <= int(time.time()) + 2):
        raise RuntimeError("native Restic system backup service has not succeeded")
    return values["InvocationID"], started, exited, started_mono, exited_mono


def _require_backup_snapshot_in_journal(
    snapshot_id: str, backup_run: tuple[str, int, int, int, int],
) -> None:
    """Require Restic's saved-snapshot marker from the exact systemd invocation.

    A snapshot merely timestamped during the successful service window could
    have been created by another process. The journal's trusted underscore
    fields bind the save message to systemd's actual invocation/cgroup.
    """
    invocation, start, end, start_mono, end_mono = backup_run
    lines = _command([
        "journalctl", "--system", "--no-pager", "--output=json", "-n", "300",
        "_SYSTEMD_INVOCATION_ID=" + invocation,
    ], timeout=30).splitlines()
    matches = 0
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError("native Restic backup journal evidence is malformed") from exc
        if (not isinstance(event, dict)
                or event.get("_SYSTEMD_INVOCATION_ID") != invocation
                or event.get("_SYSTEMD_UNIT") != "restic-backups-heim-pc.service"):
            raise RuntimeError("native Restic backup journal invocation identity mismatch")
        message = event.get("MESSAGE")
        if not isinstance(message, str):
            raise RuntimeError("native Restic backup journal message is malformed")
        marker = re.fullmatch(r"snapshot ([0-9a-f]{8,64}) saved", message)
        if marker is None:
            continue
        micros = event.get("__REALTIME_TIMESTAMP")
        mono = event.get("__MONOTONIC_TIMESTAMP")
        if (
            not isinstance(micros, str) or re.fullmatch(r"[0-9]{1,20}", micros) is None
            or not isinstance(mono, str) or re.fullmatch(r"[0-9]{1,20}", mono) is None
            or not snapshot_id.startswith(marker.group(1))
            or not start * 1_000_000 <= int(micros) < (end + 1) * 1_000_000
            or not start_mono <= int(mono) <= end_mono
        ):
            raise RuntimeError("native Restic snapshot lacks matching backup invocation journal proof")
        matches += 1
    if matches != 1:
        raise RuntimeError("native Restic snapshot lacks unique backup invocation journal proof")


def _snapshot_for_backup_run(
    now: int, backup_run: tuple[str, int, int, int, int],
) -> tuple[str, int]:
    snapshot_id, snapshot_time = _snapshot(now)
    if not backup_run[1] <= snapshot_time <= backup_run[2]:
        raise RuntimeError("native Restic snapshot is not from the successful backup service run")
    _require_backup_snapshot_in_journal(snapshot_id, backup_run)
    return snapshot_id, snapshot_time


def _require_backup_run_unchanged(backup_run: tuple[str, int, int, int, int]) -> None:
    # Preserve the existing direct completed-unit check. Only when a newer
    # scheduled backup is still activating may the trusted journal prove that
    # the previously pinned successful snapshot remains the latest completed.
    try:
        current = _backup_timer_ready()
    except RuntimeError as exc:
        if str(exc) != "native Restic system backup service has not succeeded":
            raise
        manager = _journal_backup_run(allow_pending=True)
        # A multi-ExecStart service reports ExecMain* for its final command;
        # PID1's Starting/Finished markers bound the whole service. Their
        # timestamps cannot be tuple-equal. Require the *same* trusted
        # invocation and both main-process intervals inside PID1's interval.
        # UTC seconds are rounded; monotonic microseconds have full precision.
        if (manager[0] != backup_run[0]
                or not manager[1] - 2 <= backup_run[1] <= backup_run[2] <= manager[2] + 2
                or not manager[3] <= backup_run[3] <= backup_run[4] <= manager[4]):
            raise RuntimeError(
                "native Restic backup service invocation changed during recovery"
            ) from exc
        return
    if current != backup_run:
        raise RuntimeError("native Restic backup service invocation changed during recovery")


def _write_proof(record: dict[str, object], *, path: Path | None = None) -> None:
    path = PROOF if path is None else path
    payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
    descriptor, temp = tempfile.mkstemp(prefix=".proof-", dir=str(STATE))
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        parent_fd = os.open(STATE, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def _next_check_part() -> int:
    """Only successful completed checks advance the repository-bound cursor."""
    try:
        record = json.loads(CHECK_CURSOR.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return 1
    if (not isinstance(record, dict)
            or record.get("repository_id") != REPOSITORY_ID
            or type(record.get("last_part")) is not int
            or not 1 <= record["last_part"] <= CHECK_PARTS):
        raise RuntimeError("rotating Restic check cursor is invalid")
    return record["last_part"] % CHECK_PARTS + 1


def _commit_check_part(part: int) -> None:
    if type(part) is not int or not 1 <= part <= CHECK_PARTS:
        raise RuntimeError("invalid rotating Restic check part")
    payload = (json.dumps({
        "repository_id": REPOSITORY_ID,
        "last_part": part,
        "completed_at_unix": int(time.time()),
    }, sort_keys=True, separators=(",", ":"))).encode()
    fd, temp = tempfile.mkstemp(prefix=".cursor-", dir=str(STATE))
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, CHECK_CURSOR)
        directory_fd = os.open(STATE, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def main() -> int:
    if len(sys.argv) != 1 or os.geteuid() != 0:
        raise RuntimeError("root-only fixed-argument recovery probe")
    directory = STATE.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
        raise RuntimeError("root proof directory is not trusted")
    # Retain a separately freshness-validated previous proof DURING the new
    # restore/check; replace it atomically on success, revoke it on failure.
    # The broker's mtime/started_at dispatch checks forbid satisfying a
    # NEW invocation with this prior proof.
    commonthing_path = PROOF.with_name(COMMONTHING_PROOF_NAME)
    try:
        started_at = int(time.time())
        started_monotonic = time.monotonic()
        mounted_device = _mount_identity()
        backup_run = _backup_timer_ready()
        snapshot_id, snapshot_time = _snapshot_for_backup_run(started_at, backup_run)
        restored_sha = _restore_digest(snapshot_id)
        part = _next_check_part()
        # Ten successful daily partitions cover the entire repository exactly once.
        check_mode = f"--read-data-subset={part}/{CHECK_PARTS}"
        _restic("check", check_mode, "--retry-lock", "45m", timeout=65 * 60)
        commonthing_proof = None
        try:
            # Four bounded listings and two restores can consume up to seven
            # minutes. Preserve room for them and final host revalidation
            # within the existing 80-minute systemd deadline. Leave a further
            # three minutes for local hashing and final revalidation.
            if time.monotonic() - started_monotonic > 70 * 60:
                raise CommonthingUnavailable("Commonthing restore time budget unavailable")
            # Preserve the pre-existing final host snapshot age check. Do not
            # start optional work near the freshness deadline either.
            if not 0 <= time.time() - snapshot_time <= MAX_AGE_SECONDS - 10 * 60:
                raise CommonthingUnavailable("Commonthing snapshot freshness budget unavailable")
            commonthing_proof = _restore_commonthing_artifacts(snapshot_id, snapshot_time, backup_run[0])
        except CommonthingUnavailable as exc:
            # Only known product-data absence/incompatibility is isolated.
            # Native nonzero Restic exits, malformed repository listings and
            # restored byte/type discrepancies invalidate BOTH
            # proofs through the outer handler, even if a rotating subset
            # check would have missed the affected pack.
            commonthing_path.unlink(missing_ok=True)
            print(f"Commonthing artifact restore unavailable: {exc}", file=sys.stderr)
        if _mount_identity() != mounted_device:
            raise RuntimeError("backup mount identity changed while proving recovery")
        _require_backup_run_unchanged(backup_run)
        completed = int(time.time())
        if not 0 <= completed - snapshot_time <= MAX_AGE_SECONDS:
            raise RuntimeError("snapshot stale after Restic check")
        _commit_check_part(part)
        # The v1 proof is consumed by Grabowski and its rootbroker with an exact
        # field set. Rotation state belongs exclusively to check-cursor.json.
        _write_proof({
            "schema_version": 1,
            "kind": "heim_pc.nixos_restic_recovery_root_proof",
            "started_at_unix": started_at,
            "completed_at_unix": completed,
            "snapshot_id": snapshot_id,
            "snapshot_time_unix": snapshot_time,
            "repository_id": REPOSITORY_ID,
            "backup_uuid": BACKUP_UUID,
            "backup_source": mounted_device,
            "restore_sha256": restored_sha,
            "restore_probe_valid": True,
            "repository_check_valid": True,
        })
        if commonthing_proof is not None:
            try:
                _write_proof(commonthing_proof, path=commonthing_path)
            except Exception as exc:
                commonthing_path.unlink(missing_ok=True)
                print(f"Commonthing artifact proof publication failed ({type(exc).__name__})", file=sys.stderr)
        return 0
    except Exception:
        # A failed integrity check must NEVER leave a stale success proof.
        try:
            commonthing_path.unlink(missing_ok=True)
        finally:
            PROOF.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"root recovery proof failed: {exc}", file=sys.stderr)
        sys.exit(1)
