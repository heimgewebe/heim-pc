"""Send the protected native bundle through the existing administrative SSH path."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

OUTPUT = Path("/var/lib/commonthing-recovery-output")
NAME = "recovery-bundle.json"
MAX_BUNDLE = 65536
MAX_ACK = 16384
REMOTE_COMMAND = (
    "/usr/bin/sudo -n /usr/bin/python3 -I -B "
    "/usr/local/libexec/weltgewebe-recovery-import-verifier "
    "--adopt-external-recovery"
)


class TransportError(RuntimeError):
    pass


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise TransportError("duplicate JSON field")
        result[key] = value
    return result


def decode(raw: bytes, limit: int) -> dict:
    if not 1 <= len(raw) <= limit:
        raise TransportError("invalid message size")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise TransportError("invalid JSON message") from exc
    if not isinstance(result, dict):
        raise TransportError("invalid message object")
    return result


def read_bundle() -> bytes:
    uid = pwd.getpwnam("commonthing-recovery").pw_uid
    directory = os.open(OUTPUT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o2750:
            raise TransportError("untrusted recovery output directory")
        fd = os.open(
            NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory,
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != uid
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o640
                or not 1 <= info.st_size <= MAX_BUNDLE
            ):
                raise TransportError("untrusted recovery bundle")
            raw = stream.read(MAX_BUNDLE + 1)
            if len(raw) != info.st_size:
                raise TransportError("recovery bundle size changed")
            return raw
    finally:
        os.close(directory)


def deliver(raw: bytes, ssh: str) -> str:
    bundle = decode(raw, MAX_BUNDLE)
    fields = {"age_manifest", "plaintext_manifest", "pull_receipt", "postgres_receipt", "restic_receipt"}
    if (
        set(bundle) != fields | {"schema_version", "kind"}
        or type(bundle["schema_version"]) is not int
        or bundle["schema_version"] != 1
        or bundle["kind"] != "commonthing.external-recovery-evidence.v1"
        or any(not isinstance(bundle[name], str) for name in fields)
    ):
        raise TransportError("unsupported native recovery bundle")
    digest = hashlib.sha256(raw).hexdigest()
    # Existing administrative SSH identity; do not extend the backup reader.
    # The remote root operator adopts validated evidence, never a release.
    completed = subprocess.run(
        [
            ssh, "-T",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=15",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no",
            "-o", "IdentitiesOnly=yes",
            "-o", "ClearAllForwardings=yes",
            "-o", "ForwardAgent=no",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "PermitLocalCommand=no",
            "-l", "alex", "commonserver", REMOTE_COMMAND,
        ],
        input=raw,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=60,
        check=False,
    )
    if completed.returncode != 0:
        raise TransportError("remote recovery import failed")
    ack = decode(completed.stdout, MAX_ACK)
    if (
        ack.get("status") != "evidence_adopted"
        or ack.get("operator_adopted") is not True
        or ack.get("source_authenticated") is not False
        or ack.get("release_authorized") is not False
        or ack.get("bundle_sha256") != digest
    ):
        raise TransportError("remote recovery acknowledgement mismatch")
    return digest


def main() -> int:
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        return 2
    try:
        # A newer producer may atomically replace the file while SSH is in
        # flight. Converge to the newest observed envelope, with a bounded
        # loop; the service's limited retry policy handles further churn.
        for _ in range(3):
            raw = read_bundle()
            digest = deliver(raw, sys.argv[1])
            if read_bundle() == raw:
                break
        else:
            raise TransportError("recovery output changed repeatedly")
    except (OSError, ValueError, UnicodeError, KeyError, TransportError, subprocess.TimeoutExpired):
        # Never echo the bundle, remote stdout/stderr or credentials.
        print("commonthing_recovery_transport=failed", file=sys.stderr)
        return 1
    print(f"commonthing_recovery_transport=adopted bundle_sha256={digest} release_authorized=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
