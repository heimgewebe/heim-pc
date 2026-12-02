"""Fixed service adapter for Commonthing recovery.

The root stage only publishes encrypted, hash-bound input. A distinct non-login
account owns the pinned restore runtime and systemd credentials. The ordinary
operator receives only a signed, non-authorizing envelope.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

INPUT = Path("/var/lib/commonthing-recovery-input")
OUTPUT = Path("/var/lib/commonthing-recovery-output")
ARCHIVE = Path("/home/alex/merges/weltgewebe-production-backups")
LABEL = "org.heimgewebe.commonthing.recovery-run"
MAX_ENVELOPE = 131072


def load_producer(source: Path):
    # The systemd unit supplies an immutable Nix store path, never a worktree.
    if not source.is_absolute() or source.parts[:3] != ("/", "nix", "store"):
        raise RuntimeError("producer source must be in the Nix store")
    source = source.resolve(strict=True)
    if source.parts[:3] != ("/", "nix", "store"):
        raise RuntimeError("producer source escaped Nix store")
    sys.path.insert(0, str(source))
    spec = importlib.util.spec_from_file_location(
        "commonthing_recovery_producer",
        source / "produce-postgres-offhost-recovery-evidence.py",
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("producer module unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_credentials_metadata() -> None:
    """Check root provisioning without opening or reading either private key."""
    if os.geteuid() != 0:
        raise RuntimeError("credential metadata check requires root")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for component in ("persist", "secrets", "commonthing-recovery"):
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("unsafe credential directory")
        for name in ("age-identity", "signing-key"):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o077
                    or not 1 <= info.st_size <= 16384):
                raise RuntimeError("unsafe credential metadata")
    finally:
        os.close(fd)


def root_input_stage(producer) -> None:
    if os.geteuid() != 0:
        raise RuntimeError("root input stage requires root")
    check_credentials_metadata()
    info = INPUT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("unsafe input state directory")
    original = producer.read_native_root_receipt()
    # No key or plaintext is present in this unit. Use the existing exact
    # source validator rather than reconstructing manifest logic here.
    with producer.prepare_native_restore_source(ARCHIVE, original) as (
        ciphertext, records, _identity,
    ), tempfile.TemporaryDirectory(prefix=".input-", dir=INPUT) as temp:
        stage = Path(temp) / "archive"
        stage.mkdir(mode=0o750)
        receipts = stage / "receipts"
        receipts.mkdir(mode=0o750)
        stem = ciphertext.name.removesuffix(".sql.gz.age")
        destinations = {
            "age_manifest": stage / (stem + ".age.sha256.manifest"),
            "plaintext_manifest": stage / (stem + ".sha256.manifest"),
            "pull_receipt": receipts / (stem + ".pulled-root-verified.receipt"),
        }
        for key, path in destinations.items():
            path.write_bytes(records[key])
        (stage / "latest-pull.receipt").write_bytes(records["pull_receipt"])
        shutil.copyfile(ciphertext, stage / ciphertext.name)
        # All members are created privately by this invocation, not
        # restored ownership/permissions from an untrusted archive.
        for path in stage.rglob("*"):
            os.chown(path, 0, info.st_gid)
            path.chmod(0o750 if path.is_dir() else 0o640)
        os.chown(stage, 0, info.st_gid)
        stage.chmod(0o750)
        if producer.read_native_root_receipt() != original:
            raise RuntimeError("root proof changed during input stage")
        target = INPUT / "archive"
        if target.exists() or target.is_symlink():
            if target.is_symlink() or target.lstat().st_uid != 0 or not target.is_dir():
                raise RuntimeError("unsafe previous input generation")
            shutil.rmtree(target)
        os.replace(stage, target)
        fd = os.open(INPUT, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def cleanup(podman: Path) -> None:
    # The dedicated account's container store is not alex's container store.
    # Do not stop or remove any container without the recovery label.
    if os.geteuid() == 0:
        raise RuntimeError("container cleanup must be unprivileged")
    env = {"HOME": os.environ["HOME"], "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"],
           "PATH": os.environ["PATH"], "LC_ALL": "C"}
    def command(*args: str) -> bytes:
        return subprocess.run(
            [str(podman), "--cgroup-manager=cgroupfs", *args], env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=30,
        ).stdout

    def inventory() -> list[str]:
        ids = command("ps", "-a", "--no-trunc", "--filter", f"label={LABEL}",
                      "--format", "{{.ID}}").decode("ascii").splitlines()
        if any(not re.fullmatch(r"[a-f0-9]{64}", item) for item in ids):
            raise RuntimeError("invalid recovery container inventory")
        return ids

    for cid in inventory():
        command("rm", "-f", cid)
    if inventory():
        raise RuntimeError("recovery container cleanup incomplete")


def publish(producer, age: Path, ssh_keygen: Path) -> None:
    if os.geteuid() == 0:
        raise RuntimeError("recovery signer must be unprivileged")
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    original = producer.read_native_root_receipt()
    # Reuse a still valid, exact signed result instead of running the same
    # database import twice. Verify the current signer and all original bytes.
    target = OUTPUT / "signed-envelope.json"
    try:
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise RuntimeError("unsafe previous envelope")
        if not 1 <= info.st_size <= MAX_ENVELOPE:
            raise RuntimeError("invalid previous envelope size")
        raw = target.read_bytes()
        public = subprocess.run(
            [str(ssh_keygen), "-y", "-f", str(credentials / "signing-key")],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=15,
        ).stdout.decode("ascii").split()
        if len(public) < 2 or public[0] != "ssh-ed25519":
            raise RuntimeError("signing identity is not Ed25519")
        verifier = producer.verifier
        envelope = verifier._decode_recovery_json(raw, MAX_ENVELOPE)
        evidence = verifier._verify_signed_recovery_envelope(
            envelope, signer={"public_key": " ".join(public[:2])},
            archive_root=ARCHIVE, now=None, ssh_keygen=str(ssh_keygen),
        )
        bundle = json.loads(envelope["bundle"])
        if (evidence["source_authenticated"] is True
                and bundle["restic_receipt"].encode("utf-8") == original
                and producer.read_native_root_receipt() == original):
            print("commonthing_recovery_envelope=already_current")
            return
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError):
        # Missing/stale/revoked evidence never authorizes reuse; fresh restore
        # and signature are the only way forward.
        pass
    raw = producer.produce_signed_recovery_envelope(
        age_binary=age, identity_file=credentials / "age-identity",
        ssh_keygen=ssh_keygen, signing_key=credentials / "signing-key",
    )
    if not 1 <= len(raw) <= MAX_ENVELOPE:
        raise RuntimeError("invalid generated envelope size")
    info = OUTPUT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise RuntimeError("unsafe envelope output directory")
    fd, filename = tempfile.mkstemp(prefix=".envelope-", dir=OUTPUT)
    try:
        with os.fdopen(fd, "wb") as stream:
            # The output directory is setgid users: only the signed envelope
            # becomes readable to the ordinary transport account.
            os.fchmod(stream.fileno(), 0o640)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(filename, target)
        directory = os.open(OUTPUT, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(filename).unlink(missing_ok=True)
    print("commonthing_recovery_envelope=published sha256=" + hashlib.sha256(raw).hexdigest())


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "stage":
        root_input_stage(load_producer(Path(sys.argv[2])))
    elif len(sys.argv) == 3 and sys.argv[1] == "cleanup":
        cleanup(Path(sys.argv[2]))
    elif len(sys.argv) == 5 and sys.argv[1] == "produce":
        publish(load_producer(Path(sys.argv[2])), Path(sys.argv[3]), Path(sys.argv[4]))
    else:
        raise RuntimeError("invalid fixed service invocation")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - prevent exception payload disclosure
        # Never log plaintext, credential bytes, SQL, or exception payloads.
        print("commonthing_recovery_service=failed type=" + type(exc).__name__, file=sys.stderr)
        sys.exit(1)
