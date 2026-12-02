"""Fixed service adapter for Commonthing recovery.

The root stage only publishes encrypted, hash-bound input. A distinct non-login
account owns the pinned restore runtime and systemd credentials. The ordinary
operator receives only a signed, non-authorizing envelope.
"""
from __future__ import annotations

import ctypes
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
from contextlib import contextmanager

INPUT = Path("/var/lib/commonthing-recovery-input")
OUTPUT = Path("/var/lib/commonthing-recovery-output")
ARCHIVE = Path("/home/alex/merges/weltgewebe-production-backups")
LABEL = "org.heimgewebe.commonthing.recovery-run"
MAX_ENVELOPE = 131072
CREDENTIALS = Path("/run/credentials/commonthing-recovery-producer.service")
PRIVATE_RUNTIME = Path("/run/commonthing-recovery-private")
MAX_CREDENTIAL = 16384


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


def _fsync_directory(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _reap_input_stages(root: Path) -> None:
    # Only the serialized root stage creates these private directories.
    # A terminated process cannot run TemporaryDirectory's cleanup.
    for entry in root.iterdir():
        if not re.fullmatch(r"\.input-[a-z0-9_]{8}", entry.name):
            continue
        info = entry.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise RuntimeError("unsafe abandoned input stage")
        shutil.rmtree(entry)
    _fsync_directory(root)


def _exchange_directories(left: Path, right: Path) -> None:
    # NixOS/Linux: one renameat2 transaction, without a missing-target
    # interval. Never fall back to deleting the previous generation.
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                          ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    if renameat2(-100, os.fsencode(left), -100, os.fsencode(right), 2) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _publish_input_generation(stage: Path, target: Path) -> None:
    _fsync_directory(stage.parent)
    if target.exists() or target.is_symlink():
        previous = target.lstat()
        if (not stat.S_ISDIR(previous.st_mode) or previous.st_uid != 0
                or previous.st_mode & 0o022):
            raise RuntimeError("unsafe previous input generation")
        _exchange_directories(stage, target)
    else:
        os.replace(stage, target)
    # Both parents participate in the rename. After a successful exchange
    # the previous generation remains in the private temporary directory.
    _fsync_directory(target.parent)
    _fsync_directory(stage.parent)


def root_input_stage(producer) -> None:
    if os.geteuid() != 0:
        raise RuntimeError("root input stage requires root")
    check_credentials_metadata()
    info = INPUT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("unsafe input state directory")
    _reap_input_stages(INPUT)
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
        # The pinned producer supplies a root-private, already hashed copy,
        # not a path into the operator-controlled source archive.
        shutil.copyfile(ciphertext, stage / ciphertext.name)
        # All members are created privately by this invocation, not
        # restored ownership/permissions from an untrusted archive.
        for path in stage.rglob("*"):
            os.chown(path, 0, info.st_gid)
            path.chmod(0o750 if path.is_dir() else 0o640)
        os.chown(stage, 0, info.st_gid)
        stage.chmod(0o750)
        # The encrypted generation must be durable before its publication.
        # Root owns this fresh tree; no restored symlinks are introduced.
        for path in stage.rglob("*"):
            if path.is_file():
                with path.open("rb") as stream:
                    os.fsync(stream.fileno())
        for directory in (receipts, stage):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        if producer.read_native_root_receipt() != original:
            raise RuntimeError("root proof changed during input stage")
        _publish_input_generation(stage, INPUT / "archive")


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


def _copy_loaded_credential(directory_fd: int, name: str, target: Path, *,
                            expected_uid: int = 0, expected_gid: int = 0) -> None:
    """Bridge systemd's service-only ACL to the producer's strict file mode."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != expected_uid
                or before.st_gid != expected_gid or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) not in (0o400, 0o440)
                or not 1 <= before.st_size <= MAX_CREDENTIAL):
            raise RuntimeError("unsafe loaded credential metadata")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_CREDENTIAL + 1)
        after = os.fstat(fd)
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)

        def identity(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                    info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

        if (len(raw) != before.st_size or identity(before) != identity(after)
                or identity(after) != identity(current)):
            raise RuntimeError("loaded credential changed during read")
        out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                      os.O_CLOEXEC, 0o600)
        with os.fdopen(out, "wb") as stream:
            stream.write(raw)
    finally:
        os.close(fd)


@contextmanager
def private_service_credentials():
    """Only this systemd service may normalize its already loaded credentials.

    systemd uses a private, read-only root-owned credential directory and ACL
    (0440 mode). The upstream producer deliberately accepts only owner-private
    regular files. Keep that contract; copy only into this unit's private
    transient runtime directory. systemd removes it even after process death.
    """
    if os.geteuid() == 0:
        raise RuntimeError("credential adapter must be unprivileged")
    if (Path(os.environ["CREDENTIALS_DIRECTORY"]) != CREDENTIALS
            or Path(os.environ["TMPDIR"]) != PRIVATE_RUNTIME):
        raise RuntimeError("unexpected service credential or runtime directory")
    runtime = PRIVATE_RUNTIME.lstat()
    if (not stat.S_ISDIR(runtime.st_mode) or runtime.st_uid != os.geteuid()
            or stat.S_IMODE(runtime.st_mode) != 0o700):
        raise RuntimeError("unsafe private runtime directory")
    fd = os.open(CREDENTIALS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                 os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) not in (0o500, 0o550)
                or not os.fstatvfs(fd).f_flag & os.ST_RDONLY):
            raise RuntimeError("unsafe systemd credential directory")
        with tempfile.TemporaryDirectory(prefix="credentials-", dir=PRIVATE_RUNTIME) as tmp:
            private = Path(tmp)
            for name in ("age-identity", "signing-key"):
                _copy_loaded_credential(fd, name, private / name)
            yield private
    finally:
        os.close(fd)


def publish(producer, age: Path, ssh_keygen: Path, *, credentials: Path) -> None:
    if os.geteuid() == 0:
        raise RuntimeError("recovery signer must be unprivileged")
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
        with private_service_credentials() as credentials:
            publish(load_producer(Path(sys.argv[2])), Path(sys.argv[3]), Path(sys.argv[4]),
                    credentials=credentials)
    else:
        raise RuntimeError("invalid fixed service invocation")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - prevent exception payload disclosure
        # Never log plaintext, credential bytes, SQL, or exception payloads.
        print("commonthing_recovery_service=failed type=" + type(exc).__name__, file=sys.stderr)
        sys.exit(1)