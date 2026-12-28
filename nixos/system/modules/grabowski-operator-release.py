#!/usr/bin/env python3
"""Native Grabowski application releases: one Nix profile, one systemd unit.

Only the root-owned NixOS recipe may derive an update candidate. No caller
path, writable checkout, build receipt or candidate Python is root authority.
A runtime-only drop-in trials the new package before committing its profile.
The existing rootbroker, ingress rebind and authenticated snapshot observer
remain responsible for peer authority and health. No second release registry.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager

PROFILE = Path("/nix/var/nix/profiles/grabowski-operator")
RESTART_HOLD = Path("/run/grabowski-operator-restart.hold")
TRIAL = Path("/run/systemd/system/grabowski-operator.service.d/99-native-release-trial.conf")
TRIAL_GC_ROOT = Path("/run/grabowski-native-release-candidate")
LOCK = Path("/run/lock/heim-pc-nixos-activation.lock")
UNIT = "grabowski-operator.service"
STORE = Path("/nix/store")
PACKAGE = re.compile(r"[0-9a-z]{32}-grabowski-operator-([0-9a-f]{8})\Z")
GENERATION = re.compile(r"grabowski-operator-([1-9][0-9]*)-link\Z")
REVISION = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
MANIFEST = "share/grabowski/nixos-integrity-manifest.json"
CONTRACT = "share/grabowski/config/runtime-entrypoint.json"
RELEASE = "share/grabowski/nixos-release.json"
SCHEMA = "lib/python3.12/site-packages/grabowski_runtime_contract.py"
ALEX = "/home/alex"
ENV = {"PATH": "/run/current-system/sw/bin", "LANG": "C", "LC_ALL": "C",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": "/root"}


class ReleaseRealizationError(ValueError):
    """Candidate realization has not been verified by the local Nix store."""


def trusted_regular(path: Path, *, uid: int = 0, maximum: int = 1024 * 1024) -> bytes:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
            or info.st_mode & 0o022 or not 0 < info.st_size <= maximum):
        raise ValueError("untrusted or oversized immutable release file")
    return path.read_bytes()


def trusted_directory(path: Path, *, uid: int = 0) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise ValueError("release directory is not owner-controlled")


def package_identity(path: Path, *, store: Path = STORE, uid: int = 0) -> dict:
    match = PACKAGE.fullmatch(path.name)
    if path.parent != store or path.resolve(strict=True) != path or match is None:
        raise ValueError("not a direct immutable Grabowski operator package")
    trusted_directory(path, uid=uid)
    manifest = json.loads(trusted_regular(path / MANIFEST, uid=uid))
    release = json.loads(trusted_regular(path / RELEASE, uid=uid, maximum=4096))
    revision = release.get("source_revision")
    release_id = release.get("release_id")
    lock = release.get("runtime_lock_sha256")
    contract = manifest.get("entrypoint_contract_sha256")
    contract_data = trusted_regular(path / CONTRACT, uid=uid, maximum=64 * 1024)
    if (hashlib.sha256(contract_data).hexdigest() != contract
            or json.loads(contract_data) != manifest.get("entrypoint_contract")):
        raise ValueError("immutable package entrypoint contract binding invalid")
    if (not isinstance(revision, str) or not REVISION.fullmatch(revision)
            or revision[:8] != match.group(1)
            or not isinstance(lock, str) or not SHA256.fullmatch(lock)
            or not isinstance(contract, str) or not SHA256.fullmatch(contract)
            or release_id != f"{revision[:8]}-nixos-lock{lock[:12]}-contract{contract[:12]}"
            or release.get("schema_version") != 1
            or release.get("entrypoint") != "bin/grabowski-operator"
            or release.get("transport") != "streamable-http"
            or release.get("host") != "127.0.0.1" or release.get("port") != 18181
            or manifest.get("schema_version") != 1
            or manifest.get("kind") != "grabowski-nixos-immutable-runtime-integrity"
            or manifest.get("repo_head") != revision
            or manifest.get("release_id") != release_id
            or manifest.get("runtime_lock_sha256") != lock):
        raise ValueError("immutable package release binding invalid")
    return {"revision": revision, "release_id": release_id,
            "abi": (lock, contract, hashlib.sha256(
                trusted_regular(path / SCHEMA, uid=uid)).hexdigest())}


def compatible(path: Path, base: Path, *, store: Path = STORE, uid: int = 0,
               exact_contract: bool = False) -> dict:
    candidate = package_identity(path, store=store, uid=uid)
    previous = package_identity(base, store=store, uid=uid)
    lock, contract, schema = candidate["abi"]
    old_lock, old_contract, old_schema = previous["abi"]
    if lock != old_lock or schema != old_schema:
        raise ValueError("application changes the system-owned runtime ABI; use a system release")
    if contract != old_contract:
        # The same immutable recipe helper authorizes the source projection.
        # The installed bytes still bind the full release identity.
        from grabowski_source_pin import compatible_contracts
        if exact_contract or not compatible_contracts(
                trusted_regular(base / CONTRACT, uid=uid, maximum=64 * 1024),
                trusted_regular(path / CONTRACT, uid=uid, maximum=64 * 1024)):
            raise ValueError("application changes the system-owned runtime ABI; use a system release")
    return candidate


def generation_target(link: Path, *, uid: int = 0) -> Path:
    info = link.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != uid or not GENERATION.fullmatch(link.name):
        raise ValueError("invalid native release generation link")
    target = Path(os.readlink(link))
    if not target.is_absolute():
        raise ValueError("native release generation target is not absolute")
    return target


def profile_state(profile: Path = PROFILE, *, uid: int = 0) -> tuple[int, Path] | None:
    trusted_directory(profile.parent, uid=uid)
    try:
        info = profile.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != uid:
        raise ValueError("native release profile is not root-controlled")
    name = os.readlink(profile)
    match = GENERATION.fullmatch(name)
    if match is None:
        raise ValueError("native release profile does not select a generation")
    return int(match.group(1)), generation_target(profile.parent / name, uid=uid)


def native_generations(profile: Path) -> dict[int, Path]:
    return {int(m.group(1)): p for p in profile.parent.iterdir()
            if (m := GENERATION.fullmatch(p.name))}


def rollback_held(current: tuple[int, Path] | None) -> bool:
    # Nix itself records a rollback by selecting an older retained generation.
    # No separate hold marker. An intentional manual update resumes the linear
    # history through the existing forward-generation pruning.
    return current is not None and any(n > current[0] for n in native_generations(PROFILE))


def previous_generation(profile: Path, current: int, *, uid: int = 0) -> tuple[int, Path]:
    generations = [(number, path) for number, path in native_generations(profile).items()
                   if number < current]
    if not generations:
        raise ValueError("no prior application generation")
    number, path = max(generations)
    return number, generation_target(path, uid=uid)


def dropin(package: Path, rebind: Path, *, invocation: str | None = None) -> str:
    if package.parent != STORE or not PACKAGE.fullmatch(package.name):
        raise ValueError("invalid package for systemd ExecStart")
    if not str(rebind).startswith("/nix/store/") or any(c.isspace() for c in str(rebind)):
        raise ValueError("ingress rebind must be immutable")
    marker = "" if invocation is None else "# invocation " + invocation + "\n"
    return (marker + "[Service]\nExecStart=\n"
            f"ExecStart={package}/bin/grabowski-operator\nExecStartPost=\n"
            f"ExecStartPost={package}/bin/python3 -I -B {rebind} {package}/{MANIFEST}\n")


def write_dropin(path: Path, content: str) -> None:
    # Both systemd-owned parent directories already exist. The unit runs
    # with UMask=0077; mode=0755 alone would leave a new drop-in directory
    # inaccessible to the unprivileged periodic jobs.
    path.parent.mkdir(exist_ok=True, mode=0o755)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory_fd)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("release directory is not root-controlled")
        os.fchmod(directory_fd, 0o755)
    finally:
        os.close(directory_fd)
    fd, temporary = tempfile.mkstemp(prefix=".native-release-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def log_health_failure(message: str) -> None:
    # A closed journal stream must not mask a failure or prevent rollback.
    try:
        print(message, file=sys.stderr)
    except (OSError, ValueError):
        pass


def snapshot_failure_kind(output: bytes) -> str:
    """Map the existing redacted observer failure to a fixed log vocabulary."""
    if len(output) > 4096:
        return "unavailable"
    try:
        value = json.loads(output)
    except (ValueError, RecursionError):
        return "unavailable"
    if (not isinstance(value, dict) or set(value) != {"state", "error_type"}
            or value["state"] != "failed" or not isinstance(value["error_type"], str)):
        return "unavailable"
    return {
        "ClientSnapshotError": "snapshot-verification",
        "RuntimeError": "runtime",
        "ValueError": "invalid-value",
        "PermissionError": "permission",
        "FileNotFoundError": "missing-input",
        "OSError": "os-error",
        "TimeoutError": "timeout",
        "TimeoutExpired": "timeout",
        "CalledProcessError": "subprocess",
        "ExceptionGroup": "transport-group",
        "ImportError": "import",
        "KeyError": "missing-field",
        "TypeError": "invalid-type",
    }.get(value["error_type"], "unclassified")


def run(config: dict, argv: list[str], *, timeout: int | None = 60,
        cwd: Path = Path("/"), env: dict | None = None, lock_fd: int | None = None,
        snapshot_observer: bool = False, phase: str | None = None) -> str:
    # Only caller-selected, fixed stages. Never project argv, provider text or paths.
    if phase not in ("boot-observer", "protected-main", "nix-output", "nix-derivation", "nix-path-info"):
        phase = None
    try:
        result = subprocess.run(argv, cwd=cwd, env=ENV if env is None else env,
                                capture_output=True, timeout=timeout, check=False,
                                pass_fds=() if lock_fd is None else (lock_fd,))
    except subprocess.TimeoutExpired:
        if phase:
            limit = str(timeout) if type(timeout) is int and 0 < timeout <= 3600 else "unknown"
            log_health_failure(f"Grabowski release failed: phase={phase} cause=timeout limit_s={limit}")
        raise
    except OSError:
        if phase:
            log_health_failure(f"Grabowski release failed: phase={phase} cause=launch-error")
        raise
    if result.returncode or len(result.stdout) > 1024 * 1024:
        if phase:
            cause = "nonzero-exit" if result.returncode else "output-limit"
            if phase == "boot-observer" and result.returncode == 1:
                cause = _BOOT_FAILURES.get(result.stderr, cause)
            log_health_failure(f"Grabowski release failed: phase={phase} cause={cause}")
        if snapshot_observer:
            # Do not log stdout/stderr, paths or arbitrary exception names.
            log_health_failure("Grabowski signed health observer failed: "
                               + snapshot_failure_kind(result.stdout))
        raise RuntimeError(f"native release command failed: {Path(argv[0]).name} ({result.returncode})")
    return result.stdout.decode("utf-8", "strict").strip()


def manager(config: dict, *args: str, lock_fd: int | None = None) -> str:
    # PID 1 owns start/stop completion. Do not time out a restart client and
    # then assume the native transaction has stopped.
    return run(config, [config["systemctl"], "--system", *args], timeout=None, lock_fd=lock_fd)


def selected_package(config: dict) -> Path:
    # The existing Rootbroker adapter already parses the exact effective
    # manager ExecStart, including immutable package identity.
    adapter = runpy.run_path(config["unit_authority"])
    entry = Path(adapter["expected_operator_argv"]()[0])
    package = entry.parent.parent
    compatible(package, Path(config["base"]))
    return package


def assert_serving(config: dict, package: Path) -> None:
    if selected_package(config) != package or manager(config, "is-active", UNIT) != "active":
        raise RuntimeError("native manager is not serving the selected package")
    pid = int(manager(config, "show", UNIT, "--property=MainPID", "--value"))
    expected = runpy.run_path(config["unit_authority"])["expected_operator_argv"]()
    if pid <= 0 or Path(f"/proc/{pid}/cmdline").read_bytes().rstrip(b"\x00").split(b"\x00") != [os.fsencode(arg) for arg in expected]:
        raise RuntimeError("serving MainPID is not the selected immutable entrypoint")


def observe_main(config: dict, env: dict) -> str:
    output = run(config, [config["git"], "ls-remote", "--exit-code", "--refs",
                          "https://github.com/heimgewebe/grabowski.git", "refs/heads/main"],
                 env=env, phase="protected-main")
    revision, sep, ref = output.partition("\t")
    if not sep or ref != "refs/heads/main" or not REVISION.fullmatch(revision):
        raise ValueError("protected upstream main observation invalid")
    return revision


def expected_package(config: dict, *, observe_only: bool = False) -> Path | dict:
    # Reuse the two-file source projection in the root-owned NixOS recipe.
    # Evaluate the derivation only; never build or execute candidate code as
    # root, or trust a user-supplied receipt/path as activation authority.
    recipe = Path(config["recipe"])
    sys.path.insert(0, str(recipe))
    try:
        import grabowski_source_pin as pin
    finally:
        sys.path.pop(0)
    files = {path: trusted_regular(recipe / path).decode("utf-8") for path in pin.OPERATOR_SITES}
    old = pin.read_pin(files)
    with tempfile.TemporaryDirectory(prefix="grabowski-release-") as directory:
        root = Path(directory)
        env = {**ENV, "HOME": directory, "SSL_CERT_FILE": config["ca_file"],
               "GIT_SSL_CAINFO": config["ca_file"]}
        revision = observe_main(config, env)
        try:
            old_archive = pin.download_archive(old.revision)
            new_archive = old_archive if revision == old.revision else pin.download_archive(revision)
        except Exception:
            log_health_failure("Grabowski release failed: phase=source-archive cause=download-failed")
            raise
        projected = pin.prepare_operator(files, old_archive, revision, new_archive)
        # prepare_operator returns both complete recipe files even for a
        # no-op revision, not a sparse patch. Enforce that at this boundary.
        if set(projected) != set(files):
            raise ValueError("native operator projection is incomplete")
        for path, content in projected.items():
            dest = root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        expression = recipe / "default.nix"
        operator_recipe = root / pin.OPERATOR
        argv = [config["nix"], "--store", "daemon", "eval", "--raw",
                "--option", "allow-import-from-derivation", "false",
                "--option", "accept-flake-config", "false", "--file", str(expression),
                "--arg", "operatorRecipe", str(operator_recipe)]
        package = Path(run(config, [*argv, "outPath"], timeout=180, env=env, phase="nix-output"))
        drv = run(config, [*argv, "drvPath"], timeout=180, env=env, phase="nix-derivation")
        if observe_only:
            # Reuse the activation executor's exact immutable derivation.
            # This observation grants no realization or activation authority.
            if (package.parent != STORE or not PACKAGE.fullmatch(package.name)
                    or not package.name.endswith("-" + revision[:8])
                    or not re.fullmatch(r"/nix/store/[0-9a-z]{32}-grabowski-operator-"
                                        + revision[:8] + r"\.drv", drv)):
                raise ValueError("native desired package identity invalid")
            if observe_main(config, env) != revision:
                raise ValueError("protected main advanced during candidate verification")
            return {"schema_version": 1, "kind": "heim_pc.native_app_desired_package",
                    "operator_revision": revision, "package_path": str(package),
                    "deriver": drv, "activation_authorized": False}
        info = json.loads(run(config, [config["nix"], "--store", "daemon",
                                        "path-info", "--json", str(package)], env=env, phase="nix-path-info"))
        row = info.get(str(package)) if isinstance(info, dict) else None
        # Nix 2.35 can return a successful path-info response with a null
        # entry for an unrealized output. Never treat that as a trusted path.
        if (not isinstance(row, dict) or row.get("deriver") != drv
                or row.get("ultimate") is not True):
            raise ReleaseRealizationError("expected local Nix derivation is not realized")
        if compatible(package, Path(config["base"]))["revision"] != revision:
            raise ValueError("realized package does not match protected main")
        if observe_main(config, env) != revision:
            raise ValueError("protected main advanced during candidate verification")
        return package


@contextmanager
def activation_lock(*, wait: bool = False):
    # Same kernel lock as native Day2, not a second application lease store.
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("native activation lock is unsafe")
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                # A GC pin alone is not a pending unit change. In particular
                # ExecStopPost must not wait on a Day2 switch for mere cleanup.
                if not wait or not trial_dropin_pending():
                    raise
                time.sleep(0.1)
        yield fd
    finally:
        os.close(fd)


def invocation_id() -> str:
    value = os.environ.get("INVOCATION_ID", "")
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise ValueError("release activation requires a native systemd invocation")
    return value


def remove_trial(invocation: str) -> bool:
    try:
        content = trusted_regular(TRIAL, maximum=4096).decode("utf-8")
    except FileNotFoundError:
        return False
    if not content.startswith("# invocation " + invocation + "\n"):
        return False
    TRIAL.unlink()
    return True


def trial_dropin_pending() -> bool:
    try:
        TRIAL.lstat()
    except FileNotFoundError:
        return False
    return True


def trial_pending() -> bool:
    return trial_dropin_pending() or TRIAL_GC_ROOT.exists() or TRIAL_GC_ROOT.is_symlink()


def release_trial_pin() -> None:
    try:
        info = TRIAL_GC_ROOT.lstat()
    except FileNotFoundError:
        return
    target = Path(os.readlink(TRIAL_GC_ROOT)) if stat.S_ISLNK(info.st_mode) else None
    if (info.st_uid != 0 or target is None or target.parent != STORE
            or not PACKAGE.fullmatch(target.name)):
        raise ValueError("foreign native trial GC root")
    TRIAL_GC_ROOT.unlink()


def restore_committed_service(config: dict, lock_fd: int) -> None:
    # Reload first so an interrupted drop-in removal cannot leave PID 1
    # selecting an uncommitted candidate. Preserve an explicit service stop.
    manager(config, "daemon-reload", lock_fd=lock_fd)
    package = committed_package(config)
    if selected_package(config) != package:
        raise RuntimeError("manager did not return to the committed application package")
    state = manager(config, "show", UNIT, "--property=ActiveState", "--value")
    if state == "inactive":
        release_trial_pin()
        return
    if state == "deactivating":
        # Do not reverse a deliberate stop. The GC pin alone cannot block
        # system repair or independent periodic jobs.
        return
    if state == "failed":
        manager(config, "--job-mode=fail", "restart", UNIT, lock_fd=lock_fd)
    else:
        try:
            assert_serving(config, package)
        except (OSError, RuntimeError):
            # Unlike restart, this does not start a service stopped since
            # the preceding state observation.
            manager(config, "--job-mode=fail", "try-restart", UNIT, lock_fd=lock_fd)
    state = manager(config, "show", UNIT, "--property=ActiveState", "--value")
    if state == "inactive":
        release_trial_pin()
        return
    if state == "deactivating":
        return
    assert_serving(config, package)
    # Once the manager and process have converged, GC protection is no
    # longer needed. Observer health is a separate outcome, not a cleanup gate.
    release_trial_pin()
    health(config, package)


def reconcile_trial(config: dict, lock_fd: int, *, invocation: str | None = None,
                    restart: bool = True) -> bool:
    # Called only while owning the same kernel lock as all normal mutations.
    # A previous executor may have died before or after committing the profile.
    # That profile alone decides what to serve, not an ephemeral trial marker.
    if not trial_pending():
        return False
    if trial_dropin_pending():
        marker = trusted_regular(TRIAL, maximum=4096).decode("utf-8").splitlines()[0]
        match = re.fullmatch(r"# invocation ([0-9a-f]{32})", marker)
        if match is None:
            raise ValueError("unrecognized native trial drop-in")
        if invocation is not None and match.group(1) != invocation:
            return False
        if not remove_trial(match.group(1)):
            raise RuntimeError("native trial changed during reconciliation")
    # During shutdown /run will disappear and the profile selects the next
    # boot. Do not start a service against an in-progress shutdown.
    if restart:
        restore_committed_service(config, lock_fd)
    return True


def profile_command(config: dict, *args: str, lock_fd: int) -> str:
    return run(config, [config["nix_env"], "--profile", str(PROFILE), *args],
               env={**ENV, "XDG_CACHE_HOME": "/tmp/grabowski-native-release-cache"},
               timeout=None, lock_fd=lock_fd)


def pin_trial_candidate(config: dict, candidate: Path, gc_root: Path) -> None:
    run(config, [config["nix_store"], "--realise", str(candidate), "--add-root",
                 str(gc_root), "--option", "substitute", "false",
                 "--option", "max-jobs", "0", "--option", "builders", ""], timeout=60)
    if gc_root.resolve(strict=True) != candidate or gc_root.lstat().st_uid != 0:
        raise RuntimeError("native trial GC root did not bind the candidate")


def health(config: dict, package: Path) -> None:
    phase = "serving-before"
    try:
        assert_serving(config, package)
        phase = "package-identity"
        meta = compatible(package, Path(config["base"]))
        # Wait for the same MCP listener as the existing snapshot service.
        phase = "listener"
        run(config, [config["curl"], "--silent", "--show-error", "--output", "/dev/null",
                     "--retry", "25", "--retry-delay", "1", "--retry-connrefused",
                     "--retry-max-time", "40", "--connect-timeout", "2", "--max-time", "4",
                     "http://127.0.0.1:18181/mcp"], timeout=45)
        # PID 1 already owns process credentials and lifecycle. Do not rely on
        # runuser/PAM switching UID inside the hardened root release service.
        phase = "signed-observer"
        owner = manager(config, "whoami", str(os.getpid()))
        if owner not in {"grabowski-operator-release@update.service",
                         "grabowski-operator-release@update-auto.service",
                         "grabowski-operator-release@rollback.service"}:
            raise RuntimeError("native observer requires the owning release unit")
        env = {**ENV, "HOME": ALEX, "XDG_RUNTIME_DIR": "/run/user/1000",
               "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"}
        # A collected transient service has no new persistent authority.
        # Keep the observer unprivileged, bounded and tied to the actual
        # release unit, including during automatic recovery.
        observer = [
            config["systemd_run"], "--system", "--wait", "--collect", "--pipe", "--quiet",
            "--uid=alex", "--property=Type=exec", "--property=PartOf=" + owner,
            "--property=JobTimeoutSec=15s", "--property=TimeoutStartSec=15s",
            "--property=RuntimeMaxSec=90s", "--property=TimeoutStopSec=10s",
            "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes",
            "--property=ProtectSystem=strict",
            "--property=ReadWritePaths=/run /home/alex/.local/state/grabowski",
            "--property=ProtectKernelTunables=yes", "--property=ProtectKernelModules=yes",
            "--property=ProtectKernelLogs=yes", "--property=ProtectControlGroups=yes",
            "--property=CapabilityBoundingSet=", "--property=UMask=0077",
            *("--setenv=" + key + "=" + value for key, value in env.items()),
            "--", str(package / "bin/python3"), "-I", "-B", config["snapshot"],
            "--expected-release-id", meta["release_id"],
            "--runtime-manifest", str(package / MANIFEST), "--health-only",
        ]
        output = run(config, observer, timeout=120, snapshot_observer=True)
        phase = "observer-result"
        result = json.loads(output)
        if result.get("state") != "renewed" or result.get("schema_contract_matches") is not True:
            raise RuntimeError("authenticated candidate health check did not verify")
        phase = "serving-after"
        assert_serving(config, package)
    except Exception:
        # Record the failed phase before rollback can supersede the exception.
        log_health_failure("Grabowski native application health failed: phase=" + phase)
        raise


# Match complete messages from the immutable Day2 observer. Unrecognized or
# mixed output is a generic failure and cannot change the activation decision.
_BOOT_FAILURES = {
    b"nixos day2 activation error: " + message + b"\n": cause
    for message, cause in (
        (b"unreconciled native testboot", "testboot-unreconciled"),
        (b"unreconciled system profile without OneShot", "profile-without-oneshot"),
        (b"OneShot does not select the staged system profile", "oneshot-mismatch"),
        (b"boot state lacks a matching native staging receipt", "staging-missing"),
        (b"matching native staging receipt is invalid", "staging-invalid"),
        (b"ambiguous native staging receipts", "staging-ambiguous"),
        (b"application release boot state changed during observation", "boot-drift"),
    )
}


def application_system() -> dict:
    # Execute only the immutable observer in the running booted closure.
    # Day2 owns boot-state semantics, including exact native testboot proof.
    paths = [Path(p).resolve(strict=True) for p in (
        "/run/current-system", "/run/booted-system")]
    if paths[0] != paths[1] or paths[0].parent != STORE:
        raise ValueError("application release requires a reconciled booted system")
    observer = paths[0] / "sw/bin/heim-pc-nixos-activation-executor"
    return json.loads(run({}, [str(observer), "observe-application-release"], timeout=120,
                          phase="boot-observer"))


def require_next_boot_compatibility(candidate: Path, system: dict) -> None:
    state = system["boot_state"]
    # A pending OneShot selects the staged profile; after a native testboot
    # the next default is still Approved. Keep the shared application profile
    # compatible with that other boot as well as the running system.
    next_system = state["profile"] if state["profile"] != state["current"] else state["approved"]
    if next_system == state["current"]:
        return
    # Read only the other closure's canonical immutable systemd unit.
    unit = (Path(next_system) / "etc/systemd/system/grabowski-operator.service").resolve(strict=True)
    if not unit.is_relative_to(STORE):
        raise ValueError("other boot operator unit is not immutable")
    lines = trusted_regular(unit).decode("utf-8").splitlines()
    starts = [line for line in lines if line.startswith("ExecStart=")]
    match = re.fullmatch(r"ExecStart=(/nix/store/[0-9a-z]{32}-grabowski-operator-[0-9a-f]{8})/bin/grabowski-operator",
                         starts[0]) if len(starts) == 1 else None
    if match is None:
        raise ValueError("other boot lacks a canonical operator fallback")
    # The same immutable generator binds the same release checker and recipe.
    # Older or unproven generators may require an exact contract match.
    generator = "etc/systemd/system-generators/grabowski-native-release"
    try:
        current = (Path(state["current"]) / generator).resolve(strict=True)
        other = (Path(next_system) / generator).resolve(strict=True)
        shared = (current == other and current.parent == STORE
                  and re.fullmatch(r"[0-9a-z]{32}-grabowski-native-release-generator", current.name)
                  is not None and current.is_file())
    except (OSError, RuntimeError):
        shared = False
    compatible(candidate, Path(match.group(1)), exact_contract=not shared)


def system_state(config: dict) -> str:
    # Degraded is a legitimate systemd state with a nonzero command exit.
    result = subprocess.run([config["systemctl"], "--system", "is-system-running"],
                            env=ENV, capture_output=True, timeout=10, check=False)
    state = result.stdout.decode("ascii").strip()
    if state not in {"initializing", "starting", "running", "degraded",
                     "maintenance", "stopping", "offline"}:
        raise RuntimeError("native system manager state unavailable")
    return state


def trial_action(config: dict) -> str:
    properties = dict(line.split("=", 1) for line in manager(
        config, "show", UNIT, "--property=ActiveState", "--property=SubState",
    ).splitlines())
    state = properties.get("ActiveState")
    if state == "active":
        return "try-restart"
    if state == "failed" or (
        state == "activating"
        and properties.get("SubState") in {"auto-restart", "auto-restart-queued"}
    ):
        # Recovery must also work if the selected package cannot serve.
        return "restart"
    raise RuntimeError("operator deliberately stopped or changing state; no application trial")


def restart_held() -> bool:
    # Only a missing entry means free. A broken symlink, permission error
    # or malformed guard must never silently enable a restart.
    try:
        info = RESTART_HOLD.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("unsafe application restart hold")
    return True


def set_restart_hold(hold: bool) -> dict:
    # Root-only @hold before advancing main. @unhold removes the veto,
    # never activates. /run bounds it to this boot. Never acknowledge
    # while an activation owns the lock or interrupted cleanup is pending.
    with activation_lock():
        if trial_pending():
            raise RuntimeError("application trial requires reconciliation")
        if restart_held() != hold:
            if hold:
                RESTART_HOLD.mkdir(mode=0o700)
            else:
                RESTART_HOLD.rmdir()
        if restart_held() != hold:
            raise RuntimeError("application restart hold changed")
        return {"status": "restart_held" if hold else "restart_hold_removed",
                "system_generation_changed": False}


def activate(config: dict, mode: str) -> dict:
    if restart_held():
        return {"status": "restart_held", "system_generation_changed": False}
    automatic = mode == "update-auto"
    if automatic:
        mode = "update"
    invocation = invocation_id()
    if system_state(config) not in {"running", "degraded"}:
        raise RuntimeError("application trial requires a running system manager")
    system = application_system()
    # Read-only candidate preparation may involve network and Nix evaluation.
    # It must never hold Day2's mutation lock. A concurrent system or profile
    # change invalidates this prepared update, not the concurrent operation.
    prepared_profile = profile_state() if mode == "update" else None
    if automatic and rollback_held(prepared_profile):
        return {"status": "rollback_held", "system_generation_changed": False}
    candidate = expected_package(config) if mode == "update" else None
    with activation_lock() as lock_fd:
        # A hold can win while an earlier job prepares its candidate.
        if restart_held():
            return {"status": "restart_held", "system_generation_changed": False}
        if system_state(config) not in {"running", "degraded"}:
            raise RuntimeError("application trial requires a running system manager")
        if application_system() != system:
            raise RuntimeError("system generation changed during application preparation")
        if mode == "update":
            current_profile = profile_state()
            # A queued automatic start must never undo a rollback that won the
            # same lock after preparation. Check native history at the effect
            # boundary before trial, profile pruning, or restart.
            if automatic and rollback_held(current_profile):
                return {"status": "rollback_held", "system_generation_changed": False}
            if current_profile != prepared_profile:
                raise RuntimeError("application profile changed during candidate preparation")
        base = Path(config["base"])
        if mode == "update":
            require_next_boot_compatibility(candidate, system)
        reconcile_trial(config, lock_fd)
        serving = selected_package(config)
        if trial_action(config) == "try-restart":
            assert_serving(config, serving)
        elif serving != committed_package(config):
            raise RuntimeError("failed operator is not bound to the committed application")
        if candidate == serving:
            # Equal package identity is not evidence that the operator is serving.
            health(config, serving)
            if application_system() != system:
                raise RuntimeError("system generation changed during application trial")
            return {"status": "already_current", "package": str(serving)}
        current = profile_state()
        if mode == "rollback" and (current is None or current[1] != serving):
            raise ValueError("no serving application profile to roll back")
        # Seed the normal profile from the actual trusted serving fallback.
        # If a new system ABI invalidated an older profile, retain its history
        # but use the active fallback as the safe rollback predecessor.
        if current is None or current[1] != serving:
            profile_command(config, "--set", str(serving), lock_fd=lock_fd)
            current = profile_state()
        if current is None or current[1] != serving:
            raise RuntimeError("native profile baseline did not match the serving package")
        prior_generation = current[0]
        if mode == "update":
            generation = None
        else:
            generation, candidate = previous_generation(PROFILE, prior_generation)
            compatible(candidate, base)
            require_next_boot_compatibility(candidate, system)
        if candidate == serving:
            # Equal package identity is not evidence that the operator is serving.
            health(config, serving)
            if application_system() != system:
                raise RuntimeError("system generation changed during application trial")
            return {"status": "already_current", "package": str(serving)}
        # Pin the already-realized candidate through the trial, even if its
        # unprivileged build root is concurrently cleaned. No builds/substitutes.
        pin_trial_candidate(config, candidate, TRIAL_GC_ROOT)
        write_dropin(TRIAL, dropin(candidate, Path(config["rebind"]), invocation=invocation))
        existing_generations = None
        phase = "manager-reload"
        try:
            manager(config, "daemon-reload", lock_fd=lock_fd)
            # Re-observe the native state after reload. Never turn an explicit
            # stop into a start simply because the trial was prepared earlier.
            phase = "manager-restart"
            manager(config, "--job-mode=fail", trial_action(config), UNIT, lock_fd=lock_fd)
            phase = "candidate-health"
            health(config, candidate)
            if application_system() != system:
                raise RuntimeError("system generation changed during application trial")
            phase = "profile-commit"
            if mode == "update":
                # After a rollback, forward generations are abandoned history,
                # not the predecessor of the next accepted update. Let Nix
                # maintain a linear rollback history, only after trial health.
                # This intentionally drops rejected forward generations even
                # if commit subsequently fails; the current predecessor and
                # all earlier history stay pinned. Pruning after commit would
                # expose a wrong predecessor if interrupted in that window.
                forward = sorted(n for n in native_generations(PROFILE) if n > prior_generation)
                if forward:
                    profile_command(config, "--delete-generations",
                                    *(str(n) for n in forward), lock_fd=lock_fd)
                existing_generations = set(native_generations(PROFILE))
                profile_command(config, "--set", str(candidate), lock_fd=lock_fd)
            else:
                profile_command(config, "--switch-generation", str(generation), lock_fd=lock_fd)
            committed = profile_state()
            if committed is None or committed[1] != candidate:
                raise RuntimeError("native application profile commit did not match candidate")
            phase = "manager-convergence"
            if not remove_trial(invocation):
                raise RuntimeError("native application trial changed unexpectedly")
            manager(config, "daemon-reload", lock_fd=lock_fd)
            assert_serving(config, candidate)
            if application_system() != system:
                raise RuntimeError("system generation changed during application commit")
            result = {"status": "activated", "package": str(candidate),
                      "previous": str(serving), "generation": committed[0],
                      "system_closure": system["boot_state"]["current"], "system_generation_changed": False}
        except BaseException:
            # Preserve the trial failure even if restoring the prior health also fails.
            log_health_failure("Grabowski native application trial failed: phase=" + phase)
            observed = profile_state()
            if observed is not None and observed[0] != prior_generation:
                if observed[1] != candidate:
                    raise RuntimeError("native application profile drift; refuse foreign rollback")
                profile_command(config, "--switch-generation", str(prior_generation), lock_fd=lock_fd)
            if profile_state() != (prior_generation, serving):
                raise RuntimeError("native application rollback profile not verified")
            remove_trial(invocation)
            try:
                restore_committed_service(config, lock_fd)
            finally:
                # nix-env --set can reuse an existing generation. Remove only
                # a newly created, failed commit; never erase retained history.
                if (existing_generations is not None and observed is not None
                        and observed[0] != prior_generation
                        and observed[0] not in existing_generations):
                    profile_command(config, "--delete-generations", str(observed[0]),
                                    lock_fd=lock_fd)
            raise
        # Profile and serving identity are already committed. A failed GC
        # root cleanup must not undo the healthy application activation.
        try:
            release_trial_pin()
        except (OSError, ValueError):
            result["cleanup_pending"] = True
        return result


def cleanup(config: dict) -> None:
    # systemd runs this after interruption of the root executor too. A
    # foreign invocation's trial is never removed. On reboot /run disappears
    # and only the last committed profile is selected by the generator.
    invocation = invocation_id()
    if not trial_pending():
        return
    if system_state(config) in {"stopping", "offline"}:
        # /run is discarded on shutdown. Do not wait on a system switch
        # or queue an operator start while PID 1 is stopping services.
        return
    # Wait only for an unresolved trial. A retained GC pin must not keep
    # ExecStopPost waiting for a system switch which may itself stop this unit.
    with ExitStack() as stack:
        try:
            lock_fd = stack.enter_context(activation_lock(wait=True))
        except BlockingIOError:
            return
        reconcile_trial(config, lock_fd, invocation=invocation)


def committed_package(config: dict) -> Path:
    base = Path(config["base"])
    try:
        current = profile_state()
        if current is not None:
            package = current[1]
            compatible(package, base)
            return package
    except (OSError, ValueError, KeyError) as exc:
        print("Grabowski native release profile unavailable; using system fallback: "
              + type(exc).__name__, file=sys.stderr)
    return base


def generator(config: dict, normal: Path) -> None:
    package = committed_package(config)
    if package == Path(config["base"]):
        return
    # A compatible profile deliberately has precedence over the system's
    # fallback, including across system-only updates. No parallel version pin.
    print("Grabowski native application profile overrides the system fallback", file=sys.stderr)
    write_dropin(normal / (UNIT + ".d") / "50-native-release.conf",
                 dropin(package, Path(config["rebind"])))
    # Same root-owned generator output, discarded on every daemon-reload.
    # User units cannot distinguish UID 0 from other unmapped owners.
    (normal / (UNIT + ".d") / "ingress-python").symlink_to(package / "bin/python3")


def active_command(config: dict, operation: str) -> None:
    # Existing unprivileged periodic jobs use the same actual manager-selected
    # package as the operator. They do not gain any release-selection authority.
    if os.geteuid() == 0:
        raise PermissionError("active application jobs must run unprivileged")
    # Offline jobs (especially ntfy) must work even when the operator is
    # unavailable. They use the committed package, never the trial package.
    package = committed_package(config)
    if operation in {"snapshot", "bureau", "recovery", "app-release", "chronik-release"}:
        if trial_dropin_pending():
            # EX_TEMPFAIL is accepted by the existing periodic units,
            # while the exit status and log distinguish deferral from work done.
            print("native release trial pending; MCP work deferred", file=sys.stderr)
            raise SystemExit(75)
        assert_serving(config, package)
    if operation == "app-release" and restart_held():
        print("application restart held; automatic release deferred", file=sys.stderr)
        raise SystemExit(75)
    if operation == "app-release" and rollback_held(profile_state()):
        print("native application rollback held; automatic release deferred", file=sys.stderr)
        raise SystemExit(75)
    meta = compatible(package, Path(config["base"]))
    maintain = str(package / "share/grabowski/tools/maintain_runtime_state.py")

    commands = {
        "snapshot": [config["snapshot"], "--expected-release-id", meta["release_id"],
                     "--runtime-manifest", str(package / MANIFEST)],
        "retention-provision": [maintain, "--provision-receipt-root"],
        "retention": [maintain, "--periodic-apply", "--minimum-job-age-seconds",
                      "86400", "--max-archive-jobs", "128"],
        "ntfy": ["-m", "grabowski_ntfy_dispatch"],
        "task-reconcile": ["-m", "grabowski_task_reconcile", "--mode", "refresh",
                           "--batch-size", "50"],
        "hygiene": [config["hygiene"], maintain],
        "bureau": ["-m", "grabowski_bureau_runtime_refresh_reconcile"],
        "recovery": [config["recovery"]],
        "app-release": [config["appReleaseRefresh"]],
        # Optional key: older immutable configurations predate this job.
        "chronik-release": [config.get("chronikReleaseConverge")],
    }
    if operation not in commands or not all(commands[operation]):
        raise ValueError("unknown application job")
    executable = str(package / "bin/python3")
    os.execve(executable, [executable, "-I", "-B", *commands[operation]],
              {**os.environ, "PATH": str(package / "bin") + ":" + os.environ.get("PATH", "")})


def main() -> int:
    if len(sys.argv) < 3:
        raise ValueError("missing immutable configuration and operation")
    config_path = Path(sys.argv[1])
    if config_path.parent != STORE or config_path.resolve(strict=True) != config_path:
        raise ValueError("configuration is not an immutable store file")
    config = json.loads(trusted_regular(config_path))
    # The existing root-owned recipe contains the canonical source-pin helper.
    # Python -I excludes caller import paths; never load it from a checkout.
    recipe = Path(config["recipe"])
    if recipe.parent != STORE or recipe.resolve(strict=True) != recipe:
        raise ValueError("release recipe is not an immutable store directory")
    trusted_directory(recipe)
    trusted_regular(recipe / "grabowski_source_pin.py")
    sys.path.insert(0, str(recipe))
    mode, args = sys.argv[2], sys.argv[3:]
    if mode == "active" and len(args) == 1:
        active_command(config, args[0])
        return 0
    if mode == "observe-package" and not args:
        print(json.dumps(expected_package(config, observe_only=True), sort_keys=True))
        return 0
    if os.geteuid() != 0:
        raise PermissionError("native profile selection requires root")
    if mode == "generator" and len(args) == 3:
        generator(config, Path(args[0]))
    elif mode in {"hold", "unhold"} and not args:
        print(json.dumps(set_restart_hold(mode == "hold"), sort_keys=True))
    elif mode in {"update", "update-auto", "rollback"} and not args:
        result = activate(config, mode)
        print(json.dumps(result, sort_keys=True))
        # The root oneshot must not commit a successful task identity
        # for a skipped trial. Unlike the periodic dispatcher it does not
        # accept EX_TEMPFAIL as success. The existing failed-task path
        # can therefore converge after the owner lifts the hold.
        if result["status"] == "restart_held":
            return 75
    elif mode == "cleanup" and not args:
        cleanup(config)
    else:
        raise ValueError("invalid native release operation")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        # Never print provider output or private observer state.
        print("Grabowski native application release failed: " + type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
