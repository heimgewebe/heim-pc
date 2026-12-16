#!/usr/bin/env python3
"""Plan and execute bounded managed builds without changing interactive shell behavior."""

from __future__ import annotations

import argparse
import hashlib
import fcntl
import json
import os
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import urlsplit, urlunsplit

try:
    from scripts.storage_inventory import ScanResult, scan_path
except ModuleNotFoundError:  # Direct execution from scripts/.
    from storage_inventory import ScanResult, scan_path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY_PATH = ROOT / "config" / "managed-build.v1.json"
MAX_VERSION_OUTPUT_BYTES = 4096
VERSION_TIMEOUT_SECONDS = 5
NIX_STORE_MONITOR_INTERVAL_SECONDS = 2.0
# Final allocation scans walk the complete managed store after the worker exits.
# Keep them fail-closed but allow slower GitHub-hosted runners enough bounded time.
NIX_STORE_FINAL_SCAN_TIMEOUT_SECONDS = 120.0
# Container cleanup has its own bounded Docker-client window; exact label readback is authoritative.
NIX_CONTAINER_REMOVE_TIMEOUT_SECONDS = 5.0
# Volume deletion gets the same bounded I/O window as the final store scan.
NIX_VOLUME_REMOVE_TIMEOUT_SECONDS = 30.0
INTERNAL_NIX_STORE_SCAN_OPERATION = "--internal-nix-store-scan"
INTERNAL_NIX_STORE_SCAN_TOLERATE_VANISHED = "--tolerate-vanished-entries"
NIX_CANCEL_GRACE_SECONDS = 5
NIX_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
NIX_CONTAINER_LABEL_RE = re.compile(r"^heim-pc\.managed-nix=[0-9a-f]{64}-[0-9a-f]{12}$")
NIX_LIVE_SCAN_LABEL_RE = re.compile(r"^heim-pc\.managed-nix-scan=[0-9a-f]{64}-[0-9a-f]{12}$")
# Keep this standalone: managed_build.py is also shipped in the isolated Cargo-maintenance release.
# A unit test binds this immutable image ID to nixos_production_install.PINNED_NIX_IMAGE.
PINNED_NIX_IMAGE = "sha256:98edc6813218e179ce84587373e0b52d4aa58babae2d26b51fb01e7fdacf815f"
NIX_LIVE_SCAN_FIND = "/root/.nix-profile/bin/find"
NIX_LIVE_SCAN_SLEEP = "/root/.nix-profile/bin/sleep"
# Cover startup/readback, client cancellation, both container cleanups and final scanning.
NIX_LIVE_SCAN_OBSERVER_MARGIN_SECONDS = 300
NIX_LIVE_SCAN_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
NIX_LIVE_SCAN_MAX_STDERR_BYTES = 64 * 1024
NIX_LIVE_SCAN_MAX_ROW_BYTES = 128
NIX_LIVE_SCAN_ROW_RE = re.compile(rb"[0-9]+ [0-9]+ [0-9]+\n")
NIX_RECEIPT_SUFFIX = ".managed-build-receipt.json"
DOCKER_SEARCH_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
DOCKER_VOLUME_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


class PolicyError(ValueError):
    """Raised when the managed-build policy is malformed."""


class ManagedBuildError(RuntimeError):
    """Raised when a managed build cannot be planned or executed safely."""


class StoreScanTimeout(ManagedBuildError):
    """Raised when a managed Nix store scan exceeds its bounded observation window."""


class LiveStoreScanFailure(ManagedBuildError):
    """Path-free diagnostic for one failed root-visible live store scan."""

    def __init__(
        self, diagnostic: str, *, observer_cleanup_verified: bool | None = None,
        exceptional_cleanup_verified: bool | None = None,
    ) -> None:
        self.diagnostic = diagnostic
        self.observer_cleanup_verified = observer_cleanup_verified
        self.exceptional_cleanup_verified = exceptional_cleanup_verified
        parts = ["managed Nix live store scan failed:", diagnostic]
        if observer_cleanup_verified is not None:
            parts.append(
                "observer_cleanup_verified="
                + ("true" if observer_cleanup_verified else "false")
            )
        if exceptional_cleanup_verified is not None:
            parts.append(
                "exceptional_cleanup_verified="
                + ("true" if exceptional_cleanup_verified else "false")
            )
        super().__init__(" ".join(parts))


@lru_cache(maxsize=1)
def _docker_executable() -> str:
    """Bind all Docker observations and cleanup to one system executable."""
    executable = shutil.which("docker", path=DOCKER_SEARCH_PATH)
    if executable is None or not Path(executable).is_absolute():
        raise ManagedBuildError("Docker is unavailable in the trusted system search path")
    return str(Path(executable).resolve(strict=True))


def _docker_client_environment() -> dict[str, str]:
    """Match nixos_production_prepare.run() without caller endpoint/config state."""
    return {
        "PATH": DOCKER_SEARCH_PATH,
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": "/",
        "SYSTEMD_COLORS": "0",
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _require_nonnegative_budget(value: Any, name: str) -> dict[str, int]:
    if not isinstance(value, dict):
        raise PolicyError(f"{name} must be an object")
    warning = value.get("warning")
    hard = value.get("hard")
    if (
        not isinstance(warning, int)
        or isinstance(warning, bool)
        or not isinstance(hard, int)
        or isinstance(hard, bool)
        or warning < 0
        or hard < warning
    ):
        raise PolicyError(
            f"{name} must contain ordered non-negative integer warning/hard values"
        )
    return {"warning": warning, "hard": hard}


def _validate_relative_path(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise PolicyError(f"{name} must be a non-empty relative path")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or value in {".", "./"}:
        raise PolicyError(f"{name} must stay below the repository root")
    return value


def _validate_home_template(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.startswith("${HOME}/") or "\x00" in value:
        raise PolicyError(f"{name} must be a ${{HOME}}-rooted path template")
    remainder = value.removeprefix("${HOME}/")
    _validate_relative_path(remainder, name)
    return value


def _validate_executable_search_path(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise PolicyError(f"{name} must be a non-empty path template")
    if value.startswith("${HOME}/"):
        return _validate_home_template(value, name)
    path = Path(value)
    if not path.is_absolute() or path == Path("/") or ".." in path.parts:
        raise PolicyError(f"{name} must be absolute or ${{HOME}}-rooted")
    return value


def load_policy(path: Path) -> dict[str, Any]:
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"cannot read managed-build policy {path}: {exc}") from exc
    if not isinstance(policy, dict):
        raise PolicyError("managed-build policy must be an object")
    if policy.get("schema_version") != 1:
        raise PolicyError("unsupported managed-build policy schema_version")
    if policy.get("kind") != "heim_pc.managed_build_policy":
        raise PolicyError("unexpected managed-build policy kind")
    if policy.get("interactive_shell_behavior") != "unchanged":
        raise PolicyError("interactive_shell_behavior must remain unchanged")
    if policy.get("automatic_cleanup_authorized") is not False:
        raise PolicyError("automatic_cleanup_authorized must remain false")

    _validate_home_template(policy.get("cache_root"), "cache_root")
    _validate_home_template(policy.get("state_root"), "state_root")
    search_paths = policy.get("executable_search_paths")
    if not isinstance(search_paths, list) or not search_paths:
        raise PolicyError("executable_search_paths must be a non-empty list")
    validated_search_paths = [
        _validate_executable_search_path(value, f"executable_search_paths[{index}]")
        for index, value in enumerate(search_paths)
    ]
    if len(validated_search_paths) != len(set(validated_search_paths)):
        raise PolicyError("executable_search_paths must be unique")
    _require_nonnegative_budget(
        policy.get("managed_worktree_budget_bytes"),
        "managed_worktree_budget_bytes",
    )
    _require_nonnegative_budget(
        policy.get("per_identity_cache_budget_bytes"),
        "per_identity_cache_budget_bytes",
    )
    nix_store_budget = _require_nonnegative_budget(
        policy.get("nix_store_budget_bytes"),
        "nix_store_budget_bytes",
    )
    if not 0 < nix_store_budget["warning"] < nix_store_budget["hard"]:
        raise PolicyError(
            "nix_store_budget_bytes.warning must be a positive active stop threshold below hard"
        )
    nix_runtime_budget = _require_nonnegative_budget(
        policy.get("nix_runtime_budget_seconds"),
        "nix_runtime_budget_seconds",
    )
    if nix_runtime_budget["hard"] <= 0:
        raise PolicyError("nix_runtime_budget_seconds.hard must be positive")

    max_receipts = policy.get("max_receipts")
    if not isinstance(max_receipts, int) or isinstance(max_receipts, bool) or max_receipts < 1:
        raise PolicyError("max_receipts must be a positive integer")

    tools = policy.get("tools")
    if not isinstance(tools, dict) or set(tools) != {"cargo", "node", "python", "nix", "playwright"}:
        raise PolicyError("tools must define cargo, node, python, nix and playwright exactly")
    executable_owners: dict[str, str] = {}
    for tool_name, spec in tools.items():
        if not isinstance(spec, dict):
            raise PolicyError(f"tool {tool_name} must be an object")
        executables = spec.get("executables")
        lockfiles = spec.get("lockfiles")
        payloads = spec.get("worktree_payloads")
        environment = spec.get("environment")
        if not isinstance(executables, list) or not executables:
            raise PolicyError(f"tool {tool_name} requires executables")
        for executable in executables:
            if (
                not isinstance(executable, str)
                or not executable
                or "/" in executable
                or executable in executable_owners
            ):
                raise PolicyError(f"tool {tool_name} has invalid or duplicate executable")
            executable_owners[executable] = tool_name
        if not isinstance(lockfiles, list):
            raise PolicyError(f"tool {tool_name} lockfiles must be a list")
        for index, lockfile in enumerate(lockfiles):
            _validate_relative_path(lockfile, f"tools.{tool_name}.lockfiles[{index}]")
        if not isinstance(payloads, list):
            raise PolicyError(f"tool {tool_name} worktree_payloads must be a list")
        for index, payload in enumerate(payloads):
            _validate_relative_path(payload, f"tools.{tool_name}.worktree_payloads[{index}]")
        if not isinstance(environment, dict) or not environment:
            raise PolicyError(f"tool {tool_name} requires environment mappings")
        for variable, suffix in environment.items():
            if (
                not isinstance(variable, str)
                or not variable
                or not variable.replace("_", "").isalnum()
            ):
                raise PolicyError(f"tool {tool_name} has invalid environment variable")
            _validate_relative_path(suffix, f"tools.{tool_name}.environment.{variable}")
    return policy


def _expand_home(template: str, home: Path) -> Path:
    home = home.expanduser().resolve()
    prefix = "${HOME}/"
    if not template.startswith(prefix):
        raise PolicyError("path template is not HOME-rooted")
    return home / template.removeprefix(prefix)


def _run_readonly(
    argv: Sequence[str],
    *,
    cwd: Path,
    timeout_seconds: int = VERSION_TIMEOUT_SECONDS,
    env: dict[str, str] | None = None,
) -> str:
    try:
        result = subprocess.run(
            list(argv),
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable:{type(exc).__name__}"
    output = result.stdout[:MAX_VERSION_OUTPUT_BYTES].strip()
    return f"rc={result.returncode}\n{output}"


def _git(repo: Path, *arguments: str, required: bool = True) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=VERSION_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ManagedBuildError(f"cannot inspect repository: {exc}") from exc
    if result.returncode != 0:
        if required:
            detail = result.stderr.strip() or result.stdout.strip()
            raise ManagedBuildError(f"git {' '.join(arguments)} failed: {detail}")
        return ""
    return result.stdout.strip()


def _sanitize_remote(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if "://" in value:
        parsed = urlsplit(value)
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        return urlunsplit((parsed.scheme.lower(), f"{host.lower()}{port}", parsed.path, "", ""))
    if "@" in value and ":" in value.split("@", 1)[1]:
        host_path = value.split("@", 1)[1]
        host, path = host_path.split(":", 1)
        return f"ssh://{host.lower()}/{path}"
    return value


def repository_facts(repo: Path) -> dict[str, str]:
    requested = repo.expanduser().resolve()
    root = Path(_git(requested, "rev-parse", "--show-toplevel")).resolve()
    common_raw = _git(root, "rev-parse", "--git-common-dir")
    common = Path(common_raw)
    if not common.is_absolute():
        common = (root / common).resolve()
    remote = _sanitize_remote(_git(root, "config", "--get", "remote.origin.url", required=False))
    identity = {
        "git_common_dir": str(common),
        "origin": remote,
    }
    return {
        "root": str(root),
        "git_common_dir": str(common),
        "repository_identity_sha256": _sha256_json(identity),
    }


def _files_digest(repo: Path, relative_paths: Sequence[str]) -> dict[str, Any]:
    entries: list[dict[str, str]] = []
    for relative in sorted(set(relative_paths)):
        path = repo / relative
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ManagedBuildError(f"cannot inspect identity file {path}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode):
            raise ManagedBuildError(f"identity file must not be a symlink: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise ManagedBuildError(f"identity file must be regular: {path}")
        entries.append({"path": relative, "sha256": _sha256_file(path)})
    return {"files": entries, "sha256": _sha256_json(entries)}


def _command_basename(command: Sequence[str]) -> str:
    if not command or not isinstance(command[0], str) or not command[0]:
        raise ManagedBuildError("managed build requires a command")
    return Path(command[0]).name


def _trusted_nix_worker_python() -> str:
    executable = str(sys.executable)
    if not Path(executable).is_absolute() or os.path.normpath(executable) != executable:
        raise ManagedBuildError("current Python interpreter path is not canonical and absolute")
    return executable


def _is_nix_prepare_worker(command: Sequence[str]) -> bool:
    if not command or str(command[0]) != _trusted_nix_worker_python():
        return False
    args = [str(item) for item in command[1:]]
    return (
        len(args) == 8
        and Path(args[0]).name == "nixos_production_prepare.py"
        and args[1] == "--managed-worker"
        and args[2] == "--repo"
        and bool(args[3])
        and args[4] == "--output"
        and bool(args[5])
        and args[6] == "--source-authority"
        and args[7] in {"proof-only", "merged-main"}
    )


def classify_tool(
    policy: dict[str, Any],
    command: Sequence[str],
    *,
    explicit_tool: str | None = None,
) -> str:
    basename = _command_basename(command)
    lowered = [str(item).lower() for item in command[1:]]
    if explicit_tool is not None:
        if explicit_tool not in policy["tools"]:
            raise ManagedBuildError(f"unknown managed build tool: {explicit_tool}")
        if explicit_tool == "nix":
            if _is_nix_prepare_worker(command):
                return "nix"
            raise ManagedBuildError("tool nix is reserved for the canonical production prepare worker")
        allowed = policy["tools"][explicit_tool]["executables"]
        if basename not in allowed:
            if not (
                explicit_tool == "playwright"
                and basename in {"npx", "npm", "pnpm", "yarn", "python", "python3"}
                and "playwright" in lowered
            ):
                raise ManagedBuildError(
                    f"executable {basename!r} is not allowed for tool {explicit_tool}"
                )
        return explicit_tool
    if "playwright" in lowered and basename in {
        "npx",
        "npm",
        "pnpm",
        "yarn",
        "python",
        "python3",
    }:
        return "playwright"
    for tool_name, spec in policy["tools"].items():
        if tool_name == "nix":
            continue
        if basename in spec["executables"]:
            return tool_name
    raise ManagedBuildError(f"unsupported managed build executable: {basename}")


def infer_profile(tool: str, command: Sequence[str], explicit_profile: str | None) -> str:
    if explicit_profile:
        if not explicit_profile.replace("-", "").replace("_", "").isalnum():
            raise ManagedBuildError("profile must be alphanumeric with '-' or '_'")
        return explicit_profile
    args = [str(item) for item in command[1:]]
    if tool == "cargo":
        if "--profile" in args:
            index = args.index("--profile")
            if index + 1 >= len(args):
                raise ManagedBuildError("--profile requires a value")
            return infer_profile(tool, command, args[index + 1])
        if "--release" in args:
            return "release"
        for candidate in ("test", "bench", "check", "doc"):
            if candidate in args:
                return candidate
        return "dev"
    if tool == "playwright":
        return "browser"
    if any("test" in item.lower() for item in args):
        return "test"
    if any("build" in item.lower() for item in args):
        return "build"
    return "default"


def _companion_executable(executable: str, companion: str) -> str:
    candidate = Path(executable).parent / companion
    if candidate.exists() and os.access(candidate, os.X_OK):
        return str(candidate.absolute())
    return companion


def _toolchain_digest(
    tool: str,
    command: Sequence[str],
    repo: Path,
) -> dict[str, Any]:
    basename = _command_basename(command)
    observations: dict[str, str] = {}
    if tool == "cargo":
        observations["cargo"] = _run_readonly([command[0], "--version"], cwd=repo)
        rustc = _companion_executable(command[0], "rustc")
        observations["rustc"] = _run_readonly([rustc, "-Vv"], cwd=repo)
        observations["files"] = _files_digest(
            repo, ["rust-toolchain", "rust-toolchain.toml"]
        )["sha256"]
    elif tool in {"node", "playwright"}:
        node = command[0] if basename == "node" else _companion_executable(command[0], "node")
        observations["node"] = _run_readonly([node, "--version"], cwd=repo)
        if basename not in {"npx"}:
            observations[basename] = _run_readonly([command[0], "--version"], cwd=repo)
    elif tool == "nix":
        observations["python_runtime"] = sys.version
        observations["docker"] = _run_readonly(
            [_docker_executable(), "--version"], cwd=repo, env=_docker_client_environment()
        )
        trusted_tool_root = Path(__file__).resolve().parents[1]
        observations["nix_source_contract_files"] = _files_digest(
            repo, [
                "flake.nix",
                "flake.lock",
                "nixos/system/flake.nix",
                "nixos/system/flake.lock",
                "nixos/deployment/contract-v1.json",
                "nixos/production/trust-contract-v1.json",
                "nixos/production/contract-v1.json",
            ]
        )["sha256"]
        observations["nix_trusted_tool_files"] = _files_digest(
            trusted_tool_root, [
                "scripts/managed_build.py",
                "scripts/nixos_production_install.py",
                "scripts/nixos_production_prepare.py",
            ]
        )["sha256"]
    else:
        observations["python_runtime"] = sys.version
        observations[basename] = _run_readonly([command[0], "--version"], cwd=repo)
    return {"observations": observations, "sha256": _sha256_json(observations)}


def _status(size_bytes: int, budget: dict[str, int]) -> str:
    if size_bytes >= budget["hard"]:
        return "hard_limit"
    if size_bytes >= budget["warning"]:
        return "warning"
    return "ok"


def scan_worktree_payloads(
    repo: Path,
    payloads: Sequence[str],
    *,
    tolerate_vanished_entries: bool = False,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    total = 0
    error_count = 0
    for relative in sorted(set(payloads)):
        path = repo if relative == "." else repo / relative
        if not path.exists() and not path.is_symlink():
            continue
        result: ScanResult = scan_path(
            path,
            cross_filesystems=False,
            tolerate_vanished_entries=tolerate_vanished_entries,
        )
        entry = {
            "relative_path": relative,
            "allocated_bytes": result.size_bytes,
            "logical_bytes": result.apparent_size_bytes,
            "file_count": result.file_count,
            "directory_count": result.directory_count,
            "error_count": result.error_count,
        }
        entries.append(entry)
        total += result.size_bytes
        error_count += result.error_count
    return {"allocated_bytes": total, "error_count": error_count, "entries": entries}


def _validate_store_scan_observation(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManagedBuildError("managed Nix store scan returned an invalid observation")
    allocated = value.get("allocated_bytes")
    errors = value.get("error_count")
    if type(allocated) is not int or allocated < 0 or type(errors) is not int or errors < 0 or not isinstance(value.get("entries"), list):
        raise ManagedBuildError("managed Nix store scan returned an invalid observation")
    return value


def _bounded_store_scan(
    store_root: Path,
    *,
    timeout_seconds: float,
    tolerate_vanished_entries: bool = False,
) -> dict[str, Any]:
    if timeout_seconds <= 0:
        raise StoreScanTimeout("managed Nix store scan deadline elapsed")
    root_text = str(store_root)
    if not store_root.is_absolute() or os.path.normpath(root_text) != root_text:
        raise ManagedBuildError("managed Nix store scan root must be canonical and absolute")
    helper_argv = [
        _trusted_nix_worker_python(),
        str(Path(__file__).resolve()),
        INTERNAL_NIX_STORE_SCAN_OPERATION,
        root_text,
    ]
    if tolerate_vanished_entries:
        helper_argv.append(INTERNAL_NIX_STORE_SCAN_TOLERATE_VANISHED)
    try:
        result = subprocess.run(
            helper_argv,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=timeout_seconds, start_new_session=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise StoreScanTimeout("managed Nix store scan exceeded its bounded observation window") from exc
    if result.returncode != 0 or len(result.stdout) > 1024 * 1024:
        raise ManagedBuildError("managed Nix store scan helper failed")
    try:
        observation = json.loads(result.stdout.decode("utf-8", "strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManagedBuildError("managed Nix store scan helper returned invalid JSON") from exc
    return _validate_store_scan_observation(observation)


def _live_store_scan_container_ids(label: str) -> list[str]:
    if NIX_LIVE_SCAN_LABEL_RE.fullmatch(label) is None:
        raise ManagedBuildError("managed Nix live-scan container label is invalid")
    try:
        result = subprocess.run(
            [_docker_executable(), "ps", "--no-trunc", "-aq", "--filter", f"label={label}"],
            env=_docker_client_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=VERSION_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ManagedBuildError("cannot inspect managed Nix live-scan containers") from exc
    if result.returncode != 0:
        raise ManagedBuildError("cannot inspect managed Nix live-scan containers")
    try:
        values = [line.strip() for line in result.stdout.decode("ascii", "strict").splitlines() if line.strip()]
    except UnicodeDecodeError as exc:
        raise ManagedBuildError("managed Nix live-scan container inventory is not ASCII") from exc
    if any(NIX_CONTAINER_ID_RE.fullmatch(value) is None for value in values):
        raise ManagedBuildError("managed Nix live-scan container inventory returned an invalid id")
    return values


def _cleanup_live_store_scan_container(label: str) -> bool:
    for _attempt in range(3):
        ids = _live_store_scan_container_ids(label)
        if not ids:
            time.sleep(0.1)
            if not _live_store_scan_container_ids(label):
                return True
            continue
        for container_id in ids:
            try:
                result = subprocess.run(
                    [_docker_executable(), "rm", "--force", container_id],
                    env=_docker_client_environment(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    timeout=NIX_CONTAINER_REMOVE_TIMEOUT_SECONDS,
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            if result.returncode != 0:
                expected_missing = (
                    f"Error response from daemon: No such container: {container_id}"
                ).encode("ascii")
                expected_in_progress = (
                    f"Error response from daemon: removal of container {container_id} "
                    "is already in progress"
                ).encode("ascii")
                if (
                    result.stdout != b""
                    or result.stderr.strip() not in {expected_missing, expected_in_progress}
                ):
                    raise ManagedBuildError(
                        "managed Nix live-scan container removal outcome is ambiguous after nonzero exit"
                    )
        time.sleep(0.1)
    if _live_store_scan_container_ids(label):
        return False
    time.sleep(0.1)
    return not _live_store_scan_container_ids(label)


def _quiesce_live_store_scan_observer(process: subprocess.Popen[Any], label: str) -> None:
    process_error: BaseException | None = None
    try:
        _terminate_process_group(process)
    except BaseException as exc:
        process_error = exc
    cleanup_error: BaseException | None = None
    cleaned = False
    try:
        cleaned = _cleanup_live_store_scan_container(label)
    except BaseException as exc:
        cleanup_error = exc
    if process_error is not None or cleanup_error is not None or not cleaned:
        cause = cleanup_error if cleanup_error is not None else process_error
        raise ManagedBuildError(
            "managed Nix live store scan observer cleanup could not be verified"
        ) from cause


class _LiveStoreFindParser:
    """Account rows incrementally, retaining only one bounded line and inode keys."""

    def __init__(self) -> None:
        self.output_bytes = 0
        self.pending = bytearray()
        self.seen: set[tuple[int, int]] = set()
        self.allocated_bytes = 0
        self.row_count = 0

    def feed(self, chunk: bytes) -> None:
        self.output_bytes += len(chunk)
        if self.output_bytes > NIX_LIVE_SCAN_MAX_OUTPUT_BYTES:
            raise ManagedBuildError("managed Nix live store scan exceeded its output bound")
        offset = 0
        while offset < len(chunk):
            newline = chunk.find(b"\n", offset)
            end = len(chunk) if newline < 0 else newline + 1
            if len(self.pending) + end - offset > NIX_LIVE_SCAN_MAX_ROW_BYTES:
                raise ManagedBuildError("managed Nix live store scan exceeded its row bound")
            self.pending.extend(chunk[offset:end])
            offset = end
            if newline < 0:
                break
            if NIX_LIVE_SCAN_ROW_RE.fullmatch(self.pending) is None:
                raise ManagedBuildError("managed Nix live store scan returned malformed or non-ASCII output")
            device, inode, blocks = (int(part) for part in self.pending.split())
            self.pending.clear()
            self.row_count += 1
            key = (device, inode)
            if key not in self.seen:
                self.seen.add(key)
                self.allocated_bytes += blocks * 512

    def finish(self) -> dict[str, Any]:
        if self.pending:
            raise ManagedBuildError("managed Nix live store scan returned a partial terminal row")
        if self.row_count == 0:
            raise ManagedBuildError("managed Nix live store scan returned no filesystem rows")
        return {"allocated_bytes": self.allocated_bytes, "error_count": 0, "entries": []}


def _parse_live_store_find_output(chunks: Iterable[bytes] | bytes) -> dict[str, Any]:
    parser = _LiveStoreFindParser()
    if isinstance(chunks, bytes):
        chunks = (chunks,)
    for chunk in chunks:
        parser.feed(chunk)
    return parser.finish()


NIX_LIVE_SCAN_STDERR_CLASSIFIERS: tuple[tuple[bytes, str], ...] = (
    (b"Permission denied", "permission-denied"),
    (b"No such file or directory", "not-found"),
    (b"Not a directory", "not-a-directory"),
    (b"Operation not permitted", "operation-not-permitted"),
    (b"Input/output error", "io-error"),
    (b"Stale file handle", "stale-file-handle"),
    (b"Too many levels of symbolic links", "symlink-loop"),
    (b"File name too long", "name-too-long"),
    (b"Invalid argument", "invalid-argument"),
    (b"Read-only file system", "read-only-filesystem"),
    (b"Resource temporarily unavailable", "temporarily-unavailable"),
)


def _live_store_scan_failure_detail(returncode: int, stderr: bytes) -> str:
    if returncode == 0:
        raise ManagedBuildError("live store scan failure detail requires a nonzero return code")
    classes = sorted({
        label
        for line in stderr.splitlines()
        for marker, label in NIX_LIVE_SCAN_STDERR_CLASSIFIERS
        if line.endswith(b": " + marker)
    })
    class_text = ",".join(classes) if classes else "unclassified"
    return f"exit={returncode} stderr_classes={class_text}"


def _live_store_scan_vanished_descendant_count(
    returncode: int, stderr: bytes
) -> int | None:
    """Accept only GNU find descendant-disappearance races from the live observer."""
    if returncode != 1:
        return None
    lines = stderr.splitlines()
    if not lines:
        return None
    prefix = os.fsencode(NIX_LIVE_SCAN_FIND) + b": "
    suffix = b": No such file or directory"
    for line in lines:
        if not line.startswith(prefix) or not line.endswith(suffix):
            return None
        raw_path = line[len(prefix) : -len(suffix)].strip()
        # LC_ALL=C gives ASCII quoting, but accept either quoted or unquoted
        # GNU find paths. Never accept the bind root itself: only descendants
        # may legitimately disappear while Nix atomically mutates the store.
        if (
            len(raw_path) >= 2
            and raw_path[:1] == raw_path[-1:]
            and raw_path[:1] in {b"'", b'"'}
        ):
            raw_path = raw_path[1:-1]
        if not raw_path.startswith(b"/subject/"):
            return None
    return len(lines)


def _capture_live_store_scan_output(
    process: subprocess.Popen[Any], *, label: str, timeout_seconds: float
) -> dict[str, Any]:
    selector = None
    pipes = []
    failure: BaseException | None = None
    try:
        pipes = [pipe for pipe in (process.stdout, process.stderr) if pipe is not None]
        if process.stdout is None or process.stderr is None:
            raise ManagedBuildError("managed Nix live store scan capture pipes are unavailable")
        deadline = time.monotonic() + timeout_seconds
        parser = _LiveStoreFindParser()
        stderr_bytes = 0
        stderr_capture = bytearray()
        selector = selectors.DefaultSelector()
        for pipe, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise StoreScanTimeout("managed Nix live store scan exceeded its bounded observation window")
            events = selector.select(timeout=min(0.05, remaining))
            for key, _mask in events:
                try:
                    chunk = os.read(key.fileobj.fileno(), 64 * 1024)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == "stderr":
                    stderr_bytes += len(chunk)
                    if stderr_bytes > NIX_LIVE_SCAN_MAX_STDERR_BYTES:
                        raise ManagedBuildError("managed Nix live store scan exceeded its stderr bound")
                    stderr_capture.extend(chunk)
                else:
                    parser.feed(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise StoreScanTimeout("managed Nix live store scan exceeded its bounded observation window")
        process.wait(timeout=remaining)
        vanished_descendant_count = 0
        if process.returncode != 0:
            accepted = _live_store_scan_vanished_descendant_count(
                process.returncode, bytes(stderr_capture)
            )
            if accepted is None:
                detail = _live_store_scan_failure_detail(
                    process.returncode, bytes(stderr_capture)
                )
                raise LiveStoreScanFailure(detail)
            vanished_descendant_count = accepted
        # Even an accepted disappearance race grants no authority to trust
        # partial/malformed output. The parser must still prove a complete,
        # non-empty observation; the stopped-store final scan remains strict.
        observation = parser.finish()
        # Reaping the leader alone does not prove that its process group is gone.
        _terminate_process_group(process)
        observation["stderr_bytes"] = stderr_bytes
        observation["vanished_descendant_count"] = vanished_descendant_count
    except BaseException as exc:
        failure = exc
    finally:
        # A selector/pipe close failure must not skip the remaining closes or
        # leave an exec client (and its remote find) outside cleanup authority.
        for resource in (selector, *pipes):
            if resource is not None:
                try:
                    resource.close()
                except BaseException as exc:
                    if failure is None:
                        failure = exc

    if failure is not None:
        try:
            _quiesce_live_store_scan_observer(process, label)
        except BaseException as cleanup_exc:
            if isinstance(failure, LiveStoreScanFailure):
                raise LiveStoreScanFailure(
                    failure.diagnostic, observer_cleanup_verified=False
                ) from cleanup_exc
            raise
        if isinstance(failure, LiveStoreScanFailure):
            raise LiveStoreScanFailure(
                failure.diagnostic, observer_cleanup_verified=True
            ) from failure
        if isinstance(failure, subprocess.TimeoutExpired):
            raise StoreScanTimeout(
                "managed Nix live store scan exceeded its bounded observation window"
            ) from failure
        if isinstance(failure, ManagedBuildError) or not isinstance(failure, Exception):
            raise failure
        raise ManagedBuildError("managed Nix live store scan output capture failed") from failure
    return observation


def _start_live_store_scan_observer(
    store_root: Path, *, label: str, worker_timeout_seconds: int
) -> str:
    """Create the guard-owned observer; the guard cleans even failed startup."""
    if NIX_LIVE_SCAN_LABEL_RE.fullmatch(label) is None or worker_timeout_seconds <= 0:
        raise ManagedBuildError("managed Nix live-scan observer guard is invalid")
    root_text = str(store_root)
    if (
        not store_root.is_absolute()
        or os.path.normpath(root_text) != root_text
        or ":" in root_text
        or "\n" in root_text
        or "\r" in root_text
    ):
        raise ManagedBuildError("managed Nix live store scan root must be a bind-safe canonical absolute path")
    try:
        root_stat = store_root.lstat()
    except OSError as exc:
        raise ManagedBuildError("managed Nix live store scan root is unavailable") from exc
    if not stat.S_ISDIR(root_stat.st_mode) or stat.S_ISLNK(root_stat.st_mode):
        raise ManagedBuildError("managed Nix live store scan root must be a real directory")
    # Allow both bounded startup calls plus strictly more than the cleanup margin.
    lifetime = worker_timeout_seconds + NIX_LIVE_SCAN_OBSERVER_MARGIN_SECONDS + 2 * VERSION_TIMEOUT_SECONDS + 1
    argv = [
        _docker_executable(),
        "run",
        "-d",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "0:0",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "DAC_READ_SEARCH",
        "--label",
        label,
        "-v",
        f"{root_text}:/subject:ro",
        "--entrypoint",
        NIX_LIVE_SCAN_SLEEP,
        PINNED_NIX_IMAGE,
        str(lifetime),
    ]
    try:
        result = subprocess.run(
            argv, env=_docker_client_environment(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            timeout=VERSION_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ManagedBuildError("managed Nix live-scan observer could not start") from exc
    if result.returncode != 0 or re.fullmatch(rb"[0-9a-f]{64}\n?", result.stdout) is None:
        raise ManagedBuildError("managed Nix live-scan observer startup returned an invalid container id")
    container_id = result.stdout.rstrip(b"\n").decode("ascii")
    if _live_store_scan_container_ids(label) != [container_id]:
        raise ManagedBuildError("managed Nix live-scan observer startup inventory does not match its container id")
    return container_id


def _bounded_live_store_scan(
    observer_id: str, *, label: str, timeout_seconds: float
) -> dict[str, Any]:
    """Measure via the guard's root-visible, read-only observer, tolerating only
    readdir disappearance races. Pre-run and final scans remain strict on host.
    """
    if timeout_seconds <= 0:
        raise StoreScanTimeout("managed Nix live store scan deadline elapsed")
    if NIX_CONTAINER_ID_RE.fullmatch(observer_id) is None or NIX_LIVE_SCAN_LABEL_RE.fullmatch(label) is None:
        raise ManagedBuildError("managed Nix live-scan observer identity is invalid")
    argv = [
        _docker_executable(), "exec", "-e", "LC_ALL=C", "-e", "LANG=C",
        observer_id, NIX_LIVE_SCAN_FIND,
        "/subject",
        "-xdev",
        "-ignore_readdir_race",
        "-printf",
        "%D %i %b\n",
    ]
    try:
        process = subprocess.Popen(
            argv,
            env=_docker_client_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise ManagedBuildError("managed Nix live store scan could not start") from exc
    return _capture_live_store_scan_output(
        process, label=label, timeout_seconds=timeout_seconds
    )


def _internal_nix_store_scan_main(argv: Sequence[str]) -> int:
    if len(argv) not in (2, 3) or argv[0] != INTERNAL_NIX_STORE_SCAN_OPERATION:
        return 2
    tolerate_vanished_entries = len(argv) == 3
    if tolerate_vanished_entries and argv[2] != INTERNAL_NIX_STORE_SCAN_TOLERATE_VANISHED:
        return 2
    root = Path(argv[1]); root_text = str(root)
    if not root.is_absolute() or os.path.normpath(root_text) != root_text:
        return 2
    try:
        observation = _validate_store_scan_observation(
            scan_worktree_payloads(
                root,
                ["."],
                tolerate_vanished_entries=tolerate_vanished_entries,
            )
        )
    except (ManagedBuildError, OSError):
        return 2
    print(json.dumps({"allocated_bytes": observation["allocated_bytes"], "error_count": observation["error_count"], "entries": []}, sort_keys=True, separators=(",", ":")))
    return 0


def _pin_path(state_root: Path, repository_id: str, tool: str) -> Path:
    return state_root / "pins" / f"{repository_id}-{tool}.json"


def read_pin(
    state_root: Path,
    repository_id: str,
    tool: str,
    *,
    now_epoch: int | None = None,
) -> dict[str, Any] | None:
    path = _pin_path(state_root, repository_id, tool)
    now = int(time.time()) if now_epoch is None else now_epoch
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ManagedBuildError(f"cannot inspect pin {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ManagedBuildError(f"pin must be a regular non-symlink file: {path}")
    try:
        pin = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManagedBuildError(f"cannot read pin {path}: {exc}") from exc
    valid = (
        isinstance(pin, dict)
        and pin.get("schema_version") == 1
        and pin.get("repository_identity_sha256") == repository_id
        and pin.get("tool") == tool
        and isinstance(pin.get("reason"), str)
        and bool(pin["reason"].strip())
        and isinstance(pin.get("expires_at_unix"), int)
        and pin["expires_at_unix"] > now
    )
    if not valid:
        return None
    return {
        "path": str(path),
        "reason": pin["reason"],
        "expires_at_unix": pin["expires_at_unix"],
        "sha256": _sha256_file(path),
    }


def _build_environment(tool: str, base: Path, spec: dict[str, Any]) -> dict[str, str]:
    environment = {
        variable: str(base / relative)
        for variable, relative in sorted(spec["environment"].items())
    }
    if tool == "playwright":
        node_environment = {
            "NPM_CONFIG_CACHE": str(base / "npm"),
            "npm_config_cache": str(base / "npm"),
            "YARN_CACHE_FOLDER": str(base / "yarn"),
            "PNPM_STORE_DIR": str(base / "pnpm-store"),
        }
        node_environment.update(environment)
        return node_environment
    return environment


def _require_nix_prepare_worker_binding(
    command: Sequence[str], root: Path, profile: str
) -> None:
    if profile != "nixos-production-prepare":
        raise ManagedBuildError("managed Nix is restricted to the nixos-production-prepare profile")
    if not command or str(command[0]) != _trusted_nix_worker_python():
        raise ManagedBuildError("managed Nix worker must use the exact current Python interpreter")
    args = [str(item) for item in command[1:]]
    expected_script = Path(__file__).resolve().with_name("nixos_production_prepare.py")
    if (
        len(args) != 8
        or args[1] != "--managed-worker"
        or args[2] != "--repo"
        or args[4] != "--output"
        or args[6] != "--source-authority"
    ):
        raise ManagedBuildError("managed Nix worker requires the exact canonical managed-worker argv")
    script_value = args[0]
    if (
        not Path(script_value).is_absolute()
        or os.path.normpath(script_value) != script_value
        or Path(script_value) != expected_script
    ):
        raise ManagedBuildError("managed Nix worker must use the canonical trusted prepare script")
    repo_value = args[3]
    if (
        not Path(repo_value).is_absolute()
        or os.path.normpath(repo_value) != repo_value
        or Path(repo_value) != root
    ):
        raise ManagedBuildError("managed Nix worker repository does not match the managed repository")
    output_value = args[5]
    if not Path(output_value).is_absolute() or os.path.normpath(output_value) != output_value:
        raise ManagedBuildError("managed Nix worker output must be an absolute canonical path")
    if args[7] not in {"proof-only", "merged-main"}:
        raise ManagedBuildError("managed Nix worker source authority is invalid")


def _build_identity_context(
    policy: dict[str, Any],
    *,
    repo: Path,
    command: Sequence[str],
    home: Path,
    explicit_tool: str | None = None,
    explicit_profile: str | None = None,
) -> dict[str, Any]:
    facts = repository_facts(repo)
    root = Path(facts["root"])
    tool = classify_tool(policy, command, explicit_tool=explicit_tool)
    profile = infer_profile(tool, command, explicit_profile)
    if tool == "nix":
        _require_nix_prepare_worker_binding(command, root, profile)
    spec = policy["tools"][tool]
    lockfiles = _files_digest(root, spec["lockfiles"])
    toolchain = _toolchain_digest(tool, command, root)
    identity_payload = {
        "schema_version": 1,
        "repository_identity_sha256": facts["repository_identity_sha256"],
        "tool": tool,
        "toolchain_sha256": toolchain["sha256"],
        "lockfiles_sha256": lockfiles["sha256"],
        "profile": profile,
    }
    cache_key = _sha256_json(identity_payload)
    cache_root = _expand_home(policy["cache_root"], home)
    state_root = _expand_home(policy["state_root"], home)
    cache_path = cache_root / tool / cache_key
    if cache_path == root or root in cache_path.parents:
        raise ManagedBuildError("managed cache path must stay outside the repository")
    if state_root == root or root in state_root.parents:
        raise ManagedBuildError("managed state path must stay outside the repository")
    environment = _build_environment(tool, cache_path, spec)
    return {
        "policy_sha256": _sha256_json(policy),
        "repository_root": str(root),
        "git_common_dir": facts["git_common_dir"],
        "repository_identity_sha256": facts["repository_identity_sha256"],
        "tool": tool,
        "profile": profile,
        "identity": identity_payload,
        "cache_key": cache_key,
        "cache_path": str(cache_path),
        "state_root": str(state_root),
        "environment": environment,
        "command": {
            "executable": _command_basename(command),
            "argv_sha256": _sha256_json(list(command)),
        },
    }


def resolve_environment(
    policy: dict[str, Any],
    *,
    repo: Path,
    command: Sequence[str],
    home: Path,
    explicit_tool: str,
    explicit_profile: str,
) -> dict[str, Any]:
    context = _build_identity_context(
        policy,
        repo=repo,
        command=command,
        home=home,
        explicit_tool=explicit_tool,
        explicit_profile=explicit_profile,
    )
    return {
        "schema_version": 1,
        "kind": "heim_pc.managed_build_environment",
        "generated_at": _utc_now(),
        **context,
        "interactive_shell_behavior": "unchanged",
        "automatic_cleanup_authorized": False,
        "does_not_establish": [
            "execution authority for any child command",
            "permission to delete worktree or cache payloads",
            "build correctness",
            "that the caller will consume the returned environment",
        ],
    }


def prepare_environment(
    policy: dict[str, Any],
    *,
    repo: Path,
    command: Sequence[str],
    home: Path,
    explicit_tool: str,
    explicit_profile: str,
) -> dict[str, Any]:
    resolved = resolve_environment(
        policy,
        repo=repo,
        command=command,
        home=home,
        explicit_tool=explicit_tool,
        explicit_profile=explicit_profile,
    )
    cache_path = Path(resolved["cache_path"])
    _ensure_secure_directory(cache_path, home)
    prepared: list[str] = [str(cache_path)]
    for value in resolved["environment"].values():
        path = Path(value)
        _ensure_secure_directory(path, home)
        prepared.append(str(path))
    result = {
        **resolved,
        "kind": "heim_pc.managed_build_environment_prepared",
        "prepared_paths": sorted(set(prepared)),
        "prepared_paths_sha256": _sha256_json(sorted(set(prepared))),
        "does_not_establish": [
            "execution authority for any child command",
            "permission to delete worktree or cache payloads",
            "build correctness",
            "that the caller will consume the returned environment",
        ],
    }
    if resolved["tool"] == "cargo":
        state_root = Path(resolved["state_root"])
        bindings = state_root / "binding-receipts"
        lock_root = state_root / "cache-locks" / "cargo"
        _ensure_secure_directory(bindings, home)
        _ensure_secure_directory(lock_root, home)
        lifecycle_lock_path = lock_root / f"{resolved['cache_key']}.lock"
        result["lifecycle_lock_path"] = str(lifecycle_lock_path)
        result["prepared_paths"] = sorted(set([*result["prepared_paths"], str(lock_root)]))
        result["prepared_paths_sha256"] = _sha256_json(result["prepared_paths"])
        observed_at = _utc_now()
        binding = {
            "schema_version": 1,
            "kind": "heim_pc.managed_build_binding_receipt",
            "observed_at": observed_at,
            "repository_identity_sha256": resolved["repository_identity_sha256"],
            "tool": "cargo",
            "profile": resolved["profile"],
            "cache_key": resolved["cache_key"],
            "cache_path": resolved["cache_path"],
            "lifecycle_lock_path": str(lifecycle_lock_path),
            "environment_sha256": _sha256_json(resolved["environment"]),
            "automatic_cleanup_authorized": False,
        }
        receipt_name = (
            f"{int(time.time() * 1_000_000)}-"
            f"{resolved['repository_identity_sha256'][:12]}-cargo-"
            f"{resolved['cache_key'][:12]}.json"
        )
        binding_path = bindings / receipt_name
        _atomic_write_json(binding_path, binding)
        _trim_receipts(bindings, int(policy["max_receipts"]))
        result["binding_receipt"] = {
            "path": str(binding_path),
            "sha256": _sha256_file(binding_path),
        }
    return result


def build_plan(
    policy: dict[str, Any],
    *,
    repo: Path,
    command: Sequence[str],
    home: Path,
    explicit_tool: str | None = None,
    explicit_profile: str | None = None,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    context = _build_identity_context(
        policy,
        repo=repo,
        command=command,
        home=home,
        explicit_tool=explicit_tool,
        explicit_profile=explicit_profile,
    )
    root = Path(context["repository_root"])
    tool = str(context["tool"])
    spec = policy["tools"][tool]
    state_root = Path(context["state_root"])
    cache_path = Path(context["cache_path"])

    worktree = scan_worktree_payloads(root, spec["worktree_payloads"])
    worktree_budget = _require_nonnegative_budget(
        policy["managed_worktree_budget_bytes"],
        "managed_worktree_budget_bytes",
    )
    worktree_status = _status(worktree["allocated_bytes"], worktree_budget)
    pin = read_pin(
        state_root,
        str(context["repository_identity_sha256"]),
        tool,
        now_epoch=now_epoch,
    )
    blocked = worktree_status == "hard_limit" and pin is None

    cache_scan = (
        scan_worktree_payloads(cache_path, ["."])
        if cache_path.exists() and cache_path.is_dir() and not cache_path.is_symlink()
        else {"allocated_bytes": 0, "error_count": 0, "entries": []}
    )
    cache_budget = _require_nonnegative_budget(
        policy["per_identity_cache_budget_bytes"],
        "per_identity_cache_budget_bytes",
    )
    nix_guard: dict[str, Any] | None = None
    if tool == "nix":
        source_revision = _git(root, "rev-parse", "HEAD")
        if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
            raise ManagedBuildError("managed Nix source revision must be exact 40-hex")
        store_root_raw = context["environment"].get("HEIM_PC_MANAGED_NIX_STORE_ROOT")
        if not isinstance(store_root_raw, str):
            raise ManagedBuildError("managed Nix store root is missing")
        store_root = Path(store_root_raw)
        store_scan = (
            scan_worktree_payloads(store_root, ["."])
            if store_root.exists() and store_root.is_dir() and not store_root.is_symlink()
            else {"allocated_bytes": 0, "error_count": 0, "entries": []}
        )
        store_budget = _require_nonnegative_budget(
            policy["nix_store_budget_bytes"], "nix_store_budget_bytes"
        )
        runtime_budget = _require_nonnegative_budget(
            policy["nix_runtime_budget_seconds"], "nix_runtime_budget_seconds"
        )
        store_status = _status(store_scan["allocated_bytes"], store_budget)
        if store_scan["error_count"] != 0 or store_scan["allocated_bytes"] >= int(store_budget["warning"]):
            blocked = True
        lock_path = state_root / "cache-locks" / "nix" / f"{context['cache_key']}.lock"
        fence_path = state_root / "cache-locks" / "nix" / f"{context['cache_key']}.active.json"
        nix_guard = {
            "source_revision": source_revision,
            "docker_volume": f"heim-pc-nixos-production-{source_revision[:12]}",
            "source_volume": f"heim-pc-nixos-source-{source_revision[:12]}",
            "store_root": str(store_root),
            "store_allocated_bytes": store_scan["allocated_bytes"],
            "store_scan_error_count": store_scan["error_count"],
            "store_scan_complete": store_scan["error_count"] == 0,
            "store_status": store_status,
            "store_budget_bytes": store_budget,
            "store_stop_threshold_bytes": store_budget["warning"],
            "runtime_budget_seconds": runtime_budget,
            "lifecycle_lock_path": str(lock_path),
            "lifecycle_fence_path": str(fence_path),
            "lock_mode": "flock-exclusive-nonblocking",
        }
    return {
        "schema_version": 1,
        "kind": "heim_pc.managed_build_plan",
        "generated_at": _utc_now(),
        **context,
        "guard": {
            "status": "blocked" if blocked else worktree_status,
            "blocked": blocked,
            "worktree": worktree,
            "budget_bytes": worktree_budget,
            "pin": pin,
        },
        "cache_observation": {
            "allocated_bytes": cache_scan["allocated_bytes"],
            "status": _status(cache_scan["allocated_bytes"], cache_budget),
            "budget_bytes": cache_budget,
        },
        "nix_guard": nix_guard,
        "interactive_shell_behavior": "unchanged",
        "automatic_cleanup_authorized": False,
        "does_not_establish": [
            "execution authority for the child command",
            "permission to delete worktree or cache payloads",
            "correctness of the child build",
            "safe reuse across changed repository, toolchain, lockfile or profile identities",
        ],
    }

def _fsync_directory(directory: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _fsync_directory_ancestors(directory: Path) -> None:
    # A synced leaf directory does not establish the durability of its own name
    # in a newly created parent. Do not assume the state/output ancestry existed
    # before this run (or was synced by the worker that created the output).
    for parent in directory.parents:
        _fsync_directory(parent)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temp_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
        _fsync_directory(path.parent)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def _ensure_secure_directory(path: Path, home: Path) -> None:
    home = home.expanduser().resolve()
    try:
        relative = path.relative_to(home)
    except ValueError as exc:
        raise ManagedBuildError(f"managed path escapes HOME: {path}") from exc
    current = home
    for part in relative.parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=0o700)
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ManagedBuildError(f"managed path component is not a real directory: {current}")


def create_pin(
    policy: dict[str, Any],
    *,
    repo: Path,
    tool: str,
    reason: str,
    ttl_hours: int,
    home: Path,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    if tool not in policy["tools"]:
        raise ManagedBuildError(f"unknown managed build tool: {tool}")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise ManagedBuildError("pin reason must contain 1-500 characters")
    if not isinstance(ttl_hours, int) or isinstance(ttl_hours, bool) or not 1 <= ttl_hours <= 168:
        raise ManagedBuildError("pin ttl_hours must be between 1 and 168")
    facts = repository_facts(repo)
    state_root = _expand_home(policy["state_root"], home)
    _ensure_secure_directory(state_root / "pins", home)
    now = int(time.time()) if now_epoch is None else now_epoch
    path = _pin_path(state_root, facts["repository_identity_sha256"], tool)
    pin = {
        "schema_version": 1,
        "kind": "heim_pc.managed_build_pin",
        "repository_identity_sha256": facts["repository_identity_sha256"],
        "tool": tool,
        "reason": reason.strip(),
        "created_at_unix": now,
        "expires_at_unix": now + ttl_hours * 3600,
        "automatic_cleanup_authorized": False,
    }
    _atomic_write_json(path, pin)
    return {"path": str(path), "sha256": _sha256_file(path), "pin": pin}


def _trim_receipts(directory: Path, max_receipts: int) -> None:
    receipts = sorted(
        (
            path
            for path in directory.glob("*.json")
            if path.is_file() and not path.is_symlink()
        ),
        key=lambda path: (path.stat().st_mtime_ns, path.name),
        reverse=True,
    )
    for path in receipts[max_receipts:]:
        path.unlink()


def _command_option_value(command: Sequence[str], option: str) -> str:
    values = [str(item) for item in command]
    if values.count(option) != 1:
        raise ManagedBuildError(f"managed command must contain exactly one {option}")
    index = values.index(option)
    if index + 1 >= len(values) or not values[index + 1]:
        raise ManagedBuildError(f"managed command {option} is missing its value")
    return values[index + 1]


def _nix_artifact_receipt(command: Sequence[str], guard: dict[str, Any]) -> dict[str, Any]:
    output = Path(_command_option_value(command, "--output"))
    try:
        info = output.lstat()
    except OSError as exc:
        raise ManagedBuildError("managed Nix worker did not publish its artifact") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ManagedBuildError("managed Nix artifact is not a single-link regular file")
    try:
        artifact = json.loads(output.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManagedBuildError("managed Nix artifact is not valid JSON") from exc
    expected_revision = guard["source_revision"]
    expected_volume = guard["docker_volume"]
    system_closure = artifact.get("system_path")
    if (
        artifact.get("source_revision") != expected_revision
        or artifact.get("nix_volume") != expected_volume
        or not isinstance(system_closure, str)
        or re.fullmatch(r"/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-nixos-system-heim-pc-[A-Za-z0-9._+-]+", system_closure) is None
        or not isinstance(artifact.get("closure_manifest_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", artifact["closure_manifest_sha256"]) is None
        or type(artifact.get("closure_path_count")) is not int
        or artifact["closure_path_count"] < 1
    ):
        raise ManagedBuildError("managed Nix artifact is not bound to the planned revision/volume/closure")
    return {
        "artifact_path": str(output),
        "artifact_file_sha256": _sha256_file(output),
        "artifact_json_sha256": _sha256_json(artifact),
        "source_revision": expected_revision,
        "docker_volume": expected_volume,
        "system_closure": system_closure,
        "closure_manifest_sha256": artifact["closure_manifest_sha256"],
        "closure_path_count": artifact["closure_path_count"],
    }


def _atomic_create_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        data = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ManagedBuildError("short write while creating managed Nix receipt")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _fsync_directory(path.parent)


def _managed_nix_success_receipt_path(command: Sequence[str]) -> Path:
    return Path(_command_option_value(command, "--output") + NIX_RECEIPT_SUFFIX)


def _nix_volume_exists(volume: str) -> bool:
    """Only a successful, exact inventory can establish volume absence."""
    if DOCKER_VOLUME_NAME_RE.fullmatch(volume) is None:
        raise ManagedBuildError("managed Nix volume name is invalid")
    try:
        result = subprocess.run(
            [_docker_executable(), "volume", "ls", "--format", "{{.Name}}"],
            env=_docker_client_environment(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            timeout=VERSION_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ManagedBuildError("cannot inventory managed Nix volumes") from exc
    if result.returncode != 0:
        raise ManagedBuildError("cannot inventory managed Nix volumes")
    try:
        names = result.stdout.decode("ascii", "strict").splitlines()
    except UnicodeDecodeError as exc:
        raise ManagedBuildError("managed Nix volume inventory is not ASCII") from exc
    if any(DOCKER_VOLUME_NAME_RE.fullmatch(name) is None for name in names):
        raise ManagedBuildError("managed Nix volume inventory returned an invalid name")
    return volume in names


def _nix_recovery_fence_path(path: Path) -> Path:
    return path.with_name(path.name + ".recovery")


def _nix_pending_completion_path(path: Path) -> Path:
    return path.with_name(path.name + ".pending-completion")


def _clear_nix_lifecycle_fence(path: Path) -> None:
    # Keep the durable original inode recoverable even if removal's fsync AND
    # restoration fail. Both names block reuse until completion/reconciliation.
    os.link(path, _nix_recovery_fence_path(path), follow_symlinks=False)
    _fsync_directory(path.parent)
    path.unlink()
    _fsync_directory(path.parent)


def _reconciliation_file_identity(info: os.stat_result) -> dict[str, int]:
    return {name: getattr(info, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
        "st_size", "st_mtime_ns", "st_ctime_ns",
    )}


def _reconciliation_parents(path: Path) -> list[tuple[Any, ...]]:
    """Read-only ancestry checks; retain directory identities across evidence checks."""
    if not path.is_absolute() or os.path.normpath(str(path)) != str(path):
        raise ManagedBuildError("reconciliation requires canonical absolute paths")
    identities = []
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            identities.append((str(parent), None))
            break
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)
        ):
            raise ManagedBuildError("unsafe reconciliation path ancestry")
        identities.append((str(parent), info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid))
    return identities


def _reconciliation_require_absent(path: Path) -> None:
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise ManagedBuildError("reconciliation requires absent output, success receipt and other lifecycle markers")


def _read_reconciliation_file(
    path: Path, *, links: int = 1, fence: bool = False, durable: bool = False,
) -> dict[str, Any]:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
            or before.st_nlink != links
            or stat.S_IMODE(before.st_mode) not in ((0o600,) if fence else (0o400, 0o600))
            or before.st_size > 1024 * 1024
        ):
            raise ManagedBuildError("unsafe reconciliation evidence file")
        with os.fdopen(os.dup(fd), "rb") as handle:
            data = handle.read(1024 * 1024 + 1)
        if durable:
            os.fsync(fd)
        identity = _reconciliation_file_identity(before)
        if (
            len(data) != before.st_size
            or _reconciliation_file_identity(os.fstat(fd)) != identity
            or _reconciliation_file_identity(path.lstat()) != identity
        ):
            raise ManagedBuildError("reconciliation evidence changed while reading")
        try:
            payload = json.loads(data, object_pairs_hook=unique_object)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ManagedBuildError("malformed reconciliation evidence") from exc
        if not isinstance(payload, dict):
            raise ManagedBuildError("reconciliation evidence must be a JSON object")
        return {"payload": payload, "sha256": hashlib.sha256(data).hexdigest(), "file_identity": identity}
    finally:
        os.close(fd)


def reconcile_nix_fence(
    policy: dict[str, Any], *, repo: Path, home: Path, expected_cache_key: str,
    expected_source_revision: str, expected_docker_volume: str,
    prior_receipt: Path, expected_receipt_sha256: str, command: Sequence[str],
) -> dict[str, Any]:
    """Explicit authority for one terminal scan-error failure; never called by execute_plan.

    Receipts record only an argv digest. The supplied argv is its preimage,
    not independent output-path authority, and is never executed here.
    Retry is allowed only with the unchanged singleton ACTIVE and exact authority.
    Missing primaries and recovery/completion states require separate investigation.
    """
    if (
        re.fullmatch(r"[0-9a-f]{64}", expected_cache_key) is None
        or re.fullmatch(r"[0-9a-f]{64}", expected_receipt_sha256) is None
        or re.fullmatch(r"[0-9a-f]{40}", expected_source_revision) is None
        or expected_docker_volume != f"heim-pc-nixos-production-{expected_source_revision[:12]}"
    ):
        raise ManagedBuildError("invalid expected Nix fence binding")
    state_root = _expand_home(policy["state_root"], home)
    lock = state_root / "cache-locks" / "nix" / f"{expected_cache_key}.lock"
    primary = lock.with_name(f"{expected_cache_key}.active.json")
    recovery = _nix_recovery_fence_path(primary)
    pending = _nix_pending_completion_path(primary)
    source_volume = f"heim-pc-nixos-source-{expected_source_revision[:12]}"
    expected_fence = {
        "schema_version": 1, "kind": "heim_pc.managed_nix_active_fence",
        "source_revision": expected_source_revision, "docker_volume": expected_docker_volume,
    }
    lock_fd: int | None = None
    try:
        # Do not create paths or inspect authoritative lifecycle evidence before flock.
        lock_parents = _reconciliation_parents(lock)
        lock_fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ManagedBuildError("managed Nix identity already has an active build lease") from exc
        lock_info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.getuid()
            or lock_info.st_nlink != 1 or stat.S_IMODE(lock_info.st_mode) != 0o600
        ):
            raise ManagedBuildError("unsafe reconciliation lifecycle lock")
        lock_identity = _reconciliation_file_identity(lock_info)
        if _reconciliation_file_identity(lock.lstat()) != lock_identity:
            raise ManagedBuildError("reconciliation lifecycle lock changed")
        _reconciliation_require_absent(recovery)
        _reconciliation_require_absent(pending)
        original = _read_reconciliation_file(primary, fence=True)
        incarnation_id = original["payload"].get("incarnation_id")
        if not isinstance(incarnation_id, str) or re.fullmatch(r"[0-9a-f]{64}", incarnation_id) is None:
            raise ManagedBuildError("active fence lacks a valid incarnation identifier")
        expected_fence["incarnation_id"] = incarnation_id
        if _canonical_json(original["payload"]) != _canonical_json(expected_fence):
            raise ManagedBuildError("active fence does not match expected Nix binding")
        if prior_receipt.parent != state_root / "receipts":
            raise ManagedBuildError("prior receipt must be in the managed receipt directory")
        receipt_parents = _reconciliation_parents(prior_receipt)
        receipt_file = _read_reconciliation_file(prior_receipt)
        if receipt_file["sha256"] != expected_receipt_sha256:
            raise ManagedBuildError("prior receipt SHA256 mismatch")
        receipt = receipt_file["payload"]
        facts = repository_facts(repo)
        expected_receipt = {
            "schema_version": 1, "kind": "heim_pc.managed_build_receipt", "tool": "nix",
            "profile": "nixos-production-prepare", "cache_key": expected_cache_key,
            "repository_identity_sha256": facts["repository_identity_sha256"],
        }
        nix = receipt.get("nix_build")
        if (
            any(_canonical_json(receipt.get(k)) != _canonical_json(v) for k, v in expected_receipt.items())
            or not isinstance(nix, dict)
            or nix.get("incarnation_id") != incarnation_id
            or nix.get("source_revision") != expected_source_revision
            or nix.get("docker_volume") != expected_docker_volume
            or nix.get("source_volume") != source_volume
            or nix.get("lifecycle_lock_path") != str(lock)
            or nix.get("lock_mode") != "flock-exclusive-nonblocking"
            or type(receipt.get("returncode")) is not int or receipt["returncode"] == 0
            or nix.get("store_scan_error_detected") is not True
            or nix.get("container_cleanup_verified") is not True
            or receipt.get("status") == "success" or "system_closure" in nix
        ):
            raise ManagedBuildError("prior receipt does not prove the exact terminal scan-error failure and cleanup")
        if not command or any(not isinstance(arg, str) or "\x00" in arg for arg in command):
            raise ManagedBuildError("prior worker argv preimage is required")
        if receipt.get("command") != {
            "executable": _command_basename(command), "argv_sha256": _sha256_json(list(command)),
        }:
            raise ManagedBuildError("prior worker argv does not match the receipt command digest")
        prior_repo = Path(_command_option_value(command, "--repo"))
        _require_nix_prepare_worker_binding(command, prior_repo, "nixos-production-prepare")
        if repository_facts(prior_repo)["repository_identity_sha256"] != facts["repository_identity_sha256"]:
            raise ManagedBuildError("prior worker repository identity mismatch")
        output = Path(_command_option_value(command, "--output"))
        success = _managed_nix_success_receipt_path(command)
        output_parents = _reconciliation_parents(output)
        authority_file: dict[str, Any] | None = None
        fence_identity = original["file_identity"]
        fence_phase = "active"

        def check_local(phase: str) -> None:
            nonlocal fence_identity, fence_phase
            if (
                _reconciliation_parents(lock) != lock_parents
                or _reconciliation_parents(prior_receipt) != receipt_parents
                or _reconciliation_parents(output) != output_parents
                or _reconciliation_file_identity(os.fstat(lock_fd)) != lock_identity
                or _reconciliation_file_identity(lock.lstat()) != lock_identity
                or _read_reconciliation_file(prior_receipt) != receipt_file
            ):
                raise ManagedBuildError("reconciliation evidence or lock changed")
            _reconciliation_require_absent(pending)
            _reconciliation_require_absent(output)
            _reconciliation_require_absent(success)
            for path in (primary, recovery):
                present = phase == "linked" or (phase == "active" and path == primary) or (phase == "recovery" and path == recovery)
                if not present:
                    _reconciliation_require_absent(path)
                    continue
                current = _read_reconciliation_file(path, links=2 if phase == "linked" else 1, fence=True)
                # Our link/unlink changes ctime and nlink, but never content, inode or mtime.
                ignored = {"st_ctime_ns", "st_nlink"} if phase != fence_phase else set()
                if current["sha256"] != original["sha256"] or any(
                    current["file_identity"][key] != value
                    for key, value in fence_identity.items() if key not in ignored
                ):
                    raise ManagedBuildError("active fence changed during reconciliation")
                fence_identity, fence_phase = current["file_identity"], phase
            if authority_file is not None and _read_reconciliation_file(authority) != authority_file:
                raise ManagedBuildError("reconciliation authority changed")

        def recheck(phase: str) -> None:
            check_local(phase)
            for volume in (expected_docker_volume, source_volume):
                if _nix_volume_exists(volume):
                    raise ManagedBuildError("prior managed Nix volume still exists")
                # Observe mutations during each external inventory call before proceeding.
                check_local(phase)

        recheck("active")
        evidence = {
            "schema_version": 1, "kind": "heim_pc.managed_nix_reconciliation_authority",
            "operation": "reconcile-nix", "status": "authorized",
            "cache_key": expected_cache_key, "repository_identity_sha256": facts["repository_identity_sha256"],
            "fence_path": str(primary), "fence_payload": expected_fence,
            "fence_file_sha256": original["sha256"], "fence_file_identity": original["file_identity"],
            "prior_receipt_path": str(prior_receipt), "prior_receipt_sha256": expected_receipt_sha256,
            "prior_receipt_file_identity": receipt_file["file_identity"],
            "command_argv_sha256": receipt["command"]["argv_sha256"],
            "evidence_checked": {
                "returncode": receipt["returncode"], "store_scan_error_detected": True,
                "container_cleanup_verified": True, "docker_volumes_absent": [expected_docker_volume, source_volume],
                "output_absent": str(output), "success_receipt_absent": str(success),
                "recovery_absent": str(recovery), "pending_completion_absent": str(pending),
                "lifecycle_lock": str(lock), "lock_mode": "flock-exclusive-nonblocking",
            },
        }
        # Outside trimmed build receipts; content and inode binding prevent stale authority reuse.
        authority = primary.with_name(f"{expected_cache_key}.reconcile-{_sha256_json(evidence)}.json")
        try:
            _atomic_create_json(authority, evidence)
        except FileExistsError:
            pass
        authority_file = _read_reconciliation_file(authority, durable=True)
        if _canonical_json(authority_file["payload"]) != _canonical_json(evidence):
            raise ManagedBuildError("conflicting reconciliation authority; primary retained")
        _fsync_directory(authority.parent)
        _fsync_directory_ancestors(authority.parent)
        recheck("active")
        # Same primary -> recovery hardlink protocol as _clear_nix_lifecycle_fence,
        # with evidence validation at each destructive boundary. No cleanup on error.
        os.link(primary, recovery, follow_symlinks=False)
        recheck("linked")
        _fsync_directory(primary.parent)
        recheck("linked")
        primary.unlink()
        _fsync_directory(primary.parent)
        recheck("recovery")
        try:
            recovery.unlink()
            _fsync_directory(primary.parent)
            check_local("retired")
        except BaseException:
            # Caught final-retirement failures restore a blocking name when absent.
            # A hard crash here can expose only terminal absence backed by the
            # already durable authority, or a surviving recovery name (fail closed).
            if not os.path.lexists(primary) and not os.path.lexists(recovery):
                _atomic_create_json(primary, expected_fence)
            raise
        return {
            "schema_version": 1, "kind": "heim_pc.managed_nix_reconciliation_result",
            "status": "reconciled", "cache_key": expected_cache_key,
            "fence_file_sha256": original["sha256"], "prior_receipt_sha256": expected_receipt_sha256,
            "authority_path": str(authority), "authority_sha256": authority_file["sha256"],
            "lifecycle_markers_absent": [str(primary), str(recovery), str(pending)],
        }
    except OSError as exc:
        raise ManagedBuildError("Nix reconciliation I/O failed; inspect retained markers and authority") from exc
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


def _publish_nix_success(path: Path, fence: Path, success: dict[str, Any]) -> None:
    """Commit success across potentially different receipt/state filesystems.

    Durable states (P=primary, R=recovery, J=completion journal, S=success):
      P -> P,J -> P,R,J -> R,J -> J -> J,S -> S
    Every arrow includes the affected directory's fsync before the next step.
    J is non-authorizing and blocks identity reuse, even with a different output.
    P and R mean nonterminal lifecycle and MUST be durably absent before S is
    even written: the installer's existing lifecycle_fence_cleared check then
    remains truthful at every write/fsync/crash boundary, including partial S.
    J without valid S requires reconciliation; valid S supersedes J (its later
    removal is housekeeping, never a prerequisite for consumer authorization).
    Neither P nor R may coexist with S. No exception handler establishes this
    ordering. After J is durable, it also protects failed receipt invalidation.

    Staging only beside the output would not fence a different output for this
    identity. Consumer-side fence checks would need an authoritative host-local
    locator and a durability barrier for observed absence, changing the portable
    receipt contract. J gives the producer an explicit commit point instead.
    """
    _atomic_create_json(_nix_pending_completion_path(fence), {
        "schema_version": 1,
        "kind": "heim_pc.managed_nix_pending_completion",
        "source_revision": success["source_revision"],
        "success_receipt_path": str(path),
        "success_receipt_sha256": _sha256_json(success),
    })
    _clear_nix_lifecycle_fence(fence)
    _nix_recovery_fence_path(fence).unlink()
    _fsync_directory(fence.parent)
    _atomic_create_json(path, success)
    # J stays durable until S is reachable through durable directory ancestry.
    _fsync_directory_ancestors(path.parent)


def _invalidate_nix_success_receipts(paths: Sequence[Path]) -> None:
    errors: list[BaseException] = []
    for path in paths:
        try:
            try:
                info = path.lstat()
            except FileNotFoundError:
                info = None
            if info is not None:
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.getuid() or info.st_mode & 0o077
                ):
                    raise ManagedBuildError("refusing unsafe managed Nix receipt invalidation")
                descriptor = os.open(
                    path, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
                )
                try:
                    opened = os.fstat(descriptor)
                    if (
                        opened.st_mode != info.st_mode or opened.st_nlink != 1
                        or opened.st_uid != os.getuid()
                        or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                    ):
                        raise ManagedBuildError("refusing unsafe managed Nix receipt invalidation")
                    # Invalidate the inode BEFORE removing its name. If the
                    # directory fsync fails, crash recovery may resurrect that
                    # name, but must never resurrect success-authorizing JSON.
                    os.ftruncate(descriptor, 0)
                    truncated = os.fstat(descriptor)
                    os.fsync(descriptor)
                    # A replacement or rewrite during invalidation is not the
                    # inode/content whose durability we just established.
                    for current in (os.fstat(descriptor), path.lstat()):
                        if (
                            (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
                            or current.st_mode != opened.st_mode
                            or current.st_uid != opened.st_uid or current.st_nlink != 1
                            or current.st_size != 0
                            or current.st_mtime_ns != truncated.st_mtime_ns
                            or current.st_ctime_ns != truncated.st_ctime_ns
                        ):
                            raise ManagedBuildError("managed Nix receipt changed during invalidation")
                    path.unlink()
                    if os.fstat(descriptor).st_nlink != 0:
                        raise ManagedBuildError("managed Nix receipt identity changed before unlink")
                finally:
                    os.close(descriptor)
            _fsync_directory(path.parent)
            # Do not unlink an entry that appeared after an absence observation:
            # its content has never been invalidated, even if unlink would work.
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise ManagedBuildError("managed Nix receipt appeared during invalidation")
        except BaseException as exc:
            # Failure on one path must not leave the other success record intact.
            errors.append(exc)
    if errors:
        raise ManagedBuildError("managed Nix success invalidation was not durable; reconcile retained fence") from errors[0]


def _nix_container_ids(label: str) -> list[str]:
    if NIX_CONTAINER_LABEL_RE.fullmatch(label) is None:
        raise ManagedBuildError("managed Nix container label is invalid")
    try:
        result = subprocess.run(
            [_docker_executable(), "ps", "--no-trunc", "-aq", "--filter", f"label={label}"],
            env=_docker_client_environment(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            timeout=VERSION_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ManagedBuildError("cannot inspect managed Nix containers") from exc
    if result.returncode != 0:
        raise ManagedBuildError("cannot inspect managed Nix containers")
    try:
        values = [line.strip() for line in result.stdout.decode("ascii", "strict").splitlines() if line.strip()]
    except UnicodeDecodeError as exc:
        raise ManagedBuildError("managed Nix container inventory is not ASCII") from exc
    if any(NIX_CONTAINER_ID_RE.fullmatch(value) is None for value in values):
        raise ManagedBuildError("managed Nix container inventory returned an invalid id")
    return values


def _remove_exact_nix_containers(label: str) -> tuple[int, bool]:
    removed = 0
    for _attempt in range(3):
        ids = _nix_container_ids(label)
        if not ids:
            time.sleep(0.1)
            if not _nix_container_ids(label):
                return removed, True
            continue
        for container_id in ids:
            try:
                result = subprocess.run(
                    [_docker_executable(), "rm", "--force", container_id],
                    env=_docker_client_environment(),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                    timeout=NIX_CONTAINER_REMOVE_TIMEOUT_SECONDS,
                )
            except (OSError, subprocess.TimeoutExpired):
                # The command outcome is not cleanup authority. Docker may still
                # finish the container's own `--rm` lifecycle independently; only
                # fresh exact-label inventory below can prove that final state.
                continue
            if result.returncode == 0:
                # Telemetry only: this proves the manager won this removal call,
                # not that the container was a lifecycle orphan.
                removed += 1
                continue
            expected_missing = (
                f"Error response from daemon: No such container: {container_id}"
            ).encode("ascii")
            expected_in_progress = (
                f"Error response from daemon: removal of container {container_id} "
                "is already in progress"
            ).encode("ascii")
            if (
                result.stdout != b""
                or result.stderr.strip() not in {expected_missing, expected_in_progress}
            ):
                raise ManagedBuildError(
                    "managed Nix container removal outcome is ambiguous after nonzero exit"
                )
        # Removing one exact container at a time preserves per-ID attribution.
        # The authoritative result is the bounded, repeated label readback; any
        # surviving exact-label container still fails closed.
        time.sleep(0.1)
    ids = _nix_container_ids(label)
    if ids:
        return removed, False
    time.sleep(0.1)
    return removed, not _nix_container_ids(label)


def _process_group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_for_process_group_exit(
    process: subprocess.Popen[Any], pgid: int, timeout_seconds: float
) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while True:
        # Reap the group leader as soon as it exits so a zombie leader does not
        # make an otherwise empty process group appear live indefinitely.
        process.poll()
        if not _process_group_exists(pgid):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.05, remaining))


def _terminate_process_group(process: subprocess.Popen[Any]) -> None:
    pgid = process.pid
    leader_returncode = process.poll()
    if not _process_group_exists(pgid):
        # A just-exited leader can race the first probe; re-poll before treating
        # a missing group as inconsistent.
        if leader_returncode is None and process.poll() is None:
            raise ManagedBuildError(
                'managed Nix process group disappeared while its leader remained active'
            )
        return

    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    if _wait_for_process_group_exit(process, pgid, NIX_CANCEL_GRACE_SECONDS):
        return

    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if not _wait_for_process_group_exit(process, pgid, NIX_CANCEL_GRACE_SECONDS):
        raise ManagedBuildError('managed Nix process group cleanup could not be verified')


def _run_nix_worker_guarded(
    command: Sequence[str], *, root: Path, environment: dict[str, str], guard: dict[str, Any]
) -> tuple[subprocess.CompletedProcess[Any], dict[str, Any]]:
    stop_threshold = int(guard["store_stop_threshold_bytes"])
    hard_limit = int(guard["store_budget_bytes"]["hard"])
    timeout_seconds = int(guard["runtime_budget_seconds"]["hard"])
    if not 0 < stop_threshold < hard_limit or timeout_seconds <= 0:
        raise ManagedBuildError("managed Nix runtime guard is invalid")
    plan_digest = hashlib.sha256(_canonical_json({
        "revision": guard["source_revision"], "volume": guard["docker_volume"],
        "store": guard["store_root"], "stop": stop_threshold, "hard": hard_limit,
    })).hexdigest()
    nonce = hashlib.sha256(f"{os.getpid()}:{time.time_ns()}".encode("ascii")).hexdigest()[:12]
    label = f"heim-pc.managed-nix={plan_digest}-{nonce}"
    if NIX_CONTAINER_LABEL_RE.fullmatch(label) is None:
        raise ManagedBuildError("managed Nix container label construction failed")
    child_env = dict(environment)
    child_env["HEIM_PC_MANAGED_NIX_CONTAINER_LABEL"] = label
    store_root = Path(str(guard["store_root"]))
    observer_label = f"heim-pc.managed-nix-scan={plan_digest}-{nonce}"
    process = None
    trigger: str | None = None
    max_observed = 0
    max_scan_stderr_bytes = 0
    store_scan_error_detected = False
    store_scan_timeout_detected = False
    final_store_scan: dict[str, Any] | None = None
    live_store_scan_failure_diagnostic: str | None = None
    try:
        observer_id = _start_live_store_scan_observer(
            store_root, label=observer_label, worker_timeout_seconds=timeout_seconds,
        )
        process = subprocess.Popen(
            list(command), cwd=root, env=child_env, start_new_session=True,
        )
        deadline = time.monotonic() + timeout_seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                trigger = "runtime-timeout"
                break
            try:
                scan = _bounded_live_store_scan(
                    observer_id, label=observer_label,
                    timeout_seconds=min(NIX_STORE_FINAL_SCAN_TIMEOUT_SECONDS, remaining),
                )
            except StoreScanTimeout:
                if time.monotonic() >= deadline:
                    trigger = "runtime-timeout"
                else:
                    store_scan_error_detected = True
                    store_scan_timeout_detected = True
                    trigger = "store-scan-timeout"
                break
            max_scan_stderr_bytes = max(max_scan_stderr_bytes, scan.get("stderr_bytes", 0))
            if scan["error_count"] != 0:
                store_scan_error_detected = True
                trigger = "store-scan-error"
                break
            observed = scan["allocated_bytes"]
            max_observed = max(max_observed, observed)
            returncode = process.poll()
            if observed >= stop_threshold:
                trigger = "store-budget"
                break
            if returncode is not None:
                break
            if time.monotonic() >= deadline:
                trigger = "runtime-timeout"
                break
            time.sleep(NIX_STORE_MONITOR_INTERVAL_SECONDS)
        # Every terminal monitor path must prove the entire worker process group is gone.
        # A successful group leader can exit while a local descendant remains alive.
        _terminate_process_group(process)
        if process.poll() is None:
            process.wait(timeout=NIX_CANCEL_GRACE_SECONDS)
        removed, worker_cleanup_verified = _remove_exact_nix_containers(label)
        observer_cleanup_verified = _cleanup_live_store_scan_container(observer_label)
        cleanup_verified = worker_cleanup_verified and observer_cleanup_verified
        # Final exact-label state is the lifecycle authority. A successful explicit
        # force-removal only means the manager won that cleanup race and remains
        # telemetry; an unverified final state is rejected below before returning.
        orphan_detected = not worker_cleanup_verified
        try:
            final_scan = _bounded_store_scan(
                store_root,
                timeout_seconds=NIX_STORE_FINAL_SCAN_TIMEOUT_SECONDS,
                tolerate_vanished_entries=False,
            )
        except StoreScanTimeout:
            store_scan_error_detected = True
            store_scan_timeout_detected = True
            if trigger is None:
                trigger = "store-scan-timeout"
            final_bytes = max_observed
        else:
            final_store_scan = final_scan
            if final_scan["error_count"] != 0:
                store_scan_error_detected = True
                if trigger is None:
                    trigger = "store-scan-error"
            final_bytes = final_scan["allocated_bytes"]
            max_observed = max(max_observed, final_bytes)
        if not observer_cleanup_verified:
            raise ManagedBuildError("managed Nix live-scan observer cleanup could not be verified")
        if not worker_cleanup_verified:
            raise ManagedBuildError("managed Nix container cleanup could not be verified")
    except BaseException as exc:
        process_cleanup_error: BaseException | None = None
        try:
            if process is not None:
                _terminate_process_group(process)
        except BaseException as cleanup_exc:
            process_cleanup_error = cleanup_exc
        container_cleanup_error: BaseException | None = None
        containers_clean = False
        try:
            _removed, containers_clean = _remove_exact_nix_containers(label)
        except BaseException as cleanup_exc:
            container_cleanup_error = cleanup_exc
        observer_cleanup_error: BaseException | None = None
        observer_clean = False
        try:
            observer_clean = _cleanup_live_store_scan_container(observer_label)
        except BaseException as cleanup_exc:
            observer_cleanup_error = cleanup_exc
        if (
            process_cleanup_error is not None or container_cleanup_error is not None
            or observer_cleanup_error is not None or not containers_clean or not observer_clean
        ):
            if isinstance(exc, LiveStoreScanFailure):
                raise LiveStoreScanFailure(
                    exc.diagnostic,
                    observer_cleanup_verified=(
                        bool(exc.observer_cleanup_verified)
                        and observer_cleanup_error is None
                        and observer_clean
                    ),
                    exceptional_cleanup_verified=False,
                ) from exc
            raise ManagedBuildError(
                "managed Nix exceptional-path cleanup could not be verified; lifecycle fence retained"
            ) from exc
        if not isinstance(exc, LiveStoreScanFailure):
            raise
        # A classified live-scan failure is terminal only after the exceptional
        # path independently proves that the worker and observer are gone.  From
        # here it must rejoin the ordinary returncode=77 path so execute_plan can
        # remove rejected volumes, persist an incarnation-bound failure receipt,
        # and retain the ACTIVE fence for explicit evidence-bound reconciliation.
        removed = _removed
        worker_cleanup_verified = containers_clean
        observer_cleanup_verified = observer_clean
        cleanup_verified = worker_cleanup_verified and observer_cleanup_verified
        orphan_detected = not worker_cleanup_verified
        store_scan_error_detected = True
        trigger = "store-scan-error"
        live_store_scan_failure_diagnostic = exc.diagnostic
        try:
            final_scan = _bounded_store_scan(
                store_root,
                timeout_seconds=NIX_STORE_FINAL_SCAN_TIMEOUT_SECONDS,
                tolerate_vanished_entries=False,
            )
        except StoreScanTimeout:
            store_scan_timeout_detected = True
            final_bytes = max_observed
        else:
            final_store_scan = final_scan
            final_bytes = final_scan["allocated_bytes"]
            max_observed = max(max_observed, final_bytes)
    if trigger == "runtime-timeout":
        effective = 124
    elif store_scan_error_detected:
        effective = 77
    elif trigger == "store-budget" or final_bytes >= stop_threshold:
        effective = 75
    else:
        effective = int(process.returncode or 0)
    return subprocess.CompletedProcess(list(command), effective), {
        "container_label_sha256": hashlib.sha256(label.encode("ascii")).hexdigest(),
        "container_orphan_detected": orphan_detected,
        "container_count_force_removed": removed,
        "container_cleanup_verified": cleanup_verified,
        "observer_cleanup_verified": observer_cleanup_verified,
        "store_stop_threshold_bytes": stop_threshold,
        "store_hard_limit_bytes": hard_limit,
        "store_max_observed_bytes": max_observed,
        "store_scan_max_stderr_bytes": max_scan_stderr_bytes,
        "store_budget_stop_triggered": trigger == "store-budget" or final_bytes >= stop_threshold,
        "store_scan_error_detected": store_scan_error_detected,
        "store_scan_timeout_detected": store_scan_timeout_detected,
        "store_final_scan": final_store_scan,
        "runtime_timeout_triggered": trigger == "runtime-timeout",
        "live_store_scan_failure_diagnostic": live_store_scan_failure_diagnostic,
    }


def _remove_failed_nix_outputs(command: Sequence[str], guard: dict[str, Any]) -> None:
    output = Path(_command_option_value(command, "--output"))
    receipt = _managed_nix_success_receipt_path(command)
    for path in (receipt, output):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ManagedBuildError("refusing unsafe managed Nix failure-output cleanup")
        path.unlink()
        _fsync_directory(path.parent)
    for volume in (str(guard["source_volume"]), str(guard["docker_volume"])):
        if _nix_volume_exists(volume):
            try:
                removed = subprocess.run(
                    [_docker_executable(), "volume", "rm", "--force", volume],
                    env=_docker_client_environment(),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                    timeout=NIX_VOLUME_REMOVE_TIMEOUT_SECONDS,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ManagedBuildError("failed to remove rejected managed Nix volume") from exc
            if removed.returncode != 0:
                raise ManagedBuildError("failed to remove rejected managed Nix volume")
        if _nix_volume_exists(volume):
            raise ManagedBuildError("rejected managed Nix volume still exists")


def execute_plan(
    policy: dict[str, Any],
    plan: dict[str, Any],
    command: Sequence[str],
    *,
    home: Path,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    if plan["guard"]["blocked"]:
        raise ManagedBuildError("managed build blocked: a managed payload is at or above a hard budget")
    root = Path(plan["repository_root"])
    cache_path = Path(plan["cache_path"])
    state_root = Path(plan["state_root"])
    _ensure_secure_directory(cache_path, home)
    _ensure_secure_directory(state_root / "receipts", home)
    for value in plan["environment"].values():
        _ensure_secure_directory(Path(value), home)

    environment = os.environ.copy()
    environment.update(plan["environment"])
    if plan["tool"] == "nix" and plan.get("profile") == "nixos-production-prepare":
        # Establish the worker marker inside the managed executor, after the
        # path-only managed environment has been validated.
        environment["HEIM_PC_NIXOS_PRODUCTION_PREPARE_MANAGED"] = "1"
    nix_guard = plan.get("nix_guard")
    lock_fd: int | None = None
    fence_path: Path | None = None
    recovery_fence_path: Path | None = None
    pending_completion_path: Path | None = None
    nix_incarnation_id: str | None = None
    fence_created = False
    cleanup_verified = plan["tool"] != "nix"
    before_store = {"allocated_bytes": 0}
    telemetry: dict[str, Any] | None = None
    final_store_scan: dict[str, Any] | None = None
    if plan["tool"] == "nix":
        if not isinstance(nix_guard, dict):
            raise ManagedBuildError("managed Nix plan lacks its Nix guard")
        _docker_executable()
        observed_head = _git(root, "rev-parse", "HEAD")
        if observed_head != nix_guard.get("source_revision") or _git(root, "status", "--porcelain"):
            raise ManagedBuildError("managed Nix source changed after planning")
        store_root = Path(str(nix_guard["store_root"]))
        _ensure_secure_directory(store_root, home)
        before_store = scan_worktree_payloads(store_root, ["."])
        pre_run_store_scan_error = before_store["error_count"] != 0
        stop_store = int(nix_guard["store_stop_threshold_bytes"])
        hard_store = int(nix_guard["store_budget_bytes"]["hard"])
        if not pre_run_store_scan_error and before_store["allocated_bytes"] >= stop_store:
            raise ManagedBuildError("managed Nix store is at or above its active stop threshold")
        if not 0 < stop_store < hard_store:
            raise ManagedBuildError("managed Nix store budget has no fail-closed headroom")
        output = Path(_command_option_value(command, "--output"))
        success_receipt = _managed_nix_success_receipt_path(command)
        if output.exists() or output.is_symlink() or success_receipt.exists() or success_receipt.is_symlink():
            raise ManagedBuildError("managed Nix output or success receipt already exists")
        for volume in (str(nix_guard["source_volume"]), str(nix_guard["docker_volume"])):
            if _nix_volume_exists(volume):
                raise ManagedBuildError("managed Nix volume already exists before execution")
        lock_path = Path(str(nix_guard["lifecycle_lock_path"]))
        fence_path = Path(str(nix_guard["lifecycle_fence_path"]))
        recovery_fence_path = _nix_recovery_fence_path(fence_path)
        pending_completion_path = _nix_pending_completion_path(fence_path)
        _ensure_secure_directory(lock_path.parent, home)
        if any(path.exists() or path.is_symlink() for path in (fence_path, recovery_fence_path, pending_completion_path)):
            raise ManagedBuildError("managed Nix lifecycle fence requires reconciliation")
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(lock_fd)
            raise ManagedBuildError("managed Nix identity already has an active build lease") from exc
        # A predecessor can leave a recovery/journal entry and release its flock
        # between our first observation and lock acquisition.
        if any(path.exists() or path.is_symlink() for path in (fence_path, recovery_fence_path, pending_completion_path)):
            os.close(lock_fd)
            lock_fd = None
            raise ManagedBuildError("managed Nix lifecycle fence requires reconciliation")
        try:
            # Cache/source identities repeat; only this execution may retire its fence.
            nix_incarnation_id = secrets.token_hex(32)
            fence_payload = {
                "schema_version": 1, "kind": "heim_pc.managed_nix_active_fence",
                "incarnation_id": nix_incarnation_id,
                "source_revision": nix_guard["source_revision"],
                "docker_volume": nix_guard["docker_volume"],
            }
            _atomic_create_json(fence_path, fence_payload)
            _fsync_directory_ancestors(fence_path.parent)
        except BaseException:
            os.close(lock_fd)
            lock_fd = None
            raise
        fence_created = True
        if pre_run_store_scan_error:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
                lock_fd = None
            raise ManagedBuildError(
                "managed Nix pre-run store scan is incomplete; lifecycle fence retained"
            )

    started_at = _utc_now()
    effective_returncode = 1
    receipt_path: Path | None = None
    try:
        if plan["tool"] == "nix":
            if runner is subprocess.run:
                result, telemetry = _run_nix_worker_guarded(
                    command, root=root, environment=environment, guard=nix_guard
                )
                observed_final_store_scan = telemetry.get("store_final_scan")
                if observed_final_store_scan is not None:
                    final_store_scan = _validate_store_scan_observation(
                        observed_final_store_scan
                    )
                elif not telemetry.get("store_scan_timeout_detected"):
                    raise ManagedBuildError(
                        "managed Nix final store scan evidence is missing"
                    )
            else:
                # Unit-test injection stays explicit; production always uses the guarded Popen path.
                result = runner(list(command), cwd=root, env=environment, check=False)
                after_injected_scan = scan_worktree_payloads(
                    Path(str(nix_guard["store_root"])), ["."]
                )
                final_store_scan = after_injected_scan
                after_injected = after_injected_scan["allocated_bytes"]
                telemetry = {
                    "container_label_sha256": "0" * 64,
                    "container_orphan_detected": False,
                    "container_count_force_removed": 0,
                    "container_cleanup_verified": True,
                    "store_stop_threshold_bytes": int(nix_guard["store_stop_threshold_bytes"]),
                    "store_hard_limit_bytes": int(nix_guard["store_budget_bytes"]["hard"]),
                    "store_max_observed_bytes": after_injected,
                    "store_budget_stop_triggered": after_injected >= int(nix_guard["store_stop_threshold_bytes"]),
                    "store_scan_error_detected": after_injected_scan["error_count"] != 0,
                    "store_scan_timeout_detected": False,
                    "store_final_scan": after_injected_scan,
                    "runtime_timeout_triggered": False,
                }
                if telemetry["store_scan_error_detected"]:
                    result = subprocess.CompletedProcess(list(command), 77)
                elif telemetry["store_budget_stop_triggered"] and result.returncode == 0:
                    result = subprocess.CompletedProcess(list(command), 75)
            cleanup_verified = bool(telemetry["container_cleanup_verified"])
        else:
            result = runner(list(command), cwd=root, env=environment, check=False)
        finished_at = _utc_now()
        after = scan_worktree_payloads(root, policy["tools"][plan["tool"]]["worktree_payloads"])
        effective_returncode = int(result.returncode)
        nix_receipt: dict[str, Any] | None = None
        if plan["tool"] == "nix":
            store_scan_error_detected = bool(
                (telemetry or {}).get("store_scan_error_detected")
            ) or (
                final_store_scan is not None
                and final_store_scan["error_count"] != 0
            )
            if bool((telemetry or {}).get("runtime_timeout_triggered")):
                effective_returncode = 124
            elif store_scan_error_detected:
                effective_returncode = 77
            elif (
                final_store_scan is not None
                and final_store_scan["allocated_bytes"]
                >= int(nix_guard["store_stop_threshold_bytes"])
                and effective_returncode == 0
            ):
                effective_returncode = 75
            nix_receipt = {
                "source_revision": nix_guard["source_revision"],
                "docker_volume": nix_guard["docker_volume"],
                "source_volume": nix_guard["source_volume"],
                "store_root": nix_guard["store_root"],
                "store_allocated_bytes_before": before_store["allocated_bytes"],
                "store_allocated_bytes_after": (
                    final_store_scan["allocated_bytes"]
                    if final_store_scan is not None
                    else None
                ),
                "store_scan_error_count_after": (
                    final_store_scan["error_count"]
                    if final_store_scan is not None
                    else None
                ),
                "store_scan_error_detected": store_scan_error_detected,
                "store_budget_bytes": nix_guard["store_budget_bytes"],
                "runtime_budget_seconds": nix_guard["runtime_budget_seconds"],
                "lifecycle_lock_path": nix_guard["lifecycle_lock_path"],
                "lock_mode": nix_guard["lock_mode"],
                **(telemetry or {}),
                "incarnation_id": nix_incarnation_id,
            }
            if effective_returncode == 0:
                nix_receipt.update(_nix_artifact_receipt(command, nix_guard))
            else:
                cleanup_verified = False
                _remove_failed_nix_outputs(command, nix_guard)
                cleanup_verified = True
        receipt = {
            "schema_version": 1, "kind": "heim_pc.managed_build_receipt",
            "started_at": started_at, "finished_at": finished_at,
            "plan_sha256": _sha256_json(plan), "policy_sha256": plan["policy_sha256"],
            "repository_identity_sha256": plan["repository_identity_sha256"],
            "tool": plan["tool"], "profile": plan["profile"], "cache_key": plan["cache_key"],
            "cache_path": plan["cache_path"], "environment": plan["environment"],
            "command": plan["command"], "returncode": effective_returncode,
            "worktree_allocated_bytes_before": plan["guard"]["worktree"]["allocated_bytes"],
            "worktree_allocated_bytes_after": after["allocated_bytes"],
            "nix_build": nix_receipt, "automatic_cleanup_authorized": False,
        }
        receipt_name = f"{int(time.time() * 1_000_000)}-{plan['repository_identity_sha256'][:12]}-{plan['tool']}.json"
        receipt_path = state_root / "receipts" / receipt_name
        _atomic_write_json(receipt_path, receipt)
        _trim_receipts(state_root / "receipts", int(policy["max_receipts"]))
        if plan["tool"] == "nix" and effective_returncode == 0:
            if not cleanup_verified:
                raise ManagedBuildError("managed Nix success requires verified container cleanup")
            artifact_path = Path(_command_option_value(command, "--output"))
            artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
            success = {
                "schema_version": 1,
                "kind": "heim_pc.nixos_managed_build_success_receipt",
                "status": "success",
                "returncode": 0,
                "tool": "nix",
                "profile": plan["profile"],
                "managed_plan_sha256": _sha256_json(plan),
                "managed_policy_sha256": plan["policy_sha256"],
                "managed_receipt_sha256": _sha256_file(receipt_path),
                "artifact_file_sha256": _sha256_file(artifact_path),
                "artifact_json_sha256": _sha256_json(artifact),
                "source_revision": nix_guard["source_revision"],
                "docker_volume": nix_guard["docker_volume"],
                "store_root": nix_guard["store_root"],
                "system_closure": nix_receipt["system_closure"],
                "closure_manifest_sha256": nix_receipt["closure_manifest_sha256"],
                "closure_path_count": nix_receipt["closure_path_count"],
                "store_stop_threshold_bytes": telemetry["store_stop_threshold_bytes"],
                "store_hard_limit_bytes": telemetry["store_hard_limit_bytes"],
                "store_max_observed_bytes": telemetry["store_max_observed_bytes"],
                "store_budget_stop_triggered": False,
                "store_scan_error_detected": False,
                "runtime_timeout_triggered": False,
                "container_cleanup_verified": cleanup_verified,
                "lifecycle_fence_cleared": True,
            }
            _publish_nix_success(_managed_nix_success_receipt_path(command), fence_path, success)
            fence_created = False
        elif plan["tool"] == "nix":
            if not cleanup_verified:
                raise ManagedBuildError("managed Nix failure cleanup was not verified")
            if not bool((telemetry or {}).get("store_scan_error_detected")) and not (
                isinstance(nix_receipt, dict) and nix_receipt.get("store_scan_error_detected") is True
            ):
                if fence_created and fence_path is not None:
                    _clear_nix_lifecycle_fence(fence_path)
                    fence_created = False
        return effective_returncode
    except BaseException:
        if plan["tool"] == "nix":
            # Completion ordering is crash-safe without this handler. On a
            # caught failure, invalidate incomplete receipts while retaining P,
            # R or J. In particular, never restore a fence alongside success:
            # R is already durably absent before success publication can start.
            incomplete_receipts = [_managed_nix_success_receipt_path(command)]
            if receipt_path is not None and effective_returncode == 0:
                incomplete_receipts.append(receipt_path)
            try:
                if (
                    fence_path is not None and not fence_path.exists() and not fence_path.is_symlink()
                    and recovery_fence_path is not None and recovery_fence_path.exists()
                ):
                    # If this restoration fails, the durable recovery name still
                    # fences reuse. Receipt invalidation must run independently.
                    os.link(recovery_fence_path, fence_path, follow_symlinks=False)
                    _fsync_directory(fence_path.parent)
            finally:
                fence_created = True
                _invalidate_nix_success_receipts(incomplete_receipts)
        raise
    finally:
        # Exceptions retain a durable primary/recovery fence or completion journal.
        if lock_fd is not None:
            try:
                if not fence_created and recovery_fence_path is not None:
                    # Success already retired BOTH fences before publication;
                    # only its superseded journal remains. Failed builds have
                    # no success to authorize and can retire their recovery link.
                    retirement_path = pending_completion_path if effective_returncode == 0 else recovery_fence_path
                    try:
                        retirement_path.unlink()
                        _fsync_directory(retirement_path.parent)
                    except OSError:
                        pass
            finally:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)



# Native Day2 realization is deliberately distinct from Docker installation.
NATIVE_NIX_PROFILE = "nixos-day2-native"
NATIVE_NIX_REPOSITORY = "https://github.com/heimgewebe/heim-pc.git"
NATIVE_NIX_TARGET = "nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.config.system.build.toplevel"
NATIVE_OPERATOR_TARGET = "grabowski-operator-pinned"
NATIVE_BROWSER_TARGET = "google-chrome"
NATIVE_BROWSER_REPOSITORY = "https://github.com/NixOS/nixpkgs.git"
NATIVE_BROWSER_PACKAGE_RE = re.compile(r"/nix/store/[0-9a-z]{32}-google-chrome-([0-9]+(?:\.[0-9]+){3})\Z")
NATIVE_OPERATOR_REPOSITORY = "https://github.com/heimgewebe/grabowski.git"
NATIVE_NIX_REVISION_RE = re.compile(r"[0-9a-f]{40}\Z")
NATIVE_NIX_REF_RE = re.compile(r"refs/heads/(?:main|bureau/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+)\Z")
NATIVE_NIX_CLOSURE_RE = re.compile(r"/nix/store/[0-9a-z]{32}-nixos-system-heim-pc-[A-Za-z0-9._+-]+\Z")


def _native_system_executable(name: str) -> str:
    """Resolve only a root-owned, non-writable executable from the active system."""
    if name not in {"nix", "git"}:
        raise ManagedBuildError("unsupported native system executable")
    try:
        path = (Path("/run/current-system/sw/bin") / name).resolve(strict=True)
        info = path.stat()
    except OSError as exc:
        raise ManagedBuildError("native NixOS tool unavailable") from exc
    if (
        not re.fullmatch(r"/nix/store/[0-9a-z]{32}-[^/]+/bin/" + name, str(path))
        or info.st_uid != 0 or info.st_mode & 0o022
        or not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK)
    ):
        raise ManagedBuildError("native tool is not an immutable system executable")
    return str(path)


def _native_environment(home: Path) -> dict[str, str]:
    # The system daemon configuration remains authoritative. Never inherit
    # caller-selected Nix stores, substituters, builders or Git transport hooks.
    return {
        "HOME": str(home), "PATH": "/run/current-system/sw/bin",
        "LANG": "C", "LC_ALL": "C",
        "NIX_USER_CONF_FILES": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
    }


def _native_read(argv: Sequence[str], *, cwd: Path, env: dict[str, str]) -> bytes:
    try:
        result = subprocess.run(list(argv), cwd=cwd, env=env, check=False,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ManagedBuildError("native build observation failed") from exc
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise ManagedBuildError("native build observation failed or exceeded its output bound")
    return result.stdout


def _native_source(repo: Path, revision: str, ref: str, home: Path) -> dict[str, Any]:
    if not NATIVE_NIX_REVISION_RE.fullmatch(revision):
        raise ManagedBuildError("native Nix requires an exact 40-hex source revision")
    if not NATIVE_NIX_REF_RE.fullmatch(ref):
        raise ManagedBuildError("native Nix requires main or an exact published Bureau work branch")
    root = repo.resolve(strict=True)
    env = _native_environment(home)
    git = _native_system_executable("git")
    def read(*args: str) -> bytes:
        return _native_read([git, "-C", str(root), *args], cwd=root, env=env)
    if read("rev-parse", "--show-toplevel").decode().strip() != str(root):
        raise ManagedBuildError("native build repository must be the exact checkout root")
    if read("rev-parse", "HEAD").decode().strip() != revision or read("status", "--porcelain", "--untracked-files=all"):
        raise ManagedBuildError("native build requires the exact clean checkout")
    origin = read("config", "--local", "--get", "remote.origin.url").decode().strip()
    if origin not in {NATIVE_NIX_REPOSITORY, "git@github.com:heimgewebe/heim-pc.git",
                       "ssh://git@github.com/heimgewebe/heim-pc.git"}:
        raise ManagedBuildError("native build repository origin is not Heim-PC")
    # Use a fixed remote and a cwd outside the source checkout; do not let
    # repository-local url.insteadOf or caller-selected Git configuration route this probe.
    remote = _native_read([git, "ls-remote", "--exit-code", "--refs",
                           NATIVE_NIX_REPOSITORY, ref], cwd=Path("/"), env=env)
    if remote.decode().strip() != revision + "\t" + ref:
        raise ManagedBuildError("native build source ref is not the observed exact remote commit")
    root_lock = read("show", revision + ":flake.lock")
    system_lock = read("show", revision + ":nixos/system/flake.lock")
    if not root_lock or root_lock != system_lock:
        raise ManagedBuildError("native build lock projection differs from root lock")
    return {"repository_root": str(root), "source_revision": revision, "source_ref": ref,
            "source_authority": "observed-main" if ref == "refs/heads/main" else "proof-only",
            "lock_sha256": hashlib.sha256(root_lock).hexdigest(),
            "git_executable": git}


def _native_free_bytes() -> int:
    try:
        store = os.statvfs("/nix/store")
    except OSError as exc:
        raise ManagedBuildError("native Nix store space observation failed") from exc
    return store.f_bavail * store.f_frsize


def _native_operator_pin_module():
    # Keep the existing standalone Cargo maintenance projection independent.
    try:
        from scripts import grabowski_source_pin
    except ModuleNotFoundError:
        try:
            import grabowski_source_pin
        except ModuleNotFoundError as exc:
            raise ManagedBuildError(
                "operator package mode requires the canonical repository managed_build.py entry"
            ) from exc
    return grabowski_source_pin


def _native_operator_revision(source: dict[str, Any], home: Path) -> str:
    if source["source_ref"] != "refs/heads/main":
        raise ManagedBuildError("operator build requires observed Heim-PC main")
    git = source["git_executable"]
    env = _native_environment(home)
    raw = _native_read([git, "ls-remote", "--exit-code", "--refs",
                        NATIVE_OPERATOR_REPOSITORY, "refs/heads/main"], cwd=Path("/"), env=env)
    fields = raw.decode("ascii").strip().split("\t")
    if len(fields) != 2 or not NATIVE_NIX_REVISION_RE.fullmatch(fields[0]) or fields[1] != "refs/heads/main":
        raise ManagedBuildError("operator upstream main observation invalid")
    return fields[0]


def _native_operator_identity(source: dict[str, Any], home: Path) -> dict[str, str]:
    revision = _native_operator_revision(source, home)
    git = source["git_executable"]
    env = _native_environment(home)
    pin = _native_operator_pin_module()
    root = Path(source["repository_root"])
    raw = _native_read([git, "-C", str(root), "show",
                        source["source_revision"] + ":" + pin.OPERATOR], cwd=root, env=env)
    old = pin.read_pin({pin.OPERATOR: raw.decode("utf-8")})
    prefix = f"{old.revision[:8]}-nixos-lock{old.lock[:12]}-contract"
    if not old.release.startswith(prefix) or not re.fullmatch(r"[0-9a-f]{12}", old.release[len(prefix):]):
        raise ManagedBuildError("operator recipe release identity invalid")
    # Planning binds the actual full target contract, including an internal
    # module addition. The existing projection independently validates the
    # old archive, additive compatibility and the exact pin before build.
    target_release = old.release
    if revision != old.revision:
        lock, contract = pin.archive_identity(pin.download_archive(revision), revision)
        if lock != old.lock:
            raise ManagedBuildError("operator runtime lock changed; separate packaging required")
        target_release = pin.release_id(revision, lock, contract)
    return {"operator_revision": revision, "operator_release_id": target_release,
            "operator_lock_sha256": old.lock}


def _native_operator_projection(plan: dict[str, Any], home: Path, scratch: Path) -> None:
    """Prepare only the existing pinned package recipe; no Nix client runs here."""
    import tarfile
    pin = _native_operator_pin_module()
    root = Path(plan["repository_root"])
    with tempfile.TemporaryFile() as output:
        subprocess.run([plan["git_executable"], "-C", str(root), "archive",
                        plan["source_revision"]], cwd=root, env=_native_environment(home),
                       stdout=output, check=True, timeout=60)
        if output.tell() > pin.MAX_ARCHIVE_BYTES:
            raise ManagedBuildError("operator recipe archive exceeds bound")
        output.seek(0)
        with tarfile.open(fileobj=output) as archive:
            archive.extractall(scratch, filter="data")
    files = {}
    for path in pin.OPERATOR_SITES:
        target = scratch / path
        if target.resolve(strict=True) != target or not target.is_file():
            raise ManagedBuildError("operator recipe projection contains non-regular pin")
        files[path] = target.read_text(encoding="utf-8")
    old = pin.read_pin(files)
    old_archive = pin.download_archive(old.revision)
    revision = plan["operator_revision"]
    new_archive = old_archive if revision == old.revision else pin.download_archive(revision)
    projected = pin.prepare_operator(files, old_archive, revision, new_archive)
    expected = pin.read_pin(projected)
    if (expected.revision, expected.release, expected.lock) != (
            revision, plan["operator_release_id"], plan["operator_lock_sha256"]):
        raise ManagedBuildError("operator projection identity changed")
    for path, content in projected.items():
        (scratch / path).write_text(content, encoding="utf-8")
    # The source recipe was exported by exact commit, not local mutable files.
    # Do not silently build a now-superseded upstream main.
    if _native_operator_revision(plan, home) != revision:
        raise ManagedBuildError("operator upstream main changed during projection")


def _native_plan_limits(policy: dict[str, Any]) -> tuple[int, dict[str, int], dict[str, int]]:
    reserve = policy.get("native_nix_minimum_free_bytes")
    if type(reserve) is not int or reserve < 1024**3:
        raise ManagedBuildError("native Nix minimum free-space policy is missing or invalid")
    budget = _require_nonnegative_budget(policy["nix_store_budget_bytes"], "nix_store_budget_bytes")
    runtime = _require_nonnegative_budget(policy["nix_runtime_budget_seconds"], "nix_runtime_budget_seconds")
    if not 0 < budget["warning"] < budget["hard"] or runtime["hard"] <= 0:
        raise ManagedBuildError("native Nix budget is invalid")
    return reserve, budget, runtime


def _native_plan_common(policy: dict[str, Any], identity: dict[str, Any], home: Path,
                        reserve: int, budget: dict[str, int], runtime: dict[str, int],
                        **constraints: Any) -> dict[str, Any]:
    key = _sha256_json(identity)
    state = _expand_home(policy["state_root"], home) / "native-nix"
    root = Path(identity["repository_root"]) if "repository_root" in identity else None
    if root is not None and (state == root or root in state.parents):
        raise ManagedBuildError("native Nix state must remain outside source repository")
    free = _native_free_bytes()
    # The daemon uses the shared system store. This is a conservative observed
    # filesystem growth/space guard, NOT a per-build allocation quota.
    return {"schema_version": 1, "kind": "heim_pc.native_nix_build_plan",
            **identity, "identity_sha256": key, "state_root": str(state),
            # The expected output is a constraint on the same realization,
            # not a new build identity. Existing valid receipts remain reusable.
            **constraints,
            "out_link": str(state / "roots" / key),
            "receipt": str(state / "receipts" / (key + ".json")),
            "active_fence": str(state / "active.json"),
            "minimum_free_bytes": reserve,
            "observed_growth_stop_bytes": budget["warning"],
            "observed_growth_headroom_ceiling_bytes": budget["hard"],
            "runtime_limit_seconds": runtime["hard"],
            "available_bytes": free, "blocked": free < reserve + budget["hard"],
            "does_not_establish": ["execution_authority", "activation_authority",
                                   "per_build_store_quota", "daemon_cancellation_quiescence"]}



def native_nix_plan(policy: dict[str, Any], *, repo: Path, revision: str,
                    ref: str, home: Path, operator: bool = False,
                    expected_operator_package: str | None = None) -> dict[str, Any]:
    reserve, budget, runtime = _native_plan_limits(policy)
    source = _native_source(repo, revision, ref, home)
    nix = _native_system_executable("nix")
    identity = {"profile": NATIVE_NIX_PROFILE, **source,
                "nix_executable": nix, "policy_sha256": _sha256_json(policy),
                "target": NATIVE_OPERATOR_TARGET if operator else NATIVE_NIX_TARGET}
    if operator:
        identity.update(_native_operator_identity(source, home))
    if expected_operator_package is not None:
        if (not operator or not re.fullmatch(
                r"/nix/store/[0-9a-z]{32}-grabowski-operator-"
                + identity["operator_revision"][:8], expected_operator_package)):
            raise ManagedBuildError("native desired operator package identity invalid")
    return _native_plan_common(policy, identity, home, reserve, budget, runtime,
                               **({"expected_operator_package": expected_operator_package}
                                  if expected_operator_package is not None else {}))


def _native_browser_environment(home: Path) -> dict[str, str]:
    return {**_native_environment(home), "NIXPKGS_ALLOW_UNFREE": "1"}


def _native_browser_flake(revision: str) -> str:
    if not NATIVE_NIX_REVISION_RE.fullmatch(revision):
        raise ManagedBuildError("native browser revision invalid")
    return "github:NixOS/nixpkgs/" + revision + "#" + NATIVE_BROWSER_TARGET


def native_browser_plan(policy: dict[str, Any], *, release: str, home: Path) -> dict[str, Any]:
    """Resolve the fixed stable Chrome target without realizing it."""
    reserve, budget, runtime = _native_plan_limits(policy)
    if not re.fullmatch(r"[0-9]{2}\.(?:05|11)", release):
        raise ManagedBuildError("native browser requires a stable NixOS release")
    ref = "refs/heads/nixos-" + release
    git = _native_system_executable("git")
    nix = _native_system_executable("nix")
    env = _native_browser_environment(home)
    raw = _native_read([git, "ls-remote", "--exit-code", "--refs",
                        NATIVE_BROWSER_REPOSITORY, ref], cwd=Path("/"), env=env)
    fields = raw.decode("ascii").strip().split("\t")
    if len(fields) != 2 or fields[1] != ref or not NATIVE_NIX_REVISION_RE.fullmatch(fields[0]):
        raise ManagedBuildError("native browser upstream revision invalid")
    revision = fields[0]
    candidate = _native_read([nix, "--store", "daemon", "eval", "--impure", "--raw",
                              "--no-update-lock-file", "--no-write-lock-file",
                              "--option", "accept-flake-config", "false",
                              "--option", "allow-import-from-derivation", "false",
                              _native_browser_flake(revision) + ".outPath"],
                             cwd=Path("/"), env=env).decode("ascii").strip()
    if not NATIVE_BROWSER_PACKAGE_RE.fullmatch(candidate):
        raise ManagedBuildError("native desired browser package identity invalid")
    identity = {"profile": NATIVE_NIX_PROFILE, "target": NATIVE_BROWSER_TARGET,
                "source_revision": revision, "source_ref": ref,
                "source_authority": "observed-nixpkgs-stable",
                "git_executable": git, "nix_executable": nix,
                "policy_sha256": _sha256_json(policy),
                "browser_nixos_release": release, "expected_browser_package": candidate}
    return _native_plan_common(policy, identity, home, reserve, budget, runtime)


def native_browser_refresh(policy: dict[str, Any], plan: dict[str, Any], *, home: Path) -> dict[str, Any]:
    """Reuse a valid existing realization; allocate only through the shared native lifecycle."""
    candidate = plan["expected_browser_package"]
    if Path(candidate).exists():
        # A present path must be registered; do not treat an observation error as a build request.
        _native_read([plan["nix_executable"], "--store", "daemon", "path-info",
                      "--json", candidate], cwd=Path("/"), env=_native_browser_environment(home))
        return {"kind": "heim_pc.native_nix_browser_observation", "status": "already_realized",
                "package_path": candidate, "source_revision": plan["source_revision"],
                "activation_authorized": False}
    return execute_native_nix(policy, plan, home=home)


def _native_build_argv(plan: dict[str, Any]) -> list[str]:
    # Fetch the exact revision from the fixed public origin. Local worktree
    # config, mutable branch resolution and local file overrides are not inputs.
    from urllib.parse import quote
    source = ("git+" + NATIVE_NIX_REPOSITORY + "?ref=" +
              quote(plan["source_ref"], safe="") + "&rev=" + plan["source_revision"] +
              "&dir=nixos/system#" + NATIVE_NIX_TARGET)
    if plan.get("target", NATIVE_NIX_TARGET) == NATIVE_OPERATOR_TARGET:
        # Relative to the private Git-export projection; stable across readback.
        source = "path:.#" + NATIVE_OPERATOR_TARGET
    browser = plan.get("target") == NATIVE_BROWSER_TARGET
    if browser:
        source = _native_browser_flake(plan["source_revision"])
    return [plan["nix_executable"], "--store", "daemon", "build",
            *(["--impure"] if browser else []),
            "--no-update-lock-file", "--no-write-lock-file",
            "--option", "accept-flake-config", "false",
            "--option", "allow-import-from-derivation", "false",
            "--option", "builders", "", "--option", "max-jobs", "2",
            "--out-link", plan["out_link"], "--print-out-paths", source]


def _native_require_expected_operator_package(plan: dict[str, Any], home: Path,
                                              cwd: Path) -> None:
    argv = [plan["nix_executable"], "--store", "daemon", "eval", "--raw",
            "--no-update-lock-file", "--no-write-lock-file",
            "--option", "accept-flake-config", "false",
            "--option", "allow-import-from-derivation", "false",
            "path:.#" + NATIVE_OPERATOR_TARGET + ".outPath"]
    try:
        observed = _native_read(argv, cwd=cwd, env=_native_environment(home)).decode("ascii").strip()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ManagedBuildError("native operator package identity evaluation failed") from exc
    if observed != plan["expected_operator_package"]:
        raise ManagedBuildError("protected-main operator recipe differs from active native recipe; defer realization")


def _native_space_check(plan: dict[str, Any], initial: int) -> None:
    free = _native_free_bytes()
    if free < plan["minimum_free_bytes"] or initial - free >= plan["observed_growth_stop_bytes"]:
        raise ManagedBuildError("native Nix shared-store space guard stopped the client")


def _native_verify_closure(plan: dict[str, Any], home: Path) -> dict[str, Any]:
    link = Path(plan["out_link"])
    if not link.is_symlink():
        raise ManagedBuildError("native Nix result GC link missing")
    closure = str(link.resolve(strict=True))
    package = plan["target"] == NATIVE_OPERATOR_TARGET
    browser = plan["target"] == NATIVE_BROWSER_TARGET
    release = None
    if browser:
        match = NATIVE_BROWSER_PACKAGE_RE.fullmatch(closure)
        if (match is None or closure != plan["expected_browser_package"]
                or not os.access(Path(closure) / "bin/google-chrome-stable", os.X_OK)):
            raise ManagedBuildError("native realized browser package identity mismatch")
    elif package:
        if ("expected_operator_package" in plan
                and closure != plan["expected_operator_package"]):
            raise ManagedBuildError("native realized operator package differs from desired package")
        if not re.fullmatch(r"/nix/store/[0-9a-z]{32}-grabowski-operator-" + plan["operator_revision"][:8], closure):
            raise ManagedBuildError("native Nix returned a non-operator package")
        try:
            release = json.loads(_native_store_file(
                Path(closure) / "share/grabowski/nixos-release.json", Path("/nix/store")))
        except (ValueError, TypeError) as exc:
            raise ManagedBuildError("native operator release manifest invalid") from exc
        if (not isinstance(release, dict)
                or release.get("source_revision") != plan["operator_revision"]
                or release.get("release_id") != plan["operator_release_id"]
                or release.get("runtime_lock_sha256") != plan["operator_lock_sha256"]
                or not (Path(closure) / "bin/grabowski-operator").is_file()):
            raise ManagedBuildError("native operator package identity mismatch")
    else:
        if not NATIVE_NIX_CLOSURE_RE.fullmatch(closure):
            raise ManagedBuildError("native Nix returned a non-system closure")
        revision_file = Path(closure) / "etc/heim-pc/source-revision"
        if revision_file.read_text(encoding="utf-8").strip() != plan["source_revision"]:
            raise ManagedBuildError("native Nix closure embedded revision mismatch")
    raw = _native_read([plan["nix_executable"], "--store", "daemon", "path-info",
                        "--json", "--closure-size", closure],
                       cwd=Path("/"), env=_native_environment(home))
    try:
        obj = json.loads(raw)
        item = obj[closure]
        nar_hash = item["narHash"]
        closure_size = item["closureSize"]
        if not isinstance(nar_hash, str) or not re.fullmatch(r"sha256-[A-Za-z0-9+/]{43}=", nar_hash):
            raise ValueError("invalid NAR hash")
        if type(closure_size) is not int or closure_size <= 0:
            raise ValueError("invalid closure size")
    except (ValueError, KeyError, TypeError) as exc:
        raise ManagedBuildError("native Nix closure readback invalid") from exc
    result = {"nar_hash": nar_hash, "closure_size_bytes": closure_size,
              "gc_root": str(link), "path_info_sha256": _sha256_json({"closure": closure, "narHash": nar_hash, "closureSize": closure_size})}
    if package:
        return {**result, "package_path": closure, "release": release}
    if browser:
        return {**result, "package_path": closure, "browser_version": match.group(1)}
    return {**result, "system_closure": closure}


def _native_store_file(path: Path, store_root: Path) -> bytes:
    """Read bounded immutable store content, allowing the normal /etc links."""
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(store_root) or resolved == store_root:
            raise ManagedBuildError("native Nix metadata path escapes the store")
        fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 64 * 1024:
                raise ManagedBuildError("native Nix metadata file is not bounded regular content")
            with os.fdopen(os.dup(fd), "rb") as handle:
                raw = handle.read(64 * 1024 + 1)
            if len(raw) != info.st_size or _reconciliation_file_identity(os.fstat(fd)) != _reconciliation_file_identity(info):
                raise ManagedBuildError("native Nix metadata file changed during read")
            return raw
        finally:
            os.close(fd)
    except (OSError, RuntimeError) as exc:
        raise ManagedBuildError("native Nix metadata file cannot be read safely") from exc


def _native_closure_metadata(
    plan: dict[str, Any], closure: str, *, store_root: Path = Path("/nix/store"),
) -> dict[str, Any] | None:
    """Bind the actual closure projection; missing legacy metadata is not evidence."""
    etc = Path(closure) / "etc/heim-pc"
    path = etc / "nixos-day2-build-metadata.json"
    try:
        path.lstat()
    except FileNotFoundError:
        # Older published source revisions legitimately lack the export.
        return None
    except OSError as exc:
        raise ManagedBuildError("native Nix metadata presence cannot be established") from exc
    raw = _native_store_file(path, store_root)

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    try:
        metadata = json.loads(raw, object_pairs_hook=unique_object)
        # Reject non-finite numeric values anywhere, including capabilities.
        json.dumps(metadata, allow_nan=False)
        if (not isinstance(metadata, dict)
                or set(metadata) != {"schema_version", "kind", "source_revision", "lock_sha256",
                                     "control_release_inputs", "control_release_set",
                                     "declared_capabilities", "activation_authorized"}
                or type(metadata["schema_version"]) is not int or metadata["schema_version"] != 1
                or metadata["kind"] != "heim_pc.nixos_build_metadata"
                or metadata["source_revision"] != plan["source_revision"]
                or metadata["lock_sha256"] != plan["lock_sha256"]
                or metadata["activation_authorized"] is not False):
            raise ValueError("metadata identity mismatch")
        inputs = metadata["control_release_inputs"]
        release = metadata["control_release_set"]
        capabilities = metadata["declared_capabilities"]
        if (not isinstance(inputs, dict)
                or set(inputs) != {"source_revision", "lock_sha256", "trust_contract_sha256",
                                   "nix_package", "nix_version", "nixos_version", "system",
                                   "experimental_features"}
                or inputs["source_revision"] != plan["source_revision"]
                or inputs["lock_sha256"] != plan["lock_sha256"]
                or any(not isinstance(inputs[key], str) or not inputs[key].strip()
                       for key in ("nix_package", "nix_version", "nixos_version", "system"))
                or not isinstance(release, dict) or set(release) != {"id", "digest"}
                or not isinstance(release["id"], str) or not release["id"].strip()
                or release["digest"] != _sha256_json(inputs)
                or not isinstance(capabilities, dict) or not capabilities):
            raise ValueError("metadata release or capability binding mismatch")
        trust = _native_store_file(etc / "nix-trust-contract.json", store_root)
        if inputs["trust_contract_sha256"] != hashlib.sha256(trust).hexdigest():
            raise ValueError("embedded trust contract mismatch")
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
        raise ManagedBuildError("native Nix closure metadata binding invalid") from exc
    return {"sha256": hashlib.sha256(raw).hexdigest(), "value": metadata}


def _native_build_inputs(plan: dict[str, Any], closure: dict[str, Any]) -> dict[str, Any]:
    return {
        "argv": _native_build_argv(plan),
        "budgets": {
            "mode": "shared-store-observed-growth",
            **{key: plan[key] for key in (
                "minimum_free_bytes", "observed_growth_stop_bytes",
                "observed_growth_headroom_ceiling_bytes", "runtime_limit_seconds",
            )},
        },
        **({"operator_release": closure["release"]} if plan["target"] == NATIVE_OPERATOR_TARGET
           else {"browser_package": closure["package_path"], "browser_version": closure["browser_version"]}
           if plan["target"] == NATIVE_BROWSER_TARGET
           else {"day2_metadata": _native_closure_metadata(plan, closure["system_closure"])}),
    }


def _native_boot_id() -> str:
    value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value):
        raise ManagedBuildError("native Nix boot identity unavailable")
    return value


def _native_reconcile_prior_boot(fence: Path, boot_id: str) -> None:
    """Only retire an old host-boot fence; never claim same-boot daemon cancellation."""
    links = fence.lstat().st_nlink
    if links not in (1, 2):
        raise ManagedBuildError("native Nix fence link count is unsafe")
    evidence = _read_reconciliation_file(fence, links=links, fence=True, durable=True)
    prior = evidence["payload"]
    if (set(prior) != {"schema_version", "kind", "identity_sha256", "incarnation_id",
                       "source_revision", "created_at", "boot_id"}
            or prior["schema_version"] != 1
            or prior["kind"] != "heim_pc.native_nix_active_fence"
            or not isinstance(prior["incarnation_id"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", prior["incarnation_id"])
            or not isinstance(prior["identity_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", prior["identity_sha256"])
            or not isinstance(prior["source_revision"], str)
            or not NATIVE_NIX_REVISION_RE.fullmatch(prior["source_revision"])
            or not isinstance(prior["boot_id"], str)
            or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", prior["boot_id"])
            or prior["boot_id"] == boot_id):
        raise ManagedBuildError("native Nix active fence requires explicit reconciliation")
    # Local daemon workers from the prior kernel boot cannot still execute.
    # Preserve the exact old fence inode; no success or cleanup is inferred.
    archive = fence.with_name("retired-" + prior["incarnation_id"] + ".json")
    if links == 1:
        os.link(fence, archive, follow_symlinks=False)
    archived = _read_reconciliation_file(archive, links=2, fence=True, durable=True)
    active = _read_reconciliation_file(fence, links=2, fence=True, durable=True)
    if (archived != active or active["sha256"] != evidence["sha256"]):
        raise ManagedBuildError("native Nix prior-boot fence archive differs")
    _fsync_directory(fence.parent)
    fence.unlink()
    _fsync_directory(fence.parent)


def execute_native_nix(policy: dict[str, Any], plan: dict[str, Any], *, home: Path) -> dict[str, Any]:
    state = Path(plan["state_root"])
    for directory in (state, state / "roots", state / "receipts"):
        _ensure_secure_directory(directory, home)
        info = directory.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ManagedBuildError("native Nix state directory must be owner controlled")
    lock_path = state / "build.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    fence = Path(plan["active_fence"])
    receipt_path = Path(plan["receipt"])
    scratch = None
    package = plan["target"] == NATIVE_OPERATOR_TARGET
    browser = plan["target"] == NATIVE_BROWSER_TARGET
    receipt_kind = ("heim_pc.native_nix_operator_build_receipt" if package
                    else "heim_pc.native_nix_browser_build_receipt" if browser
                    else "heim_pc.native_nix_build_receipt")
    result_key = "package_path" if package or browser else "system_closure"
    try:
        lock_info = os.fstat(fd)
        if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.getuid() or lock_info.st_mode & 0o077:
            raise ManagedBuildError("native Nix lifecycle lock is unsafe")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ManagedBuildError("native Nix build lifecycle is busy") from exc
        fresh = (native_browser_plan(policy, release=plan["browser_nixos_release"], home=home)
                 if browser else native_nix_plan(
                     policy, repo=Path(plan["repository_root"]),
                     revision=plan["source_revision"], ref=plan["source_ref"], home=home,
                     **({"operator": True} if package else {}),
                     **({"expected_operator_package": plan["expected_operator_package"]}
                        if "expected_operator_package" in plan else {})))
        if any(fresh[k] != plan[k] for k in fresh if k not in {"available_bytes", "blocked"}):
            raise ManagedBuildError("native Nix build identity drifted after planning")
        boot_id = _native_boot_id()
        # A local client failure cannot prove same-boot daemon quiescence.
        # A different kernel boot is independent evidence of prior worker exit.
        if fence.exists() or fence.is_symlink():
            _native_reconcile_prior_boot(fence, boot_id)
        if receipt_path.exists() or receipt_path.is_symlink():
            info = receipt_path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 1024*1024:
                raise ManagedBuildError("native Nix prior receipt is unsafe")
            prior = _read_reconciliation_file(receipt_path)["payload"]
            bound_keys = ("identity_sha256", "source_revision", "source_ref", "source_authority",
                          "nix_executable", "policy_sha256", "target")
            if browser:
                bound_keys += ("browser_nixos_release", "expected_browser_package")
            else:
                bound_keys += ("lock_sha256",)
            if package:
                bound_keys += ("operator_revision", "operator_release_id", "operator_lock_sha256")
            version = prior.get("schema_version")
            if (any(prior.get(key) != plan[key] for key in bound_keys)
                    or type(version) is not int or version not in (1, 2)
                    or prior.get("kind") != receipt_kind
                    or ((package or browser) and version != 2)
                    or prior.get("status") != "success"
                    or prior.get("activation_authorized") is not False
                    or prior.get("argv_sha256") != _sha256_json(_native_build_argv(plan))
                    or prior.get("closure") != _native_verify_closure(plan, home)):
                raise ManagedBuildError("native Nix prior receipt or closure drifted")
            if ((version == 1 and "native_build_inputs" in prior)
                    or (version == 2 and prior.get("native_build_inputs") != _native_build_inputs(plan, prior["closure"]))):
                raise ManagedBuildError("native Nix prior build inputs drifted")
            return {**prior, "idempotent_readback": True}
        # Admission headroom applies only to actual new allocation.
        if fresh["blocked"]:
            raise ManagedBuildError("native Nix shared-store space preflight blocked")
        link = Path(plan["out_link"])
        if link.exists() or link.is_symlink():
            raise ManagedBuildError("native Nix unreceipted GC root requires reconciliation")
        cwd = Path("/")
        if package:
            # Use the same lock, admission, monitor and failure fence as system
            # builds. Projection errors occur before the daemon effect.
            scratch = tempfile.TemporaryDirectory(prefix="grabowski-operator-source-")
            cwd = Path(scratch.name)
            try:
                _native_operator_projection(plan, home, cwd)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                raise ManagedBuildError("native operator source projection failed") from exc
            # A changed Heim-PC recipe is not automatically admitted by
            # the running system's root executor. Compare before realization.
            if "expected_operator_package" in plan:
                _native_require_expected_operator_package(plan, home, cwd)
            _native_space_check(plan, fresh["available_bytes"])
        incarnation = secrets.token_hex(32)
        _atomic_create_json(fence, {"schema_version": 1, "kind": "heim_pc.native_nix_active_fence",
                                   "identity_sha256": plan["identity_sha256"], "incarnation_id": incarnation,
                                   "source_revision": plan["source_revision"], "created_at": _utc_now(),
                                   "boot_id": boot_id})
        _fsync_directory_ancestors(state)
        process = None
        started = _utc_now()
        initial = fresh["available_bytes"]
        argv = _native_build_argv(plan)
        try:
            with tempfile.TemporaryFile() as output:
                process = subprocess.Popen(argv, cwd=cwd,
                                           env=_native_browser_environment(home) if browser else _native_environment(home),
                                           stdout=output, start_new_session=True)
                deadline = time.monotonic() + plan["runtime_limit_seconds"]
                while process.poll() is None:
                    _native_space_check(plan, initial)
                    if time.monotonic() >= deadline:
                        raise ManagedBuildError("native Nix client runtime limit reached")
                    time.sleep(min(NIX_STORE_MONITOR_INTERVAL_SECONDS, max(0, deadline - time.monotonic())))
                if process.returncode:
                    raise ManagedBuildError("native Nix build client failed")
                _terminate_process_group(process)
                _native_space_check(plan, initial)
                output.seek(0)
                reported = output.read(4097).decode("utf-8").strip()
                closure = _native_verify_closure(plan, home)
                if reported != closure[result_key]:
                    raise ManagedBuildError("native Nix stdout and GC-root closure disagree")
            result = {"schema_version": 2, "kind": receipt_kind,
                      "status": "success", "identity_sha256": plan["identity_sha256"],
                      "source_revision": plan["source_revision"], "source_ref": plan["source_ref"],
                      "source_authority": plan["source_authority"],
                      **({"browser_nixos_release": plan["browser_nixos_release"],
                          "expected_browser_package": plan["expected_browser_package"]} if browser
                         else {"lock_sha256": plan["lock_sha256"]}),
                      "nix_executable": plan["nix_executable"], "policy_sha256": plan["policy_sha256"],
                      "target": plan["target"], "argv_sha256": _sha256_json(argv),
                      "incarnation_id": incarnation, "started_at": started, "finished_at": _utc_now(),
                      "closure": closure, "available_bytes_before": initial, "available_bytes_after": _native_free_bytes(),
                      "native_build_inputs": _native_build_inputs(plan, closure),
                      **({key: plan[key] for key in ("operator_revision", "operator_release_id", "operator_lock_sha256")}
                         if package else {}),
                      "activation_authorized": False,
                      "does_not_establish": [*plan["does_not_establish"], "server_task_lease_binding",
                                             "canonical_day2_build_receipt"]}
            _atomic_create_json(receipt_path, result)
            _fsync_directory_ancestors(receipt_path.parent)
            fence.unlink()
            _fsync_directory(state)
            return result
        except BaseException:
            if process is not None:
                _terminate_process_group(process)
            # Do NOT retire the fence: client quiescence is not daemon
            # quiescence. Never auto-delete store objects or result roots.
            raise
    finally:
        try:
            if scratch is not None:
                scratch.cleanup()
        finally:
            os.close(fd)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    subparsers = parser.add_subparsers(dest="operation", required=True)

    native = subparsers.add_parser("native-nix", help="plan or realize the fixed native Day2 system or operator package")
    native.add_argument("--repo", type=Path, required=True)
    native.add_argument("--revision", required=True)
    native.add_argument("--ref", required=True)
    native.add_argument("--dry-run", action="store_true")
    native.add_argument("--operator", action="store_true", help="build only the independent operator package (repository entrypoint)")
    native.add_argument("--expected-operator-package", help="require the exact native desired store output before realization")

    browser = subparsers.add_parser("native-nix-browser", help="realize the fixed stable Chrome target through the native lifecycle")
    browser.add_argument("--release", required=True)
    browser.add_argument("--dry-run", action="store_true")

    plan = subparsers.add_parser("plan", help="emit a read-only managed-build plan")
    plan.add_argument("--repo", type=Path, required=True)
    plan.add_argument("--tool", choices=["cargo", "node", "python", "nix", "playwright"])
    plan.add_argument("--profile")
    plan.add_argument("command", nargs=argparse.REMAINDER)

    resolve = subparsers.add_parser(
        "resolve-environment",
        help="resolve one identity-bound managed environment without executing or scanning payloads",
    )
    resolve.add_argument("--repo", type=Path, required=True)
    resolve.add_argument("--tool", choices=["cargo", "node", "python", "nix", "playwright"], required=True)
    resolve.add_argument("--profile", required=True)
    resolve.add_argument("--executable", required=True)

    prepare = subparsers.add_parser(
        "prepare-environment",
        help="prepare one identity-bound managed environment without executing a build",
    )
    prepare.add_argument("--repo", type=Path, required=True)
    prepare.add_argument("--tool", choices=["cargo", "node", "python", "nix", "playwright"], required=True)
    prepare.add_argument("--profile", required=True)
    prepare.add_argument("--executable", required=True)

    guard = subparsers.add_parser("guard", help="inspect worktree build payloads")
    guard.add_argument("--repo", type=Path, required=True)
    guard.add_argument("--tool", choices=["cargo", "node", "python", "nix", "playwright"])

    run = subparsers.add_parser("run", help="execute through the managed environment")
    run.add_argument("--repo", type=Path, required=True)
    run.add_argument("--tool", choices=["cargo", "node", "python", "nix", "playwright"])
    run.add_argument("--profile")
    run.add_argument("--dry-run", action="store_true")
    run.add_argument("command", nargs=argparse.REMAINDER)

    reconcile = subparsers.add_parser(
        "reconcile-nix", help="explicitly retire one evidence-bound terminal scan-error ACTIVE fence",
    )
    reconcile.add_argument("--repo", type=Path, required=True)
    reconcile.add_argument("--expected-cache-key", required=True)
    reconcile.add_argument("--expected-source-revision", required=True)
    reconcile.add_argument("--expected-docker-volume", required=True)
    reconcile.add_argument("--prior-receipt", type=Path, required=True)
    reconcile.add_argument("--expected-receipt-sha256", required=True)
    reconcile.add_argument("command", nargs=argparse.REMAINDER, help="exact prior worker argv after --; verified against receipt hash")

    pin = subparsers.add_parser("pin", help="create one explicit expiring hard-budget pin")
    pin.add_argument("--repo", type=Path, required=True)
    pin.add_argument("--tool", choices=["cargo", "node", "python", "nix", "playwright"], required=True)
    pin.add_argument("--reason", required=True)
    pin.add_argument("--ttl-hours", type=int, default=24)
    return parser


def _normalized_command(
    command: Sequence[str],
    *,
    policy: dict[str, Any],
    home: Path,
    explicit_tool: str | None = None,
) -> list[str]:
    result = list(command)
    if result and result[0] == "--":
        result = result[1:]
    if not result:
        raise ManagedBuildError("command is required after '--'")
    if any(not isinstance(item, str) or "\x00" in item for item in result):
        raise ManagedBuildError("command contains an invalid argument")
    if explicit_tool == "nix":
        if result[0] != _trusted_nix_worker_python():
            raise ManagedBuildError("managed Nix worker must request the exact current Python interpreter")
        return result
    if "/" in result[0]:
        raise ManagedBuildError("managed executable must be named without a path")
    search_paths = [
        _expand_home(template, home) if template.startswith("${HOME}/") else Path(template)
        for template in policy["executable_search_paths"]
    ]
    search_path = os.pathsep.join(str(path) for path in search_paths)
    executable = shutil.which(result[0], path=search_path)
    if executable is None:
        raise ManagedBuildError(
            f"managed executable not found in policy search paths: {result[0]}"
        )
    result[0] = str(Path(executable).absolute())
    return result


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == INTERNAL_NIX_STORE_SCAN_OPERATION:
        return _internal_nix_store_scan_main(raw_argv)
    args = _parser().parse_args(raw_argv)
    try:
        policy = load_policy(args.policy)
        home = Path(os.environ.get("HOME", "~")).expanduser().resolve()
        if args.operation == "native-nix":
            plan = native_nix_plan(policy, repo=args.repo, revision=args.revision, ref=args.ref, home=home,
                                   **({"operator": True} if args.operator else {}),
                                   **({"expected_operator_package": args.expected_operator_package}
                                      if args.expected_operator_package is not None else {}))
            if args.dry_run:
                print(json.dumps(plan, indent=2, sort_keys=True))
                return 3 if plan["blocked"] else 0
            try:
                result = execute_native_nix(policy, plan, home=home)
            except (OSError, ValueError) as exc:
                raise ManagedBuildError("native Nix lifecycle or readback failed") from exc
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.operation == "native-nix-browser":
            plan = native_browser_plan(policy, release=args.release, home=home)
            if args.dry_run:
                print(json.dumps(plan, indent=2, sort_keys=True))
                return 3 if plan["blocked"] else 0
            try:
                result = native_browser_refresh(policy, plan, home=home)
            except (OSError, ValueError) as exc:
                raise ManagedBuildError("native browser lifecycle or readback failed") from exc
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.operation == "reconcile-nix":
            command = list(args.command)
            if command and command[0] == "--":
                command = command[1:]
            result = reconcile_nix_fence(
                policy, repo=args.repo, home=home, expected_cache_key=args.expected_cache_key,
                expected_source_revision=args.expected_source_revision,
                expected_docker_volume=args.expected_docker_volume, prior_receipt=args.prior_receipt,
                expected_receipt_sha256=args.expected_receipt_sha256, command=command,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.operation == "pin":
            result = create_pin(
                policy,
                repo=args.repo,
                tool=args.tool,
                reason=args.reason,
                ttl_hours=args.ttl_hours,
                home=home,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.operation in {"resolve-environment", "prepare-environment"}:
            command = _normalized_command([args.executable], policy=policy, home=home)
            operation = (
                resolve_environment
                if args.operation == "resolve-environment"
                else prepare_environment
            )
            result = operation(
                policy,
                repo=args.repo,
                command=command,
                home=home,
                explicit_tool=args.tool,
                explicit_profile=args.profile,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.operation == "guard":
            tools = [args.tool] if args.tool else sorted(policy["tools"])
            payloads = sorted(
                {
                    payload
                    for tool in tools
                    for payload in policy["tools"][tool]["worktree_payloads"]
                }
            )
            root = Path(repository_facts(args.repo)["root"])
            observation = scan_worktree_payloads(root, payloads)
            budget = _require_nonnegative_budget(
                policy["managed_worktree_budget_bytes"],
                "managed_worktree_budget_bytes",
            )
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "kind": "heim_pc.managed_build_guard",
                        "repository_root": str(root),
                        "tools": tools,
                        "observation": observation,
                        "budget_bytes": budget,
                        "status": _status(observation["allocated_bytes"], budget),
                        "automatic_cleanup_authorized": False,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0

        command = _normalized_command(
            args.command, policy=policy, home=home, explicit_tool=args.tool
        )
        plan = build_plan(
            policy,
            repo=args.repo,
            command=command,
            home=home,
            explicit_tool=args.tool,
            explicit_profile=args.profile,
        )
        if args.operation == "plan" or args.dry_run:
            print(json.dumps(plan, indent=2, sort_keys=True))
            return 3 if plan["guard"]["blocked"] else 0
        return execute_plan(policy, plan, command, home=home)
    except (PolicyError, ManagedBuildError) as exc:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "kind": "heim_pc.managed_build_error",
                    "error": str(exc),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
