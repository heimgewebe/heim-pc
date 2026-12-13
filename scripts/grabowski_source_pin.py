#!/usr/bin/env python3
"""Prepare a source-only Grabowski pin update from protected upstream main.

Default: print a Git patch. --apply: apply that patch to clean pin files in
the current checkout. No commit, push, build, deployment or activation.
Dependency-lock or system-facing entrypoint changes require a separate
packaging update. Pure additive internal module inventory changes do not.
"""
from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REPOSITORY = "heimgewebe/grabowski"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_IDENTITY_BYTES = 8 * 1024 * 1024
LOCK_PATH = "requirements/runtime.lock.txt"
CONTRACT_PATH = "config/runtime-entrypoint.json"
OPERATOR = "nixos/system/modules/grabowski-operator-package.nix"
# Counts of release ID, full revision, short revision, source hash, lock hash.
# These describe the existing independent consumers, not a new pin authority.
SITES = {
    "nixos/system/flake.nix": (4, 2, 0, 0, 1),
    "nixos/system/modules/grabowski-broker-package.nix": (1, 1, 1, 1, 1),
    "nixos/system/modules/grabowski-nixos-integrity.py": (1, 1, 1, 0, 1),
    "nixos/system/modules/grabowski-nixos-unit-authority.py": (0, 0, 1, 0, 0),
    OPERATOR: (1, 1, 1, 1, 1),
    "nixos/system/modules/grabowski-production.nix": (1, 1, 0, 0, 1),
    "nixos/system/tests/grabowski-headless-systemd.nix": (1, 0, 0, 0, 0),
}
OPERATOR_SITES = {path: SITES[path] for path in (
    OPERATOR, "nixos/system/modules/grabowski-nixos-integrity.py",
)}
SHA = re.compile(r"[0-9a-f]{40}\Z")
HEX256 = re.compile(r"[0-9a-f]{64}\Z")
SRI = re.compile(r"sha256-[A-Za-z0-9+/]{43}=\Z")
INTERNAL_MODULE = re.compile(r"grabowski_[a-z][a-z0-9_]*\Z")
SYSTEM_OWNED_MODULES = frozenset({"grabowski_operator", "grabowski_nixos_integrity",
    "grabowski_transport_ingress", "grabowski_external_connector_gateway"})


@dataclass(frozen=True)
class Pin:
    revision: str
    release: str
    source_hash: str
    lock: str

    @property
    def tokens(self) -> tuple[str, ...]:
        return self.release, self.revision, self.revision[:8], self.source_hash, self.lock


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sri(data: bytes) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def release_id(revision: str, lock: str, contract: str) -> str:
    return f"{revision[:8]}-nixos-lock{lock[:12]}-contract{contract[:12]}"


def read_pin(files: dict[str, str]) -> Pin:
    def field(name: str) -> str:
        matches = re.findall(r'^\s*' + name + r' = "([^"\n]+)";$', files[OPERATOR], re.M)
        if len(matches) != 1:
            raise ValueError(f"expected exactly one operator field: {name}")
        return matches[0]

    pin = Pin(field("sourceRevision"), field("releaseId"), field("hash"), field("lockSha256"))
    if not (SHA.fullmatch(pin.revision) and HEX256.fullmatch(pin.lock) and SRI.fullmatch(pin.source_hash)):
        raise ValueError("invalid existing source pin")
    return pin


def archive_identity_bytes(data: bytes, revision: str) -> tuple[bytes, bytes]:
    if not SHA.fullmatch(revision) or len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("invalid archive identity or size")
    expected = {f"grabowski-{revision}/{path}": path for path in (LOCK_PATH, CONTRACT_PATH)}
    seen = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            if member.name not in expected:
                continue
            path = expected[member.name]
            if path in seen or not member.isfile() or not 0 < member.size <= MAX_IDENTITY_BYTES:
                raise ValueError(f"invalid or duplicate archive identity member: {path}")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError(f"unreadable archive identity member: {path}")
            raw = stream.read(MAX_IDENTITY_BYTES + 1)
            if len(raw) != member.size:
                raise ValueError(f"invalid archive identity member size: {path}")
            seen[path] = raw
    if set(seen) != {LOCK_PATH, CONTRACT_PATH}:
        raise ValueError("archive does not contain the exact revision-bound identity files")
    return seen[LOCK_PATH], seen[CONTRACT_PATH]


def archive_identity(data: bytes, revision: str) -> tuple[str, str]:
    lock, contract = archive_identity_bytes(data, revision)
    return digest(lock), digest(contract)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate entrypoint contract field")
        result[key] = value
    return result


def compatible_contracts(base: bytes, candidate: bytes) -> bool:
    """Keep the full contract identity; relax only proven private additions.

    Shared module mappings and their order must remain identical. Every new
    mapping has a canonical, non-reserved Grabowski module/source pair. All
    other contract fields, including tools, assets and spawn dependencies,
    remain exact. This is deliberately not a generic ABI bypass.
    """
    if base == candidate:
        return True
    try:
        old, new = (json.loads(raw, object_pairs_hook=_unique_object)
                    for raw in (base, candidate))
        if not isinstance(old, dict) or not isinstance(new, dict):
            return False
        before, after = old.pop("supporting_sources"), new.pop("supporting_sources")
        # Canonical JSON comparison retains types (True is not the integer 1).
        if (json.dumps(old, sort_keys=True, separators=(",", ":"), allow_nan=False)
                != json.dumps(new, sort_keys=True, separators=(",", ":"), allow_nan=False)
                or type(old.get("schema_version")) is not int or old["schema_version"] != 4
                or old.get("mode") != "module"
                or old.get("module") != "grabowski_operator"
                or old.get("source") != "src/grabowski_runtime.py"):
            return False
        def inventory(items):
            if not isinstance(items, list) or not items:
                raise ValueError("missing module inventory")
            names, sources = {old["module"]}, {old["source"]}
            for entry in items:
                if (not isinstance(entry, dict) or set(entry) != {"module", "source"}
                        or not isinstance(entry["module"], str)
                        or not isinstance(entry["source"], str)
                        or entry["module"] in names or entry["source"] in sources):
                    raise ValueError("invalid or duplicate module inventory")
                names.add(entry["module"])
                sources.add(entry["source"])
            return names
        names = inventory(before)
        inventory(after)
        if [entry for entry in after if entry["module"] in names] != before:
            return False
        additions = [entry for entry in after if entry["module"] not in names]
        return bool(additions) and all(INTERNAL_MODULE.fullmatch(entry["module"])
                   and entry["module"] not in SYSTEM_OWNED_MODULES
                   and entry["source"] == f'src/{entry["module"]}.py'
                   for entry in additions)
    except (ValueError, KeyError, TypeError):
        return False


def project_pin(old: Pin, old_archive: bytes, revision: str, new_archive: bytes,
                *, operator_only: bool = False) -> Pin:
    if sri(old_archive) != old.source_hash:
        raise ValueError("existing source archive does not match pinned hash")
    lock_bytes, contract_bytes = archive_identity_bytes(old_archive, old.revision)
    lock, contract = digest(lock_bytes), digest(contract_bytes)
    if old.lock != lock or old.release != release_id(old.revision, lock, contract):
        raise ValueError("existing release identity does not match its verified archive")
    new_lock_bytes, new_contract_bytes = archive_identity_bytes(new_archive, revision)
    if (new_lock_bytes != lock_bytes or not (
            new_contract_bytes == contract_bytes or
            (operator_only and compatible_contracts(contract_bytes, new_contract_bytes)))):
        raise ValueError("runtime lock or entrypoint changed; use a separate reviewed packaging update")
    new = Pin(revision, release_id(revision, digest(new_lock_bytes), digest(new_contract_bytes)),
              sri(new_archive), digest(new_lock_bytes))
    if old.revision == revision and old != new:
        raise ValueError("archive bytes changed for the same source revision")
    return new


def prepare(files: dict[str, str], old_archive: bytes, revision: str, new_archive: bytes) -> dict[str, str]:
    """Return all seven replacement texts after validating every input."""
    return _prepare(files, old_archive, revision, new_archive, SITES)


def prepare_operator(files: dict[str, str], old_archive: bytes, revision: str,
                     new_archive: bytes) -> dict[str, str]:
    """Project only the standalone operator derivation and its integrity module."""
    return _prepare(files, old_archive, revision, new_archive, OPERATOR_SITES)


def _prepare(files: dict[str, str], old_archive: bytes, revision: str, new_archive: bytes,
             sites: dict[str, tuple[int, ...]]) -> dict[str, str]:
    if set(files) != set(sites):
        raise ValueError("pin file set changed")
    old = read_pin(files)
    new = project_pin(old, old_archive, revision, new_archive, operator_only=sites == OPERATOR_SITES)
    replacements = dict(zip(old.tokens, new.tokens))
    pattern = re.compile("|".join(re.escape(token) for token in sorted(old.tokens, key=len, reverse=True)))
    changed = {}
    for path, counts in sites.items():
        before = files[path]
        actual = dict.fromkeys(old.tokens, 0)

        def substitute(match: re.Match[str]) -> str:
            token = match.group()
            actual[token] += 1
            return replacements[token]

        after = pattern.sub(substitute, before)
        if tuple(actual[token] for token in old.tokens) != counts:
            raise ValueError(f"pin topology drift in {path}: expected {counts}, found {tuple(actual.values())}")
        changed[path] = after
    return changed


def render_patch(before: dict[str, str], after: dict[str, str]) -> str:
    return "".join(
        line
        for path in SITES
        for line in difflib.unified_diff(
            before[path].splitlines(keepends=True),
            after[path].splitlines(keepends=True),
            fromfile=f"a/{path}", tofile=f"b/{path}",
        )
    )


def main_revision() -> str:
    revision = subprocess.check_output(
        ["gh", "api", f"repos/{REPOSITORY}/branches/main", "--jq", ".commit.sha"],
        text=True, timeout=30,
    ).strip()
    if not SHA.fullmatch(revision):
        raise ValueError("upstream main did not resolve to a full commit")
    return revision


def download_archive(revision: str) -> bytes:
    if not SHA.fullmatch(revision):
        raise ValueError("invalid source revision")
    url = f"https://codeload.github.com/{REPOSITORY}/tar.gz/{revision}"
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(MAX_ARCHIVE_BYTES + 1)
    if not 0 < len(data) <= MAX_ARCHIVE_BYTES:
        raise ValueError("source archive exceeds size limit or is empty")
    return data


def require_clean_pin_files(root: Path) -> None:
    # Compare both edges: an unstaged edit can cancel a staged edit relative
    # to HEAD, making a single git diff HEAD incorrectly report clean.
    for options in (["--cached", "HEAD"], []):
        subprocess.run(["git", "diff", "--quiet", *options, "--", *SITES], cwd=root, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="apply only the validated Git patch")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        # Never overwrite concurrent local changes, including staged pin edits.
        require_clean_pin_files(root)
        files = {}
        for path in SITES:
            source = root / path
            if source.resolve(strict=True) != source or not source.is_file():
                raise ValueError(f"pin path is not a regular non-symlink file: {path}")
            files[path] = source.read_bytes().decode("utf-8")
        old = read_pin(files)
        revision = main_revision()
        old_archive = download_archive(old.revision)
        new_archive = old_archive if revision == old.revision else download_archive(revision)
        patch = render_patch(files, prepare(files, old_archive, revision, new_archive))
        if not patch:
            print(f"Grabowski pin already current: {revision}", file=sys.stderr)
            return 0
        if args.apply:
            if main_revision() != revision:
                raise ValueError("upstream main advanced during preparation; prepare again")
            if any((root / path).read_bytes() != content.encode("utf-8") for path, content in files.items()):
                raise ValueError("pin preimage changed during preparation")
            require_clean_pin_files(root)
            subprocess.run(["git", "apply", "--check", "-"], cwd=root, input=patch, text=True, check=True)
            subprocess.run(["git", "apply", "-"], cwd=root, input=patch, text=True, check=True)
            print(f"Prepared source-only pin {revision}; normal review and build still required.", file=sys.stderr)
        else:
            sys.stdout.write(patch)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"source pin update refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
