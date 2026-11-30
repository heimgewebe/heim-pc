"""Disposable NixOS VM fixture, not a production release admission path."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import sys

UNITS = {
    "system": {
        "grabowski-operator.service": {"ExecStart", "ExecStartPost"},
        "grabowski-ntfy-retry.service": {"Environment", "ExecStart"},
        "grabowski-recovery-refresh.service": {"ExecStart"},
        "grabowski-repoground-post-merge-reconcile.service": {"Environment", "ExecStart"},
        "grabowski-runtime-retention.service": {"Environment", "ExecStart", "ExecStartPre"},
        "grabowski-worktree-hygiene.service": {"Environment", "ExecStart"},
    },
    "user": {
        "grabowski-client-snapshot-refresh.service": {"ExecStart"},
    },
}
STORE_PACKAGE = re.compile(r"/nix/store/[0-9a-z]{32}-grabowski-operator-[0-9a-f]{8}\Z")
RELEASE = re.compile(r"[0-9a-f]{8}-nixos-lock[0-9a-f]{12}-contract[0-9a-f]{12}\Z")
MANIFEST = "share/grabowski/nixos-integrity-manifest.json"
SCHEMA = "lib/python3.12/site-packages/grabowski_runtime_contract.py"
SELECTION = Path("/var/lib/grabowski-ap04-vm/selection")


def read_selection(path: Path, expected: str) -> bool:
    """Accept only the known token in a root-owned regular file."""
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
            return False
        observed = path.lstat()
        if not stat.S_ISREG(observed.st_mode) or observed.st_uid != 0 or observed.st_mode & 0o022:
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            actual = os.fstat(fd)
            if (actual.st_dev, actual.st_ino, actual.st_uid, actual.st_mode) != (
                observed.st_dev, observed.st_ino, observed.st_uid, observed.st_mode
            ):
                return False
            return os.read(fd, 128) == (expected + "\n").encode("ascii")
        finally:
            os.close(fd)
    except OSError:
        return False


def compatible_pair(base: Path, alternate: Path) -> tuple[str, str]:
    """Necessary compatibility checks; caller must select a reviewed pair."""
    docs = []
    for package in (base, alternate):
        if not STORE_PACKAGE.fullmatch(str(package)):
            raise ValueError("not a canonical operator store path")
        meta = package.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ValueError("package is not immutable and root-owned")
        doc = json.loads((package / MANIFEST).read_text())
        if (
            not isinstance(doc, dict)
            or doc.get("schema_version") != 1
            or not isinstance(doc.get("release_id"), str)
            or not RELEASE.fullmatch(doc["release_id"])
            or doc["release_id"].split("-", 1)[0] != package.name.rsplit("-", 1)[-1]
            or not isinstance(doc.get("repo_head"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", doc["repo_head"])
            or not doc["repo_head"].startswith(doc["release_id"].split("-", 1)[0])
        ):
            raise ValueError("package manifest identity mismatch")
        docs.append(doc)
    for field in ("runtime_lock_sha256", "entrypoint_contract_sha256"):
        if (not isinstance(docs[0].get(field), str)
                or not re.fullmatch(r"[0-9a-f]{64}", docs[0][field])
                or docs[0][field] != docs[1].get(field)):
            raise ValueError("incompatible " + field)
    if base == alternate or docs[0]["release_id"] == docs[1]["release_id"]:
        raise ValueError("two different releases required")
    if (base / SCHEMA).read_bytes() != (alternate / SCHEMA).read_bytes():
        raise ValueError("incompatible root-anchored schema")
    return docs[0]["release_id"], docs[1]["release_id"]


def render_bindings(
    scope: str, unit_texts: dict[str, str], base: str, alternate: str,
    base_release: str, alternate_release: str,
) -> dict[str, str]:
    """Render only known fixture bindings; reject drift before output."""
    expected = UNITS[scope]
    if set(unit_texts) != set(expected):
        raise ValueError("incomplete or unexpected unit inventory")
    result = {}
    for unit, text in unit_texts.items():
        changes = ["[Service]"]
        seen = set()
        section = None
        for line in text.splitlines():
            if line.startswith("[") and line.endswith("]"):
                section = line
            if line.startswith(("#", ";")):
                continue
            key, sep, _ = line.partition("=")
            if base not in line and base_release not in line:
                if section == "[Service]" and sep and key.strip() in expected[unit] - {"Environment"}:
                    raise ValueError("unversioned reset directive: " + unit + ":" + key)
                continue
            if section != "[Service]" or not sep or key not in expected[unit] or key in seen:
                raise ValueError("unexpected version binding: " + unit + ":" + key)
            seen.add(key)
            if key != "Environment":
                changes.append(key + "=")
            changes.append(line.replace(base, alternate).replace(base_release, alternate_release))
        if seen != expected[unit]:
            raise ValueError("missing version binding: " + unit)
        result[unit] = "\n".join(changes) + "\n"
    return result


def generate(scope: str, base: Path, alternate: Path, output: Path) -> None:
    base_release, alternate_release = compatible_pair(base, alternate)
    if not read_selection(SELECTION, alternate_release):
        return
    unit_dir = Path("/etc/systemd") / scope
    units = {unit: (unit_dir / unit).read_text() for unit in UNITS[scope]}
    rendered = render_bindings(scope, units, str(base), str(alternate), base_release, alternate_release)
    for unit, content in rendered.items():
        dest = output / (unit + ".d") / "90-ap04-vm-only.conf"
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("x") as handle:
            handle.write(content)


if __name__ == "__main__":
    scope, base, alternate, output = sys.argv[1:]
    generate(scope, Path(base), Path(alternate), Path(output))
