"""Verify independently signed hosted Day2 build observations (build-only).

Run as the ordinary operator, not as a root activation executor. A successful
result binds a local canonical build receipt to an independently signed
observation of the same store closure. It does NOT authenticate local lifecycle
files against a compromised same-UID process or grant activation authority.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import managed_build, managed_nix
from scripts.nixos_production_install import closure_manifest_metadata

REPO = "heimgewebe/heim-pc"
WORKFLOW = ".github/workflows/heim-pc-nix.yml"
WORKFLOW_ID = 351684660
PREDICATE = "https://heimgewebe.local/attestations/nixos-day2-ci-build/v1"
QUEUE_BRANCH = re.compile(r"gh-readonly-queue/main/pr-[0-9]+-[0-9a-f]{40}\Z")
BUILD_STEP = "Build deployed live closure and execute both systemd VM proofs"
SIGN_STEP = "Attest the hosted Day2 build observation"
MAX_OUTPUT = 16 * 1024 * 1024


class ProvenanceError(ValueError):
    """Missing or inconsistent independent build evidence."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ProvenanceError("duplicate JSON field")
        obj[key] = value
    return obj


def _load(raw: bytes) -> Any:
    if len(raw) > MAX_OUTPUT:
        raise ProvenanceError("evidence exceeds bound")
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProvenanceError("invalid JSON evidence") from exc


def _positive(value: Any) -> bool:
    return type(value) is int and value > 0


def _inventory(data: Any, key: str) -> list[dict[str, Any]]:
    if (not isinstance(data, dict) or not isinstance(data.get(key), list)
            or type(data.get("total_count")) is not int
            or data["total_count"] != len(data[key])
            or not all(isinstance(item, dict) for item in data[key])):
        raise ProvenanceError("incomplete GitHub inventory")
    return data[key]


def _main_matches(branch: Any, revision: str) -> bool:
    return (isinstance(branch, dict) and branch.get("protected") is True
            and isinstance(branch.get("commit"), dict)
            and branch["commit"].get("sha") == revision)


def _protected_source_matches(
    api: Callable[[str], Any], revision: str, *, allow_ancestor: bool,
) -> bool:
    branch = api(f"repos/{REPO}/branches/main")
    if _main_matches(branch, revision):
        return True
    if not allow_ancestor or not isinstance(branch, dict) or branch.get("protected") is not True:
        return False
    commit = branch.get("commit")
    head = commit.get("sha") if isinstance(commit, dict) else None
    if (not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head)
            or not re.fullmatch(r"[0-9a-f]{40}", revision)):
        return False
    # Compare immutable commit identities, never a mutable branch name.
    # A signed merge-group build alone need not have reached protected main.
    comparison = api(f"repos/{REPO}/compare/{revision}...{head}")
    if not isinstance(comparison, dict):
        return False
    base = comparison.get("base_commit")
    merge_base = comparison.get("merge_base_commit")
    return (
        comparison.get("status") == "ahead"
        and isinstance(base, dict) and base.get("sha") == revision
        and isinstance(merge_base, dict) and merge_base.get("sha") == revision
    )


def _source_ref(run: dict[str, Any]) -> str | None:
    branch, event = run.get("head_branch"), run.get("event")
    if event == "workflow_dispatch" and branch == "main":
        return "refs/heads/main"
    if event == "merge_group" and isinstance(branch, str) and QUEUE_BRANCH.fullmatch(branch):
        return "refs/heads/" + branch
    return None


def _run_matches(run: dict[str, Any], revision: str) -> bool:
    return (_source_ref(run) is not None and run.get("head_sha") == revision
            and run.get("workflow_id") == WORKFLOW_ID and run.get("path") == WORKFLOW
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and isinstance(run.get("repository"), dict)
            and run["repository"].get("full_name") == REPO
            and isinstance(run.get("head_repository"), dict)
            and run["head_repository"].get("full_name") == REPO
            and _positive(run.get("id")) and _positive(run.get("run_attempt")))


def _jobs(jobs: Any, run: dict[str, Any]) -> tuple[int, int]:
    inventory = _inventory(jobs, "jobs")
    names = [j.get("name") for j in inventory]
    if len(names) != 4 or set(names) != {"detect", "nix", "live-system", "attest-day2"}:
        raise ProvenanceError("incomplete or ambiguous hosted job set")
    by_name = {j["name"]: j for j in inventory}
    for name, job in by_name.items():
        conclusions = (
            {"skipped", "success"} if name == "nix" and run["event"] == "workflow_dispatch"
            else {"skipped"} if name == "nix" else {"success"}
        )
        if (job.get("head_sha") != run["head_sha"] or job.get("run_id") != run["id"]
                or job.get("run_attempt") != run["run_attempt"]
                or job.get("status") != "completed" or not _positive(job.get("id"))
                or job.get("conclusion") not in conclusions):
            raise ProvenanceError("hosted job identity or conclusion mismatch")
    for name, step_name in (("live-system", BUILD_STEP), ("attest-day2", SIGN_STEP)):
        steps = by_name[name].get("steps")
        if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
            raise ProvenanceError("missing hosted step inventory")
        matches = [s for s in steps if s.get("name") == step_name]
        if (len(matches) != 1 or matches[0].get("status") != "completed"
                or matches[0].get("conclusion") != "success"):
            raise ProvenanceError("hosted build or signing step not successful")
    return by_name["live-system"]["id"], by_name["attest-day2"]["id"]


def _predicate(run: dict[str, Any], material: bytes) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": "heim_pc.day2_ci_build_attestation",
        "observation_sha256": _sha(material),
        "source_revision": run["head_sha"],
        "source_ref": _source_ref(run),
        "run_id": run["id"],
        "run_attempt": run["run_attempt"],
        "build_job": "live-system",
        "activation_authorized": False,
    }


def _verified_predicate(entries: Any, expected: dict[str, Any]) -> None:
    # Only called with output of successful cryptographic gh verification.
    # Canonical bytes distinguish booleans from integers in JSON.
    if not isinstance(entries, list):
        raise ProvenanceError("invalid verified attestation output")
    matches = []
    for entry in entries:
        try:
            statement = entry["verificationResult"]["statement"]
            if (statement["predicateType"] == PREDICATE
                    and _json_bytes(statement["predicate"]) == _json_bytes(expected)):
                matches.append(entry)
        except (KeyError, TypeError):
            continue
    if len(matches) != 1:
        raise ProvenanceError("no unique exact verified attestation predicate")


def verify(
    receipt_raw: bytes, *,
    api: Callable[[str], Any],
    path_info: Callable[[str], dict[str, Any]],
    embedded_revision: Callable[[str], str],
    attest: Callable[[bytes, dict[str, Any]], Any],
    booted_closure: str | None = None,
) -> dict[str, Any]:
    receipt = managed_nix.validate_build_receipt(_load(receipt_raw))
    if receipt.get("schema_version") != 2 or receipt.get("profile") != "native-nix":
        raise ProvenanceError("canonical native build receipt required")
    revision = receipt["source_revision"]
    closure = receipt["system_closure"]
    if booted_closure is not None and booted_closure != closure:
        raise ProvenanceError("receipt does not bind the booted closure")
    allow_ancestor = booted_closure is not None
    if not _protected_source_matches(api, revision, allow_ancestor=allow_ancestor):
        raise ProvenanceError("receipt is not current protected main or an eligible booted ancestor")
    if embedded_revision(closure) != revision:
        raise ProvenanceError("local closure source revision mismatch")
    paths = path_info(closure)
    manifest = closure_manifest_metadata(paths)
    native = receipt["native_evidence"]["native_receipt"]
    lifecycle = receipt["native_evidence"]["task_lifecycle"]
    if (closure not in paths or paths[closure]["narHash"] != native["closure"]["nar_hash"]):
        raise ProvenanceError("local NAR hash differs from build receipt")
    report = {
        **manifest,
        "schema_version": 1,
        "kind": "heim_pc.ci_build_observation",
        "source_revision": revision,
        "system_closure": closure,
        "nar_hash": paths[closure]["narHash"],
        "activation_authorized": False,
    }
    material = _json_bytes(report)
    runs = _inventory(api(
        f"repos/{REPO}/actions/runs?head_sha={revision}&per_page=100"
    ), "workflow_runs")
    matches = [r for r in runs if _run_matches(r, revision)]
    if not matches:
        raise ProvenanceError("no successful exact merge-group or protected main dispatch run")
    # Prefer newest attempt; do not silently fall back after invalid evidence.
    identities = [(r["id"], r["run_attempt"]) for r in matches]
    if len(set(identities)) != len(identities):
        raise ProvenanceError("duplicate hosted run identity")
    run = max(matches, key=lambda r: (r["id"], r["run_attempt"]))
    build_id, sign_id = _jobs(api(
        f"repos/{REPO}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100"
    ), run)
    predicate = _predicate(run, material)
    _verified_predicate(attest(material, predicate), predicate)
    if not _protected_source_matches(api, revision, allow_ancestor=allow_ancestor):
        raise ProvenanceError("protected main changed during verification")
    return {
        "schema_version": 1,
        "kind": "heim_pc.day2_verified_build_provenance",
        "source_revision": revision,
        "system_closure": closure,
        "nar_hash": report["nar_hash"],
        **manifest,
        "build_receipt_sha256": _sha(receipt_raw),
        "native_build_identity_sha256": native["identity_sha256"],
        "native_build_incarnation_id": native["incarnation_id"],
        "task_lifecycle_receipt_sha256": lifecycle["receipt_sha256"],
        "observation_sha256": predicate["observation_sha256"],
        "verified_predicate_sha256": _sha(_json_bytes(predicate)),
        "run_id": run["id"],
        "run_attempt": run["run_attempt"],
        "build_job_id": build_id,
        "attestation_job_id": sign_id,
        "activation_authorized": False,
        "does_not_establish": [
            "local_same_uid_lifecycle_authenticity",
            "independent_realization_of_all_transitive_paths",
            "activation_authority",
        ],
    }



def prepare_verified_activation_request(
    receipt_raw: bytes, authority_raw: bytes, *,
    expected_authority_sha256: str,
    expected_target: str,
    now: Callable[[], str],
    api: Callable[[str], Any],
    path_info: Callable[[str], dict[str, Any]],
    embedded_revision: Callable[[str], str],
    attest: Callable[[bytes, dict[str, Any]], Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Prepare existing executor arguments, not issue execution authority.

    Internal integration point for an independently authorized caller. That
    domain must own the expected authority digest, reserved target, clock
    and independent metadata, store and cryptographic readers. Never expose
    this as a user-supplied digest or callback based authorization surface.
    In particular, successful verification does not authenticate same-UID
    lifecycle files or authorize activation by itself.

    The proof binds raw receipt bytes; the existing executor binds canonical
    JSON objects. Derive both from the same immutable input, without requiring
    the controller to translate or relay digests. No effect or staging occurs.
    """
    if type(receipt_raw) is not bytes or type(authority_raw) is not bytes:
        raise ProvenanceError("immutable receipt and authority bytes required")
    receipt = managed_nix.validate_build_receipt(_load(receipt_raw))
    authority = _load(authority_raw)
    # Reject missing, expired or wrongly bound authority before expensive
    # network and cryptographic reads. Never derive the expected digest here.
    plan = managed_nix.validate_activation_authority(
        receipt, authority, expected_authority_sha256=expected_authority_sha256,
        expected_target=expected_target, now=now(),
    )
    verified = verify(
        receipt_raw, api=api, path_info=path_info,
        embedded_revision=embedded_revision, attest=attest,
    )
    if (
        verified["build_receipt_sha256"] != _sha(receipt_raw)
        or verified["source_revision"] != receipt["source_revision"]
        or verified["system_closure"] != receipt["system_closure"]
        or verified["activation_authorized"] is not False
    ):
        raise ProvenanceError("verified build evidence does not bind request input")
    # Verification can take longer than the authority lifetime. Check again
    # using the trusted clock, leaving the executor's own lock-time gate intact.
    plan = managed_nix.authorize_activation_plan_execution(
        receipt, authority, plan,
        expected_authority_sha256=expected_authority_sha256,
        expected_target=expected_target, now=now(),
    )
    return {
        "expected_build_receipt_sha256": plan["build_receipt_sha256"],
        "expected_authority_sha256": plan["authority_sha256"],
        "expected_plan_sha256": managed_nix.sha256_json(plan),
        "expected_target": plan["target"],
        "request_bundle": {
            "build-receipt.json": receipt,
            "authority.json": authority,
            "plan.json": plan,
        },
    }, verified


def _gh() -> str:
    path = (Path("/run/current-system/sw/bin/gh")).resolve(strict=True)
    info = path.stat()
    if (not re.fullmatch(r"/nix/store/[0-9a-z]{32}-[^/]+/bin/gh", str(path))
            or info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode)):
        raise ProvenanceError("immutable system GitHub CLI required")
    return str(path)


def _command(argv: list[str], *, env: dict[str, str] | None = None) -> Any:
    result = subprocess.run(argv, check=False, capture_output=True, timeout=120, env=env)
    if result.returncode:
        # Do not print potentially credential-bearing command output.
        raise ProvenanceError(f"trusted read command failed ({Path(argv[0]).name})")
    return _load(result.stdout)


def _live_readers() -> dict[str, Callable[..., Any]]:
    """Use the existing system tools in the trusted operator execution domain."""
    gh = _gh()
    nix = managed_build._native_system_executable("nix")

    def api(endpoint: str) -> Any:
        return _command([gh, "api", "--hostname", "github.com", endpoint])

    def paths(closure: str) -> dict[str, Any]:
        return _command(
            [nix, "--store", "daemon", "path-info", "--json", "--recursive", closure],
            env=managed_build._native_environment(Path.home()),
        )

    def source(closure: str) -> str:
        return managed_build._native_store_file(
            Path(closure) / "etc/heim-pc/source-revision", Path("/nix/store")
        ).decode("ascii").strip()

    def attest(material: bytes, predicate: dict[str, Any]) -> Any:
        with tempfile.TemporaryDirectory(prefix="heim-pc-day2-provenance-") as directory:
            subject = Path(directory) / "day2-build-observation.json"
            subject.write_bytes(material)
            revision = predicate["source_revision"]
            return _command([
                gh, "attestation", "verify", str(subject), "--hostname", "github.com",
                "--repo", REPO, "--signer-workflow", f"{REPO}/{WORKFLOW}",
                "--signer-digest", revision, "--source-digest", revision,
                "--source-ref", predicate["source_ref"], "--deny-self-hosted-runners",
                "--predicate-type", PREDICATE, "--format", "json",
            ])

    return {"api": api, "path_info": paths, "embedded_revision": source, "attest": attest}


def _boot_identity() -> tuple[str, str]:
    booted = str(Path("/run/booted-system").resolve(strict=True))
    current = str(Path("/run/current-system").resolve(strict=True))
    profile = str(Path("/nix/var/nix/profiles/system").resolve(strict=True))
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if booted != current or booted != profile or not boot_id:
        raise ProvenanceError("booted, current and system profile do not agree")
    return booted, boot_id


def verify_live(receipt_path: Path, *, booted_ancestor: bool = False) -> dict[str, Any]:
    with receipt_path.open("rb") as stream:
        raw = stream.read(MAX_OUTPUT + 1)
    # This read-only option is for promotion of a real test boot, not staging.
    # The existing activation preparer always retains strict current-main verification.
    before = _boot_identity() if booted_ancestor else None
    result = verify(raw, **_live_readers(), booted_closure=before[0] if before else None)
    if before is not None and _boot_identity() != before:
        raise ProvenanceError("boot identity changed during ancestor verification")
    return result


def prepare_live_activation_request(
    receipt_raw: bytes, authority_raw: bytes, *,
    expected_authority_sha256: str,
    expected_target: str,
    now: Callable[[], str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Internal trusted-operator adapter; never an authority issuer or CLI.

    Reuse the live independent verification and compile the existing executor
    request from the very same receipt. The caller must own the reserved
    target, authority identity and clock. No caller-supplied proof is accepted.
    """
    return prepare_verified_activation_request(
        receipt_raw, authority_raw,
        expected_authority_sha256=expected_authority_sha256,
        expected_target=expected_target, now=now, **_live_readers(),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--booted-ancestor", action="store_true",
                        help="Reverify an exact, already booted ancestor of protected main for promotion; never authorize activation.")
    args = parser.parse_args()
    try:
        result = verify_live(args.receipt, booted_ancestor=args.booted_ancestor)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, RuntimeError) as exc:
        print(f"Day2 provenance not verified: {exc}", file=sys.stderr)
        return 1
    print(_json_bytes(result).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
