"""Internal Day2 manager request construction for the trusted operator.

Not a CLI or authority issuer. The operator owns the lease, authorization
and the dispatch decision. No process or privileged command is started here.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from scripts import managed_nix
from scripts import nixos_day2_activation as executor
from scripts import nixos_day2_provenance as provenance

TARGET = "host:heim-pc"
# These are upper bounds of the existing Grabowski broker protocol, not a
# substitute for its own actual policy, reference-size and redaction checks.
MAX_ARGV_BYTES = 32 * 1024
MAX_TARGET_BYTES = 48 * 1024
BROKER_TIMEOUT_SECONDS = 3600


def _immutable_executable(path: Path, label: str) -> str:
    resolved = path.resolve(strict=True)
    executor._require_executable(resolved, label=label)
    return str(resolved)


def _current_closure() -> str:
    return managed_nix._require_closure(
        executor._resolve_link(executor.CURRENT_SYSTEM_LINK, label="current system")
    )


def prepare_next_boot_dispatch(
    receipt_raw: bytes,
    authority_raw: bytes,
    *,
    expected_authority_sha256: str,
    reserved_target: str,
    now: Callable[[], str],
) -> dict[str, Any]:
    """Bind the existing independent verifier to exact manager argv.

    Only for a trusted caller with independently issued authority and a
    reserved target. The returned object is not proof of that caller's
    identity or lease. The caller must enforce both before dispatch and
    preserve the broker outcome for reconciliation; never blindly retry.
    """
    if reserved_target != TARGET:
        raise provenance.ProvenanceError("unsupported reserved Day2 target")
    request, proof = provenance.prepare_live_activation_request(
        receipt_raw, authority_raw,
        expected_authority_sha256=expected_authority_sha256,
        expected_target=reserved_target, now=now,
    )
    plan = request["request_bundle"]["plan.json"]
    if plan["mode"] != "next-boot":
        raise provenance.ProvenanceError("only next-boot manager dispatch is supported")
    closure = managed_nix._require_closure(plan["system_closure"])
    if proof["system_closure"] != closure:
        raise provenance.ProvenanceError("dispatch closure differs from verified closure")
    request_id = "activate-" + request["expected_plan_sha256"][:48]
    unit = Path(executor.DEDICATED_SERVICE_TEMPLATE.format(request_id=request_id)).name
    prior = managed_nix._require_closure(plan["prior_closure"])
    if _current_closure() != prior:
        raise provenance.ProvenanceError("current system differs from authorized prior closure")
    manager = _immutable_executable(
        Path(prior) / "sw/bin/systemd-run", "prior systemd-run"
    )
    target_executor = _immutable_executable(
        Path(closure) / "sw/bin/heim-pc-nixos-activation-executor", "target executor"
    )
    # The target closure, not the current executor, is necessary during
    # bootstrap. Its identity was independently checked above.
    bundle = json.dumps(
        request["request_bundle"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    argv = [
        manager, "--system", "--wait", "--collect", "--pipe",
        f"--unit={unit}", "--property=Type=exec", "--property=Slice=system.slice",
        "--property=Restart=no", "--property=KillMode=mixed",
        "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity",
        "--", target_executor, "execute-activation", "--request-id", request_id,
        "--expected-build-receipt-sha256", request["expected_build_receipt_sha256"],
        "--expected-authority-sha256", request["expected_authority_sha256"],
        "--expected-plan-sha256", request["expected_plan_sha256"],
        "--expected-target", reserved_target, "--request-bundle-json", bundle,
    ]
    if any("\x00" in item for item in argv):
        raise provenance.ProvenanceError("invalid manager argv")
    if sum(len(item.encode("utf-8")) for item in argv) > MAX_ARGV_BYTES:
        raise provenance.ProvenanceError("Day2 request exceeds broker argv bound")
    # Use the existing broker timeout limit, not a deadline on the manager
    # service. On timeout, the caller must reconcile the effect; never retry.
    # The trusted broker still applies its own limits and policy.
    target = json.dumps(
        {"argv": argv, "cwd": "/", "timeout_seconds": BROKER_TIMEOUT_SECONDS},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    if len(target.encode("utf-8")) > MAX_TARGET_BYTES:
        raise provenance.ProvenanceError("Day2 request exceeds broker target bound")
    return {
        "request_id": request_id,
        "unit": unit,
        "argv": argv,
        "cwd": "/",
        "timeout_seconds": BROKER_TIMEOUT_SECONDS,
        "provenance": proof,
        "activation_authorized": False,
        "effect_started": False,
    }