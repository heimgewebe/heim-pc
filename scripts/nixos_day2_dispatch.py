"""Internal Day2 manager request construction for the trusted operator.

Preparation-only CLI and library, never an authority issuer. The operator
owns the lease, authorization and dispatch decision. No privileged command
is started here.
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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


def _manager_prefix(
    manager_closure: str, executor_closure: str, request_id: str,
) -> tuple[str, list[str]]:
    unit = Path(executor.DEDICATED_SERVICE_TEMPLATE.format(request_id=request_id)).name
    manager = _immutable_executable(
        Path(manager_closure) / "sw/bin/systemd-run", "manager systemd-run"
    )
    target_executor = _immutable_executable(
        Path(executor_closure) / "sw/bin/heim-pc-nixos-activation-executor", "target executor"
    )
    return unit, [
        manager, "--system", "--wait", "--collect", "--pipe",
        f"--unit={unit}", "--property=Type=exec", "--property=Slice=system.slice",
        "--property=Restart=no", "--property=KillMode=mixed",
        "--property=RuntimeMaxSec=infinity", "--property=TimeoutStopSec=infinity",
        "--", target_executor,
    ]


def _check_broker_bounds(argv: list[str]) -> None:
    if any("\x00" in item for item in argv):
        raise provenance.ProvenanceError("invalid manager argv")
    if sum(len(item.encode("utf-8")) for item in argv) > MAX_ARGV_BYTES:
        raise provenance.ProvenanceError("Day2 request exceeds broker argv bound")
    target = json.dumps(
        {"argv": argv, "cwd": "/", "timeout_seconds": BROKER_TIMEOUT_SECONDS},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    if len(target.encode("utf-8")) > MAX_TARGET_BYTES:
        raise provenance.ProvenanceError("Day2 request exceeds broker target bound")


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
    prior = managed_nix._require_closure(plan["prior_closure"])
    if _current_closure() != prior:
        raise provenance.ProvenanceError("current system differs from authorized prior closure")
    # The target closure, not the current executor, is necessary during
    # bootstrap. Its identity was independently checked above.
    unit, manager_prefix = _manager_prefix(prior, closure, request_id)
    bundle = json.dumps(
        request["request_bundle"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    bindings = [
        "--request-id", request_id,
        "--expected-build-receipt-sha256", request["expected_build_receipt_sha256"],
        "--expected-authority-sha256", request["expected_authority_sha256"],
        "--expected-plan-sha256", request["expected_plan_sha256"],
        "--expected-target", reserved_target,
    ]
    argv = [*manager_prefix, "execute-activation", *bindings, "--request-bundle-json", bundle]
    readback_argv = [*manager_prefix, "read-staging-receipt", *bindings]
    # The broker timeout is not a deadline on the manager service.
    # An uncertain effect must be reconciled, never blindly retried.
    _check_broker_bounds(argv)
    _check_broker_bounds(readback_argv)
    return {
        "request_id": request_id,
        "unit": unit,
        "argv": argv,
        "readback_argv": readback_argv,
        "cwd": "/",
        "timeout_seconds": BROKER_TIMEOUT_SECONDS,
        "provenance": proof,
        "activation_authorized": False,
        "effect_started": False,
    }

def prepare_postboot_observation_dispatch(
    staging_raw: bytes,
    *,
    expected_staging_receipt_sha256: str,
    reserved_target: str,
) -> dict[str, Any]:
    """Compile the existing postboot observation from the operator-held receipt.

    The caller must retain the original broker-produced receipt and its
    independently bound digest across reboot. This read-only preparation
    never proves boot success or authorizes persistent promotion. The root
    executor performs the full locked boot-state readback.
    """
    if reserved_target != TARGET:
        raise provenance.ProvenanceError("unsupported reserved Day2 target")
    receipt = provenance._load(staging_raw)
    if not isinstance(receipt, dict):
        raise provenance.ProvenanceError("invalid staging receipt")
    digest = executor._require_canonical_digest(
        receipt, expected_staging_receipt_sha256, "staging receipt"
    )
    material = dict(receipt)
    if material.pop("receipt_sha256", None) != executor._sha256_json(material):
        raise provenance.ProvenanceError("invalid staging receipt self digest")
    if (
        type(receipt.get("schema_version")) is not int
        or receipt["schema_version"] != 1
        or receipt.get("kind") != "heim_pc.nixos_activation_runtime_execution_v1"
        or receipt.get("result") != "executed"
        or receipt.get("operation") != "activation"
        or receipt.get("mode") != "next-boot"
        or receipt.get("target") != reserved_target
        or receipt.get("next_boot_staged") is not True
        or receipt.get("boot_proven") is not False
    ):
        raise provenance.ProvenanceError("receipt is not a staged next-boot activation")
    plan_digest = executor._require_sha256(receipt.get("plan_sha256"), "staging plan")
    request_id = "activate-" + plan_digest[:48]
    if receipt.get("request_id") != request_id:
        raise provenance.ProvenanceError("staging request identity mismatch")
    closure = managed_nix._require_closure(receipt.get("system_closure"))
    boot_id = executor._read_boot_id()
    if boot_id == executor._require_boot_id(receipt.get("staging_boot_id")):
        raise provenance.ProvenanceError("new boot not observed")
    if _current_closure() != closure or managed_nix._require_closure(
        executor._resolve_link(executor.BOOTED_SYSTEM_LINK, label="booted system")
    ) != closure:
        raise provenance.ProvenanceError("booted target closure differs from staging receipt")
    unit, prefix = _manager_prefix(closure, closure, request_id)
    bundle = json.dumps(
        {"staging-receipt.json": receipt}, sort_keys=True,
        separators=(",", ":"), ensure_ascii=False,
    )
    argv = [
        *prefix, "observe-next-boot", "--request-id", request_id,
        "--expected-staging-receipt-sha256", digest,
        "--expected-target", reserved_target, "--request-bundle-json", bundle,
    ]
    _check_broker_bounds(argv)
    if executor._read_boot_id() != boot_id:
        raise provenance.ProvenanceError("boot identity changed during preparation")
    return {
        "request_id": request_id,
        "unit": unit,
        "argv": argv,
        "cwd": "/",
        "timeout_seconds": BROKER_TIMEOUT_SECONDS,
        "staging_receipt_sha256": digest,
        "preflight_boot_id": boot_id,
        "boot_identity_established": False,
        "persistent_promotion_authorized": False,
        "activation_authorized": False,
        "effect_started": False,
    }


def prepare_approved_promotion_dispatch(
    receipt_raw: bytes,
    authority_raw: bytes,
    staging_raw: bytes,
    observation_raw: bytes,
    *,
    expected_authority_sha256: str,
    expected_source_artifact_sha256: str,
    expected_staging_receipt_sha256: str,
    expected_observation_sha256: str,
    reserved_target: str,
    now: Callable[[], str],
) -> dict[str, Any]:
    """Compile the existing promotion executor request without issuing authority.

    The trusted operator must retain the original independently verified build,
    broker-produced receipts, fresh functional acceptance and external authority
    bindings. This compiler authenticates none of those sources. The root
    executor repeats the native boot observation and checks authority under lock.
    """
    if reserved_target != TARGET:
        raise provenance.ProvenanceError("unsupported reserved Day2 target")
    build = managed_nix.validate_build_receipt(provenance._load(receipt_raw))
    authority = provenance._load(authority_raw)
    staging = provenance._load(staging_raw)
    observation = provenance._load(observation_raw)
    for value, digest, label in (
        (staging, expected_staging_receipt_sha256, "staging receipt"),
        (observation, expected_observation_sha256, "boot observation"),
    ):
        if not isinstance(value, dict):
            raise provenance.ProvenanceError(f"invalid {label}")
        executor._require_canonical_digest(value, digest, label)
        material = dict(value)
        if material.pop("receipt_sha256", None) != executor._sha256_json(material):
            raise provenance.ProvenanceError(f"invalid {label} self digest")
    closure = build["system_closure"]
    build_digest = managed_nix.sha256_json(build)
    boot_id = executor._read_boot_id()
    if (
        build["effect_scope"] != "boot-critical"
        or type(staging.get("schema_version")) is not int
        or staging["schema_version"] != 1
        or staging.get("kind") != "heim_pc.nixos_activation_runtime_execution_v1"
        or staging.get("result") != "executed"
        or staging.get("operation") != "activation"
        or staging.get("mode") != "next-boot"
        or staging.get("next_boot_staged") is not True
        or staging.get("boot_proven") is not False
        or staging.get("target") != reserved_target
        or staging.get("build_receipt_sha256") != build_digest
        or staging.get("source_revision") != build["source_revision"]
        or staging.get("system_closure") != closure
    ):
        raise provenance.ProvenanceError("staging receipt does not bind promotion build")
    staging_plan = executor._require_sha256(staging.get("plan_sha256"), "staging plan")
    staging_id = executor._require_boot_id(staging.get("staging_boot_id"))
    request_id = "activate-" + staging_plan[:48]
    if (
        staging.get("request_id") != request_id
        or type(observation.get("schema_version")) is not int
        or observation["schema_version"] != 1
        or observation.get("kind") != "heim_pc.nixos_next_boot_observation_v1"
        or observation.get("result") != "observed"
        or observation.get("request_id") != request_id
        or observation.get("staging_request_id") != request_id
        or observation.get("staging_receipt_sha256") != expected_staging_receipt_sha256
        or observation.get("target") != reserved_target
        or observation.get("system_closure") != closure
        or observation.get("staging_boot_id") != staging_id
        or observation.get("observed_boot_id") != boot_id
        or boot_id == staging_id
        or observation.get("boot_identity_established") is not True
        or observation.get("persistent_promotion_authorized") is not False
        or observation.get("selected_entry") != staging.get("candidate_entry")
    ):
        raise provenance.ProvenanceError("boot observation does not bind staged testboot")
    state = observation.get("boot_state")
    staged_state = staging.get("boot_state_after")
    if (
        not isinstance(state, dict) or not isinstance(staged_state, dict)
        or set(state) != set(executor.BOOT_STATE_FIELDS)
        or set(staged_state) != set(executor.BOOT_STATE_FIELDS)
        or state != dict(staged_state, current=closure, booted=closure, oneshot=None)
        or state["profile"] != closure
        or state["approved"] != staging.get("prior_closure")
        or observation.get("persistent_state_kind") != executor.PERSISTENT_STATE_KIND
    ):
        raise provenance.ProvenanceError("boot observation does not preserve staged preimage")
    state_digest = executor.persistent_state_sha256(target=reserved_target, boot_state=state)
    if state_digest != observation.get("persistent_state_sha256"):
        raise provenance.ProvenanceError("boot observation persistent state digest mismatch")
    current_time = now()
    age = (managed_nix._parse_time(current_time, "now") -
           managed_nix._parse_time(observation.get("observed_at"), "observed_at")).total_seconds()
    if not 0 <= age <= managed_nix.PERSISTENT_STATE_OBSERVATION_MAX_AGE_SECONDS:
        raise provenance.ProvenanceError("boot observation is stale or future")
    plan = managed_nix.validate_persistent_promotion_authority(
        build, authority,
        expected_authority_sha256=expected_authority_sha256,
        expected_target=reserved_target,
        expected_source_artifact_sha256=expected_source_artifact_sha256,
        expected_prior_closure=state["approved"],
        expected_prior_persistent_state_sha256=state_digest,
        now=current_time,
    )
    if _current_closure() != closure or managed_nix._require_closure(
        executor._resolve_link(executor.BOOTED_SYSTEM_LINK, label="booted system")
    ) != closure:
        raise provenance.ProvenanceError("booted target closure differs from promotion plan")
    plan_digest = managed_nix.sha256_json(plan)
    promotion_id = "promote-" + plan_digest[:48]
    unit, prefix = _manager_prefix(closure, closure, promotion_id)
    bundle = json.dumps({
        "build-receipt.json": build, "authority.json": authority,
        "plan.json": plan, "staging-receipt.json": staging,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    binding = [
        "--request-id", promotion_id,
        "--expected-build-receipt-sha256", build_digest,
        "--expected-authority-sha256", expected_authority_sha256,
        "--expected-plan-sha256", plan_digest,
        "--expected-target", reserved_target,
        "--expected-source-artifact-sha256", expected_source_artifact_sha256,
        "--expected-staging-receipt-sha256", expected_staging_receipt_sha256,
        "--expected-observed-boot-id", boot_id,
    ]
    argv = [*prefix, "execute-persistent-promotion", *binding, "--request-bundle-json", bundle]
    # The same manager name may be reused only after native collection.
    # This command reads the original root-owned result, never replays it.
    readback_argv = [*prefix, "read-promotion-receipt", *binding]
    _check_broker_bounds(argv)
    _check_broker_bounds(readback_argv)
    if executor._read_boot_id() != boot_id:
        raise provenance.ProvenanceError("boot identity changed during preparation")
    return {
        "request_id": promotion_id, "unit": unit, "argv": argv,
        "readback_argv": readback_argv,
        "cwd": "/", "timeout_seconds": BROKER_TIMEOUT_SECONDS,
        "plan_sha256": plan_digest, "observation_sha256": expected_observation_sha256,
        "preflight_boot_id": boot_id,
        "activation_authorized": False, "persistent_promotion_authorized": False,
        "functional_acceptance_established": False, "effect_started": False,
    }


def prepare_approved_promotion_observation_dispatch(
    promotion_raw: bytes,
    *,
    expected_promotion_receipt_sha256: str,
    expected_plan_sha256: str,
    reserved_target: str,
) -> dict[str, Any]:
    """Compile the existing root observer from an externally retained receipt.

    This is not a new receipt issuer, an uncertain-effect recovery mechanism,
    or final functional acceptance. The root observer rechecks native state.
    """
    if reserved_target != TARGET:
        raise provenance.ProvenanceError("unsupported reserved Day2 target")
    receipt = provenance._load(promotion_raw)
    if not isinstance(receipt, dict):
        raise provenance.ProvenanceError("invalid promotion receipt")
    digest = executor._require_canonical_digest(
        receipt, expected_promotion_receipt_sha256, "promotion receipt",
    )
    material = dict(receipt)
    if material.pop("receipt_sha256", None) != executor._sha256_json(material):
        raise provenance.ProvenanceError("invalid promotion receipt self digest")
    plan_digest = executor._require_sha256(expected_plan_sha256, "promotion plan")
    if (
        type(receipt.get("schema_version")) is not int
        or receipt["schema_version"] != 1
        or receipt.get("kind") != "heim_pc.nixos_activation_runtime_execution_v1"
        or receipt.get("result") != "executed"
        or receipt.get("operation") != "persistent-promotion"
        or receipt.get("mode") != "boot-critical-approved"
        or receipt.get("target") != reserved_target
        or receipt.get("named_approved_promoted") is not True
        or receipt.get("profile_mutated") is not False
        or receipt.get("transaction_gc_roots_released") is not True
        or receipt.get("plan_sha256") != plan_digest
        or receipt.get("request_id") != "promote-" + plan_digest[:48]
    ):
        raise provenance.ProvenanceError("receipt is not a bound completed Approved promotion")
    closure = managed_nix._require_closure(receipt.get("system_closure"))
    boot_id = executor._read_boot_id()
    if (
        boot_id != executor._require_boot_id(receipt.get("boot_id"))
        or _current_closure() != closure
        or managed_nix._require_closure(
            executor._resolve_link(executor.BOOTED_SYSTEM_LINK, label="booted system")
        ) != closure
    ):
        raise provenance.ProvenanceError("current boot differs from promotion receipt")
    request_id = "observe-" + digest[:48]
    unit, prefix = _manager_prefix(closure, closure, request_id)
    bundle = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    argv = [
        *prefix, "observe-approved-promotion", "--request-id", request_id,
        "--expected-promotion-receipt-sha256", digest,
        "--expected-plan-sha256", plan_digest, "--expected-target", reserved_target,
        "--promotion-receipt-json", bundle,
    ]
    _check_broker_bounds(argv)
    if executor._read_boot_id() != boot_id:
        raise provenance.ProvenanceError("boot identity changed during preparation")
    return {
        "request_id": request_id, "unit": unit, "argv": argv,
        "cwd": "/", "timeout_seconds": BROKER_TIMEOUT_SECONDS,
        "promotion_receipt_sha256": digest, "preflight_boot_id": boot_id,
        "activation_authorized": False, "effect_started": False,
        "final_persistent_promotion_receipt_established": False,
    }


def main() -> int:
    """Bounded stdin/stdout adapter for the canonical operator process.

    Raw receipt text is preserved byte-for-byte, including whitespace, so
    the existing provenance digest remains bound to the original file.
    This command prepares evidence only, even when called by an ordinary
    user. It never acquires a lease, issues authority or executes the argv.
    """
    observe = sys.argv[1:] == ["prepare-observation"]
    promote = sys.argv[1:] == ["prepare-promotion"]
    observe_promotion = sys.argv[1:] == ["prepare-promotion-observation"]
    if len(sys.argv) != 1 and not (observe or promote or observe_promotion):
        print("Day2 preparation takes its request on stdin only", file=sys.stderr)
        return 2
    try:
        raw = sys.stdin.buffer.read(provenance.MAX_OUTPUT + 1)
        value = provenance._load(raw)
        fields = (
            {"promotion_receipt_text", "expected_promotion_receipt_sha256",
             "expected_plan_sha256", "reserved_target"}
            if observe_promotion else
            {"receipt_text", "authority_text", "staging_receipt_text", "observation_text",
             "expected_authority_sha256", "expected_source_artifact_sha256",
             "expected_staging_receipt_sha256", "expected_observation_sha256", "reserved_target"}
            if promote else
            {"staging_receipt_text", "expected_staging_receipt_sha256", "reserved_target"}
            if observe else
            {"receipt_text", "authority_text", "expected_authority_sha256", "reserved_target"}
        )
        if not isinstance(value, dict) or set(value) != fields or not all(
            isinstance(value[key], str) for key in fields
        ):
            raise provenance.ProvenanceError("invalid Day2 preparation request")
        if observe_promotion:
            result = prepare_approved_promotion_observation_dispatch(
                value["promotion_receipt_text"].encode("utf-8"),
                expected_promotion_receipt_sha256=value["expected_promotion_receipt_sha256"],
                expected_plan_sha256=value["expected_plan_sha256"],
                reserved_target=value["reserved_target"],
            )
        elif promote:
            result = prepare_approved_promotion_dispatch(
                value["receipt_text"].encode("utf-8"), value["authority_text"].encode("utf-8"),
                value["staging_receipt_text"].encode("utf-8"), value["observation_text"].encode("utf-8"),
                expected_authority_sha256=value["expected_authority_sha256"],
                expected_source_artifact_sha256=value["expected_source_artifact_sha256"],
                expected_staging_receipt_sha256=value["expected_staging_receipt_sha256"],
                expected_observation_sha256=value["expected_observation_sha256"],
                reserved_target=value["reserved_target"],
                now=lambda: datetime.now(timezone.utc).isoformat(),
            )
        elif observe:
            result = prepare_postboot_observation_dispatch(
                value["staging_receipt_text"].encode("utf-8"),
                expected_staging_receipt_sha256=value["expected_staging_receipt_sha256"],
                reserved_target=value["reserved_target"],
            )
        else:
            result = prepare_next_boot_dispatch(
                value["receipt_text"].encode("utf-8"), value["authority_text"].encode("utf-8"),
                expected_authority_sha256=value["expected_authority_sha256"],
                reserved_target=value["reserved_target"],
                now=lambda: datetime.now(timezone.utc).isoformat(),
            )
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, RuntimeError) as exc:
        # Never echo the raw request or any potentially credential-bearing tool output.
        print(f"Day2 dispatch not prepared ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(provenance._json_bytes(result).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
