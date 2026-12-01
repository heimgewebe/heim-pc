from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import scripts.managed_nix as managed_nix
from scripts.managed_nix import (
    ACTIVATION_AUTHORITY_KIND,
    ACTIVATION_PLAN_KIND,
    BOOT_CRITICAL_EFFECTS,
    BUILD_REQUEST_KIND,
    BUILD_SOURCE_CONTEXT_KIND,
    CANONICAL_BUILD_ENTRYPOINT,
    DESTRUCTIVE_EFFECTS,
    MANAGED_DEPLOYMENT_CONTRACT,
    MAX_AUTHORITY_LIFETIME_SECONDS,
    MINIMUM_MANAGED_BUILD_SCOPE,
    NORMAL_EFFECTS,
    PERSISTENT_PROMOTION_AUTHORITY_KIND,
    PERSISTENT_PROMOTION_CONTRACT,
    PERSISTENT_STATE_OBSERVATION_KIND,
    ManagedNixError,
    authorize_activation_plan_execution,
    authorize_persistent_promotion_execution,
    canonical_build_request_payload,
    classify_effect,
    make_activation_receipt,
    make_build_receipt,
    make_persistent_promotion_receipt,
    persistent_promotion_rollback_plan,
    rollback_plan,
    sha256_json,
    validate_activation_authority,
    validate_activation_plan,
    validate_activation_receipt,
    validate_persistent_promotion_authority,
    validate_persistent_promotion_plan,
    validate_persistent_promotion_receipt,
    validate_persistent_promotion_rollback_plan,
    validate_persistent_state_observation,
    validate_rollback_plan,
    validate_build_receipt,
    validate_build_request,
    validate_build_source_context,
)

REVISION = "a" * 40
CONTROL_DIGEST = "b" * 64
LOCK_DIGEST = "c" * 64
CLOSURE = "/nix/store/00000000000000000000000000000000-nixos-system-heim-pc-26.05"
PRIOR = "/nix/store/11111111111111111111111111111111-nixos-system-heim-pc-25.11"
SOURCE_ARTIFACT_DIGEST = "d" * 64
PRIOR_STATE_DIGEST = "e" * 64
READBACK_DIGEST = "f" * 64
PROMOTED_STATE_DIGEST = "3" * 64
PERSISTENT_STATE_READBACK_DIGEST = "4" * 64
OBSERVATION_FRESHNESS_SECONDS = 300
PROMOTION_OBSERVED_AT = "2026-09-04T08:00:10Z"
PROMOTION_NOW = "2026-09-04T08:00:20Z"
CURRENT_OBSERVED_AT = "2026-09-04T08:00:30Z"
ROLLBACK_NOW = "2026-09-04T08:00:40Z"
PROMOTION_B_OBSERVED_AT = "2026-09-04T08:01:10Z"
PROMOTION_B_NOW = "2026-09-04T08:01:20Z"
CURRENT_B_OBSERVED_AT = "2026-09-04T08:01:30Z"
ROLLBACK_B_NOW = "2026-09-04T08:01:40Z"
PERSISTENT_TARGET = "production:heim-pc-persistent"


def request(**updates):
    value = {
        "schema_version": 1,
        "kind": BUILD_REQUEST_KIND,
        "effect_class": "build",
        "repository": "heimgewebe/heim-pc",
        "source_revision": REVISION,
        "control_release_set": {"id": "control-2026-09", "digest": CONTROL_DIGEST},
        "nix_inputs": {"flake.lock": LOCK_DIGEST},
        "budgets": {
            "store_bytes": {"warning": 10_000, "hard": 20_000},
            "cache_bytes": {"warning": 1_000, "hard": 2_000},
            "runtime_seconds": {"warning": 300, "hard": 900},
        },
        "leases": ["nix-store:heim-pc", "repo:heim-pc@" + REVISION],
        "possible_effects": ["kernel", "initrd"],
        "entrypoint": list(CANONICAL_BUILD_ENTRYPOINT),
    }
    value.update(updates)
    return value


def make_receipt(build_request=None, **kwargs):
    build_request = build_request or request()
    return make_build_receipt(
        build_request,
        observed_repository=kwargs.pop("observed_repository", "heimgewebe/heim-pc"),
        observed_source_revision=kwargs.pop("observed_source_revision", REVISION),
        system_closure=kwargs.pop("system_closure", CLOSURE),
        declared_capabilities=kwargs.pop(
            "declared_capabilities",
            {"boot": {"uefi": True}, "gpu": {"nvidia": True}},
        ),
        **kwargs,
    )


def receipt():
    return make_receipt()


def authority(build_receipt=None, **updates):
    build_receipt = build_receipt or receipt()
    value = {
        "schema_version": 1,
        "kind": ACTIVATION_AUTHORITY_KIND,
        "effect_class": "activation",
        "mode": "next-boot",
        "source_revision": REVISION,
        "system_closure": CLOSURE,
        "target": "sandbox:nixos-activation-1",
        "build_receipt_sha256": sha256_json(build_receipt),
        "prior_closure": PRIOR,
        "recovery_path": "known-generation-and-rescue-medium",
        "issued_at": "2026-09-04T07:30:00Z",
        "expires_at": "2026-09-04T09:00:00Z",
    }
    value.update(updates)
    return value


def validate_authority(
    build_receipt,
    candidate,
    *,
    expected_target="sandbox:nixos-activation-1",
    now="2026-09-04T08:00:00Z",
    authority_sha256=None,
):
    return validate_activation_authority(
        build_receipt,
        candidate,
        expected_authority_sha256=authority_sha256 or sha256_json(candidate),
        expected_target=expected_target,
        now=now,
    )


def persistent_authority(build_receipt=None, **updates):
    build_receipt = build_receipt or receipt()
    value = {
        "schema_version": 2,
        "kind": PERSISTENT_PROMOTION_AUTHORITY_KIND,
        "effect_class": "persistent-promotion",
        "source_revision": REVISION,
        "source_artifact_sha256": SOURCE_ARTIFACT_DIGEST,
        "system_closure": CLOSURE,
        "target": PERSISTENT_TARGET,
        "build_receipt_sha256": sha256_json(build_receipt),
        "control_release_digest": CONTROL_DIGEST,
        "prior_closure": PRIOR,
        "prior_persistent_state_sha256": PRIOR_STATE_DIGEST,
        "recovery_path": "known-generation-and-rescue-medium",
        "issued_at": "2026-09-04T07:30:00Z",
        "expires_at": "2026-09-04T09:00:00Z",
    }
    value.update(updates)
    return value


def validate_persistent_authority(
    build_receipt,
    candidate,
    *,
    expected_target=PERSISTENT_TARGET,
    expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
    expected_prior_closure=PRIOR,
    expected_prior_persistent_state_sha256=PRIOR_STATE_DIGEST,
    now="2026-09-04T08:00:00Z",
    authority_sha256=None,
):
    return validate_persistent_promotion_authority(
        build_receipt,
        candidate,
        expected_authority_sha256=authority_sha256 or sha256_json(candidate),
        expected_target=expected_target,
        expected_source_artifact_sha256=expected_source_artifact_sha256,
        expected_prior_closure=expected_prior_closure,
        expected_prior_persistent_state_sha256=expected_prior_persistent_state_sha256,
        now=now,
    )


def state_observation(
    *,
    target=PERSISTENT_TARGET,
    system_closure=CLOSURE,
    state_sha256=PROMOTED_STATE_DIGEST,
    evidence_sha256=PERSISTENT_STATE_READBACK_DIGEST,
    observed_at=PROMOTION_OBSERVED_AT,
    freshness_seconds=OBSERVATION_FRESHNESS_SECONDS,
):
    return {
        "schema_version": 2,
        "kind": PERSISTENT_STATE_OBSERVATION_KIND,
        "target": target,
        "system_closure": system_closure,
        "persistent_state_sha256": state_sha256,
        "readback_evidence_sha256": evidence_sha256,
        "observed_at": observed_at,
        "freshness_seconds": freshness_seconds,
    }


def current_state_observation(
    *,
    system_closure=CLOSURE,
    state_sha256=PROMOTED_STATE_DIGEST,
    evidence_sha256="7" * 64,
    observed_at=CURRENT_OBSERVED_AT,
    freshness_seconds=OBSERVATION_FRESHNESS_SECONDS,
):
    return state_observation(
        system_closure=system_closure,
        state_sha256=state_sha256,
        evidence_sha256=evidence_sha256,
        observed_at=observed_at,
        freshness_seconds=freshness_seconds,
    )


def test_effect_classifier_uses_possible_effect_not_filename_or_intent() -> None:
    assert classify_effect(["package-set", "audio-userspace"]) == "normal"
    assert classify_effect(["kernel", "package-set"]) == "boot-critical"
    assert classify_effect(["luks-keyslot-mutation"]) == "destructive"
    assert classify_effect(["sounds-harmless-but-is-unknown"]) == "destructive"
    assert classify_effect(("package-set",)) == "normal"


def test_managed_build_scope_cannot_be_underdeclared_below_boot_critical() -> None:
    raw = request(possible_effects=["package-set"])
    assert classify_effect(raw["possible_effects"]) == "normal"
    assert MINIMUM_MANAGED_BUILD_SCOPE == "boot-critical"
    normalized = validate_build_request(raw)
    assert normalized["effect_scope"] == "boot-critical"
    built = make_receipt(raw)
    assert built["effect_scope"] == "boot-critical"
    assert validate_build_receipt(built) == built


def test_effect_classifier_contract_sets_are_disjoint() -> None:
    assert not (DESTRUCTIVE_EFFECTS & BOOT_CRITICAL_EFFECTS)
    assert not (DESTRUCTIVE_EFFECTS & NORMAL_EFFECTS)
    assert not (BOOT_CRITICAL_EFFECTS & NORMAL_EFFECTS)
    classifier = MANAGED_DEPLOYMENT_CONTRACT["effect_classifier"]
    assert set(classifier["destructive_effects"]) == DESTRUCTIVE_EFFECTS
    assert set(classifier["boot_critical_effects"]) == BOOT_CRITICAL_EFFECTS
    assert set(classifier["normal_effects"]) == NORMAL_EFFECTS
    assert classifier["unknown_effect"] == "destructive"


def test_build_request_binds_revision_release_inputs_budgets_leases_and_exact_adapter() -> None:
    normalized = validate_build_request(request())
    assert normalized["repository"] == "heimgewebe/heim-pc"
    assert normalized["source_revision"] == REVISION
    assert normalized["control_release_set"]["digest"] == CONTROL_DIGEST
    assert normalized["nix_inputs"] == {"flake.lock": LOCK_DIGEST}
    assert normalized["effect_scope"] == "boot-critical"
    assert normalized["leases"] == sorted(normalized["leases"])
    assert normalized["entrypoint"] == list(CANONICAL_BUILD_ENTRYPOINT)
    assert normalized["entrypoint"][2] == (
        ".#nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.config.system.build.toplevel"
    )


def test_build_request_hashes_only_canonical_contract_input_not_derived_scope() -> None:
    raw = request(possible_effects=["KERNEL", "INITRD"])
    normalized = validate_build_request(raw)
    payload = canonical_build_request_payload(raw)
    built = make_receipt(raw, declared_capabilities={"boot": {"uefi": True}})
    assert set(payload) == set(MANAGED_DEPLOYMENT_CONTRACT["build"]["request_fields"])
    assert "effect_scope" not in payload
    assert payload["possible_effects"] == ["initrd", "kernel"]
    assert built["build_request_sha256"] == sha256_json(payload)
    assert built["build_request_sha256"] != sha256_json(normalized)


def test_build_request_digest_is_semantic_canonical_json_not_raw_file_bytes() -> None:
    first = request(
        possible_effects=["KERNEL", "INITRD"],
        leases=["repo:heim-pc@" + REVISION, "nix-store:heim-pc"],
    )
    second = request(
        possible_effects=["initrd", "kernel"],
        leases=["nix-store:heim-pc", "repo:heim-pc@" + REVISION],
    )
    assert sha256_json(canonical_build_request_payload(first)) == sha256_json(
        canonical_build_request_payload(second)
    )


def test_build_source_context_requires_observed_exact_repository_and_revision() -> None:
    context = validate_build_source_context(
        request(),
        observed_repository="heimgewebe/heim-pc",
        observed_source_revision=REVISION,
    )
    assert context["kind"] == BUILD_SOURCE_CONTEXT_KIND
    assert context["source_revision"] == REVISION
    assert context["build_request_sha256"] == sha256_json(
        canonical_build_request_payload(request())
    )
    with pytest.raises(ManagedNixError, match="observed repository"):
        validate_build_source_context(
            request(),
            observed_repository="heimgewebe/other",
            observed_source_revision=REVISION,
        )
    with pytest.raises(ManagedNixError, match="observed source revision"):
        validate_build_source_context(
            request(),
            observed_repository="heimgewebe/heim-pc",
            observed_source_revision="d" * 40,
        )


def test_build_receipt_requires_and_hash_binds_observed_source_context() -> None:
    context = validate_build_source_context(
        request(),
        observed_repository="heimgewebe/heim-pc",
        observed_source_revision=REVISION,
    )
    built = receipt()
    assert built["build_source_context_sha256"] == sha256_json(context)

    with pytest.raises(ManagedNixError, match="observed repository"):
        make_receipt(observed_repository="heimgewebe/other")
    with pytest.raises(ManagedNixError, match="observed source revision"):
        make_receipt(observed_source_revision="d" * 40)


def test_build_request_rejects_mutable_or_noncanonical_identity_and_adapter() -> None:
    with pytest.raises(ManagedNixError, match="immutable"):
        validate_build_request(request(source_revision="main"))
    with pytest.raises(ManagedNixError, match="canonical owner/repository"):
        validate_build_request(request(repository="../heim-pc"))
    with pytest.raises(ManagedNixError, match="canonical owner/repository"):
        validate_build_request(request(repository="heimgewebe/heim-pc.git"))
    with pytest.raises(ManagedNixError, match="leases"):
        validate_build_request(request(leases=[]))
    for entrypoint in (
        ["nixos-rebuild", "switch"],
        [
            "nix",
            "build",
            ".#nixosConfigurations.heim-pc.config.system.build.toplevel",
            "--impure",
        ],
        ["nix", "build", ".#other"],
    ):
        with pytest.raises(ManagedNixError, match="canonical pure NixOS"):
            validate_build_request(request(entrypoint=entrypoint))


def test_build_request_rejects_noncanonical_repository_identity() -> None:
    for repository in (
        "../repo",
        "./repo",
        "owner/..",
        "owner/.",
        "/tmp/repo",
        "owner/repo.git",
    ):
        with pytest.raises(ManagedNixError, match="canonical owner/repository"):
            validate_build_request(request(repository=repository))


def test_build_request_canonicalizes_effects_without_alias_collisions() -> None:
    normalized = validate_build_request(
        request(possible_effects=["PACKAGE-SET", "audio-userspace"])
    )
    assert normalized["possible_effects"] == ["audio-userspace", "package-set"]
    with pytest.raises(ManagedNixError, match="unique after canonicalization"):
        validate_build_request(request(possible_effects=["kernel", "KERNEL"]))


def test_build_request_rejects_casefold_lease_aliases() -> None:
    with pytest.raises(ManagedNixError, match="case-folding"):
        validate_build_request(request(leases=["LEASE:X", "lease:x"]))


def test_build_request_rejects_non_strict_budget_thresholds_and_bool_integers() -> None:
    budgets = request()["budgets"]
    budgets["cache_bytes"] = {"warning": 2_000, "hard": 2_000}
    with pytest.raises(ManagedNixError, match="strictly below"):
        validate_build_request(request(budgets=budgets))

    budgets = request()["budgets"]
    budgets["runtime_seconds"] = {"warning": True, "hard": 900}
    with pytest.raises(ManagedNixError, match="strictly below"):
        validate_build_request(request(budgets=budgets))


def test_schema_version_is_strict_integer_across_request_receipt_authority_and_plan() -> None:
    for bad in (True, 1.0):
        with pytest.raises(ManagedNixError, match="must be integer 1"):
            validate_build_request(request(schema_version=bad))

        built = receipt()
        built["schema_version"] = bad
        with pytest.raises(ManagedNixError, match="must be integer 1"):
            validate_build_receipt(built)

        built = receipt()
        candidate = authority(built, schema_version=bad)
        with pytest.raises(ManagedNixError, match="must be integer 1"):
            validate_authority(built, candidate)

        built = receipt()
        plan = validate_authority(built, authority(built))
        plan["schema_version"] = bad
        with pytest.raises(ManagedNixError, match="must be integer 1"):
            validate_activation_plan(plan)


def test_destructive_or_ambiguous_effect_never_uses_managed_build_lane() -> None:
    with pytest.raises(ManagedNixError, match="separate destructive plan"):
        validate_build_request(request(possible_effects=["filesystem-create-destroy"]))
    with pytest.raises(ManagedNixError, match="separate destructive plan"):
        validate_build_request(request(possible_effects=["mystery-side-effect"]))


def test_closure_binding_rejects_traversal_short_non_nix_illegal_or_wrong_host_names() -> None:
    for bad in (
        "/nix/store/../../etc/x-nixos-system-y",
        "/nix/store/abc-nixos-system-heim-pc",
        "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-nixos-system-heim-pc-26.05",
        "/nix/store/00000000000000000000000000000000-not-a-system",
        "/nix/store/00000000000000000000000000000000-nixos-system-heim-pc-foo bar",
        "/nix/store/00000000000000000000000000000000-nixos-system-heim-pc-foo*bar",
        "/nix/store/00000000000000000000000000000000-nixos-system-heim-pc-ümlaut",
        "/nix/store/00000000000000000000000000000000-nixos-system-other-26.05",
        "/nix/store/00000000000000000000000000000000-nixos-system-heim-pc-",
    ):
        with pytest.raises(ManagedNixError, match="canonical immutable"):
            make_receipt(system_closure=bad, declared_capabilities={"boot": {"uefi": True}})


def test_successful_build_receipt_binds_exact_closure_and_does_not_authorize_activation() -> None:
    built = receipt()
    assert built["kind"] == "heim_pc.nixos_build_receipt"
    assert built["system_closure"] == CLOSURE
    assert built["source_revision"] == REVISION
    assert built["control_release_set"]["digest"] == CONTROL_DIGEST
    assert built["possible_effects"] == ["initrd", "kernel"]
    assert built["activation_authorized"] is False
    assert len(built["build_request_sha256"]) == 64
    assert len(built["build_source_context_sha256"]) == 64
    assert validate_build_receipt(built) == built


def test_build_receipt_revalidates_budgets_exact_shape_and_effect_scope() -> None:
    built = receipt()
    built["budgets"] = {"store_bytes": {"warning": 1, "hard": 2}}
    with pytest.raises(ManagedNixError, match="must define"):
        validate_build_receipt(built)

    built = receipt()
    built["surprise"] = True
    with pytest.raises(ManagedNixError, match="fields mismatch"):
        validate_build_receipt(built)

    built = make_receipt(request(possible_effects=["package-set"]))
    built["effect_scope"] = "normal"
    with pytest.raises(ManagedNixError, match="effect_scope"):
        validate_build_receipt(built)

    built = receipt()
    built["possible_effects"] = ["mystery-side-effect"]
    with pytest.raises(ManagedNixError, match="destructive or ambiguous"):
        validate_build_receipt(built)

    built = receipt()
    built["build_source_context_sha256"] = "bad"
    with pytest.raises(ManagedNixError, match="build_source_context_sha256"):
        validate_build_receipt(built)


def test_activation_accepts_only_externally_bound_receipt_authority() -> None:
    built = receipt()
    candidate = authority(built)
    plan = validate_authority(built, candidate)
    assert plan["system_closure"] == CLOSURE
    assert plan["source_revision"] == REVISION
    assert plan["source_reevaluation_allowed"] is False
    assert plan["broad_root_shell_allowed"] is False
    assert plan["authority_sha256"] == sha256_json(candidate)
    assert plan["executor_authority"] == "successor-task-typed-activation-only"
    assert plan["issued_at"] == candidate["issued_at"]
    assert plan["expires_at"] == candidate["expires_at"]
    assert validate_activation_plan(plan) == plan


def test_self_asserted_review_flag_is_not_an_authority_surface() -> None:
    built = receipt()
    candidate = authority(built, reviewed=True)
    with pytest.raises(ManagedNixError, match="fields mismatch"):
        validate_activation_authority(
            built,
            candidate,
            expected_authority_sha256=sha256_json(candidate),
            expected_target="sandbox:nixos-activation-1",
            now="2026-09-04T08:00:00Z",
        )


def test_activation_authority_rejects_noncanonical_strings_before_digest_use() -> None:
    built = receipt()
    candidate = authority(built, target=" sandbox:nixos-activation-1 ")
    with pytest.raises(ManagedNixError, match="must already be canonical"):
        validate_authority(built, candidate)

    candidate = authority(built, recovery_path=" rescue ")
    with pytest.raises(ManagedNixError, match="must already be canonical"):
        validate_authority(built, candidate)


def test_activation_requires_external_digest_binding_and_fresh_bounded_authority() -> None:
    built = receipt()
    candidate = authority(built)
    with pytest.raises(ManagedNixError, match="externally bound review authority"):
        validate_authority(built, candidate, authority_sha256="f" * 64)

    expired = authority(built, expires_at="2026-09-04T07:00:00Z")
    with pytest.raises(ManagedNixError, match="expires_at must be after issued_at"):
        validate_authority(built, expired)

    expired = authority(built, expires_at="2026-09-04T08:00:00Z")
    with pytest.raises(ManagedNixError, match="expired"):
        validate_authority(built, expired)

    future = authority(
        built,
        issued_at="2026-09-04T08:30:00Z",
        expires_at="2026-09-04T09:00:00Z",
    )
    with pytest.raises(ManagedNixError, match="not yet valid"):
        validate_authority(built, future)

    too_long = authority(
        built,
        issued_at="2026-09-04T06:00:00Z",
        expires_at="2026-09-04T09:00:01Z",
    )
    assert MAX_AUTHORITY_LIFETIME_SECONDS == 7200
    with pytest.raises(ManagedNixError, match="lifetime exceeds"):
        validate_authority(built, too_long)


def test_activation_plan_execution_revalidates_fresh_authority_receipt_target_and_clock() -> None:
    built = receipt()
    candidate = authority(built)
    plan = validate_authority(built, candidate)
    assert authorize_activation_plan_execution(
        built,
        candidate,
        plan,
        expected_authority_sha256=sha256_json(candidate),
        expected_target="sandbox:nixos-activation-1",
        now="2026-09-04T08:00:00Z",
    ) == plan

    with pytest.raises(ManagedNixError, match="expired"):
        authorize_activation_plan_execution(
            built,
            candidate,
            plan,
            expected_authority_sha256=sha256_json(candidate),
            expected_target="sandbox:nixos-activation-1",
            now="2026-09-04T09:00:00Z",
        )
    with pytest.raises(ManagedNixError, match="reserved target"):
        authorize_activation_plan_execution(
            built,
            candidate,
            plan,
            expected_authority_sha256=sha256_json(candidate),
            expected_target="sandbox:other",
            now="2026-09-04T08:00:00Z",
        )

    drifted = dict(plan)
    drifted["recovery_path"] = "other-rescue"
    with pytest.raises(ManagedNixError, match="does not match fresh"):
        authorize_activation_plan_execution(
            built,
            candidate,
            drifted,
            expected_authority_sha256=sha256_json(candidate),
            expected_target="sandbox:nixos-activation-1",
            now="2026-09-04T08:00:00Z",
        )


def test_underdeclared_normal_build_still_cannot_skip_to_persistent_activation() -> None:
    built = make_receipt(request(possible_effects=["package-set"]))
    candidate = authority(built, mode="persistent")
    with pytest.raises(ManagedNixError, match="mode is invalid"):
        validate_authority(built, candidate)


def test_boot_critical_build_cannot_skip_directly_to_persistent_activation() -> None:
    built = receipt()
    candidate = authority(built, mode="persistent")
    with pytest.raises(ManagedNixError, match="mode is invalid"):
        validate_authority(built, candidate)


def test_v1_plan_and_receipt_reject_unsupported_persistent_mode() -> None:
    built = receipt()
    plan = validate_authority(built, authority(built))
    forged_plan = dict(plan)
    forged_plan["mode"] = "persistent"
    with pytest.raises(ManagedNixError, match="mode is invalid"):
        validate_activation_plan(forged_plan)
    with pytest.raises(ManagedNixError, match="mode is invalid"):
        make_activation_receipt(
            forged_plan,
            live_closure=CLOSURE,
            readback_evidence_sha256="f" * 64,
        )

    valid_receipt = make_activation_receipt(
        plan,
        live_closure=CLOSURE,
        readback_evidence_sha256="f" * 64,
    )
    forged_receipt = dict(valid_receipt)
    forged_receipt["mode"] = "persistent"
    with pytest.raises(ManagedNixError, match="mode is invalid"):
        validate_activation_receipt(forged_receipt)


def test_activation_fails_before_effect_on_closure_source_target_or_receipt_mismatch() -> None:
    built = receipt()
    cases = [
        (
            authority(
                built,
                system_closure=(
                    "/nix/store/22222222222222222222222222222222-"
                    "nixos-system-heim-pc-other"
                ),
            ),
            "closure",
        ),
        (authority(built, source_revision="d" * 40), "source revision"),
        (authority(built, target="production:heim-pc"), "target"),
        (authority(built, build_receipt_sha256="e" * 64), "build receipt"),
    ]
    for candidate, message in cases:
        with pytest.raises(ManagedNixError, match=message):
            validate_authority(built, candidate)


def test_activation_helpers_reject_partial_forged_or_drifted_plans() -> None:
    partial = {"kind": ACTIVATION_PLAN_KIND}
    with pytest.raises(ManagedNixError, match="fields mismatch"):
        make_activation_receipt(
            partial,
            live_closure=CLOSURE,
            readback_evidence_sha256="f" * 64,
        )
    with pytest.raises(ManagedNixError, match="fields mismatch"):
        rollback_plan(partial)

    built = receipt()
    plan = validate_authority(built, authority(built))
    plan["source_reevaluation_allowed"] = True
    with pytest.raises(ManagedNixError, match="forbid source reevaluation"):
        rollback_plan(plan)

    plan = validate_authority(built, authority(built))
    plan["executor_authority"] = "caller"
    with pytest.raises(ManagedNixError, match="executor authority"):
        make_activation_receipt(
            plan,
            live_closure=CLOSURE,
            readback_evidence_sha256="f" * 64,
        )

    plan = validate_authority(built, authority(built))
    plan["expires_at"] = "2026-09-04T11:00:00Z"
    with pytest.raises(ManagedNixError, match="lifetime exceeds"):
        validate_activation_plan(plan)


def test_activation_receipt_requires_independent_live_closure_readback() -> None:
    built = receipt()
    candidate = authority(built)
    plan = validate_authority(built, candidate)
    result = make_activation_receipt(
        plan,
        live_closure=CLOSURE,
        readback_evidence_sha256="f" * 64,
    )
    assert result["kind"] == "heim_pc.nixos_activation_receipt"
    assert result["live_closure"] == result["system_closure"] == CLOSURE
    assert result["source_reevaluation_used"] is False

    with pytest.raises(ManagedNixError, match="live closure"):
        make_activation_receipt(
            plan,
            live_closure=(
                "/nix/store/22222222222222222222222222222222-"
                "nixos-system-heim-pc-other"
            ),
            readback_evidence_sha256="f" * 64,
        )


def test_rollback_is_bound_to_prior_closure_without_source_reevaluation() -> None:
    built = receipt()
    candidate = authority(built)
    plan = validate_authority(built, candidate)
    rollback = rollback_plan(plan)
    assert rollback["system_closure"] == PRIOR
    assert rollback["source_reevaluation_allowed"] is False


def test_cli_semantic_validation_error_is_compact_without_argparse_usage(
    tmp_path: Path,
) -> None:
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(request(source_revision="main")), encoding="utf-8")
    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    completed = subprocess.run(
        [sys.executable, str(script), "validate-build-request", str(request_path)],
        cwd=Path(__file__).parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 1
    assert "managed-nix validation error:" in completed.stderr
    assert "usage:" not in completed.stderr.lower()
    assert completed.stdout == ""


def test_cli_contract_error_is_compact_without_traceback(tmp_path: Path) -> None:
    root = tmp_path / "copy"
    script_dir = root / "scripts"
    contract_dir = root / "nixos" / "deployment"
    script_dir.mkdir(parents=True)
    contract_dir.mkdir(parents=True)
    source_script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    shutil.copy2(source_script, script_dir / "managed_nix.py")
    (contract_dir / "contract-v1.json").write_text("{}", encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, str(script_dir / "managed_nix.py"), "--help"],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 1
    assert "managed-nix contract error:" in completed.stderr
    assert "Traceback" not in completed.stderr


def test_cli_can_emit_canonical_json_for_hash_sensitive_automation(tmp_path: Path) -> None:
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(request()), encoding="utf-8")
    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(script),
            "--canonical-json",
            "validate-build-request",
            str(request_path),
        ],
        cwd=Path(__file__).parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0
    assert completed.stderr == ""
    assert completed.stdout == json.dumps(
        validate_build_request(request()),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ) + "\n"


def test_contract_loader_rejects_v1_semantic_policy_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contract_path = tmp_path / "contract-v1.json"
    monkeypatch.setattr(managed_nix, "_CONTRACT_PATH", contract_path)

    cases = [
        (("closure", "nix_base32_alphabet"), "0123456789abcdfghijklmnpqrsvwxye", "nix_base32_alphabet"),
        (("build", "canonical_entrypoint"), ["nixos-rebuild", "switch"], "canonical_entrypoint"),
        (("build", "effect_class"), "activation", "build.effect_class"),
        (("activation", "allowed_modes"), ["test", "next-boot", "persistent"], "allowed_modes"),
        (("activation", "executor_authority"), "caller", "executor_authority"),
        (("activation", "max_authority_lifetime_seconds"), 86_400, "max_authority_lifetime_seconds"),
        (("activation", "runtime_proof_task"), "HEIM-PC-NIXOS-MIGRATION-V1-T999", "runtime_proof_task"),
        (("execution_context", "build_context_kind"), "caller_context", "build_context_kind"),
    ]
    for path, replacement, error_fragment in cases:
        candidate = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
        target = candidate
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = replacement
        contract_path.write_text(json.dumps(candidate), encoding="utf-8")
        with pytest.raises(RuntimeError, match=error_fragment):
            managed_nix._load_managed_contract()


def test_contract_loader_rejects_effect_reclassification_or_inventory_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contract_path = tmp_path / "contract-v1.json"
    monkeypatch.setattr(managed_nix, "_CONTRACT_PATH", contract_path)

    candidates = []

    firmware_normal = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
    firmware_normal["effect_classifier"]["destructive_effects"].remove("firmware-flash")
    firmware_normal["effect_classifier"]["normal_effects"].append("firmware-flash")
    candidates.append((firmware_normal, "destructive_effects"))

    kernel_normal = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
    kernel_normal["effect_classifier"]["boot_critical_effects"].remove("kernel")
    kernel_normal["effect_classifier"]["normal_effects"].append("kernel")
    candidates.append((kernel_normal, "boot_critical_effects"))

    added_normal = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
    added_normal["effect_classifier"]["normal_effects"].append("new-normal-effect")
    candidates.append((added_normal, "normal_effects"))

    removed_destructive = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
    removed_destructive["effect_classifier"]["destructive_effects"].remove(
        "filesystem-create-destroy"
    )
    candidates.append((removed_destructive, "destructive_effects"))

    for candidate, error_fragment in candidates:
        contract_path.write_text(json.dumps(candidate), encoding="utf-8")
        with pytest.raises(RuntimeError, match=error_fragment):
            managed_nix._load_managed_contract()


def test_contract_file_is_runtime_source_and_keeps_t012_implementation_only() -> None:
    contract_path = Path(__file__).parents[1] / "nixos" / "deployment" / "contract-v1.json"
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    assert contract == MANAGED_DEPLOYMENT_CONTRACT
    assert contract["build"]["canonical_entrypoint"] == list(CANONICAL_BUILD_ENTRYPOINT)
    assert set(contract["build"]["receipt_fields"]) == set(
        contract["build"]["receipt_requires"]
    )
    assert "build_source_context_sha256" in contract["build"]["receipt_fields"]
    assert contract["build"]["request_digest_semantics"] == "canonical-validated-input-v1"
    assert contract["build"]["request_digest_excludes_derived_fields"] == ["effect_scope"]
    assert contract["activation"]["requires_external_authority_sha256"] is True
    assert contract["activation"]["self_asserted_review_flag_allowed"] is False
    assert contract["activation"]["runtime_executor_implemented_here"] is False
    assert contract["activation"]["runtime_proof_task"] == "HEIM-PC-NIXOS-MIGRATION-V1-T004"
    assert contract["activation"]["requires_independent_live_closure_readback"] is True
    assert contract["effect_classifier"]["minimum_managed_build_scope"] == "boot-critical"
    assert "issued_at" in contract["activation"]["plan_fields"]
    assert "expires_at" in contract["activation"]["plan_fields"]
    assert contract["execution_context"] == {
        "build_context_kind": "heim_pc.nixos_build_source_context",
        "build_context_fields": [
            "schema_version",
            "kind",
            "repository",
            "source_revision",
            "build_request_sha256",
        ],
        "build_repository_must_match_observed_repository": True,
        "build_source_revision_must_match_observed_checkout": True,
        "build_receipt_must_bind_source_context_sha256": True,
        "activation_target_must_come_from_reserved_runtime_target": True,
        "current_time_must_come_from_trusted_runtime_clock": True,
        "activation_plan_execution_requires_fresh_authority_window": True,
        "caller_supplied_values_are_authority": False,
    }
    assert contract["implementation_boundary"] == {
        "live_activation": False,
        "service_restart": False,
        "runtime_rollback": False,
        "production_storage_mutation": False,
        "efi_mutation": False,
        "secure_boot_mutation": False,
        "firmware_mutation": False,
        "reboot": False,
    }

def test_managed_revision_contract_matches_nix_provenance_guard_at_40_hex() -> None:
    with pytest.raises(ManagedNixError, match="40-character"):
        validate_build_request(request(source_revision="a" * 64))
    with pytest.raises(ManagedNixError, match="40-character"):
        validate_build_source_context(
            request(),
            observed_repository="heimgewebe/heim-pc",
            observed_source_revision="a" * 64,
        )


def test_activation_receipt_is_exactly_schema_bound_and_revalidated() -> None:
    built = receipt()
    plan = validate_authority(built, authority(built))
    result = make_activation_receipt(
        plan,
        live_closure=CLOSURE,
        readback_evidence_sha256="f" * 64,
    )
    contract = MANAGED_DEPLOYMENT_CONTRACT["activation"]
    assert set(result) == set(contract["receipt_fields"])
    assert set(contract["receipt_fields"]) == set(contract["receipt_requires"])
    assert validate_activation_receipt(result) == result

    forged = dict(result)
    forged["surprise"] = True
    with pytest.raises(ManagedNixError, match="fields mismatch"):
        validate_activation_receipt(forged)

    drifted = dict(result)
    drifted["live_closure"] = PRIOR
    with pytest.raises(ManagedNixError, match="live closure"):
        validate_activation_receipt(drifted)

    reevaluated = dict(result)
    reevaluated["source_reevaluation_used"] = True
    with pytest.raises(ManagedNixError, match="reevaluation"):
        validate_activation_receipt(reevaluated)


def test_rollback_plan_is_exactly_schema_bound_and_revalidated() -> None:
    built = receipt()
    plan = validate_authority(built, authority(built))
    result = rollback_plan(plan)
    contract = MANAGED_DEPLOYMENT_CONTRACT["rollback"]
    assert result["kind"] == contract["plan_kind"]
    assert set(result) == set(contract["plan_fields"])
    assert validate_rollback_plan(result) == result

    forged = dict(result)
    forged["surprise"] = True
    with pytest.raises(ManagedNixError, match="fields mismatch"):
        validate_rollback_plan(forged)

    reevaluating = dict(result)
    reevaluating["source_reevaluation_allowed"] = True
    with pytest.raises(ManagedNixError, match="forbid source reevaluation"):
        validate_rollback_plan(reevaluating)


def test_contract_loader_rejects_activation_receipt_or_rollback_schema_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contract_path = tmp_path / "contract-v1.json"
    monkeypatch.setattr(managed_nix, "_CONTRACT_PATH", contract_path)

    receipt_drift = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
    receipt_drift["activation"]["receipt_fields"].append("caller_authorized")
    receipt_drift["activation"]["receipt_requires"].append("caller_authorized")
    contract_path.write_text(json.dumps(receipt_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="receipt_fields"):
        managed_nix._load_managed_contract()

    rollback_drift = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
    rollback_drift["rollback"]["plan_fields"].append("source_revision")
    contract_path.write_text(json.dumps(rollback_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="rollback.plan_fields"):
        managed_nix._load_managed_contract()


def test_next_boot_activation_mode_is_reachable_under_current_managed_floor() -> None:
    built = receipt()
    assert built["effect_scope"] == "boot-critical"
    plan = validate_authority(built, authority(built, mode="next-boot"))
    assert plan["mode"] == "next-boot"
    assert validate_activation_plan(plan) == plan
    result = make_activation_receipt(
        plan, live_closure=CLOSURE, readback_evidence_sha256="f" * 64
    )
    assert validate_activation_receipt(result)["mode"] == "next-boot"


def test_current_managed_floor_rejects_test_even_for_normal_declared_effects() -> None:
    built = make_receipt(build_request=request(possible_effects=["package-set"]))
    assert classify_effect(built["possible_effects"]) == "normal"
    assert built["effect_scope"] == "boot-critical"
    candidate = authority(built, mode="test")
    with pytest.raises(
        ManagedNixError,
        match="boot-critical activation requires the next-boot path",
    ):
        validate_authority(built, candidate)


def test_persistent_promotion_v2_is_additive_and_v1_modes_remain_unchanged() -> None:
    assert MANAGED_DEPLOYMENT_CONTRACT["activation"]["allowed_modes"] == [
        "test",
        "next-boot",
    ]
    assert PERSISTENT_PROMOTION_CONTRACT["schema_version"] == 2
    assert PERSISTENT_PROMOTION_CONTRACT["effect_class"] == "persistent-promotion"
    assert PERSISTENT_PROMOTION_CONTRACT["runtime_executor_implemented_here"] is False
    assert PERSISTENT_PROMOTION_CONTRACT["runtime_proof_separate"] is True
    assert PERSISTENT_PROMOTION_CONTRACT["requires_exact_promotion_receipt"] is True
    assert PERSISTENT_PROMOTION_CONTRACT["requires_current_promoted_closure"] is True
    assert (
        PERSISTENT_PROMOTION_CONTRACT["persistent_state_observation_max_age_seconds"]
        == 300
    )
    assert (
        PERSISTENT_PROMOTION_CONTRACT[
            "persistent_state_observation_future_skew_seconds"
        ]
        == 60
    )
    assert (
        PERSISTENT_PROMOTION_CONTRACT[
            "requires_exact_current_persistent_state_observation"
        ]
        is True
    )
    assert (
        PERSISTENT_PROMOTION_CONTRACT[
            "requires_current_observation_strictly_newer_than_promotion"
        ]
        is True
    )
    assert (
        PERSISTENT_PROMOTION_CONTRACT[
            "requires_independent_promoted_persistent_state_readback"
        ]
        is True
    )
    assert (
        PERSISTENT_PROMOTION_CONTRACT["requires_current_promoted_persistent_state"]
        is True
    )
    assert PERSISTENT_PROMOTION_CONTRACT["source_reevaluation_allowed"] is False
    assert PERSISTENT_PROMOTION_CONTRACT["branch_resolution_allowed"] is False
    assert PERSISTENT_PROMOTION_CONTRACT["lock_resolution_allowed"] is False
    assert PERSISTENT_PROMOTION_CONTRACT["remote_input_resolution_allowed"] is False


def test_persistent_promotion_v2_binds_exact_receipt_source_state_and_readback() -> (
    None
):
    built = receipt()
    candidate = persistent_authority(built)
    plan = validate_persistent_authority(built, candidate)

    assert plan["source_revision"] == REVISION
    assert plan["source_artifact_sha256"] == SOURCE_ARTIFACT_DIGEST
    assert plan["system_closure"] == CLOSURE
    assert plan["build_receipt_sha256"] == sha256_json(built)
    assert plan["control_release_digest"] == CONTROL_DIGEST
    assert plan["prior_closure"] == PRIOR
    assert plan["prior_persistent_state_sha256"] == PRIOR_STATE_DIGEST
    assert plan["source_reevaluation_allowed"] is False
    assert plan["branch_resolution_allowed"] is False
    assert plan["lock_resolution_allowed"] is False
    assert plan["remote_input_resolution_allowed"] is False
    assert validate_persistent_promotion_plan(plan) == plan

    assert (
        authorize_persistent_promotion_execution(
            built,
            candidate,
            plan,
            expected_authority_sha256=sha256_json(candidate),
            expected_target=PERSISTENT_TARGET,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            expected_prior_closure=PRIOR,
            expected_prior_persistent_state_sha256=PRIOR_STATE_DIGEST,
            now="2026-09-04T08:00:00Z",
        )
        == plan
    )

    promoted_observation = state_observation()
    assert (
        validate_persistent_state_observation(promoted_observation, now=PROMOTION_NOW)
        == promoted_observation
    )
    result = make_persistent_promotion_receipt(
        plan,
        persistent_state_observation=promoted_observation,
        live_closure=CLOSURE,
        readback_evidence_sha256=READBACK_DIGEST,
        now=PROMOTION_NOW,
    )
    assert result["live_closure"] == result["system_closure"] == CLOSURE
    assert result["promoted_persistent_state_sha256"] == PROMOTED_STATE_DIGEST
    assert result["promoted_persistent_state_observation_sha256"] == sha256_json(
        promoted_observation
    )
    assert (
        result["persistent_state_readback_evidence_sha256"]
        == PERSISTENT_STATE_READBACK_DIGEST
    )
    assert result["promoted_persistent_state_observed_at"] == PROMOTION_OBSERVED_AT
    assert (
        result["promoted_persistent_state_freshness_seconds"]
        == OBSERVATION_FRESHNESS_SECONDS
    )
    assert result["source_reevaluation_used"] is False
    assert validate_persistent_promotion_receipt(result) == result

    rollback = persistent_promotion_rollback_plan(
        result,
        expected_current_promotion_receipt_sha256=sha256_json(result),
        expected_current_closure=CLOSURE,
        current_persistent_state_observation=current_state_observation(),
        expected_current_persistent_state_observation_sha256=sha256_json(
            current_state_observation()
        ),
        now=ROLLBACK_NOW,
    )
    assert rollback["promotion_receipt_sha256"] == sha256_json(result)
    assert rollback["promoted_closure"] == CLOSURE
    assert rollback["promoted_persistent_state_sha256"] == PROMOTED_STATE_DIGEST
    assert rollback["system_closure"] == PRIOR
    assert rollback["readback_evidence_sha256"] == READBACK_DIGEST
    assert (
        rollback["persistent_state_readback_evidence_sha256"]
        == PERSISTENT_STATE_READBACK_DIGEST
    )
    assert rollback["authority_sha256"] == plan["authority_sha256"]
    assert rollback["prior_persistent_state_sha256"] == PRIOR_STATE_DIGEST
    assert rollback["source_reevaluation_allowed"] is False
    assert (
        validate_persistent_promotion_rollback_plan(
            rollback,
            promotion_receipt=result,
            expected_current_promotion_receipt_sha256=sha256_json(result),
            expected_current_closure=CLOSURE,
            current_persistent_state_observation=current_state_observation(),
            expected_current_persistent_state_observation_sha256=sha256_json(
                current_state_observation()
            ),
            now=ROLLBACK_NOW,
        )
        == rollback
    )


@pytest.mark.parametrize(
    ("candidate_update", "validator_update", "message"),
    [
        ({"source_revision": "d" * 40}, {}, "source revision"),
        ({}, {"expected_source_artifact_sha256": "a" * 64}, "source artifact"),
        (
            {
                "system_closure": (
                    "/nix/store/22222222222222222222222222222222-"
                    "nixos-system-heim-pc-other"
                )
            },
            {},
            "closure",
        ),
        ({"build_receipt_sha256": "a" * 64}, {}, "build receipt"),
        ({"control_release_digest": "a" * 64}, {}, "control release"),
        ({}, {"expected_target": "production:other"}, "target"),
        (
            {},
            {
                "expected_prior_closure": (
                    "/nix/store/22222222222222222222222222222222-"
                    "nixos-system-heim-pc-other"
                )
            },
            "prior closure",
        ),
        (
            {},
            {"expected_prior_persistent_state_sha256": "a" * 64},
            "prior persistent state",
        ),
    ],
)
def test_persistent_promotion_v2_rejects_mismatched_bindings_before_effect(
    candidate_update: dict[str, str],
    validator_update: dict[str, str],
    message: str,
) -> None:
    built = receipt()
    candidate = persistent_authority(built, **candidate_update)
    with pytest.raises(ManagedNixError, match=message):
        validate_persistent_authority(
            built,
            candidate,
            authority_sha256=sha256_json(candidate),
            **validator_update,
        )


def test_persistent_promotion_v2_rejects_stale_authority_and_drifted_plan() -> None:
    built = receipt()
    stale = persistent_authority(
        built,
        issued_at="2026-09-04T05:00:00Z",
        expires_at="2026-09-04T06:00:00Z",
    )
    with pytest.raises(ManagedNixError, match="expired"):
        validate_persistent_authority(
            built,
            stale,
            authority_sha256=sha256_json(stale),
        )

    candidate = persistent_authority(built)
    plan = validate_persistent_authority(built, candidate)
    drifted = dict(plan)
    drifted["source_artifact_sha256"] = "a" * 64
    with pytest.raises(ManagedNixError, match="fresh externally bound authority"):
        authorize_persistent_promotion_execution(
            built,
            candidate,
            drifted,
            expected_authority_sha256=sha256_json(candidate),
            expected_target=PERSISTENT_TARGET,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            expected_prior_closure=PRIOR,
            expected_prior_persistent_state_sha256=PRIOR_STATE_DIGEST,
            now="2026-09-04T08:00:00Z",
        )


def test_persistent_promotion_v2_receipt_and_rollback_fail_closed() -> None:
    built = receipt()
    plan = validate_persistent_authority(built, persistent_authority(built))

    with pytest.raises(ManagedNixError, match="live closure"):
        make_persistent_promotion_receipt(
            plan,
            live_closure=PRIOR,
            persistent_state_observation=state_observation(),
            readback_evidence_sha256=READBACK_DIGEST,
            now=PROMOTION_NOW,
        )

    with pytest.raises(ManagedNixError, match="persistent state"):
        make_persistent_promotion_receipt(
            plan,
            live_closure=CLOSURE,
            persistent_state_observation=state_observation(
                state_sha256=PRIOR_STATE_DIGEST
            ),
            readback_evidence_sha256=READBACK_DIGEST,
            now=PROMOTION_NOW,
        )

    with pytest.raises(ManagedNixError, match="observation closure"):
        make_persistent_promotion_receipt(
            plan,
            persistent_state_observation=state_observation(
                system_closure=PRIOR,
                state_sha256="a" * 64,
            ),
            live_closure=CLOSURE,
            readback_evidence_sha256=READBACK_DIGEST,
            now=PROMOTION_NOW,
        )

    good = make_persistent_promotion_receipt(
        plan,
        live_closure=CLOSURE,
        persistent_state_observation=state_observation(),
        readback_evidence_sha256=READBACK_DIGEST,
        now=PROMOTION_NOW,
    )
    reevaluated = dict(good)
    reevaluated["source_reevaluation_used"] = True
    with pytest.raises(ManagedNixError, match="reevaluation"):
        validate_persistent_promotion_receipt(reevaluated)

    rollback = persistent_promotion_rollback_plan(
        good,
        expected_current_promotion_receipt_sha256=sha256_json(good),
        expected_current_closure=CLOSURE,
        current_persistent_state_observation=current_state_observation(),
        expected_current_persistent_state_observation_sha256=sha256_json(
            current_state_observation()
        ),
        now=ROLLBACK_NOW,
    )
    with pytest.raises(ManagedNixError, match="persistent state"):
        persistent_promotion_rollback_plan(
            good,
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            current_persistent_state_observation=current_state_observation(
                state_sha256="a" * 64
            ),
            expected_current_persistent_state_observation_sha256=sha256_json(
                current_state_observation(state_sha256="a" * 64)
            ),
            now=ROLLBACK_NOW,
        )

    with pytest.raises(ManagedNixError, match="strictly newer"):
        persistent_promotion_rollback_plan(
            good,
            current_persistent_state_observation=state_observation(),
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            expected_current_persistent_state_observation_sha256=sha256_json(
                state_observation()
            ),
            now=ROLLBACK_NOW,
        )

    stale_current = current_state_observation(observed_at="2026-09-04T07:50:00Z")
    with pytest.raises(ManagedNixError, match="stale"):
        persistent_promotion_rollback_plan(
            good,
            current_persistent_state_observation=stale_current,
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            expected_current_persistent_state_observation_sha256=sha256_json(
                stale_current
            ),
            now=ROLLBACK_NOW,
        )

    future_current = current_state_observation(observed_at="2026-09-04T08:02:00Z")
    with pytest.raises(ManagedNixError, match="future"):
        persistent_promotion_rollback_plan(
            good,
            current_persistent_state_observation=future_current,
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            expected_current_persistent_state_observation_sha256=sha256_json(
                future_current
            ),
            now=ROLLBACK_NOW,
        )

    with pytest.raises(ManagedNixError, match="externally bound current observation"):
        persistent_promotion_rollback_plan(
            good,
            current_persistent_state_observation=current_state_observation(),
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            expected_current_persistent_state_observation_sha256="8" * 64,
            now=ROLLBACK_NOW,
        )

    with pytest.raises(ManagedNixError, match="freshness_seconds"):
        make_persistent_promotion_receipt(
            plan,
            persistent_state_observation=state_observation(
                freshness_seconds=OBSERVATION_FRESHNESS_SECONDS + 1
            ),
            live_closure=CLOSURE,
            readback_evidence_sha256=READBACK_DIGEST,
            now=PROMOTION_NOW,
        )

    one_second_current = current_state_observation(freshness_seconds=1)
    one_second_rollback = persistent_promotion_rollback_plan(
        good,
        current_persistent_state_observation=one_second_current,
        expected_current_promotion_receipt_sha256=sha256_json(good),
        expected_current_closure=CLOSURE,
        expected_current_persistent_state_observation_sha256=sha256_json(
            one_second_current
        ),
        now=CURRENT_OBSERVED_AT,
    )
    forged_boolean_freshness = dict(one_second_rollback)
    forged_boolean_freshness["current_persistent_state_freshness_seconds"] = True
    with pytest.raises(
        ManagedNixError,
        match="current observation freshness_seconds",
    ):
        validate_persistent_promotion_rollback_plan(
            forged_boolean_freshness,
            promotion_receipt=good,
            current_persistent_state_observation=one_second_current,
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            expected_current_persistent_state_observation_sha256=sha256_json(
                one_second_current
            ),
            now=CURRENT_OBSERVED_AT,
        )

    forged = dict(rollback)
    forged["source_reevaluation_allowed"] = True
    with pytest.raises(ManagedNixError, match="forbid source reevaluation"):
        validate_persistent_promotion_rollback_plan(
            forged,
            promotion_receipt=good,
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            current_persistent_state_observation=current_state_observation(),
            expected_current_persistent_state_observation_sha256=sha256_json(
                current_state_observation()
            ),
            now=ROLLBACK_NOW,
        )

    forged_binding = dict(rollback)
    forged_binding["readback_evidence_sha256"] = "a" * 64
    with pytest.raises(ManagedNixError, match="readback_evidence_sha256"):
        validate_persistent_promotion_rollback_plan(
            forged_binding,
            promotion_receipt=good,
            expected_current_promotion_receipt_sha256=sha256_json(good),
            expected_current_closure=CLOSURE,
            current_persistent_state_observation=current_state_observation(),
            expected_current_persistent_state_observation_sha256=sha256_json(
                current_state_observation()
            ),
            now=ROLLBACK_NOW,
        )


def test_persistent_promotion_v2_rejects_rollback_from_stale_receipt_after_later_promotion() -> (
    None
):
    built_a = receipt()
    plan_a = validate_persistent_authority(built_a, persistent_authority(built_a))
    receipt_a = make_persistent_promotion_receipt(
        plan_a,
        live_closure=CLOSURE,
        persistent_state_observation=state_observation(),
        readback_evidence_sha256=READBACK_DIGEST,
        now=PROMOTION_NOW,
    )

    closure_b = (
        "/nix/store/22222222222222222222222222222222-nixos-system-heim-pc-26.05-b"
    )
    state_b = PROMOTED_STATE_DIGEST
    promoted_state_b = "5" * 64
    readback_b = "2" * 64
    persistent_readback_b = "6" * 64
    built_b = make_receipt(system_closure=closure_b)
    authority_b = persistent_authority(
        built_b,
        system_closure=closure_b,
        prior_closure=CLOSURE,
        prior_persistent_state_sha256=state_b,
    )
    plan_b = validate_persistent_authority(
        built_b,
        authority_b,
        expected_prior_closure=CLOSURE,
        expected_prior_persistent_state_sha256=state_b,
    )
    receipt_b = make_persistent_promotion_receipt(
        plan_b,
        live_closure=closure_b,
        persistent_state_observation=state_observation(
            system_closure=closure_b,
            state_sha256=promoted_state_b,
            evidence_sha256=persistent_readback_b,
            observed_at=PROMOTION_B_OBSERVED_AT,
        ),
        readback_evidence_sha256=readback_b,
        now=PROMOTION_B_NOW,
    )

    with pytest.raises(ManagedNixError, match="stale relative to current promotion"):
        persistent_promotion_rollback_plan(
            receipt_a,
            expected_current_promotion_receipt_sha256=sha256_json(receipt_b),
            expected_current_closure=closure_b,
            current_persistent_state_observation=current_state_observation(
                system_closure=closure_b,
                state_sha256=promoted_state_b,
                evidence_sha256="7" * 64,
                observed_at=CURRENT_B_OBSERVED_AT,
            ),
            expected_current_persistent_state_observation_sha256=sha256_json(
                current_state_observation(
                    system_closure=closure_b,
                    state_sha256=promoted_state_b,
                    evidence_sha256="7" * 64,
                    observed_at=CURRENT_B_OBSERVED_AT,
                )
            ),
            now=ROLLBACK_B_NOW,
        )

    rollback_b = persistent_promotion_rollback_plan(
        receipt_b,
        expected_current_promotion_receipt_sha256=sha256_json(receipt_b),
        expected_current_closure=closure_b,
        current_persistent_state_observation=current_state_observation(
            system_closure=closure_b,
            state_sha256=promoted_state_b,
            evidence_sha256="7" * 64,
            observed_at=CURRENT_B_OBSERVED_AT,
        ),
        expected_current_persistent_state_observation_sha256=sha256_json(
            current_state_observation(
                system_closure=closure_b,
                state_sha256=promoted_state_b,
                evidence_sha256="7" * 64,
                observed_at=CURRENT_B_OBSERVED_AT,
            )
        ),
        now=ROLLBACK_B_NOW,
    )
    assert rollback_b["promoted_closure"] == closure_b
    assert rollback_b["promoted_persistent_state_sha256"] == promoted_state_b
    assert rollback_b["system_closure"] == CLOSURE
    assert rollback_b["promotion_receipt_sha256"] == sha256_json(receipt_b)


def test_persistent_promotion_contract_loader_rejects_semantic_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contract_path = tmp_path / "persistent-promotion-v2.json"
    monkeypatch.setattr(
        managed_nix,
        "_PERSISTENT_PROMOTION_CONTRACT_PATH",
        contract_path,
    )

    drifted = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    drifted["source_reevaluation_allowed"] = True
    contract_path.write_text(json.dumps(drifted), encoding="utf-8")
    with pytest.raises(RuntimeError, match="source_reevaluation_allowed"):
        managed_nix._load_persistent_promotion_contract()

    field_drift = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    field_drift["plan_fields"].append("git_ref")
    contract_path.write_text(json.dumps(field_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="plan_fields"):
        managed_nix._load_persistent_promotion_contract()

    rollback_binding_drift = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    rollback_binding_drift["requires_exact_promotion_receipt"] = False
    contract_path.write_text(json.dumps(rollback_binding_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="requires_exact_promotion_receipt"):
        managed_nix._load_persistent_promotion_contract()

    persistent_readback_drift = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    persistent_readback_drift[
        "requires_independent_promoted_persistent_state_readback"
    ] = False
    contract_path.write_text(json.dumps(persistent_readback_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="persistent_state_readback"):
        managed_nix._load_persistent_promotion_contract()
    typed_observation_drift = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    typed_observation_drift["requires_typed_persistent_state_observation"] = False
    contract_path.write_text(json.dumps(typed_observation_drift), encoding="utf-8")
    with pytest.raises(
        RuntimeError, match="requires_typed_persistent_state_observation"
    ):
        managed_nix._load_persistent_promotion_contract()

    observation_field_drift = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    observation_field_drift["persistent_state_observation_fields"].append("git_ref")
    contract_path.write_text(json.dumps(observation_field_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="persistent_state_observation_fields"):
        managed_nix._load_persistent_promotion_contract()

    freshness_drift = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    freshness_drift["persistent_state_observation_max_age_seconds"] = 301
    contract_path.write_text(json.dumps(freshness_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="observation max age"):
        managed_nix._load_persistent_promotion_contract()

    exact_current_drift = copy.deepcopy(PERSISTENT_PROMOTION_CONTRACT)
    exact_current_drift["requires_exact_current_persistent_state_observation"] = False
    contract_path.write_text(json.dumps(exact_current_drift), encoding="utf-8")
    with pytest.raises(RuntimeError, match="requires_exact_current"):
        managed_nix._load_persistent_promotion_contract()


def test_persistent_promotion_cli_compiles_only_receipt_bound_closure(
    tmp_path: Path,
) -> None:
    built = receipt()
    candidate = persistent_authority(built)
    receipt_path = tmp_path / "build-receipt.json"
    authority_path = tmp_path / "promotion-authority.json"
    receipt_path.write_text(json.dumps(built), encoding="utf-8")
    authority_path.write_text(json.dumps(candidate), encoding="utf-8")

    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(script),
            "--canonical-json",
            "compile-persistent-promotion",
            str(receipt_path),
            str(authority_path),
            "--expected-authority-sha256",
            sha256_json(candidate),
            "--expected-target",
            PERSISTENT_TARGET,
            "--expected-source-artifact-sha256",
            SOURCE_ARTIFACT_DIGEST,
            "--expected-prior-closure",
            PRIOR,
            "--expected-prior-persistent-state-sha256",
            PRIOR_STATE_DIGEST,
            "--now",
            "2026-09-04T08:00:00Z",
        ],
        cwd=Path(__file__).parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    result = json.loads(completed.stdout)
    assert result == validate_persistent_authority(built, candidate)
    assert result["system_closure"] == CLOSURE
    assert result["source_reevaluation_allowed"] is False
    assert "repository" not in result
    assert "nix_inputs" not in result


def test_persistent_promotion_cli_receipt_binds_post_effect_persistent_state(
    tmp_path: Path,
) -> None:
    built = receipt()
    candidate = persistent_authority(built)
    plan = validate_persistent_authority(built, candidate)
    plan_path = tmp_path / "promotion-plan.json"
    observation_path = tmp_path / "persistent-state-observation.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    observation_path.write_text(json.dumps(state_observation()), encoding="utf-8")

    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(script),
            "--canonical-json",
            "make-persistent-promotion-receipt",
            str(plan_path),
            str(observation_path),
            "--live-closure",
            CLOSURE,
            "--readback-evidence-sha256",
            READBACK_DIGEST,
            "--now",
            PROMOTION_NOW,
        ],
        cwd=Path(__file__).parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["promoted_persistent_state_sha256"] == PROMOTED_STATE_DIGEST
    assert (
        result["persistent_state_readback_evidence_sha256"]
        == PERSISTENT_STATE_READBACK_DIGEST
    )


def test_persistent_promotion_cli_authorizes_exact_plan_and_builds_receipt_bound_rollback(
    tmp_path: Path,
) -> None:
    built = receipt()
    candidate = persistent_authority(built)
    plan = validate_persistent_authority(built, candidate)
    promotion_receipt = make_persistent_promotion_receipt(
        plan,
        live_closure=CLOSURE,
        persistent_state_observation=state_observation(),
        readback_evidence_sha256=READBACK_DIGEST,
        now=PROMOTION_NOW,
    )

    build_path = tmp_path / "build-receipt.json"
    authority_path = tmp_path / "promotion-authority.json"
    plan_path = tmp_path / "promotion-plan.json"
    promotion_receipt_path = tmp_path / "promotion-receipt.json"
    current_observation_path = tmp_path / "current-persistent-state-observation.json"
    build_path.write_text(json.dumps(built), encoding="utf-8")
    authority_path.write_text(json.dumps(candidate), encoding="utf-8")
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    promotion_receipt_path.write_text(json.dumps(promotion_receipt), encoding="utf-8")
    current_observation_path.write_text(
        json.dumps(current_state_observation()),
        encoding="utf-8",
    )

    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    authorize = subprocess.run(
        [
            sys.executable,
            str(script),
            "--canonical-json",
            "authorize-persistent-promotion-execution",
            str(build_path),
            str(authority_path),
            str(plan_path),
            "--expected-authority-sha256",
            sha256_json(candidate),
            "--expected-target",
            PERSISTENT_TARGET,
            "--expected-source-artifact-sha256",
            SOURCE_ARTIFACT_DIGEST,
            "--expected-prior-closure",
            PRIOR,
            "--expected-prior-persistent-state-sha256",
            PRIOR_STATE_DIGEST,
            "--now",
            "2026-09-04T08:00:00Z",
        ],
        cwd=Path(__file__).parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert authorize.returncode == 0, authorize.stderr
    assert json.loads(authorize.stdout) == plan

    rollback = subprocess.run(
        [
            sys.executable,
            str(script),
            "--canonical-json",
            "persistent-promotion-rollback-plan",
            str(promotion_receipt_path),
            str(current_observation_path),
            "--expected-current-promotion-receipt-sha256",
            sha256_json(promotion_receipt),
            "--expected-current-closure",
            CLOSURE,
            "--expected-current-persistent-state-observation-sha256",
            sha256_json(current_state_observation()),
            "--now",
            ROLLBACK_NOW,
        ],
        cwd=Path(__file__).parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert rollback.returncode == 0, rollback.stderr
    rollback_result = json.loads(rollback.stdout)
    assert rollback_result["promotion_receipt_sha256"] == sha256_json(promotion_receipt)
    assert rollback_result["promoted_closure"] == CLOSURE
    assert rollback_result["system_closure"] == PRIOR


def test_persistent_promotion_cli_rejects_stale_rollback_observation(
    tmp_path: Path,
) -> None:
    built = receipt()
    plan = validate_persistent_authority(built, persistent_authority(built))
    promotion_receipt = make_persistent_promotion_receipt(
        plan,
        live_closure=CLOSURE,
        persistent_state_observation=state_observation(),
        readback_evidence_sha256=READBACK_DIGEST,
        now=PROMOTION_NOW,
    )
    promotion_receipt_path = tmp_path / "promotion-receipt.json"
    current_observation_path = tmp_path / "current-persistent-state-observation.json"
    promotion_receipt_path.write_text(json.dumps(promotion_receipt), encoding="utf-8")
    current_observation_path.write_text(
        json.dumps(current_state_observation()),
        encoding="utf-8",
    )

    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(script),
            "persistent-promotion-rollback-plan",
            str(promotion_receipt_path),
            str(current_observation_path),
            "--expected-current-promotion-receipt-sha256",
            "9" * 64,
            "--expected-current-closure",
            CLOSURE,
            "--expected-current-persistent-state-observation-sha256",
            sha256_json(current_state_observation()),
            "--now",
            ROLLBACK_NOW,
        ],
        cwd=Path(__file__).parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 1
    assert "stale relative to current promotion" in completed.stderr

def _seal_native_lifecycle(lifecycle):
    terminal = lifecycle["terminalization"]
    terminal["prior_leases_sha256"] = sha256_json(terminal["prior_leases"])
    terminal["requested_resource_keys_sha256"] = sha256_json(terminal["requested_resource_keys"])
    lifecycle["observation_sha256"] = sha256_json(lifecycle["observation"])
    transition = {key: terminal[key] for key in (
        "kind", "task_projection_sha256", "requested_resource_keys_sha256",
        "prior_leases_sha256", "revoked_resource_keys", "missing_resource_keys",
        "prepared_at_unix", "leases_revoked_at_unix", "recovery_status")}
    transition.update(schema_version=1, task_id=lifecycle["task_id"],
                      attempt=lifecycle["attempt"], lease_owner_id="task:" + lifecycle["task_id"],
                      terminal_state=lifecycle["state"], observation_sha256=lifecycle["observation_sha256"])
    terminal["transition_sha256"] = sha256_json(transition)
    lifecycle["receipt_sha256"] = sha256_json({k: v for k, v in lifecycle.items() if k != "receipt_sha256"})


def _native_evidence_fixture():
    from scripts import managed_build
    from datetime import datetime, timezone

    home = Path("/home/fixture")
    state = home / ".local/state/heim-pc/managed-builds/native-nix"
    producer = home / ".local/lib/heim-pc/managed-build/scripts/managed_build.py"
    repo = home / "repos/heim-pc"
    identity = "1" * 64
    link = str(state / "roots" / identity)
    target = managed_build.NATIVE_NIX_TARGET
    nix = "/nix/store/" + "0" * 32 + "-nix-2.34.9/bin/nix"
    argv = managed_build._native_build_argv({"source_ref": "refs/heads/main",
              "source_revision": REVISION, "nix_executable": nix, "out_link": link})
    release_inputs = {"source_revision": REVISION, "lock_sha256": LOCK_DIGEST,
                      "trust_contract_sha256": "2" * 64, "nix_package": "/nix/store/nix",
                      "nix_version": "2.34.9", "nixos_version": "26.05",
                      "system": "x86_64-linux", "experimental_features": ["nix-command", "flakes"]}
    metadata = {"schema_version": 1, "kind": "heim_pc.nixos_build_metadata",
                "source_revision": REVISION, "lock_sha256": LOCK_DIGEST,
                "control_release_inputs": release_inputs,
                "control_release_set": {"id": "nixos-executor-2026", "digest": sha256_json(release_inputs)},
                "declared_capabilities": {"heimPc.day2Activation.enable": True},
                "activation_authorized": False}
    started = "2026-09-04T07:00:00Z"
    start = int(datetime.fromisoformat(started.replace("Z", "+00:00")).timestamp())
    native = {"schema_version": 2, "kind": "heim_pc.native_nix_build_receipt", "status": "success",
              "identity_sha256": identity, "incarnation_id": "3" * 64,
              "source_revision": REVISION, "source_ref": "refs/heads/main",
              "source_authority": "observed-main", "lock_sha256": LOCK_DIGEST,
              "nix_executable": nix, "policy_sha256": "4" * 64, "target": target,
              "argv_sha256": sha256_json(argv), "started_at": started,
              "finished_at": "2026-09-04T07:00:24Z",
              "closure": {"system_closure": CLOSURE, "gc_root": link, "closure_size_bytes": 1,
                          "nar_hash": "sha256-" + "A" * 43 + "=", "path_info_sha256": "5" * 64},
              "available_bytes_before": 100 * 1024**3, "available_bytes_after": 99 * 1024**3,
              "native_build_inputs": {"argv": argv, "budgets": {
                  "mode": "shared-store-observed-growth", "minimum_free_bytes": 10 * 1024**3,
                  "observed_growth_stop_bytes": 2 * 1024**3,
                  "observed_growth_headroom_ceiling_bytes": 3 * 1024**3, "runtime_limit_seconds": 5400},
                  "day2_metadata": {"sha256": sha256_json(metadata), "value": metadata}},
              "activation_authorized": False,
              "does_not_establish": ["execution_authority", "activation_authority",
                  "per_build_store_quota", "daemon_cancellation_quiescence",
                  "server_task_lease_binding", "canonical_day2_build_receipt"]}
    task = "a" * 24
    keys = sorted("path:" + str(path) for path in (producer.parent.parent, repo, state))
    leases = [{"resource_key": key, "owner_id": "task:" + task,
               "acquired_at_unix": start - 2, "updated_at_unix": start + 10,
               "expires_at_unix": start + 100, "metadata_sha256": "6" * 64,
               "metadata_integrity_valid": True, "task_binding_valid": True,
               "reclaimed_from_owner": None, "purpose": "persistent task " + task}
              for key in keys]
    unit = f"grabowski-task-{task}-a1.service"
    lifecycle = {"schema_version": 2, "kind": "grabowski_task_lifecycle_receipt",
                 "task_id": task, "attempt": 1, "state": "completed", "unit": unit,
                 "authoritative_unit": unit, "execution_backend": "systemd-user",
                 "systemd_scope": "user", "execution_envelope_sha256": None,
                 "argv_sha256": sha256_json(["python3", str(producer), "native-nix",
                                             "--repo", str(repo), "--revision", REVISION,
                                             "--ref", "refs/heads/main"]),
                 "resource_keys": keys, "observed_at_unix": start + 41,
                 "observation": {"state": "completed", "properties": {"Result": "success",
                                                                         "ExecMainStatus": "0"}},
                 "terminalization": {"kind": "grabowski_task_terminalization",
                                     "recovery_status": "not_recovered",
                                     "task_projection_sha256": "7" * 64,
                                     "requested_resource_keys": keys, "revoked_resource_keys": keys,
                                     "missing_resource_keys": [], "prior_leases": leases,
                                     "prepared_at_unix": start + 40, "leases_revoked_at_unix": start + 40}}
    _seal_native_lifecycle(lifecycle)
    return native, lifecycle


def test_native_canonical_receipt_and_facts_keep_observed_evidence():
    from scripts import nixos_facts

    native, lifecycle = _native_evidence_fixture()
    result = managed_nix.make_native_build_receipt(native, lifecycle, copy.deepcopy(native))
    assert result["schema_version"] == 2 and result["kind"] == managed_nix.BUILD_RECEIPT_KIND
    assert result["profile"] == "native-nix"
    assert result["budgets"] == native["native_build_inputs"]["budgets"]
    assert result["leases_sha256"] == lifecycle["terminalization"]["prior_leases_sha256"]
    assert result["native_evidence"]["native_receipt"] == native
    assert "build_request_sha256" not in result
    assert result["activation_authorized"] is False
    assert result["effect_scope"] == "boot-critical"
    assert validate_build_receipt(result) == result
    assert nixos_facts.declared_facts_from_build_receipt(result)["binding"]["buildReceiptSha256"] == sha256_json(result)
    with pytest.raises(ManagedNixError, match="next-boot"):
        validate_authority(result, authority(result, mode="test"))
    with pytest.raises(ManagedNixError, match="externally bound"):
        validate_authority(result, authority(result), authority_sha256="0" * 64)
    changed = copy.deepcopy(result)
    changed["budgets"]["runtime_limit_seconds"] += 1
    with pytest.raises(ManagedNixError, match="projection drifted"):
        validate_build_receipt(changed)
    with pytest.raises(nixos_facts.FactsError, match="projection drifted"):
        nixos_facts.declared_facts_from_build_receipt(changed)


@pytest.mark.parametrize("change", ["proof", "legacy", "argv", "metadata", "budget", "output"])
def test_native_canonical_receipt_rejects_wrong_build_evidence(change):
    native, lifecycle = _native_evidence_fixture()
    output = None
    if change == "proof":
        native["source_authority"] = "proof-only"
    elif change == "legacy":
        native["schema_version"] = 1
    elif change == "argv":
        native["native_build_inputs"]["argv"][3] = "run"
        native["argv_sha256"] = sha256_json(native["native_build_inputs"]["argv"])
    elif change == "metadata":
        native["native_build_inputs"]["day2_metadata"]["value"]["lock_sha256"] = "0" * 64
        native["native_build_inputs"]["day2_metadata"]["sha256"] = sha256_json(
            native["native_build_inputs"]["day2_metadata"]["value"])
    elif change == "budget":
        native["native_build_inputs"]["budgets"]["mode"] = "isolated-quota"
    else:
        output = {**native, "idempotent_readback": True}
    with pytest.raises(ManagedNixError):
        managed_nix.make_native_build_receipt(native, lifecycle, output or native)


@pytest.mark.parametrize("change", ["argv", "missing", "foreign", "expired", "late", "unbound", "recovered", "digest"])
def test_native_canonical_receipt_rejects_wrong_lifecycle_even_if_resealed(change):
    native, lifecycle = _native_evidence_fixture()
    terminal = lifecycle["terminalization"]
    lease = terminal["prior_leases"][0]
    if change == "argv":
        lifecycle["argv_sha256"] = "0" * 64
    elif change == "missing":
        terminal["missing_resource_keys"] = [lease["resource_key"]]
    elif change == "foreign":
        lease["owner_id"] = "task:" + "b" * 24
    elif change == "expired":
        lease["expires_at_unix"] = terminal["prepared_at_unix"] - 1
    elif change == "late":
        lease["acquired_at_unix"] += 3
    elif change == "unbound":
        lease["task_binding_valid"] = False
    elif change == "recovered":
        terminal["recovery_status"] = "recovered_legacy_row_first"
    _seal_native_lifecycle(lifecycle)
    if change == "digest":
        terminal["prior_leases_sha256"] = "0" * 64
    with pytest.raises(ManagedNixError):
        managed_nix.make_native_build_receipt(native, lifecycle, native)


def test_native_fractional_finish_in_terminalization_second():
    native, lifecycle = _native_evidence_fixture()
    native["finished_at"] = "2026-09-04T07:00:24.500000Z"
    terminal = lifecycle["terminalization"]
    terminal["prepared_at_unix"] -= 16
    terminal["leases_revoked_at_unix"] -= 16
    lifecycle["observed_at_unix"] -= 16
    _seal_native_lifecycle(lifecycle)
    result = managed_nix.make_native_build_receipt(native, lifecycle, native)
    assert validate_build_receipt(result) == result

    # A finish in the next second is not explained by precision loss.
    native["finished_at"] = "2026-09-04T07:00:25.000001Z"
    with pytest.raises(ManagedNixError, match="lifecycle times disagree"):
        managed_nix.make_native_build_receipt(native, lifecycle, native)

    # Exact producer ordering still holds within a single second.
    native["started_at"] = "2026-09-04T07:00:24.900000Z"
    native["finished_at"] = "2026-09-04T07:00:24.500000Z"
    with pytest.raises(ManagedNixError, match="lifecycle times disagree"):
        managed_nix.make_native_build_receipt(native, lifecycle, native)

    # Expiry at the revocation second still fails closed.
    native["started_at"] = "2026-09-04T07:00:00Z"
    terminal["prior_leases"][0]["expires_at_unix"] = terminal["leases_revoked_at_unix"]
    _seal_native_lifecycle(lifecycle)
    with pytest.raises(ManagedNixError, match="lease snapshot"):
        managed_nix.make_native_build_receipt(native, lifecycle, native)


def test_native_profile_policy_drift_fails_closed(tmp_path, monkeypatch):
    candidate = copy.deepcopy(MANAGED_DEPLOYMENT_CONTRACT)
    candidate["build"]["native_receipt"]["effect_scope"] = "normal"
    path = tmp_path / "contract-v1.json"
    path.write_text(json.dumps(candidate))
    monkeypatch.setattr(managed_nix, "_CONTRACT_PATH", path)
    with pytest.raises(RuntimeError, match="native build receipt profile"):
        managed_nix._load_managed_contract()


def test_native_receipt_cli_roundtrip_preserves_build_only_evidence(tmp_path):
    native, lifecycle = _native_evidence_fixture()
    native_path = tmp_path / "native.json"
    lifecycle_path = tmp_path / "lifecycle.json"
    output_path = tmp_path / "output.json"
    receipt_path = tmp_path / "receipt.json"
    for path, value in (
        (native_path, native),
        (lifecycle_path, lifecycle),
        (output_path, native),
    ):
        path.write_text(json.dumps(value), encoding="utf-8")

    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    command = [sys.executable, str(script), "--canonical-json"]
    compile_command = command + [
        "compile-native-build-receipt",
        str(native_path),
        str(lifecycle_path),
        str(output_path),
    ]
    compiled = subprocess.run(compile_command, capture_output=True, check=False)
    assert compiled.returncode == 0, compiled.stderr
    assert compiled.stderr == b""
    expected = managed_nix.make_native_build_receipt(native, lifecycle, native)
    assert compiled.stdout == managed_nix.canonical_json(expected) + b"\n"
    assert json.loads(compiled.stdout)["activation_authorized"] is False
    receipt_path.write_bytes(compiled.stdout)

    validate_command = command + ["validate-build-receipt", str(receipt_path)]
    validated = subprocess.run(validate_command, capture_output=True, check=False)
    assert validated.returncode == 0, validated.stderr
    assert validated.stderr == b""
    assert validated.stdout == compiled.stdout

    # A distinct managed output must not produce canonical evidence.
    changed_output = copy.deepcopy(native)
    changed_output["source_revision"] = "0" * 40
    output_path.write_text(json.dumps(changed_output), encoding="utf-8")
    rejected = subprocess.run(compile_command, capture_output=True, check=False)
    assert rejected.returncode == 1
    assert rejected.stdout == b""
    assert b"managed task output does not equal native build receipt" in rejected.stderr


@pytest.mark.parametrize("field, value", [
    ("source_revision", "0" * 40),
    ("activation_authorized", True),
])
def test_native_receipt_cli_rejects_projection_tampering(tmp_path, field, value):
    native, lifecycle = _native_evidence_fixture()
    compiled = managed_nix.make_native_build_receipt(native, lifecycle, native)
    assert compiled[field] != value
    compiled[field] = value
    receipt_path = tmp_path / "tampered-receipt.json"
    receipt_path.write_text(json.dumps(compiled), encoding="utf-8")

    script = Path(__file__).parents[1] / "scripts" / "managed_nix.py"
    completed = subprocess.run(
        [sys.executable, str(script), "--canonical-json",
         "validate-build-receipt", str(receipt_path)],
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 1
    assert completed.stdout == b""
    assert b"native build receipt projection drifted" in completed.stderr
