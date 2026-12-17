from __future__ import annotations

import fcntl
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
from contextlib import nullcontext
from pathlib import Path

import pytest

import scripts.managed_nix as managed_nix
import scripts.nixos_day2_activation as executor


REVISION = "1" * 40
LOCK_DIGEST = "2" * 64
CONTROL_DIGEST = "3" * 64
SOURCE_ARTIFACT_DIGEST = "4" * 64
CLOSURE = "/nix/store/11111111111111111111111111111111-nixos-system-heim-pc-26.05"
PRIOR = "/nix/store/22222222222222222222222222222222-nixos-system-heim-pc-26.05-prev"


def _quiescent_killpg(events):
    def killpg(pid, sig):
        events.append(("killpg", pid, sig))
        if sig == 0:
            raise ProcessLookupError

    return killpg


TARGET = "production:heim-pc"
NOW = "2026-10-04T09:00:00Z"


def build_request(*, possible_effects: list[str] | None = None) -> dict:
    return {
        "schema_version": 1,
        "kind": managed_nix.BUILD_REQUEST_KIND,
        "effect_class": "build",
        "repository": "heimgewebe/heim-pc",
        "source_revision": REVISION,
        "control_release_set": {"id": "control-2026-10", "digest": CONTROL_DIGEST},
        "nix_inputs": {"flake.lock": LOCK_DIGEST},
        "budgets": {
            "store_bytes": {"warning": 10_000, "hard": 20_000},
            "cache_bytes": {"warning": 1_000, "hard": 2_000},
            "runtime_seconds": {"warning": 300, "hard": 900},
        },
        "leases": ["nix-store:heim-pc", "repo:heim-pc@" + REVISION],
        "possible_effects": possible_effects or ["kernel", "initrd"],
        "entrypoint": list(managed_nix.CANONICAL_BUILD_ENTRYPOINT),
    }


def build_receipt(*, possible_effects: list[str] | None = None) -> dict:
    return managed_nix.make_build_receipt(
        build_request(possible_effects=possible_effects),
        observed_repository="heimgewebe/heim-pc",
        observed_source_revision=REVISION,
        system_closure=CLOSURE,
        declared_capabilities={"boot": {"uefi": True}},
    )


def activation_authority(receipt: dict, *, mode: str) -> dict:
    return {
        "schema_version": 1,
        "kind": managed_nix.ACTIVATION_AUTHORITY_KIND,
        "effect_class": "activation",
        "mode": mode,
        "source_revision": REVISION,
        "system_closure": CLOSURE,
        "target": TARGET,
        "build_receipt_sha256": managed_nix.sha256_json(receipt),
        "prior_closure": PRIOR,
        "recovery_path": "known-generation-and-rescue-medium",
        "issued_at": "2026-10-04T08:30:00Z",
        "expires_at": "2026-10-04T10:00:00Z",
    }


def activation_plan(receipt: dict, authority: dict) -> dict:
    return managed_nix.validate_activation_authority(
        receipt,
        authority,
        expected_authority_sha256=managed_nix.sha256_json(authority),
        expected_target=TARGET,
        now=NOW,
    )


def persistent_boot_state(**overrides) -> dict:
    approved_entry = "nixos-heim-pc-approved-generation-31.conf"
    recovery_entry = "nixos-heim-pc-recovery-generation-1.conf"
    return dict({
        "current": PRIOR, "booted": PRIOR, "profile": PRIOR,
        "approved": PRIOR, "recovery": PRIOR,
        "approved_entry": approved_entry, "recovery_entry": recovery_entry,
        "default": approved_entry, "loader_default": approved_entry,
        "sysfail": recovery_entry, "oneshot": None,
    }, **overrides)


def persistent_authority(receipt: dict) -> dict:
    prior_state = executor.persistent_state_sha256(
        target=TARGET, boot_state=persistent_boot_state(),
    )
    return {
        "schema_version": 2,
        "kind": managed_nix.PERSISTENT_PROMOTION_AUTHORITY_KIND,
        "effect_class": "persistent-promotion",
        "source_revision": REVISION,
        "source_artifact_sha256": SOURCE_ARTIFACT_DIGEST,
        "system_closure": CLOSURE,
        "target": TARGET,
        "build_receipt_sha256": managed_nix.sha256_json(receipt),
        "control_release_digest": CONTROL_DIGEST,
        "prior_closure": PRIOR,
        "prior_persistent_state_sha256": prior_state,
        "recovery_path": "known-generation-and-rescue-medium",
        "issued_at": "2026-10-04T08:30:00Z",
        "expires_at": "2026-10-04T10:00:00Z",
    }


def persistent_plan(receipt: dict, authority: dict) -> dict:
    return managed_nix.validate_persistent_promotion_authority(
        receipt,
        authority,
        expected_authority_sha256=managed_nix.sha256_json(authority),
        expected_target=TARGET,
        expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
        expected_prior_closure=PRIOR,
        expected_prior_persistent_state_sha256=authority[
            "prior_persistent_state_sha256"
        ],
        now=NOW,
    )


def write_request(root: Path, request_id: str, receipt: dict, authority: dict, plan: dict) -> None:
    root.mkdir(mode=0o700)
    request = root / request_id
    request.mkdir(mode=0o700)
    for name, value in (
        ("build-receipt.json", receipt),
        ("authority.json", authority),
        ("plan.json", plan),
    ):
        path = request / name
        path.write_text(json.dumps(value), encoding="utf-8")
        path.chmod(0o600)


@pytest.fixture
def runtime(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    request_root = tmp_path / "requests"
    trusted_uid = os.geteuid()
    monkeypatch.setattr(executor, "REQUEST_ROOT", request_root)
    monkeypatch.setattr(executor, "TRUSTED_UID", trusted_uid)
    monkeypatch.setattr(executor.os, "geteuid", lambda: 0)
    monkeypatch.setattr(executor, "_utc_now", lambda: NOW)
    monkeypatch.setattr(
        executor, "_exclusive_lock", lambda *_args, **_kwargs: nullcontext()
    )
    monkeypatch.setattr(executor, "_require_executable", lambda path, **_: path)
    monkeypatch.setattr(
        executor,
        "_require_dedicated_scope",
        lambda request_id: executor._expected_dedicated_scope(request_id),
    )
    gc_root_dir = tmp_path / "gcroots"
    gc_root_dir.mkdir(mode=0o700)
    monkeypatch.setattr(executor, "GC_ROOT_DIR", gc_root_dir)

    def register_gc_root(argv, _executor_closure):
        argv = list(argv)
        root_path = Path(argv[argv.index("--add-root") + 1])
        target = argv[argv.index("--realise") + 1]
        root_path.symlink_to(target)

    monkeypatch.setattr(executor, "_run_gc_root_command", register_gc_root)

    def simulated_gc_root(path: Path, expected_target: str) -> str:
        if not path.is_symlink() or os.readlink(path) != expected_target:
            raise executor.RuntimeExecutorError("simulated transaction GC root mismatch")
        return expected_target

    monkeypatch.setattr(executor, "_require_gc_root", simulated_gc_root)

    state = {"current": PRIOR, "profile": PRIOR}
    monkeypatch.setattr(
        executor, "_observe_boot_state", lambda _: persistent_boot_state(**state)
    )

    def resolve(path: Path, *, label: str) -> str:
        del label
        if path == executor.CURRENT_SYSTEM_LINK:
            return state["current"]
        if path == executor.SYSTEM_PROFILE_LINK:
            return state["profile"]
        raise AssertionError(f"unexpected runtime link {path}")

    monkeypatch.setattr(executor, "_resolve_link", resolve)

    def runner(argv, target_closure):
        del target_closure
        argv = list(argv)
        if "--profile" in argv and "--set" in argv:
            state["profile"] = argv[-1]
            return
        mode = argv[-1]
        closure = str(Path(argv[0]).parents[1])
        if mode in {"test", "switch"}:
            state["current"] = closure
        elif mode == "boot":
            return
        else:
            raise AssertionError(f"unexpected mode {mode}")

    return request_root, state, runner


def bindings(receipt: dict, authority: dict, plan: dict) -> dict[str, str]:
    return {
        "expected_build_receipt_sha256": managed_nix.sha256_json(receipt),
        "expected_authority_sha256": managed_nix.sha256_json(authority),
        "expected_plan_sha256": managed_nix.sha256_json(plan),
        "expected_target": TARGET,
    }


def _future_test_plan(receipt: dict, authority: dict) -> dict:
    plan = dict(activation_plan(receipt, authority))
    plan["mode"] = "test"
    return plan


def _allow_future_activation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        executor.managed_nix,
        "authorize_activation_plan_execution",
        lambda _build, _authority, plan, **_kwargs: dict(plan),
    )


def _allow_future_promotion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_validate = executor.managed_nix.validate_build_receipt

    def non_boot_critical(receipt):
        value = dict(original_validate(receipt))
        value["effect_scope"] = "normal"
        return value

    monkeypatch.setattr(
        executor.managed_nix,
        "validate_build_receipt",
        non_boot_critical,
    )
    monkeypatch.setattr(
        executor.managed_nix,
        "authorize_persistent_promotion_execution",
        lambda _build, _authority, plan, **_kwargs: dict(plan),
    )


def test_current_managed_floor_rejects_test_authority_before_runtime_request(runtime) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt(possible_effects=["package-set"])
    assert managed_nix.classify_effect(receipt["possible_effects"]) == "normal"
    assert receipt["effect_scope"] == "boot-critical"
    authority = activation_authority(receipt, mode="test")

    with pytest.raises(
        managed_nix.ManagedNixError,
        match="boot-critical activation requires the next-boot path",
    ):
        activation_plan(receipt, authority)

    assert not request_root.exists()
    assert state == {"current": PRIOR, "profile": PRIOR}

def test_boot_critical_persistent_promotion_fails_before_runtime_effect(runtime) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    plan = persistent_plan(receipt, authority)
    write_request(request_root, "promotion-01", receipt, authority, plan)
    calls: list[list[str]] = []

    def recording_runner(argv, target_closure):
        calls.append(list(argv))
        runner(argv, target_closure)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="boot-critical persistent promotion requires a successful next-boot successor proof",
    ):
        executor.execute_persistent_promotion(
            request_id="promotion-01",
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )

    assert calls == []
    assert state == {"current": PRIOR, "profile": PRIOR}

@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
def test_authority_is_revalidated_after_gc_root_setup_before_effect(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    request_id = f"{operation}-fresh-authority-before-effect"
    late_now = "2026-10-04T10:00:01Z"
    times = iter((NOW, late_now))
    authorizations: list[str] = []
    runner_calls: list[list[str]] = []

    monkeypatch.setattr(executor, "_utc_now", lambda: next(times))

    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")

    def authorize(_build, _authority, current_plan, **kwargs):
        now = kwargs["now"]
        authorizations.append(now)
        if now == late_now:
            assert prior_root.is_symlink()
            assert target_root.is_symlink()
            raise managed_nix.ManagedNixError(
                "authority expired after GC-root setup"
            )
        return dict(current_plan)

    def recording_runner(argv, _target_closure):
        runner_calls.append(list(argv))

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        monkeypatch.setattr(
            executor.managed_nix,
            "authorize_activation_plan_execution",
            authorize,
        )
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        original_validate = executor.managed_nix.validate_build_receipt

        def non_boot_critical(value):
            validated = dict(original_validate(value))
            validated["effect_scope"] = "normal"
            return validated

        monkeypatch.setattr(
            executor.managed_nix,
            "validate_build_receipt",
            non_boot_critical,
        )
        monkeypatch.setattr(
            executor.managed_nix,
            "authorize_persistent_promotion_execution",
            authorize,
        )
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )

    with pytest.raises(
        managed_nix.ManagedNixError,
        match="authority expired after GC-root setup",
    ):
        invoke()

    assert authorizations == [NOW, late_now]
    assert runner_calls == []
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert not os.path.lexists(prior_root)
    assert not os.path.lexists(target_root)


@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
@pytest.mark.parametrize("drift_field", ["current", "profile"])
def test_prior_state_is_revalidated_after_gc_root_setup_before_effect(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    drift_field: str,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    request_id = f"{operation}-{drift_field}-drift-before-effect"
    runner_calls: list[list[str]] = []
    registrations = 0
    original_register = executor._run_gc_root_command

    def register_then_drift(argv, executor_closure):
        nonlocal registrations
        original_register(argv, executor_closure)
        registrations += 1
        if registrations == 2:
            state[drift_field] = CLOSURE

    monkeypatch.setattr(executor, "_run_gc_root_command", register_then_drift)
    monkeypatch.setattr(
        executor,
        "_recover",
        lambda **_kwargs: pytest.fail("pre-effect drift must not start recovery"),
    )

    def recording_runner(argv, _target_closure):
        runner_calls.append(list(argv))

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_activation(monkeypatch)
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )
        expected = (
            "current system immediately before test activation"
            if drift_field == "current"
            else "persistent system profile immediately before test activation"
        )
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_promotion(monkeypatch)
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )
        expected = (
            "current system immediately before persistent promotion"
            if drift_field == "current"
            else "persistent system profile immediately before persistent promotion"
        )

    with pytest.raises(executor.RuntimeExecutorError, match=expected):
        invoke()

    assert registrations == 2
    assert runner_calls == []
    assert state[drift_field] == CLOSURE
    other = "profile" if drift_field == "current" else "current"
    assert state[other] == PRIOR
    assert not os.path.lexists(executor._gc_root_path(request_id, "prior"))
    assert not os.path.lexists(executor._gc_root_path(request_id, "target"))


@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
@pytest.mark.parametrize(
    "missing_relative",
    [
        "bin/switch-to-configuration",
        "sw/bin/systemctl",
        "sw/bin/nix-env",
    ],
)
def test_recovery_executables_are_preflighted_before_effect(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    missing_relative: str,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    missing_tag = {
        "bin/switch-to-configuration": "switch",
        "sw/bin/systemctl": "systemctl",
        "sw/bin/nix-env": "nix-env",
    }[missing_relative]
    request_id = f"{operation}-recovery-{missing_tag}"
    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")
    missing_path = Path(PRIOR) / missing_relative
    resolve_calls = 0
    runner_calls: list[list[str]] = []
    recovery_calls: list[str] = []
    original_resolve = executor._resolve_link

    def resolving(path: Path, *, label: str) -> str:
        nonlocal resolve_calls
        value = original_resolve(path, label=label)
        resolve_calls += 1
        return value

    def require_executable(path: Path, *, label: str) -> Path:
        if path == missing_path and resolve_calls >= 4:
            assert prior_root.is_symlink()
            assert target_root.is_symlink()
            assert os.readlink(prior_root) == PRIOR
            assert os.readlink(target_root) == CLOSURE
            raise executor.RuntimeExecutorError(
                f"{label} is unavailable: simulated missing recovery executable"
            )
        return path

    monkeypatch.setattr(executor, "_resolve_link", resolving)
    monkeypatch.setattr(executor, "_require_executable", require_executable)
    monkeypatch.setattr(
        executor,
        "_recover",
        lambda **_kwargs: recovery_calls.append("recover"),
    )

    def recording_runner(argv, _target_closure):
        runner_calls.append(list(argv))

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_activation(monkeypatch)
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_promotion(monkeypatch)
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="simulated missing recovery executable",
    ):
        invoke()

    assert resolve_calls == 4
    assert runner_calls == []
    assert recovery_calls == []
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert not os.path.lexists(prior_root)
    assert not os.path.lexists(target_root)


@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
def test_pre_effect_termination_after_reauthorization_does_not_recover(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    request_id = f"{operation}-termination-before-effect"
    authorization_calls = 0
    runner_calls: list[list[str]] = []
    recovery_calls: list[str] = []

    def authorize(_build, _authority, current_plan, **_kwargs):
        nonlocal authorization_calls
        authorization_calls += 1
        if authorization_calls == 2:
            active = executor._ACTIVE_TERMINATION_STATE.get()
            assert active is not None
            active.record(executor.signal.SIGTERM)
        return dict(current_plan)

    monkeypatch.setattr(
        executor,
        "_recover",
        lambda **_kwargs: recovery_calls.append("recover"),
    )

    def recording_runner(argv, _target_closure):
        runner_calls.append(list(argv))

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_activation(monkeypatch)
        monkeypatch.setattr(
            executor.managed_nix,
            "authorize_activation_plan_execution",
            authorize,
        )
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_promotion(monkeypatch)
        monkeypatch.setattr(
            executor.managed_nix,
            "authorize_persistent_promotion_execution",
            authorize,
        )
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=recording_runner,
            **bindings(receipt, authority, plan),
        )

    with pytest.raises(executor._ExecutorInterrupted):
        invoke()

    assert authorization_calls == 2
    assert runner_calls == []
    assert recovery_calls == []
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert not os.path.lexists(executor._gc_root_path(request_id, "prior"))
    assert not os.path.lexists(executor._gc_root_path(request_id, "target"))


def test_persistent_promotion_receipt_binds_all_effect_commands(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    plan = persistent_plan(receipt, authority)
    write_request(
        request_root,
        "promotion-command-digest",
        receipt,
        authority,
        plan,
    )
    _allow_future_promotion(monkeypatch)
    calls: list[list[str]] = []

    def recording_runner(argv, target_closure):
        calls.append(list(argv))
        runner(argv, target_closure)

    result = executor.execute_persistent_promotion(
        request_id="promotion-command-digest",
        expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
        runner=recording_runner,
        **bindings(receipt, authority, plan),
    )

    profile_set_argv = executor._profile_set_argv(PRIOR, CLOSURE)
    switch_argv = executor._switch_argv(CLOSURE, "switch")
    assert calls == [profile_set_argv, switch_argv]
    assert result["command_sha256"] == executor._sha256_json(switch_argv)
    assert result["effect_commands_sha256"] == executor._sha256_json(
        [profile_set_argv, switch_argv]
    )
    assert result["effect_commands_sha256"] != executor._sha256_json(
        [switch_argv, profile_set_argv]
    )
    prior_root = executor._gc_root_path("promotion-command-digest", "prior")
    target_root = executor._gc_root_path("promotion-command-digest", "target")
    gc_root_argvs = [
        executor._gc_root_argv(PRIOR, prior_root, PRIOR),
        executor._gc_root_argv(PRIOR, target_root, CLOSURE),
    ]
    assert result["gc_root_command_sha256"] == executor._sha256_json(
        gc_root_argvs[1]
    )
    assert result["gc_root_commands_sha256"] == executor._sha256_json(
        gc_root_argvs
    )
    assert result["prior_gc_root"] == str(prior_root)
    assert result["target_gc_root"] == str(target_root)
    assert result["prior_gc_root_released"] is True
    assert result["target_gc_root_released"] is True
    assert result["transaction_gc_roots_released"] is True
    assert not os.path.lexists(prior_root)
    assert not os.path.lexists(target_root)
    assert state == {"current": CLOSURE, "profile": CLOSURE}


def test_next_boot_digest_drift_fails_before_deferred_runtime_path(runtime) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = activation_plan(receipt, authority)
    write_request(request_root, "activation-02", receipt, authority, plan)
    calls: list[list[str]] = []

    def recording_runner(argv, target_closure):
        calls.append(list(argv))
        runner(argv, target_closure)

    values = bindings(receipt, authority, plan)
    values["expected_plan_sha256"] = "f" * 64
    with pytest.raises(executor.RuntimeExecutorError, match="externally bound digest"):
        executor.execute_activation(
            request_id="activation-02",
            runner=recording_runner,
            **values,
        )
    assert calls == []
    assert state == {"current": PRIOR, "profile": PRIOR}

@pytest.fixture
def boot_runtime(runtime, monkeypatch):
    request_root, state, base_runner = runtime
    approved_id = "nixos-heim-pc-approved-generation-9.conf"
    recovery_id = "nixos-heim-pc-recovery-generation-8.conf"
    candidate = "nixos-generation-42.conf"
    boot = {
        "booted": PRIOR, "approved": PRIOR, "recovery": PRIOR,
        "approved_entry": approved_id, "recovery_entry": recovery_id,
        "default": approved_id, "loader_default": approved_id,
        "sysfail": recovery_id, "oneshot": None,
    }
    calls = []
    monkeypatch.setattr(executor, "_read_boot_id", lambda: "11111111-1111-1111-1111-111111111111")

    monkeypatch.setattr(executor, "_observe_boot_state", lambda _: dict(boot, **state))

    def resolve(_closure, profile, expected):
        assert profile == "system" and expected == state["profile"]
        return candidate

    monkeypatch.setattr(executor, "_resolve_boot_entry", resolve)
    monkeypatch.setattr(executor, "_read_efi_entry", lambda *_args, **_kw: boot["oneshot"])

    def runner(argv, closure):
        calls.append(list(argv))
        if "set-oneshot" in argv:
            boot["oneshot"] = argv[-1] or None
        else:
            base_runner(argv, closure)

    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = activation_plan(receipt, authority)
    request_id = "activation-03"
    write_request(request_root, request_id, receipt, authority, plan)
    return state, boot, calls, runner, candidate, dict(
        request_id=request_id, **bindings(receipt, authority, plan)
    )


def test_bundle_stages_only_exact_files_and_is_idempotent(boot_runtime):
    state, boot, calls, runner, candidate, args = boot_runtime
    receipt, authority, plan = executor._load_request(args["request_id"])
    bundle = {"build-receipt.json": receipt, "authority.json": authority, "plan.json": plan}
    new_args = dict(args, request_id="bundle-activation", request_bundle=bundle)
    result = executor.execute_activation(runner=runner, **new_args)
    assert result["next_boot_staged"] is True
    directory = executor.REQUEST_ROOT / "bundle-activation"
    assert set(p.name for p in directory.iterdir()) == set(bundle) | {"staging-receipt.json"}
    assert executor._read_bound_json(directory / "staging-receipt.json") == result
    assert (directory.stat().st_mode & 0o777) == 0o700
    for name in bundle:
        assert ((directory / name).stat().st_mode & 0o777) == 0o600
    before = list(calls)
    digests = {name: managed_nix.sha256_json(value) for name, value in bundle.items()}
    executor._stage_bound_request_files("bundle-activation", bundle, digests)
    assert calls == before
    with pytest.raises(executor.RuntimeExecutorError, match="externally bound digest"):
        executor._stage_bound_request_files("bundle-activation", bundle, dict(digests, **{"plan.json": "0"*64}))
    assert calls == before


def test_bundle_invalid_input_has_no_staging_or_boot_effect(boot_runtime):
    state, boot, calls, runner, candidate, args = boot_runtime
    receipt, authority, plan = executor._load_request(args["request_id"])
    bundle = {"build-receipt.json": receipt, "authority.json": authority, "plan.json": plan}
    for invalid in (
        dict(bundle, extra={}),
        dict(bundle, **{"plan.json": {"invalid": True}}),
    ):
        with pytest.raises(executor.RuntimeExecutorError):
            executor.execute_activation(runner=runner, **dict(args, request_id="bad-bundle", request_bundle=invalid))
        assert not (executor.REQUEST_ROOT / "bad-bundle").exists()
        assert calls == []


def test_native_next_boot_stages_without_switch_or_promotion(boot_runtime):
    state, boot, calls, runner, candidate, args = boot_runtime
    prior_profile = "/nix/store/" + "3" * 32 + "-nixos-system-heim-pc-old"
    state["profile"] = prior_profile
    result = executor.execute_activation(runner=runner, **args)
    assert state["current"] == PRIOR
    assert state["profile"] != prior_profile
    assert boot["approved"] == boot["booted"] == PRIOR
    assert boot["oneshot"] == candidate
    assert boot["default"] == boot["approved_entry"]
    assert [Path(cmd[0]).name for cmd in calls] == [
        "nix-env", "switch-to-configuration", "bootctl",
    ]
    assert calls[1][-1] == "boot"
    assert result["next_boot_staged"] is True
    assert result["boot_proven"] is False
    assert result["staging_boot_id"] == "11111111-1111-1111-1111-111111111111"
    assert result["prior_gc_root_closure"] == prior_profile
    assert result["candidate_entry"] == candidate
    assert not list(executor.GC_ROOT_DIR.iterdir())


def test_staging_receipt_readback_and_replay_are_effect_free(boot_runtime, monkeypatch):
    state, boot, calls, runner, candidate, args = boot_runtime
    receipt = executor.execute_activation(runner=runner, **args)
    result_path = executor.REQUEST_ROOT / args["request_id"] / "staging-receipt.json"
    assert executor._read_bound_json(result_path) == receipt
    assert result_path.stat().st_mode & 0o777 == 0o600
    before_calls = list(calls)
    assert executor.read_staging_receipt(**args) == receipt
    with pytest.raises(executor.RuntimeExecutorError, match="already staged"):
        executor.execute_activation(runner=runner, **args)
    assert calls == before_calls
    # Recovery of already committed evidence remains available after expiry;
    # the effectful entrypoint still rejects expired authority.
    monkeypatch.setattr(executor, "_utc_now", lambda: "2099-01-01T00:00:00Z")
    assert executor.read_staging_receipt(**args) == receipt
    with pytest.raises(executor.managed_nix.ManagedNixError, match="expired"):
        executor.execute_activation(runner=runner, **args)
    assert calls == before_calls


def test_staging_readback_rejects_digest_target_boot_and_state_drift(boot_runtime, monkeypatch):
    state, boot, calls, runner, candidate, args = boot_runtime
    executor.execute_activation(runner=runner, **args)
    before_calls = list(calls)
    for field in ("expected_build_receipt_sha256", "expected_authority_sha256",
                  "expected_plan_sha256", "expected_target"):
        bad = dict(args, **{field: "f" * 64})
        with pytest.raises(executor.RuntimeExecutorError):
            executor.read_staging_receipt(**bad)
    boot["oneshot"] = None
    with pytest.raises(executor.RuntimeExecutorError, match="staged boot state changed"):
        executor.read_staging_receipt(**args)
    boot["oneshot"] = candidate
    monkeypatch.setattr(executor, "_read_boot_id", lambda: "22222222-2222-2222-2222-222222222222")
    with pytest.raises(executor.RuntimeExecutorError, match="staged boot state changed"):
        executor.read_staging_receipt(**args)
    assert calls == before_calls


def test_application_release_observes_only_approved_or_exact_staged_boot(boot_runtime, monkeypatch):
    state, boot, calls, runner, candidate, args = boot_runtime
    def links():
        return {key: value for key, value in dict(boot, **state).items()
                if key not in {"approved_entry", "recovery_entry"}}
    monkeypatch.setattr(executor, "_observe_boot_links_and_defaults", links)
    plain = executor.observe_application_release_system()
    assert plain["staging_receipt_sha256"] is None
    assert plain["boot_state"]["profile"] == PRIOR
    receipt = executor.execute_activation(runner=runner, **args)
    before = list(calls)
    staged = executor.observe_application_release_system()
    assert staged["staging_receipt_sha256"] == receipt["receipt_sha256"]
    assert staged["boot_state"] == receipt["boot_state_after"]
    assert calls == before

    for key, wrong in (("oneshot", None), ("oneshot", "nixos-wrong.conf"),
                       ("default", "nixos-wrong.conf"), ("recovery", CLOSURE),
                       ("booted", CLOSURE)):
        with monkeypatch.context() as m:
            m.setitem(boot, key, wrong)
            with pytest.raises(executor.RuntimeExecutorError):
                executor.observe_application_release_system()
    with monkeypatch.context() as m:
        m.setitem(state, "current", CLOSURE)
        with pytest.raises(executor.RuntimeExecutorError, match="reconciled running boot"):
            executor.observe_application_release_system()
    with monkeypatch.context() as m:
        m.setattr(executor, "_read_boot_id", lambda: "22222222-2222-2222-2222-222222222222")
        with pytest.raises(executor.RuntimeExecutorError, match="matching native staging receipt"):
            executor.observe_application_release_system()
    result_path = executor.REQUEST_ROOT / args["request_id"] / "staging-receipt.json"
    changed = dict(receipt, receipt_sha256="0" * 64)
    result_path.write_text(json.dumps(changed))
    with pytest.raises(executor.RuntimeExecutorError, match="matching native staging receipt is invalid"):
        executor.observe_application_release_system()
    result_path.unlink()
    with pytest.raises(executor.RuntimeExecutorError, match="matching native staging receipt"):
        executor.observe_application_release_system()
    assert calls == before


def test_staging_publication_failure_is_not_an_effect_retry(boot_runtime, monkeypatch):
    state, boot, calls, runner, candidate, args = boot_runtime
    def fail(*_args):
        raise executor.RuntimeExecutorError("injected publication failure")
    monkeypatch.setattr(executor, "_publish_staging_receipt", fail)
    with pytest.raises(executor.RuntimeExecutorError, match="staged; receipt publication uncertain"):
        executor.execute_activation(runner=runner, **args)
    assert boot["oneshot"] == candidate
    assert state["current"] == PRIOR
    before_calls = list(calls)
    with pytest.raises(executor.RuntimeExecutorError, match="existing OneShot"):
        executor.execute_activation(runner=runner, **args)
    assert calls == before_calls
    with pytest.raises(executor.RuntimeExecutorError, match="cannot securely open"):
        executor.read_staging_receipt(**args)


def _postboot_fixture(boot_runtime, monkeypatch):
    state, boot, calls, runner, candidate, args = boot_runtime
    receipt = executor.execute_activation(runner=runner, **args)
    path = executor.REQUEST_ROOT / args["request_id"] / "staging-receipt.json"
    assert executor._read_bound_json(path) == receipt
    state["current"] = CLOSURE
    boot.update(booted=CLOSURE, oneshot=None)
    monkeypatch.setattr(executor, "_read_boot_id", lambda: "22222222-2222-2222-2222-222222222222")
    monkeypatch.setattr(executor, "_read_efi_entry", lambda name, **_: candidate if name == "LoaderEntrySelected" else boot["oneshot"])
    observe = dict(
        request_id=args["request_id"],
        expected_staging_receipt_sha256=managed_nix.sha256_json(receipt),
        expected_target=TARGET,
    )
    return state, boot, calls, candidate, receipt, observe


def test_application_release_observes_consumed_native_testboot_without_promoting(boot_runtime, monkeypatch):
    state, boot, calls, candidate, staged, observe = _postboot_fixture(
        boot_runtime, monkeypatch,
    )
    def links():
        return {key: value for key, value in dict(boot, **state).items()
                if key not in {"approved_entry", "recovery_entry"}}
    monkeypatch.setattr(executor, "_observe_boot_links_and_defaults", links)
    before = list(calls)
    expected = dict(staged["boot_state_after"], current=CLOSURE, booted=CLOSURE, oneshot=None)
    assert "native-testboot" in executor.build_parser().format_help()
    observed = executor.observe_application_release_system()
    assert observed["boot_state"] == expected
    assert observed["boot_id"] == "22222222-2222-2222-2222-222222222222"
    assert observed["staging_receipt_sha256"] == staged["receipt_sha256"]
    assert observed["boot_state"]["approved"] == PRIOR
    assert observed["boot_state"]["default"] == staged["boot_state_after"]["default"]
    assert observed["boot_state"]["recovery"] == staged["boot_state_after"]["recovery"]
    assert calls == before

    for key, wrong in (("oneshot", candidate), ("booted", PRIOR),
                       ("default", "nixos-wrong.conf"), ("sysfail", "nixos-wrong.conf"),
                       ("recovery", CLOSURE), ("approved", "/nix/store/" + "9" * 32 + "-nixos-system-heim-pc-other")):
        with monkeypatch.context() as m:
            m.setitem(boot, key, wrong)
            with pytest.raises(executor.RuntimeExecutorError):
                executor.observe_application_release_system()
    with monkeypatch.context() as m:
        m.setitem(state, "profile", PRIOR)
        with pytest.raises(executor.RuntimeExecutorError, match="unreconciled native testboot"):
            executor.observe_application_release_system()
    with monkeypatch.context() as m:
        m.setattr(executor, "_read_efi_entry", lambda *_, **__: "nixos-wrong.conf")
        with pytest.raises(executor.RuntimeExecutorError, match="selected boot entry"):
            executor.observe_application_release_system()
    with monkeypatch.context() as m:
        m.setattr(executor, "_read_boot_id", lambda: staged["staging_boot_id"])
        with pytest.raises(executor.RuntimeExecutorError, match="matching native staging receipt"):
            executor.observe_application_release_system()
    path = executor.REQUEST_ROOT / observe["request_id"] / "staging-receipt.json"
    changed = dict(staged, receipt_sha256="0" * 64)
    path.write_text(json.dumps(changed))
    with pytest.raises(executor.RuntimeExecutorError, match="matching native staging receipt is invalid"):
        executor.observe_application_release_system()
    path.unlink()
    with pytest.raises(executor.RuntimeExecutorError, match="matching native staging receipt"):
        executor.observe_application_release_system()
    assert calls == before


@pytest.fixture
def approved_promotion_runtime(boot_runtime, monkeypatch):
    boot_runtime[1]["recovery"] = "/nix/store/" + "3" * 32 + "-nixos-system-heim-pc-reserve"
    state, boot, calls, candidate, staged, observe = _postboot_fixture(
        boot_runtime, monkeypatch,
    )
    before = executor.observe_next_boot(**observe)
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    authority["prior_persistent_state_sha256"] = before["persistent_state_sha256"]
    plan = persistent_plan(receipt, authority)
    bundle = {
        "build-receipt.json": receipt, "authority.json": authority,
        "plan.json": plan, "staging-receipt.json": staged,
    }
    effect_calls = []
    old_entry = boot["approved_entry"]
    new_entry = "nixos-heim-pc-approved-generation-10.conf"
    generation = {"value": 9}
    options = {"failure": None}

    def generation_read(expected):
        if boot["approved"] != expected:
            raise executor.RuntimeExecutorError("simulated named Approved mismatch")
        return generation["value"]

    monkeypatch.setattr(executor, "_read_approved_generation", generation_read)
    monkeypatch.setattr(executor, "_require_approved_generation", lambda *_: None)
    monkeypatch.setattr(
        executor, "_observe_boot_links_and_defaults",
        lambda: {k: v for k, v in dict(boot, **state).items()
                 if k not in ("approved_entry", "recovery_entry")},
    )

    def resolve(_closure, profile, expected):
        if profile == "system":
            assert expected == state["profile"]
            return candidate
        if profile == "heim-pc-approved@9":
            assert expected == PRIOR
            if options["failure"] == "missing" or (
                options["failure"] == "lost" and boot["approved"] == CLOSURE
            ):
                return new_entry
            return old_entry
        if profile == "heim-pc-approved":
            assert expected == boot["approved"]
            return new_entry if expected == CLOSURE else old_entry
        if profile == "heim-pc-recovery":
            assert expected == boot["recovery"]
            return boot["recovery_entry"]
        raise AssertionError(profile)

    monkeypatch.setattr(executor, "_resolve_boot_entry", resolve)

    def runner(argv, closure):
        effect_calls.append(list(argv))
        assert closure == CLOSURE
        if "--set" in argv:
            assert argv[-3] == str(executor.BOOT_PROFILE_ROOT / "heim-pc-approved")
            assert argv[-1] == CLOSURE
            generation["value"] = 10
            boot["approved"] = CLOSURE
            if options["failure"] == "set":
                raise executor.RuntimeExecutorError("simulated profile set failure")
            if options["failure"] == "foreign-drift":
                boot["recovery"] = CLOSURE
                raise executor.RuntimeExecutorError("simulated unrelated recovery drift")
        elif "--switch-generation" in argv:
            assert argv[-3] == str(executor.BOOT_PROFILE_ROOT / "heim-pc-approved")
            assert argv[-1] == "9"
            generation["value"] = 9
            boot["approved"] = PRIOR
        else:
            assert argv == executor._switch_argv(CLOSURE, "boot")
            entry = new_entry if boot["approved"] == CLOSURE else old_entry
            boot.update(approved_entry=entry, default=entry, loader_default=entry)
            if options["failure"] == "boot" and boot["approved"] == CLOSURE:
                raise executor.RuntimeExecutorError("simulated boot install failure")
            if options["failure"] == "recovery" and boot["approved"] == CLOSURE:
                raise executor.RuntimeExecutorError("simulated boot install failure")
            if options["failure"] == "recovery" and boot["approved"] == PRIOR:
                raise executor.RuntimeExecutorError("simulated restoration failure")

    args = dict(
        request_id="promotion-testboot", request_bundle=bundle,
        expected_staging_receipt_sha256=observe["expected_staging_receipt_sha256"],
        expected_observed_boot_id=before["observed_boot_id"],
        expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
        runner=runner, **bindings(receipt, authority, plan),
    )
    return state, boot, effect_calls, generation, options, before, args


def test_boot_critical_promotion_uses_bound_testboot_and_named_approved_only(
    approved_promotion_runtime,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    result = executor.execute_persistent_promotion(**args)
    assert len(calls) == 2
    assert result["named_approved_promoted"] is True
    assert result["profile_mutated"] is False
    assert result["boot_state_before"] == before["boot_state"]
    assert result["boot_state_after"]["approved_entry"] == "nixos-heim-pc-approved-generation-10.conf"
    assert result["boot_state_after"]["recovery_entry"] == boot["recovery_entry"]
    assert result["boot_state_after"]["approved"] == CLOSURE
    assert result["prior_approved_generation"] == 9
    assert result["promoted_approved_generation"] == 10
    assert result["pre_persistent_state_sha256"] != result["post_persistent_state_sha256"]
    assert result["final_activation_receipt_established"] is False
    assert result["independent_runtime_readback_established"] is False
    assert result["persistent_state_observation_provenance_established"] is False
    assert state == {"current": CLOSURE, "profile": CLOSURE}
    assert not list(executor.GC_ROOT_DIR.iterdir())


def _promotion_readback_args(args):
    return {key: value for key, value in args.items()
            if key not in {"runner", "request_bundle"}}


def test_promotion_receipt_readback_and_replay_are_effect_free(
    approved_promotion_runtime, monkeypatch,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    receipt = executor.execute_persistent_promotion(**args)
    result_path = executor.REQUEST_ROOT / args["request_id"] / "promotion-receipt.json"
    assert executor._read_bound_json(result_path) == receipt
    assert result_path.stat().st_mode & 0o777 == 0o600
    before_calls = list(calls)
    readback = _promotion_readback_args(args)
    assert executor.read_promotion_receipt(**readback) == receipt
    with pytest.raises(executor.RuntimeExecutorError, match="already promoted"):
        executor.execute_persistent_promotion(**args)
    # Expired authorization is historical evidence, not a new effect grant.
    monkeypatch.setattr(executor, "_utc_now", lambda: "2099-01-01T00:00:00Z")
    assert executor.read_promotion_receipt(**readback) == receipt
    assert calls == before_calls


def test_promotion_receipt_readback_rejects_mismatched_request_and_boot(
    approved_promotion_runtime, monkeypatch,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    executor.execute_persistent_promotion(**args)
    before_calls = list(calls)
    readback = _promotion_readback_args(args)
    for field in ("expected_build_receipt_sha256", "expected_authority_sha256",
                  "expected_plan_sha256", "expected_target",
                  "expected_source_artifact_sha256", "expected_staging_receipt_sha256"):
        with pytest.raises(executor.RuntimeExecutorError):
            executor.read_promotion_receipt(**dict(readback, **{field: "f"*64}))
    other_boot = "33333333-3333-3333-3333-333333333333"
    with pytest.raises(executor.RuntimeExecutorError):
        executor.read_promotion_receipt(**dict(readback, expected_observed_boot_id=other_boot))
    monkeypatch.setattr(executor, "_read_boot_id", lambda: other_boot)
    with pytest.raises(executor.RuntimeExecutorError):
        executor.read_promotion_receipt(**readback)
    assert calls == before_calls


def test_promotion_receipt_publication_failure_never_repeats_effect(
    approved_promotion_runtime, monkeypatch,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime

    def fail(*_args):
        raise executor.RuntimeExecutorError("injected publication failure")

    monkeypatch.setattr(executor, "_publish_promotion_receipt", fail)
    with pytest.raises(executor.RuntimeExecutorError, match="promoted; receipt publication uncertain"):
        executor.execute_persistent_promotion(**args)
    assert boot["approved"] == CLOSURE
    assert generation["value"] == 10
    before_calls = list(calls)
    with pytest.raises(executor.RuntimeExecutorError):
        executor.execute_persistent_promotion(**args)
    assert calls == before_calls
    with pytest.raises(executor.RuntimeExecutorError, match="cannot securely open"):
        executor.read_promotion_receipt(**_promotion_readback_args(args))


def test_missing_rolling_recovery_stops_before_profile_write(approved_promotion_runtime):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    options["failure"] = "missing"
    with pytest.raises(executor.RuntimeExecutorError, match="rolling recovery entry drifted"):
        executor.execute_persistent_promotion(**args)
    assert not calls and generation["value"] == 9
    assert dict(boot, **state) == before["boot_state"]


def test_readback_requires_retained_boot_entry(approved_promotion_runtime):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    receipt = executor.execute_persistent_promotion(**args)
    options["failure"] = "lost"
    with pytest.raises(executor.RuntimeExecutorError, match="rolling recovery entry drifted"):
        executor.observe_approved_promotion(
            request_id="promotion-independent-readback",
            promotion_receipt=receipt,
            expected_promotion_receipt_sha256=managed_nix.sha256_json(receipt),
            expected_plan_sha256=receipt["plan_sha256"],
            expected_target=TARGET,
        )
    assert len(calls) == 2


@pytest.mark.parametrize("failure,expected_commands", [("set", 2), ("boot", 4), ("lost", 4)])
def test_boot_critical_promotion_failure_restores_exact_approved_generation(
    approved_promotion_runtime, failure, expected_commands,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    options["failure"] = failure
    with pytest.raises(executor.RuntimeExecutorError, match="prior boot state restored"):
        executor.execute_persistent_promotion(**args)
    assert generation["value"] == 9
    assert dict(boot, **state) == before["boot_state"]
    assert len(calls) == expected_commands
    assert any("--switch-generation" in argv for argv in calls)
    assert state == {"current": CLOSURE, "profile": CLOSURE}
    assert not list(executor.GC_ROOT_DIR.iterdir())


@pytest.mark.parametrize("failure", ["foreign-drift", "recovery"])
def test_boot_critical_promotion_incomplete_recovery_preserves_gc_roots(
    approved_promotion_runtime, failure,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    options["failure"] = failure
    with pytest.raises(executor.RuntimeExecutorError, match="recovery is incomplete"):
        executor.execute_persistent_promotion(**args)
    assert state == {"current": CLOSURE, "profile": CLOSURE}
    assert len(list(executor.GC_ROOT_DIR.iterdir())) == 2
    if failure == "foreign-drift":
        assert len(calls) == 1
        assert boot["recovery"] == CLOSURE


@pytest.mark.parametrize("drift", [
    "staging-digest", "other-build", "same-boot", "recovery", "authority",
    "wrong-expected-boot", "missing-expected-boot",
])
def test_boot_critical_promotion_rejects_unbound_successor_before_effect(
    approved_promotion_runtime, monkeypatch, drift,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    if drift == "staging-digest":
        args["expected_staging_receipt_sha256"] = "0"*64
    elif drift == "other-build":
        staged = args["request_bundle"]["staging-receipt.json"]
        staged["build_receipt_sha256"] = "0"*64
        staged.pop("receipt_sha256")
        staged["receipt_sha256"] = executor._sha256_json(staged)
        args["expected_staging_receipt_sha256"] = managed_nix.sha256_json(staged)
    elif drift == "same-boot":
        monkeypatch.setattr(executor, "_read_boot_id", lambda: before["staging_boot_id"])
    elif drift == "recovery":
        boot["recovery"] = CLOSURE
    elif drift == "authority":
        args["expected_authority_sha256"] = "0"*64
    elif drift == "wrong-expected-boot":
        args["expected_observed_boot_id"] = "33333333-3333-3333-3333-333333333333"
    elif drift == "missing-expected-boot":
        args.pop("expected_observed_boot_id")
    with pytest.raises((executor.RuntimeExecutorError, managed_nix.ManagedNixError)):
        executor.execute_persistent_promotion(**args)
    assert calls == []
    assert generation["value"] == 9
    assert state == {"current": CLOSURE, "profile": CLOSURE}
    assert not list(executor.GC_ROOT_DIR.iterdir())


def test_boot_critical_promotion_rechecks_successor_after_gc_pinning(
    approved_promotion_runtime, monkeypatch,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    original = executor._run_gc_root_command

    def pin(argv, closure):
        original(argv, closure)
        boot["oneshot"] = before["selected_entry"]

    monkeypatch.setattr(executor, "_run_gc_root_command", pin)
    with pytest.raises(executor.RuntimeExecutorError, match="post-boot state"):
        executor.execute_persistent_promotion(**args)
    assert calls == []
    assert generation["value"] == 9
    assert not list(executor.GC_ROOT_DIR.iterdir())


def test_named_approved_generation_reads_exact_retained_link(monkeypatch, tmp_path):
    monkeypatch.setattr(executor, "BOOT_PROFILE_ROOT", tmp_path)
    closure = tmp_path / "closure"
    closure.mkdir()
    generation = tmp_path / "heim-pc-approved-31-link"
    generation.symlink_to(closure)
    profile = tmp_path / "heim-pc-approved"
    profile.symlink_to(generation.name)
    assert executor._read_approved_generation(str(closure)) == 31
    profile.unlink()
    profile.symlink_to(closure)
    with pytest.raises(executor.RuntimeExecutorError, match="invalid named Approved generation"):
        executor._read_approved_generation(str(closure))


def test_observe_approved_promotion_returns_fresh_native_evidence_without_effect(
    approved_promotion_runtime,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    receipt = executor.execute_persistent_promotion(**args)
    old_calls = list(calls)
    result = executor.observe_approved_promotion(
        request_id="promotion-independent-readback",
        promotion_receipt=receipt,
        expected_promotion_receipt_sha256=managed_nix.sha256_json(receipt),
        expected_plan_sha256=receipt["plan_sha256"],
        expected_target=TARGET,
    )
    assert result["boot_state"] == receipt["boot_state_after"]
    assert result["observed_boot_id"] == receipt["boot_id"]
    assert result["persistent_state_observation"]["persistent_state_sha256"] == (
        receipt["post_persistent_state_sha256"]
    )
    assert result["persistent_state_observation"]["readback_evidence_sha256"] == (
        result["native_observation_sha256"]
    )
    assert result["independent_runtime_readback_established"] is False
    assert result["final_persistent_promotion_receipt_established"] is False
    assert result["application_health_established"] is False
    material = dict(result)
    self_digest = material.pop("receipt_sha256")
    assert self_digest == executor._sha256_json(material)
    for field in ("persistent_state_observation", "independent_runtime_readback_established",
                  "persistent_state_observation_provenance_established",
                  "final_persistent_promotion_receipt_established", "application_health_established"):
        material.pop(field)
    native_digest = material.pop("native_observation_sha256")
    assert native_digest == executor._sha256_json(material)
    assert managed_nix.validate_persistent_state_observation(
        result["persistent_state_observation"], now=result["observed_at"],
    ) == result["persistent_state_observation"]
    assert calls == old_calls
    assert not list(executor.GC_ROOT_DIR.iterdir())


@pytest.mark.parametrize("drift", [
    "digest", "self-digest", "plan", "target", "same-request",
    "boot", "selected-entry", "approved", "recovery", "oneshot",
    "generation", "old-link", "state-digest", "before-execution",
])
def test_observe_approved_promotion_rejects_stale_or_unbound_readback(
    approved_promotion_runtime, monkeypatch, drift,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    receipt = executor.execute_persistent_promotion(**args)
    old_calls = list(calls)
    observe = dict(
        request_id="promotion-independent-readback",
        promotion_receipt=receipt,
        expected_promotion_receipt_sha256=managed_nix.sha256_json(receipt),
        expected_plan_sha256=receipt["plan_sha256"],
        expected_target=TARGET,
    )
    if drift == "digest":
        observe["expected_promotion_receipt_sha256"] = "0"*64
    elif drift == "self-digest":
        receipt["receipt_sha256"] = "0"*64
        observe["expected_promotion_receipt_sha256"] = managed_nix.sha256_json(receipt)
    elif drift == "plan":
        observe["expected_plan_sha256"] = "0"*64
    elif drift == "target":
        observe["expected_target"] = "wrong-target"
    elif drift == "same-request":
        observe["request_id"] = receipt["request_id"]
    elif drift == "boot":
        monkeypatch.setattr(executor, "_read_boot_id", lambda: "33333333-3333-3333-3333-333333333333")
    elif drift == "selected-entry":
        monkeypatch.setattr(executor, "_read_efi_entry", lambda *_args, **_kw: "nixos-generation-99.conf")
    elif drift == "approved":
        boot["approved"] = PRIOR
    elif drift == "recovery":
        boot["recovery"] = CLOSURE
    elif drift == "oneshot":
        boot["oneshot"] = "nixos-generation-99.conf"
    elif drift == "generation":
        generation["value"] = 99
    elif drift == "old-link":
        def lost(*_args):
            raise executor.RuntimeExecutorError("retained generation unavailable")
        monkeypatch.setattr(executor, "_require_approved_generation", lost)
    elif drift == "state-digest":
        receipt["post_persistent_state_sha256"] = "0"*64
        receipt.pop("receipt_sha256")
        receipt["receipt_sha256"] = executor._sha256_json(receipt)
        observe["expected_promotion_receipt_sha256"] = managed_nix.sha256_json(receipt)
    elif drift == "before-execution":
        monkeypatch.setattr(executor, "_utc_now", lambda: "2000-01-01T00:00:00Z")
    with pytest.raises((executor.RuntimeExecutorError, managed_nix.ManagedNixError)):
        executor.observe_approved_promotion(**observe)
    assert calls == old_calls
    assert not list(executor.GC_ROOT_DIR.iterdir())


def test_observe_approved_promotion_rejects_drift_between_native_observations(
    approved_promotion_runtime, monkeypatch,
):
    state, boot, calls, generation, options, before, args = approved_promotion_runtime
    receipt = executor.execute_persistent_promotion(**args)
    old_calls = list(calls)
    original = executor._observe_boot_state
    reads = []

    def read(target):
        result = original(target)
        reads.append(result)
        if len(reads) == 1:
            boot["oneshot"] = "nixos-generation-99.conf"
        return result

    monkeypatch.setattr(executor, "_observe_boot_state", read)
    with pytest.raises(executor.RuntimeExecutorError, match="promoted boot state"):
        executor.observe_approved_promotion(
            request_id="promotion-independent-readback",
            promotion_receipt=receipt,
            expected_promotion_receipt_sha256=managed_nix.sha256_json(receipt),
            expected_plan_sha256=receipt["plan_sha256"],
            expected_target=TARGET,
        )
    assert calls == old_calls


def test_postboot_observation_binds_new_boot_and_exact_entry(boot_runtime, monkeypatch):
    state, boot, calls, candidate, receipt, observe = _postboot_fixture(boot_runtime, monkeypatch)
    before = list(calls)
    result = executor.observe_next_boot(**dict(observe, request_id="observation-bundle", request_bundle={"staging-receipt.json": receipt}))
    assert result["boot_identity_established"] is True
    assert result["application_health_established"] is False
    assert result["persistent_promotion_authorized"] is False
    assert result["selected_entry"] == candidate
    assert result["staging_boot_id"] != result["observed_boot_id"]
    assert result["boot_state"]["approved"] == PRIOR
    assert result["persistent_state_kind"] == "heim_pc.nixos_persistent_runtime_state_v2"
    assert result["persistent_state_sha256"] == executor.persistent_state_sha256(
        target=TARGET, boot_state=result["boot_state"],
    )
    material = dict(result)
    digest = material.pop("receipt_sha256")
    assert digest == executor._sha256_json(material)
    assert calls == before


@pytest.mark.parametrize("drift", ["same-boot", "wrong-closure", "wrong-entry", "oneshot-present", "approved-drift", "digest", "self-digest", "target"])
def test_postboot_observation_rejects_unproven_boot(boot_runtime, monkeypatch, drift):
    state, boot, calls, candidate, receipt, observe = _postboot_fixture(boot_runtime, monkeypatch)
    if drift == "same-boot":
        monkeypatch.setattr(executor, "_read_boot_id", lambda: receipt["staging_boot_id"])
    elif drift == "wrong-closure":
        boot["booted"] = PRIOR
    elif drift == "wrong-entry":
        monkeypatch.setattr(executor, "_read_efi_entry", lambda *_args, **_kw: "nixos-generation-99.conf")
    elif drift == "oneshot-present":
        boot["oneshot"] = candidate
    elif drift == "approved-drift":
        boot["approved"] = CLOSURE
    elif drift == "digest":
        observe["expected_staging_receipt_sha256"] = "0" * 64
    elif drift == "self-digest":
        receipt["receipt_sha256"] = "0" * 64
        path = executor.REQUEST_ROOT / observe["request_id"] / "staging-receipt.json"
        path.write_text(json.dumps(receipt), encoding="utf-8")
        observe["expected_staging_receipt_sha256"] = managed_nix.sha256_json(receipt)
    elif drift == "target":
        observe["expected_target"] = "unrelated-target"
    before = list(calls)
    with pytest.raises(executor.RuntimeExecutorError):
        executor.observe_next_boot(**observe)
    assert calls == before


def test_existing_oneshot_refuses_without_effect(boot_runtime):
    state, boot, calls, runner, candidate, args = boot_runtime
    boot["oneshot"] = candidate
    with pytest.raises(executor.RuntimeExecutorError, match="existing OneShot"):
        executor.execute_activation(runner=runner, **args)
    assert calls == []
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert boot["oneshot"] == candidate


def test_partial_owned_oneshot_failure_restores_prior_state(boot_runtime):
    state, boot, calls, runner, candidate, args = boot_runtime

    def fail_after_set(argv, closure):
        runner(argv, closure)
        if "set-oneshot" in argv and argv[-1]:
            raise executor.RuntimeExecutorError("injected partial EFI write")

    with pytest.raises(executor.RuntimeExecutorError, match="injected partial EFI write"):
        executor.execute_activation(runner=fail_after_set, **args)
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert boot["oneshot"] is None
    assert ["set-oneshot", ""] in [cmd[-2:] for cmd in calls]
    assert not list(executor.GC_ROOT_DIR.iterdir())


def test_next_boot_recovery_bypass_is_scoped_to_older_boot_restore(boot_runtime):
    state, boot, calls, runner, candidate, args = boot_runtime
    seen = []

    def fail_after_set(argv, closure):
        if argv[-1] == "boot":
            seen.append((closure, executor._minimal_env(closure).get("NIXOS_NO_CHECK")))
        runner(argv, closure)
        if "set-oneshot" in argv and argv[-1]:
            raise executor.RuntimeExecutorError("injected partial EFI write")

    with pytest.raises(executor.RuntimeExecutorError, match="prior boot state restored"):
        executor.execute_activation(runner=fail_after_set, **args)
    assert seen == [(CLOSURE, None), (PRIOR, "1")]
    assert "NIXOS_NO_CHECK" not in executor._minimal_env(PRIOR)
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert boot["oneshot"] is None


def test_foreign_oneshot_before_our_effect_is_not_cleared(boot_runtime):
    state, boot, calls, runner, candidate, args = boot_runtime

    def foreign_selection(argv, closure):
        runner(argv, closure)
        if argv[-1] == "boot":
            boot["oneshot"] = candidate

    with pytest.raises(executor.RuntimeExecutorError, match="recovery"):
        executor.execute_activation(runner=foreign_selection, **args)
    assert boot["oneshot"] == candidate
    assert not any("set-oneshot" in cmd for cmd in calls)
    assert list(executor.GC_ROOT_DIR.iterdir())


def test_read_boot_id_requires_kernel_uuid(monkeypatch, tmp_path):
    path = tmp_path / "boot_id"
    monkeypatch.setattr(executor, "BOOT_ID_PATH", path)
    boot_id = "f40f9628-a1bb-4eb8-bfda-25e2cb469845"
    path.write_text(boot_id + "\n", encoding="ascii")
    assert executor._read_boot_id() == boot_id
    for invalid in ("", "not-a-uuid", boot_id + "\nextra", " " + boot_id):
        path.write_text(invalid, encoding="ascii")
        with pytest.raises(executor.RuntimeExecutorError, match="invalid kernel boot ID"):
            executor._read_boot_id()


def test_read_native_efi_entry(monkeypatch, tmp_path):
    monkeypatch.setattr(executor, "EFI_VAR_ROOT", tmp_path)
    name = "LoaderEntryOneShot"
    path = tmp_path / (name + "-" + executor.EFI_LOADER_GUID)
    assert executor._read_efi_entry(name, optional=True) is None
    entry = "nixos-generation-42.conf"
    path.write_bytes(bytes([7, 0, 0, 0]) + (entry + chr(0)).encode("utf-16-le"))
    assert executor._read_efi_entry(name, optional=True) == entry
    path.write_bytes(bytes([7, 0, 0, 0]) + entry.encode("utf-16-le"))
    with pytest.raises(executor.RuntimeExecutorError):
        executor._read_efi_entry(name, optional=True)


def test_dedicated_scope_requires_exact_request_bound_scope(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    membership = tmp_path / "self-cgroup"
    cgroup_root = tmp_path / "sys-fs-cgroup"
    request_id = "activation-scope"
    expected = executor._expected_dedicated_scope(request_id)
    scope_dir = cgroup_root / "system.slice" / f"heim-pc-nixos-day2-{request_id}.scope"
    scope_dir.mkdir(parents=True)
    (scope_dir / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
    membership.write_text(f"0::{expected}\n", encoding="utf-8")
    monkeypatch.setattr(executor, "SELF_CGROUP_PATH", membership)
    monkeypatch.setattr(executor, "CGROUP_ROOT", cgroup_root)

    assert executor._require_dedicated_scope(request_id) == expected

    membership.write_text(
        "0::/system.slice/heim-pc-nixos-day2-other.scope\n",
        encoding="utf-8",
    )
    with pytest.raises(
        executor.RuntimeExecutorError,
        match="must run in dedicated transient scope",
    ):
        executor._require_dedicated_scope(request_id)


def test_dedicated_scope_rejects_peer_before_mutation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    membership = tmp_path / "self-cgroup"
    cgroup_root = tmp_path / "sys-fs-cgroup"
    request_id = "activation-scope-peer"
    expected = executor._expected_dedicated_scope(request_id)
    scope_dir = cgroup_root / "system.slice" / f"heim-pc-nixos-day2-{request_id}.scope"
    scope_dir.mkdir(parents=True)
    (scope_dir / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
    escaped = scope_dir / "escaped"
    escaped.mkdir()
    (escaped / "cgroup.procs").write_text("424242\n", encoding="ascii")
    membership.write_text(f"0::{expected}\n", encoding="utf-8")
    monkeypatch.setattr(executor, "SELF_CGROUP_PATH", membership)
    monkeypatch.setattr(executor, "CGROUP_ROOT", cgroup_root)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="must contain only the executor before mutation",
    ):
        executor._require_dedicated_scope(request_id)


def test_manager_service_requires_exact_request_cgroup_and_manager_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    request_id = "activation-service"
    expected = executor.DEDICATED_SERVICE_TEMPLATE.format(request_id=request_id)
    root = tmp_path / "cgroup"
    unit_dir = root / expected.lstrip("/")
    unit_dir.mkdir(parents=True)
    (unit_dir / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
    membership = tmp_path / "membership"
    membership.write_text(f"0::{expected}\n", encoding="utf-8")
    monkeypatch.setattr(executor, "CGROUP_ROOT", root)
    monkeypatch.setattr(executor, "SELF_CGROUP_PATH", membership)
    identities = []
    monkeypatch.setattr(executor, "_require_manager_service_identity", identities.append)
    assert executor._require_dedicated_scope(request_id) == expected
    assert identities == [expected]
    for wrong in (
        "/system.slice/heim-pc-nixos-day2-other.service",
        "/user.slice/heim-pc-nixos-day2-activation-service.service",
        expected + "\n0::" + expected,
    ):
        membership.write_text(f"0::{wrong}\n", encoding="utf-8")
        with pytest.raises(executor.RuntimeExecutorError, match="dedicated transient scope"):
            executor._require_dedicated_scope(request_id)
    assert identities == [expected]
    membership.write_text(f"0::{expected}\n", encoding="utf-8")
    peer = unit_dir / "peer"
    peer.mkdir()
    (peer / "cgroup.procs").write_text("424242\n", encoding="ascii")
    with pytest.raises(executor.RuntimeExecutorError, match="only the executor"):
        executor._require_dedicated_scope(request_id)


def test_manager_service_readback_is_exact_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    cgroup = executor.DEDICATED_SERVICE_TEMPLATE.format(request_id="activation-service")
    unit = Path(cgroup).name
    prior = "/nix/store/" + "a" * 32 + "-nixos-system-heim-pc-fixture"
    monkeypatch.setattr(executor.os, "getppid", lambda: 1)
    monkeypatch.setattr(executor, "_resolve_link", lambda *a, **k: prior)
    monkeypatch.setattr(executor, "_require_executable", lambda p, **k: p)
    good = [f"Id={unit}", "Type=exec", "Transient=yes", f"MainPID={os.getpid()}",
            f"ControlGroup={cgroup}", "Restart=no", "ControlPID=0", "ActiveState=active",
            "SubState=running", "RuntimeMaxUSec=infinity", "TimeoutStopUSec=infinity",
            "WatchdogUSec=0", "RemainAfterExit=no", "Delegate=no", "KillMode=mixed"]
    hooks = [json.dumps({"type": "a(sasbttttuii)", "data": []})] * 6
    empty_force = json.dumps({"type": "(aiai)", "data": [[], []]})
    lifecycle = hooks + [empty_force]
    responses = []

    def run(argv, **kwargs):
        if argv[0].endswith("/systemctl"):
            assert argv[:6] == [prior + "/sw/bin/systemctl", "--system", "--no-pager", "--all", "show", unit]
            assert set(argv[6:]) == {"--property=" + line.split("=", 1)[0] for line in good}
        else:
            assert argv == [prior + "/sw/bin/busctl", "--system", "--json=short", "get-property",
                            "org.freedesktop.systemd1", "/org/freedesktop/systemd1/unit/heim_2dpc_2dnixos_2dday2_2dactivation_2dservice_2eservice",
                            "org.freedesktop.systemd1.Service", "ExecStartPre", "ExecStartPost", "ExecStop",
                            "ExecStopPost", "ExecReload", "ExecCondition", "RestartForceExitStatus"]
        assert kwargs["env"] == executor._minimal_env(prior)
        assert kwargs["timeout"] == 10
        return responses.pop(0)

    monkeypatch.setattr(executor.subprocess, "run", run)
    def response(lines, code=0):
        return SimpleNamespace(returncode=code, stdout=("\n".join(lines) + "\n").encode())
    responses.extend([response(good), response(lifecycle)])
    executor._require_manager_service_identity(cgroup)
    for key, value in (
        ("Transient", "no"), ("Type", "forking"), ("MainPID", "0"),
        ("ControlGroup", "/system.slice/other.service"), ("Restart", "on-failure"),
        ("ControlPID", "123"), ("ActiveState", "activating"), ("SubState", "start-post"),
        ("RuntimeMaxUSec", "1min"), ("TimeoutStopUSec", "1s"), ("WatchdogUSec", "1s"),
        ("RemainAfterExit", "yes"), ("Delegate", "yes"), ("KillMode", "process"),
    ):
        lines = [f"{key}={value}" if line.startswith(key + "=") else line for line in good]
        responses.append(response(lines))
        with pytest.raises(executor.RuntimeExecutorError, match="service manager"):
            executor._require_manager_service_identity(cgroup)
    for lines in (good + [good[0]], good[:-1], ["x" * (executor.MAX_CGROUP_BYTES + 1)]):
        responses.append(response(lines))
        with pytest.raises(executor.RuntimeExecutorError, match="service manager"):
            executor._require_manager_service_identity(cgroup)
    for index in range(len(hooks)):
        bad = hooks.copy()
        bad[index] = json.dumps({"type": "a(sasbttttuii)", "data": [["unexpected-hook"]]})
        responses.extend([response(good), response(bad + [empty_force])])
        with pytest.raises(executor.RuntimeExecutorError, match="lifecycle hooks"):
            executor._require_manager_service_identity(cgroup)
    for forced in ({"type": "(aiai)", "data": [[1], []]},
                   {"type": "(aiai)", "data": [[], [15]]}):
        responses.extend([response(good), response(hooks + [json.dumps(forced)])])
        with pytest.raises(executor.RuntimeExecutorError, match="forced-restart status"):
            executor._require_manager_service_identity(cgroup)
    for bad in (lifecycle[:-1], lifecycle + [hooks[0]], ["{}"] * 7, ["not-json"] * 7):
        responses.extend([response(good), response(bad)])
        with pytest.raises(executor.RuntimeExecutorError, match="service manager"):
            executor._require_manager_service_identity(cgroup)
    responses.append(response(good, 1))
    with pytest.raises(executor.RuntimeExecutorError, match="readback failed"):
        executor._require_manager_service_identity(cgroup)
    responses.extend([response(good), response(lifecycle, 1)])
    with pytest.raises(executor.RuntimeExecutorError, match="readback failed"):
        executor._require_manager_service_identity(cgroup)
    monkeypatch.setattr(executor.os, "getppid", lambda: 2)
    with pytest.raises(executor.RuntimeExecutorError, match="parented by PID 1"):
        executor._require_manager_service_identity(cgroup)
    assert not responses


def test_scope_cgroup_resolver_rejects_unrelated_or_malformed_units() -> None:
    for path in ("/system.slice/unrelated.service", "/system.slice/unrelated.scope",
                 "/system.slice/heim-pc-nixos-day2-.service", "/system.slice/heim-pc-nixos-day2-x/y.service"):
        with pytest.raises(executor.RuntimeExecutorError, match="scope path is invalid"):
            executor._scope_cgroup_dir(path)


def test_service_lock_revalidates_manager_before_effect(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cgroup = executor.DEDICATED_SERVICE_TEMPLATE.format(request_id="activation-service")
    lock = tmp_path / "activation.lock"
    monkeypatch.setattr(executor, "LOCK_PATH", lock)
    def reject(path):
        assert path == cgroup
        raise executor.RuntimeExecutorError("manager lifecycle changed")
    monkeypatch.setattr(executor, "_require_manager_service_identity", reject)
    with pytest.raises(executor.RuntimeExecutorError, match="manager lifecycle changed"):
        with executor._exclusive_lock(cgroup):
            pytest.fail("must not acquire lock or mutate")
    assert not lock.exists()


def test_active_scope_quiescence_waits_for_escaped_peer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    cgroup_dir = tmp_path / "scope"
    cgroup_dir.mkdir()
    procs = cgroup_dir / "cgroup.procs"
    procs.write_text(f"{os.getpid()}\n", encoding="ascii")
    escaped = cgroup_dir / "escaped"
    escaped.mkdir()
    escaped_procs = escaped / "cgroup.procs"
    escaped_procs.write_text("424242\n", encoding="ascii")
    sleeps = 0

    def resolve_peer(_seconds: float) -> None:
        nonlocal sleeps
        sleeps += 1
        escaped_procs.write_text("", encoding="ascii")

    monkeypatch.setattr(executor.time, "sleep", resolve_peer)
    token = executor._ACTIVE_SCOPE_CGROUP.set(cgroup_dir)
    try:
        executor._wait_for_active_scope_peer_quiescence()
    finally:
        executor._ACTIVE_SCOPE_CGROUP.reset(token)

    assert sleeps == 1


def test_wrong_scope_is_rejected_before_request_loading(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    cgroup = tmp_path / "cgroup"
    cgroup.write_text("0::/system.slice/not-the-bound-request.scope\n", encoding="utf-8")
    monkeypatch.setattr(executor, "SELF_CGROUP_PATH", cgroup)
    monkeypatch.setattr(executor.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        executor,
        "_load_request",
        lambda _request_id: pytest.fail("request must not be loaded"),
    )

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="must run in dedicated transient scope",
    ):
        executor.execute_activation(
            request_id="activation-scope-guard",
            expected_build_receipt_sha256="a" * 64,
            expected_authority_sha256="b" * 64,
            expected_plan_sha256="c" * 64,
            expected_target=TARGET,
        )


def test_gc_root_argv_is_closure_bound_and_forbids_runtime_realization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(executor, "_require_executable", lambda path, **_: path)
    root_path = Path("/nix/var/nix/gcroots/heim-pc-day2/request-01-target")
    argv = executor._gc_root_argv(PRIOR, root_path, CLOSURE)

    assert argv[0] == f"{PRIOR}/sw/bin/nix-store"
    assert argv[argv.index("--realise") + 1] == CLOSURE
    assert argv[argv.index("--add-root") + 1] == str(root_path)
    assert ["--option", "substitute", "false"] == argv[
        argv.index("--option") : argv.index("--option") + 3
    ]
    assert ["--option", "max-jobs", "0"] in [
        argv[index : index + 3]
        for index, value in enumerate(argv)
        if value == "--option"
    ]
    env = executor._minimal_env(PRIOR)
    assert env["NIX_CONFIG"] == "substitute = false\nbuilders =\nmax-jobs = 0\n"


def test_transaction_gc_roots_are_verified_and_removed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    root_dir = tmp_path / "gcroots"
    root_dir.mkdir(mode=0o700)
    prior = tmp_path / "prior-closure"
    target = tmp_path / "target-closure"
    prior.mkdir()
    target.mkdir()
    prior_closure = str(prior.resolve())
    target_closure = str(target.resolve())
    monkeypatch.setattr(executor, "GC_ROOT_DIR", root_dir)
    monkeypatch.setattr(executor, "TRUSTED_UID", os.geteuid())
    monkeypatch.setattr(executor, "_require_executable", lambda path, **_: path)
    events: list[tuple[str, str]] = []

    def register(argv, executor_closure):
        assert executor_closure == prior_closure
        argv = list(argv)
        root_path = Path(argv[argv.index("--add-root") + 1])
        target_value = argv[argv.index("--realise") + 1]
        root_path.symlink_to(target_value)
        events.append(("protected", root_path.name))

    monkeypatch.setattr(executor, "_run_gc_root_command", register)

    with executor._pinned_transaction_closures(
        request_id="gc-root-lifetime",
        prior_closure=prior_closure,
        target_closure=target_closure,
    ) as (roots, argvs, release_roots, _retain_roots):
        assert os.readlink(roots["prior"]) == prior_closure
        assert os.readlink(roots["target"]) == target_closure
        assert [argv[argv.index("--realise") + 1] for argv in argvs] == [
            prior_closure,
            target_closure,
        ]
        release_roots()

    assert not os.path.lexists(roots["prior"])
    assert not os.path.lexists(roots["target"])
    assert events == [
        ("protected", "gc-root-lifetime-prior"),
        ("protected", "gc-root-lifetime-target"),
    ]


@pytest.mark.parametrize("target_root_state", ["missing", "wrong"])
def test_transaction_gc_root_registration_must_materialize_exact_roots(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    target_root_state: str,
) -> None:
    root_dir = tmp_path / "gcroots"
    root_dir.mkdir(mode=0o700)
    prior = tmp_path / "prior-closure"
    target = tmp_path / "target-closure"
    prior.mkdir()
    target.mkdir()
    prior_closure = str(prior.resolve())
    target_closure = str(target.resolve())
    monkeypatch.setattr(executor, "GC_ROOT_DIR", root_dir)
    monkeypatch.setattr(executor, "TRUSTED_UID", os.geteuid())
    monkeypatch.setattr(executor, "_require_executable", lambda path, **_: path)
    calls = 0

    def register(argv, _executor_closure):
        nonlocal calls
        calls += 1
        argv = list(argv)
        root_path = Path(argv[argv.index("--add-root") + 1])
        expected = argv[argv.index("--realise") + 1]
        if calls == 1:
            root_path.symlink_to(expected)
        elif target_root_state == "wrong":
            root_path.symlink_to(prior_closure)

    monkeypatch.setattr(executor, "_run_gc_root_command", register)

    with pytest.raises(executor.RuntimeExecutorError):
        with executor._pinned_transaction_closures(
            request_id="gc-root-invalid",
            prior_closure=prior_closure,
            target_closure=target_closure,
        ):
            pytest.fail("effect must not start without both exact GC roots")

    prior_root = root_dir / "gc-root-invalid-prior"
    target_root = root_dir / "gc-root-invalid-target"
    assert not os.path.lexists(prior_root)
    if os.path.lexists(target_root):
        target_root.unlink()


def test_transaction_gc_roots_span_activation_recovery(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = _future_test_plan(receipt, authority)
    request_id = "activation-gc-recovery"
    write_request(request_root, request_id, receipt, authority, plan)
    _allow_future_activation(monkeypatch)
    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")
    calls = 0

    def failing_once(argv, target_closure):
        nonlocal calls
        calls += 1
        assert prior_root.is_symlink()
        assert target_root.is_symlink()
        if calls == 1:
            state["current"] = CLOSURE
            raise executor.RuntimeExecutorError("simulated effect failure")
        runner(argv, target_closure)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        executor.execute_activation(
            request_id=request_id,
            runner=failing_once,
            **bindings(receipt, authority, plan),
        )

    assert state == {"current": PRIOR, "profile": PRIOR}
    assert not os.path.lexists(prior_root)
    assert not os.path.lexists(target_root)


def test_persistent_promotion_keeps_both_gc_roots_through_recovery(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    plan = persistent_plan(receipt, authority)
    request_id = "promotion-gc-recovery"
    write_request(request_root, request_id, receipt, authority, plan)
    _allow_future_promotion(monkeypatch)
    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")
    calls = 0

    def failing_switch(argv, target_closure):
        nonlocal calls
        calls += 1
        assert prior_root.is_symlink()
        assert target_root.is_symlink()
        if calls == 2:
            state["current"] = CLOSURE
            raise executor.RuntimeExecutorError("simulated promotion switch failure")
        runner(argv, target_closure)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=failing_switch,
            **bindings(receipt, authority, plan),
        )

    assert calls == 4
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert not os.path.lexists(prior_root)
    assert not os.path.lexists(target_root)


@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
@pytest.mark.parametrize("drift_field", ["current", "profile"])
def test_recovery_refuses_external_closure_drift_and_retains_gc_roots(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    drift_field: str,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    foreign = "/nix/store/33333333333333333333333333333333-nixos-system-heim-pc-foreign"
    request_id = f"{operation}-foreign-{drift_field}"
    calls: list[list[str]] = []

    def effect_then_external_drift(argv, target_closure):
        calls.append(list(argv))
        runner(argv, target_closure)
        effect_count = 1 if operation == "activation" else 2
        if len(calls) == effect_count:
            state[drift_field] = foreign
            raise executor.RuntimeExecutorError("simulated effect failure after external drift")

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_activation(monkeypatch)
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=effect_then_external_drift,
            **bindings(receipt, authority, plan),
        )
        expected_calls = 1
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_promotion(monkeypatch)
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=effect_then_external_drift,
            **bindings(receipt, authority, plan),
        )
        expected_calls = 2

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="recovery is incomplete",
    ):
        invoke()

    assert len(calls) == expected_calls
    assert state[drift_field] == foreign
    other = "profile" if drift_field == "current" else "current"
    assert state[other] in {PRIOR, CLOSURE}

    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")
    assert prior_root.is_symlink()
    assert target_root.is_symlink()
    assert os.readlink(prior_root) == PRIOR
    assert os.readlink(target_root) == CLOSURE
    prior_root.unlink()
    target_root.unlink()


def test_recovery_rechecks_external_drift_before_later_rollback_effect(
    runtime,
) -> None:
    _request_root, state, runner = runtime
    foreign = "/nix/store/33333333333333333333333333333333-nixos-system-heim-pc-foreign"
    state.update({"current": CLOSURE, "profile": CLOSURE})
    calls: list[list[str]] = []

    def drift_after_profile_rollback(argv, target_closure):
        calls.append(list(argv))
        runner(argv, target_closure)
        if len(calls) == 1:
            state["current"] = foreign

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="current system drifted outside bound transaction closures",
    ):
        executor._recover(
            prior_closure=PRIOR,
            target_closure=CLOSURE,
            mode="switch",
            runner=drift_after_profile_rollback,
            profile_may_have_changed=True,
        )

    assert len(calls) == 1
    assert "--profile" in calls[0]
    assert state == {"current": foreign, "profile": PRIOR}


@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
def test_incomplete_recovery_retains_transaction_gc_roots(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    request_id = f"{operation}-gc-recovery-incomplete"

    def failing_effect(_argv, _target_closure):
        state["current"] = CLOSURE
        if operation == "persistent-promotion":
            state["profile"] = CLOSURE
        raise executor.RuntimeExecutorError("simulated effect failure")

    def incomplete_recovery(**_kwargs):
        prior_root = executor._gc_root_path(request_id, "prior")
        target_root = executor._gc_root_path(request_id, "target")
        assert prior_root.is_symlink()
        assert target_root.is_symlink()
        assert os.readlink(prior_root) == PRIOR
        assert os.readlink(target_root) == CLOSURE
        raise executor.RuntimeExecutorError("simulated recovery failure")

    monkeypatch.setattr(executor, "_recover", incomplete_recovery)

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_activation(monkeypatch)
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=failing_effect,
            **bindings(receipt, authority, plan),
        )
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_promotion(monkeypatch)
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=failing_effect,
            **bindings(receipt, authority, plan),
        )

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="recovery is incomplete",
    ):
        invoke()

    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")
    assert prior_root.is_symlink()
    assert target_root.is_symlink()
    assert os.readlink(prior_root) == PRIOR
    assert os.readlink(target_root) == CLOSURE

    prior_root.unlink()
    target_root.unlink()


@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
def test_uncertain_recovery_preserves_exception_and_transaction_gc_roots(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    request_id = f"{operation}-gc-recovery-uncertain"

    def failing_effect(_argv, _target_closure):
        state["current"] = CLOSURE
        if operation == "persistent-promotion":
            state["profile"] = CLOSURE
        raise executor.RuntimeExecutorError("simulated effect failure")

    def uncertain_recovery(**_kwargs):
        prior_root = executor._gc_root_path(request_id, "prior")
        target_root = executor._gc_root_path(request_id, "target")
        assert prior_root.is_symlink()
        assert target_root.is_symlink()
        assert os.readlink(prior_root) == PRIOR
        assert os.readlink(target_root) == CLOSURE
        raise executor._ProcessTerminationUncertain("simulated uncertain recovery")

    monkeypatch.setattr(executor, "_recover", uncertain_recovery)

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_activation(monkeypatch)
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=failing_effect,
            **bindings(receipt, authority, plan),
        )
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_promotion(monkeypatch)
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=failing_effect,
            **bindings(receipt, authority, plan),
        )

    with pytest.raises(
        executor._ProcessTerminationUncertain,
        match="simulated uncertain recovery",
    ):
        invoke()

    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")
    assert prior_root.is_symlink()
    assert target_root.is_symlink()
    assert os.readlink(prior_root) == PRIOR
    assert os.readlink(target_root) == CLOSURE
    prior_root.unlink()
    target_root.unlink()


def test_uncertain_effect_keeps_transaction_gc_roots_fail_closed(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, _state, _runner = runtime
    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = _future_test_plan(receipt, authority)
    request_id = "activation-gc-uncertain"
    write_request(request_root, request_id, receipt, authority, plan)
    _allow_future_activation(monkeypatch)

    with pytest.raises(
        executor._ProcessTerminationUncertain,
        match="simulated uncertain mutation",
    ):
        executor.execute_activation(
            request_id=request_id,
            runner=lambda _argv, _target: (_ for _ in ()).throw(
                executor._ProcessTerminationUncertain(
                    "simulated uncertain mutation"
                )
            ),
            **bindings(receipt, authority, plan),
        )

    prior_root = executor._gc_root_path(request_id, "prior")
    target_root = executor._gc_root_path(request_id, "target")
    assert prior_root.is_symlink()
    assert target_root.is_symlink()
    prior_root.unlink()
    target_root.unlink()


@pytest.mark.parametrize("operation", ["activation", "persistent-promotion"])
@pytest.mark.parametrize("cleanup_failure", ["unlink", "missing"])
def test_post_effect_gc_root_cleanup_failure_recovers_before_returning_error(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    cleanup_failure: str,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    request_id = f"{operation}-gc-{cleanup_failure}-recovery"
    original_remove = executor._remove_gc_root
    unlink_failed = False
    missing_injected = False
    effect_calls = 0

    def fail_target_cleanup_once(path: Path, expected_target: str) -> None:
        nonlocal unlink_failed
        if (
            cleanup_failure == "unlink"
            and path.name.endswith("-target")
            and not unlink_failed
        ):
            unlink_failed = True
            raise executor.RuntimeExecutorError(
                "simulated target GC root unlink failure"
            )
        original_remove(path, expected_target)

    monkeypatch.setattr(executor, "_remove_gc_root", fail_target_cleanup_once)

    def effect_runner(argv, target_closure):
        nonlocal effect_calls, missing_injected
        runner(argv, target_closure)
        effect_calls += 1
        last_effect = (
            operation == "activation"
            or (operation == "persistent-promotion" and effect_calls == 2)
        )
        if cleanup_failure == "missing" and last_effect and not missing_injected:
            missing_injected = True
            executor._gc_root_path(request_id, "target").unlink()

    if operation == "activation":
        authority = activation_authority(receipt, mode="next-boot")
        plan = _future_test_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_activation(monkeypatch)
        invoke = lambda: executor.execute_activation(
            request_id=request_id,
            runner=effect_runner,
            **bindings(receipt, authority, plan),
        )
    else:
        authority = persistent_authority(receipt)
        plan = persistent_plan(receipt, authority)
        write_request(request_root, request_id, receipt, authority, plan)
        _allow_future_promotion(monkeypatch)
        invoke = lambda: executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=effect_runner,
            **bindings(receipt, authority, plan),
        )

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        invoke()

    if cleanup_failure == "unlink":
        assert unlink_failed is True
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert not os.path.lexists(executor._gc_root_path(request_id, "prior"))
    assert not os.path.lexists(executor._gc_root_path(request_id, "target"))


def test_persistent_state_digest_distinguishes_testboot_from_approved_promotion() -> None:
    # The current/booted/system links already point at the candidate after
    # the testboot. Only the named Approved profile and boot defaults advance.
    old_entry = "nixos-heim-pc-approved-generation-31.conf"
    new_entry = "nixos-heim-pc-approved-generation-32.conf"
    recovery_entry = "nixos-heim-pc-recovery-generation-1.conf"
    testboot = {
        "current": CLOSURE, "booted": CLOSURE, "profile": CLOSURE,
        "approved": PRIOR, "recovery": PRIOR,
        "approved_entry": old_entry, "recovery_entry": recovery_entry,
        "default": old_entry, "loader_default": old_entry,
        "sysfail": recovery_entry, "oneshot": None,
    }
    promoted = dict(testboot, approved=CLOSURE, approved_entry=new_entry,
                    default=new_entry, loader_default=new_entry)
    assert executor.persistent_state_sha256(target=TARGET, boot_state=testboot) != (
        executor.persistent_state_sha256(target=TARGET, boot_state=promoted)
    )


@pytest.mark.parametrize("changes", [
    {"current": CLOSURE}, {"profile": CLOSURE}, {"booted": CLOSURE},
    {"approved": CLOSURE}, {"recovery": CLOSURE},
    {"oneshot": "nixos-generation-42.conf"},
    {"approved_entry": "nixos-heim-pc-approved-generation-32.conf",
     "default": "nixos-heim-pc-approved-generation-32.conf",
     "loader_default": "nixos-heim-pc-approved-generation-32.conf"},
    {"recovery_entry": "nixos-heim-pc-recovery-generation-2.conf",
     "sysfail": "nixos-heim-pc-recovery-generation-2.conf"},
])
def test_persistent_state_digest_changes_with_runtime_state(changes) -> None:
    prior = executor.persistent_state_sha256(
        target=TARGET, boot_state=persistent_boot_state(),
    )
    changed = executor.persistent_state_sha256(
        target=TARGET, boot_state=persistent_boot_state(**changes),
    )
    assert prior != changed


@pytest.mark.parametrize("changes", [
    {"approved": "/tmp/not-a-closure"},
    {"default": "nixos-generation-42.conf"},
    {"loader_default": "nixos-generation-42.conf"},
    {"sysfail": "nixos-generation-42.conf"},
    {"oneshot": "not-a-native-entry"},
    {"unbound": "extra"},
])
def test_persistent_state_digest_rejects_invalid_boot_state(changes) -> None:
    with pytest.raises(executor.RuntimeExecutorError):
        executor.persistent_state_sha256(
            target=TARGET, boot_state=persistent_boot_state(**changes),
        )


def test_promotion_reauthorizes_approved_preimage_after_gc_setup(runtime, monkeypatch):
    request_root, state, _runner = runtime
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    plan = persistent_plan(receipt, authority)
    request_id = "approved-preimage-drift"
    write_request(request_root, request_id, receipt, authority, plan)
    _allow_future_promotion(monkeypatch)
    boot = persistent_boot_state()
    monkeypatch.setattr(executor, "_observe_boot_state", lambda _: dict(boot, **state))
    authorization_digests = []

    def authorize(build, candidate, candidate_plan, **kwargs):
        authorization_digests.append(kwargs["expected_prior_persistent_state_sha256"])
        # Exercise the actual unpatched validator. Only the runtime's current
        # universal boot-critical floor is replaced by the future-mode fixture.
        checked = managed_nix.authorize_persistent_promotion_execution(
            build, candidate, candidate_plan, **kwargs,
        )
        new_entry = "nixos-heim-pc-approved-generation-32.conf"
        boot.update(approved=CLOSURE, approved_entry=new_entry,
                    default=new_entry, loader_default=new_entry)
        return checked

    monkeypatch.setattr(executor.managed_nix, "authorize_persistent_promotion_execution", authorize)
    with pytest.raises(managed_nix.ManagedNixError, match="prior persistent state does not match"):
        executor.execute_persistent_promotion(
            request_id=request_id,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=lambda *_args: pytest.fail("no effect after Approved drift"),
            **bindings(receipt, authority, plan),
        )
    assert len(authorization_digests) == 2
    assert authorization_digests[0] == authority["prior_persistent_state_sha256"]
    assert authorization_digests[0] != authorization_digests[1]
    assert state == {"current": PRIOR, "profile": PRIOR}
    assert not list(executor.GC_ROOT_DIR.iterdir())


def test_legacy_persistent_state_digest_cannot_authorize_new_preimage() -> None:
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    legacy = executor._sha256_json({
        "schema_version": 1,
        "kind": "heim_pc.nixos_persistent_runtime_state_v1",
        "target": TARGET,
        "current_closure": PRIOR,
        "persistent_profile_closure": PRIOR,
    })
    authority["prior_persistent_state_sha256"] = legacy
    with pytest.raises(managed_nix.ManagedNixError, match="prior persistent state does not match"):
        managed_nix.validate_persistent_promotion_authority(
            receipt, authority,
            expected_authority_sha256=managed_nix.sha256_json(authority),
            expected_target=TARGET,
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            expected_prior_closure=PRIOR,
            expected_prior_persistent_state_sha256=executor.persistent_state_sha256(
                target=TARGET, boot_state=persistent_boot_state(),
            ),
            now=NOW,
        )


@pytest.mark.parametrize("changes", [
    {"current": CLOSURE}, {"profile": CLOSURE},
    {"oneshot": "nixos-generation-42.conf"},
])
def test_persistent_preimage_rejects_drift_or_pending_oneshot(monkeypatch, changes):
    monkeypatch.setattr(
        executor, "_observe_boot_state", lambda _: persistent_boot_state(**changes)
    )
    with pytest.raises(executor.RuntimeExecutorError):
        executor._read_persistent_state_sha256(
            target=TARGET, current_closure=PRIOR, profile_closure=PRIOR,
        )

def test_request_files_must_be_root_boundary_equivalent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    request_root = tmp_path / "requests"
    request_root.mkdir(mode=0o700)
    request = request_root / "activation-05"
    request.mkdir(mode=0o700)
    target = tmp_path / "outside.json"
    target.write_text("{}", encoding="utf-8")
    target.chmod(0o600)
    (request / "build-receipt.json").symlink_to(target)
    monkeypatch.setattr(executor, "REQUEST_ROOT", request_root)
    monkeypatch.setattr(executor, "TRUSTED_UID", os.geteuid())

    with pytest.raises(executor.RuntimeExecutorError, match="securely open"):
        executor._read_bound_json(request / "build-receipt.json")


def test_non_root_execution_is_rejected_before_request_loading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(executor.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        executor,
        "_load_request",
        lambda _request_id: pytest.fail("request must not be read"),
    )
    with pytest.raises(executor.RuntimeExecutorError, match="requires root"):
        executor.execute_activation(
            request_id="activation-06",
            expected_build_receipt_sha256="a" * 64,
            expected_authority_sha256="b" * 64,
            expected_plan_sha256="c" * 64,
            expected_target=TARGET,
        )


def test_runtime_contract_keeps_capability_and_observer_boundaries_separate() -> None:
    contract = executor.CONTRACT
    runtime = contract["runtime"]
    assert contract["request"]["request_id_pattern"] == executor.REQUEST_ID_RE.pattern
    assert runtime["source_reevaluation_allowed"] is False
    assert runtime["shell_execution_allowed"] is False
    assert runtime["nix_rebuild_allowed"] is False
    assert runtime["rootbroker_authorization_implemented_here"] is False
    assert runtime["request_staging_implemented_here"] is True
    assert runtime["reboot_implemented_here"] is False
    assert runtime["self_cgroup_path"] == "/proc/self/cgroup"
    assert runtime["cgroup_root"] == "/sys/fs/cgroup"
    assert runtime["scope_peer_quiescence_required"] is True
    assert runtime["required_systemd_scope_template"] == (
        "/system.slice/heim-pc-nixos-day2-{request_id}.scope"
    )
    assert runtime["alternative_systemd_service_template"] == (
        "/system.slice/heim-pc-nixos-day2-{request_id}.service"
    )
    assert runtime["service_manager_identity_required"] is True
    assert runtime["service_manager_quiescent_lifecycle_required"] is True
    assert runtime["transaction_gc_root_directory"] == (
        "/nix/var/nix/gcroots/heim-pc-day2"
    )
    assert runtime["transaction_gc_root_lifetime"] == "effect-and-recovery-transaction"
    assert runtime["transaction_gc_root_roles"] == ["prior", "target"]
    assert runtime["prior_closure_gc_root_required"] is True
    assert runtime["incomplete_recovery_gc_roots_retained"] is True
    assert runtime["prior_closure_nix_env_relative_path"] == "sw/bin/nix-env"
    assert runtime["prior_closure_nix_store_relative_path"] == "sw/bin/nix-store"
    assert runtime["target_closure_systemctl_relative_path"] == "sw/bin/systemctl"
    assert runtime["nix_runtime_config"] == {
        "substitute": False,
        "builders": [],
        "max_jobs": 0,
    }
    activation = contract["supported_operations"]["activation"]
    assert activation["executable_modes"] == {"test": "test", "next-boot": "boot"}
    assert activation["deferred_modes"] == {}
    assert contract["supported_operations"]["read-staging-receipt"] == {
        "staging_receipt_file": "staging-receipt.json",
        "effect": "read-only-same-boot-staging-readback",
        "external_request_digests_required": True,
        "promotion_authorized": False,
    }
    assert contract["supported_operations"]["read-promotion-receipt"] == {
        "promotion_receipt_file": "promotion-receipt.json",
        "effect": "read-only-same-boot-promotion-receipt-readback",
        "external_request_digests_required": True,
        "same_tested_boot_required": True,
        "promotion_authorized": False,
    }
    assert contract["supported_operations"]["observe-next-boot"] == {
        "staging_receipt_file": "staging-receipt.json",
        "external_expected_sha256_required": True,
        "effect": "request-staging-and-read-only-boot-observation",
        "promotion_authorized": False,
        "persistent_state_kind": executor.PERSISTENT_STATE_KIND,
    }
    assert contract["supported_operations"]["observe-approved-promotion"] == {
        "effect": "read-only-boot-observation",
        "external_promotion_receipt_sha256_required": True,
        "external_plan_sha256_required": True,
        "same_tested_boot_required": True,
        "persistent_state_kind": executor.PERSISTENT_STATE_KIND,
        "observation_provenance_established_here": False,
    }
    promotion = contract["supported_operations"]["persistent-promotion"]
    assert promotion["boot_critical_requires_next_boot_successor_proof"] is True
    assert promotion["boot_critical_execution_implemented_here"] is True
    assert promotion["named_approved_promotion_implemented_here"] is True
    assert promotion["boot_critical_staging_receipt_file"] == "staging-receipt.json"
    assert promotion["boot_critical_promotion_receipt_file"] == "promotion-receipt.json"
    assert promotion["boot_critical_external_expected_boot_id_required"] is True
    assert promotion["boot_critical_switch_argument"] == "boot"
    persistent_state = contract["persistent_state"]
    assert persistent_state["schema_version"] == 2
    assert persistent_state["kind"] == executor.PERSISTENT_STATE_KIND
    assert persistent_state["algorithm"] == "canonical-json-sha256-v1"
    assert persistent_state["fields"] == [
        "schema_version", "kind", "target", "boot_state",
    ]
    assert set(persistent_state["boot_state_fields"]) == set(persistent_boot_state())
    assert executor.persistent_state_sha256(
        target=TARGET, boot_state=persistent_boot_state(),
    ) == executor._sha256_json({
        "schema_version": 2,
        "kind": executor.PERSISTENT_STATE_KIND,
        "target": TARGET,
        "boot_state": persistent_boot_state(),
    })
    assert contract["execution_receipt"]["final_activation_receipt_established"] is False
    assert (
        contract["execution_receipt"]["independent_runtime_readback_established"]
        is False
    )
    assert contract["execution_receipt"]["dedicated_scope_membership_established"] is True
    assert contract["execution_receipt"]["transaction_gc_roots_released"] is True
    assert (
        contract["execution_receipt"]["transaction_gc_root_release_established"]
        is True
    )



def test_run_exact_timeout_terminates_private_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 4242

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    process = FakeProcess()

    def fake_popen(argv, **kwargs):
        events.append(("popen", list(argv), kwargs["start_new_session"]))
        return process

    def timeout_before_reap(_process, argv):
        raise executor.subprocess.TimeoutExpired(
            list(argv), executor.COMMAND_TIMEOUT_SECONDS
        )

    monkeypatch.setattr(executor.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        timeout_before_reap,
    )
    monkeypatch.setattr(executor.os, "killpg", _quiescent_killpg(events))

    with pytest.raises(executor.RuntimeExecutorError, match="process group terminated"):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert events[0][0] == "popen"
    assert events[0][2] is True
    assert ("killpg", 4242, executor.signal.SIGKILL) in events
    assert ("wait", None) in events


def test_run_exact_keyboard_interrupt_terminates_private_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 4343

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    def interrupt_before_reap(_process, _argv):
        raise KeyboardInterrupt()

    monkeypatch.setattr(executor.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        interrupt_before_reap,
    )
    monkeypatch.setattr(executor.os, "killpg", _quiescent_killpg(events))

    with pytest.raises(executor.RuntimeExecutorError, match="interrupted; process group terminated"):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert ("killpg", 4343, executor.signal.SIGKILL) in events
    assert ("wait", None) in events

def test_run_exact_sigterm_during_spawn_is_deferred_until_child_can_be_reaped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 4444

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    process = FakeProcess()

    def fake_popen(*_args, **_kwargs):
        handler = executor.signal.getsignal(executor.signal.SIGTERM)
        assert callable(handler)
        handler(executor.signal.SIGTERM, None)
        return process

    monkeypatch.setattr(executor.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        executor.os,
        "killpg",
        _quiescent_killpg(events),
    )

    with pytest.raises(executor.RuntimeExecutorError, match="interrupted; process group terminated"):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert ("killpg", 4444, executor.signal.SIGKILL) in events
    assert ("wait", None) in events



def test_run_exact_signal_after_wait_is_still_controlled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 4545

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    def signal_after_exit_observation(_process, _argv):
        handler = executor.signal.getsignal(executor.signal.SIGTERM)
        assert callable(handler)
        handler(executor.signal.SIGTERM, None)
        return 0

    monkeypatch.setattr(executor.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        signal_after_exit_observation,
    )
    monkeypatch.setattr(executor.os, "killpg", _quiescent_killpg(events))

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="interrupted; process group terminated",
    ):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert ("killpg", 4545, executor.signal.SIGKILL) in events
    assert ("wait", None) in events


def test_wait_for_process_exit_observes_without_reaping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 4590

    class Observed:
        si_code = executor.os.CLD_EXITED
        si_status = 7

    def waitid(idtype, pid, flags):
        events.append(("waitid", idtype, pid, flags))
        return Observed()

    monkeypatch.setattr(executor.os, "waitid", waitid)

    result = executor._wait_for_process_exit_without_reaping(
        FakeProcess(),
        ["/nix/store/helper", "switch"],
    )

    assert result == 7
    assert events == [
        (
            "waitid",
            executor.os.P_PID,
            4590,
            executor.os.WEXITED | executor.os.WNOWAIT | executor.os.WNOHANG,
        )
    ]

def test_run_exact_kills_group_before_reaping_nonzero_leader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 4591

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return 9

    monkeypatch.setattr(
        executor.subprocess,
        "Popen",
        lambda *_args, **_kwargs: FakeProcess(),
    )
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        lambda _process, _argv: events.append(("observed", 9)) or 9,
    )
    monkeypatch.setattr(executor.os, "killpg", _quiescent_killpg(events))

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="non-zero status 9",
    ):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert events[:4] == [
        ("observed", 9),
        ("killpg", 4591, executor.signal.SIGKILL),
        ("wait", None),
        ("killpg", 4591, 0),
    ]


def test_run_exact_waits_for_process_group_quiescence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []
    group_probes = 0

    class FakeProcess:
        pid = 4646

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    def timeout_before_reap(_process, argv):
        raise executor.subprocess.TimeoutExpired(
            list(argv), executor.COMMAND_TIMEOUT_SECONDS
        )

    def killpg(pid, sig):
        nonlocal group_probes
        events.append(("killpg", pid, sig))
        if sig == 0:
            group_probes += 1
            if group_probes >= 2:
                raise ProcessLookupError

    monkeypatch.setattr(executor.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        timeout_before_reap,
    )
    monkeypatch.setattr(executor.os, "killpg", killpg)
    monkeypatch.setattr(
        executor.time,
        "sleep",
        lambda seconds: events.append(("sleep", seconds)),
    )

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="timed out; process group terminated",
    ):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert events == [
        ("killpg", 4646, executor.signal.SIGKILL),
        ("wait", None),
        ("killpg", 4646, 0),
        ("sleep", executor.PROCESS_GROUP_QUIESCENCE_POLL_SECONDS),
        ("killpg", 4646, 0),
    ]

def test_process_group_quiescence_retries_uncertain_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []
    probes = 0

    def killpg(pid, sig):
        nonlocal probes
        events.append(("killpg", pid, sig))
        assert sig == 0
        probes += 1
        if probes == 1:
            raise PermissionError("simulated uncertain probe")
        raise ProcessLookupError

    monkeypatch.setattr(executor.os, "killpg", killpg)
    monkeypatch.setattr(
        executor.time,
        "sleep",
        lambda seconds: events.append(("sleep", seconds)),
    )

    executor._wait_for_process_group_quiescence(4848)

    assert events == [
        ("killpg", 4848, 0),
        ("sleep", executor.PROCESS_GROUP_QUIESCENCE_POLL_SECONDS),
        ("killpg", 4848, 0),
    ]


def test_terminate_process_group_requires_quiescence_after_kill_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []
    probes = 0

    class FakeProcess:
        pid = 4949

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    def killpg(pid, sig):
        nonlocal probes
        events.append(("killpg", pid, sig))
        if sig == executor.signal.SIGKILL:
            raise PermissionError("simulated kill uncertainty")
        probes += 1
        if probes >= 2:
            raise ProcessLookupError

    monkeypatch.setattr(executor.os, "killpg", killpg)
    monkeypatch.setattr(
        executor.time,
        "sleep",
        lambda seconds: events.append(("sleep", seconds)),
    )

    executor._terminate_process_group(FakeProcess())

    assert events == [
        ("killpg", 4949, executor.signal.SIGKILL),
        ("wait", None),
        ("killpg", 4949, 0),
        ("sleep", executor.PROCESS_GROUP_QUIESCENCE_POLL_SECONDS),
        ("killpg", 4949, 0),
    ]


def test_terminate_process_group_uses_quiescence_after_wait_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 5050

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            raise ChildProcessError("simulated wait uncertainty")

    def killpg(pid, sig):
        events.append(("killpg", pid, sig))
        if sig == 0:
            raise ProcessLookupError

    monkeypatch.setattr(executor.os, "killpg", killpg)

    executor._terminate_process_group(FakeProcess())

    assert events == [
        ("killpg", 5050, executor.signal.SIGKILL),
        ("wait", None),
        ("killpg", 5050, 0),
    ]



def test_run_exact_inherits_active_lock_fd_into_real_child(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    real_popen = executor.subprocess.Popen
    lock_path = tmp_path / "activation.lock"
    monkeypatch.setattr(executor, "LOCK_PATH", lock_path)
    real_fstat = executor.os.fstat

    class RootOwnedStat:
        def __init__(self, fd: int) -> None:
            self._stat = real_fstat(fd)

        @property
        def st_uid(self) -> int:
            return 0

        def __getattr__(self, name: str):
            return getattr(self._stat, name)

    monkeypatch.setattr(executor.os, "fstat", lambda fd: RootOwnedStat(fd))
    captured_fd: int | None = None

    def real_child(_argv, **kwargs):
        nonlocal captured_fd
        pass_fds = tuple(kwargs.get("pass_fds", ()))
        assert len(pass_fds) == 1
        captured_fd = pass_fds[0]
        return real_popen(
            [
                sys.executable,
                "-c",
                f"import os; os.fstat({captured_fd})",
            ],
            **kwargs,
        )

    monkeypatch.setattr(executor.subprocess, "Popen", real_child)

    with executor._exclusive_lock():
        active_fd = executor._ACTIVE_LOCK_FD.get()
        assert active_fd is not None
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )
        assert captured_fd == active_fd


def test_posix_inherited_flock_survives_parent_sigkill_until_child_exit(
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / "activation.lock"
    helper = """
import fcntl
import os
import signal
import subprocess
import sys
import time

lock_path = sys.argv[1]
fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(30)"],
    pass_fds=(fd,),
    close_fds=True,
    start_new_session=True,
)
print(child.pid, flush=True)
os.kill(os.getpid(), signal.SIGKILL)
"""
    parent = executor.subprocess.Popen(
        [sys.executable, "-c", helper, str(lock_path)],
        stdout=executor.subprocess.PIPE,
        stderr=executor.subprocess.PIPE,
        text=True,
    )
    child_pid: int | None = None
    contender_fd: int | None = None
    try:
        assert parent.stdout is not None
        child_pid = int(parent.stdout.readline().strip())
        assert parent.wait(timeout=5) == -signal.SIGKILL

        contender_fd = os.open(lock_path, os.O_RDWR)
        with pytest.raises(BlockingIOError):
            fcntl.flock(contender_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        os.killpg(child_pid, signal.SIGKILL)
        deadline = executor.time.monotonic() + 5
        while True:
            try:
                fcntl.flock(contender_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if executor.time.monotonic() >= deadline:
                    pytest.fail("inherited activation lock was not released after child exit")
                executor.time.sleep(0.01)
    finally:
        if child_pid is not None:
            try:
                os.killpg(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=5)
        if contender_fd is not None:
            try:
                fcntl.flock(contender_fd, fcntl.LOCK_UN)
            finally:
                os.close(contender_fd)


def test_exclusive_lock_rechecks_scope_after_flock(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / "activation.lock"
    cgroup_dir = tmp_path / "scope"
    cgroup_dir.mkdir()
    procs = cgroup_dir / "cgroup.procs"
    procs.write_text(f"{os.getpid()}\n", encoding="ascii")
    monkeypatch.setattr(executor, "LOCK_PATH", lock_path)
    monkeypatch.setattr(
        executor,
        "_require_scope_self_only",
        lambda _scope_path: cgroup_dir,
    )
    real_fstat = executor.os.fstat
    real_flock = fcntl.flock

    class RootOwnedStat:
        def __init__(self, fd: int) -> None:
            self._stat = real_fstat(fd)

        @property
        def st_uid(self) -> int:
            return 0

        def __getattr__(self, name: str):
            return getattr(self._stat, name)

    monkeypatch.setattr(executor.os, "fstat", lambda fd: RootOwnedStat(fd))

    def inject_peer_after_lock(fd: int, operation: int) -> None:
        real_flock(fd, operation)
        if operation & fcntl.LOCK_EX:
            procs.write_text(f"{os.getpid()}\n424242\n", encoding="ascii")

    monkeypatch.setattr(executor.fcntl, "flock", inject_peer_after_lock)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="scope gained a peer before mutation",
    ):
        with executor._exclusive_lock("/system.slice/heim-pc-nixos-day2-test.scope"):
            pytest.fail("scope drift must block before mutation")


def test_exclusive_lock_refuses_pending_application_recovery(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(executor, "LOCK_PATH", tmp_path / "activation.lock")
    real_fstat = executor.os.fstat
    class RootOwnedStat:
        def __init__(self, fd):
            self._stat = real_fstat(fd)
        st_uid = 0
        def __getattr__(self, name):
            return getattr(self._stat, name)
    monkeypatch.setattr(executor.os, "fstat", RootOwnedStat)
    monkeypatch.setattr(executor.os.path, "lexists", lambda path: path == "/run/grabowski-native-release-candidate")
    # Mere lifetime protection cannot prevent repairing the system.
    with executor._exclusive_lock():
        pass
    monkeypatch.setattr(
        executor.os.path, "lexists",
        lambda path: path.endswith("/99-native-release-trial.conf"),
    )
    with pytest.raises(executor.RuntimeExecutorError, match="application trial recovery pending"):
        with executor._exclusive_lock():
            pytest.fail("Day2 must not switch while an application trial is pending")


def test_exclusive_lock_close_keeps_inherited_detached_holder_locked(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / "activation.lock"
    monkeypatch.setattr(executor, "LOCK_PATH", lock_path)
    real_fstat = executor.os.fstat

    class RootOwnedStat:
        def __init__(self, fd: int) -> None:
            self._stat = real_fstat(fd)

        @property
        def st_uid(self) -> int:
            return 0

        def __getattr__(self, name: str):
            return getattr(self._stat, name)

    monkeypatch.setattr(executor.os, "fstat", lambda fd: RootOwnedStat(fd))
    child: subprocess.Popen[bytes] | None = None
    contender_fd: int | None = None
    try:
        with executor._exclusive_lock():
            fd = executor._ACTIVE_LOCK_FD.get()
            assert fd is not None
            child = executor.subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import os,time; "
                        "os.setsid(); "
                        f"os.fstat({fd}); "
                        "time.sleep(30)"
                    ),
                ],
                pass_fds=(fd,),
                close_fds=True,
            )
            deadline = executor.time.monotonic() + 5
            while True:
                if child.poll() is not None:
                    pytest.fail("detached lock holder exited before readiness")
                try:
                    detached = os.getpgid(child.pid) == child.pid
                except ProcessLookupError:
                    pytest.fail("detached lock holder disappeared before readiness")
                if detached:
                    break
                if executor.time.monotonic() >= deadline:
                    pytest.fail("detached lock holder did not enter its own session")
                executor.time.sleep(0.01)

        contender_fd = os.open(lock_path, os.O_RDWR)
        with pytest.raises(BlockingIOError):
            fcntl.flock(contender_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        assert child is not None
        os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=5)
        deadline = executor.time.monotonic() + 5
        while True:
            try:
                fcntl.flock(contender_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if executor.time.monotonic() >= deadline:
                    pytest.fail("inherited holder did not release flock after exit")
                executor.time.sleep(0.01)
    finally:
        if child is not None and child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
        if contender_fd is not None:
            try:
                fcntl.flock(contender_fd, fcntl.LOCK_UN)
            finally:
                os.close(contender_fd)


def test_run_exact_normalizes_inherited_sigchld_ignore_for_real_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_popen = executor.subprocess.Popen
    observed: list[object] = []

    def real_child(_argv, **kwargs):
        observed.append(executor.signal.getsignal(executor.signal.SIGCHLD))
        return real_popen([sys.executable, "-c", "pass"], **kwargs)

    previous = executor.signal.getsignal(executor.signal.SIGCHLD)
    executor.signal.signal(executor.signal.SIGCHLD, executor.signal.SIG_IGN)
    monkeypatch.setattr(executor.subprocess, "Popen", real_child)
    try:
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )
    finally:
        executor.signal.signal(executor.signal.SIGCHLD, previous)

    assert observed == [executor.signal.SIG_DFL]


def test_run_exact_real_sigterm_kills_real_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_popen = executor.subprocess.Popen
    child_pid: int | None = None
    timer: threading.Timer | None = None

    def real_child(_argv, **kwargs):
        nonlocal child_pid, timer
        # Use the actual host's sleep binary; NixOS has no /bin/sleep.
        sleep = shutil.which("sleep")
        assert sleep is not None
        command = f"{shlex.quote(sleep)} 30"
        process = real_popen(
            ["/bin/sh", "-c", f"{command} & {command}"],
            **kwargs,
        )
        child_pid = process.pid
        timer = threading.Timer(
            0.1,
            lambda: os.kill(os.getpid(), signal.SIGTERM),
        )
        timer.start()
        return process

    monkeypatch.setattr(executor.subprocess, "Popen", real_child)
    try:
        with pytest.raises(
            executor.RuntimeExecutorError,
            match="interrupted; process group terminated",
        ):
            executor._run_exact(
                [
                    "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                    "switch",
                ],
                CLOSURE,
            )
    finally:
        if timer is not None:
            timer.join(timeout=2)

    assert child_pid is not None
    with pytest.raises(ProcessLookupError):
        os.killpg(child_pid, 0)


def test_run_exact_quiescent_unknown_exit_becomes_recoverable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 5150
        returncode = None

        def wait(self, timeout=None):
            assert timeout is None
            events.append(("wait", timeout))
            self.returncode = 0
            return self.returncode

    process = FakeProcess()

    def killpg(pid, sig):
        events.append(("killpg", pid, sig))
        assert sig == 0
        if process.returncode is None:
            raise AssertionError("process group was probed before leader reap")
        raise ProcessLookupError

    monkeypatch.setattr(executor.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        lambda _process, _argv: (_ for _ in ()).throw(
            executor._ProcessTerminationUncertain("simulated missing wait status")
        ),
    )
    monkeypatch.setattr(executor.os, "killpg", killpg)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="process group quiescence; recovery required",
    ):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert events == [
        ("wait", None),
        ("killpg", 5150, 0),
    ]


def test_run_exact_unknown_exit_reap_failure_stays_uncertain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 5154
        returncode = None

        def wait(self, timeout=None):
            assert timeout is None
            events.append(("wait", timeout))
            raise OSError("simulated reap failure")

    monkeypatch.setattr(executor.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        lambda _process, _argv: (_ for _ in ()).throw(
            executor._ProcessTerminationUncertain("simulated missing wait status")
        ),
    )
    monkeypatch.setattr(
        executor,
        "_wait_for_active_scope_peer_quiescence",
        lambda: events.append(("scope-quiescent",)),
    )
    monkeypatch.setattr(
        executor.os,
        "killpg",
        lambda *_args, **_kwargs: pytest.fail(
            "uncertain reap failure must not signal or probe the process group"
        ),
    )

    with pytest.raises(
        executor._ProcessTerminationUncertain,
        match="leader could not be reaped after uncertain exit",
    ):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert events == [
        ("wait", None),
        ("scope-quiescent",),
    ]

def test_controlled_termination_covers_hup_and_quit() -> None:
    with executor._controlled_termination() as termination:
        for signum in (executor.signal.SIGHUP, executor.signal.SIGQUIT):
            handler = executor.signal.getsignal(signum)
            assert callable(handler)
            handler(signum, None)
    assert termination.requested is True


def test_run_exact_second_signal_before_cleanup_dispatch_is_deferred(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []
    cleanup_calls = 0

    class FakeProcess:
        pid = 5151

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    def first_interrupt(_process, _argv):
        handler = executor.signal.getsignal(executor.signal.SIGTERM)
        assert callable(handler)
        handler(executor.signal.SIGTERM, None)
        raise executor._ExecutorInterrupted()

    original_cleanup = executor._terminate_process_group

    def cleanup_after_second_signal(process):
        nonlocal cleanup_calls
        cleanup_calls += 1
        handler = executor.signal.getsignal(executor.signal.SIGTERM)
        assert callable(handler)
        handler(executor.signal.SIGTERM, None)
        return original_cleanup(process)

    monkeypatch.setattr(executor.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(executor, "_wait_for_process_exit_without_reaping", first_interrupt)
    monkeypatch.setattr(executor, "_terminate_process_group", cleanup_after_second_signal)
    monkeypatch.setattr(executor.os, "killpg", _quiescent_killpg(events))

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="interrupted; process group terminated",
    ):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert cleanup_calls == 1
    assert events == [
        ("killpg", 5151, executor.signal.SIGKILL),
        ("wait", None),
        ("killpg", 5151, 0),
    ]


def test_run_exact_signal_during_success_cleanup_is_not_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 5152

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            return -9

    def killpg(pid, sig):
        events.append(("killpg", pid, sig))
        if sig == executor.signal.SIGKILL:
            handler = executor.signal.getsignal(executor.signal.SIGTERM)
            assert callable(handler)
            handler(executor.signal.SIGTERM, None)
        elif sig == 0:
            raise ProcessLookupError

    monkeypatch.setattr(executor.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        lambda _process, _argv: 0,
    )
    monkeypatch.setattr(executor.os, "killpg", killpg)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="interrupted; process group terminated",
    ):
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )

    assert events.count(("killpg", 5152, executor.signal.SIGKILL)) == 1


def test_terminate_process_group_is_idempotent_after_reap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []

    class FakeProcess:
        pid = 5153
        returncode = None

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            self.returncode = -9
            return self.returncode

    process = FakeProcess()
    monkeypatch.setattr(executor.os, "killpg", _quiescent_killpg(events))

    executor._terminate_process_group(process)
    executor._terminate_process_group(process)

    assert events == [
        ("killpg", 5153, executor.signal.SIGKILL),
        ("wait", None),
        ("killpg", 5153, 0),
    ]

def test_controlled_termination_handler_is_flag_only_and_restores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    previous_handlers = (
        executor.signal.getsignal(executor.signal.SIGINT),
        executor.signal.getsignal(executor.signal.SIGTERM),
    )
    monkeypatch.setattr(
        executor.signal,
        "pthread_sigmask",
        lambda *_args, **_kwargs: pytest.fail("pthread_sigmask must not be used"),
    )

    with executor._controlled_termination() as termination:
        handler = executor.signal.getsignal(executor.signal.SIGTERM)
        assert callable(handler)
        handler(executor.signal.SIGTERM, None)
        assert termination.requested is True
        assert termination.signum == executor.signal.SIGTERM

    assert (
        executor.signal.getsignal(executor.signal.SIGINT),
        executor.signal.getsignal(executor.signal.SIGTERM),
    ) == previous_handlers

def test_second_sigterm_before_recovery_dispatch_does_not_abort_recovery(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = _future_test_plan(receipt, authority)
    write_request(request_root, "activation-recovery-entry-signal", receipt, authority, plan)
    _allow_future_activation(monkeypatch)

    original_resolve = executor._resolve_link
    original_recover = executor._recover
    failed = False
    recovery_calls = 0

    def fail_post_readback(path: Path, *, label: str) -> str:
        nonlocal failed
        if (
            not failed
            and path == executor.CURRENT_SYSTEM_LINK
            and state["current"] == CLOSURE
        ):
            failed = True
            raise executor.RuntimeExecutorError("simulated post-effect readback failure")
        return original_resolve(path, label=label)

    def recover_after_second_signal(**kwargs):
        nonlocal recovery_calls
        recovery_calls += 1
        handler = executor.signal.getsignal(executor.signal.SIGTERM)
        assert callable(handler)
        handler(executor.signal.SIGTERM, None)
        return original_recover(**kwargs)

    monkeypatch.setattr(executor, "_resolve_link", fail_post_readback)
    monkeypatch.setattr(executor, "_recover", recover_after_second_signal)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        executor.execute_activation(
            request_id="activation-recovery-entry-signal",
            runner=runner,
            **bindings(receipt, authority, plan),
        )

    assert recovery_calls == 1
    assert state == {"current": PRIOR, "profile": PRIOR}

def test_run_exact_preserves_inherited_ignored_termination_handlers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_handlers: list[tuple[object, object]] = []
    previous_handlers = (
        executor.signal.getsignal(executor.signal.SIGINT),
        executor.signal.getsignal(executor.signal.SIGTERM),
    )

    class FakeProcess:
        pid = 4747

        def wait(self, timeout=None):
            assert timeout is None
            return 0

    def fake_popen(*_args, **_kwargs):
        observed_handlers.append(
            (
                executor.signal.getsignal(executor.signal.SIGINT),
                executor.signal.getsignal(executor.signal.SIGTERM),
            )
        )
        return FakeProcess()

    monkeypatch.setattr(executor.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        executor,
        "_wait_for_process_exit_without_reaping",
        lambda _process, _argv: 0,
    )
    monkeypatch.setattr(executor.os, "killpg", _quiescent_killpg([]))

    executor.signal.signal(executor.signal.SIGINT, executor.signal.SIG_IGN)
    executor.signal.signal(executor.signal.SIGTERM, executor.signal.SIG_IGN)
    try:
        executor._run_exact(
            [
                "/nix/store/33333333333333333333333333333333-helper/bin/helper",
                "switch",
            ],
            CLOSURE,
        )
    finally:
        executor.signal.signal(executor.signal.SIGINT, previous_handlers[0])
        executor.signal.signal(executor.signal.SIGTERM, previous_handlers[1])

    assert observed_handlers == [(executor.signal.SIG_IGN, executor.signal.SIG_IGN)]

def test_test_activation_sigterm_after_effect_starts_recovery(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = _future_test_plan(receipt, authority)
    write_request(request_root, "activation-post-effect-signal", receipt, authority, plan)
    _allow_future_activation(monkeypatch)

    original_resolve = executor._resolve_link
    signalled = False

    def signal_before_readback(path: Path, *, label: str) -> str:
        nonlocal signalled
        if (
            not signalled
            and path == executor.CURRENT_SYSTEM_LINK
            and state["current"] == CLOSURE
        ):
            signalled = True
            handler = executor.signal.getsignal(executor.signal.SIGTERM)
            assert callable(handler)
            handler(executor.signal.SIGTERM, None)
        return original_resolve(path, label=label)

    monkeypatch.setattr(executor, "_resolve_link", signal_before_readback)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        executor.execute_activation(
            request_id="activation-post-effect-signal",
            runner=runner,
            **bindings(receipt, authority, plan),
        )

    assert state == {"current": PRIOR, "profile": PRIOR}


def test_uncertain_child_termination_does_not_start_activation_recovery(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = _future_test_plan(receipt, authority)
    write_request(request_root, "activation-uncertain-child", receipt, authority, plan)
    _allow_future_activation(monkeypatch)
    calls = 0

    def uncertain_runner(_argv, _target_closure):
        nonlocal calls
        calls += 1
        state["current"] = CLOSURE
        raise executor._ProcessTerminationUncertain("simulated uncertain termination")

    with pytest.raises(
        executor._ProcessTerminationUncertain,
        match="simulated uncertain termination",
    ):
        executor.execute_activation(
            request_id="activation-uncertain-child",
            runner=uncertain_runner,
            **bindings(receipt, authority, plan),
        )

    assert calls == 1
    assert state["current"] == CLOSURE


def test_uncertain_child_termination_does_not_start_promotion_recovery(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, _runner = runtime
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    plan = persistent_plan(receipt, authority)
    write_request(request_root, "promotion-uncertain-child", receipt, authority, plan)
    _allow_future_promotion(monkeypatch)
    calls = 0

    def uncertain_runner(argv, _target_closure):
        nonlocal calls
        calls += 1
        if "--profile" in list(argv):
            state["profile"] = CLOSURE
        raise executor._ProcessTerminationUncertain("simulated uncertain termination")

    with pytest.raises(
        executor._ProcessTerminationUncertain,
        match="simulated uncertain termination",
    ):
        executor.execute_persistent_promotion(
            request_id="promotion-uncertain-child",
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=uncertain_runner,
            **bindings(receipt, authority, plan),
        )

    assert calls == 1
    assert state["profile"] == CLOSURE


def test_recover_does_not_write_profile_when_profile_is_already_prior(
    runtime,
) -> None:
    _request_root, state, runner = runtime
    calls: list[list[str]] = []

    def tracking_runner(argv, target_closure):
        calls.append(list(argv))
        runner(argv, target_closure)

    executor._recover(
        prior_closure=PRIOR,
        target_closure=CLOSURE,
        mode="test",
        runner=tracking_runner,
        profile_may_have_changed=True,
    )

    assert state == {"current": PRIOR, "profile": PRIOR}
    assert all("--profile" not in call for call in calls)
    assert calls == [[str(Path(PRIOR) / "bin" / "switch-to-configuration"), "test"]]


def test_recover_stops_after_uncertain_profile_rollback(
    runtime,
) -> None:
    _request_root, state, _runner = runtime
    state["profile"] = CLOSURE
    calls: list[list[str]] = []

    def uncertain_recovery_runner(argv, _target_closure):
        calls.append(list(argv))
        if len(calls) == 1:
            raise executor._ProcessTerminationUncertain(
                "simulated uncertain recovery termination"
            )
        pytest.fail("no second recovery process may start after uncertain termination")

    with pytest.raises(
        executor._ProcessTerminationUncertain,
        match="simulated uncertain recovery termination",
    ):
        executor._recover(
            prior_closure=PRIOR,
            target_closure=CLOSURE,
            mode="switch",
            runner=uncertain_recovery_runner,
            profile_may_have_changed=True,
        )

    assert len(calls) == 1
    assert "--profile" in calls[0]


def test_test_activation_post_readback_failure_recovers_bound_prior_state(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = activation_authority(receipt, mode="next-boot")
    plan = _future_test_plan(receipt, authority)
    write_request(request_root, "activation-post-readback", receipt, authority, plan)
    _allow_future_activation(monkeypatch)

    original_resolve = executor._resolve_link
    failed = False

    def flaky_resolve(path: Path, *, label: str) -> str:
        nonlocal failed
        if (
            not failed
            and path == executor.CURRENT_SYSTEM_LINK
            and state["current"] == CLOSURE
        ):
            failed = True
            raise executor.RuntimeExecutorError("simulated post-effect readback failure")
        return original_resolve(path, label=label)

    monkeypatch.setattr(executor, "_resolve_link", flaky_resolve)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        executor.execute_activation(
            request_id="activation-post-readback",
            runner=runner,
            **bindings(receipt, authority, plan),
        )

    assert state == {"current": PRIOR, "profile": PRIOR}


def test_persistent_post_readback_failure_recovers_bound_prior_state(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    plan = persistent_plan(receipt, authority)
    write_request(request_root, "promotion-post-readback", receipt, authority, plan)
    _allow_future_promotion(monkeypatch)

    original_resolve = executor._resolve_link
    failed = False

    def flaky_resolve(path: Path, *, label: str) -> str:
        nonlocal failed
        if (
            not failed
            and path == executor.CURRENT_SYSTEM_LINK
            and state["current"] == CLOSURE
        ):
            failed = True
            raise executor.RuntimeExecutorError("simulated post-effect readback failure")
        return original_resolve(path, label=label)

    monkeypatch.setattr(executor, "_resolve_link", flaky_resolve)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        executor.execute_persistent_promotion(
            request_id="promotion-post-readback",
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=runner,
            **bindings(receipt, authority, plan),
        )

    assert state == {"current": PRIOR, "profile": PRIOR}


def test_partial_profile_mutation_on_runner_error_is_rolled_back(
    runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_root, state, runner = runtime
    receipt = build_receipt()
    authority = persistent_authority(receipt)
    plan = persistent_plan(receipt, authority)
    write_request(request_root, "promotion-partial-profile", receipt, authority, plan)
    _allow_future_promotion(monkeypatch)
    first_profile_call = True

    def partial_runner(argv, target_closure):
        nonlocal first_profile_call
        argv = list(argv)
        if first_profile_call and "--profile" in argv and "--set" in argv:
            first_profile_call = False
            state["profile"] = argv[-1]
            raise executor.RuntimeExecutorError("simulated profile helper failure")
        runner(argv, target_closure)

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="prior closure recovery completed",
    ):
        executor.execute_persistent_promotion(
            request_id="promotion-partial-profile",
            expected_source_artifact_sha256=SOURCE_ARTIFACT_DIGEST,
            runner=partial_runner,
            **bindings(receipt, authority, plan),
        )

    assert state == {"current": PRIOR, "profile": PRIOR}


def test_recover_refuses_completed_claim_when_runtime_readback_is_not_restored(
    runtime,
) -> None:
    _request_root, state, _runner = runtime
    state["current"] = CLOSURE
    state["profile"] = CLOSURE

    with pytest.raises(
        executor.RuntimeExecutorError,
        match="recovery verification failed",
    ):
        executor._recover(
            prior_closure=PRIOR,
            target_closure=CLOSURE,
            mode="switch",
            runner=lambda _argv, _target: None,
            profile_may_have_changed=True,
        )


def test_main_preserves_inherited_ignored_termination_handlers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed: list[tuple[object, ...]] = []

    def fake_execute_activation(**_kwargs):
        observed.append(
            tuple(executor.signal.getsignal(signum) for signum in executor._TERMINATION_SIGNALS)
        )
        return {"schema_version": 1, "result": "executed"}

    monkeypatch.setattr(executor, "execute_activation", fake_execute_activation)
    previous = {
        signum: executor.signal.getsignal(signum)
        for signum in executor._TERMINATION_SIGNALS
    }
    for signum in executor._TERMINATION_SIGNALS:
        executor.signal.signal(signum, executor.signal.SIG_IGN)
    try:
        digest = "a" * 64
        rc = executor.main(
            [
                "execute-activation",
                "--request-id",
                "preserve-ignored-cli",
                "--expected-build-receipt-sha256",
                digest,
                "--expected-authority-sha256",
                digest,
                "--expected-plan-sha256",
                digest,
                "--expected-target",
                TARGET,
            ]
        )
    finally:
        for signum, handler in previous.items():
            executor.signal.signal(signum, handler)

    assert rc == 0
    assert observed == [tuple(executor.signal.SIG_IGN for _ in executor._TERMINATION_SIGNALS)]


def test_main_keeps_flag_only_handler_through_receipt_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writes: list[bytes] = []

    class Buffer:
        def write(self, data: bytes) -> int:
            handler = executor.signal.getsignal(executor.signal.SIGTERM)
            assert callable(handler)
            handler(executor.signal.SIGTERM, None)
            writes.append(data)
            return len(data)

        def flush(self) -> None:
            return None

    class Stdout:
        buffer = Buffer()

    monkeypatch.setattr(executor.sys, "stdout", Stdout())
    monkeypatch.setattr(
        executor,
        "execute_activation",
        lambda **_kwargs: {"schema_version": 1, "result": "executed"},
    )

    digest = "a" * 64
    rc = executor.main(
        [
            "execute-activation",
            "--request-id",
            "receipt-window",
            "--expected-build-receipt-sha256",
            digest,
            "--expected-authority-sha256",
            digest,
            "--expected-plan-sha256",
            digest,
            "--expected-target",
            TARGET,
        ]
    )

    assert rc == 0
    assert writes == [b'{"result":"executed","schema_version":1}\n']


def test_runtime_contract_loader_rejects_security_boundary_drift(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    mutations = [
        lambda value: value["request"].__setitem__(
            "root", "/run/heim-pc/other-requests"
        ),
        lambda value: value["runtime"].__setitem__(
            "lock_path", "/run/lock/other.lock"
        ),
        lambda value: value["runtime"].__setitem__("cgroup_root", "/tmp/cgroup"),
        lambda value: value["runtime"].__setitem__(
            "scope_peer_quiescence_required", False
        ),
        lambda value: value["runtime"].__setitem__(
            "required_systemd_scope_template", "/system.slice/unsafe.scope"
        ),
        lambda value: value["runtime"].__setitem__(
            "alternative_systemd_service_template", "/system.slice/unsafe.service"
        ),
        lambda value: value["runtime"].__setitem__(
            "service_manager_identity_required", False
        ),
        lambda value: value["runtime"].__setitem__(
            "service_manager_quiescent_lifecycle_required", False
        ),
        lambda value: value["runtime"].__setitem__(
            "target_gc_root_directory", "/tmp/gcroots"
        ),
        lambda value: value["supported_operations"]["activation"].__setitem__(
            "executor_authority", "broad-root"
        ),
        lambda value: value["persistent_state"].__setitem__(
            "algorithm", "unbound"
        ),
        lambda value: value["execution_receipt"].__setitem__(
            "independent_runtime_readback_established", True
        ),
        lambda value: value["forbidden_effects"].remove("reboot"),
    ]
    for index, mutate in enumerate(mutations):
        drifted = json.loads(json.dumps(executor.CONTRACT))
        mutate(drifted)
        contract_path = tmp_path / f"runtime-executor-{index}.json"
        contract_path.write_text(json.dumps(drifted), encoding="utf-8")
        monkeypatch.setattr(executor, "_CONTRACT_PATH", contract_path)
        with pytest.raises(executor.RuntimeExecutorError, match="drifted"):
            executor._load_contract()


def test_nixos_module_installs_executor_only_for_physical_host_profiles() -> None:
    root = Path(__file__).parents[1]
    module = (root / "nixos/system/modules/day2-activation.nix").read_text()
    host = (root / "nixos/system/hosts/heim-pc/default.nix").read_text()
    assert "heim-pc-nixos-activation-executor" in module
    assert "runtime-executor-v1.json" in module
    assert "systemd.tmpfiles.rules" in module
    assert "systemd.services" not in module
    assert "grabowski-privileged-request" not in module
    assert "repositoryRoot" not in module
    assert "managedNixSource = ../../../scripts/managed_nix.py;" in module
    assert "runtimeExecutorContractSource = ../../deployment/runtime-executor-v1.json;" in module
    assert "../../modules/day2-activation.nix" in host
    assert "heimPc.day2Activation.enable = heimPcProfile.physical or false;" in host

def test_nixos_declared_build_metadata_is_bound_to_configuration() -> None:
    """Evaluate the actual module projection without realising any store output."""
    import hashlib

    nix = shutil.which("nix-instantiate")
    if nix is None:
        pytest.skip("Nix evaluator not available")
    root = Path(__file__).parents[1]
    module = root / "nixos/system/modules/day2-activation.nix"

    def evaluate(revision: str, *, enabled: bool = True, flags: str = '[ "nix-command" "flakes" ]') -> dict | None:
        # Only the three pure lib helpers used by the projection are needed.
        # Full host evaluation is a separate NixOS integration check.
        expression = f"""
          let
            lib = rec {{
              mkIf = condition: value: if condition then value else {{}};
              getVersion = pkg: pkg.version;
              attrByPath = path: fallback: attrs:
                if path == [] then attrs else
                if builtins.hasAttr (builtins.head path) attrs then
                  attrByPath (builtins.tail path) fallback
                    (builtins.getAttr (builtins.head path) attrs)
                else fallback;
            }};
            m = import (builtins.toPath {json.dumps(str(module))}) {{
              inherit lib;
              pkgs.stdenv.hostPlatform.system = "x86_64-linux";
              config = {{
                system.configurationRevision = {json.dumps(revision)};
                system.nixos.version = "fixture-nixos";
                nix.package = {{ outPath = "/nix/store/fixture-nix"; version = "fixture-nix"; }};
                nix.settings.experimental-features = {flags};
                heimPc.day2Activation.enable = {"true" if enabled else "false"};
                heimPc.grabowskiProduction.enable = true;
                services.openssh.enable = true;
                services.tailscale.enable = false;
                services.pipewire.enable = true;
                services.xserver.videoDrivers = [ "nvidia" ];
                boot.loader.systemd-boot.enable = true;
                virtualisation.podman.enable = true;
                virtualisation.docker.enable = false;
              }};
            }};
            etc = m.config.environment.etc or {{}};
          in if etc ? "heim-pc/nixos-day2-build-metadata.json" then
            builtins.fromJSON etc."heim-pc/nixos-day2-build-metadata.json".text
          else null
        """
        result = subprocess.run(
            [nix, "--eval", "--strict", "--json", "--expr", expression],
            check=True, capture_output=True, text=True, timeout=30,
        )
        return json.loads(result.stdout)

    metadata = evaluate(REVISION)
    assert metadata is not None
    assert metadata["source_revision"] == REVISION
    assert metadata["lock_sha256"] == hashlib.sha256((root / "flake.lock").read_bytes()).hexdigest()
    inputs = metadata["control_release_inputs"]
    assert inputs["trust_contract_sha256"] == hashlib.sha256(
        (root / "nixos/production/trust-contract-v1.json").read_bytes()
    ).hexdigest()
    assert inputs["nix_version"] == "fixture-nix"
    assert metadata["control_release_set"]["digest"] == managed_nix.sha256_json(inputs)
    assert metadata["declared_capabilities"]["services.tailscale.enable"] is False
    assert metadata["declared_capabilities"]["virtualisation.podman.enable"] is True
    assert metadata["activation_authorized"] is False

    changed = evaluate("2" * 40)
    assert changed["control_release_set"]["digest"] != metadata["control_release_set"]["digest"]
    changed_flags = evaluate(REVISION, flags='[ "nix-command" ]')
    assert changed_flags["control_release_set"]["digest"] != metadata["control_release_set"]["digest"]
    assert evaluate(REVISION, enabled=False) is None
