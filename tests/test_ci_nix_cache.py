from pathlib import Path
import json
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSUMER = ROOT / ".github" / "workflows" / "heim-pc-nix.yml"
PUBLISHER = ROOT / ".github" / "workflows" / "heim-pc-nix-cache-publish.yml"
PRODUCTION_TRUST = ROOT / "nixos" / "production" / "trust-contract-v1.json"
SIGNATURE_PROBE = ROOT / "scripts" / "ci" / "check_nix_cache_signature_rejection.sh"


def test_ci_retired_unused_experimental_cache_without_weakening_trust():
    workflow = CONSUMER.read_text(encoding="utf-8")
    assert not PUBLISHER.exists()
    assert "commonserver.tail6dbb90.ts.net" not in workflow
    assert "heim-pc-ci-cache-20260923-1" not in workflow
    assert "CI_NIX_CACHE" not in workflow
    assert "CI_CACHE_NIX_SIGNING_KEY" not in workflow
    assert "CI_CACHE_UPLOAD_SSH_KEY" not in workflow
    assert workflow.count("require-sigs = true") == 2
    assert workflow.count("fallback = true") == 2
    assert "accept-flake-config = true" not in workflow
    assert "require-sigs = false" not in workflow
    assert "--no-check-sigs" not in workflow
    trust = json.loads(PRODUCTION_TRUST.read_text(encoding="utf-8"))["nix"]
    assert trust["substituters"] == ["https://cache.nixos.org/"]
    assert trust["trusted_substituters"] == ["https://cache.nixos.org/"]
    assert trust["trusted_public_keys"] == [
        "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
    ]
    assert trust["require_sigs"] is True
    assert trust["accept_flake_config"] is False


def test_consumer_keeps_all_existing_nix_gates_and_invalid_signature_probe():
    workflow = CONSUMER.read_text(encoding="utf-8")

    required = [
        ".#checks.x86_64-linux.profile-contract",
        ".#checks.x86_64-linux.supply-chain-trust",
        ".#checks.x86_64-linux.nix-lifecycle-contract",
        ".#checks.x86_64-linux.recovery-readiness-contract",
        ".#checks.x86_64-linux.intentional-break-rejected",
        ".#checks.x86_64-linux.agent-zone-contract",
        ".#nixosConfigurations.heim-pc-storage-target.config.system.build.toplevel",
        ".#nixosConfigurations.heim-pc-vm.config.system.build.toplevel",
        ".#packages.x86_64-linux.physical-gate-proprietary-system",
        ".#packages.x86_64-linux.physical-gate-open-system",
        ".#packages.x86_64-linux.physical-gate-live-proprietary-iso",
        ".#packages.x86_64-linux.physical-gate-live-open-iso",
        ".#packages.x86_64-linux.agent-microvm",
        ".#packages.x86_64-linux.agent-vsock-proof-microvm",
        ".#packages.x86_64-linux.trust-zone-host-system",
        ".#checks.x86_64-linux.integration",
        ".#checks.x86_64-linux.firstboot-credentials",
        ".#checks.x86_64-linux.trust-zones",
    ]
    for installable in required:
        assert installable in workflow

    assert "workflow_dispatch:" in workflow
    assert "bash scripts/ci/check_nix_cache_signature_rejection.sh" in workflow
    assert "--no-check-sigs" not in workflow

    probe = SIGNATURE_PROBE.read_text(encoding="utf-8")
    assert "heim-pc-ci-cache-untrusted-probe-1" in probe
    assert "substituters = http://127.0.0.1:$PROBE_PORT" in probe
    assert "require-sigs = true" in probe
    assert "max-jobs = 0" in probe
    assert 'nix-store --realise "$drv"' in probe
    assert "INVALID_SIGNATURE_REJECTED=true" in probe
    assert "TRUSTED_SIGNATURE_ACCEPTED=true" in probe
    assert 'grep -Fq "not signed by any of the keys in"' in probe
    assert 'grep -Fq "trusted-public-keys"' in probe
    assert 'test ! -e "$out"' in probe
    assert 'grep -q "^CA:" "$narinfo"' in probe
    assert 'grep -q "^Sig: heim-pc-ci-cache-untrusted-probe-1:" "$narinfo"' in probe
    assert 'test "$(grep -c "^Sig:" "$narinfo")" -eq 1' in probe
    assert 'test_key="$(cat /probe/untrusted.pub)"' in probe
    assert "nix copy --no-recursive --from" not in probe
    assert "require-sigs = false" not in probe
    assert 'grep -Eiq "signature|trusted key|trusted public key|not signed"' not in probe


@pytest.mark.skipif(shutil.which("nix") is None, reason="Nix CLI unavailable")
def test_same_nix_signing_key_name_does_not_hide_mismatched_material():
    nix = shutil.which("nix")
    assert nix is not None

    def generate():
        return subprocess.run(
            [nix, "--extra-experimental-features", "nix-command", "key", "generate-secret", "--key-name", "same-name-test-1"],
            check=True, capture_output=True, text=True,
        ).stdout

    def public(secret):
        return subprocess.run(
            [nix, "--extra-experimental-features", "nix-command", "key", "convert-secret-to-public"],
            input=secret, check=True, capture_output=True, text=True,
        ).stdout.strip()
    first, second = generate(), generate()
    expected = public(first)
    assert expected.startswith("same-name-test-1:")
    assert public(first) == expected
    assert public(second) != expected


def test_full_nix_ci_budget_covers_measured_complete_gates():
    """The 90-minute job 118756701529 was cancelled before ISO/VM/signature gates."""
    workflow = CONSUMER.read_text(encoding="utf-8")
    assert workflow.count("\n  nix:\n") == 1
    detect, nix_job = workflow.split("\n  nix:\n", 1)
    assert "\n    timeout-minutes: 5\n" in detect
    nix_header = nix_job.split("\n    steps:\n", 1)[0]
    # Bounded increase, not disabling any expensive security checks.
    assert "\n    timeout-minutes: 360\n" in nix_header
    assert "max-jobs = 1" in nix_job
    assert "cores = 4" in nix_job
    steps = [
        "- name: Verify source identity",
        "- name: Set CI Nix daemon stack to 8 MiB",
        "- name: Report CI Nix trust and build limits",
        "- name: Evaluate complete flake without building checks",
        "- name: Prove evaluated Heim-PC contracts",
        "- name: Verify i686 Nix builder stack and 100 concurrent threads",
        "- name: Prebuild i686 filelock threading tests",
        "- name: Build storage, VM and physical-gate closures",
        "- name: Build live-gate and inventory ISOs",
        "- name: Build no-IP agent-zone closures",
        "- name: Run scoped VM checks",
        "- name: Prove untrusted signatures are rejected by substitution",
    ]
    assert ".#nixosConfigurations.heim-pc.pkgs.pkgsi686Linux.python313Packages.filelock" in nix_job
    # This adjustment is restricted to ephemeral GitHub CI; no NixOS source
    # or Nixpkgs dependency tests/signature policy are modified.
    assert "LimitSTACK=8M" in nix_job
    assert "nix-daemon.service.d/20-heim-pc-ci-thread-stack.conf" in nix_job
    assert "systemctl restart nix-daemon.service" in nix_job
    assert "systemctl show --value --property=LimitSTACK" in nix_job
    assert "I686_NIX_BUILDER_STACK_KIB" in nix_job
    assert "test \"$stack\" = 8192" in nix_job
    assert "I686_CONCURRENT_THREADS" in nix_job
    assert "range(100)" in nix_job
    indices = [nix_job.index(step) for step in steps]
    assert indices == sorted(indices)
    assert "require-sigs = true" in nix_job
    assert "bash scripts/ci/check_nix_cache_signature_rejection.sh" in nix_job
