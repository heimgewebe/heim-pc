"""Verify Day2 signed observations using a local attestation bundle.

This is the bundle transport for the existing build-only verifier, not a
second trust or activation policy. The trusted caller supplies independently
obtained GitHub metadata and local store observations; caller-projected JSON
is not an authority source. No root action, approval or launcher is exposed.
By default, the GitHub/Sigstore trust policy is unchanged. A trusted execution
domain may instead supply an independently obtained trusted-root snapshot for
verification in its own network-restricted environment. Neither the bundle nor
the receipt is a trust-root or activation-authority source. No network isolation
or trusted-root lifecycle is established by this transport module.
"""
from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from scripts import nixos_day2_provenance as provenance


def _attest_bundle(
    material: bytes, predicate: dict[str, Any], bundle: bytes,
    *, trusted_root_raw: bytes | None = None,
) -> Any:
    """Verify local bundle bytes with the pinned signer and an isolated HOME."""
    gh = provenance._gh()
    with tempfile.TemporaryDirectory(prefix="heim-pc-day2-bundle-", dir="/tmp") as directory:
        root = Path(directory)
        config = root / "config"
        cache = root / "cache"
        config.mkdir(mode=0o700)
        cache.mkdir(mode=0o700)
        subject = root / "day2-build-observation.json"
        attestation = root / "attestation.jsonl"
        subject.write_bytes(material)
        attestation.write_bytes(bundle)
        subject.chmod(0o600)
        attestation.chmod(0o600)
        revision = predicate["source_revision"]
        argv = [
            gh, "attestation", "verify", str(subject),
            "--bundle", str(attestation), "--hostname", "github.com",
            "--repo", provenance.REPO,
            "--signer-workflow", f"{provenance.REPO}/{provenance.WORKFLOW}",
            "--signer-digest", revision, "--source-digest", revision,
            "--source-ref", predicate["source_ref"],
            "--deny-self-hosted-runners",
            "--predicate-type", provenance.PREDICATE, "--format", "json",
        ]
        if trusted_root_raw is not None:
            trust = root / "trusted-root.jsonl"
            trust.write_bytes(trusted_root_raw)
            trust.chmod(0o600)
            argv.extend(["--custom-trusted-root", str(trust)])
        # Never inherit credentials, proxy configuration, PATH or trust roots
        # from the process environment. The optional snapshot above must come
        # from the trusted execution domain, never the request payload.
        env = {
            "PATH": "/run/current-system/sw/bin",
            "LC_ALL": "C", "LANG": "C",
            "HOME": str(root), "XDG_CACHE_HOME": str(cache),
            "XDG_CONFIG_HOME": str(config), "GH_CONFIG_DIR": str(config),
            "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1",
            "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
        }
        with tempfile.TemporaryFile(dir=root) as output:
            result = subprocess.run(
                argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.DEVNULL, check=False,
                timeout=120,
            )
            if result.returncode:
                raise provenance.ProvenanceError("local attestation bundle verification failed")
            output.seek(0)
            return provenance._load(output.read(provenance.MAX_OUTPUT + 1))


def verify_with_bundle(
    receipt_raw: bytes, bundle_raw: bytes, *,
    api: Callable[[str], Any],
    path_info: Callable[[str], dict[str, Any]],
    embedded_revision: Callable[[str], str],
    trusted_root_raw: bytes | None = None,
) -> dict[str, Any]:
    """Reuse the exact existing verification policy with local bundle bytes.

    Metadata and store readers must be owned by the trusted calling domain.
    If supplied, trusted_root_raw must be independently acquired, validated and
    maintained by that same domain. It must not be derived from a caller-selected
    file, request, receipt, bundle or environment variable. Network restrictions
    and freshness of the trust root are responsibilities of the calling domain.
    A successful result remains non-authorizing, including when invoked by
    a privileged verifier. This function never issues activation authority.
    """
    if type(bundle_raw) is not bytes or not 0 < len(bundle_raw) <= provenance.MAX_OUTPUT:
        raise provenance.ProvenanceError("invalid or oversized attestation bundle")
    if trusted_root_raw is not None and (
        type(trusted_root_raw) is not bytes
        or not 0 < len(trusted_root_raw) <= provenance.MAX_OUTPUT
    ):
        raise provenance.ProvenanceError("invalid or oversized trusted-root snapshot")
    return provenance.verify(
        receipt_raw, api=api, path_info=path_info,
        embedded_revision=embedded_revision,
        attest=lambda material, predicate: _attest_bundle(
            material, predicate, bundle_raw, trusted_root_raw=trusted_root_raw
        ),
    )
