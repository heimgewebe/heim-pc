"""Exercise local bundle transport without inventing trusted CI evidence."""
from __future__ import annotations

import copy
import fcntl
import json
import os
import stat
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import test_nixos_day2_provenance as fixtures

from scripts import nixos_day2_provenance as provenance
from scripts import nixos_day2_provenance_bundle as bundle


class BundleTransportTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ProvenanceTests()
        self.fixture.setUp()
        self.bundle_raw = b'{"test":"synthetic bundle transport only"}\n'
        self.gh = "/nix/store/" + "a" * 32 + "-gh/bin/gh"
        self.trusted_root_raw = None

    def verify(self, bundle_raw=None, *, trusted_root_raw=None):
        f = self.fixture
        return bundle.verify_with_bundle(
            f.raw, self.bundle_raw if bundle_raw is None else bundle_raw,
            api=f.api, path_info=lambda _: f.paths,
            embedded_revision=lambda _: f.source,
            trusted_root_raw=trusted_root_raw,
        )

    def fake_run(self, argv, **kwargs):
        self.assertEqual([self.gh, "attestation", "verify"], argv[:3])
        subject = Path(argv[3])
        bundle_path = Path(argv[argv.index("--bundle") + 1])
        self.assertEqual(self.bundle_raw, bundle_path.read_bytes())
        self.assertEqual(subject.parent, bundle_path.parent)
        self.assertEqual(0o700, stat.S_IMODE(subject.parent.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(subject.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(bundle_path.stat().st_mode))
        self.assertEqual(subject.parent, kwargs["cwd"])
        self.assertEqual(120, kwargs["timeout"])
        self.assertEqual(subprocess.DEVNULL, kwargs["stdin"])
        self.assertEqual(subprocess.DEVNULL, kwargs["stderr"])
        env = kwargs["env"]
        for key in ("GH_TOKEN", "GITHUB_TOKEN", "HTTPS_PROXY", "HTTP_PROXY",
                    "SSL_CERT_FILE", "PYTHONPATH", "SIGSTORE_ROOT_FILE"):
            self.assertNotIn(key, env)
        self.assertEqual(str(subject.parent), env["HOME"])
        self.assertEqual(str(subject.parent / "config"), env["GH_CONFIG_DIR"])
        self.assertEqual("1", env["GH_PROMPT_DISABLED"])
        if self.trusted_root_raw is None:
            self.assertNotIn("--custom-trusted-root", argv)
            self.assertEqual((), kwargs["pass_fds"])
        else:
            (fd,) = kwargs["pass_fds"]
            self.assertEqual(f"/proc/self/fd/{fd}", argv[argv.index("--custom-trusted-root") + 1])
            self.assertEqual(self.trusted_root_raw, os.pread(fd, len(self.trusted_root_raw), 0))
            self.assertEqual(0, os.fstat(fd).st_nlink)
            self.assertEqual(0o600, stat.S_IMODE(os.fstat(fd).st_mode))
            self.assertEqual(15, fcntl.fcntl(fd, fcntl.F_GET_SEALS))
            with self.assertRaises(PermissionError):
                os.write(fd, b"tamper")
            self.assertFalse((subject.parent / "trusted-root.jsonl").exists())

        expected = {
            "--hostname": "github.com",
            "--repo": provenance.REPO,
            "--signer-workflow": f"{provenance.REPO}/{provenance.WORKFLOW}",
            "--signer-digest": self.fixture.revision,
            "--source-digest": self.fixture.revision,
            "--source-ref": provenance._source_ref(self.fixture.run),
            "--predicate-type": provenance.PREDICATE,
            "--format": "json",
        }
        for flag, value in expected.items():
            self.assertEqual(value, argv[argv.index(flag) + 1])
        self.assertIn("--deny-self-hosted-runners", argv)
        material = subject.read_bytes()
        predicate = provenance._predicate(self.fixture.run, material)
        # A stub represents the gh verification boundary only; the actual
        # provenance consumer must still bind the returned signed statement.
        result = self.fixture.attest(material, predicate)
        kwargs["stdout"].write(json.dumps(result).encode())
        return subprocess.CompletedProcess(argv, 0)

    def test_exact_bundle_uses_existing_consumer_with_isolated_credentials(self):
        with patch.object(provenance, "_gh", return_value=self.gh), \
                patch.dict(os.environ, {"GH_TOKEN": "fixture",
                                       "GITHUB_TOKEN": "fixture",
                                       "HTTPS_PROXY": "fixture",
                                       "GH_CONFIG_DIR": "/caller/config"}), \
                patch.object(bundle.subprocess, "run", side_effect=self.fake_run) as run:
            result = self.verify()
        run.assert_called_once()
        self.assertEqual(self.fixture.revision, result["source_revision"])
        self.assertEqual(123, result["run_id"])
        self.assertFalse(result["activation_authorized"])
        self.assertEqual(self.fixture.calls[0], self.fixture.calls[-1])

    def test_trusted_domain_snapshot_is_passed_as_sealed_anonymous_fd(self):
        self.trusted_root_raw = b'{"test":"independently supplied snapshot"}\n'
        with (
            patch.object(provenance, "_gh", return_value=self.gh),
            patch.object(bundle.subprocess, "run", side_effect=self.fake_run) as run,
        ):
            result = self.verify(trusted_root_raw=self.trusted_root_raw)
        run.assert_called_once()
        self.assertFalse(result["activation_authorized"])
        self.assertEqual(self.fixture.calls[0], self.fixture.calls[-1])

    def test_trust_root_fd_closed_after_exception(self):
        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            with bundle._trust_root_fd(b"fixture") as (fd,):
                raise RuntimeError("fixture failure")
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_invalid_trusted_root_never_runs_verifier(self):
        with patch.object(bundle, "_attest_bundle") as attest:
            for raw in (b"", b"x" * (provenance.MAX_OUTPUT + 1), "not bytes"):
                with self.subTest(length=len(raw)), self.assertRaises(provenance.ProvenanceError):
                    self.verify(trusted_root_raw=raw)
        attest.assert_not_called()

    def test_missing_or_oversized_bundle_never_runs_verifier(self):
        with patch.object(bundle, "_attest_bundle") as attest:
            for raw in (b"", b"x" * (provenance.MAX_OUTPUT + 1), "not bytes"):
                with self.subTest(length=len(raw)), self.assertRaises(provenance.ProvenanceError):
                    self.verify(raw)
        attest.assert_not_called()

    def test_stale_source_never_runs_verifier(self):
        self.fixture.branch["protected"] = False
        with (
            patch.object(bundle, "_attest_bundle") as attest,
            self.assertRaisesRegex(provenance.ProvenanceError, "protected main"),
        ):
            self.verify()
        attest.assert_not_called()

    def test_nonzero_verifier_result_fails_closed(self):
        with (
            patch.object(provenance, "_gh", return_value=self.gh),
            patch.object(bundle.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)),
            self.assertRaisesRegex(provenance.ProvenanceError, "verification failed"),
        ):
            self.verify()

    def test_wrong_signed_predicate_not_accepted(self):
        self.fixture.verify()
        self.fixture.verified = copy.deepcopy(self.fixture.verified)
        self.fixture.verified[0]["verificationResult"]["statement"]["predicate"]["run_id"] = 124
        with (
            patch.object(provenance, "_gh", return_value=self.gh),
            patch.object(bundle.subprocess, "run", side_effect=self.fake_run),
            self.assertRaisesRegex(provenance.ProvenanceError, "unique exact"),
        ):
            self.verify()

    def test_duplicate_json_output_not_accepted(self):
        def invalid(argv, **kwargs):
            kwargs["stdout"].write(b'{"duplicate":true,"duplicate":false}')
            return subprocess.CompletedProcess(argv, 0)

        with (
            patch.object(provenance, "_gh", return_value=self.gh),
            patch.object(bundle.subprocess, "run", side_effect=invalid),
            self.assertRaisesRegex(provenance.ProvenanceError, "duplicate JSON"),
        ):
            self.verify()


if __name__ == "__main__":
    unittest.main()
