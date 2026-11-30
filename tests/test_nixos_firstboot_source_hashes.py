"""Fail early when a first-boot VM proof references stale source hashes."""

import hashlib
from pathlib import Path
import re
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "nixos" / "system"


class FirstbootSourceHashes(unittest.TestCase):
    def test_vm_proof_source_hashes_match_reviewed_files(self):
        for proof_name in ("firstboot-credentials.nix", "firstboot-gui-proof.nix"):
            proof = (SOURCE / "tests" / proof_name).read_text(encoding="utf-8")
            for variable, relative_path in (
                ("expectedHostSha256", "hosts/heim-pc/default.nix"),
                ("expectedHelperSha256", "hosts/heim-pc/firstboot-credentials.py"),
            ):
                with self.subTest(proof=proof_name, variable=variable):
                    matches = re.findall(
                        rf'(?m)^\s*{variable} = "([0-9a-f]{{64}})";\s*$', proof
                    )
                    self.assertEqual(len(matches), 1)
                    actual = hashlib.sha256((SOURCE / relative_path).read_bytes()).hexdigest()
                    self.assertEqual(
                        matches[0], actual,
                        f"{proof_name}: {relative_path} changed; review its effects on the VM proof before updating {variable}",
                    )


if __name__ == "__main__":
    unittest.main()
