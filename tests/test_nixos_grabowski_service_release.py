"""Pure tests for the disposable-VM service release proof."""
import importlib.util
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[1] / "nixos/system/modules/grabowski-service-release.py"
SPEC = importlib.util.spec_from_file_location("service_release", MODULE)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)

BASE = "/nix/store/" + "a" * 32 + "-grabowski-operator-aaaaaaaa"
ALT = "/nix/store/" + "b" * 32 + "-grabowski-operator-bbbbbbbb"
BASE_ID = "aaaaaaaa-nixos-lock" + "1" * 12 + "-contract" + "2" * 12
ALT_ID = BASE_ID.replace("aaaaaaaa", "bbbbbbbb")


class ReleaseBindingTests(unittest.TestCase):
    def fixture(self, scope):
        return {
            unit: "[Unit]\nDescription=Test\n[Service]\n" +
            "\n".join(f"{key}={BASE}/bin/python3 {BASE_ID}" for key in sorted(keys)) + "\n"
            for unit, keys in release.UNITS[scope].items()
        }

    def render(self, scope, units):
        return release.render_bindings(scope, units, BASE, ALT, BASE_ID, ALT_ID)

    def test_exact_system_and_user_units(self):
        for scope in release.UNITS:
            with self.subTest(scope=scope):
                result = self.render(scope, self.fixture(scope))
                self.assertEqual(set(result), set(release.UNITS[scope]))
                for text in result.values():
                    self.assertIn(ALT, text)
                    self.assertIn(ALT_ID, text)
                    self.assertNotIn(BASE, text)
                    self.assertNotIn(BASE_ID, text)
                    self.assertNotIn("Environment=\n", text)

    def test_missing_unit_rejected(self):
        units = self.fixture("system")
        units.pop("grabowski-operator.service")
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.render("system", units)

    def test_new_directive_rejected(self):
        units = self.fixture("system")
        units["grabowski-operator.service"] += f"ExecStop={BASE}/bin/python3\n"
        with self.assertRaisesRegex(ValueError, "unexpected version binding"):
            self.render("system", units)

    def test_missing_directive_rejected(self):
        units = self.fixture("system")
        units["grabowski-operator.service"] = "[Service]\nExecStart=" + BASE + "\n"
        with self.assertRaisesRegex(ValueError, "missing version binding"):
            self.render("system", units)

    def test_duplicate_directive_rejected(self):
        units = self.fixture("system")
        units["grabowski-operator.service"] += f"ExecStart={BASE}/bin/python3\n"
        with self.assertRaisesRegex(ValueError, "unexpected version binding"):
            self.render("system", units)

    def test_wrong_section_rejected(self):
        units = self.fixture("user")
        units["grabowski-client-snapshot-refresh.service"] = "[Unit]\nExecStart=" + BASE
        with self.assertRaisesRegex(ValueError, "unexpected version binding"):
            self.render("user", units)


if __name__ == "__main__":
    unittest.main()
