"""Regression: a native NixOS Grabowski switch must rebind the existing MCP ingress."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "nixos/system/modules"
SCRIPT = MODULES / "grabowski-ingress-rebind.py"
PACKAGE = MODULES / "grabowski-operator-package.nix"
PRODUCTION = MODULES / "grabowski-production.nix"


def _script():
    spec = importlib.util.spec_from_file_location("nixos_grabowski_ingress_rebind", SCRIPT)
    if spec is None or spec.loader is None:
        raise AssertionError("NixOS ingress rebind script is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProductionSourceTests(unittest.TestCase):
    def test_use_existing_versioned_cas_publisher_not_new_daemon(self):
        package = PACKAGE.read_text()
        production = PRODUCTION.read_text()
        self.assertIn("extracted/tools/grabowski_transport_ingress.py", package)
        self.assertIn("grabowski_transport_ingress.py", package)
        self.assertIn(
            "install -m 0444 extracted/tools/grabowski_transport_ingress.py "
            + chr(92) + "\n"
            + '      "$out/lib/python3.12/site-packages/grabowski_transport_ingress.py"',
            package,
        )
        self.assertIn("ExecStartPost =", production)
        self.assertIn("grabowski-ingress-rebind.py", production)
        self.assertIn("nixos-integrity-manifest.json", production)
        self.assertIn("systemd.services.grabowski-operator", production)

    def test_native_primary_ingress_overrides_only_existing_unit_command(self):
        source = PRODUCTION.read_text()
        block, end, _ = source.split("  ingressDropIn = principal: {", 1)[1].partition(
            "\n  };"
        )
        self.assertTrue(end, "primary ingress drop-in definition must be closed")
        self.assertIn('overrideStrategy = "asDropin";', block)
        self.assertIn('serviceConfig.ExecStart = [\n      ""', block)
        self.assertNotIn("nativeReleaseRunner", block)
        self.assertIn('"${ingressPython} --host 127.0.0.1 --port ${toString ingressPorts.${principal}}', block)
        self.assertIn("ingressPorts = { primary = 18180; };", source)
        self.assertIn("--token-file ${ingressTransport}/${principal}.token", block)
        self.assertIn("--selector-file ${ingressTransport}/operator-routing-selector.json", block)
        self.assertNotIn("wantedBy", block)
        self.assertNotIn("unitConfig", block)
        self.assertIn(
            'systemd.user.services."grabowski-transport-ingress" =\n'
            '      lib.mkIf admit (ingressDropIn "primary");',
            source,
        )
        self.assertNotIn('ingressDropIn "maulwurf-x"', source)
        candidate = (MODULES / "seagate-primary-candidate.nix").read_text()
        self.assertNotIn("ingressDropIn", candidate)

    def test_native_maulwurf_x_has_complete_enrolled_boot_gateway(self):
        source = PRODUCTION.read_text()
        config, end, _ = source.split("  maulwurfXUnitConfig = museUnitConfig // {", 1)[1].partition(
            "\n  };"
        )
        self.assertTrue(end)
        for condition in (
            "connectorPython",
            "require-identity",
            "require-tool-policy",
            "${connectorTransport}/maulwurf-x.token",
            "${connectorTransport}/maulwurf-x.tools.json",
            "${connectorExternal}/maulwurf-x.token",
            "ConditionPathIsDirectory = maulwurfXFindings;",
        ):
            self.assertIn(condition, config)

        def unit(name):
            block, end, _ = source.split(
                f'systemd.user.services."{name}" = lib.mkIf admit {{', 1
            )[1].partition("\n    };")
            self.assertTrue(end, f"{name} must be a complete native unit")
            self.assertIn("unitConfig = maulwurfXUnitConfig;", block)
            self.assertIn("serviceConfig = connectorServiceConfig // {", block)
            self.assertNotIn('overrideStrategy = "asDropin"', block)
            return block

        ingress = unit("grabowski-transport-ingress-maulwurf-x")
        gateway = unit("grabowski-external-connector-maulwurf-x")
        self.assertIn("wantedBy = [ ];", ingress)
        self.assertIn('wantedBy = [ "default.target" ];', gateway)
        self.assertNotIn('wantedBy = [ "default.target" ];', ingress)
        self.assertIn("--host 127.0.0.1 --port 18183", ingress)
        self.assertIn("--token-file ${connectorTransport}/maulwurf-x.token", ingress)
        self.assertNotIn("ReadWritePaths", ingress)
        self.assertIn("--host 127.0.0.1 --port 18192 --upstream http://127.0.0.1:18183/mcp", gateway)
        self.assertNotIn("--port 18184", gateway)  # Existing NABU listener.
        self.assertIn("--connector-id maulwurf-x", gateway)
        self.assertIn("--external-token-file ${connectorExternal}/maulwurf-x.token", gateway)
        self.assertIn("--internal-token-file ${connectorTransport}/maulwurf-x.token", gateway)
        self.assertIn("--tool-policy-file ${connectorTransport}/maulwurf-x.tools.json", gateway)
        self.assertIn("requires = [ maulwurfXIngress ];", gateway)
        self.assertIn("partOf = [ maulwurfXIngress ];", gateway)
        self.assertIn("ReadWritePaths = [ maulwurfXFindings ];", gateway)
        self.assertNotIn("--operator-mode", gateway)

    def test_ingress_launcher_uses_only_generator_or_immutable_fallback(self):
        source = PRODUCTION.read_text()
        body = source.split('ingressPython = pkgs.writeShellScript "grabowski-ingress-python"', 1)[1]
        script = body.split("''", 2)[1]
        link = "/run/systemd/generator/grabowski-operator.service.d/ingress-python"
        self.assertIn(link, script)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            selected = root / "ingress-python"
            for exe in (root / "bin/python3", root / "committed"):
                exe.write_text('#!/bin/sh\nprintf "%s\\n" "$0" "$@"\n')
                exe.chmod(0o755)
            script = (script.replace(link, str(selected)).replace("${cfg.operatorPackage}", tmp)
                      .replace("${pkgs.coreutils}/bin/readlink", "readlink"))
            for target in (None, "committed", "gone"):
                if target:
                    selected.unlink(missing_ok=True)
                    selected.symlink_to(root / target)
                result = subprocess.check_output(
                    ["bash", "-ec", script, "launcher", "--port", "18180"], text=True
                )
                expected = root / ("committed" if target == "committed" else "bin/python3")
                self.assertEqual(result.splitlines(), [
                    str(expected), "-I", "-B", "-m", "grabowski_transport_ingress", "--port", "18180",
                ])


class RebindTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manifest = self.root / "nixos-integrity-manifest.json"
        self.selector = self.root / "operator-routing-selector.json"
        self.release = "5e136cf3-nixos-lock264e747ad05a-contract23851f3e6dea"
        self.head = "5e136cf30dab4401f2a582ae1c7a2e4cfed15eb4"
        self.agent_sha = "6235fde59895c8add3590115f5d94b8dd8f432e2fef5645d4461691822c97142"
        self.tools = ["z_tool", "a_tool", "m_tool"]
        self.manifest.write_text(json.dumps({
            "release_id": self.release,
            "repo_head": self.head,
            "agent_instructions_sha256": self.agent_sha,
            "entrypoint_contract": {"expected_tools": self.tools}
        }))
        self.module = _script()

    def _expected(self):
        return {
            "release_id": self.release,
            "repo_head": self.head,
            "registered_names_sha256": hashlib.sha256(
                json.dumps(sorted(self.tools), separators=(",", ":")).encode()
            ).hexdigest(),
            "agent_instructions_sha256": self.agent_sha,
        }

    class FakeIngress:
        def __init__(self, selector):
            self.selector = selector
            self.calls = []

        def read_routing_selector(self, path):
            return dict(self.selector)

        def publish_routing_selector(self, **kwargs):
            self.calls.append(kwargs)
            return {
                "selected_slot": kwargs["selected_slot"],
                "runtime_binding": kwargs["runtime_binding"],
                "selector_sha256": "f" * 64,
            }

    def test_missing_ingress_selector_does_not_block_first_boot(self):
        fake = self.FakeIngress(None)
        result = self.module.reconcile(self.manifest, self.selector, fake)
        self.assertEqual("ingress_not_configured", result["status"])
        self.assertEqual([], fake.calls)

    def test_matching_runtime_never_republishes(self):
        self.selector.write_text("test")
        fake = self.FakeIngress({
            "selected_slot": "canonical", "runtime_binding": self._expected(),
            "selector_sha256": "a" * 64,
        })
        result = self.module.reconcile(self.manifest, self.selector, fake)
        self.assertEqual("already_bound", result["status"])
        self.assertEqual([], fake.calls)

    def test_old_runtime_is_rebound_using_exact_cas_to_current_nix_manifest(self):
        self.selector.write_text("test")
        fake = self.FakeIngress({
            "selected_slot": "canonical",
            "runtime_binding": {"release_id": "old"},
            "selector_sha256": "a" * 64,
        })
        result = self.module.reconcile(self.manifest, self.selector, fake)
        self.assertEqual("rebound", result["status"])
        self.assertEqual(1, len(fake.calls))
        call = fake.calls[0]
        self.assertEqual(self.selector, call["path"])
        self.assertEqual("a" * 64, call["expected_selector_sha256"])
        self.assertEqual("canonical", call["selected_slot"])
        self.assertEqual(self._expected(), call["runtime_binding"])
        self.assertIn(self.head[:12], call["cutover_id"])

    def test_existing_green_cutover_is_never_hijacked(self):
        self.selector.write_text("test")
        fake = self.FakeIngress({
            "selected_slot": "green", "runtime_binding": {"release_id": "old"},
            "selector_sha256": "a" * 64,
        })
        self.assertEqual(
            "noncanonical_route",
            self.module.reconcile(self.manifest, self.selector, fake)["status"],
        )
        self.assertEqual([], fake.calls)

    def test_corrupt_or_ambiguous_tool_catalog_is_rejected(self):
        self.selector.write_text("test")
        fake = self.FakeIngress({
            "selected_slot": "canonical", "runtime_binding": {"release_id": "old"},
            "selector_sha256": "a" * 64,
        })
        for tools in ([], ["duplicate", "duplicate"], ["ok", 1]):
            with self.subTest(tools=tools):
                data = json.loads(self.manifest.read_text())
                data["entrypoint_contract"]["expected_tools"] = tools
                self.manifest.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    self.module.reconcile(self.manifest, self.selector, fake)
        self.assertEqual([], fake.calls)

    def test_cas_conflict_is_propagated_not_mislabeled_as_success(self):
        self.selector.write_text("test")
        class Race(self.FakeIngress):
            def publish_routing_selector(self, **kwargs):
                raise RuntimeError("routing selector CAS precondition failed")
        fake = Race({
            "selected_slot": "canonical", "runtime_binding": {"release_id": "old"},
            "selector_sha256": "a" * 64,
        })
        with self.assertRaisesRegex(RuntimeError, "CAS precondition"):
            self.module.reconcile(self.manifest, self.selector, fake)


if __name__ == "__main__":
    unittest.main()
