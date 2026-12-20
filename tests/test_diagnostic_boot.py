"""Router boot probe and physical user-manager ordering regressions."""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import nixos_router_boot_check as probe


ACTION = "tr064.Hosts.X_AVM-DE_GetSpecificHostEntryByIP"
PIN = "a" * 64


class RouterBoot(unittest.TestCase):
    def setUp(self):
        self.pin = self.enterContext(patch.object(probe, "PIN"))
        self.pin.read_text.return_value = PIN + "\n"
        self.run_probe = self.enterContext(patch.object(probe.subprocess, "run"))
        self.run_probe.return_value.returncode = 0
        self.link = self.enterContext(patch.object(probe, "current_link", return_value=PIN))
        self.sleep = self.enterContext(patch.object(probe.time, "sleep"))
        self.data = {
            "mutations_performed": [],
            "router": {
                "actions": {ACTION: {"status": "ok"}},
                "credential_state": "loaded",
                "host": {"router_ipv4_matches_local": True, "active": True},
            },
        }

    def check(self):
        self.run_probe.return_value.stdout = json.dumps(self.data)
        return probe.check()

    def test_bad_pin(self):
        self.pin.read_text.return_value = ""
        self.assertEqual(self.check(), "invalid-link-pin")
        self.run_probe.assert_not_called()

    def test_ambiguous_or_foreign_link_never_probes(self):
        self.link.side_effect = [None, "b" * 64] * 30
        self.assertEqual(self.check(), "known-link-unavailable")
        self.run_probe.assert_not_called()

    def test_rejected_action_never_retries(self):
        self.data["router"]["actions"][ACTION]["status"] = "denied"
        self.assertEqual(self.check(), "authenticated-host-read-failed")
        self.run_probe.assert_called_once()

    def test_proof_requires_active_local_host(self):
        self.data["router"]["host"]["active"] = False
        self.assertEqual(self.check(), "local-host-mismatch")

    def test_reject_mutations(self):
        self.data["mutations_performed"] = ["change"]
        self.assertEqual(self.check(), "unexpected-mutation-state")

    def test_link_change_discards_result(self):
        self.link.side_effect = [PIN, None]
        self.assertEqual(self.check(), "link-changed")

    def test_nullable_wan_keeps_host_evidence(self):
        for wan, expected in ((None, None), ({}, None), ({"connection_status": "Disconnected"}, False),
                              ({"connection_status": "Connected"}, True)):
            with self.subTest(wan=wan):
                self.data["router"]["wan"] = wan
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertIsNone(self.check())
                receipt = json.loads(output.getvalue())
                self.assertIs(receipt["authenticated_host_read"], True)
                self.assertIs(receipt["wan_connected"], expected)

    def test_late_link_then_one_read(self):
        self.link.side_effect = [None, PIN, PIN]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertIsNone(self.check())
        self.run_probe.assert_called_once_with(
            [probe.PROBE, "--router"], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=40, check=False,
        )
        self.assertTrue(json.loads(output.getvalue())["authenticated_host_read"])
        self.assertNotIn(PIN, output.getvalue())


class LinkIdentity(unittest.TestCase):
    @patch.object(Path, "read_text")
    def test_reject_tie_and_incomplete_arp(self, read):
        route = "dev0 00000000 010200C0 0003 0 0 12 00000000\n"
        arp = "header\n192.0.2.1 0x1 0x2 00:11:22:33:44:55 * dev0\n"
        routes = "header\n" + route
        read.side_effect = [routes + route, routes, arp.replace("0x2", "0x0"), routes, arp]
        self.assertIsNone(probe.current_link())
        self.assertIsNone(probe.current_link())
        self.assertEqual(probe.current_link(), hashlib.sha256(
            b"dev0 192.0.2.1 00:11:22:33:44:55"
        ).hexdigest())


@unittest.skipUnless(os.getenv("HEIM_PC_TEST_BOOT_GENERATOR") == "1", "physical NixOS flake test")
class BootGenerator(unittest.TestCase):
    def test_isolated_manager(self):
        root = Path(__file__).resolve().parents[1]
        script = subprocess.check_output([
            "nix", "eval", "--offline", "--no-write-lock-file", "--raw",
            ".#nixosConfigurations.heim-pc-seagate-primary-candidate.config."
            "systemd.user.generators.heim-pc-diagnostic-boot.text",
        ], cwd=root, text=True)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            units = home / ".config/containers/systemd"
            units.mkdir(parents=True)
            for name in ("test.container", "test.container.bak", "bad name.container"):
                (units / name).touch()

            def generate(user, folder):
                out = home / folder
                out.mkdir()
                subprocess.run(
                    ["bash", "-se", "--", str(out)], check=True, text=True,
                    input=script, env=dict(os.environ, HOME=tmp, USER=user),
                )
                return out

            self.assertFalse(list(generate("other", "other").iterdir()))
            out = generate("alex", "first")
            order = Path("podman-pause-.scope.d/60-heim-pc-container-order.conf")
            self.assertEqual((out / order).read_text().splitlines(), [
                "[Unit]", "Before=test.service", "Before=heimgewebe-immich.service",
                "Before=heimgewebe-paperless.service", "Before=heimgewebe-penpot.service",
            ])
            for unit, name in (("bureau-status-capsule", "github.com"),
                               ("google-drive-rclone", "www.googleapis.com")):
                rule = (out / f"{unit}.service.d/40-dns-ready.conf").read_text()
                self.assertIn("timeout 35s", rule)
                self.assertIn("getent ahosts " + name, rule)
            timer = out / "bureau-status-capsule.timer.d/40-before-maulwurf.conf"
            self.assertIn("OnCalendar=\nOnCalendar=*-*-* *:04/5:00", timer.read_text())
            local = home / ".config/systemd/user" / order
            local.parent.mkdir(parents=True)
            local.write_text("existing")
            self.assertFalse((generate("alex", "second") / order).exists())
            self.assertEqual(local.read_text(), "existing")
