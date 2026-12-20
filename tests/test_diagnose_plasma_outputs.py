"""Read-only display diagnosis at the operator to Plasma boundary."""

import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import diagnose_plasma_outputs as probe


class PlasmaOutputTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.endpoint = self.home / "wayland-7"
        self.env = {
            "XDG_CURRENT_DESKTOP": "KDE", "XDG_SESSION_TYPE": "wayland",
            "XDG_RUNTIME_DIR": str(self.home), "WAYLAND_DISPLAY": self.endpoint.name,
        }
        self.enterContext(patch.dict(os.environ, self.env, clear=True))
        self.run = self.enterContext(patch.object(probe.subprocess, "run"))
        self.enterContext(patch.object(probe.os, "access", return_value=True))

    def listen(self):
        server = self.enterContext(socket.socket(socket.AF_UNIX))
        server.bind(str(self.endpoint))
        server.listen()
        return server

    def test_missing_session_and_stale_socket_never_launch_qt(self):
        self.assertEqual(probe.query("outputs")["status"], "plasma_session_unavailable")
        self.listen().close()
        self.assertEqual(probe.query("outputs")["status"], "plasma_session_unavailable")
        del os.environ["WAYLAND_DISPLAY"]
        self.assertFalse(probe.session_ready())
        self.run.assert_not_called()

    def test_live_socket_is_insufficient_outside_plasma(self):
        self.listen()
        os.environ["XDG_CURRENT_DESKTOP"] = "other"
        self.assertFalse(probe.session_ready())
        self.run.assert_not_called()

    def test_absolute_socket_and_no_mutation(self):
        self.listen()
        os.environ["WAYLAND_DISPLAY"] = str(self.endpoint)
        self.assertEqual(probe.query("doctor"), {"status": "ready"})
        self.assertEqual(probe.query("output.DP-1.disable")["status"], "invalid_operation")
        self.run.assert_not_called()

    def test_read_only_and_minimal_output(self):
        self.listen()
        self.run.return_value.returncode = 0
        self.run.return_value.stdout = json.dumps({"outputs": [{
            "name": "DP-2", "connected": True, "iccProfilePath": "private",
            "currentModeId": "7", "modes": [{"id": "7", "name": "1920x1080@60"}],
        }]})
        result = probe.query("outputs")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["outputs"][0]["mode"], "1920x1080@60")
        self.assertIsNone(result["outputs"][0]["enabled"])
        self.assertNotIn("private", json.dumps(result))
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args[0], [probe.KSCREEN, "--json"])
        self.assertEqual(self.run.call_args.kwargs["timeout"], 7)

    def test_errors_are_bounded(self):
        self.listen()
        self.run.return_value.returncode = 1
        self.assertEqual(probe.query("outputs")["status"], "kscreen_error")
        self.run.return_value.returncode = 0
        self.run.return_value.stdout = b"invalid"
        self.assertEqual(probe.query("outputs")["status"], "unavailable")
        self.run.side_effect = subprocess.TimeoutExpired("kscreen-doctor", 7)
        self.assertEqual(probe.query("outputs")["status"], "timeout")

    def test_contract_uses_user_manager_and_fixed_helper(self):
        root = Path(__file__).resolve().parents[1]
        entry = json.loads((root / "manifest/operator-entry.v1.json").read_text())
        locator = entry["capabilityLocators"]["plasmaOutputs"]
        argv = locator["entryArgvPrefix"]
        self.assertIn("display.outputs", locator["intents"])
        self.assertEqual(argv[:2], ["/run/current-system/sw/bin/systemd-run", "--user"])
        self.assertIn("--property=RuntimeMaxSec=12s", argv)
        self.assertEqual(argv[-1], "${HOME}/repos/heim-pc/scripts/diagnose_plasma_outputs.py")
        self.assertEqual(locator["defaultOperation"], "outputs")
        self.assertEqual(locator["readOnlyOperations"], ["doctor", "outputs"])
