"""Check the real SDK's registration and the sole permitted dispatch boundary."""
from unittest.mock import patch

from musegadget import ble_server, config, identity, tls
from musegadget.service import Service
from tempfile import TemporaryDirectory
from pathlib import Path
import bridge


tls.client_context()
executor = bridge.Grabowski()
with TemporaryDirectory() as tmp, patch.dict("os.environ", {config.STATE_DIR_ENV: tmp}):
    device = Service(identity=identity.load_or_create(), executor=executor, guide=None)
    message = device.describe().register_message("0" * 16)
    assert set(device.describe().commands) == {
        "grabowski.status", "grabowski.friction_summary", "grabowski.friction_record"
    }
    assert ble_server.BleServer and Path(tmp).is_dir()
    with patch.object(bridge, "gateway") as call:
        for name, args in [
            ("system.run", {}), ("file.read", {}), ("file.write", {}),
            ("grabowski.status", {"url": "elsewhere"}),
            ("grabowski.friction_record", {"symptom": "ok", "resolved": True}),
            ("grabowski.friction_record", {"symptom": " "}),
            ("grabowski.friction_record", {"symptom": "x" * 241}),
        ]:
            assert not device.run_command(name, args)["ok"]
        call.assert_not_called()
        call.return_value = {"recorded": True, "event_id": "example"}
        result = device.run_command("grabowski.friction_record", {"symptom": "offline"})
        assert result == {"ok": True, "payload": {"event_id": "example"}}
        call.assert_called_once_with("grabowski.friction_record", {
            "kind": "connector_transport", "surface": "connector",
            "operation": "muse-linux", "symptom": "offline"})
        call.reset_mock()
        call.side_effect = TimeoutError
        assert not device.run_command("grabowski.friction_record", {"symptom": "offline"})["ok"]
        assert call.call_count == 1
print("SDK registration, denied operations and bounded dispatch passed")
