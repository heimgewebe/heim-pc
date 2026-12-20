"""Read the current Plasma Wayland output layout without displaying a Qt UI."""

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

KSCREEN = "/run/current-system/sw/bin/kscreen-doctor"


def session_ready():
    """Only trust a live user-manager session, never guess a display number."""
    display = os.environ.get("WAYLAND_DISPLAY")
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if (not display or not runtime or not Path(runtime).is_absolute()
            or "KDE" not in os.environ.get("XDG_CURRENT_DESKTOP", "").split(":")
            or os.environ.get("XDG_SESSION_TYPE") != "wayland"):
        return False
    endpoint = Path(runtime) / display
    if not endpoint.is_socket() or endpoint.stat().st_uid != os.getuid():
        return False
    # A leftover socket inode from a dead session is not a compositor.
    try:
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(0.5)
            probe.connect(str(endpoint))
    except OSError:
        return False
    return True


def summarize(data):
    outputs = data["outputs"]
    if not isinstance(outputs, list):
        raise ValueError("invalid output list")
    result = []
    for output in outputs:
        mode = next((item for item in output.get("modes", [])
                     if item["id"] == output.get("currentModeId")), {})
        result.append({
            "name": output["name"],
            "connected": output.get("connected"),
            "enabled": output.get("enabled"),
            "position": output.get("pos"),
            "scale": output.get("scale"),
            "rotation": output.get("rotation"),
            "mode": mode.get("name"),
        })
    return result


def query(operation):
    if operation not in ("doctor", "outputs"):
        return {"status": "invalid_operation"}
    try:
        if not session_ready():
            return {"status": "plasma_session_unavailable"}
        if not os.access(KSCREEN, os.X_OK):
            return {"status": "kscreen_unavailable"}
        if operation == "doctor":
            return {"status": "ready"}
        proc = subprocess.run(
            [KSCREEN, "--json"], stdin=subprocess.DEVNULL, capture_output=True,
            env={**os.environ, "QT_QPA_PLATFORM": "wayland"}, timeout=7, check=False,
        )
        if proc.returncode:
            return {"status": "kscreen_error", "returncode": proc.returncode}
        return {"status": "ok", "outputs": summarize(json.loads(proc.stdout))}
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        return {"status": "unavailable", "reason": type(error).__name__}


if __name__ == "__main__":
    result = query(sys.argv[1] if len(sys.argv) == 2 else None)
    print(json.dumps(result, sort_keys=True))
    sys.exit(0 if result["status"] in ("ok", "ready") else 1)
