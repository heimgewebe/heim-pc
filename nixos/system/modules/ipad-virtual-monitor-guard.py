"""Create one virtual iPad output only after KWin reports its current outputs."""
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path


def probe(kscreen, timeout):
    display = os.environ.get("WAYLAND_DISPLAY")
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not display or (not runtime and not os.path.isabs(display)):
        raise ValueError("Wayland session environment unavailable")
    socket = Path(display) if os.path.isabs(display) else Path(runtime) / display
    if not stat.S_ISSOCK(socket.stat().st_mode):
        raise ValueError("Wayland socket unavailable")
    result = subprocess.run(
        [kscreen, "-j"], capture_output=True, text=True, check=True, timeout=timeout
    )
    outputs = json.loads(result.stdout)["outputs"]
    if not isinstance(outputs, list) or not all(
        isinstance(output, dict) and isinstance(output.get("name"), str)
        for output in outputs
    ):
        raise ValueError("invalid KScreen outputs")
    return outputs


def wait_for_outputs(read, clock=time.monotonic, sleep=time.sleep, wait=12):
    deadline = clock() + wait
    stable = 0
    valid = False
    while clock() < deadline:
        try:
            outputs = read(min(3, deadline - clock()))
            valid = True
            if any(o["name"] == "Virtual-iPadRemote" for o in outputs):
                print("KWin virtual iPad output already exists; skip creation")
                return 1
            physical = {
                o["name"] for o in outputs
                if o["name"] in {"DP-1", "DP-2"}
                and o.get("connected") is True and o.get("enabled") is True
            }
            stable = stable + 1 if len(physical) == 2 else 0
            if stable >= 2:
                return 0
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            stable = 0
            valid = False
        sleep(min(0.4, max(0, deadline - clock())))
    # A missing physical monitor must not prevent remote access. An unreadable
    # compositor must not allow creation of a duplicate virtual monitor.
    if valid:
        print("Physical output wait elapsed; allowing one virtual output")
        return 0
    print("KScreen unavailable; refusing virtual output creation", file=sys.stderr)
    return 255


if __name__ == "__main__":
    sys.exit(wait_for_outputs(lambda timeout: probe(sys.argv[1], timeout)))
