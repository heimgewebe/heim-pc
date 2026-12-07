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


def wait_for_outputs(read, clock=time.monotonic, sleep=time.sleep, wait=12,
                     readiness_wait=30):
    started = clock()
    physical_deadline = started + wait
    readiness_deadline = started + max(wait, readiness_wait)
    stable = 0
    last_error = "no observation"
    while clock() < readiness_deadline:
        try:
            outputs = read(min(3, readiness_deadline - clock()))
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
            # A missing physical monitor must not prevent remote access.
            # Only a current, successful observation may permit creation.
            if clock() >= physical_deadline:
                print("Physical output wait elapsed; allowing one virtual output")
                return 0
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            stable = 0
            last_error = type(exc).__name__
        sleep(min(0.4, max(0, readiness_deadline - clock())))
    # An unreadable compositor must not allow creation of a duplicate.
    print(f"KScreen unavailable ({last_error}); refusing virtual output creation",
          file=sys.stderr)
    return 255


if __name__ == "__main__":
    sys.exit(wait_for_outputs(lambda timeout: probe(sys.argv[1], timeout)))
