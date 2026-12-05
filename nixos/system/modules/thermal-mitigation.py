"""Apply the measured, reversible mitigation on the actual Ryzen workstation.

Do not enforce it continuously: firmware fan control stays in Smart Fan IV mode
and an intentional later power-profile change remains possible. A generation
switch can stop the oneshot and restore only values still owned by this apply.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

BOARD = "ROG STRIX B550-F GAMING"
CPU = "AMD Ryzen 9 5900XT 16-Core Processor"
CPU_READBACK_TIMEOUT_SECONDS = 0.25
CPU_READBACK_INTERVAL_SECONDS = 0.015
LEGACY_FAN_CURVES = {
    2: (8, (55_000, 70_000, 85_000), (128, 230)),
    3: (1, (40_000, 45_000, 55_000), (102, 153)),
    4: (1, (40_000, 45_000, 55_000), (102, 153)),
}


# Native Smart Fan IV curves verified on the physical workstation and
# updated after the 2026-12-05 hardware trials. Calibration (source 8)
# tracks Tctl about 11–12 °C lower; TSI0 is not a PWM source.
# The fifth point is critical duty, not an ordinary interpolation point.
# Full duty at source 72/73 °C was verified by a temporary lower-threshold test.
FAN_CURVES = {
    1: ((37_000, 66_000, 70_000, 72_000, 73_000), (102, 115, 153, 217, 255)),
    2: ((37_000, 57_000, 66_000, 70_000, 72_000), (115, 140, 179, 217, 255)),
    3: ((37_000, 66_000, 70_000, 72_000, 73_000), (102, 115, 153, 217, 255)),
    4: ((37_000, 66_000, 70_000, 72_000, 73_000), (102, 115, 153, 217, 255)),
}
CURVE_FIELDS = tuple(
    f"auto_point{i}_{kind}" for kind in ("temp", "pwm") for i in range(1, 6)
)
FAN_FIELDS = ("enable", "mode", "temp_sel", "step_down_time", *CURVE_FIELDS)


def fan_snapshot(device: Path, channel: int) -> dict[str, str]:
    prefix = f"pwm{channel}_"
    result = {key: read(device / (prefix + key)) for key in FAN_FIELDS}
    # The secondary weighting attribute is absent on some PWM channels.
    weight = device / (prefix + "weight_temp_sel")
    if weight.exists():
        result["weight_temp_sel"] = read(weight)
    return result


def fan_target(channel: int, before: dict[str, str]) -> dict[str, str]:
    temperatures, duty = FAN_CURVES[channel]
    target = dict(before, temp_sel="8", step_down_time="4000")
    for kind, values in (("temp", temperatures), ("pwm", duty)):
        target.update({f"auto_point{i}_{kind}": str(v)
                       for i, v in enumerate(values, 1)})
    return target


def known_firmware(channel: int, snapshot: dict[str, str]) -> bool:
    # Do not silently override an unrelated or deliberately changed curve.
    if (set(snapshot) not in (set(FAN_FIELDS), {*FAN_FIELDS, "weight_temp_sel"})
            or snapshot["enable"] != "5" or snapshot["mode"] != "1"
            or snapshot.get("weight_temp_sel", "0") != "0"):
        return False
    temps = tuple(int(snapshot[f"auto_point{i}_temp"]) for i in range(1, 6))
    duty = tuple(int(snapshot[f"auto_point{i}_pwm"]) for i in range(1, 6))
    # Accept only exact previously managed curves, never arbitrary custom curves.
    if snapshot["step_down_time"] == "4000":
        if snapshot["temp_sel"] != "8":
            return False
        if channel == 2:
            return (temps, duty) == ((37_000, 47_000, 66_000, 72_000, 125_000),
                                     (127, 153, 179, 255, 255))
        return (temps, duty) in (
            ((37_000, 47_000, 66_000, 73_000, 125_000), (102, 128, 153, 255, 255)),
            ((37_000, 47_000, 66_000, 73_000, 125_000), (102, 102, 115, 255, 255)),
            ((37_000, 66_000, 70_000, 73_000, 125_000), (102, 115, 153, 255, 255)),
        )
    if snapshot["step_down_time"] != "800":
        return False
    if channel == 2:
        return (snapshot["temp_sel"] == "8"
                and temps in ((55_000, 70_000, 80_000, 100_000, 125_000),
                              (55_000, 70_000, 85_000, 100_000, 125_000))
                and duty[0] in (127, 128) and duty[1] in (229, 230)
                and duty[2:] == (255, 255, 255))
    return (snapshot["temp_sel"] == "1"
            and temps == (40_000, 45_000, 55_000, 100_000, 125_000)
            and duty[0] in (102, 153) and duty[1:] == (153, 255, 255, 255))


def fan_changes(root: Path, device: Path, channel: int,
                before: dict[str, str]) -> list[dict]:
    target = fan_target(channel, before)
    prefix = device / f"pwm{channel}"
    group = str(prefix.relative_to(root))
    # Source first: the old curve on the CPU-related source is at least as
    # conservative for normal hot loads. Restore reverses the write order.
    order = ["temp_sel", "step_down_time"]
    # For each ordered series, lower earlier points first and raise later
    # points first. Both forward and reversed transitions remain monotone.
    for kind in ("temp", "pwm"):
        keys = [f"auto_point{i}_{kind}" for i in range(1, 6)]
        order.extend(k for k in keys if int(target[k]) < int(before[k]))
        order.extend(k for k in reversed(keys) if int(target[k]) > int(before[k]))
    return [
        {"path": group + "_" + key, "old": before[key], "new": target[key],
         "fan_group": group, "fan_before": before}
        for key in order if target[key] != before[key]
    ]


def fan_source_matches(device: Path) -> bool:
    try:
        return (read(device / "temp8_label") == "PECI Agent 0 Calibration"
                and read(device / "temp1_label") == "SYSTIN")
    except OSError:
        return False


def read(path: Path) -> str:
    return path.read_text().strip()


def matches(root: Path) -> bool:
    try:
        board = read(root / "sys/class/dmi/id/board_name")
        models = {
            line.split(":", 1)[1].strip()
            for line in read(root / "proc/cpuinfo").splitlines()
            if line.startswith("model name") and ":" in line
        }
        return board == BOARD and models == {CPU}
    except OSError:
        return False


def policies(root: Path) -> list[Path]:
    return sorted((root / "sys/devices/system/cpu/cpufreq").glob("policy[0-9]*"))


def fan_device(root: Path) -> Path | None:
    devices = [
        p for p in sorted((root / "sys/class/hwmon").glob("hwmon*"))
        if (p / "name").is_file() and read(p / "name") == "nct6798"
    ]
    return devices[0] if len(devices) == 1 else None


def fan_layout(device: Path, channel: int) -> bool:
    source, temperatures, _ = LEGACY_FAN_CURVES[channel]
    base = f"pwm{channel}"
    try:
        return (
            read(device / f"{base}_enable") == "5"
            and int(read(device / f"{base}_temp_sel")) == source
            and tuple(int(read(device / f"{base}_auto_point{i}_temp"))
                      for i in (1, 2, 3)) == temperatures
            and int(read(device / f"{base}_auto_point3_pwm")) == 255
        )
    except (OSError, ValueError):
        return False


def plan(root: Path) -> list[dict]:
    """Resolve known hardware and apply only the accepted automatic curves."""
    if not matches(root):
        print("thermal-mitigation: different hardware; no changes")
        return []
    changes: list[dict] = []

    def add(path: Path, old: str, value: str) -> None:
        if old != value:
            changes.append({"path": str(path.relative_to(root)), "old": old, "new": value})

    cpu_policies = policies(root)
    if not cpu_policies:
        raise RuntimeError("no CPU frequency policies on expected host")
    for p in cpu_policies:
        if read(p / "scaling_driver") != "amd-pstate-epp":
            raise RuntimeError("unexpected CPU frequency driver")
        # The reconnected exhaust fan and updated firmware curves restored
        # cooling capacity. Leave boost limits to the driver/firmware and
        # preserve any independently selected frequency restriction.
        epp = p / "energy_performance_preference"
        # Do not override another explicitly selected power profile.
        preference = read(epp)
        if preference == "balance_performance":
            if "balance_power" not in read(p / "energy_performance_available_preferences").split():
                raise RuntimeError("balance_power unavailable")
            add(epp, preference, "balance_power")

    device = fan_device(root)
    if device is None:
        print("thermal-mitigation: NCT6798 telemetry unavailable; CPU changes only")
        return changes
    if not fan_source_matches(device):
        print("thermal-mitigation: unknown temperature sources; preserving fan curves")
        return changes
    for channel in FAN_CURVES:
        try:
            before = fan_snapshot(device, channel)
            if before == fan_target(channel, before):
                continue
            if not known_firmware(channel, before):
                print(f"thermal-mitigation: fan {channel} firmware layout changed; preserving it")
                continue
            changes.extend(fan_changes(root, device, channel, before))
        except (OSError, ValueError):
            print(f"thermal-mitigation: fan {channel} unavailable; preserving it")
    return changes


def allowed_paths(root: Path) -> set[str]:
    # Keep frequency readback/restore compatibility for a pre-upgrade state.
    # New apply plans never own frequency limits.
    allowed = {
        str((p / name).relative_to(root))
        for p in policies(root) if read(p / "scaling_driver") == "amd-pstate-epp"
        for name in ("scaling_max_freq", "energy_performance_preference")
    }
    device = fan_device(root)
    if device is not None:
        allowed.update(
            str((device / f"pwm{channel}_auto_point{i}_pwm").relative_to(root))
            for channel in LEGACY_FAN_CURVES if fan_layout(device, channel)
            for i in (1, 2)
        )
    return allowed


def write(path: Path, value: str) -> None:
    path.write_text(value + "\n")
    observed = read(path)
    # amd-pstate publishes frequency QoS updates asynchronously. On the
    # physical 5900XT the old value was still visible on 13 policies, but
    # the exact requested value appeared within the first 15 ms poll.
    # Do not relax the equality check or retry the write itself.
    if path.name == "scaling_max_freq":
        deadline = time.monotonic() + CPU_READBACK_TIMEOUT_SECONDS
        while observed != value:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(CPU_READBACK_INTERVAL_SECONDS, remaining))
            observed = read(path)
    if observed != value:
        raise RuntimeError(f"readback failed: {path}: requested {value}, observed {observed}")


def restore_fan(root: Path, group: str, records: list[dict]) -> None:
    device = fan_device(root) if matches(root) else None
    if device is None or not fan_source_matches(device):
        print(f"thermal-mitigation: preserving changed/unavailable {group}")
        return
    channel = next((n for n in FAN_CURVES
                    if str((device / f"pwm{n}").relative_to(root)) == group), None)
    if channel is None:
        raise RuntimeError(f"invalid fan group: {group}")
    before = records[0]["fan_before"]
    if not known_firmware(channel, before):
        raise RuntimeError(f"invalid fan preimage: {group}")
    # Only the attempted prefix of the exact transition belongs to us.
    expected = fan_changes(root, device, channel, before)
    if records != expected[:len(records)]:
        raise RuntimeError(f"invalid fan restore records: {group}")
    actual = fan_snapshot(device, channel)
    allowed = {key: {value} for key, value in before.items()}
    for record in records:
        key = record["path"][len(group) + 1:]
        allowed[key].add(record["new"])
    if set(actual) != set(allowed) or any(
            actual[key] not in values for key, values in allowed.items()):
        print(f"thermal-mitigation: preserving changed/unavailable {group}")
        return
    for record in reversed(records):
        path = root / record["path"]
        if read(path) == record["new"]:
            write(path, record["old"])


def restore(root: Path, state: Path) -> None:
    if not state.exists():
        return
    changes = json.loads(state.read_text())
    allowed = allowed_paths(root) if matches(root) else set()
    # Treat the two points of each fan curve as one unit. Restoring a later
    # point after an intervening manual change to the earlier point could
    # otherwise produce a nonmonotonic curve.
    groups: dict[str, list[dict]] = {}
    for change in changes:
        name = change["path"]
        group = change.get("fan_group") or (name.split("_auto_point", 1)[0] if "_auto_point" in name else name)
        groups.setdefault(group, []).append(change)
    errors = []
    for group, records in reversed(list(groups.items())):
        try:
            if "fan_group" in records[0]:
                restore_fan(root, group, records)
                continue
            if not all(
                c["path"] in allowed
                and read(root / c["path"]) in (c["old"], c["new"])
                for c in records
            ):
                print(f"thermal-mitigation: preserving changed/unavailable {group}")
                continue
            if "_auto_point" in records[0]["path"]:
                original = {c["path"]: c["old"] for c in records}
                names = [f"{group}_auto_point{i}_pwm" for i in (1, 2)]
                values = [int(original.get(n, read(root / n))) for n in names]
                if not 0 <= values[0] <= values[1] <= 255:
                    print(f"thermal-mitigation: preserving nonmonotonic restore {group}")
                    continue
            for change in reversed(records):
                path = root / change["path"]
                if read(path) == change["new"]:
                    write(path, change["old"])
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(f"{group}: {exc}")
    if errors:
        raise RuntimeError("incomplete thermal restore: " + "; ".join(errors))
    state.unlink()


def apply(root: Path, state: Path) -> None:
    if state.exists():
        raise RuntimeError("previous mitigation state still present; stop before reapply")
    changes = plan(root)
    # Record only attempted writes. An unattempted target may already have
    # been selected by another actor; it is not ours to restore.
    attempted: list[dict] = []

    def save() -> None:
        pending = state.with_suffix(".tmp")
        pending.write_text(json.dumps(attempted) + "\n")
        pending.replace(state)

    fan_expected: dict[str, dict[str, str]] = {}
    save()
    try:
        for change in changes:
            if "fan_group" in change:
                group = change["fan_group"]
                prefix = root / group
                channel = int(prefix.name.removeprefix("pwm"))
                expected = fan_expected.setdefault(group, dict(change["fan_before"]))
                if fan_snapshot(prefix.parent, channel) != expected:
                    raise RuntimeError(f"concurrent fan curve change: {group}")
            path = root / change["path"]
            if read(path) != change["old"]:
                raise RuntimeError(f"concurrent setting change: {path}")
            # A failed sysfs write/readback may still have changed the value.
            attempted.append(change)
            save()
            write(path, change["new"])
            if "fan_group" in change:
                expected[change["path"][len(group) + 1:]] = change["new"]
    except Exception:
        restore(root, state)
        raise
    print(f"thermal-mitigation: applied {len(changes)} settings; automatic fan control retained")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("apply", "restore"))
    parser.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    (apply if args.action == "apply" else restore)(Path("/"), args.state)


if __name__ == "__main__":
    main()
