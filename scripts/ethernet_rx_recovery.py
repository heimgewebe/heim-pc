#!/usr/bin/env python3
"""Recover only a confirmed RX stall on the already-active wired NM profile.

Carrier alone is not reachability. A successful local gateway probe first
establishes a baseline; two separated failed probes with TX progress and no
RX progress throughout the confirmation interval may trigger one activation
of the same profile. No down, reset,
reboot, settings change, alternative profile or unbounded retry.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

STATE = Path("/run/heim-pc-ethernet-recovery/state.json")
SYS_NET = Path("/sys/class/net")
MIN_GAP = 45
MAX_GAP = 180
MIN_ATTEMPT_INTERVAL = 15 * 60


def run(argv, timeout=8):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, "LC_ALL": "C"}, check=False)


def output(argv):
    result = run(argv)
    if result.returncode:
        raise RuntimeError(f"{argv[0]} read failed")
    return result.stdout.strip()


def identity(interface):
    # No guessing when there are alternative default routes or profiles.
    routes = json.loads(output(["ip", "-j", "-4", "route", "show", "default"]))
    if len(routes) != 1 or routes[0].get("dev") != interface:
        return None
    gateway = ipaddress.IPv4Address(routes[0]["gateway"])
    if gateway.is_unspecified or gateway.is_loopback or gateway.is_multicast or int(gateway) == 0xffffffff:
        return None
    rows = output(["nmcli", "-t", "--escape", "no", "-f", "UUID,TYPE,DEVICE",
                   "connection", "show", "--active"]).splitlines()
    profiles = [row.split(":")[0] for row in rows
                if row.split(":")[1:] == ["802-3-ethernet", interface]]
    if len(profiles) != 1:
        return None
    profile = str(uuid.UUID(profiles[0]))
    if output(["nmcli", "-g", "GENERAL.STATE", "device", "show", interface]).split(" ", 1)[0] != "100":
        return None
    if output(["nmcli", "-g", "connection.autoconnect", "connection", "show", "uuid", profile]) != "yes":
        return None
    return {"interface": interface, "gateway": str(gateway), "uuid": profile}


def counters(interface):
    base = SYS_NET / interface
    def read(name):
        return int((base / name).read_text())
    return {"carrier": read("carrier"), "changes": read("carrier_changes"),
            "rx": read("statistics/rx_packets"), "tx": read("statistics/tx_packets")}


def probe(interface):
    try:
        link = identity(interface)
        if link is None:
            return {"status": "inconclusive", "reason": "no_unique_active_wired_default"}
        before = counters(interface)
        if before["carrier"] != 1:
            return {"status": "inconclusive", "reason": "carrier_down"}
        result = run(["ping", "-n", "-I", interface, "-c", "3", "-W", "1",
                      "-w", "5", link["gateway"]], timeout=7)
        after = counters(interface)
        stable = (identity(interface) == link and after["carrier"] == 1
                  and before["changes"] == after["changes"])
        rx, tx = after["rx"] - before["rx"], after["tx"] - before["tx"]
        if not stable or min(rx, tx) < 0:
            return {"status": "inconclusive", "reason": "link_or_counters_changed"}
        status = "inconclusive"
        if result.returncode == 0 and rx > 0:
            status = "healthy"
        elif result.returncode == 1 and rx == 0 and tx > 0:
            status = "rx_stall"
        return {"status": status, "identity": link, "rx_delta": rx, "tx_delta": tx,
                "ping_rc": result.returncode, "after": after}
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        return {"status": "inconclusive", "reason": type(exc).__name__}


def initial_state():
    return {"healthy_identity": None, "first_stall": None, "attempted": False,
            "last_attempt": None}


def valid_stall_sample(sample, now):
    return (isinstance(sample, dict) and set(sample) == {"at", "rx", "tx", "changes"}
            and type(sample["at"]) in (int, float) and 0 <= sample["at"] <= now
            and all(type(sample[key]) is int and sample[key] >= 0
                    for key in ("rx", "tx", "changes")))


def load_state(path):
    try:
        state = json.loads(path.read_text())
    except FileNotFoundError:
        return initial_state()
    if (not isinstance(state, dict) or set(state) != set(initial_state())
            or type(state["attempted"]) is not bool
            or (state["healthy_identity"] is not None
                and (not isinstance(state["healthy_identity"], dict)
                     or set(state["healthy_identity"]) != {"interface", "gateway", "uuid"}
                     or any(not isinstance(v, str) for v in state["healthy_identity"].values())))
            or (state["first_stall"] is not None
                and not valid_stall_sample(state["first_stall"], time.monotonic()))
            or (state["last_attempt"] is not None
                and (type(state["last_attempt"]) not in (int, float)
                     or not 0 <= state["last_attempt"] <= time.monotonic()))
            or (state["attempted"] and state["last_attempt"] is None)):
        raise ValueError("invalid recovery state; no action")
    return state


def decide(state, observation, now):
    """Return updated state and decision, without performing any effect."""
    state = dict(state)
    status = observation["status"]
    link = observation.get("identity")
    if status == "healthy":
        state.update(healthy_identity=link, first_stall=None, attempted=False)
        return state, "healthy"
    if (status != "rx_stall" or link is None or link != state["healthy_identity"]):
        state["first_stall"] = None
        return state, "no_confirmed_stall"
    if state["attempted"]:
        return state, "attempt_already_used"
    if state["last_attempt"] is not None and now - state["last_attempt"] < MIN_ATTEMPT_INTERVAL:
        state["first_stall"] = None
        return state, "cooldown"
    # Carry the first sample across timer invocations. A successful receive
    # or a carrier transition between two individually failed probes breaks
    # continuity; a counter reset must not masquerade as an RX stall.
    after = observation.get("after", {})
    sample = {"at": now, **{key: after.get(key) for key in ("rx", "tx", "changes")}}
    tx_delta = observation.get("tx_delta")
    if (not valid_stall_sample(sample, now) or after.get("carrier") != 1
            or observation.get("rx_delta") != 0
            or type(tx_delta) is not int or not 0 < tx_delta <= sample["tx"]):
        state["first_stall"] = None
        return state, "no_confirmed_stall"
    first = state["first_stall"]
    if (first is None or not valid_stall_sample(first, now)
            or now - first["at"] > MAX_GAP
            or sample["rx"] != first["rx"] or sample["changes"] != first["changes"]
            or sample["tx"] - tx_delta < first["tx"]):
        state["first_stall"] = sample
        return state, "first_stall"
    if now - first["at"] < MIN_GAP:
        return state, "wait_for_confirmation"
    return state, "reactivate"


def save_state(path, state):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        tmp = Path(handle.name)
        try:
            json.dump(state, handle, sort_keys=True, allow_nan=False)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def cycle(interface, path=STATE):
    state = load_state(path)
    observation = probe(interface)
    state, decision = decide(state, observation, time.monotonic())
    report = {"observation": observation, "decision": decision}
    if decision != "reactivate":
        save_state(path, state)
        return report
    # Fresh readback just before the effect. Do not reconnect a healthy,
    # switched or newly flapping link based on an older sample.
    link = observation["identity"]
    try:
        current_identity = identity(interface)
        latest = counters(interface)
        stable = (current_identity == link and latest["carrier"] == 1
                  and latest["changes"] == observation["after"]["changes"]
                  and latest["rx"] == observation["after"]["rx"]
                  and latest["tx"] >= observation["after"]["tx"])
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        stable = False
    if not stable:
        state["first_stall"] = None
        save_state(path, state)
        report["decision"] = "precondition_changed"
        return report
    # Persist the one-attempt latch before dispatch, including interruption
    # or ambiguous command result. Only a new positive probe clears it.
    state["attempted"] = True
    state["last_attempt"] = time.monotonic()
    save_state(path, state)
    print(json.dumps({**report, "event": "reactivation_dispatched"}, sort_keys=True), flush=True)
    try:
        result = run(["nmcli", "--wait", "30", "connection", "up", "uuid",
                      link["uuid"], "ifname", interface], timeout=35)
        report["activation_rc"] = result.returncode
    except (OSError, subprocess.SubprocessError) as exc:
        report["activation_error"] = type(exc).__name__
    after = probe(interface)
    report["postflight"] = after
    if after["status"] == "healthy" and after.get("identity") == link:
        state, _ = decide(state, after, time.monotonic())
        save_state(path, state)
        report["decision"] = "local_gateway_recovered"
    else:
        report["decision"] = "recovery_unconfirmed_no_retry"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True, choices=["enp7s0"])
    parser.add_argument("--recover", action="store_true", help="use the root-owned systemd runtime state")
    args = parser.parse_args()
    try:
        report = cycle(args.interface) if args.recover else {"observation": probe(args.interface)}
    except (OSError, ValueError, TypeError) as exc:
        print(json.dumps({"decision": "state_unavailable_no_action", "error": type(exc).__name__}))
        return 1
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
