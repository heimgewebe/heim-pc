#!/usr/bin/env python3
"""Fixed, passive Ethernet drop observation; invoked only by its system unit.

No packet content, address, stack or raw trace is published. A reason is
attributed only to a paired core counter increment in the same RX frame.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
from typing import Any

INTERFACE = "enp7s0"
REPORT = Path("/var/lib/heim-pc/ethernet-drop-reasons/latest.json")
BTF = Path("/sys/kernel/btf/vmlinux")
KERNEL_NOTES = Path("/sys/kernel/notes")
KPROBE_PMU = Path("/sys/bus/event_source/devices/kprobe")
LIVEPATCH = Path("/sys/kernel/livepatch")
# The exact booted ELF and its live BTF were matched on 2026-12-11.
# Disassembly of __netif_receive_skb_core.constprop.0 proves that RDI
# still points to the skb pointer; the optimized symbol has no FUNC BTF.
# Do not generalize this register ABI to another kernel build.
OPTIMIZED_RX_BUILD_ID = "1d8c58eb83e1d8a999f9ac020ad9291a9100b0b1"
OPTIMIZED_RX_BTF_SHA256 = "ea43680fffe35ed2d47d7304442416671fd5b49e543b3639d586c17dd6183c26"
MAX_BTF = 64 * 1024 * 1024
MAX_OUTPUT = 256 * 1024
MAX_REPORT = 64 * 1024
TRACE_TIMEOUT = 25
MAX_SECONDS = 30
PCI = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
FIELDS = (
    "rx_packets tx_packets rx_bytes tx_bytes rx_errors tx_errors rx_dropped "
    "tx_dropped multicast collisions rx_length_errors rx_over_errors "
    "rx_crc_errors rx_frame_errors rx_fifo_errors rx_missed_errors "
    "tx_aborted_errors tx_carrier_errors tx_fifo_errors tx_heartbeat_errors "
    "tx_window_errors rx_compressed tx_compressed rx_nohandler "
    "rx_otherhost_dropped"
).split()
FRAME_NAMES = {1: "receive_core", 2: "enqueue_backlog"}
# Fixed aggregate keys only; the observer never publishes map keys carrying identities.
UNSAFE_REASONS = {
    1: "depth_limit", 2: "frame_kind_mismatch", 3: "return_without_entry",
    4: "delete_kind", 5: "delete_packet", 6: "delete_increments",
    7: "delete_frees", 8: "delete_reason", 9: "delete_depth",
    10: "unclosed_contexts",
}
# A matching RX frame is evidence of association, not a proof of every
# possible caller in a patched kernel. Unknown or unexpected reasons remain
# uncovered rather than becoming an apparently complete attribution.
FRAME_REASONS = {
    1: {"SKB_DROP_REASON_UNHANDLED_PROTO", "SKB_DROP_REASON_PFMEMALLOC"},
    2: {"SKB_DROP_REASON_CPU_BACKLOG", "SKB_DROP_REASON_DEV_READY"},
}


class ObservationError(RuntimeError):
    """Fixed diagnostic codes only; never export raw subprocess diagnostics."""


def bounded_read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ObservationError("input_size_limit")
    return raw


def kernel_build_id(notes: bytes) -> str:
    """Parse the actual little-endian ELF notes of the audited x86_64 kernel."""
    pos, ids = 0, []
    while pos < len(notes):
        if len(notes) - pos < 12:
            raise ObservationError("kernel_notes_invalid")
        namesz, descsz, kind = struct.unpack_from("<III", notes, pos)
        pos += 12
        name_end = pos + namesz
        desc_start = pos + ((namesz + 3) & ~3)
        desc_end = desc_start + descsz
        next_note = desc_start + ((descsz + 3) & ~3)
        if name_end > len(notes) or desc_end > len(notes) or next_note > len(notes):
            raise ObservationError("kernel_notes_invalid")
        if kind == 3 and notes[pos:name_end] == b"GNU\0":
            ids.append(notes[desc_start:desc_end].hex())
        pos = next_note
    if len(ids) != 1 or not ids[0]:
        raise ObservationError("kernel_build_id_unavailable")
    return ids[0]


def select_rx_probe(typed: Path, optimized: Path, contract: dict) -> tuple[Path, str]:
    if os.uname().machine != "x86_64" or contract["sha256"] != OPTIMIZED_RX_BTF_SHA256:
        return typed, "typed_btf"
    build_id = kernel_build_id(bounded_read(KERNEL_NOTES, 65536))
    if build_id != OPTIMIZED_RX_BUILD_ID:
        return typed, "typed_btf"
    # The register probe is limited to the exact audited ELF/BTF pair.
    # Require the native perf kprobe PMU; no dynamic tracefs fallback.
    if (LIVEPATCH.exists()
            or not bounded_read(KPROBE_PMU / "type", 64).strip().isdigit()
            or bounded_read(KPROBE_PMU / "format/retprobe", 64).strip() != b"config:0"):
        raise ObservationError("optimized_rx_abi_unavailable")
    return optimized, "verified_x86_64_constprop"


def btf_contract(raw: bytes) -> dict[str, Any]:
    """Bind the counter offset and reason names to the actual live BTF."""
    if len(raw) < 24 or raw[:2] not in (b"\x9f\xeb", b"\xeb\x9f"):
        raise ObservationError("btf_header")
    endian = "<" if raw[:2] == b"\x9f\xeb" else ">"
    _, version, _, hlen, toff, tlen, soff, slen = struct.unpack_from(
        endian + "HBBIIIII", raw
    )
    if version != 1 or hlen < 24 or max(hlen + toff + tlen, hlen + soff + slen) > len(raw):
        raise ObservationError("btf_sections")
    strings = raw[hlen + soff:hlen + soff + slen]

    def name(offset: int) -> str:
        end = strings.find(b"\0", offset)
        if offset >= len(strings) or end < 0:
            raise ObservationError("btf_string")
        return strings[offset:end].decode("utf-8", "replace")

    offsets: set[int] = set()
    enums: list[dict[int, str]] = []
    pos, stop = hlen + toff, hlen + toff + tlen
    while pos < stop:
        if stop - pos < 12:
            raise ObservationError("btf_record")
        no, info, _ = struct.unpack_from(endian + "III", raw, pos)
        kind, count, flag = (info >> 24) & 31, info & 65535, info >> 31
        sizes = {
            1: 4, 2: 0, 3: 12, 4: 12 * count, 5: 12 * count,
            6: 8 * count, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0,
            12: 0, 13: 8 * count, 14: 4, 15: 12 * count,
            16: 0, 17: 4, 18: 0, 19: 12 * count,
        }
        q = pos + 12
        if kind not in sizes or q + sizes[kind] > stop:
            raise ObservationError("btf_record")
        nm = name(no)
        if kind == 4 and nm == "net_device_core_stats":
            for i in range(count):
                mn, _, bits = struct.unpack_from(endian + "III", raw, q + 12 * i)
                if name(mn) == "rx_dropped":
                    if (flag and bits >> 24) or bits % 8:
                        raise ObservationError("btf_counter_field")
                    offsets.add(bits // 8)
        if kind == 6 and nm == "skb_drop_reason":
            values = {}
            for i in range(count):
                mn, value = struct.unpack_from(endian + "II", raw, q + 8 * i)
                reason = name(mn)
                if value in values and values[value] != reason:
                    raise ObservationError("btf_reason_alias")
                values[value] = reason
            enums.append(values)
        pos = q + sizes[kind]
    if len(offsets) != 1 or not enums or any(e != enums[0] for e in enums):
        raise ObservationError("btf_required_types")
    values = enums[0]
    maxima = [v for v, n in values.items() if n == "SKB_DROP_REASON_MAX"]
    if len(maxima) != 1 or not 2 < maxima[0] <= 512:
        raise ObservationError("btf_reason_bound")
    offset = next(iter(offsets))
    if not 0 <= offset <= 512 or offset % 8:
        raise ObservationError("btf_counter_offset")
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "rx_dropped_offset": offset,
        "reason_max": maxima[0],
        "reason_names": {
            k: v for k, v in values.items()
            if 2 <= k < maxima[0] and re.fullmatch(r"SKB_DROP_REASON_[A-Z0-9_]+", v)
        },
    }


def link_statistics(ifindex: int) -> dict[str, int]:
    """Read the complete native IFLA_STATS64 ABI, not ip's reduced JSON."""
    payload = struct.pack("=BBHiII", socket.AF_UNSPEC, 0, 0, ifindex, 0, 0)
    msg = struct.pack("=IHHII", 16 + len(payload), 18, 1, 1, 0) + payload
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(2)
        sock.bind((0, 0))
        sock.sendto(msg, (0, 0))
        buf, peer = sock.recvfrom(65536)
    if peer[0] != 0:
        raise ObservationError("netlink_peer")
    off = 0
    while off + 16 <= len(buf):
        length, kind, _, seq, _ = struct.unpack_from("=IHHII", buf, off)
        if length < 16 or off + length > len(buf):
            raise ObservationError("netlink_message")
        if kind == 2:
            raise ObservationError("netlink_error")
        if kind == 16 and seq == 1 and length >= 32:
            _, _, _, found, _, _ = struct.unpack_from("=BBHiII", buf, off + 16)
            if found != ifindex:
                raise ObservationError("netlink_interface")
            pos = off + 32
            while pos + 4 <= off + length:
                n, k = struct.unpack_from("=HH", buf, pos)
                if n < 4 or pos + n > off + length:
                    raise ObservationError("netlink_attribute")
                if k & 0x3fff == 23:
                    data = buf[pos + 4:pos + n]
                    if len(data) < 8 * len(FIELDS):
                        raise ObservationError("netlink_stats_incomplete")
                    return dict(zip(FIELDS, struct.unpack_from("=" + "Q" * len(FIELDS), data)))
                pos += (n + 3) & ~3
        off += (length + 3) & ~3
    raise ObservationError("netlink_stats_missing")


def snapshot() -> dict[str, Any]:
    root = Path("/sys/class/net") / INTERFACE
    idx = socket.if_nametoindex(INTERFACE)
    host_ns = os.stat("/proc/1/ns/net").st_ino
    if host_ns != os.stat("/proc/self/ns/net").st_ino:
        raise ObservationError("not_host_netns")
    pci = (root / "device").resolve(strict=True).name
    if not PCI.fullmatch(pci) or int((root / "iflink").read_text()) != idx:
        raise ObservationError("not_expected_physical_interface")
    link = {
        key: (root / key).read_text().strip()
        for key in ("carrier", "carrier_changes", "speed", "duplex", "operstate")
    }
    softnet = [
        [int(v, 16) for v in line.split()[:3]]
        for line in Path("/proc/net/softnet_stat").read_text().splitlines()
    ]
    if any(len(row) < 3 for row in softnet):
        raise ObservationError("softnet_incomplete")
    return {
        "identity": {
            "interface": INTERFACE, "ifindex": idx, "host_netns": host_ns,
            "pci": pci, "driver": (root / "device/driver").resolve(strict=True).name,
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "kernel": os.uname().release, "system_closure": os.path.realpath("/run/current-system"),
            "softnet_cpu_rows": len(softnet),
        },
        "link": link,
        "counters": link_statistics(idx),
        "softnet_global": {
            "dropped": sum(row[1] for row in softnet),
            "time_squeeze": sum(row[2] for row in softnet),
        },
    }


def _number(value: Any) -> int:
    if isinstance(value, dict):
        if not value:
            return 0
        if len(value) != 1 or next(iter(value)) not in ("", "0"):
            raise ObservationError("trace_scalar")
        value = next(iter(value.values()))
    if type(value) is not int or not 0 <= value < 2**63:
        raise ObservationError("trace_count")
    return value


def parse_trace(raw: bytes) -> dict[str, Any]:
    """Accept only the bounded aggregate output and explicit END marker."""
    if len(raw) > MAX_OUTPUT:
        raise ObservationError("trace_output_limit")
    aggregate = {"core": 0, "unbound": 0, "unsafe": 0, "paired": {}, "rx_control": {}}
    unsafe_reasons: dict[str, int] = {}
    seen: set[str] = set()
    begin = end = False
    for line in raw.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ObservationError("trace_schema")
        kind, data = obj.get("type"), obj.get("data")
        if kind == "attached_probes":
            continue
        if kind == "printf":
            if data == "heim-pc-drop-observation-begin\n" and not begin and not end:
                begin = True
            elif data == "heim-pc-drop-observation-end\n" and begin and not end:
                end = True
            else:
                raise ObservationError("trace_marker")
            continue
        if kind != "map" or not isinstance(data, dict) or not begin:
            raise ObservationError("trace_event_or_loss")
        for key, value in data.items():
            if not isinstance(key, str):
                raise ObservationError("trace_map_name")
            name = key.removeprefix("@")
            if end and value != {}:
                raise ObservationError("trace_map_after_end")
            if name not in aggregate:
                # A nonempty internal map is never accepted or exported.
                if value == {}:
                    continue
                raise ObservationError("unexpected_trace_map")
            if name in seen:
                if value == {}:
                    continue
                raise ObservationError("duplicate_trace_map")
            seen.add(name)
            if name == "rx_control":
                if not isinstance(value, dict) or set(value) != {"1", "2", "3"}:
                    raise ObservationError("trace_rx_control")
                aggregate[name] = {key: _number(n) for key, n in value.items()}
            elif name == "paired":
                if not isinstance(value, dict) or len(value) > 1024:
                    raise ObservationError("trace_reason_bound")
                for pair, count in value.items():
                    match = re.fullmatch(r"\(?([12]),\s*(-?\d+)\)?", pair)
                    if match is None:
                        raise ObservationError("trace_reason_key")
                    ident = (int(match[1]), int(match[2]))
                    if ident in aggregate["paired"]:
                        raise ObservationError("duplicate_trace_reason")
                    aggregate["paired"][ident] = _number(count)
            elif name == "unsafe":
                if not isinstance(value, dict) or len(value) > len(UNSAFE_REASONS) + 1:
                    raise ObservationError("trace_unsafe_schema")
                if "0" not in value or _number(value["0"]) != 0:
                    raise ObservationError("trace_unsafe_sentinel")
                for key, count in value.items():
                    if key == "0":
                        continue
                    if not isinstance(key, str) or not re.fullmatch(r"[1-9][0-9]?", key):
                        raise ObservationError("trace_unsafe_key")
                    reason = UNSAFE_REASONS.get(int(key))
                    if reason is None:
                        raise ObservationError("trace_unsafe_key")
                    unsafe_reasons[reason] = _number(count)
                aggregate["unsafe"] = sum(unsafe_reasons.values())
                if aggregate["unsafe"] >= 2**63:
                    raise ObservationError("trace_count")
            else:
                aggregate[name] = _number(value)
    if not begin or not end or not {"core", "unbound", "unsafe", "rx_control"} <= seen:
        raise ObservationError("trace_not_completed")
    aggregate["unsafe_reasons"] = {name: unsafe_reasons.get(name, 0) for name in UNSAFE_REASONS.values()}
    return aggregate


def immutable_path(path: Path) -> Path:
    resolved = path.resolve(strict=True)
    metadata = resolved.stat()
    if (
        not resolved.is_relative_to(Path("/nix/store"))
        or metadata.st_uid != 0 or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_mode & 0o022
    ):
        raise ObservationError("observer_not_immutable")
    return resolved


def run_trace(executable: Path, probe: Path, identity: dict, contract: dict) -> dict:
    argv = [
        str(immutable_path(executable)), "-q", "-f", "json", str(immutable_path(probe)),
        str(identity["ifindex"]), str(identity["host_netns"]),
        str(contract["rx_dropped_offset"]), str(contract["reason_max"]),
    ]
    # The service also sets a file-size and memory limit. Raw tool output
    # remains in unlinked private temporary files, never in the journal.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(
            argv, stdout=output, stderr=errors, stdin=subprocess.DEVNULL,
            start_new_session=True, env={
                "PATH": "/run/current-system/sw/bin", "LC_ALL": "C",
                "BPFTRACE_MAX_MAP_KEYS": "1024", "BPFTRACE_PERF_RB_PAGES": "64",
            },
        )
        try:
            code = process.wait(timeout=TRACE_TIMEOUT)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise ObservationError("trace_timeout") from None
        if code != 0:
            raise ObservationError("trace_attach_or_execution_failed")
        if os.fstat(errors.fileno()).st_size != 0:
            raise ObservationError("trace_diagnostics_or_loss")
        output.seek(0)
        return parse_trace(output.read(MAX_OUTPUT + 1))


def assess(before: dict, after: dict, aggregate: dict, contract: dict) -> dict:
    if before["identity"] != after["identity"] or before["link"] != after["link"]:
        raise ObservationError("link_identity_changed")
    if before["link"]["carrier"] != "1" or before["link"]["operstate"] != "up":
        raise ObservationError("link_not_up")
    delta = {k: after["counters"][k] - v for k, v in before["counters"].items()}
    softnet = {k: after["softnet_global"][k] - v for k, v in before["softnet_global"].items()}
    if min([*delta.values(), *softnet.values()]) < 0:
        raise ObservationError("counter_reset")
    reasons = []
    unknown = 0
    for (frame, reason), count in sorted(aggregate["paired"].items()):
        name = contract["reason_names"].get(reason)
        if name not in FRAME_REASONS.get(frame, set()):
            unknown += count
        elif count:
            reasons.append({
                "rx_frame": FRAME_NAMES[frame], "reason": name,
                "count": count,
            })
    paired = sum(item["count"] for item in reasons)
    core = aggregate["core"]
    if paired + unknown + aggregate["unbound"] > core:
        raise ObservationError("inconsistent_trace_counts")
    entries = aggregate["rx_control"]["1"]
    exits = aggregate["rx_control"]["2"]
    complete = (
        entries == exits
        and delta["rx_dropped"] == core == paired
        and not unknown and not aggregate["unbound"] and not aggregate["unsafe"]
    )
    status = (
        "not_observed" if complete and not paired else
        "observed" if complete else "partial"
    )
    return {
        "status": status, "link_before": before["link"], "link_after": after["link"],
        "link_delta": delta, "softnet_delta_global": softnet, "reason_counts": reasons,
        "coverage": {
            "complete": complete, "core_increments": core, "paired_increments": paired,
            "rx_entries_all_interfaces": entries,
            "rx_exits_all_interfaces": exits,
            "unbound_increments": aggregate["unbound"], "unknown_reason_increments": unknown,
            "unsafe_frames": aggregate["unsafe"],
            "unsafe_reasons": aggregate["unsafe_reasons"],
            "unresolved_link_drops": max(0, delta["rx_dropped"] - paired),
        },
        "attribution": "paired_rx_frame" if complete and paired else "not_complete",
    }


def write_report(report: dict) -> None:
    parent = REPORT.parent
    meta = parent.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise ObservationError("report_directory_untrusted")
    raw = (json.dumps(report, sort_keys=True, ensure_ascii=False) + "\n").encode()
    if len(raw) > MAX_REPORT:
        raise ObservationError("report_size_limit")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=parent, delete=False) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o640)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, REPORT)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bpftrace", required=True, type=Path)
    parser.add_argument("--probe", required=True, type=Path)
    parser.add_argument("--probe-optimized", required=True, type=Path)
    args = parser.parse_args()
    start = time.monotonic()
    report = {
        "schema_version": 1, "kind": "heim_pc_ethernet_drop_observation",
        "interface": INTERFACE, "status": "unknown", "mutations_performed": [],
        "does_not_establish": ["exact_kernel_source_callsite", "faulty_cable_pair",
                               "all_driver_or_hardware_drop_causes"],
    }
    try:
        contract = btf_contract(bounded_read(BTF, MAX_BTF))
        report["kernel_type_sha256"] = contract["sha256"]
        probe, binding = select_rx_probe(args.probe, args.probe_optimized, contract)
        report["rx_probe_binding"] = binding
        if binding == "verified_x86_64_constprop":
            report["kernel_build_id"] = OPTIMIZED_RX_BUILD_ID
        # Resolve BTF and immutable probe identity outside the counter interval.
        before = snapshot()
        report["identity"] = before["identity"]
        aggregate = run_trace(args.bpftrace, probe, before["identity"], contract)
        after = snapshot()
        if time.monotonic() - start > MAX_SECONDS:
            raise ObservationError("observation_time_limit")
        report.update(assess(before, after, aggregate, contract))
        if binding == "verified_x86_64_constprop":
            report["rx_exit_binding"] = "verified_common_epilogue_0x180"
            report["coverage"]["legacy_returns_all_interfaces"] = aggregate["rx_control"]["3"]
    except (OSError, ValueError, TypeError, KeyError, struct.error,
            subprocess.SubprocessError, ObservationError) as exc:
        # Even compiler failures may contain kernel addresses. Do not copy them.
        report["error_class"] = str(exc) if isinstance(exc, ObservationError) else type(exc).__name__
        report["status"] = "unknown"
    report["observed_at_unix"] = int(time.time())
    report["duration_seconds"] = round(time.monotonic() - start, 3)
    write_report(report)
    print(json.dumps({"kind": report["kind"], "status": report["status"]}))
    return 1 if report["status"] == "unknown" else 0


if __name__ == "__main__":
    raise SystemExit(main())
