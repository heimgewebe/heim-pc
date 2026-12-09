#!/usr/bin/env python3
"""Retain bounded, redacted systemd and archived crash context; never control a unit."""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path

FAILURE_ID = "d9b373ed55a64feb8242e02dbe79a49c"
MAX_SCAN = 128
MAX_EVENTS = 512
MAX_STATE_BYTES = 2 * 1024 * 1024
MAX_HISTORY_BYTES = 5 * 1024 * 1024
MAX_PSTORE_BYTES = 256 * 1024
MAX_PSTORE_RECORDS = 16
MAX_PSTORE_ENTRIES = 128
INITIAL_SECONDS = 600
CATCHUP_SECONDS = 86400
OVERLAP_SECONDS = 60
MAX_SAMPLE_AGE_US = 120_000_000
FIELDS = (
    "MESSAGE_ID,UNIT,USER_UNIT,UNIT_RESULT,INVOCATION_ID,USER_INVOCATION_ID,"
    "_BOOT_ID,_UID,_PID,_COMM,_SYSTEMD_USER_UNIT"
)
HEX32 = re.compile(r"[0-9a-f]{32}")
UNIT = re.compile(r"[A-Za-z0-9_.:@\\\\-]{1,256}")
RESULT = re.compile(r"[a-z0-9-]{1,48}")
OOM_PATTERN = r"^(Out of memory|Memory cgroup out of memory): Killed process [0-9]+ "
OOM_VICTIM = re.compile(r"^(Out of memory|Memory cgroup out of memory): Killed process ([0-9]{1,10}) ")
OOM_RSS = re.compile(r"^[0-9]{1,16}kB, anon-rss:([0-9]{1,16})kB, file-rss:([0-9]{1,16})kB, shmem-rss:([0-9]{1,16})kB\b")


def bounded_read(path: Path, limit: int, *, owner: int | None = None) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
            raise ValueError("unsafe or oversized evidence file")
        if owner is not None and (st.st_uid != owner or st.st_mode & 0o022):
            raise ValueError("untrusted evidence file owner or mode")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("evidence file exceeds bound")
    return data


def boot_id(value):
    if not isinstance(value, str):
        return None
    value = value.replace("-", "")
    return value if HEX32.fullmatch(value) else None


def number(value):
    return value if type(value) is int and value >= 0 else None


def scan_window(previous, now):
    if previous is None:
        return max(0, now - INITIAL_SECONDS), ["initial_window"]
    if previous > now:
        return max(0, now - INITIAL_SECONDS), ["clock_regressed"]
    start = max(0, previous - OVERLAP_SECONDS)
    if start < now - CATCHUP_SECONDS:
        return now - CATCHUP_SECONDS, ["catchup_limited"]
    return start, []


def journal_args(executable, uid, since, until):
    return [
        executable, "--no-pager", "-o", "json", "--output-fields=" + FIELDS,
        "--since=@" + str(since), "--until=@" + str(until), "-n", str(MAX_SCAN + 1),
        "MESSAGE_ID=" + FAILURE_ID, "_PID=1", "+",
        "MESSAGE_ID=" + FAILURE_ID, "_SYSTEMD_USER_UNIT=init.scope",
        "_COMM=systemd", "_UID=" + str(uid),
    ]


def event_from_row(row, uid):
    if not isinstance(row, dict) or row.get("MESSAGE_ID") != FAILURE_ID:
        return None
    system = row.get("_PID") == "1"
    user = (
        row.get("_SYSTEMD_USER_UNIT") == "init.scope"
        and row.get("_COMM") == "systemd" and row.get("_UID") == str(uid)
    )
    if not system and not user:
        return None
    name = row.get("UNIT" if system else "USER_UNIT")
    result = row.get("UNIT_RESULT")
    boot = boot_id(row.get("_BOOT_ID"))
    cursor = row.get("__CURSOR")
    raw_ts = row.get("__REALTIME_TIMESTAMP")
    if not (
        isinstance(name, str) and UNIT.fullmatch(name)
        and isinstance(result, str) and RESULT.fullmatch(result)
        and boot and isinstance(cursor, str) and 0 < len(cursor) <= 4096
        and isinstance(raw_ts, str) and raw_ts.isascii() and raw_ts.isdigit()
        and len(raw_ts) <= 19
    ):
        return None
    return {
        "event_id": hashlib.sha256(cursor.encode()).hexdigest(),
        "boot_id": boot, "realtime_us": int(raw_ts),
        "scope": "system" if system else "user",
        "uid": 0 if system else uid, "unit": name, "result": result,
        # The manager reports the failed unit ID under a scope-specific field.
        # Never substitute the emitting manager's trusted invocation metadata.
        "unit_invocation_id": boot_id(row.get(
            "INVOCATION_ID" if system else "USER_INVOCATION_ID"
        )),
    }


def parse_scan(text, uid, since, until):
    lines = text.splitlines()
    gaps = []
    if len(lines) > MAX_SCAN:
        gaps.append("scan_limit_reached")
    events = []
    invalid = 0
    for line in lines[-MAX_SCAN:]:
        try:
            event = event_from_row(json.loads(line), uid)
        except (ValueError, RecursionError):
            event = None
        if event is None or not since * 1_000_000 <= event["realtime_us"] < (until + 1) * 1_000_000:
            invalid += 1
        else:
            events.append(event)
    if invalid:
        gaps.append("invalid_metadata")
    return events, gaps, invalid


def oom_journal_args(executable, since, until):
    return [
        executable, "--no-pager", "-o", "json",
        "--output-fields=MESSAGE,_BOOT_ID,_TRANSPORT",
        "--since=@" + str(since), "--until=@" + str(until),
        "-n", str(MAX_SCAN + 1), "--reverse", "--grep", OOM_PATTERN,
        "_TRANSPORT=kernel",
    ]


def oom_event_from_row(row):
    if not isinstance(row, dict) or row.get("_TRANSPORT") != "kernel":
        return None
    message = row.get("MESSAGE")
    if not isinstance(message, str) or len(message) > 4096:
        return None
    match = OOM_VICTIM.match(message)
    boot = boot_id(row.get("_BOOT_ID"))
    cursor = row.get("__CURSOR")
    raw_ts = row.get("__REALTIME_TIMESTAMP")
    if not (
        match and boot and isinstance(cursor, str) and 0 < len(cursor) <= 4096
        and isinstance(raw_ts, str) and raw_ts.isascii() and raw_ts.isdigit()
        and len(raw_ts) <= 19
    ):
        return None
    pid = int(match[2])
    if not 0 < pid <= 2147483647:
        return None
    # Do not parse numeric-looking substrings from the victim's comm.
    # An unrecognized kernel suffix yields absent counters, not guessed ones.
    suffix = message.rpartition(") total-vm:")[2]
    counters = OOM_RSS.match(suffix)
    rss = {k: int(v) * 1024 for k, v in zip(
        ("anon_rss_bytes", "file_rss_bytes", "shmem_rss_bytes"), counters.groups()
    ) if int(v) <= (2**63 - 1) // 1024} if counters else {}
    return {
        "event_id": hashlib.sha256(cursor.encode()).hexdigest(),
        "boot_id": boot, "realtime_us": int(raw_ts),
        "scope": "kernel", "event_type": "oom_kill", "result": "oom-kill",
        "constraint": "memory_cgroup" if match[1].startswith("Memory cgroup") else "non_memcg_or_unknown",
        "victim_pid": pid, "victim_rss": rss,
    }


def parse_oom_scan(text, since, until):
    # journalctl --grep/--reverse returns newest first. Retain the newest
    # matching records, not the oldest records in the bounded result.
    lines = text.splitlines()
    gaps = ["scan_limit_reached"] if len(lines) > MAX_SCAN else []
    events = []
    invalid = 0
    for line in lines[:MAX_SCAN]:
        try:
            event = oom_event_from_row(json.loads(line))
        except (ValueError, RecursionError):
            event = None
        if event is None or not since * 1_000_000 <= event["realtime_us"] < (until + 1) * 1_000_000:
            invalid += 1
        else:
            events.append(event)
    if invalid:
        gaps.append("invalid_metadata")
    return events, gaps, invalid


def scan_kernel_oom(executable, previous, until):
    since, gaps = scan_window(previous, until)
    scan = {"since_unix": since, "until_unix": until, "matched": 0,
            "invalid_metadata": 0, "gaps": gaps, "query_succeeded": False}
    try:
        proc = subprocess.run(oom_journal_args(executable, since, until),
                              capture_output=True, text=True, timeout=6)
    except (OSError, UnicodeError, subprocess.SubprocessError):
        gaps.append("query_failed")
        return [], scan, previous
    # journalctl --grep returns 1 for an empty successful selection.
    # An error diagnostic, or any unexpected nonzero output, is not empty success.
    if proc.returncode != 0 and not (
        proc.returncode == 1 and not proc.stdout.strip() and not proc.stderr.strip()
    ):
        gaps.append("query_failed")
        return [], scan, previous
    events, parse_gaps, invalid = parse_oom_scan(proc.stdout, since, until)
    gaps.extend(parse_gaps)
    if proc.stderr.strip():
        gaps.append("journal_diagnostic")
    scan.update(matched=len(events), invalid_metadata=invalid, query_succeeded=True)
    # A diagnostic warning may indicate incomplete journal visibility. Retain
    # observed records, but do not advance the separate OOM checkpoint.
    return events, scan, previous if proc.stderr.strip() else until


def history_samples(path):
    try:
        raw = bounded_read(path, MAX_HISTORY_BYTES, owner=os.geteuid())
    except FileNotFoundError:
        return [], "memory_history_unavailable"
    except (OSError, ValueError):
        return [], "memory_history_unreadable"
    samples = []
    for line in raw.splitlines():
        try:
            obj = json.loads(line)
            if not isinstance(obj, dict) or obj.get("schema_version") != 1:
                continue
            identity = obj.get("runtime_identity")
            if not isinstance(identity, dict):
                continue
            boot = boot_id(identity.get("boot_id"))
            stamp = datetime.fromisoformat(obj["observed_at"])
            if not boot or stamp.tzinfo is None:
                continue
            us = int(stamp.timestamp() * 1_000_000)
            samples.append((boot, us, obj, hashlib.sha256(line).hexdigest()))
        except (TypeError, KeyError, ValueError, OverflowError, OSError, RecursionError):
            continue
    return samples, None if samples else "memory_history_no_valid_samples"


def preceding_sample(event, samples, history_gap):
    candidates = [
        row for row in samples
        if row[0] == event["boot_id"]
        and 0 <= event["realtime_us"] - row[1] <= MAX_SAMPLE_AGE_US
    ]
    if not candidates:
        return {"status": history_gap or "no_recent_preceding_same_boot_sample"}
    _, us, obj, digest = max(candidates, key=lambda row: row[1])
    memory = obj.get("memory")
    memory = memory if isinstance(memory, dict) else {}
    psi = obj.get("pressure")
    psi = psi if isinstance(psi, dict) else {}
    identity = obj["runtime_identity"]
    closure = identity.get("system_closure")
    if not isinstance(closure, str) or not re.fullmatch(r"/nix/store/[A-Za-z0-9.+_-]{1,256}", closure):
        closure = None
    pressure = {}
    for kind in ("some", "full"):
        row = psi.get(kind)
        value = row.get("avg10") if isinstance(row, dict) else None
        pressure[kind] = value if type(value) in (float, int) and 0 <= value <= 100 else None
    return {
        "status": "preceding_sample", "sample_sha256": digest,
        "sample_realtime_us": us, "age_us": event["realtime_us"] - us,
        "system_closure": closure,
        "observation_complete": obj.get("observation_complete") is True,
        "memory": {k: number(memory.get(k)) for k in (
            "total_bytes", "available_bytes", "swap_total_bytes", "swap_used_bytes"
        )},
        "memory_psi_avg10": pressure,
    }


def scan_pstore(root, *, now):
    """Project only systemd-pstore's numeric archive/group/dmesg.txt layout.

    Marker presence is evidence of text in a retained dump, not a diagnosis.
    Never read the live firmware pstore, emit raw text, or modify archives.
    """
    records = []
    gaps = set()
    remaining = MAX_PSTORE_ENTRIES
    owner = os.geteuid()

    def entries(path):
        nonlocal remaining
        st = path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
            raise ValueError("untrusted archive directory")
        if remaining == 0:
            gaps.add("entry_limit_reached")
            return []
        with os.scandir(path) as iterator:
            items = list(itertools.islice(iterator, remaining + 1))
        if len(items) > remaining:
            gaps.add("entry_limit_reached")
            items = items[:remaining]
        remaining -= len(items)
        return sorted(items, key=lambda e: e.name, reverse=True)

    try:
        archives = entries(root)
    except FileNotFoundError:
        archives = []
        gaps.add("archive_unavailable")
    except (OSError, ValueError):
        archives = []
        gaps.add("archive_unreadable_or_unsafe")
    for archive in archives:
        if len(records) >= MAX_PSTORE_RECORDS:
            gaps.add("record_limit_reached")
            break
        if not re.fullmatch(r"[0-9]{1,20}", archive.name):
            gaps.add("unsupported_archive_layout")
            continue
        try:
            groups = entries(root / archive.name)
        except (OSError, ValueError):
            gaps.add("archive_unreadable_or_unsafe")
            continue
        for group in groups:
            if len(records) >= MAX_PSTORE_RECORDS:
                gaps.add("record_limit_reached")
                break
            if not re.fullmatch(r"[0-9]{1,10}", group.name):
                gaps.add("unsupported_archive_layout")
                continue
            directory = root / archive.name / group.name
            try:
                st = directory.lstat()
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
                    raise ValueError("untrusted group directory")
                path = directory / "dmesg.txt"
                before = path.lstat()
                raw = bounded_read(path, MAX_PSTORE_BYTES, owner=owner)
                after = path.lstat()
                if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
                ) or len(raw) != after.st_size:
                    gaps.add("archive_changed_during_read")
                    continue
            except FileNotFoundError:
                gaps.add("archive_record_missing")
                continue
            except (OSError, ValueError):
                gaps.add("archive_record_unreadable_unsafe_or_oversized")
                continue
            markers = [
                label for label, pattern in (
                    ("panic", rb"Kernel panic - not syncing:"),
                    ("oops", rb"\bOops:"),
                    ("lockup", rb"(?:watchdog: BUG: soft lockup|Watchdog detected hard LOCKUP|NMI watchdog: Watchdog detected hard LOCKUP)"),
                    ("oom", rb"(?:Out of memory|Memory cgroup out of memory): Killed process "),
                ) if re.search(pattern, raw)
            ]
            records.append({
                "source": archive.name + "/" + group.name + "/dmesg.txt",
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw), "archive_mtime_ns": after.st_mtime_ns,
                "event_class": "marker_present" if markers else "unknown",
                "markers": markers,
            })
    return {
        "observed_at_unix": now, "records": records, "gaps": sorted(gaps),
        "status": "incomplete" if gaps else ("observed" if records else "empty"),
        "coverage": "bounded_retained_systemd_pstore_archives_only",
    }


def read_state(path):
    try:
        raw = bounded_read(path, MAX_STATE_BYTES, owner=os.geteuid())
    except FileNotFoundError:
        return {"schema_version": 1, "events": [], "gap_count": 0,
                "evicted_events": 0, "last_scan": None, "last_gap": None}
    state = json.loads(raw)
    if (
        not isinstance(state, dict) or state.get("schema_version") != 1
        or not isinstance(state.get("events"), list) or len(state["events"]) > MAX_EVENTS
        or number(state.get("gap_count")) is None
        or number(state.get("evicted_events")) is None
        or not isinstance(state.get("last_scan"), dict)
        or number(state["last_scan"].get("until_unix")) is None
        or (state.get("last_oom_scan") is not None
            and number(state["last_oom_scan"]) is None)
        or "last_gap" not in state
        or (state["last_gap"] is not None and not isinstance(state["last_gap"], dict))
        or any(not isinstance(e, dict) or not isinstance(e.get("event_id"), str)
               or number(e.get("realtime_us")) is None for e in state["events"])
    ):
        raise ValueError("invalid recorder state")
    return state


def update(state, events, samples, history_gap, since, until, gaps, invalid,
           *, kernel_scan=None, last_oom_scan=None):
    seen = {e["event_id"] for e in state["events"]}
    new = []
    for event in events:
        if event["event_id"] in seen:
            continue
        seen.add(event["event_id"])
        new.append({**event, "captured_at_unix": until,
                    "memory_context": preceding_sample(event, samples, history_gap)})
    combined = sorted([*state["events"], *new], key=lambda e: (e["realtime_us"], e["event_id"]))
    evicted = max(0, len(combined) - MAX_EVENTS)
    scan = {
        "since_unix": since, "until_unix": until, "matched": len(events),
        "new_events": len(new), "invalid_metadata": invalid, "gaps": gaps,
        "coverage": "retained_matching_journal_records_only",
    }
    if kernel_scan is not None:
        scan["kernel_oom"] = kernel_scan
    return {
        "schema_version": 1, "events": combined[-MAX_EVENTS:],
        "last_oom_scan": last_oom_scan if kernel_scan is not None else state.get("last_oom_scan"),
        "gap_count": state["gap_count"] + bool(gaps),
        "evicted_events": state["evicted_events"] + evicted,
        "last_scan": scan, "last_gap": scan if gaps else state["last_gap"],
    }


def write_state(path, state):
    payload = (json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    if len(payload) > MAX_STATE_BYTES:
        raise ValueError("recorder state exceeds byte bound")
    fd, temp = tempfile.mkstemp(prefix=".incidents-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fchmod(f.fileno(), 0o640)
            os.fsync(f.fileno())
        os.replace(temp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def run(state_dir, history, executable, uid, *, now=None, pstore_root=None):
    st = state_dir.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_gid != os.getegid() or st.st_mode & 0o777 != 0o750:
        raise ValueError("state directory must be service-owned mode 0750")
    path = state_dir / "incidents.json"
    state = read_state(path)
    until = int(time.time()) if now is None else now
    prev = state["last_scan"]["until_unix"] if state["last_scan"] else None
    since, gaps = scan_window(prev, until)
    proc = subprocess.run(journal_args(executable, uid, since, until),
                          capture_output=True, text=True, timeout=15, check=True)
    events, scan_gaps, invalid = parse_scan(proc.stdout, uid, since, until)
    gaps.extend(scan_gaps)
    if proc.stderr.strip():
        gaps.append("journal_diagnostic")
    oom_events, kernel_scan, last_oom_scan = scan_kernel_oom(
        executable, state.get("last_oom_scan"), until)
    events.extend(oom_events)
    gaps.extend("kernel_oom:" + gap for gap in kernel_scan["gaps"])
    seen = {e["event_id"] for e in state["events"]}
    samples, history_gap = history_samples(history) if any(e["event_id"] not in seen for e in events) else ([], None)
    state = update(state, events, samples, history_gap, since, until, gaps, invalid,
                   kernel_scan=kernel_scan, last_oom_scan=last_oom_scan)
    if pstore_root is not None:
        state["pstore"] = scan_pstore(pstore_root, now=until)
    write_state(path, state)
    return state["last_scan"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/heim-pc/incidents"))
    parser.add_argument("--memory-history", type=Path, default=Path("/var/lib/heim-pc/memory-pressure/history.jsonl"))
    parser.add_argument("--pstore-archive", type=Path, default=Path("/var/lib/systemd/pstore"))
    parser.add_argument("--journalctl", required=True)
    parser.add_argument("--uid", type=int, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.state_dir, args.memory_history, args.journalctl, args.uid,
                             pstore_root=args.pstore_archive), sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # Never echo journal output, raw errors or arbitrary metadata to logs.
        raise SystemExit("incident recorder failed: " + type(exc).__name__)
