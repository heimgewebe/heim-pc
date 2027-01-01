import argparse
import errno
import fcntl
import json
import math
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:19999"
STATE = Path(".local/state/heim-pc/netdata-watch")
MAX_BODY = 16 * 1024 * 1024
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def request(path, body=None, headers=None):
    h = dict(headers or {})
    payload = None
    if body is not None:
        h["Content-Type"] = "application/json"
        payload = json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=payload, headers=h)
    with OPENER.open(req, timeout=6) as response:
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError("Netdata response exceeds bounded read")
        if headers is not None and response.headers.get("Mcp-Session-Id"):
            headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
    text = raw.decode()
    if text.startswith(("event:", "data:")):
        text = next(line[6:] for line in text.splitlines() if line.startswith("data: "))
    return json.loads(text)


def mcp_probe():
    headers = {"Accept": "application/json, text/event-stream"}
    def call(i, method, params):
        result = request("/mcp", {"jsonrpc": "2.0", "id": i, "method": method, "params": params}, headers)
        if "error" in result or result.get("result", {}).get("isError"):
            raise ValueError("native MCP " + method + " failed")
        return result["result"]
    call(1, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
         "clientInfo": {"name": "heim-pc-netdata", "version": "1"}})
    tools = call(2, "tools/list", {})["tools"]
    query = call(3, "tools/call", {"name": "query_metrics", "arguments": {
        "metric": "system.cpu", "dimensions": ["user", "system"], "after": -60,
        "before": 0, "points": 3, "time_group": "average",
        "group_by": ["dimension"], "aggregation": "average",
        "cardinality_limit": 4, "timeout": 5}})
    payload = json.loads(query["content"][0]["text"])
    dimensions = payload["summary"]["dimensions"]
    if not any(finite(d.get("statistics", {}).get("avg")) for d in dimensions):
        raise ValueError("MCP CPU query returned no finite metrics")
    return {"status": "ok", "endpoint": BASE + "/mcp",
            "tools": [t["name"] for t in tools], "cpu_query": "finite"}


def finite(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def history(chart, minutes, points=12, group="average"):
    q = urllib.parse.urlencode({"chart": chart, "after": -60 * minutes,
                               "points": points, "group": group, "format": "json"})
    result = request("/api/v1/data?" + q)
    rows = sorted(result.get("data", []), key=lambda r: r[0])
    labels = result.get("labels", [])
    if not labels or labels[0] != "time":
        raise ValueError("invalid time series labels")
    return labels, rows


def summarize(chart, meta, minutes):
    labels, rows = history(chart, minutes)
    dimensions = {}
    for idx, label in enumerate(labels[1:], 1):
        vals = [r[idx] for r in rows if len(r) > idx and finite(r[idx])]
        if vals:
            dimensions[label] = {"min": min(vals), "mean": sum(vals)/len(vals),
                                 "max": max(vals), "samples": len(vals),
                                 "latest": rows[-1][idx] if len(rows[-1]) > idx and finite(rows[-1][idx]) else None}
    return {"context": meta.get("context"), "unit": meta.get("units"),
            "oldest": meta.get("first_entry"), "newest": meta.get("last_entry"),
            "dimensions": dimensions}


def podman_command():
    """Choose one local transport before sampling both ps and stats."""
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE):
            return ["podman", "--remote=false"]
    except OSError as exc:
        if exc.errno != errno.EAFNOSUPPORT:
            raise

    # A restricted unit cannot enumerate interfaces. Use only its own
    # already provisioned rootless API, never a connection from the environment.
    uid = os.geteuid()
    runtime = Path("/run/user") / str(uid)
    endpoint = runtime / "podman" / "podman.sock"
    if not uid or not runtime.is_dir() or not endpoint.is_socket():
        raise RuntimeError("rootless Podman socket unavailable")
    for path in (runtime, endpoint.parent, endpoint):
        info = path.lstat()
        if info.st_uid != uid or stat.S_ISLNK(info.st_mode):
            raise RuntimeError("unexpected Podman socket ownership or symlink")
        if path != endpoint and info.st_mode & 0o022:
            raise RuntimeError("writable Podman socket directory")
    return ["podman", "--remote", "--url", "unix://" + str(endpoint)]


def podman():
    command = podman_command()

    def run(args):
        p = subprocess.run([*command, *args], capture_output=True, text=True, timeout=15)
        if p.returncode:
            raise RuntimeError("Podman read failed")
        return p.stdout
    names = set(run(["ps", "--format", "{{.Names}}"]).splitlines())
    data = json.loads(run(["stats", "--no-stream", "--format", "json"]))
    if not isinstance(data, list) or len(data) > 512:
        raise ValueError("unexpected Podman stats result")
    rows = [{k: x.get(k) for k in ("name", "cpu_percent", "mem_usage",
                "mem_percent", "net_io", "block_io", "pids")} for x in data]
    observed = {x["name"] for x in rows}
    return {"source": "rootless podman stats", "expected": len(names),
            "observed": len(names & observed), "missing": sorted(names - observed),
            "status": "ok" if names == observed else "partial",
            "historical": False, "containers": rows}


def alarms():
    a = request("/api/v1/alarms?all")["alarms"]
    return [{"key": key, "name": v.get("name"), "chart": v.get("chart"),
             "status": v.get("status"), "value": v.get("value") if finite(v.get("value")) else None,
             "units": v.get("units")} for key, v in a.items()
            if v.get("status") in ("WARNING", "CRITICAL")]


def info():
    i = request("/api/v1/info")
    return {"version": i["version"], "claimed": i.get("agent-claimed"),
            "cloud_link_available": i.get("aclk-available"), "memory_mode": i.get("memory-mode")}


def coverage_errors(series, now):
    # These contexts exist on the production Heim-PC. Keep a bounded
    # snapshot honest when collectors are missing, empty or stale.
    fresh = {k: v for k, v in series.items()
             if finite(v.get("newest")) and 0 <= now - v["newest"] <= 90
             and any(finite(d.get("latest")) for d in v["dimensions"].values())}
    contexts = {v["context"] for v in fresh.values()}
    required = {"system.cpu", "system.ram", "system.memory_some_pressure",
                "system.io_some_pressure", "disk.io", "btrfs.device_errors",
                "nvidia_smi.gpu_utilization"}
    errors = ["coverage:" + k for k in sorted(required - contexts)]
    if not any("k10temp" in k and k.endswith("_Tctl_input")
               for k in fresh):
        errors.append("coverage:cpu_tctl")
    return errors


def snapshot(minutes):
    result = {"schema_version": 1, "observed_at": int(time.time()), "status": "ok",
              "errors": [], "source": BASE, "window_minutes": minutes}
    try:
        result["netdata"] = info()
        charts = request("/api/v1/charts")["charts"]
        contexts = {"system.cpu", "system.ram", "system.memory_some_pressure",
                    "system.memory_full_pressure", "system.io_some_pressure",
                    "system.io_full_pressure", "system.hw.sensor.temperature.input",
                    "disk.io", "disk.await", "disk.backlog", "btrfs.device_errors",
                    "netdata.dbengine_tier_retention"}
        selected = [(k, v) for k, v in sorted(charts.items())
                    if v.get("context") in contexts or str(v.get("context")).startswith("nvidia_smi.")]
        result["chart_count"] = len(charts)
        result["series"] = {}
        selected.sort(key=lambda item: (not item[0].startswith("system."), item[0]))
        for k, v in selected[:64]:
            try:
                result["series"][k] = summarize(k, v, minutes)
                if not result["series"][k]["dimensions"]:
                    result["errors"].append("series:" + k + ":no_finite_values")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                result["errors"].append("series:" + k + ":" + type(exc).__name__)
        result["omitted_charts"] = max(0, len(selected) - 64)
        result["errors"].extend(coverage_errors(result["series"], time.time()))
        result["alarms"] = alarms()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result["errors"].append("netdata:" + type(exc).__name__)
    try:
        result["podman"] = podman()
        if result["podman"]["status"] != "ok":
            result["errors"].append("podman:incomplete")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        result["errors"].append("podman:" + type(exc).__name__)
    try:
        p = subprocess.run(["systemctl", "show", "netdata.service", "-p", "MemoryCurrent",
                            "-p", "CPUUsageNSec", "-p", "ActiveState", "-p", "NRestarts"],
                           capture_output=True, text=True, timeout=6)
        result["unit"] = dict(line.split("=", 1) for line in p.stdout.splitlines() if "=" in line)
        if p.returncode or result["unit"].get("ActiveState") != "active":
            result["errors"].append("netdata:unit_not_active")
    except (OSError, subprocess.SubprocessError) as exc:
        result["errors"].append("unit:" + type(exc).__name__)
    result["status"] = "partial" if result["errors"] else "ok"
    return result


BTRFS_COUNTERS = {"write_errs", "read_errs", "flush_errs",
                  "corruption_errs", "generation_errs"}


def fresh_row(rows, now):
    return bool(rows and finite(rows[-1][0]) and -5 <= now - rows[-1][0] <= 30)


def read_conditions():
    charts = request("/api/v1/charts")["charts"]
    raised = alarms()
    # Only current critical alarms require automatic attention. Generic
    # backlog warnings and old cumulative Btrfs warnings remain diagnostic.
    active = {"critical:" + a["key"]: {"condition": "native_critical",
              "alarm": str(a["name"])[:100]} for a in raised
              if a["status"] == "CRITICAL" and not str(a["name"]).startswith("btrfs_device_")}
    errors = []
    tctl = next((k for k in charts if "k10temp" in k and k.endswith("_Tctl_input")), None)
    thermal = None
    if not tctl:
        errors.append("cpu_tctl_missing")
    else:
        try:
            # Netdata rounds 30 buckets to 12 s on a 6 s sensor, reaching
            # into the previous minute. Keep native samples inside the
            # five-minute window, with the same 80% coverage and 24-point floor.
            interval = charts[tctl]["update_every"]
            if not isinstance(interval, int) or isinstance(interval, bool) or interval < 1:
                raise ValueError("invalid Tctl interval")
            _, rows = history(tctl, 5, 300)
            now = time.time()
            values = [r[1] for r in rows if len(r) > 1 and finite(r[0])
                      and now - 300 < r[0] <= now and finite(r[1])]
            minimum = max(24, math.ceil(240 / interval))
            # None is also the normal hysteresis band. Explicit errors
            # distinguish it from unavailable measurements.
            if (len(values) < minimum or not fresh_row(rows, now)
                    or len(rows[-1]) < 2 or not finite(rows[-1][1])):
                errors.append("cpu_tctl_incomplete_or_stale")
            elif sum(v >= 89 for v in values) >= 0.8 * len(values):
                thermal = True
            elif sum(v < 85 for v in values) >= 0.8 * len(values):
                thermal = False
        except (OSError, ValueError, KeyError, TypeError):
            errors.append("cpu_tctl_read_failed")
    counters = {}
    disks = [chart for chart, meta in charts.items()
             if meta.get("context") == "btrfs.device_errors"]
    if not disks:
        errors.append("btrfs_counters_missing")
    for chart in disks:
        try:
            labels, rows = history(chart, 2, 6, group="max")
            if not fresh_row(rows, time.time()):
                errors.append("btrfs_counters_stale")
                continue
            valid = {label: int(rows[-1][idx])
                     for idx, label in enumerate(labels[1:], 1)
                     if label in BTRFS_COUNTERS and len(rows[-1]) > idx
                     and finite(rows[-1][idx]) and rows[-1][idx] >= 0
                     and int(rows[-1][idx]) == rows[-1][idx]}
            if set(valid) != BTRFS_COUNTERS:
                errors.append("btrfs_counters_incomplete")
            counters.update({chart + ":" + label: value for label, value in valid.items()})
        except (OSError, ValueError, KeyError, TypeError):
            errors.append("btrfs_counters_read_failed")
    # Keep valid independent measurements useful even during a partial
    # collector outage. Missing measurements must never clear an episode.
    return (active, thermal, counters), sorted(set(errors))

def advance(state, observed, now):
    active, thermal, counters = observed
    old = state["active"]
    active = dict(active)
    if thermal is True or (thermal is None and "cpu_thermal" in old):
        active["cpu_thermal"] = {"condition": "cpu_temperature_sustained",
                                  "threshold": "89C for most of 5min"}
    new = {}
    for key, fields in active.items():
        event = old.get(key)
        if event is None:
            event = str(now)
            state["pending"].append({"key": key, "event": event, "fields": fields,
                                     "class": "owner_decision"})
        new[key] = event
    state["active"] = new
    for key, value in counters.items():
        previous = state["counters"].get(key)
        if previous is not None and value > previous:
            state["pending"].append({"key": "btrfs:" + key, "event": f"{now}:{value}",
                "class": "owner_decision", "fields": {"condition": "new_btrfs_device_errors",
                "counter": key.rsplit(":", 1)[-1][:100], "count": str(value)}})
        # A reset changes the baseline, it is not itself evidence of repair.
        state["counters"][key] = value


# Read the existing smartd export. Match model names, never /dev/nvme numbers.
SMART_DIR = Path("/var/log/heim-pc-smartd")
NVME_MODELS = {"seagate": "Seagate_ZP4000GP304001", "wd": "WD_BLACK_SN850X_2000GB"}
SMART_SAMPLES = Path("/run/heim-pc-nvme.json")
SMART_MAX_AGE = 75 * 60


def smart_sample(model, now):
    paths = list(SMART_DIR.glob(model + "-*.nvme.csv"))
    if len(paths) != 1 or paths[0].is_symlink():
        raise ValueError("unavailable or ambiguous SMART log")
    with paths[0].open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not 0 <= now - info.st_mtime <= SMART_MAX_AGE:
            raise ValueError("stale SMART log")
        stream.seek(max(0, info.st_size - 4096))
        tail = stream.read(4096)
    if not tail.endswith(b"\n"):
        raise ValueError("incomplete SMART sample")
    cells = tail.splitlines()[-1].decode("ascii").strip().rstrip(";").split(";")
    if len(cells) < 5 or len(cells) % 2 != 1:
        raise ValueError("invalid SMART columns")
    attrs = dict(zip((k.strip() for k in cells[1::2]), cells[2::2]))
    if len(attrs) != len(cells) // 2:
        raise ValueError("duplicate SMART attribute")
    warning, media = int(attrs["critical-warning"]), int(attrs["media-errors"])
    if not 0 <= warning <= 255 or not 0 <= media < 2**128:
        raise ValueError("invalid SMART counters")
    return warning, media, info.st_mtime


def smart_snapshot():
    # systemd opens stdout. The sandbox needs no writable directory or HOME.
    samples = {}
    for drive, model in NVME_MODELS.items():
        try:
            samples[drive] = smart_sample(model, time.time())
        except (OSError, ValueError, KeyError, IndexError):
            continue
    return samples


def check_smart(state, now):
    errors = []
    try:
        # A concurrent truncate or failed writer is a gap, never a clear.
        with SMART_SAMPLES.open("rb") as stream:
            samples = json.loads(stream.read(1024))
    except (OSError, ValueError):
        samples = {}
    for drive in NVME_MODELS:
        previous = state.setdefault("smart", {}).setdefault(drive, {})
        try:
            warning, media, sampled = samples[drive]
            if (type(warning) is not int or not 0 <= warning <= 255
                    or type(media) is not int or not 0 <= media < 2**128
                    or type(sampled) not in (int, float)
                    or not 0 <= now / 1e9 - sampled <= SMART_MAX_AGE):
                raise ValueError("invalid or stale NVMe sample")
        except (ValueError, KeyError, TypeError, IndexError):
            # Rotation removes the uncompressed file until smartd next appends.
            # Keep the last warning and counter across that gap.
            if not 0 <= now / 1e9 - previous.get("sampled", 0) <= SMART_MAX_AGE:
                errors.append("smart_unavailable_" + drive)
            continue
        for attribute, value, changed in (
            ("critical_warning", warning, warning & ~previous.get("warning", 0)),
            ("media_errors", media, media > previous.get("media", 0)),
        ):
            if changed:
                key = "smartd_" + drive + "_" + attribute
                state["pending"].append({
                    "key": key, "event": f"{now}:{key}:{value}", "class": "owner_decision",
                    "fields": {"condition": "native_critical", "alarm": f"{key}_{value}"},
                })
        previous.update(warning=warning, media=media, sampled=sampled)
    return errors


def poll(state, now):
    try:
        observed, errors = read_conditions()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors = ["netdata_read:" + type(exc).__name__]
    else:
        advance(state, observed, now)
    errors.extend(check_smart(state, now))
    if errors:
        state["failures"] += 1
        if state["failures"] == 2:
            state["pending"].append({"key": "netdata_unavailable", "event": str(now),
                "class": "service_failure", "fields": {"error_type": "two_failed_reads"}})
    else:
        state["failures"] = 0
    return errors


def save_state(path, state):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        json.dump(state, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def watch(dry_run=False):
    # Keep a tiny episode/baseline state; actual notification durability and
    # idempotency remain the responsibility of Grabowski's existing outbox.
    directory = Path.home() / STATE
    path = directory / "state.json"
    def evaluate():
        state = json.loads(path.read_text()) if path.exists() else {
            "schema_version": 1, "active": {}, "counters": {}, "pending": [], "failures": 0}
        if state.get("schema_version") != 1:
            raise ValueError("unsupported watch state")
        now = time.time_ns()
        read_errors = poll(state, now)
        if dry_run:
            return {"status": "preview", "active": list(state["active"]),
                    "smart": state.get("smart", {}),
                    "would_enqueue": state["pending"][:64],
                    "pending_publication_count": len(state["pending"]),
                    "read_failures": state["failures"], "read_errors": read_errors}
        # Persist observations and their event identities before publishing.
        # Bound work per poll, not the durable backlog: refusing an oversized
        # pending list would prevent recovery forever.
        save_state(path, state)
        import grabowski_alert_outbox as outbox
        sent = []
        publication_error = None
        while state["pending"] and len(sent) < 64:
            e = state["pending"][0]
            try:
                receipt = outbox.enqueue_alert(event_class=e["class"], producer="netdata_watch",
                    subject="heim-pc-netdata", correlation_key=e["key"],
                    deduplication_key=e["event"], fields=e["fields"])
                alert_id = receipt["alert"]["alert_id"]
            except Exception as exc:
                # Keep the event and its identity for the next invocation.
                publication_error = type(exc).__name__
                break
            sent.append(alert_id)
            state["pending"].pop(0)
            save_state(path, state)
        if state["pending"]:
            return {"status": "publication_pending", "enqueued": sent,
                    "pending_publication_count": len(state["pending"]),
                    "publication_error": publication_error,
                    "read_failures": state["failures"], "read_errors": read_errors}
        queued = outbox.list_alerts(state="queued", limit=100)
        ours = [a for a in queued["alerts"] if a.get("producer") == "netdata_watch"]
        # The shared dispatcher consumes other producers' events as well.
        # A saturated queue must be triaged, not drained blindly by this
        # new timer. Missing topic configuration is a delivery gap, not
        # a Netdata collector failure.
        from grabowski_ntfy_dispatch import TOPIC_PATH
        blocker = None
        if not TOPIC_PATH.is_file():
            blocker = "ntfy_topic_missing"
        elif len(queued["alerts"]) >= 100:
            blocker = "shared_outbox_backlog"
        dispatch = None
        if blocker is None and (ours or sent):
            p = subprocess.run([sys.executable, "-I", "-m", "grabowski_ntfy_dispatch"],
                               capture_output=True, timeout=25)
            dispatch = p.returncode
        remaining = outbox.list_alerts(state="queued", limit=100)
        remaining_ids = [a["alert_id"] for a in remaining["alerts"] if a.get("producer") == "netdata_watch"]
        window_full = len(remaining["alerts"]) >= 100
        status = "delivery_pending" if blocker or window_full or remaining_ids or dispatch not in (None, 0) else "ok"
        if state["failures"] or queued.get("invalid_receipts") or remaining.get("invalid_receipts"):
            status = "degraded"
        return {"status": status, "enqueued": sent,
                "queued_window_count": len(remaining["alerts"]),
                "queue_window_full": window_full,
                "pending_after_dispatch": remaining_ids,
                "delivery_blocker": blocker,
                "dispatch_exit": dispatch, "read_failures": state["failures"],
                "read_errors": read_errors}
    if dry_run:
        return evaluate()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return evaluate()


def main():
    p = argparse.ArgumentParser(description="Local bounded Heim-PC Netdata diagnostics")
    p.add_argument("operation", choices=("doctor", "snapshot", "watch", "publish-smart"), nargs="?", default="snapshot")
    p.add_argument("--minutes", type=int, default=10, metavar="1..1440")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()
    if not 1 <= args.minutes <= 1440:
        p.error("--minutes must be in 1..1440")
    if args.dry_run and args.operation != "watch":
        p.error("--dry-run is only valid for watch")
    try:
        if args.operation == "publish-smart":
            print(json.dumps(smart_snapshot(), allow_nan=False))
            return 0
        if args.operation == "doctor":
            result = {"status": "ok", "netdata": info(), "mcp": mcp_probe()}
        elif args.operation == "snapshot":
            result = snapshot(args.minutes)
        else:
            result = watch(args.dry_run)
    except Exception as exc:
        result = {"status": "error", "error": type(exc).__name__}
    print(json.dumps(result, ensure_ascii=False, allow_nan=False, sort_keys=True))
    return 0 if result["status"] in ("ok", "preview", "delivery_pending") else 1


if __name__ == "__main__":
    sys.exit(main())
