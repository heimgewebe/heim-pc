"""Lesende Auswertung des vorhandenen Heim-PC-Flugschreibers.
Ohne Argumente alle Serien anzeigen, mit --unit genau eine Unit auswählen.
Eine Serie zeigt zeitliche Nähe, keine gemeinsame Ursache. Zeitangaben in UTC.
"""
import argparse
import datetime
import json
from pathlib import Path

SOURCE = Path("/var/lib/heim-pc/incidents/incidents.json")
MAX_BYTES = 2 * 1024 * 1024


def utc(micros):
    return datetime.datetime.fromtimestamp(
        micros / 1e6, datetime.timezone.utc
    ).isoformat(timespec="microseconds")


def summarize(state, gap, unit=None):
    if state.get("schema_version") != 1 or not isinstance(state.get("events"), list):
        raise ValueError("Unbekanntes Recorder-Format")
    events = state["events"]
    groups = []
    latest = {}
    seen = set()
    for event in sorted(events, key=lambda x: x["realtime_us"]):
        if unit is not None and event.get("unit") != unit:
            continue
        if not event.get("event_id") or event["event_id"] in seen:
            raise ValueError("Fehlende oder doppelte Ereignis-ID")
        seen.add(event["event_id"])
        now = event["realtime_us"]
        key = tuple(event.get(k) for k in ("boot_id", "scope", "uid", "unit", "result"))
        group = latest.get(key)
        # Keep OOM victims and incomplete observations distinct.
        if (group is None or key[4] == "oom-kill" or now - group["last_us"] > gap * 1_000_000
                or key[1] not in ("system", "user") or not all((key[0], key[3], key[4]))
                or (key[1] == "user" and key[2] is None)):
            group = dict(boot=key[0], scope=key[1], uid=key[2], unit=key[3],
                         result=key[4], count=0, first=utc(now), first_id=event["event_id"])
            if event.get("event_type") == "oom_kill":
                group["victim_pid"] = event.get("victim_pid")
                group["constraint"] = event.get("constraint")
            latest[key] = group
            groups.append(group)
        group.update(count=group["count"] + 1, last_us=now, last=utc(now),
                     last_id=event["event_id"])
    groups.sort(key=lambda g: g["last_us"], reverse=True)
    for group in groups:
        del group["last_us"]
    return dict(coverage="retained_only", gap_seconds=gap, retained=len(events),
                selected=len(seen), evicted=state.get("evicted_events"),
                gap_count=state.get("gap_count"), last_gap=state.get("last_gap"),
                last_scan=state.get("last_scan"), series_count=len(groups), series=groups)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit")
    parser.add_argument("--gap-seconds", type=int, default=120)
    parser.add_argument("--limit", type=int, help="Nur die neuesten N Serien anzeigen")
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("--limit muss positiv sein")
    if not 1 <= args.gap_seconds <= 3600:
        parser.error("--gap-seconds muss zwischen 1 und 3600 liegen")
    with SOURCE.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Recorder-Datei überschreitet das erwartete Speicherbudget")
    report = summarize(json.loads(raw), args.gap_seconds, args.unit)
    report["series"] = report["series"][:args.limit]
    report["shown"] = len(report["series"])
    print(json.dumps(report))


if __name__ == "__main__":
    main()
