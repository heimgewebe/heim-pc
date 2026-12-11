# Passive incident recorder

The existing persistent journal remains the event source; the memory-pressure
recorder remains the pressure source. The minute-scale oneshot preserves a
bounded correlation of systemd failure events (including restart attempts)
and kernel OOM victim events with the closest preceding memory-pressure
sample from the same boot, at most 120 seconds old. It is not a root-cause finding, a full incident log, or an
event-time process snapshot. No service is restarted, no raw messages or command
lines are retained, and no new listener or MCP endpoint is introduced.

Read `/var/lib/heim-pc/incidents/incidents.json` through the existing operator
read path (root:grabowski, directory 0750, file 0640). The native tmpfiles
ACL grants the local `alex` UID read/search on this evidence directory and
read-only access to atomically replaced summaries. No broker group membership
or write permission is granted; the next natural recorder run provides the
new file after rollout. Inspect `last_scan`,
`last_gap`, `gap_count` and `evicted_events` before using the results.
The first scan covers the last ten minutes; later scans overlap by one minute
and catch up at most one day. The newest 128 matching systemd manager failure
records and 128 kernel OOM victim records per scan are considered; the newest
512 distinct events are retained together (2 MiB hard file bound). Journal
retention, clock changes, burst truncation and unavailable memory history
limit coverage. An absent event is not proof of no failure.
The failed unit invocation ID is optional. Read `INVOCATION_ID` only from
validated system-manager failure records and `USER_INVOCATION_ID` only from
validated user-manager failure records. Never substitute the emitting
manager's invocation ID or the other scope's field. Existing retained records
are not rewritten solely to populate missing IDs. Samples are explicitly
preceding observations, not causal proof.

The service is enabled only on the Seagate production profile with Grabowski.
After coordinated rollout: check timer and service, read the output as the
actual operator account, and run a disposable deliberately failing user unit
using the existing authorized task path. Confirm its failure record (boot,
unit, result and time) and either a valid preceding sample or an explicit
memory-context gap. Check dedup on the next tick and persistence after reboot.
No runtime or reboot is authorized by this document.

Kernel OOM capture recognizes actual kernel victim messages only, not the
preceding OOM invocation or decision lines. It stores a distinct kernel scope,
PID, optional numeric RSS counters and the same preceding-memory correlation;
no raw message, command or process name is retained. The non-memcg label is
not proof of a global OOM constraint. The separate checkpoint in
`last_oom_scan` advances only after a successful query without warnings;
`last_scan.kernel_oom` and the prefixed gap markers expose failures. A failed
kernel query does not prevent systemd event capture. The first OOM scan is
also limited to ten minutes, with one day maximum catch-up thereafter.
Use a retained historical OOM message for isolated parser verification, not
a deliberately induced production OOM. I/O faults, GPU resets, raw logs and
automatic profilers remain outside this slice.

## Retained kernel crash evidence

The existing recorder also reads bounded `dmesg.txt` archives under
`/var/lib/systemd/pstore/<numeric-archive>/<numeric-group>/`. The `pstore`
projection contains the archive-relative source, exact SHA-256, byte count,
archive mtime and fixed marker classes (panic, oops, lockup, OOM) or unknown.
Markers are observations in retained text, not a diagnosis or proof of the
crash cause. Archive mtime is not the event time. No raw text or fragment
contents are exported, no firmware store is read and no archive is changed.
At most 128 directory entries, 16 records and 256 KiB per record are considered;
unsafe, unavailable, unsupported, changed or oversized inputs are explicit gaps.
`empty` means no recognized retained archive, not that no crash occurred.
The projection shares the existing atomic state write and minute-scale service.
After coordinated rollout, verify a natural recorder run against a real retained
archive as the operator. Preserve its bounded summary/digest through the existing
independent recovery/evidence path, not the raw dump. Local recorder success
alone does not establish off-host availability. No deliberate crash or reboot
is required to exercise the parser or confirm an existing archive.
