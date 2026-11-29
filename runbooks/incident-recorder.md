# Passive incident recorder

The existing persistent journal remains the event source; the memory-pressure
recorder remains the pressure source. The minute-scale oneshot preserves a
bounded correlation between systemd failure events (including restart attempts)
and the closest preceding memory-pressure sample from the same boot, at most
120 seconds old. It is not a root-cause finding, a full incident log, or an
event-time process snapshot. No service is restarted, no raw messages or command
lines are retained, and no new listener or MCP endpoint is introduced.

Read `/var/lib/heim-pc/incidents/incidents.json` through the existing operator
read path (root:grabowski, directory 0750, file 0640). Inspect `last_scan`,
`last_gap`, `gap_count` and `evicted_events` before using the results.
The first scan covers the last ten minutes; later scans overlap by one minute
and catch up at most one day. The newest 128 matching systemd manager failure
records per scan and newest 512 distinct events are retained (2 MiB hard file
bound). Journal retention, clock changes, burst truncation and unavailable
memory history limit coverage. An absent event is not proof of no failure.
The failed unit invocation ID is optional: never substitute the manager's
invocation ID. Samples are explicitly preceding observations, not causal proof.

The service is enabled only on the Seagate production profile with Grabowski.
After coordinated rollout: check timer and service, read the output as the
actual operator account, and run a disposable deliberately failing user unit
using the existing authorized task path. Confirm its failure record (boot,
unit, result and time) and either a valid preceding sample or an explicit
memory-context gap. Check dedup on the next tick and persistence after reboot.
No runtime or reboot is authorized by this document.

Kernel OOM, I/O faults, GPU resets, raw logs and automatic profilers are not
covered by this first slice. Use the existing journal, Netdata and on-demand
diagnostics for those; extend capture only when a concrete evidence gap is shown.
