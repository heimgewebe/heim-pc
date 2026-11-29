# Heim-PC diagnostic toolkit

This baseline is additive and uses the existing persistent Btrfs production profile in
`nixos/system/modules/observability.nix`. The prototype/VM keeps its original
package set; existing Netdata, journald and scrub configuration is unchanged.
There are no new listeners, services, timers, capabilities or privilege grants.

## Operator workflow

Start with the existing `host.diagnostics` capability (Netdata snapshot/history).
Use the actual Grabowski execution context for follow-up commands, not the
interactive desktop PATH. Prefer native machine-readable output, e.g.:

| Question | Bounded first observation |
| --- | --- |
| NVMe/SMART health | `smartctl --scan`, `smartctl -j -a DEVICE`, `nvme smart-log DEVICE -o json` |
| Temperatures | `sensors -j` |
| Hardware inventory | `lspci -nn`, `lsusb` |
| CPU, I/O, processes | `iostat -o JSON -x 1 2`, `pidstat -u -r -d 1 2`, `smem -t`, `lsof -nP -p PID` |
| Network | `mtr --report --report-cycles 5 HOST`, `dig HOST`, existing generation-owned network-link diagnostics |
| TLS | `openssl s_client -connect HOST:443 -servername HOST -brief </dev/null` with a timeout |
| Runtime regression | `hyperfine --warmup 1 --runs 5 --export-json FILE COMMAND` for a disposable deterministic workload |
| Nix closure delta | `nvd diff OLD NEW`, `nix-diff OLD.drv NEW.drv` |
| Local evidence | `sqlite3 -readonly DB QUERY` |

DEVICE, PID, HOST, FILE and COMMAND are explicit task inputs, not literals to
execute unchanged. Select the least intrusive observation that distinguishes
the current hypotheses. Normal tasks and user reads do not need elevation;
device access, packet capture and cross-process inspection may require the
existing privileged broker. Do not grant blanket sudo, relax ptrace globally,
or enable unrestricted packet capture. Use bounded capture only for an
authorized target; avoid credentials, unrelated traffic and full memory dumps.
Do not start SMART self-tests, stress tests, disk writes, or network servers as
part of routine inventory. `iperf3` is an on-demand client/server tool, not a
permanent service. Some tools such as tcpdump and mtr can fail on permission
boundaries: report the specific failure, not a missing package.

Use project-pinned dev shells or the system flake's locked nixpkgs for
specialized profilers; they are not yet part of this baseline. Check the
kernel-specific perf package, profiler support and privilege requirements
before invoking them. Never treat a successful package evaluation as proof of
runtime accessibility.

## Verification

Run the repository's focused diagnostic toolkit contract test against the
locked Nix inputs. It compares evaluated system package names for the actual
production candidate and VM. Build the production generation using the
existing managed rollout path; do not activate from an uncommitted source.

After coordinated activation, run a Grabowski task using the usual operator
execution environment to verify command discovery and execute representative
read-only probes: sensors JSON, iostat JSON, hyperfine on a trivial command and
Nix closure comparison. Check device-specific reads via the existing broker
where required. Record exact system generation, source revision, probe
return codes, and any access gaps. Repeat representative checks after the
next coordinated reboot. No change to reboot or recovery policy is implied.

## Follow-up

Existing Netdata and Ethernet tasks retain their own ownership. Next steps
are on-demand kernel/Python/browser profiling, bounded incident capture and
correlated application tracing, based on demonstrated gaps. No second
monitoring stack or per-tool MCP endpoint is required for this baseline.
