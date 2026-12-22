# Heim-PC diagnostic toolkit

## Agent discovery

Resolve `host.diagnostics` through the installed Operator-Entry. The existing
Netdata entry remains the default; `resolved_locator.diagnosticToolkit` points to
this runbook, the profiling runbook, the existing observed program inventory,
and native recorder evidence. Use `availabilityProbeArgvPrefix` with the relevant
command names appended as separate arguments to obtain one JSON map of executable
paths in the actual execution context. A null result means not found on that
context's PATH, not that a package or a pinned development shell is absent.
The map does not prove execution rights, usability, or sensor availability.
For targeted profiling, append the needed command and its arguments to
`profilingArgvPrefix` only via the existing authorized Nix execution path;
offline development shell realization can still require local builds. Check the
recorders' actual freshness and access separately. Discovery grants no privilege.

This baseline is additive and uses the existing persistent Btrfs production profile in
`nixos/system/modules/observability.nix`. The prototype/VM keeps its original
package set; existing Netdata, journald and scrub configuration is unchanged.
The baseline package addition introduces no listener or daemon. The existing
passive memory-pressure recorder is also wired into the production profile
as described below; it does not restart or kill any process.

## Plasma monitor layout

Resolve `display.outputs` with `grabowski_host_capability_resolve`. For a live
read, pass the resolved `entryArgvPrefix` plus `outputs` as one argv array to
`grabowski_task_start` on heim-pc. Use the existing task ID to read its result.
The user manager supplies the current Plasma environment. A direct operator
call to `kscreen-doctor -o` can abort without a display.

`doctor` checks the current user's Wayland socket and tool availability without
launching Qt. `outputs` reports only layout fields. A null value means unknown.
If the session is unavailable, wait for an active Plasma session. Never guess a
socket, change global display variables or retry a failed query as a layout edit.
The installed operator entry locates the versioned helper in the Heim-PC checkout.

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
| Local evidence | `sqlite3 -readonly DB QUERY`, `duckdb -readonly DB` (local files only) |
| Ethernet | `ethtool INTERFACE`, `ethtool -S INTERFACE` (read-only statistics; access may be restricted) |
| GPU | `nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used --format=csv` |
| Container image | `skopeo inspect --raw docker://IMAGE` (only when network access is intended); use existing local Podman observations for running containers |
| Desktop/graphics | `drm_info -j`, `vulkaninfo --summary`, `glxinfo -B`, `wayland-info` (the latter two need the appropriate desktop session) |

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

The additional baseline programs are executable-only; they introduce no new daemon or permission grant. `glxinfo` is provided by `mesa-demos` in the locked package set, not the removed `glxinfo` alias. `jq` is already supplied by the existing system profiles. The NVIDIA `nvtop` variant in the locked package set depends on `cuda-merged`, which is not allowed by the system's existing license predicate. Do not expand that predicate or install a CUDA toolkit merely for monitoring: use the already available `nvidia-smi` and Netdata until a lightweight compatible build is demonstrated. Hardware error logging (`rasdaemon`) and heavyweight profiling remain separate, demand-driven decisions. Verify the actual operator context after the coordinated rollout; package evaluation does not establish access to a display, device, registry or container.

### First failure and recovery

Use these commands from the Heim-PC repository in the regular operator context.
Start with the failed task ID. Read task status and the original receipt before
repeating any effect. Resolve the exact attempt and authoritative unit. For a
missing cwd check its bound worktree, never substitute another checkout.
For a disconnected client with a running worker, observe the same task.
For a terminal failure compare the unit result, exit status, runtime limit
and first failing step. A lost response alone never justifies a second write.

- Use `audit_trace` with `anchor_kind=task_id` and external evidence enabled.
  A verified task record may exist even with zero audit seeds. For Bureau,
  check the original run, current holder and release event. Match exact IDs
  or digests before comparing UTC times. Separate worker exit from later
  receipt collection. For CI, bind queue, job, step and artifact to the same SHA.
- Run `python3 -B scripts/incident_series.py --limit 8` or add
  `--unit EXACT.service` from task status. Start at `first_id` in the
  [incident recorder](incident-recorder.md). Check boot, scope, scan gaps
  and evictions. The default 120-second gap groups adjacent failures, not
  causes. Kernel victims stay separate. A missing retained row is inconclusive.
- For Commonthing check the listener and browser launch first. Use the existing
  Playwright test with `--trace retain-on-failure --retries=0` for one isolated
  case. Never replay a personal action for evidence. For an independent check
  run `python3 -B scripts/commonthing_trace_probe.py` on demand. This is a
  guest GET against the public map, with one intentional script reset in
  Chromium and a direct asset control. It checks the client and trace against
  the same URL on a stable revision. A successful control says nothing about
  authenticated rendering. Trace snapshots enable network evidence and stay
  in container tmpfs. The host needs the pinned local image and browser wheel
  cache referenced in the script. Missing inputs or changed assets require
  revalidation, never an automatic download or a weakened check.

For remote incidents check the actual fleet transport and target OS first.
An SSH timeout precedes command execution. On commonserver use the independent
read-only view to separate host, tunnel and service reachability. Compare a
local listener with the intended external response. On Heimberry prefer
memory and device counters. On Fotolabor use Windows storage and USB metadata
only after transport succeeds. For Weltgewebe check the public read path and
use its separate authority for backend evidence. Treat planned shutdown as
expected. Keep the first evidence reference and stop if a bounded repair fails.

## On-demand Ethernet RX drop observation

The physical NixOS host provides `heim-pc-ethernet-drop-reasons.service`
from `nixos/system/modules/networking.nix`, in addition to the ordinary
`heim-pc-network-link-diagnostics` negotiation check. It is not a timer,
a packet capture, or the existing mutating Ethernet recovery unit. Use the
existing authorized owner administration path to start only this fixed unit,
for example `sudo -n systemctl start heim-pc-ethernet-drop-reasons.service`
in an already authorized local owner context. No generic BPF grant, new
sudo rule, user-selectable privileged arguments or extra broker is required.
If the current operator context does not admit the fixed start, report the
actual authority gap; do not loosen tracefs or launch a generic root probe.

On the audited x86_64 build with GNU build ID
`1d8c58eb83e1d8a999f9ac020ad9291a9100b0b1` and the matching live BTF,
the RX frame closes at the common epilogue of the optimized function
(offset 384). Other builds keep the typed entry and return probes. Compare
`rx_entries_all_interfaces` and `rx_exits_all_interfaces` with the optional
`legacy_returns_all_interfaces`. A shortfall only in the legacy count
is evidence of a return observation gap during this window. It does not
identify a particular dropped packet or distinguish attach timing from
missed probes. True nesting, other frame types and map failures remain
separate possibilities. Open keys now count distinct thread/CPU pairs,
whereas reports before this change recorded only presence. An entry/exit
imbalance, a frame error, or unequal link, core and paired counts prevents
complete attribution. Never raise the depth limit to hide imbalance.

The immutable wrapper binds the physical interface, host network namespace,
PCI device, boot, kernel and system closure before and after the sample.
It resolves counter offsets and symbolic reason values from live BTF. The
fixed program records core RX-drop increments and matching skb frees inside
one receive/backlog frame, with bounded internal maps, a 20-second observation
and a 30-second start deadline. The service kills remaining processes on
timeout. No address, packet payload, pointer, raw event or stack is exported.
Compare all native IFLA_STATS64 counters, link state and global softnet deltas.
An unmatched frame, unexpected reason, counter discrepancy, trace diagnostic,
failed attach, changed identity or timeout is not a successful attribution.
For the audited x86_64 kernel build
`1d8c58eb83e1d8a999f9ac020ad9291a9100b0b1` with the exact live BTF digest
`ea43680fffe35ed2d47d7304442416671fd5b49e543b3639d586c17dd6183c26`,
the compiler-optimized receive-core symbol has no usable FUNC BTF.
The immutable probe variant uses the independently verified first-argument
SKB-pointer ABI and the native kprobe PMU, with tracefs paths read-only.
No guessed argument ABI or wildcard fallback is used on any other kernel;
the normal typed BTF path remains the default. Failed map deletion or
unclosed frames mark coverage incomplete. A future optimized build without
an established ABI remains unknown until its own binding is verified.
Even complete pairing is frame-bound association, not proof of the exact
patched kernel callsite or a hardware/cable cause.

The latest bounded report is `/var/lib/heim-pc/ethernet-drop-reasons/latest.json`.
It is replaced atomically by the root-owned one-shot; the production Grabowski
profile uses the existing group/default ACL read-only pattern, including normal
alex user tasks. No history or backup is required for this regenerable sample;
do not restore an old result as current evidence. After a successful start,
check the service result and read the report, require its timestamp to follow
the request and its boot/kernel/closure/interface identity to match. A previous
report after a failed start is historical only. `observed` means the sampled
link delta is fully paired; `partial` means coverage is incomplete;
`not_observed` means a complete sample with no drops, not a proof of health;
`unknown` means the observation could not be established.

After the shared Day2 activation, verify the unit exists only on the physical
profile, run the real fixed one-shot against natural traffic, confirm detach
(no lingering observer), bounded output, the ordinary operator read and its
lack of write access, current identity and actual reason/delta coverage.
No artificial packets or link reconfiguration to force a successful sample.
If the kernel does not expose the necessary attach targets, retain unknown
and investigate that concrete gap within this existing diagnostic task.

## Router evidence (FRITZ!Box, read only)

`heim-pc-network-link-diagnostics --router` adds the router's view to the
ordinary link receipt. The router is the default gateway of the wired
interface; nothing is configured per host. The probe only reads and never
changes router settings. Every SOAP action has a 4-second timeout and is
reported as `ok`, `unauthenticated`, `not_authorized`, `timeout`,
`http_error`, `protocol_error`, `unreachable` or `unsupported_action`. A router failure never
changes the exit code of the link check.

Two tiers exist (AVM TR-064 rights model, FRITZ!OS 8.25 on a 7530 AX):

- **Without credentials** (works out of the box): IGD WAN link and
  connection status, connection uptime, last connection error, byte
  counters and rates, plus the TR-064 host entry of this machine (active,
  interface type, DHCP source, IPv4 match). DNS servers, external address
  and host names are deliberately not copied into the receipt.
- **With a read-only app account** (optional): the router-side LAN port
  and negotiated speed of this host (`router_port`,
  `router_reported_speed_mbps`). A mismatch with the local negotiated speed
  is reported as `router_speed_differs_from_local`.

LAN port statistics, the device log and router uptime need the full
configuration right (AVM "C"). AVM never grants that to app accounts, and
FRITZ!OS has no read-only variant of it. They appear as `not_authorized`
and stay out of scope instead of reusing an administrator login.

The credential is a JSON file of kind `heim_pc_fritzbox_tr064_credential`
at `~/.config/grabowski/secrets/fritzbox-tr064.json` (override with
`--router-credential` or `HEIM_PC_FRITZBOX_CREDENTIAL`). It is used only if
it is a regular file owned by the caller with mode 0600; otherwise
`credential_state` says why it was ignored. Values never appear in output.

### One-time owner step for the optional app account

Only the owner can create the account, because AVM requires a box user to
call `RegisterApp` from the home network. In a local terminal on heim-pc:

```sh
heim-pc-network-link-diagnostics --register-router-app
```

The command asks for the FRITZ!Box user name and password without echo. It
uses the password for this one call and does not store it. It generates a
random app user and password and registers them with `AppRight=RO` and no
NAS, phone, smart-home or internet rights. If FRITZ!OS asks for a second
factor, the command says so: press a button on the box, or dial the shown
code on a connected phone, within two minutes. Only the app credential is
written (0600), and a read test confirms it. `--replace` rotates it. To
revoke the account, delete the app in the FRITZ!Box user interface and
remove the local file.

## Native SMART health export

The existing smartd 7.5 already monitors both internal NVMe devices. Its
native attribute log (NVMe support is experimental upstream in 7.5) exports
SMART/Health values at the existing polling interval without another device
reader or any expansion of Rootbroker capabilities. Read the newest
complete line of the relevant root-owned CSV in
/var/log/heim-pc-smartd/ through the operator connector; files identify
devices by model and serial, so keep filenames local and omit serials in
reports. Lines have a local-time timestamp followed by tab-separated
name;value; tuples for NVMe. Do not treat an absent, empty, stale or malformed
record, or a missing counter, as a healthy drive. Verify the actual field
names, units, freshness and both drive identities after rollout.

The directory is root:grabowski 2750 and newly created files inherit the
group and a 0027 umask. The existing hourly logrotate service rotates these
CSV files daily or above 1 MiB at a rotation check, retains up to seven
rotated copies per filename, compresses them and applies a 14-day maxage
when rotating. No immediate hard global byte limit is implied. Rotation
renames the file; smartd creates the next active file on its next append.
Between rotation and the next sample, use the most recent rotated CSV
(including compressed copies) if its timestamp is still sufficiently fresh.
Do not trigger self-tests, wake standby disks or change the existing
monitoring/notification configuration merely to obtain a sample.

## On-demand profiling

Use the repository's locked Nix inputs, not an unpinned global package install.
For example, from a clean canonical checkout:

```sh
nix shell --inputs-from /home/alex/repos/heim-pc nixpkgs#py-spy nixpkgs#python3Packages.memray nixpkgs#python3
nix shell --inputs-from /home/alex/repos/heim-pc nixpkgs#perf nixpkgs#gdb
```

Profile an owned disposable workload before attaching to a live service.
The verified user-space perf sampling route on this host is
`perf record --no-inherit -F 99 -e cycles:u --call-graph fp --user-callchains -- COMMAND`.
The original unrestricted call-chain attempt failed; do not lower kernel
security settings just to make that invocation work. eBPF remains a separate
privileged diagnostic capability, not a reason to grant arbitrary root access.
For ad hoc browser diagnostics use the system `playwright` command
(nixpkgs `playwright-test`, version of the root lock, currently 1.64.1).
It brings its own pinned browsers via a default `PLAYWRIGHT_BROWSERS_PATH`
and matches the `playwright-core` used by the Grabowski browser worker.
Do not install another Playwright version or browser cache for a one-off
check. Project test suites keep the version of their own lockfile.
It collects isolated traces, CPU samples and heap metrics without a
private browser profile. WebKit from this set is not yet accepted on this
host; keep the verified WebKit route until it is.

## Passive memory flight recorder

Reuse `heim-pc-memory-pressure-snapshot.timer` and its existing one-shot.
The actual persistent Btrfs Grabowski profile enables it; legacy physical
profiles keep their private root-only observer and the VM stays excluded.
It records the most significant processes and Cgroups, memory/PSI and OOM
counters every 30 seconds; history is bounded to 240 samples and 5 MiB. Each record also includes
boot ID and the observed NixOS system closure when available, for correlation
with existing journals and Netdata history.
In the Grabowski profile only, the root-owned directory is group-readable
(0750) and atomic completed JSON files are 0640 for the existing Grabowski
group. Ordinary systemd-user tasks run as `alex` without that privileged
broker group. Native tmpfiles grants `alex` read/search on this evidence
directory and a default read-only ACL inherited by each atomic replacement.
All processes of that local UID can read these bounded diagnostic files;
no new group membership, write access, or broker/process authority is granted.
The files are `/var/lib/heim-pc/memory-pressure/latest.json` and
`history.jsonl`. Existing files receive the inherited ACL at the next natural
recorder write; verify the new samples rather than mutating old files. No command lines, environment, raw logs or dumps are copied.
The existing top 30 Cgroup rows also preserve a bounded memory.stat
breakdown: anonymous memory, file cache, kernel memory, reclaimable and
unreclaimable slab, inactive file pages and shared memory. These kernel
counters overlap and must not be summed; kernel includes slab and file
includes shmem. The breakdown is sampled after ranking and is not an
atomic accounting identity with memory.current. Missing fields are omitted
and each breakdown is marked complete, partial or unavailable. Older
samples without this optional field remain valid. A high Cgroup total
alone is not evidence of an application leak. The existing byte cap may
retain fewer than 240 samples when the additional counters make individual
samples larger; the sample interval and both limits stay unchanged.

Treat missing data or incomplete observations as unknown, not healthy.
After a coordinated rollout, verify the timer is active, the last two samples
advance, and a normal systemd-user Grabowski task can read but cannot write
the directory or files. Verify it still has no `grabowski` supplementary group
or access to the privileged broker socket.
The independent passive observer is not the mutation-capable memory guard.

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
