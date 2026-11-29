# On-demand profiling

The repository's existing locked Nix inputs provide an opt-in diagnostics
shell; it is not installed into the booted system or the default development
shell. Use a clean, authorized checkout at the intended source revision.

```sh
nix develop --offline --no-write-lock-file .#diagnostics --command py-spy --version
nix develop --offline --no-write-lock-file .#diagnostics --command perf --version
nix develop --offline --no-write-lock-file .#diagnostics --command memray --version
```

If packages are not already available locally, realize the shell through the
normal authorized Nix build/substitution path (remove `--offline` only when
network use is intended). No search of arbitrary Nix-store paths or global
installation is needed. The shell uses the locked nixpkgs `perf` package:
its version need not equal the active kernel release. Verify the intended
events on that kernel. The old linuxPackages.perf alias resolves to perf.

## Selecting a probe

- Python CPU: py-spy record a disposable child process at 49 Hz; use the actual
  application interpreter, not an unrelated Python from the shell.
- CPU counters: perf stat --no-inherit -e cycles:u,instructions:u,task-clock:u
  -- COMMAND; CPU stacks: perf record --no-inherit -F 99 -e cycles:u
  --call-graph fp --user-callchains -- COMMAND.
- Allocation profiling: memray run --aggregate -o FILE SCRIPT; check interpreter
  and dependency compatibility first. The pinned Memray executable's Python
  can differ from the operator runtime; do not silently substitute it for a
  production application interpreter.
- Native debugging: gdb --batch on a disposable workload or core only when
  specifically warranted. Do not retain memory dumps or sensitive arguments.
- bpftrace is available for capability discovery. The shell grants no kernel
  tracing privilege. Unprivileged BPF, ptrace and perf restrictions stay
  intact. Do not launch arbitrary root scripts or change sysctls to make a
  probe succeed. Any privileged eBPF capture requires a separately authorized,
  bounded broker action and runtime proof.

Use bounded tasks with explicit time and memory limits, private temporary
artifacts and minimized summaries. Compare the same workload under comparable
conditions. A cold verification run and a warm in-process cache run are
different experiments. Profiles are evidence about the tested execution,
not proof of a bottleneck in every live request.

## Verification

Run `HEIM_PC_PROFILING_NIX_TEST=1 python3 tests/test_diagnostic_shell.py`
against the locked inputs. Check actual versions from inside the shell and run
a bounded child-process probe; do not infer execution from evaluation alone.
