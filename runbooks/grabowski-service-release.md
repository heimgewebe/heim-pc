# Grabowski independent service release — VM proof only

The production NixOS module continues to admit only its exact canonical
operator/broker derivations. The source pin updater and managed NixOS rollout
remain the production path. This optional proof changes neither authority nor
production activation.

## Decision boundary

The previous actual VM receipts proved switching compatible packages without
replacing the broker or generation (35.57 s), and generator-based selection
across a reboot (69.63 s). These durations include VM boot/shutdown, not
package build or a measured productive rollout.

The fixture uses two explicitly supplied immutable compatible packages, the
existing synthetic fixed-read broker policy, actual MCP and native identity,
two systemd managers, and a root-owned marker in the disposable guest. The
root-owned marker is NOT a production admission mechanism.

Adding a new release to a generation-owned catalog still requires changing
that generation. A dynamic catalog would need an existing authorized
publication and activation contract, independently authenticated release and
compatibility evidence, retained GC roots, coherent system/user service and
timer quiescence, interruption recovery, schema/ingress convergence and real
external reachability acceptance.

The merged source-pin updater (#523) already removes manual pin-editing
overhead. Measure end-to-end ordinary release cost against that path before
adding a second controller or persistent mutable authority. Prefer the
simpler native rollout if independent release admission and mixed-version
recovery do not show a net benefit. Keep the existing production invariant.

## Reproduction

The optional argument serviceReleaseCandidate on the existing
nixos/system/tests/grabowski-headless-systemd.nix test accepts an exact,
independently built compatible predecessor operator derivation or an existing
immutable store path referenced by builtins.storePath. Use the same locked
Nixpkgs as the baseline. Both package closures are included by Nix in the
test VM; arbitrary package admission and GC retention beyond that VM closure
are not tested. With the optional argument omitted, the normal headless
proof does not install these generators. Use the existing isolated KVM
test harness and synthetic broker policy, not production paths.
