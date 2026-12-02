{
  description = "Isolated heim-pc-as-code prototype for NixOS 26.05";

  # Root flake.lock is authoritative. The nested lock is generated with
  # scripts/ci/check_flake_lock.py --sync; outputs reject any projection drift.
  # Flake metadata and inputs are literal; only outputs may evaluate imports.
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    microvm = {
      url = "github:microvm-nix/microvm.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nixer.url = "github:heimgewebe/nixer/b229f81de906cc28b3e9cf8d29bf757232b6ed97";
    nabu = {
      url = "github:heimgewebe/nabu/bf8ddefb5cfce9e51019b51c3336c2d30eebb693";
      flake = false;
    };
  };

  outputs = inputs@{ self, nixpkgs, microvm, nixer, nabu }:
    (import ./nixos/system/flake.nix).outputs inputs;
}
