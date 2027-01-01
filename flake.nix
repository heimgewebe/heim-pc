{
  description = "Isolated heim-pc-as-code prototype for NixOS 26.05";

  # Root flake.lock is authoritative. The nested lock is generated with
  # scripts/ci/check_flake_lock.py --sync; outputs reject any projection drift.
  # Flake metadata and inputs are literal; only outputs may evaluate imports.
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    microvm = {
      url = "github:microvm-nix/microvm.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nixer.url = "github:heimgewebe/nixer/6775fa537c3add8a1006d9269429011f685d46da";
    nabu = {
      url = "github:heimgewebe/nabu/bc5b7098df9673be8feed3a28b358b880626407e";
      flake = false;
    };
  };

  outputs = inputs@{ self, nixpkgs, microvm, nixer, nabu }:
    (import ./nixos/system/flake.nix).outputs inputs;
}
