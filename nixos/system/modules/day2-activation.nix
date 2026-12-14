{ config, lib, pkgs, ... }:
let
  cfg = config.heimPc.day2Activation;
  managedNixSource = ../../../scripts/managed_nix.py;
  executorSource = ../../../scripts/nixos_day2_activation.py;
  deploymentContractSource = ../../deployment/contract-v1.json;
  persistentPromotionContractSource = ../../deployment/persistent-promotion-v2.json;
  runtimeExecutorContractSource = ../../deployment/runtime-executor-v1.json;
  # Declare what this exact target was evaluated with, not the state of
  # running hardware. The existing lock and trust contract remain authorities;
  # a source revision binds the selected module graph and non-flake pins.
  releaseInputs = {
    source_revision = config.system.configurationRevision;
    lock_sha256 = builtins.hashFile "sha256" ../../../flake.lock;
    trust_contract_sha256 = builtins.hashFile "sha256" ../../production/trust-contract-v1.json;
    nix_package = toString config.nix.package;
    nix_version = lib.getVersion config.nix.package;
    nixos_version = config.system.nixos.version;
    system = pkgs.stdenv.hostPlatform.system;
    experimental_features = config.nix.settings.experimental-features or null;
  };
  buildMetadata = {
    schema_version = 1;
    kind = "heim_pc.nixos_build_metadata";
    source_revision = releaseInputs.source_revision;
    lock_sha256 = releaseInputs.lock_sha256;
    control_release_inputs = releaseInputs;
    control_release_set = {
      id = "nixos-executor-2026";
      digest = builtins.hashString "sha256" (builtins.toJSON releaseInputs);
    };
    # Use actual NixOS option names, rather than a second hardware taxonomy.
    # These are declarations, not live capability or readiness observations.
    declared_capabilities = {
      "heimPc.day2Activation.enable" = cfg.enable;
      "heimPc.grabowskiProduction.enable" =
        lib.attrByPath [ "heimPc" "grabowskiProduction" "enable" ] null config;
      "services.openssh.enable" = config.services.openssh.enable;
      "services.tailscale.enable" = config.services.tailscale.enable;
      "services.pipewire.enable" = config.services.pipewire.enable;
      "boot.loader.systemd-boot.enable" = config.boot.loader.systemd-boot.enable;
      "virtualisation.podman.enable" = config.virtualisation.podman.enable;
      "virtualisation.docker.enable" = config.virtualisation.docker.enable;
      "services.xserver.videoDrivers" = config.services.xserver.videoDrivers;
    };
    activation_authorized = false;
  };
  bundle = pkgs.runCommand "heim-pc-nixos-day2-activation-executor" {
    nativeBuildInputs = [ pkgs.makeWrapper ];
  } ''
    set -eu
    bundle_root="$out/libexec/heim-pc-nixos-day2"
    mkdir -p "$bundle_root/scripts" "$bundle_root/nixos/deployment" "$out/bin"
    cp ${managedNixSource} "$bundle_root/scripts/managed_nix.py"
    cp ${executorSource} "$bundle_root/scripts/nixos_day2_activation.py"
    cp ${deploymentContractSource} "$bundle_root/nixos/deployment/contract-v1.json"
    cp ${persistentPromotionContractSource} "$bundle_root/nixos/deployment/persistent-promotion-v2.json"
    cp ${runtimeExecutorContractSource} "$bundle_root/nixos/deployment/runtime-executor-v1.json"
    chmod 0555 "$bundle_root/scripts/managed_nix.py" "$bundle_root/scripts/nixos_day2_activation.py"
    chmod 0444 "$bundle_root/nixos/deployment/"*.json
    makeWrapper ${pkgs.python3}/bin/python3 "$out/bin/heim-pc-nixos-activation-executor" \
      --add-flags "-I" \
      --add-flags "$bundle_root/scripts/nixos_day2_activation.py"
  '';
  # Preparation is deliberately separate from the privileged executor.
  # These Python modules are imported only; no installer or build CLI is
  # exposed by this package and no service or broker grant is added.
  preparation = pkgs.runCommand "heim-pc-nixos-day2-preparation" {
    nativeBuildInputs = [ pkgs.makeWrapper ];
  } ''
    set -eu
    bundle_root="$out/libexec/heim-pc-nixos-day2"
    mkdir -p "$bundle_root/scripts" "$bundle_root/nixos/deployment" "$out/bin"
    cp ${managedNixSource} "$bundle_root/scripts/managed_nix.py"
    cp ${executorSource} "$bundle_root/scripts/nixos_day2_activation.py"
    cp ${../../../scripts/nixos_day2_dispatch.py} "$bundle_root/scripts/nixos_day2_dispatch.py"
    cp ${../../../scripts/nixos_day2_provenance.py} "$bundle_root/scripts/nixos_day2_provenance.py"
    cp ${../../../scripts/managed_build.py} "$bundle_root/scripts/managed_build.py"
    cp ${../../../scripts/storage_inventory.py} "$bundle_root/scripts/storage_inventory.py"
    cp ${../../../scripts/nixos_production_install.py} "$bundle_root/scripts/nixos_production_install.py"
    cp ${../../../scripts/nixos_production_identity.py} "$bundle_root/scripts/nixos_production_identity.py"
    cp ${../../../scripts/nixos_historical_reproducibility.py} "$bundle_root/scripts/nixos_historical_reproducibility.py"
    cp ${../../../scripts/nixos_pre_cutover_readiness.py} "$bundle_root/scripts/nixos_pre_cutover_readiness.py"
    cp ${deploymentContractSource} "$bundle_root/nixos/deployment/contract-v1.json"
    cp ${persistentPromotionContractSource} "$bundle_root/nixos/deployment/persistent-promotion-v2.json"
    cp ${runtimeExecutorContractSource} "$bundle_root/nixos/deployment/runtime-executor-v1.json"
    chmod 0444 "$bundle_root/scripts/"*.py "$bundle_root/nixos/deployment/"*.json
    makeWrapper ${pkgs.python3}/bin/python3 "$out/bin/heim-pc-nixos-day2-prepare" \
      --add-flags "-I -B" \
      --add-flags "$bundle_root/scripts/nixos_day2_dispatch.py"
    # Verify the actual installed wrapper imports every dependency and
    # fails closed before provenance lookup for malformed input.
    for mode in dispatch observation; do
      args=()
      if [ "$mode" = observation ]; then args=(prepare-observation); fi
      rc=0
      printf '{}' | "$out/bin/heim-pc-nixos-day2-prepare" "''${args[@]}" >stdout 2>stderr || rc=$?
      if [ "$rc" != 1 ] || [ -s stdout ] || ! grep -Fx 'Day2 dispatch not prepared (ProvenanceError)' stderr; then
        cat stderr >&2
        echo "Day2 preparation package check failed: $mode ($rc)" >&2
        exit 1
      fi
    done
  '';
in
{
  options.heimPc.day2Activation = {
    enable = lib.mkEnableOption
      "narrow closure-bound NixOS Day-2 activation executor";
    autoPromotion.enable = lib.mkEnableOption
      "owner opt-in for automatic promotion of an independently accepted exact Day2 testboot";
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ bundle preparation ];

    environment.etc."heim-pc/nixos-day2-runtime-executor-contract.json".source =
      runtimeExecutorContractSource;

    environment.etc."heim-pc/nixos-day2-build-metadata.json".text =
      builtins.toJSON buildMetadata;

    # This is immutable, root-owned consent, not a promotion request or a
    # credential. Both the already Approved closure and the tested closure
    # must contain it; the first opt-in release still needs normal owner
    # promotion. Disabling the option in either closure prevents automatic
    # promotion. The existing Rootbroker, exact stage, functional acceptance,
    # recovery and lease checks remain authoritative.
    environment.etc."heim-pc/native-day2-auto-promotion-v1.json" =
      lib.mkIf cfg.autoPromotion.enable {
        text = builtins.toJSON {
          kind = "heim_pc.native_day2_auto_promotion";
          schema_version = 1;
          target = "host:heim-pc";
          enabled = true;
        };
      };

    # These directories are intentionally root-only. The executor can stage
    # exact hash-bound request bundles within the existing privileged scope.
    # This module grants no root authority and exposes no broad root command.
    # Each execution must be launched externally in the exact transient
    # system scope required by runtime-executor-v1; the executor verifies that
    # cgroup boundary before taking the activation lock and proves peer
    # quiescence after each mutating child cleanup before recovery can proceed.
    systemd.tmpfiles.rules = [
      "d /run/heim-pc/nixos-activation 0700 root root -"
      "d /run/heim-pc/nixos-activation/requests 0700 root root -"
      "d /nix/var/nix/gcroots/heim-pc-day2 0700 root root -"
    ];
  };
}
