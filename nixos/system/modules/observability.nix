{ config, lib, options, pkgs, ... }:
let
  persistentBtrfs = builtins.hasAttr "/persist" config.fileSystems
    && config.fileSystems."/persist".fsType == "btrfs";
  # Reuse the already privileged smartd (7.5 supports NVMe attribute logs).
  # No new device ioctl authority, polling process, or user group membership.
  smartExport = persistentBtrfs && config.services.smartd.enable
    && builtins.hasAttr "grabowski" config.users.groups;
  smartLogDir = "/var/log/heim-pc-smartd";
  journalLimits = {
    # At the observed user-journal volume, 1 GiB retained only two days of
    # history, losing kernel evidence needed for storage-error diagnosis.
    # Preserve the 30-day target on the large persistent production volume
    # without reserving disk space or expanding the small ext4 prototype.
    SystemMaxUse = if persistentBtrfs then "16G" else "1G";
    MaxRetentionSec = "30day";
  };
in
{
  imports = [ ./heim-pc-memory-pressure-snapshot.nix ];
  heimPc.memoryPressureSnapshot.enable = lib.mkDefault (
    persistentBtrfs && builtins.hasAttr "grabowski" config.users.groups
  );
  heimPc.memoryPressureSnapshot.operatorReadable = lib.mkDefault (
    persistentBtrfs && builtins.hasAttr "grabowski" config.users.groups
  );
  environment.systemPackages = [ pkgs.btop ] ++ lib.optionals persistentBtrfs (with pkgs; [
    # Baseline diagnostics: executable tools only, no additional daemon,
    # listener, capabilities or privilege changes.
    smartmontools nvme-cli lm_sensors pciutils usbutils dmidecode
    sysstat lsof psmisc smem
    mtr iperf3 tcpdump bind.dnsutils openssl
    hyperfine nix-diff nvd nix-output-monitor
    sqlite
    # Frequently used operator probes; heavier profilers remain on-demand.
    ethtool skopeo duckdb
    drm_info vulkan-tools mesa-demos wayland-utils
    # One Playwright for diagnostics: the root nixpkgs pin (1.64.1, the same
    # playwright-core the Grabowski worker imports). Its wrapper only sets a
    # default PLAYWRIGHT_BROWSERS_PATH, so project lockfiles stay untouched.
    playwright-test
  ]);

  # smartd appends native per-device attributes at its existing check interval.
  # The setgid directory and daemon umask keep root-owned logs readable only
  # by the existing operator group. Ordinary user tasks remain excluded.
  services.smartd.extraOptions = lib.mkIf smartExport [
    "--attributelog=${smartLogDir}/"
  ];
  systemd.services.smartd.serviceConfig.UMask = lib.mkIf smartExport "0027";
  systemd.tmpfiles.rules = lib.optionals smartExport [
    "d ${smartLogDir} 2750 root grabowski -"
  ];
  services.logrotate.settings.heim-pc-smartd = lib.mkIf smartExport {
    files = "${smartLogDir}/*.csv";
    frequency = "daily";
    rotate = 7;
    maxsize = "1M";
    maxage = 14;
    missingok = true;
    notifempty = true;
    compress = true;
    # smartd opens the path for each append; do not copy/truncate a writer's
    # file or synthesize an empty current sample during rotation.
    create = false;
  };

  # Scrub checks the complete Btrfs volume, independently of its subvolumes.
  # The ext4 prototype/VM must not schedule a nonexistent Btrfs mount.
  services.btrfs.autoScrub = lib.mkIf persistentBtrfs {
    enable = true;
    fileSystems = [ "/persist" ];
    interval = "monthly";
  };

  # NixOS 26.11 replaces extraConfig with RFC42-style settings.Journal.
  # Keep the exact values on 26.05 without changing the running generation.
  services.journald =
    if options.services.journald ? settings then {
      settings.Journal = journalLimits;
    } else {
      extraConfig = "SystemMaxUse=${journalLimits.SystemMaxUse}\nMaxRetentionSec=${journalLimits.MaxRetentionSec}";
    };
}
