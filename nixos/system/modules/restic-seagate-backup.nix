{ config, lib, pkgs, ... }:
let
  localBackup = config.services.restic.backups."heim-pc";
in
{
  imports = [ ./commonthing-recovery-service.nix ];
  # The Seagate host boots without the external backup disk. The mount is
  # mounted on demand and released after idle; a missing disk must never
  # redirect backups into the root filesystem.
  fileSystems."/var/lib/heim-pc-backup" = {
    device = "/dev/disk/by-uuid/9b626294-7913-4be0-88fa-96b314e96ee5";
    fsType = "ext4";
    options = [
      "nofail"
      "x-systemd.automount"
      "x-systemd.idle-timeout=60s"
      "nosuid"
      "nodev"
      "noexec"
      "noatime"
      "x-systemd.device-timeout=15s"
    ];
  };

  environment.systemPackages = [ pkgs.restic ];

  # NixOS' own Restic service replaces Pop's session-bound backup runner.
  # Credentials remain root-owned on @persist and never enter the Nix store.
  services.restic.backups."heim-pc" = {
    repository = "/var/lib/heim-pc-backup/restic/heim-pc";
    passwordFile = "/persist/secrets/restic/heim-pc-password";
    # Preserve enrolled VPN identity, network state and host recovery metadata.
    # Do not include systemd coredumps or disposable root caches.
    paths = [
      "/home/alex" "/persist" "/etc"
      "/var/lib/tailscale" "/var/lib/NetworkManager"
      "/var/lib/nixos" "/var/lib/grabowski"
    ];
    extraBackupArgs = [
      "--host=heim-pc-nixos"
      "--tag=nixos-seagate"
      # The last snapshot contains a CACHEDIR.TAG build cache (4.2 GiB live).
      # Only tagged, regenerable caches are skipped; untagged data is kept.
      "--exclude-caches"
      # A concurrent verified Restic repository check can hold the exclusive lock.
      # Without a bounded wait the 19:30 backup fails immediately with code 11.
      "--retry-lock=6h"
      "--exclude-file=/persist/secrets/restic/heim-pc-excludes"
      # XRDP drive redirection can be a user-only FUSE mount that root cannot
      # stat. Never turn one unreadable transient session mount into backup
      # exit 3; exclude only this path, not the rest of /home/alex.
      # A private exclude file may contain negations, so this hard rule
      # must follow it. The plaintext-dump rule must remain LAST.
      "--exclude-file=${pkgs.writeText "heim-pc-restic-hard-xrdp-excludes" "/home/alex/thinclient_drives\n"}"
      # Restic must not scan Ollama's disposable, disappearing download parts.
      # Preserve completed model blobs and every other home file; do not ignore errors.
      # Hard exclusion follows private negations; plaintext exclusion stays LAST.
      "--exclude-file=${pkgs.writeText "heim-pc-restic-hard-ollama-partials" "/home/alex/.local/share/heimgewebe/assist/ollama/models/blobs/*-partial-*\n"}"
      # Google Drive is a user-only FUSE mount, not local authoritative data.
      # Keep the OAuth config and pending VFS cache subject to normal home policy.
      "--exclude-file=${pkgs.writeText "heim-pc-restic-hard-gdrive-excludes" "/home/alex/GDrive\n"}"
      # Even a dump created after backupPrepareCommand must never enter Restic.
      # The owner-private exclude file can contain negations; this immutable
      # rule therefore comes LAST and protects the snapshot itself.
      "--exclude-file=${pkgs.writeText "heim-pc-restic-hard-plaintext-excludes" "**/*.sql.gz\n"}"
    ];
    # stat(2) triggers the automount; never back up to an empty host path.
    backupPrepareCommand = ''
      test -f /var/lib/heim-pc-backup/restic/heim-pc/config
    '';
    timerConfig = {
      # Two daily opportunities leave margin below the 24h recovery-freshness
      # threshold even with the bounded randomized trigger delay.
      OnCalendar = "*-*-* 07,19:30:00";
      Persistent = true;
      RandomizedDelaySec = "10m";
    };
    initialize = false;
    pruneOpts = [ ];
    inhibitsSleep = true;
  };

  systemd.services."restic-backups-heim-pc" = {
    unitConfig.RequiresMountsFor = [ "/var/lib/heim-pc-backup" ];
    serviceConfig.TimeoutStartSec = "0";
  };

  systemd.services."heim-pc-familiengewebe-backup" = {
    description = "Encrypted off-host Familiengewebe backup";
    # The persistent timer can catch up immediately after boot. Order only
    # the remote job after networking and the existing Tailnet daemon.
    wants = [ "network-online.target" ];
    after = [ "network-online.target" "tailscaled.service" ];
    unitConfig.RequiresMountsFor = [ "/var/lib/heim-pc-backup" "/persist" ];
    path = [ pkgs.restic pkgs.openssh pkgs.util-linux pkgs.coreutils ];
    environment = {
      RESTIC_REPOSITORY = localBackup.repository;
      RESTIC_PASSWORD_FILE = localBackup.passwordFile;
      RESTIC_CACHE_DIR = "/var/cache/heim-pc-familiengewebe-backup";
    };
    serviceConfig = {
      Type = "oneshot";
      User = "root";
      CacheDirectory = "heim-pc-familiengewebe-backup";
      CacheDirectoryMode = "0700";
      UMask = "0077";
      TimeoutStartSec = "2h";
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ProtectHome = "read-only";
      ReadWritePaths = [ "/var/lib/heim-pc-backup" ];
    };
    script = ''
      exec ${pkgs.systemd}/bin/systemd-inhibit --mode=block --what=sleep --why="Familiengewebe backup" \
        ${pkgs.bash}/bin/bash ${./familiengewebe-restic-backup.sh}
    '';
  };

  # A timer does not restart an already-active unit. A long-running local
  # backup must therefore not suppress the next off-host backup opportunity.
  # Reuse the native schedule, not the other service's activation lifecycle.
  systemd.timers."heim-pc-familiengewebe-backup" = {
    wantedBy = [ "timers.target" ];
    timerConfig = localBackup.timerConfig;
  };

  # Keep the twice-daily backup fast. The older Pop!_OS snapshots share
  # this repository, so retention selects ONLY the Seagate NixOS host/tag.
  # Weekly pruning is deliberately separate from the backup timer and never
  # runs Restic's global 'unlock' (which may invalidate another process' lock).
  systemd.services."heim-pc-restic-retention" = {
    description = "Conservative weekly NixOS-only Restic retention";
    unitConfig.RequiresMountsFor = [ "/var/lib/heim-pc-backup" "/persist" ];
    after = [ "restic-backups-heim-pc.service" ];
    path = [ pkgs.restic pkgs.util-linux pkgs.systemd ];
    environment = {
      RESTIC_REPOSITORY = "/var/lib/heim-pc-backup/restic/heim-pc";
      RESTIC_PASSWORD_FILE = "/persist/secrets/restic/heim-pc-password";
      RESTIC_CACHE_DIR = "/var/cache/heim-pc-restic-retention";
    };
    serviceConfig = {
      Type = "oneshot";
      User = "root";
      CacheDirectory = "heim-pc-restic-retention";
      CacheDirectoryMode = "0700";
      # Restic's own exclusive repository lock serializes destructive operations;
      # wait rather than stealing the lock or breaking a concurrent backup.
      TimeoutStartSec = "0";
      CPUWeight = 30;
      IOWeight = 20;
      NoNewPrivileges = true;
      PrivateTmp = true;
      PrivateNetwork = true;
      ProtectSystem = "strict";
      ProtectHome = "read-only";
      ReadWritePaths = [ "/var/lib/heim-pc-backup" ];
    };
    script = ''
      exec ${pkgs.systemd}/bin/systemd-inhibit --mode=block --what=sleep --why="Restic retention" ${pkgs.python3}/bin/python3 -I -B ${./heim-pc-restic-retention.py}
    '';
  };

  systemd.timers."heim-pc-restic-retention" = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "Sun *-*-* 03:30:00";
      Persistent = true;
      RandomizedDelaySec = "30m";
    };
  };

  # No Polkit grant for alex: even a fixed root-owned unit must only be
  # started by the authenticated and tightly scoped Grabowski Rootbroker.

  # Fixed, root-owned restore evidence. The operator can trigger exactly this
  # systemd oneshot, not choose privileged Restic argv or a writable restore dir.
  systemd.services."heim-pc-restic-recovery-probe" = {
    after = [ "restic-backups-heim-pc.service" ];
    description = "Root-owned NixOS Restic restore and repository-integrity proof";
    unitConfig.RequiresMountsFor = [ "/var/lib/heim-pc-backup" "/persist" ];
    serviceConfig = {
      Type = "oneshot";
      User = "root";
      Group = "root";
      ExecStart = "${pkgs.python3}/bin/python3 -I -B ${./heim-pc-restic-recovery-probe.py}";
      # A SIGTERM/SIGKILL or a timeout bypasses the Python exception handler.
      # systemd runs ExecStopPost with the actual result and exit metadata.
      # A normal successful verification keeps the new atomically written proof.
      ExecStopPost = "${pkgs.writeShellScript "heim-pc-restic-revoke-failed-proof" ''
        if [ "$SERVICE_RESULT" != "success" ] ||
           [ "$EXIT_CODE" != "exited" ] ||
           [ "$EXIT_STATUS" != "0" ]; then
          exec ${pkgs.coreutils}/bin/rm -f -- /var/lib/heim-pc-restic-recovery-probe/proof.json /var/lib/heim-pc-restic-recovery-probe/commonthing-artifact-proof.json
        fi
      ''}";
      Environment = [
        "PATH=${lib.makeBinPath [ pkgs.restic pkgs.util-linux pkgs.systemd pkgs.coreutils ]}"
        "LC_ALL=C"
        "RESTIC_CACHE_DIR=/var/cache/heim-pc-restic-recovery-probe"
      ];
      CacheDirectory = "heim-pc-restic-recovery-probe";
      CacheDirectoryMode = "0700";
      StateDirectory = "heim-pc-restic-recovery-probe";
      StateDirectoryMode = "0755";
      UMask = "0022";
      # May wait for a long exclusive Restic lock and read one tenth of the data.
      TimeoutStartSec = "80min";
      NoNewPrivileges = true;
      RestrictSUIDSGID = true;
      RestrictRealtime = true;
      ProtectClock = true;
      ProtectHostname = true;
      ProtectProc = "invisible";
      CapabilityBoundingSet = [
        "CAP_CHOWN" "CAP_DAC_OVERRIDE" "CAP_DAC_READ_SEARCH"
        "CAP_FOWNER" "CAP_FSETID" "CAP_SETUID" "CAP_SETGID"
      ];
      PrivateTmp = true;
      PrivateNetwork = true;
      ProtectSystem = "strict";
      ProtectHome = "read-only";
      ReadWritePaths = [ "/var/lib/heim-pc-backup" "/var/lib/heim-pc-restic-recovery-probe" ];
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectKernelLogs = true;
      ProtectControlGroups = true;
      RestrictNamespaces = true;
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      RestrictAddressFamilies = [ "AF_UNIX" "AF_NETLINK" ];
      SystemCallArchitectures = "native";
    };
  };

  # The existing Grabowski refresh owns the schedule and invokes the
  # root-owned proof once through its fixed broker command. Do not add a
  # second timer or a Requires= dependency that would repeat the heavy check.

}
