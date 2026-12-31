{ config, lib, pkgs, ... }:

# Restore the canonical cross-device workspace from the pre-NixOS host.
# The OAuth configuration is mutable user data, never a Nix store input.
let
  keepassDriveId = "%h/.config/heimgewebe/keepass-drive-guard.id";
in
{
  config = lib.mkIf config.heimPc.desktop.enable {
    users.users.alex.packages = [ pkgs.rclone ];

    systemd.user.services.google-drive-rclone = {
      description = "Google Drive shared workspace (rclone)";
      wantedBy = [ "default.target" ];
      unitConfig = {
        ConditionUser = "alex";
        ConditionPathExists = "%h/.config/rclone/rclone.conf";
      };
      serviceConfig = {
        Type = "notify";
        UMask = "0077";
        # NixOS provides privileged FUSE helpers via its wrapper directory.
        Environment = "PATH=/run/wrappers/bin:${lib.makeBinPath [ pkgs.coreutils pkgs.fuse3 ]}";
        ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p %h/GDrive";
        ExecStart = lib.concatStringsSep " " [
          "${pkgs.rclone}/bin/rclone mount gdrive: %h/GDrive"
          "--config %h/.config/rclone/rclone.conf"
          "--cache-dir %h/.cache/rclone"
          "--vfs-cache-mode full"
          "--vfs-cache-max-size 20G"
          "--vfs-cache-min-free-space 10G"
          "--vfs-cache-max-age 24h"
        ];
        Restart = "on-failure";
        RestartSec = "60s";
        TimeoutStartSec = "120s";
        TimeoutStopSec = "120s";
      };
    };

    systemd.user.services.keepass-drive-guard = {
      description = "Verify and back up the KeePass daily Drive vault";
      path = [ pkgs.rclone pkgs.openssh ];
      unitConfig.ConditionUser = "alex";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.python3}/bin/python3 -I ${../../../scripts/keepass_drive_guard.py} ${keepassDriveId} %h/.config/rclone/rclone.conf";
        UMask = "0077";
        StateDirectory = "keepass-drive-guard";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "keepass-drive-guard";
        RuntimeDirectoryMode = "0700";
        LimitCORE = 0;
        LimitFSIZE = "16M";
        TimeoutStartSec = "120s";
      };
    };

    systemd.user.timers.keepass-drive-guard = {
      description = "Check the KeePass daily Drive vault every five minutes";
      wantedBy = [ "timers.target" ];
      unitConfig = {
        ConditionUser = "alex";
        ConditionPathExists = keepassDriveId;
      };
      timerConfig = {
        OnCalendar = "*:0/5";
        AccuracySec = "30s";
      };
    };
  };
}
