{ config, lib, pkgs, ... }:
{
  config = lib.mkIf config.heimPc.grabowskiProduction.enable {
    # As with memory-pressure evidence, keep the rootbroker group service-only.
    # The named-user ACL permits reading bounded incident summaries, not writing.
    systemd.tmpfiles.rules = [
      "d /var/lib/heim-pc/incidents 0750 root grabowski -"
      "a+ /var/lib/heim-pc/incidents - - - - u:alex:r-x,d:u:alex:r--"
    ];
    systemd.services.heim-pc-incident-recorder = {
      description = "Preserve bounded systemd failure context";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.python3}/bin/python3 -I -B ${../../../scripts/incident_recorder.py} --journalctl ${pkgs.systemd}/bin/journalctl --uid ${toString config.users.users.alex.uid}";
        User = "root";
        Group = "grabowski";
        StateDirectory = "heim-pc/incidents";
        StateDirectoryMode = "0750";
        UMask = "0077";
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        MemoryMax = "128M";
        TimeoutStartSec = "25s";
        Nice = 10;
        IOSchedulingClass = "idle";
      };
    };
    systemd.timers.heim-pc-incident-recorder = {
      description = "Preserve systemd failure context every minute";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "75s";
        OnUnitInactiveSec = "60s";
        AccuracySec = "5s";
        Unit = "heim-pc-incident-recorder.service";
      };
    };
  };
}
