{ config, lib, pkgs, ... }:
let
  cfg = config.heimPc.memoryPressureSnapshot;
in
{
  options.heimPc.memoryPressureSnapshot = {
    enable = lib.mkEnableOption "bounded passive memory pressure evidence";
    operatorReadable = lib.mkEnableOption "read-only access for the existing Grabowski group";
  };
  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = !cfg.operatorReadable || (
        builtins.hasAttr "grabowski" config.users.groups
        && builtins.hasAttr "alex" config.users.users
      );
      message = "Memory-pressure snapshot operator access requires the existing Grabowski group and alex user";
    }];
    # Persistent user tasks run as alex without the privileged broker group.
    # Grant only read/search on this bounded evidence directory. Default ACLs
    # survive the recorder's atomic replacement and final 0640 mode.
    systemd.tmpfiles.rules = lib.optionals cfg.operatorReadable [
      "d /var/lib/heim-pc/memory-pressure 0750 root grabowski -"
      "a+ /var/lib/heim-pc/memory-pressure - - - - u:alex:r-x,d:u:alex:r--"
    ];
    systemd.services.heim-pc-memory-pressure-snapshot = {
      description = "Collect bounded Heim-PC memory pressure evidence";
      serviceConfig = {
        Type = "oneshot";
        ExecStart =
          "${pkgs.python3}/bin/python3 ${../../../scripts/memory_pressure_snapshot.py}"
          + lib.optionalString cfg.operatorReadable " --operator-readable";
        User = "root";
        Group = if cfg.operatorReadable then "grabowski" else "root";
        StateDirectory = "heim-pc/memory-pressure";
        StateDirectoryMode = if cfg.operatorReadable then "0750" else "0700";
        UMask = "0077";
        NoNewPrivileges = true;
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
        ReadWritePaths = [ "/var/lib/heim-pc/memory-pressure" ];
        MemoryMax = "128M";
        TimeoutStartSec = "20s";
        Nice = 10;
        IOSchedulingClass = "idle";
      };
    };
    systemd.timers.heim-pc-memory-pressure-snapshot = {
      description = "Collect Heim-PC memory pressure evidence every 30 seconds";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "30s";
        OnUnitActiveSec = "30s";
        AccuracySec = "2s";
        Unit = "heim-pc-memory-pressure-snapshot.service";
      };
    };
  };
}
