{ config, lib, pkgs, ... }:
{
  config = lib.mkIf config.heimPc.desktop.enable {
    # KRFB 26.08 supports password-less monitor creation without initializing
    # a VNC listener. No custom package, password or user-profile pin needed.
    systemd.user.services.ipad-virtual-monitor = {
      description = "iPad virtual monitor 2360x1640 (KDE Wayland, local only)";
      wantedBy = [ "graphical-session.target" ];
      # KWin's bus name can precede usable KScreen output enumeration.
      after = [ "plasma-kwin_wayland.service" "plasma-workspace.target" ];
      partOf = [ "graphical-session.target" ];
      unitConfig.ConditionUser = "alex";
      serviceConfig = {
        Type = "simple";
        Environment = [ "QT_QPA_PLATFORM=wayland" ];
        ExecCondition = "${pkgs.python3}/bin/python3 ${./ipad-virtual-monitor-guard.py} ${pkgs.kdePackages.libkscreen}/bin/kscreen-doctor";
        ExecStart = "${pkgs.kdePackages.krfb}/bin/krfb-virtualmonitor --resolution 2360x1640 --name iPadRemote --scale 1 --port -1";
        # KWin can retain an output after the helper exits. Do not duplicate it
        # through a restart loop, which has previously caused black frames.
        Restart = "no";
        TimeoutStartSec = "45s";
      };
    };
  };
}
