{ config, lib, pkgs, ... }:
let
  cfg = config.heimPc.desktop;
  rustdesk151AppDir = import ./rustdesk151-appdir.nix { inherit pkgs; };
  rustdeskGrantSync = import ./rustdesk-screen-grant-package.nix { inherit pkgs; };
  # DrKonqi 6.6.6's startup --pickup stays idle when stale crash metadata
  # has no retained core file. Quit when the journal replay reaches EOF.
  drkonqiPickup = pkgs.kdePackages.drkonqi.overrideAttrs (old: {
    patches = (old.patches or []) ++ [
      ./patches/drkonqi-6.6.6-pickup-at-log-end.patch
    ];
  });
in {
  imports = [ ./google-drive.nix ./ipad-virtual-monitor.nix ./browser-release.nix ];
  options.heimPc.desktop.enable = lib.mkEnableOption "KDE Plasma/Wayland workstation profile";
  config = lib.mkIf cfg.enable {
    heimPc.browserRelease.enable = true;
    services.xserver.enable = true;
    services.displayManager.sddm.enable = true;
    services.displayManager.sddm.wayland.enable = true;

    # The real alex KDE/Wayland session must exist after unattended reboot
    # so the current desktop remains reachable through the native KRDP service.
    # SDDM autologin is local-only; remote RDP is still bound to Tailscale.
    services.displayManager.autoLogin.enable = true;
    services.displayManager.autoLogin.user = "alex";
    services.displayManager.sddm.settings.Autologin.Relogin = true;
    services.desktopManager.plasma6.enable = true;

    # GNOME !121 returns a D-Bus error when a property reader's session is gone.
    nixpkgs.overlays = lib.mkDefault [
      (_final: prev: {
        gnome-keyring = prev.gnome-keyring.overrideAttrs (old: {
          patches = (old.patches or []) ++ [
            ./patches/gnome-keyring-50.0-property-session-error.patch
          ];
        });
      })
    ];

    # Native USB pairing and read-only AFC media imports (iOS trust required).
    services.usbmuxd.enable = true;
    environment.systemPackages = [ pkgs.libimobiledevice pkgs.ifuse ];

    # Host-side desktop entry only: the existing infra release owns the CLI.
    # Install only for the account owning the cockpit and its tmux sessions.
    users.users.alex.packages = [
      pkgs.keepassxc
      config.heimPc.browserRelease.launcherPackage
      (pkgs.writeTextDir "share/applications/ssh-cockpit.desktop"
        (builtins.readFile ./ssh-cockpit.desktop))
    ];

    # Plasma enables the KDE native host, but Chrome only receives its manifest
    # when the Chromium-based browser policy module is enabled as well.
    programs.chromium.enable = true;
    # Auto-install Plasma Integration while retaining the user's ability to
    # disable it. Unlike programs.chromium.extensions this is not force-installed.
    programs.chromium.extraOpts.ExtensionSettings."cimiefiiaegbelhefglklhhakcgmhkai" = {
      installation_mode = "normal_installed";
      update_url = "https://clients2.google.com/service/update2/crx";
    };

    # The local dual-monitor workstation remains Plasma/Wayland.
    # Xfce supplies a lightweight, independent X11 session for iPad XRDP.
    services.xserver.desktopManager.xfce.enable = true;

    # The XFCE package also exports a GNOME Polkit autostart entry into the
    # Plasma session, where a native KDE agent already handles authentication.
    # Override only that desktop entry through /etc/xdg (higher XDG priority),
    # retaining the upstream executable and all non-KDE session behavior.
    environment.etc."xdg/autostart/polkit-gnome-authentication-agent-1.desktop".source =
      pkgs.runCommand "polkit-gnome-autostart-exclude-kde.desktop" {} ''
        substitute ${pkgs.polkit_gnome}/etc/xdg/autostart/polkit-gnome-authentication-agent-1.desktop "$out" \
          --replace-fail '#OnlyShowIn=GNOME;XFCE;Unity;' 'NotShowIn=KDE;'
      '';
    services.displayManager.defaultSession = "plasma";

    # A separate UID is required: concurrent graphical sessions of the same
    # systemd user share the session bus, clipboard services, and focus state.
    # Never put a password into this public NixOS source or the Nix store.
    users.users.ander = {
      isNormalUser = true;
      uid = 1001;
      description = "Independent remote desktop (ander)";
      packages = [ config.heimPc.browserRelease.launcherPackage ];
    };

    # Retain the active Gen19 XRDP password-login KWallet unlock.
    security.pam.services.xrdp-sesman.kwallet = lib.mkIf config.services.xrdp.enable {
      enable = true;
      forceRun = true;
    };

    # Alex's standalone XRDP fallback must not compete with his live
    # Wayland session for shared user services. Concurrent remote control of
    # the real alex desktop uses KRDP instead. Plasma releases without an X11
    # session use the already installed Xfce session for standalone login.
    # The separate ander account keeps its independent Xfce desktop.
    # Do not expose RDP outside the Tailscale overlay network.
    services.xrdp = lib.mkIf config.services.tailscale.enable {
      enable = true;
      defaultWindowManager = "${pkgs.writeShellScript "xrdp-window-manager-by-user" ''
        if [ "$(${pkgs.coreutils}/bin/id -un)" = alex ]; then
          if [ -S "/run/user/$(${pkgs.coreutils}/bin/id -u)/wayland-0" ]; then
            printf '%s\n' 'XRDP standalone session unavailable while alex Wayland is active; use KRDP for the live desktop.' >&2
            exit 1
          fi
          if [ -x ${pkgs.kdePackages.plasma-workspace}/bin/startplasma-x11 ]; then
            exec ${pkgs.kdePackages.plasma-workspace}/bin/startplasma-x11
          fi
        fi
        exec ${pkgs.xfce4-session}/bin/startxfce4
      ''}";
      openFirewall = false;
    };
    networking.firewall.interfaces."tailscale0".allowedTCPPorts =
      lib.optionals config.services.tailscale.enable [ 3389 ];

    # Root RustDesk owns its one Wayland UID1000 --server child.
    # The AppImage is hash-verified, with the native PipeWire/GStreamer
    # plugin set, safe AppRun hook, NixOS loginctl and a limited UID drop.
    # The old per-user rustdesk-session.service must not be enabled.
    systemd.services.rustdesk-host = {
      description = "RustDesk 1.5.4 host helper for KDE Wayland";
      wantedBy = [ "multi-user.target" ];
      conflicts = [ "rustdesk-host-test.service" ];
      after = [ "network.target" ];
      serviceConfig = {
        Type = "exec";
        ExecStart = "${pkgs.appimage-run}/bin/appimage-run -w ${rustdesk151AppDir} -- --service";
        # Keep each PipeWire capture stream on its own independent connection.
        Environment = [ "RUSTDESK_PIPEWIRE_SYSTEM_SOCKET=1" ];
        Restart = "on-failure";
        RestartSec = "3s";
      };
    };

    # RustDesk ScreenCast restoration must survive DP-1 hotplug. This is a
    # session-scoped watcher, not an additional RustDesk server.
    systemd.user.services.rustdesk-screen-grant-sync = {
      description = "Keep RustDesk ScreenCast grant aligned to KDE Wayland outputs";
      # kscreen-doctor is launched by QProcess and systemd's user PATH is minimal.
      path = [ pkgs.kdePackages.libkscreen ];
      wantedBy = [ "graphical-session.target" ];
      after = [ "plasma-kwin_wayland.service" ];
      partOf = [ "graphical-session.target" ];
      unitConfig.ConditionUser = "alex";
      serviceConfig = {
        Type = "simple";
        ExecStart = "${rustdeskGrantSync}/bin/rustdesk-kde-screen-grant-sync --watch";
        Environment = [
          "QT_QPA_PLATFORM=wayland"
          "QT_QPA_PLATFORM_PLUGIN_PATH=${pkgs.qt6.qtwayland}/lib/qt-6/plugins/platforms"
          # Inherit WAYLAND_DISPLAY from the current Plasma user session.
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
        ];
        # Do not launch Qt until the inherited Wayland socket exists. A
        # compositor/session startup race must not create a coredump loop.
        ExecStartPre = "${pkgs.writeShellScript "rustdesk-wayland-socket-ready" ''
          test -n "$WAYLAND_DISPLAY" || exit 1
          case "$WAYLAND_DISPLAY" in
            /*) socket="$WAYLAND_DISPLAY" ;;
            *) socket="$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ;;
          esac
          test -S "$socket"
        ''}";
        Restart = "on-failure";
        RestartSec = "10s";
      };
    };

    # Repair only the finite login-time replay: if all historical core
    # files have expired, DrKonqi must terminate at journal EOF rather than
    # idle until KDE's 30-minute RuntimeMaxSec failure. The socket-activated
    # per-crash launcher and normal KDE crash reporting stay unchanged.
    systemd.user.services."drkonqi-coredump-pickup" = {
      overrideStrategy = "asDropin";
      serviceConfig.ExecStart = lib.mkForce [
        ""
        "${drkonqiPickup}/libexec/drkonqi-coredump-processor --settle-first --pickup --uid %U"
      ];
    };

    # A headless systemd --user manager has no Qt display. Without this guard,
    # one Node crash recursively launched 3600 aborting DrKonqi instances.
    # Preserve graphical DrKonqi when Plasma imports its display environment.
    systemd.user.services."drkonqi-coredump-launcher@" = {
      overrideStrategy = "asDropin";
      unitConfig.ConditionEnvironment = [ "|DISPLAY" "|WAYLAND_DISPLAY" ];
      # Non-KDE crashes can leave GUI reporters open indefinitely and exhaust
      # the socket's 16 slots. Keep interactive reporting, but bound its lifetime.
      serviceConfig.RuntimeMaxSec = "15min";
    };

    # Prevent idle-triggered sleep/shutdown while preserving explicit suspend.
    # Manual suspend is required by the physical GPU/audio acceptance gates.
    services.logind.settings.Login.IdleAction = "ignore";

    # Plasma 6 PowerDevil owns its own idle action. Lock only that automatic
    # action to "none" in the system-wide KConfig cascade; explicit power-menu
    # suspend remains available for requested/manual operation and gate proofs.
    environment.etc."xdg/powerdevilrc".text = ''
      [AC][SuspendAndShutdown]
      AutoSuspendAction[$i]=0
      [Battery][SuspendAndShutdown]
      AutoSuspendAction[$i]=0
      [LowBattery][SuspendAndShutdown]
      AutoSuspendAction[$i]=0
    '';
  };
}
