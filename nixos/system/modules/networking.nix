{ config, lib, pkgs, ... }:
let
  # Shared hardening for both independent heartbeat checks.
  deadmanServiceConfig = {
    Type = "oneshot";
    User = "alex";
    Group = "users";
    StateDirectory = "heimberry-deadman";
    StateDirectoryMode = "0700";
    Environment = [
      "HOME=/home/alex"
      "PATH=${lib.makeBinPath [ pkgs.openssh pkgs.coreutils ]}"
    ];
    TimeoutStartSec = "45s";
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = "read-only";
    PrivateTmp = true;
    RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
    UMask = "0077";
  };
  # Real day-2 physical hosts only, not headless proof instances.
  physicalHost = lib.attrByPath [ "heimPc" "day2Activation" "enable" ] false config;
  # The NixOS physical interface is authoritative for both wake and diagnosis.
  # The older shared JSON remains the legacy installer's policy.
  wiredInterface = "enp7s0";
  networkPolicy = pkgs.writeText "heim-pc-nixos-network-identity.v1.json" (
    builtins.toJSON (
      (builtins.fromJSON (builtins.readFile ../../../config/network-identity.v1.json))
      // { expected_default_interface = wiredInterface; }
    )
  );
  ethernetDropProbe = ../../../scripts/ethernet_drop_reasons.bt;
  # One source, two immutable entry/exit bindings. The wrapper selects the
  # register ABI only for the exact audited running kernel ELF and BTF.
  # Kernel 1d8c58eb: +384 is the common epilogue after the canary check,
  # before the stack is restored. The legacy return probe is a control
  # counter only. Never let a missing return poison the next RX frame.
  ethernetDropOptimizedProbe = pkgs.writeText "ethernet_drop_reasons-x86_64-constprop.bt" (
    builtins.replaceStrings
      [ "kfunc:__netif_receive_skb_core\n" "kretfunc:__netif_receive_skb_core\n" "$s = *args.pskb;" ]
      [ "kprobe:__netif_receive_skb_core.constprop.0\n" "kprobe:__netif_receive_skb_core.constprop.0+384\n" "$s = *(struct sk_buff **)arg0;" ]
      (builtins.readFile ethernetDropProbe)
    + ''
      kretprobe:__netif_receive_skb_core.constprop.0
      {
        @rx_control[3] = sum((int64)1);
      }
    ''
  );
  networkDiagnostics = pkgs.writeShellApplication {
    name = "heim-pc-network-link-diagnostics";
    runtimeInputs = [ pkgs.ethtool ];
    text = ''
      export LC_ALL=C
      exec ${pkgs.python3}/bin/python3 -I -B ${../../../scripts/network_link_diagnostics.py} --policy ${networkPolicy} "$@"
    '';
  };
in
{
  imports = [ ./diagnostic-boot.nix ];
  networking.networkmanager.enable = true;
  environment.systemPackages = lib.mkIf physicalHost [ networkDiagnostics ];

  # The physical wired desktop must not wait for NetworkManager's startup-complete
  # check before starting Tailscale, Nixer and graphical.target. These services
  # reconnect or retry independently when the link becomes available.
  # Measured boot critical path (2026-11-09): nm-online held it for 3.082 s.
  systemd.services.NetworkManager-wait-online.wantedBy = lib.mkForce [ ];
  networking.firewall = {
    enable = true;
    allowedTCPPorts = [ ];
    allowedUDPPorts = [ ];
  };

  # Restore Pop!_OS's unattended Taildrop inbox without an additional file
  # transfer stack.  Keep the service user-scoped and restricted to alex:
  # the separate XRDP account must not consume his Taildrop messages.
  systemd.user.services.heim-taildrop-inbox = lib.mkIf config.services.tailscale.enable {
    description = "Receive Tailscale Taildrop files into Incoming/Taildrop";
    wantedBy = [ "default.target" ];
    unitConfig.ConditionUser = "alex";
    serviceConfig = {
      Type = "simple";
      ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p %h/Incoming/Taildrop";
      ExecStart = "${pkgs.tailscale}/bin/tailscale file get --wait --loop --conflict=rename %h/Incoming/Taildrop";
      Restart = "on-failure";
      RestartSec = "10s";
    };
  };

  # Heimberry may wake the real wired host without touching VM network.
  networking.interfaces.${wiredInterface}.wakeOnLan.enable =
    lib.mkIf physicalHost true;

  # A local, bounded recovery probe must remain independent of the desktop,
  # remote operators and Netdata. Never infer an RX stall from carrier alone.
  systemd.services.heim-pc-ethernet-recovery = lib.mkIf physicalHost {
    description = "Recover a confirmed wired Ethernet RX stall once per episode";
    after = [ "NetworkManager.service" ];
    path = [ pkgs.networkmanager pkgs.iproute2 pkgs.iputils ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${pkgs.python3}/bin/python3 -I -B ${../../../scripts/ethernet_rx_recovery.py} --interface ${wiredInterface} --recover";
      TimeoutStartSec = "90s";
      RuntimeDirectory = "heim-pc-ethernet-recovery";
      RuntimeDirectoryMode = "0700";
      RuntimeDirectoryPreserve = "yes";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" ];
      UMask = "0077";
    };
  };
  systemd.timers.heim-pc-ethernet-recovery = lib.mkIf physicalHost {
    description = "Probe the physical wired gateway every minute";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnBootSec = "2min";
      OnUnitInactiveSec = "1min";
      AccuracySec = "10s";
    };
  };

  # On-demand only. Reuse the existing owner administration path; no
  # generic BPF/tracefs grant, new broker, timer or externally chosen argv.
  systemd.tmpfiles.rules = lib.optionals (physicalHost && config.heimPc.grabowskiProduction.enable) [
    "d /var/lib/heim-pc/ethernet-drop-reasons 0750 root grabowski -"
    "a+ /var/lib/heim-pc/ethernet-drop-reasons - - - - u:alex:r-x,d:u:alex:r--"
  ];
  systemd.services.heim-pc-ethernet-drop-reasons = lib.mkIf physicalHost {
    description = "Observe bounded physical Ethernet RX drop reasons without link mutation";
    after = [ "NetworkManager.service" ];
    serviceConfig = {
      Type = "oneshot";
      User = "root";
      Group = if config.heimPc.grabowskiProduction.enable then "grabowski" else "root";
      StateDirectory = "heim-pc/ethernet-drop-reasons";
      StateDirectoryMode = if config.heimPc.grabowskiProduction.enable then "0750" else "0700";
      ExecStart = "${pkgs.python3}/bin/python3 -I -B ${../../../scripts/ethernet_drop_diagnostics.py} --bpftrace ${pkgs.bpftrace}/bin/bpftrace --probe ${ethernetDropProbe} --probe-optimized ${ethernetDropOptimizedProbe}";
      TimeoutStartSec = "30s";
      TimeoutStopSec = "2s";
      KillMode = "control-group";
      SendSIGKILL = true;
      MemoryMax = "1G";
      LimitFSIZE = 262144;
      # kprobe PMU is sufficient. Never permit a legacy tracefs write fallback.
      ReadOnlyPaths = [ "-/sys/kernel/tracing" "-/sys/kernel/debug/tracing" ];
      UMask = "0077";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      ProtectKernelModules = true;
      ProtectControlGroups = true;
      RestrictAddressFamilies = [ "AF_UNIX" "AF_NETLINK" ];
      Nice = 10;
    };
  };

  # Keep the NixOS hardware watchdog under systemd PID 1.
  systemd.settings.Manager.RuntimeWatchdogSec =
    lib.mkIf physicalHost "2min";

  # Small independent system-timer probe, not another long-running daemon.
  # This host remains able to check Heimberry when no graphical session runs.
  systemd.services.heimberry-deadman = lib.mkIf physicalHost {
    description = "Independent Heimberry watcher heartbeat check";
    after = [ "network.target" ];
    serviceConfig = deadmanServiceConfig // {
      ExecStart = "${pkgs.python3}/bin/python3 -B ${../../../scripts/heimberry_deadman.py}";
    };
  };
  systemd.timers.heimberry-deadman = lib.mkIf physicalHost {
    description = "Check independent Heimberry heartbeat every five minutes";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnBootSec = "5min";
      OnUnitInactiveSec = "5min";
      AccuracySec = "30s";
      Unit = "heimberry-deadman.service";
    };
  };

  # Same probe and state directory, second target: the Commonserver job
  # watcher (maulwurf-readiness), which itself alerts on missed Lesekopie,
  # backup and Chronik import runs. Watches the watcher from another host.
  systemd.services.commonserver-watch-deadman = lib.mkIf physicalHost {
    description = "Independent check that the Commonserver job watcher runs";
    after = [ "network.target" ];
    serviceConfig = deadmanServiceConfig // {
      ExecStart = "${pkgs.python3}/bin/python3 -B ${../../../scripts/heimberry_deadman.py} --target commonserver-watch";
    };
  };
  systemd.timers.commonserver-watch-deadman = lib.mkIf physicalHost {
    description = "Check the Commonserver job watcher every five minutes";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnBootSec = "6min";
      OnUnitInactiveSec = "5min";
      AccuracySec = "30s";
      Unit = "commonserver-watch-deadman.service";
    };
  };
}
