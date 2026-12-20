{ config, lib, pkgs, ... }:
let
  physicalHost = lib.attrByPath [ "heimPc" "day2Activation" "enable" ] false config;

  # Preserve higher-priority local overrides during the transition. A single
  # name per drop-in also prevents stacking delays on a daemon reload.
  generator = pkgs.writeShellScript "heim-pc-diagnostic-boot" ''
    set -eu
    [ "''${USER:-}" = alex ] || exit 0
    [ -n "''${HOME:-}" ] || exit 0
    output="$1"
    localUnits="$HOME/.config/systemd/user"

    drop_in() {
      if [ -e "$localUnits/$1.d/$2" ]; then
        ${pkgs.coreutils}/bin/cat >/dev/null
      else
        ${pkgs.coreutils}/bin/mkdir -p "$output/$1.d"
        ${pkgs.coreutils}/bin/cat > "$output/$1.d/$2"
      fi
    }

    # Keep the rootless namespace alive through ExecStop. Ordering alone
    # does not start containers. Only use ordinary Quadlet service names.
    {
      echo '[Unit]'
      for file in "$HOME"/.config/containers/systemd/*.container; do
        [ -f "$file" ] || continue
        base="''${file##*/}"
        name="''${base%.container}"
        case "$name" in
          ""|*[!a-zA-Z0-9_.-]*) continue ;;
        esac
        printf 'Before=%s.service\n' "$name"
      done
      for stack in immich paperless penpot; do
        printf 'Before=heimgewebe-%s.service\n' "$stack"
      done
    } | drop_in podman-pause-.scope 60-heim-pc-container-order.conf

    dns_wait() {
      drop_in "$1" 40-dns-ready.conf <<DNS
    [Service]
    ExecStartPre=-${pkgs.coreutils}/bin/timeout 35s ${pkgs.runtimeShell} -c 'until ${pkgs.glibc.bin}/bin/getent ahosts $2 >/dev/null 2>&1; do ${pkgs.coreutils}/bin/sleep 2; done'
    DNS
    }
    dns_wait bureau-status-capsule.service github.com
    dns_wait google-drive-rclone.service www.googleapis.com

    # Publish before the five-minute collector pull.
    drop_in bureau-status-capsule.timer 40-before-maulwurf.conf <<'TIMER'
    [Timer]
    OnCalendar=
    OnCalendar=*-*-* *:04/5:00
    RandomizedDelaySec=5s
    AccuracySec=1s
    TIMER
  '';
in
{
  config = lib.mkIf physicalHost {
    systemd.user.generators.heim-pc-diagnostic-boot = generator;
    systemd.user.services.heim-pc-router-boot-check = {
      description = "Verify the registered router app once on the known LAN";
      wantedBy = [ "default.target" ];
      after = [ "basic.target" ];
      unitConfig.ConditionUser = "alex";
      serviceConfig = {
        Type = "exec";
        ExecStart = "${pkgs.python3}/bin/python3 -I -B ${../../../scripts/nixos_router_boot_check.py}";
        RuntimeMaxSec = "175s";
        TimeoutStopSec = "3s";
        Restart = "no";
        NoNewPrivileges = true;
        UMask = "0077";
        LimitCORE = 0;
      };
    };
  };
}
