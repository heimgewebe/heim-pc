{ config, lib, pkgs, ... }:
let
  src = pkgs.fetchzip {
    url = "https://codeload.github.com/facebookincubator/muse-gadget-sdk/tar.gz/5e011153dca517d7f75ac530ab868f083f38880d";
    extension = "tar.gz";
    hash = "sha256-2H3W2RbjuHpkQxd9TcoFgOoc/bPo3XnP/i83k2W+7qc=";
  };
  python = pkgs.python3.withPackages (p: [
    p.cryptography p.websockets p.dbus-python p.pygobject3
  ]);
  client = pkgs.runCommand "heim-pc-muse-linux-5e011153" {
    nativeBuildInputs = [ pkgs.makeWrapper ];
  } ''
    mkdir -p "$out/bin" "$out/lib"
    cp -R ${src}/linux/src/musegadget "$out/lib/"
    cp ${./muse-grabowski.py} "$out/lib/bridge.py"
    export PYTHONPATH="$out/lib"
    export GI_TYPELIB_PATH="${pkgs.glib}/lib/girepository-1.0"
    # Use the upstream SDK's certificate and SPKI denylist only for this process.
    mkdir "$out/empty"
    export SSL_CERT_DIR="$out/empty"
    export SSL_CERT_FILE="$out/roots.pem"
    ${python}/bin/python3 -B -P - "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" <<'PY'
import os, ssl, sys
from musegadget.tls import distrusted_name
roots = ssl.create_default_context(cafile=sys.argv[1]).get_ca_certs(binary_form=True)
with open(os.environ["SSL_CERT_FILE"], "w", encoding="ascii") as out:
    for root in roots:
        if not distrusted_name(root):
            out.write(ssl.DER_cert_to_PEM_cert(root))
PY
    ${python}/bin/python3 -B -P ${../tests/muse-linux.py}
    makeWrapper ${python}/bin/python3 "$out/bin/muse-grabowski" \
      --set PYTHONPATH "$PYTHONPATH" --set GI_TYPELIB_PATH "$GI_TYPELIB_PATH" \
      --set SSL_CERT_DIR "$SSL_CERT_DIR" --set SSL_CERT_FILE "$SSL_CERT_FILE" --add-flags "-B -P $out/lib/bridge.py"
  '';
  sdkToken = "/var/lib/muse-gadget-secrets/sdk_token";
  gateway = "/home/alex/.local/state/grabowski/external-connectors/muse-operator.token";
  pairing = "/var/lib/muse-grabowski/pairing.json";
  common = {
    User = "muse-grabowski";
    Group = "muse-grabowski";
    StateDirectory = "muse-grabowski";
    StateDirectoryMode = "0700";
    RuntimeDirectory = "muse-grabowski";
    RuntimeDirectoryMode = "0700";
    UMask = "0077";
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    PrivateDevices = true;
    CapabilityBoundingSet = "";
    RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" ];
    Environment = [
      "MUSEGADGET_STATE_DIR=/var/lib/muse-grabowski"
      "MUSEGADGET_SOCKET=/run/muse-grabowski/muse.sock"
    ];
  };
in {
  config = lib.mkIf config.heimPc.grabowskiProduction.enable {
    # USB-BT500 (RTL8761BU). The workstation omits the full firmware bundle.
    hardware.firmware = [
      (pkgs.runCommand "muse-rtl8761bu-firmware" {} ''
        install -Dm444 -t "$out/lib/firmware/rtl_bt" \
          ${pkgs.linux-firmware}/lib/firmware/rtl_bt/rtl8761bu_{fw,config}.bin
      '')
    ];
    hardware.bluetooth.enable = true;
    hardware.bluetooth.powerOnBoot = false;
    # Match the pinned SDK installer. Android caps GATT writes at 512 bytes.
    hardware.bluetooth.settings.GATT.ExchangeMTU = 256;
    # Avoid a second, OS-level bonding prompt when pairing an iPhone.
    hardware.bluetooth.disabledPlugins = [ "battery" ];
    users.groups.muse-grabowski = {};
    users.users.muse-grabowski = {
      isSystemUser = true;
      group = "muse-grabowski";
    };
    system.build.museLinux = client;
    # Conditions keep both units dormant before pairing. Restic still needs
    # existing source directories on the first unattended backup.
    systemd.tmpfiles.rules = [
      "d /var/lib/muse-gadget-secrets 0700 root root -"
      "d /var/lib/muse-grabowski 0700 muse-grabowski muse-grabowski -"
    ];
    services.restic.backups."heim-pc".paths =
      lib.mkIf (config.fileSystems ? "/var/lib/heim-pc-backup") [
        "/var/lib/muse-gadget-secrets"
        "/var/lib/muse-grabowski"
      ];
    systemd.services.muse-grabowski-pair = {
      description = "Explicit local Muse BLE pairing";
      wants = [ "network-online.target" ];
      after = [ "bluetooth.service" "network-online.target" ];
      requires = [ "bluetooth.service" ];
      unitConfig.ConditionPathExists = [ sdkToken "!${pairing}" ];
      unitConfig.ConditionPathExistsGlob = "/sys/class/bluetooth/hci*";
      serviceConfig = common // {
        Type = "oneshot";
        TimeoutStartSec = "12min";
        LoadCredential = [ "sdk_token:${sdkToken}" ];
        ExecStart = "${client}/bin/muse-grabowski pair";
      };
    };
    systemd.services.muse-grabowski = {
      description = "Muse Linux SDK via the dedicated local Grabowski gateway";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" "muse-grabowski-pair.service" ];
      unitConfig.ConditionPathExists = [ sdkToken pairing gateway ];
      serviceConfig = common // {
        LoadCredential = [ "sdk_token:${sdkToken}" "gateway:${gateway}" ];
        ExecStart = "${client}/bin/muse-grabowski run";
        Restart = "on-failure";
        RestartSec = 30;
      };
    };
  };
}
