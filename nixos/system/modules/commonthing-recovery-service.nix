{ config, lib, pkgs, ... }:
let
  cfg = config.heimPc.commonthingRecovery;
  account = "commonthing-recovery";
  stageDir = "/var/lib/commonthing-recovery-input";
  outputDir = "/var/lib/commonthing-recovery-output";
  engineDir = "/run/commonthing-recovery-engine";
  producerCommit = "d04b6fef6bd847b0598db1235e2dbd017f04fbc6";
  image = "postgres:16.15@sha256:5db6dac2ef5dcff512f4f00a009c3c332b9f2f28f24277175bf3e4a3d02ef83a";
  # Keep the upstream evidence image string unchanged. Only the Podman
  # transport must use an explicit registry/repository on newer Podman.
  qualifiedImage = "docker.io/library/${image}";
  podman = config.virtualisation.podman.package;
  # No remote Docker daemon or operator-owned container storage. The
  # compatibility CLI is fixed to this dedicated rootless engine.
  docker = pkgs.writeShellScriptBin "docker" ''
    set -eu
    # The pinned producer and import helper use exactly these operations.
    # A future docker run must not silently enable a persistent log driver.
    case "$#" in 0) exit 64 ;; esac
    case "$1" in
      create)
        shift
        # The pinned producer's create command ends in its exact image.
        # Preserve its evidence string and normalize only this runtime argument.
        args=("$@")
        if [ "$#" -gt 0 ] && [ "''${!#}" = '${image}' ]; then
          args[$#-1]='${qualifiedImage}'
        fi
        exec ${podman}/bin/podman --cgroup-manager=cgroupfs create --log-driver=none "''${args[@]}"
        ;;
      start|exec|ps|rm)
        exec ${podman}/bin/podman --cgroup-manager=cgroupfs "$@"
        ;;
      *)
        exit 64
        ;;
    esac
  '';
  runtimePath = "/run/wrappers/bin:${lib.makeBinPath [
    docker pkgs.bash pkgs.coreutils pkgs.findutils pkgs.gawk pkgs.gnugrep
    pkgs.gzip pkgs.age
  ]}";
  source = pkgs.fetchzip {
    url = "https://github.com/heimgewebe/commonthing/archive/${producerCommit}.tar.gz";
    hash = "sha256-SSX4wfK5kdchAemk+9AU1iGhJ7qPxXCrggLl2Xv58bY=";
  };
  # Bind only the NixOS runtime paths in the reviewed source. Exact anchors
  # deliberately fail the build if the upstream contract changes. The
  # cryptographic and database-proof logic is not forked.
  producer = pkgs.stdenvNoCC.mkDerivation {
    pname = "commonthing-recovery-producer";
    version = builtins.substring 0 12 producerCommit;
    src = source;
    dontConfigure = true;
    dontBuild = true;
    nativeBuildInputs = [ pkgs.python3 ];
    doInstallCheck = true;
    installCheckPhase = ''
      runHook preInstallCheck
      python3 -I -B - "$out" ${./commonthing-recovery-service.py} <<'PY'
      import importlib.util
      import os
      from pathlib import Path
      import subprocess
      import sys
      import tempfile
      from unittest.mock import Mock, patch

      spec = importlib.util.spec_from_file_location("adapter", sys.argv[2])
      adapter = importlib.util.module_from_spec(spec)
      spec.loader.exec_module(adapter)
      producer = adapter.load_producer(Path(sys.argv[1]))
      assert producer.POSTGRES_IMAGE == "${image}"
      assert producer._RESTORE_PROOF_RUNNER.is_file()
      assert producer.verifier._EXTERNAL_ARCHIVE_ROOT == adapter.ARCHIVE
      for arguments in ([], ["run"], ["volume"], ["--remote"]):
          refused = subprocess.run(["${docker}/bin/docker", *arguments],
              stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
          assert refused.returncode == 64


      # Tests use only synthetic inputs; no host key or container access.
      cid = "a" * 64
      with patch.object(adapter.subprocess, "run", side_effect=[
          subprocess.CompletedProcess([], 0, stdout=(cid + "\n").encode()),
          subprocess.CompletedProcess([], 0, stdout=b""),
          subprocess.CompletedProcess([], 0, stdout=b""),
      ]) as run, patch.dict(os.environ, {"HOME": "/fixture", "XDG_RUNTIME_DIR": "/fixture", "PATH": "/fixture"}):
          adapter.cleanup(Path("/fixture/podman"))
          commands = [call.args[0] for call in run.call_args_list]
          assert commands[0][-2:] == ["--format", "{{.ID}}"]
          assert f"label={adapter.LABEL}" in commands[0]
          assert commands[1][-3:] == ["rm", "-f", cid]
      with patch.object(adapter.subprocess, "run", return_value=subprocess.CompletedProcess(
          [], 0, stdout=b"invalid-container-id\n"
      )) as run, patch.dict(os.environ, {"HOME": "/fixture", "XDG_RUNTIME_DIR": "/fixture", "PATH": "/fixture"}):
          try:
              adapter.cleanup(Path("/fixture/podman"))
          except RuntimeError:
              pass
          else:
              raise AssertionError("malformed container identity accepted")
          assert run.call_count == 1

      # Only synthetic credential bytes: preserve strict ownership/mode/link
      # checks and exclusive private output; the real ACL is exercised in VM.
      with tempfile.TemporaryDirectory() as tmp:
          root = Path(tmp)
          source = root / "loaded"
          source.write_bytes(b"synthetic credential")
          source.chmod(0o440)
          fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
          def copy(name, target):
              adapter._copy_loaded_credential(fd, name, target,
                  expected_uid=os.getuid(), expected_gid=os.getgid())
          try:
              target = root / "private"
              copy("loaded", target)
              assert target.read_bytes() == b"synthetic credential"
              assert target.stat().st_mode & 0o777 == 0o600
              for kind in ("writable", "hardlink", "symlink", "oversize", "existing"):
                  source.chmod(0o440)
                  candidate = "loaded"
                  destination = root / "new"
                  if kind == "writable": source.chmod(0o660)
                  elif kind == "hardlink": os.link(source, root / "alias")
                  elif kind == "symlink":
                      (root / "alias").symlink_to(source)
                      candidate = "alias"
                  elif kind == "oversize":
                      source.chmod(0o600)
                      source.write_bytes(b"x" * (adapter.MAX_CREDENTIAL + 1))
                      source.chmod(0o440)
                  elif kind == "existing": destination = target
                  try:
                      copy(candidate, destination)
                  except (RuntimeError, OSError):
                      pass
                  else:
                      raise AssertionError("unsafe credential accepted: " + kind)
                  (root / "alias").unlink(missing_ok=True)
                  source.chmod(0o600)
                  source.write_bytes(b"synthetic credential")
              assert target.read_bytes() == b"synthetic credential"
          finally:
              os.close(fd)

      with tempfile.TemporaryDirectory() as tmp:
          root = Path(tmp)
          mock_producer = Mock()
          mock_producer.read_native_root_receipt.return_value = b"fixture"
          mock_producer.produce_native_recovery_bundle.return_value = b"synthetic bundle"
          with patch.object(adapter, "OUTPUT", root), patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": "/fixture"}):
              adapter.publish(mock_producer, Path("/fixture/age"), credentials=Path("/fixture"))
              target = root / "recovery-bundle.json"
              assert target.read_bytes() == b"synthetic bundle"
              assert target.stat().st_mode & 0o777 == 0o640
              assert sorted(x.name for x in root.iterdir()) == [target.name]
              assert mock_producer.produce_native_recovery_bundle.call_count == 1
              mock_producer.produce_native_recovery_bundle.return_value = b"x" * (adapter.MAX_BUNDLE + 1)
              with patch.object(mock_producer.verifier, "_decode_recovery_json", side_effect=ValueError("fixture")):
                  try:
                      adapter.publish(mock_producer, Path("/fixture/age"), credentials=Path("/fixture"))
                  except RuntimeError:
                      pass
                  else:
                      raise AssertionError("oversized bundle accepted")
              assert target.read_bytes() == b"synthetic bundle"
      print("Commonthing recovery package and host adapter checks passed")
      PY
      runHook postInstallCheck
    '';
    installPhase = ''
      runHook preInstall
      install -d "$out"
      for name in produce-postgres-offhost-recovery-evidence.py verify_production_hold_release.py postgres-restore-proof.sh postgres-restore-latest-proof.sh; do
        install -m 0555 "scripts/ops/$name" "$out/$name"
      done
      chmod u+w "$out/produce-postgres-offhost-recovery-evidence.py"
      substituteInPlace "$out/produce-postgres-offhost-recovery-evidence.py" \
        --replace-fail '"/run/current-system/sw/bin:/usr/bin:/bin"' '"${runtimePath}"' \
        --replace-fail 'f"/run/user/{os.getuid()}"' '"${engineDir}"' \
        --replace-fail '"LC_ALL": "C", "DOCKER_HOST": "unix:///var/run/docker.sock",' '"LC_ALL": "C",'
      chmod u-w "$out/produce-postgres-offhost-recovery-evidence.py"
      runHook postInstall
    '';
  };
  adapter = "${pkgs.python3}/bin/python3 -I -B ${./commonthing-recovery-service.py}";
  engineEnvironment = {
    HOME = "/var/lib/commonthing-recovery";
    XDG_RUNTIME_DIR = engineDir;
    # Override systemd's generic PATH only in these dedicated units.
    PATH = lib.mkForce runtimePath;
    LC_ALL = "C";
  };
  engineConfig = {
    User = account;
    Group = account;
    StateDirectory = "commonthing-recovery";
    StateDirectoryMode = "0700";
    RuntimeDirectory = "commonthing-recovery-engine";
    RuntimeDirectoryMode = "0700";
    RuntimeDirectoryPreserve = "yes";
    # Rootless Podman needs newuidmap/newgidmap on a cold namespace.
    # This identity has no shell, wheel or Grabowski broker membership.
    NoNewPrivileges = false;
    # Do not apply a service-wide capability allowlist: the fixed NixOS
    # setuid mapping helpers and the OCI runtime need to establish a user
    # namespace. The non-login service itself receives no ambient capabilities.
    AmbientCapabilities = "";
    Delegate = true;
    UMask = "0077";
    LimitCORE = 0;
    TimeoutStartSec = "10min";
  };
in
{
  options.heimPc.commonthingRecovery = {
    enable = lib.mkEnableOption "protected Commonthing recovery evidence producer";
    package = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      default = producer;
      description = "Immutable reviewed Commonthing recovery producer with NixOS runtime binding";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = config.virtualisation.podman.enable;
      message = "Commonthing recovery requires rootless Podman";
    }];
    users.groups.${account} = {};
    users.users.${account} = {
      isSystemUser = true;
      group = account;
      home = "/var/lib/commonthing-recovery";
      createHome = false;
      shell = "${pkgs.shadow}/bin/nologin";
      # Avoid the existing alex and ander ranges. These mappings are for
      # the non-login service only and give no host-root/operator capability.
      subUidRanges = [{ startUid = 300000; count = 65536; }];
      subGidRanges = [{ startGid = 300000; count = 65536; }];
    };
    # Only the nonsecret native bundle can be read by the transport
    # account. The dedicated engine store and loaded credentials remain private.
    systemd.tmpfiles.rules = [
      "d ${outputDir} 2750 ${account} users -"
    ];

    # The existing Root-Restic service remains the only scheduled trigger.
    # Catch up once on activation/boot if a valid proof already exists.
    systemd.services.heim-pc-restic-recovery-probe.unitConfig.OnSuccess =
      [ "commonthing-recovery-stage.service" ];
    systemd.services.commonthing-recovery-stage = {
      description = "Stage exact encrypted Commonthing recovery input";
      wantedBy = [ "multi-user.target" ];
      after = [ "heim-pc-restic-recovery-probe.service" ];
      # A new staging transaction supersedes the older restore. systemd
      # orders producer shutdown (including cleanup) before this unit starts,
      # because the producer is After=stage. Only a successful new stage
      # starts the next producer; no overlapping bind-mounted tree deletion.
      conflicts = [ "commonthing-recovery-producer.service" ];
      unitConfig = {
        ConditionPathExists = "/var/lib/heim-pc-restic-recovery-probe/commonthing-artifact-proof.json";
        RequiresMountsFor = [ "/persist" ];
        OnSuccess = [ "commonthing-recovery-producer.service" ];
      };
      serviceConfig = {
        Type = "oneshot";
        User = "root";
        Group = account;
        StateDirectory = "commonthing-recovery-input";
        StateDirectoryMode = "0750";
        ExecStart = "${adapter} stage ${producer}";
        UMask = "0077";
        PrivateTmp = true;
        PrivateNetwork = true;
        ProtectHome = "read-only";
        ProtectSystem = "strict";
        NoNewPrivileges = true;
        CapabilityBoundingSet = [ "CAP_DAC_READ_SEARCH" "CAP_CHOWN" "CAP_FOWNER" ];
        LimitCORE = 0;
        TimeoutStartSec = "10min";
      };
    };

    # Separate image provisioning: no credentials, no implicit pull during
    # an evidence-producing restore. The pin is a digest, never a mutable tag.
    systemd.services.commonthing-recovery-image-prepare = {
      description = "Prepare dedicated pinned PostgreSQL recovery image";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      environment = engineEnvironment;
      serviceConfig = engineConfig // {
        Type = "oneshot";
        # Complete the preparation job, then terminate its cgroup (including
        # the rootless pause process) before the producer creates a namespace.
        # Keeping an active oneshot would share the wrong mount namespace.
        RemainAfterExit = false;
        KillMode = "control-group";
        ProtectHome = "tmpfs";
        ProtectSystem = "strict";
        PrivateTmp = true;
        ReadWritePaths = [ engineDir ];
        # Cleanup and pull must share the same mount namespace. An ExecStartPre
        # Podman call would otherwise create a pause process in a different one.
        ExecStart = pkgs.writeShellScript "commonthing-recovery-prepare-image" ''
          set -eu
          # A standalone prepare start must not touch the live producer engine.
          # Requires/After orders an idle producer behind this entire job.
          # A running oneshot is activating, including its start-time work;
          # deactivating covers stop-post cleanup. Unknown state fails closed.
          producerState="$(${pkgs.systemd}/bin/systemctl show --property=ActiveState --value commonthing-recovery-producer.service)"
          case "$producerState" in
            inactive|failed) ;;
            activating|active|deactivating|reloading|maintenance)
              printf 'commonthing_recovery_image_prepare=skipped_producer_busy\n'
              exit 0
              ;;
            *) printf 'Unexpected producer state: %s\n' "$producerState" >&2; exit 1 ;;
          esac
          ${adapter} cleanup ${podman}/bin/podman
          if ! ${podman}/bin/podman --cgroup-manager=cgroupfs image exists '${qualifiedImage}'; then
            # network-online is not a DNS or registry readiness guarantee.
            # Retry in this job so a dependent restore cannot start before
            # the image is present. TimeoutStartSec bounds stalled pulls.
            attempt=0
            pulled=false
            for delay in 0 2 4 8 16 32; do
              if [ "$delay" -ne 0 ]; then
                ${pkgs.coreutils}/bin/sleep "$delay"
              fi
              attempt=$((attempt + 1))
              if ${podman}/bin/podman --cgroup-manager=cgroupfs pull --retry=0 '${qualifiedImage}' >/dev/null; then
                pulled=true
                break
              fi
              printf 'commonthing_recovery_image_prepare=pull_failed attempt=%s\n' "$attempt" >&2
            done
            if [ "$pulled" != true ]; then
              printf 'commonthing_recovery_image_prepare=pull_exhausted\n' >&2
              exit 1
            fi
          fi
          ${podman}/bin/podman --cgroup-manager=cgroupfs image exists '${qualifiedImage}'
        '';
      };
    };

    systemd.services.commonthing-recovery-producer = {
      description = "Decrypt and restore exact Commonthing recovery evidence";
      requires = [ "commonthing-recovery-image-prepare.service" ];
      after = [ "commonthing-recovery-stage.service" "commonthing-recovery-image-prepare.service" ];
      environment = engineEnvironment // {
        TMPDIR = "/run/commonthing-recovery-private";
      };
      unitConfig = {
        ConditionPathExists = [
          "${stageDir}/archive"
          "/persist/secrets/commonthing-recovery/age-identity"
        ];
        RequiresMountsFor = [ "/persist" ];
        OnSuccess = [ "commonthing-recovery-transport.service" ];
      };
      serviceConfig = engineConfig // {
        Type = "oneshot";
        # Provisioned by the existing controlled NixOS adoption; never in
        # Git or the Nix store, and never loaded into the stage/prepare unit.
        LoadCredential = [
          "age-identity:/persist/secrets/commonthing-recovery/age-identity"
        ];
        RuntimeDirectory = "commonthing-recovery-private";
        RuntimeDirectoryPreserve = "no";
        # Create the rootless pause process in the very same mount namespace
        # as the producer, not in a separate ExecStartPre invocation.
        ExecStart = pkgs.writeShellScript "commonthing-recovery-produce" ''
          set -eu
          # Refuse operation on a host without the existing kernel log ACL.
          test "$(cat /proc/sys/kernel/dmesg_restrict)" = 1
          ${adapter} cleanup ${podman}/bin/podman
          exec ${adapter} produce ${producer} ${pkgs.age}/bin/age
        '';
        ExecStopPost = "${adapter} cleanup ${podman}/bin/podman";
        BindReadOnlyPaths = [
          "${stageDir}/archive:/home/alex/merges/weltgewebe-production-backups"
        ];
        ReadWritePaths = [ outputDir engineDir ];
        ProtectHome = "tmpfs";
        ProtectSystem = "strict";
        PrivateNetwork = true;
        PrivateTmp = true;
        # Both tunable and log masking overmount procfs. The kernel then
        # denies the rootless OCI runtime's fresh procfs mount ("Mount too
        # revealing"). Keep the host UID/DAC boundary, require dmesg_restrict,
        # and retain module, filesystem, network and credential confinement.
        ProtectKernelTunables = false;
        ProtectKernelModules = true;
        ProtectKernelLogs = false;
        KillMode = "control-group";
        TimeoutStopSec = "90s";
      };
    };

    # Separate network-enabled transport. It uses the existing backup SSH
    # administrative SSH identity of alex and has no access to the producer credentials.
    # The existing production root operator adopts and persists evidence.
    # The fixed adoption command does not release HOLD or deploy.
    systemd.services.commonthing-recovery-transport = {
      description = "Deliver native Commonthing recovery evidence";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" "commonthing-recovery-producer.service" ];
      unitConfig = {
        ConditionPathExists = "${outputDir}/recovery-bundle.json";
        # A long receiver outage must not permanently exhaust delivery.
        # Retry spacing is bounded below and above in the service policy.
        StartLimitIntervalSec = 0;
      };
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        ExecStart = "${pkgs.python3}/bin/python3 -I -B ${./commonthing-recovery-transport.py} ${pkgs.openssh}/bin/ssh";
        Restart = "on-failure";
        RestartSec = "1min";
        RestartSteps = 4;
        RestartMaxDelaySec = "15min";
        TimeoutStartSec = "4min";
        MemoryMax = "128M";
        UMask = "0077";
        PrivateTmp = true;
        ProtectHome = "read-only";
        ProtectSystem = "strict";
        NoNewPrivileges = true;
        RestrictSUIDSGID = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        LimitCORE = 0;
      };
    };
  };
}
