{ pkgs }:
let
  # Exact registry bytes, not a mutable tag or a repacked Docker archive.
  # The NAR hash binds the original index, platform manifest and every blob.
  image = pkgs.runCommand "exact-image" {
    nativeBuildInputs = [ pkgs.skopeo pkgs.cacert ];
    outputHashMode = "recursive";
    outputHashAlgo = "sha256";
    outputHash = "sha256-9crMBRb10pvUVucYHJQBiCnCzzuxULarudPi4wu2wbI=";
  } ''
    export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
    export HOME="$TMPDIR"
    ref="docker://docker.io/library/postgres@sha256:5db6dac2ef5dcff512f4f00a009c3c332b9f2f28f24277175bf3e4a3d02ef83a"
    # The sandbox has no host containers policy. Only the test fixture's
    # exact repository is accepted; the index digest and fixed-output NAR
    # hash independently bind every retrieved byte.
    cat > "$TMPDIR/policy.json" <<'JSON'
    {"default":[{"type":"reject"}],"transports":{"docker":{"docker.io/library/postgres":[{"type":"insecureAcceptAnything"}]}}}
    JSON
    mkdir -p "$out"
    skopeo --policy "$TMPDIR/policy.json" --override-os linux --override-arch amd64 copy --preserve-digests "$ref" "dir:$out"
    skopeo inspect --raw "$ref" > "$out/index.json"
    printf '%s  %s\n' 5db6dac2ef5dcff512f4f00a009c3c332b9f2f28f24277175bf3e4a3d02ef83a "$out/index.json" | sha256sum -c -
  '';
  source = pkgs.fetchzip {
    url = "https://github.com/heimgewebe/commonthing/archive/d04b6fef6bd847b0598db1235e2dbd017f04fbc6.tar.gz";
    hash = "sha256-SSX4wfK5kdchAemk+9AU1iGhJ7qPxXCrggLl2Xv58bY=";
  };
in pkgs.testers.runNixOSTest {
  name = "commonthing-protected-recovery-systemd";
  globalTimeout = 900;
  nodes.machine = { pkgs, lib, ... }: {
    imports = [ ../modules/commonthing-recovery-service.nix ];
    system.stateVersion = "26.05";
    networking.hostName = "heim-pc";
    virtualisation.podman.enable = true;
    virtualisation.memorySize = 4096;
    virtualisation.cores = 2;
    virtualisation.diskSize = 4096;
    documentation.enable = false;
    users.users.alex = { isNormalUser = true; uid = 1000; group = "users"; };
    users.users.ctbackup = { isNormalUser = true; uid = 1001; group = "users"; };
    services.openssh = {
      enable = true;
      authorizedKeysFiles = [ "%h/.ssh/authorized_keys" ];
      settings = {
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        PermitRootLogin = "no";
      };
    };
    # Simulate the existing production administrative identity in the disposable VM.
    security.sudo.extraRules = [{
      users = [ "alex" ];
      commands = [{
        command = "${pkgs.python3}/bin/python3 -I -B /usr/local/libexec/weltgewebe-recovery-import-verifier --adopt-external-recovery";
        options = [ "NOPASSWD" ];
      }];
    }];
    environment.etc."recovery-test-ssh-command".source = pkgs.writeShellScript "recovery-test-ssh-command" ''
      set -eu
      test "$SSH_ORIGINAL_COMMAND" = "/usr/bin/sudo -n /usr/bin/python3 -I -B /usr/local/libexec/weltgewebe-recovery-import-verifier --adopt-external-recovery"
      exec /run/wrappers/bin/sudo -n ${pkgs.python3}/bin/python3 -I -B /usr/local/libexec/weltgewebe-recovery-import-verifier --adopt-external-recovery
    '';
    # Exact upstream CLI bytes, using the same installed location as commonserver.
    systemd.tmpfiles.rules = [
      "d /usr/local/libexec 0755 root root -"
      "L+ /usr/local/libexec/weltgewebe-recovery-import-verifier - - - - ${source}/scripts/ops/verify_production_hold_release.py"
    ];
    # Accelerate only the backoff durations; keep production restart count,
    # backoff steps and disabled start limit unchanged.
    systemd.services.commonthing-recovery-transport.serviceConfig = {
      RestartSec = lib.mkForce "1s";
      RestartMaxDelaySec = lib.mkForce "3s";
    };
    environment.etc."recovery-transport.py".source = ../modules/commonthing-recovery-transport.py;
    heimPc.commonthingRecovery.enable = true;
    environment.systemPackages = [ pkgs.age pkgs.openssh pkgs.python3 pkgs.podman pkgs.util-linux ];
    environment.etc."recovery-image".source = image;
    environment.etc."recovery-test-source".source = source;
    environment.etc."recovery-fixture.py".source = ./commonthing-recovery-fixture.py;
    environment.etc."recovery-stage-adapter.py".source = ../modules/commonthing-recovery-service.py;
    environment.etc."recovery-registry.py".source = ./commonthing-recovery-registry.py;
    environment.etc."containers/registries.conf.d/99-recovery-fixture.conf".text = ''
      [[registry]]
      prefix = "docker.io/library/postgres"
      location = "127.0.0.1:5000/library/postgres"
      insecure = true
    '';
    systemd.services.recovery-test-registry = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        # Type=simple reports the service started before the registry listens.
        # The test controls actual readiness independently of unit ordering.
        ExecStart = pkgs.writeShellScript "recovery-test-registry-delayed" ''
          until test -e /run/commonthing-recovery-test-registry-ready; do
            ${pkgs.coreutils}/bin/sleep 1
          done
          exec ${pkgs.python3}/bin/python3 -I -B /etc/recovery-registry.py
        '';
        User = "nobody";
      };
    };
    systemd.services.commonthing-recovery-image-prepare.requires = [ "recovery-test-registry.service" ];
    systemd.services.commonthing-recovery-image-prepare.after = [ "recovery-test-registry.service" ];
    # Synthetic proof fixture substitutes only the external Restic observation.
    systemd.services.heim-pc-restic-recovery-probe.serviceConfig = { Type = "oneshot"; ExecStart = (toString pkgs.coreutils) + "/bin/true"; };
  };
  testScript = ''
    import shlex
    machine.start(allow_reboot=True)
    prepare = "commonthing-recovery-image-prepare.service"
    machine.wait_until_succeeds("journalctl -b -u " + prepare + " --no-pager | grep -F 'commonthing_recovery_image_prepare=pull_failed attempt=1'", timeout=180)
    machine.succeed("touch /run/commonthing-recovery-test-registry-ready")
    machine.wait_for_unit("multi-user.target", timeout=180)
    producer = "commonthing-recovery-producer.service"
    stage = "commonthing-recovery-stage.service"
    envelope = "/var/lib/commonthing-recovery-output/recovery-bundle.json"
    archive = "/home/alex/merges/weltgewebe-production-backups"
    pause = "pgrep -u commonthing-recovery -x 'podman pause'"
    machine.wait_until_succeeds("test $(systemctl show -p ExecMainStartTimestampMonotonic --value " + prepare + ") -gt 0 && ! systemctl is-active --quiet " + prepare, timeout=180)
    machine.succeed("test $(systemctl show -p Result --value " + prepare + ") = success")
    print("CANDIDATE_COLD_REGISTRY_DELAY_AUTOMATIC_RETRY_PASS")
    # Only the catalog's exact paths may select response bytes or headers.
    registry_probe = """
    import http.client
    connection = http.client.HTTPConnection("127.0.0.1", 5000, timeout=5)
    for path in (
        "/v2/library/postgres/blobs/sha256:" + "0" * 64,
        "/v2/library/postgres/blobs/sha256:../../etc/passwd",
        "/v2/library/postgres/blobs/sha256:%0d%0aInjected:yes",
        "/v2/library/postgres/manifests/sha256:" + "f" * 64,
    ):
        connection.request("GET", path)
        response = connection.getresponse()
        assert response.status == 404, (path, response.status)
        assert response.getheader("Injected") is None
        response.read()
    connection.close()
    """
    machine.succeed("python3 -I -B -c " + shlex.quote(registry_probe))
    print("CANDIDATE_REGISTRY_UNKNOWN_ROUTES_REJECTED_PASS")
    machine.fail(pause)
    machine.succeed("touch /home/alex/synthetic-outside-marker; chmod 644 /home/alex/synthetic-outside-marker")
    machine.succeed("python3 -I -B /etc/recovery-fixture.py normal")
    machine.wait_for_unit("sshd.service", timeout=60)
    machine.succeed("python3 -I -B /etc/recovery-fixture.py prepare-transport")
    # Prove delivery survives more failures than the old three-start budget.
    # No new backup, producer execution, manual transport start or reboot.
    machine.succeed("systemctl stop sshd.service")
    machine.fail("systemctl is-active --quiet sshd.service")
    machine.succeed("systemctl start " + stage)
    machine.wait_until_succeeds("test -s " + envelope + " || systemctl is-failed " + producer, timeout=120)
    print(machine.succeed("journalctl -u " + producer + " --no-pager -n 25"))
    machine.succeed("test -s " + envelope)
    machine.succeed("python3 -I -B /etc/recovery-fixture.py verify")
    machine.wait_until_succeeds("! systemctl is-active --quiet " + producer + " && test ! -e /run/commonthing-recovery-private", timeout=30)
    machine.fail(pause)
    machine.succeed("runuser -u alex -- test -r " + envelope)
    machine.fail("runuser -u alex -- test -r /persist/secrets/commonthing-recovery/age-identity")
    machine.fail("test -e /persist/secrets/commonthing-recovery/signing-key")
    print("CANDIDATE_COLD_RESTORE_AND_NO_PAUSE_PASS")
    machine.wait_until_succeeds("test $(systemctl show -p NRestarts --value commonthing-recovery-transport.service) -ge 5", timeout=60)
    machine.fail("test -e /etc/weltgewebe/production-external-recovery.json")
    machine.succeed("systemctl start sshd.service")
    print("CANDIDATE_TRANSPORT_OUTAGE_EXCEEDS_OLD_LIMIT_PASS")
    # Real SSH, existing administrative identity, exact upstream CLI
    # stdout and root-owned readback. The sender is the actual system unit.
    machine.wait_until_succeeds("test -s /etc/weltgewebe/production-external-recovery.json", timeout=60)
    machine.succeed("python3 -I -B /etc/recovery-fixture.py verify-import")
    machine.succeed("journalctl -u commonthing-recovery-transport.service --no-pager | grep -F commonthing_recovery_transport=adopted")
    machine.fail("runuser -u alex -- ssh -o BatchMode=yes -o ConnectTimeout=5 commonserver true")
    machine.succeed("runuser -u alex -- python3 -I -B /etc/recovery-fixture.py negative-transport")
    machine.succeed("python3 -I -B /etc/recovery-fixture.py verify-import")
    print("CANDIDATE_REAL_SSH_ROOT_ADOPTION_AND_NEGATIVE_ACK_PASS")
    # Exercise the actual adapter at the two sides of the kernel exchange,
    # including a killed process which cannot execute Python cleanup.
    stage_probe = """
    import importlib.util
    import os
    from pathlib import Path
    import signal
    import tempfile
    from unittest.mock import patch

    spec = importlib.util.spec_from_file_location("stage_adapter", "/etc/recovery-stage-adapter.py")
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        target = root / "archive"
        target.mkdir()
        (target / "receipt").write_text("old")
        (target / "ciphertext").write_text("old-data")
        for after in (False, True):
            orphan = Path(tempfile.mkdtemp(prefix=".input-", dir=root))
            stage_dir = orphan / "archive"
            stage_dir.mkdir()
            (stage_dir / "receipt").write_text("new")
            (stage_dir / "ciphertext").write_text("new-data")
            exchange = adapter._exchange_directories
            def interrupted(left, right):
                if after:
                    exchange(left, right)
                os.kill(os.getpid(), signal.SIGKILL)
            child = os.fork()
            if child == 0:
                with patch.object(adapter, "_exchange_directories", interrupted):
                    adapter._publish_input_generation(stage_dir, target)
                os._exit(1)
            _, status = os.waitpid(child, 0)
            assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
            assert (target / "receipt").read_text() == ("new" if after else "old")
            assert (target / "ciphertext").read_text() == ("new-data" if after else "old-data")
            adapter._reap_input_stages(root)
            assert not orphan.exists()
            assert (target / "receipt").is_file()
    """
    machine.succeed("python3 -I -B -c " + shlex.quote(stage_probe))
    machine.succeed("mkdir -m 700 /var/lib/commonthing-recovery-input/.input-abcdefgh")
    machine.succeed("touch /var/lib/commonthing-recovery-input/.input-abcdefgh/incomplete")
    print("CANDIDATE_STAGE_EXCHANGE_INTERRUPTION_PASS")
    original=machine.succeed("sha256sum " + envelope).split()[0]
    machine.succeed("sleep 2; python3 -I -B /etc/recovery-fixture.py slow")
    machine.succeed("systemctl start " + stage)
    machine.fail("test -e /var/lib/commonthing-recovery-input/.input-abcdefgh")
    print("CANDIDATE_STAGE_ORPHAN_REAP_PASS")
    machine.wait_until_succeeds("test $(systemctl show -p MainPID --value " + producer + ") -gt 0", timeout=60)
    pid=machine.succeed("systemctl show -p MainPID --value " + producer).strip()
    ns="nsenter --target " + pid + " --mount --net -- runuser -u commonthing-recovery --"
    engine=ns+" env HOME=/var/lib/commonthing-recovery XDG_RUNTIME_DIR=/run/commonthing-recovery-engine PATH=/run/wrappers/bin:/run/current-system/sw/bin podman --cgroup-manager=cgroupfs"
    inventory=engine+" ps -a --no-trunc --filter label=org.heimgewebe.commonthing.recovery-run -q"
    machine.wait_until_succeeds("ids=$("+inventory+") && test -n \"$ids\"", timeout=60)
    cid=machine.succeed(inventory).strip()
    query="SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND state = 'active' AND query LIKE '%pg_sleep(60)%'"
    machine.wait_until_succeeds(engine+" exec "+shlex.quote(cid)+" psql -U postgres -Atc "+shlex.quote(query)+" | grep -Ex '[1-9][0-9]*'", timeout=40)
    print("CANDIDATE_SQL_IMPORT_ACTIVE")
    machine.succeed("test -f /proc/"+pid+"/root"+archive+"/latest-pull.receipt")
    machine.fail("test -e /proc/"+pid+"/root/home/alex/synthetic-outside-marker")
    machine.succeed(engine+" unshare test -f "+archive+"/latest-pull.receipt")
    machine.fail(engine+" unshare test -e /home/alex/synthetic-outside-marker")
    machine.succeed("grep -E '^CapEff:[[:space:]]+0+$' /proc/"+pid+"/status")
    machine.succeed("test $(awk '/^Uid:/{print $2}' /proc/"+pid+"/status) = $(id -u commonthing-recovery)")
    machine.fail(ns+" test -w /proc/sys/kernel/hostname")
    machine.fail(ns+" test -r /proc/kmsg")
    machine.fail(ns+" dmesg")
    machine.fail("runuser -u alex -- test -x /run/commonthing-recovery-private")
    machine.fail("runuser -u alex -- test -r /run/credentials/commonthing-recovery-producer.service/age-identity")
    print("CANDIDATE_PRODUCER_AND_PODMAN_NAMESPACE_AND_DAC_PASS")
    # An independent prepare request during real SQL must not clean the engine.
    pause_ids=machine.succeed(pause).split()
    assert len(pause_ids)==1
    machine.succeed("systemctl start "+prepare)
    machine.succeed("journalctl -u "+prepare+" --no-pager | grep -F commonthing_recovery_image_prepare=skipped_producer_busy")
    assert machine.succeed("systemctl show -p MainPID --value "+producer).strip()==pid
    assert machine.succeed(inventory).strip()==cid
    assert machine.succeed(pause).split()==pause_ids
    machine.wait_until_succeeds("test $(sha256sum "+envelope+" | cut -d\' \' -f1) != "+original, timeout=120)
    machine.succeed("python3 -I -B /etc/recovery-fixture.py verify")
    machine.wait_until_succeeds("! systemctl is-active --quiet "+producer+" && test ! -e /run/commonthing-recovery-private", timeout=30)
    machine.fail(pause)
    print("CANDIDATE_PREPARE_DURING_ACTIVE_RESTORE_PASS")
    # Start another slow restore for the existing stage-supersession test.
    original=machine.succeed("sha256sum " + envelope).split()[0]
    machine.succeed("sleep 2; python3 -I -B /etc/recovery-fixture.py slow")
    machine.succeed("systemctl start " + stage)
    machine.wait_until_succeeds("test $(systemctl show -p MainPID --value " + producer + ") -gt 0", timeout=60)
    pid=machine.succeed("systemctl show -p MainPID --value " + producer).strip()
    ns="nsenter --target " + pid + " --mount --net -- runuser -u commonthing-recovery --"
    engine=ns+" env HOME=/var/lib/commonthing-recovery XDG_RUNTIME_DIR=/run/commonthing-recovery-engine PATH=/run/wrappers/bin:/run/current-system/sw/bin podman --cgroup-manager=cgroupfs"
    inventory=engine+" ps -a --no-trunc --filter label=org.heimgewebe.commonthing.recovery-run -q"
    machine.wait_until_succeeds("ids=$("+inventory+") && test -n \"$ids\"", timeout=60)
    cid=machine.succeed(inventory).strip()
    query="SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND state = 'active' AND query LIKE '%pg_sleep(60)%'"
    machine.wait_until_succeeds(engine+" exec "+shlex.quote(cid)+" psql -U postgres -Atc "+shlex.quote(query)+" | grep -Ex '[1-9][0-9]*'", timeout=40)
    previous=machine.succeed("sha256sum /var/lib/commonthing-recovery-input/archive/latest-pull.receipt").split()[0]
    machine.succeed("sleep 2; python3 -I -B /etc/recovery-fixture.py normal")
    assert machine.succeed("sha256sum /var/lib/commonthing-recovery-input/archive/latest-pull.receipt").split()[0] == previous
    machine.succeed("systemctl start "+stage)
    machine.wait_until_succeeds("test $(sha256sum "+envelope+" | cut -d' ' -f1) != "+original, timeout=120)
    machine.succeed("python3 -I -B /etc/recovery-fixture.py verify")
    machine.wait_until_succeeds("! systemctl is-active --quiet "+producer+" && test ! -e /run/commonthing-recovery-private", timeout=30)
    machine.fail(pause)
    machine.wait_until_succeeds("python3 -I -B /etc/recovery-fixture.py verify-import", timeout=60)
    print("CANDIDATE_OVERLAPPING_STAGE_FRESH_PROOF_PASS")
    last=machine.succeed("sha256sum "+envelope).split()[0]
    machine.succeed("sleep 2; python3 -I -B /etc/recovery-fixture.py slow")
    machine.succeed("systemctl start "+stage)
    machine.wait_until_succeeds("test $(systemctl show -p MainPID --value "+producer+") -gt 0", timeout=60)
    pid=machine.succeed("systemctl show -p MainPID --value "+producer).strip()
    ns="nsenter --target "+pid+" --mount --net -- runuser -u commonthing-recovery --"
    engine=ns+" env HOME=/var/lib/commonthing-recovery XDG_RUNTIME_DIR=/run/commonthing-recovery-engine PATH=/run/wrappers/bin:/run/current-system/sw/bin podman --cgroup-manager=cgroupfs"
    inventory=engine+" ps -a --no-trunc --filter label=org.heimgewebe.commonthing.recovery-run -q"
    machine.wait_until_succeeds("ids=$("+inventory+") && test -n \"$ids\"",timeout=60)
    newcid=machine.succeed(inventory).strip()
    machine.wait_until_succeeds(engine+" exec "+shlex.quote(newcid)+" psql -U postgres -Atc "+shlex.quote(query)+" | grep -Ex '[1-9][0-9]*'",timeout=40)
    machine.succeed("systemctl kill --signal=KILL --kill-whom=main "+producer)
    machine.wait_until_succeeds("systemctl is-failed "+producer+" && test ! -e /run/commonthing-recovery-private",timeout=60)
    assert machine.succeed("sha256sum "+envelope).split()[0]==last
    machine.fail(pause)
    machine.fail("journalctl -u "+producer+" --no-pager | grep -F 'pg_sleep(60)'")
    print("CANDIDATE_SIGKILL_ACTIVE_IMPORT_AND_LAST_PROOF_PASS")
    ext="runuser -u commonthing-recovery -- env HOME=/var/lib/commonthing-recovery XDG_RUNTIME_DIR=/run/commonthing-recovery-engine PATH=/run/wrappers/bin:/run/current-system/sw/bin podman --cgroup-manager=cgroupfs"
    assert not machine.succeed(ext+" ps -a --filter label=org.heimgewebe.commonthing.recovery-run -q").strip()
    print("CANDIDATE_NO_OWN_CONTAINERS_AFTER_INTERRUPT_PASS")


    # Boot with a labeled orphan and an unrelated container, with no new proof.
    machine.succeed("rm /var/lib/heim-pc-restic-recovery-probe/commonthing-artifact-proof.json")
    image = "docker.io/library/postgres:16.15@sha256:5db6dac2ef5dcff512f4f00a009c3c332b9f2f28f24277175bf3e4a3d02ef83a"
    owned = machine.succeed(ext + " create --pull=never --network=none --name synthetic-recovery-orphan --label org.heimgewebe.commonthing.recovery-run=fixture " + image + " true").strip()
    other = machine.succeed(ext + " create --pull=never --network=none --name synthetic-unrelated " + image + " true").strip()
    assert owned != other
    machine.succeed(ext+" container exists "+shlex.quote(owned))
    machine.succeed(ext+" container exists "+shlex.quote(other))
    assert not machine.succeed(ext+" ps -q").strip()
    # The direct fixture Podman commands can leave a rootless pause helper
    # in the NixOS test driver's backdoor.service cgroup. On CI that helper
    # survived SIGHUP and was SIGKILLed only after a 90s shutdown timeout.
    # Reap only that identified disposable fixture helper, not the stopped
    # containers whose persisted labels the real reboot must still test.
    fixture_pause = machine.succeed(pause+" || true").split()
    if fixture_pause:
        assert len(fixture_pause) == 1 and fixture_pause[0].isdigit()
        fixture_pid = fixture_pause[0]
        machine.succeed(
            "test \"$(awk '/^Uid:/{print $3}' /proc/"+fixture_pid+"/status)\" = \"$(id -u commonthing-recovery)\" && "
            "test \"$(cat /proc/"+fixture_pid+"/comm)\" = 'podman pause' && "
            "cg=$(systemctl show -p ControlGroup --value backdoor.service) && test -n \"$cg\" && "
            "grep -Fx \"0::$cg\" /proc/"+fixture_pid+"/cgroup && "
            "kill -KILL "+fixture_pid
        )
        machine.wait_until_succeeds("! "+pause, timeout=10)
    print("CANDIDATE_FIXTURE_PAUSE_REAP_PASS")
    # No Podman command here: it could create another pause helper.
    machine.reboot()
    machine.wait_for_unit("multi-user.target", timeout=180)
    machine.wait_until_succeeds("test $(systemctl show -p ExecMainStartTimestampMonotonic --value " + prepare + ") -gt 0 && ! systemctl is-active --quiet " + prepare, timeout=180)
    machine.succeed("test $(systemctl show -p Result --value " + prepare + ") = success")
    machine.fail(pause)
    assert not machine.succeed(ext+" ps -a --filter label=org.heimgewebe.commonthing.recovery-run -q").strip()
    machine.succeed(ext+" container exists "+shlex.quote(other))
    machine.fail(ext+" container exists "+shlex.quote(owned))
    machine.succeed("test ! -e /run/commonthing-recovery-private")
    assert machine.succeed("sha256sum "+envelope).split()[0]==last
    machine.succeed(ext+" rm "+shlex.quote(other))
    machine.fail("test -e /run/commonthing-recovery-test-registry-ready")
    print("CANDIDATE_REBOOT_LABEL_BOUND_CLEANUP_PASS")
    # The cache was sufficient on reboot despite an unavailable registry.
    # Now remove only the synthetic image and prove exhaustion fails closed.
    machine.succeed("systemctl stop recovery-test-registry.service")
    machine.succeed(ext+" image rm "+shlex.quote(image))
    machine.fail("systemctl start "+prepare)
    machine.succeed("test $(systemctl show -p Result --value "+prepare+") = exit-code")
    machine.succeed("journalctl -b -u "+prepare+" --no-pager | grep -F 'commonthing_recovery_image_prepare=pull_exhausted'")
    machine.succeed("test $(journalctl -b -u "+prepare+" --no-pager | grep -c 'commonthing_recovery_image_prepare=pull_failed attempt=') = 6")
    assert machine.succeed("sha256sum "+envelope).split()[0]==last
    print("CANDIDATE_REGISTRY_RETRY_EXHAUSTION_FAILS_CLOSED_PASS")

  '';
}
