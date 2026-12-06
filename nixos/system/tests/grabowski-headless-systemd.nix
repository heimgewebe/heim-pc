{ pkgs }:
let
  operator = import ../modules/grabowski-operator-package.nix { inherit pkgs; };
  broker = import ../modules/grabowski-broker-package.nix {
    inherit pkgs;
    lib = pkgs.lib;
    packageOnly = true;
  };
  revision = "3c24b77c-nixos-lock264e747ad05a-contract68f334e7af2d";

  # Isolated VM only: one harmless fixed command, never a production allowlist.
  benignResponse = builtins.toJSON {
    schema_version = 1;
    kind = "grabowski.critical_user_data_inventory_status.v1";
    status = "running";
    scanner_sha256 = null;
    contract_sha256 = null;
    unit = "vm-only-unchanged-host";
    unit_state = {
      load = "loaded";
      active = "active";
      sub = "running";
      result = "success";
    };
    result_sha256 = null;
  };
  benignResponseFile = pkgs.writeText "vm-only-rootbroker-readback.json" benignResponse;
  syntheticPolicy = pkgs.writeText "vm-only-rootbroker-policy-NOT-PRODUCTION.json" (builtins.toJSON {
    schema_version = 2;
    actions.critical_user_data_inventory_read = {
      enabled = true;
      target_pattern = ".*";
      argv = [ "${pkgs.coreutils}/bin/cat" "${benignResponseFile}" ];
      timeout_seconds = 5;
      allowed_peer_uid = 1000;
      allowed_peer_unit = "grabowski-operator.service";
    };
  });


  verifyIdentity = pkgs.writeText "grabowski-verify-systemd-identity.py" ''
    import grp
    import os
    from pathlib import Path
    import subprocess
    import sys

    sys.path.insert(0, "${broker}/lib/grabowski")
    import grabowski_nixos_unit_authority as authority

    def systemctl_property(prop):
        return subprocess.check_output(
            ["${pkgs.systemd}/bin/systemctl", "show", "grabowski-operator.service",
             "--property=" + prop, "--value", "--no-pager"],
            text=True, timeout=10,
        ).strip()

    pid = int(systemctl_property("MainPID"))
    if pid <= 1 or systemctl_property("ActiveState") != "active":
        raise SystemExit("operator is not an active systemd MainPID")
    expected = [
        "${operator}/bin/grabowski-operator", "-m", "grabowski_operator",
        "--transport", "streamable-http", "--host", "127.0.0.1", "--port", "18181",
    ]
    observed = [
        part.decode("utf-8", "strict")
        for part in (Path("/proc") / str(pid) / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    ]
    if observed != expected:
        raise SystemExit("NixOS systemd MainPID /proc command identity mismatch")
    gid = grp.getgrnam("grabowski").gr_gid
    groups = (Path("/proc") / str(pid) / "status").read_text().splitlines()
    group_rows = [row for row in groups if row.startswith("Groups:")]
    if len(group_rows) != 1 or str(gid) not in group_rows[0].split()[1:]:
        raise SystemExit("operator system service did not receive restricted socket group")
    fragment = Path(systemctl_property("FragmentPath"))
    if not authority.fragment_trusted(fragment):
        print("systemd FragmentPath=", fragment, "resolved=", fragment.resolve(strict=False))
        paths = [Path("/nix"), Path("/nix/store"), Path("/etc"),
                 Path("/etc/systemd"), Path("/etc/systemd/system"),
                 fragment, fragment.resolve(strict=False)]
        for candidate in paths:
            try:
                linked = candidate.lstat()
                resolved = candidate.stat()
                print("trust-path", candidate,
                      "lmode", oct(linked.st_mode), "luid", linked.st_uid,
                      "mode", oct(resolved.st_mode), "uid", resolved.st_uid,
                      "symlink", candidate.is_symlink())
            except OSError as exc:
                print("trust-path-unavailable", candidate, type(exc).__name__, str(exc))
        raise SystemExit("NixOS root broker did not accept systemd's immutable FragmentPath")
    authorized_args = authority.expected_operator_argv(
        environ={"GRABOWSKI_NIXOS_OPERATOR_ENTRYPOINT": "${operator}/bin/grabowski-operator"},
    )
    if tuple(expected) != authorized_args:
        raise SystemExit("root broker expected command line does not match MainPID")
    print("verified systemd MainPID, exact argv, restricted socket group and root-controlled unit")
  '';

  verifyMcp = pkgs.writeText "grabowski-verify-service-mcp.py" ''
    import asyncio
    import json
    from pathlib import Path

    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    expected = set(json.loads(
        Path("${operator}/share/grabowski/config/runtime-entrypoint.json").read_text()
    )["expected_tools"])
    assert len(expected) == 209

    async def main():
        async with streamablehttp_client(
            "http://127.0.0.1:18181/mcp", timeout=10,
        ) as (read, write, *_):
            async with ClientSession(read, write) as session:
                await asyncio.wait_for(session.initialize(), timeout=25)
                listing = await asyncio.wait_for(session.list_tools(), timeout=25)
                observed = {entry.name for entry in listing.tools}
                if observed != expected:
                    raise SystemExit(
                        "headless VM MCP surface changed: missing="
                        + str(sorted(expected - observed))
                        + " unexpected=" + str(sorted(observed - expected))
                    )
                print("verified all 209 MCP tools in systemd-run NixOS")
                # Use the unchanged original operator MainPID and the only
                # allowlisted VM command: immutable coreutils cat.
                answer = await asyncio.wait_for(session.call_tool(
                    "grabowski_critical_user_data_inventory_read",
                    {"operation": "status", "scanner_sha256": "a" * 64,
                     "contract_sha256": "b" * 64},
                ), timeout=50)
                if getattr(answer, "isError", False):
                    raise SystemExit("positive original MCP broker call returned an error")
                candidates = [getattr(answer, "structuredContent", None)]
                for item in answer.content:
                    try:
                        candidates.append(json.loads(item.text))
                    except (AttributeError, ValueError, TypeError):
                        pass
                valid = False
                for candidate in candidates:
                    if (isinstance(candidate, dict) and "success" not in candidate
                        and isinstance(candidate.get("result"), dict)):
                        candidate = candidate["result"]
                    if (isinstance(candidate, dict) and candidate.get("success") is True
                        and candidate.get("broker_returncode") == 0
                        and isinstance(candidate.get("result"), dict)
                        and candidate["result"].get("status") == "running"):
                        valid = True
                if not valid:
                    raise SystemExit("MainPID broker did not execute VM-only fixed file read: " + str(candidates)[:1000])
                print("original operator/MainPID/rootbroker positive VM action passed")
    asyncio.run(main())
  '';


  verifyOriginalPolicy = pkgs.writeText "grabowski-verify-original-policy.py" ''
    from pathlib import Path
    import sys
    import tempfile

    sys.path.insert(0, "${broker}/lib/grabowski")
    from grabowski_privileged_broker import load_root_config, resolve_regular_execution, claim_once

    config = load_root_config(Path("/etc/grabowski/privileged-actions.json"))
    assert config["schema_version"] == 2
    assert set(config["actions"]) == {"critical_user_data_inventory_read"}
    resolution = resolve_regular_execution(config, {
        "action": "critical_user_data_inventory_read", "target": "VM-only",
    })
    assert resolution["mode"] == "template"
    assert resolution["argv"] == ["${pkgs.coreutils}/bin/cat", "${benignResponseFile}"]
    assert resolution["allowed_peer_uid"] == 1000
    assert resolution["allowed_peer_unit"] == "grabowski-operator.service"
    try:
        resolve_regular_execution(config, {"action": "not-allowed", "target": "VM-only"})
    except PermissionError:
        pass
    else:
        raise SystemExit("original broker accepted an unlisted action")
    with tempfile.TemporaryDirectory() as temp:
        replay_dir = Path(temp) / "used"
        claim_once(replay_dir, "abcdef0123456789abcdef0123456789")
        try:
            claim_once(replay_dir, "abcdef0123456789abcdef0123456789")
        except FileExistsError:
            pass
        else:
            raise SystemExit("original broker replay guard admitted reuse")
    print("original policy loader, resolver, deny and replay checks passed")
  '';

  wrongMainPid = pkgs.writeText "grabowski-negative-wrong-mainpid.py" ''
    import grp
    import hashlib
    import json
    import os
    import pwd
    import socket
    import time

    now = int(time.time())
    reference = {
        "schema_version": 1,
        "execution": "unprivileged-reference-only",
        "may_execute": False,
        "requires_external_privileged_agent": True,
        "replay_policy": "single-use-external-broker",
        "action": "critical_user_data_inventory_read",
        "target": "VM-only",
        "justification": "Negative MainPID test on isolated virtual host",
        "request_id": "abcdefffabcdefffabcdefffabcdefff",
        "created_at_unix": now,
        "expires_at_unix": now + 60,
    }
    raw = json.dumps(reference, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    reference["reference_sha256"] = hashlib.sha256(raw).hexdigest()
    account = pwd.getpwnam("alex")
    os.setgroups([grp.getgrnam("grabowski").gr_gid])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(25)
        client.connect("/run/grabowski/privileged-broker.sock")
        client.sendall(json.dumps(reference).encode())
        client.shutdown(socket.SHUT_WR)
        response = client.recv(65536)
    parsed = json.loads(response)
    if "systemd MainPID" not in parsed.get("error", ""):
        raise SystemExit("wrong-MainPID request was not rejected: " + repr(parsed))
    print("correct UID/group but wrong MainPID denied by original broker")
  '';

  rootBrokerNegative = pkgs.writeText "grabowski-broker-no-policy.py" ''
    import json
    import socket

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(18)
        client.connect("/run/grabowski/privileged-broker.sock")
        client.sendall(b"{}")
        client.shutdown(socket.SHUT_WR)
        payload = client.recv(4096)
    parsed = json.loads(payload)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("error"), str):
        raise SystemExit("root broker accepted invalid privileged reference")
    print("verified real systemd per-request broker rejects invalid request")
  '';

  nonmemberNegative = pkgs.writeText "grabowski-broker-deny-nonmember.py" ''
    import socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(4)
        try:
            client.connect("/run/grabowski/privileged-broker.sock")
        except PermissionError:
            print("verified alex session cannot connect to root broker socket")
        else:
            raise SystemExit("ordinary alex process bypassed systemd-only group grant")
  '';
  # Guest-only proof: import the actual immutable installed executor and
  # exercise only its containment and lock predicates. No activation request,
  # boot selection, closure switch or privileged broker action is issued.
  verifyDay2Service = pkgs.writeText "day2-guest-service-regression.py" ''
    import importlib.util
    import sys
    from pathlib import Path

    wrapper = Path("/run/current-system/sw/bin/heim-pc-nixos-activation-executor").resolve(strict=True)
    source = wrapper.parent.parent / "libexec/heim-pc-nixos-day2/scripts/nixos_day2_activation.py"
    assert source.is_file() and str(source).startswith("/nix/store/")
    spec = importlib.util.spec_from_file_location("day2_guest_executor", source)
    assert spec is not None and spec.loader is not None
    executor = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = executor
    spec.loader.exec_module(executor)
    request, expected = sys.argv[1:]
    executor._require_root()
    if expected == "accept":
        scope = executor._require_dedicated_scope(request)
        assert scope == executor.DEDICATED_SERVICE_TEMPLATE.format(request_id=request)
        with executor._exclusive_lock(scope):
            assert executor._read_scope_pids(executor._scope_cgroup_dir(scope)) == {executor.os.getpid()}
        print("DAY2-GUEST-SERVICE-ACCEPTED")
    else:
        messages = {"wrong-request": "dedicated transient scope",
                    "unsafe-lifecycle": "manager identity or lifecycle mismatch"}
        assert expected in messages
        try:
            executor._require_dedicated_scope(request)
        except executor.RuntimeExecutorError as exc:
            assert messages[expected] in str(exc), str(exc)
            print("DAY2-GUEST-SERVICE-REJECTED " + expected)
        else:
            raise AssertionError("unsafe service was accepted")
  '';
in
pkgs.testers.runNixOSTest {
  name = "heim-pc-grabowski-headless-systemd";
  globalTimeout = 2400;

  nodes.machine = { config, lib, pkgs, ... }: {
    imports = [
      ../modules/grabowski-production.nix
      ../modules/grabowski-broker-package.nix
      ../modules/day2-activation.nix
    ];
    # Exercise the unchanged Heim-PC closure-name validator in this guest.
    networking.hostName = "heim-pc";
    heimPc.day2Activation.enable = true;
    system.stateVersion = "26.05";
    users.groups.alex = { };
    users.users.alex = {
      isNormalUser = true;
      uid = 1000;
      group = "alex";
      # Production enables linger. Without it, logind removes the runtime
      # directory after a user-manager crash, cancelling systemd's restart.
      linger = true;
      home = "/home/alex";
      createHome = true;
    };
    services.getty.autologinUser = null;
    # Use the actual production rule and upstream PPD action definitions,
    # without starting PPD or applying hardware-specific thermal settings.
    security.polkit.enable = true;
    security.polkit.extraConfig = (import ../modules/thermal-mitigation.nix {
      inherit config lib pkgs;
    }).security.polkit.extraConfig;
    # This VM has no physical Btrfs/Seagate partition. Use the SAME
    # virtualisation.fileSystems + fileSystems pattern as the existing
    # firstboot-credentials VM test: otherwise the NixOS test driver discards
    # /persist and our root policy start fails because persist.mount is absent.
    # This is an isolated ephemeral QEMU disk, never the physical Seagate.
    virtualisation.useDefaultFilesystems = true;
    virtualisation.emptyDiskImages = [ 256 ];
    virtualisation.fileSystems."/persist" = {
      device = "/dev/vdb";
      fsType = "ext4";
      autoFormat = true;
    };
    fileSystems."/persist" = {
      device = "/dev/vdb";
      fsType = "ext4";
    };
    systemd.services.grabowski-test-seed-policy = {
      description = "VM-only synthetic single-safe-action root-owned broker policy";
      requires = [ "persist.mount" ];
      after = [ "persist.mount" ];
      before = [ "grabowski-private-policy-install.service" ];
      serviceConfig = {
        Type = "oneshot";
        # Seed exactly once: the unit stays active so later policy starts
        # cannot silently replace an intentionally unsafe/missing VM source.
        RemainAfterExit = true;
        UMask = "0077";
        ExecStart = "${pkgs.writeShellScript "grabowski-test-seed-policy" ''
          set -eu
          ${pkgs.coreutils}/bin/install -d -m 0700 /persist/secrets /persist/secrets/grabowski
          ${pkgs.coreutils}/bin/install -m 0600 ${syntheticPolicy} /persist/secrets/grabowski/privileged-actions.json
          ${pkgs.coreutils}/bin/chmod 0600 /persist/secrets/grabowski/privileged-actions.json
        ''}";
      };
    };
    systemd.services.grabowski-private-policy-install = {
      requires = [ "grabowski-test-seed-policy.service" ];
      after = [ "grabowski-test-seed-policy.service" ];
    };
    heimPc.grabowskiProduction = {
      enable = true;
      operatorPackage = operator;
      brokerPackage = broker;
      releaseId = revision;
    };
    virtualisation.memorySize = 4096;
    virtualisation.cores = 2;
    documentation.enable = false;
    environment.systemPackages = [ pkgs.coreutils pkgs.shadow pkgs.gnugrep pkgs.power-profiles-daemon ];
  };

  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target", timeout=240)
    for cmd in (
        "systemctl is-active persist.mount",
        "systemctl status grabowski-test-seed-policy.service --no-pager -l",
        "systemctl status grabowski-private-policy-install.service --no-pager -l",
        "systemctl status grabowski-privileged-broker.socket --no-pager -l",
        "journalctl -u grabowski-test-seed-policy.service -b --no-pager -n 50",
        "journalctl -u grabowski-private-policy-install.service -b --no-pager -n 50",
    ):
        code, output = machine.execute(cmd)
        print("PRIVATE-POLICY-DIAG:", cmd, "code", code, output[-5500:])
    machine.wait_until_succeeds(
        "systemctl is-active grabowski-private-policy-install.service", timeout=45,
    )
    with subtest("private source copied into root-only /etc before broker/socket activation"):
        machine.succeed("test -s /persist/secrets/grabowski/privileged-actions.json")
        machine.succeed("test -s /etc/grabowski/privileged-actions.json")
        machine.succeed("test $(stat -c %a /persist/secrets/grabowski) = 700")
        machine.succeed("test $(stat -c %a /persist/secrets/grabowski/privileged-actions.json) = 600")
        machine.succeed("test $(stat -c %a /etc/grabowski) = 755")
        machine.succeed("test $(stat -c %a /etc/grabowski/privileged-actions.json) = 600")
        machine.succeed("cmp /persist/secrets/grabowski/privileged-actions.json /etc/grabowski/privileged-actions.json")
        machine.succeed("${pkgs.python3}/bin/python3 ${verifyOriginalPolicy}")
        machine.succeed(
            "su -s ${pkgs.bash}/bin/bash -c "
            "'stat -c %U /etc/grabowski/privileged-actions.json | grep -qx root' alex"
        )
        machine.succeed(
            "su -s ${pkgs.bash}/bin/bash -c "
            "'test ! -r /etc/grabowski/privileged-actions.json' alex"
        )
    machine.wait_until_succeeds(
        "systemctl is-active grabowski-privileged-broker.socket", timeout=160,
    )
    machine.wait_until_succeeds(
        "systemctl is-active grabowski-operator.service", timeout=160,
    )
    with subtest("systemd root-controlled unit and exact operator MainPID"):
        machine.succeed("${pkgs.python3}/bin/python3 ${verifyIdentity}")
        machine.succeed("test $(stat -c %a /run/grabowski) = 750")
        machine.succeed("test $(stat -c %a /run/grabowski/privileged-broker.sock) = 660")
        machine.succeed("test $(stat -c %U /run/grabowski/privileged-broker.sock) = root")
        machine.succeed("test $(stat -c %G /run/grabowski/privileged-broker.sock) = grabowski")
        machine.fail("id -nG alex | grep -qw grabowski")
    with subtest("headless service can hold only the transient power profile permission"):
        machine.succeed("systemctl start polkit.service")
        hold = "org.freedesktop.UPower.PowerProfiles.hold-profile"
        check = "${pkgs.polkit.bin}/bin/pkcheck --action-id "
        pid = machine.succeed("systemctl show -P MainPID grabowski-operator.service").strip()
        assert pid.isdigit() and int(pid) > 1
        machine.succeed("test $(systemctl show -P NoNewPrivileges grabowski-operator.service) = yes")
        machine.succeed(check + hold + " --process " + pid)
        for action in ("switch-profile", "configure-action", "configure-battery-aware"):
            code, output = machine.execute(
                check + "org.freedesktop.UPower.PowerProfiles." + action + " --process " + pid
            )
            assert code == 1, (action, code, output)
        # Use the actual operator identity, not a possibly unrelated test user.
        # Neither a similarly sandboxed nor an ordinary separate unit may
        # inherit the grant. Disable systemd expansion so Bash receives its
        # own PID and status expressions verbatim.
        import shlex
        user = machine.succeed("systemctl show -P User grabowski-operator.service").strip()
        assert user and user != "root"
        for nnp in ("yes", "no"):
            machine.succeed(
                "systemd-run --wait --collect --expand-environment=no "
                "--property=User=" + shlex.quote(user) + " "
                "--property=NoNewPrivileges=" + nnp + " --pipe "
                "${pkgs.bash}/bin/bash -c '"
                + check + hold + " --process \"$$\"; test $? = 1'"
            )
    with subtest("packaged Grabowski job retention runs under real systemd sandbox"):
        # Real VM: test the pinned executable and root provisioning under
        # ProtectHome, not a bypass through the developer checkout.
        machine.succeed("systemctl is-active grabowski-runtime-retention.timer")
        machine.succeed("test -d /home/alex/.local/state/grabowski")
        machine.succeed("test $(stat -c %a /home/alex/.local/state/grabowski/jobs) = 700")
        machine.succeed("test $(stat -c %U /home/alex/.local/state/grabowski/jobs) = alex")
        machine.succeed("systemctl start grabowski-runtime-retention.service")
        machine.succeed("test $(systemctl show -P Result grabowski-runtime-retention.service) = success")
        machine.succeed("test $(systemctl show -P ExecMainStatus grabowski-runtime-retention.service) = 0")
        machine.succeed("test -d /home/alex/.local/state/grabowski/job-archive")
    with subtest("completed systemd unit has numeric unix invocation timestamps"):
        # Real guest-systemd contract for the recovery probe's --timestamp=unix
        # parser: a mocked systemctl show output alone would miss version drift.
        output = machine.succeed(
            "systemctl --system --timestamp=unix show "
            "-p LoadState -p Result -p ExecMainStatus -p ExecMainCode "
            "-p ExecMainStartTimestamp -p ExecMainExitTimestamp "
            "-p ExecMainStartTimestampMonotonic -p ExecMainExitTimestampMonotonic "
            "-p InvocationID grabowski-private-policy-install.service"
        )
        actual = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        assert (actual.get("LoadState"), actual.get("Result"),
                actual.get("ExecMainStatus"), actual.get("ExecMainCode")) == (
                    "loaded", "success", "0", "1"), actual
        started, exited = (actual["ExecMainStartTimestamp"],
                           actual["ExecMainExitTimestamp"])
        assert started.startswith("@") and started[1:].isdigit(), actual
        assert exited.startswith("@") and exited[1:].isdigit(), actual
        assert 0 < int(started[1:]) <= int(exited[1:]), actual
        start_mono = actual["ExecMainStartTimestampMonotonic"]
        exit_mono = actual["ExecMainExitTimestampMonotonic"]
        assert start_mono.isdigit() and exit_mono.isdigit(), actual
        assert 0 < int(start_mono) < int(exit_mono), actual
        identity = actual["InvocationID"]
        assert len(identity) == 32 and all(c in "0123456789abcdef" for c in identity), actual
        print("real KVM systemd Unix timestamp and InvocationID format verified")
    with subtest("real headless MCP initialize/list_tools"):
        machine.wait_until_succeeds(
            "PYTHONPATH=${operator}/lib/python3.12/site-packages "
            "${pkgs.python312}/bin/python3 -B ${verifyMcp}",
            timeout=160,
        )
    with subtest("user manager crash restarts without replacing Grabowski MainPID"):
        machine.wait_until_succeeds("systemctl is-active user@1000.service", timeout=120)
        manager_before = machine.succeed(
            "systemctl show -P MainPID user@1000.service"
        ).strip()
        operator_before = machine.succeed(
            "systemctl show -P MainPID grabowski-operator.service"
        ).strip()
        assert manager_before.isdigit() and int(manager_before) > 1
        assert operator_before.isdigit() and int(operator_before) > 1
        machine.succeed(
            "systemctl kill --kill-whom=main --signal=SIGKILL user@1000.service"
        )
        machine.wait_until_succeeds(
            "test $(systemctl show -P MainPID user@1000.service) -gt 1 "
            f"&& test $(systemctl show -P MainPID user@1000.service) -ne {manager_before}",
            timeout=120,
        )
        machine.succeed("systemctl is-active grabowski-operator.service")
        operator_after = machine.succeed(
            "systemctl show -P MainPID grabowski-operator.service"
        ).strip()
        assert operator_after == operator_before, (operator_before, operator_after)
        machine.wait_until_succeeds(
            "PYTHONPATH=${operator}/lib/python3.12/site-packages "
            "${pkgs.python312}/bin/python3 -B ${verifyMcp}",
            timeout=120,
        )

    with subtest("immutable Day2 preparation is unprivileged and rejects invalid input"):
        wrapper = "/run/current-system/sw/bin/heim-pc-nixos-day2-prepare"
        assert machine.succeed("readlink -f " + wrapper).startswith("/nix/store/")
        for mode in ("", " prepare-observation"):
            output = machine.succeed(
                "su -s ${pkgs.bash}/bin/bash -c "
                "'test \"$(id -u)\" = 1000 || exit 2; printf \"{}\" | "
                + wrapper + mode + " 2>&1; test $? = 1' alex"
            )
            assert output.strip() == "Day2 dispatch not prepared (ProvenanceError)", output
        machine.succeed(
            "test -d /run/heim-pc/nixos-activation/requests && "
            "test -z \"$(ls -A /run/heim-pc/nixos-activation/requests)\""
        )
    with subtest("Day2 executor containment accepts only the actual safe manager service"):
        # All commands run inside the isolated NixOS test guest, never on
        # the physical machine. This proves admission predicates, not an
        # authorized production launch or an activation.
        prefix = (
            "systemd-run --wait --collect --property=Type=exec "
            "--property=Restart=no --property=KillMode=mixed "
            "--property=TimeoutStopSec=infinity "
        )
        probe = "${pkgs.python3}/bin/python3 -I -B ${verifyDay2Service} "
        output = machine.succeed(
            prefix + "--unit=heim-pc-nixos-day2-vm-safe.service "
            "--property=RuntimeMaxSec=infinity --pipe " + probe + "vm-safe accept"
        )
        assert "DAY2-GUEST-SERVICE-ACCEPTED" in output, output
        output = machine.succeed(
            prefix + "--unit=heim-pc-nixos-day2-vm-other.service "
            "--property=RuntimeMaxSec=infinity --pipe " + probe + "vm-wrong wrong-request"
        )
        assert "DAY2-GUEST-SERVICE-REJECTED wrong-request" in output, output
        output = machine.succeed(
            prefix + "--unit=heim-pc-nixos-day2-vm-unsafe.service "
            "--property=RuntimeMaxSec=60s --pipe " + probe + "vm-unsafe unsafe-lifecycle"
        )
        assert "DAY2-GUEST-SERVICE-REJECTED unsafe-lifecycle" in output, output
        machine.succeed("test ! -e /run/heim-pc/nixos-activation/requests/vm-safe")
    with subtest("canonical per-request root broker is fail-closed"):
        machine.succeed("${pkgs.python3}/bin/python3 ${rootBrokerNegative}")
        machine.succeed("${pkgs.python3}/bin/python3 ${wrongMainPid}")
        machine.succeed(
            "su -s ${pkgs.bash}/bin/bash -c "
            "'${pkgs.python3}/bin/python3 ${nonmemberNegative}' alex"
        )
        machine.succeed("test -s /etc/grabowski/privileged-actions.json")
    # A stale valid target must not override a missing/unsafe source on /persist.
    with subtest("unsafe source blocks broker socket and operator"):
        machine.succeed(
            "systemctl stop grabowski-operator.service "
            "grabowski-privileged-broker.socket "
            "grabowski-private-policy-install.service"
        )
        machine.succeed("chmod 0644 /persist/secrets/grabowski/privileged-actions.json")
        machine.succeed("test -s /etc/grabowski/privileged-actions.json")
        machine.fail("systemctl start grabowski-privileged-broker.socket")
        machine.fail("systemctl is-active grabowski-private-policy-install.service")
        machine.fail("systemctl is-active grabowski-privileged-broker.socket")
        machine.fail("systemctl is-active grabowski-operator.service")
        machine.succeed("chmod 0600 /persist/secrets/grabowski/privileged-actions.json")
        machine.succeed("systemctl reset-failed grabowski-private-policy-install.service")
        machine.succeed("systemctl start grabowski-privileged-broker.socket")
        machine.succeed("systemctl is-active grabowski-private-policy-install.service")
        machine.succeed("systemctl is-active grabowski-privileged-broker.socket")
    with subtest("missing source blocks broker despite stale valid /etc"):
        machine.succeed(
            "systemctl stop grabowski-operator.service "
            "grabowski-privileged-broker.socket "
            "grabowski-private-policy-install.service"
        )
        machine.succeed("rm /persist/secrets/grabowski/privileged-actions.json")
        machine.succeed("test -s /etc/grabowski/privileged-actions.json")
        machine.fail("systemctl start grabowski-privileged-broker.socket")
        machine.fail("systemctl is-active grabowski-private-policy-install.service")
        machine.fail("systemctl is-active grabowski-privileged-broker.socket")
        machine.fail("systemctl is-active grabowski-operator.service")
  '';
}
