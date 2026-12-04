{ pkgs, nixer }:
let
  clientPython = pkgs.python3.withPackages (ps: [ ps.mcp ps.httpx2 ]);
  verifyMcp = pkgs.writeText "nixer-headless-mcp-proof.py" ''
    import asyncio
    from mcp import ClientSession
    from httpx2 import Timeout
    from mcp.client.streamable_http import (
        create_mcp_http_client,
        streamable_http_client,
    )

    expected = {
        "nixer_status", "flake_metadata", "flake_show", "flake_check",
        "eval_attr", "nixos_option", "nixos_options",
        "derivation_show", "build_dry_run",
    }

    async def main():
        # MCP 2 removed the old client and exposes two transport streams.
        # Keep explicit HTTP and per-RPC timeouts; do not skip real MCP calls.
        async with (
            create_mcp_http_client(timeout=Timeout(15, read=30)) as client,
            streamable_http_client(
                "http://127.0.0.1:18187/mcp", http_client=client,
            ) as (read, write),
        ):
            async with ClientSession(read, write) as session:
                await asyncio.wait_for(session.initialize(), timeout=30)
                response = await asyncio.wait_for(session.list_tools(), timeout=30)
                observed = {item.name for item in response.tools}
                if observed != expected:
                    raise SystemExit(
                        "Nixer original MCP surface changed: missing="
                        + str(sorted(expected - observed))
                        + " unexpected=" + str(sorted(observed - expected))
                    )
                status = await asyncio.wait_for(
                    session.call_tool("nixer_status", {}), timeout=30,
                )
                if getattr(status, "isError", False):
                    raise SystemExit("Nixer status rejected in headless system scope")
                print("verified original Nixer MCP in independent system service")

    asyncio.run(main())
  '';

  common = { pkgs, ... }: {
    imports = [
      nixer.nixosModules.default
      ../modules/nixer-headless.nix
    ];
    system.stateVersion = "26.05";
    networking.hostName = "nixer-headless-proof";
    users.users.alex = {
      isNormalUser = true;
      uid = 1000;
      # Match the physical host primary GID: newuidmap validates passwd GID.
      group = "users";
      home = "/home/alex";
      createHome = true;
      linger = false;
    };
    services.getty.autologinUser = null;
    virtualisation.podman.enable = true;
    heimPc.nixerHeadless.enable = true;
    virtualisation.memorySize = 3072;
    virtualisation.cores = 2;
    documentation.enable = false;
  };
in
pkgs.testers.runNixOSTest {
  name = "heim-pc-nixer-headless-systemd";
  globalTimeout = 1800;

  nodes = {
    # Exact production unit: no image in fresh VM => fail-closed start.
    missing = { ... }: { imports = [ common ]; };
    # Test-only override, NEVER a production preflight bypass. The real
    # package and real systemd MainPID are otherwise left unchanged.
    proof = { lib, pkgs, ... }: {
      imports = [ common ];
      systemd.services.nixer-headless.serviceConfig.ExecStartPre =
        lib.mkForce "${pkgs.coreutils}/bin/true";
    };
  };

  testScript = ''
    missing.start()
    missing.wait_for_unit("multi-user.target", timeout=180)
    missing.succeed("test $(grep -xc 'alex:100000:65536' /etc/subuid) = 1")
    missing.succeed("test $(grep -xc 'alex:100000:65536' /etc/subgid) = 1")
    missing.wait_until_succeeds("systemctl is-active nixer-podman-namespace.service", timeout=180)
    missing.succeed("systemctl show nixer-podman-namespace.service --property=NoNewPrivileges --value | grep -qx no")
    with subtest("missing pinned OCI image denies headless Nixer start"):
        missing.wait_until_succeeds(
            "systemctl is-failed nixer-headless.service", timeout=150,
        )
        missing.fail("systemctl is-active nixer-headless.service")
        missing.succeed(
            "systemctl show nixer-headless.service --property=User "
            "--value | grep -qx alex"
        )
        missing.succeed(
            "systemctl show nixer-headless.service --property=NoNewPrivileges "
            "--value | grep -qx yes"
        )
        missing.succeed(
            "systemctl show nixer-headless.service --property=ExecStartPre "
            "| grep -Fq heim-pc-nixer-check-image"
        )
    missing.shutdown()

    proof.start()
    proof.wait_for_unit("multi-user.target", timeout=180)
    with subtest("cold Podman namespace initializes before NoNewPrivileges MCP"):
        proof.wait_until_succeeds("systemctl is-active nixer-podman-namespace.service", timeout=180)
        proof.succeed("systemctl show nixer-podman-namespace.service --property=NoNewPrivileges --value | grep -qx no")
        proof.succeed("systemctl show nixer-podman-namespace.service --property=ExecStartPost | grep -Fq heim-pc-nixer-check-namespace")
        proof.succeed("systemctl show nixer-headless.service --property=BindsTo | grep -Fq nixer-podman-namespace.service")
    with subtest("original Nixer starts as headless unprivileged system MainPID"):
        proof.wait_until_succeeds(
            "systemctl is-active nixer-headless.service", timeout=150,
        )
        pid = int(proof.succeed(
            "systemctl show nixer-headless.service "
            "--property=MainPID --value"
        ).strip())
        assert pid > 1
        proof.succeed(f"test $(stat -c %u /proc/{pid}) = 1000")
        proof.succeed("test $(stat -c %U /run/nixer-headless) = alex")
        proof.succeed("test $(stat -c %a /run/nixer-headless) = 700")
        proof.succeed(
            "systemctl show nixer-headless.service --property=MemoryMax "
            "--value | grep -qx infinity"
        )
        proof.succeed(
            "systemctl show nixer-headless.service --property=User "
            "--value | grep -qx alex"
        )
        proof.succeed(
            "systemctl show nixer-headless.service --property=NoNewPrivileges "
            "--value | grep -qx yes"
        )
    with subtest("Nixer restarts after namespace-holder restart"):
        proof.succeed("systemctl restart nixer-podman-namespace.service", timeout=180)
        proof.wait_until_succeeds("systemctl is-active nixer-podman-namespace.service", timeout=180)
        proof.wait_until_succeeds("systemctl is-active nixer-headless.service", timeout=180)
    with subtest("original nine-tool Nixer MCP initializes on localhost"):
        proof.wait_until_succeeds(
            "PYTHONDONTWRITEBYTECODE=1 "
            "${clientPython}/bin/python -B ${verifyMcp}",
            timeout=150,
        )
  '';
}