{ config, lib, pkgs, ... }:
let
  cfg = config.heimPc.grabowskiProduction;
  packagesPresent = cfg.operatorPackage != null && cfg.brokerPackage != null;
  # Use exactly the derivations created by the reviewed, hash-bound Nix
  # definitions. Matching self-declared passthru values alone is insufficient:
  # a synthetic or substitute binary can lie about source and release IDs.
  canonicalOperator = import ./grabowski-operator-package.nix { inherit pkgs; };
  canonicalBroker = import ./grabowski-broker-package.nix {
    inherit lib pkgs;
    packageOnly = true;
  };
  # Deliberate system ABI update 79627317 -> d3acfcef (grabowski #2163).
  # The native application path refuses lock changes by design, so this
  # reviewed packaging update carries them:
  # requirements/runtime.lock.txt (filelock 3.32.7, PyYAML 6.0.5):
  #   264e747ad05a536e9ca7639c6cba5a45636b93df0fe3153b4ae040ec14d456e3 ->
  #   2c465672c7f5599f3143967478c69e2d148bf6fa910e46fca58d614786d58a5d
  # config/runtime-entrypoint.json (additive internal modules only, already
  # serving through the native application profile since 47a97f49):
  #   dadc962e1a1c578d085ed311ec714515a8eceea7bbed41902e018c0634390aac ->
  #   f95122db159bb0f6889fa1747bf4f60d85d74953b8e412099672dc67e73679cb
  # src/grabowski_runtime_contract.py: unchanged
  #   4cb67d1706d4f3e5de693762439c68137cdef0a7b256a1d093598c6deb2a2715
  # An application profile with the old lock is incompatible with this base
  # and falls back to the system operator until the next app release.
  # The integrity manifest hashes actual entrypoint bytes, not this label.
  expectedReleaseId = "d3acfcef-nixos-lock2c465672c7f5-contractf95122db159b";
  expectedRevision = "d3acfcef5cd3edc54ef89de906773c115cf5dae1";
  expectedLockSha256 = "2c465672c7f5599f3143967478c69e2d148bf6fa910e46fca58d614786d58a5d";
  # systemd After=grabowski-operator.service waits for process start, not
  # the MCP listener. A GET without MCP session legitimately returns HTTP 406
  # once the handler is ready; do not use curl --fail here.
  mcpListenerReady = "${pkgs.curl}/bin/curl --silent --show-error --output /dev/null --retry 25 --retry-delay 1 --retry-connrefused --retry-max-time 40 --connect-timeout 2 --max-time 4 http://127.0.0.1:18181/mcp";
  releaseBound = packagesPresent
    && cfg.releaseId == expectedReleaseId
    && cfg.operatorPackage.outPath == canonicalOperator.outPath
    && cfg.brokerPackage.outPath == canonicalBroker.outPath
    && cfg.operatorPackage.passthru.releaseId == expectedReleaseId
    && cfg.brokerPackage.passthru.releaseId == expectedReleaseId
    && cfg.operatorPackage.passthru.sourceRevision == expectedRevision
    && cfg.brokerPackage.passthru.sourceRevision == expectedRevision
    && cfg.operatorPackage.passthru.lockSha256 == expectedLockSha256
    && cfg.brokerPackage.passthru.lockSha256 == expectedLockSha256;
  # The system owns the recipe, broker and fallback; the application owns its
  # release history through the native root Nix profile.
  nativeReleaseRecipe = pkgs.runCommand "grabowski-native-operator-recipe" {} ''
    mkdir -p "$out/nixos/system/modules"
    cp ${./grabowski-operator-package.nix} "$out/nixos/system/modules/grabowski-operator-package.nix"
    cp ${./grabowski-nixos-integrity.py} "$out/nixos/system/modules/grabowski-nixos-integrity.py"
    cp ${../../../scripts/grabowski_source_pin.py} "$out/grabowski_source_pin.py"
    cat > "$out/default.nix" <<'EOF'
    { operatorRecipe }: import operatorRecipe {
      pkgs = import ${pkgs.path} { system = "${pkgs.stdenv.hostPlatform.system}"; config.allowUnfree = true; };
    }
    EOF
  '';
  nativeReleaseConfig = pkgs.writeText "grabowski-native-release-config.json" (builtins.toJSON {
    base = "${cfg.operatorPackage}";
    recipe = "${nativeReleaseRecipe}";
    systemctl = "${pkgs.systemd}/bin/systemctl";
    nix = "${config.nix.package}/bin/nix";
    nix_env = "${config.nix.package}/bin/nix-env";
    nix_store = "${config.nix.package}/bin/nix-store";
    git = "${pkgs.git}/bin/git";
    curl = "${pkgs.curl}/bin/curl";
    systemd_run = "${pkgs.systemd}/bin/systemd-run";
    ca_file = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    unit_authority = "${./grabowski-nixos-unit-authority.py}";
    rebind = "${./grabowski-ingress-rebind.py}";
    snapshot = "${./grabowski-client-snapshot-refresh.py}";
    hygiene = "${./grabowski-worktree-hygiene.py}";
    recovery = "${./grabowski-recovery-mcp-refresh.py}";
    appReleaseRefresh = "${./grabowski-native-app-release-refresh.py}";
    chronikReleaseConverge = "${./grabowski-chronik-release-converge.py}";
  });
  nativeReleaseRunner = pkgs.writeShellScript "grabowski-native-release" ''
    exec ${pkgs.python3}/bin/python3 -I -B ${./grabowski-operator-release.py} ${nativeReleaseConfig} "$@"
  '';
  nativeReleaseGenerator = pkgs.writeShellScript "grabowski-native-release-generator" ''
    exec ${nativeReleaseRunner} generator "$@"
  '';
  # User-unit filesystem protection implicitly unshares the UID namespace.
  # Consume PID 1's existing validated selection, never an overflow UID.
  ingressPython = pkgs.writeShellScript "grabowski-ingress-python" ''
    selected=/run/systemd/generator/grabowski-operator.service.d/ingress-python
    if python=$(${pkgs.coreutils}/bin/readlink "$selected") && [[ -x "$python" ]]; then
      exec "$python" -I -B -m grabowski_transport_ingress "$@"
    fi
    exec ${cfg.operatorPackage}/bin/python3 -I -B -m grabowski_transport_ingress "$@"
  '';
  ingressTransport = "%h/.local/state/grabowski/transport-connectors";
  ingressPorts = { primary = 18180; };
  # Override only ExecStart of existing private units. Keep their routing,
  # enrollment and lifecycle separate from the operator activation transaction.
  ingressDropIn = principal: {
    overrideStrategy = "asDropin";
    serviceConfig.ExecStart = [
      ""
      "${ingressPython} --host 127.0.0.1 --port ${toString ingressPorts.${principal}} --selector-file ${ingressTransport}/operator-routing-selector.json --token-file ${ingressTransport}/${principal}.token"
    ];
  };
  # External connector units follow the same root-controlled native application
  # profile as the operator. Installation is separate from credential enrollment
  # and explicit activation; no alternate interpreter is permitted.
  connectorPython = "/nix/var/nix/profiles/grabowski-operator/bin/python3";
  connectorTransport = "%h/.local/state/grabowski/transport-connectors";
  connectorExternal = "%h/.local/state/grabowski/external-connectors";
  museIngress = "grabowski-transport-ingress-muse-operator.service";
  museUnitConfig = {
    ConditionUser = "alex";
    ConditionPathExists = [
      connectorPython
      "${connectorTransport}/require-identity"
      "${connectorTransport}/require-tool-policy"
      "${connectorTransport}/muse-operator.token"
      "${connectorTransport}/muse-operator.tools.json"
      "${connectorExternal}/muse-operator.token"
    ];
    StartLimitIntervalSec = 300;
    StartLimitBurst = 10;
  };
  connectorServiceConfig = {
    Type = "simple";
    WorkingDirectory = "%h";
    Restart = "on-failure";
    RestartSec = "2s";
    TimeoutStartSec = "20s";
    TimeoutStopSec = "20s";
    KillMode = "mixed";
    UMask = "0077";
    Environment = "PYTHONUNBUFFERED=1";
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectSystem = "strict";
    ProtectHome = "read-only";
    RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RestrictRealtime = true;
    LimitCORE = 0;
    SystemCallArchitectures = "native";
  };
  maulwurfXIngress = "grabowski-transport-ingress-maulwurf-x.service";
  maulwurfXFindings = "${connectorExternal}/maulwurf-x-findings";
  maulwurfXUnitConfig = museUnitConfig // {
    ConditionPathExists = [
      connectorPython
      "${connectorTransport}/require-identity"
      "${connectorTransport}/require-tool-policy"
      "${connectorTransport}/maulwurf-x.token"
      "${connectorTransport}/maulwurf-x.tools.json"
      "${connectorExternal}/maulwurf-x.token"
    ];
    ConditionPathIsDirectory = maulwurfXFindings;
  };
  # The root broker remains gated until real NixOS peer authorization and
  # private policy runtime acceptance. Evaluation is NOT activation approval.
  admit = cfg.enable && packagesPresent && releaseBound;
in
{
  imports = [ ./browser-release.nix ];
  options.heimPc.grabowskiProduction = {
    enable = lib.mkEnableOption
      "full system-level Grabowski and its single privileged broker (never the demo)";
    operatorPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Pinned Nix-built package providing bin/grabowski-operator";
    };
    brokerPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Pinned NixOS-compatible package providing bin/grabowski-privileged-broker";
    };
    releaseId = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Non-secret, source-bound expected runtime release identity";
    };
  };

  config = {
    heimPc.browserRelease.enable = lib.mkIf admit true;
    # Expose only read-only desired package observation from the existing
    # immutable release runner; profile selection remains root-owned.
    environment.systemPackages = lib.mkIf admit [
      (pkgs.writeShellScriptBin "heim-pc-grabowski-package-observe" ''
        exec ${nativeReleaseRunner} observe-package
      '')
    ];
    # Keep the exact derivation-backed executable available in both the
    # system Grabowski service and headless user-systemd review jobs.
    # /home is intentionally read-only, so user environment.d must live
    # under the declarative /etc tree, not in ~/.config.
    environment.etc."environment.d/60-grabowski-bwrap.conf" = lib.mkIf admit {
      text = "GRABOWSKI_BWRAP_BIN=${pkgs.bubblewrap}/bin/bwrap\n";
    };

    assertions = [
      {
        assertion = !cfg.enable || packagesPresent;
        message = "Grabowski requires Nix-built operator and broker packages; Pop venv/demo forbidden";
      }
      {
        assertion = !cfg.enable || (
          cfg.releaseId != null
          && builtins.match "^[a-zA-Z0-9._-]+$" cfg.releaseId != null
        );
        message = "Grabowski needs a pinned runtime release identity";
      }
      {
        assertion = !cfg.enable || releaseBound;
        message = "Grabowski rejects mismatched operator/broker derivations, release IDs, source and runtime lock";
      }
      {
        assertion = !cfg.enable || config.services.getty.autologinUser == null;
        message = "production Grabowski must not depend on auto-login";
      }
    ];

    # SocketGroup defines authorized local callers; it is not an unrestricted
    # root or agent capability. Admission must additionally validate the
    # broker's peer/UID/MainPID checks and root-only private allowlist.
    users.groups = lib.mkIf admit { grabowski = { }; };
    # The interactive alex account must NOT acquire the broker socket group.
    # Only the canonical system service gets this supplementary group.
    systemd.tmpfiles.rules = lib.optionals admit [
      "d /run/grabowski 0750 root grabowski -"
      # ProtectHome=read-only permits the Nix fetcher only through ReadWritePaths.
      # The directory and its parent must exist before the service namespace is built.
      "d /home/alex/.cache 0755 alex users -"
      "d /home/alex/.cache/nix 0755 alex users -"
      # `-/path` does not create missing paths. A clean Seagate home must have
      # these user-owned parents before the operator's mount namespace starts.
      "d /home/alex/.local 0755 alex users -"
      "d /home/alex/.local/state 0700 alex users -"
      # A missing path makes the optional ReadWritePaths exception ineffective.
      "d /home/alex/.local/state/chronik 0700 alex users -"
      "d /home/alex/.local/state/chronik/data 0755 alex users -"
      "d /home/alex/.local/state/grabowski 0700 alex users -"
      # Only the private parent directory: never generate connector secrets
      # in a system derivation or as a side effect of system activation.
      "d /home/alex/.local/state/grabowski/external-connectors 0700 alex users -"
      # Retention treats a missing jobs root as an error, even on a fresh host.
      "d /home/alex/.local/state/grabowski/jobs 0700 alex users -"
      "d /home/alex/.local/state/bureau 0700 alex users -"
      "d /home/alex/.local/state/bureau/runtime-refresh 0700 alex users -"
      "d /home/alex/repos 0755 alex users -"
      "d /home/alex/grabowski-workspace 0700 alex users -"
      "d /home/alex/worktrees 0700 alex users -"
    ];

    # This service contains no policy payload: the root-owned 0600 source on
    # the *existing* Seagate @persist volume is copied atomically to /etc.
    # No Nix derivation or generated configuration ever contains policy bytes.
    # Missing/unsafe policy fails the service, preventing the socket and
    # headless operator from starting; never substitute a sample allowlist.
    systemd.services.grabowski-private-policy-install = lib.mkIf admit {
      description = "Install private root-controlled Grabowski Rootbroker policy";
      after = [ "local-fs.target" ];
      unitConfig = {
        RequiresMountsFor = "/persist";
        AssertPathIsMountPoint = "/persist";
      };
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "root";
        Group = "root";
        ExecStart = "${pkgs.python3}/bin/python3 -B ${./grabowski-private-policy-install.py}";
        ConfigurationDirectory = "grabowski";
        ConfigurationDirectoryMode = "0755";
        UMask = "0077";
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateNetwork = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadOnlyPaths = [ "/persist/secrets/grabowski" ];
        ReadWritePaths = [ "/etc/grabowski" ];
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        SystemCallArchitectures = "native";
        SystemCallFilter = "~@mount @module @reboot @swap";
        SystemCallErrorNumber = "EPERM";
        CapabilityBoundingSet =
          "~CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_PTRACE CAP_SYS_BOOT CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_TIME";
      };
    };

    systemd.sockets.grabowski-privileged-broker = lib.mkIf admit {
      description = "Single root-controlled Grabowski action broker socket";
      # A socket with systemd's default Before=sockets.target cannot also
      # depend on an ordinary service (which starts After=basic.target):
      # sockets.target -> basic.target -> policy.service -> this socket is a
      # boot transaction cycle. Start this privileged socket only in the
      # headless multi-user phase, after the root-only policy is installed.
      wantedBy = [ "multi-user.target" ];
      requires = [ "grabowski-private-policy-install.service" ];
      after = [ "basic.target" "grabowski-private-policy-install.service" ];
      before = [ "shutdown.target" ];
      conflicts = [ "shutdown.target" ];
      unitConfig.DefaultDependencies = false;
      socketConfig = {
        ListenStream = "/run/grabowski/privileged-broker.sock";
        Accept = true;
        SocketMode = "0660";
        SocketGroup = "grabowski";
        DirectoryMode = "0750";
        RemoveOnStop = true;
      };
    };

    systemd.services."grabowski-privileged-broker@" = lib.mkIf admit {
      description = "Grabowski per-request root-owned action broker";
      serviceConfig = {
        Type = "oneshot";
        User = "root";
        Group = "root";
        ExecStart = "${cfg.brokerPackage}/bin/grabowski-privileged-broker";
        # Only PID 1 defines this for the root-owned per-request broker.
        # The original peer check still requires exact UID/MainPID/cgroup/argv.
        Environment = [
          "GRABOWSKI_NIXOS_OPERATOR_ENTRYPOINT=${cfg.operatorPackage}/bin/grabowski-operator"
        ];
        StandardInput = "socket";
        StandardOutput = "socket";
        StandardError = "journal";
        UMask = "0077";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = "tmpfs";
        ProtectSystem = "strict";
        # No direct mount, kernel module, raw-I/O or reboot capability in the
        # request broker. Actions requiring broader authority must be reviewed
        # and delegated explicitly; NoNewPrivileges alone is insufficient.
        CapabilityBoundingSet =
          "~CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_PTRACE CAP_SYS_BOOT CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_TIME CAP_SYS_TTY_CONFIG";
        SystemCallFilter = "~@mount @module @reboot @swap";
        SystemCallErrorNumber = "EPERM";
        RestrictNamespaces = true;
        BindReadOnlyPaths = [
          "-/home/alex/repos"
          "-/home/alex/.local/state/grabowski/recovery/last-server-recovery.json"
          "-/home/alex/.local/state/grabowski/operator-kill-switch"
        ];
        # The broker itself requires a root-owned 0700 state directory.
        # Systemd creates it before executing the trusted request instance.
        StateDirectory = "grabowski/privileged-broker";
        StateDirectoryMode = "0700";
        # Recovery publication creates the canonical file and its sibling .lock
        # below this parent. Rootbroker policy still restricts allowed actions.
        ReadWritePaths = [ "/var/lib/grabowski" "/run/grabowski" ];
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_NETLINK" ];
        TimeoutStartSec = "3700";
      };
    };

    # An independently root-governed Nix source pins the contract schema.
    # An environment.etc symlink is NOT an acceptable recovery trust anchor:
    # the portable verifier demands a root-owned, regular single-link inode.
    systemd.services.grabowski-runtime-schema-install = lib.mkIf admit {
      description = "Install pinned root-owned Grabowski contract validator";
      requires = [ "grabowski-private-policy-install.service" ];
      after = [ "local-fs.target" "grabowski-private-policy-install.service" ];
      before = [ "grabowski-operator.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "root";
        Group = "root";
        ExecStart = "${pkgs.python312}/bin/python3 -I -B ${./grabowski-runtime-schema-install.py} ${cfg.operatorPackage}/lib/python3.12/site-packages/grabowski_runtime_contract.py";
        ConfigurationDirectory = "grabowski";
        ConfigurationDirectoryMode = "0755";
        UMask = "0077";
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateNetwork = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/etc/grabowski" ];
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = "~@mount @module @reboot @swap";
        SystemCallErrorNumber = "EPERM";
        CapabilityBoundingSet =
          "~CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_PTRACE CAP_SYS_BOOT CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_TIME";
      };
    };

    # No new service authority: PID 1 selects the application profile and the
    # already-authorized rootbroker starts this fixed on-demand service.
    systemd.generators."grabowski-native-release" = lib.mkIf admit "${nativeReleaseGenerator}";
    systemd.services."grabowski-operator-release@" = lib.mkIf admit {
      description = "Activate or roll back the native Grabowski application profile";
      environment.SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
      serviceConfig = {
        Type = "oneshot";
        User = "root";
        Group = "root";
        ExecStart = "${nativeReleaseRunner} %i";
        ExecStopPost = "${nativeReleaseRunner} cleanup";
        TimeoutStartSec = "infinity";
        TimeoutStopSec = "infinity";
        KillMode = "mixed";
        UMask = "0077";
        # Root owns native profile and manager transitions, not arbitrary
        # persistent filesystem changes. The observer runs as alex and
        # writes only its existing Grabowski state.
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ReadWritePaths = [
          "/run"
          "/nix/var/nix/profiles"
          "/home/alex/.local/state/grabowski"
        ];
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        CapabilityBoundingSet =
          "~CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_BOOT CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_TIME";
      };
    };

    # User manager is required for delegated user-systemd tasks, but must not
    # be a hard dependency that tears down the independent rootless operator
    # when the manager fails. Reinstate the manager after a bounded delay.
    systemd.services."user@1000" = lib.mkIf admit {
      overrideStrategy = "asDropin";
      unitConfig.StartLimitIntervalSec = "0";
      serviceConfig = {
        Restart = "on-failure";
        RestartSec = "15s";
      };
    };

    systemd.services.grabowski-operator = lib.mkIf admit {
      description = "Full Grabowski operator, headless system scope";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network.target" "user@1000.service" "heim-pc-browser-bootstrap.service" ];
      requires = [ "grabowski-privileged-broker.socket" "grabowski-private-policy-install.service" "grabowski-runtime-schema-install.service" ];
      after = [ "network.target" "user@1000.service" "grabowski-private-policy-install.service" "grabowski-runtime-schema-install.service" "grabowski-privileged-broker.socket" "heim-pc-browser-bootstrap.service" ];
      # A persistent broken user manager must not leave the operator in
      # start-limit-hit after a brief series of failures. Restart is bounded
      # by RestartSec, not abandoned after a fixed count.
      unitConfig.StartLimitIntervalSec = "0";
      serviceConfig = {
        Type = "simple";
        User = "alex";
        Group = "users";
        SupplementaryGroups = [ "grabowski" ];
        WorkingDirectory = "/home/alex";
        ExecStart = "${cfg.operatorPackage}/bin/grabowski-operator";
        # The persistent tunnel belongs to the user and may still assert the
        # predecessor runtime after a native NixOS switch. Use its existing
        # CAS publisher to rebind only an installed canonical route.
        ExecStartPost = "${cfg.operatorPackage}/bin/python3 -I -B ${./grabowski-ingress-rebind.py} ${cfg.operatorPackage}/share/grabowski/nixos-integrity-manifest.json";
        # systemd owns this private shared XDG cache for gh logs, Nix fetchers
        # and other XDG-aware tools; never make all of HOME writable.
        CacheDirectory = "grabowski-xdg";
        CacheDirectoryMode = "0700";
        Restart = "on-failure";
        RestartSec = "10s";
        TimeoutStartSec = "20s";
        # The stateless MCP HTTP server drains admitted responses for up to
        # 65s; retain headroom for lifespan and process cleanup before SIGKILL.
        TimeoutStopSec = "90s";
        KillMode = "mixed";
        UMask = "0077";
        # The original operator's ready-status verifies a root-owned regular
        # broker binary, root-owned private policy, protected socket AND its
        # original CLI on PATH. NixOS must supply the real immutable package.
        Environment = [
          "HOME=/home/alex"
          "XDG_CACHE_HOME=/var/cache/grabowski-xdg"
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
          "PYTHONUNBUFFERED=1"
          "GRABOWSKI_MAX_ACTIVE_CHECKOUTS_PER_REPO=64"
          "GRABOWSKI_PRIVILEGED_BROKER=${cfg.brokerPackage}/bin/grabowski-privileged-broker"
          "GRABOWSKI_BWRAP_BIN=${pkgs.bubblewrap}/bin/bwrap"
          # Expose only the installed reviewer executable to the system service.
          "GRABOWSKI_CODEX_BIN=/home/alex/.nix-profile/bin/codex"
          # Resolve the root-owned native profile to the immutable Nixpkgs
          # Chrome wrapper for each worker. Never trust a user profile here.
          "GRABOWSKI_BROWSER_EXECUTABLES=${config.heimPc.browserRelease.profilePath}/bin/google-chrome-stable"
          # Subscription-backed Claude Code lives in the user Nix profile;
          # append it last so pinned system tools keep precedence.
          "PATH=/run/wrappers/bin:${cfg.brokerPackage}/bin:${pkgs.coreutils}/bin:${pkgs.git}/bin:${pkgs.systemd}/bin:${pkgs.openssh}/bin:${pkgs.tailscale}/bin:${pkgs.procps}/bin:${pkgs.iproute2}/bin:${pkgs.tmux}/bin:/run/current-system/sw/bin:/home/alex/.nix-profile/bin"
        ];
        # Only the root-owned broker can start the fixed Restic proof unit.
        # NNP prevents setuid escalation in this service's process tree. Jobs
        # launched separately by systemd-run --user keep host-level policy;
        # this operator service never escalates them.
        NoNewPrivileges = true;
        # The operator acts for alex across the whole home (Arbeitsraum,
        # ~/.config, ~/.local, ~/.codex, ~/.claude, ~/.ssh/known_hosts) and
        # shares /tmp with the user session. A read-only home or private /tmp
        # made those writes fail silently while status reported write access.
        # The root boundary stays: NoNewPrivileges, ProtectSystem and broker.
        PrivateTmp = false;
        ProtectSystem = "strict";
        ProtectHome = false;
        # Root-owned recovery uses its own sandbox and repository lock.
        # ProtectSystem=strict also remounts /home and /tmp read-only.
        # Restore normal user writes only inside alex's home and shared temp;
        # /etc, /usr and other system locations remain protected.
        # The narrower paths below still document provisioned state roots.
        # XDG caches continue to use the dedicated CacheDirectory.
        ReadWritePaths = [
          "/home/alex"
          "/tmp"
          "/var/tmp"
          "-/home/alex/.local/state/grabowski"
          "-/home/alex/.local/state/bureau"
          # Only Chronik's ledger and lock directory must be writable.
          # ProtectHome otherwise rejects valid imports with EROFS.
          "-/home/alex/.local/state/chronik/data"
          "-/home/alex/repos"
          "-/home/alex/grabowski-workspace"
          "-/home/alex/worktrees"
        ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        LockPersonality = true;
        # Node.js/V8 needs executable JIT pages; MDWE causes reproducible SIGTRAP.
        MemoryDenyWriteExecute = false;
        RestrictRealtime = true;
        LimitCORE = 0;
        SystemCallArchitectures = "native";
      };
    };
    # Archive only completed ordinary jobs with the installed Grabowski
    # retention contract. DecisionReview evidence stays in the live job root.
    # The oneshot provisions the receipt leaf first; the packaged periodic
    # entrypoint provisions the archive leaf before its pinned two-plan check.
    # This must be activated together with the PR1794-capable operator package.
    systemd.services."grabowski-runtime-retention" = lib.mkIf admit {
      description = "Bounded Grabowski completed-job archive retention";
      wants = [ "grabowski-operator.service" "user@1000.service" ];
      after = [ "grabowski-operator.service" "user@1000.service" ];
      path = [ pkgs.systemd pkgs.coreutils ];
      serviceConfig = {
        Type = "oneshot";
        # The retention CLI uses exit 2 for audited partial completion when
        # unsafe/active jobs remain untouched. Preserve exact blockers in its
        # receipt without marking the whole host failed after safe archives.
        # All other nonzero exit codes still fail this unit.
        SuccessExitStatus = "2";
        User = "alex";
        Group = "users";
        WorkingDirectory = "/home/alex";
        ExecStartPre = "${nativeReleaseRunner} active retention-provision";
        ExecStart = "${nativeReleaseRunner} active retention";
        Environment = [
          "HOME=/home/alex"
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
          "PYTHONDONTWRITEBYTECODE=1"
        ];
        TimeoutStartSec = "12min";
        MemoryMax = "1G";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ReadWritePaths = [ "-/home/alex/.local/state/grabowski" ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        UMask = "0077";
      };
    };
    systemd.timers."grabowski-runtime-retention" = lib.mkIf admit {
      description = "Periodically archive completed Grabowski ordinary jobs";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "hourly";
        RandomizedDelaySec = "5min";
        Persistent = true;
        Unit = "grabowski-runtime-retention.service";
      };
    };

    # Retry only existing durable notifications through the same dispatcher,
    # lock and receipt validation as the event-triggered user units. The
    # historical delivery hold is never changed by this service. This is
    # at-least-once delivery: remote acceptance before durable ACK remains
    # an ambiguous failure window, not an exactly-once guarantee.
    systemd.services."grabowski-ntfy-retry" = lib.mkIf admit {
      description = "Retry pending Grabowski ntfy notifications";
      wants = [ "network-online.target" "user@1000.service" ];
      after = [ "network-online.target" "user@1000.service" "grabowski-operator.service" ];
      unitConfig = {
        RequiresMountsFor = "/home/alex";
        ConditionPathExists = "/home/alex/.config/grabowski/ntfy-topic";
      };
      path = [ pkgs.systemd pkgs.coreutils ];
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        Group = "users";
        WorkingDirectory = "/home/alex";
        ExecStart = "${nativeReleaseRunner} active ntfy";
        Environment = [
          "HOME=/home/alex"
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
          "PYTHONDONTWRITEBYTECODE=1"
        ];
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ReadWritePaths = [ "/home/alex/.local/state/grabowski" ];
        UMask = "0077";
      };
    };
    systemd.timers."grabowski-ntfy-retry" = lib.mkIf admit {
      description = "Periodically retry existing Grabowski ntfy outboxes";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "*:0/5";
        Persistent = false;
        Unit = "grabowski-ntfy-retry.service";
      };
    };

    # Keep worktree cleanup independent from job retention. A blocked job
    # archive must not prevent already-proven safe worktree hygiene.
    systemd.services."grabowski-worktree-hygiene" = lib.mkIf admit {
      description = "Bounded Grabowski worktree archival and cleanup";
      wants = [ "grabowski-operator.service" "network-online.target" ];
      after = [ "grabowski-operator.service" "network-online.target" ];
      path = [ pkgs.git pkgs.gh pkgs.coreutils pkgs.findutils pkgs.systemd pkgs.openssh ];
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        Group = "users";
        WorkingDirectory = "/home/alex";
        ExecStart = "${nativeReleaseRunner} active hygiene";
        Environment = [
          "HOME=/home/alex"
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
          "XDG_CACHE_HOME=/var/cache/grabowski-worktree-hygiene"
          "PYTHONDONTWRITEBYTECODE=1"
        ];
        CacheDirectory = "grabowski-worktree-hygiene";
        CacheDirectoryMode = "0700";
        TimeoutStartSec = "12min";
        MemoryMax = "1G";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ReadWritePaths = [
          "-/home/alex/.local/state/grabowski"
          "-/home/alex/repos"
        ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        UMask = "0077";
      };
    };
    systemd.timers."grabowski-worktree-hygiene" = lib.mkIf admit {
      description = "Periodically clean merged, recoverable Grabowski worktrees";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "*-*-* 00/2:00:00";
        RandomizedDelaySec = "5min";
        Persistent = true;
        Unit = "grabowski-worktree-hygiene.service";
      };
    };

    # Take over the existing local user timer by name, never add a parallel
    # scheduler. Its legacy home-local override must be retired on rollout
    # after verifying that these packaged units are installed. The native
    # bounded refresh covers active and historical tasks without resuming
    # processes; runtime-retention already resets proven terminal failed units.
    systemd.user.services."grabowski-running-task-reconcile" = lib.mkIf admit {
      description = "Reconcile Grabowski tasks using the committed native release";
      unitConfig.ConditionUser = "alex";
      path = [ pkgs.systemd pkgs.coreutils pkgs.openssh ];
      serviceConfig = {
        Type = "oneshot";
        WorkingDirectory = "/home/alex";
        ExecStart = "${nativeReleaseRunner} active task-reconcile";
        Environment = [
          "HOME=/home/alex"
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
          "PYTHONDONTWRITEBYTECODE=1"
        ];
        TimeoutStartSec = "150s";
        UMask = "0077";
        NoNewPrivileges = true;
      };
    };
    systemd.user.timers."grabowski-running-task-reconcile" = lib.mkIf admit {
      description = "Keep Grabowski task states and historical outcomes current";
      unitConfig.ConditionUser = "alex";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        # One wall-clock cadence; Persistent catches missed calendar runs
        # after user-manager startup/reexec without a second periodic trigger.
        OnCalendar = "*-*-* *:0/5:00";
        Persistent = true;
        AccuracySec = "10s";
        Unit = "grabowski-running-task-reconcile.service";
      };
    };

    systemd.user.services."grabowski-transport-ingress" =
      lib.mkIf admit (ingressDropIn "primary");

    # grabowski#1624 production acceptance without a forced restart: every
    # natural start of the primary ingress (activation, release refresh,
    # Restart=on-failure) records tunnel identity, loopback reachability and
    # the first tunnel dispatch. A restart during an observation is recorded
    # by the running observer (systemd does not start a second instance).
    # Observation only; Type=exec so no start or
    # restart transaction ever waits for it, and a failure cannot affect the
    # ingress (Wants, not Requires/PartOf).
    systemd.user.services."grabowski-ingress-continuity-capture" = lib.mkIf admit {
      description = "Record tunnel continuity across a natural Grabowski ingress start";
      after = [ "grabowski-transport-ingress.service" ];
      wantedBy = [ "grabowski-transport-ingress.service" ];
      path = [ pkgs.systemd ];
      unitConfig.ConditionUser = "alex";
      serviceConfig = {
        Type = "exec";
        ExecStart = "${pkgs.python3}/bin/python3 -I -B ${./grabowski-ingress-continuity-capture.py}";
        # Up to six sequential records (one per ingress invocation seen while
        # observing), each bounded to ~16 minutes.
        RuntimeMaxSec = "2h";
        Nice = 10;
        UMask = "0077";
        NoNewPrivileges = true;
      };
    };

    # Installed but deliberately not enabled or started at activation/boot.
    # ManaBrew seat events already owns 18190. Keep the private gateway on 18191.
    # Only the separately enrolled Muse principal can use these loopback
    # listeners. No public route, tunnel or primary credential is provisioned.
    systemd.user.services."grabowski-transport-ingress-muse-operator" = lib.mkIf admit {
      description = "Grabowski signed transport ingress for the separate Muse principal";
      after = [ "network.target" ];
      wantedBy = [ ];
      unitConfig = museUnitConfig;
      serviceConfig = connectorServiceConfig // {
        ExecStart = "${connectorPython} -I -B -m grabowski_transport_ingress --host 127.0.0.1 --port 18193 --selector-file ${connectorTransport}/operator-routing-selector.json --token-file ${connectorTransport}/muse-operator.token";
      };
    };
    systemd.user.services."grabowski-external-connector-muse-operator" = lib.mkIf admit {
      description = "Grabowski separate Muse MCP gateway (explicit activation only)";
      after = [ "network.target" museIngress ];
      requires = [ museIngress ];
      partOf = [ museIngress ];
      wantedBy = [ ];
      unitConfig = museUnitConfig;
      serviceConfig = connectorServiceConfig // {
        ExecStart = "${connectorPython} -I -B -m grabowski_external_connector_gateway --host 127.0.0.1 --port 18191 --upstream http://127.0.0.1:18193/mcp --connector-id muse-operator --external-token-file ${connectorExternal}/muse-operator.token --internal-token-file ${connectorTransport}/muse-operator.token --tool-policy-file ${connectorTransport}/muse-operator.tools.json --operator-mode";
      };
    };

    # Maulwurf-X is a separate, read-only operator principal plus the bounded
    # gateway-local proposal sink. After owner-confirmed Grok use, start only
    # the enrolled gateway from the user's default target; it requires ingress.
    # Both units retain identical identity, policy, credential and findings
    # conditions. No credentials or network route are provisioned here.
    # NABU owns 18184; reserve the separate Maulwurf-X gateway at 18192.
    systemd.user.services."grabowski-transport-ingress-maulwurf-x" = lib.mkIf admit {
      description = "Grabowski signed transport ingress for Maulwurf-X";
      after = [ "network.target" ];
      wantedBy = [ ];
      unitConfig = maulwurfXUnitConfig;
      serviceConfig = connectorServiceConfig // {
        ExecStart = "${connectorPython} -I -B -m grabowski_transport_ingress --host 127.0.0.1 --port 18183 --selector-file ${connectorTransport}/operator-routing-selector.json --token-file ${connectorTransport}/maulwurf-x.token";
      };
    };
    systemd.user.services."grabowski-external-connector-maulwurf-x" = lib.mkIf admit {
      description = "Grabowski separate enrolled Maulwurf-X MCP gateway";
      after = [ "network.target" maulwurfXIngress ];
      requires = [ maulwurfXIngress ];
      partOf = [ maulwurfXIngress ];
      wantedBy = [ "default.target" ];
      unitConfig = maulwurfXUnitConfig;
      serviceConfig = connectorServiceConfig // {
        ExecStart = "${connectorPython} -I -B -m grabowski_external_connector_gateway --host 127.0.0.1 --port 18192 --upstream http://127.0.0.1:18183/mcp --connector-id maulwurf-x --external-token-file ${connectorExternal}/maulwurf-x.token --internal-token-file ${connectorTransport}/maulwurf-x.token --tool-policy-file ${connectorTransport}/maulwurf-x.tools.json";
        ReadWritePaths = [ maulwurfXFindings ];
      };
    };

    # The NixOS system operator and user tunnel must keep their existing split.
    # Reuse the authenticated tools/list observer; do not substitute its
    # server-loopback receipt for a ChatGPT platform publication receipt.
    # After an approved generation is active, reconcile its existing publication journal.
    systemd.user.services."grabowski-client-snapshot-refresh" = lib.mkIf admit {
      description = "Renew source-bound Grabowski MCP tools/list and schema snapshot";
      after = [ "tunnel-client-grabowski.service" "grabowski-transport-ingress.service" ];
      serviceConfig = {
        Type = "oneshot";
        WorkingDirectory = "/home/alex";
        ExecStartPre = mcpListenerReady;
        ExecStart = "${nativeReleaseRunner} active snapshot";
        SuccessExitStatus = "75"; # EX_TEMPFAIL: explicit trial deferral, no work done.
        Environment = [
          "HOME=/home/alex"
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
        ];
        TimeoutStartSec = "90s";
        UMask = "0077";
      };
    };
    systemd.user.timers."grabowski-client-snapshot-refresh" = lib.mkIf admit {
      description = "Keep the existing Grabowski connector snapshot fresh";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnStartupSec = "90s";
        OnUnitActiveSec = "2min";
        AccuracySec = "15s";
        Unit = "grabowski-client-snapshot-refresh.service";
      };
    };

    # The packaged reconciler observes and prepares native Bureau intents.
    # All apply, release and closeout effects still cross the existing MCP
    # authority boundary. Do not start a second operator or start an operator
    # which was intentionally stopped.
    systemd.services."grabowski-bureau-runtime-refresh" = lib.mkIf admit {
      description = "Reconcile Bureau runtime refresh through native Grabowski";
      after = [ "grabowski-operator.service" ];
      unitConfig = {
        Requisite = "grabowski-operator.service";
        RequiresMountsFor = "/home/alex";
        ConditionPathExists = [
          "!/var/lib/grabowski/operator-blockade/operator-kill-switch"
          "!/home/alex/.local/state/grabowski/operator-kill-switch"
        ];
      };
      path = [ pkgs.coreutils pkgs.gh pkgs.git pkgs.openssh pkgs.bash pkgs.systemd ];
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        Group = "users";
        WorkingDirectory = "/home/alex";
        ExecStartPre = mcpListenerReady;
        ExecStart = "${nativeReleaseRunner} active bureau";
        SuccessExitStatus = "75"; # EX_TEMPFAIL: explicit trial deferral, no work done.
        Environment = [
          "HOME=/home/alex"
          "XDG_RUNTIME_DIR=/run/user/1000"
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
          "XDG_CACHE_HOME=/var/cache/grabowski-bureau-refresh"
          "GH_PROMPT_DISABLED=1"
          "GH_NO_UPDATE_NOTIFIER=1"
          "PYTHONDONTWRITEBYTECODE=1"
        ];
        CacheDirectory = "grabowski-bureau-refresh";
        CacheDirectoryMode = "0700";
        TimeoutStartSec = "15min";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = "read-only";
        ProtectSystem = "strict";
        ReadWritePaths = [
          "/home/alex/.local/state/grabowski"
          "/home/alex/.local/state/bureau"
        ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        UMask = "0077";
      };
    };
    systemd.timers."grabowski-bureau-runtime-refresh" = lib.mkIf admit {
      description = "Periodically reconcile pending Bureau runtime refresh";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "90s";
        OnUnitInactiveSec = "2min";
        AccuracySec = "15s";
        Unit = "grabowski-bureau-runtime-refresh.service";
      };
    };

    # One native timer, using the existing convergence operation and its
    # durable task identity. No release queue or privileged command here.
    systemd.services."grabowski-native-app-release-refresh" = lib.mkIf admit {
      description = "Converge the native Grabowski application profile to protected main";
      after = [ "grabowski-operator.service" ];
      unitConfig = {
        Requisite = "grabowski-operator.service";
        RequiresMountsFor = "/home/alex";
        ConditionPathExists = [
          "!/var/lib/grabowski/operator-blockade/operator-kill-switch"
          "!/home/alex/.local/state/grabowski/operator-kill-switch"
        ];
      };
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        Group = "users";
        WorkingDirectory = "/home/alex";
        ExecStartPre = mcpListenerReady;
        ExecStart = "${nativeReleaseRunner} active app-release";
        SuccessExitStatus = "75"; # EX_TEMPFAIL: explicit pending/deferred, not release success.
        TimeoutStartSec = "12min";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = "read-only";
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        UMask = "0077";
      };
    };
    systemd.timers."grabowski-native-app-release-refresh" = lib.mkIf admit {
      description = "Periodically converge the native Grabowski application release";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "2min";
        OnUnitInactiveSec = "5min";
        AccuracySec = "15s";
        Unit = "grabowski-native-app-release-refresh.service";
      };
    };

    # Chronik outbox release convergence (grabowski#2124). The operator owns
    # compatibility test, release task, leases and rollback; this timer only
    # wakes the parameterless operation. Failures are alerted by the operator
    # through the existing ntfy outbox, deduplicated per main revision.
    systemd.services."grabowski-chronik-release-converge" = lib.mkIf admit {
      description = "Converge the Chronik outbox release to protected main";
      after = [ "grabowski-operator.service" ];
      unitConfig = {
        Requisite = "grabowski-operator.service";
        RequiresMountsFor = "/home/alex";
        ConditionPathExists = [
          "!/var/lib/grabowski/operator-blockade/operator-kill-switch"
          "!/home/alex/.local/state/grabowski/operator-kill-switch"
        ];
      };
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        Group = "users";
        WorkingDirectory = "/home/alex";
        ExecStartPre = mcpListenerReady;
        ExecStart = "${nativeReleaseRunner} active chronik-release";
        SuccessExitStatus = "75"; # EX_TEMPFAIL: deferred/pending, not release success.
        TimeoutStartSec = "6min";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = "read-only";
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        UMask = "0077";
      };
    };
    systemd.timers."grabowski-chronik-release-converge" = lib.mkIf admit {
      description = "Periodically converge the Chronik outbox release";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "5min";
        OnUnitInactiveSec = "15min";
        AccuracySec = "1min";
        Unit = "grabowski-chronik-release-converge.service";
      };
    };

    # The root-only Restic proof is insufficient without the operator-owned
    # source marker and canonical Rootbroker publication.  Use the established
    # complete MCP workflow inside the running trusted operator MainPID.
    systemd.services."grabowski-recovery-refresh" = lib.mkIf admit {
      description = "Refresh complete NixOS Restic recovery via the running Grabowski operator";
      wants = [ "grabowski-operator.service" ];
      after = [ "grabowski-operator.service" "restic-backups-heim-pc.service" ];
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        Group = "users";
        WorkingDirectory = "/";
        ExecStartPre = mcpListenerReady;
        ExecStart = "${nativeReleaseRunner} active recovery";
        SuccessExitStatus = "75"; # EX_TEMPFAIL: explicit trial deferral, no work done.
        Environment = [ "HOME=/home/alex" "PYTHONDONTWRITEBYTECODE=1" ];
        TimeoutStartSec = "100min";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = "read-only";
        ProtectSystem = "strict";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];
        CapabilityBoundingSet = [ ];
        SystemCallArchitectures = "native";
        UMask = "0077";
      };
    };
    systemd.timers."grabowski-recovery-refresh" = lib.mkIf admit {
      description = "Keep complete Restic recovery proof within its 24-hour validity window";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        # After the native morning/evening Restic backup opportunities.
        OnCalendar = "*-*-* 09,21:15:00";
        # Persistent calendar timers do not retry an interrupted run. An
        # already elapsed OnBootSec can also be suppressed by a saved stamp.
        # Schedule from timer activation (including late boot or restart);
        # the same idempotent refresh skips already-current recovery proof.
        OnActiveSec = "5min";
        RandomizedDelaySec = "10m";
        Persistent = true;
        Unit = "grabowski-recovery-refresh.service";
      };
    };
  };
}
