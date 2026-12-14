{ config, lib, pkgs, ... }:
let
  cfg = config.heimPc.browserRelease;
  profile = "/nix/var/nix/profiles/heim-pc-browser";
  nix = config.nix.package;
  # The root Nix profile is the release authority and retains native rollback
  # generations. The system closure supplies an offline first-boot seed only.
  publish = pkgs.writeShellApplication {
    name = "heim-pc-browser-publish";
    runtimeInputs = [ pkgs.coreutils pkgs.util-linux nix ];
    text = ''
      set -euo pipefail
      umask 077
      test "$#" -eq 2
      mode="$1"
      case "$mode" in bootstrap|refresh) ;; *) exit 64 ;; esac
      profile=${lib.escapeShellArg profile}
      exec 9>/run/heim-pc-browser-release/publish.lock
      flock -x 9

      version_of() {
        local target="$1"
        local version reported
        if [[ "$target" =~ ^/nix/store/[a-z0-9]{32}-google-chrome-([0-9]+([.][0-9]+){3})$ ]]; then
          version="''${BASH_REMATCH[1]}"
        else
          echo "Unexpected Chrome package identity" >&2
          return 1
        fi
        test -x "$target/bin/google-chrome-stable" || return 1
        # Chrome's native --version output can end in horizontal whitespace.
        # Keep the exact package/version identity check, not a prefix match.
        reported="$("$target/bin/google-chrome-stable" --version)" || return 1
        if ! [[ "$reported" =~ ^"Google Chrome $version"[[:blank:]]*$ ]]; then
          echo "Chrome binary version differs from package identity" >&2
          return 1
        fi
        printf '%s\n' "$version"
      }

      candidate="$(readlink -e -- "$2")"
      candidate_version="$(version_of "$candidate")"
      if [ -L "$profile" ]; then
        current="$(readlink -e -- "$profile")"
        current_version="$(version_of "$current")"
        if [ "$mode" = bootstrap ] || [ "$candidate" = "$current" ]; then
          printf 'Preserving Chrome %s\n' "$current_version"
          exit 0
        fi
        if [ "$(printf '%s\n' "$current_version" "$candidate_version" | sort -V | tail -n 1)" != "$candidate_version" ]; then
          echo "Refusing to downgrade the browser release" >&2
          exit 1
        fi
      elif [ -e "$profile" ]; then
        echo "Unexpected non-profile object at browser release path" >&2
        exit 1
      fi

      # Native atomic profile publication; no user-controlled executable path,
      # manual store symlinks, system generation switch, or profile deletion.
      nix-env --profile "$profile" --set "$candidate"
      test "$(readlink -e -- "$profile")" = "$candidate"
      printf 'Published Chrome %s\n' "$candidate_version"
    '';
  };

  # Immutable projection of the existing native builder. Run as the same
  # owner as Day2 and operator builds, so the state, lock, fence and budget
  # are shared; never run caller-controlled code or a new builder as root.
  managedBuild = pkgs.runCommand "heim-pc-browser-managed-build" {
    nativeBuildInputs = [ pkgs.makeWrapper ];
  } ''
    mkdir -p "$out/scripts" "$out/config" "$out/bin"
    cp ${../../../scripts/managed_build.py} "$out/scripts/managed_build.py"
    cp ${../../../scripts/storage_inventory.py} "$out/scripts/storage_inventory.py"
    cp ${../../../config/managed-build.v1.json} "$out/config/managed-build.v1.json"
    makeWrapper ${pkgs.python3}/bin/python3 "$out/bin/heim-pc-browser-realize" \
      --add-flags "-B $out/scripts/managed_build.py native-nix-browser --release ${config.system.nixos.release}"
  '';

  refresh = pkgs.writeShellApplication {
    name = "heim-pc-browser-refresh";
    runtimeInputs = [ pkgs.coreutils nix ];
    text = ''
      set -euo pipefail
      umask 077
      # ExecStartPost runs this fixed publisher as root, not as the builder.
      # Do not let root create cache or configuration files in Alex's home.
      export HOME=/root
      unset XDG_CACHE_HOME XDG_CONFIG_HOME XDG_STATE_HOME XDG_DATA_HOME
      # Resolve the official stable package without realizing it. Publication
      # consumes an existing realization; it never creates another automated
      # build lane or a second shared-store budget authority.
      export NIXPKGS_ALLOW_UNFREE=1
      candidate="$(nix eval --impure --refresh --raw \
        --no-write-lock-file --option accept-flake-config false \
        --option allow-import-from-derivation false \
        'github:NixOS/nixpkgs/nixos-${config.system.nixos.release}#google-chrome.outPath')"
      if ! nix-store --check-validity "$candidate"; then
        echo "Chrome candidate is not realized; use the existing managed build authority first" >&2
        exit 75
      fi
      ${publish}/bin/heim-pc-browser-publish refresh "$candidate"
    '';
  };

  launcher = pkgs.runCommand "heim-pc-browser-launcher" {} ''
    mkdir -p "$out/bin" "$out/share/applications"
    cat > "$out/bin/google-chrome-stable" <<'EOF'
    #!${pkgs.runtimeShell}
    exec ${profile}/bin/google-chrome-stable "$@"
    EOF
    chmod 0755 "$out/bin/google-chrome-stable"
    ln -s google-chrome-stable "$out/bin/google-chrome"
    # Every desktop action must use the same release, not the bootstrap
    # package's immutable Exec path. Keep only the static presentation assets.
    substitute ${pkgs.google-chrome}/share/applications/google-chrome.desktop \
      "$out/share/applications/google-chrome.desktop" \
      --replace-fail '${pkgs.google-chrome}/bin/google-chrome-stable' "$out/bin/google-chrome-stable"
    ln -s ${pkgs.google-chrome}/share/icons "$out/share/icons"
  '';
in {
  options.heimPc.browserRelease = {
    enable = lib.mkEnableOption "one native root-owned Chrome application release";
    profilePath = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      default = profile;
    };
    launcherPackage = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      default = launcher;
    };
  };

  config = lib.mkIf cfg.enable {
    # The lock has a root-only parent and serializes bootstrap/publication.
    # No state database: the native Nix profile is the only version authority.
    systemd.tmpfiles.rules = [ "d /run/heim-pc-browser-release 0700 root root -" ];

    systemd.services.heim-pc-browser-bootstrap = {
      description = "Seed the native Chrome profile without network access";
      wantedBy = [ "multi-user.target" ];
      before = [ "grabowski-operator.service" "display-manager.service" ];
      wants = [ "nix-daemon.socket" ];
      after = [ "nix-daemon.socket" "systemd-tmpfiles-setup.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${publish}/bin/heim-pc-browser-publish bootstrap ${pkgs.google-chrome}";
        UMask = "0077";
      };
    };

    systemd.services.heim-pc-browser-refresh = {
      description = "Realize and publish the native Chrome release through Managed Build";
      wants = [ "network-online.target" "nix-daemon.socket" ];
      after = [ "network-online.target" "nix-daemon.socket" "systemd-tmpfiles-setup.service" "heim-pc-browser-bootstrap.service" ];
      serviceConfig = {
        Type = "oneshot";
        User = "alex";
        Environment = "HOME=${config.users.users.alex.home}";
        ExecStart = "${managedBuild}/bin/heim-pc-browser-realize";
        # Root independently resolves the approved upstream target and
        # publishes only a valid realized store path, never a user path.
        ExecStartPost = "+${refresh}/bin/heim-pc-browser-refresh";
        TimeoutStartSec = "100min";
        Nice = 10;
        UMask = "0077";
      };
    };

    systemd.timers.heim-pc-browser-refresh = {
      description = "Refresh the shared native Chrome release daily";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "daily";
        Persistent = true;
        RandomizedDelaySec = "20min";
      };
    };
  };
}
