# Google Antigravity CLI, opt-in for the native Nix user profile.
# Pin from Google's linux_amd64 release manifest. No installer execution,
# credential enrollment, system service, profile change, or inference here.
{ pkgs }:
let
  version = "1.6.6";
  src = pkgs.fetchurl {
    url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.6-5246849309868032/linux-x64/cli_linux_x64.tar.gz";
    hash = "sha512-wJS8JvKOX+GAitncaDYssePTuqAt28dDHaha7naiQIh1Vss09BKBDMlThRsy5cuWZwE3ldV0sbz7tjfIn0nJag==";
    name = "agy.tar.gz";
  };
in pkgs.runCommand "antigravity-cli-${version}" {
  inherit version;
  nativeBuildInputs = [ pkgs.patchelf pkgs.gnutar pkgs.gzip pkgs.gnugrep ];
  meta = {
    mainProgram = "agy";
    platforms = [ "x86_64-linux" ];
    license = pkgs.lib.licenses.unfree;
  };
} ''
  mkdir -p "$out/bin"
  entry=$(tar -tzf ${src} | grep -E '(^|/)(antigravity|agy)$')
  test "$(printf '%s\n' "$entry" | wc -l)" = 1
  tar -xOzf ${src} "$entry" > "$out/bin/agy"
  chmod 755 "$out/bin/agy"
  patchelf --set-interpreter "${pkgs.stdenv.cc.bintools.dynamicLinker}" \
    --set-rpath "${pkgs.lib.makeLibraryPath [ pkgs.glibc pkgs.stdenv.cc.cc.lib pkgs.zlib pkgs.openssl ]}" \
    "$out/bin/agy"
  # Offline, no user home/token/API key and no model request.
  mkdir -p "$TMPDIR/agy-version-home"
  version_output=$(env -i HOME="$TMPDIR/agy-version-home" "$out/bin/agy" --version)
  printf '%s\n' "$version_output" | grep -Eq '(^|[^0-9])1\.6\.6([^0-9]|$)'
''
