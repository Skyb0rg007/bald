# uv at the exact version uv.toml requires (`required-version`), as the upstream static binary:
# nixpkgs' uv moves on and uv refuses to run under a mismatched version.
{
  lib,
  stdenvNoCC,
  fetchurl,
}:
let
  version = lib.removePrefix "==" (lib.importTOML ../uv.toml).required-version;
  targets = {
    x86_64-linux = {
      triple = "x86_64-unknown-linux-musl";
      hash = "sha256-bKRZdjnJfpIfuRXhEwYc6OShTq2eQqHq1SHbsKZ2N5U=";
    };
    aarch64-linux = {
      triple = "aarch64-unknown-linux-musl";
      hash = "sha256-l1kXutyDcBY5ieW75afGm/ki0Z+OV8smUlMbv/yTX4Q=";
    };
    aarch64-darwin = {
      triple = "aarch64-apple-darwin";
      hash = "sha256-jOCDZY2/8gFDYHynr44MHWS2/XvwOlzctivz1H2ZG18=";
    };
  };
  target =
    targets.${stdenvNoCC.hostPlatform.system}
      or (throw "uv ${version}: no prebuilt binary for ${stdenvNoCC.hostPlatform.system}");
in
stdenvNoCC.mkDerivation {
  pname = "uv-bin";
  inherit version;
  src = fetchurl {
    url = "https://github.com/astral-sh/uv/releases/download/${version}/uv-${target.triple}.tar.gz";
    inherit (target) hash;
  };
  installPhase = ''
    runHook preInstall
    install -Dm755 uv uvx -t $out/bin
    runHook postInstall
  '';
  meta = {
    description = "uv ${version}, the version uv.toml pins";
    license = with lib.licenses; [
      asl20
      mit
    ];
    platforms = lib.attrNames targets;
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
    mainProgram = "uv";
  };
}
