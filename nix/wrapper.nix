# bald as a linker for nixpkgs' compilers: ld-wrapper (dynamic linker, RUNPATH, hardening flags)
# around the format-specific entry point. Modelled on nixpkgs' `wild`.
{
  lib,
  stdenv,
  path,
  wrapBintoolsWith,
  bald-unwrapped,
}:

let
  # ld-wrapper adds ELF/Mach-O flags, so only these entry points are wrapped, not bald-pe or bald-wasm.
  linker = lib.getExe' bald-unwrapped (
    if stdenv.hostPlatform.isDarwin then "bald-macho" else "bald-elf"
  );
  # A path, not a string: interpolating it copies just this file, not all of nixpkgs.
  ldWrapper = path + "/pkgs/build-support/bintools-wrapper/ld-wrapper.sh";
  inherit (stdenv.cc.bintools) targetPrefix;
in
# `ld` itself stays unwrapped, unlike `wild`: a devShell would otherwise shadow binutils' `ld`.
wrapBintoolsWith {
  name = "bald-wrapper";
  bintools = bald-unwrapped;
  extraBuildCommands = ''
    wrap ld.bald ${ldWrapper} ${linker}
    ${lib.optionalString (targetPrefix != "") "wrap ${targetPrefix}ld.bald ${ldWrapper} ${linker}"}
    # bald's own binaries, unwrapped; the helper library is found beside the resolved path.
    for binary in ${bald-unwrapped}/bin/*; do
      ln -s "$binary" "$out/bin/"
    done
  '';
}
