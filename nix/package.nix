{
  lib,
  stdenv,
  rustPlatform,
  makeBinaryWrapper,
  src,
  version,
  cargoLock,
  # LLVM for the embedded LTO helper (Mach-O, PE, Wasm) and its prebuilt copy in $out/bin.
  # Callers pick it (callPackage would fill in a default from the package set): the flake passes 23.
  llvmPackages,
  withLto ? true,
}:

let
  orderedLink =
    stdenv.buildPlatform == stdenv.hostPlatform
    && stdenv.hostPlatform.rust.rustcTarget == "x86_64-unknown-linux-gnu";

  llvmGoldPlugin = "${lib.getLib llvmPackages.llvm}/lib/LLVMgold.so";

  # The LLVM SDK and C++ compiler that crates/bald-lto-built/build.rs and bald-lto-build need.
  ltoEnv = {
    LLVM_CONFIG = "${lib.getDev llvmPackages.llvm}/bin/llvm-config";
    CXX = "${llvmPackages.clang}/bin/clang++";
  };
in
rustPlatform.buildRustPackage {
  pname = "bald-unwrapped";
  inherit version src cargoLock;

  cargoBuildFlags = [
    "--package=bald"
    "--package=bald-elf"
    "--package=bald-macho"
    "--package=bald-pe"
    "--package=bald-wasm"
    "--package=bald-lto-build"
  ]
  ++ lib.optionals orderedLink [
    ''--config=target.x86_64-unknown-linux-gnu.linker="scripts/link-ordered.sh"''
    ''--config=target.x86_64-unknown-linux-gnu.rustflags=["-Clink-arg=-B${llvmPackages.bintools}/bin","-Clink-arg=-fuse-ld=lld"]''
  ];
  buildNoDefaultFeatures = !withLto;

  nativeBuildInputs = lib.optional (withLto && stdenv.hostPlatform.isLinux) makeBinaryWrapper;

  # Keeps the LLVM -dev output (and LLVM's bin) out of the runtime closure: the helper compile
  # would otherwise embed the header paths of its assert messages. cc-wrapper, which CXX is,
  # reads NIX_CFLAGS_COMPILE.
  env = lib.optionalAttrs withLto {
    NIX_CFLAGS_COMPILE = "-ffile-prefix-map=${lib.getDev llvmPackages.llvm}=/llvm-dev";
  };

  # Not `env`: stdenv's cc-wrapper setup hook overwrites CXX set that way.
  preBuild =
    lib.optionalString orderedLink ''
      patchShebangs --build scripts/link-ordered.sh
    ''
    + lib.optionalString withLto (
      lib.concatMapAttrsStringSep "\n" (name: value: "export ${name}=${value}") ltoEnv
    );

  postBuild = lib.optionalString orderedLink ''
    if ! find target -type f \( -name 'bald-*.symbol-order' -o -name 'bald.symbol-order' \) \
        -size +0c -print -quit | grep -q .; then
      echo "Bald linked without the release symbol order" >&2
      exit 1
    fi
  '';

  # Guards the file-prefix-map above: the LLVM SDK and clang are build-time only.
  disallowedReferences = lib.optionals withLto [
    (lib.getDev llvmPackages.llvm)
    llvmPackages.clang
  ];

  # The suite needs Ubuntu's cross toolchains, qemu and wine.
  doCheck = false;

  postInstall =
    lib.optionalString withLto ''
      # Native builds only: build.rs rejects cross-compiling.
      # Prebuilt helper (libbald-lto-<major>.so/.dylib) beside the linkers: LTO without a writable cache.
      $out/bin/bald-lto-build \
        --llvm-config ${ltoEnv.LLVM_CONFIG} --cxx ${ltoEnv.CXX} --install-dir $out/bin
    ''
    + lib.optionalString (withLto && stdenv.hostPlatform.isLinux) ''
      # ELF LTO needs this LLVM's gold plugin, which bald cannot find on Nix by itself. A binary
      # wrapper (no shell), keeping argv[0] since bald picks its flavor from it. A user's own
      # BALD_LLVM_PLUGIN still wins. Mach-O/PE/Wasm LTO use the helper above instead.
      for program in bald bald-elf; do
        wrapProgram $out/bin/$program --inherit-argv0 \
          --set-default BALD_LLVM_PLUGIN ${llvmGoldPlugin}
      done
    '';

  passthru = {
    inherit llvmPackages llvmGoldPlugin ltoEnv;
    llvmMajor = lib.versions.major llvmPackages.llvm.version;
  };

  meta = {
    description = "Fast linker for ELF, Mach-O, PE/COFF and WebAssembly";
    homepage = "https://github.com/kevinheavey/bald";
    license = lib.licenses.mit;
    mainProgram = "bald";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
      "aarch64-darwin"
    ];
  };
}
