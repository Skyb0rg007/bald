{
  description = "bald, a fast linker for ELF, Mach-O, PE/COFF and WebAssembly";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    # devShell only: the exact toolchain from rust-toolchain.toml
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      ...
    }:
    let
      inherit (nixpkgs) lib;
      # aarch64-darwin is evaluated (`nix flake check --all-systems`) but has not been built yet.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Cargo sources and the release linker script.
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./scripts/link-ordered.sh
          ./crates
          ./third-party
          ./LICENSE
        ];
      };
      version = (lib.importTOML ./crates/bald/Cargo.toml).package.version;
      overlay = final: _prev: {
        bald-unwrapped = final.callPackage ./nix/package.nix {
          inherit src version;
          llvmPackages = final.llvmPackages_23;
          cargoLock.lockFile = ./Cargo.lock;
        };
        bald = final.callPackage ./nix/wrapper.nix { };
      };
      # nixpkgs with the overlay, once per system.
      pkgsWithBald = lib.genAttrs systems (system: nixpkgs.legacyPackages.${system}.extend overlay);
      forAllSystemsWithBald = f: lib.mapAttrs (_: f) pkgsWithBald;
    in
    {
      overlays.default = overlay;

      packages = forAllSystemsWithBald (pkgs: {
        inherit (pkgs) bald-unwrapped bald;
        default = pkgs.bald;
      });

      checks = forAllSystemsWithBald (pkgs: pkgs.callPackages ./nix/checks.nix { });

      devShells = forAllSystemsWithBald (
        pkgs:
        let
          rustToolchain = (rust-overlay.lib.mkRustBin { } pkgs).fromRustupToolchainFile ./rust-toolchain.toml;
          inherit (pkgs.bald-unwrapped) llvmGoldPlugin llvmPackages ltoEnv;
        in
        {
          # Plain mkShell rather than inputsFrom the package, which would put nixpkgs' rustc and
          # cargo on PATH next to the pinned toolchain.
          default = pkgs.mkShell {
            packages = [
              rustToolchain
              (pkgs.callPackage ./nix/uv.nix { })
              llvmPackages.clang
              pkgs.nodejs
            ];
            # LLVM SDK and C++ compiler for the embedded LTO helper (crates/bald-lto-built).
            # A shellHook, because stdenv's setup overwrites CXX set through `env`.
            shellHook =
              lib.concatMapAttrsStringSep "\n" (name: value: "export ${name}=${value}") ltoEnv
              + lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''

                export BALD_LLVM_PLUGIN="''${BALD_LLVM_PLUGIN-${llvmGoldPlugin}}"
              '';
          };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
