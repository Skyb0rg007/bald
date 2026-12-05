# Using Bald with Nix

The flake targets x86-64 Linux, ARM64 Linux, and Apple Silicon. Only x86-64 Linux has been build-tested.

## In a flake

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  inputs.bald.url = "github:kevinheavey/bald";

  outputs = { nixpkgs, bald, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      devShells.${system}.default = pkgs.mkShell {
        packages = [ pkgs.clang bald.packages.${system}.bald ];
      };
    };
}
```

To build Bald against your own nixpkgs instead of the one Bald pins, use
the overlay:

```nix
pkgs = import nixpkgs {
  inherit system;
  overlays = [ bald.overlays.default ];
};
# then: packages = [ pkgs.clang pkgs.bald ];
```

## Selecting the linker

`ld.bald` goes through nixpkgs' linker wrapper (rpaths, hardening flags) and
is meant for nixpkgs' compilers:

```sh
clang --ld-path=ld.bald main.c -o main
```

```toml
# .cargo/config.toml
[target.'cfg(target_os = "linux")']
linker = "clang"
rustflags = ["-C", "link-arg=--ld-path=ld.bald"]
```

With a compiler from outside Nix, use the unwrapped binaries from the same
`bin` directory instead (`bald`, `bald-elf`, `bald-macho`, `bald-pe`,
`bald-wasm`), as described in [Using Bald from a compiler](../README.md#using-bald-from-a-compiler).

## LTO

Linker-plugin LTO needs bitcode that is no newer than Bald's LLVM:

```sh
nix eval github:kevinheavey/bald#bald-unwrapped.llvmMajor   # "23"
```

C and C++, with clang from that LLVM or an older one
(e.g. `pkgs.llvmPackages_23.clang` in the dev shell):

```sh
clang -flto=thin -O2 --ld-path=ld.bald main.c -o main
```

Rust, with the Cargo config above, when `rustc -vV` reports LLVM 23 or older:

```sh
RUSTFLAGS="-C linker-plugin-lto -C link-arg=--ld-path=ld.bald" cargo build --release
```

On ELF the package sets `BALD_LLVM_PLUGIN` to its own `LLVMgold.so`. For
newer bitcode, point it at a plugin that is at least as new as the
bitcode; unsetting it restores the default:

```nix
BALD_LLVM_PLUGIN = "${lib.getLib pkgs.llvmPackages_N.llvm}/lib/LLVMgold.so";
```

Mach-O, PE/COFF and WebAssembly LTO use the prebuilt helper next to the
binaries instead.

## Flake outputs

| Output | Content |
| --- | --- |
| `packages.<system>.bald` (`default`) | Bald wrapped for nixpkgs' compilers. `ld.bald` is the entry point, e.g. `clang --ld-path=ld.bald`; `bald`, `bald-elf`, `bald-pe`, `bald-wasm`, … in the same `bin` are the unwrapped binaries. |
| `packages.<system>.bald-unwrapped` | The binaries and the prebuilt LLVM LTO helper, without the compiler wrapper. |
| `overlays.default` | `bald` and `bald-unwrapped`, built with the consuming nixpkgs. To keep the `bald-unwrapped` built with Bald's pinned nixpkgs and wrap it for yours: `pkgs.callPackage "${bald}/nix/wrapper.nix" { bald-unwrapped = bald.packages.${system}.bald-unwrapped; }`. |
| `devShells.<system>.default` | The pinned Rust toolchain, uv, Node.js and the LLVM SDK. On NixOS the scripts' `uv run --managed-python` shebangs need `nix-ld`. |
