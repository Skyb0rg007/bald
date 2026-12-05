# Smoke tests of the wrapped bald in the sandbox, where HOME is unusable: they also cover the
# prebuilt LTO helper.
{
  lib,
  stdenv,
  runCommand,
  nodejs,
  zlib,
  bald,
  bald-unwrapped,
}:

let
  inherit (bald-unwrapped) llvmPackages;
  inherit (stdenv.hostPlatform) isLinux;
  mkCheck =
    name: inputs: script:
    runCommand "bald-check-${name}" inputs ''
      export HOME=/nonexistent
      cat > main.c <<'EOF2'
      #include <stdio.h>
      #include <zlib.h>
      int main(void) { puts(zlibVersion()); return 0; }
      EOF2
      ${script}
      touch $out
    '';
in
{
  # Plain C link through the wrapper; on ELF the wrapper must add the dynamic linker and RUNPATH.
  hello =
    mkCheck "hello"
      {
        nativeBuildInputs = [
          llvmPackages.clang
          bald
        ];
        buildInputs = [ zlib ];
      }
      (
        ''
          clang --ld-path=ld.bald main.c -lz -o hello
          ./hello
        ''
        + lib.optionalString isLinux ''
          readelf -l hello | grep -q "interpreter: ${builtins.storeDir}/"
          readelf -d hello | grep RUNPATH | grep -q "${lib.getLib zlib}"
        ''
      );

  # Thin LTO through the clang driver. On ELF the wrapped bald-elf finds the package's own LLVM
  # gold plugin without BALD_LLVM_PLUGIN in the environment.
  lto =
    mkCheck "lto"
      {
        nativeBuildInputs = [
          llvmPackages.clang
          bald
        ];
        buildInputs = [ zlib ];
      }
      ''
        unset BALD_LLVM_PLUGIN
        clang -flto=thin -O2 --ld-path=ld.bald main.c -lz -o hello
        ./hello
      '';

  # Wasm LTO through the helper library: the wrapped clang adds hardening flags wasm32 rejects.
  wasm =
    mkCheck "wasm"
      {
        nativeBuildInputs = [
          llvmPackages.clang-unwrapped
          bald
          nodejs
        ];
      }
      ''
        echo 'int add(int a, int b) { return a + b; }' > add.c
        clang --target=wasm32 -flto -O1 -c add.c -o add.o
        bald-wasm --no-entry --export=add add.o -o add.wasm
        node <<'JS'
        const moduleBytes = require('node:fs').readFileSync('add.wasm');
        const instance = new WebAssembly.Instance(new WebAssembly.Module(moduleBytes));
        require('node:assert/strict').equal(instance.exports.add(2, 3), 5);
        JS
      '';
}
// lib.optionalAttrs isLinux {
  # A BALD_LLVM_PLUGIN set by the user wins over the wrapper's default.
  lto-plugin-override =
    mkCheck "lto-plugin-override"
      {
        nativeBuildInputs = [
          llvmPackages.clang
          bald
        ];
        buildInputs = [ zlib ];
      }
      ''
        export BALD_LLVM_PLUGIN="$PWD/missing-LLVMgold.so"
        if clang -flto=thin -O2 --ld-path=ld.bald main.c -lz -o hello >log 2>&1; then
          echo "link unexpectedly succeeded with a missing LLVM plugin" >&2
          exit 1
        fi
        grep -F -- "$BALD_LLVM_PLUGIN" log
      '';

  # bald picks its flavor from argv[0], which the binary wrapper must pass on.
  argv0 = mkCheck "argv0" { nativeBuildInputs = [ bald ]; } ''
    ln -s ${bald-unwrapped}/bin/bald-elf ld.bfd
    ./ld.bfd --version | grep -q "^GNU ld"
    bald-elf --version | grep -q "^bald LLD"
  '';
}
