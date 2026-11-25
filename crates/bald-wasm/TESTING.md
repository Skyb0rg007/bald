# WebAssembly tests

The `scripts/test-wasm-*.py` drivers depend on external toolchains and take
their paths as arguments, so they are not part of `scripts/test-all.sh`. The
manually dispatched **WebAssembly acceptance** workflow
(`.github/workflows/wasm.yml`) runs most of them; see
[Manual acceptance workflow](#manual-acceptance-workflow). Run each script with
`uv run --managed-python --script`.

## Integration tests

```sh
cargo test -p bald-wasm
cargo build --profile ci-test -p bald -p bald-wasm
cargo run --locked -p bald-lto-build --
uv run --managed-python --script scripts/test-wasm.py target/ci-test/bald-wasm
BALD_WASM_ARGS=--wasm uv run --managed-python --script scripts/test-wasm.py target/ci-test/bald
```

`test-wasm.py` requires Clang, `llvm-ar`, `llvm-dwarfdump` and Node
(`CLANG`, `LLVM_AR`, `NODE`). The reference `wasm-ld` is the pinned Rust
toolchain's `rust-lld` (`WASM_LD` overrides; releases older than LLD 23 are
refused); where wasm-ld 23 is wrong (see [PARITY.md](PARITY.md#validation))
the test checks Bald alone. LTO tests need the helper beside the binary or
`BALD_LTO_ADAPTER`; they skip otherwise. `BALD_WASM_ARGS` is passed to every
invocation of the binary.

Also run with a binary argument: `scripts/test-wasm-relink.py`,
`test-wasm-link-contract.py` (Node's validator), and
`test-wasm-link-regressions.py` / `test-wasm-link-audit.py` (binary fixtures,
Node 22+, no compiler).

## GC and typed references

Requires Node 22 or newer:

```sh
NODE=/path/to/node uv run --managed-python --script scripts/test-wasm-gc.py target/ci-test/bald-wasm
BALD_WASM_TEST_MEMORY64=1 NODE=/path/to/node uv run --managed-python --script scripts/test-wasm-gc.py target/ci-test/bald-wasm
```

wasm-ld 23 does not accept these objects, so the runtime assertions define
the extension's contract.

## Toolchains

```sh
rustup target add wasm32-wasip1 wasm32-unknown-unknown
uv run --managed-python --script scripts/test-wasm-toolchains.py --linker target/release/bald-wasm --sysroot /usr
uv run --managed-python --script scripts/test-wasm-emscripten.py --linker target/release/bald-wasm --sdk /path/to/activated/emsdk
```

Both accept `--partial` to link through an intermediate relocatable object.
`test-wasm-toolchains.py` also takes `--resource-dir` and `--wasmtime PATH`
(runs each output under Wasmtime as well as Node); set `RUSTUP_TOOLCHAIN` to
test another Rust release. The Emscripten harness substitutes the linker
through `EM_LLVM_ROOT` and runs the output in Node.

Compiler-driven LTO needs a package built against the SDK's LLVM revision
([LTO.md](LTO.md#matching-llvm-sdks)):

```sh
uv run --managed-python --script scripts/test-wasm-emscripten.py --sdk /path/to/activated/emsdk \
  --linker /path/to/installation/bin/bald-wasm --lto thin \
  --instructions /tmp/emscripten-thin.json --samples 3
```

`scripts/test-wasm-sqlite.py --sdk /path/to/emsdk --linker /path/to/bald-wasm
--directory DIR` runs SQLite native, debug and LTO checks.

## Dynamic linking

```sh
uv run --managed-python --script scripts/test-wasm-dylink.py --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-dylink.py --main-linker --partial --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-dylink-tls.py --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-startup-path.py --sdk /path/to/emsdk \
  --linker target/release/bald-wasm --report /tmp/startup.json
```

`--main-linker` links the main executable with bald instead of the SDK.

## Package acceptance

Run against the LLVM 18 compiler or a matching SDK Clang after building a
package ([LTO.md](LTO.md#toolchain-packages)):

```sh
uv run --managed-python --script scripts/test-wasm-package.py --package /path/to/new-bald-installation \
  --clang /path/to/matching/clang
sudo uv run --managed-python --script scripts/test-wasm-package-isolated.py \
  --package /path/to/new-bald-installation --clang /path/to/matching/clang
```

`test-wasm-package-isolated.py` (Linux, root) runs in a fresh filesystem
with only the package and its declared system libraries, so a missing
packaged LLVM library fails rather than loading host LLVM. Without
`--runtime-lib-dir DIR` (an older sysroot) it verifies dependency completeness
only for the test host's library versions.

## Applications

`scripts/test-wasm-applications.py` downloads checksum-pinned zlib 1.3.2, Lua
5.5.1 and nlohmann/json 3.12.0, builds each once per mode, and compares runtime
results through bald (both entry points, direct and partial) and the SDK
linker:

```sh
uv run --managed-python --script scripts/test-wasm-applications.py --sdk /path/to/emsdk \
  --linker /path/to/package/bin/bald-wasm --linker /path/to/package/bin/bald \
  --directory /tmp/wasm-applications
```

Filters: `--case zlib|lua|json`, `--mode native|debug|unoptimized|full|thin`,
`--width 32|64`. Full/ThinLTO needs a package whose backend matches the SDK.

### WASI SDK 33 and Lua

```sh
uv run --managed-python --script scripts/build-wasm-llvm-sdk.py --toolchain wasi-sdk-33 \
  --directory /tmp/llvm-wasi33 --cc clang --cxx clang++ --jobs 2
uv run --managed-python --script scripts/package-wasm-toolchain.py \
  --llvm-config /tmp/llvm-wasi33/install/bin/llvm-config \
  --llvm-license /tmp/llvm-wasi33/install/LLVM-NOTICES \
  --clang /path/to/wasi-sdk-33/bin/clang --output /tmp/bald-wasi33
uv run --managed-python --script scripts/test-wasm-applications.py --sdk /path/to/emsdk \
  --wasi-sdk /path/to/wasi-sdk-33 --wasi-only --case lua \
  --mode native --mode unoptimized --mode full --mode thin \
  --wasi-lto-backend /tmp/bald-wasi33/lib/bald/wasm-lto \
  --linker /tmp/bald-wasi33/bin/bald-wasm --linker /tmp/bald-wasi33/bin/bald \
  --wasmtime /path/to/wasmtime --directory /tmp/lua-wasi
```

`--sdk` supplies Node; compilation and the reference linker come from
`--wasi-sdk`. Lua's `setjmp`/`longjmp` uses Wasm exceptions and `libsetjmp`.
LTO links pass
`-Wl,-mllvm,-wasm-enable-sjlj,-mllvm,-wasm-use-legacy-eh=false,-mllvm,-exception-model=wasm`
to both bald and LLD; without the explicit exception model, full-LTO coroutines
fail at runtime with both linkers. Wasmtime exception support is enabled
explicitly.

On Linux, `--lua-tests` runs upstream Lua 5.5.1 `all.lua` with `_port=true`
and `_soft=true`.

`--wasi-only --width 64` is rejected: WASI SDK 33 has no wasm64 sysroot.

## Generated resolution cases

```sh
uv run --managed-python --script scripts/test-wasm-resolution-stress.py \
  --clang /path/to/wasi-sdk-33/bin/clang --ar /path/to/wasi-sdk-33/bin/llvm-ar \
  --reference /path/to/wasi-sdk-33/bin/wasm-ld \
  --backend /tmp/bald-wasi33/lib/bald/wasm-lto \
  --linker /tmp/bald-wasi33/bin/bald-wasm --linker /tmp/bald-wasi33/bin/bald \
  --node /path/to/node --directory /tmp/wasm-resolution --seeds 8
```

Wrapping applies once, before LTO; partial output already contains rewritten
calls.

## Malformed inputs

On Linux:

```sh
uv run --managed-python --script scripts/test-wasm-malformed.py \
  --linker target/release/bald-wasm --linker target/release/bald \
  --reference /tmp/wasm-ld --directory /tmp/wasm-malformed
```

Each failed link must emit a diagnostic and preserve existing output.
Partial output can leave relocation values unresolved, so overflow is checked
again at the final link. Reference outcomes do not affect the verdict.

## Wine

Cross-build both entry points, then build a matching Windows backend with an
initialized, isolated Wine prefix and MinGW POSIX compilers:

```sh
cargo build --release --locked --target x86_64-pc-windows-gnu -p bald -p bald-wasm
uv run --managed-python --script scripts/build-wasm-wine-backend.py --source /path/to/sdk/source \
  --host-tools /path/to/native/llvm/build/bin --directory /path/to/windows-build \
  --prefix /path/to/wine-prefix --jobs 2
uv run --managed-python --script scripts/test-wasm-wine.py --linker target/x86_64-pc-windows-gnu/release/bald-wasm.exe \
  --backend /path/to/windows-build/backend --prefix /path/to/wine-prefix \
  --clang /path/to/matching/clang --ar /path/to/llvm-ar --node /path/to/node \
  --report /path/to/wine-results.json
```

Repeat with `bald.exe`. `--lto-library /path/to/LTO.dll` in place of
`--backend` tests the unpackaged path. This is a test backend, not native
MSVC packaging.

## Manual acceptance workflow

**WebAssembly acceptance** (`gh workflow run wasm.yml --ref BRANCH`, or
**Deep validation** with `-f wasm_only=true`) has jobs `wasm` (crate,
differential, toolchain, dynamic-linking, GC and package tests), `sdk-lto`
(the LLVM 22 SDK matching Emscripten 4.0.14, cached by recipe hash) and
`native-packages` (macOS and Windows).
