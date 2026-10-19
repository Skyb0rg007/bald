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
(overridable with `CLANG`, `LLVM_AR` and `NODE`). Bald follows the current
wasm-ld release. The reference `wasm-ld` is the pinned Rust toolchain's
`rust-lld` (LLD 23.1.1 today), which the suite finds through
`scripts/reference_lld.py`; `WASM_LD` overrides it, and releases older than
LLD 23 are refused.

Where wasm-ld 23 cannot serve as the oracle, the test says so and checks
Bald alone: it rejects or corrupts its own second `-r` output, drops
`export_name` aliases from partial output, crashes writing an `--emit-relocs`
symbol table for a GOT.func reference and leaves custom-section function
offsets stale under `--compress-relocations`. It compares
runtime behavior against LLD and covers a WASI program, malformed inputs and
preservation of existing output. LTO tests need the helper beside the binary
(the build command above writes `target/ci-test/libbald-lto.so`) or
`BALD_LTO_ADAPTER`; they skip otherwise. `BALD_WASM_ARGS` exercises the
`bald --wasm` dispatch path: every invocation of the binary, including links
of it, takes those arguments, and `bald` loads LTO libraries through the
`bald-dynamic` host that the same build puts beside it.

`scripts/test-wasm-relink.py target/ci-test/bald` edits generated objects
and relinks them with a relink cache: every null, patch or `--incremental`
growth relink must equal a scratch link byte for byte (`--seeds`, `--cases`,
`--directory` to keep the cases).

`scripts/test-wasm-link-contract.py target/ci-test/bald-wasm` checks final,
partial, shared, PIE, stripped, build-ID and compressed output against Node's
validator; see [VALIDATION.md](VALIDATION.md).

`scripts/test-wasm-link-regressions.py target/ci-test/bald-wasm` covers import
identity, signature recovery in global initializers, cooperative TLS ABIs,
relocation widths, retained custom types, map offsets and export collisions.
Its binary fixtures need Node 22+ but no compiler or LTO backend.

`scripts/test-wasm-link-audit.py target/ci-test/bald-wasm` checks additional
import spelling and type conflicts, partial COMDAT and signed-offset round
trips, type retention, global initializer dependencies, synthetic constructor
ABIs, weak function references and PIC re-exports. It uses the same fixture
helpers and requires Node 22+.

`scripts/bench-wasm-instructions.py --output FILE` compares retired
instructions with LLD on synthetic links. Instruction counts are not wall-time
claims; the standard scorecard is in the
[benchmark guide](../../scripts/WASM-BENCHMARKS.md).

## GC and typed references

Requires Node 22 or newer:

```sh
NODE=/path/to/node uv run --managed-python --script scripts/test-wasm-gc.py target/ci-test/bald-wasm
BALD_WASM_TEST_MEMORY64=1 NODE=/path/to/node uv run --managed-python --script scripts/test-wasm-gc.py target/ci-test/bald-wasm
```

The fixtures shift type indices, share recursive types between objects,
exercise direct, partial and compressed output, and check malformed-input
diagnostics. wasm-ld 23 does not accept these objects, so the runtime assertions
define the extension's contract.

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

`--lto full|thin` selects the mode; `--instructions` (not with `--partial`)
also records linker instructions and elapsed time against the SDK's LLD using
Linux perf.

`scripts/test-wasm-sqlite.py --sdk /path/to/emsdk --linker /path/to/bald-wasm
--directory DIR` downloads a checksum-pinned SQLite 3.50.4 amalgamation and
runs native, debug, full-LTO and ThinLTO checks against bald and the SDK
linker.

## Dynamic linking

```sh
uv run --managed-python --script scripts/test-wasm-dylink.py --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-dylink.py --main-linker --partial --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-dylink-tls.py --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-startup-path.py --sdk /path/to/emsdk \
  --linker target/release/bald-wasm --report /tmp/startup.json
```

`--main-linker` links the main executable with bald instead of the SDK;
`--partial` goes through a relocatable object. `test-wasm-dylink-tls.py` runs
module-local and imported TLS with pthreads and also accepts `--symbolic` and
`--dependency`. `test-wasm-startup-path.py` covers startup dependency search
and `locateFile` routing with bald- and LLD-linked libraries and hosts in both
widths.

## Package acceptance

Run against the LLVM 18 compiler or a matching SDK Clang after building a
package ([LTO.md](LTO.md#toolchain-packages)):

```sh
uv run --managed-python --script scripts/test-wasm-package.py --package /path/to/new-bald-installation \
  --clang /path/to/matching/clang
sudo uv run --managed-python --script scripts/test-wasm-package-isolated.py \
  --package /path/to/new-bald-installation --clang /path/to/matching/clang
```

`test-wasm-package.py` moves the installation, removes LLVM from `PATH`,
verifies that loaded LLVM libraries come from the package, and runs full and
ThinLTO, both widths, both entry points, partial output and Clang driver
selection.

`test-wasm-package-isolated.py` (Linux, root) builds a fresh filesystem with
only the package, its declared system libraries, ELF loaders and fixture
objects, in private mount and PID namespaces. It checks ordinary and advanced
LTO controls, cache reuse, distributed index output and native/partial links;
removing a packaged LLVM library must fail rather than load host LLVM.
`--runtime-lib-dir DIR` takes every system library and loader from an older
sysroot (same kernel); `--report FILE` writes JSON. Without that option it
verifies dependency completeness only for the test host's library versions.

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

Filters are repeatable: `--case zlib|lua|json`,
`--mode native|debug|unoptimized|full|thin`, `--width 32|64`. Full/ThinLTO
needs a package whose backend matches the SDK. Sources, build identities,
command logs, outputs and `acceptance.json` stay in `--directory`; the report
is marked `passed` only after the complete requested matrix. For a system WASI
toolchain add `--wasi-sysroot`, `--wasi-resource-dir` and `--wasmtime`.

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
`--wasi-sdk`. `--wasi-lto-backend` is required only for `full`/`thin`. Lua's
`setjmp`/`longjmp` uses the compiler's Wasm exception transformation and
`libsetjmp`, and the harness includes `lua-wasi-config.h`: temporary files use
the preopened working directory, shell execution and non-C locales report
unsupported, empty filenames are rejected, and signal and clock emulation are
enabled (the clock measures wall time, not CPU time). LTO links pass
`-Wl,-mllvm,-wasm-enable-sjlj,-mllvm,-wasm-use-legacy-eh=false,-mllvm,-exception-model=wasm`
to both bald and LLD; without the explicit exception model, full-LTO coroutines
fail at runtime with both linkers. Wasmtime exception support is enabled
explicitly.

On Linux, `--lua-tests` runs the checksummed upstream Lua 5.5.1 `all.lua` with
`_port=true`, `_soft=true` and no internal `T` module, in a fresh directory per
variant; both engines must reach the completion marker. `/dev` is preopened
for the suite's `/dev/null` and `/dev/full` tests. Shell, expensive and
internal-C tests stay excluded by the upstream controls.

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

The seeded freestanding corpus checks an independently computed runtime result
across archive/member orders, dependency graphs, weak/strong selection,
wrapping, function pointers and shared data, in both widths and
native/full/ThinLTO, with partial objects passed in both directions between
bald and LLD. Separate controls require duplicate definitions to fail.
Wrapping applies once, before LTO; partial output already contains rewritten
calls.

## Malformed inputs

On Linux:

```sh
uv run --managed-python --script scripts/test-wasm-malformed.py \
  --linker target/release/bald-wasm --linker target/release/bald \
  --reference /tmp/wasm-ld --directory /tmp/wasm-malformed
```

The corpus covers both widths, final and partial output, invalid section
lengths, symbol and relocation indexes, relocation offsets and values,
overlapping relocations, archive headers, bodies and names, truncations and
seeded mutations. Each failed link must emit a diagnostic and preserve existing
output; successful controls must emit a Wasm header. Each link runs with a
10-second wall timeout, 5-second CPU limit, 2 GiB address-space limit and no
core dumps. Mutations that stay valid may link. Partial output can leave
relocation values unresolved, so overflow is checked again at the final link.
Reference outcomes are recorded but do not affect the verdict. This is bounded
testing, not exhaustive fuzzing; coverage-guided targets such as `wasm_input`
run in the manually dispatched `.github/workflows/fuzz.yml`.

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
`--backend` tests the unpackaged path. Checks cover both widths,
native/full/ThinLTO, archives, partial links, relocation through paths with
spaces, and preservation of existing output when backend files disappear. This
is a test backend, not native MSVC packaging.

## Manual acceptance workflow

Dispatch **WebAssembly acceptance** from GitHub Actions or with
`gh workflow run wasm.yml --ref BRANCH`; **Deep validation** runs it with
`gh workflow run deep-validation.yml --ref BRANCH -f wasm_only=true`. It has
no push, pull-request or schedule trigger. Jobs:

- `wasm`: crate tests, harness self-tests, wasm-ld 23 differential tests through
  both entry points, toolchains (including Rust 1.96.0), Emscripten, dynamic
  linking and TLS, GC in both widths, and packaging with Linux isolation.
- `sdk-lto`: builds (and caches by recipe hash) the LLVM 22 SDK matching
  Emscripten 4.0.14, packages it, and runs Emscripten full/ThinLTO through both
  entry points, SQLite, relocation and isolation.
- `native-packages`: builds the SDK and package on macOS and Windows and tests
  package relocation.
