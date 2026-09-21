# WebAssembly development tests

```sh
cargo test -p bald-wasm
cargo clippy -p bald-wasm --all-targets -- -D warnings
uv run --managed-python --script scripts/test-wasm.py target/release/bald-wasm
# After building bald, exercise its dispatch path too:
BALD_WASM_ARGS=--wasm uv run --managed-python --script scripts/test-wasm.py target/ci-test/bald
uv run --managed-python --script scripts/bench-wasm-instructions.py \
  --output /tmp/wasm-instructions.json
```

Integration tests require Clang, LLVM ar, llvm-dwarfdump, libLTO, wasm-ld, and Node. They compare executable
behavior against LLD, include an actual WASI program, and exercise malformed
inputs and preservation of previous output. CI runs both CLI entry points.
Real toolchain scripts require additional SDKs:

```sh
rustup target add wasm32-wasip1 wasm32-unknown-unknown
uv run --managed-python --script scripts/test-wasm-toolchains.py --linker target/release/bald-wasm --sysroot /usr
uv run --managed-python --script scripts/test-wasm-emscripten.py --linker target/release/bald-wasm --sdk /path/to/activated/emsdk
```

Use a package built against the SDK's LLVM revision to test compiler-driven LTO:

```sh
uv run --managed-python --script scripts/test-wasm-emscripten.py --sdk /path/to/activated/emsdk \
  --linker /path/to/installation/bin/bald-wasm --lto full
uv run --managed-python --script scripts/test-wasm-emscripten.py --sdk /path/to/activated/emsdk \
  --linker /path/to/installation/bin/bald-wasm --lto thin \
  --instructions /tmp/emscripten-thin.json --samples 3
```

The Emscripten harness selects the backend through `EM_LLVM_ROOT`, executes the postprocessed output in Node,
and optionally measures whole-process instructions with Linux perf.
The [SDK report](../../scripts/results/wasm-2026-09-11/emscripten-sdk-lto.md)
records measurements and reproduction details. Synthetic instruction counts
are not wall-time speed claims.

## GC and typed references

Run the dedicated binary-object and runtime suite with Node 22 or newer:

```sh
NODE=/path/to/node uv run --managed-python --script scripts/test-wasm-gc.py target/debug/bald-wasm
BALD_WASM_TEST_MEMORY64=1 NODE=/path/to/node uv run --managed-python --script scripts/test-wasm-gc.py target/debug/bald-wasm
```

These fixtures deliberately shift type indices, share recursive types between
objects, exercise direct/partial/compressed output, and check malformed-input
diagnostics and preservation of existing output. LLVM 22 does not accept these
GC objects; the runtime assertions and explicit verification runs establish
this extension's contract rather than a claim of LLVM compatibility.

## Dynamic linking

Emscripten tests cover SDK-linked hosts and, with `--main-linker`, bald-linked
main executables, including startup dependencies and runtime `dlopen`:

```sh
uv run --managed-python --script scripts/test-wasm-dylink.py --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-dylink.py --main-linker --sdk /path/to/emsdk --linker target/release/bald-wasm
uv run --managed-python --script scripts/test-wasm-dylink.py --main-linker --partial --sdk /path/to/emsdk --linker target/release/bald-wasm
```

## Package acceptance

The package pins its own LLVM components; that does not guarantee compatibility
with bitcode from every compiler. Package acceptance is validated with the
LLVM 18 compiler and the pinned Emscripten LLVM 22 revision, full/ThinLTO,
wasm32/memory64, both entry points, partial output,
and Clang driver selection after moving the installation. Run it with:

```sh
uv run --managed-python --script scripts/test-wasm-package.py --package /path/to/new-bald-installation \
  --clang /path/to/matching/clang
```

The Linux isolation test goes further: it constructs a fresh filesystem with only
the package, its declared system libraries, ELF loaders and fixture objects.
Separate mount and PID namespaces provide a private `/proc`; the host's LLVM
installation, compiler executables and loader cache are absent. It checks normal
and advanced LTO, cache reuse, distributed index output, and native/partial links.
Removing a packaged LLVM library must fail rather than load LLVM from the host.
Root privileges are needed to construct this test environment, not to use bald:

```sh
sudo uv run --managed-python --script scripts/test-wasm-package-isolated.py \
  --package /path/to/new-bald-installation --clang /path/to/matching/clang
```

This verifies dependency completeness on the test host's system-library versions;
it does not establish compatibility with older Linux distributions.

## Manual acceptance workflow

Run **WebAssembly acceptance** from GitHub Actions with the desired branch,
or use `gh workflow run wasm.yml --ref BRANCH`. It supports explicit dispatch
and reusable workflow calls. **Deep validation** can also dispatch it with
`gh workflow run deep-validation.yml --ref BRANCH -f wasm_only=true`.

The jobs cover LLVM 18 regression tests, a cached matching LLVM 22 development
runtime, Emscripten full/ThinLTO through both entry points, SQLite, Linux
isolation, and native macOS/Windows package relocation. A first SDK build can
be substantial; subsequent runs cache the installed SDK by recipe and host.

`scripts/build-wasm-llvm-sdk.py --directory /path/to/sdk --jobs 2` builds the
checksum-pinned development runtime matching Emscripten 4.0.14 on each host.
Use `--toolchain wasi-sdk-33` with a separate directory for WASI SDK 33.
Pass its `install/bin/llvm-config` and `install/LLVM-NOTICES` to the packager.
This build dependency is bundled into the resulting runtime package.

`scripts/test-wasm-sqlite.py --sdk /path/to/emsdk --linker /path/to/bald-wasm
--directory /path/to/sqlite-acceptance` downloads a checksum-pinned SQLite
3.50.4 amalgamation and runs native, debug, full-LTO and ThinLTO application
checks against bald and the SDK linker. Rust compatibility checks additionally
cover 1.96.0 using `RUSTUP_TOOLCHAIN=1.96.0` with `test-wasm-toolchains.py`.

## Broader application compatibility

`test-wasm-applications.py` downloads checksum-pinned zlib 1.3.2, Lua 5.5.1 and
nlohmann/json 3.12.0 sources. It builds each application's inputs once per mode
and compares runtime results through bald and the SDK linker. Both bald entry
points also link through an intermediate relocatable object. Defaults cover
native, optimized debug info, unoptimized debug, full LTO and ThinLTO in
wasm32 and memory64:

```sh
uv run --managed-python --script scripts/test-wasm-applications.py --sdk /path/to/emsdk \
  --linker /path/to/package/bin/bald-wasm --linker /path/to/package/bin/bald \
  --directory /tmp/wasm-applications
```

Use a package with the LLVM backend matching the SDK for full/ThinLTO. The
harness reuses the existing partial-link driver and does not change workflow
triggers. `--case zlib|lua|json`, `--mode native|debug|unoptimized|full|thin` and
`--width 32|64` are repeatable filters. Downloaded sources, build identities,
command logs, outputs and `acceptance.json` stay in the selected directory.
An interrupted run leaves a report marked `running`; only a complete requested
matrix is marked `passed`.

For a system WASI toolchain, supply `--wasi-sysroot`, `--wasi-resource-dir`
and `--wasmtime`. SDK coverage and limitations are recorded in
[PARITY.md](PARITY.md).

With WASI SDK 33, Lua's `setjmp`/`longjmp` calls can use the compiler's Wasm
exception transformation and `libsetjmp`. The harness additionally supplies
`lua-wasi-config.h`: temporary files use a preopened working directory, shell
execution reports unsupported, and the SDK's signal/clock emulation is enabled.
The clock emulation uses wall time rather than process CPU time.

```sh
uv run --managed-python --script scripts/test-wasm-applications.py --sdk /path/to/emsdk \
  --wasi-sdk /path/to/wasi-sdk-33 --wasi-only --case lua \
  --mode native --mode unoptimized \
  --linker /path/to/bald-wasm --linker /path/to/bald \
  --wasmtime /path/to/wasmtime --directory /tmp/lua-wasi
```

Here `--sdk` supplies Node; compilation and the reference linker come from
`--wasi-sdk`. Tests cover both entry points and partial links under Node and
Wasmtime, including actual temporary-file I/O and the unavailable-shell result.
Wasmtime exception support is enabled explicitly. Full and ThinLTO also pass
with a matching backend. Build and package it using the shared tooling:

```sh
uv run --managed-python --script scripts/build-wasm-llvm-sdk.py --toolchain wasi-sdk-33 \
  --directory /tmp/llvm-wasi33 --cc clang --cxx clang++ --jobs 2
uv run --managed-python --script scripts/package-wasm-toolchain.py \
  --llvm-config /tmp/llvm-wasi33/install/bin/llvm-config \
  --llvm-license /tmp/llvm-wasi33/install/LLVM-NOTICES \
  --clang /path/to/wasi-sdk-33/bin/clang --output /tmp/bald-wasi33
uv run --managed-python --script scripts/test-wasm-applications.py --sdk /path/to/emsdk \
  --wasi-sdk /path/to/wasi-sdk-33 --wasi-only --case lua \
  --mode full --mode thin \
  --wasi-lto-backend /tmp/bald-wasi33/lib/bald/wasm-lto \
  --linker /tmp/bald-wasi33/bin/bald-wasm --linker /tmp/bald-wasi33/bin/bald \
  --wasmtime /path/to/wasmtime --directory /tmp/lua-wasi-lto
```

For SDK 33 Lua LTO, link-time code generation needs
`-Wl,-mllvm,-wasm-enable-sjlj,-mllvm,-wasm-use-legacy-eh=false,-mllvm,-exception-model=wasm`.
The runner supplies these flags to both bald and LLD; the partial-link driver
forwards them, the backend selection and job limits to both stages.
Without the explicit exception model, full-LTO coroutine handling fails at
runtime with both linkers. See the [native Lua/WASI record](../../scripts/results/wasm-2026-09-11/lua-wasi-sdk33.md)
and [LTO follow-up](../../scripts/results/wasm-2026-09-11/lua-wasi-sdk33-lto.md).

## Upstream Lua tests and generated resolution cases

On Linux, add `--lua-tests` to the WASI-only Lua command above. This downloads
and checksums the matching upstream Lua 5.5.1 suite and runs its unmodified
`all.lua` with `_port=true`, `_soft=true` and no internal `T` test module.
Each linked variant gets a fresh test directory. Both engines must reach the
upstream completion marker and return successfully. The runner preopens `/dev`
for the suite's real `/dev/null` and `/dev/full` flush tests; the port supplies
`PATH=.` inside the guest. Shell, expensive and internal-C tests remain excluded
by the upstream controls, and skip messages remain in the logs.

The Lua WASI configuration additionally reports unsupported locales as unavailable
and rejects empty filenames. SDK 33's libc otherwise accepts non-C locale names
without their numeric conventions, and opens the preopened directory for an
empty filename, confusing Lua's module search.

WASI SDK 33 ships no wasm64 WASI sysroot. A source build also fails its
wasm32 ABI/layout checks, and Wasmtime rejects a direct 64-bit WASI I/O import;
this requires libc/host-interface development beyond rebuilding libraries.
`--wasi-only --width 64` is rejected
instead of silently running wasm32. Freestanding memory64 code from the same
compiler is covered by the generated resolution suite:

```sh
uv run --managed-python --script scripts/test-wasm-resolution-stress.py \
  --clang /path/to/wasi-sdk-33/bin/clang --ar /path/to/wasi-sdk-33/bin/llvm-ar \
  --reference /path/to/wasi-sdk-33/bin/wasm-ld \
  --backend /tmp/bald-wasi33/lib/bald/wasm-lto \
  --linker /tmp/bald-wasi33/bin/bald-wasm --linker /tmp/bald-wasi33/bin/bald \
  --node /path/to/node --directory /tmp/wasm-resolution --seeds 8
```

The seeded corpus checks an independently calculated runtime result across
archive/member orders, dependency graphs, weak/strong selection, wrapping,
function pointers and shared data. Both widths and native/full/ThinLTO are
covered, including partial objects passed in both directions between bald and
LLD. Separate controls require duplicate definitions to fail. Wrapping is
applied once, before LTO; partial output already contains rewritten calls.
Commands, generated sources, hashes and a completion-checked report stay in the
selected directory. See [the compatibility follow-up](../../scripts/results/wasm-2026-09-11/upstream-and-stress.md)
for results and older-Linux/Wine validation.

## Malformed input checks

On Linux, run the bounded native-object/archive corpus with both entry points:

```sh
uv run --managed-python --script scripts/test-wasm-malformed.py \
  --linker target/release/bald-wasm --linker target/release/bald \
  --reference /usr/bin/wasm-ld-18 --directory /tmp/wasm-malformed
```

The corpus covers wasm32/memory64, final/partial output, invalid section lengths,
symbol indexes, relocation indexes/offsets/values, overlapping relocations,
archive headers/bodies/names, truncations and seeded mutations. Each failed link
must preserve an existing output and emit a diagnostic. Each subprocess has a
10-second wall timeout, 5-second CPU limit and 2 GiB address-space limit. Core
dumps are disabled. Successful controls must emit a Wasm header.

Mutations can remain valid; their acceptance is not itself a failure. Some
relocation values are unresolved in partial output, so overflow is checked again
at the final link. Reference outcomes are recorded separately: LLVM 18 aborts
on some malformed encodings, and its acceptance policy differs on other inputs.
The report is marked passed only if bald meets its own checks. This is bounded
native-object testing, not exhaustive fuzzing or complete instruction validation.

Historical malformed-input results are in the
[robustness report](../../scripts/results/wasm-2026-09-11/malformed-inputs.md).

## Additional host and runtime acceptance

Use `--binaries-dir /path/to/prebuilt/bin` with `package-wasm-toolchain.py`
to package linker binaries built in an older Linux userspace. Build the shared
helper against the same baseline and matching shared LLVM SDK. Inputs still undergo
backend identity and ordinary full/ThinLTO preflight checks. Their build OS/libc
are left unknown in the manifest; the packaging host is recorded separately.

`test-wasm-package-isolated.py --runtime-lib-dir /path/to/old/sysroot/usr/lib/x86_64-linux-gnu`
selects every system library and ELF loader from that directory, refusing missing
or escaping paths. This tests an older userspace on the current kernel; it does
not test an older kernel. Without this option the existing host-library isolation
suite is unchanged.

For Windows execution on Linux, cross-build both entry points using
`cargo build --release --locked --target x86_64-pc-windows-gnu -p bald -p bald-wasm`.
With an initialized, isolated Wine prefix and MinGW POSIX compilers:

```sh
uv run --managed-python --script scripts/build-wasm-wine-backend.py --source /path/to/sdk/source \
  --host-tools /path/to/native/llvm/build/bin --directory /path/to/windows-build \
  --prefix /path/to/wine-prefix --jobs 2
uv run --managed-python --script scripts/test-wasm-wine.py --linker target/x86_64-pc-windows-gnu/release/bald-wasm.exe \
  --backend /path/to/windows-build/backend --prefix /path/to/wine-prefix \
  --clang /path/to/matching/clang --ar /path/to/llvm-ar --node /path/to/node \
  --report /path/to/wine-results.json
```

Repeat with `bald.exe` for unified dispatch. `--lto-library /path/to/LTO.dll`
instead of `--backend` tests the C API path. Wine checks include both memory
widths, native/full/ThinLTO, archives, partial links, relocation through paths
with spaces, and preservation of previous output when backend files disappear.
The cross-build helper statically links its MinGW runtime dependencies. This is
a test backend, not native MSVC packaging or signed-release validation.

`test-wasm-toolchains.py --wasmtime /path/to/wasmtime` runs each C/Rust output
with both Node and Wasmtime. The additional tested engine is Wasmtime 48.0.2.
`test-wasm-startup-path.py --sdk /path/to/emsdk --linker /path/to/bald-wasm
--report /path/to/startup.json` tests the pinned Emscripten 4.0.14 startup-search
limitation and explicit `locateFile` routing, with bald/LLD library and host
combinations in both widths.
