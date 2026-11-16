# WebAssembly LTO backends and toolchain packages

Wasm full LTO and ThinLTO load two libraries built from the same LLVM: the
compiler's libLTO and bald's shared helper (`libbald-lto-<LLVM major>.so`,
`.dylib`, or `bald-lto-<major>.dll`, built from
[`crates/bald-llvm-lto/adapter`](../bald-llvm-lto/adapter)). The helper runs in
process through a C interface and shares libLTO's LLVM runtime; it borrows
bitcode and returns object bytes directly. There is no subprocess route. Input
selection, symbol resolution and final linking stay in bald.

Every Wasm LTO link requires a matching helper; a missing one fails the link
rather than reducing optimization. The helper reads resolution fields through
LLVM's IR symbol table and falls back to libLTO's metadata reader when a
producer table is missing or mismatched. LLVM fatal errors terminate the
linker; atomic publication leaves any existing output intact.

Native LTO uses the same helper with different fallbacks; see
[LLVM LTO (Mach-O and PE)](../../docs/compatibility.md#llvm-lto-mach-o-and-pe).

## Build-time and runtime requirements

The SDK used to build Bald and the runtime used for a link are separate
selections. Building against LLVM A does not restrict LTO to LLVM A.

| Phase | Requirement |
| --- | --- |
| Source build with the default LTO feature | A shared LLVM development SDK and compatible C++ compiler build the embedded helper. LLVM itself remains external. |
| Native-object linking | No LLVM runtime, headers, compiler, or helper cache is needed. |
| LTO with a matching embedded, installed, or cached helper | A compatible LLVM runtime. Headers and a C++ compiler are not needed for each link. The embedded helper needs usable private storage to be extracted. |
| LTO with another runtime and no matching helper | A matching shared development SDK and compiler can build and cache a helper once. Discovery checks both the selected libLTO wrapper and the loaded LLVM core library's SDK locations. |
| Runtime-only PE/Wasm installation without a matching helper | Insufficient for LTO. Supply a matching prebuilt helper or install the matching development SDK. A runtime version number alone does not guarantee helper ABI compatibility. |

Ordinary Mach-O LTO can use libLTO's C API when no helper is available,
including when the embedded helper cannot be extracted into its cache.
Controls that require a helper still fail; explicit helper overrides remain
strict. A prebuilt helper installed beside the runtime or linker can be used
without a writable extraction/build cache. `--verbose` reports helper failures
and the Mach-O C API fallback.

Cross-version checks on macOS built Bald against LLVM 18.1.8 and 23.1.0 and
linked full/ThinLTO inputs with the other runtime in each direction. This is
coverage of those builds, not a promise that arbitrary vendor builds or future
C++ SDK APIs are compatible.

## Backend selection

### Default discovery

Ordinary compiler invocations need no Bald-specific LTO flags. Select Bald
as the linker and keep the compiler's usual LTO options. Bald discovers the
LLVM runtime and matching helper automatically; a packaged toolchain supplies
the pair without requiring LLVM development files on the user's machine.
A standalone install still needs an installed LLVM runtime as described below.

1. A packaged installation's `lib/bald/wasm-lto/backend.json` (relative to the
   running linker) selects libLTO and the helper as a pair. Links verify the
   recorded helper SHA-256. A broken installed backend fails rather than
   falling back to another SDK.
2. Without a package or an explicit runtime override, the installed libLTO
   selected during `cargo build` is used. If it is no longer installed,
   libLTO is found beside Clang on `PATH` (`../lib/libLTO.so`, `../lib/libLTO.dylib`, `LTO.dll` or
   MSYS2's `libLTO.dll`).
3. LLVM reads bitcode only from its own release or an older one. When the
   link's bitcode comes from a newer LLVM than the libLTO step 2 finds,
   libLTO comes from the nearest installed LLVM at least as new: `clang` and
   `clang-<major>` on `PATH` (through their symlinks, to `../lib`),
   `/usr/lib/llvm-<major>` (Debian, Ubuntu, apt.llvm.org),
   `/usr/lib64/llvm<major>` (Fedora), Homebrew's `llvm` and `llvm@<major>`, and
   `%ProgramFiles%\LLVM`. The newest producer among the bitcode inputs and
   the bitcode members of regular archives decides, read from the block that
   starts each file; a release only an archive member needs is passed over
   when it is not installed, since the link may not extract that member. With
   none, the link fails naming the release to install. `--verbose` reports
   the libLTO and helper chosen. Bitcode the chosen libLTO still cannot read
   (a thin archive's member, say) is refused with the same advice.

Without an explicit helper, discovery checks libLTO itself (source-built static
SDKs can embed the helper), then libLTO's directory and its sibling `bin`, the
linker's directory and its `../lib/bald/wasm-lto`, and `PATH`. It accepts the
versioned and unversioned names and skips a helper that does not load with
libLTO: one built for another LLVM version, or for another build of the same
release, so that libLLVM lacks a symbol it needs. `--verbose` reports each
helper skipped, and the error when no helper serves names them and why. If no
external helper matches, Bald checks an offline release catalog at
`../lib/bald/lto-helpers/helpers.json` relative to its executable directory.
The catalog must match the exact LLVM runtime image SHA-256 and the helper
sources carried by this Bald, and the helper's own SHA-256 is verified before
loading. This permits several tested LLVM builds without assuming that a
matching major or version string guarantees C++ ABI compatibility. A missing
or unsuitable entry continues discovery; a damaged entry is reported among
the skipped candidates. Installing a catalog is recorded for incremental
dependency tracking. With none, the helper compiled and embedded by Cargo is extracted
into a private cache (`$XDG_CACHE_HOME/bald/lto`, `~/.cache/bald/lto`, or
`%LOCALAPPDATA%/bald/lto`). Its content hash isolates builds, and its runtime
identity is checked against libLTO. Explicit helper paths (`--lto-adapter`,
`BALD_LTO_ADAPTER`) and a packaged backend's helper are strict: one that fails
to load, or whose recorded SHA-256 differs, is an error. `--verbose` reports
the selected manifest.

A selected libLTO may have no matching helper, including one selected with
`--lto-library`. When that LLVM's development files are installed
(`llvm-config`, headers and a shared
libLLVM, as in Debian's `llvm-<major>-dev`) with its `clang++`, bald builds
the helper from the sources it carries into `$XDG_CACHE_HOME/bald/lto/built`,
the first time a link needs it (about ten seconds), and later links load
it. Development files are located beside libLTO or beside the actual loaded
LLVM core image, which also supports relocated libLTO wrappers. A lock makes concurrent links build it once; it is published by an
atomic rename after it compiles and is checked against the loaded LLVM. The
entry is keyed by the LLVM runtime, libLTO's path and the helper sources.
A cached helper is checked and reused before looking for development files;
later links need the LLVM runtime, but no longer need the SDK or `clang++`.
With neither a matching helper nor those files, the link fails naming libLTO, the reason, the
`bald-lto-build` command that installs a helper in the linker's directory, and
the `cargo install` command for `bald-lto-build` itself. An explicit
`--lto-library` remains the selected runtime; building its helper does not
substitute another LLVM installation.

Automatic selection cannot make an older LLVM read newer or incompatible
vendor bitcode. Such inputs still need a compatible runtime. A standalone
Cargo-installed bald also needs that runtime installed; if no matching helper
is available, its first link needs the development files described above.
The packaged installations below carry both the runtime and its helper and
avoid those setup requirements, within the packaged LLVM's bitcode support.

### Advanced overrides

These controls are for toolchain packaging, troubleshooting discovery, or
selecting an unusual LLVM installation. They remain supported escape hatches;
compilers do not need to recognize or generate them. Prefer default discovery
for ordinary builds and use `--verbose` to inspect the selected runtime and
helper before overriding them.

| Control | Purpose |
| --- | --- |
| `--lto-backend=DIR` | Select a packaged Wasm backend directory explicitly. Toolchain packagers should normally install it at `lib/bald/wasm-lto/backend.json` relative to the linker so users need no flag. |
| `--lto-library=PATH` | Select libLTO explicitly, bypassing the installed backend package. An SDK without libLTO needs a compatible runtime installed; this flag selects that library, it does not supply one. |
| `--lto-adapter=PATH` or `BALD_LTO_ADAPTER` | Select Bald's matching shared helper explicitly, bypassing the installed backend package. Use for helper development or diagnosing an unusual LLVM installation. |

`--lto-backend` cannot be combined with `--lto-library`, `--lto-adapter` or
`BALD_LTO_ADAPTER`. Explicit selections are strict: an invalid package or helper
is an error, rather than silently falling back to another installation.
The helper override also applies to Mach-O and PE LTO; ELF uses the compiler's
GNU linker plugin selected with standard `--plugin` options instead.

## Building from source

The default `lto` Cargo feature compiles the helper automatically using
`LLVM_CONFIG` (or a detected `llvm-config`) and the SDK's `clang++` (`CXX`
overrides). A missing shared LLVM development SDK or any helper build failure
stops the build with prerequisite instructions and the `--no-default-features`
opt-out. All Bald code, including the embedded helper, is compiled locally.

`cargo install ... --no-default-features` (or `cargo build` with that flag)
skips SDK discovery and C++ compilation and disables LLVM LTO and GNU
linker-plugin LTO. Native-object linking remains available. The standalone
`bald-wasm-lto` worker requires the `lto` feature and is not installed without
it. Cross-compiling the linker itself requires disabling LTO; build an
LTO-enabled linker natively on the host where it will run.

Windows source installs can use MSYS2's prebuilt CLANG64 SDK:
`pacman -S --needed mingw-w64-clang-x86_64-clang mingw-w64-clang-x86_64-llvm`.
Set `LLVM_CONFIG=C:/msys64/clang64/bin/llvm-config.exe` in PowerShell (adjust
the prefix). Rust may use its normal MSVC host; the adapter uses the SDK's
GNU-ABI compiler and import libraries. Runtime discovery accepts MSYS2's
`bin/libLTO.dll` as well as MSVC's `bin/LTO.dll`. No LLVM source build or
LLVM runtime bundled inside Bald is needed. The SDK's DLLs remain external
runtime dependencies. A `CXX` override must be compatible with the SDK.

The build SDK supplies a default runtime; explicit library options and packaged
backends take precedence. LLVM itself remains external and must be installed
on the machine running Bald. Moving the binary or using `cargo install` does not
require copying our helper separately.

To build an external helper for a different installed LLVM or for packaging:

```sh
cargo run --locked -p bald-lto-build -- --llvm-config llvm-config \
  --install-dir target/release
```

Outside a checkout, install the tool with `cargo install --locked --git
https://github.com/kevinheavey/bald bald-lto-build`, then run, say,
`bald-lto-build --llvm-config /usr/lib/llvm-18/bin/llvm-config --install-dir
"$(dirname "$(command -v bald)")"`. It carries the helper's sources, so it
needs no checkout once installed.

The Rust build tool needs no Python interpreter. The SDK must provide LLVM as
a shared library. The compiler defaults to the
SDK's `clang++` (`--cxx` overrides). The helper is published only after it
compiles and passes a load and version check, so a failed build leaves the
installed helper untouched. Without `--install-dir` or `--output` it is written
to `target/ci-test/libbald-lto.so` (or the platform equivalent), where
`scripts/test-wasm.py` finds it beside a `ci-test` binary.

## Helper-only release packages

For ordinary installations, reuse an installed compatible runtime and provide
small prebuilt helpers for tested shared LLVM builds. No LLVM libraries need
to be included, and linking uses neither the network nor SDK development
files when a catalog entry matches. Build each helper against the actual SDK
whose runtime is being supported; distinct builds of one release can coexist:

```sh
cargo run --locked -p bald-lto-build -- \
  --llvm-config /usr/lib/llvm-18/bin/llvm-config \
  --bundle-dir staging/lib/bald/lto-helpers
cargo run --locked -p bald-lto-build -- \
  --llvm-config /usr/lib/llvm-22/bin/llvm-config \
  --bundle-dir staging/lib/bald/lto-helpers
```

Place the matching Bald binaries in `staging/bin`. The commands publish
content-addressed helper files before atomically updating `helpers.json`;
concurrent SDK builds serialize the catalog update. Ship the entire helper
directory with that Bald release. Rebuild the catalog when its C++ sources
change. The `newer-llvm` CI job builds Linux x86-64 helper-only assets for its
LLVM 18 and newest-release SDKs, after testing real offline links.

This covers tested runtime builds, not every installation with the same
version number. Unrecognized builds retain automatic helper compilation and
cache reuse. Some compiler distributions do not expose the necessary shared
C++ runtime, so a prebuilt helper alone cannot support them. Keep complete
runtime/backend packages as an alternative for those toolchains; an older
backend still cannot read arbitrary newer or vendor-specific bitcode. Source
Cargo installations do not download precompiled helpers implicitly.

## Which operations need the C++ helper?

The helper is not necessary merely to perform LTO. LLVM's
[public LTO C interface](https://github.com/llvm/llvm-project/blob/llvmorg-22.1.8/llvm/include/llvm-c/lto.h)
already exposes full LTO, ThinLTO, symbol preservation, metadata, diagnostics,
CPU/PIC settings and cache controls. Bald's Rust `bald-llvm-lto-capi` crate
uses that interface for the Mach-O fallback. The remaining distinction is
whether it can express the same link decisions and controls as the helper.

The original audit checked LLVM 18.1.3 and 22.1.8. The runtime regressions
were also exercised with LLVM 18.1.8 and 23.1.0:

| Helper responsibility | Is C++ required for the current behavior? |
| --- | --- |
| Create/destroy `lto::InputFile` and inspect ordered symbols, COMDAT groups and common sizes | Input-file ownership remains with the C++ pipeline. Inspection is partly movable: Rust already reads compatible serialized symbol tables without LLVM, and could decode more fields. The C API exposes basic symbols and attributes, but not the complete modern input descriptor/reconstruction interface. |
| Pass per-symbol prevailing, visible, final, redefined and exported decisions to `lto::LTO::add` | Yes: there is no equivalent resolution setter in the checked public C API. Symbol selection policy itself is already Rust. Preserving a name is not the same as selecting its definition. |
| Remove rejected COMDAT definitions | Much of the IR mutation could use LLVM's Core C API. The complete operation also rebuilds ThinLTO summaries, which its standard C bitcode writer does not expose. A direct read/write round trip turns a ThinLTO input into ordinary full-LTO bitcode. |
| Run the coordinated full/ThinLTO pipeline with exact per-link settings | Basic compilation is available through C. The modern C++ pipeline supplies ordered resolutions, bounded backend scheduling and per-link optimization/codegen levels. The legacy C interface's optimization options are process-global, and Bald refuses its ThinLTO route when an embedded thread limit must be enforced. |
| Distributed indexes, skip-index serialization, selective saved stages and task hooks | The current implementation needs C++ summary/index APIs and hooks. Some simpler outputs have C equivalents, including merged bitcode and a ThinLTO save-temps directory; that does not provide the complete distributed/stage behavior. |
| Target-specific runtime-libcall hints | LLVM 18's `lto_runtime_lib_symbols_list` matches the helper. In LLVM 22 the C entry point has no target argument and returns an empty list in the tested SDK; the C++ query returns 469 names for wasm32 Emscripten. Using the older C query unconditionally would lose needed hints. |
| Reconstruct intrinsic names for missing/incompatible symbol tables | This could be implemented with Core C bitcode parsing and function iteration. It would still need LLVM to upgrade older IR; parsing bytes in Rust alone does not replace that behavior. The existing fast path and filtering are Rust. |
| Version/producer strings, request decoding and exporting the intrinsic-lookup pointer | These are small ABI/packaging glue, not inherently C++ algorithms. Intrinsic lookup itself is already a C function; the pointer export also supports Windows dependency lookup and static SDKs. Runtime identity checks must remain tied to the actual helper runtime. |
| Object collection, paths, cache policy and file handling | These do not inherently require C++. Most policy and output handling is already Rust. The C++ stream subclasses adapt LLVM-owned stream types and callbacks; moving more bookkeeping would not remove the core API dependency. |

The differential regression
[`native_lto_capi`](../bald/tests/native_lto_capi.rs) establishes both sides:
the C API folds an ordinary cross-module call to 42 under full LTO and
ThinLTO, without invoking the helper. With a competing native `LARGEST`
COMDAT it folds the IR candidate to 43 before the native winner returning
13 is selected. The helper instead removes the rejected IR body and emits
a call to the native winner. These are generated-code checks, not timing
benchmarks.

[`c_api_limits`](../bald-llvm-lto/tests/c_api_limits.rs) records the summary
round-trip and runtime-hint comparisons. These tests run in ordinary Cargo test invocations and discover the SDK and
matching helper through native-LTO test support. Require the SDK instead of
allowing a missing-tool skip with:

```sh
BALD_REQUIRE_NATIVE_LTO=1 cargo test --profile ci-test --locked \
  -p bald-llvm-lto --test c_api_limits -- --nocapture
```

`LLVM_CONFIG` selects the development SDK for the test lane. Explicit
`BALD_TEST_LTO_LIBRARY`, `BALD_TEST_LTO_ADAPTER`, and `BALD_TEST_CLANG` overrides
remain available. The runtime-symbol check compares the public C API with the
same runtime's unspecified-target helper query; it has no LLVM-version allowlist.

Moving administrative code to Rust can shrink the helper, but does not
remove the matching-SDK requirement while the resolution/summary pipeline
still uses C++. A broader C API fallback would need an explicit set of safe
link capabilities, checked against duplicate definitions, native COMDATs,
interposition, mixed full/ThinLTO inputs and scheduling limits. An
unconditional fallback is not equivalent. Extending LLVM's public C API for
the missing resolution and summary operations would address the underlying
compatibility boundary without reproducing LLVM's optimizer in Bald.

## Toolchain packages

Build a native installation against the LLVM development SDK used by the
target compiler:

```sh
uv run --managed-python --script scripts/package-wasm-toolchain.py --llvm-config /path/to/llvm-config \
  --output /path/to/new-bald-installation
```

The installation contains `bin/bald`, `bin/bald-wasm` and a `bin/wasm-ld`
alias; libLTO, the helper and their LLVM shared libraries under
`lib/bald/wasm-lto`; LLVM notices; and a `package.json` with file hashes, LLVM
version, build and packaging libc/OS, and non-LLVM system dependency names.
Other options: `--llvm-license` (required when the notices file is not found
automatically), `--clang` for the preflight compiler, `--cxx` for the helper,
`--binaries-dir` to package prebuilt `bald`/`bald-wasm` (for example, built in
an older Linux userspace; their build OS/libc are then recorded as unknown),
`--profile release|ci-test` and `--jobs`.

Building requires Cargo, the LLVM SDK and Python, plus `ldd` and `patchelf` on
Linux, `otool`, `install_name_tool` and `codesign` on macOS, and `llvm-readobj` on
`PATH` on Windows, where the SDK builds LLVM as a DLL so the helper can share it. The output directory must not exist: the packager
links full and ThinLTO fixtures with an empty `PATH` before publishing, so a
failure leaves existing installations untouched. LLVM lookup is relative
(`$ORIGIN` on Linux, relative dylib references with ad-hoc signing on macOS,
colocated DLLs on Windows); move the installation as a whole. It needs no LLVM
on `PATH` or `LD_LIBRARY_PATH`, and application developers need no LLVM
installation. Host system libraries are still required: packaging does not
lower a binary's libc requirement, so build every component against the oldest
target baseline.

Select the package from Clang with the normal linker-path option:

```sh
clang --target=wasm32 -nostdlib -flto=thin \
  -fuse-ld=/path/to/new-bald-installation/bin/wasm-ld \
  -Wl,--no-entry,--export=result input.c -o result.wasm
```

The package pins its LLVM components; compiler bitcode must still be
compatible with that LLVM version. Rebuild packages with the linker, since the
manifest's `library`/`helper` pair and the helper ABI change together.
[Package acceptance](TESTING.md#package-acceptance) covers relocation and Linux
isolation. Validated hosts are Linux x86_64 (Ubuntu 24.04, and an Ubuntu
22.04/glibc 2.35 userspace) and MinGW Windows binaries under Wine. Native
macOS and Windows/MSVC acceptance is pending; the manually dispatched
`native-packages` job in `.github/workflows/wasm.yml` builds both, targeting
macOS 14 or newer.

## Matching LLVM SDKs

Compiler distributions usually ship executables without LLVM development
libraries. `scripts/build-wasm-llvm-sdk.py` builds a checksum-pinned
development runtime matching a supported toolchain:

```sh
uv run --managed-python --script scripts/build-wasm-llvm-sdk.py --directory /path/to/sdk --jobs 2
uv run --managed-python --script scripts/build-wasm-llvm-sdk.py --toolchain wasi-sdk-33 \
  --directory /path/to/wasi-sdk-33-llvm --jobs 2
```

`--toolchain` is `emscripten-4.0.14` (default) or `wasi-sdk-33`. Pass the
result's `install/bin/llvm-config` and `install/LLVM-NOTICES` to the packager.
The build configures `LLVM_TARGETS_TO_BUILD=WebAssembly` and
`LLVM_DYLIB_COMPONENTS=LTO;WebAssembly` with a shared `libLLVM` (static on
Windows). `install/bald-sdk.json` records the source revision and checksum,
host, compiler, options, profile hash and a hash of the build script; reusing a
directory with a different identity is an error.

The Emscripten revision always applies
[`scripts/llvm-thinlto-guid-reuse.patch`](../../scripts/llvm-thinlto-guid-reuse.patch),
which reuses symbol GUIDs across ThinLTO summary passes and global resolution
entries within one link without changing LLVM's hashing or mangling. The WASI
SDK revision is unpatched.

For another compiler revision, build LLVM's `LLVM`, `LTO` and `llvm-config`
targets from that revision with the same CMake settings, install the `LLVM`,
`LTO`, `llvm-config` and `llvm-headers` components (including versioned
shared-library aliases), and pass that prefix's `bin/llvm-config`,
`--clang` and `--llvm-license` to the packager.

`--host-lto thin` (with `--linker`, for example `/usr/bin/ld.lld-18`) and PGO
optimize LLVM itself, not the linked application. For PGO, build an SDK with
`--instrument`, package it, run representative training links with
`LLVM_PROFILE_FILE` set, merge the profiles with the host compiler's
`llvm-profdata merge`, and rebuild from the same revision and host compiler
with `--pgo-profile=FILE`. Do not distribute the instrumented package or train
on the applications used for performance validation. Both options are opt-in.

`scripts/build-wasm-wine-backend.py` cross-builds a static MinGW Windows
backend with the helper embedded in libLTO, for Wine testing only.

## LTO controls

Beyond the options in the [README](README.md#lto), Wasm LTO supports
`--lto-CGO0`..`3`, `--lto-partitions=N`, `--save-temps`,
`--thinlto-cache-dir=DIR`, `--thinlto-cache-policy=POLICY`,
`--lto-debug-pass-manager`, `-mllvm OPTION`, and distributed ThinLTO's
`--thinlto-emit-index-files`, `--thinlto-emit-imports-files`,
`--thinlto-index-only[=FILE]`, `--thinlto-prefix-replace` and
`--thinlto-object-suffix-replace`. Index-only links write no final output and
leave an existing one intact. Backend compilation must use the LLVM version
that generated the index.

An `--incremental` link that names no `--thinlto-cache-dir` keeps a ThinLTO
cache at its relink cache's path plus `.thinlto`
(`<output>.bald-cache.thinlto`; none with `BALD_CACHE=0`), pruned after a week
unused and to at most a tenth of the free space or 8 GiB unless
`--thinlto-cache-policy` says otherwise, so an edit recompiles only the
modules it reaches. Index-only and emitting links keep none.

An unchanged relink of an LTO link reuses its output, as it does for native
objects; any changed input links in full (LTO's output is never patched).
Besides the inputs and command line, the proof covers `PATH`,
`BALD_LTO_ADAPTER`, and every file discovery consulted, present or absent:
the packaged backend's manifest, libLTO (or the `clang` whose installation
supplied it), the LLVM runtime it loads and the helper's candidates, by
size and times; these are not listed in `--dependency-file`. A link with
`-mllvm` options, which can write files of their own, keeps linking in full.

Mixed native/bitcode definitions follow strength and original input order,
including duplicate-definition policies. Wrapping uses per-symbol
`LinkerRedefined` resolutions, so other IR optimization proceeds normally.
Unused IR is internalized while native references, exports, wrapped symbols
and partial-link symbols are preserved. These controls are tested with LLVM 18
and compared with the pinned LLVM 22 `wasm-ld`.
