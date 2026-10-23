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

## Backend selection

1. A packaged installation's `lib/bald/wasm-lto/backend.json` (relative to the
   running linker) selects libLTO and the helper as a pair. Links verify the
   recorded helper SHA-256. A broken installed backend fails rather than
   falling back to another SDK.
2. `--lto-backend=DIR` selects a backend directory explicitly.
3. `--lto-library=PATH`, `--lto-adapter=PATH` and `BALD_LTO_ADAPTER` bypass the
   package. They cannot be combined with `--lto-backend`.
4. Without a package or `--lto-library`, the installed libLTO selected during
   `cargo build` is used. If it is no longer installed, libLTO is found beside the Clang on
   `PATH` (`../lib/libLTO.so`, `../lib/libLTO.dylib` or `LTO.dll`).
5. LLVM reads bitcode only from its own release or an older one. When the
   link's bitcode comes from a newer LLVM than the libLTO step 4 finds,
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
external helper matches, the helper compiled and embedded by Cargo is extracted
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
it. A lock makes concurrent links build it once; it is published by an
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

## Building from source

`cargo build` compiles the helper automatically using `LLVM_CONFIG` (or a
detected `llvm-config`) and the SDK's `clang++` (`CXX` overrides). Without a
shared LLVM development SDK, or when the helper cannot be built against the one
found, the build warns and embeds no helper; with `LLVM_CONFIG` or `CXX` set it
fails with prerequisite instructions instead. All Bald code, including the
embedded helper, is compiled locally.
The build SDK becomes the default runtime; explicit library options and packaged
backends still take precedence. LLVM itself remains external and must be installed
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

Mixed native/bitcode definitions follow strength and original input order,
including duplicate-definition policies. Wrapping uses per-symbol
`LinkerRedefined` resolutions, so other IR optimization proceeds normally.
Unused IR is internalized while native references, exports, wrapped symbols
and partial-link symbols are preserved. These controls are tested with LLVM 18
and compared with the pinned LLVM 22 `wasm-ld`.
