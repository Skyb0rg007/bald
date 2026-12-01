# WebAssembly LTO backends and toolchain packages

Wasm full LTO and ThinLTO load two libraries built from the same LLVM: the
compiler's libLTO and bald's shared helper (`libbald-lto-<LLVM major>.so`,
`.dylib`, or `bald-lto-<major>.dll`, built from
[`crates/bald-llvm-lto-adapter-sources/src`](../bald-llvm-lto-adapter-sources/src)). The helper runs in
process through a C interface and shares libLTO's LLVM runtime; it borrows
bitcode and returns object bytes directly. There is no subprocess route. Input
selection, symbol resolution and final linking stay in bald.

Every Wasm LTO link requires a matching helper; a missing one fails the link
rather than reducing optimization. LLVM fatal errors terminate the
linker; atomic publication leaves any existing output intact.

Native LTO uses the same helper with different fallbacks; see
[LLVM LTO (Mach-O and PE)](../../clanker-docs/compatibility.md#llvm-lto-mach-o-and-pe).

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

## Backend selection

### Default discovery

Compilers need no Bald-specific LTO flags.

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
the skipped candidates. With none, the helper compiled and embedded by Cargo is extracted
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
LLVM core image.
A cached helper is checked and reused before looking for development files;
later links need the LLVM runtime, but no longer need the SDK or `clang++`.
With neither a matching helper nor those files, the link fails naming libLTO, the reason, the
`bald-lto-build` command that installs a helper in the linker's directory, and
the `cargo install` command for `bald-lto-build` itself. An explicit
`--lto-library` remains the selected runtime; building its helper does not
substitute another LLVM installation.

Automatic selection cannot make an older LLVM read newer or incompatible
vendor bitcode. The packaged installations below carry both the runtime and
its helper.

### Advanced overrides

For toolchain packaging and troubleshooting; use `--verbose` to inspect the
selected runtime and helper first.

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

`--lto-library` selects the LLVM runtime for Mach-O, PE/COFF, or WebAssembly;
it does not select the output format. Bald detects the format from object
files. For raw LLVM bitcode without native objects, select `bald-macho`,
`bald-pe`, or `bald-wasm`, or use `bald -flavor darwin|link|wasm`.

For ThinLTO object caching, use the driver's standard option:
`--thinlto-cache-dir=DIR` for ELF, MinGW, or WebAssembly,
`-cache_path_lto DIR` for Mach-O, and `/lldltocache:DIR` for PE/COFF.
This is separate from Bald's `--cache` for relinking complete outputs.

## Building from source

The default `lto` feature builds and embeds the helper (see the
[README](../../README.md#installing) for SDK prerequisites, including MSYS2 on
Windows, where runtime discovery accepts MSYS2's `bin/libLTO.dll` as well as
MSVC's `bin/LTO.dll`). To build an external helper for another installed LLVM
or for packaging:

```sh
cargo run --locked -p bald-lto-build -- --llvm-config llvm-config \
  --install-dir target/release
```

or, outside a checkout, `cargo install --locked --git
https://github.com/kevinheavey/bald bald-lto-build` and
`bald-lto-build --llvm-config /usr/lib/llvm-18/bin/llvm-config --install-dir
"$(dirname "$(command -v bald)")"`. The SDK must provide LLVM as a shared
library. The helper is published only after it compiles and passes a load and
version check.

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

Place the matching Bald binaries in `staging/bin` and ship the entire helper
directory with that release; rebuild the catalog when the helper's C++
sources change. This covers tested runtime builds, not every installation
with the same version number. Some compiler distributions do not expose the
shared C++ runtime a helper needs; use complete runtime/backend packages for
those.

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
Validated hosts are Linux x86_64 (including an Ubuntu 22.04/glibc 2.35
userspace) and MinGW Windows binaries under Wine; native macOS and
Windows/MSVC acceptance is pending.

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

## LTO controls

Distributed ThinLTO backend compilation must use the LLVM version that
generated the index.

An `--incremental` link that names no `--thinlto-cache-dir` keeps a ThinLTO
cache at its relink cache's path plus `.thinlto`
(`<output>.bald-cache.thinlto`; none with `BALD_CACHE=0`), pruned after a week
unused and to at most a tenth of the free space or 8 GiB unless
`--thinlto-cache-policy` says otherwise. Index-only and emitting links keep
none. An unchanged relink of an LTO link reuses its output; any changed input
links in full. A link with `-mllvm` options always links in full.
