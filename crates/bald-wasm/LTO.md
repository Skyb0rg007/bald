# LLVM helper and toolchain packages

For a native toolchain installation with LTO ready to use, build a package against
the LLVM development SDK used by that toolchain:

```sh
uv run --managed-python --script scripts/package-wasm-toolchain.py --llvm-config /path/to/llvm-config \
  --output /path/to/new-bald-installation
```

This builds `bin/bald`, `bin/bald-wasm` and a `bin/wasm-ld` alias. The installation
includes the shared helper (including Wasm metadata access), `libLTO`, and its
required LLVM shared libraries under
`lib/bald/wasm-lto`. It includes LLVM notices and a `package.json` with file hashes,
LLVM version, build libc and non-LLVM system dependency names. The build requires
Cargo, LLVM development files and Python; Linux additionally uses `ldd` and
`patchelf`, macOS uses `otool`, `install_name_tool` and `codesign`, and Windows
uses the SDK's `llvm-readobj`. Application
developers using the package do not need LLVM development files or a separate
LLVM installation. The package still requires compatible host system libraries;
validated Linux packages include Ubuntu 24.04 x86_64 (glibc 2.39) and an
Ubuntu 22.04 build tested against glibc 2.35. Build all components against the
older baseline to target it; packaging newer binaries does not lower their
libc requirements. macOS uses
relative dylib references and ad-hoc signing; Windows colocates LLVM DLLs with
the worker. MinGW Windows executables and a matching Windows LLVM backend pass relocation
and full/ThinLTO under Wine. Native Windows/MSVC and macOS acceptance remain pending. The manual macOS
job targets macOS 14 or newer.

For an SDK that ships compiler executables but no LLVM development libraries,
build LLVM's `LLVM`, `LTO`, and `llvm-config` targets from the compiler's LLVM
source revision. Configure `LLVM_TARGETS_TO_BUILD=WebAssembly`,
`LLVM_BUILD_LLVM_DYLIB=ON` and `LLVM_LINK_LLVM_DYLIB=ON`. Install the LLVM,
LTO, llvm-config and llvm-headers components into a development SDK prefix,
including LLVM's versioned shared-library aliases. Pass that prefix's
`bin/llvm-config` to the packager, `--clang /path/to/sdk/clang` for its
preflight compiler, `--cxx /path/to/host/clang++` for building the worker, and
`--llvm-license /path/to/llvm/LICENSE.TXT` for the source distribution's notices.
The shared helper records the selected SDK's library directory in its runtime
search path. Packaging replaces that path with installation-relative lookup.
`LLVM_DYLIB_COMPONENTS="LTO;WebAssembly"` limits a WebAssembly-only runtime to
the LTO and target components it needs; the worker builder requests those
components instead of every library in the development SDK.

The output directory must be new. Builds validate ordinary backend discovery with
full and ThinLTO before publishing the directory, so failures leave existing
installations untouched. Move the whole installation together; its LLVM lookup
uses relative paths, and works without LLVM on `PATH` or `LD_LIBRARY_PATH`.

Select it from Clang using the normal linker path option, for example:

```sh
clang --target=wasm32 -nostdlib -flto=thin \
  -fuse-ld=/path/to/new-bald-installation/bin/wasm-ld \
  -Wl,--no-entry,--export=result input.c -o result.wasm
```

`backend.json` selects the bitcode reader and worker as a pair for both ordinary
and advanced WebAssembly LTO. A broken installed backend fails rather than
silently selecting another SDK. Toolchain maintainers can pass
`--lto-backend=/path/to/backend-directory` to select a pair explicitly. Existing
`--lto-library`, `--lto-adapter` and `BALD_LTO_ADAPTER` overrides bypass automatic
package selection; they cannot be combined with explicit `--lto-backend`.
`--verbose` reports the selected manifest. Compiled-object links do not load the
backend. ELF, Mach-O and PE keep their existing compiler-supplied LTO interfaces.

The shared helper reads resolution fields through LLVM's IR symbol-table API.
Missing or mismatched producer tables use the libLTO metadata reader. The helper must
match the selected libLTO version and share its LLVM runtime.

Native and Wasm LTO call the helper synchronously through a C interface, borrowing
bitcode and returning object bytes directly. There is no subprocess route or
`--no-in-process` mode. LLVM fatal errors terminate the linker; final output is
still published atomically. All LTO links require the matching helper; missing
helpers fail instead of disabling interprocedural optimization. Per-request
settings apply on every call, including repeated archive-extraction rounds.

Native links pass actual export/entry/directive roots and native references to
LLVM; unneeded IR definitions can be internalized. Mach-O runtime-interposable
definitions retain their binding semantics. Ordinary
`any` groups retain combined LTO directly. Size/content-dependent collisions,
or groups colliding with native definitions, first generate selection objects
for the participating inputs. Bald's existing COFF resolver selects whole groups
from their actual sections. Rejected IR bodies and associates are removed, then
all inputs enter the normal full/ThinLTO pipeline, retaining cross-module
optimization. Native section decisions remain fixed through final layout;
newly extracted native archive members trigger selection and compilation again.
The extra selection pass costs link time for affected inputs, not runtime
optimization.

The packager requires a shared LLVM SDK. The Wine source builder instead embeds
the helper in libLTO itself, sharing one runtime with static Windows LLVM builds.
Rebuild backend packages with the linker: the manifest names `library` and
`helper`, and the compiler ABI is `bald_lto_run_configured`.

The package pins its LLVM components, but compiler bitcode must still be
compatible with that LLVM version. See [package acceptance](TESTING.md#package-acceptance)
for relocation and Linux isolation checks.

For toolchains that already supply `libLTO`, the worker can still be built alone.

The source SDK builder can also optimize LLVM itself. For example, on Linux with
Clang/LLD 18 installed:

```sh
uv run --managed-python --script scripts/build-wasm-llvm-sdk.py --directory /path/to/new-hostlto-sdk \
  --cc clang-18 --cxx clang++-18 --host-lto thin --linker /usr/bin/ld.lld-18 --jobs 8
```

For PGO, build a separate SDK with `--instrument`, package it normally, and run
representative training links with `LLVM_PROFILE_FILE` pointing into a fresh
training directory. Merge those profiles with the host compiler's matching
`llvm-profdata merge`, then build another SDK using `--pgo-profile=FILE` and the
same LLVM source revision and host compiler. Do not distribute the instrumented
package. Keep performance-validation applications out of the training set.
These options change the host compiler backend, not the linked application's LTO
optimization level. They remain opt-in; measure latency and memory before choosing
a production build. The SDK stamp records the selected settings and profile hash,
and rejects reuse under a different configuration.

The pinned Emscripten SDK always applies the ThinLTO GUID-reuse patch. It reuses
symbol GUIDs across summary passes and existing global resolution entries while
preserving LLVM's hashing and mangling rules. Renaming an IR value invalidates
its cached GUID; differing IR-name spellings use the original calculation.
Values live only within the current LTO link. Training and profile-use builds
apply the same patch automatically. The source and installed SDK record its
hash and reject mismatched reuse. The WASI SDK keeps its own unpatched revision.
The SDK identity also fingerprints the build script, so changing the recipe
requires a new installation directory.

Advanced LTO controls use a small worker compiled against the compiler's matching
LLVM development SDK. It invokes LLVM's LTO API, not another linker. Input
selection, symbol resolution and final linking remain in bald.

```sh
uv run --managed-python --script scripts/build-lto-adapter.py --llvm-config llvm-config \
  --install-dir target/release
```

The installer publishes `libbald-lto-<LLVM major>.so` (or `.dylib` / `bald-lto-<major>.dll`) only after compilation and
version validation succeed; failed builds preserve the installed worker. Its
compiler defaults to `clang++` from the selected LLVM SDK.

Automatic discovery checks beside libLTO, its sibling `bin` directory, beside
bald, and on PATH. It recognizes versioned and unversioned worker names and
continues past incompatible installations. Set `BALD_LTO_ADAPTER` or pass
`--lto-adapter=PATH` to select the shared library explicitly; these overrides require a
matching LLVM version and helper ABI and also enable the worker for ordinary LTO.
The worker enables `--lto-CGO0..3`, `--lto-partitions=N`,
`--save-temps`, `--thinlto-cache-policy`, `--lto-debug-pass-manager`, and distributed
ThinLTO's `--thinlto-emit-index-files`, `--thinlto-emit-imports-files`,
`--thinlto-index-only[=FILE]`, prefix replacement and object-suffix replacement.
Duplicate-definition controls on bitcode also use this resolution API.
Index-only mode preserves any existing final executable. Backend compilation must
use the same LLVM version as the generated index.

Wrapping uses per-symbol `LinkerRedefined` resolutions so other IR optimization
can run normally.
Mixed native/bitcode definitions follow strength and original input order,
including duplicate-definition policies. The worker internalizes unused IR while
preserving native references, exports, wrapping and partial-link symbols.
The worker build and distributed backend round trip are tested with LLVM 18;
newer option behavior is compared with the pinned LLVM 22 linker.

