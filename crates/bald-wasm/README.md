# WebAssembly linker

`bald-wasm` links LLVM wasm32 and wasm64 relocatable objects into core WebAssembly modules.
It implements linking itself; it does not invoke LLD. The same backend is
available through `bald --wasm`, `bald -m wasm32`, and `bald -m wasm64`, on any host
that builds bald.
The backend is experimental. The parity record describes the implemented LLVM
object/linker features and the acceptance tests used to validate them.
The [validation boundary](VALIDATION.md) separates required linking checks
from full program verification performed by external runtimes.

## Use

```sh
cargo build --release -p bald-wasm
clang --target=wasm32-unknown-unknown -O2 -c example.c -o example.o
target/release/bald-wasm --no-entry --export=answer example.o -o example.wasm
```

Clang can invoke the standalone linker directly:

```sh
clang --target=wasm32-unknown-unknown -nostdlib \
  -fuse-ld="$PWD/target/release/bald-wasm" \
  -Wl,--no-entry -Wl,--export=answer example.c -o example.wasm
```

For memory64, compile with `--target=wasm64-unknown-unknown` and pass
`-m wasm64` to the linker, or let the standalone backend infer the width from
its objects. Explicit emulation checks input width; mixed wasm32/wasm64 native
or LTO inputs are rejected. Address layout, globals, memory limits, TLS and
relocations use 64-bit values. Both older table32 and newer table64 compiler
ABIs are supported. Function and section indices remain 32-bit. Runtime support
is required; the test scripts detect older Node's memory64 experiment flag and
use the Emscripten SDK's bundled Node for its newer table64 output.

The default entry is `_start`; it is exported, not installed as a Wasm start
section. `--no-entry` builds a module without that entry requirement. The host
calls exported functions (or a WASI runtime calls `_start`). Linear memory is
exported as `memory`. Data starts at address 1024 and the default stack is 64 KiB.
`-z stack-size=BYTES`, `--initial-memory=BYTES`, and `--max-memory=BYTES` configure
memory bounds. Stack size must be a multiple of 16, and memory sizes a multiple
of 64 KiB. Unresolved function imports require `--allow-undefined`, except those
explicitly named compiler imports, non-`env` imports such as WASI calls, and
functions provided by JS stub libraries.
`--import-undefined` imports functions but still rejects unresolved strong data.
`--allow-undefined` additionally permits unresolved data to become zero.
`--unresolved-symbols=ignore-all` uses zero addresses and trapping function stubs;
`--allow-undefined-file=FILE` limits permission to the listed names. With
`--unresolved-symbols=import-dynamic`, PIC data references become mutable
`GOT.mem` imports. Absolute data relocations cannot use that mode.
Other global imports follow the function import policy.

Archive expansion uses bald's existing local worker-pool sizing and archive
fan-out policy. `--threads=N` / `--no-threads` override `RAYON_NUM_THREADS`.
Workers also support large object emission. Wasm resolution and layout remain
serial. These flags control linker workers, not WebAssembly application threads.
For an explicit worker budget, the one-shot CLI includes its calling thread in
the archive/emission/name pool rather than handing every region to another
thread. That pool lives until process exit. Reusable `run` calls keep scoped
pools and normal per-call cleanup; automatic worker sizing/placement is unchanged.
Large C++ function/global name maps reuse the existing archive pool for
demangling, with deterministic index-order serialization. Small maps and literal
debug names keep their serial path; no extra pool is created for names.
## Linking checks

Archive scans and shared-library loading use [bald-wasm-sections](../bald-wasm-sections/README.md)
for allocation-free core-module framing. Recursive types and DSO interface
readers still use wasmparser.
Packed scalar/reference/global types use the allocation-free
[bald-wasm-value-types](../bald-wasm-value-types/README.md) codec. Recursive groups
and their type checks still use wasmparser.
Global and element initializer decoding use
[`bald-wasm-const-expr`](../bald-wasm-const-expr/README.md), which records
references once and reuses Bald’s binary and packed-type codecs. Globals retain
their original bytes and operand offsets for relocation patching. It checks
encodings and references needed for linking, without operand-stack validation.
Function-body relocation scanning uses
[`bald-wasm-instructions`](../bald-wasm-instructions/README.md), which reports
operand byte spans directly to the existing relocation checks.

Linking checks input bounds, linking metadata, symbols, cross-object types,
features, relocation widths/values and the indices it remaps. It does not
type-check copied functions or shared-library bodies. Tests use external runtime
validation to check generated output. See [VALIDATION.md](VALIDATION.md).

## Relocatable output

`-r` / `--relocatable` combines objects into another LLVM object. It preserves
undefined symbols, symbolic relocations, COMDAT groups, constructors, TLS and
custom/debug metadata for the next link. Archives and LTO use the same selection
and compilation stages as final links. bald and wasm-ld partial outputs can be
mixed in successive link stages.

```sh
target/release/bald-wasm -r first.o second.o -o combined.o
target/release/bald-wasm --no-entry --export=answer combined.o third.o -o app.wasm
```

Partial output keeps the linking symbol table even with `--strip-all`. Garbage
collection, relocation compression, and final memory/table layout options are
rejected in this mode; apply them at the final link. Undefined references remain
undefined rather than becoming runtime imports simply because they passed
through a partial link. Input linking metadata is checked before atomic publication.

## Shared libraries and dynamic executables

`--shared` emits position-independent wasm32/wasm64 side modules. Compile native
inputs with `-fPIC`. The loader supplies memory, a function table, stack pointer,
and memory/table bases. `dylink.0` is the first section and describes allocation
sizes, alignment and weak imports. The loader resolves GOT entries and calls
`__wasm_apply_data_relocs` before `__wasm_call_ctors` or application exports.
Data exports contain offsets; the loader adds the allocated memory base.

```sh
clang --target=wasm32-unknown-unknown -fPIC -fvisibility=default -c library.c -o library.o
target/release/bald-wasm --shared library.o -o library.wasm
```

Default-visible data/function addresses can be resolved through the loader's GOT;
local and hidden addresses use module bases. A start function initializes local
GOT values at instantiation. The data fixup function recomputes stored pointers,
so applying it again does not add the base twice. Full/ThinLTO and partial-link inputs reuse the existing pipeline with
PIC code generation. Legacy memory64/table32 and newer table64 ABIs are supported.

`-Bsymbolic` (also `--Bsymbolic`) binds a shared module's own definitions locally,
including data and function pointers that would otherwise use the loader's GOT.
Undefined symbols still import normally. The flag does not hide exports; live
public weak definitions remain exported even with `--no-export-dynamic`, while
hidden weak definitions stay hidden and garbage collection can remove unused
ones. Symbolic binding reuses the local GOT and fixup path used by PIE.

Shared and PIE links can consume other `dylink.0` libraries. Their public interfaces
participate in symbol resolution and type checks; their code/data remain in the
separate runtime-loaded module. `-lfoo` searches each `-L` directory for
`libfoo.so` before `libfoo.a`; `-l:libfoo.a` selects an exact archive name.
`-Bstatic` limits subsequent `-lfoo` searches to archives; `-Bdynamic` restores
shared-library preference. Each library uses the mode in effect at its argument
position. Exact filenames and explicit input paths bypass that selection.
Explicit native definitions override shared providers, and shared providers
satisfy references before lazy archive extraction. Listed dependencies are
recorded by basename in input order. Repeating the same library is deduplicated;
different files with the same dependency basename are rejected.

```sh
target/release/bald-wasm --shared consumer.o -L libraries -lprovider -o consumer.so
```

`--pie` (or `-pie`) emits a dynamic main executable using the same relocation,
GOT, dependency and LTO machinery. It retains the default `_start` entry point
unless `--no-entry` or `--entry=NAME` changes it. Definitions bind locally, and
ordinary default-visible definitions require explicit exports or
`--export-dynamic`. Memory can be defined or supplied with `--import-memory`;
the loader supplies bases, the stack pointer and heap/stack bounds. Stack layout
flags do not allocate a stack in PIC output. Local GOT entries are initialized
by a start function before loader callbacks; data pointer fixups and constructors
remain explicit loader calls.

```sh
target/release/bald-wasm --pie main.o -L libraries -lprovider -o main.wasm
```

`--rpath=PATH` (also `-rpath PATH`) records loader search paths in `dylink.0`
for shared and PIE output. Repeated options preserve order, duplicates, empty
entries and colon-separated values. Paths such as `$ORIGIN/../plugins` stay
literal for the loader to interpret; quote `$ORIGIN` in shell commands. Runtime
paths do not add link-time `-L` directories. Static and partial outputs have no
runtime-path metadata; pass the option to the final PIC link.

Emscripten acceptance tests locate a dependency in a separate virtual filesystem
directory using `$ORIGIN`, and verify failure without the path. The pinned SDK
uses this filesystem search after runtime initialization; startup preloading has
its own search behavior and is not covered by that runtime-path test.

Shared-memory PIC modules support module-local and imported TLS, loader-visible
TLS export metadata, local TLS GOT updates and pointer fixups in thread templates.
The loader allocates each thread's TLS and calls `__wasm_init_tls` (normally through
Emscripten's `_emscripten_tls_init`). Shared output accepts `--max-memory` with
`--shared-memory`; other final memory and stack layout options remain restricted.
`--as-needed` is not supported by Bald or the tested wasm-ld versions.
Emscripten tests cover SDK-linked hosts and, with `--main-linker`, bald-linked
main executables, including startup dependencies and runtime `dlopen`:

```sh
python3 scripts/test-wasm-dylink.py --sdk /path/to/emsdk --linker target/release/bald-wasm
python3 scripts/test-wasm-dylink.py --main-linker --sdk /path/to/emsdk --linker target/release/bald-wasm
python3 scripts/test-wasm-dylink.py --main-linker --partial --sdk /path/to/emsdk --linker target/release/bald-wasm
```

## Unresolved-symbol diagnostics

`--warn-unresolved-symbols` reports unresolved function/data symbols while
producing the existing fallback behavior: function calls trap and data addresses
resolve to zero. `--error-unresolved-symbols` restores errors; the last of those
two flags wins. `--unresolved-symbols=ignore-all` and `import-dynamic` select their
own behavior. The legacy `--allow-undefined` flag overrides the unresolved policy
regardless of argument order.

Allowed imports, undefined weak symbols and references removed by garbage
collection do not produce these warnings. Diagnostics are coalesced by symbol
name and identify a referring object. `--fatal-warnings` makes emitted warnings
fail the link before output publication; `--no-fatal-warnings` restores successful
warning links. `--no-warnings` / `-w` suppresses both display and counting using
bald's shared diagnostics policy.

When a directly called function declaration disagrees with the selected definition, the final
link warns and gives calls through that declaration a stub with the declared
type that traps. Correctly typed callers and the selected definition remain
usable. The stub reuses the normal function, GC, relocation and compression
pipeline. `--fatal-warnings` rejects this recovery before output publication;
warning suppression changes diagnostics, not the resulting trap behavior.
Address-only declarations resolve to the selected definition without a signature
warning, allowing function-pointer casts in both final and partial links.
For unresolved functions, direct callers select the import signature; address-only
declarations share it. If no declaration calls directly, the first declaration's
signature is used. Indirect calls retain their own runtime type checks.

Unresolved globals/tags without an import policy remain errors. Incompatible
direct-call import signatures and mismatched competing definitions still fail.
Partial links now use the same typed-trap recovery as final links. The resulting
local trap functions preserve calls and symbolic relocations for later links;
their addresses become ordinary non-null function pointers after a subsequent
link, matching LLD's partial-object behavior.

## Static WebAssembly feature set

- Strong, weak, local, common and absolute symbols; common size/alignment
  merging; function/global/tag type checks; lazy native and bitcode archives.
- Function/data/global/tag COMDAT selection, garbage collection, retained
  sections, ordered constructors, command export wrappers and destructors.
- Functions, globals and exception tags; function pointer tables; static linking
  of PIC inputs, including GOT globals; static TLS and atomic instructions. LLVM relocation forms 0–26 are implemented, including their 64-bit variants.
- Shared wasm32/wasm64 memory with passive data segments, atomic once-only startup,
  retained TLS templates, `__wasm_init_tls`, and TLS size/alignment/base globals.
  Compile with atomics and bulk-memory support; `--shared-memory`
  enables this output mode. Worker runtimes allocate aligned TLS storage and call
  `__wasm_init_tls` separately for each instance.
- Memory imports/exports, imported or exported/growable table32/table64 function
  tables, configurable
  table bases, stack-first layout,
  explicit stack/data/heap bounds, linker-defined layout and named-section
  boundary symbols.
- Explicit/conditional/dynamic exports, forced archive references, Emscripten
  JS stub dependencies and `EM_JS`, Rust `.rlib` metadata handling, Clang and
  Rust driver argument conventions.
- Full LTO and ThinLTO through `bald-llvm-lto`, including mixed native/bitcode
  archives, LLVM backend options and ThinLTO cache directories. Supply the
  compiler's matching `--lto-library=PATH`; SDKs do not always ship libLTO.
- Relocated DWARF and other custom sections, generated function names, merged
  producer/target-feature metadata, `--strip-debug` and `--strip-all`.
- Atomic publication; link errors preserve existing output.

The acceptance scripts execute real C WASI libc allocation/stdio, Rust WASI
standard-library and core-module allocator programs, and Emscripten C, `EM_JS`,
C++ iostream/vector, native C++ exceptions, and pthread creation/join with TLS.
The Emscripten C, C++, exception and pthread cases run in both wasm32 and wasm64
modes. The same workloads also pass through a partial link using the scripts’
`--partial` option. `scripts/test-wasm-dylink-tls.py` additionally checks real
`dlopen` and pthread TLS with `--main-linker`, `--partial`, `--symbolic` and
`--dependency`, in both address widths. These establish tested workloads rather than compatibility with every application or SDK version.

## Output and diagnostic controls

`--wrap=NAME` redirects function references to `__wrap_NAME` and exposes the original
through `__real_NAME`, including native, archive, LTO and partial links.
Competing function signatures follow LLVM's ordered variant resolution; incompatible
calls use typed traps. `--noinhibit-exec` warns for duplicate strong definitions
and selects the last; `--allow-multiple-definition` keeps the first.

`--emit-relocs` retains final symbols and relocations, including compressed code,
merged data and debug sections. `-O0` disables string pooling; the default `-O1`
shares identical strings and suffixes in mergeable data and DWARF string sections.
Imported-memory BSS uses `memory.fill` when bulk memory is available, including
PIC output. Partial links merge compatible data while keeping COMDAT inputs
independently discardable.

`--Map=FILE` / `--print-map`, `--trace`, `--trace-symbol=NAME`,
`--why-extract=FILE` and `--print-gc-sections` report final layout and input
selection. Diagnostic controls include `--error-limit`, `--color-diagnostics`,
warning policies and `--no-shlib-sigcheck`. `--reproduce=FILE` records consumed
inputs and a replay response file in a tar archive, including on link failure.
Response quoting reuses the shared `--rsp-quoting=posix|windows` parser.

## LLVM resolution worker

For a native toolchain installation with LTO ready to use, build a package against
the LLVM development SDK used by that toolchain:

```sh
python3 scripts/package-wasm-toolchain.py --llvm-config /path/to/llvm-config \
  --output /path/to/new-bald-installation
```

This builds `bin/bald`, `bin/bald-wasm` and a `bin/wasm-ld` alias. The installation
includes the worker, `libLTO`, its required LLVM shared libraries, and (for shared
LLVM SDKs) a small Wasm metadata adapter under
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
The standalone worker records the selected SDK's library directory in its runtime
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
`--lto-library`, `--lto-worker` and `BALD_LTO_WORKER` overrides bypass automatic
package selection; they cannot be combined with explicit `--lto-backend`.
`--verbose` reports the selected manifest. Compiled-object links do not load the
backend. ELF, Mach-O and PE keep their existing compiler-supplied LTO interfaces.

Newly built shared-LLVM packages include the optional `wasm_metadata` library in the manifest.
It reads resolution fields through LLVM's existing IR symbol-table API, also used
by the LTO worker. LLVM still handles bitcode parsing. Missing or mismatched
producer tables use the legacy reader, avoiding duplicate upgrade work. This avoids
rebuilding legacy module state just to enumerate symbols. The adapter must match
the selected libLTO version. Older manifests, static LLVM SDKs, and packages built
with a prebuilt `--worker` retain the legacy reader. A declared but missing or incompatible
adapter is an installation error, not a silent fallback. Rebuild the backend
package to enable the faster reader; replacing only the Rust executable is not
sufficient. Pinned source-tarball SDK builds preserve the exact LLVM revision and
WASI SDK version suffix so matching compiler-produced symbol tables do not need
unnecessary upgrades. Rebuild older WASI backend SDKs to restore that identity.
Use the installed `llvm-config`: this LLVM revision creates its shared-library
compatibility aliases during installation, not in the build tree.

Fresh shared-LLVM packages also run the same LTO worker implementation in-process
by default. LLVM borrows selected input buffers for the duration of compilation
and returns native objects directly, avoiding temporary input/output files and
worker startup. Cache policy and optimization settings are unchanged. LLVM fatal
errors now terminate the linker process rather than a separate worker; the final
output is still published atomically. Pass `--no-in-process` to the packager to
retain subprocess isolation. Older backends, prebuilt workers, static SDKs and
explicit legacy worker overrides retain the subprocess route.

The package pins its own LLVM components; that does not guarantee compatibility
with bitcode from every compiler. Package acceptance is validated with the
LLVM 18 compiler and the pinned Emscripten LLVM 22 revision, full/ThinLTO,
wasm32/memory64, both entry points, partial output,
and Clang driver selection after moving the installation. Run it with:

```sh
python3 scripts/test-wasm-package.py --package /path/to/new-bald-installation \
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
sudo python3 scripts/test-wasm-package-isolated.py \
  --package /path/to/new-bald-installation --clang /path/to/matching/clang
```

This verifies dependency completeness on the test host's system-library versions;
it does not establish compatibility with older Linux distributions.

For toolchains that already supply `libLTO`, the worker can still be built alone.

The source SDK builder can also optimize LLVM itself. For example, on Linux with
Clang/LLD 18 installed:

```sh
python3 scripts/build-wasm-llvm-sdk.py --directory /path/to/new-hostlto-sdk \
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

The pinned Emscripten SDK also accepts `--thinlto-guid-reuse`. This optional LLVM
patch reuses symbol GUIDs across ThinLTO's summary passes and existing global
resolution entries. It preserves LLVM's hashing and mangling rules, invalidates
the value when its IR name changes, and keeps differing IR-name spellings on
their original path. Values live only within the current LTO link; there is no
new persistent cache or skipped input validation. Pass the same option when
training and using PGO. The source tree and installed SDK record the patch hash
and reject patched/pristine reuse. Other SDKs and the default build are unchanged.

Advanced LTO controls use a small worker compiled against the compiler's matching
LLVM development SDK. It invokes LLVM's LTO API, not another linker. Input
selection, symbol resolution and final linking remain in bald.

```sh
python3 scripts/build-lto-worker.py --llvm-config llvm-config \
  --install-dir target/release
```

The installer publishes `bald-lto-worker-<LLVM major>` only after compilation and
version validation succeed; failed builds preserve the installed worker. Its
compiler defaults to `clang++` from the selected LLVM SDK.

Automatic discovery checks beside libLTO, its sibling `bin` directory, beside
bald, and on PATH. It recognizes versioned and unversioned worker names and
continues past incompatible installations. Set `BALD_LTO_WORKER` or pass
`--lto-worker=PATH` to select a worker explicitly; these overrides require a
matching LLVM major and worker protocol and also enable the worker for ordinary LTO.
The worker enables `--lto-CGO0..3`, `--lto-partitions=N`,
`--save-temps`, `--thinlto-cache-policy`, `--lto-debug-pass-manager`, and distributed
ThinLTO's `--thinlto-emit-index-files`, `--thinlto-emit-imports-files`,
`--thinlto-index-only[=FILE]`, prefix replacement and object-suffix replacement.
Duplicate-definition controls on bitcode also use this resolution API.
Index-only mode preserves any existing final executable. Backend compilation must
use the same LLVM version as the generated index.

Wrapping uses per-symbol `LinkerRedefined` resolutions when the worker is available,
so other IR optimization can run normally. Without the worker, wrapping still
works through libLTO's code-generation-only path, with reduced interprocedural
optimization. Without an installed backend or explicit worker selection, ordinary
full/ThinLTO continues to use the shared libLTO implementation.
Mixed native/bitcode definitions follow strength and original input order,
including duplicate-definition policies. The worker internalizes unused IR while
preserving native references, exports, wrapping and partial-link symbols.
The worker build and distributed backend round trip are tested with LLVM 18;
newer option behavior is compared with the pinned LLVM 22 linker.

## Object contract

Imported and defined custom tables, all eight LLVM element forms, active/passive
data object forms, and reference values are supported. Linking rebuilds
segments from symbolic LLVM object metadata. GC and typed-reference native objects
extend the pinned LLVM 22 reference's supported input contract as described below. Identical-code
folding is not a wasm-ld option. Relocation compression requires stripped DWARF;
unsupported input semantics fail explicitly. See [PARITY.md](PARITY.md) for evidence
and the boundaries of application/toolchain coverage.

### GC and typed-reference objects

The native-object linker accepts function, struct and array types, explicit
subtypes and recursive groups, including nullable and non-null references.
Whole recursive groups are interned with their internal references relative to
the group and their external references resolved to earlier groups. Function,
global, tag and table compatibility uses structural type identity across objects;
equal object-local type indices do not imply equal types.

Final and partial links remap type references in signatures, globals and tables.
Code uses padded `R_WASM_TYPE_INDEX_LEB` relocations for **every** concrete type
index, including typed locals, block/select types, `ref.null`, casts, `call_ref`,
and struct/array instructions. A missing relocation fails explicitly. Signed
heaptype/blocktype operands remain positive after relocation compression, including
when merging moves an index above 63. `ref.func` uses a function-index relocation;
declarative element segments keep its targets valid without allocating a table.
Global constant expressions support `ref.null`, `ref.func`, struct/array
construction and scalar GC conversions, with type and symbol references remapped.

This support includes archives, wrapping, constructor dispatch, retained
relocations, shared-library interface checks and wasm32/memory64 output. It does
not add a GC-capable LLVM bitcode compiler or accept ordinary final modules as
relocatable inputs. Shared and PIE objects still follow the existing loader ABI.

`array.new_data`, `array.init_data`, `memory.init` and `data.drop` can reference
literal passive data segments in GC objects. Their segment-index operands must
use ordinary unsigned LEBs of any valid width, without overlapping relocations. These
segments retain their individual identity and dropped state through final,
partial and compressed links, independently of active-data merging. They are
conservatively retained and cannot carry address symbols, relocations, TLS,
string-pooling flags or COMDAT membership. Runtime references to active data
segments are rejected. Use `-r`, not `--emit-relocs`, to retain object metadata
for objects containing GC passive data.

`array.new_elem`, `array.init_elem`, `table.init` and `elem.drop` can reference
passive element segments with constant-expression initializers. Segment
indices also accept any valid unsigned LEB width; `table.init` additionally needs
a padded `R_WASM_TABLE_NUMBER_LEB` relocation. Passive elements and their function
and global targets are conservatively retained, with structural type remapping, symbol
resolution, wrapping and signature-mismatch handling. Both expression and legacy
function-index segment forms are supported. Use `-r`, not `--emit-relocs`, to
retain their object metadata. Active/declarative elements remain LLVM-style
pointer/declaration metadata and cannot be referenced by runtime segment indices.
Initializers support function/typed-null references, immutable global references,
struct/array construction, scalar and SIMD constants, extended integer constant
arithmetic, i31 construction, and extern/any conversions. Their type and symbol
operands are remapped without requiring relocation records inside expressions;
invalid indices or non-constant instructions are rejected. Linking checks the
indices and encodings needed for remapping. External validators check expression
typing, constant-expression mutability and function bodies.

When remapped segment indices need more bytes, the linker grows the operands
and updates subsequent relocation positions and function-offset references,
including through repeated partial links and relocation compression. Existing
padding is preserved when possible. Growth with retained DWARF is rejected with
a diagnostic requiring `--strip-debug`, because line-program advances cannot be
repaired from relocation records alone.

Inputs using shared-everything types, custom descriptors/exact references or
continuation types are rejected. These proposals are not part of this linker's
supported object contract.

Run the dedicated binary-object and runtime suite with Node 22 or newer:

```sh
NODE=/path/to/node python3 scripts/test-wasm-gc.py target/debug/bald-wasm
BALD_WASM_TEST_MEMORY64=1 NODE=/path/to/node python3 scripts/test-wasm-gc.py target/debug/bald-wasm
```

These fixtures deliberately shift type indices, share recursive types between
objects, exercise direct/partial/compressed output, and check malformed-input
diagnostics and preservation of existing output. LLVM 22 does not accept these
GC objects; the runtime assertions and explicit verification runs establish
this extension's contract rather than a claim of LLVM compatibility.

## Shared implementation

Final and partial output share fixed-width relocation encoding and producer/feature
metadata emission. The backend reuses `bald-binary-read` for bounds checks and LEB decoding,
`bald-binary-write` for unsigned/signed LEB encoding, and `bald-arithmetic` for
checked alignment. Index encodings retain their five-byte limit; 64-bit address
encodings use the existing ten-byte codecs. The signed writer is also used by Mach-O dyld metadata.

`bald-name-table` interns function-type byte signatures, retaining full-byte
collision checks and allocating storage only on an interning miss. Input loading
and lifetime ownership use `bald-input-load` and `bald-input-storage`. Function
bodies, data payloads, and input type signatures borrow from that storage instead
of being copied during parsing; relocation writes still use an output-owned
buffer. The complete
`bald-input-archive` parser handles member names and thin-member loading, under
`bald-pool` and the existing archive scheduling policy. `bald-response` continues
to own command-line and response-file expansion.

Wasm symbol precedence, reachability, index remapping and output sections remain
format-specific. Input caching is disabled; using the shared input context does
not enable incremental linking. The existing native output writer can expose a
partially written output during publication, so Wasm retains its atomic temporary
file publication instead of changing that contract for the sake of reuse.

## Validation and measurements

```sh
cargo test -p bald-wasm
cargo clippy -p bald-wasm --all-targets -- -D warnings
python3 scripts/test-wasm.py target/release/bald-wasm
# After building bald, exercise its dispatch path too:
BALD_WASM_ARGS=--wasm python3 scripts/test-wasm.py target/ci-test/bald
python3 scripts/bench-wasm-instructions.py \
  --output /tmp/wasm-instructions.json
```

Integration tests require Clang, LLVM ar, llvm-dwarfdump, libLTO, wasm-ld, and Node. They compare executable
behavior against LLD, include an actual WASI program, and exercise malformed
inputs and preservation of previous output. CI runs both CLI entry points.
Real toolchain scripts require additional SDKs:

```sh
rustup target add wasm32-wasip1 wasm32-unknown-unknown
python3 scripts/test-wasm-toolchains.py --linker target/release/bald-wasm --sysroot /usr
python3 scripts/test-wasm-emscripten.py --linker target/release/bald-wasm --sdk /path/to/activated/emsdk
```

Use a package built against the SDK's LLVM revision to test compiler-driven LTO:

```sh
python3 scripts/test-wasm-emscripten.py --sdk /path/to/activated/emsdk \
  --linker /path/to/installation/bin/bald-wasm --lto full
python3 scripts/test-wasm-emscripten.py --sdk /path/to/activated/emsdk \
  --linker /path/to/installation/bin/bald-wasm --lto thin \
  --instructions /tmp/emscripten-thin.json --samples 3
```

The harness selects the linker through Emscripten's `EM_LLVM_ROOT`, using a
temporary tool directory. LTO covers application translation units, archive
extraction and the SDK's LTO system libraries. With `--instructions`, Linux
`perf` measures alternating bald/LLD links with identical arguments and inputs,
including worker descendants but excluding compilation and Binaryen. Both
linkers' outputs also pass through Emscripten's postprocessing and execute in
Node. The report records instruction samples, counter availability, package
identity and runtime checks; it makes no wall-clock performance claim.
The [SDK integration report](../../scripts/results/wasm-2026-09-11/emscripten-sdk-lto.md)
records the exact LLVM source build, correctness fixes, isolation checks and
instruction comparisons.

CI installs WASI libc and Emscripten 4.0.14 and exercises both entry points.
The backend also accepts Rust's `-flavor wasm` and dispatches from a `wasm-ld`
symlink to the unified bald binary.

The benchmark measures whole-process user instructions on deterministic live
call chains with dead functions, alternates the two linkers, and records counter
scheduling percentages. It uses fresh outputs and warm input caches; startup
cost is included. These are synthetic instruction counts, not wall-time speed
claims or evidence of broad workload coverage.

Format reference: [WebAssembly linking conventions](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md).

The parity roadmap and tested gaps are tracked in [PARITY.md](PARITY.md).

## Additional output and toolchain controls

Arbitrary imported and defined funcref/externref tables participate in final and
partial symbol resolution. Their table indices are relocated independently of
LLVM's implicit function-pointer table; input table limits are preserved.

Compatible data segments merge by default. `--no-merge-data-segments` retains
individual section names. Defined static memory omits BSS payloads; shared-memory
startup clears those ranges once with `memory.fill`, and each TLS allocation is
cleared before copying its retained initialization template. Imported nonshared
memory still includes zero initialization bytes. `--page-size=1` emits custom
one-byte memory pages and permits byte-granular memory bounds; an engine with
custom-page support is required.

`--soname=NAME` sets the module debug name. Module, function, global, table and
data names are emitted unless `--strip-all` is used. `--strip-debug` removes DWARF
while retaining these names. C++ symbols are demangled by default;
`--no-demangle` disables newly generated demangling while preserving explicit
input names. Ordinary custom sections survive stripping. `--keep-section=name`,
`--keep-section=producers` and `--keep-section=target_features` retain selected
synthesized metadata under `--strip-all`.

`--build-id[=fast|sha1|uuid|0xHEX|none]` uses LLVM-compatible build-ID encodings
and hashing. `fast` is deterministic; `uuid` generates a fresh random UUID.

`--start-lib`/`--end-lib` select native or bitcode files lazily using the archive
resolver. `--allow-multiple-definition` selects the first equally strong
same-type definition; its inverse restores duplicate errors. Target-feature
policies support `--features=LIST`, `--extra-features=LIST`, and
`--[no-]check-features` in final and partial links.

`--lto-O0` through `--lto-O3` control LLVM optimization. `--thinlto-jobs=N` sets
backend concurrency independently of linker workers. `--lto-obj-path=PATH`
saves generated native objects for inspection and reuse; additional objects
use numbered suffixes. `--disable-verify` disables LLVM's internal IR verifier.

Packages with the optional LLVM metadata reader also use LLVM's runtime-symbol
list to select bitcode library helpers before LTO. Native helpers remain lazy,
and an earlier native archive provider is never skipped in favor of bitcode.
Speculation is bounded: helper inputs up to 64 KiB are cheap enough to select;
larger sets must fit within half the already selected IR's byte size. Otherwise
the normal lazy path remains authoritative. This avoids nearly doubling a small
program's compiler work for helpers it may never use.
Within that original budget, intrinsic hints select relevant helpers and inspect
newly selected IR once for further hints. The candidate providers and byte budget
remain fixed; hint filtering cannot admit a larger speculative closure. Unrelated
helpers stay lazy, including those outside an intrinsic hint chain.
This avoids recompiling the program when code generation introduces a runtime
call. Native arrivals only invalidate LTO when they can affect a bitcode
definition's visibility or resolution; satisfying an IR declaration is not
enough. Necessary later LTO rounds remain supported. Older readers without the
runtime-list extension retain post-codegen extraction as a fallback.

New packages record the worker executable's SHA-256 after validating its LLVM
version. Links verify those bytes using the existing SHA implementation instead
of launching a second LLVM process for `--version`. A missing digest retains the
legacy probe; a changed worker is an error. This checks package consistency, not
the authenticity of a package's origin.

### Manual acceptance workflow

Run **WebAssembly acceptance** from GitHub Actions, selecting this branch (or
use `gh workflow run wasm.yml --ref codex/wasm-linker` once the workflow is
available). It runs by explicit dispatch (or a reusable workflow call): no push, PR or
schedule triggers. The registered **Deep validation** workflow also offers a
`wasm_only` input, so a development branch can run Wasm acceptance before the
new workflow is registered on main:

```sh
gh workflow run deep-validation.yml --ref codex/wasm-linker -f wasm_only=true
```

That input skips the ordinary deep-validation jobs. All workflows are
manual-only; the regular CI workflow no longer runs the Wasm acceptance job.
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

### Broader application compatibility

`test-wasm-applications.py` downloads checksum-pinned zlib 1.3.2, Lua 5.5.1 and
nlohmann/json 3.12.0 sources. It builds each application's inputs once per mode
and compares runtime results through bald and the SDK linker. Both bald entry
points also link through an intermediate relocatable object. Defaults cover
native, optimized debug info, unoptimized debug, full LTO and ThinLTO in
wasm32 and memory64:

```sh
python3 scripts/test-wasm-applications.py --sdk /path/to/emsdk \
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

On this Linux host, additionally pass `--wasi-sysroot /path/to/sysroot/usr`,
`--wasi-resource-dir /path/to/clang/18` and `--wasmtime /path/to/wasmtime` to
exercise zlib with `/usr/bin/clang-18`, LLD/libLTO 18 and WASI libc.
These wasm32 outputs execute under both Node and Wasmtime, including filesystem
preopens for gzip I/O. The installed 2023 WASI libc cannot build Lua because it
lacks `setjmp.h`. Lua now also passes WASI SDK 33 with the configuration below.
The JSON C++ workload uses
Emscripten's libc++ and native Wasm exceptions. These are targeted application workloads, not the complete
upstream test suites or an assertion of arbitrary SDK compatibility.

With WASI SDK 33, Lua's `setjmp`/`longjmp` calls can use the compiler's Wasm
exception transformation and `libsetjmp`. The harness additionally supplies
`lua-wasi-config.h`: temporary files use a preopened working directory, shell
execution reports unsupported, and the SDK's signal/clock emulation is enabled.
The clock emulation uses wall time rather than process CPU time.

```sh
python3 scripts/test-wasm-applications.py --sdk /path/to/emsdk \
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
python3 scripts/build-wasm-llvm-sdk.py --toolchain wasi-sdk-33 \
  --directory /tmp/llvm-wasi33 --cc clang --cxx clang++ --jobs 2
python3 scripts/package-wasm-toolchain.py \
  --llvm-config /tmp/llvm-wasi33/install/bin/llvm-config \
  --llvm-license /tmp/llvm-wasi33/install/LLVM-NOTICES \
  --clang /path/to/wasi-sdk-33/bin/clang --output /tmp/bald-wasi33
python3 scripts/test-wasm-applications.py --sdk /path/to/emsdk \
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

### Upstream Lua tests and generated resolution cases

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
python3 scripts/test-wasm-resolution-stress.py \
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
for results and the new backend's older-Linux/Wine validation.

### Malformed input checks

On Linux, run the bounded native-object/archive corpus with both entry points:

```sh
python3 scripts/test-wasm-malformed.py \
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

A truncated archive member header now produces an error instead of silently
ending the archive and overwriting output. Empty archives and the existing
missing-final-padding tolerance remain accepted. Native object/member parse
errors additionally name the offending input. See [the robustness record](../../scripts/results/wasm-2026-09-11/malformed-inputs.md).

### Additional host and runtime acceptance

Use `--binaries-dir /path/to/prebuilt/bin --worker /path/to/prebuilt/worker`
with `package-wasm-toolchain.py` to package artifacts built in an older Linux
userspace. The reader SDK must match that worker. Prebuilt inputs still undergo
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
python3 scripts/build-wasm-wine-backend.py --source /path/to/sdk/source \
  --host-tools /path/to/native/llvm/build/bin --directory /path/to/windows-build \
  --prefix /path/to/wine-prefix --jobs 2
python3 scripts/test-wasm-wine.py --linker target/x86_64-pc-windows-gnu/release/bald-wasm.exe \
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
