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
Partial links use the same typed-trap recovery as final links. The resulting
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

## LTO and toolchain packages

Full and ThinLTO require a helper matching the compiler's LLVM version.
See [LTO.md](LTO.md) for packaging, backend selection, SDK builds and advanced
LTO controls; see [TESTING.md](TESTING.md) for package acceptance tests.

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

The LLVM metadata reader uses LLVM's runtime-symbol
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
enough. Necessary later LTO rounds remain supported. Helper capabilities are
required together; Bald does not support older helper interfaces.

Packages record the helper library's SHA-256 and check its version through the
C interface. Links verify the digest when present. This checks package
consistency, not the authenticity of its origin.

## Development and compatibility

- [TESTING.md](TESTING.md): differential, runtime, malformed-input and package tests.
- [VALIDATION.md](VALIDATION.md): checks performed during linking.
- [PARITY.md](PARITY.md): compatibility limits and supporting evidence.
- [WebAssembly linking conventions](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md).
