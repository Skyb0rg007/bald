# WebAssembly linker

`bald-wasm` links LLVM wasm32 and wasm64 relocatable objects into core
WebAssembly modules. It implements linking itself and does not invoke LLD. The
same backend runs through `bald --wasm`, `bald -m wasm32` and `bald -m wasm64`
on any host that builds bald.

Bald follows the current `wasm-ld` release, today wasm-ld 23 (checked against
LLD 23.1.1). Where an older release behaved differently, Bald does what the
current one does; older releases are not a target.

- [PARITY.md](PARITY.md): implemented features, remaining gaps and evidence.
- [VALIDATION.md](VALIDATION.md): checks performed while linking versus
  external validation.
- [LTO.md](LTO.md): LLVM helpers, backend selection and toolchain packages.
- [TESTING.md](TESTING.md): differential, runtime, malformed-input and package tests.
- [Benchmark guide](../../scripts/WASM-BENCHMARKS.md): the standard scorecard.
- [WebAssembly linking conventions](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md).

## Use

```sh
cargo build --release -p bald-wasm
clang --target=wasm32-unknown-unknown -O2 -c example.c -o example.o
target/release/bald-wasm --no-entry --export=answer example.o -o example.wasm
```

Clang can invoke the linker directly:

```sh
clang --target=wasm32-unknown-unknown -nostdlib \
  -fuse-ld="$PWD/target/release/bald-wasm" \
  -Wl,--no-entry -Wl,--export=answer example.c -o example.wasm
```

`bald-wasm --help` lists the ordinary link options. Advanced LTO runtime
and helper overrides are documented in [LTO.md](LTO.md#advanced-overrides).

On Linux/glibc, Cargo also builds `bald-wasm-lto`. Keep it beside `bald-wasm`
when installing the binaries manually. Larger LTO invocations hand off to this
companion, which uses pinned mimalloc 2.3.2 for LLVM's C/C++ allocations while
retaining the same optimizer settings. Parallel LTO hosts commit arena pages on demand; explicitly serial Wasm LTO
uses eager commitment for lower latency. Explicit `MIMALLOC_*` overrides are
preserved. Native-object links use the regular frontend. Dynamically linked frontends also
keep LTO links with less than 256 KiB of resolved input files in the original
process, avoiding an extra startup. Required static-runtime handoffs still run.
A standalone dynamically linked frontend can still use LLVM without the
optional companion. Cargo installations and the toolchain packager include it.

### memory64

Compile with `--target=wasm64-unknown-unknown`. The standalone linker infers
the width from its objects; `-m wasm64` makes it explicit and checks the
inputs. Mixed wasm32/wasm64 native or LTO inputs are rejected. Addresses,
globals, memory limits, TLS and relocations are 64-bit; function and section
indices stay 32-bit. Both the older table32 and newer table64 compiler ABIs
work. Running the output needs a memory64-capable runtime; the test scripts
pass older Node's experiment flag and use the Emscripten SDK's bundled Node for
table64 output.

## Entry, memory and undefined symbols

The default entry is `_start`. It is exported, not installed as a start
section; `--no-entry` drops the requirement. Linear memory is exported as
`memory`. As in current wasm-ld, the stack comes first and data starts after
it (at 1024 with `--no-stack-first`) unless `--global-base` names another
address, which must then be at least the stack size; as in wasm-ld, 0 keeps
the default. The default stack is 64 KiB.
`-z stack-size=BYTES` (a multiple of 16), `--initial-memory=BYTES` and
`--max-memory=BYTES` (multiples of 64 KiB) set memory bounds, and
`--initial-heap=BYTES` (also a multiple of 64 KiB) adds to the initial memory.
They are validated with wasm-ld's diagnostics. `--no-growable-memory` fixes the maximum at the initial size and, as there, cannot be
combined with `--max-memory`.

Unresolved function imports are errors unless `--allow-undefined` is given.
Explicitly named imports (`import_name`, as WASI calls use) and functions
provided by JS stub libraries are always allowed. An import module alone
(`import_module` without `import_name`) only names where an allowed import comes
from; as in wasm-ld, the function still needs one of the policies below.
All references to a function share one import, so conflicting import modules
or names are errors ("import module mismatch for symbol"), as in wasm-ld;
distinct symbols share an import when its module, name and type agree.
Undefined globals, tables and tags are imported under `--allow-undefined`,
`--unresolved-symbols=ignore-all` with `--import-undefined`, or
`--warn-unresolved-symbols` with it (with a warning); as in wasm-ld,
`--import-undefined` alone reports them.

| Option | Unresolved functions | Unresolved data |
| --- | --- | --- |
| `--import-undefined` | Imported | Error |
| `--allow-undefined` | Imported | Address 0 |
| `--allow-undefined-file=FILE` | Like `--allow-undefined`, for listed names only | |
| `--unresolved-symbols=ignore-all` | Trapping stub; its address is a table slot when the first live relocation against it takes it, else null. Direct PIC calls also retain an unused function import. | Address 0 |
| `--unresolved-symbols=import-dynamic` | Imported; in non-PIC output, an address stored in data comes from a `GOT.func` import that `__wasm_apply_data_relocs` stores, and an address taken in code is rejected | Mutable `GOT.mem` imports: PIC code reads them, and `__wasm_apply_data_relocs` stores them in data; absolute code relocations are rejected |

`--shared` and `--pie` use the same ignore-all function call policy as non-PIC
output while retaining imports for direct calls, matching wasm-ld 23. Use
`--import-undefined`, `--allow-undefined` or `--unresolved-symbols=import-dynamic`
to call imported functions.

### Diagnostics and signature mismatches

`--warn-unresolved-symbols` reports unresolved function and data symbols but
still links them as trapping calls and, as `ignore-all` does, function
addresses that are table slots of the trap stub and zero data addresses. As
in wasm-ld, one strong reference in any input makes the symbol strong, even
from code that garbage collection drops; a weak undefined
function's address is null, and so is a strong one's when the first live
relocation against it in wasm-ld's scan order (each input's code, then its
data) is not one that takes its address.
`--error-unresolved-symbols` restores errors; the later of the two wins.
`--unresolved-symbols=ignore-all` and `import-dynamic` keep their own
behavior. `--allow-undefined` overrides the unresolved policy regardless of
argument order. Allowed imports, undefined weak symbols and references removed
by garbage collection do not warn. Warnings are coalesced per symbol and name a
referring object.

`--fatal-warnings` fails the link on any emitted warning, before output is
published; `--no-fatal-warnings` reverts it. `--no-warnings` / `-w` suppresses
display and counting through bald's shared diagnostics policy.

When a direct-call declaration disagrees with the selected definition, the link
warns and routes calls through that declaration to a trap stub of the declared
type. Correctly typed callers still reach the definition. `--fatal-warnings`
rejects this recovery; suppressing warnings does not change the trap.
Address-only declarations resolve to the definition without a warning, so
function-pointer casts work. For unresolved functions, direct callers choose
the import signature and address-only declarations share it; with no direct
caller, the first declaration's signature is used. As in wasm-ld, two
objects that call an undefined function with different signatures are an
error, even when garbage collection removes the calls. Indirect calls keep
their runtime type checks. The error and the warnings are wasm-ld's:
`function signature mismatch: NAME`, then a `>>> defined as (PARAMS) ->
RESULT in FILE` line for each of the two signatures, warning once per
signature and naming the first object that uses it.

Unresolved globals and tags without an import policy, incompatible direct-call
import signatures, and mismatched competing definitions are errors. Partial
links apply the same trap recovery; the local trap functions keep their calls
and symbolic relocations, and after a later link their addresses are ordinary
non-null function pointers, as with LLD.

## Linker threads

Archive expansion and large-object emission use bald's worker pool and archive
fan-out policy. Resolution and layout are serial. `--threads=N` and
`--no-threads` override `RAYON_NUM_THREADS`. These control linker workers, not
WebAssembly application threads. With an explicit budget the one-shot CLI
counts its calling thread as a worker; that pool lives until process exit.
Large C++ name maps demangle on the same pool and serialize in index order.

## Relocatable output

`-r` / `--relocatable` combines objects into another LLVM object. It preserves
undefined symbols, symbolic relocations, COMDAT groups, constructors, TLS and
custom/debug metadata; as in wasm-ld, same-named custom sections such as
`.debug_info` are concatenated into one, with their relocations rebased.
Archives and LTO select and compile inputs as in final links. bald and wasm-ld partial outputs can be mixed across link stages.

```sh
target/release/bald-wasm -r first.o second.o -o combined.o
target/release/bald-wasm --no-entry --export=answer combined.o third.o -o app.wasm
```

As in wasm-ld, the output defines the memory that holds its data, or
imports it as `env.memory` with `--import-memory` or `--shared`.
`-r --shared` and `-r --unresolved-symbols=import-dynamic` also write a
`dylink.0` section (no memory or table yet, at the data's alignment), which
makes the output a dynamic object to later links, and refuse absolute
addresses as PIC output does (import-dynamic only against undefined
symbols). wasm-ld 23 crashes on `-r --shared` with data; Bald writes the
same output as without data, plus its memory alignment.

The linking symbol table is kept even with `--strip-all`. Garbage collection,
relocation compression and final memory/table layout options are rejected;
apply them at the final link; the errors are wasm-ld's. As there, `--export`
of a name no input defines is an error unless the unresolved-symbol policy
ignores or warns about it. Unlike wasm-ld, which rejects `-r` with
`--undefined`, Bald extracts the archive members `-u` names, as GNU ld does.
Undefined references stay undefined rather than
becoming imports. Compatible data merges, but COMDAT inputs remain
independently discardable.

## Shared libraries and PIE

`--shared` emits position-independent side modules for either width. Compile
inputs with `-fPIC`. As in wasm-ld, a live absolute table index or memory
address (`R_WASM_TABLE_INDEX_SLEB`, `R_WASM_MEMORY_ADDR_LEB`/`SLEB` and their
64-bit forms) is rejected in PIC output, and in non-PIC output against a
symbol `--unresolved-symbols=import-dynamic` imports, one wasm-ld diagnostic
per relocation ("cannot be used against symbol `name`; recompile with
-fPIC").

```sh
clang --target=wasm32-unknown-unknown -fPIC -fvisibility=default -c library.c -o library.o
target/release/bald-wasm --shared library.o -o library.wasm
```

The loader supplies memory, a function table, the stack pointer and the
memory/table bases. `dylink.0` is the first section and records allocation
sizes, alignment and weak imports. The loader resolves GOT entries and calls
`__wasm_apply_data_relocs`, which as in current wasm-ld exists only when data
holds addresses, before `__wasm_call_ctors` or any export. Data
exports are offsets from the memory base. Default-visible addresses resolve
through the loader's GOT; local and hidden addresses use the module bases. A
start function initializes local GOT entries at instantiation. The data fixup
recomputes stored pointers, so calling it twice does not add the base twice.
Full/ThinLTO and partial-link inputs are supported, with legacy memory64/table32
and table64 ABIs. As in wasm-ld, `--initial-memory`, `--max-memory` and
`--initial-heap` set the limits of the imported memory, whose minimum covers
the data; stack and table layout options are accepted but allocate nothing,
and `--export-table` is rejected for shared and PIE output alike.

As in wasm-ld, shared and PIE links report undefined symbols
under the same policies as any other link. Pass
`--unresolved-symbols=import-dynamic` to import them for the loader:
functions from `env` and data through mutable `GOT.mem` globals.
`--allow-undefined`, `--allow-undefined-file`, `--import-undefined` (functions
only) and `--warn-unresolved-symbols` (with a warning) import the symbols they
accept the same way, and so does `--unresolved-symbols=ignore-all`, as in
wasm-ld: the loader may still supply an ignored function. Undefined weak
symbols are imported without a policy.

`-Bsymbolic` (`--Bsymbolic`) binds the module's own definitions locally,
including data and function pointers that would otherwise use the GOT.
Undefined symbols allowed by the policy still import. It does not hide
exports: live public weak definitions stay exported even with
`--no-export-dynamic`, and hidden weak definitions stay hidden and collectable.

`--pie` (`-pie`) emits a dynamic main executable with the same GOT, dependency
and LTO handling. The entry stays `_start` unless `--no-entry` or
`--entry=NAME` changes it. Definitions bind locally; default-visible
definitions need explicit exports or `--export-dynamic`. Memory can be defined
or imported with `--import-memory`. The loader supplies the bases, stack pointer
and heap/stack bounds, so stack layout options allocate nothing. Local GOT
entries are set by a start function; data fixups and constructors remain
explicit loader calls.

```sh
target/release/bald-wasm --shared consumer.o -L libraries -lprovider -o consumer.so
target/release/bald-wasm --pie main.o -L libraries -lprovider -o main.wasm
```

### Library dependencies

Shared and PIE links can consume other `dylink.0` modules. Their interfaces
take part in resolution and type checks; their code and data stay in the
separately loaded module. Library inputs require `--shared` or `--pie`.

- `-lfoo` searches each `-L` directory for `libfoo.so`, then `libfoo.a`.
  `-l:libfoo.a` selects an exact name.
- `-Bstatic` (or `-static`) restricts later `-l` searches to archives;
  `-Bdynamic` restores shared preference. As in wasm-ld, a shared
  library named by an exact `-l:` name or a path in a static mode is an
  error ("attempted static link of dynamic object"); links without `--shared`
  or `--pie` start in that mode.
- Explicit native definitions override shared providers. As in wasm-ld, a
  library defines its names at its place among the inputs: a strong reference
  met before it extracts an archive member that also comes before it, and
  later references bind to the library rather than extract one.
- Dependencies are recorded by basename in input order. Repeats of one library
  are deduplicated; different files with the same basename are rejected.
- `--as-needed` is not supported (nor by the tested wasm-ld versions).

`--rpath=PATH` (`-rpath PATH`) records loader search paths in `dylink.0` for
shared and PIE output. Order, duplicates, empty entries and colon-separated
values are kept. `$ORIGIN` stays literal for the loader; quote it in the shell.
Runtime paths do not add `-L` directories, and static and partial outputs
carry none. Emscripten tests cover `$ORIGIN` lookup after runtime
initialization. The SDK's startup preloading does not search rpaths, so
startup loading is tested through explicit `locateFile` routing instead
(`scripts/test-wasm-startup-path.py`).

### Threads and TLS in PIC modules

Shared-memory PIC modules support module-local and imported TLS, TLS export
metadata for the loader, local TLS GOT updates and pointer fixups in thread
templates. The loader allocates each thread's TLS and calls `__wasm_init_tls`
(normally via Emscripten's `_emscripten_tls_init`). Shared output accepts
`--max-memory` with `--shared-memory`; other memory and stack layout options
are rejected. Dynamic TLS requires `--shared-memory`.

## Static link features

- Strong, weak, local, common and absolute symbols; common size/alignment
  merging; function/global/tag type checks; lazy native and bitcode archives.
  As in wasm-ld, of equally weak definitions, native or bitcode, the one met
  first wins: each file's symbols are processed in order (a bitcode module's
  functions before its variables), and a reference extracts its member at
  once, so a weak definition before that reference wins over the member's.
  The exception is a weak function defined natively and in bitcode with
  different signatures: Bald keeps the native definition wherever it comes,
  and the bitcode module's calls reach a trap stub of their type. wasm-ld 23
  keeps the bitcode one when it comes first, and then writes an invalid
  module, whose native callers call it with their own signature.
  The same order decides which members are extracted: a strong reference to
  a name an archive member offers extracts it even when a later file defines
  the name weakly, while a definition met before the reference replaces the
  lazy name and extracts nothing, and a member that wasm-ld never reaches,
  because a member it extracted first defines the name, stays out. Weak
  references extract nothing. This holds for `--start-lib` files, bitcode
  members and `-r` output alike.
- COMDAT selection for functions, data, globals and tags; garbage collection;
  retained sections; ordered constructors; command export wrappers and
  destructors.
- Functions, globals, exception tags and function pointer tables. PIC inputs
  link statically, including GOT globals. Static TLS and atomics. LLVM
  relocation types 0–27, including the 64-bit variants.
- Shared memory (`--shared-memory`, compiled with atomics and bulk memory):
  passive data segments, once-only startup, retained TLS templates,
  `__wasm_init_tls` and TLS size/alignment/base globals. The runtime allocates
  aligned TLS per worker and calls `__wasm_init_tls` for each instance. As in
  wasm-ld, garbage collection drops `__wasm_init_tls`, `__tls_size` and
  `__tls_align` when nothing uses or exports them, and `__tls_base` too when
  there is no `__wasm_init_memory` to set it; `--print-gc-sections` lists
  all four as collected. Also as in wasm-ld, `__wasm_init_memory` and `__wasm_init_memory_flag` exist only when
  there is data, BSS or TLS to initialize. When `__wasm_apply_global_relocs`
  exists too, the start function is `__wasm_start`, which calls it and then
  `__wasm_init_memory`. `--export-all` exports these functions and the flag.
- Cooperative threading (`--cooperative-threading`, which Clang 23 passes
  for `wasm32-wasip3`), as in wasm-ld 23. Each thread's TLS base is reached
  through `__wasm_get_tls_base` and set through `__wasm_set_tls_base`, which
  the module imports from `env`, ahead of other imports, unless an input
  defines them; their definitions are kept. Memory is not shared: only the
  TLS template is passive, and the start function `__wasm_init_memory`
  copies it for the main thread and sets its base (and clears imported
  memory's BSS), while `__wasm_init_tls` does so for each later thread.
  The linker's stack pointer becomes the immutable `__init_stack_pointer`
  and its TLS base the `__init_tls_base` global, the main thread's block
  (0 without TLS); these, `__tls_size` and `__tls_align` stay for the
  embedder. The function table is exported unless it is imported. TLS
  needs bulk memory but not atomics. As in wasm-ld, an input that uses the
  `__stack_pointer` global is an error, and so is `--shared-memory`. In
  `--shared` and `--pie` output the TLS template follows the combined data,
  the start function sets `__init_tls_base` to its `__memory_base`-relative
  address, and the loader-provided table is not exported; the stack pointer
  is the imported, immutable `__init_stack_pointer`. In wasm64 output the
  two functions take and return `i64` pointers, unlike wasm-ld 23 (see
  [PARITY.md](PARITY.md)).
- Imported or exported memory; imported, exported or growable table32/table64
  function tables; table base; stack-first layout; explicit stack, data and heap
  bounds; linker-defined layout and section boundary symbols. As in wasm-ld
  23, a non-PIC `__memory_base` (0) and `__table_base` are immutable globals
  that `--export-all`, an export naming them or a reference defines, after
  the stack pointer. Without garbage collection (`--no-gc-sections`),
  `__wasm_call_ctors` and the stack pointer (imported in PIC output) stay
  even when nothing uses them.
- Explicit, conditional and dynamic exports; forced archive references (`-u`
  extracts a member but, as in wasm-ld, does not keep the symbol alive);
  Emscripten JS stub dependencies and `EM_JS`; Rust `.rlib` metadata; Clang
  and Rust driver argument conventions.
- Full LTO and ThinLTO, including mixed native/bitcode archives, LLVM backend
  options and ThinLTO caches. See [LTO](#lto).
- Relocated DWARF and custom sections, generated names, merged producer and
  target-feature metadata.
- Atomic output publication: a failed link leaves the existing output intact.

## Output controls

- **Symbols.** `--wrap=NAME` redirects references to `__wrap_NAME` and exposes
  the original as `__real_NAME` in native, archive, LTO and partial links.
  As in wasm-ld, a wrapped `--entry` is the definition before wrapping,
  exported under its own name (the wrapper stays, and need not exist).
  Competing function signatures follow LLVM's ordered variant resolution.
  `--allow-multiple-definition` keeps the first equally strong same-type
  definition; `--no-allow-multiple-definition` restores the error.
  `--noinhibit-exec` warns on duplicate strong definitions and keeps the last.
  `--start-lib`/`--end-lib` make native or bitcode files lazy.
- **Features.** `--features=LIST`, `--extra-features=LIST` and
  `--[no-]check-features` apply in final and partial links. As in wasm-ld,
  a final link imports or exports a mutable global only with the
  `mutable-globals` feature.
- **Data.** Compatible data segments merge; `--no-merge-data-segments` keeps
  section names. As in current wasm-ld, memory holds read-only data, then
  data, other section names, TLS and BSS; each output segment starts where its
  first chunk appears in input order, at its largest alignment, and keeps its
  chunks in input order. Partial output orders its segments the same way.
  Objects are in the order wasm-ld lists them: an archive member (or
  `--start-lib` file) where it is extracted, after the members it extracts
  in turn and before the file that needed it, which also decides COMDATs.
  Common symbols follow the BSS. `-O1` (default) shares identical strings and suffixes in
  mergeable data and DWARF string sections; `-O0` disables it. Defined static
  memory omits BSS; shared-memory startup clears it once with `memory.fill`.
  Imported memory
  clears BSS with `memory.fill` when bulk memory is available, including PIC
  output; otherwise imported nonshared memory carries the zero bytes. As in
  wasm-ld, TLS zeros stay in the one TLS segment each thread copies.
  `--page-size=1` emits one-byte custom pages and byte-granular bounds; the
  engine must support custom page sizes.
- **Tables.** Imported and defined funcref/externref tables take part in final
  and partial resolution. Their indices are relocated separately from LLVM's
  function-pointer table, and input limits are kept.
- **Names and stripping.** Module, function, global, table and data names are
  emitted unless `--strip-all` is given; `--soname=NAME` sets the module name.
  `--strip-debug` removes DWARF and keeps names. C++ (`_Z`) names are
  demangled; `--no-demangle` stops new demangling but keeps explicit input
  names. As in wasm-ld, imported functions are named after their symbols and
  `__main_argc_argv` is shown as `main`. Ordinary
  custom sections survive stripping. `--keep-section=NAME` (including
  `producers` and `target_features`) keeps synthesized metadata under
  `--strip-all`.
- **Relocations.** `--emit-relocs` keeps final symbols and relocations,
  including for compressed code, merged data and debug sections.
  `--compress-relocations` requires stripped DWARF.
- **Build ID.** `--build-id[=fast|sha1|uuid|0xHEX|none]` uses LLVM's encodings
  and hashing. `fast` is deterministic; `uuid` is random.
- **Reports.** `--Map=FILE`, `--print-map`, `--trace`, `--trace-symbol=NAME`,
  `--why-extract=FILE` and `--print-gc-sections` report layout and input
  selection. `--error-limit`, `--color-diagnostics` and `--no-shlib-sigcheck`
  adjust diagnostics.
- **Relinks.** Under `--incremental`, or when `BALD_CACHE` names a cache
  file, a link records the files it read and the `-l` candidates it passed
  over in `<output>.bald-cache` (or the named file); `BALD_CACHE=0` turns it
  off. Other links keep no cache, as recording costs a full link several
  percent and leaves files beside the output. When the
  next link has the same command line and linker binary and none of those
  changed (bytes are compared when only timestamps moved), the output is left
  as it is. A file map (`--Map`) is retained with a digest of the output
  and input manifest, and restored on null or in-place relinks even if deleted.
  Map proof reads the whole output; this is a capability, not a timing claim.
  Links that write other reports or side files (`--print-map`,
  `--trace`, `--trace-symbol`, `--why-extract`, `--print-gc-sections`,
  `--verbose`, `--time-trace`, `--reproduce`, `--lto-obj-path`,
  `--build-id=uuid`), links that warned, and links with bitcode inputs always
  run. `--stats` says which way a relink went and why.
- **Structural replans.** When a localized patch declines, the linker refreshes
  resolution, layout, index bindings and metadata, reusing dependency-keyed chunk
  transformations before relocation application. This handles added functions,
  new data, changed debug/custom metadata and partial outputs. `--stats` reports
  actual reused chunks, reused relocated chunks and rebuilt chunks separately.
- **Patches.** A caching full link also records, in
  `<cache>.wasm-patch`, where each live function body and data payload
  landed. When changed
  objects (loose or archive members) keep everything else — types, imports,
  symbols, each function's relocations (kind, symbol, addend), data
  relocations, custom and debug sections, and every payload's size — their
  bodies and payloads are copied into the output; each relocated field keeps
  the bytes the link wrote, moved with the field (Wasm code relocations do
  not depend on their position). The result is the output a full link
  writes. Unlike a full link, which replaces the output, a patch writes it
  in place, so an output that is a symlink or has other hard links relinks
  in full. A named cache also permits unpadded body reframing.
  An `--incremental` image (not `-r`, PIC, `--emit-relocs` or `--Map`)
  also carries custom sections named `bald.room`, holding zeros, before
  CODE and after CODE, DATA and each `.debug_*` section, whose sizes are
  padded to five bytes: room a re-placing patch grows into without moving
  what follows. CODE and its room take a stepped span (a quarter more and
  64 KiB, in quarter powers of two), so a resized body leaves the rest of
  the image where a full link of the same objects puts it.
  `--incremental` pads each body with `nop`s before its `end` to its length
  plus half plus 24 bytes, rounded up a 1-1.5-2 ladder from 32, and a body
  may grow or shrink. A new canonical slot reframes CODE, retains unchanged
  relocated bodies, and shifts following data and snapshot offsets. Resizing
  also updates emitted relocation offsets and partial-output framing. Opaque
  address-bearing custom metadata proceeds to structural replanning. File maps are reframed from the same proven function
  placements, including CODE sizes and following data/custom-section offsets.
  The code section grew 62% on the benchmark below. Edits that move DWARF,
  as most size changes in `-g` builds do, use structural replanning. Data is patched where it
  sits in an active segment (including a PIC module's segment at
  `__memory_base`); TLS, passive and pooled-string data, bodies whose data or
  element segment indices are renumbered, and GC/typed-reference objects
  use structural replanning. An archive member the link left out may change if it
  defines the same names. Partial (`-r`) links also reframe growing code and
  update emitted relocation offsets. No patch is recorded for
  `--compress-relocations`. Content-derived `--build-id=fast` and `sha1`
  regenerate their identifiers over the proven patched image, using the normal
  writer's LLVM-compatible chunk-tree hashing; this reads and hashes the whole
  output. Random UUID identifiers still require full links. On a 300-object link (52 MB with `-g`), recording added 7% to a
  73 ms full link, a same-size patch took 12 ms and a null link 3-7 ms;
  without `-g`, `--incremental` growth patches took 6-9 ms against a 37 ms
  full link.
- **Re-placing patches.** rustc repartitions a crate's codegen units as an
  edit changes its functions' sizes, renaming the units it moved, so every
  such edit would change most of a byte-identical image. Under
  `--incremental`, when only codegen units (`*.rcgu.o`) came, went or
  changed, the patch keeps each function's index and body slot, and each
  datum's address, by name: a moved function whose bytes are its slot's is
  left alone, a changed one is written into its slot, or appended with the
  slot calling it if it outgrew it, and a new one is appended; rustc's
  renumbered read-only constants are found by their bytes, and new data goes
  to memory left free before the heap (`--stack-first`, no explicit memory
  size). The placed units' compile units take the places of the replaced
  ones where they fit, what is left of those being blanked to filler units,
  and their other debug contributions are appended, relocated against where
  their code went, so line tables describe the new code; their strings
  refer to the replaced units' copies where those hold them. All of it goes in
  the room after each section. A function keeps its slot only if its type
  is the slot's: a renumbered closure of another type is appended. What an
  edit comes to use that the link left out is pulled in as the full link
  would have: from the unchanged unit that defines it, or else from the
  first archive whose symbol map names a member for it, placing only the
  chunks the patch reaches and leaving the rest out (a member the link did
  not load declines if it has constructors, exports or COMDATs). The module
  behaves as a full link of the same objects but for function indices and
  placements a program cannot observe; it is not the image a full link
  writes, so later edits to it re-place too, until one declines (room used
  up, a new import or global) and the link runs in full. On ripgrep's 69 MB
  `-g` dev build edits that changed code size relinked in 29-48 ms, where a
  full link takes 150-180; forty alternating edits in a row fit the room.
  Edits that add a
  closure, a `format!` of a std type, a trait object or a new std API call
  re-place in 26-40 ms too. The state it needs is kept
  in `<cache>.wasm-replace` (`bald-wasm-replace-state`).
- **Replay.** `--reproduce=FILE` writes the consumed inputs and a replay
  response file to a tar archive, even when the link fails.
  `--rsp-quoting=posix|windows` selects response-file quoting.

## LTO

Full and ThinLTO use automatically discovered libLTO and a matching helper,
or the pair supplied by a packaged toolchain. Use the compiler's usual LTO
flags; no Bald-specific selection flags are needed for an ordinary build.
The LLVM runtime must be installed; see [LTO.md](LTO.md) for prerequisites,
packaging and advanced troubleshooting overrides.
`--lto-O0`..`--lto-O3` set the optimization level. `--thinlto-jobs=N` sets
backend concurrency independently of `--threads`. `--lto-obj-path=PATH` saves
generated objects (extra objects get numbered suffixes). `--disable-verify`
turns off LLVM's IR verifier. As in wasm-ld, `--shared`, `--pie` and
`--unresolved-symbols=import-dynamic` links compile bitcode as PIC. A `-r`
link preserves the bitcode module’s relocation model.

Bitcode runtime helpers are selected before LTO using LLVM's runtime-symbol
list, so code generation rarely forces a recompile when it introduces a runtime
call. Speculation is bounded: helper inputs are preselected only if they total
at most 64 KiB or half the selected IR's size; otherwise normal lazy
extraction decides. Within that budget, intrinsic hints pick relevant helpers,
and newly selected IR is inspected once for more hints. Native helpers stay
lazy, and an earlier native archive provider is never skipped for bitcode. A
native arrival invalidates LTO only if it can change a bitcode definition's
visibility or resolution. Later LTO rounds still run when needed. Older helper
interfaces are not supported.

Packages record the helper's SHA-256, and links verify it when present. This
checks package consistency, not provenance.

## Object contract

Supported: imported and defined custom tables, all eight LLVM element forms,
active and passive data forms, and reference values. Segments are rebuilt from
symbolic LLVM object metadata. Unsupported input semantics fail explicitly.
Identical-code folding is not offered, since wasm-ld has no such option.

### GC and typed-reference objects

Native GC objects go beyond wasm-ld 23's input contract. The
linker accepts function, struct and array types, explicit subtypes, recursive
groups, and nullable and non-null references. Recursive groups are interned
whole: internal references are group-relative and external ones resolve to
earlier groups. Function, global, tag and table compatibility uses structural
type identity; equal object-local indices do not imply equal types.

Final and partial links remap type references in signatures, globals and
tables. Code must carry a padded `R_WASM_TYPE_INDEX_LEB` relocation for
**every** concrete type index (typed locals, block/select types, `ref.null`,
casts, `call_ref`, struct/array instructions); a missing one is an error.
Signed heap-type and block-type operands stay positive after relocation
compression, including indices above 63. `ref.func` uses a function-index
relocation, and declarative element segments keep its targets valid without a
table. Global initializers support `ref.null`, `ref.func`, struct/array
construction and scalar GC conversions.

This covers archives, wrapping, constructor dispatch, retained relocations,
shared-library interface checks and both address widths. There is no
GC-capable bitcode compiler path, final modules are not accepted as inputs,
and shared/PIE objects follow the existing loader ABI.

**Passive data.** `array.new_data`, `array.init_data`, `memory.init` and
`data.drop` may reference literal passive data segments. Segment indices must
be plain unsigned LEBs (any valid width) without overlapping relocations. These
segments keep their identity and dropped state through final, partial and
compressed links, separately from active-data merging. They are always
retained and cannot carry address symbols, relocations, TLS, string-pooling
flags or COMDAT membership. Runtime references to active segments are rejected.

**Passive elements.** `array.new_elem`, `array.init_elem`, `table.init` and
`elem.drop` may reference passive element segments, in expression or legacy
function-index form. Segment indices accept any valid unsigned LEB width;
`table.init` also needs a padded `R_WASM_TABLE_NUMBER_LEB` relocation. Passive
elements and their function and global targets are always retained, with type
remapping, resolution, wrapping and signature-mismatch handling. Active and
declarative elements stay LLVM-style metadata and cannot be referenced by
index. Initializers may use function and typed-null references, immutable
global references, struct/array construction, scalar and SIMD constants,
extended integer arithmetic, i31 construction and extern/any conversions.
Their type and symbol operands are remapped without relocation records;
invalid indices and non-constant instructions are rejected. Expression typing,
mutability and function bodies are left to external validators.

Use `-r`, not `--emit-relocs`, to keep object metadata for objects with GC
passive data or elements.

When remapped segment indices need more bytes, the linker widens the operands
and shifts later relocations and function offsets, through repeated partial
links and relocation compression, reusing existing padding where possible.
With retained DWARF this is rejected and requires `--strip-debug`, because
line-program advances cannot be repaired from relocations.

Shared-everything types, custom descriptors and exact references, and
continuation types are rejected.

## Validation

Linking checks input bounds, linking metadata, symbols, cross-object types,
features, relocation widths and values, and every index it remaps. It does not
type-check copied function bodies or shared-library code; see
[VALIDATION.md](VALIDATION.md).
