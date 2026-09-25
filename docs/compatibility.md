# Format and option compatibility

Detailed supported behavior and limitations. See [usage](../README.md) for
invocation and [benchmarks](../BENCHMARKS.md) for performance measurements.

## ELF

ELF x86-64 supports static musl/glibc executables, dynamic executables,
PIE, shared libraries, and relocatable objects. C, C++ exceptions, and Rust
are covered by integration tests. Additional architectures are described below.

## Mach-O

Mach-O supports arm64 and x86-64 executables, dylibs, and relocatable objects.
It emits stubs/GOT, non-lazy binds, compact unwind metadata, and ad-hoc code
signatures. Universal inputs select the target architecture's slice.
Symbol tables retain local functions and data while omitting assembler
temporaries, and include the appropriate synthesized image-header symbol.

`-warn_duplicate_libraries` reports repeated archives and dylib install names;
`-warn_unused_dylibs` reports explicit dylibs supplying no live symbols.
The `-no_warn_*` counterparts disable these warnings. Unchanged links repeat
requested diagnostics. `-demangle` applies to undefined and duplicate C++
symbols in both final and partial links.

`--icf=all` splits eligible sections into function atoms and folds equivalent
content and relocation graphs, preserving unwind records and symbol aliases.
This can merge functions whose addresses a program distinguishes. Mach-O
`--icf=safe` performs no folding because the inputs lack the address-significance
metadata required to prove it safe. Tests execute arm64 and x86-64 outputs
with and without folding, including exceptions across folded functions.

## PE/COFF

**Windows PE/COFF** is supported on x86-64 and **ARM64**. It reads COFF objects
and import libraries and writes a loadable PE32+ executable: section
merging into `.text`/`.rdata`/`.data`, symbol resolution, the AMD64
relocations (REL32/ADDR64/ADDR32NB), and `.reloc` base relocations for
ASLR. Programs that call the Windows API link against import libraries (`.lib`
or GNU/MinGW `.a`): bald handles both compact short-import records and
traditional grouped `.idata$*` COFF members, building a terminated import
directory, ILT/IAT and hint/name data, resolving `__imp_` references to IAT
slots and bare imports to jump thunks; ordinal-only imports use the PE32+
ordinal flag instead of a fabricated name entry. Opt-in `--enable-auto-import`
resolves references to DLL data without `dllimport` and emits MinGW v2 runtime
pseudo-relocations, including pointer addends and x86-64 relative references.
Programs with live fixups must link and call the MinGW CRT's
`_pei386_runtime_relocator`; `--disable-runtime-pseudo-reloc` rejects references
that need it. ARM64 pointer fields are supported; split instruction relocations
cannot be represented by the MinGW runtime protocol and are diagnosed; use
`__declspec(dllimport)` or compiler-generated `.refptr` pointers instead. Auto-import links reuse unchanged outputs but rebuild after input
changes. Multi-object links
resolve across objects, **COMDAT** sections honor `ANY`, `NODUPLICATES`,
`SAME_SIZE`, `EXACT_MATCH`, and `LARGEST` selection (inline functions /
vtables / templates), with associative `.pdata`/`.xdata` following the
selected leader. `--gc-sections` (also `/OPT:REF`) then discards unreachable
COMDAT code/data and their unwind/debug contributions; entry points, exports,
`/INCLUDE` roots and TLS metadata remain live. `/OPT:ICF` (also `--icf=all`)
folds identical functions and compatible unwind metadata, comparing bytes and
relocation graphs while preserving symbol/debug aliases. `--icf=safe` (also
`/OPT:SAFEICF`) uses Clang's `.llvm_addrsig` metadata to keep address-significant
functions and exports distinct. Objects without that metadata conservatively
protect their definitions and references, including targets in other objects.
**Static archives** are extracted lazily by a reachability fixpoint — only
referenced members are pulled, including transitive roots introduced by COFF
`.drectve` `/INCLUDE:` options and libraries requested transitively through
`/DEFAULTLIB:` (with ordered `/NODEFAULTLIB:` suppression);
`/ALTERNATENAME:from=to` weak fallbacks resolve lazily without overriding real
or COFF weak definitions, and compiler-emitted `/FAILIFMISMATCH:key=value`
guards reject ABI-incompatible live objects. Valid extended COFF relocation
tables (65,535 or more relocations in one section) are decoded with strict
sentinel and bounds validation. Executable padding is int3-filled. The
resolved instruction graph and relevant PE directories agree with `lld-link`
across imports, common/weak symbols, COMDAT dedup, and static-library
extraction (the complete image is not byte-identical because section layout
intentionally differs). The **exception directory** (`.pdata`) is
registered and sorted so SEH / C++ unwinding works, and **DLLs** build with
`-shared`: `/EXPORT:` directives from `.drectve` (i.e.
`__declspec(dllexport)`) are gathered into a synthesized export table
(`.edata`) with the IMAGE_FILE_DLL flag. `--export-all-symbols` can instead
export external definitions, with `--exclude-symbols` and `--exclude-libs`
filtering comma- or colon-separated symbol names and archive names (`ALL`
excludes every archive). Explicit exports override these filters. Archive
filtering supports regular and thin native archives; selected LLVM bitcode
from an excluded archive is rejected because LTO merges its source identity.
Use symbol exclusions or explicit exports for those links. `--output-def` and `--out-implib`
write a definition file and a reusable short-import library. Explicit
`/EXPORT:public=target,@ordinal` aliases retain sparse ordinals; `NONAME`
exports bind by ordinal, and `DATA` / `PRIVATE` flow through those side
outputs. Module-definition `SECTIONS` and `SEGMENTS` entries apply
`READ`, `WRITE`, `EXECUTE` and `SHARED` attributes through the same section
controls as `/SECTION`. Local export targets pull lazy archive members, while
`/EXPORT:public=DLL.symbol` writes a loader-resolved forwarded export. The TLS
data directory is wired to
`_tls_used` when present (for `__declspec(thread)` data), and
Native MSVC/LLD spellings support Windows response-file quoting and UTF-16
response files, explicit `/MACHINE`, SDK `/LIBPATH` lookup, `/DEFAULTLIB`,
`/INCLUDE` and `/ALTERNATENAME`. `/FIXED` omits base relocations on x64;
`/DYNAMICBASE:NO` retains them but disables ASLR. ARM64 requires ASLR.
`/NXCOMPAT:NO`, `/ALIGN` and `/FILEALIGN` control the corresponding PE header fields.
Thin COFF archives load referenced members
lazily. On x64 and ARM64, `/DELAYLOAD` builds delayed import descriptors, lazy thunks,
and unwind records using `__delayLoadHelper2`. `/GUARD:CF` emits live function,
IAT and longjmp target tables and the load-configuration directory;
`/GUARD:EHCONT` adds live exception-continuation targets on x64 and ARM64.
Guard modes can be combined, or disabled with `NOEHCONT`, `NOLONGJMP` and `NO`;
PE call-graph profiles use the same C³ clustering as ELF, honoring live sections,
ICF representatives and explicit `$` section ordering. `/CALL-GRAPH-PROFILE-SORT:NO`
disables it; `/CALL-GRAPH-ORDERING-FILE:<path>` and `--call-graph-ordering-file`
add named edge counts. Profile-driven links reuse unchanged outputs but rebuild
after input edits to recompute placement;
`/CETCOMPAT` emits extended DLL characteristics. `.res` inputs and embedded
manifests are merged using MSVC/SDK `cvtres.exe` and `mt.exe` on Windows,
or `llvm-cvtres` and `llvm-mt` elsewhere. These tools run inside each full link.
`/PDBPAGESIZE`, `/PDBALTPATH`, `/PDBSOURCEPATH`, `/TIMESTAMP`, and embedded
`/NATVIS` are supported; both LLVM and native DIA read the injected sources.

Bald can cross-link Mach-O and PE/COFF natively on Linux without emulation.
Supply target object files and any required target SDK libraries; executing
the resulting binaries requires a compatible runtime.

Clang LLVM bitcode links on x64 and ARM64, including lazy regular/thin archives,
mixed native objects, exports, compiler-requested libraries, and CodeView debug
information. PE and Mach-O share the LLVM C LTO implementation. PE searches for
the compiler's libLTO beside tools on `PATH`; `--lto-library PATH` selects it
explicitly. For bitcode-only inputs, select PE with `/MACHINE:x64` or
`/MACHINE:arm64` (an explicit `--lto-library` also selects PE). ThinLTO inputs
use LLVM's parallel per-module compilation and respect `--threads=N`.
Persistent object caching is enabled with `--lto-cache-dir PATH` on PE or
`-cache_path_lto PATH` on Mach-O. Changed modules and their affected dependents
recompile; unaffected objects are reused. Mixed full-LTO/ThinLTO inputs use
separate compiler pipelines with coordinated prevailing definitions, so their
LLVM module flags need not match. Native references, exports, interposition and
selected archive members determine which definitions must survive optimization.
COMDAT groups use native selection rules before final combined optimization;
Mach-O repeats LTO when code generation selects additional archive members.
On Mach-O, `-object_path_lto PATH` retains the native debug object, or a directory
of numbered objects when LTO produces several. Unchanged links can reuse the
output. MSVC `/GL` objects are not LLVM bitcode.

Mach-O and PE LTO require the matching LLVM shared helper. Build it using
`python3 scripts/build-lto-adapter.py --llvm-config /path/to/llvm-config` and
select the matching compiler's libLTO. Bald searches beside libLTO, in its
adjacent `bin` directory, beside bald, and on `PATH`; `--lto-adapter PATH` provides
an explicit toolchain override. On PE, missing or incompatible helpers produce
an error. On Mach-O, when no helper matches libLTO, which is always the case for
Xcode's (Apple ships its LLVM without the headers a helper builds against), Bald
compiles through libLTO's own C API, as Apple's linker does. That path
preserves the same roots and every name a native object also defines, and
internalizes the rest. Without the helper's prevailing-definition resolution,
ThinLTO and full-LTO inputs defining a common name compile together as full
LTO. libLTO parses the optimization level once per process. A helper that is
present but fails to load, or one named with `--lto-adapter`, is still an
error.
The helper runs synchronously in process and shares the LLVM runtime with
libLTO. Wasm uses the same helper with format-specific symbol resolutions.
Native and Wasm ThinLTO caches include fingerprints of the helper and loaded
LLVM runtime, plus backend arguments and code-generation settings. Changing
either library invalidates reuse. Runtime identity is checked by address, so
matching version strings alone do not permit mixing LLVM runtimes.

Mach-O and PE honor `-mllvm OPTION` backend arguments and `--lto-O0` through
`--lto-O3` (`-lto-O0` through `-lto-O3` on Mach-O, `/OPT:LLDLTO=N` on PE).
PE also accepts `/mllvm:OPTION`. Configured ThinLTO links use separate cache
namespaces for different backend arguments. Full-LTO links apply their options
through the shared helper under the matching LLVM session.
Sessions sharing an LLVM runtime must use the same process-global backend
arguments. Conflicting arguments return an error. Optimization level and thread
count remain per-link settings. Entry into LLVM is serialized across sessions;
LLVM still uses its own parallel code-generation threads within each link.
Loaded LLVM libraries stay resident for the process lifetime.
ELF continues to use `--plugin-opt` for compiler-plugin options.

`--subsystem console|windows` selects the subsystem. `--pdb` writes a
deterministic PDB with per-object modules, merged embedded CodeView types in
TPI/IPI, remapped function/local/inline symbols, source checksums, and relocated
line tables. Compiler type-server PDBs (`/Zi`) and precompiled type streams
(`/Z7` with `/Yc` and `/Yu`) are supported; include the PCH provider object in the
link. PCH types use the scalar merger and fall back to full links for debug-type
edits. Name/address indexes and section metadata support CDB symbol lookup, source
breakpoints, locals, and stacks; application-level debugger parity is still to
be validated (see [Windows validation](../scripts/windows-perf.md)). The **ARM64** target
runs the same pipeline (machine inferred from the objects) with the ARM64
relocations — ADRP/ADD/LDR page-relative pairs, BRANCH26/19/14, ADDR64/
ADDR32NB — an adrp/ldr/br import thunk, 8-byte RUNTIME_FUNCTIONs, and
brk-filled code padding. Verified structurally with `llvm-readobj` and
differentially against `lld-link`. The x86-64 output is also executed under
Wine: a deterministic Bald/LLD matrix covers archive reachability, COMDAT
unwind associations, common/weak resolution, and function/data imports from
multiple DLLs; real MinGW-w64 CRT C and C++ programs cover stdio, static
archives and C++ exception unwinding; native TLS is checked across threads;
and the Windows loader calls Bald DLL entry points, resolves function and data
exports, and base-relocates same-address DLLs. ARM64 execution remains future
work on a native Windows loader; a qemu carrier executes the emitted code,
global and function-pointer relocations, and an import thunk after resolving
its IAT slot.

## ELF options and relinking

- Zero-copy mmap parsing, with parallel phase work
- Fused parallel copy + relocate into the output mmap
- GOTPCREL relaxation (psABI `mov`→`lea`, `call *`→direct) with real GOT
  fallback. An absolute symbol keeps its slot in a PIE or shared library,
  where `lea abs(%rip)` would add the load base, as in mold; large code model (`-mcmodel=large`) via the 64-bit GOT-relative
  relocations (GOTPC64/GOTOFF64/GOT64/PLTOFF64)
- Archives (GNU + thin) with lazy extraction via a reachability fixpoint —
  circular archive deps link without `--start-group`
- `-L`/`-l` library search
- TLS (LE/IE, and GD/LD relaxed to LE) with PT_TLS. An executable's
  initial-exec access to its own thread-local becomes local-exec, as in ld
  and lld: `mov` to `mov $imm`, `add` to `lea` (or `add $imm` for `%rsp` and
  `%r12`), with no GOT slot
- APX relocations (`R_X86_64_CODE_4_*`, `CODE_5_*`, `CODE_6_*`): the REX2
  `mov` forms relax like their legacy counterparts (GOT load to `lea`,
  initial-exec and TLS descriptors to local-exec); the EVEX forms keep their
  GOT slots, and an EVEX TLS descriptor in an executable is refused, as in
  mold
- COMDAT group deduplication (C++ vague linkage)
- Weak / common / duplicate / undefined symbol semantics with batch
  diagnostics
- **Thread selection.** ELF links choose worker counts from input sizes and
  counts. `--threads=N`, `--no-threads`, and `RAYON_NUM_THREADS` override the
  post-expansion pool. Input loading may use a narrower pool. `--stats` reports
  phase times; see [architecture](../DESIGN.md) for scheduling ownership.
- **Parse cache.** `<output>.bald-cache` stores validated parse-derived tables.
  `BALD_CACHE=0` disables reuse; `BALD_CACHE=/path/shared.cache` shares tables
  across outputs and concurrent links. Stale or corrupt cache data causes a
  full link. File identity uses size, nanosecond mtime, and content checks when
  timestamps change. A file rewritten with different bytes but identical size
  and mtime can be trusted as unchanged; preserve this boundary when managing
  build inputs.
- **Identical code folding.** `--icf=all|safe` folds executable sections by
  content and relocation equivalence, verifies final classes, and drops
  duplicate FDEs. `safe` honors `SHT_LLVM_ADDRSIG` and preserves objects without
  it; `all` may merge address-significant functions. Folding is off by default.

- **Windows incremental relinking** — compiler requests using `/INCREMENTAL` or
  `--incremental` enable automatic reuse; `/INCREMENTAL:NO` keeps ordinary full
  links. PE reuses the shared null-link proof, including content verification after timestamp
  churn and library-search misses. Its additional guards cover PDB/import-library
  outputs, compiler PDB dependencies, the working directory and `LIB`.
  Compatible AMD64 and ARM64 object edits patch existing contributions and
  update the PE/PDB GUID together. Fixed-size CodeView line/checksum edits update
  existing PDB pages directly. Broader edits reuse saved relocation bindings,
  rebuild the changed debug modules and repair procedure references and DBI sizes.
  Equal-size PDB streams update only changed pages; resized streams use the normal
  MSF packer. Unchanged modules, symbol indexes and type indices are reused.
  `.text`, `.data`, `.rdata` and `.xdata` contributions use the same growth-slot
  ladder as ELF. Function and unwind data can grow within a stable slot; existing
  `.pdata` records are matched to their sorted output positions. Unique,
  module-owned type payloads can change when their reference graph and
  deduplication remain stable. Added calls can reuse retained object bindings
  while preserving every original call edge. New local debug-type graphs replay
  the normal type interner against the module's original prefix. They can reuse
  earlier records or reshape private records without moving other modules.
  Additions that retain the original type identities can also renumber later
  modules: symbols, inlinee IDs and type records are repaired together, with a
  saved baseline mapping for chained edits and reversions. PDB streams that
  retain their page counts update in place, including logical growth/shrinkage;
  adjacent dirty pages are written in batches. Supported cases are tested
  against scratch PE/PDB links with the same incremental layout. `BALD_CACHE=0`
  disables reuse while preserving that requested layout; an explicit `BALD_CACHE`
  path selects the cache location.
  This is partial parity: slot overflow, changed symbol/section identities or
  addresses, unavailable call bindings, removed original call edges, other new
  relocation bindings, moved base relocations, new unwind records, shared-type
  changes, new source names, embedded archive edits and ICF require full links.
  Type renumbering also requires a full link when an original baseline type
  disappears or multiple modules change their type graphs. Other modules retain
  code-only patching after renumbering but retire their type-edit proofs until a
  full link. Compiler type-server PDBs retain the narrower patch path. Input-path
  renames and links invoking external resource converters require full links.
  Ordinary full-link/RAD benchmarks continue to disable reuse.
- **Incremental relinking** — with the invariant that a fast path is
  taken only when the result is byte-identical to a full relink:
  - *Null links.* When nothing changed — including inputs whose
    timestamps churned but whose bytes are identical (touched headers,
    rebuilds that reproduce the same objects) — the link validates the
    stored proof (a command-line hash, every opened file's identity,
    every library-search probe that found nothing, the output's own
    stat) and stops.
    On automatically routed workloads, repeated warm invocations also reuse
    the retained post-expansion worker pool for this proof and avoid creating
    an unused bootstrap pool; a full link automatically resets that choice.
  - *Shape-preserving patches.* A changed object with an identical
    section table, symbol table, relocations, and merge/eh-frame
    content — an edit that moves no addresses — is patched into the
    existing output in place: new section bytes are copied into their
    recorded slots, the previously-applied bytes are restored over
    every relocation window, and a content-hash build-id is recomputed.
    The planner falls back when a full link is cheaper. Anything that
    could move an address — size drift, symbol
    or relocation changes, merge-string edits — falls back to the full
    link. This path covers both x86-64 and AArch64 ELF objects; the cached
    architecture is part of the proof, so changing targets can never reuse
    a patch plan.
  - *`--incremental`*: lays out .text-class sections in quantized
    growth slots (a 1-1.5-2 ladder giving ~22-33% headroom at every
    size) — and **size-drifting edits patch in place**: a function
    that grows or shrinks within its slot, keeping its relocation
    (type, symbol, addend) set, relinks in milliseconds with the
    stored values transplanted to their new offsets. Still
    byte-identical to a scratch incremental relink, test-enforced,
    including chained edits. **Real C and C++ edits patch under
    default compiler flags**: the symtab's st_size and the function's
    .eh_frame FDE (pc_range AND CFI advance deltas, via a
    body-copy-plus-field-restore of the emitted record) are repaired
    in place — a static C++ binary throws through a patched, resized
    frame correctly, and an exported symbol's size is repaired in
    `.dynsym` and `.symtab` both (shared libraries and
    `--export-dynamic` executables patch too). Slot overflow, new
    relocations, GOT/TLS forms, structural eh_frame drift, and moved
    AArch64 instruction relocations fall back to the full link. AArch64
    resize transplants are deliberately limited to raw ABS/PREL integer
    fields; instruction encodings require a full link. Growth slots consume
    additional file space.

- Dynamic + PIE executables: PT_INTERP, lazy-binding PLT, GLOB_DAT/COPY
  relocations (with glibc's alias sets), R_X86_64_RELATIVE for ASLR,
  .dynsym plus `--hash-style=sysv|gnu|both`, DT_NEEDED, DT_FLAGS_1
- Shared libraries (`-shared`): exported dynsym, DT_SONAME, **interposable
  exports by default** (PLT/GLOB_DAT/symbolic relocations, so LD_PRELOAD
  and cross-DSO overrides behave like GNU ld), `-Bsymbolic` /
  `-Bsymbolic-functions` (DF_SYMBOLIC) to bind directly, weak imports
  bound to 0, transitive DT_NEEDED, TLS via IE relaxation + TPOFF64
  (DF_STATIC_TLS)
- Dynamic lists: `--dynamic-list`, `--dynamic-list-data`, the
  `--dynamic-list-cpp-new`/`--dynamic-list-cpp-typeinfo` families and
  `--export-dynamic-symbol[-list]`. A library binds its unlisted exports
  directly and keeps the listed ones interposable; an executable adds
  exactly the listed symbols to .dynsym
- Symbol versioning: verneed/.gnu.version imports, **`.symver` versioned
  definitions** (default `@@` and non-default `@` bindings, exported under
  the base name with correct versym/verdef; clients bind the default or
  request a specific version), RELRO + BIND_NOW
  (`-z relro`/`-z now`, PT_GNU_RELRO), `--build-id`
- IFUNC/IRELATIVE, --gc-sections, SHF_MERGE dedup, COMDAT, TLS
  (traditional + TLSDESC/`-mtls-dialect=gnu2`, relaxed to LE/IE),
  .eh_frame rebuild + .eh_frame_hdr, `-E`/`--export-dynamic`,
  `-rpath` (DT_RUNPATH), `--whole-archive`, `--version-script`
  (symbol filtering + verdef)
- **DWARF debug info**: non-alloc sections (.debug_*, .comment) are
  emitted, with SHF_COMPRESSED (`-gz` zlib/zstd, legacy .zdebug) inputs
  decompressed — addr2line/gdb work on the output; `-S`/`-s` strip
- `__start_SECNAME`/`__stop_SECNAME` encapsulation symbols (GC-aware),
  protected by default so a shared library exports the ones it references;
  `-z start-stop-visibility=hidden` keeps them inside it (`=protected` is the
  default; `default` and `internal` are refused). mold's `--start-stop` also
  defines them for sections whose names are not C identifiers, spelled
  without the leading dot and with every other non-alphanumeric byte as `_`
  (`__start_my_sec` for `.my.sec`); as in mold, only identifier-named
  sections are kept alive by their markers. Linker-synthesized sections
  (`.got`, `.dynsym`, ...) get no such markers
- **Weak references nothing defines** are left for the loader to bind
  (in `.dynsym`) whenever there is one, as GNU ld does; `-z
  nodynamic-undefined-weak` settles them to zero at link time instead —
  mold's default for executables — and `-z dynamic-undefined-weak` asks for
  bald's default explicitly, in executables and shared libraries alike
- **`-z execstack-if-needed`** (mold): the stack is executable only if an
  input's `.note.GNU-stack` asks, without the warning that otherwise earns. As
  in mold, a later `-z noexecstack` does not undo it and `-z execstack` still
  forces an executable stack
- **bald links a Linux kernel that boots.** x86-64 `defconfig`, 6.12.103:
  `vmlinux.o` (a `-r` link of a 2847-member thin archive), `vmlinux` under
  its 500-line script with `--emit-relocs --orphan-handling=error -z
  max-page-size=0x200000 --build-id=sha1`, the vDSO, the boot decompressor,
  and `bzImage` — and the image boots under QEMU with KASLR on, reaches
  userspace and shuts down cleanly, with a boot log that matches the
  ld-linked kernel's line for line. objtool, kallsyms, `sorttable` and the
  `relocs` tool all accept what bald wrote. Ten bugs came out of doing it;
  see DESIGN.md
- **Linker scripts** (`-T`/`--script`), to the standard GNU ld reads: bald
  links a program with **ld's own default script** (`ld --verbose`, 250
  lines) and the result runs. `SECTIONS` lays the image out — the load
  address, which input sections each output section collects and in what
  order (`*(.text.hot) *(.text)` orders across every object; `SORT_BY_NAME`,
  `SORT_BY_ALIGNMENT`, `SORT_BY_INIT_PRIORITY`), `.` arithmetic and `ALIGN`,
  symbols assigned from the location counter, `KEEP` against
  `--gc-sections`, `EXCLUDE_FILE`, `*(COMMON)`, `(NOLOAD)`, `ONLY_IF_RO/RW`
  and `/DISCARD/` — or, with `INSERT AFTER/BEFORE`, only *adds* output
  sections to bald's own layout. **`MEMORY` regions and load addresses**
  (`> ram`, `AT> flash`, `AT(...)`, `LOADADDR`, `ORIGIN`/`LENGTH`) give
  firmware the shape it needs: `.data` runs from RAM and is stored in flash,
  and the `objcopy -O binary` image is byte-identical to GNU ld's — checked
  by a fuzzer against ld on every run. **`PHDRS`** declares the program
  header table outright (`FILEHDR`, `PHDRS`, `FLAGS`, `:name`), the
  **data commands** (`BYTE`/`SHORT`/`LONG`/`QUAD`) and `=fill` write the
  script's own bytes, `DATA_SEGMENT_ALIGN`/`RELRO_END`/`END` build the
  PT_GNU_RELRO region the GNU idiom asks for. `OVERLAY` runs several
  sections at one address and stores them at consecutive ones (with the
  `__load_start_*`/`__load_stop_*` symbols that copy them in), and
  `REGION_ALIAS`, `INPUT_SECTION_FLAGS`, `INCLUDE`, `ENTRY`, `INPUT`/`GROUP`,
  `STARTUP`, `SEARCH_DIR`, `OUTPUT`, `EXTERN`, `PROVIDE[_HIDDEN]` and
  `ASSERT` come with it — a script can supply the inputs, the output name
  and the entry point on its own, and an `OUTPUT_FORMAT` for another
  machine is refused rather than ignored. `VERSION { ... }` in a script
  feeds the same machinery as `--version-script`, and `NOCROSSREFS` is
  actually checked, including the one an `OVERLAY` implies. What bald
  cannot honor — `CREATE_OBJECT_SYMBOLS` — is refused by name rather than
  quietly ignored. A script is not a slow path: pattern matching is indexed
  and binning stays parallel, so an `INSERT` script costs nothing against a
  plain link and ld's own 250-line default script costs nothing measurable
  end-to-end (5.9 ms on a 27k-section link either way, against GNU ld's
  97.6 ms)
- **`--emit-relocs`/`-q`** keeps the input relocations in the output,
  rewritten against the output's sections and symbols — the mode the Linux
  kernel's `vmlinux` build reads to relocate itself, and what
  instrumentation and verification tools consume. Records survive
  `--gc-sections`, string merging (a fragment's relocation follows the copy
  that survived) and PLT-routed calls, `.symtab` grows the undefined
  entries an imported call needs to name, and each `.rela.*` carries
  SHF_INFO_LINK with `sh_link`/`sh_info` pointing at the symbol table and
  the section it applies to. A fuzzer reads every emitted record back
  against the bytes at the address it names, so a record that describes an
  image the linker did not write is a finding rather than something a
  consumer discovers later
- **Diagnostics that report on the link**: `--print-memory-usage` (the
  `MEMORY` region table, ld's columns), `--check-sections` (overlapping
  allocated sections, with `OVERLAY` members exempt), `-y`/`--trace-symbol`
  and `--cref` (who defined and who referenced a symbol), `--oformat binary`
  (the raw image, no ELF wrapper — what `objcopy -O binary` would produce)
- **What an object asks for is acted on, not copied through.**
  SHF_LINK_ORDER orders a section after the sections it points at — the
  contract `-fpatchable-function-entry` relies on, where entry *i* of the
  table belongs to function *i* of the text — and the output keeps the flag
  and an `sh_link` naming what it describes. SHF_EXCLUDE keeps a section out
  of the image; `.gnu.warning.SYM` is delivered as the warning it is (glibc's
  way of saying a function is dangerous) rather than written into the output
  as data; `.gnu.linkonce.*` — COMDAT before section groups — deduplicates by
  name, so an object from an older toolchain links instead of failing with a
  duplicate symbol; legacy `.ctors`/`.dtors` fold into the arrays, because
  the C runtime walks nothing else and a `.ctors` left standing is a
  constructor that silently never runs. A `-r` output keeps what a later
  link still has to see
- **Every allocated note is inside a PT_NOTE**, grouped as ld groups them: a
  note is only reachable through the program headers, which is how a crash
  handler finds `.note.package` in a core dump and how anything reads a note
  in an image with no section headers
- **Image shape under the build's control**: `-N`/`-n`
  (`--omagic`/`--nmagic`) collapse it into one LOAD segment the way a boot
  image wants — `-n` still starts data on a page, `-N` packs it behind the
  text — `--no-rosegment` lets read-only data share the executable segment
  (four LOAD segments become two), `-z nosectionheader` ends the file at its
  last section, and `--spare-program-headers=N` leaves PT_NULL entries a
  post-link tool can fill
- **Layout control**: `--symbol-ordering-file` puts the sections defining the
  listed symbols first in their output section, in that order — how a
  profile-driven build packs the hot functions together, matching lld's
  order on the same file — with `--warn-symbol-ordering` reporting a name
  nothing defines; `--print-icf-sections` says what folded into what and
  `--keep-unique` holds a section out of it
- **`--unique=PATTERN`** gives every matching input section an output
  section of its own instead of merging them by name
- **mold's output-content options**: `--zero-to-bss` stores a writable data
  section that holds only zeros and is not relocated as `SHT_NOBITS`, in a
  NOBITS output section of the same name as mold does (`.zero` becomes BSS;
  an all-zero `.data` becomes a second, NOBITS `.data`). Unlike mold it
  leaves TLS data, `.data.rel.ro` and mergeable sections alone, and keeps a
  section named like a C identifier whole, since splitting one puts part of
  a `__start_`/`__stop_` array outside its bounds. `--discard-section=NAME`
  drops input sections of that exact name (`--no-discard-section=NAME`
  cancels an earlier one): a symbol defined in one is undefined, as in mold,
  and a local reference into one from kept code is an error, as in GNU ld.
  `--relocatable-merge-sections` makes `-r` collect sections by the final
  link's name rules (`.text.foo` into `.text`; a mergeable `.rodata.*` into
  mold's `.rodata.str<N>.<A>`/`.rodata.cst<N>`), sorting the
  `.init_array.<N>` priorities it merges, which mold's `-r` does not.
  `-z rodynamic` makes `.dynamic` read-only: it moves next to the other
  loader tables, out of RELRO, PT_DYNAMIC says `R` (glibc writes to a
  table it is told is writable), and there is no `DT_DEBUG`, as in mold and
  lld. `--no-apply-dynamic-relocs` leaves zero at every place a RELA
  dynamic relocation fills (not JUMP_SLOT's lazy-binding target, not RELR
  places), matching mold byte for byte on the loader-filled words, which
  the writers leave zero as they go, so the build-id is still digested
  while the image is written; `--apply-dynamic-relocs` writes the link-time values, the default except
  on riscv64 and sparc64. It is refused on i386, whose REL records keep
  their addends in place, and `--apply-dynamic-relocs` is refused on
  sparc64, whose loader adds the place's contents to the addend. `--zero-to-bss` and `--no-apply-dynamic-relocs` turn the
  warm-relink patch path off (a changed input relinks in full), since a
  patch re-relocates a section in place and cannot move one out of BSS
- **Inputs that are not object files**: `--start-lib`/`--end-lib` take
  objects only if they resolve something, as archive members are (how rustc
  hands rlib objects to lld, and outranked by `--whole-archive`), and
  `-b binary` embeds a data file with the
  `_binary_<name>_start`/`_end`/`_size` symbols around it, at ld's
  addresses, in the direct and the `-r` form. The wrapper object carries no
  machine, so a blob is not an architecture mismatch in a cross link
- **The symbol table and the notes**: `--retain-symbols-file` keeps only the
  names a file lists (ld's table, symbol for symbol), `--just-symbols`/`-R`
  takes another program's symbols as absolute addresses without linking a
  byte of it — how the kernel builds against `vmlinux` — without displacing
  this link's own definitions, and `--package-metadata` writes the
  `.note.package` a distribution's crash handler reads, with the JSON
  validated rather than shipped broken
- **What the loader is told**: the `-z` requests that carry meaning reach the
  output — `nodelete`, `nodlopen`, `interpose`, `initfirst`, `global`,
  `nodefaultlib`, `nodump`, `loadfltr`, `origin` (DF_ORIGIN alongside
  DF_1_ORIGIN, as ld sets it) and `stack-size=N` — with
  `--audit`/`--depaudit` and `--filter`/`--auxiliary` beside them, and a
  `-z` keyword nobody acts on is reported instead of swallowed
- **An output that is not a regular file** — `-o /dev/null` in a toolchain
  probe, a FIFO, a character device — is written through: the link goes to a
  private temporary file whose bytes are then streamed into the path, as GNU
  ld and mold write through it. Renaming a new file over the path, as a
  regular output is published, would replace the system's `/dev/null`
- **What the build is told**: an executable stack and an RWX LOAD segment are
  reported by default as in ld (`--no-warn-`/`--error-` forms for both;
  on sparc64, whose PLT is RWX by design, only `--error-rwx-segments`
  reports one, as binutils builds its SPARC ld),
  `--print-gc-sections` names what was removed,
  `--orphan-handling=warn|error|discard` reports — or drops, to ld's set — a
  section a linker script never named (the check a kernel-style build runs),
  `--dependency-file` writes the make rule listing every input the link
  opened including the `-l` resolutions, `--verbose` reports every path
  tried and every file opened, and `-w` silences all of it
- **Why is this in my binary, and where did the time go**: `--why-extract`
  writes the reference and the symbol that pulled in each archive member —
  including the member-pulls-member chains, which nothing else can
  reconstruct after the link — `--print-archive-stats` gives the
  members-against-extractions view of the same fixpoint,
  `--print-symbol-counts` gold's per-input accounting, and `--time-trace`
  the Chrome trace of the link's phases that `chrome://tracing`, Perfetto
  and speedscope all read (`--time-trace-granularity` drops the short ones).
  mold's `--print-dependencies` prints, in mold's format, which input section
  needs which file for which symbol, and which library needs which file —
  COMDAT duplicates left out, garbage-collected sections kept, as in mold
- **`--why-live=<glob>`** answers the question `--print-gc-sections` does not:
  for a symbol that survived garbage collection, the chain of references that
  kept it, ending at the entry point or whatever root it hangs from. Read
  backwards from the sections that survived, so the mark — the hot loop of
  collection — pays nothing for it
- **An object that asks for a library** through `.deplibs`
  (`#pragma comment(lib, ...)`) gets it: the names resolve like `-l`, are
  appended before extraction runs, and are skipped when the command line
  already carries them. `--no-dependent-libraries` turns it off
- **`--execute-only`** (aarch64) leaves the text segment executable and not
  readable, with the ELF headers kept in a readable segment of their own —
  and refuses on targets where nothing enforces it, as lld does
- **`--android-memtag-mode=<sync|async|none>`** with `--android-memtag-heap`
  and `--android-memtag-stack` writes the `.note.android.memtag` Android's
  loader reads, byte-identical to lld's
- **`--use-android-relr-tags`** spells the RELR tags and section type the way
  Android's loader learned them, before the generic ABI adopted the feature
- **`--no-gnu-unique`** writes `STB_GNU_UNIQUE` definitions as ordinary
  globals; the default keeps them, as GNU ld does
- **`--undefined-glob=<pattern>`**, `-u` over a glob, and `--error-limit=N`
  for the length of an error list
- **32-bit x86 (`-m elf_i386`)** is a full target: ELFCLASS32 in, ELFCLASS32
  out, i386 relocations applied. Static and dynamic executables (PIE and
  not), shared libraries, the i386 PLT in both its PIC and absolute forms,
  `.rel.dyn`/`.rel.plt` with the addends where REL keeps them, TLS through
  local-exec, initial-exec, general- and local-dynamic (an executable
  relaxes the dynamic models to local-exec, in both the `call
  ___tls_get_addr@PLT` and `-fno-plt` forms, so a static link needs no
  `___tls_get_addr`; a shared library keeps them), `-r`, `--emit-relocs`,
  `-z pack-relative-relocs` (four-byte RELR words), and linker scripts. The tests run what they link against the host's real
  32-bit glibc: a program prints and exits 42, a bald-built shared library
  is loaded by a gcc-linked program and by a bald-linked one, and the
  unwinder walks a bald-linked stack, and an IFUNC resolves at startup in
  both a dynamic and a static link. **The Linux kernel is linked end to
  end by bald** — every
  64-bit link, the 32-bit real-mode trampoline, `setup.elf` and the 32-bit
  vDSO — and boots
- **Call-graph ordering** (`--call-graph-profile-sort`, on by default as in
  lld, and `--call-graph-ordering-file`): the measured call counts a profiled
  build leaves in `.llvm.call-graph-profile` cluster hot callers with their
  callees using C³, so the chains that run lead the text. `--print-symbol-order`
  writes the resulting order back out in the form `--symbol-ordering-file`
  reads, so a build can measure once and replay it. Same order lld produces
  on the same graph; a link whose objects carry no profile answers one bool
  per file and moves on
- **`--no-define-common`** (and `INHIBIT_COMMON_ALLOCATION`) turns a shared
  library's common symbols into imports the loader binds to whoever does
  define them — UND entries with dynamic relocations, the same output ld
  produces — and, like ld, refuses the option for anything but a shared
  library, because in an executable there is nobody else to allocate them
- **`--default-symver`** gives every unversioned export a version named after
  the soname, written as the version script it amounts to so one set of
  matching rules decides the whole link
- **`--unique`** without a pattern gives every *orphan* input section an
  output section of its own — orphan meaning what no linker script names,
  and without one of your own that is ld's built-in script, whose section
  names bald knows
- **`--remap-inputs=<glob>=<file>`** and `--remap-inputs-file=` rewrite an
  input path just before it is opened, matching lld's globs
- **`--gdb-index`** builds the `.gdb_index` gdb would otherwise derive at
  every startup, out of the DWARF in the finished image — so the reader needs
  no relocation machinery, because the addresses in the file are already the
  addresses gdb will see. Checked against gdb's own `gdb-add-index` output
  for the same binary (DWARF 3, 4 and 5, type units, `--gc-sections`
  range lists, and C++ builds with hundreds of units): same compilation-unit
  table, same address ranges, same symbol slots as lld's
- **`--separate-debug-file[=FILE]`** ships the program without its DWARF and
  puts the DWARF in a file of its own, joined by a `.gnu_debuglink` gdb
  follows — `objcopy --only-keep-debug` + `--strip-debug` +
  `--add-gnu-debuglink` in one pass, and both files come out of the same
  written image, so their addresses agree by construction
- **`--reproduce=FILE`** writes a tar of every file the link read — archives,
  shared libraries, linker scripts, the `-l` resolutions — beside a
  `response.txt` that re-runs it: unpack it anywhere and `bald @response.txt`
  is the same link, byte for byte. Written for a failed link too, which is
  the one worth sending to someone else
- **`--repro`** (mold's spelling) writes that same archive to
  `<output>.repro.tar`, the name mold uses, with its members under
  `<output>.repro/`. The layout inside is bald's (lld's), not mold's: mold
  stores a response file that re-enters the original directory with `-C` and
  `--chroot`, while bald rewrites the response file's paths to the archived
  copies, so `bald @response.txt` in the unpacked directory replays the link
  byte for byte. `--repro` and `--chroot` are left out of the replayed
  command line. An explicit `--reproduce=FILE` takes precedence
- **`--chroot DIR`** (also `--chroot=DIR`), as in mold, is not chroot(2):
  every absolute path the link opens — direct inputs, `-L` directories and
  what `-l` finds in them, `DT_NEEDED`/`-rpath-link` lookups, linker-script
  `INPUT`/`GROUP` names, and the linker, version and dynamic-list scripts
  and symbol files the argument parser reads — is looked up under `DIR`,
  after lexically cleaning it so `..` stops at `DIR`. An absolute `-o`,
  `-Map`, `--dependency-file` or `--separate-debug-file` path is written
  under `DIR` too; relative paths stay relative to the working directory
  (mold also prefixes a *relative* `-Map`/`--dependency-file`, which bald
  does not). The root applies wherever the option appears on the command
  line. Paths keep their logical spelling everywhere else, so `--sysroot`,
  `=`/`$SYSROOT` names, `--verbose`, the dependency file's prerequisites and
  a `--reproduce` archive all name `/usr/lib/...`, not `DIR/usr/lib/...`
  (mold's dependency file lists the rebased input paths). The warm-relink
  cache is disabled under `--chroot`, since it proves inputs by host path.
  Symlinks inside `DIR` resolve as the host resolves them
- **`-run COMMAND ARGS...`** / `--run` (mold's wrapper mode, only as the
  first argument) runs `COMMAND` with an `LD_PRELOAD` shim that turns every
  `exec*`/`posix_spawn*` of `ld`, `ld.bfd`, `ld.gold`, `ld.lld`, `ld.mold`
  — and, unlike mold, their `<triple>-` prefixed cross variants — into an
  exec of this bald (`$BALD_PATH`) with the same arguments; set
  `BALD_WRAPPER_DEBUG=1` to trace what it sees. This is what reaches gcc's
  `collect2`, which runs the binutils `ld` beside the compiler rather than
  the first `ld` in `PATH`. `bald -run ld ...` runs bald directly. The shim
  is C (it defines the variadic `execl` family), compiled by
  `crates/bald-run-wrapper/build.rs` with the target's C compiler and
  embedded in the binary; at run time it is written once to
  `$XDG_RUNTIME_DIR` (or a private `$TMPDIR/bald-<uid>`) under a content-hash
  name. A bald built without a C compiler for its target reports `-run` as
  unavailable. Statically linked drivers ignore `LD_PRELOAD`; for those, a
  symlink named `ld` to bald ahead of the driver's search path is the
  alternative, since bald accepts GNU ld's command line
- **`--perf`** is mold's request for its per-pass timers; bald prints its
  per-phase timers, the same report as `--stats`
- **`--fork`/`--no-fork`**: bald forks by default (the parent returns as
  soon as the output is complete and the child tears down); `--fork`
  restores that after a `--no-fork`
- **`--quick-exit`** (the default) leaves through bald's fast exit, which on
  a large link discards the link's arenas and heap in parallel and exits
  without running exit handlers. **`--no-quick-exit`** returns from `main`
  through `exit(3)` instead, so `atexit` handlers and library destructors run
  — what a profiler, coverage runtime or leak checker loaded into bald needs.
  The output is the same either way
- **`--detach`/`--no-detach`** are accepted and write the same files. mold's
  `--detach` releases the build before writing the separate debug file; in
  bald the `.gnu_debuglink` CRC is computed from the finished debug image,
  so the image is complete before the main output is final and all a detach
  could move is the file write — whose failure could then no longer be
  reported. bald always writes the debug file before the build is released
- **Shake the layout to find what depends on it**: `--reverse-sections` and
  `--shuffle-sections[=SEED]` disturb the order of input sections inside
  their output section, leaving alone the orders that are contracts (the
  constructor arrays, `.eh_frame`, and `.init`/`.fini`, which are one
  function split across the crt files). The same seed relinks identically,
  so a program that misbehaves under one shuffle can be reproduced
- **`--compress-sections=<glob>=<zlib|zstd|none>`** is the general form of
  `--compress-debug-sections`, for any non-allocated section, last matching
  rule winning — so a build can compress everything but one section
- **Undefined references answer to the flags**: a hard error by default, a
  warning under `--warn-unresolved-symbols`, reported-but-written under
  `--noinhibit-exec`, and `--fatal-warnings` turns any warning into a failed
  link with no output left behind. A shared library on the line whose own
  references nobody can satisfy fails the link, as it does with ld —
  `--no-allow-shlib-undefined` is the default for an executable — and the
  check follows the DT_NEEDED chain, `$ORIGIN` and all, so a library that
  names its own dependency is not reported
- **Spelled as the other linkers spell it**: every value-taking long option
  also takes the joined `--name=value` form, as getopt gives ld, lld and
  mold (`--dynamic-linker=`, `--output=`, `--library=`, `--init=`, ...).
  Symbol names in diagnostics are demangled by default, as in ld and mold;
  `--no-demangle` and `--demangle=none` turn it off.
  `--color-diagnostics=always|never|auto` picks colored warnings.
  `--warn-common` reports common symbols merged with each other or
  overridden by a definition, `--sort-common[=ascending|descending]`
  allocates commons by alignment (descending by default), and
  `-z common-page-size=N` is what a script's `CONSTANT(COMMONPAGESIZE)` and
  `DATA_SEGMENT_ALIGN` read. mold's spellings `--nopie`, `--no-build-id`,
  `--dc` and `--dp` work, and `--warn-once`, `--warn-constructors`,
  `-nodefaultlibs` and `-z nocombreloc` are accepted because they ask for
  nothing an ELF link does differently
- **No option any of the three reference linkers documents is met with
  "unknown flag".** Every option in the `--help` of GNU ld, gold and lld —
  788 of them — is implemented, accepted because it describes what bald
  already does, or refused *by name* with the reason: an MRI script,
  `--split-by-reloc` (for targets whose relocation tables
  cannot address more, and none of bald's are), `-Ur` (an a.out-era feature),
  the remaining PE export-renaming modes, the ARM and
  PowerPC options for architectures bald does not target. A test walks all
  three help texts and
  fails if any of them reaches an unknown flag, which is also what guards
  the one-dash/two-dash spellings — GNU writes `-gc-sections`, lld's help
  writes `--Bstatic`, and both work here. `--copy-dt-needed-entries` and
  `--add-needed` warn rather than pretending: bald resolves against the link
  line
- `.note.gnu.property` merging (CET IBT/SHSTK survive AND-merge) with
  PT_GNU_PROPERTY, laid out per class (12-byte ELF32 entries). An output that
  claims IBT gets landing pads in every linker-made branch target: the x86-64
  PLT takes mold's form (`endbr64; mov $n,%r11d; jmp *slot`, PLT0 grows to 32
  bytes, lazy slots enter through PLT0), the i386 PLT the matching `endbr32`
  form, and IFUNC stubs start with the pad. `-z ibt`/`-z shstk` set the bits
  whatever the inputs say, `-z ibtplt` asks for the pads alone,
  `-z x86-64-baseline|v2|v3|v4` add ISA-needed bits, and
  `-z cet-report=warning|error` names each input lacking IBT or SHSTK.
  `-z rewrite-endbr` (x86-64 and aarch64) turns the `endbr64`/`bti c` at the
  head of each global function that is only ever called directly into a NOP,
  keeping those reached by address, exported, or entered by the loader or a
  veneer
- LTO (see below); when no plugin is available, IR inputs error clearly
  rather than mislinking
- **Text relocations**: a dynamic relocation against a section without
  `SHF_WRITE` (non-PIC code in a PIE or shared library) marks the output
  `DT_TEXTREL`/`DF_TEXTREL`, so the loader makes the page writable while it
  relocates, as ld and mold do. `-z text` turns it into an error naming the
  site, `-z notext` restores the default, and `--warn-textrel` reports it
- `-u` roots a symbol (archive extraction, `--gc-sections`) without requiring
  a definition, as in ld, lld and mold; `--require-defined` fails the link
  when nothing defines the name
- `--exclude-libs`, `-z defs`/`--no-undefined`,
  `-init`/`-fini`, `-Map`/`-M` link maps, `-z max-page-size`
- **Layout controls from the command line** (Mold's, plus GNU ld's segment
  addresses):
  - `--section-order=ORDER` lays out the whole allocated image as Mold does:
    `TEXT`/`DATA`/`RODATA`/`BSS` groups and output-section names in order,
    `=ADDR` and `%ALIGN` to move the address, `!SYMBOL` to define a symbol
    there, and `EHDR PHDR` to map the headers. LOAD segments are the runs
    that result; RELRO is off unless `-z relro` is given, and every segment
    boundary is page-separated unless a `-z separate-*` option says
    otherwise. An allocated section no token places is an error. bald writes
    the program headers right after the ELF header, so it takes `EHDR PHDR`
    together (at a page-aligned address) or neither, and a dynamically
    linked output must list them (Mold's output without them crashes in the
    loader). It is refused with a SECTIONS script, `--section-start` or
    `-N`/`-n`
  - `--section-align=SECTION=ALIGN` sets an output section's alignment,
    lowering it as well as raising it
  - `--physical-image-base=ADDR` numbers the LOAD segments' `p_paddr` (and
    section LMAs) from ADDR, keeping `p_paddr == p_vaddr` for as long as the
    image can run in place, and defines `__phys_start_X`/`__phys_stop_X`
  - `--filler=HEX` writes that byte into every file gap between sections
    (and between the headers and the first section) up to the symbol table.
    Mold 2.42 accepts the option but zero-clears those gaps afterwards, so its
    output does not change; bald's does
  - `-z keep-text-section-prefix` keeps `.text.hot`, `.text.unknown`,
    `.text.unlikely`, `.text.startup` and `.text.exit` as output sections of
    their own (such a link bins its sections serially, as `--unique` does)
  - `-z separate-loadable-segments` is bald's default: every LOAD segment
    starts on a new page in memory and in the file. `-z separate-code` pads
    the file only around the executable segment, and `-z noseparate-code`
    nowhere: a segment then starts on the next page in memory at the same
    offset within the page, sharing its first file page with the previous
    segment (the RELRO boundary inside the writable segment is still padded)
  - `-Trodata-segment=ADDR` places the read-only data segment that follows
    the text, as GNU ld does; `-Tldata-segment=ADDR` moves `.lrodata` and
    `.ldata` (x86-64 medium/large model) into segments of their own after
    the rest of the image, starting at ADDR, with `.lbss` left behind `.bss`
    as in GNU ld's script
- **Real dynamic TLS in shared libraries** (DTPMOD64/DTPOFF64 tls_index
  entries, preserved `__tls_get_addr`) — dlopen-safe, no forced static TLS
- **`-r`/`--relocatable`** merged objects (COMDAT groups preserved) and
  **`-static-pie`**
- **LTO** via the compiler's linker plugin (ld-plugin.h): `-flto` builds
  link through bald, which drives the plugin to recompile IR and splices
  the result in (GCC's liblto_plugin / LLVM's LLVMgold)

## AArch64 ELF

**aarch64 ELF** is feature-complete to the same surface as x86-64: it
links static, -fpic, and PIE executables, dynamically against shared
libraries (aarch64 PLT/GOT, JUMP_SLOT/GLOB_DAT/RELATIVE), builds shared
objects (`-shared`), handles the full TLS complement (variant 1:
local-exec and initial-exec with TP-relative offsets, plus
general-dynamic via TLSDESC — kept as loader-resolved descriptors in
shared objects, relaxed to LE/IE in executables), IFUNC (.iplt stubs +
IRELATIVE), and range-extension veneers for calls beyond ±128 MB (thunk
islands distributed through .text, so `.text` of any size links).

**GOT relaxation.** As in lld and mold, an `adrp`/`ldr` GOT load
(`R_AARCH64_ADR_GOT_PAGE` then `R_AARCH64_LD64_GOT_LO12_NC` on the next
instruction, same symbol, zero addends, the load reusing the `adrp`
register) of a defined, non-preemptible, non-IFUNC, non-absolute symbol
becomes `adrp`/`add`, with no GOT slot or load. A target that any other
GOT reference needs a slot for keeps it for every reference. On a debug
Rust `aarch64-unknown-linux-musl` link this removes 9,200 of 9,250 GOT
slots.

**Cortex-A53 errata.** `--fix-cortex-a53-843419` (which Ubuntu's
`aarch64-linux-gnu-gcc` passes by default) works around erratum 843419 as
lld does: every code range of an executable input section (between its
`$x` and `$d` mapping symbols; a section without them is not scanned) is
checked for an ADRP at page offset 0xff8 or 0xffc followed by the
erratum's load/store sequence, and the final load or store moves to an
8-byte stub (`<the relocated instruction>; b <next>`), replaced by a `b`
to it. Stubs follow the last input section of their output section, or,
when that is beyond branch reach of a site, the site's own section.
Because stubs move later code, layout repeats until a scan finds no new
sequence; a site once patched stays patched. GNU ld's alternative of
rewriting the ADRP into an ADR is not used, and the stubs carry no
`$x` or `__CortexA53843419_*` symbols. `--fix-cortex-a53-835769` works
around erratum 835769 as GNU ld does: a 64-bit multiply-accumulate
directly after a memory operation it does not depend on moves to a stub
the same way (lld has no such option). Both are off by default,
`--no-fix-cortex-a53-843419` and `--no-fix-cortex-a53-835769` turn them
off again, and a relocatable link ignores them. A link without either
option does no extra work.

## RISC-V ELF

**riscv64 ELF** links static and PIE executables (both the medlow and
medany code models), dynamically against shared libraries (riscv PLT/GOT,
JUMP_SLOT, symbolic R_RISCV_64), and builds shared objects (`-shared`):
the RV64GC relocation set — HI20/LO12 and PCREL_HI20/LO12 addressing (with
the auipc-label indirection), GOT_HI20, CALL_PLT auipc+jalr pairs,
BRANCH/JAL and their compressed forms, R_RISCV_RELATIVE, ADD/SUB/SET data
relocations, the full TLS complement (local-exec, initial-exec, and
general-dynamic via __tls_get_addr + tls_index), and IFUNC (.iplt stubs +
IRELATIVE). **Linker relaxation** covers what GNU ld relaxes: calls
collapse from `auipc+jalr` to a single `jal` (with R_RISCV_ALIGN padding
fix-up) when in range, a thread-local within 2 KB of `tp` loses its
`lui`/`add tp` and names `tp` directly, and a symbol within 2 KB of
`__global_pointer$` loses its `lui`/`auipc` and is reached from `gp` —
the last only when the link actually defines `__global_pointer$`, since
nothing else loads that register. `--no-relax` and `--no-relax-gp` turn
them off. Relaxation is planned once, as mold plans it: every decision is
taken on the unrelaxed layout, holding back the few bytes a distance can
still grow by as the code shrinks (less than the largest section alignment
between its two ends, or a page across segments; a target that a script or
an address option pins, an absolute symbol or a linker-defined one gets no
such bound and is left alone), and the relocation writer refuses any relaxed
instruction, or trimmed `R_RISCV_ALIGN` padding, that the final layout put
out of reach. A target brought into reach only by other relaxations stays
unrelaxed, as in mold and unlike ld.lld's fixed point: on a 27 MB generated
link the calls relaxed match mold's exactly, and `.text` is 256 bytes
(static) to 6.5 KB (PIE) longer than iterating to a fixed point makes it. A static glibc link relaxes the same calls and thread-local accesses
GNU ld does (and more gp-relative ones). The initial-exec and general-dynamic
TLS sequences are kept as the compiler emitted them, which is what ld does
with them too. TLS descriptors (`-mtls-dialect=desc`) stay descriptors in a
shared library (a 16-byte GOT slot with `R_RISCV_TLSDESC`) and relax in an
executable: to initial-exec through a TP-offset GOT slot for an imported
thread-local, and to local-exec otherwise, as one `addi` from `zero` when the
offset fits in 12 bits and `lui`/`addi` when it does not. The instructions
the relaxed sequence no longer needs become NOPs rather than being deleted.
The places RELA dynamic relocations fill are left zero, as GNU ld and mold
leave them on RISC-V (mold found static PIEs that crash at startup in some
RISC-V environments when they are not); `--apply-dynamic-relocs` writes the
link-time values instead.

In a static image (or a static PIE, which has no loader to ask) a
general-dynamic `tls_index` carries module id 1 written at link time, as mold
and lld write it, rather than a `DTPMOD` relocation nothing would apply.

**riscv32 ELF** (RV32, `-m elf32lriscv`, `elf32lriscv_ilp32f`,
`elf32lriscv_ilp32`) is the same backend at half the word, and bald's first
ELFCLASS32 target with RELA relocations: 32-bit inputs are recognized by
their class (RISC-V has one machine number for both widths), and everything
riscv64 does above — static, PIE and static-PIE executables, dynamic
executables, shared libraries, `-r`, `--emit-relocs`, `--gc-sections`, ICF,
relaxation (calls, `tp`, `gp`), every TLS model including descriptors,
IFUNC, copy relocations and canonical PLTs — is done with the RV32
differences mold makes: `R_RISCV_32` is the pointer relocation that takes a
dynamic `R_RISCV_RELATIVE`/symbolic `R_RISCV_32` (and `R_RISCV_64` is
refused in allocated sections), GOT slots are four bytes, TLS dynamic relocations are
`TLS_DTPMOD32`/`TLS_DTPREL32`/`TLS_TPREL32`, and the PLT, `.iplt` stubs and
the initial-exec rewrite of a TLS descriptor load with `lw` (PLT0 scaling the
entry offset by `srli 2`). Dynamic relocations are `Elf32_Rela` (12 bytes,
`DT_RELAENT` 12) in `.rela.dyn`/`.rela.plt`, `-r` writes `.rela.*` sections
of the same shape, and `-z pack-relative-relocs` writes four-byte RELR words.
Inputs must agree on the float ABI and RVE, may not claim RV64ILP32, and a
`.riscv.attributes` arch string must name the object's own width (`rv32…`).
The default non-PIE base is 0x10000 and the page size 4 KiB, as for GNU ld.
There is no RV32 glibc to test against, so the tests link freestanding
programs that relocate themselves (RELA, RELR, IRELATIVE), set up TLS, and
exercise word relocations, every TLS access model, IFUNC and relaxation
under `qemu-riscv32-static` for the ilp32, ilp32f and ilp32d ABIs; shared
libraries and dynamic executables are compared with ld.lld's (and were checked
against GNU ld's and mold's) dynamic symbols, relocations, tags and program
headers. Not done: the RV32-only `c.jal` form of call relaxation (bald does
not relax calls to compressed jumps on riscv64 either).

Both cross backends are executed under qemu-user — by the differential
suite and by the backends' own tests, which link real glibc programs
(static and dynamic) with bald and run them — and differentially checked
against their GNU linkers. Identical objects cover static relocations (plus
RISC-V call relaxation), PIE function/data/TLS imports, shared-library lazy
binding and interposition, IFUNC/IRELATIVE, and C++ exceptions across a DSO;
normalized dynamic symbols, relocations, dependencies, TLS, and RELRO metadata
are checked alongside explicit runtime results.

## 32-bit ARM ELF

**32-bit ARM (EABI5, little-endian; `-m armelf_linux_eabi` or `armelf`,
or inferred from `EM_ARM` inputs)** links static, dynamic, PIE and
non-PIE executables, shared libraries and `-r` objects from ARM and Thumb-2
code, mixed freely. Inputs are ELFCLASS32/REL and are widened on the way in
like i386's; each REL addend is decoded from the instruction field it lives
in (branch, MOVW/MOVT, PREL31 or data word) and written back into it, both
when a relocation is applied and when `-r` or `--emit-relocs` writes REL out.

- **Relocations** follow mold's `arch-arm32.cc`: `R_ARM_ABS32`, `REL32`,
  `TARGET1` (as ABS32) and `TARGET2` (as GOT_PREL), `CALL`, `JUMP24`,
  `PLT32`, `THM_CALL`, `THM_JUMP24`, `THM_JUMP19`, `THM_JUMP11`,
  `THM_JUMP8`, the ARM and Thumb `MOVW`/`MOVT` in their absolute and
  PC-relative forms, `PREL31`, `BASE_PREL`, `GOTOFF32`, `GOT_BREL`,
  `GOT_PREL`, `TLS_GD32`, `TLS_LDM32`, `TLS_LDO32`, `TLS_IE32`, `TLS_LE32`,
  the TLS descriptor set (`TLS_GOTDESC`, `TLS_CALL`, `THM_TLS_CALL`),
  `V4BX` and `NONE`. Anything else is refused by name; so are the absolute
  MOVW/MOVT forms in a position-independent output and `TLS_LE32` in a
  shared library, which no dynamic relocation could fix up.
- **Interworking.** A code address's low bit names its instruction set. A
  call becomes BL or BLX to match its target (either direction); a B or B.W
  that would change state goes through a thunk, as does any branch beyond
  the Thumb range (±16 MiB). Thunks are 16 bytes with a Thumb entry and an
  ARM entry, grouped into islands between input sections by the same
  grow-then-shrink planner aarch64 uses; a 40 MiB `.text` links and runs.
  A call to a weak symbol nothing defines becomes a NOP.
- **PLT and GOT.** GNU ld's 20-byte PLT0 and 16-byte entries: each entry
  is a Thumb `bx pc` stub in front of three ARM instructions, so Thumb code
  can tail-call (B.W) an import without a thunk and calls BLX the ARM
  entry, which is the import's canonical address. `.got.plt` reserves three
  words, lazy slots point at PLT0, and `_GLOBAL_OFFSET_TABLE_` names `.got`,
  the base every GOT-relative form is measured from. COPY relocations,
  canonical PLT entries, IFUNC (`.iplt` stubs, `R_ARM_IRELATIVE`, always in
  `.rel.dyn` because ARM's loader applies nothing but JUMP_SLOT and TLS_DESC
  lazily) and `.ARM.extab`'s personality references through the PLT.
- **TLS** is variant 1 with the EABI's 8-byte TCB: local-exec,
  initial-exec, general- and local-dynamic (`tls_index` pairs with
  `DTPMOD32`/`DTPOFF32`), and TLS descriptors, kept in a shared library
  (`R_ARM_TLS_DESC`, with the call trampoline synthesized as a thunk) and
  relaxed in an executable to initial-exec for an imported thread-local and
  to local-exec otherwise, as mold does.
- **Unwinding.** `.ARM.exidx*` and `.ARM.extab*` inputs collect into
  `.ARM.exidx` and `.ARM.extab`. The index is rewritten sorted by address
  after relocation, with an `EXIDX_CANTUNWIND` entry for every piece of code
  no input describes (crt assembly, for one) and a terminating entry after
  the end of the text, as GNU ld writes it (adjacent entries are not
  merged: `--no-merge-exidx-entries`). `PT_ARM_EXIDX` names it, and
  `__exidx_start`/`__exidx_end` bound it for a static libgcc. Under
  `--gc-sections` an index entry lives exactly as long as its code, and `-r`
  keeps each index's `sh_link` to the section it describes.
- **Header flags and attributes.** Every input must be EABI version 5; BE8
  inputs are refused (big-endian ARM is its own target: see "Big-endian
  forms of the little-endian targets"). `.ARM.attributes` is merged rather
  than concatenated (the architecture is the highest any input needs,
  8-byte stack alignment is preserved only if every input preserves it),
  and the output's `e_flags` state the float ABI the merged
  `Tag_ABI_VFP_args` describes, hard or soft, as GNU ld's do. Objects that
  pass floating-point arguments in VFP registers cannot be linked with
  objects (or shared libraries) that pass them in core registers: the link
  fails naming the input.
- **Layout.** A non-PIE image loads at `0x10000`, GNU ld's ARM base, and
  segments align to 64 KiB (mold's choice, which loads on every ARM Linux
  page size; GNU ld on this host uses 4 KiB).
- **Options.** `--target1-abs`, `--target2=got-rel`, `--pic-veneer`,
  `--no-merge-exidx-entries`, `--no-long-plt`, `--no-fix-cortex-a8` and
  `--no-fix-arm1176` describe what bald does and are accepted. `--be8` and
  `--be32` are refused here (they belong to big-endian ARM), and
  `--target1-rel`, other `--target2` values, `--merge-exidx-entries`,
  `--long-plt`, `--fix-cortex-a8`, `--fix-arm1176`, `--fix-v4bx*`,
  `--cmse-implib` and `--in-implib` are refused by name.
- Not done: mapping symbols (`$a`/`$t`/`$d`) for linker-made code (PLT,
  thunks) are not emitted, so a disassembler decodes PLT stubs as ARM;
  inputs' own mapping symbols are kept. `R_ARM_TLS_DESCSEQ`-style GNU
  relaxation hints and the pre-EABI relocations are refused.

The tests (`crates/bald/tests/arm.rs`) link real armhf glibc C and C++
programs with bald as the compiler driver's linker and run them under
`qemu-arm`: static, dynamic, PIE, non-PIE and lazily bound programs, ARM
and Thumb code calling and tail-calling each other (directly, across a
shared library, and 40 MiB apart), every TLS model in both dialects across
a shared library, IFUNC in static, PIE and fixed images, C++ exceptions
(also under `--gc-sections`, `--icf=all` and through a `-r` object) and
across a shared library with interposition, each instruction field
checked by the program itself, and a shared library whose dynamic
relocations match GNU ld's.
## LoongArch ELF

**LoongArch ELF** — **loongarch64** (LA64, `EM_LOONGARCH`, LP64D/LP64F/LP64S, emulation
`elf64loongarch`; the target is inferred from the objects) links static,
dynamic, PIE and static-PIE executables and shared libraries, with `-r`,
`--emit-relocs`, `--gc-sections` and `--icf`. The relocation set is mold's:
B16/B21/B26, ABS_HI20/LO12/64_LO20/64_HI12, PCALA_HI20/LO12/64_LO20/64_HI12
(a PCALA_LO12 on a `jirl` included), GOT_PC_* and GOT_* in every code model,
TLS_LE/IE (absolute and PC-relative, 32- and 64-bit), TLS_GD/LD, the TLS
descriptor sequence, CALL36, 32_PCREL/64_PCREL, ADD/SUB 6/8/16/32/64 and
ULEB128, PCREL20_S2 (and its TLS_GD/LD forms), and ALIGN, RELAX, MARK_LA and
MARK_PCREL. The pre-2.40 stack-machine relocations (`R_LARCH_SOP_*`), which
mold does not accept either, the absolute TLS descriptor forms, and the
24-bit ADD/SUB are refused by name.

- **Dynamic linking**: a 32-byte PLT0 and 16-byte `pcalau12i`/`ld.d`/`jirl`
  entries (mold's and GNU ld's), a `.got.plt` whose first two words the
  loader fills, symbolic `R_LARCH_64` for imported GOT slots, COPY
  relocations and canonical PLT entries for non-PIC references to imports,
  and IFUNCs through `.iplt`. IRELATIVE records go in `.rela.dyn`, where GNU
  ld puts them — glibc's LoongArch loader rejects them in the lazily bound
  JMPREL table.
- **TLS**: variant 1 with the thread pointer at the start of the TLS block.
  LoongArch names a general-dynamic tls_index with the same GOT_PC
  relocations as an address, so the symbol's type picks the slot; its
  local-dynamic code is general-dynamic code, so every symbol gets its own
  tls_index, as in mold. Descriptors stay descriptors in a shared library
  (`R_LARCH_TLS_DESC64`, as GNU ld and mold keep them) and relax in an
  executable to initial-exec or local-exec, whether or not `--no-relax` is
  given. A local-exec relocation in a shared object is refused ("recompile
  with -fPIC").
- **Relaxation** deletes what mold deletes: `pcalau12i`+`addi.d` to `pcaddi`,
  a GOT load of a link-time-constant address to `pcaddi` (or, beyond
  `pcaddi`'s ±2 MiB, to `pcalau12i`+`addi.d`), `pcaddu18i`+`jirl` to `b`/`bl`,
  the local-exec `lu12i.w`/`add.d $tp` pair for a variable within 2 KiB of
  the thread pointer, and one to three instructions of a relaxed TLS
  descriptor sequence. `R_LARCH_ALIGN` padding is always trimmed to the
  alignment the following instruction needs, relaxation enabled or not, and
  `--no-relax` turns off the rest. As on RISC-V, and as in mold, the
  decisions are taken once, on the unrelaxed layout, with the bytes a
  distance can still drift by held back, and the relocation writer refuses a
  relaxed instruction or trimmed padding the final layout put out of reach;
  a static glibc link's `.text` is exactly as long as mold's. With
  `--emit-relocs` only the padding is trimmed, so every emitted record still
  describes its instruction.
- **Header flags**: every input must use the same float ABI (soft, single or
  double — mixing them is refused, as GNU ld refuses it), and the output
  carries the newest object-file ABI version among them.
- **Layout defaults**: GNU ld's `0x120000000` text-segment base for non-PIE
  executables, and mold's 64 KiB maximum page size (GNU ld uses 16 KiB).
- gas's `L0^A` temporary labels, like `.L` ones, stay out of the symbol
  table, and a label in an input `.eh_frame` (crtbeginT's
  `__EH_FRAME_BEGIN__`, handed to `__register_frame_info` by static startup)
  resolves to where that section's records landed.

**loongarch32** (LA32, ELFCLASS32 with RELA, `-m elf32loongarch`, text at
GNU ld's `0x10000`) shares all of the above, at word width as mold does: its
pointer relocation is `R_LARCH_32` (RELATIVE or symbolic dynamic relocations;
`R_LARCH_64` in an allocated section is refused), GOT slots and `.got.plt`
are 4 bytes, TLS uses the 32-bit DTPMOD/DTPREL/TPREL/DESC records, the PLT
loads with `ld.w` and PLT0 scales by 4, and a relaxed TLS descriptor's
initial-exec form loads with `ld.w`. Relaxation is mold's too, which
means the `pcalau12i` pairs are left alone (mold rewrites only their `.d`
forms) while CALL36, local-exec and descriptor sequences shrink and ALIGN
padding is trimmed. There is no LA32 qemu or C library here, so the tests run
freestanding LA32 programs — static, relaxed and not, `--gc-sections`/`--icf`,
static PIE, and `-r` output linked again — on `qemu-loongarch64` from an
ELF64 container around the unchanged segments, compare relaxed code with
mold's, and compare shared libraries and a dynamic executable with ld.lld's.

There are no range-extension thunks on either width, as in mold: the compiler
emits CALL36 for calls beyond B26's ±128 MiB. The LA64 tests link real glibc C programs (and C++ compiled
by clang, since the host has no LoongArch g++) with bald and run them under
`qemu-loongarch64-static`: every image kind, a shared library in both
directions against GNU ld, every TLS model and dialect in the normal,
medium and extreme code models, IFUNCs, unwinding and C++ exceptions
across a DSO; dynamic relocations are compared with GNU ld's and relaxed
code with mold's.

## SuperH SH-4 ELF

**SH-4 (little-endian, sh4-linux-gnu; `-m shlelf_linux` or `shlelf`, or
inferred from `EM_SH` inputs)** links static, dynamic, PIE and non-PIE
executables, shared libraries and `-r` objects. The target follows mold's
`arch-sh4.cc`. Inputs are ELFCLASS32 and widened on the way in. SH-4
relocations are RELA in form only: objects keep the addend in the relocated
word and leave `r_addend` zero. Like mold and GNU ld, bald reads the word
for the types that carry an addend and ignores `r_addend`. `-r` and
`--emit-relocs` write the object convention back out: records with addend
0, and in a `-r` output the rebased addends in the words, byte for byte what
GNU ld writes. Dynamic relocations are ordinary RELA. The target data
(relocated places) is always written too, so `--no-apply-dynamic-relocs` is
refused, as mold refuses it.

- **Relocations**: `R_SH_DIR32`, `REL32`, `PLT32`, `GOT32`, `GOTOFF`,
  `GOTPC`, `TLS_GD_32`, `TLS_LD_32`, `TLS_LDO_32`, `TLS_IE_32`,
  `TLS_LE_32` and `NONE`. Debug sections may use `DIR32` and `TLS_LDO_32`.
  This is mold's set. Anything else (the relaxation-era branch forms such as
  `R_SH_IND12W`, `R_SH_GOTPLT32`) is refused by name, and so is
  `TLS_LE_32` in a shared library. Nothing is relaxed: an executable keeps
  its general- and local-dynamic accesses, and the loader fills in the
  executable's own module id.
- **GOT and PLT.** PIC code keeps `_GLOBAL_OFFSET_TABLE_` in `r12`. That
  symbol names the start of `.got`, the base that `GOTPC`, `GOTOFF`, `GOT32`
  and the TLS forms are measured from. The PLT is mold's (and GNU ld's): a
  16-byte PLT0 and 20-byte entries that load their `.got.plt` slot from a
  literal word and pass their `.rela.plt` byte offset in `r1`. The PIC form
  (PIE and shared libraries) reaches the slots through `r12`. The
  executable form uses absolute addresses. `.got.plt` reserves three words
  (`&_DYNAMIC`, link map, resolver), and lazy slots point at PLT0.
- **Addresses of imports.** A non-PIE executable gives an imported
  function a canonical PLT entry and copy-relocates imported data, as on
  i386. That includes the personality routine that non-PIC `.eh_frame`
  names by absolute address. In a PIE, a PIC PLT entry is only callable
  with `r12` set, so an address (`Scrt1.o`'s literal pool, a function
  pointer) is a symbolic `R_SH_DIR32` dynamic relocation instead. This is
  mold's rule. GCC puts such pools in `.text`, so these images carry
  `DT_TEXTREL`, as GNU ld's and mold's do.
- **TLS** is variant 1 with an 8-byte TCB (TP is the TLS block minus 8,
  rounded to its alignment): local-exec, initial-exec (`TLS_TPOFF32`),
  general- and local-dynamic (`TLS_DTPMOD32`/`TLS_DTPOFF32` pairs). SH has
  no TLS descriptors.
- **Not supported**: IFUNC. glibc's SH loader has no `IRELATIVE`, and GCC
  and mold refuse it too, so an `STT_GNU_IFUNC` symbol is refused by name.
  FDPIC objects are refused. So is an absolute pointer in `.eh_frame` in a
  PIC output, which would need a dynamic relocation in read-only frame
  data. Only non-PIC objects produce one. Big-endian SH (`shelf_linux`) is
  a target of its own: see "Big-endian forms of the little-endian targets".
- **Header flags.** The objects' processor variants (sh1 ... sh4a, the
  DSP variants and the `sh2a-or-sh*` variants glibc's own objects use)
  merge the way GNU ld's `sh_merge_bfd_arch` merges them. The output names
  the variant whose run set is the intersection of the inputs'. The table
  was read back from `sh4-linux-gnu-ld -r` on every pair. Objects that no
  processor runs are refused. mold writes 0 here.
- **Layout.** A non-PIE image loads at `0x400000`, and segments align to
  64 KiB (GNU ld's `shlelf_linux` defaults). `.eh_frame`'s `DW_EH_PE_absptr`
  pointers are 4 bytes in any ELFCLASS32 input.
- **ICF** compares the in-place addend through the relocation and ignores
  the 32-bit word each relocation overwrites.

The tests (`crates/bald/tests/sh4.rs`) link real sh4 glibc C programs with
bald as the compiler driver's linker and run them under `qemu-sh4`. They
cover static, dynamic, PIE, lazily and eagerly bound programs, and a shared
library with copy relocations, canonical PLT entries, callbacks and TLS.
Forced unwinding (`pthread_exit`) runs cleanup frames in both the library
and the executable, with the library linked by bald or by GNU ld. Every TLS
model runs in non-PIE, PIE, PIC and static images. There are also
`--gc-sections` with `--icf=all` and `--emit-relocs`, and a `-r` object
whose `.text` matches GNU ld's. The tests also check that the library's
dynamic relocations match GNU ld's and that the static image's `e_flags`
match GNU ld's. Debian ships no SH `g++`, so C++ programs are not linked.

## ppc64le ELF

**64-bit little-endian PowerPC, ELFv2 ABI** (`EM_PPC64`, e_flags ABI
version 2; `-m elf64lppc`) links static, dynamic and position-independent
executables, shared libraries and relocatable objects, and is inferred from
the inputs like the other targets. Big-endian ppc64 is the ELFv1 target
described in the next section; a little-endian object whose e_flags say
ELFv1 is refused by name.

- **TOC.** `.TOC.` (what r2 holds) is `.got` + 0x8000, and `.got[0]` holds
  it, as the psABI reserves. Input `.toc` sections are placed directly after
  `.got` (both RELRO), within the 16-bit reach of r2. `.got` is writable and
  sits with them even in a static link.
- **Calls.** A `bl` to a function of the same module enters its local entry
  point, from the definition's `STO_PPC64_LOCAL` bits, skipping the two
  instructions that derive r2 from r12; the bits are kept on the output's
  symbols. A call that leaves the module — an import, a preemptible export
  of a shared library, an IFUNC — goes through a stub that saves r2 at
  `24(r1)` and loads the target relative to r2, and the `nop` after the call
  becomes `ld r2, 24(r1)`. A call to an undefined weak function branches to
  itself (the guard around it never lets it run).
- **PLT.** `.plt` holds the stubs' shared `mtctr r12; bctr`, mold's
  lazy-binding resolver and one glink stub per entry; `DT_PPC64_GLINK`
  points 32 bytes before the first, where glibc looks, and the loader fills
  `.got.plt` (the psABI's `.plt`) itself. bald makes neither the
  `__tls_get_addr_opt` nor the local-entry PLT optimization GNU ld can, so
  `DT_PPC64_OPT` is 0, except that an image with a Power10 call through the
  PLT carries the multi-TOC bit (2), as GNU ld's does: glibc otherwise binds
  a call within one module to the callee's local entry, which skips setting
  up the r2 that Power10 code never holds. A PLT stub reads r2, so it is never a function's address: imports
  get no canonical PLT entry, and address references (the `.toc` pointers)
  take symbolic `R_PPC64_ADDR64` relocations, as GNU ld, lld and mold emit.
  Data a non-PIC access names directly is copy-relocated.
- **TLS** is variant 1 with PowerPC's biases (TP = block + 0x7000, DTP =
  block + 0x8000). Shared libraries keep general- and local-dynamic
  sequences (`DTPMOD64`/`DTPREL64`). Executables rewrite them as GNU ld and
  lld do, keyed on the `R_PPC64_TLSGD`/`R_PPC64_TLSLD`/`R_PPC64_TLS` marker
  relocations: general-dynamic to initial-exec for a variable another module
  may supply and to local-exec otherwise, local-dynamic and initial-exec to
  local-exec. The Power10 PC-relative forms (`GOT_TLSGD_PCREL34` and
  friends) are rewritten the same way. A section whose calls lack markers is
  left as compiled.
- **IFUNC** calls go through `.iplt` stubs of the PLT stubs' shape. An
  IFUNC's address is a third stub that finds its `.igot` slot through the
  link register alone (`mflr r0; bl tail; .quad slot - here`), so a pointer
  to it works from Power10 code and from other modules whatever their r2 —
  where GNU ld puts an `IRELATIVE` on every such pointer instead. `IRELATIVE`
  records stay in `.rela.dyn` in every dynamic link: glibc's ppc64 loader
  binds JMPREL lazily by index without reading it, so one there would never
  run.
- **Power10 code** (`-mcpu=power10`, `R_PPC64_REL24_NOTOC` calls with no TOC
  pointer and no `nop`) calls imports and IFUNCs through PC-relative twins of
  the PLT and `.iplt` stubs (`pld r12, slot@pcrel; mtctr r12; bctr`), which
  code for older processors never executes. It mixes with TOC code in one
  image through thunks, as in mold: a Power10 call to a function that uses
  the TOC enters its global entry with r12 set (`pla r12, f@pcrel; mtctr
  r12; bctr`), and a TOC call to a Power10 function that may clobber r2
  (local entry 1) saves r2 first (`std r2, 24(r1); b f`, the caller's `nop`
  restoring it).
- **Range-extension thunks** bridge `bl`s beyond ±32 MiB, planned with
  aarch64's thunk islands: a TOC caller's long branch goes through r2
  (`addis r12, r2, f@toc@ha; addi r12, r12, f@toc@l; mtctr r12; bctr`), a
  Power10 caller's through `pla`. A thunk that saves r2 for a Power10 callee
  is `std r2, 24(r1); b f` while its `b` reaches, and beyond that takes a
  second 16-byte slot to save r2 and reach through it, as mold's 24-byte
  thunks do; so does a `pla` thunk that would start four bytes before a
  64-byte boundary, which a prefixed instruction may not cross (a `nop`
  moves it past). So Power10 and TOC code mix across more than 32 MiB.
- **Relocations** cover what GCC and binutils emit for the medium and small
  code models: the 16-bit TOC, GOT, TP- and DTP-relative halves (`_LO`,
  `_HI`, `_HA`, `_DS`, `_HIGH*`), `REL24`/`REL14`, `REL16*`, `ADDR16*`,
  `ADDR32`/`ADDR64`, `REL32`/`REL64`, the inline-PLT markers, and the Power10
  34-bit `PCREL34`, `GOT_PCREL34`, `PLT_PCREL34`, `TPREL34` and `DTPREL34`.
  `.eh_frame` uses `REL32`/`ADDR64`/`REL64`. Anything else is refused by
  name, as are local-exec forms in a shared library and absolute forms
  against a shared library's function.
- **`-Os` register save/restore routines** (`_savegpr0_N`, `_restgpr0_N`,
  `_savegpr1_N`, `_restgpr1_N`, `_savefpr_N`, `_restfpr_N`, `_savevr_N`,
  `_restvr_N`), which the psABI makes the linker provide, come from a
  synthetic archive member offered to every ppc64 link and taken only if
  something names one of them.
- Default image base `0x10000000` and maximum page size 64 KiB, GNU ld's.
  `--gc-sections`, `--icf`, `-r`, `--emit-relocs` and static PIE work as
  elsewhere. `--emit-relocs` keeps the relocations of a rewritten TLS
  sequence as the compiler wrote them (GNU ld rewrites them too).
- **Not done:** GNU ld's `.toc` optimizations (turning an `addis`/`ld`
  through a `.toc` entry into `addis`/`addi`, and dropping unused entries)
  and lld's `pld` → `pla` relaxation, which mold does not do either; the
  `__tls_get_addr_opt` fast path; and multiple TOCs for a `.got` and `.toc`
  beyond the 64 KiB that small-model (`R_PPC64_TOC16_DS`) code can reach.

The tests link real glibc C and C++ programs with the cross GCC driving bald
and run them under `qemu-ppc64le`: static, PIE, non-PIE, lazily and eagerly
bound; shared libraries with every TLS model, loaded by a bald-linked
program; IFUNCs in static, PIE and lazily bound executables; C++ exceptions
thrown across a library; LD_PRELOAD interposition of a library's call to its
own export; copy relocations; `-Os` save/restore routines; `-r` output
relinked by both bald and GNU ld; GC plus ICF; Power10 programs, static and
dynamic, with PC-relative TLS rewritten in executables, and Power10 and TOC
code calling each other directly (under `qemu -cpu power10`); range
thunks, with the branch range shrunk so ordinary programs need them; and a
freestanding static PIE that relocates itself (the cross glibc has no
static-PIE startup to test with). The
symbolic dynamic relocations of each output match GNU ld's for the same
inputs.

## ppc64 ELF (big-endian, ELFv1)

**64-bit big-endian PowerPC, ELFv1 ABI** (`EM_PPC64` in a big-endian
ELFCLASS64 file, e_flags ABI version 1 or 0; `-m elf64ppc`, or inferred from
the inputs) links static and dynamic executables, PIE, shared libraries and
relocatable objects from glibc C and C++ code. It is the ppc64le target's
code generalized over byte order and ABI version — the relocation scan and
writer, TLS rewrites, call planning and thunks are shared and monomorphized
on the ABI, so the little-endian path is unchanged — plus what ELFv1 has of
its own, following mold's `arch-ppc64v1.cc` and GNU ld where mold says
nothing. Big-endian inputs are transcoded on the way in and every table
written big-endian, as for s390x.

- **Function descriptors.** A function symbol names its descriptor in
  `.opd` (code address, TOC pointer, environment word), and that is the
  value everything outside a call sees: function pointers and
  `R_PPC64_ADDR64`, GOT slots, `.symtab` and `.dynsym`, `e_entry` (the
  kernel reads the entry descriptor), and DT_INIT/DT_FINI, which name
  `_init`'s and `_fini`'s descriptors by default (never the sections). A
  `bl` to a function branches to the code the descriptor points at — the
  value of the descriptor's own `R_PPC64_ADDR64`, in whichever object
  defines it. mold discards the input `.opd` and synthesizes descriptors;
  bald keeps the compiler's, and when it reads an object it splits `.opd`
  into one section per descriptor (sharing the bytes, each with its slice of
  `.rela.opd`) and moves references to `.opd`'s section symbol onto the
  function at that descriptor. So garbage collection and ICF need no special
  case: a descriptor lives while its function is named and keeps only that
  function's code alive, and folded code keeps each function's descriptor,
  so their addresses stay distinct. The descriptor's `R_PPC64_TOC` is
  pointed at `.TOC.`, so it is relocated — and in a position-independent
  output given an `R_PPC64_RELATIVE`, like the code word — as any absolute
  reference is. A C++ object's COMDAT functions, whose descriptors clang
  puts in the object's ungrouped `.opd`, are resolved to one definition like
  any weak symbol. `DT_PPC64_OPD`/`DT_PPC64_OPDSZ` are not written; mold
  does not write them either, and glibc does not read them.
- **Calls and the PLT.** A call that leaves the module goes through a
  16-byte stub that saves r2 at `40(r1)` and points r11 at the callee's
  `.got.plt` slot (the psABI's `.plt`), then a shared tail loads the entry
  and the callee's TOC pointer from it; the caller's `nop` becomes
  `ld r2, 40(r1)`. `.got.plt` is one descriptor per import after a reserved
  one, and the loader copies the callee's descriptor into it when it binds
  (`R_PPC64_JMP_SLOT`). Lazy binding enters the glink stubs glibc points each
  slot at (`li r0, index; b resolver`, or `lis`/`ori` from index 0x8000 on,
  the strides glibc steps through), found 32 bytes past `DT_PPC64_GLINK`,
  and mold's resolver loads `_dl_runtime_resolve`'s descriptor and the link
  map from the reserved slot. No `DT_PPC64_OPT` is written, as GNU ld and
  mold write none for ELFv1.
- **IFUNC.** An IFUNC's address is its `.igot` descriptor slot, which an
  `R_PPC64_JMP_IREL` has the loader (or static startup, through
  `.rela.iplt`) fill with a copy of the descriptor the resolver returns;
  calls go through an `.iplt` stub of the PLT stubs' shape. The resolver's
  address is its own descriptor, which is what glibc calls. glibc does not
  hold `JMP_IREL` back behind the other records the way it holds back
  `IRELATIVE`, so bald writes them last in `.rela.dyn`, where a resolver
  that reads a relocated pointer finds it done. An IFUNC a library exports
  and also calls is bound inside the library, as on every target, and
  exported as a plain function whose value is that descriptor (GNU ld leaves
  it preemptible instead, so their dynamic relocations differ there).
- **TOC, TLS, relocations, thunks**: as in the ppc64le section — `.TOC.` is
  `.got` + 0x8000 with `.got[0]` holding it and `.toc` right after `.got`;
  TLS is variant 1 with the same biases, and executables rewrite general-
  and local-dynamic and initial-exec sequences to initial- and local-exec
  as GNU ld does (mold's ELFv1 port does not relax); the same 16-bit TOC,
  GOT, TP- and DTP-relative forms, `REL24`/`REL14`, `ADDR*`, `REL*`; TOC
  long-branch range-extension thunks. ELFv1 has no local entry points and
  no Power10 code: the PC-relative forms and `REL24_NOTOC` are refused by
  name.
- **`-Os` register save/restore routines** come from the same on-demand
  member as on ppc64le, with big-endian code.
- Default image base `0x10000000` and maximum page size 64 KiB, GNU ld's;
  e_flags says ELFv1. `--gc-sections`, `--icf`, `-r` (whose output GNU ld
  links), `--emit-relocs` and static PIE work.
- **Not done:** big-endian ELFv2 (musl's ABI) is refused by name. Objects
  from before binutils 2.20 that call through dot-symbols (`.foo`) to
  another module are not supported. `--gdb-index` and
  `--separate-debug-file` are refused as for every big-endian target, and
  GNU ld's `.toc`/`.opd` optimizations are not made.

The tests (`crates/bald/tests/ppc64be.rs`) link real glibc programs with the
powerpc64 cross GCC driving bald and run them under `qemu-ppc64`: static,
PIE and non-PIE, eagerly and lazily bound (every call through the resolver
with `LD_BIND_NOT`); the descriptor conventions of `e_entry`, function
symbols, DT_INIT and DT_FINI; a library with every TLS model, an IFUNC it
calls and exports, and function pointers compared across the boundary,
paired with GNU ld's libraries and executables in both directions and
statically, with matching symbolic dynamic relocations; IFUNCs in static,
PIE and lazily bound programs; `-Os` save/restore routines; `-r` output
relinked by both linkers; per-function GC and ICF; C++ exceptions (compiled
by clang, there being no big-endian g++ in the cross toolchain) within a
program, across a library and through GC and ICF; LD_PRELOAD interposition
of a library's call to its own export and a copy relocation; range thunks,
with the branch range shrunk; and a freestanding static PIE whose entry
descriptor the kernel relocates.

## s390x ELF (big-endian)

**s390x (IBM z/Architecture, 64-bit; `-m elf64_s390`, or inferred from
`EM_S390` inputs)** links static, static-PIE, dynamic, PIE and non-PIE
executables, shared libraries and `-r` objects from glibc C and C++ code,
following mold's `arch-s390x.cc`. It is bald's first big-endian target.

- **Byte order.** bald's parser and writers work on little-endian ELF. A
  big-endian input (object, archive member or shared library) is transcoded
  on the way in, as a 32-bit input is widened: the ELF, program and section
  headers, symbol and relocation tables, `.dynamic`, the version and hash
  tables, group and extended-index words and a compressed section's header
  are byte-swapped into the little-endian image the parser reads, and
  section contents keep the target's order. The readers that look into
  contents — `.eh_frame` framing and `pc_begin`, `.note.gnu.property` — read
  them big-endian. On the way out every structure bald synthesizes is
  written big-endian: the headers, `.symtab`, `.dynsym`, `.dynamic`,
  `.hash`/`.gnu.hash`, the version tables, `.rela.*` and `.relr.dyn`, the GOT,
  `.got.plt` and `.igot`, the PLT and IPLT code, notes, the rebuilt
  `.eh_frame` and `.eh_frame_hdr`, compression headers, `--emit-relocs`
  tables, linker-script `BYTE`/`SHORT`/`LONG`/`QUAD` data and all of `-r`
  output. Each writer byte-swaps the table it produced once, when the target
  is big-endian, so a little-endian link does no extra work. The
  transcoding costs about what a little-endian link's input phase does: an
  object read into memory is swapped where it lies, a mapped one is copied
  once, and a shared library, or an archive member being scanned for its
  symbols, gets an image of only the tables its reader looks at. An input of
  the other byte order than the link's is refused naming it; `-EB` is
  accepted for a big-endian target and `-EL` for a little-endian one, and
  the opposite one is refused.
- **Relocations**: every `R_390_*` mold applies — the absolute `8`, `12`,
  `16`, `20`, `32`, `64`, the PC-relative `PC16`, `PC32`, `PC64` and the
  halfword-scaled `PC12DBL`/`PC16DBL`/`PC24DBL`/`PC32DBL` and their `PLT`
  forms, `PLT32`/`PLT64`, the GOT forms `GOT12`/`16`/`20`/`32`/`64`,
  `GOTPLT*` (as GOT references, like mold), `GOTENT`, `GOTOFF*`, `PLTOFF*`,
  `GOTPC`, `GOTPCDBL`, and TLS: `TLS_GD32/64`, `TLS_GDCALL`, `TLS_LDM32/64`,
  `TLS_LDCALL`, `TLS_LDO32/64`, `TLS_IEENT`, `TLS_GOTIE12/20/32/64`,
  `TLS_IE32/64` (not in a position-independent output), `TLS_LE32/64` (not
  in a shared library) and the `TLS_LOAD` marker. Narrow absolute fields
  against anything that moves are refused in a PIC output, as is a
  PC-relative reference to a preemptible symbol from a shared library.
  `lgrl` through `R_390_GOTENT` of a symbol with a link-time PC-relative
  address becomes `larl`.
- **PLT and GOT.** mold's 48-byte PLT0 and 16-byte entries (`larl`/`lg`/
  `basr %r0`), lazy slots pointing at PLT0, which turns the entry's
  distance into the `.rela.plt` offset glibc's resolver reads. `.got` keeps
  the psABI's three reserved words with `_DYNAMIC` in the first, and
  `_GLOBAL_OFFSET_TABLE_` names it. `.got.plt[0]` is `_DYNAMIC` too. COPY
  relocations, canonical PLT entries, IFUNC (`larl`/`lg`/`br` IPLT stubs,
  `R_390_IRELATIVE`) and `--hash-style=sysv`, whose `.hash` words are eight
  bytes on s390x as glibc reads them.
- **TLS** is variant 2 (the thread pointer is the end of the block, as on
  x86-64). An executable relaxes general-dynamic to initial-exec for a
  thread-local the loader places and to local-exec otherwise, and
  local-dynamic to local-exec: the literal-pool word takes the GOT offset
  of the TP-offset slot or the TP offset itself, and the
  `brasl __tls_get_offset` becomes `lg %r2,0(%r2,%r12)` or a no-op (in a
  static link `__tls_get_offset` would abort). A shared library keeps both,
  with `R_390_TLS_DTPMOD`/`DTPOFF`, and initial-exec takes `TLS_TPOFF`.
- **Layout.** A non-PIE image loads at `0x1000000`, GNU ld's s390x base,
  and segments align to 4 KiB. Padding in code is `nopr` (`07 00`), which
  crti/crtn's `.init` and `.fini` pieces fall through.
- **Also**: `.eh_frame` (`R_390_PC32`/`PC64`/`64`) is rebuilt and
  `.eh_frame_hdr` built as on every target; `--gc-sections`, `--icf` (with
  s390x field masks), `--emit-relocs`, `--build-id`,
  `--compress-debug-sections` and `-r` work, and GNU ld links bald's `-r`
  output.
- Not done: `--gdb-index` and `--separate-debug-file` are refused for a
  big-endian target (their readers are little-endian), and the incremental
  relink paths are not taken for it (a full link runs instead);
  `--just-symbols` reads only little-endian files. `R_390_GOTPLTENT`, which
  mold does not apply either, is refused.

The tests (`crates/bald/tests/s390x.rs`) link real s390x glibc C and C++
programs with bald as the compiler driver's linker and run them under
`qemu-s390x`: static, static-PIE, non-PIE and PIE programs, eagerly and
lazily bound (every call through PLT0 with `LD_BIND_NOT`), a shared library
with TLS, IFUNC, a callback and data the program writes, both linked by
bald and paired with GNU ld's in each direction, dynamic relocations that
match GNU ld's, every TLS model statically, dynamically and in a library,
C++ exceptions across a library and through `--gc-sections`, `--icf=all`
and a big-endian `-r` object both linkers take back, and big-endian
linker-script data.

## m68k ELF (big-endian, 32-bit)

**Motorola 68000 family (m68k-linux-gnu; `-m m68kelf`, or inferred from
`EM_68K` inputs)** links static, dynamic, PIE and non-PIE executables,
shared libraries and `-r` objects, following mold's `arch-m68k.cc`. Inputs
are big-endian ELFCLASS32 with RELA relocations. They are byte-swapped and
widened on the way in, and every structure bald writes is written
big-endian, as on s390x (see below). `-EB` is accepted and `-EL` refused.

- **Relocations**: the psABI's whole static set, which comes in 32-, 16-
  and 8-bit triples: `R_68K_32/16/8`, `PC32/16/8`, `GOT32/16/8`
  (PC-relative; against `_GLOBAL_OFFSET_TABLE_` this is the GOT's own
  address, otherwise the symbol's slot, as GNU ld reads it — mold handles
  only the first), `GOT32O/16O/8O` (a slot's offset from the GOT),
  `PLT32/16/8`, `PLT32O/16O/8O` (a PLT entry's offset from the GOT, which
  mold refuses), and TLS: `TLS_GD*`, `TLS_LDM*`, `TLS_LDO*`, `TLS_IE*` and
  `TLS_LE*` (not in a shared library). Debug sections may use `R_68K_32` and
  `TLS_LDO32`. The 16- and 8-bit fields are range-checked as GNU ld checks
  them: an absolute field may hold a signed or an unsigned value, every
  other one is a signed displacement. (mold checks some of them unsigned,
  which refuses a local-exec offset below the thread pointer.) A narrow
  absolute field against anything that moves is refused in a PIC output,
  as is a PC-relative reference to a preemptible symbol from a shared
  library. Nothing is relaxed, as in mold and GNU ld.
- **GOT and PLT.** PIC code keeps `_GLOBAL_OFFSET_TABLE_`, the start of
  `.got`, in `%a5`. The PLT is mold's: an 18-byte PLT0 and 14-byte entries
  that put their `.rela.plt` byte offset in `%d0` and jump through their
  `.got.plt` slot with a PC-relative memory-indirect `jmp`, so one form
  serves executables, PIEs and shared libraries. (GNU ld's entries are 20
  bytes and push the offset; `objdump` labels PLT entries by GNU ld's
  layout.) `.got.plt` reserves three words (`&_DYNAMIC`, link map,
  resolver), and lazy slots point at PLT0, which pushes `%d0` and the link
  map for glibc's `_dl_runtime_resolve`. A non-PIE executable gives
  imported functions canonical PLT entries and copy-relocates imported
  data.
- **TLS** is variant 1 with PowerPC's biases, as glibc and mold place it:
  the thread pointer is 0x7000 past the start of the executable's TLS
  block, and DTP-relative offsets (`TLS_LDO*`, the offset half of a
  `tls_index`, `R_68K_TLS_DTPREL32`) are biased by 0x8000. Local-exec,
  initial-exec (`TLS_TPREL32`), general- and local-dynamic
  (`TLS_DTPMOD32`/`TLS_DTPREL32` pairs); a static executable keeps its
  general-dynamic accesses, and its GOT pairs name module 1. m68k has no TLS
  descriptors.
- **Not supported**: IFUNC. The psABI has no `IRELATIVE`, and mold refuses
  it too, so an `STT_GNU_IFUNC` symbol is refused by name. So is an
  absolute pointer in `.eh_frame` in a PIC output (GCC's m68k frames are
  PC-relative). `R_68K_GNU_VTINHERIT`/`VTENTRY` are refused.
- **Header flags.** m68k-linux-gnu code (68020 and up) says 0, which GNU
  ld treats as no particular variant: the output names the one variant the
  other inputs name (68000, CPU32 or a ColdFire ISA). Inputs naming two
  different variants are refused rather than given a guessed union. mold
  writes 0.
- **Layout.** A non-PIE image loads at `0x80000000` and segments align to
  8 KiB (GNU ld's and mold's `m68kelf` defaults). Padding in code is `nop`
  (`4e 71`).
- **Also**: `.eh_frame` (`R_68K_PC32`/`32`) is rebuilt and `.eh_frame_hdr`
  built; `--gc-sections`, `--icf` (every relocation replaces its whole
  field), `--emit-relocs`, `--build-id`, `--hash-style=sysv`,
  `-z pack-relative-relocs` and `--compress-debug-sections` (with an
  `Elf32_Chdr`, as on every ELFCLASS32 target) work. `--gdb-index` and
  `--separate-debug-file` are refused, as for every big-endian target.

The tests (`crates/bald/tests/m68k.rs`) link real m68k glibc C programs
with bald as the compiler driver's linker and run them under `qemu-m68k`:
static, dynamic, PIE, lazily and eagerly bound programs, and a shared
library (with 32- and 16-bit GOT offsets) with copy relocations, canonical
PLT entries, callbacks and TLS, linked by bald, GNU ld and mold and run in
every pairing. The library's dynamic relocations, dynamic symbols and TLS
segment match GNU ld's. Forced unwinding (`pthread_exit`) runs cleanup
frames in both the library and the executable. A library's call to its own
export is interposed by `LD_PRELOAD`, and not under `-Bsymbolic`. Every TLS
model runs in non-PIE, PIE, PIC (`-fPIC` and `-fpic`) and static images. An
assembly fixture checks every narrow, GOT-relative and PLT-relative form
against its 32-bit twin at run time, since GCC rarely emits them. There are
also `--gc-sections` with `--icf=all` and `--emit-relocs`, and a `-r`
object whose `.text` matches GNU ld's. Debian ships no m68k `g++`, so C++
programs are not linked.

## 32-bit PowerPC ELF (big-endian)

**32-bit PowerPC (powerpc-linux-gnu, the SysV "secure PLT" ABI;
`-m elf32ppclinux` or `-m elf32ppc`, or inferred from `EM_PPC` inputs)**
links static, dynamic, PIE and non-PIE executables, shared libraries and
`-r` objects from glibc C code, following mold's `arch-ppc32.cc`. Inputs
are big-endian ELFCLASS32 with RELA relocations; they are byte-swapped and
widened on the way in, and every structure bald writes is written
big-endian, as on s390x (see below). `-EB` is accepted and `-EL` refused.
`--secure-plt`, which GCC passes, is accepted because it is the PLT bald
writes; `--bss-plt` is refused by name.

- **Relocations**: every `R_PPC_*` mold applies, and the few it does not
  that are as simple: `ADDR32`/`UADDR32`, `ADDR16` and its `_LO`/`_HI`/`_HA`
  halves, `UADDR16`, `ADDR24`, `ADDR14*`, `ADDR30`, the PC-relative `REL32`,
  `REL24`, `REL14*`, `REL16*`, the calls `PLTREL24` and `LOCAL24PC`,
  `PLTREL32`, the GOT forms `GOT16*`, the inline-PLT forms `PLT16_LO/HI/HA`
  and `PLT32` (`-mlongcall`, `-fno-plt`; the `PLTSEQ`/`PLTCALL` markers),
  and TLS: `GOT_TLSGD16*`, `GOT_TLSLD16*`, `GOT_TPREL16*`, `TPREL16*` (not
  in a shared library), `DTPREL16*`, `DTPREL32` and the `TLS`/`TLSGD`/
  `TLSLD` markers. Debug sections may use `ADDR32` and `DTPREL32`. Halves
  and branches are range-checked where their field is the whole value.
  A narrow absolute field against anything that moves is refused in a PIC
  output, as is a PC-relative reference to a preemptible symbol from a
  shared library.
- **PIC code and `.got2`.** `-fpic` code keeps `_GLOBAL_OFFSET_TABLE_` (the
  start of `.got`) in r30 and reaches GOT slots with 16-bit offsets.
  `-fPIC` code instead keeps a per-object `.got2` table of `R_PPC_ADDR32`
  words and points r30 into it; those words are ordinary absolute data
  (base-relative or symbolic dynamic relocations), and `.got2` joins
  `.got` in RELRO, as in GNU ld. An inline PLT call's slot is relative to
  r30 the way GNU ld decides it: to the object's `.got2` plus the addend
  when the addend says `-fPIC` (≥ 0x8000), to `_GLOBAL_OFFSET_TABLE_` in
  other PIC output, and absolute otherwise; the slot is a GOT slot, eagerly
  bound, as in mold. A PIE's (and any executable's) `.got2` words take
  symbolic relocations rather than copies or canonical PLT entries, as GNU
  ld and mold give them; only non-PIC half-address references copy data or
  make a function's PLT entry its address.
- **PLT and GOT.** mold's secure PLT: a 64-byte header and 36-byte entries
  of executable code that find themselves with `bcl 20,31` and load their
  `.got.plt` slot, so no entry depends on the caller's r30 — a
  `PLTREL24`'s addend, which says where r30 points for GNU ld's per-object
  call stubs, is not needed (mold ignores it too). `.got.plt` holds
  `_DYNAMIC`, the loader's resolver and link-map words, then the slots,
  which point at the header until bound; `DT_PPC_GOT` names `.got.plt` and
  `DT_PLTGOT` its first slot, which glibc rebases. A call reaches the PLT
  entry directly; mold instead routes every PLT call through a thunk of
  the same code. `.got` reserves one word holding `_DYNAMIC` (glibc's
  static-PIE start-up reads it at `_GLOBAL_OFFSET_TABLE_[0]`). IFUNC stubs
  are PLT-entry-shaped (36 bytes) and their `R_PPC_IRELATIVE` records ride
  in `.rela.dyn`, since glibc's ppc32 loader binds nothing in `JMPREL`
  lazily. `_SDA_BASE_`, which glibc's `crt1.o` names, is `.sdata` + 0x8000
  (GNU ld's), or 0 without `.sdata` (mold's).
- **Range extension.** A `bl` reaches ±32 MiB; a call farther away,
  including one to a PLT entry, goes through a 32-byte position-independent
  thunk (mold's, without its padding) planned by the same thunk layout the
  other RISC targets use.
- **TLS** is variant 1 with PowerPC's biases (the thread pointer, r2, is
  0x7000 past the executable's TLS block; DTP-relative offsets are biased
  by 0x8000). Like mold, bald rewrites no TLS sequence: general- and
  local-dynamic accesses keep their `__tls_get_addr` calls (libc.a provides
  it for static links, where the `tls_index` pairs name module 1), and
  initial-exec reads the TP offset from a GOT slot. A shared library gets
  `R_PPC_DTPMOD32`/`DTPREL32` and `TPREL32` records.
- **Object attributes.** GCC stamps every object with its floating-point,
  vector and small-struct-return ABIs in `.gnu.attributes`. bald merges
  them into one section as GNU ld does — an unset ABI agrees with any other
  — and refuses inputs that name different ones (hard- and soft-float code
  pass doubles in different registers). mold concatenates them.
- **Unwinding.** `.eh_frame` (`R_PPC_REL32`, and `R_PPC_ADDR32` for a
  non-PIC CIE's personality routine, which gets a canonical PLT entry when
  imported) is rebuilt and `.eh_frame_hdr` built.
- **Layout.** A non-PIE image loads at `0x10000000` and segments align to
  64 KiB, as GNU ld's `elf32ppclinux`. Padding in code is `nop`.
- **Also**: `--gc-sections`, `--icf` (branch fields keep their opcode and
  AA/LK bits), `--emit-relocs`, `--build-id`, `--hash-style`,
  `-z pack-relative-relocs`, `-z now`/`lazy`, `--compress-debug-sections`
  and `-r` work, and GNU ld links bald's `-r` output. `--gdb-index` and
  `--separate-debug-file` are refused, as for every big-endian target.
- **Not supported**: the BSS PLT (`-mbss-plt` code, whose PIC sequences
  call a `blrl` the linker would put at `_GLOBAL_OFFSET_TABLE_ - 4`, is
  refused by name, as `--bss-plt` is), small-data addressing
  (`R_PPC_SDAREL16`, `-msdata`), `SECTOFF*`, `GOT_DTPREL16*` and the
  embedded (`R_PPC_EMB_*`) relocations — none of which mold applies either.

The tests (`crates/bald/tests/ppc32.rs`) link real powerpc glibc C
programs with bald as the compiler driver's linker and run them under
`qemu-ppc`: static, non-PIE and PIE programs, eagerly and lazily bound
(every call through the PLT header with `LD_BIND_NOT`), shared libraries
built `-fpic` and `-fPIC` with TLS, IFUNC, callbacks and data the program
writes, each linker's library under the other's program, dynamic
relocations and symbols that match GNU ld's (and relocations that match
mold's), every TLS model in static, non-PIE, PIE and library images,
inline PLT calls, IFUNC in a static link, calls across 40 MiB of code
through thunks, forced unwinding (`pthread_exit`) through a library's and
the executable's cleanup frames with and without `--gc-sections`,
`--icf=all` and `--emit-relocs`, and a big-endian `-r` object both linkers
take back. Debian ships no powerpc `g++`, and the sysroot no `rcrt1.o`, so
C++ programs and static PIEs are not linked there.
## SPARC V9 ELF (sparc64, big-endian)

**SPARC V9 (sparc64-linux-gnu; `-m elf64_sparc`, or inferred from
`EM_SPARCV9` inputs)** links static, dynamic, PIE and non-PIE executables,
shared libraries and `-r` objects from glibc C and C++ code, following
mold's `arch-sparc64.cc`. Inputs are big-endian ELFCLASS64 with RELA
relocations; they are byte-swapped on the way in and every structure bald
writes is written big-endian, as on s390x. `-EB` is accepted and `-EL`
refused.

- **Relocations**: every `R_SPARC_*` mold applies. The absolute data and
  field forms `8`, `16`, `32`, `64`, the unaligned `UA16`/`UA32`/`UA64`,
  `5`/`6`/`7`/`10`/`11`/`13`/`22` and `REGISTER`; the `sethi`/`or` pieces
  `HI22`, `LO10`, `HH22`/`HM10`/`LM22`, `H44`/`M44`/`L44`, `HIX22`/`LOX10`,
  and `OLO10`, whose second addend rides in the upper 24 bits of `r_info`'s
  type word (the scan and writer read the type from its low byte, and `-r`
  and `--emit-relocs` copy the word through); the PC-relative `DISP8`–
  `DISP64`, `PC10`/`PC22`, `PC_HH22`/`PC_HM10`/`PC_LM22` and the branch
  displacements `WDISP16`/`19`/`22`/`30`; the PLT forms `WPLT30`,
  `PLT32`/`PLT64`, `HIPLT22`/`LOPLT10` and `PCPLT10`/`22`/`32`; the GOT forms
  `GOT10`/`13`/`22`, `GOTDATA_HIX22`/`LOX10` and `GOTDATA_OP_HIX22`/`LOX10`/
  `OP`; `SIZE32`; and TLS (below). A narrow absolute field against anything
  that moves is refused in a PIC output, as is a PC-relative reference to a
  preemptible symbol from a shared library. Two differ from mold on
  purpose: `WDISP16` places its 16-bit displacement in bits 21:20 and 13:0
  of the word as GNU ld and the ISA do (mold's field is wrong), and the
  narrow absolute fields accept a value that fits signed or unsigned, GNU
  ld's rule. `SIZE32` is the symbol's size, as mold computes it (GNU ld
  writes its address). A `GOTDATA_OP` load of a symbol that is neither
  imported nor preemptible becomes arithmetic, as mold relaxes it: an `add`
  to the GOT pointer for an address, a `mov` for an absolute value.
- **PLT.** SPARC has no `.got.plt`: `.plt` is writable code the loader
  rewrites, 256-byte aligned, and DT_PLTGOT names it. Its first four
  32-byte entries are the loader's (it writes its lazy resolver there at
  start-up) and are left zero. A small entry is `sethi (. - .PLT0), %g1;
  ba,a %xcc, .PLT1` and six `nop`s its `JMP_SLOT` points at, which binding
  overwrites with a jump. Past 1 MiB of `.plt` (32764 entries), where the
  branch to `.PLT1` would not reach, entries are mold's large form: blocks
  of 160 24-byte stubs followed by their 160 data words, each stub loading
  its word (the loader's distance from the stub's `call` to the target;
  initially to `.PLT0`) with its `JMP_SLOT` naming the word and minus the
  `call`'s address as the addend. Canonical PLT entries and COPY
  relocations serve a non-PIE executable's imports.
- **Dynamic relocations** leave their places zero: glibc's SPARC loader
  adds a place's contents to the record's addend, so a link-time value
  there would count twice. `--no-apply-dynamic-relocs` is the default and
  `--apply-dynamic-relocs` is refused, as in mold. `.got[0]` holds
  `_DYNAMIC`, as GNU ld writes it. `.got` is writable and placed with the
  data even in a static image: PIC code reaches it with a `sethi`/`add` of
  its distance from the PC, which `sethi` zero-extends, so it must lie
  above the code.
- **IFUNC.** SPARC has no PC-relative load, so an IFUNC's 16-byte canonical
  `.iplt` stub saves `%o7` and calls a body placed after all the stubs,
  which finds its `.igot` slot with mold's `call . + 8` sequence and jumps
  through it. The `R_SPARC_IRELATIVE` records go in `.rela.iplt` in a
  static image and in `.rela.dyn` otherwise, as mold places them (glibc's
  loader rewrites `.plt` whenever JMPREL is present).
- **TLS** is variant 2 (`%g7` is the end of the block). An executable
  relaxes general-dynamic to initial-exec for a thread-local the loader
  places and to local-exec otherwise, and local-dynamic to local-exec, with
  mold's rewrites: the `add` of the GOT offset becomes an `ldx` of the TP
  offset or an `add %g7`, and a relaxed `call __tls_get_addr` becomes a
  `nop`, or, for initial-exec, takes the instruction from its delay slot
  while the delay slot adds `%g7` (a section's relocations are applied
  backwards, as mold does, so that instruction is final by then). A shared
  library keeps both, with `R_SPARC_TLS_DTPMOD64`/`DTPOFF64` and
  `TLS_TPOFF64` for initial-exec, and a kept call reaches `__tls_get_addr`,
  which its relocation does not name, through that function's PLT entry.
- **Layout.** A non-PIE image loads at `0x100000`, GNU ld's base, and
  segments align to 8 KiB, the only page size SPARC Linux runs and mold's
  choice (GNU ld aligns to 1 MiB; `-z max-page-size=0x100000` asks for
  that). Padding in code is `nop`. The header flags take the strictest
  memory model of the regular objects (TSO before PSO before RMO) and the
  union of their UltraSPARC/HAL extension bits, as GNU ld merges them;
  mixing UltraSPARC and HAL code is refused. GCC's SPARC driver passes
  `-relax`, which bald reads as `--relax`.
- **Also**: `.eh_frame` (`R_SPARC_DISP32`/`DISP64`/`64`/`UA64`/`32`/`UA32`)
  is rebuilt and `.eh_frame_hdr` built; `--gc-sections`, `--icf` (with
  SPARC field masks), `--emit-relocs`, `--build-id`, `--hash-style` and
  `--compress-debug-sections` work, and GNU ld links bald's `-r` output.
  `--gdb-index` and `--separate-debug-file` are refused, as for every
  big-endian target.
- **Not done**: glibc ships no `rcrt1.o` for sparc64, so there is no static
  PIE to link or test. Undefined `STT_SPARC_REGISTER` symbols (crt1.o's
  `__thread_self`) go to `.dynsym` as undefined symbols the loader ignores,
  as GNU ld's do, but with value 0 rather than the register number, and
  without GNU ld's `DT_SPARC_REGISTER` entries, which nothing reads; mold
  writes neither. A `R_SPARC_64` pointer at an
  unaligned address in a PIC image gets an ordinary `R_SPARC_64` or
  `R_SPARC_RELATIVE`, as in mold, where GNU ld writes `R_SPARC_UA64`.

The tests (`crates/bald/tests/sparc64.rs`) link real sparc64 glibc C
programs with bald as the compiler driver's linker and run them under
`qemu-sparc64`: static, non-PIE and PIE programs, eagerly and lazily bound
(every call through the loader's resolver with `LD_BIND_NOT`), a shared
library with TLS, IFUNC, a callback and copy-relocated data, paired with
GNU ld's in each direction, whose symbolic dynamic relocations match GNU
ld's; a library's call to its own export interposed by `LD_PRELOAD`; every
TLS model statically, dynamically and in a library; IFUNC in static,
non-PIE and PIE programs; a PLT of 33,000 imports, past the small entries,
bound lazily and eagerly and taken by address; an assembly fixture that
checks every relocation form at run time (GNU ld fails its `SIZE32` check
and mold its `WDISP16` one); `-m elf64_sparc`, the header-flag merge and the
refused options. Debian ships no sparc64 `g++`, so the C++ test builds
with `clang++ --target=sparc64-linux-gnu` against the sysroot's
`libstdc++.so.6` where that works: exceptions across a library and through
`--gc-sections`, `--icf=all` and a big-endian `-r` object both linkers take
back.

## Big-endian forms of the little-endian targets

**aarch64_be, armeb, big-endian RV64 and RV32, and sh4eb** (mold's ARM64BE,
ARM32BE, RV64BE, RV32BE and SH4BE) are linked as their little-endian
namesakes are, with everything those sections above describe — static,
static-PIE, dynamic and PIE executables, shared libraries, `-r`,
`--emit-relocs`, `--gc-sections`, ICF, PLT/GOT, copy relocations,
IFUNC/IRELATIVE (not on SH-4, which has none), every TLS model and its
relaxations, aarch64 veneers and ARM thunks, `.eh_frame` and its header,
merged `.ARM.attributes` and `.riscv.attributes` — in the other byte order.
They share machine numbers with the little-endian targets, so the target is
the input's machine *and* byte order (`EI_DATA`): each is an `Arch` of its
own, a link of objects in both orders is refused naming the odd one, and the
emulations `aarch64linuxb`/`aarch64elfb`, `armelfb_linux_eabi`/`armelfb`,
`elf64briscv`/`elf32briscv` (and GNU ld's `_lp64`/`_ilp32` float-ABI
spellings) and `shelf_linux`/`shelf` are accepted for them — and, like every
emulation, refused for a link whose inputs are in the other order. `-EB` is
accepted and `-EL` refused.

- **Input.** Big-endian objects, archive members and shared libraries are
  transcoded into bald's little-endian tables on the way in, as for s390x;
  section contents keep the target's order. ARM's REL addends are decoded
  from big-endian fields (a 32-bit Thumb-2 instruction being two big-endian
  halfwords), and so are SH-4's in-place addends.
- **Instructions and data.** Each byte order has its own monomorphized
  relocation loop, so the little-endian targets' loops are unchanged.
  AArch64 and RISC-V instructions are little-endian in either order, so only
  the data relocations (`ABS`/`PREL` and RISC-V's word, `ADD`/`SUB`/`SET`
  and `32_PCREL` forms) write big-endian fields; linker-made code (PLT,
  IPLT stubs, veneers) and padding stay little-endian. SH-4 code is
  big-endian like its data, PLT and `nop` padding included.
- **BE8.** Big-endian ARM objects are BE32: their code is big-endian. A final
  link makes the image BE8 — code little-endian, data big-endian, what
  ARMv6 and later run — as mold does: relocations are applied in BE32 order,
  then every `$a` run (32-bit words) and `$t` run (halfwords) of an input
  section is turned around, while `$d` runs (literal pools) are left alone;
  the header says `EF_ARM_BE8`. Code bald writes itself (PLT, IFUNC stubs,
  thunks, `nop` padding) is little-endian to begin with, with big-endian
  literal words. `.ARM.exidx` is data, big-endian. As in mold, the image
  must be asked for with `--be8` (what compiler drivers pass for ARMv7);
  BE32 images (`--be32`, or neither option) are refused by name. A `-r`
  output stays BE32, without the flag, and its REL addends are re-encoded
  into big-endian fields.
- **Dynamic tables.** Everything the target's dynamic tables hold is
  written big-endian; on armeb (REL) the addends the loader reads from the
  relocated places are too, from the GOT and IFUNC writers as from the
  dynamic writer, so neither can undo the other.
- **Layout.** As for the little-endian namesakes.
- `--gdb-index` and `--separate-debug-file` are refused, as for every
  big-endian target.

There is no big-endian glibc on the host, so the tests
(`crates/bald/tests/big_endian_variants.rs`) link freestanding programs
whose start code applies the image's own RELATIVE/RELR/IRELATIVE records,
sets up the TLS block and thread pointer and supplies `__tls_get_addr`,
then checks data words of every width, function pointers, every TLS model,
IFUNC, ARM/Thumb interworking and thunks, and ARM TLS descriptors. Each is
also linked from its little-endian twin — the same sources compiled for the
little-endian target — and the two images must be one image in two byte
orders: the same sections, segments, symbols, relocation records, notes,
version tables, unwind tables and disassembly, and the same value in every
data object and table word. The aarch64_be, armeb (BE8) and sh4eb programs
and all the twins run under qemu, statically, as static PIEs (with and
without RELR), under `--gc-sections --icf=all` and `--emit-relocs`, from a
`-r` object (which GNU ld relinks too), and through veneers and thunks;
big-endian RISC-V has no qemu, and is checked through its twin, which runs.
Shared libraries and the executables and PIEs that use them are compared
with mold's (and GNU ld's where the host's binutils link that target) and
with their twins.

## WebAssembly

**Experimental wasm32/wasm64 WebAssembly** support is available through
`bald --wasm`, `bald -m wasm32`, `bald -m wasm64`, or the standalone `bald-wasm`
binary. The backend supports static C/C++ and Rust links, full/ThinLTO, shared
memory, per-thread TLS, relocatable output, shared libraries and PIE main executables, with WASI and Emscripten
acceptance programs.
Toolchain integrators can use `scripts/package-wasm-toolchain.py` to build
an installation with the selected SDK's WebAssembly LTO runtime included; the
package supports Clang's normal linker-path selection and relocation as a unit.
See [the WebAssembly backend documentation](../crates/bald-wasm/README.md) for
commands, tests, and remaining parity gaps.
