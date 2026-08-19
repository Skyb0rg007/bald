# bald

A linker built to be the fastest in the world. Correct first, then fast —
in that order of proof, the reverse order of design effort.

## Status

Links real C, C++ (exceptions included), and Rust programs the stock
toolchains produce — `gcc hello.c` works with zero flags. Static
(musl/glibc), dynamic (against libc.so, libstdc++.so, your own .so),
position-independent (PIE, the modern default), and shared libraries
(`-shared`, exported dynsym + DT_SONAME, dlopen-able). ELF x86-64.

Also links **Mach-O** for macOS — arm64 (Apple Silicon) and x86-64 —
producing executables, dylibs (`-dylib`), and dynamic executables that
import from dylibs, with stubs/GOT and non-lazy binds, `__unwind_info`
for C++ exceptions, and an ad-hoc `LC_CODE_SIGNATURE` (required to run on
arm64). Universal ("fat") inputs are unwrapped to this target's slice, so
an SDK library like the five-slice `libclang_rt.osx.a` links the way the
real linker takes it. The symbol table carries what ld64's does — the
synthesized `__mh_execute_header`/`__mh_dylib_header`, local functions and
local data, minus the assembler's `L`/`l` temporaries — so a backtrace
through a `static` function resolves to its own name instead of the
nearest preceding global. Verified structurally with the LLVM binutils and
differentially against `ld64.lld`, both for the instruction stream and,
separately, for the symbol table.

Speed, on the 2000-object Mach-O corpus (M4, 4 performance + 6 efficiency
cores), COLD links with the cache off: bald 11.8 ms against `ld64.lld`'s
46.9 ms and Apple's `ld` 48.2 ms — **3.7x**. A warm relink of unchanged
inputs takes 2.7 ms, but that is the null-link fast path and not a link, so
it is reported apart from the comparison rather than inside it. The worker
pool is sized to the machine's PERFORMANCE cores on Apple silicon: these
links are dominated by opening input files, which stops scaling at about
four threads, and giving the efficiency cores a worker each cost 18-30%.

`--icf=all` folds identical code here too, which takes more than it does
on ELF: clang gives a translation unit ONE `__text`, so the sections are
first cut into per-function atoms at their symbols (legal under
`MH_SUBSECTIONS_VIA_SYMBOLS`) and folding runs over those. Equality is
exact content — Mach-O keeps the addend in the field, so equivalent atoms
have identical bytes — plus a fixpoint over what the relocations resolve
to, so mutually-recursive functions fold together. Content, relocation
metadata and undefined-symbol names are compared exactly; local targets
are compared by a 64-bit class hash, the assumption every production ICF
makes. At scale it is worth a great deal on the shape C++ actually has:
24 translation units of template clones fold `__text` 189,904 -> 69,400
bytes (**-63%**). It is not free — on a 48-TU link folding costs about 29%
more link time (4.17 -> 5.40 ms cold), which is the trade the flag exists
to offer. `--icf=safe` folds nothing on Mach-O and says so by leaving
the output byte-identical: safe mode means "provably
address-insignificant", and Mach-O carries no `SHT_LLVM_ADDRSIG`
equivalent to prove it by. Checked on **both arm64 and x86-64** by linking
random multi-TU programs twice — with and without folding — and RUNNING
both (x86-64 through Rosetta), since ld64 folds a different set and cannot
serve as the oracle; half the programs throw and catch across folded code,
which is where the unwind tables get their say.

**Windows PE/COFF** support is in progress (x86-64 and **ARM64**). It reads COFF objects
and import libraries and writes a loadable PE32+ executable: section
merging into `.text`/`.rdata`/`.data`, symbol resolution, the AMD64
relocations (REL32/ADDR64/ADDR32NB), and `.reloc` base relocations for
ASLR. Programs that call the Windows API link against import libraries
(`.lib`): bald parses their short-import records and synthesizes the import
directory, ILT/IAT and hint/name table (`.idata`), resolving `__imp_`
references to IAT slots and bare imports to jump thunks. Multi-object links
resolve across objects, **COMDAT** sections are deduplicated (inline
functions / vtables / templates, with associative `.pdata`/`.xdata`), and
**static archives** are extracted lazily by a reachability fixpoint — only
referenced members are pulled. Executable padding is int3-filled. The
resolved instruction graph and relevant PE directories agree with `lld-link`
across imports, common/weak symbols, COMDAT dedup, and static-library
extraction (the complete image is not byte-identical because section layout
intentionally differs). The **exception directory** (`.pdata`) is
registered and sorted so SEH / C++ unwinding works, and **DLLs** build with
`-shared`: `/EXPORT:` directives from `.drectve` (i.e.
`__declspec(dllexport)`) are gathered into a synthesized export table
(`.edata`) with the IMAGE_FILE_DLL flag. The TLS data directory is wired to
`_tls_used` when present (for `__declspec(thread)` data), and
`--subsystem console|windows` selects the subsystem. The **ARM64** target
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
work.

- Zero-copy mmap parsing, rayon-parallel throughout
- Fused parallel copy + relocate into the output mmap
- GOTPCREL relaxation (psABI `mov`→`lea`, `call *`→direct) with real GOT
  fallback; large code model (`-mcmodel=large`) via the 64-bit GOT-relative
  relocations (GOTPC64/GOTOFF64/GOT64/PLTOFF64)
- Archives (GNU + thin) with lazy extraction via a reachability fixpoint —
  circular archive deps link without `--start-group`
- `-L`/`-l` library search
- TLS (LE/IE, and GD/LD relaxed to LE) with PT_TLS
- COMDAT group deduplication (C++ vague linkage)
- Weak / common / duplicate / undefined symbol semantics with batch
  diagnostics
- **Performance**: on the 4-core reference container bald leads **wild**
  (the previous fastest) on **every workload**, measured interleaved:
  2000 objects 2.02×, musl static 1.68×, C++ -g 1.40×, and the
  ~110 MB mold self-link 1.06× (1.03× with `-ffunction-sections`) —
  plus **1.32× single-threaded** on that largest link, where
  instruction-bound runners track work volume. On a **32-thread
  desktop host** (i9-14900K) the split is sharper and not all in
  bald's favour: musl static **1.76×**, 2000 objects **1.63×**, C++ -g
  **1.54×**, but the mold self-link is a **loss** — wild 1.23× (1.36×
  with `-ffunction-sections`). bald still does ~27% less work there
  (it wins single-threaded) and loses on parallel scaling: it saturates
  around 3× where wild reaches 6.25×. Round 99 in BENCHMARKS.md has the
  diagnosis, what closed the gap from 1.6× to 1.23×, and what is left.
  mold, lld, gold and bfd trail further on every host measured
  (BENCHMARKS.md has the full history, methodology, and the
  harness-trap ledger that keeps these numbers honest). In the edit-compile-link loop bald is in a
  different class: a cached repeat of the mold link is **2.8 ms** vs
  a ~60 ms wild relink (~21×), and one-object edits patch in place
  in ~3-12 ms (see incremental relinking below). Release builds use the committed PGO profile
  (`scripts/build-pgo.sh`; trained on the benchmark suite): another
  ~13% fewer instructions on small static links and ~2% on the largest,
  with wall-clock minimums improved on every workload. Resolution, layout, gc, symbol-table and
  build-id work are all rayon-parallel; `--stats` prints per-phase wall
  times. ELF links select their pool automatically from the cheap
  pre-expansion workload shape: small byte-light links stay at four workers,
  thousands of ultra-tiny objects are capped at eight, and validated moderate
  or archive-heavy shapes use precreated `4 -> 8` or `4 -> 12` pools. Other
  shapes retain the physical-core default rather than using every hardware
  thread — on a 32-thread host that is worth 16-28% on every measured
  workload, because an idle rayon worker spins and yields around serial
  stretches. No routing flag is required. `--threads=N` / `--no-threads` and
  `RAYON_NUM_THREADS` remain authoritative for the post-expansion pool. On
  very wide explicit links with at least 512 inputs, input opening and parsing
  use a fresh pool capped at 24 workers (eight for ultra-tiny inputs) before
  the requested width is restored for resolution, layout, and output. **Warm relinks** — same or mostly-unchanged inputs, the shape
  of every edit-compile-link loop — additionally reuse the previous
  link's parse-derived tables (name hashes, COMDAT signatures, section
  name lengths, gc edge lists) from a validated cache beside the output
  (`<output>.bald-cache`, `BALD_CACHE=0` to disable): ~27% fewer
  instructions and ~12-15% less wall than a cold link, with byte-identical
  output. Every cached table is revalidated per file (size, mtime_ns,
  and content probes over the symbol and section-name tables) — stricter
  than the mtime-only rules of the build system invoking the linker.
  The cache also works ACROSS outputs: point several links of a
  test-suite build at one file (`BALD_CACHE=/path/shared.cache`) and
  sibling binaries sharing most inputs get their parse tables served
  (~14% wall at mold scale per sibling, byte-identical, safe under
  concurrent links — a racing or stale cache degrades to a full link,
  never a wrong output).
  `--icf=all|safe` folds identical executable sections (C++ template
  clones across TUs): partition refinement over relocation-masked
  content, exact verification within final classes (a hash collision
  can cost a fold, never correctness), duplicate FDEs dropped, one
  representative address. `safe` honors SHT_LLVM_ADDRSIG so
  function-pointer identity survives (objects without the table are
  left alone, matching lld); `all` folds every identical body — the
  mold self-link folds 24k sections, −18% text; x86-64 and aarch64. Off by default and
  byte-invisible when off.
  Stated trust boundary (shared with every mtime-based tool, make and
  ninja included): a file rewritten with identical size AND identical
  nanosecond mtime but different bytes is indistinguishable by stat and
  will be trusted; timestamp churn with unchanged bytes, the case that
  actually happens, is caught by content re-verification. Corruption of
  the cache itself is harmless by construction — it is an untrusted
  accelerator, and every corruption at worst forces a full relink
  (test-enforced, including truncations and bit flips).
- **Incremental relinking** — with the invariant that a fast path is
  taken only when the result is byte-identical to a full relink:
  - *Null links.* When nothing changed — including inputs whose
    timestamps churned but whose bytes are identical (touched headers,
    rebuilds that reproduce the same objects) — the link validates the
    stored proof (a command-line hash, every opened file's identity,
    every library-search probe that found nothing, the output's own
    stat) and stops: **~4-8 ms** where a full relink of the ~700-file
    mold link costs ~90 ms, and ~20× faster than wild on the same
    repeat-link. `BALD_NULL=0` disables.
    On automatically routed workloads, repeated warm invocations also reuse
    the retained post-expansion worker pool for this proof and avoid creating
    an unused bootstrap pool; a full link automatically resets that choice.
  - *Shape-preserving patches.* A changed object with an identical
    section table, symbol table, relocations, and merge/eh-frame
    content — an edit that moves no addresses — is patched into the
    existing output in place: new section bytes are copied into their
    recorded slots, the previously-applied bytes are restored over
    every relocation window, and a content-hash build-id is recomputed.
    One object changed in the mold link relinks in **~10 ms**, and the
    result is provably (and test-enforced) bit-identical to a scratch
    full link. Bounded multi-object rebuilds use one combined patch plan too;
    larger batches fall back early once a full link is cheaper. Anything that
    could move an address — size drift, symbol
    or relocation changes, merge-string edits — falls back to the full
    link. This path covers both x86-64 and AArch64 ELF objects; the cached
    architecture is part of the proof, so changing targets can never reuse
    a patch plan. `BALD_PATCH=0` disables.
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
    fields; instruction encodings stay on the conservative route. Costs
    ~48% file size in holes; zero wall time.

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
- `__start_SECNAME`/`__stop_SECNAME` encapsulation symbols (GC-aware)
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
- **`--start-lib`/`--end-lib`**: objects that join the link only if they
  resolve something, exactly as archive members do — how rustc hands rlib
  objects to lld, and outranked by `--whole-archive` as it should be
- **`--symbol-ordering-file`** puts the sections defining the listed symbols
  first in their output section, in that order — the layout control a
  profile-driven build uses to pack the hot functions together (bald's order
  matches lld's on the same file), with `--warn-symbol-ordering` reporting a
  name nothing defines
- **The lld/mold side of the command line too**: `--print-icf-sections`
  (what folded into what, in lld's shape) and `--keep-unique` (a section
  that must keep its own address), `--no-rosegment` (read-only data shares
  the executable segment — two LOAD segments instead of four),
  `--spare-program-headers=N` (PT_NULL entries a post-link tool can fill),
  and the LTO/diagnostic spellings accepted because they describe what bald
  already does. What it cannot do — `--time-trace`, `--reproduce`,
  `--why-extract`, `--shuffle-sections`, `--separate-debug-file` — is
  refused by name
- **No ld option is met with "unknown flag" and no explanation.** Every
  option GNU ld documents is either implemented, accepted because it
  describes what bald already does (and named in the source where it is),
  or refused by name with the reason — `--unique`, `--no-define-common`,
  `--split-by-*`, `--remap-inputs`, an MRI script, a big-endian output.
  `--copy-dt-needed-entries` warns rather than pretending: bald resolves
  against the link line
- **The shape of the symbol table and the notes is under the build's
  control**: `--retain-symbols-file` keeps only the names a file lists (ld's
  table, symbol for symbol), `--just-symbols`/`-R` takes another program's
  symbols as absolute addresses without linking a byte of it (how the kernel
  builds against `vmlinux`) without displacing this link's own definitions,
  `--package-metadata` writes the `.note.package` a distribution's crash
  handler reads (JSON validated, not shipped broken), and `-z
  nosectionheader` writes an image that ends with its last section
- **Every allocated note is inside a PT_NOTE.** A note is only reachable
  through the program headers — that is how a crash handler finds
  `.note.package` in a core dump and how anything reads a note in an image
  with no section headers — so notes that sit together and agree on
  alignment share one, exactly as ld groups them
- **Legacy `.ctors`/`.dtors` run.** They fold into
  `.init_array`/`.fini_array` (with the crt files' list terminators excluded,
  as ld's script excludes them, and `.ctors.NNNNN` counted backwards the way
  that numbering means) — a linker that leaves `.ctors` standing produces a
  program whose constructor is silently never called, because the C runtime
  only walks the arrays
- **`.gnu.linkonce.*`** — COMDAT before section groups — deduplicates by
  name (first one wins, symbols and all) and lands in the ordinary section
  for its kind, so an object from an older toolchain links instead of
  failing with a duplicate symbol
- **What an object says about its own sections is acted on**: SHF_EXCLUDE
  keeps a section out of the final image (and in a `-r` output, where it
  still has a reader), and `.gnu.warning.SYM` is delivered as the warning it
  is — the mechanism glibc uses to say a function is dangerous — instead of
  being copied into the output as data
- **SHF_LINK_ORDER is honored**: a section whose order must follow the
  sections it points at — the contract `-fpatchable-function-entry` relies
  on, where entry *i* of the table belongs to function *i* of the text — is
  ordered that way even when a script's `SORT_BY_NAME` moves the functions,
  and the output keeps the flag and an `sh_link` naming the section it
  describes
- **`-b binary`** embeds a data file: its bytes become a section with the
  `_binary_<name>_start`/`_end`/`_size` symbols around them, at the same
  addresses ld gives them, in the direct form and in the `-r` form a build
  uses to turn a blob into an object once. The wrapper object carries no
  machine, so a blob is not an architecture mismatch in a cross link
- **`-N`/`-n`** (`--omagic`/`--nmagic`) collapse the image into one LOAD
  segment the way a boot image or a standalone binary wants it — `-n` still
  starts data on a page, `-N` packs it right behind the text, and neither
  claims a page alignment the file does not have
- **Loader requests carried through**: `--audit`/`--depaudit` (DT_AUDIT,
  DT_DEPAUDIT) and `--filter`/`--auxiliary` (DT_FILTER, DT_AUXILIARY)
- **Diagnostics that are on by default, as in ld**: an executable stack
  (`--warn-execstack`, `--error-execstack`, `--no-warn-execstack`) and an
  RWX LOAD segment (`--warn-rwx-segments`, `--error-rwx-segments`), with
  `-w` silencing every warning and `--verbose` reporting each file the link
  opened and each path it tried and did not find. `--gc-keep-exported`,
  `--ignore-unresolved-symbol`, `--print-output-format` and `-R`/`-I`/`-d`
  are there too
- **What the loader is told, and what the build is told**: the `-z` requests
  that carry meaning reach the output — `nodelete`, `nodlopen`, `interpose`,
  `initfirst`, `global`, `nodefaultlib`, `nodump`, `loadfltr` and `origin`
  as DT_FLAGS_1 bits (with DF_ORIGIN alongside, as ld sets it), and
  `stack-size=N` as PT_GNU_STACK's size — and a `-z` keyword nobody acts on
  is reported instead of swallowed. `--print-gc-sections` names what
  `--gc-sections` removed, `--orphan-handling=warn|error` reports a section
  a linker script never named (the check a kernel-style build runs), and
  `--dependency-file` writes the make rule listing every input the link
  opened, the `-l` resolutions included
- **Undefined references answer to the flags**: a hard error by default, a
  warning under `--warn-unresolved-symbols`, reported-but-written under
  `--noinhibit-exec`, and `--fatal-warnings` turns any warning into a failed
  link (with no output file left behind). A shared library on the line whose
  own references nobody can satisfy fails the link, as it does with ld —
  `--no-allow-shlib-undefined` is the default for an executable — and the
  check follows the DT_NEEDED chain, `$ORIGIN` and all, so a library that
  names its own dependency is not reported
- `.note.gnu.property` merging (CET IBT/SHSTK survive AND-merge) with
  PT_GNU_PROPERTY
- LTO (see below); when no plugin is available, IR inputs error clearly
  rather than mislinking
- `-u`/`--require-defined`, `--exclude-libs`, `-z defs`/`--no-undefined`,
  `-init`/`-fini`, `-Map`/`-M` link maps, `-z max-page-size`
- **Real dynamic TLS in shared libraries** (DTPMOD64/DTPOFF64 tls_index
  entries, preserved `__tls_get_addr`) — dlopen-safe, no forced static TLS
- **`-r`/`--relocatable`** merged objects (COMDAT groups preserved) and
  **`-static-pie`**
- **LTO** via the compiler's linker plugin (ld-plugin.h): `-flto` builds
  link through bald, which drives the plugin to recompile IR and splices
  the result in (GCC's liblto_plugin / LLVM's LLVMgold)

**aarch64 ELF** is feature-complete to the same surface as x86-64: it
links static, -fpic, and PIE executables, dynamically against shared
libraries (aarch64 PLT/GOT, JUMP_SLOT/GLOB_DAT/RELATIVE), builds shared
objects (`-shared`), handles the full TLS complement (variant 1:
local-exec and initial-exec with TP-relative offsets, plus
general-dynamic via TLSDESC — kept as loader-resolved descriptors in
shared objects, relaxed to LE/IE in executables), IFUNC (.iplt stubs +
IRELATIVE), and range-extension veneers for calls beyond ±128 MB (thunk
islands distributed through .text, so `.text` of any size links).

**riscv64 ELF** links static and PIE executables (both the medlow and
medany code models), dynamically against shared libraries (riscv PLT/GOT,
JUMP_SLOT, symbolic R_RISCV_64), and builds shared objects (`-shared`):
the RV64GC relocation set — HI20/LO12 and PCREL_HI20/LO12 addressing (with
the auipc-label indirection), GOT_HI20, CALL_PLT auipc+jalr pairs,
BRANCH/JAL and their compressed forms, R_RISCV_RELATIVE, ADD/SUB/SET data
relocations, the full TLS complement (local-exec, initial-exec, and
general-dynamic via __tls_get_addr + tls_index), and IFUNC (.iplt stubs +
IRELATIVE). Linker **call relaxation** collapses `auipc+jalr` call pairs
to a single `jal` (with R_RISCV_ALIGN padding fix-up) when in range — a
relaxed `.text` matches ld.lld's size byte-for-byte. The marginal
GP-relative and TLS-local-exec relaxations are not yet performed, so
output is occasionally a couple of instructions larger — always correct.

Both cross backends are executed under qemu-user and differentially checked
against their GNU linkers. Identical objects cover static relocations (plus
RISC-V call relaxation), PIE function/data/TLS imports, shared-library lazy
binding and interposition, IFUNC/IRELATIVE, and C++ exceptions across a DSO;
normalized dynamic symbols, relocations, dependencies, TLS, and RELRO metadata
are checked alongside explicit runtime results.

See [DESIGN.md](DESIGN.md) for the architecture, the performance
techniques adopted from mold and wild, and the roadmap (macOS/Mach-O
support is the next major target).

## Usage

```
bald -o <output> [-e <entry>] [-L <dir>] [-l <name>] [--stats] <objects/archives>...
```

`--stats` prints per-phase wall times to stderr.

## Development

```
cargo test            # integration tests: compile with cc, link, run, assert
cargo build --release # binary lands in target/release/bald
scripts/bench.sh      # synthetic benchmark vs system linkers
```

The project is a cargo workspace of small crates (each under ~1000
lines) so release builds parallelize codegen across crates and an edit
only recompiles its crate and dependents. `crates/bald` is the CLI
driver and owns the integration tests; the ELF pipeline flows
elf → args/input → resolve → gc → layout-{types,bin,dyn} + reloc +
eh-frame → layout → output-{apply,dyn} → output, and the Mach-O backend
mirrors it under `crates/bald-macho-*`.
