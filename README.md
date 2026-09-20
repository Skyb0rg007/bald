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
nearest preceding global. `-warn_duplicate_libraries` reports repeated archives
and dylib install names; `-warn_unused_dylibs` reports explicit dylibs that supply
no live symbols, accounting for dead stripping. Their `-no_warn_*` counterparts
disable the warnings, and unchanged links repeat requested diagnostics.
Mach-O diagnostics also honor `-demangle`, including
undefined and duplicate C++ symbols in final and `-r` partial links. Verified
structurally with the LLVM binutils and
differentially against `ld64.lld`, both for the instruction stream and,
separately, for the symbol table.

Speed, on the 2000-object Mach-O corpus (M4, 4 performance + 6 efficiency
cores), with a fresh output and the cache off for every sample: two
independent best/median-of-15 rounds put bald at 26.9–27.7 ms best
(28.4–28.7 ms median), Xcode's actual `ld` at 61.0–62.1 ms
(63.2 ms median), and `ld64.lld` 23.1 at 69.1–69.3 ms
(70.4–70.6 ms median). That is **2.2–2.3x** versus the fastest alternative and
**2.5–2.6x** versus LLD.
The old 11.8 ms headline reused the existing output inode and was not a true
fresh-output cold link. A warm relink of unchanged inputs takes 2.6–2.7 ms best,
but that is the null-link fast path and not a link, so it is reported apart
from the comparison rather than inside it. The worker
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
an explicit toolchain override. Missing or incompatible helpers produce an error.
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
be validated (see [Windows validation](scripts/windows-perf.md)). The **ARM64** target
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
- **Performance**: on the canonical fixed four-thread ELF matrix, Bald's
  held-out cold full-link geomean is **1.57× versus Wild**, **1.53× versus
  Reld**, and **1.81× versus Mold**. The six PGO-trained rows measure 1.44×,
  1.42×, and 1.56× respectively. All four linkers use source/corpus-matched PGO
  builds; the 2026-09-02 result uses the then-current upstream Wild, Reld, and
  Mold commits, and Bald wins every one of the 14 matched four-thread rows.
  Native-default policy is reported separately because the measurement host
  exposes 96 logical CPUs, Wild and Reld use all available parallelism, and
  Mold caps its default at 32 threads. Every sample
  is a direct cold full link to a fresh output with `BALD_CACHE=0`, followed by
  behavioral execution or loading. [BENCHMARKS.md](BENCHMARKS.md) contains the
  exact measurement contract, confidence intervals, provenance requirements,
  and Git recovery instructions. Bald-only
  incremental measurements put a cached repeat of the mold link at **2.8 ms**
  and one-object patches at ~3-12 ms (see incremental relinking below). These
  are not compared with Wild, Reld, or Mold because none exposes a compatible
  incremental-link mode; every competitive headline is a cold full link with
  a fresh output and Bald's cache disabled. Release builds use the committed PGO profile
  (`scripts/build-pgo.sh`; trained on the benchmark suite): another
  ~13% fewer instructions on small static links and ~2% on the largest,
  with wall-clock minimums improved on every workload. The profile carries a
  release-source and Rust-toolchain key; the build refuses stale counters and
  directs source changes through the measured `pgo-select.sh` retraining path.
  Resolution, layout, gc, symbol-table and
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
    stat) and stops: **~4-8 ms** where a full relink of the ~700-file
    mold link costs ~90 ms, and ~20× faster than wild on the same
    repeat-link.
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
- **What the build is told**: an executable stack and an RWX LOAD segment are
  reported by default as in ld (`--no-warn-`/`--error-` forms for both),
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
  and speedscope all read (`--time-trace-granularity` drops the short ones)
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
  local-exec, initial-exec and general-dynamic, `-r`, `--emit-relocs`, and
  linker scripts. The tests run what they link against the host's real
  32-bit glibc: a program prints and exits 42, a bald-built shared library
  is loaded by a gcc-linked program and by a bald-linked one, and the
  unwinder walks a bald-linked stack, and an IFUNC resolves at startup in
  both a dynamic and a static link. **The Linux kernel is now linked end to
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
- **No option any of the three reference linkers documents is met with
  "unknown flag".** Every option in the `--help` of GNU ld, gold and lld —
  788 of them — is implemented, accepted because it describes what bald
  already does, or refused *by name* with the reason: an MRI script, a
  big-endian output, `--split-by-reloc` (for targets whose relocation tables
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
IRELATIVE). **Linker relaxation** covers what GNU ld relaxes: calls
collapse from `auipc+jalr` to a single `jal` (with R_RISCV_ALIGN padding
fix-up) when in range, a thread-local within 2 KB of `tp` loses its
`lui`/`add tp` and names `tp` directly, and a symbol within 2 KB of
`__global_pointer$` loses its `lui`/`auipc` and is reached from `gp` —
the last only when the link actually defines `__global_pointer$`, since
nothing else loads that register. `--no-relax` and `--no-relax-gp` turn
them off. A relaxed `.text` matches ld.lld's size byte-for-byte, and a
static glibc link relaxes the same calls and thread-local accesses GNU ld
does (and more gp-relative ones). The initial-exec and general-dynamic
TLS sequences are kept as the compiler emitted them, which is what ld does
with them too.

The [RISC-V performance scorecard](scripts/results/riscv-2026-09-15/wild-wins.md)
covers 19 workloads at 1, 8 and 16 workers. Bald wins all 54 comparable Wild
configurations in both passes, averaging 26.7% less link time, with
byte-identical outputs. Three unsupported Wild controls are excluded; Reld
has three inconclusive comparisons. The changes reuse existing pool, arena,
string and relocation code. See the
[benchmark instructions](scripts/bench-riscv.md) to reproduce the corpus and run.
The [shared-code reuse follow-up](scripts/results/reuse-2026-09-15/summary.md)
confirms all 54 Wild wins with more samples, while recording seven small
slowdowns against the previous Bald build.

The [many-core follow-up](scripts/results/many-core-2026-09-16/summary.md)
extends the full corpus to 1/4/8/16/32/48/96/automatic workers. Against refreshed
Wild, it records 138 wins, five inconclusive comparisons and one loss; Wild-PGO
has 136 wins, seven inconclusive comparisons and one loss. Eight cells per
build are unsupported. The dense 256-object archive at 96 threads is the
confirmed loss against both Wild builds.

Both cross backends are executed under qemu-user — by the differential
suite and by the backends' own tests, which link real glibc programs
(static and dynamic) with bald and run them — and differentially checked
against their GNU linkers. Identical objects cover static relocations (plus
RISC-V call relaxation), PIE function/data/TLS imports, shared-library lazy
binding and interposition, IFUNC/IRELATIVE, and C++ exceptions across a DSO;
normalized dynamic symbols, relocations, dependencies, TLS, and RELRO metadata
are checked alongside explicit runtime results.

**Experimental wasm32/wasm64 WebAssembly** support is available through
`bald --wasm`, `bald -m wasm32`, `bald -m wasm64`, or the standalone `bald-wasm`
binary. The backend supports static C/C++ and Rust links, full/ThinLTO, shared
memory, per-thread TLS, relocatable output, shared libraries and PIE main executables, with WASI and Emscripten
acceptance programs.
Toolchain integrators can use `scripts/package-wasm-toolchain.py` to build
an installation with the selected SDK's WebAssembly LTO runtime included; the
package supports Clang's normal linker-path selection and relocation as a unit.
See [the WebAssembly backend documentation](crates/bald-wasm/README.md) for
commands, tests, and remaining parity gaps.
The [optimized WebAssembly performance matrix](scripts/results/wasm-2026-09-11/competitive-guid-matrix.md)
records the measured toolchains, competitors, correctness checks and single-host limits.
The subsequent [expanded Wild comparison](scripts/results/wasm-2026-09-13/wild-coverage.md)
finds WebAssembly workloads where Wild is faster; the earlier matrix's clean
sweep does not extend to that broader coverage.
The [first gap-closing round](scripts/results/wasm-2026-09-13/wild-gap-optimizations.md)
records native parsing/data-emission improvements and controlled follow-up measurements.
The [relocation/code-writing follow-up](scripts/results/wasm-2026-09-13/wild-relocations.md)
records further gains and the remaining Wild losses; it is not a leadership claim.
The [parser and worker-scheduling follow-up](scripts/results/wasm-2026-09-13/wild-routing.md)
adds larger archive cases, profiles both linkers, and records a 62-row optimized comparison.
The [flat-storage and archive-parsing comparison](scripts/results/wasm-2026-09-13/wild-frontier-comparison.md)
records further reductions in link time and memory, small-link tradeoffs, and the
remaining gap on code-heavy workloads.
The [large-workload follow-up](scripts/results/wasm-2026-09-13/wild-large-workloads.md)
measures borrowed validation resources, direct archive-provider indexing, and
cheaper data ordering against the same pinned Wild build.
The [parallel-symbol and metadata follow-up](scripts/results/wasm-2026-09-13/wild-symbol-pipeline.md)
records a confirmed eight-worker win on the large single-object workload,
remaining eager/archive losses, and the current Reld WebAssembly capability check.
The [expanded matrix follow-up](scripts/results/wasm-2026-09-14/wild-all-workloads.md)
records large-data and archive gains, 33/54 lower medians against Wild in the
primary screen, direct confirmations, and the remaining 21 losses.
The [validation and layout follow-up](scripts/results/wasm-2026-09-14/wild-layout-and-validation.md)
confirms 12–17% gains on three large eight-worker workloads and records 36/54
lower medians against Wild, the remaining 18 losses, and a zlib timing regression.
The [shared-code reuse qualification](scripts/results/reuse-2026-09-15/summary.md)
covers 53 Wasm workloads at 1, 8, 16 and automatic worker counts. Bald confirms
all 156 comparable Wild wins, averaging 31.3% less link time; 56 unsupported
comparisons remain excluded. Against the previous Bald build, 144 cells improve
and 68 are inconclusive, with no confirmed slowdowns.

The [many-core scorecard](scripts/results/many-core-2026-09-16/summary.md)
runs all 53 workloads at 1/4/8/16/32/48/96/automatic workers: 424 cells per pass.
Against each refreshed Wild build (ordinary release and PGO), it records
309 wins, three inconclusive comparisons and no confirmed losses; 112 cells
are unsupported. Two thin-archive losses to LLD at 96 threads are also retained.

See [DESIGN.md](DESIGN.md) for the current architecture and the implementation
record behind the ELF, Mach-O, and PE/COFF backends.

## Usage

```
bald -o <output> [-e <entry>] [-L <dir>] [-l <name>] [--stats] <objects/archives>...
```

`--stats` prints per-phase wall times to stderr.

Environment controls are centralized and documented in
[ENVIRONMENT.md](ENVIRONMENT.md). Supported controls, developer diagnostics,
benchmark-only overrides, and private subprocess handshakes are kept
separate there.

## Development

Install uv, then provision the repository's pinned, uv-managed Python once:

```
uv python install
```

Python developer tooling never uses the system interpreter.

```
scripts/test-all.sh   # project gate: tests, skip census, harnesses, fuzz build
cargo build --release # binary lands in target/release/bald
scripts/bench.sh      # synthetic benchmark vs system linkers
```

See [scripts/README.md](scripts/README.md) for the developer-tooling catalog
and [fuzz/corpus/README.md](fuzz/corpus/README.md) for the coverage-guided
parser corpora and their content-addressed filenames.

The project is a cargo workspace of small crates so release builds parallelize
codegen across crates and an edit only recompiles its crate and dependents.
`crates/bald` is the CLI
driver and owns the integration tests; the ELF pipeline flows
elf → args/input → resolve → gc → layout-{types,bin,dyn} + reloc +
eh-frame → layout → output-{apply,dyn} → output, and the Mach-O backend
mirrors it under `crates/bald-macho-*`.
