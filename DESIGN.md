# bald — design and performance strategy

Goal: the world's fastest linker. Correctness is non-negotiable; speed is the
product. This document starts with the architecture that exists today, then
keeps the implementation history that explains why less-obvious linker
features and performance choices exist. `README.md` is the concise status and
user-facing feature summary; `BENCHMARKS.md` is the measurement record.

## Where the time goes

The original mold and wild profiles that informed Bald agreed on this broad
shape. These percentages are historical context, not a current Bald profile:

| Phase        | Share of wall time (wild, rustc-sized link) |
|--------------|---------------------------------------------|
| Write (copy + relocate) | ~36% |
| Layout / GC  | ~24% |
| Symbol resolution | ~18% |
| Symbol DB build | ~8% |
| Shutdown (munmap, drops) | ~9% |

Every design decision below is aimed at one of those buckets.

## Core principles

1. **Own input bytes; borrow parsed views.** Input mappings and aligned copies
   belong to `LinkStorage`. Format readers validate byte ranges before lending
   zero-copy views into that storage, and phase results borrow those views.
   Resources intentionally retained until process exit are represented by the
   explicit process-lifetime owner; ordinary input ownership is not leaked.

2. **Explicit phases, parallel work.** Drivers publish validated phase results
   in order, while input loading, symbol resolution, liveness, layout, and
   output work use bounded Rayon pools where measurement shows a benefit.
   Narrow request/view types keep workers from depending on an entire phase
   state bag. There is no asynchronous control-flow graph hidden behind the
   phase boundaries.

3. **Fused copy + relocate.** Relocations are applied while the copied bytes
   are still hot in cache. mold's design doc calls the relocation cost
   "effectively zero" when fused with the copy. We do this from day one.

4. **Size everything, then grant disjoint output capabilities.** Layout
   computes every output range before writing starts. `bald-parallel-write`
   centralizes the small amount of unsafe code needed to lend non-overlapping
   ranges to Rayon workers and to publish initialized prefixes. Format writers
   consume those capabilities instead of reproving aliasing manually.

5. **Never hash in the hot path.** Symbol names are hashed exactly once,
   during resolution. Resolution produces per-file dense arrays mapping
   symbol index → global index → value, so the relocation loop is pure
   array indexing. (mold gets this via interned `Symbol*` pointer identity;
   wild via `SymbolId` ranges.)

6. **Determinism despite parallelism.** Output bytes must be identical run
   to run regardless of thread count. Anything computed in parallel gets a
   canonical ordering before it affects layout (mold uses file priority as
   a global tiebreaker; we use command-line order).

7. **Measure everything.** `--stats` prints per-phase wall times. Every
   optimization lands with a number attached.

## Current pipeline

1. **Arguments and input ownership** — response files and command-line bytes
   are owned normally; format selection and input discovery produce mappings
   owned by `LinkStorage`. A validated cache may supply parse-derived tables,
   but a stale or racing cache falls back to a cold link.
2. **Parse and materialize** — format readers validate mapped bytes in
   parallel. Archives contribute compact member summaries first; object state
   is materialized when reachability selects a member rather than eagerly for
   every archive member.
3. **Resolve and select** — sharded parallel resolution applies the target
   format's symbol precedence and drives lazy archive extraction to a
   fixpoint. Typed IDs connect file, section, symbol, and output tables. GC,
   merge deduplication, and optional ICF then determine the live graph.
4. **Layout** — format-specific layout pipelines scan relocations, allocate
   synthetic tables, order sections, assign addresses and file offsets, and
   publish the narrow state required by output workers.
5. **Write** — output storage is sized once. Workers receive disjoint range
   capabilities and perform fused copy plus relocation before format headers,
   metadata, and optional incremental/cache records are committed.

The ELF, Mach-O, and PE drivers share storage, scheduling, error, and binary
primitives while retaining separate format-specific phase types. Successful
paths avoid teardown work that measurement showed to be material, but this is
expressed through explicit process-lifetime retention rather than leaked Rust
references.

## Historical implementation record

The sections below are a chronological feature and rationale log. Statements
about a feature's first implementation describe that milestone, not the entire
current architecture; the overview above and `README.md` take precedence.

### Original v0 feature set

- ELF x86-64 relocatable objects → static ET_EXEC executable
- Relocations: `64`, `32`, `32S`, `16`, `8`, `PC64`, `PC32`, `PC16`, `PC8`,
  `PLT32` (static → direct call), `GOTPC32`, and the `GOTPCREL` family with
  psABI relaxation (`mov` → `lea` for `REX_GOTPCRELX`, `call *` → direct
  `call` for `GOTPCRELX`), plus exact-form relaxation of legacy `GOTPCREL`
  code references to concrete non-preemptible definitions, with real GOT
  slots as fallback
- Weak/strong/common symbol semantics, weak-undef → 0
- Linker-defined symbols: `__ehdr_start`, `__bss_start`, `_edata`, `_end`,
  `_GLOBAL_OFFSET_TABLE_`, `__init_array_start/end`, …
- Batch error reporting with symbol/file context

### Archives (done)

Archives (GNU and thin, including long-name tables) use a reachability
fixpoint: a member goes live when a still-unsatisfied strong reference
resolves to it, or when it upgrades a common definition to a real one. Weak
references never extract; weak definitions suppress extraction. Bald scans
compact member summaries up front and materializes the selected objects
lazily, retaining zero-copy slices of the parent mapping where alignment
allows. Circular archive dependencies therefore do not require repeated
left-to-right group rescans, and extraction remains deterministic across
thread counts. `-L`/`-l`/`-l:file` search is implemented.

### TLS (done)

`.tdata`/`.tbss` layout with a PT_TLS segment (`.tbss` is address-virtual:
it defines template offsets but occupies no runtime address space), x86-64
variant-2 thread pointer (`tp = align_up(vaddr + memsz, align)`), and the
full traditional relocation family: TPOFF32/64 (local-exec), GOTTPOFF
(initial-exec, GOT slots holding TP offsets), and TLSGD/TLSLD always
relaxed to local-exec — a static executable needs no `__tls_get_addr`, so
the psABI GD/LD code sequences are rewritten to `mov %fs:0` forms and the
paired call relocation is consumed. `__tls_get_addr` gets deferred
undefined handling: no error at resolution time, but any reference that
survives relaxation is diagnosed during relocation. TLSDESC
(`-mtls-dialect=gnu2`) relaxes to LE/IE in executables. Shared libraries
keep the full dynamic forms — see the later passes below.

### COMDAT groups (done)

GRP_COMDAT groups dedup by signature symbol name, first live file wins.
Ordering is load-bearing: after archive extraction (only live files own
groups), before resolution (discarded STB_GNU_UNIQUE definitions must
never enter the symbol table).

### .eh_frame (done)

Parsed and rebuilt, not concatenated: CIEs dedup by content + resolved
relocations, FDEs of COMDAT-discarded functions are dropped, and
`.eh_frame_hdr` (sorted binary-search table) is emitted with
PT_GNU_EH_FRAME. The CFI relocations inside the frames are applied
arch-aware (x86-64 PC32/ABS; aarch64 PREL32/ABS64; riscv64 ADD/SUB/SET
label differences), so the table is correct on every target. C++
exceptions unwind and catch on x86-64, aarch64, and riscv64 alike — the
latter two require the `DW.ref.*` typeinfo/personality slots GCC emits in
writable data to carry symbolic dynamic relocations (a PIE executable, not
only a shared library, needs `R_AARCH64_ABS64`/`R_X86_64_64` against the
libstdc++ import there), and riscv64 additionally needs
`R_RISCV_SET_ULEB128`/`R_RISCV_SUB_ULEB128` for the ULEB128 call-site
tables in `.gcc_except_table`. Validated by libgcc's production unwinder
walking a real stack through our tables, under qemu-user for the cross
targets.

### Output .symtab (done)

Named locals + defined globals with output section indices; `-s` skips
it. Sequential build for now; count → prefix-sum → parallel-fill when
profiles demand.

### Milestone reached: real programs against real libc

bald links genuine binaries against musl's static libc.a: stdio, malloc,
qsort, float printf, errno, constructors, atexit, and pthreads with
per-thread TLS all verified by executing the results in CI.

### Feature-completeness pass (2026-07, done)

Beyond the v0 roadmap items (SHF_MERGE dedup, IFUNC, GC, dynamic/PIE —
all long done), a dedicated pass closed the gaps a general-purpose
linker is expected to cover:

- **Debug info**: non-alloc sections (.debug_*, .comment) are emitted
  after the loadable image (previously they were silently discarded);
  SHF_COMPRESSED/-gz inputs (zlib, zstd, legacy .zdebug) decompress at
  parse so relocation offsets line up. addr2line/gdb work on the output.
- **Interposition semantics**: a shared library's exports are
  preemptible by default — PLT calls, GLOB_DAT GOT slots, symbolic
  R_X86_64_64 — with `-Bsymbolic`/`-Bsymbolic-functions` (DF_SYMBOLIC)
  opting back into direct binding. TLS in DSOs relaxes
  GD/TLSDESC/GOTTPOFF to initial-exec with loader-filled TPOFF64 slots
  and DF_STATIC_TLS; LE/LD forms are rejected with actionable errors
  instead of miscompiling.
- **TLSDESC** (`-mtls-dialect=gnu2`, clang's and aarch64's default)
  relaxes to LE/IE.
- **Encapsulation symbols** (`__start_`/`__stop_`, GC-aware);
  **.note.gnu.property merging** + PT_GNU_PROPERTY (CET IBT/SHSTK);
  **LTO input detection** (slim GCC objects and LLVM bitcode error
  clearly, fat objects link via machine code); and the flag long tail:
  `-u`/`--require-defined`, `--exclude-libs`, `-z defs`, `-init`/`-fini`,
  `-Map`/`-M`, `-z max-page-size`, `-S` (strip debug, keep symtab).

### Follow-up pass (2026-07, done)

- **Real dynamic TLS in shared libraries**: GD/LD sequences are kept as
  genuine `__tls_get_addr` calls against 16-byte tls_index GOT entries
  (DTPMOD64/DTPOFF64); DF_STATIC_TLS only when compiler-chosen IE (or
  relaxed TLSDESC) access remains, so GD/LD libraries stay dlopen-able
  after the static TLS reserve is spent.
- **`-r`/`--relocatable`**: merge inputs into one ET_REL — sections
  verbatim, relocations rewritten (rebased offsets, remapped symbol
  indices, adjusted section-symbol addends), undefined symbols kept.
- **`-static-pie`**: ET_DYN with .dynamic + RELATIVE records and no
  PT_INTERP; `_DYNAMIC` defined for glibc's self-relocating rcrt1.

### Third pass (2026-07, done)

- **TLSDESC in shared libraries** stays dynamic: 16-byte descriptors
  resolved lazily via R_X86_64_TLSDESC, no DF_STATIC_TLS.
- **Mach-O `.tbd` text stubs** (TAPI v2–v4, multi-document, arch-filtered,
  objc symbol expansion): `-lfoo` finds `libfoo.tbd`, and linking records
  the stub's install-name — real macOS SDKs ship only stubs.

### Fourth pass (2026-07, done)

- **LTO** via the compiler's linker plugin (ld-plugin.h). bald dlopens
  the plugin (`-plugin`, or auto-detected), offers every object to its
  claim_file hook, answers get_symbols with resolutions computed from a
  prevailing-copy + regular-object-preempts-IR policy, and splices the
  machine-code objects the plugin's all_symbols_read produces back into
  the link. Regular objects preempt IR; unreferenced IR-only symbols are
  left visible (conservative — the plugin never drops a needed symbol).
  `bald-lto` is the FFI host; `bald/src/lto.rs` the orchestration.
  Both LTO front-ends work end-to-end: GCC's `liblto_plugin` (slim LTO
  objects are ELF-wrapped `.gnu.lto_*`) and LLVM's `LLVMgold` for **raw
  bitcode** — clang's default `-flto` emits a bare `BC\xc0\xde` file, so
  bald defers those to the plugin instead of rejecting them, registers the
  `get_input_file`/`release_input_file` callbacks LLVMgold demands, and
  keeps the GCC-only `lto-wrapper`/`-fresolution`/`COLLECT_GCC` synthesis
  out of LLVMgold's path (it parses plugin options as LLVM cl flags and
  rejects unknown ones). `clang -O2 -flto` cross-module inlines and links a
  running executable through bald. IR pulled from a **static archive** is
  extracted to a real temp file so gcc's lto-wrapper (which re-opens inputs
  by name) can recompile it, and a prevailing IR definition referenced only
  by other IR is marked `LDPR_PREVAILING_DEF_IRONLY` so the plugin
  **dead-strips** it when unreachable — without which dead code dragged from
  an archive keeps dangling references and the link fails. Whole real
  projects (e.g. GNU grep) build with `-flto` through bald.
- **COMDAT groups under -r** are re-emitted as SHT_GROUP sections.

### aarch64 ELF (feature-complete, multi-session)

Phase 1 (done): an `Arch` abstraction (`bald-elf::Arch`) threaded through
parse → layout → reloc → output, aarch64 object parsing (EM_AARCH64), and
the static relocation set — ABS64/32/16, PREL64/32/16, ADR_PREL_LO21,
ADR_PREL_PG_HI21(+_NC), ADD_ABS_LO12_NC, LDST{8,16,32,64,128}_ABS_LO12_NC,
CALL26, JUMP26, CONDBR19, TSTBR14, MOVW_UABS_G0-3 — so bald links static
aarch64 executables. Validated structurally and by decoding each
relocation's result back out and checking it against the target symbol's
address (no qemu here to execute). 64 KiB default max-page-size.

Phase 2 (done): GOT-relative code (ADR_GOT_PAGE/LD64_GOT_LO12_NC), PIE
executables (R_AARCH64_RELATIVE), dynamic linking against shared
libraries (aarch64 PLT — 32-byte PLT0 + 16-byte stubs — JUMP_SLOT/
GLOB_DAT, DT_NEEDED), and shared-library output (-shared, ET_DYN with a
SONAME and exported dynsym). Dynamic relocation type numbers and the PLT
geometry are arch-parameterized (`Arch::r_relative`/`r_glob_dat`/
`r_jump_slot`/`plt0_size`, `DynInfo.arch`); the rest of the dynamic
machinery is arch-neutral. Validated structurally and by decoding the
PLT/GOT against the JUMP_SLOT/GLOB_DAT relocations; the PLT0 encoding
matches ld.lld.

Phase 3a (done): TLS local-exec and initial-exec. aarch64 is TLS
variant 1 — the thread pointer sits a fixed two-word (16-byte) TCB below
the static TLS block, so TPREL(x) = x - (block_start - align_up(16,
align)); `bald-layout` computes `tp_addr` per-ABI-variant. Local-exec
(TLSLE_ADD_TPREL_HI12/LO12(_NC)) patches the link-time TP offset straight
into ADD immediates; initial-exec (TLSIE_ADR_GOTTPREL_PAGE21/
LD64_GOTTPREL_LO12_NC) loads it from a GOT slot — a link-time constant
for a module-local thread-local, or a loader-filled symbolic
R_AARCH64_TLS_TPREL64 (`Arch::r_tpoff64`) when imported from a DSO or
exported from a shared object. Local-exec output is byte-identical to
ld.lld; the GOT-slot and dynamic-reloc forms match it record-for-record.

Phase 3b (done): general-dynamic TLS via TLSDESC (clang's default for
-fpic). A shared object keeps the four-instruction descriptor sequence
(adrp/ldr/add/blr) pointing at a 16-byte GOT descriptor the loader
resolves via R_AARCH64_TLSDESC (`Arch::r_tlsdesc`) — module-local
thread-locals carry their block offset as the addend, imported ones bind
to a dynsym symbol, so the library stays dlopen-able with no
DF_STATIC_TLS. An executable relaxes the sequence in place: to
initial-exec (adrp/ldr from a TP-offset GOT slot, ADD/CALL → nop) for an
imported thread-local, or to local-exec (movz/movk the constant offset,
ADD/CALL → nop) otherwise. The relaxations are byte-identical to ld.lld
and the kept-descriptor relocations match it record-for-record.

Phase 3c (done): IFUNC. STT_GNU_IFUNC references resolve to a canonical
16-byte .iplt stub (adrp x16 / ldr x17 / add x16 / br x17) whose .igot
slot the resolver fills at startup via R_AARCH64_IRELATIVE
(`Arch::r_irelative`) — in .rela.iplt for a static link (crt-processed,
bracketed by __rela_iplt_start/end) or .rela.dyn for a PIE (ld.so). The
IPLT/IGOT plumbing, symbol-value assignment, and resolver capture are
arch-neutral; only the stub encoding and the IRELATIVE type are
per-arch. Validated by decoding the stub against the .igot slot the
IRELATIVE record fills and confirming the addend is the resolver.

Phase 3d (done): range-extension veneers. A CALL26/JUMP26 reaches only
±128 MB; when a call's target lands farther, the linker inserts a veneer
(`adrp x16, target; add x16, x16, #:lo12:target; br x16`) within branch
range and redirects the call to it — one stub bridges the rest (±4 GB).
Thunks are grouped into *islands* distributed through `.text`, each
opened at an input-section boundary (never inside a function — nothing
falls through a section boundary, so an embedded stub is only ever
reached by the branches redirected to it, exactly as mold and lld place
them). A boundary sits at every function, so each island holds only the
handful of veneers for branches nearest it and every site has one within
reach — arbitrarily large `.text` is handled. Only a single input section
larger than the branch range (no real function is 128 MB) leaves an
interior branch unreachable, and that is diagnosed rather than mislinked.
Island sizes feed back into the addresses they depend on, so the layout
is recomputed until the veneer set stabilizes; sizes grow monotonically
(elementwise max across rounds), which guarantees convergence. The fast
path — no out-of-range branch, every x86-64 link and virtually every
aarch64 one — lays out exactly once and adds nothing.

With this, the aarch64 ELF backend links static, -fpic, and PIE
executables; shared objects; dynamically against DSOs; the full TLS
complement (local-exec, initial-exec, general-dynamic/TLSDESC); IFUNC;
and over-range calls at any code size — the same feature surface as the
x86-64 backend.

### riscv64 ELF (done)

Phase 1 (done): `Arch::Riscv64` threaded through the pipeline (EM_RISCV,
per-arch dynamic-reloc numbers, e_flags carried from the inputs so the
float-ABI/RVC bits survive), and the static relocation set — R_RISCV_32/
64/32_PCREL, HI20/LO12_I/LO12_S (medlow absolute), PCREL_HI20/PCREL_LO12_
I/S (medany), CALL/CALL_PLT (the auipc+jalr pair), BRANCH, JAL,
RVC_BRANCH/RVC_JUMP (compressed), ADD/SUB/SET width relocations, TPREL_*
(local-exec), with RELAX/ALIGN the markers relaxation reads (phase 4). The
distinctive riscv wrinkle is handled: a PCREL_LO12's symbol is a local
label at the paired auipc, so a section is applied as a unit — every high
part is indexed by its address first, then each low part recovers its
value from that index. `.riscv.attributes` is structurally merged: ISA
extensions form a canonical compatible superset, boolean capabilities are
ORed, and ABI properties that must agree are diagnosed on conflict rather
than silently taking one input or invalidly concatenating the sections.
So bald links static riscv64 executables (medlow and medany). Validated
structurally, by decoding each
relocation's result against the target symbol's address, and — where the
host has the cross toolchain and qemu-user — by linking real glibc
programs (static and dynamic, threads, C++ exceptions, thread-locals) and
running them.

Phase 2 (done): GOT-relative code (GOT_HI20 + the paired PCREL_LO12 load),
PLT + dynamic linking against shared libraries (riscv PLT — a 32-byte
PLT0 resolver trampoline plus 16-byte auipc/ld/jalr stubs, JUMP_SLOT, and
`.got.plt` reserving two loader-filled words rather than three), PIE
executables (R_RISCV_RELATIVE), symbolic GOT/data relocations (riscv has
no GLOB_DAT — an imported GOT slot or 64-bit data pointer is a symbolic
R_RISCV_64), and shared-library output (`-shared`). The reserved
`.got.plt` count is arch-parameterized (`Arch::got_plt_reserved`); the
rest of the dynamic machinery is arch-neutral. The PLT0/entry encodings
are byte-identical to ld.lld and the JUMP_SLOT/RELATIVE records match it.

Phase 3 (done): TLS and IFUNC. riscv points tp at the start of the TLS
block, so a variable's TP-relative offset equals its block offset.
Local-exec (TPREL_HI20/LO12) splits that constant into lui/lw. Initial-
exec (TLS_GOT_HI20) loads it from a GOT slot — a link-time constant for a
module-local thread-local, a loader-filled TLS_TPREL64 for an import.
General-dynamic (TLS_GD_HI20) keeps a 16-byte tls_index GOT entry the
loader fills via TLS_DTPMOD64/TLS_DTPREL64, plus the __tls_get_addr call
(bald does not rewrite riscv GD into a shorter dialect, so the sequence
stays as emitted — a shared object keeps it, dlopen-safe; the local-exec
form does relax, see phase 4). The tls_index dynamic-reloc types
are arch-parameterized (`Arch::r_dtpmod`/`r_dtpoff`). IFUNC references
resolve to a canonical .iplt stub (auipc/ld/jalr, the same shape as a PLT
entry) whose .igot slot the resolver fills via R_RISCV_IRELATIVE. Both
validated by decoding against the target — TP offsets against block
offsets, the IRELATIVE addend against the resolver.

Phase 4 (call relaxation done): linker relaxation removes now-redundant
instruction bytes once addresses are known. The byte-deletion
infrastructure (`Deletions` in bald-layout-types) records the removed
ranges per input section; every downstream consumer maps through it —
symbol values and relocation offsets via `remap`, the copied image via
`relaxed`, section sizes via `total` — and it is the identity for every
non-relaxed section, so x86-64/aarch64 and unrelaxed riscv links are
untouched. Call relaxation (R_RISCV_CALL/CALL_PLT with a paired
R_RISCV_RELAX) collapses `auipc+jalr` to a single `jal` when the target
is within ±1 MB, and R_RISCV_ALIGN padding shrinks to the minimum the
now-closer boundary needs (required for correctness once bytes move — an
over-aligned function stays aligned). The plan is recomputed and the
layout rebuilt until the deletion set stops growing; deletions only ever
grow, so it converges. A relaxed program's .text is byte-for-byte the
same size as ld.lld's, every jal target resolves, and data references
still resolve after the shift.

Phase 5 (done): the two relaxations that change a base register rather
than a branch. TLS local-exec — `lui`/`add tp`/access — collapses to the
access alone naming `tp`, when the variable is within 2 KB of the thread
pointer. A symbol within 2 KB of `__global_pointer$` loses its `lui` or
`auipc` and is reached from `gp`; `__global_pointer$` is defined at
`.sdata`/`.data` + 0x800 as in GNU ld, and the relaxation only fires when
the link *defines* that symbol, because the definition is what makes the
startup code load the register — and never in a shared library, whose
`gp` belongs to the executable that loaded it. `--no-relax` turns all of
it off and `--no-relax-gp` just the gp half, as in ld.

Both decisions are made per symbol over a whole input section, not per
instruction pair: the compiler is free to put the access some distance
from the `lui` that set the register up, and to feed several accesses
from one `lui`, so deleting a high part is only safe if *every* low part
for that symbol is being rewritten too. The planner records those low
parts (`SectionDels::rebase`, offset → new base register) and the apply
reads the decision back rather than re-deriving it. The gp window is
narrowed by the largest alignment between the symbol's section and gp's,
since deleting text can change the padding in between, and symbols in
executable sections are excluded outright — code moves relative to gp by
however many bytes relaxation deleted, which is not a bounded margin.
This is a little more conservative than ld in principle; in practice, on
a static glibc, bald relaxes every call and thread-local access ld does
and more gp accesses than ld does.

`--emit-relocs` follows the bytes: a surviving record's offset maps
through the deletions, a relaxed call is emitted as `R_RISCV_JAL` rather
than the `CALL_PLT` that described the pair it used to be, and a record
whose instruction is gone — or whose base register became gp or tp, which
no relocation type spells — is left out. GNU ld overwrites those with
R_RISCV_NONE; either way the reader is never told to apply something the
image cannot take. Correctness for the whole set is established by
linking real glibc programs and running them under qemu
(`glibc_programs_run_under_qemu`), by comparing the relaxed instruction
counts against GNU ld's link of the same objects, and by the semantic
dynamic fuzzer's riscv64 arm.

### Linker scripts (done)

A script (`-T`/`--script`) is the one place where the layout is not the
linker's to choose. `bald-script` parses the language — expressions with the
location counter, output section descriptions, input section patterns,
memory regions, program header declarations, symbol assignments — and the
two consumers apply it: binning (which output section an input section
joins, and in what order) and layout (what address each output section gets,
where it is loaded, and what the script's symbols are worth).

The bar for this feature is GNU ld's own default script. `ld --verbose`
prints 250 lines using `SEGMENT_START`, `DATA_SEGMENT_ALIGN`,
`DATA_SEGMENT_RELRO_END`, `ONLY_IF_RO`, `EXCLUDE_FILE`,
`SORT_BY_INIT_PRIORITY`, `PROVIDE_HIDDEN` and a hundred output sections;
bald links a dynamic C program with it, and the result runs and carries the
PT_GNU_RELRO the script asked for. That is an integration test.

Two forms of SECTIONS, and they mean opposite things:

- **Replacing** (`SECTIONS { ... }` alone) — the script owns the image.
  `bald-layout::script` walks the commands with a location counter, hands
  each output section an address, and builds the LOAD segments from the
  addresses that fall out. Sections the script never names are orphans: they
  keep the output name bald would have given them and follow the last
  section of their own permission class in the script's *text* — including
  the descriptions that collected nothing, since an empty `.rodata :` still
  says where read-only orphans belong, which is how ld reads it too.
- **Adding** (`SECTIONS { ... } INSERT AFTER .data;`) — the ordinary layout
  runs untouched and the script's output sections are moved next to the
  section its INSERT names. Addresses, segments, RELRO and the dynamic
  machinery stay bald's; the script only routes input sections and defines
  symbols. This is the form that composes with a real C runtime, and the
  form `gcc -Wl,-T` scripts in the wild most often take.

**A script costs nothing a plain link does not.** Binning has two
implementations — a serial walk and a parallel classify/fold/scatter — and
the first version of this feature took the serial one whenever a script was
present, which on a 27k-section link made an `INSERT` script that changes
almost nothing cost 4x in layout (2.1 ms → 8.2 ms) and 70% overall, with
parallelism collapsing from 5.6 to 2.4 cores. Both paths handle scripts now:
classification carries the script's answer per section, and the
contributions are collected in parallel and grouped by a counting sort over
the few hundred (section, spec) buckets rather than a comparison sort over
every input section. Matching itself is indexed — a 64-bit filter rejects a
section against the whole script in one AND, and the specs are bucketed on
the two bytes past a section name's leading dot, so a name looks at the
handful of specs that could claim it instead of all 200 of ld's. The
measured result on that link: `INSERT` is at parity with no script at all,
and ld's own default script — which creates ten times as many output
sections — costs about a millisecond of layout and nothing measurable
end-to-end (5.9 ms either way, against GNU ld's 97.6 ms for the same link).
An integration test naturally crosses the parallel section-count cutoff, then
uses a nonmatching `--unique` pattern to select the serial implementation with
identical semantics and compares the output bytes.

**Order.** An input spec's order crosses files: `*(.text.hot) *(.text)` puts
every hot section, from every object, before every cold one. Binning records
each placed section's spec rank as it walks the files, then emits one
`ScriptSecPlan` per output section — the body's items in script order, with
the matched input sections spliced in where their spec asked. Ties inside a
spec keep input order, or sort by name, by alignment (strictest first) or by
constructor priority, which is a *number*: `SORT_BY_INIT_PRIORITY` puts
`.init_array.5` before `.init_array.10`, where sorting by name would not. A
parallel script link preserves these same global ranks while classifying
per-file chunks; final placement happens only after their counts have been
folded.

**Addresses decide contents.** `. = ALIGN(n)` inside a body aligns an
*address*, so a section's contents depend on where the section lands, and
the section's size depends on its contents. Binning therefore decides only
membership and order; the offsets come from replaying the plan
(`replay_script_section`) against the address layout hands out, and layout
iterates the whole walk to a fixed point — which it needs anyway, because
the program header count decides `SIZEOF_HEADERS`, and an expression may
name a section the walk has not reached yet (`_data_load = LOADADDR(.data);`
above the `.data` description is the standard firmware idiom).

**Load addresses.** `MEMORY` regions are cursors: `> ram` takes a section's
address from one, `AT> flash` takes its *load* address from another, and
`AT(expr)` sets one outright. The VMA-to-LMA difference carries to the next
section within a region and resets across regions, so `.data` runs from RAM
while being stored in flash after `.text`, and the section after it does not
follow it into flash. Each segment carries one `p_paddr`, so a change in
that difference starts a new one. Overflowing a region is an error naming
the section and the region, not an overlap discovered when the image is
flashed. `scripts/fuzz-script-lma.py` checks this against GNU ld directly —
section addresses, every segment's p_paddr, the script's symbols, and the
`objcopy -O binary` image byte for byte.

**Bytes of its own.** `BYTE`/`SHORT`/`LONG`/`QUAD` write little-endian
values wherever `.` stands, aligned to nothing, exactly as ld emits them —
a vector table is nothing else. `=fill` and `FILL()` decide what the padding
between input sections is made of, with the pattern's width taken from how
the value was written (`=0x90` is one byte, `=0x90909090` four), as ld takes
it. Both are evaluated after the addresses are final, since `LONG(_start)`
cannot be known before.

**Program headers.** A `PHDRS` command replaces the table outright: bald
emits the segments it declares, in that order, with the sections `:name`
assigned to them, `FILEHDR`/`PHDRS` pulling a segment down over the ELF
header, and `FLAGS()`/`AT()` where given. Without one, the segments are
inferred as usual.

**Symbols.** Names the script assigns resolve like other linker-defined
ones — resolution binds object references to them before any value exists,
layout fills the value in from where the walk had got to. A `PROVIDE` only
defines a name something referenced and nothing else defined. An assignment
inside a section body takes the address of the point it sits at. Expressions
read the link's own symbols too (`LONG(_start)`, `ASSERT(_end < 0x8000)`),
captured as (output section, offset) so each pass of the fixed point sees
that pass's addresses.

`KEEP` roots its sections against `--gc-sections`, `/DISCARD/` drops
sections before anything else looks at them (the merged
`.note.gnu.property` included), `*(COMMON)` names the section commons are
allocated in, `(NOLOAD)` makes a section SHT_NOBITS, `ONLY_IF_RO`/
`ONLY_IF_RW` pick a description by the flags of what matched it,
`INPUT_SECTION_FLAGS` filters by them directly, `REGION_ALIAS` gives a
region a second name (the same cursor, not a copy), and `INCLUDE` splices
another script in where it stands (resolved next to the including script
first, then along the `-L` path — ld searches only the latter).

`OVERLAY` desugars into one output section per member: they share a virtual
address, take consecutive load addresses, leave the counter past the
longest of them, and get the `__load_start_`/`__load_stop_` symbols ld
provides — which are exactly `LOADADDR` and `LOADADDR + SIZEOF`, so they
need no machinery of their own.

The commands outside SECTIONS are applied, not skimmed: `ENTRY`,
`INPUT`/`GROUP`/`AS_NEEDED`, `STARTUP` (an input, and the first of all),
`SEARCH_DIR`, `OUTPUT` (where to write when `-o` did not say), `EXTERN`
(undefined references, like `-u`), `FORCE_COMMON_ALLOCATION` (commons
allocated even under `-r`) and `OUTPUT_FORMAT`, which bald does not obey —
the format comes from the objects — but does *check*: a script written for
another machine is refused rather than applied to this one.

`NOCROSSREFS(.a .b)` and `NOCROSSREFS_TO(.to .from...)` are checked, and so
is the `NOCROSSREFS` an `OVERLAY` declares — a walk over the relocations of
the sections named, run only for a link whose script asked for it. It is
the check an overlay needs: only one member is resident, so a call into
another lands on whatever is loaded there instead. `VERSION { ... }` inside
a script is the same grammar `--version-script` reads, and merges with one.

`CONSTRUCTORS` is accepted and ignored, which is what ld does for an output
format with real sections. A script with no SECTIONS at all — only symbol
assignments — defines those symbols against bald's own layout, where ld
would replace its default script with the empty one and produce an image
with no segments.

One construct is refused for good: `CREATE_OBJECT_SYMBOLS`, an a.out
device for marking source-file boundaries. ELF objects carry the
assembler's `STT_FILE` symbols for that, and bald keeps them.

Two deliberate differences from ld, both documented rather than papered
over: an input section a script's spec claims is placed whole instead of
being deduplicated as `SHF_MERGE` (the dedup names output sections deep
inside a parallel scan that never sees the script, and its fragments would
land after the specs that asked for them — everything the script does *not*
name still deduplicates, which is what keeps an INSERT script's `.rodata`
from growing); and where a script packs sections of different permissions
into one page, bald emits one LOAD segment carrying both and warns, as ld
warns, rather than moving addresses the script chose.

### Emitted relocations (done)

`--emit-relocs`/`-q` keeps the input relocations in the output. It is not a
copy: each record has to be restated in the output's terms — the address
the site ended up at, and an index into the output `.symtab` — and the
result has to describe the bytes the linker actually wrote, because the
consumer (the kernel's self-relocation pass, an instrumentation or
verification tool) trusts it over the image.

Three things make that more than bookkeeping. A relocation against a
`SHF_MERGE` fragment refers to a string that moved, and possibly to a copy
in another object: for the `STT_SECTION` form the addend selected the
fragment and is consumed by the mapping, while a named local keeps its
addend, so the two cases resolve differently and only one of them ends at
the merged copy. A call to an imported function has no defining symbol in
this link, so `--emit-relocs` grows `.symtab` the undefined entries needed
to name it — ld does the same. And `--gc-sections` deletes sites, so
records are built from the sections that survived rather than from the
input relocation tables.

Building them is one parallel pass over the files, alongside the pass that
already resolves each relocation, so the flag costs the write of the
records and nothing structural. Each `.rela.*` gets SHF_INFO_LINK with
`sh_link` at the symbol table and `sh_info` at the section it applies to,
which is what makes a stripped-down reader find them.

The invariant is checked directly rather than by diffing against ld, whose
symbol indices legitimately differ: `scripts/fuzz-emit-relocs.py` reads
every emitted record back and recomputes what the image should hold at
that address (`symbol + addend`, less the site for the PC-relative forms),
over programs with merged strings, dropped locals, function pointers,
PLT-routed calls and `--gc-sections`. GNU ld's output goes through the same
check first, so a disagreement about the contract shows up as the oracle
failing instead of as a finding against bald.

### The rest of the surface a build expects (done)

A linker is judged by the flag it does not have. These are the ones a real
build reaches for, and what each cost:

**`--retain-symbols-file`** filters the output symbol table down to a list.
The filter goes in where the records are built — the per-file local walk and
the resolved-globals table — not in a pass afterwards, so it costs one
`Option::is_some` on a path that already tests three other predicates. Under
`--emit-relocs` a symbol some record names is kept regardless of the list
(ld's rule too): a record has to point at something, and a dropped *local*
already falls back to its section plus an offset, so only globals need the
rescue, from a relocation walk that runs when both flags are present.

**`--just-symbols=FILE`/`-R FILE`** reads another program's symbol table and
defines those names at the addresses that program gave them, linking none of
its content. They enter where `--defsym` does, with one difference that
matters: a `--defsym` is an instruction and outranks an object's definition,
while `--just-symbols` is a reference — so a name this link defines for
itself keeps its own definition, which is what stops a borrowed `main` from
becoming the entry point.

**`--package-metadata=JSON`** writes `.note.package`. The payload is
validated as JSON before it is written, because the reader on the other end
is a parser and a shell quoting mistake would otherwise be discovered by
whoever collects the crash.

**`-z nosectionheader`** ends the file at its last section: no header table,
and none of the tables only a header table could have named.

**PT_NOTE for every allocated note.** bald covered only the build-id note,
which left `.note.ABI-tag` and `.note.gnu.property` reachable through
section headers and nothing else — and `.note.package` is read out of a core
dump, where section headers are not what a reader has. Notes that sit
together and agree on alignment share a segment; a stricter note gets its
own, because a consumer walks a segment at its `p_align`.

**Undefined references** follow the flags: an error by default,
`--warn-unresolved-symbols` makes them warnings, `--noinhibit-exec` reports
them as errors but keeps the output ("still usable" in ld's phrase, and no
more than that), and `--fatal-warnings` makes any warning fail the link and
removes the output. That last one only works if every warning goes through
one counter, so they do — `bald_args::warn`, including the ones the parallel
phases raise.

**Legacy `.ctors`/`.dtors`.** The C runtime walks `.init_array` and
`.fini_array` and nothing else, so a `.ctors` section left standing under its
own name is a constructor that never runs — the program links, starts, and
quietly skips it. ld's default script collects them into the arrays; bald now
does the same, with the two exceptions that script encodes: the crt files'
own `.ctors`/`.dtors` are the terminators of the old list, not function
pointers, and stay out; and `.ctors.NNNNN` is numbered 65535 minus the
priority, so its sort runs the other way. The output section is typed by its
name (`SHT_INIT_ARRAY`, entry size 8) rather than by whatever fell into it,
which is what keeps a folded PROGBITS `.ctors` from misdescribing the table.

**`.gnu.linkonce.*`.** The vague-linkage mechanism that predates section
groups: one section per definition, named after it, first one wins. bald had
no rule for it, so a second copy of an inline function was a duplicate-symbol
error — an object from an older toolchain simply did not link. Dedup runs
next to the COMDAT pass, before resolution, where the error would otherwise
be raised. The gate costs nothing: parse already looks at every section's
name — it has to, for `.gnu.lto_`, which shares the first six bytes — so it
answers "does this object have one" there, and the pass skips every object
that does not. The two shapes tried first were not free: a substring search
over each object's name table cost 1.3 ms on the 245k-section mold self-link,
and one 8-byte comparison per section still cost 0.4 ms, because the names
are scattered and touching them at all is the expense. A paired A/B against
the pre-session binary caught it as a 6% regression before it shipped.
The surviving section is then collected into the ordinary output section for
its kind — `.gnu.linkonce.t.*` into `.text`, and so on — as ld's default
script does, instead of standing as a one-function output section.

**SHF_EXCLUDE and `.gnu.warning.SYM`.** Both are an object telling the
linker something about a section, and bald was copying both into the output
instead: an `SHF_EXCLUDE` section says "not in the final link" (it exists for
a tool reading the object), and `.gnu.warning.oldfunc` is a message to
deliver to whoever references `oldfunc` — glibc's way of saying a function is
dangerous. The warning fires on a *reference*, not on the symbol existing,
since the object carrying the message usually defines the symbol too. A `-r`
output keeps both, because the link that consumes it is the one that has to
see them.

**`--orphan-handling=discard`.** The other three modes report; this one
drops. Which sections count is the SECTIONS command's answer, so the mode
lives with the script: `place()` returns `/DISCARD/` for anything no
description claims, and the three binning walks that already ask it need no
second question. Checked against ld — same script, same object, same
surviving section list. Without a script it does nothing and says so: bald's
built-in layout names everything it creates, so nothing is an orphan, and a
flag that cannot act is worth a sentence rather than silence.

**`--reverse-sections` / `--shuffle-sections[=SEED]`.** Deliberately disturb
the order of input sections inside their output section — the way a build
finds code that depends on an order nothing promised. Some orders *are*
promised and are left alone: the constructor arrays, `.eh_frame`, and — the
one that turned the first attempt into a segfault rather than a finding —
`.init` and `.fini`, which are not lists but one function split across the
crt files, prologue in one object and epilogue in another. The shuffle is a
seeded splitmix64 Fisher-Yates, so the same seed relinks identically and a
program that misbehaves under one shuffle can be reproduced exactly; bare
`--shuffle-sections` uses seed 0 rather than a random one, because a link
that cannot be repeated is not much of a bug report.

**`--compress-sections=<glob>=<scheme>`.** The general form of
`--compress-debug-sections`: any non-allocated output section, `zlib`,
`zstd` or `none`, last matching rule winning — which is how a build
compresses everything but one section. Allocated sections are never
compressed (the loader reads them as they are), and a section that would
grow stays raw, as before. lld's `:level` suffix is accepted with a warning:
bald compresses at one level, chosen so the stream is byte-identical across
runs.

**`--unique=PATTERN`.** Matching input sections get an output section each
rather than being merged by name — the machinery COMDAT group members in a
`-r` link already use. It forces the serial binning walk, because the
parallel one keys chunks by output name and cannot express one section per
input; a link that asks for this is not asking for speed. The bare
`--unique` is refused: it is defined in terms of orphan sections, and
without a built-in default script that word does not mean in bald what it
means in ld. One difference worth naming: bald orders same-rank output
sections by name, so the split sections come out name-ordered where ld keeps
input order.

**`--start-lib`/`--end-lib`.** An object between them is an archive member
in everything but where it lives: taken only if it resolves something.
rustc's lld invocations bracket rlib objects this way rather than building
archives, so a build that switches linkers hits it immediately. The
implementation is one branch at input expansion — the file becomes a
`MemberUnit` (or a lazy LTO unit) instead of an `Object` — and the
extraction fixpoint that already speaks in members does the rest.

**`--symbol-ordering-file`.** The sections defining the listed symbols move
to the front of their output section, in the file's order; everything else
keeps the order it had, behind them. It is one more pass of the same shape as
the constructor-priority sort — collect the affected output sections'
contributions, sort, re-lay them out — and it runs only when the flag is
present, which is one `is_empty` for every other link. Under a linker script
the script's own order is the answer and this stays out of the way.

**SHF_LINK_ORDER.** The flag says a section's place in the output must
follow the place of the section its `sh_link` names — how
`-fpatchable-function-entry` keeps its table parallel to the functions it
describes. bald's natural order (file, then section index) already agrees
with the text in a plain link, which is why nothing was visibly broken; a
script that sorts `.text` by name, though, moved the functions and not the
table, and entry *i* stopped belonging to function *i*. Both paths now order
these explicitly: the plain path re-lays the section out in target order
(and refuses to, with a warning, if the output section also holds ordinary
sections — the single `sh_link` would be a lie), and the script path
reorders only the link-order items among the positions they already occupy,
so a symbol assignment the script interleaved with them stays where it was.
The output keeps the flag and the `sh_link`. The whole pass is skipped for a
link with no such section, which is nearly all of them.

**`-N`/`-n`.** The a.out magic layouts are still how a boot image asks for
one compact segment: everything allocated in a single LOAD with the union of
the permissions, `p_align` 1, and — under `-N` — no page between text and
data. `-n` keeps the page before the first writable section, so its image is
about 4 KB larger, which is exactly the difference ld's two modes produce.

**Reports about the link, rather than the link.** Four of these write a file
and change nothing: `--why-extract`, `--print-archive-stats`,
`--print-symbol-counts` and `--time-trace`. Each answers a question that
stops being answerable once the link is over.

`--why-extract` is the interesting one. The extraction fixpoint is a
hash-only worklist — a queue entry is two hashes and a length, deliberately,
because carrying names through it cost real time. So the report is built from
a second vector kept exactly parallel to that queue, holding the symbol and
the file that referenced it, and pushed only when the flag is on. The drain
reads it at the index it just popped, which is how a member extracted by
another member's reference names that member rather than whatever started the
chain. lld's three-column TSV, to the byte, so the two can be diffed;
`<internal>` for a `-u` on the command line, as lld spells it. The rows come
out in bald's own extraction order, which is a breadth-first drain rather
than lld's depth-first one — the same set, differently sorted.

`--print-archive-stats` folds the same live mask over the archive each member
came from. Nothing new has to be recorded: a member's name is
`archive(member)` everywhere in the linker, so the archive is a prefix, and a
`--start-lib` object — lazy in exactly the same way, but belonging to no
archive — has no parentheses and is correctly left out.

`--print-symbol-counts` is gold's, and matches gold exactly for relocatable
objects and archives: definitions offered, definitions taken. For a shared
library gold prints its whole dynamic symbol table in both columns, which
says nothing about the link; bald prints how many of its definitions this
link actually bound. The offered count still matches gold's — a versioned
definition is interned under both `name` and `name@@VERSION`, so counting the
versioned spellings recovers exactly the defined-dynsym count (3,136 for this
machine's libc, which is what gold reports).

`--time-trace` reuses the phase timer that `--stats` prints, so the spans in
the trace are the spans the linker already measures, with the per-phase CPU,
fault and arena numbers attached as event arguments. `main` owns one `Timer`
and passes `&mut Timer` through the backend boundary; relocatable, Mach-O, and
the fast-relink exits therefore record into explicit per-link state rather
than relying on process-global initialization order.

**`--reproduce=FILE`.** The input layer already records every path it opens,
for `--dependency-file`; the argument parser now records the files IT reads,
which the input layer never sees — linker scripts, version scripts, symbol
lists — and both lists go into a ustar tar under one directory named for the
tarball, beside a `response.txt` whose paths point into it. The test is the
only one worth having: unpack it, run `bald @response.txt`, compare the
bytes.

Two details are load-bearing. Absolute paths are stored without their leading
slash and `-L` directories are rewritten the same way, so a `-l` in the
response finds the same library the link found. And options whose value is
opened by the link but is not an input to it keep their value verbatim —
`-dynamic-linker /lib64/ld-linux-x86-64.so.2` names a path in the OUTPUT, and
rewriting it (the link does open that file, to check the DT_NEEDED chain)
produces a program the loader cannot start.

**The 32-bit target.** bald's other three targets are ELFCLASS64, and the
width is not a flag: the parser casts mapped bytes straight into 64-bit
section headers, symbols and relocations, and the writers emit the same
shapes. Teaching every one of them a second width would put a branch in each
hot path for a target most links never see. So the width is dealt with at
the two ends and nowhere in between.

*Coming in*, a 32-bit object is transcoded into the 64-bit object it would
have been — in the arena, before the parser sees it. Section contents are
copied verbatim, since they are the same bytes at either width; only the
tables change shape. The one real conversion is REL to RELA: i386 keeps a
relocation's addend in the bytes it will overwrite, so the widening reads it
out of the section content and writes it into the RELA entry. The content
keeps its copy, which costs nothing — applying `S + A` writes over exactly
those bytes — and a `-r` link reverses the trip, dropping the field again
because the content still holds it.

*Going out*, the layout computes in 64 bits as always and the writers narrow
at the single point where each structure becomes bytes: one `From` per
structure, and section, symbol, program-header and relocation table sizes
that are functions of the architecture rather than constants. The GOT gets
the same treatment — four-byte slots, or the code indexes straight past
every entry after the first.

What that leaves is a genuine i386 backend: `R_386_32`/`PC32`/`16`/`PC16`/
`8`/`PC8`/`PLT32`, and the GOT-relative forms — `GOTPC`, `GOTOFF`, `GOT32`,
`GOT32X` — that 32-bit position-independent code addresses everything
through, since the instruction set has no PC-relative data addressing. The
relocation scan refuses, by name, every type the writer does not carry out;
that refusal is the design, not a gap in it. Non-PIE images load at
`0x08048000`, as ld's do.

The dynamic half followed the same shape. Every table shrinks — a symbol to
16 bytes, a dynamic tag to 8, a GOT slot to 4, the `.gnu.hash` bloom filter
to one 32-bit word with the shift that implies — and the relocations become
REL, which has no addend field, so `put_reloc` writes what a RELA would have
carried into the slot the loader will add to. `DT_REL`/`RELSZ`/`RELENT` and
`DT_RELCOUNT` replace their RELA spellings, and `DT_PLTREL` says which form
the PLT's table is in.

Two things about i386 dynamic linking have no 64-bit counterpart and had to
be got exactly right:

- **The PLT comes in two forms.** An executable's stub jumps through an
  absolute address; a shared library's reaches its slot through `%ebx`,
  which every PIC caller has already loaded with the GOT base. Writing the
  absolute form into a library produces stubs that jump through a fixed
  address that is not there at run time.
- **`_GLOBAL_OFFSET_TABLE_` is `.got.plt`, not `.got`.** The psABI reserves
  the first three words of the table the PLT reads, so PIC code's base is
  `.got.plt` and `.got`'s own entries are reached at negative offsets from
  it. bald pointed the symbol at `.got`, and the first call through the PLT
  read a GLOB_DAT slot instead of its JUMP_SLOT — a jump to address zero,
  three instructions into `_start`.

**Where an IFUNC's IRELATIVE record goes.** Three answers, one per link
kind, and the i386 work is what made the difference visible. A fully static
link puts them in `.rela.iplt` between `__rela_iplt_start` and `_end` — or
`__rel_iplt_*`, which is the pair glibc's 32-bit startup looks for. A static
PIE keeps them in `.rela.dyn`, which its own self-relocation walks. A
dynamic link puts them in JMPREL, behind the JUMP_SLOTs — not in
`.rela.dyn`, because of WHEN the loader reads each: `.rela.dyn` first,
JMPREL last. A resolver that calls something through the PLT (legal, if
unusual) would otherwise run while those slots still held their lazy stubs,
and on i386 that is a jump to an unrelocated address — which is exactly how
this was found. ld places them the same way, and glibc applies the IRELATIVE
entries it finds in JMPREL eagerly whether or not binding is lazy.

The proof is the host: an x86-64 Linux box runs 32-bit binaries, so these
tests link against the real 32-bit glibc and RUN — a dynamic PIE and a
non-PIE, a bald-built shared library loaded by a gcc-linked program and by a
bald-linked one, TLS in all three models, and a backtrace that walks six
frames through bald's `.eh_frame_hdr`.

The tests RUN what they link: an x86-64 host executes 32-bit binaries, so
every case here is a program that either prints the right thing and exits 42
or does not.

Two bugs that had nothing to do with 32 bits fell out of linking the
kernel's real-mode trampoline with it, and both were bald being subtly
un-ld-like in linker scripts:

- **Orphan placement.** GNU ld anchors an orphan on the CANONICAL section for
  its class — the one actually named `.text`, `.rodata`, `.data`, `.bss` —
  and only falls back to matching permissions when the script names none.
  bald anchored on the LAST section of the class. In a script with `.text`,
  `.text32` and `.text64` that put the orphan `.inittext` after `.text64`,
  outside the `pa_ro_end` window the kernel maps executable. Confirmed
  against ld both ways: with `.text` present the orphan follows it; without,
  both linkers fall back to the last matching section.
- **What makes a script symbol absolute.** ld gives an assigned symbol the
  section its EXPRESSION belongs to, not the section its value lands in.
  `real_mode_seg = 0` is absolute even though zero is also the address of
  the first section, and the kernel's relocation tool reads exactly that
  difference: it emits a segment fixup only for an `SHN_ABS` symbol, so
  bald's four missing fixups would have left the real-mode code with a wrong
  segment. bald now decides on the expression — a location counter, a
  symbol, an `ADDR()` make it place-relative; a constant does not.

A third came from `setup.elf`: a script may use a symbol above the
assignment that defines it (`pecompat_fsize = setup_size - …`, with
`setup_size` three descriptions further down). ld finishes the script before
anyone reads a value; bald walks it to a fixed point, so a first pass now
answers zero for a name the script assigns SOMEWHERE and the next pass sees
the real value — the convergence check compares the symbol values, so the
walk cannot stop while one is still moving. A name the script never assigns
is still an error, which is what keeps a misspelling from quietly becoming
zero.

**The whole kernel.** With the 32-bit target finished, every link in an
x86-64 `defconfig` build is bald's: `vmlinux.o`, `vmlinux`, the decompressor,
the 64-bit vDSO, the real-mode trampoline, `setup.elf` and the 32-bit vDSO.
The image boots under QEMU to userspace, and the trampoline's relocation
table — read by `arch/x86/tools/relocs`, which is picky about which symbols
are absolute — is byte-identical to the one ld produces.

**Call-graph ordering.** A profiled build's objects carry the measured call
counts, and putting the two ends of a hot call on the same page is the
linker's to do. The heuristic is C³ (Ottoni & Maher), which is what lld's
`--call-graph-profile-sort` implements: each section starts as its own
cluster and is merged into its heaviest caller's when the edge is a real
share of what reaches it and the merge does not cost too much density;
clusters are emitted densest first. On the same graph bald produces lld's
order, checked both ways — from `.llvm.call-graph-profile` sections and from
a `--call-graph-ordering-file`.

Reading the profile is easier than it sounds. The section holds one 8-byte
count per entry and names the caller and callee through a PAIR of
relocations against it, so the linker never parses a symbol reference of its
own: the relocation already says which symbol, and resolution says which
section won. The placement then goes through the pass
`--symbol-ordering-file` already had — the two features differ only in how
the list of sections is arrived at, so `--print-symbol-order` can write the
computed order back out in the form the other one reads.

The default is on, as in lld, which means every link has to be able to say
"no profile here" cheaply. The parser answers it: one more section type
recognised in the header walk it already does, and a bool on the object. A
link with no profile costs one bool per file — the same lesson the
`.gnu.linkonce` scan taught, where asking the question later cost 6%.

Finding this also fixed something older: bald copied SHT_REL sections
forward into a final link. None of its architectures use REL for code, so
the only such table in a modern object is the one naming the profile's
symbols, and it arrived in the output with an `sh_link` of zero — a file
`nm` refuses to read at all.

**`--no-define-common`.** ld rejects this outside a shared library, and that
restriction is the feature's whole shape: it says the storage for a common
symbol is somebody else's to allocate, and in an executable there is nobody
else. Inside a shared library the shape already existed — an undefined symbol
in a shared library is precisely "an import the loader binds from wherever" —
so the option is one rewrite of the resolution table after it is final:
`Common` becomes `Dynamic { dso: NO_DSO }`, and .dynsym, the dynamic
relocations and the export logic all follow without knowing why. ld's output
for the same link contains the same UND entry and the same `GLOB_DAT`.

**`--default-symver`.** Every unversioned export gets a version named after
the soname. Rather than a second path through symbol versioning, the option
appends the version script it amounts to — `soname { global: *; };` — to
whatever version scripts the link already has, so the ordinary rules decide
everything, including that an explicit name in a user's script still outranks
this wildcard. With no soname there is no name to give, and ld's answer, an
error, is better than versioning everything as "".

**Bare `--unique`.** The pattern form was already there; the bare form means
"every ORPHAN input section gets its own output section", and orphan means
what no linker script named. Under a SECTIONS command that is a question
bald could already answer. Without one, the link still has a script — ld's
built-in one — so bald now knows the section names that script places, taken
from `ld --verbose`. That table is what makes `.text.foo` not an orphan and
`myorph` one, which is exactly the split ld's own `--unique` produces.

**`--gdb-index`.** gdb reads this section instead of scanning every
compilation unit's DWARF when it opens a program, and building it is the
linker's job because only the linker knows where each unit ended up.

The section is built from the FINISHED image, and that is the whole design.
In the written file every DWARF relocation has already been applied: a unit's
`DW_AT_low_pc` is the address it will have at run time, and a pubnames unit's
`debug_info_offset` already points at that unit's place in the merged
`.debug_info`. lld and gold resolve those relocations themselves while
reading input sections; reading the output instead leaves a plain DWARF
reader with no relocation machinery in it at all. The section is then put
back with the same rewriter `--separate-debug-file` uses, which is safe for
the same reason: `.gdb_index` is not allocated, so nothing that a program
header describes moves.

What the reader has to know: unit headers in `.debug_info` (DWARF 2 through
5, 32- and 64-bit forms, and the DWARF 5 unit types), enough of
`.debug_abbrev` and the attribute forms to read the root DIE, and both range
representations — `.debug_ranges` with its base-address selections and
`.debug_rnglists` with its eight entry kinds, including the `addrx` and
`rnglistx` indirections through `.debug_addr`. Symbols come from
`.debug_gnu_pubnames`/`.debug_gnu_pubtypes`, as they do in every linker that
builds this section; the attribute byte gcc puts there is already in the
layout the index's CU vectors want, one shift up. A link with no pubnames
still gets a unit and address table, and is told why it has no symbols.

Two things had to be learned from the reference implementations rather than
the format:

- **Tombstones.** A range that named a section the link discarded arrives
  relocated to zero (GNU's convention) or to all ones (LLVM's). Neither is
  code — an image whose first unit began at address zero would have nowhere
  to put its own ELF header — and gdb ignores them when it reads DWARF, so
  the index does too. Without this a C++ program's index claimed every
  discarded COMDAT range started at 0.
- **Coalescing.** A -O0 C++ unit contributes one range per COMDAT section it
  defines, and the link lays them out adjacent. Emitting each one made a
  775-entry address table where gdb's own writer produces 55 — same
  addresses, twenty times the size.

The check that matters is differential against gdb: `gdb-add-index` writes an
index for the same binary, and its compilation-unit table and address ranges
have to be bald's. They are, across DWARF 3/4/5, `.debug_types` type units,
`--gc-sections` range lists, `-ffunction-sections`, and C++ builds with
hundreds of units — and gdb resolves an address inside any unit to the right
source file through bald's index. On ripgrep's debug build (52 MB, 988
compilation units, 22,961 address ranges) the index costs 0.11 s on top of a
0.10 s link.

**`--separate-debug-file`.** Two files out of one written image, not two
layouts: the debug file's section addresses have to be the program's, and
deriving both from the same bytes makes that true by construction. One
rewriter produces each, differing only in the verdict per section — the debug
file keeps the notes, the symbol table and everything non-allocated, and turns
the rest into `SHT_NOBITS` with address and size intact; the program keeps
everything but the DWARF, plus a `.gnu_debuglink` naming its partner and
carrying the CRC-32 gdb checks before trusting it.

The rewriter's one rule is that allocated content never moves. That is what
lets the program headers survive verbatim — a segment's file range still
holds what it held — and it means the split never has to reason about page
congruence or about which section a PT_LOAD covers. Only non-allocated
sections are repacked, and no segment maps those; the file shrinks by exactly
the DWARF that left. The debug file's PT_LOADs are the one thing recomputed,
because their content became NOBITS: what survives is the headers plus any
allocated section still carrying bytes, which is how objcopy's debug files
look too.

A dropped section takes its relocations with it. A `-r` link that leaves
`.rela.debug_info` behind with an `sh_info` pointing at nothing is a file
readelf complains about and a further link has to guess about — found by
running exactly that case.

**The rest of the option surface — all three linkers'.** The claim used to be
about GNU ld's options. It is now about ld's, gold's and lld's together: a
test walks every `--help` those three print and fails if bald answers "unknown
flag" to any of them. That test found about a hundred, in four kinds.

*Spelling.* GNU writes `-gc-sections`, lld's help writes `--Bstatic`, and both
linkers accept either — bald's arms each spelled it one way. Two small tables
now fold one spelling onto the other, split by which way the arm is written;
the `=` forms need their own list, because `--wrap=foo` is already an arm and
`-wrap=foo` is a spelling neither linker has. `-undefined` is deliberately
absent from the tables: ld64 spells `-undefined dynamic_lookup` with one dash
and means something else entirely.

*Separated values.* `--hash-style gnu` and `--hash-style=gnu` are the same
request; bald had only the second. Same for `--section-start`,
`--unresolved-symbols`, `--plugin-opt`, `--Ttext` and a dozen others.

*Real features.* `--execute-only`, `--android-memtag-*`,
`--use-android-relr-tags`, `--no-gnu-unique`, `--undefined-glob`,
`--error-limit`, `--save-temps`, `--no-allow-multiple-definition`,
`--no-nmagic`, `--no-pic-executable`, `--thread-count`, and lld's
`--Bsymbolic-non-weak` pair. Each is described below or in the list above.

*Named refusals.* The rest say what they are and why bald does not do them:
ARM 32-bit options (`--be8`, `--fix-cortex-a8`, `--target2`), PowerPC options
(`--toc-optimize`, `--plt-thread-safe`), gold's incremental-link states,
specialized MinGW auto-import/pseudo-relocation and export-alias behavior, and
LLVM's own codegen knobs (which reach bald's plugin as `-plugin-opt=`
instead). The PE image fields listed in the roadmap below are implemented;
the remaining PE options are refused here rather than silently ignored.

**`--execute-only`.** Code that is executable and not readable is only
meaningful where the hardware enforces it, so — as in lld — the option is an
error on anything but aarch64 rather than a permission bit nothing checks.
The implementation is one rule in segment building: an executable segment
drops PF_R, except the first, which carries the ELF and program headers the
loader must read. A program whose only allocated content is code has nowhere
else to put those headers, and is told so rather than silently left readable.

**`--android-memtag-*` and `--use-android-relr-tags`.** Both are cases where
Android's loader learned a feature before the generic ABI named it. The
memtag note is four bytes — mode, plus a bit each for heap and stack — in the
same synthesized-note machinery `.note.package` uses, and comes out
byte-identical to lld's. The RELR tags are the same bitmap under
`DT_ANDROID_RELR`/`RELRSZ`/`RELRENT` and `SHT_ANDROID_RELR`, entry size and
all.

**`--no-gnu-unique`.** `STB_GNU_UNIQUE` is what keeps a `dlclose`d library's
static data alive, so bald keeps it by default as GNU ld does, and drops it
only when asked. lld's default is the other way; matching ld here is the
conservative choice, since the binding is a promise about program behaviour
rather than a layout detail.

**LTO under `-r`.** A partial link of IR inputs is not a special case any
more, and the two plugins are allowed to answer it differently. GCC's hands
back another slim-IR object, and bald keeps those `.gnu.lto_*` sections so a
later link can still optimize across them; when the same partial link also
has ordinary machine code in it, bald asks GCC for `-flinker-output=nolto-rel`
instead, because an object holding both would be claimed whole by the plugin
next time and its regular definitions would vanish. LLVM's plugin compiles
the bitcode and hands back code, which is equally fine. Both are tested by
linking the partial object afterwards and running the result — and the
pass-through libraries GCC's own `-flto -r` command line carries are not
materialized, since a shared object cannot appear in a relocatable link at
all.

**`.deplibs`.** An object can ask the link to include a library —
`#pragma comment(lib, "m")`, which clang writes into an
`SHT_LLVM_DEPENDENT_LIBRARIES` section. bald used to report those and ignore
them; it now resolves them as `-l` names and appends them after the command
line's own inputs, before the extraction fixpoint runs, which is where a
library that satisfies a reference has to be. A name the command line
already carries is not added twice, `--no-dependent-libraries` turns the
whole thing off, and a request nobody can satisfy fails the link with the
reason it was looked for.

Only objects the command line named are consulted. An archive member's
request would arrive after the extraction fixpoint had already run, and
pulling a library in then could extract members that change that fixpoint's
own answer — a loop lld guards with a work list. bald says what it does
rather than half-obeying.

**`--why-live`.** The inverse of `--print-gc-sections`, and the harder
direction: not what died, but what kept this alive. It is answered AFTER the
mark, by reading the relocations of the sections that survived it backwards,
rather than by recording a predecessor while marking. The mark is garbage
collection's hot loop — a work-stealing traversal whose per-node cost is one
atomic test-and-set — and a link that never asks this question should not
carry a branch through it. The backwards walk costs one pass over the live
relocations and happens only when the flag is given. A chain ends where
nothing live references a section, which is what being a root means, and the
report names the reason when bald can: the entry point, a retained section,
one collection never removes.

**`--undefined-glob`.** `-u` over a pattern. The extraction fixpoint works in
hashes and has no names to match, so the patterns are expanded against the
archive member summaries first and the matches enter as ordinary `-u` names —
which is also why a link that does not use the option pays nothing.

**The rest of ld's option surface.** Every option `ld --help` lists was tried
against bald and put in one of three states: implemented, accepted because it
describes what bald already does, or refused by name with the reason. The
third bucket is the point — `--unique`, `--no-define-common`, `--split-by-*`,
`--remap-inputs`, `-c` (MRI), `-EB` — because those change what the link
produces, and a linker that ignores them writes the wrong file quietly.
`--copy-dt-needed-entries` sits between: it warns, because resolving against
libraries only DT_NEEDED names is a semantics bald does not have.

**`-b binary`** turns a data file into an input. The implementation is a
synthesized relocatable object — header, one `.data` section holding the
bytes, and the three `_binary_*` symbols — handed to the ordinary parser, so
resolution, placement, gc and the symbol table need to know nothing about
it. Its `e_machine` is zero, which is both true (bytes have no
architecture) and useful: the arch check skips EM_NONE, so a blob drops into
a cross link the way it drops into a native one.

**`--audit`/`--depaudit`/`--filter`/`--auxiliary`** are requests to the
loader; the linker interns the strings and writes the tags.

**Two diagnostics that default to on**, because they do in ld and because
both describe something the build probably did not mean: an input that
requires an executable stack, and a LOAD segment with RWX permissions. The
RWX check lives where every path's segments are final, which is how a
linker-script link that packs code and data into one page gets the same
report as an ordinary one. `-w` silences warnings and stops counting them —
a warning nobody was shown must not be what `--fatal-warnings` fails on.

**`-z` that means something.** `nodelete`, `nodlopen`, `interpose`,
`initfirst`, `global`, `nodefaultlib`, `nodump`, `loadfltr` and `origin` are
promises to the loader; the linker's whole job is to carry them into
DT_FLAGS_1 (and DF_ORIGIN into DT_FLAGS, which ld sets too, for a loader
that predates the newer word). `-z stack-size=N` is PT_GNU_STACK's `p_memsz`
and nothing else. What changed beyond those is the default for the rest: a
`-z` keyword nobody acts on is now reported rather than swallowed, with the
ones that are deliberately inert — `separate-code` (bald already gives code
its own segment), `text` (bald refuses the relocations it is about),
`common-page-size` — named so they stay quiet.

**`--print-gc-sections`** was accepted and ignored, which is the worst of
both: the build asked what was removed and heard nothing. The answer is the
difference between the discard masks before and after gc, snapshotted only
when the flag is present — the masks going in already carry the COMDAT
losers, which gc did not remove and ld does not report.

**`--orphan-handling=warn|error`** reports an output section the script
never named. That is what a kernel-style build watches for: a script that
accounts for the image has to hear about a section it does not account for,
rather than have it placed somewhere plausible. `error` lists all of them
before failing — a script being brought up to date wants the whole list, not
whichever section sorts first. `discard` is refused by name: honoring it
means deleting those sections, and bald does not.

**`--dependency-file`** writes the make rule. The recording sits at the one
place every input is opened, is switched on only when the flag asks, and
lists the paths the *linker* resolved — which is the point of the flag, since
the command line said `-lfoo` and only the linker knows which archive that
became.

**`--no-allow-shlib-undefined`**, the default for an executable, is the one
with teeth. A library on the line binds its own references at load time, so
the link has to be able to satisfy them; bald linked such a program silently
before. The check is lazy in the shape that matters: it first asks whether
another library on the line or this link itself defines the name, which
answers everything on an ordinary link and opens no files. Only what is left
over makes it walk the DT_NEEDED chain — expanding `$ORIGIN` against the
naming library's directory, searching its runpath, the `-L` directories, the
interpreter's own directory and the loader's defaults — and it stops the
moment nothing is outstanding. A dependency it cannot find is a warning, as
in ld, and whatever that leaves unresolved is reported on its own.

### Linking a kernel (done)

The flags a kernel build uses were implemented and tested one at a time;
building an actual kernel with them is a different question, and it found ten
bugs that the flag-level tests did not. x86-64 `defconfig`, Linux 6.12.103,
`make LD=bald`: `vmlinux.o` (a `-r` link of a 2847-member thin archive),
`vmlinux` under `arch/x86/kernel/vmlinux.lds` with `--emit-relocs
--orphan-handling=error -z max-page-size=0x200000 --build-id=sha1`, the 64-bit
vDSO, the boot decompressor, and `bzImage`. The image boots under QEMU with
KASLR on, reaches userspace and powers down, and its boot log matches the
ld-linked kernel's line for line. objtool, kallsyms, `sorttable` and
`arch/x86/tools/relocs` all read what bald wrote.

The later i386 backend closed the two exceptions in the original build: the
real-mode trampoline and 32-bit vDSO now use bald as well. The current kernel
harness therefore links every ELF image with bald, including `vmlinux`,
`setup.elf`, both vDSOs and the trampoline.

What it turned up, roughly in the order the build hit them:

1. **A thin archive built out of thin archives.** `ar` writes some long-name
   references as `/1234` padded with spaces *and a trailing slash* — 88 of
   `vmlinux.a`'s 2847 members. bald demanded spaces after the digits and
   failed the link; bfd reads the digits and ignores the rest, and so does
   this now.
2. **A trailing comma after an output section description.** ld's grammar
   allows it and the vDSO's layout uses it (`} :text =0x90909090,`).
3. **`. = <expr>` inside a section body.** Only `ALIGN`, `. += n` and
   `. = . + n` were supported; the kernel's `.text` aligns a thunk to a 2 MB
   alias with `. = srso_alias_untrain_ret | (1 << 20) | ...`, and `.data`
   sizes the init stack with `. = __start_init_stack + THREAD_SIZE`. The
   expression is evaluated where the addresses are known and fed back into
   the replay, symbols assigned earlier in the same body included.
4. **A description whose body only moves `.`.** `.orc_lookup` is
   `{ orc_lookup = .; . += <expr>; orc_lookup_end = .; }` — no input
   sections at all. bald made no section, so the two symbols came out equal,
   and the kernel's unwinder divided by the zero that left. A body that
   reserves space now makes a NOBITS section of that size, as ld's does.
5. **ASSERT on an unsettled pass.** The layout iterates to a fixed point;
   an ASSERT that reads addresses is only meaningful about the final ones.
   The kernel's SRSO alias check is false on every pass but the last.
6. **A PROVIDE nobody needs is never evaluated** — which is what lets the
   kernel write `PROVIDE(__ref_stack_chk_guard = __stack_chk_guard)` in a
   configuration where neither symbol exists.
7. **Linker-defined symbols were all absolute.** ld gives them the section
   their value falls in: `_text` is a `T`, `__bss_stop` a `B`. kallsyms
   refuses an image where a symbol inside `.text` claims to be absolute, and
   said so. `ABSOLUTE()` in the assignment still means absolute.
8. **Code padding was zeroes.** [The cost of fixing it is measured below.] objtool decodes `.text` linearly; a run of
   zeroes that is not a multiple of the instruction they decode to walks it
   off the end and it loses the next function ("can't find starting
   instruction"). Both writers now fill executable padding with the
   architecture's no-ops, which also made bald's `vmlinux.o` `.text`
   byte-identical to ld's.
9. **The headers, and what a script may do with them.** A script that starts
   its first section at 0 (the boot decompressor) leaves no room for the ELF
   headers in the first segment: ld puts them at the start of the file with
   no LOAD covering them, and bald refused the link. The location counter
   also started at the header size rather than at the base, so the vDSO's
   `vvar_start = . - 4 * PAGE_SIZE` came out unaligned.
10. **`/DISCARD/` of the linker's own sections.** The decompressor's script
    throws `.dynamic`/`.dynsym`/`.dynstr` away; ld honours that because its
    dynamic sections go through the same matching. bald synthesised them
    regardless, and a `.dynamic` behind the NOBITS `.pgtable` added 240 KB of
    zeroes to the boot image. Two related fixes came with it: an orphan with
    contents never anchors after a NOBITS section of its class, and
    `--orphan-handling` only reports sections an input actually landed in
    (the `--emit-relocs` tables are the linker's, not the script's).

**What the no-op padding costs.** The gaps have to be found before they can
be filled, and finding them means knowing where each contribution ends —
41,497 gaps totalling 342 KB on the 100 MB mold self-link. Three shapes were
measured: computing them serially in layout cost 1.9 ms; walking the files in
parallel and keeping only the cursor serial cost 0.9 ms; computing and
writing them beside the copy jobs — the ranges are disjoint from every job's,
so the work overlaps instead of adding to the phase — costs 2-5% on the two
largest workloads (w6 1.023 [1.008,1.097], w8 1.050 [1.013,1.105] against the
pre-session binary) and nothing measurable on smaller ones. That is the price
of an image a disassembler can read from end to end, and ld pays it too. On a
reused inode the copy jobs re-zero their own padding, so there the fill waits
for them rather than racing them for the same bytes.

### Deliberate limitations (roadmap order)

The remaining gaps are bounded rather than silent. ELF `--gc-sections` now
collects allocated `SHF_MERGE` strings and constants at fragment granularity;
a live duplicate retains shared contents even when the first occurrence was
referenced only by discarded code. PE stack/heap sizes, file/section
alignments, OS/image/subsystem versions, and the GNU `--dll` spelling now
reach the image header and layout.

- PE `--pdb` writes a CodeView RSDS directory and matching, deterministic MSF
  7.0 PDB. It emits one DBI module per input object, linked public symbols,
  source file names and checksums, and relocated C13 line records from input
  `.debug$S` sections. Merging `.debug$T` records into non-empty TPI/IPI
  streams, and retaining typed local-variable/procedure records, remains
  future work.
- ARM64 PE instructions, globals, and absolute function pointers are executed
  in the tests by mapping the emitted sections at their declared addresses in
  a qemu carrier. The import test also resolves an IAT slot and executes the
  image's real adrp/ldr/br thunk. The complete image still needs execution by
  the native Windows-on-ARM loader.
- Specialized MinGW behaviors such as auto-import/runtime pseudo-relocations
  and export renaming/filtering remain refused by name. DLL export-all mode,
  definition-file output, reusable short-import libraries, and the
  large-address-aware header toggle are implemented.

Riscv64 GP-relative and TLS local-exec relaxation are implemented (phase 5
above). Other optimizations bald does not perform are named where they would
apply: riscv initial-exec and general-dynamic TLS sequences are kept as
emitted, which is what GNU ld does with them as well.

The real-world validation pass otherwise exercised a broad surface —
C/C++/Rust, LTO through both plugins (incl. archive-member IR and
dead-stripping), shared libraries, TLS, IFUNC, symbol versioning incl.
`.symver`, `--defsym` integer and symbol-alias forms, the `--build-id`
styles (sha1/md5/uuid/explicit), large code model, protected visibility,
constructor-priority ordering, custom load addresses (`-Ttext-segment`),
and profiling (`-pg`) — all of which link and run, and the output is
accepted by valgrind and gdb.

## Performance techniques adopted from the references

From **mold**:
- Fused copy+relocate; trap-instruction padding in exec sections (later)
- Intern-once symbols; resolution as a commutative rank function so parallel
  resolution is order-independent (planned for the parallel-resolve upgrade)
- Output file reuse: overwriting an existing output's already-allocated
  blocks is ~free vs fresh allocation; write to `.file.pid` then `rename()`
  (planned)
- `fork()` early-exit: parent returns to the build system the moment the
  output is written; page teardown happens in the orphaned child (planned)
- HyperLogLog-sized concurrent maps for string merging (planned with §6)
- Count → serial prefix over files → parallel fill for symtab/strtab
- Thread cap (~16–32): linking stops scaling past memory bandwidth

From **wild**:
- Size-then-split parallel output writing with per-range `&mut [u8]`
- Group-based sharding (~5 groups per thread, packed FileIds) as the unit
  of parallelism once file counts get large (planned)
- Prehashed, sharded symbol hash maps (`PassThroughHasher`) (planned for
  parallel resolution)
- Background output-file creation overlapped with layout (planned)
- `linker-diff`-style differential testing against reference linkers
  (planned; see Testing)

Deliberately **rejected** (with the references' scars as evidence):
- Preloading/daemon mode — mold abandoned it; cold links are fast enough
- Incremental linking — cascading-semantics hazard; gold's null-incremental
  took 30s. Revisit only with hard evidence
- Full linker-script language — the subset real scripts use
  (SECTIONS and its expressions; see above), not memory regions, PHDRS,
  load addresses or generated section contents

## Testing strategy

- Integration tests compile real C/asm with the system compiler, link with
  bald, **execute the result**, and assert on exit codes/stdout. Behavior,
  not byte-diffs, is ground truth.
- Error-path tests assert diagnostics (undefined/duplicate symbols) name the
  symbol and file.
- `readelf` structural validation.
- Planned: differential testing against GNU ld/mold outputs (wild's
  `linker-diff` approach), fuzzing the parser, and linking real-world
  corpora (musl libc, then full applications) as gates for each roadmap
  milestone.

## Benchmarking

`scripts/bench.sh` generates a synthetic N-object corpus and compares bald
against every linker on the machine. Current status (201 objects, 4 cores,
debug-free release build): **bald ~9ms vs GNU ld ~30-35ms**. This corpus is
tiny — the point today is catching regressions, not bragging. Real
benchmarks (mold's and wild's corpora: clang, chromium, rustc artifacts)
come with archive + dynamic linking support.
