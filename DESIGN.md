# bald — design and performance strategy

Goal: the world's fastest linker. Correctness is non-negotiable; speed is the
product. We studied mold (C++/TBB) and wild (Rust/rayon) — currently the two
fastest ELF linkers — and this document records what we're taking from each,
what we're doing differently, and the roadmap.

## Where the time goes

Both mold's and wild's profiles agree on the shape of a link:

| Phase        | Share of wall time (wild, rustc-sized link) |
|--------------|---------------------------------------------|
| Write (copy + relocate) | ~36% |
| Layout / GC  | ~24% |
| Symbol resolution | ~18% |
| Symbol DB build | ~8% |
| Shutdown (munmap, drops) | ~9% |

Every design decision below is aimed at one of those buckets.

## Core principles

1. **Zero-copy everything.** Inputs are mmapped and `#[repr(C)]` ELF structs
   are cast directly onto the mapped bytes (`bytemuck`). No intermediate IR,
   no per-symbol allocations. Input mmaps are deliberately leaked — a linker
   is a short-lived process; the kernel reclaims pages at exit far faster
   than any allocator can (mold `madvise(MADV_DONTNEED)`s and `_exit(0)`s for
   the same reason).

2. **Serial pass list, parallel passes.** mold's concurrency model: the
   driver is a simple sequential list of phases, and each phase is internally
   a parallel loop. No futures, no channels, no cross-phase pipelining to
   reason about. wild shows selective phase overlap (string merging ‖ GC)
   is worth doing later, but the baseline model stays simple.

3. **Fused copy + relocate.** Relocations are applied while the copied bytes
   are still hot in cache. mold's design doc calls the relocation cost
   "effectively zero" when fused with the copy. We do this from day one.

4. **Size everything, then split the output.** Compute the exact size and
   offset of every output range first; then split the output mmap into
   disjoint `&mut [u8]` slices (one per input section) and fill them from
   rayon tasks. This is wild's `OutputSectionPartMap` insight expressed in
   safe Rust: parallel writing needs no locks and no unsafe because
   disjointness is proven by construction (`split_at_mut`).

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

## Current pipeline (v0)

1. **Parse** — rayon-parallel mmap + zero-copy header/symtab/rela table
   validation per file.
2. **Resolve** — sequential pass building the global symbol table with ELF
   precedence (strong > common > weak > undef), duplicate/undefined
   diagnostics batched so users see all errors at once. Also emits per-file
   `symbol index → global index` arrays for the hot path.
3. **Layout** — bin input sections into output sections (mold-style
   `.text.*` → `.text` name canonicalization); parallel relocation scan
   decides GOT slots and validates relocation types before we spend any
   time on layout; commons allocated in `.bss`; sections ordered R → RX → RW
   (NOBITS last) and grouped into PT_LOAD segments; addresses and file
   offsets assigned; every symbol value precomputed into per-file arrays
   (parallel).
4. **Write** — output file mmapped at final size, split into disjoint slices,
   parallel fused copy+relocate, then GOT contents, ELF/program/section
   headers. No msync — the page cache is coherent without it.

### v0 feature set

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

Archives (GNU and thin, incl. long-name tables) follow mold's model: the
archive symbol table is ignored entirely, every member is parsed up front
(zero-copy slices of the parent map, realigned only when the 2-byte ar
alignment demands it), and extraction is a reachability fixpoint
(`resolve::select_live`): a member goes live when a still-unsatisfied
strong reference resolves to it, or when it upgrades a common (tentative)
definition to a real one. Weak refs never extract; weak defs suppress
extraction. Consequences: `--start-group` is a no-op (circular archive
deps just work), and extraction is independent of thread count and
archive position — a deliberate, saner deviation from GNU ld's
left-to-right rescan, same as mold. `-L`/`-l`/`-l:file` search implemented.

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

### riscv64 ELF (in progress, multi-session)

Phase 1 (done): `Arch::Riscv64` threaded through the pipeline (EM_RISCV,
per-arch dynamic-reloc numbers, e_flags carried from the inputs so the
float-ABI/RVC bits survive), and the static relocation set — R_RISCV_32/
64/32_PCREL, HI20/LO12_I/LO12_S (medlow absolute), PCREL_HI20/PCREL_LO12_
I/S (medany), CALL/CALL_PLT (the auipc+jalr pair), BRANCH, JAL,
RVC_BRANCH/RVC_JUMP (compressed), ADD/SUB/SET width relocations, TPREL_*
(local-exec), and RELAX/ALIGN treated as no-ops (bald does not relax —
always correct, occasionally a couple of instructions larger). The
distinctive riscv wrinkle is handled: a PCREL_LO12's symbol is a local
label at the paired auipc, so a section is applied as a unit — every high
part is indexed by its address first, then each low part recovers its
value from that index. `.riscv.attributes` is kept from the first input
rather than invalidly concatenated. So bald links static riscv64
executables (medlow and medany). Validated structurally and by decoding
each relocation's result against the target symbol's address (no qemu
here to execute).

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
(bald does not relax riscv TLS, so the sequence stays as emitted — a
shared object keeps it, dlopen-safe). The tls_index dynamic-reloc types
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

Not yet relaxed: GP-relative pairs (`lui/auipc + addi/load` → a single
gp-relative access) and TLS local-exec. Both are marginal — GP relaxation
would need the target inside the ±2 KB window around `__global_pointer$`
(even ld.lld rarely fires it), and TLS-LE saves one instruction per
access. `__global_pointer$` itself *is* defined (at `.sdata`/`.data` +
0x800, matching GNU ld), so the crt's `gp` setup links; only the
instruction-folding relaxation is skipped. Their absence only means
occasionally-larger output, never incorrect output.

### Linker scripts: SECTIONS (done)

A script (`-T`/`--script`) is the one place where the layout is not the
linker's to choose. `bald-script` parses the language — expressions with the
location counter, output section descriptions, input section patterns,
symbol assignments — and the two consumers apply it: binning (which output
section an input section joins, and in what order) and layout (what address
each output section gets, and what the script's symbols are worth).

Two forms, and they mean opposite things:

- **Replacing** (`SECTIONS { ... }` alone) — the script owns the image.
  `bald-layout::script` walks the commands with a location counter, hands
  each output section its address, and builds the LOAD segments from the
  addresses that fall out. Sections the script never names are orphans:
  they keep the output name bald would have given them and are placed after
  the last script section of their own permission class, on a fresh page
  when the class changes, which is where GNU ld puts them too.
- **Adding** (`SECTIONS { ... } INSERT AFTER .data;`) — the ordinary layout
  runs untouched and the script's output sections are moved next to the
  section its INSERT names. Addresses, segments, RELRO and the dynamic
  machinery stay bald's; the script only routes input sections and defines
  symbols. This is the form that composes with a real C runtime, and the
  form `gcc -Wl,-T` scripts in the wild most often take.

The ordering an input spec asks for crosses files: `*(.text.hot) *(.text)`
puts every hot section, from every object, before every cold one. Binning
records each placed section's spec rank as it walks the files, then replays
each script-named output section's body over what it collected — spec by
spec, with `. = ALIGN(n)` padding and symbol assignments landing between
them. Ties inside one spec keep input order, or sort by section name under
`SORT_BY_NAME`. A script link takes binning's serial walk for this reason:
the parallel path packs per-file chunks whose offsets are final before any
cross-file order could be applied.

Symbols the script assigns resolve like other linker-defined names —
resolution binds object references to them before any value exists, layout
fills the value in from where the walk had got to. A `PROVIDE` only defines
a name something referenced and nothing else defined. An assignment inside
a section body records its offset into that section at binning time, so its
value is the section's address plus that offset however the section moves.

`KEEP` roots its sections against `--gc-sections`, `/DISCARD/` drops
sections before anything else looks at them (the merged
`.note.gnu.property` included), and `*(COMMON)` names the section commons
are allocated in.

Not supported, and rejected by name rather than half-applied: `MEMORY`
regions and `>REGION`, `PHDRS` and `:phdr`, `AT()`/`AT>` load addresses,
`OVERLAY`, the `BYTE`/`SHORT`/`LONG`/`QUAD`/`FILL` data commands, section
fill values, `INCLUDE`, and `DATA_SEGMENT_ALIGN` and friends. A script link
also concatenates `SHF_MERGE` sections instead of deduplicating their
fragments — the dedup decides output names deep inside a parallel scan that
never sees the script — and builds no PT_GNU_RELRO in the replacing form,
since a RELRO region is padding the linker inserts and the addresses are
the author's. Two fuzzers keep the semantics honest against GNU ld:
`scripts/fuzz-script-sections.py` for the INSERT form and
`scripts/fuzz-script-replace.py` for the replacing one, both modeling spans,
order and (for the replacing form) absolute addresses independently and
requiring GNU ld to reproduce the model before bald is judged against it.

### Deliberate limitations (roadmap order)

1. **riscv64 GP-relative / TLS relaxation** — call relaxation (the
   dominant case — every function call) works; the marginal GP-relative
   and TLS-LE relaxations do not, so bald's riscv output is occasionally a
   couple of instructions larger than a fully-relaxing linker's — always
   correct, just not minimal.
2. **Incremental LTO under -r**: a `-r` link of IR inputs re-emits IR the
   plugin can't fold, so bald rejects that combination.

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
