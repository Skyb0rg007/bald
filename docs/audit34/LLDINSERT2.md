# Audit 34 (round 17) — ld.lld-mode `INSERT` / `OVERWRITE_SECTIONS`, new dimensions (LLDINSERT2)

Current repair status (2026-11-10): selected finding LLDINSERT2-02 is fixed in `cbddef8161ed09687366cd9481ec0475ad531bf4`; see the [repair and verification report](open18-2026-11-10/README.md). LLDINSERT2-01 was already repaired by `2fced2a5de` before selection, remains outside this 18-finding count, and its priority-order neighbors pass. The original audit observations and counts below remain historical.

Round 17 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed. Reference: LLD 23.1.1
(`target/reference-lld/*/ld.lld`), bald run as `ld.lld`.

Method: hand matrices and two small generators, every value compared one
per line with LLD 23.1.1's program (`--version` "LLD 23.1.1"; bald symlinked as
`ld.lld`), plus self-consistency checks of `LOADADDR`/`ADDR`/`SIZEOF` data
commands against the output's section headers and PT_LOAD `p_paddr`:

- dlopened/dlclosed (twice) C++ shared library, gcc and clang, with
  `INSERT`/`OVERWRITE_SECTIONS` fragments holding exception-throwing code,
  IFUNC resolvers, TLS readers (GD, IE, TLSDESC/`gnu2`, AArch64 TLSDESC,
  RISC-V GD), versioned symbols (`dlvsym` of `ver_fn@V1`/`@@V2`),
  priority constructors, read-only/writable/NOBITS tables; second-thread
  TLS checks; `-z now`/`lazy`/`norelro`/`separate-code`, `--hash-style`,
  `--gc-sections` (+`KEEP`, `-z nostart-stop-gc`), `--icf=all/safe`,
  `-z keep-text-section-prefix`; x86-64 native, AArch64 and RISC-V 64
  under qemu; 150 random moves of the library's own built-in sections;
- `OVERWRITE_SECTIONS` of `.dynamic`, `.got`, `.got.plt`, `.dynsym`,
  `.dynstr`, `.gnu.hash`, `.hash`, `.rela.dyn`, `.rela.plt`, `.plt`,
  `.eh_frame_hdr`, `.eh_frame` (`SORT`), `.gcc_except_table`,
  `.gnu.version*`, `.note.gnu.build-id`, `.init_array`/`.fini_array`
  (`SORT`, `SORT_BY_NAME`, `SORT_BY_INIT_PRIORITY`, `SORT_NONE`),
  `.tdata`/`.tbss`, in libraries and in PIE/non-PIE/static/static-PIE
  C++ executables (exceptions, IFUNC, over-aligned TLS, constructors);
- `INSERT` with `--gc-sections`/`KEEP`, `--icf=all`,
  `--symbol-ordering-file`, `--shuffle-sections`,
  `-z keep-text-section-prefix` (`INSERT AFTER .text.hot`),
  `--call-graph-profile-sort`, `--emit-relocs`, and `-r` (fragment in the
  `-r` link, final link by LLD and by bald; 150 generated freestanding
  fragments on six targets);
- `MEMORY` with `> RAM AT> ROM` fragments mixed with the default layout,
  `AT()`, `LOADADDR` (glibc and freestanding);
- several `-T` files: a full `SECTIONS` script with `INSERT` and
  `OVERWRITE_SECTIONS` fragments in every order, chained `INSERT` anchors
  across files, two full scripts;
- freestanding generated programs (≈2,900 links: random `INSERT` /
  `OVERWRITE_SECTIONS` fragments with header/`:`/`SUBALIGN`/dot alignment,
  `. += N`, data commands, top-level assignments, on x86-64, i386, AArch64
  LE/BE, ARM/Thumb BE8, ARM LE, ppc64 ELFv2 BE and LE, ppc32, sparc64,
  RISC-V 64, s390x, LoongArch 64 under qemu, seven option sets).

Tests: `crates/bald/tests/audit34_lldinsert2.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-LLDINSERT2-01 | ld.lld mode: any `OVERWRITE_SECTIONS`-only script (even `OVERWRITE_SECTIONS { .foo : { *(.foo) } }`) turns off the priority sort of orphan `.init_array`/`.fini_array`, so GCC `constructor(N)`/`destructor(N)` run in input order (`cabd\|A\nCB`; LLD 23.1.1 and bald without a script or with `INSERT` print `abcd\|CBA`); executables (`-no-pie`, `-pie`, `-static`) and dlopened shared libraries, x86-64 glibc | A (wrong order) | `crates/bald-script-sections/src/lib.rs` `Sections::owns_addresses` (true without `INSERT`) used as "scripted" for `crates/bald-layout-bin-ordering/src/lib.rs` `sort_init_priority` | `a34_lldinsert2_01_lld_overwrite_sections_keeps_init_priority_order` | failing |
| A34-LLDINSERT2-02 | ld.lld mode `INSERT` with a dot `ALIGN` or header `ALIGN(n)` under `-z noseparate-code --no-rosegment`: a code section placed after read-only sections is moved up a page as if it began a new PT_LOAD, but the first writable PT_LOAD keeps its address in that same page, so the loader maps the code page RW (no X) and the program dies with SIGSEGV (`SECTIONS { .ins.ro : { *(.ins.ro) . = ALIGN(32); } .ins.text : { *(.ins.text) } } INSERT AFTER .eh_frame;`, glibc `-no-pie`/`-pie`/`-static` on x86-64; freestanding `.x ALIGN(64) : { *(.x) } .ins.text : { ... }` after `.rodata` on 12 of the 13 targets tried, ppc64 BE through another generated fragment); LLD 23.1.1 prints `42 4`; either flag alone links correctly | A (crash) | ld.lld-mode `INSERT` reflow, `crates/bald-layout-assign-addresses/src/insert.rs` `assign` | `a34_lldinsert2_02_lld_insert_align_noseparate_code_no_rosegment_keeps_code_executable` | fixed ([verification](open18-2026-11-10/README.md)) |

Counted: 2 distinct strict-criteria bugs, both A.

Not counted:
- Same symptom as A34-LLDINSERT2-02 with `OVERWRITE_SECTIONS` instead of
  `INSERT`: `OVERWRITE_SECTIONS { .text : { *(.text) . = ALIGN(8); } }`
  (or `.ins.text : { . = ALIGN(8); }` after `.text`) with
  `-z noseparate-code --no-rosegment` crashes on all 13 targets. LLDINSERT
  attributed `OVERWRITE_SECTIONS` dot-`ALIGN` crashes to A34-INSERTRUN2-02,
  so it is not filed again; the repair of -02 probably covers it.
- `--icf=all` with an `INSERT`/`OVERWRITE_SECTIONS` script that puts two
  identical functions into one output section: LLD folds them (pointer
  equality 1), bald does not (0). This is a missed optimisation, and the
  program bald links is correct C.
- `INSERT` fragments with `--gc-sections` that reference `__start_`/`__stop_`
  of a section only those symbols keep alive: LLD refuses (default
  `-z start-stop-gc`), bald links. This accepts invalid input.
- `.ins.d : { } AT(...)` (wrong syntax): LLD rejects it, bald accepts it.
  `OVERWRITE_SECTIONS` with `AT()` on PC32 references: LLD refuses, bald
  links a correct program.
- `AT> ROM` LMA starts 64 bytes into the region in some bald layouts, and
  LLD does the same in others. `LOADADDR` always equals `p_paddr`.
- `SUBALIGN(4)` below the natural alignment of 8-byte data: both linkers
  can misalign the data (sparc64 SIGBUS, AArch64 relocation alignment
  error). Which one fails depends on the layout.
- LLD 23.1.1's own failures (bald right): `.tbss` or a non-TLS section
  moved between `.tdata` and `.tbss` in a shared library (LLD's TLS
  values are garbage or it crashes; bald also reads a non-zero `.tbss`
  when `.tbss` is moved after `.rodata`, which is invalid input);
  `.ins.data` placed after `.got`/`.dynamic`; `SIZEOF(.data)` of a later
  overwritten section in a data command reads 0 (`-T full.ld -T ow.ld`);
  "does not converge" for `OVERWRITE_SECTIONS` sections inside a full
  script; data-command-only `OVERWRITE_SECTIONS` descriptions segfault.
- Big-endian ARM without `--be8` is refused (`unsupported-feature`, a
  known limitation). LLD 23.1.1 links BE32.
