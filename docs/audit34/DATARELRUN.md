# Audit 34 — DATARELRUN (round 16 strict criteria)

Repair update (2026-11-10): the filed round-16 findings below are addressed;
see [repair details and rebuilt validation](round16-repairs.md). Discovery
statuses and older coverage notes describe their original baselines.

Round 16 strict criteria (same as round 10): only (A) wrong run-time
behaviour, (B) linker crash, (C) output a real consumer rejects, (D) valid
link refused.

Method: a generator of pointer-word tables (`.8byte`/`.4byte`/`.2byte`, aligned
and at odd addresses, addends 0, +4, -8, +0x100, +0x12340, +0x123456789,
-0x7ffffff0) placed in `.data`, `.data.rel.ro`, `.data.rel.ro.local`,
`.rodata` (text relocations under `-z notext`), `.tdata` (pointers inside the
TLS initialiser, checked in the main thread and a second thread), custom
writable/read-only sections, ICF-candidate `.rodata.*` sections and a COMDAT
group, naming globals (default/hidden/protected), local labels (section
symbols), `.bss`/NOBITS/COMMON objects, functions (called through the word),
IFUNCs (also in `.init_array`), `__start_`/`__stop_`, merged strings and
`.rodata.cst8` constants through global and section symbols, linker-defined
symbols (`_DYNAMIC`, `__ehdr_start`, `__init_array_*`, `__GNU_EH_FRAME_HDR`,
`_GLOBAL_OFFSET_TABLE_`, `etext`/`edata`/`end`, `__rela_iplt_*` ...; checked
against the loader's program headers and dynamic tags), `--defsym` and script
symbols (`ADDR`, `PROVIDE`, `PROVIDE_HIDDEN`, INSERTed section bounds),
absolute and undefined weak symbols, a shared library's data and functions
(copy relocations, canonical PLT entries) and TLS offsets (`@dtpoff`,
`@tpoff`, `@dtprel`, `@tprel`, `.dtpreldword`, `(tlsldo)`, `%r_tls_dtpoff`),
plus PC-relative words. Each word is compared at run time with the address of
its target taken by code (and dereferenced/called). Targets: x86-64, i386,
AArch64, ARM and Thumb, RISC-V 64, ppc64le, ppc64 ELFv1, ppc32, s390x,
LoongArch64, SPARC64, m68k, SH-4 (glibc 2.39 cross sysroots, qemu-user).
Outputs: exe, PIE, static, static PIE, shared library. Variants: base,
`-z pack-relative-relocs`, `-r` then final link (same linker, reference `-r`
then bald, bald `-r` then reference), `--gc-sections` (also with
`-ffunction-sections -fdata-sections`), `-z nocombreloc`,
`--apply-dynamic-relocs`, `--icf=all`, `-z now -Bsymbolic`,
`-Bsymbolic-functions`, version script hiding everything, `-z nocopyreloc`,
an INSERT script with assignments, non-zero image base
(`-Ttext-segment`/`--image-base`), `--symbol-ordering-file`, layout flags.
References: GNU ld 2.44 (Ubuntu 25.04 cross builds) and LLD 23.1.1.

| ID | Cat | Title | Severity | Location | Test | Status |
|----|-----|-------|----------|----------|------|--------|
| A34-DATARELRUN-01 | A | ld.lld mode PIE `-z notext`: a read-only absolute word naming a shared library's symbol that has a copy relocation (e.g. because `gcc -fPIE` code reads it PC-relatively) or a canonical PLT entry gets no dynamic relocation and keeps its link-time address (LLD 23 writes `R_X86_64_64 sym`; GNU mode and GNU ld are right). x86-64, AArch64, s390x, ARM | wrong-output (run time) | `crates/bald-layout-dyn/src/lib.rs` calls `bald_layout_dyn_inputs::sizes::readonly_imports` (drops read-only sites naming copies/canonical PLTs, LLD's `-z text` rule) without checking `-z notext` (from 5859016e5e) | `crates/bald/tests/audit34_datarelrun.rs::lld_pie_notext_readonly_word_naming_a_copied_import_is_relocated` | failing |
| A34-DATARELRUN-02 | D | GNU-mode ppc64 (ELFv2 and ELFv1) `-shared -z notext`: a PC-relative word (`R_PPC64_REL64`/`REL32`) in a read-only section naming a preemptible symbol is refused ("cannot bind to a preemptible symbol in a shared library"); GNU ld 2.44 writes dynamic `REL64`/`REL32` text relocations, as bald itself does for the same word in writable data, and the library runs under qemu (glibc 2.39) | rejection | `crates/bald-reloc-scan-ppc64/src/lib.rs` GNU-mode `R_PPC64_REL32 \| R_PPC64_REL64` loader-word arm gated on `SHF_WRITE` only (not `notext_words`) | `crates/bald/tests/audit34_datarelrun.rs::gnu_ppc64_shared_notext_readonly_pc_relative_word_to_a_preemptible_symbol_links` | failing |

Category summary: 1 A (failing), 1 D (failing). No B or C bug was found.

Verification: both tests fail on `3dee9e1b84` main (`/home/user/bald`'s
`cargo test -p bald --test audit34_datarelrun`). -01 runs natively: the PIE
prints `BAD BAD` when linked by bald as `ld.lld`, `OK OK` / `call 51` when
linked by LLD 23.1.1, GNU ld 2.44 or bald as `ld`. -02: GNU ld 2.44
(`powerpc64le-linux-gnu-ld`) links the same llvm-mc objects and writes
`R_PPC64_REL64`/`R_PPC64_REL32` against `g_data`; libraries of that shape
from GNU ld ran correctly under qemu-ppc64le and qemu-ppc64 (ELFv1).

## Coverage that came back clean

About 1,700 pointer words per program, each checked individually, over
13 targets × 5 output kinds × ~20 variants (≈1,300 links per personality):

- every section kind above, including pointers inside `.tdata` initialisers
  (main thread and a new thread), IFUNC pointers in `.tdata`, `.data.rel.ro`
  and `.init_array`, misaligned words (RELR left them in RELA; sparc64/ppc
  unaligned dynamic types), 16/32/64-bit widths, large and negative addends;
- `-z pack-relative-relocs`, `-z nocombreloc`, `--apply-dynamic-relocs`,
  `-r` then final link in all four linker pairings, `--gc-sections`
  (with and without `-ffunction-sections -fdata-sections`), `--icf=all`,
  `-z now -Bsymbolic`, `-Bsymbolic-functions`, version scripts, non-zero
  image base, `--symbol-ordering-file`, `-z [no]separate-code`, `-z norelro`,
  `-z start-stop-gc`;
- merged strings and `.rodata.cst8` through section symbols with addends
  that select other pieces, tail-merged strings, COMDAT dedup with
  self-pointers, COMMON and NOBITS targets, linker-defined symbols checked
  against `PT_DYNAMIC`/`PT_GNU_EH_FRAME`/`DT_INIT_ARRAY`/`DT_FINI_ARRAY`/
  `DT_PREINIT_ARRAY`/the ELF header mapping, `.init_array.N`/`.ctors`
  ordering (GNU folds `.ctors` into `.init_array`, LLD and bald's ld.lld mode
  do not; same order as the reference);
- cross-module address identity of a library's data and functions (copy
  relocations, canonical PLT entries), library words naming its own symbols
  that the executable copies (`-z notext` text relocations included);
- TLS offset words (`DTPOFF`/`DTPREL`/`TLS_LDO`/`TPOFF`/`TPREL`) in data,
  read-only data and shared libraries.

## Not counted

- Reference bugs where bald is right: LLD 23 resolves x86-64/i386/s390x
  `DTPOFF` data words in executables to the TP offset; GNU ld 2.44 writes 0
  for ppc64 `@tprel` data words in executables, adds 0x1000 to ppc64/ppc32
  `@dtprel` words in shared libraries, adds 16 to SH-4 `@DTPOFF` words, writes
  TP-relative s390x `@dtpoff` words, segfaults ppc64(le) static programs and
  asserts on LoongArch PIEs and x86-64 text relocations against IFUNCs; LLD
  23 crashes s390x static-PIE/RELR programs. GNU ld relocates absolute
  symbols (and absolute-valued script symbols such as `PROVIDE(x = g + 8)`)
  in ARM, m68k, SH-4, SPARC64, RISC-V and s390x PIEs/libraries (known, see
  SYMRUN).
- LLD 23 itself writes the same link-time values as A34-DATARELRUN-01 when
  `-z notext` is absent (read-only word naming a copy in a PIE, no error);
  bald's ld.lld mode follows it there (the `-z text` half of
  `readonly_imports`).
- ld.lld-mode i386 PIE with an IFUNC address in `.init_array`: LLD 23 and
  bald both point the slot at a PIC `.iplt` entry that needs `%ebx`, the
  program crashes in glibc's init loop; GNU mode is right.
- LoongArch `.8byte lib_sym - .` (assembled as `ADD64`/`SUB64`) against a
  shared library's symbol: refused in both modes (documented deliberate,
  RELOCRUN not-counted list); LLD 23 resolves it through the copy/PLT.
- GNU-mode PC-relative words (`R_PPC_REL32`, `R_68K_PC32`, `R_SH_REL32`,
  `R_SPARC_DISP32`, `R_390_PC32`) naming a preemptible symbol in a shared
  library are refused where GNU ld 2.44 emits a working dynamic record:
  documented in docs/compatibility.md ("PC-relative references to
  preemptible symbols from shared libraries" are refused), so not filed.
  GNU's ARM `R_ARM_REL32` and x86-64 `R_X86_64_PC64` dynamic records are
  rejected by glibc, so bald's refusals there are right.
- GNU-mode s390x non-PIE executable with `-z nocopyreloc`: every symbolic
  `R_390_64` record naming a library object is written twice at the same
  offset. RELA absolute records are idempotent, so the loaded image is the
  same (no other target or option combination duplicated a record).
- Pointers past the end of a merged string reached through a global symbol
  (`sym + addend` beyond the piece) land on whatever follows the piece in
  every linker; not a defined value.
