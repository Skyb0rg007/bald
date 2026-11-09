# Audit 34 — MINORARCH: LoongArch64, m68k and SH-4 ELF linking

Deep dive on the three minor ELF targets in both personalities, in the
manner of I386.md/PPC64.md. LoongArch relaxation belongs to RELAX.md and is
left out here. References: GNU ld 2.44 (Ubuntu cross binutils for
`loongarch64-linux-gnu`, `m68k-linux-gnu`, `sh4-linux-gnu`) and LLD 23.1.1
for LoongArch; LLD has no m68k or SuperH port, so those two are compared
with GNU ld only. Programs were built with the Ubuntu GCC cross compilers
(gcc-14 for LoongArch, gcc-13 for m68k and SH-4) against the glibc 2.39
cross sysroots and run under `qemu-{loongarch64,m68k,sh4}-static`.
Hand-written assembly went through GNU as 2.44 and LLVM MC.

Tests: `crates/bald/tests/audit34_minorarch.rs` (whole linker, LLVM MC
inputs) and `crates/bald-args/tests/audit34_minorarch.rs`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-MINORARCH-01 | Output `.eh_frame` has `sh_addralign` 8 on every ELFCLASS32 target (m68k, SH-4, i386, ...) in both personalities; GNU ld 2.44 and LLD 23 keep the inputs' largest (4; 2 for GCC's m68k objects) | wrong-output (low) | `crates/bald-layout-unwind/src/lib.rs` `attach_eh_frame` (`payload_alignment = 8`) | `crates/bald/tests/audit34_minorarch.rs::a34_minorarch_01_eh_frame_keeps_word_alignment_on_elfclass32` | failing |
| A34-MINORARCH-02 | LoongArch extreme code model: the `GOT64_PC_LO20`/`GOT64_PC_HI12` halves of a GD/LD sequence allocate an address GOT slot for the TLS symbol (an unrelocated slot for a global, an `R_LARCH_RELATIVE` one for a local), both personalities; GNU ld 2.44 and LLD 23 allocate only the tls_index pair (A34-RELOC-03 fixed only `GOT_PC_LO12`) | wrong-output (low) | `crates/bald-reloc-scan-loongarch64/src/lib.rs` `scan` (`GOT64_*`/`GOT_LO12` arm → `out.got_address`) | `crates/bald/tests/audit34_minorarch.rs::a34_minorarch_02_loongarch_extreme_tls_gd_ld_halves_allocate_no_address_slot` | failing |
| A34-MINORARCH-03 | GNU mode m68k: `--got=single` / `--got=target` (the default GOT scheme on m68k-linux) refused as "unknown flag"; GNU ld 2.44 accepts them | rejection | `crates/bald-args-parse-c/src/compat.rs` `handle` | `crates/bald-args/tests/audit34_minorarch.rs::a34_minorarch_03_gnu_m68k_accepts_the_default_got_scheme_options` | fixed |
| A34-MINORARCH-04 | GNU mode LoongArch: `_PROCEDURE_LINKAGE_TABLE_` (LOCAL OBJECT at `.plt`) missing from `.symtab`; GNU ld 2.44's backend sets `want_plt_sym` and always defines it with the PLT | wrong-output (low) | `crates/bald-elf-reserved-symbols/src/lib.rs` (GNU linkage symbols stop at `_GLOBAL_OFFSET_TABLE_`/`_DYNAMIC`) | `crates/bald/tests/audit34_minorarch.rs::a34_minorarch_04_gnu_loongarch_lists_the_procedure_linkage_table_symbol` | failing |
| A34-MINORARCH-05 | GNU mode: `__GNU_EH_FRAME_HDR` is defined only when an input references it; GNU ld (`_bfd_elf_maybe_strip_eh_frame_hdr`, 2.42 and 2.44) defines it LOCAL at `.eh_frame_hdr` whenever it writes the header (LoongArch every output kind; x86-64 2.44 too) | wrong-output (low) | `crates/bald-elf-reserved-symbols/src/lib.rs` `eh_frame_hdr` (`mid.lookup_def` gate) | `crates/bald/tests/audit34_minorarch.rs::a34_minorarch_05_gnu_eh_frame_hdr_symbol_is_always_listed` | failing |
| A34-MINORARCH-06 | m68k (both modes): GOT slots are allocated in encounter order, so a `GOT8O`/`GOT16O` offset overflows once enough wide (`GOT32O`) slots precede it (40 + 1 for 8-bit; 8300 + 1 for `-fpic` 16-bit beside `-mxgot` code); GNU ld 2.44 lays out 8-bit, then 16-bit, then 32-bit entries and links | wrong-decision (valid link refused) | GOT slot order for m68k (`crates/bald-reloc-scan-m68k/src/lib.rs` `scan` demands in relocation order) | `crates/bald/tests/audit34_minorarch.rs::a34_minorarch_06_m68k_narrow_got_offsets_get_the_first_slots` | failing |
| A34-MINORARCH-07 | Dynamically linked executables (both modes): each own-module tls_index (GD of a local/non-preemptible variable, LD pair) gets a symbol-less `R_*_TLS_DTPMOD*` record; the executable's module ID is the constant 1 in LLD 23 (every executable) and GNU ld 2.44 (LoongArch every executable; SH-4 non-PIE) | wrong-output (low) | `crates/bald-output-dyn-records/src/tls.rs` `write` (`dynamic.loader && (shared \|\| !(riscv \|\| arm))`) | `crates/bald/tests/audit34_minorarch.rs::a34_minorarch_07_executable_own_tls_module_id_is_a_constant` | failing |
| A34-MINORARCH-08 | GNU mode LoongArch: a call or tail call (`B26`, `CALL36`) to an undefined weak function without a PLT entry branches to itself (`bl 0`, `b 0`, `jirl $ra,$ra,0`); GNU ld 2.44 rewrites it to a jump to address 0 (`jirl $ra/$zero, $zero, 0`), so an unguarded call faults instead of spinning | wrong-output (hang instead of fault) | `crates/bald-output-apply-loongarch64/src/lib.rs` `apply_section` (branch arm, `d = 0` for GNU) | `crates/bald/tests/audit34_minorarch.rs::a34_minorarch_08_gnu_loongarch_call_of_undefined_weak_jumps_to_zero` | failing |

## Method and clean areas

- Runtime matrix: `lib.c`/`main.c` (PLT calls, function-pointer equality
  across modules, copy relocations, TLS GD/LD/IE/LE in library and
  executable, weak undefined, protected and hidden data) built with GCC at
  `-O0`/`-O2`/`-Os`, `-fpic`/`-fPIC`, m68k `-mxgot`/`-m68040`/`-m68060`,
  SH-4 `-m4-nofpu`/`-m4a`/`-ftls-model=*`, LoongArch every code model,
  `-mno-explicit-relocs`, `-mtls-dialect=desc`, `-fno-plt`, `-mno-relax`,
  linker `--no-relax`, `-z now`, `-Bsymbolic`, `--gc-sections --icf=all`;
  linked non-PIE, PIE, static and (LoongArch) static-PIE by GNU ld, bald in
  both personalities and (LoongArch) LLD, every executable run against every
  library: all bald outputs give the reference result. The repository's
  glibc fixtures (`eh_forced_unwind.c`, `ifunc.c`, `hello_qsort.c`, ...) run
  likewise. (The in-tree `m68k.rs`/`sh4.rs` suites skip on this host: no
  `m68k-linux-gnu-gcc`/`sh4-linux-gnu-gcc` on `PATH`.)
- Structural diffs (dynamic relocations per symbol, `.dynsym`, dynamic tags,
  section flags/alignment, `.symtab` linker symbols) against GNU ld 2.44 and
  LLD 23: beyond the entries above only documented choices remain (mold's
  m68k/SH-4 PLT shapes, `.got`/`.got.plt` split, read-only static `.got`,
  SH-4/m68k TLS kept un-relaxed, refused protected copies, refused
  ColdFire variant merges, LoongArch descriptors always rewritten in
  executables).
- LoongArch relocation arithmetic agrees with GNU ld 2.44 and LLD 23 at
  forced addresses: `PCALA_HI20/LO12` + `PCALA64_LO20/HI12` for 17 targets
  at 5 PCs (negative deltas, bit 11 and bit 31 carries), `ABS_*`/`ABS64_*`
  and `TLS_LE*`/`LE64_*` for 14 values, B16/B21/B26/PCREL20_S2/CALL36 at
  both range edges (GNU 2.44 refuses the exact negative minimum; LLD and
  bald accept), ADD/SUB 6/8/16/32/64 and ULEB128 (GNU 2.44 garbles a
  negative ULEB128; bald matches LLD), `32_PCREL`/`64_PCREL` to imports
  (canonical PLT as in LLD), DWARF 5 with relaxation.
- m68k `TLS_LDO32` in debug sections carries the 0x8000 bias as GNU does;
  SH-4 `-r` in-place addends match GNU byte for byte; SH-4 big-endian static
  programs match their little-endian twins and run under `qemu-sh4eb`;
  e_flags merging matches GNU for m68k 68000/68020+ and SH variants.

Not filed (documented, other ledgers' areas, or GNU defects):

- Relaxation (RELAX.md's area): GNU-mode LoongArch never relaxes the old
  local-exec form (`lu12i.w`+`ori`[+`lu32i.d`+`lu52i.d`]) that GNU ld 2.44
  shrinks to one `ori $zero` within 4 KiB of TP; under `--no-relax` bald
  still rewrites `TLS_LE_LO12_R`'s base to `$tp` (same value, different
  bytes from GNU and LLD); ld.lld-mode TLS descriptor rewrites keep the
  `pcalau12i`/`addi.d` where LLD writes `nop`s.
- PIE undefined weak calls without a DSO input settle to zero (all targets;
  same root as A34-DIAG-20, already noted by GNUOPTS).
- m68k `R_68K_PLT32O`: GNU writes the entry's offset within `.plt` (its
  static links assert); bald writes `L - GOT`. The reference is
  unspecified, GCC never emits it.
- GNU quirks bald need not copy: m68k PIE exporting GOT-addressed locals,
  m68k `-shared` IE without `DF_STATIC_TLS`, LoongArch `.got.plt[0]` = -1,
  SH-4 `R_SH_GOTOFF` to an import refused by GNU (bald copies it), GNU's
  static `-mno-relax` LoongArch executables crashing.
