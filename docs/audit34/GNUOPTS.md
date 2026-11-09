# Audit 34 — GNUOPTS (GNU ld option effects on the output)

Differential of bald's GNU personality against GNU ld 2.42 (native x86-64,
i386 via `-m elf_i386`) and GNU ld 2.44 (x86-64/AArch64 cross builds, for
`--section-ordering-file` and `--rosegment`), comparing what an option does
to the output: dynamic tags, relocations, symbol tables, segment layout,
instruction relaxation, and accept/refuse.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-GNUOPTS-01 | `--just-symbols DIR` / `--just-symbols=DIR` (or a missing path) is read as a symbol file; GNU's `--just-symbols` shares `-R`'s code, so a directory is an rpath (`DT_RUNPATH`) | wrong-output (rejection) | `crates/bald-args-parse-a/src/elf.rs` `handle` | `crates/bald-args/tests/audit34_gnuopts.rs::a34_gnuopts_01_just_symbols_directory_is_an_rpath` | verified on 2026-11-09 |
| A34-GNUOPTS-02 | `-z unique-symbol` renames the linker's own locals (`_DYNAMIC` → `_DYNAMIC.0`); GNU numbers only input locals | wrong-output (low) | `crates/bald-layout-assign/src/lib.rs` (`number_locals` after `metadata_locals` is appended) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_02_unique_symbol_keeps_linker_made_local_names` | verified on 2026-11-09 |
| A34-GNUOPTS-03 | `--section-ordering-file` naming an output section the default script lacks (`.text.hot : {...}`) is accepted and creates it; GNU ld 2.44 "output section '.text.hot' must already exist" | acceptance | `crates/bald-layout-bin-ordering/src/section_order.rs` `fragment` | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_03_section_ordering_file_refuses_a_new_output_section` | verified on 2026-11-09 |
| A34-GNUOPTS-04 | `--section-ordering-file` statements outrank earlier default-script statements (`.data : { *(.text.b) }` moves code into `.data`, RWX); GNU ld 2.44 keeps first-match-in-script-order and leaves `.text.b` in `.text` | wrong-output | `crates/bald-layout-bin-ordering/src/section_order.rs` `fragment` | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_04_section_ordering_file_keeps_script_match_order` | verified on 2026-11-09 |
| A34-GNUOPTS-05 | x86-64 non-PIC `mov foo@GOTPCREL(%rip),%reg` (GOTPCRELX/REX_GOTPCRELX) relaxed to `lea`; GNU ld 2.42/2.44 write `mov $foo,%reg` | wrong-output (low) | `crates/bald-x86-got-relax/src/lib.rs` `gotpcrel_reach` | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_05_gnu_non_pic_gotpcrelx_mov_becomes_mov_immediate` | verified on 2026-11-09 |
| A34-GNUOPTS-06 | x86-64 non-PIC `R_X86_64_GOTPCRELX` `test`/binop without a REX prefix (`testl %ecx, g@GOTPCREL(%rip)`, `xorl`, `addl`, `cmpl`) not relaxed; GNU converts to the immediate form | wrong-output (low) | `crates/bald-x86-got-relax/src/lib.rs` `classify_gotpcrel` | `crates/bald-x86-got-relax/tests/audit34_gnuopts.rs::a34_gnuopts_06_gnu_relaxes_non_rex_test_and_binop` | verified on 2026-11-09 |
| A34-GNUOPTS-07 | i386 `call/jmp *f@GOT(%ebx)` (`R_386_GOT32X`) to a local function never relaxed; GNU ld 2.42 writes `addr32 call f` / `jmp f; nop` (PIE and non-PIE) | wrong-output (low) | bald's i386 GOT32X relaxation (only `mov`→`lea`) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_07_i386_got32x_call_and_jump_become_direct` | verified on 2026-11-09 |
| A34-GNUOPTS-08 | i386 non-PIC `R_386_GOT32X` `mov`/`test`/binop (with or without base register) not turned into immediates; GNU ld 2.42 writes `mov $g`, `test $g`, `add $g` | wrong-output (low) | bald's i386 GOT32X relaxation | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_08_i386_non_pic_got32x_loads_become_immediates` | verified on 2026-11-09 |
| A34-GNUOPTS-09 | No "GNU indirect functions with DT_TEXTREL may result in a segfault at runtime" warning for a DT_TEXTREL output with loader-run IFUNC resolvers (`-pie -z notext`), so `--fatal-warnings` links | acceptance under `--fatal-warnings` | DT_TEXTREL decision (no IFUNC diagnostic) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_09_textrel_with_ifunc_warns` | verified on 2026-11-09 |
| A34-GNUOPTS-10 | `--no-dynamic-linker` with a DSO on the line: undefined weak references keep `GLOB_DAT`/`JUMP_SLOT`/absolute dynamic relocations; GNU ld (2.42 x86-64/i386, 2.44 AArch64) resolves them to 0 | wrong-output | GNU-mode undefined-weak binding policy (ignores `--no-dynamic-linker`) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_10_no_dynamic_linker_resolves_undefined_weak_to_zero` | verified on 2026-11-09 |
| A34-GNUOPTS-11 | `--rosegment` (GNU 2.43+) ignored: with `-z separate-code` GNU ld 2.44 makes headers+text `R E`, one `R` segment, `RW`; bald keeps four LOADs | wrong-output | `crates/bald-elf-link-options/src/lib.rs` (`rosegment` from separate-code only) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_11_rosegment_merges_read_only_segments` | verified on 2026-11-09 |
| A34-GNUOPTS-12 | `-R`/`--just-symbols` naming an archive refused ("not a supported 64-bit ELF file"); GNU ld 2.42/2.44 read it as an ordinary archive and link the needed members | rejection | `crates/bald-elf-driver-inputs/src/lib.rs` (just-symbols reader) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_12_just_symbols_archive_is_read_as_an_archive` | verified on 2026-11-09 |
| A34-GNUOPTS-13 | `-L=dir` / `$SYSROOT` / `=file` joined to the sysroot as paths; GNU concatenates strings (`--sysroot=/r/d -L=x` → `/r/dx`) and treats a `/` sysroot as empty (`--sysroot=/ -L=d` → `d`) | wrong-output (low) | `crates/bald-args-values/src/lib.rs` `expand_sysroot_path` | `crates/bald-args/tests/audit34_gnuopts.rs::a34_gnuopts_13_sysroot_prefix_is_string_concatenation` | verified on 2026-11-09 |
| A34-GNUOPTS-14 | LoongArch: an empty writable section (the empty `.bss` GNU as always emits) stops cross-segment relaxation (`la.local` → `pcaddi`, GOT-load relaxation); GNU ld 2.44 relaxes | wrong-output (low) | `crates/bald-layout-relax-loongarch64/src/lib.rs` `plan_section` / `bald-layout-relax-drift` `Drift::margin` | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_14_loongarch_relaxation_survives_an_empty_bss` | verified on 2026-11-09 |
| A34-GNUOPTS-15 | x86-64 `-pie -z nocopyreloc`: a code `R_X86_64_PC32` to a library variable is refused ("input requires a COPY relocation"); GNU ld 2.42 writes a dynamic `R_X86_64_PC32` text relocation | rejection | GNU-mode `-z nocopyreloc` import rule (`nocopy_object_word` covers absolute words only) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_15_pie_nocopyreloc_keeps_pc32_as_text_relocation` | verified on 2026-11-09 |
| A34-GNUOPTS-16 | x86 IBT PLT (`-z ibtplt`, or IBT-marked inputs as from Ubuntu gcc): `.plt.sec` placed after `.text`; GNU ld 2.42's script puts it right after `.plt`/`.plt.got`, before `.text` | wrong-output (low) | default-layout rank of the synthetic `.plt.sec` (`bald-layout-dyn-plt`) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_16_plt_sec_precedes_text` | verified on 2026-11-09 |
| A34-GNUOPTS-17 | x86-64 `-shared`: GD/TLSDESC accesses of a symbol also accessed with IE keep `DTPMOD64`/`DTPOFF64`/`TLSDESC` slots and the `__tls_get_addr` call; GNU ld 2.42 merges the models ("IE at least once") and relaxes them to IE | wrong-output (low) | x86-64 TLS model selection in the relocation scan | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_17_shared_gd_relaxes_to_ie_when_ie_is_used` | verified on 2026-11-09 |
| A34-GNUOPTS-18 | `--section-ordering-file` fragments reduced to pattern ranks: symbol assignments in them (`hs = .;`) are not defined and `SORT(...)` is ignored; GNU ld 2.44 inserts the statements whole | wrong-output | `crates/bald-layout-bin-ordering/src/section_order.rs` `fragment`/`FragmentRanks` | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_18_section_ordering_fragment_assignments_and_sorting` | verified on 2026-11-09 |
| A34-GNUOPTS-19 | x86-only `-z` keywords applied on other emulations: i386 `-z lam-u48` writes an x86 LAM property, AArch64 `-z indirect-extern-access` a `1_needed` note, and `-z mark-plt/ibt/shstk/x86-64-v2/...` on AArch64 are silent; GNU ld says "-z X ignored" (fatal under `--fatal-warnings`) and changes nothing | wrong-output | `crates/bald-args-values/src/lib.rs` `handle_z` (target-independent keyword set) | `crates/bald/tests/audit34_gnuopts.rs::a34_gnuopts_19_x86_z_keywords_are_ignored_on_other_targets` | verified on 2026-11-09 |

## Notes

- A34-GNUOPTS-01 fix: `-R`, `--just-symbols X` and `--just-symbols=X`
  share one helper in the GNU personality (an existing non-directory file is
  read for its symbols, anything else is an rpath; ld.lld's `-R` is always
  an rpath and its `--just-symbols` always a file).
  `crates/bald-args/tests/backlog_401_options.rs` used a missing file with
  `--just-symbols` in GNU mode; GNU ld 2.42 reads that as an rpath ("no
  input files"), so the test now names an existing file for `ld`.
- A34-GNUOPTS-04 also moves `.init_array.5` into `.data` for `.data : {
  *(.init_array.5) }` (GNU 2.44 keeps it in `.init_array`, which precedes
  `.data` in the script), so a constructor stops running; and
  `.rodata : { *(.text.b) }` reorders `.text.b` within `.text` (GNU leaves
  `.text` untouched).

## Seen, not counted

- Matched GNU ld: `-z interpose/nodelete/nodlopen/initfirst/global/
  nodefaultlib/origin` with `-shared`/`-pie`/executables, `--audit`/`-P`/
  `--depaudit`, `-f`/`-F` (and their exe refusal), rpath dedup and
  `--enable/--disable-new-dtags`, `--spare-dynamic-tags`, `-z mark-plt`
  tags and addends, `--sort-common[=ascending|descending]` (ties follow
  GNU's hash order, not reproduced), `--sort-section` with and without
  scripts, `-z start-stop-visibility`, `-z lam-*`/`-z ibt`/`-z shstk`
  properties on x86-64, PLT FDEs and `--no-ld-generated-unwind-info`,
  `--eh-frame-hdr` defaults, `-z text`/`notext` with IFUNC relocations,
  `--dynamic-list-data/-cpp-new/-cpp-typeinfo` with `-Bsymbolic*`,
  `-Bgroup`, `--copy-dt-needed-entries`, `--push-state`/`--pop-state`,
  `-l:`/`-L=`/`$SYSROOT` with absolute operands, sysroot prefixing of
  script `INPUT`/`GROUP`, `-rpath-link`/`-rpath`/`LD_LIBRARY_PATH`/
  `LD_RUN_PATH`/DT_RUNPATH DT_NEEDED search order, RISC-V `--relax`/
  `--no-relax`/`--no-relax-gp`, `-z call-nop=` on x86-64.
- Deliberate and documented: `--enable-non-contiguous-regions` is refused
  as unimplemented; AArch64 GNU-mode GOT relaxation to `adrp`/`add` (GNU ld
  never relaxes); `-z keep-text-section-prefix` and `-Bsymbolic-non-weak*`
  (not GNU options) are honoured; `.plt.got` folded into `.plt`.
- GNU quirks not filed: GNU exports a `-R` file's undefined symbols and
  hidden start/stop symbols in `.dynsym`; GNU's `lea pf(%rip)` to a DSO's
  protected function in a non-PIE makes a non-canonical PLT reference; PC
  relative `-R` references in a PIE get a load-biased `R_X86_64_RELATIVE`;
  GNU 2.42 riscv refuses gp relaxation at exactly gp-0x800 (alignment
  reserve); `-z now` folds `.got.plt` into `.got` in GNU's script (bald
  keeps two sections); `.hash`/`.gnu.hash` bucket sizing.
- Out of area, not filed: a writable input named `.rodata.*` sends the
  whole `.rodata` output after `.data` (GNU keeps the script position and
  makes `.rodata` WA) — default-layout rank by flags; PIE undefined weak
  references without a DSO input stay static (same root as A34-DIAG-20).

Selected latest-hundred findings were revalidated on 2026-11-09 against the
integrated debug binary. See [the frozen inventory](latest100-2026-11-09.md)
for scope; existing source repairs are inherited rather than claimed as new.
