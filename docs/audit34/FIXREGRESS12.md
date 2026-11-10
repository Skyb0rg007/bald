# Audit 34 (round 15) — FIXREGRESS12: regressions after FIXREGRESS11, and a re-run of every claimed repair

Round 15 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted. Every probe value below was compared individually (exit codes
and printed values per case, no hashes).

**Result: no new strict-criteria bug.** No regression found in the
source-changing commits after FIXREGRESS11's base. Of the 712 audit34 IDs
that a ledger claims are repaired, 710 regression tests pass with their
oracles actually run. Two still fail: A34-SCRIPTRUN-05 (never repaired,
already recorded by FIXREGRESS11) and A34-RAWFMT-06 (address only, not a
strict-criteria failure). Neither is refiled.

## Part 1: commits after `02a73ac90b`

`git log 02a73ac90b..origin/main -- 'crates/*/src/**'` lists two commits.
The shared binary was built from `bee2597e37`, which contains both:

- `3c817515d0` "Fix thirteen remaining Round13 audit findings": INSERTRUN-01..07, IFUNCRUN-01..03,
  BERUN-01, RRUN-01, PREEMPTRUN-01.
- `a8a44a63be` "Keep lld's insertion ranks only for links that define IFUNCs":
  ld.lld-mode `.dynsym` and import order when the output defines no IFUNC.

The open53 batch (`70aa8873a0`) is before the base and was covered by FIXREGRESS11.
Its claimed repairs are re-run in part 2.

Neighbour probes (all clean at run time unless listed under "Seen, not counted"):

- **LoongArch descriptor+IE merge** (PREEMPTRUN-01, `tls_models::merge`, `tlsdesc_form`): this
  round downloaded GNU ld 2.44 (Debian `binutils-loongarch64-linux-gnu 2.44-3`) and glibc 2.41
  (`libc6-loong64-cross 2.41-11cross1`, which has TLS descriptors). GNU mode `-shared` libraries were
  linked by GNU 2.44 and by bald and run under qemu-loongarch64. The program checks the descriptor
  address, the IE address and the main program's address of `t` individually. Cases: desc and IE
  both relaxable; IE without `R_LARCH_RELAX`; both without; `--no-relax`; `-Bsymbolic`;
  `--gc-sections`; IE only in a collected section; a second descriptor-only TLS beside a merged one;
  `t` imported from another library; a file-local `t`. Values, and the `TLS_DESC64`/`TLS_TPREL64`
  sets, equal GNU 2.44's in every case except the GNU crash below.
- **INSERT starting dot** (INSERTRUN-01, `starting_dot`): native x86-64. 12 anchors from `.interp` to
  `.data`, in `-no-pie`, `-pie`, `-static`, `-static-pie`, `-Ttext-segment`, `-z noseparate-code`,
  `-N` and `-n`, GNU mode against GNU ld 2.42. ld.lld mode against LLD 18, and against LLD 23 with
  `--image-base`, `-Ttext` and `--section-start`. AArch64 GNU mode under qemu: 10 anchors x 6
  kinds with `tab_start = .;` ahead of the first inserted section, against aarch64 GNU ld 2.42. The
  inserted data and the start-up checks read correct values everywhere.
- **ld.lld-mode INSERT and the RELRO page** (INSERTRUN-02/04, `insert_dot`, `LoadTracking`): writable
  and read-only sections inserted at 16 anchors around `.tdata`/`.tbss`/`.data.rel.ro`/`.got`/
  `.got.plt`/`.init_array`/`.dynamic`/`.data`/`.bss`, in 8 output kinds (`-z norelro`, `-z now`,
  `-z separate-code`), native x86-64 against LLD 23.1.1. Every bald program prints the expected values.
- **GNU-mode ARM INSERT RELRO** (INSERTRUN-07, `insert_relro` with `Arch`): 10 anchors x 7 kinds
  (static, PIE, `-shared`, lazy and `-z now`) against GNU ld 2.44 (Debian
  `binutils-arm-linux-gnueabihf 2.44-3`). Whether the inserted writable section lies on a protected
  RELRO page matches in every case.
- **ld.lld-mode IFUNC aliases** (IFUNCRUN-02/03, `lld::unify`, `.dynsym` alias export): an x86-64 `-shared`
  library with IFUNC `g`, `--defsym ds=g` and script `ss = g;`, plain, `-Bsymbolic`,
  `-Bsymbolic-functions`, `--export-dynamic-symbol`, `-z now`, with PIE and non-PIE executables.
  Calls and 8 address equalities match LLD 23.1.1 wherever LLD 23's program runs. The FIXREGRESS11-03
  matrix test now passes.
- **`-r`/`--emit-relocs` with GC** (RRUN-01, BERUN-01): C++ with COMDAT inline functions, same-named
  static helpers and exceptions thrown across files. `-r`, `-r --gc-sections -e main` (± `--emit-relocs`)
  and a final `--gc-sections --emit-relocs` link were each relinked by GNU ld and run. The output
  equals GNU ld 2.42's, and gdb line lookup agrees.
- **Imported IFUNC order** (`a8a44a63be`): a library IFUNC whose resolver reads a copy-relocated
  variable, in non-PIE and PIE executables, `--hash-style=sysv|gnu|both`, lazy and `-z now`, ld.lld
  mode against LLD 23. Values equal; only `JUMP_SLOT` order differs.

## Part 2: re-verification of every claimed repair

Inventory: each table row of `docs/audit34/*.md` whose status claims a repair ("fixed",
"repaired", "inherited repair; regression passes", "verified ...", "fixed (`3c817515d0`)" and so on).
README rows count only when they say "fixed in <commit>". This gives 712 IDs. Commit messages
since 2026-10-01 name no other repaired ID. Each ID's tests were found by matching the
identifiers in its row against every `#[test]` in the tree: 759 test functions in 166 files.
A34-FARRUN-02 has no test in its row, so the matching `audit34_farrun` test was added by hand.
A34-FIXREGRESS11-03 is not claimed but now passes, so it was added as well.

How the tests were run:

- 589 `crates/bald` tests ran one at a time against `/home/user/bald/target/debug/bald`
  (`bee2597e37`), each under `strace -f` (execve, clone, stat, access, openat) with `--nocapture`.
- A test counts as run only if:
  - it executed bald (directly or as an `ld`/`ld.lld`/`*-mingw32-ld` symlink);
  - no tool it tried to exec was missing;
  - no path the test process itself probed was missing (the linker's and compilers' own lookups are
    excluded);
  - it printed no "skipping".
- Only two probes failed. One was `/usr/powerpc64-linux-gnu/lib/ld64.so.1`: A34-IFUNCRUN-01's PIE
  half skipped. With `libc6-ppc64-cross 2.39` downloaded and `BALD_TEST_SYSROOT_PREFIX` set, that
  test now runs and passes. The other was wine's own preloader fallback, which is harmless.
- 169 crate-level tests ran through cargo (`-- --exact --nocapture`) in the worktree, and none
  skipped. Their only external tools are llvm-mc, as and clang, which are installed.
- Tools present here: gcc 13, clang/LLVM 18, aarch64 and riscv64 cross gcc with sysroots, mingw-w64,
  wine 9.0, node 22, qemu-user-static for every target, and LLD 23.1.1 (`target/reference-lld`).
- Each row's oracle column says what the test executed: `native`, `qemu-*` or `wine` (the linked
  program ran), `structural` (the test inspects linker output with readelf, llvm-readelf, nm or
  addr2line, or inspects the exit status, and runs no linked program), or `unit` (a crate-level
  Rust test).

Totals by test (760 test runs): 537 structural, 169 unit, 33 native, 19 qemu (aarch64, arm, riscv32/64,
ppc/ppc64/ppc64le, s390x, loongarch64), 2 wine.

### Claimed repairs that do not hold

- **A34-SCRIPTRUN-05** (GNU `-pie`, `INSERT BEFORE .data` with an inner `ALIGN`): bald still refuses
  the link ("INSERT addresses and program headers do not settle"), which GNU ld 2.44 accepts. The test
  needs gcc and ran (gcc, cc1, as, collect2 and bald all executed). The open53 claim ("verified
  existing repair") came from a harness without gcc, as FIXREGRESS11 recorded. No repair commit
  exists, so this is the original open D bug, not an incomplete repair. Not refiled. Its SCRIPTRUN
  and open53 statuses should read "failing".
- **A34-RAWFMT-06** (GNU scripts, a description emptied of zero-size inputs still sets `.`): fails.
  `.s0 0x5000 : { *(.s0) } .s1 . + 0x30 :` with an empty `.s0` puts `.s1` at 0x1031 under bald and
  at 0x5030 under GNU ld 2.42, checked by hand. With an assignment between the two (the A34-FIXREGRESS2-07
  shape) bald is right. The claimed inherited repair `dedf037007` no longer holds, probably because
  the FIXREGRESS2-07 repair undid it. This is only an address difference under Round 10's rules (no
  run-time, loader or consumer effect for ELF output), so it is not filed.

### Harness artefacts (pass on a real run)

- A34-PERUN-01 and A34-FIXREGRESS2-04 (the only wine tests) failed under the strace harness. Wine 9.0
  segfaults at start-up whenever `TMPDIR` is the scratch directory: `TMPDIR=<scratch>/tmp wine w.exe`
  returns 139, while the same exe from that directory with the default TMPDIR returns 42. Both pass
  with the default TMPDIR, and wine reports exit 42.
- A34-FIXREGRESS4-04 maps both to its own test, which passes, and to the older
  `elf_wild_backlog::losing_comdat_weak_names_survive_only_with_live_references`, which fails on its
  first assertion: it expects `losing_only` to stay `UND` in `.symtab` of a plain static link. GNU ld 2.42
  omits it, and so does bald after the A34-LEADS-04 repair (checked by hand). The expectation is stale
  and the difference is `.symtab` metadata only.

### Structural-only regression tests among the strict (round 10+) IDs

These pass, but by design they inspect the output instead of running it, so a pass is weaker
evidence. Their ledgers state the semantic consequence:
DYNRUNARCH-01..05, SYMRUN-01b/02/03, TLSRUN-01, SCRIPTRUN2-04, FIXREGRESS7 lazy TLSDESC/RELRO,
INSERTRUN-07, RRUN-01 and PREEMPTRUN-01. For PREEMPTRUN-01 this round adds the qemu runs in part 1,
which show the merged library loads and returns correct values.

## Round-14 strict files on `bee2597e37` (not claimed repaired)

Still failing for their recorded reasons: FIXREGRESS11-01/02, INSERTRUN2-01..04, LLDSCRIPTRUN-01..03,
TLSRULES-01/02, MERGERUN-01 and IFUNCRUN2-01. FIXREGRESS11-03 now passes: its gcc-built x86-64 PIE and
non-PIE `--defsym`/script programs ran.

## Seen, not counted

- GNU ld 2.44 LoongArch `-shared` with a descriptor sequence without `R_LARCH_RELAX` and a relaxable
  IE reference to the same TLS: GNU's library segfaults under qemu with glibc 2.41, and bald's runs
  correctly. This is a reference crash (remaining13 recorded the same neighbour).
- ld.lld-mode INSERT of a writable section around RELRO anchors (55 combinations): LLD 23.1.1's
  programs segfault. LLD emits two `PT_GNU_RELRO` and puts the section in RELRO, while bald's
  programs run. This is a reference failure, and bald behaves as A34-INSERTRUN-02 requires.
- ld.lld-mode `-shared -Bsymbolic` IFUNC alias library: LLD 23's executables crash and bald's run.
- AArch64 GNU-mode `tab_start = .; .mysec : {...}` INSERTed BEFORE `.hash`/`.gnu.hash`/AFTER `.interp`:
  GNU 2.42 places orphan `.note.*` sections between the assignment and `.mysec` (size 44 vs bald's 13).
  This is orphan placement only. The INSERTRUN-01 repair made the value sane: before it was 0.
- GNU-mode ARM `INSERT BEFORE .tdata`: GNU 2.44 puts everything in one RWX LOAD without RELRO, and
  bald splits the segments. The inserted section is writable in both, so this is layout only.
- GNU-mode x86-64 `INSERT BEFORE .interp` / `.note.gnu.property`: GNU ld 2.42 refuses, bald links a
  working program (accepts-invalid with a correct result).

Downloaded references (scratch, deleted after use): GNU binutils 2.44 for loongarch64 and armhf
(Debian 2.44-3), glibc 2.41 loong64 (Debian), glibc 2.39 ppc64 (Ubuntu).

## Full re-verification table

Result `pass` means the test passed and its oracle actually ran, with no skip and no missing tool.

| ID | Claimed status | Regression test(s) | Oracle | Result |
|----|----------------|--------------------|--------|--------|
| A34-AARCH64-01 | fixed | `audit34_aarch64::a34_aarch64_01_lld_relaxes_adrp_add_to_nop_adr` | structural | pass |
| A34-AARCH64-02 | fixed | `audit34_aarch64::a34_aarch64_02_lld_relaxes_got_loads_of_absolute_symbols_outside_pic` | structural | pass |
| A34-AARCH64-03 | fixed | `audit34_aarch64::a34_aarch64_03_gnu_shared_gd_and_desc_relax_to_ie_when_ie_is_used` | structural | pass |
| A34-AARCH64-04 | fixed | `audit34_aarch64::a34_aarch64_04_gnu_pie_refuses_pc_relative_references_to_library_symbols` | structural | pass |
| A34-AARCH64-05 | fixed | `audit34_aarch64::a34_aarch64_05_gnu_local_canonical_ifunc_keeps_its_resolver_in_symtab` | structural | pass |
| A34-AARCH64-06 | fixed | `audit34_aarch64::a34_aarch64_06_gnu_shared_initial_exec_sets_no_static_tls_flag` | structural | pass |
| A34-AARCH64-07 | fixed | `audit34_aarch64::a34_aarch64_07_gnu_shared_protected_tls_and_untyped_data_stay_symbolic` | structural | pass |
| A34-AARCH64-08 | fixed | `audit34_aarch64::a34_aarch64_08_gnu_no_relax_still_relaxes_initial_exec` | structural | pass |
| A34-AARCH64-09 | fixed | `audit34_aarch64::a34_aarch64_09_gnu_emit_relocs_keeps_relaxed_initial_exec_types` | structural | pass |
| A34-AARCH64-10 | fixed | `audit34_aarch64::a34_aarch64_10_lld_position_dependent_thunks_are_absolute` | structural | pass |
| A34-AARCH64-11 | fixed | `audit34_aarch64::a34_aarch64_11_gnu_ttext_at_the_image_base_with_a_build_id_links` | structural | pass |
| A34-AARCH64-12 | fixed | `audit34_aarch64::a34_aarch64_12_lld_debug_dtprel_of_an_imported_thread_local_is_zero` | structural | pass |
| A34-ARCHDYN-01 | fixed | `audit34_archdyn::dynamic_outputs_list_dynamic_in_the_symbol_table` | structural | pass |
| A34-ARCHDYN-02 | fixed | `audit34_archdyn::gnu_mode_arm_got_lists_the_global_offset_table_symbol` | structural | pass |
| A34-ARCHDYN-03 | fixed | `audit34_archdyn::gnu_mode_data_word_to_a_library_function_uses_a_canonical_plt` | structural | pass |
| A34-ARCHDYN-04 | fixed | `audit34_archdyn::sparc64_and_s390x_plt_calls_in_executables_give_a_canonical_address` | structural | pass |
| A34-ARCHDYN-05 | fixed | `audit34_archdyn::ppc64_undefined_dynamic_symbols_keep_the_library_local_entry_bits` | structural | pass |
| A34-ARCHDYN-06 | fixed | `audit34_archdyn::lld_mode_ppc32_sda_base_is_absolute_zero` | structural | pass |
| A34-ARCHDYN-07 | fixed | `audit34_archdyn::gnu_mode_ppc32_provides_sda2_base` | structural | pass |
| A34-ARCHDYN-08 | fixed | `audit34_archdyn::ppc64_elfv1_non_pie_ifunc_data_word_uses_irelative` | structural | pass |
| A34-ARCHDYN-09 | fixed | `audit34_archdyn::gnu_mode_executable_undefined_weak_words_resolve_to_zero` | structural | pass |
| A34-ARCHDYN-10 | fixed | `audit34_archdyn::gnu_mode_ppc64_uncopyable_objects_become_text_relocations` | structural | pass |
| A34-ARGS-01 | fixed | `bald-args::a34_args_01_sort_common_underscore_alias` | unit | pass |
| A34-ARGS-02 | fixed | `bald-args::a34_args_02_noinhibit_exec_underscore_alias` | unit | pass |
| A34-ARGS-03 | fixed | `bald-args::a34_args_03_dll_verbose_alias` | unit | pass |
| A34-ARGS-04 | fixed | `bald-args::a34_args_04_ignored_options_consume_their_separate_value` | unit | pass |
| A34-ARGS-05 | fixed | `bald-args::a34_args_05_long_only_abbreviations_of_aliases_are_ambiguous` | unit | pass |
| A34-ARGS-06 | fixed | `bald-args::a34_args_06_riscv_only_option_does_not_make_x86_abbreviation_ambiguous`<br>`determinism::elf_x86_64` | structural, unit | pass |
| A34-ARGS-07 | fixed | `bald-args::a34_args_07_force_exe_suffix_is_not_pe_only` | unit | pass |
| A34-ARGS-08 | fixed | `audit34_args::a34_args_08_ld64_lld_rejects_unbalanced_lib_brackets` | structural | pass |
| A34-ARGS-09 | fixed | `bald-args::a34_args_09_lld_link_ignores_a_later_lib_flag` | unit | pass |
| A34-ARGS-10 | fixed (corrected definition.rs test that | `bald-pe-definition::a34_args_10_gnu_semicolon_after_a_token_is_not_a_comment` | unit | pass |
| A34-ARGS-11 | fixed | `bald-pe-definition::a34_args_11_gnu_identifiers_end_at_bytes_def_lex_skips` | unit | pass |
| A34-ARGS-12 | fixed | `bald-pe-definition::a34_args_12_gnu_version_numbers_are_strtoul_digits` | unit | pass |
| A34-ARGS-13 | fixed | `bald-args::a34_args_13_invalid_cet_report_value_is_an_error` | unit | pass |
| A34-ARGS-14 | fixed | `bald-args::a34_args_14_x86_64_isa_level_follows_strtoul` | unit | pass |
| A34-ARGS-15 | fixed (corrected numbers.rs test that ex | `bald-args::a34_args_15_empty_gnu_z_numbers_are_strtoul_zero` | unit | pass |
| A34-ARGS-16 | fixed | `bald-args::a34_args_16_ignored_numeric_values_are_still_validated` | unit | pass |
| A34-ARGS-17 | fixed | `bald-args::a34_args_17_gnu_orphan_handling_is_case_insensitive` | unit | pass |
| A34-ARGS-18 | fixed | `bald-args::a34_args_18_assert_keywords_are_checked` | unit | pass |
| A34-ARGS-19 | fixed | `bald-args::a34_args_19_gnu_rejects_relocatable_without_section_headers` | unit | pass |
| A34-ARGS-20 | fixed | `bald-args::a34_args_20_bad_gcs_values_are_errors` | unit | pass |
| A34-ARGS-21 | fixed | `bald-args::a34_args_21_bare_feature_reports_follow_each_reference` | unit | pass |
| A34-ARGS-22 | fixed | `bald-args::a34_args_22_power10_stubs_values_follow_each_reference` | unit | pass |
| A34-ARGS-23 | fixed | `bald-args::a34_args_23_lld_empty_sort_section_is_the_default` | unit | pass |
| A34-ARGS-24 | fixed | `audit34_args::a34_args_24_macho_stack_size_is_validated_like_ld64` | structural | pass |
| A34-ARM32-01 | fixed (the e2e test passes once the shar | `bald-output-apply-arm::interworking_rewrites_bx_pc_as_mov_pc_pc`<br>`audit34_arm32::a34_arm32_01_fix_v4bx_interworking_rewrites_bx_pc` | structural, unit | pass |
| A34-ARM32-02 | fixed | `audit34_arm32::a34_arm32_02_static_executable_got_is_writable` | structural | pass |
| A34-ARM32-03 | fixed | `audit34_arm32::a34_arm32_03_pic_data_word_to_local_ifunc_has_one_irelative` | structural | pass |
| A34-ARM32-04 | fixed (the e2e test passes once the shar | `bald-elf-reserved-symbols::gnu_provide_hidden_bounds_are_local`<br>`audit34_arm32::a34_arm32_04_gnu_provide_hidden_bounds_are_local` | structural, unit | pass |
| A34-ARM32-05 | fixed | `audit34_arm32::a34_arm32_05_emit_relocs_keep_allowed_undefined_symbols` | structural | pass |
| A34-ARMFEAT-01 | fixed | `audit34_armfeat::gnu_mode_undescribed_code_at_section_start_is_cantunwind` | structural | pass |
| A34-ARMFEAT-02 | fixed | `audit34_armfeat::lld_mode_bti_plt_entries_only_where_lld_puts_them` | structural | pass |
| A34-ARMFEAT-03 | fixed | `audit34_armfeat::lld_mode_makes_no_sg_veneers_without_cmse_implib` | structural | pass |
| A34-ARMFEAT-04 | fixed | `audit34_armfeat::lld_mode_icf_keeps_the_unwind_entry_of_the_folded_class` | structural | pass |
| A34-ATTRS-01 | fixed | `bald-arm-attributes::a34_attrs_01_wmmx_args_mismatch_is_refused` | unit | pass |
| A34-ATTRS-02 | fixed | `bald-arm-attributes::a34_attrs_02_fp16_format_mismatch_is_refused` | unit | pass |
| A34-ATTRS-03 | fixed | `bald-arm-attributes::a34_attrs_03_pcs_config_keeps_the_first_platform` | unit | pass |
| A34-ATTRS-04 | fixed | `bald-arm-attributes::a34_attrs_04_forced_wide_enums_take_the_input_size` | unit | pass |
| A34-ATTRS-05 | fixed | `bald-arm-attributes::a34_attrs_05_virtualization_use_unions_the_bits` | unit | pass |
| A34-ATTRS-06 | fixed | `bald-arm-attributes::a34_attrs_06_legacy_mpextension_moves_to_the_current_tag` | unit | pass |
| A34-ATTRS-07 | fixed | `bald-arm-attributes::a34_attrs_07_dsp_extension_follows_the_architecture` | unit | pass |
| A34-ATTRS-08 | fixed | `bald-arm-attributes::a34_attrs_08_div_use_follows_the_architecture` | unit | pass |
| A34-ATTRS-09 | fixed | `bald-arm-attributes::a34_attrs_09_sb_relative_data_conflicts_with_r9_use` | unit | pass |
| A34-ATTRS-10 | fixed | `bald-arm-attributes::a34_attrs_10_identical_inputs_are_still_merged` | unit | pass |
| A34-ATTRS-11 | fixed | `bald-layout-bin-attrs::a34_attrs_11_merged_arch_strings_are_not_conflict_checked_like_lld` | unit | pass |
| A34-ATTRS-12 | fixed | `bald-layout-bin-attrs::a34_attrs_12_lld_writes_integer_riscv_attributes_first` | unit | pass |
| A34-ATTRS-13 | fixed | `bald-layout-bin-attrs::a34_attrs_13_lld_stops_at_any_unknown_low_riscv_tag` | unit | pass |
| A34-ATTRS-14 | fixed | `bald-ppc32-attributes::a34_attrs_14_ppc_attributes_keep_only_the_known_fields` | unit | pass |
| A34-ATTRS-15 | fixed | `audit34_attrs::a34_attrs_15_arm_without_attributes_is_soft_float` | structural | pass |
| A34-ATTRS-16 | fixed | `audit34_attrs::a34_attrs_16_machines_without_a_flags_merge_write_zero` | structural | pass |
| A34-ATTRS-17 | fixed | `audit34_attrs::a34_attrs_17_ppc32_header_flags_merge_like_gnu` | structural | pass |
| A34-ATTRS-18 | fixed | `audit34_attrs::a34_attrs_18_ppc64_unknown_header_flags_are_refused` | structural | pass |
| A34-ATTRS-19 | fixed | `audit34_attrs::a34_attrs_19_ppc64_output_abi_version_follows_the_inputs` | structural | pass |
| A34-ATTRS-20 | fixed | `audit34_attrs::a34_attrs_20_arm_eabi_version_4_objects_link` | structural | pass |
| A34-ATTRS-21 | fixed | `audit34_attrs::a34_attrs_21_arm_float_header_bits_are_not_compared` | structural | pass |
| A34-ATTRS-22 | fixed | `audit34_attrs::a34_attrs_22_sparc64_unknown_header_flags_link` | structural | pass |
| A34-BERUN-01 | fixed (`3c817515d0`) | `audit34_berun::a34_berun_01_lld_relocatable_identical_merge_strings_in_distinct_sections` | native | pass |
| A34-BINFMT-01 | fixed (shared conversion-compatible alia | `bald-input-be64::aliased_library_sections_do_not_multiply_the_partial_image`<br>`bald-input-elf32::aliased_sections_do_not_multiply_the_widened_image` | unit | pass |
| A34-BINFMT-02 | fixed | `bald-macho-incr-linkedit::function_start_uleb_rejects_encodings_wider_than_u64` | unit | pass |
| A34-CCFLAGS-01 | [fixed](recent100-2026-11-09/integration | `audit34_ccflags::a34_ccflags_01_no_plt_dynamic_exe_keeps_local_ifunc_irelative` | native | pass |
| A34-COFFIN-01 | fixed (baseline failed | `audit34_coffin::a34_coffin_01_duplicate_weak_aliases_conflict_before_a_later_definition` | structural | pass |
| A34-COFFIN-02 | fixed (baseline failed | `audit34_coffin::a34_coffin_02_commons_keep_each_chunk_that_once_prevailed` | structural | pass |
| A34-COFFIN-03 | fixed | `bald-pe-write-headers::a34_coffin_03_lld_initialized_data_size_follows_the_section_flag` | unit | pass |
| A34-COFFIN-04 | fixed (baseline failed | `audit34_coffin::a34_coffin_04_large_input_alignment_does_not_move_the_section` | structural | pass |
| A34-COFFIN-05 | fixed (baseline failed | `audit34_coffin::a34_coffin_05_debug_section_symbols_do_not_bind_by_name` | structural | pass |
| A34-COFFIN-06 | fixed (baseline failed | `audit34_coffin::a34_coffin_06_image_symbol_table_takes_lld_storage_classes` | structural | pass |
| A34-COFFIN-07 | fixed (baseline failed | `audit34_coffin::a34_coffin_07_weak_chains_stop_at_anti_dependencies` | structural | pass |
| A34-COFFIN-08 | fixed (baseline failed | `audit34_coffin::a34_coffin_08_weak_name_with_a_definition_is_written_once` | structural | pass |
| A34-COFFIN-09 | fixed (baseline failed | `audit34_coffin::a34_coffin_09_symbols_are_written_where_first_named` | structural | pass |
| A34-COFFIN-10 | fixed (baseline failed | `audit34_coffin::a34_coffin_10_invalid_guard_and_safeseh_indices_are_ignored` | structural | pass |
| A34-COFFIN-11 | fixed (baseline failed | `audit34_coffin::a34_coffin_11_merged_chunks_keep_their_own_alignment` | structural | pass |
| A34-COFFIN-12 | fixed (baseline failed | `audit34_coffin::a34_coffin_12_initialized_section_without_file_data_is_zero_filled` | structural | pass |
| A34-COFFIN-13 | fixed (baseline failed | `audit34_coffin::a34_coffin_13_only_the_last_directive_section_counts` | structural | pass |
| A34-COFFIN-14 | fixed (baseline failed | `audit34_coffin::a34_coffin_14_weak_alias_symbols_take_the_target_type` | structural | pass |
| A34-COFFIN-15 | fixed (baseline failed | `audit34_coffin::a34_coffin_15_variant_flagged_standard_names_sort_with_custom_sections` | structural | pass |
| A34-COFFIN-16 | fixed (baseline failed | `audit34_coffin::a34_coffin_16_mingw_ignores_relocations_against_dropped_info_sections` | structural | pass |
| A34-COFFIN-17 | fixed (baseline failed | `audit34_coffin::a34_coffin_17_split_data_sections_do_not_crash_the_symbol_table` | structural | pass |
| A34-COFFIN-18 | fixed (baseline failed | `audit34_coffin::a34_coffin_18_gnu_collects_every_data_input_into_one_section` | structural | pass |
| A34-COFFIN-19 | fixed (baseline failed | `audit34_coffin::a34_coffin_19_gnu_orphans_follow_the_section_of_their_kind` | structural | pass |
| A34-COFFIN-20 | fixed (baseline failed | `audit34_coffin::a34_coffin_20_arm64_thunks_only_for_branches_out_of_range` | structural | pass |
| A34-DEBUG-01 | fixed | `bald-output-debug-names::type_unit_only_names_are_not_emitted_with_empty_entry_lists` | unit | pass |
| A34-DEBUG-02 | fixed | `bald-output-gdb-units::offset_pairs_from_a_zero_tombstoned_base_are_not_indexed` | unit | pass |
| A34-DEBUG-03 | fixed | `audit34_debug::gnu_compressed_debug_sections_take_the_compression_header_alignment` | structural | pass |
| A34-DEFSCRIPTT-01 | fixed (baseline failed | `audit34_defscriptt::a34_defscriptt_01_builtin_bss_start_precedes_sbss_on_loongarch_and_ppc32` | qemu-loongarch64+qemu-ppc | pass |
| A34-DEFSCRIPTT-02 | fixed (baseline failed | `audit34_defscriptt::a34_defscriptt_02_insert_moves_edata_before_sdata_and_bss_start_after_sbss` | qemu-loongarch64 | pass |
| A34-DEMANGLE-01 | fixed | `bald-demangle::gnu_demangles_before_a_symbol_version_suffix` | unit | pass |
| A34-DEMANGLE-02 | fixed | `bald-demangle::gnu_drops_rust_v0_dot_suffixes` | unit | pass |
| A34-DEMANGLE-03 | fixed | `bald-demangle::gnu_demangles_legacy_rust_with_dot_suffixes` | unit | pass |
| A34-DEMANGLE-04 | fixed | `bald-demangle::gnu_legacy_rust_hash_needs_lowercase_varied_digits` | unit | pass |
| A34-DEMANGLE-05 | fixed | `bald-demangle::llvm_prints_rust_v0_dot_suffixes_in_parentheses` | unit | pass |
| A34-DEMANGLE-06 | fixed | `bald-demangle::llvm_d_variables_print_their_basic_type` | unit | pass |
| A34-DEMANGLE-07 | fixed | `bald-itanium-demangle::gnu_inheriting_constructor_base_type_is_optional` | unit | pass |
| A34-DEMANGLE-08 | fixed | `bald-itanium-demangle::llvm_ctor_dtor_names_follow_the_preceding_component` | unit | pass |
| A34-DEMANGLE-09 | fixed | `bald-itanium-demangle::llvm_qualifiers_on_qualified_template_args_repeat` | unit | pass |
| A34-DEMANGLE-10 | fixed | `bald-itanium-demangle::llvm_member_like_friends_print_friend_prefix` | unit | pass |
| A34-DEMANGLE-11 | fixed | `bald-itanium-demangle::llvm_external_name_callees_keep_their_encoding` | unit | pass |
| A34-DEMANGLE-12 | fixed | `bald-itanium-demangle::llvm_char_array_initializers_print_as_string_literals` | unit | pass |
| A34-DEMANGLE-13 | fixed | `bald-itanium-demangle::llvm_literal_operators_have_a_space` | unit | pass |
| A34-DEMANGLE-14 | fixed | `bald-itanium-demangle::llvm_expansions_of_non_packs_have_no_parentheses` | unit | pass |
| A34-DEMANGLE-15 | fixed | `bald-itanium-demangle::llvm_greater_than_is_always_parenthesized` | unit | pass |
| A34-DEMANGLE-16 | fixed | `bald-itanium-demangle::llvm_prefix_increment_has_postfix_precedence` | unit | pass |
| A34-DEMANGLE-17 | fixed | `bald-itanium-demangle::llvm_typeid_expressions` | unit | pass |
| A34-DEMANGLE-18 | fixed | `bald-itanium-demangle::llvm_requires_expressions` | unit | pass |
| A34-DEMANGLE-19 | fixed | `bald-itanium-demangle::llvm_destructor_names_in_expressions` | unit | pass |
| A34-DEMANGLE-20 | fixed | `bald-itanium-demangle::llvm_expr_primary_string_literals_and_bare_z` | unit | pass |
| A34-DEMANGLE-21 | fixed | `bald-itanium-demangle::llvm_subobject_expressions` | unit | pass |
| A34-DEMANGLE-22 | fixed | `bald-itanium-demangle::llvm_substituted_pack_expansion_in_nested_lambda` | unit | pass |
| A34-DEMANGLE-23 | fixed | `bald-msvc-demangle::intrinsic_function_spellings_follow_llvm` | unit | pass |
| A34-DEMANGLE-24 | fixed (regressions and MSVC crate suites | `bald-msvc-demangle::intrinsic_function_codes_follow_llvm` | unit | pass |
| A34-DEMANGLE-25 | fixed (regressions and MSVC crate suites | `bald-msvc-demangle::template_integers_keep_sign_and_u64_magnitude` | unit | pass |
| A34-DEMANGLE-26 | fixed (regressions and MSVC crate suites | `bald-msvc-demangle::conversion_operator_variables_are_rejected` | unit | pass |
| A34-DEMANGLE-27 | fixed (regressions and MSVC crate suites | `bald-msvc-demangle::malformed_function_pointers_are_rejected` | unit | pass |
| A34-DEMANGLE-28 | fixed (regressions and MSVC crate suites | `bald-msvc-demangle::variable_name_space_follows_llvm` | unit | pass |
| A34-DEMANGLE-29 | fixed (regressions and MSVC crate suites | `bald-msvc-demangle::function_pointer_variable_storage_qualifiers` | unit | pass |
| A34-DEMANGLE-30 | fixed | `bald-itanium-demangle::llvm_void_parameter_list_must_end_there` | unit | pass |
| A34-DEMANGLE-31 | fixed | `bald-itanium-demangle::llvm_source_name_length_has_no_leading_zero` | unit | pass |
| A34-DEMANGLE-32 | fixed | `bald-itanium-demangle::llvm_has_no_java_class_or_typeinfo_fn` | unit | pass |
| A34-DEMANGLE-33 | fixed | `bald-itanium-demangle::llvm_rejects_stray_discriminators` | unit | pass |
| A34-DEMANGLE-34 | fixed | `bald-itanium-demangle::llvm_data_names_drop_nested_qualifiers` | unit | pass |
| A34-DEMANGLE-35 | fixed | `bald-itanium-demangle::llvm_internal_linkage_prefix_before_any_unqualified_name` | unit | pass |
| A34-DEMANGLE-36 | fixed | `bald-itanium-demangle::llvm_unnameable_operators_are_not_names` | unit | pass |
| A34-DEMANGLE-37 | fixed | `bald-itanium-demangle::llvm_member_prefix_and_friend_positions` | unit | pass |
| A34-DEMANGLE-38 | fixed | `bald-macho-names::diagnostic_symbols_use_llvm_spellings` | unit | pass |
| A34-DEMANGLE-39 | fixed | `bald-macho-names::diagnostic_symbols_drop_the_underscore_when_demangling` | unit | pass |
| A34-DEMANGLE-40 | fixed | `bald-itanium-demangle::gnu_initializer_and_scope_types_are_optional` | unit | pass |
| A34-DEMANGLE-41 | fixed | `bald-itanium-demangle::llvm_declared_pack_arguments_do_not_expand` | unit | pass |
| A34-DEMANGLE-42 | fixed | `bald-itanium-demangle::llvm_scope_resolution_types_are_restricted` | unit | pass |
| A34-DEMANGLE-43 | fixed | `bald-itanium-demangle::llvm_bare_substitution_is_not_a_name` | unit | pass |
| A34-DEMANGLE-44 | fixed | `bald-itanium-demangle::llvm_function_types_may_omit_parameters` | unit | pass |
| A34-DEMANGLE-45 | fixed | `bald-itanium-demangle::llvm_cp_is_the_call_operator` | unit | pass |
| A34-DEMANGLE-46 | fixed | `bald-itanium-demangle::llvm_argument_pack_is_not_a_parameter_type` | unit | pass |
| A34-DEMANGLE-47 | fixed | `bald-itanium-demangle::llvm_global_scope_prefix_only_on_new_delete_and_names` | unit | pass |
| A34-DEMANGLE-48 | fixed | `bald-itanium-demangle::llvm_function_types_skip_void_parameters` | unit | pass |
| A34-DEMANGLE-49 | fixed | `bald-itanium-demangle::llvm_constrained_placeholders` | unit | pass |
| A34-DEMANGLE-50 | fixed | `bald-itanium-demangle::llvm_elaborated_type_specifiers` | unit | pass |
| A34-DEMANGLE-51 | fixed | `bald-itanium-demangle::llvm_bare_digit_discriminators` | unit | pass |
| A34-DEMANGLE-52 | fixed | `bald-itanium-demangle::llvm_vector_without_dimension` | unit | pass |
| A34-DEMANGLE-53 | fixed | `audit34_demangle::pe_gnu_undefined_references_are_demangled` | structural | pass |
| A34-DEMANGLE-54 | fixed | `bald-demangle::rust_v0_errors_reject_the_symbol` | unit | pass |
| A34-DEMANGLE-55 | fixed | `bald-demangle::gnu_rust_v0_base62_numbers_wrap` | unit | pass |
| A34-DIAG-01 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_no_warnings_writes_the_output_through_a_duplicate_definition`<br>`audit34_diag::gnu_no_warnings_writes_the_output_through_an_undefined_reference` | structural | pass |
| A34-DIAG-02 | fixed (inherited repair `eb19072ce5` | `bald-args::lld_ignores_gnu_warn_execstack_and_warn_shared_textrel`<br>`audit34_diag::lld_ignores_warn_execstack`<br>`audit34_diag::lld_ignores_warn_shared_textrel` | structural, unit | pass |
| A34-DIAG-03 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_warns_when_a_definition_is_less_aligned_than_the_common_it_overrides` | structural | pass |
| A34-DIAG-04 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_warns_when_a_definition_changes_the_size_of_a_common` | structural | pass |
| A34-DIAG-05 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_parse_time_warning_before_fatal_warnings_is_not_fatal` | structural | pass |
| A34-DIAG-06 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_warns_about_a_duplicate_ordered_symbol` | structural | pass |
| A34-DIAG-07 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_refuses_an_unknown_generic_section_type` | structural | pass |
| A34-DIAG-08 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_no_warn_mismatch_accepts_an_unknown_user_section_type`<br>`audit34_diag::lld_noinhibit_exec_writes_the_output_through_an_unknown_section_type` | structural | pass |
| A34-DIAG-09 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_refuses_an_unknown_section_type_without_no_warn_mismatch` | structural | pass |
| A34-DIAG-10 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_noinhibit_exec_writes_the_output_through_an_undefined_hidden_symbol` | structural | pass |
| A34-DIAG-11 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_noinhibit_exec_writes_the_output_through_a_tls_attribute_mismatch` | structural | pass |
| A34-DIAG-12 | fixed (inherited repair `dedf037007` | `audit34_diag::noinhibit_exec_writes_the_output_past_an_incompatible_input` | structural | pass |
| A34-DIAG-13 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_no_warn_mismatch_permits_a_mismatched_machine` | structural | pass |
| A34-DIAG-14 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_noinhibit_exec_writes_the_output_through_a_section_type_mismatch` | structural | pass |
| A34-DIAG-15 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_noinhibit_exec_writes_the_output_through_an_undefined_version_script_symbol` | structural | pass |
| A34-DIAG-16 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_warn_common_reports_a_common_meeting_a_shared_definition` | structural | pass |
| A34-DIAG-17 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_warn_common_reports_a_weak_definition_meeting_a_common` | structural | pass |
| A34-DIAG-18 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_warns_about_an_rwx_segment_from_a_linker_script` | structural | pass |
| A34-DIAG-19 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_warns_when_a_data_statement_turns_bss_into_progbits` | structural | pass |
| A34-DIAG-20 | fixed (inherited repair `dedf037007` | `audit34_diag::gnu_pie_refuses_pc_relative_code_reference_to_undefined_weak_without_shared_inputs` | structural | pass |
| A34-DIAG-21 | fixed (inherited repair `dedf037007` | `audit34_diag::lld_write_time_error_removes_the_previous_output` | structural | pass |
| A34-DIAG-22 | inherited repair | `audit34_diag::gnu_relocatable_link_warns_about_a_missing_stack_note` | structural | pass |
| A34-DIAG-23 | inherited repair | `audit34_diag::gnu_noinhibit_exec_writes_the_output_through_orphan_handling_error` | structural | pass |
| A34-DIFFUZZ-01 | fixed | `audit34_dsoin::gnu_does_not_warn_about_a_weak_import_no_library_answers` | structural | pass |
| A34-DIFFUZZ-02 | fixed | `audit3_scripts::lld_script_with_more_loads_than_predicted_sizes_the_header_table` | structural | pass |
| A34-DIFFUZZ-03 | fixed | `audit3_scripts::gnu_top_level_dot_symbol_reads_as_a_number_inside_a_later_section` | structural | pass |
| A34-DIFFUZZ-04 | fixed | `audit3_scripts::gnu_removed_aligned_empty_section_does_not_move_the_next_section` | structural | pass |
| A34-DIFFUZZ-05 | fixed | `audit3_scripts::gnu_guarded_read_of_a_provided_symbol_settles` | structural | pass |
| A34-DSOIN-02 | fixed | `bald-dynamic::globals_before_dynsym_sh_info_are_not_definitions` | unit | pass |
| A34-DSOIN-03 | fixed | `bald-dynamic::lld_refuses_dynsym_sh_info_zero` | unit | pass |
| A34-DSOIN-08 | fixed | `audit34_dsoin::gnu_warns_about_an_untyped_unsized_dynamic_symbol` | structural | pass |
| A34-DSOIN-09 | fixed | `audit34_dsoin::gnu_warns_when_a_needed_library_version_may_conflict` | structural | pass |
| A34-DSOIN-10 | fixed | `audit34_dsoin::lld_library_versioned_reference_does_not_export_an_unrelated_executable_definition` | structural | pass |
| A34-DSOIN-11 | fixed | `audit34_dsoin::gnu_warns_when_a_definition_changes_a_library_symbol_type` | structural | pass |
| A34-DSOIN-12 | fixed | `bald-dynamic::gnu_empty_soname_falls_back_to_the_file_name` | unit | pass |
| A34-DSOIN-13 | fixed | `audit34_dsoin::gnu_refuses_to_copy_a_weak_alias_of_a_protected_object` | structural | pass |
| A34-DYNRUNARCH-01 | fixed (baseline failed | `audit34_dynrunarch::a34_dynrunarch_01_ppc64le_bsymbolic_functions_inline_plt_ifunc_call_stays_preemptible` | structural | pass |
| A34-DYNRUNARCH-02 | fixed (baseline failed | `audit34_dynrunarch::a34_dynrunarch_02_ppc64_elfv1_bsymbolic_functions_ifunc_data_word_binds_locally` | structural | pass |
| A34-DYNRUNARCH-03 | fixed (baseline failed | `audit34_dynrunarch::a34_dynrunarch_03_loongarch_bsymbolic_functions_got_ifunc_stays_preemptible` | structural | pass |
| A34-DYNRUNARCH-04 | fixed (baseline failed | `audit34_dynrunarch::a34_dynrunarch_04_protected_ifunc_got_slot_is_relocated` | structural | pass |
| A34-DYNRUNARCH-05 | fixed (baseline failed | `audit34_dynrunarch::a34_dynrunarch_05_big_endian_ppc64_transcode_survives_parallel_swap` | structural | pass |
| A34-ELFDYN-01 | fixed (audit34 integration verified) | `audit34_elfdyn::lld_keeps_plain_symver_twin_assigned_to_another_version`<br>`audit34_elfdyn::lld_merges_plain_foo_given_the_symver_version_into_it` | structural | pass |
| A34-ELFDYN-02 | fixed (audit34 integration verified) | `audit34_elfdyn::lld_accepts_plain_foo_beside_a_different_default_version_body` | structural | pass |
| A34-ELFDYN-03 | fixed | `audit34_elfdyn::lld_exclude_libs_members_skip_the_undefined_version_check` | structural | pass |
| A34-ELFDYN-04 | fixed | `audit34_elfdyn::gnu_x86_got_references_to_a_protected_function_bind_locally` | structural | pass |
| A34-ELFDYN-05 | fixed | `audit34_elfdyn::lld_version_script_name_bound_to_a_shared_library_is_undefined_despite_an_archive` | structural | pass |
| A34-ELFDYN-06 | fixed | `audit34_elfdyn::gnu_i386_gotoff_to_an_exported_definition_links_in_a_shared_library` | structural | pass |
| A34-ELFDYN-07 | fixed | `audit34_elfdyn::gnu_regular_definition_over_an_earlier_library_keeps_its_type_and_size` | structural | pass |
| A34-ELFIN-01 | fixed (baseline failed | `audit34_elfin::a34_elfin_01_lld_deplibs_search_library_name_before_exact_file` | structural | pass |
| A34-ELFIN-02 | fixed (baseline failed | `audit34_elfin::a34_elfin_02_lld_keeps_non_alloc_gnu_warning_symbol_section` | structural | pass |
| A34-ELFIN-03 | fixed (baseline failed | `audit34_elfin::a34_elfin_03_lld_accepts_any_duplicate_get_pc_thunk_bx` | structural | pass |
| A34-ELFIN-04 | fixed (baseline failed | `audit34_elfin::a34_elfin_04_gnu_symtab_binding_and_visibility_of_hidden_definitions` | structural | pass |
| A34-ELFIN-05 | fixed (baseline failed | `audit34_elfin::a34_elfin_05_stt_common_input_type_is_kept` | structural | pass |
| A34-ELFIN-07 | fixed (baseline failed | `audit34_elfin::a34_elfin_07_gnu_comdat_member_named_linkonce_is_kept` | structural | pass |
| A34-ELFIN-08 | fixed (baseline failed | `audit34_elfin::a34_elfin_08_lld_output_flags_keep_os_specific_input_bits` | structural | pass |
| A34-ELFIN-09 | fixed (baseline failed | `audit34_elfin::a34_elfin_09_gnu_excluded_section_reference_names_the_section_symbol` | structural | pass |
| A34-ELFIN-14 | fixed (baseline failed | `audit34_elfin::a34_elfin_14_lld_canonical_ifunc_symbol_has_size_zero` | structural | pass |
| A34-ELFIN-15 | fixed (baseline failed | `audit34_elfin::a34_elfin_15_gnu_i386_pie_got32x_of_absolute_symbol_is_not_gotoff` | structural | pass |
| A34-ELFIN-16 | fixed (baseline failed | `audit34_elfin::a34_elfin_16_gnu_dynamic_undefined_weak_exports_data_only_weak` | structural | pass |
| A34-ELFREL-01 | fixed (inherited repair `dedf037007`) | `audit34_elfrel::gnu_partial_link_names_inputs_without_a_file_symbol` | structural | pass |
| A34-ELFREL-02 | fixed | `bald-args::a34_elfrel_02_lld_refuses_relocatable_export_dynamic` | unit | pass |
| A34-ELFREL-03 | fixed (inherited repair `dedf037007`) | `audit34_elfrel::lld_partial_link_merges_mergeable_strings` | structural | pass |
| A34-ELFREL-04 | fixed (inherited repair `dedf037007`) | `audit34_elfrel::ppc64_elfv1_partial_link_adds_no_synthetic_dot_symbols` | structural | pass |
| A34-ELFREL-05 | fixed (inherited repair `dedf037007`) | `audit34_elfrel::lld_binary_only_partial_link_without_emulation_is_refused` | structural | pass |
| A34-ELFREL-06 | fixed (inherited repair `dedf037007`) | `audit34_elfrel::lld_partial_link_keeps_crel_relocation_tables` | structural | pass |
| A34-ELFREL-07 | inherited repair | `audit34_elfrel::partial_link_fills_trailing_script_gaps_in_code_sections` | structural | pass |
| A34-ELFREL-09 | inherited repair | `audit34_elfrel::gnu_partial_link_renames_stub_and_gnu_extab_inputs` | structural | pass |
| A34-FARRUN-01 | fixed (baseline failed | `audit34_farrun::aarch64_bti_veneer_to_a_far_plt_entry_links_and_runs` | qemu-aarch64 | pass |
| A34-FARRUN-02 | ld.lld mode: `lld_end_section` indexes a | `audit34_farrun::lld_static_far_call_with_init_array_end_links_and_runs` | qemu-aarch64 | pass (README: fixed in 15b73060ea; test `audit34_farrun::lld_static_far_call_with_init_array_end_links_and_runs`) |
| A34-FIXREGRESS-01 | repaired | `audit34_fixregress::gnu_plt_is_word_aligned_on_s390x_m68k_and_sh4` | structural | pass |
| A34-FIXREGRESS-02 | repaired | `audit34_fixregress::noseparate_code_split_rodata_load_is_not_executable` | structural | pass |
| A34-FIXREGRESS-03 | repaired | `audit34_fixregress::sh4_data_word_to_a_library_function_uses_a_canonical_plt` | structural | pass |
| A34-FIXREGRESS-04 | repaired | `audit34_fixregress::m68k_and_sh4_plt_calls_give_the_undefined_symbol_its_plt_address` | structural | pass |
| A34-FIXREGRESS-05 | repaired | `audit34_fixregress::sh4_executable_undefined_weak_words_resolve_to_zero` | structural | pass |
| A34-FIXREGRESS-06 | repaired | `audit34_fixregress::symtab_keeps_the_overridden_library_type_and_size_like_dynsym` | structural | pass |
| A34-FIXREGRESS-07 | inherited repair; verified on 2026-11-09 | `audit34_fixregress::only_the_last_oformat_is_checked` | structural | pass |
| A34-FIXREGRESS-08 | inherited repair; verified on 2026-11-09 | `audit31_weak::gnu_pie_dynamic_undefined_weak_still_settles_data_only_references_to_zero`<br>`audit34_fixregress::gnu_pie_dynamic_undefined_weak_still_publishes_data_only_weak_names` | native, structural | pass |
| A34-FIXREGRESS-09 | inherited repair; verified on 2026-11-09 | `audit34_fixregress::export_dynamic_still_hides_versioned_definitions_that_override_nothing`<br>`elf_dynamic_round2::gnu_anonymous_script_hides_explicit_executable_versions` | structural | pass |
| A34-FIXREGRESS-10 | inherited repair; verified on 2026-11-09 | `audit34_fixregress::gnu_probed_gcc_ir_member_still_contributes_its_code` | native | pass |
| A34-FIXREGRESS-11 | inherited repair; verified on 2026-11-09 | `audit34_fixregress::nobits_orphans_after_bss_keep_their_input_order` | structural | pass |
| A34-FIXREGRESS-12 | repaired | `audit34_fixregress::gnu_i386_static_tls_only_link_has_no_got` | structural | pass |
| A34-FIXREGRESS-13 | inherited repair; verified on 2026-11-09 | `audit34_fixregress::lld_static_tls_link_keeps_got_plt_for_a_named_global_offset_table` | structural | pass |
| A34-FIXREGRESS-14 | inherited repair; verified on 2026-11-09 | `audit25_native::gnu_pinned_reference_beside_an_own_definition_binds_the_library_version`<br>`audit34_fixregress::gnu_pinned_reference_beside_a_script_versioned_definition_binds_the_library` | native, structural | pass |
| A34-FIXREGRESS-15 | inherited repair; verified on 2026-11-09 | `audit34_fixregress::gnu_pe_crt_tables_stay_in_rdata_as_in_binutils_2_44`<br>`audit3_pe::gnu_pe_default_script_places_crt_and_ctor_tables_in_rdata` | structural | pass |
| A34-FIXREGRESS-16 | repaired; verified on 2026-11-09 | `audit34_fixregress::defined_sees_an_object_common_before_a_later_script_assignment`<br>`elf_gnu_open::defined_reads_definitions_preceding_script_overrides` | structural | pass |
| A34-FIXREGRESS-17 | repaired | `audit34_fixregress::gnu_nocopyreloc_keeps_text_relocations_on_s390x_and_sparc64` | structural | pass |
| A34-FIXREGRESS-18 | repaired; verified on 2026-11-09 | `audit34_fixregress::gnu_i386_gotoff_to_an_absolute_symbol_is_refused_in_pic_output`<br>`i386::i386_pc_relative_references_to_absolute_symbols_are_refused_in_pic_output` | native, structural | pass |
| A34-FIXREGRESS-19 | repaired; verified on 2026-11-09 | `audit34_fixregress::version_script_beside_an_implicit_script_version_block_links`<br>`elf_script_backlog::implicit_version_blocks_merge_with_earlier_versions_and_explicit_scripts_apply_once` | structural | pass |
| A34-FIXREGRESS-20 | repaired | `audit34_fixregress::lld_imported_ifunc_keeps_lld_dynamic_relocation_order`<br>`ifunc_order::sysv_imported_ifunc_observes_initialized_export` | native, structural | pass |
| A34-FIXREGRESS11-03 | failing (passes now, unclaimed) | `audit34_fixregress11::a34_fixregress11_03_lld_ifunc_alias_beside_other_assignments_shares_its_address` | native | pass (not claimed in any ledger; repaired by `3c817515d0`) |
| A34-FIXREGRESS2-01 | fixed (baseline failed | `audit34_fixregress2::lld_link_merge_renaming_text_keeps_it_the_code_section`<br>`audit9_coff::lld_link_size_of_code_follows_text_renamed_by_merge` | structural | pass |
| A34-FIXREGRESS2-02 | fixed (baseline failed | `audit26_gc::gnu_section_ordering_fragment_captures_orphan_inputs`<br>`audit34_fixregress2::gnu_section_ordering_fragment_keeps_text_ahead_of_writable_data` | structural | pass |
| A34-FIXREGRESS2-03 | fixed (baseline failed | `audit34_fixregress2::gnu_repeated_archive_claims_a_gcc_ir_common_member_once`<br>`audit9_groups::repeated_archive_does_not_extract_an_lto_member_with_a_common_twice` | native | pass |
| A34-FIXREGRESS2-04 | fixed (baseline failed | `audit34_fixregress2::gnu_pe_auto_import_fixup_descriptors_precede_the_null_descriptor`<br>`audit7_mingw::gnu_i386_disabled_pseudo_relocations_bind_dir32_fields_through_the_loader` | structural, wine | pass (wine exits 42) with the default TMPDIR; same wine TMPDIR artifact |
| A34-FIXREGRESS2-05 | fixed (baseline failed | `audit34_fixregress2::relr_keeps_words_that_land_on_odd_addresses_out`<br>`elf_relocation_coordinates::subalign_keeps_unaligned_sites_out_of_relr_without_disabling_other_packing` | native, structural | pass |
| A34-FIXREGRESS2-06 | fixed (baseline failed | `audit34_fixregress2::gnu_aligned_words_in_byte_aligned_sections_stay_relative`<br>`elf_cross_relocation_contracts::ppc64_toc_words_ignore_the_encoded_symbol_in_both_byte_orders` | structural | pass |
| A34-FIXREGRESS2-07 | fixed (baseline failed | `audit34_fixregress2::gnu_assignment_after_a_removed_addressed_section_keeps_the_old_dot`<br>`elf_gnu_open::unused_provides_do_not_move_the_empty_data_cursor` | structural | pass |
| A34-FIXREGRESS2-08 | fixed (baseline failed | `audit34_fixregress2::gnu_pe_export_all_keeps_bfd_prefix_filters_and_i386_cdecl_entry_names`<br>`pe_z10_symbols::i386_cdecl_startup_and_extra_underscore_rtti_names_are_auto_exported` | structural | pass |
| A34-FIXREGRESS3-01 | fixed (related closeout verified on c172 | `audit34_fixregress3::gnu_discarding_all_dynamic_tables_together_still_links`<br>`audit6_scripts::discarded_dynsym_leaves_rela_dyn_unlinked`<br>`elf_gnu_backend_orphans::kernel_pie_script_places_backend_tables_without_iplt_patterns` | structural | pass |
| A34-FIXREGRESS3-02 | fixed (related closeout verified on c172 | `audit34_fixregress3::gnu_positional_insert_scripts_beside_a_t_script_still_link`<br>`elf_insert_sort::gnu_insert_can_anchor_to_a_later_fragment` | structural | pass |
| A34-FIXREGRESS3-03 | fixed (related closeout verified on c172 | `audit34_fixregress3::gnu_partial_link_drops_zero_length_fdes` | structural | pass |
| A34-FIXREGRESS3-04 | fixed (related closeout verified on c172 | `audit34_fixregress3::gnu_positional_nocrossrefs_still_checks_earlier_local_references`<br>`elf_script_backlog::implicit_common_allocation_and_no_cross_refs_directives_apply` | structural | pass |
| A34-FIXREGRESS3-05 | fixed (related closeout verified on c172 | `audit34_fixregress3::gnu_aarch64_static_pie_adr_to_an_unbound_weak_symbol_links`<br>`weak_definitions::aarch64_pc_relative_references_to_an_unbound_weak_symbol` | structural | pass |
| A34-FIXREGRESS4-01 | fixed | `audit34_fixregress4::gnu_discard_statement_phdrs_are_inherited` | structural | pass |
| A34-FIXREGRESS4-02 | fixed | `audit34_fixregress4::gnu_dynamic_list_localizes_the_hidden_definitions_it_names` | structural | pass |
| A34-FIXREGRESS4-03 | fixed | `audit34_fixregress4::lld_mingw_auto_import_names_no_imp_symbol_for_a_data_import`<br>`audit8_sweep_formats::lld_mingw_auto_imported_slot_keeps_the_refptr_name` | structural | pass |
| A34-FIXREGRESS4-04 | fixed | `audit34_fixregress4::gnu_static_forced_undefined_names_of_weak_or_discarded_symbols_stay_out_of_symtab`<br>`elf_wild_backlog::losing_comdat_weak_names_survive_only_with_live_references` | structural | pass; the mapped older `elf_wild_backlog::losing_comdat_weak_names_survive_only_with_live_references` fails on a stale `.symtab` expectation (bald now omits `losing_only` exactly as GNU ld 2.42 does) |
| A34-FIXREGRESS6-01 | fixed | `audit34_fixregress6::gnu_untyped_dynamic_symbol_warning_skips_unresolved_and_called_names` | structural | pass |
| A34-FIXREGRESS6-02 | [fixed](recent100-2026-11-09/integration | `audit34_fixregress6::gnu_needed_version_conflict_warning_follows_the_search` | structural | pass |
| A34-FIXREGRESS6-03 | [fixed](recent100-2026-11-09/integration | `audit34_fixregress6::gnu_shared_type_change_warning_follows_weakness_and_kept_as_needed_libraries` | structural | pass |
| A34-FIXREGRESS6-04 | [fixed](recent100-2026-11-09/integration | `audit34_fixregress6::gnu_weak_alias_of_a_protected_library_object_follows_the_back_end` | structural | pass |
| A34-FIXREGRESS6-05 | fixed | `bald-args::a34_fixregress6_05_gnu_m68k_got_takes_a_separate_argument` | unit | pass |
| A34-FIXREGRESS7-01 | [fixed](recent100-2026-11-09/integration | `audit34_fixregress7::gnu_lazy_tls_descriptors_stay_outside_relro` | structural | pass |
| A34-FIXREGRESS7-02 | fixed (baseline failed | `audit34_fixregress7::gnu_arm_thumb_function_with_an_odd_addend_is_s_plus_a_or_t` | qemu-arm | pass |
| A34-FIXREGRESS8-01 | fixed (baseline failed | `audit34_fixregress8::gnu_end_after_removed_large_data_sections_of_the_default_script` | native | pass |
| A34-FIXREGRESS9-01 | fixed (unit test passes with the fix and | `bald-layout-symbol-range::lld_end_section_without_a_symbol_table_has_no_index`<br>`audit34_fixregress9::lld_strip_all_with_an_init_array_end_reference_links_and_runs` | native, unit | pass |
| A34-GNUDEFAULT-01 | fixed | `audit34_gnudefault::omagic_makes_the_text_section_writable` | structural | pass |
| A34-GNUDEFAULT-02 | fixed | `audit34_gnudefault::got_alignment_is_the_word_size_on_32_bit_targets` | structural | pass |
| A34-GNUDEFAULT-03 | fixed | `audit34_gnudefault::ppc32_defines_sda2_base_at_sdata2_plus_0x8000` | structural | pass |
| A34-GNUDEFAULT-04 | fixed | `audit34_gnudefault::rodata_precedes_rodata1_and_read_only_orphans` | structural | pass |
| A34-GNUDEFAULT-05 | fixed | `audit34_gnudefault::copy_relocated_storage_leads_bss`<br>`audit34_gnudefault::read_only_copy_storage_follows_data_rel_ro_inputs` | structural | pass |
| A34-GNUDEFAULT-06 | fixed | `audit34_gnudefault::tbss_only_pt_tls_has_the_section_file_offset` | structural | pass |
| A34-GNUDEFAULT-07 | fixed | `audit34_gnudefault::page_gap_before_an_over_aligned_section_starts_a_new_load` | structural | pass |
| A34-GNUDEFAULT-08 | fixed | `audit34_gnudefault::ppc64_tocbss_stays_ahead_of_bss_within_toc_reach` | structural | pass |
| A34-GNUDEFAULT-09 | fixed | `audit34_gnudefault::ppc64_elfv1_opd_is_relro_ahead_of_the_got` | structural | pass |
| A34-GNUDEFAULT-10 | fixed | `audit34_gnudefault::arm_plt_is_word_aligned` | structural | pass |
| A34-GNUDEFAULT-11 | fixed | `audit34_gnudefault::riscv_pie_without_plt_has_no_got_plt` | structural | pass |
| A34-GNUDEFAULT-12 | fixed (audit34_gnudefault verified) | `audit34_gnudefault::writable_orphan_goes_between_data_and_sdata` | structural | pass |
| A34-GNUDEFAULT-13 | fixed (audit34_gnudefault verified) | `audit34_gnudefault::read_only_nobits_orphan_follows_bss` | structural | pass |
| A34-GNUDEFAULT-14 | fixed | `audit34_gnudefault::crtbegin_ctors_and_dtors_follow_fini_array` | structural | pass |
| A34-GNUDEFAULT-15 | fixed | `audit34_gnudefault::empty_init_array_bounds_sit_at_the_data_segment_dot` | structural | pass |
| A34-GNUDEFAULT-16 | fixed | `audit34_gnudefault::arm_exidx_bounds_without_unwind_tables_are_not_zero` | structural | pass |
| A34-GNUDEFAULT-17 | fixed | `audit34_gnudefault::section_after_tbss_starts_at_the_aligned_tbss_address` | structural | pass |
| A34-GNUDEFAULT-18 | fixed (audit34_gnudefault verified) | `audit34_gnudefault::writable_code_orphan_shares_the_data_segment` | structural | pass |
| A34-GNUDEFAULT-19 | fixed (audit34_gnudefault verified) | `audit34_gnudefault::shared_orphan_note_follows_earlier_rodata_orphans` | structural | pass |
| A34-GNUDEFAULT-20 | fixed | `audit34_gnudefault::nmagic_shared_library_uses_the_executable_text_segment_start` | structural | pass |
| A34-GNUOPTS-01 | inherited repair; verified on 2026-11-09 | `bald-args::a34_gnuopts_01_just_symbols_directory_is_an_rpath` | unit | pass |
| A34-GNUOPTS-02 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_02_unique_symbol_keeps_linker_made_local_names` | structural | pass |
| A34-GNUOPTS-03 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_03_section_ordering_file_refuses_a_new_output_section` | structural | pass |
| A34-GNUOPTS-04 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_04_section_ordering_file_keeps_script_match_order` | structural | pass |
| A34-GNUOPTS-05 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_05_gnu_non_pic_gotpcrelx_mov_becomes_mov_immediate` | structural | pass |
| A34-GNUOPTS-06 | inherited repair; verified on 2026-11-09 | `bald-x86-got-relax::a34_gnuopts_06_gnu_relaxes_non_rex_test_and_binop` | unit | pass |
| A34-GNUOPTS-07 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_07_i386_got32x_call_and_jump_become_direct` | structural | pass |
| A34-GNUOPTS-08 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_08_i386_non_pic_got32x_loads_become_immediates` | structural | pass |
| A34-GNUOPTS-09 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_09_textrel_with_ifunc_warns` | structural | pass |
| A34-GNUOPTS-10 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_10_no_dynamic_linker_resolves_undefined_weak_to_zero` | structural | pass |
| A34-GNUOPTS-11 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_11_rosegment_merges_read_only_segments` | structural | pass |
| A34-GNUOPTS-12 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_12_just_symbols_archive_is_read_as_an_archive` | structural | pass |
| A34-GNUOPTS-13 | inherited repair; verified on 2026-11-09 | `bald-args::a34_gnuopts_13_sysroot_prefix_is_string_concatenation` | unit | pass |
| A34-GNUOPTS-14 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_14_loongarch_relaxation_survives_an_empty_bss` | structural | pass |
| A34-GNUOPTS-15 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_15_pie_nocopyreloc_keeps_pc32_as_text_relocation` | structural | pass |
| A34-GNUOPTS-16 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_16_plt_sec_precedes_text` | structural | pass |
| A34-GNUOPTS-17 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_17_shared_gd_relaxes_to_ie_when_ie_is_used` | structural | pass |
| A34-GNUOPTS-18 | inherited repair; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_18_section_ordering_fragment_assignments_and_sorting` | structural | pass |
| A34-GNUOPTS-19 | repaired; verified on 2026-11-09 | `audit34_gnuopts::a34_gnuopts_19_x86_z_keywords_are_ignored_on_other_targets` | structural | pass |
| A34-I386-01 | fixed | `audit34_i386::a34_i386_01_gottpoff_relaxes_to_local_exec_in_executables` | structural | pass |
| A34-I386-02 | fixed | `audit34_i386::a34_i386_02_shared_gd_and_desc_relax_to_ie_when_ie_is_used` | structural | pass |
| A34-I386-03 | fixed | `audit34_i386::a34_i386_03_got32_without_x_is_not_relaxed` | structural | pass |
| A34-I386-04 | fixed | `audit34_i386::a34_i386_04_got32x_with_an_addend_is_not_relaxed` | structural | pass |
| A34-I386-05 | fixed | `audit34_i386::a34_i386_05_emit_relocs_retypes_relaxed_got32x` | structural | pass |
| A34-I386-06 | fixed | `audit34_i386::a34_i386_06_ibt_iplt_entries_start_with_endbr32` | structural | pass |
| A34-I386-07 | fixed | `audit34_i386::a34_i386_07_size32_against_an_absolute_symbol_is_refused_in_pic_output` | structural | pass |
| A34-I386-08 | fixed | `audit34_i386::a34_i386_08_gd_to_ie_shares_an_existing_gotntpoff_slot` | structural | pass |
| A34-I386-09 | fixed | `audit34_i386::a34_i386_09_lld_narrow_absolute_to_a_library_function_is_its_canonical_plt` | structural | pass |
| A34-I386-10 | fixed | `audit34_i386::a34_i386_10_lld_narrow_absolute_to_a_preemptible_symbol_is_refused` | structural | pass |
| A34-IFUNCRUN-01 | fixed (`3c817515d0`) | `audit34_ifuncrun::a34_ifuncrun_01_ppc64_elfv1_call_of_address_taken_ifunc_enters_its_stub` | qemu-ppc64 | pass incl. the ELFv1 PIE path through a real `ld64.so.1` (libc6-ppc64-cross 2.39 downloaded; it skipped without it) |
| A34-IFUNCRUN-02 | fixed (`3c817515d0`) | `audit34_ifuncrun::a34_ifuncrun_02_i386_lld_shared_defsym_alias_keeps_exported_ifunc_callable` | native | pass |
| A34-IFUNCRUN-03 | fixed (`3c817515d0`) | `audit34_ifuncrun::a34_ifuncrun_03_s390x_lld_static_pie_defsym_alias_shares_the_canonical_ifunc_address` | qemu-s390x | pass |
| A34-IMPLIB-01 | fixed (inherited repair `dedf037007` | `audit34_implib::a34_implib_01_definition_only_import_library_names_the_definitions_dll` | structural | pass |
| A34-IMPLIB-02 | fixed (inherited repair `c076b27a0d` | `audit34_implib::a34_implib_02_lld_output_def_marks_data_by_section_not_keyword` | structural | pass |
| A34-IMPLIB-03 | fixed (inherited repair `910ec3f869` | `bald-pe-implib-archive::a34_implib_03_special_members_include_their_padding_like_llvm` | unit | pass |
| A34-IMPLIB-04 | fixed (inherited repair `383332517d` | `bald-pe-implib::a34_implib_04_first_linker_member_lists_imp_slot_before_thunk` | unit | pass |
| A34-IMPLIB-05 | fixed (inherited repair `2962122588` | `bald-pe-implib::a34_implib_05_archive_index_names_each_symbol_once` | unit | pass |
| A34-IMPLIB-06 | fixed; inherited repair | `bald-pe-implib::a34_implib_06_constant_import_name_alias_has_no_bare_alias` | unit | pass |
| A34-IMPLIB-07 | inherited repair | `audit34_implib::a34_implib_07_incremental_relink_keeps_an_unchanged_import_library` | structural | pass |
| A34-INSERTRUN-01 | fixed (`3c817515d0`) | `audit34_insertrun::a34_insertrun_01_insert_before_first_builtin_section_stays_past_headers` | native | pass |
| A34-INSERTRUN-02 | fixed (`3c817515d0`) | `audit34_insertrun::a34_insertrun_02_lld_static_insert_before_tdata_keeps_writable_section_off_relro_page` | native | pass |
| A34-INSERTRUN-03 | fixed (`3c817515d0`) | `audit34_insertrun::a34_insertrun_03_gnu_insert_accepts_arm_rela_and_loongarch_iplt_statements` | qemu-arm+qemu-loongarch64 | pass |
| A34-INSERTRUN-04 | fixed (`3c817515d0`) | `audit34_insertrun::a34_insertrun_04_lld_insert_nobits_segment_after_tbss_keeps_tls_image_page` | native | pass |
| A34-INSERTRUN-05 | fixed (`3c817515d0`) | `audit34_insertrun::a34_insertrun_05_gnu_norelro_now_keeps_got_plt_insert_anchor` | qemu-aarch64+qemu-loongarch64+qemu-riscv64 | pass |
| A34-INSERTRUN-06 | fixed (`3c817515d0`) | `audit34_insertrun::a34_insertrun_06_lld_insert_after_eh_frame_hdr_without_fdes_links` | native | pass |
| A34-INSERTRUN-07 | fixed (`3c817515d0`) | `audit34_insertrun::a34_insertrun_07_gnu_arm_static_insert_after_got_stays_writable` | structural | pass |
| A34-LAYOUT-01 | fixed | `audit34_layout::a_layout_wrapping_past_the_address_space_is_an_error_not_a_panic` | structural | pass |
| A34-LAYOUT-02 | fixed | `audit34_layout::a_tls_section_at_the_top_of_the_address_space_is_an_error_not_a_panic` | structural | pass |
| A34-LAYOUT-03 | fixed | `audit34_layout::an_nmagic_relro_run_past_the_address_space_is_an_error_not_a_panic` | structural | pass |
| A34-LAYOUT-04 | fixed | `audit34_layout::gnu_compressed_debug_sections_align_their_compression_header` | structural | pass |
| A34-LAYOUT-05 | fixed | `audit34_layout::gnu_partial_link_survives_a_mid_section_eh_frame_terminator` | structural | pass |
| A34-LAYOUT-06 | fixed | `audit34_layout::lld_symbol_ordering_ranks_commons_with_other_bss_sections` | structural | pass |
| A34-LAYOUT-07 | fixed | `audit34_layout::gnu_partial_gc_collects_unreferenced_ctors_and_dtors` | structural | pass |
| A34-LAYOUT-08 | fixed | `audit34_layout::gnu_partial_gc_does_not_keep_start_stop_sections` | structural | pass |
| A34-LAYOUT-09 | fixed | `audit34_layout::gnu_partial_gc_survives_a_mid_section_eh_frame_terminator` | structural | pass |
| A34-LEADS-01 | fixed | `audit34_leads::lld_exclude_libs_keeps_the_members_own_visibility` | structural | pass |
| A34-LEADS-02 | fixed | `audit34_leads::lld_sections_before_any_phdr_go_to_the_first_load` | structural | pass |
| A34-LEADS-03 | fixed | `audit34_leads::gnu_forward_phdr_scan_sees_a_failed_constraint_statement` | structural | pass |
| A34-LEADS-04 | fixed | `audit34_leads::gnu_non_pie_zero_resolved_weak_undefined_is_not_in_symtab` | structural | pass |
| A34-LEADS-05 | fixed | `audit34_leads::gnu_gc_drops_the_cie_and_personality_of_collected_functions` | structural | pass |
| A34-LEADS-06 | fixed | `audit34_leads::lld_mingw_i386_needs_the_decorated_runtime_relocator` | structural | pass |
| A34-LEADS-07 | fixed | `audit34_leads::gnu_entry_of_a_number_is_a_syntax_error` | structural | pass |
| A34-LEADS-08 | fixed | `audit34_leads::gnu_section_start_code_below_text_keeps_headers_read_only` | structural | pass |
| A34-LEADS-09 | fixed | `audit34_leads::gnu_i386_shared_gotoff_to_an_undefined_weak_is_refused` | structural | pass |
| A34-LLDLINKOPTS-01 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_01_lld_link_writes_lld_dos_program` | structural | pass |
| A34-LLDLINKOPTS-02 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_02_guard_cf_aligns_only_address_taken_chunks` | structural | pass |
| A34-LLDLINKOPTS-03 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_03_guard_tables_take_only_resolved_entries` | structural | pass |
| A34-LLDLINKOPTS-04 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_04_merged_sections_follow_linker_chunks` | structural | pass |
| A34-LLDLINKOPTS-05 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_05_generated_manifest_is_lld_default_xml` | structural | pass |
| A34-LLDLINKOPTS-06 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_06_resource_directories_are_breadth_first` | structural | pass |
| A34-LLDLINKOPTS-07 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_07_resource_data_is_16_aligned_and_8_padded` | structural | pass |
| A34-LLDLINKOPTS-08 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_08_export_dll_name_follows_the_directory` | structural | pass |
| A34-LLDLINKOPTS-09 | inherited repair; verified on 2026-11-09 | `bald-pe-option-warnings::a34_lldlinkopts_09_pdbaltpath_variables_are_case_insensitive` | unit | pass |
| A34-LLDLINKOPTS-10 | inherited repair; verified on 2026-11-09 | `bald-args-pe-options::a34_lldlinkopts_10_order_file_comment_lines_are_skipped` | unit | pass |
| A34-LLDLINKOPTS-11 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_11_import_thunks_take_lld_alignment` | structural | pass |
| A34-LLDLINKOPTS-12 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_12_section_names_lead_the_string_table` | structural | pass |
| A34-LLDLINKOPTS-13 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_13_directive_entry_is_a_root_even_when_overridden` | structural | pass |
| A34-LLDLINKOPTS-14 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_14_delay_load_code_is_lld_tail_merge` | structural | pass |
| A34-LLDLINKOPTS-15 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_15_i386_delay_handles_and_terminators_are_8_bytes` | structural | pass |
| A34-LLDLINKOPTS-16 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_16_arm64_delay_helper_has_no_pdata` | structural | pass |
| A34-LLDLINKOPTS-17 | inherited repair; verified on 2026-11-09 | `audit34_lldlinkopts::a34_lldlinkopts_17_icf_folds_read_only_data_without_address_significance` | structural | pass |
| A34-LLDOPTS-01 | inherited repair; verified on 2026-11-09 | `bald-args-package-metadata::a34_lldopts_01_lld_empty_value_requests_no_note` | unit | pass |
| A34-LLDOPTS-02 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_relocatable_link_writes_no_package_note` | structural | pass |
| A34-LLDOPTS-03 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_reproduce_stores_a_file_once` | structural | pass |
| A34-LLDOPTS-04 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_symtab_has_no_synthesized_file_symbols` | structural | pass |
| A34-LLDOPTS-05 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_nocombreloc_writes_no_relacount` | structural | pass |
| A34-LLDOPTS-06 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_large_text_is_placed_before_small_sections` | structural | pass |
| A34-LLDOPTS-07 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_lrodata_after_bss_moves_lrodata_after_lbss` | structural | pass |
| A34-LLDOPTS-08 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_unique_keeps_mergeable_inputs_apart` | structural | pass |
| A34-LLDOPTS-09 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_loongarch_got_pair_becomes_pc_relative_without_relaxation` | structural | pass |
| A34-LLDOPTS-10 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_shuffle_sections_keeps_ordering_file_priorities` | structural | pass |
| A34-LLDOPTS-11 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_report_lines_use_lld_format` | structural | pass |
| A34-LLDOPTS-12 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_trace_symbol_reports_lazy_and_command_line_references` | structural | pass |
| A34-LLDOPTS-13 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_shuffle_sections_applies_under_a_script` | structural | pass |
| A34-LLDOPTS-14 | inherited repair; verified on 2026-11-09 | `audit34_lldopts::lld_nobits_relro_input_keeps_relro_after_text` | structural | pass |
| A34-LLDOPTS-15 | repaired; verified on 2026-11-09 | `audit34_lldopts::lld_icf_keeps_text_prefix_outputs_apart` | structural | pass |
| A34-LLDOPTS-16 | repaired; verified on 2026-11-09 | `audit34_lldopts::lld_loongarch_tls_ie_becomes_le_under_no_relax` | structural | pass |
| A34-LOADERSEM-01 | [fixed](recent100-2026-11-09/integration | `audit34_loadersem::a34_loadersem_01_irelative_written_without_jump_slots` | qemu-aarch64 | pass |
| A34-LOADERSEM-02 | fixed (baseline failed | `audit34_loadersem::a34_loadersem_02_aarch64_ignores_nodynamic_undefined_weak` | qemu-aarch64 | pass |
| A34-LTO-01 | fixed | `audit34_lto::gnu_gcc_ir_member_with_weak_definition_of_a_common_is_not_loaded` | native | pass |
| A34-LTO-02 | fixed | `audit34_lto::lld_undefined_glob_imports_a_matching_shared_library_symbol` | structural | pass |
| A34-LTO-03 | fixed | `audit34_lto::lld_save_temps_stage_selector_limits_the_saved_stages` | structural | pass |
| A34-LTO-04 | fixed | `audit34_lto::lld_save_temps_writes_no_gold_named_task_objects` | structural | pass |
| A34-LTO-05 | fixed (audit34 integration verified) | `audit34_lto::plain_reference_to_a_default_version_definition_is_one_symtab_global` | structural | pass |
| A34-LTO-06 | fixed (audit34 integration verified) | `audit34_lto::lld_lazy_default_version_spelling_versions_the_plain_definition` | structural | pass |
| A34-LTO-07 | fixed (audit34 integration verified) | `audit34_lto::lld_plain_and_default_version_definitions_in_one_object_are_not_duplicates` | structural | pass |
| A34-LTO-08 | fixed (audit34 integration verified) | `audit34_lto::gnu_strong_plain_definition_after_a_split_default_version_overrides_the_weak_plain_one` | structural | pass |
| A34-LTO-09 | fixed (audit34 integration verified) | `audit34_lto::gnu_default_version_archive_entry_stops_at_a_defined_nondefault_version` | structural | pass |
| A34-LTO-10 | fixed (audit34 integration verified) | `audit34_lto::lld_nondefault_version_absorbs_the_plain_definition_the_script_gives_that_version` | structural | pass |
| A34-LTO-11 | fixed (audit34 integration verified) | `audit34_lto::gnu_two_default_versions_are_allowed_when_the_plain_definition_splits_them` | structural | pass |
| A34-LTO-12 | fixed (audit34 integration verified) | `audit34_lto::gnu_split_plain_definition_keeps_its_script_version_beside_a_nondefault_twin` | structural | pass |
| A34-LTO-13 | fixed (audit34 integration verified) | `audit34_lto::lld_localized_nondefault_version_does_not_collide_with_the_default` | structural | pass |
| A34-LTORUN-01 | fixed by 6d82d4b1cb (same root cause as  | `audit34_ltorun::gnu_strip_all_non_pie_with_an_undefined_weak_reference_links_and_runs` | native | pass |
| A34-LTORUN-02 | fixed (baseline failed | `audit34_ltorun::gnu_lto_partitions_untyped_reference_to_a_tls_variable_links` | native | pass |
| A34-MACHO-01 | fixed | `audit34_macho::flat_namespace_chained_weak_definition_import_uses_weak_lookup` | structural | pass |
| A34-MACHO-02 | fixed | `audit34_macho::dead_strip_removes_unreferenced_absolute_symbol` | structural | pass |
| A34-MACHO-03 | fixed | `audit34_macho::straddling_thread_vars_relocation_is_not_an_internal_error` | structural | pass |
| A34-MACHO-04 | fixed | `audit34_macho::dropped_weak_copy_contributes_no_fixups` | structural | pass |
| A34-MACHODYLIB-01 | fixed | `bald-macho-dylib::legacy_device_platform_stub_is_rejected_for_arm64_simulator` | unit | pass |
| A34-MACHODYLIB-02 | fixed | `audit34_machodylib::reexported_stub_public_inlined_library_is_linked_implicitly`<br>`audit34_machodylib::reexported_stub_unreachable_inlined_library_exports_nothing` | structural | pass |
| A34-MACHODYLIB-03 | fixed | `audit34_machodylib::reexport_basename_in_search_path_wins_over_inlined_document` | structural | pass |
| A34-MACHODYLIB-04 | fixed | `audit34_machodylib::symbol_level_previous_directive_keeps_unused_explicit_library` | structural | pass |
| A34-MACHODYLIB-05 | fixed | `audit34_machodylib::install_name_directive_keeps_public_reexport_implicitly_linked` | structural | pass |
| A34-MACHODYLIB-06 | fixed | `audit34_machodylib::umbrella_hide_directive_hides_reexported_symbol` | structural | pass |
| A34-MACHODYLIB-07 | fixed | `audit34_machodylib::flat_namespace_missing_binary_dependency_is_an_error` | structural | pass |
| A34-MACHODYLIB-08 | fixed | `bald-macho-dylib-plan::earlier_library_reexport_wins_over_later_direct_export` | unit | pass |
| A34-MACHODYLIB-09 | fixed | `audit34_machodylib::application_extension_warns_about_unsafe_reexported_library` | structural | pass |
| A34-MACHODYLIB-10 | fixed | `bald-macho-dylib::no_reexported_dylibs_flag_suppresses_reexports` | unit | pass |
| A34-MACHODYLIB-11 | fixed | `bald-macho-dylib::binary_dylib_without_id_command_is_rejected` | unit | pass |
| A34-MACHODYLIB-12 | fixed | `audit34_machodylib::framework_search_ignores_versions_current_without_top_level_entry` | structural | pass |
| A34-MACHODYLIB-13 | fixed | `audit34_machodylib::implicit_reexport_resolves_before_later_explicit_library` | structural | pass |
| A34-MACHOKINDS-01 | fixed (baseline failed | `audit34_machokinds::chained_fixups_default_follows_backdeployed_device_minimums` | structural | pass |
| A34-MACHOKINDS-02 | fixed (baseline failed | `audit34_machokinds::static_executable_ignores_dylib_inputs` | structural | pass |
| A34-MACHOKINDS-03 | fixed (the `None if !data_const_default` | `bald-macho-section-renames::got_stays_in_data_when_data_const_is_off_by_default` | unit | pass |
| A34-MACHOKINDS-04 | fixed (baseline failed | `audit34_machokinds::chained_pointer_format_follows_deployment_target` | structural | pass |
| A34-MACHOKINDS-05 | fixed (baseline failed | `audit34_machokinds::init_routine_requires_a_dylib` | structural | pass |
| A34-MACHOKINDS-06 | fixed (baseline failed | `audit34_machokinds::static_executable_rejects_dyld_only_options` | structural | pass |
| A34-MACHOKINDS-07 | fixed (baseline failed | `audit34_machokinds::newer_dylib_deployment_target_warns` | structural | pass |
| A34-MACHOKINDS-08 | fixed (baseline failed | `audit34_machokinds::version_min_link_infers_sdk_from_syslibroot` | structural | pass |
| A34-MACHOKINDS-09 | fixed (baseline failed | `audit34_machokinds::static_executable_load_commands_follow_ld64` | structural | pass |
| A34-MACHOKINDS-10 | fixed (baseline failed | `audit34_machokinds::sdk_version_is_refused_for_zippered_output` | structural | pass |
| A34-MACHOKINDS-11 | fixed (baseline failed | `audit34_machokinds::source_version_command_follows_ld64_rules` | structural | pass |
| A34-MACHOREL-01 | inherited repair; verified on 2026-11-09 | `audit34_machorel::adhoc_signature_default_follows_architecture_and_platform` | structural | pass |
| A34-MACHOREL-02 | inherited repair; verified on 2026-11-09 | `audit34_machorel::newer_object_deployment_target_warns` | structural | pass |
| A34-MACHOREL-03 | inherited repair; verified on 2026-11-09 | `audit34_machorel::partial_link_writes_dependency_info` | structural | pass |
| A34-MACHOREL-04 | inherited repair; verified on 2026-11-09 | `bald-macho-rel::coalesced_cfstring_keeps_one_copy_of_its_relocations` | unit | pass |
| A34-MINORARCH-01 | fixed | `audit34_minorarch::a34_minorarch_01_eh_frame_keeps_word_alignment_on_elfclass32` | structural | pass |
| A34-MINORARCH-02 | fixed | `audit34_minorarch::a34_minorarch_02_loongarch_extreme_tls_gd_ld_halves_allocate_no_address_slot` | structural | pass |
| A34-MINORARCH-03 | fixed | `bald-args::a34_minorarch_03_gnu_m68k_accepts_the_default_got_scheme_options` | unit | pass |
| A34-MINORARCH-04 | fixed | `audit34_minorarch::a34_minorarch_04_gnu_loongarch_lists_the_procedure_linkage_table_symbol` | structural | pass |
| A34-MINORARCH-05 | fixed | `audit34_minorarch::a34_minorarch_05_gnu_eh_frame_hdr_symbol_is_always_listed` | structural | pass |
| A34-MINORARCH-06 | fixed | `audit34_minorarch::a34_minorarch_06_m68k_narrow_got_offsets_get_the_first_slots` | structural | pass |
| A34-MINORARCH-07 | fixed | `audit34_minorarch::a34_minorarch_07_executable_own_tls_module_id_is_a_constant` | structural | pass |
| A34-MINORARCH-08 | fixed | `audit34_minorarch::a34_minorarch_08_gnu_loongarch_call_of_undefined_weak_jumps_to_zero` | structural | pass |
| A34-OBJC-01 | fixed (baseline failed | `audit34_objc::data_const_and_data_spellings_merge_into_one_output_section` | structural | pass |
| A34-OBJC-02 | fixed (baseline failed | `audit34_objc::dead_strip_does_not_root_every_objc_section` | structural | pass |
| A34-OPTCOMBO-01 | fixed (baseline failed | `audit34_optcombo::lld_symbol_ordering_warnings_classify_discarded_absolute_shared_and_undefined_names` | structural | pass |
| A34-OPTCOMBO-02 | fixed (baseline failed | `audit34_optcombo::relocatable_link_honours_an_explicit_entry` | structural | pass |
| A34-OPTCOMBO-03 | fixed (baseline failed | `audit34_optcombo::lld_shared_link_warns_about_a_missing_script_entry` | structural | pass |
| A34-OPTCOMBO-04 | fixed (baseline failed | `audit34_optcombo::gnu_partial_lto_link_lets_llvm_localize_an_omittable_inline_copy` | structural | pass |
| A34-PANICHUNT-01 | fixed | `audit34_panichunt::a34_panichunt_01_riscv_align_inside_deleted_tprel_add_does_not_panic` | structural | pass |
| A34-PE-01 | fixed | `audit34_pe::lld_link_standard_output_sections_follow_lld_creation_order` | structural | pass |
| A34-PE-02 | fixed | `audit34_pe::lld_link_custom_output_sections_are_sorted_by_name` | structural | pass |
| A34-PE-03 | fixed | `audit34_pe::lld_link_discardable_custom_sections_go_last` | structural | pass |
| A34-PE-04 | fixed | `bald-pe-section-discovery::mingw_comdat_dollar_sections_keep_input_order` | unit | pass |
| A34-PE-06 | fixed | `bald-pe-write-headers::lld_leaves_size_of_uninitialized_data_zero` | unit | pass |
| A34-PE-07 | fixed | `audit34_pe::lld_personalities_stamp_source_date_epoch` | structural | pass |
| A34-PE-08 | fixed | `audit34_pe::lld_link_header_size_counts_sections_removed_as_empty` | structural | pass |
| A34-PE-09 | fixed | `bald-pe-import::delay_load_hint_name_entries_have_hint_zero`<br>`audit34_pe::lld_link_delay_import_hints_are_zero` | structural, unit | pass |
| A34-PEARM64-01 | fixed | `bald-args::a34_pearm64_01_only_the_last_guard_option_counts` | unit | pass |
| A34-PEARM64-02 | fixed | `bald-pe-section-placement::a34_pearm64_02_conflicting_default_merges_warn` | unit | pass |
| A34-PEARM64-06 | fixed (baseline failed | `audit34_pearm64::a34_pearm64_06_cfg_aligns_entry_exports_and_thunks` | structural | pass |
| A34-PEARM64-09 | fixed (one-line text change | `audit34_pearm64::a34_pearm64_09_narrow_pseudo_relocation_warning_is_lld_text` | structural | pass |
| A34-PEARM64-13 | fixed (baseline failed | `audit34_pearm64::a34_pearm64_13_ambiguous_mains_warn` | structural | pass |
| A34-PEGNU-02 | fixed (inherited repair `dedf037007` | `audit34_pegnu::gnu_pep_import_lookup_table_is_8_aligned` | structural | pass |
| A34-PEGNU-03 | fixed (inherited repair `dedf037007` | `audit34_pegnu::gnu_import_hint_names_and_dll_names_follow_member_order` | structural | pass |
| A34-PEGNU-04 | fixed (inherited repair `dedf037007` | `audit34_pegnu::gnu_pe_idata_is_writable` | structural | pass |
| A34-PEGNU-05 | fixed (inherited repair `dedf037007` | `audit34_pegnu::gnu_pe_import_directory_spans_idata` | structural | pass |
| A34-PEGNU-06 | fixed (inherited repair `dedf037007` | `audit34_pegnu::gnu_short_imports_keep_archive_order` | structural | pass |
| A34-PEGNU-07 | fixed (inherited repair `dedf037007` | `audit34_pegnu::ld_lld_mingw_always_emits_constructor_lists` | structural | pass |
| A34-PEGNU-08 | fixed (inherited repair `dedf037007` | `audit34_pegnu::ld_lld_mingw_empty_pseudo_reloc_list_takes_no_space` | structural | pass |
| A34-PEGNU-09 | fixed (inherited repair `c076b27a0d` | `audit34_pegnu::gnu_out_implib_names_data_exports_for_auto_import` | structural | pass |
| A34-PEGNU-10 | fixed (inherited repair `c076b27a0d` | `audit34_pegnu::gnu_out_implib_symbols_name_the_whole_dll` | structural | pass |
| A34-PEGNU-11 | fixed (inherited repair `dedf037007` | `audit34_pegnu::gnu_auto_export_library_filter_is_gnus`<br>`audit34_pegnu::gnu_auto_export_uses_gnu_exclusions` | structural | pass |
| A34-PEGNU-12 | fixed (inherited repair `dedf037007` | `audit34_pegnu::gnu_pe_crt_groups_follow_the_default_script`<br>`audit34_pegnu::gnu_pe_tls_aaa_opens_the_template` | structural | pass |
| A34-PEGNU-13 | inherited repair | `audit34_pegnu::gnu_pe_tls_directory_characteristics_are_left_alone` | structural | pass |
| A34-PEGNU-14 | inherited repair | `audit34_pegnu::gnu_i386pe_drops_unreferenced_import_stubs` | structural | pass |
| A34-PEGNU-15 | inherited repair | `audit34_pegnu::gnu_pe_emulations_reject_each_others_options` | structural | pass |
| A34-PEGNU-16 | inherited repair | `audit34_pegnu::gnu_output_def_matches_gnu_text` | structural | pass |
| A34-PEGNU-17 | fixed; inherited repair | `bald-pe-implib::i386_compat_implib_symbols_name_the_c_symbol` | unit | pass |
| A34-PEGNU-18 | inherited repair | `audit34_pegnu::gnu_linkonce_section_without_symbol_links` | structural | pass |
| A34-PEGNU-19 | inherited repair | `audit34_pegnu::gnu_pe_elf_style_text_and_data2_keep_script_order` | structural | pass |
| A34-PEGNU-20 | inherited repair | `audit34_pegnu::gnu_pe_init_fini_glue_and_nocopy_join_text_and_data` | structural | pass |
| A34-PEGNU-21 | inherited repair | `audit34_pegnu::gnu_pe_xdata_keeps_input_order` | structural | pass |
| A34-PEGNU-22 | inherited repair | `audit34_pegnu::gnu_pe_auto_import_references_the_runtime_relocator` | structural | pass |
| A34-PEGNU-23 | inherited repair | `audit34_pegnu::ld_lld_mingw_header_size_counts_lld_sections` | structural | pass |
| A34-PERES-01 | fixed | `bald-pe-resources::a34_peres_01_strings_and_data_keep_input_order` | unit | pass |
| A34-PERES-02 | fixed | `bald-pe-resources::a34_peres_02_mingw_rejects_two_non_default_manifests` | unit | pass |
| A34-PERES-03 | fixed | `bald-pe-resources::a34_peres_03_mingw_keeps_language_zero_of_other_manifest_ids` | unit | pass |
| A34-PERES-04 | fixed | `bald-pe-resources::a34_peres_04_mingw_ignores_repeated_default_manifest` | unit | pass |
| A34-PERES-05 | fixed | `bald-pe-resources::a34_peres_05_mingw_res_files_merge_before_resource_objects` | unit | pass |
| A34-PERES-06 | fixed | `bald-pe-resources::a34_peres_06_gnu_merge_sorts_names_case_insensitively` | unit | pass |
| A34-PERES-07 | fixed | `bald-pe-resources::a34_peres_07_gnu_merge_writes_data_entries_before_strings` | unit | pass |
| A34-PERES-08 | fixed | `bald-pe-resources::a34_peres_08_gnu_merge_keeps_one_objects_default_manifest` | unit | pass |
| A34-PERES-09 | fixed | `bald-pe-resources::a34_peres_09_data_version_does_not_need_the_external_converter` | unit | pass |
| A34-PERES-10 | fixed | `bald-pe-resources::a34_peres_10_merge_keeps_32_bit_resource_ids` | unit | pass |
| A34-PERES-11 | fixed | `bald-pe-resources::a34_peres_11_mingw_merge_writes_zero_code_pages` | unit | pass |
| A34-PERUN-01 | fixed (baseline failed | `audit34_perun::gnu_pe_sub_page_alignment_bss_header_keeps_flat_mapping` | wine | pass (wine exits 42) with the default TMPDIR; wine 9.0 itself segfaults when TMPDIR is the scratch path |
| A34-PPC64-01 | fixed | `bald-elf-ppc64::a34_ppc64_01_branch_hints_leave_branch_always_alone` | unit | pass |
| A34-PPC64-02 | fixed | `audit34_ppc64::a34_ppc64_02_undefined_symtab_entries_keep_the_library_local_entry_bits` | structural | pass |
| A34-PPC64-03 | fixed | `audit34_ppc64::a34_ppc64_03_gnu_mode_pic_absolute_halves_become_text_relocations` | structural | pass |
| A34-PPC64-04 | fixed | `audit34_ppc64::a34_ppc64_04_elfv1_ifunc_toc_relative_address_matches_data_pointers` | structural | pass |
| A34-PREEMPTRUN-01 | fixed (`3c817515d0`) | `audit34_preemptrun::a34_preemptrun_01_loongarch_shared_desc_with_ie_reference_becomes_ie` | structural | pass |
| A34-RAWFMT-01 | fixed (inherited repair `dedf037007`) | `audit34_rawfmt::omagic_keeps_text_ahead_of_data` | structural | pass |
| A34-RAWFMT-02 | fixed (inherited repair `dedf037007`) | `audit34_rawfmt::raw_output_does_not_warn_about_rwx_segments` | structural | pass |
| A34-RAWFMT-03 | fixed (inherited repair `dedf037007`) | `audit34_rawfmt::link_without_text_section_aligns_the_first_data_like_gnu` | structural | pass |
| A34-RAWFMT-05 | fixed | `bald-args::a34_rawfmt_push_state_does_not_save_the_input_format` | unit | pass |
| A34-RAWFMT-06 | fixed (inherited repair `dedf037007`) | `audit34_rawfmt::removed_description_with_empty_inputs_still_sets_dot` | structural | **fail**: `.s1` 0x1031, GNU ld 2.42 0x5030 (address only; see below) |
| A34-RAWFMT-07 | fixed (inherited repair `dedf037007`) | `audit34_rawfmt::raw_cursor_ignores_addressed_noload_after_noload` | structural | pass |
| A34-RAWFMT-08 | fixed; inherited repair | `bald-args::a34_rawfmt_lld_oformat_accepts_any_elf_prefix_and_refuses_default`<br>`determinism::elf_x86_64` | structural, unit | pass |
| A34-RAWFMT-09 | inherited repair | `audit34_rawfmt::raw_output_keeps_relro_page_after_a_moved_relro_section` | structural | pass |
| A34-RAWFMT-10 | inherited repair | `audit34_rawfmt::raw_output_does_not_require_adjacent_tls_sections` | structural | pass |
| A34-RAWFMT-11 | inherited repair | `audit34_rawfmt::raw_output_relro_start_ignores_tbss_alignment` | structural | pass |
| A34-RAWFMT-12 | inherited repair | `audit34_rawfmt::section_start_of_an_absent_default_section_moves_the_layout` | structural | pass |
| A34-RAWFMT-13 | inherited repair | `audit34_rawfmt::raw_output_keeps_data_segment_align_after_an_empty_rodata_start` | structural | pass |
| A34-RAWFMT-14 | inherited repair | `audit34_rawfmt::raw_output_data_segment_align_saves_a_page_like_gnu` | structural | pass |
| A34-RAWFMT-15 | inherited repair | `audit34_rawfmt::section_start_keeps_input_alignment_inside_the_section` | structural | pass |
| A34-RAWFMT-16 | inherited repair | `audit34_rawfmt::orphan_below_the_image_keeps_a_leading_note_in_place` | structural | pass |
| A34-RAWFMT-17 | inherited repair | `audit34_rawfmt::ihex_records_break_at_each_data_statement` | structural | pass |
| A34-RELAX-01 | fixed | `audit34_relax::a34_relax_01_align_padding_under_subalign` | structural | pass |
| A34-RELAX-02 | fixed | `audit34_relax::a34_relax_02_gnu_loongarch_relaxable_ie_becomes_le` | structural | pass |
| A34-RELAX-03 | fixed | `audit34_relax::a34_relax_03_gp_window_when_gp_follows_bss_end` | structural | pass |
| A34-RELAX-04 | fixed | `audit34_relax::a34_relax_04_lld_loongarch32_ie_becomes_le` | structural | pass |
| A34-RELOC-01 | fixed | `audit34_reloc::aarch64_plt32_out_of_range_goes_through_a_thunk_as_in_lld` | structural | pass |
| A34-RELOC-02 | fixed | `bald-output-apply-aarch64::gnu_mode_refuses_negative_abs32_and_abs16` | unit | pass |
| A34-RELOC-03 | fixed | `audit34_reloc::loongarch_tls_gd_low_half_allocates_no_address_slot` | structural | pass |
| A34-RELOC-04 | fixed | `audit34_reloc::x86_64_local_exec_offset_of_undefined_weak_tls_is_zero_with_a_shared_library` | structural | pass |
| A34-RELOC-05 | fixed | `audit34_reloc::i386_negative_gotie_addend_does_not_overflow`<br>`audit34_reloc::ppc64_negative_got_dtprel_addend_does_not_overflow` | structural | pass |
| A34-RELOCPACK-01 | fixed (verified 2026-11-09) | `audit34_relocpack::lld_mode_pack_relative_relocs_outranks_pack_dyn_relocs` | structural | pass |
| A34-RELOCPACK-02 | fixed (verified 2026-11-09) | `audit34_relocpack::lld_mode_pack_dyn_relocs_relr_does_not_need_glibc_abi_dt_relr` | structural | pass |
| A34-RELOCPACK-03 | fixed (verified 2026-11-09) | `audit34_relocpack::lld_mode_android_packing_keeps_irelative_in_rela_plt` | structural | pass |
| A34-RELOCPACK-04 | fixed (verified 2026-11-09) | `audit34_relocpack::gnu_mode_pack_relative_relocs_is_ignored_where_gnu_ld_lacks_relr` | structural | pass |
| A34-RELOCPACK-05 | fixed (verified 2026-11-09) | `audit34_relocpack::even_unaligned_relative_relocations_are_packed_as_relr` | structural | pass |
| A34-RELOCPACK-06 | fixed (verified 2026-11-09) | `audit34_relocpack::lld_mode_emit_relocs_keeps_input_types_of_relaxed_sites` | structural | pass |
| A34-RELOCPACK-07 | fixed (verified 2026-11-09); inherited repair | `audit34_relocpack::gnu_mode_misaligned_dynamic_words_use_unaligned_relocation_types` | structural | pass |
| A34-RELOCPACK-08 | fixed (verified 2026-11-09); inherited repair | `audit34_relocpack::gnu_mode_x86_data_words_naming_protected_symbols_stay_symbolic` | structural | pass |
| A34-RELOCPACK-09 | fixed (verified 2026-11-09); inherited repair | `audit34_relocpack::gnu_mode_ppc_data_words_bind_protected_objects_locally` | structural | pass |
| A34-RELOCPACK-10 | fixed (verified 2026-11-09); inherited repair | `audit34_relocpack::elf32_crel_input_links_like_rela` | structural | pass |
| A34-RELOCPACK-11 | fixed (verified 2026-11-09); inherited repair | `audit34_relocpack::lld_mode_android_typed_input_section_is_not_taken_for_the_packed_table` | structural | pass |
| A34-RELOCRUN-01 | GNU-mode static link with an undefined w; fixed (bounds guard | `audit34_relocrun::gnu_strip_all_with_an_undefined_weak_symbol_links_and_runs` | native | pass |
| A34-RELOCRUN-02 | fixed (baseline failed | `audit34_relocrun::gnu_ppc64_rel16dx_ha_addpcis_links_and_runs` | qemu-ppc64le | pass |
| A34-RELOCRUN-03 | fixed (baseline failed | `audit34_relocrun::gnu_ppc64_d34_pli_links_and_runs` | qemu-ppc64le | pass |
| A34-RELOCRUN-04 | fixed (baseline failed | `audit34_relocrun::lld_loongarch_got_load_of_a_far_symbol_stays_a_got_load` | qemu-loongarch64 | pass |
| A34-RELOCRUN-05 | fixed (baseline failed | `audit34_relocrun::gnu_i386_data_pointer_to_a_library_function_equals_its_pc_relative_address` | native | pass |
| A34-REPORTS-01 | fixed | `audit34_reports::gnu_map_lists_merged_and_eh_frame_inputs_and_their_symbols` | structural | pass |
| A34-REPORTS-02 | fixed | `audit34_reports::lld_map_lists_common_symbols` | structural | pass |
| A34-REPORTS-03 | fixed | `audit34_reports::maps_list_copy_relocated_symbols` | structural | pass |
| A34-REPORTS-04 | fixed | `audit34_reports::lld_map_does_not_place_icf_folded_sections` | structural | pass |
| A34-REPORTS-05 | fixed | `audit34_reports::lld_map_prints_tls_symbols_as_tls_offsets` | structural | pass |
| A34-REPORTS-06 | fixed | `audit34_reports::lld_map_lists_script_symbol_assignments` | structural | pass |
| A34-REPORTS-07 | fixed | `audit34_reports::lld_map_lists_eh_frame_contributions` | structural | pass |
| A34-REPORTS-08 | fixed | `audit34_reports::print_gc_sections_reports_collected_commons` | structural | pass |
| A34-REPORTS-09 | fixed | `bald-gc-state::gnu_report_skips_empty_collected_sections`<br>`audit34_reports::gnu_print_gc_sections_skips_empty_sections` | structural, unit | pass |
| A34-REPORTS-10 | fixed | `audit34_reports::lld_why_live_matches_local_symbols` | structural | pass |
| A34-REPORTS-11 | fixed | `audit34_reports::trace_names_a_dash_l_library_already_given_by_path` | structural | pass |
| A34-REPORTS-12 | fixed | `bald-elf-reports::gnu_archive_section_names_no_file_for_command_line_references` | unit | pass |
| A34-REPORTS-13 | fixed | `audit34_reports::maps_demangle_symbol_names_by_default` | structural | pass |
| A34-REPORTS-14 | fixed | `bald-macho-map::commons_are_attributed_to_their_object`<br>`audit34_reports::macho_map_attributes_commons_to_their_object` | structural, unit | pass |
| A34-REPORTS-15 | fixed | `audit34_reports::lld_why_live_names_a_root_inside_a_reference_cycle` | structural | pass |
| A34-REPORTS-16 | fixed | `audit34_reports::maps_list_range_extension_thunks` | structural | pass |
| A34-REPORTS-17 | fixed | `bald-macho-why-live::why_live_values_are_glob_patterns` | unit | pass |
| A34-REPORTS-18 | fixed | `audit34_reports::lld_map_lists_an_ifunc_at_its_symtab_value` | structural | pass |
| A34-REPORTS-19 | fixed | `audit34_reports::lld_memory_regions_do_not_spend_space_on_an_empty_got` | structural | pass |
| A34-REPORTS-20 | fixed | `audit34_reports::gnu_tls_only_static_link_spends_no_memory_on_got_plt` | structural | pass |
| A34-RISCV-01 | fixed | `audit34_riscv::a34_riscv_01_lld_mode_does_not_rewrite_an_out_of_reach_auipc_to_lui` | structural | pass |
| A34-RISCV-02 | fixed | `audit34_riscv::a34_riscv_02_gnu_shared_pcrel_to_a_preemptible_absolute_symbol_is_refused` | structural | pass |
| A34-RISCV-03 | fixed | `audit34_riscv::a34_riscv_03_gnu_pic_lone_lo12_links_with_link_time_low_bits` | structural | pass |
| A34-RISCV-04 | fixed | `audit34_riscv::a34_riscv_04_gnu_pcrel_lo12_against_a_section_symbol_with_an_addend_is_refused` | structural | pass |
| A34-RISCV-05 | fixed | `audit34_riscv::a34_riscv_05_lld_mode_riscv_cfi_options_act_like_lld` | structural | pass |
| A34-RISCV-06 | fixed | `audit34_riscv::a34_riscv_06_gnu_data_segment_saves_a_page_like_lang_size_segment` | structural | pass |
| A34-RISCV-07 | fixed | `audit34_riscv::a34_riscv_07_lld_pie_readonly_word_to_a_library_symbol_uses_copy_and_canonical_plt` | structural | pass |
| A34-RISCV-08 | fixed | `audit34_riscv::a34_riscv_08_tlsdesc_hi20_addends_follow_each_personality` | structural | pass |
| A34-RRUN-01 | fixed (`3c817515d0`) | `audit34_rrun::gnu_riscv_partial_gc_does_not_move_collected_locals_into_a_same_named_section` | structural | pass |
| A34-S390SPARC-01 | fixed | `audit34_s390sparc::a34_s390sparc_01_gnu_shared_narrow_words_naming_preemptible_definitions_link` | structural | pass |
| A34-S390SPARC-02 | fixed | `audit34_s390sparc::a34_s390sparc_02_h34_and_wdisp10_are_applied` | structural | pass |
| A34-S390SPARC-03 | fixed | `audit34_s390sparc::a34_s390sparc_03_gnu_shared_local_exec_keeps_dynamic_tls_le_relocations` | structural | pass |
| A34-S390SPARC-04 | fixed | `audit34_s390sparc::a34_s390sparc_04_gnu_initial_exec_relaxes_to_local_exec_in_executables` | structural | pass |
| A34-S390SPARC-05 | fixed | `audit34_s390sparc::a34_s390sparc_05_gnu_larl_of_a_hidden_undefined_weak_symbol_loads_zero` | structural | pass |
| A34-SCALE-01 | fixed | `audit34_scale::a34_scale_01_unique_output_sections_code_fill_is_linear` | structural | pass |
| A34-SCALE-02 | fixed | `audit34_scale::a34_scale_02_script_output_section_lookup_is_linear` | structural | pass |
| A34-SCALE-03 | fixed | `audit34_scale::a34_scale_03_macho_section_order_keeps_symbols_below_256` | structural | pass |
| A34-SCALE-04 | fixed | `audit34_scale::a34_scale_04_riscv32_jal_across_the_address_space_top_is_out_of_range` | structural | pass |
| A34-SCALE-05 | fixed | `audit34_scale::a34_scale_05_elf_object_larger_than_4_gib_links` | structural | pass |
| A34-SCALE-06 | fixed | `audit34_scale::a34_scale_06_gnu_shared_output_with_xindex_dynamic_symbols` | structural | pass |
| A34-SCALE-07 | fixed | `bald-layout-script-input-order::ctors_priority_saturates_like_strtoul` | unit | pass |
| A34-SCALE-08 | fixed (rows sorted, binary search | `bald-name-routes::many_routes_are_looked_up_without_scanning_them_all` | unit | pass |
| A34-SCRIPT-01 | fixed | `bald-symbol-pattern::collating_symbols_and_equivalence_classes_are_bracket_members` | unit | pass |
| A34-SCRIPT-02 | fixed | `bald-symbol-pattern::class_names_follow_glibc_bracket_rules` | unit | pass |
| A34-SCRIPT-03 | fixed | `bald-args-defsym-lex::hyphen_ends_a_gnu_defsym_name`<br>`bald-args-defsym-lex::hyphen_ends_an_lld_defsym_name` | unit | pass |
| A34-SCRIPT-04 | fixed (audit34 regression passes) | `audit34_script::defsym_dot_without_a_script_defines_no_symbol` | structural | pass |
| A34-SCRIPT-05 | fixed | `audit34_script::implicit_script_precedes_a_later_defsym_for_defined` | structural | pass |
| A34-SCRIPT-06 | fixed (audit34 regression passes) | `audit34_script::lld_defsym_sees_its_own_name_as_defined` | structural | pass |
| A34-SCRIPT-07 | fixed | `audit34_script::defined_is_false_for_unassigned_reserved_symbols` | structural | pass |
| A34-SCRIPT-08 | fixed | `bald-script-parse::filename_character_names_followed_by_equals_are_assignments` | unit | pass |
| A34-SCRIPT-09 | fixed (2026-11-09: enforce LLD acceptanc | `bald-script-parse::a_statement_never_assigns_a_symbol_named_equals` | unit | pass |
| A34-SCRIPT-10 | fixed | `bald-script-parse::wrapper_names_inside_output_sections_take_wildcard_characters` | unit | pass |
| A34-SCRIPT-11 | fixed | `bald-script-parse::gnu_skips_invalid_characters_in_output_section_headers` | unit | pass |
| A34-SCRIPT-12 | fixed | `bald-version-script::gnu_version_script_commas_are_syntax_errors` | unit | pass |
| A34-SCRIPT-13 | fixed | `bald-version-script::gnu_identifiers_skip_leading_digits_and_reject_leading_colons` | unit | pass |
| A34-SCRIPT-14 | fixed | `bald-script-parse::lld_phdr_numeric_types_use_lld_integers`<br>`bald-script-parse::lld_phdr_type_names_follow_lld` | unit | pass |
| A34-SCRIPT-15 | fixed | `audit34_script::lld_phdrs_flags_include_empty_sections` | structural | pass |
| A34-SCRIPT-16 | fixed | `bald-layout-script-input-order::lld_priority_rejects_a_plus_sign` | unit | pass |
| A34-SCRIPT-17 | fixed | `bald-script-parse::output_section_type_values_follow_the_reference_tables` | unit | pass |
| A34-SCRIPT-18 | fixed | `bald-script-parse::gnu_wildcard_keywords_are_not_assignment_names` | unit | pass |
| A34-SCRIPT-19 | fixed | `bald-script-parse::lld_top_level_command_keywords_are_not_assignment_names` | unit | pass |
| A34-SCRIPT-20 | fixed (audit34 regression passes) | `audit34_script::memory_expressions_see_headers_and_symbols_as_the_reference_does` | structural | pass |
| A34-SCRIPT-21 | fixed | `audit34_script::gnu_phdrs_at_keeps_header_extension_in_vaddr` | structural | pass |
| A34-SCRIPT-22 | fixed | `audit34_script::gnu_filehdr_only_load_spans_the_program_headers` | structural | pass |
| A34-SCRIPT-23 | fixed | `audit34_script::lld_phdrs_filesz_runs_to_the_last_member_offset` | structural | pass |
| A34-SCRIPT3-01 | fixed (baseline failed | `audit34_script3::gnu_positional_sections_follow_a_later_t_or_dt_script` | structural | pass |
| A34-SCRIPT3-02 | fixed (baseline failed | `audit34_script3::gnu_positional_sections_keep_page_aligned_data_without_rodata` | structural | pass |
| A34-SCRIPT3-03 | fixed (baseline failed | `audit34_script3::gnu_positional_text_redescription_keeps_no_empty_bss` | structural | pass |
| A34-SCRIPT3-04 | fixed (baseline failed | `audit34_script3::gnu_positional_insert_finds_no_anchor` | structural | pass |
| A34-SCRIPT3-05 | fixed (baseline failed | `audit34_script3::gnu_discarding_got_plt_or_dynsym_fails` | structural | pass |
| A34-SCRIPT3-06 | fixed (baseline failed | `audit34_script3::gnu_unresolved_extern_stays_undefined_in_symtab` | structural | pass |
| A34-SCRIPT3-07 | fixed (baseline failed | `audit34_script3::lld_input_library_before_search_dir_is_not_found` | structural | pass |
| A34-SCRIPT3-08 | fixed (baseline failed | `audit34_script3::lld_sysroot_script_input_keeps_lld_separator` | structural | pass |
| A34-SCRIPT3-09 | fixed (baseline failed | `audit34_script3::gnu_readonly_orphans_follow_ld_insertion_order` | structural | pass |
| A34-SCRIPT3-10 | fixed (baseline failed | `audit34_script3::gnu_section_start_does_not_name_a_segment` | structural | pass |
| A34-SCRIPT3-11 | fixed (baseline failed | `audit34_script3::lld_discarded_definitions_are_not_exported` | structural | pass |
| A34-SCRIPT3-12 | fixed (baseline failed | `audit34_script3::gnu_positional_nocrossrefs_skip_earlier_objects` | structural | pass |
| A34-SCRIPT3-13 | fixed (baseline failed | `audit34_script3::lld_target_binary_applies_to_later_inputs` | structural | pass |
| A34-SCRIPT3-14 | fixed (baseline failed | `audit34_script3::phdrs_and_sections_may_come_from_separate_scripts` | structural | pass |
| A34-SCRIPT3-15 | fixed (baseline failed | `audit34_script3::gnu_positional_redescribed_name_follows_the_default_script` | structural | pass |
| A34-SCRIPT3-16 | fixed (baseline failed | `audit34_script3::gnu_nested_script_rejects_output_sections` | structural | pass |
| A34-SCRIPT3-17 | fixed (baseline failed | `audit34_script3::gnu_dynamic_orphans_follow_interp_description` | structural | pass |
| A34-SCRIPTDYN-04 | fixed (related closeout verified on c172 | `audit34_scriptdyn::gnu_discarding_hash_or_version_tables_fails` | structural | pass |
| A34-SCRIPTDYN-06 | fixed separately | `audit34_scriptdyn::gnu_orphan_note_keeps_phdr_inheritance_for_following_sections` | structural | pass |
| A34-SCRIPTDYN-08 | fixed | `audit34_scriptdyn::lld_phdrs_relro_extends_over_relro_padding` | structural | pass |
| A34-SCRIPTDYN-09 | fixed | `audit34_scriptdyn::lld_empty_declared_pt_tls_with_tls_symbols_fails` | structural | pass |
| A34-SCRIPTDYN-10 | fixed | `audit34_scriptdyn::gnu_insert_before_got_plt_precedes_builtin_relro_end` | structural | pass |
| A34-SCRIPTDYN-11 | fixed | `audit34_scriptdyn::lld_insert_goes_next_to_the_named_section` | structural | pass |
| A34-SCRIPTDYN-12 | fixed | `audit34_scriptdyn::start_symbol_of_a_renamed_output_is_not_defined_in_shared` | structural | pass |
| A34-SCRIPTDYN-13 | fixed | `audit34_scriptdyn::lld_build_id_merged_with_progbits_makes_progbits` | structural | pass |
| A34-SCRIPTDYN-14 | verified baseline-pass | `audit34_scriptdyn::lld_discarded_relr_falls_back_to_rela` | structural | pass |
| A34-SCRIPTDYN-15 | verified baseline-pass | `audit34_scriptdyn::gnu_discarded_relr_falls_back_to_rela` | structural | pass |
| A34-SCRIPTLAYOUT-01 | fixed | `bald-layout-script-segments::lld_kept_empty_sections_are_load_members` | unit | pass |
| A34-SCRIPTLAYOUT-02 | fixed | `audit34_scriptlayout::lld_separate_code_pads_the_file_after_the_code_under_a_script` | structural | pass |
| A34-SCRIPTLAYOUT-03 | fixed | `bald-layout-script-segments::lld_omagic_empty_sections_do_not_split_the_load` | unit | pass |
| A34-SCRIPTLAYOUT-04 | fixed | `audit34_scriptlayout::static_tls_le_references_create_no_got` | structural | pass |
| A34-SCRIPTLAYOUT-05 | fixed | `audit34_scriptlayout::lld_overwrite_descriptions_keep_input_order_among_equal_rank_orphans` | structural | pass |
| A34-SCRIPTLAYOUT-06 | fixed | `audit34_scriptlayout::gnu_dot_assignments_reading_later_symbols_settle_like_gnu` | structural | pass |
| A34-SCRIPTLAYOUT-07 | fixed | `audit34_scriptlayout::gnu_subalign_keeps_the_output_sections_natural_alignment` | structural | pass |
| A34-SCRIPTLAYOUT-08 | fixed | `audit34_scriptlayout::lld_empty_orphans_reset_the_inherited_load_offset` | structural | pass |
| A34-SCRIPTLAYOUT-09 | fixed | `audit34_scriptlayout::lld_dropped_only_if_descriptions_ignore_their_dot_assignments` | structural | pass |
| A34-SCRIPTLAYOUT-10 | fixed | `audit34_scriptlayout::gnu_dropped_only_if_sections_are_undefined_in_expressions` | structural | pass |
| A34-SCRIPTLAYOUT-11 | fixed | `audit34_scriptlayout::gnu_lma_region_is_inherited_from_a_dropped_only_if_description` | structural | pass |
| A34-SCRIPTLAYOUT-12 | fixed | `audit34_scriptlayout::gnu_readonly_type_does_not_anchor_read_only_orphans` | structural | pass |
| A34-SCRIPTRUN-01 | fixed (baseline failed | `audit34_scriptrun::a34_scriptrun_01_static_rela_dyn_holding_rela_iplt_before_other_relocations_links` | native | pass |
| A34-SCRIPTRUN-02 | fixed (baseline failed | `audit34_scriptrun::a34_scriptrun_02_lld_static_separate_code_aligns_pt_tls` | native | pass |
| A34-SCRIPTRUN-03 | fixed (baseline failed | `audit34_scriptrun::a34_scriptrun_03_lld_dropped_only_if_ro_symbol_stays_weak_undefined` | native | pass |
| A34-SCRIPTRUN-04 | fixed (baseline failed | `audit34_scriptrun::a34_scriptrun_04_riscv_gnu_insert_script_with_relaxation_settles` | qemu-riscv64 | pass |
| A34-SCRIPTRUN-05 | already repaired (baseline and candidate | `audit34_scriptrun::a34_scriptrun_05_gnu_pie_insert_before_data_with_inner_align_settles` | structural | **fail**: refused ("INSERT addresses and program headers do not settle"); never repaired (see below) |
| A34-SCRIPTRUN-06 | fixed (baseline failed | `audit34_scriptrun::a34_scriptrun_06_lld_insert_keeps_tbss_after_tdata` | native | pass |
| A34-SCRIPTRUN-07 | fixed (baseline failed | `audit34_scriptrun::a34_scriptrun_07_gnu_insert_data_command_reads_forward_addr_of_removed_section` | native | pass |
| A34-SCRIPTRUN2-01 | fixed (baseline failed | `audit34_scriptrun2::a34_scriptrun2_01_lld_insert_subalign_section_matches_its_load_segment` | native | pass |
| A34-SCRIPTRUN2-02 | fixed (baseline failed | `audit34_scriptrun2::a34_scriptrun2_02_lld_separate_code_segments_sharing_a_page_share_its_file_page` | native | pass |
| A34-SCRIPTRUN2-03 | fixed (baseline failed | `audit34_scriptrun2::a34_scriptrun2_03_lld_ctors_in_init_array_keep_their_order` | native | pass |
| A34-SCRIPTRUN2-04 | fixed (baseline failed | `audit34_scriptrun2::a34_scriptrun2_04_gnu_ppc64le_now_insert_before_data_stays_writable` | structural | pass |
| A34-SYMRUN-01 | fixed (baseline failed | `audit34_symrun::a34_symrun_01_loongarch_gnu_static_pie_got_slot_of_a_defsym_absolute_is_not_relocated`<br>`audit34_symrun::a34_symrun_01b_ppc_gnu_pie_got_slot_of_a_defsym_absolute_is_not_relocated` | qemu-loongarch64, structural | pass |
| A34-SYMRUN-02 | fixed (baseline failed | `audit34_symrun::a34_symrun_02_aarch64_gnu_data_word_naming_a_library_protected_function_links` | structural | pass |
| A34-SYMRUN-03 | fixed (baseline failed | `audit34_symrun::a34_symrun_03_s390x_gnu_nocopyreloc_text_relocation_keeps_pc32dbl` | structural | pass |
| A34-SYMRUN-04 | [fixed](recent100-2026-11-09/integration | `audit34_symrun::a34_symrun_04_x86_64_gnu_tlsdesc_local_dynamic_relaxes_to_the_tp_offset` | native | pass |
| A34-SYMRUN2-01 | fixed (baseline failed | `audit34_symrun2::a34_symrun2_01_s390x_gnu_pie_defsym_alias_of_an_ifunc_keeps_its_address` | qemu-s390x | pass |
| A34-SYMRUN2-02 | fixed (baseline failed | `audit34_symrun2::a34_symrun2_02_riscv32_pic_word_naming_a_linker_defined_symbol_links_and_runs` | qemu-riscv32 | pass |
| A34-SYMRUN2-03 | fixed (baseline failed | `audit34_symrun2::a34_symrun2_03_ppc64_elfv1_lld_call_through_a_script_alias_enters_the_code` | qemu-ppc64 | pass |
| A34-SYMRUN2-04 | fixed (baseline failed | `audit34_symrun2::a34_symrun2_04_gnu_inhibit_common_allocation_input_script_links_an_executable_and_r` | native | pass |
| A34-SYMVAL-01 | fixed (verified on b788456d48) | `audit34_symval::a34_symval_01_lld_demoted_hidden_symbols_keep_visibility` | structural | pass |
| A34-SYMVAL-06 | fixed | `audit34_symval::a34_symval_06_lld_end_symbols_name_the_section_they_end` | structural | pass |
| A34-SYMVAL-07 | fixed | `audit34_symval::a34_symval_07_gnu_referenced_dynamic_and_got_are_objects` | structural | pass |
| A34-SYMVAL-08 | fixed | `audit34_symval::a34_symval_08_lld_dynamic_and_got_are_notype_hidden` | structural | pass |
| A34-SYMVAL-09 | fixed | `audit34_symval::a34_symval_09_emit_relocs_section_symbols_are_unnamed` | structural | pass |
| A34-SYMVAL-10 | fixed | `audit34_symval::a34_symval_10_lld_emit_relocs_has_no_synthetic_section_symbols` | structural | pass |
| A34-SYMVAL-11 | verified baseline-pass | `audit34_symval::a34_symval_11_gnu_no_define_common_imports_stay_objects` | structural | pass |
| A34-SYMVAL-12 | fixed | `audit34_symval::a34_symval_12_gnu_static_executable_ignores_version_script_locals` | structural | pass |
| A34-TLSLAYOUT-01 | fixed | `audit34_tlslayout::a34_tlslayout_01_gnu_empty_tls_sections_do_not_shape_pt_tls` | structural | pass |
| A34-TLSLAYOUT-02 | fixed | `audit34_tlslayout::a34_tlslayout_02_gnu_shared_tlsdesc_records_are_lazy_plt_relocations` | structural | pass |
| A34-TLSLAYOUT-03 | fixed | `audit34_tlslayout::a34_tlslayout_03_lld_first_tls_section_keeps_its_own_alignment` | structural | pass |
| A34-TLSLAYOUT-04 | fixed | `audit34_tlslayout::a34_tlslayout_04_gnu_tls_module_base_is_the_static_block_end_in_executables` | structural | pass |
| A34-TLSLAYOUT-05 | fixed | `audit34_tlslayout::a34_tlslayout_05_relaxed_initial_exec_keeps_no_got_slot` | structural | pass |
| A34-TLSLAYOUT-06 | fixed | `audit34_tlslayout::a34_tlslayout_06_gnu_sort_common_orders_tls_commons` | structural | pass |
| A34-TLSLAYOUT-07 | fixed | `bald-output-apply-arm::a34_tlslayout_07_relaxed_thumb_tls_call_uses_16_bit_nops_before_thumb2` | unit | pass |
| A34-TLSRUN-01 | fixed (baseline failed | `audit34_tlsrun::a34_tlsrun_01_loongarch_gnu_bsymbolic_functions_keeps_exported_tls_preemptible` | structural | pass |
| A34-UNWIND-01 | fixed (baseline failed | `audit34_unwind::gnu_drops_zero_length_fdes` | structural | pass |
| A34-UNWIND-02 | fixed (baseline failed | `audit34_unwind::gnu_refuses_eh_frame_hdr_entry_overflow` | structural | pass |
| A34-UNWIND-03 | fixed (baseline failed | `audit34_unwind::gnu_warns_when_eh_frame_cannot_be_parsed` | structural | pass |
| A34-UNWIND-04 | fixed (baseline failed | `audit34_unwind::lld_ignores_augmentation_after_r` | structural | pass |
| A34-UNWIND-05 | fixed (baseline failed | `audit34_unwind::gnu_refuses_absolute_32bit_fde_pointer_in_shared_object` | structural | pass |
| A34-UNWIND-06 | fixed (baseline failed | `audit34_unwind::gnu_refuses_partially_overlapping_fdes` | structural | pass |
| A34-UNWIND-07 | fixed (baseline failed | `audit34_unwind::icf_reuse_does_not_carry_folds_across_personalities` | structural | pass |
| A34-UNWIND-08 | fixed (baseline failed | `audit34_unwind::gnu_writes_no_eh_frame_hdr_for_a_renamed_eh_frame` | structural | pass |
| A34-UNWIND-09 | fixed (baseline failed | `audit34_unwind::gnu_gc_does_not_root_functions_named_by_fdes` | structural | pass |
| A34-UNWIND-10 | repaired separately after the incoming-m | `audit34_unwind::lld_icf_folds_empty_function_sections` | structural | pass |
| A34-VERSIONS-01 | fixed | `audit34_versions::gnu_plain_name_beside_its_own_default_version_alias_keeps_its_script_version` | structural | pass |
| A34-VERSIONS-02 | fixed | `audit34_versions::gnu_non_pie_weak_versioned_reference_without_the_version_is_refused` | structural | pass |
| A34-VERSIONS-03 | fixed | `audit34_versions::gnu_executable_version_overrides_match_library_versions_the_gnu_way` | structural | pass |
| A34-VERSIONS-04 | fixed | `audit34_versions::lld_executable_default_version_absorbs_a_library_nondefault_spelling` | structural | pass |
| A34-VERSIONS-05 | fixed | `audit34_versions::gnu_export_dynamic_keeps_a_versioned_override_matched_by_its_node_locals` | structural | pass |
| A34-VERSIONS-06 | fixed | `audit34_versions::gnu_executable_unexported_versioned_definition_adds_no_verdef` | structural | pass |
| A34-VERSIONS-07 | fixed | `audit34_versions::gnu_defsym_plain_name_beside_a_nondefault_twin_is_hidden`<br>`audit34_versions::lld_defsym_plain_name_beside_a_nondefault_twin_is_exported` | structural | pass |
| A34-VERSIONS-08 | fixed | `audit34_versions::gnu_versioned_reference_follows_a_plain_override_of_the_library_default` | structural | pass |
| A34-VERSIONS-09 | fixed | `audit34_versions::gnu_shared_defsym_to_a_library_symbol_is_refused_even_with_a_plt_slot` | structural | pass |
| A34-WASMFEAT-01 | fixed (baseline failed | `audit34_wasmfeat::lld_local_export_name_is_not_exported` | structural | pass |
| A34-WASMFEAT-02 | fixed | `bald-wasm-parse::target_features_section_rejects_repeated_feature` | unit | pass |
| A34-X86_64-02 | fixed | `audit34_x86_64::a34_x86_64_02_gnu_shared_undefined_references_do_not_warn_about_type_and_size` | structural | pass |
| A34-XARCH-01 | fixed | `audit34_xarch::arm_sections_after_veneers_keep_their_alignment`<br>`audit34_xarch::ppc64_sections_after_long_branch_stubs_keep_their_alignment` | structural | pass |
