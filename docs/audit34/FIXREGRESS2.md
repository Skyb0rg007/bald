# Audit 34 (round 5) — FIXREGRESS2: regressions in fixes landed after round 4

Method (as round 4's FIXREGRESS): for the source-changing commits on main
from 2026-11-09 ~09:50 UTC (`dedf037007`, `98a8ec0bf5`, `cd745488ec`,
`92e7bab2d2`, `24970e1461`, `43e59f5ed1`, `01f8d423ff`, `16f0d40d95`, the
refactors `ac7613df39`, `c6adba432d`, `956637681d`, `992d29e9b8`,
`fc4b396186`, `4ef1de5ecd`, and by reading only the later `93e81843bb`,
`0a787e2c47`, `e7998230fb`), (1) try each repaired rule on neighbouring
cases against GNU ld 2.44 / 2.42 and LLD 23, and (2) re-run the older
suites (all 553 `crates/bald/tests/*.rs` except `native_lto_comdat`,
which no longer compiles since Nov 8, plus every `audit34_*`) on the shared
binary built from `8c40fd26bf`, comparing with the round-4 run's results
(416 suites). A failure counts only when the test passed before and the
reference still agrees with it. Tests: `crates/bald/tests/audit34_fixregress2.rs`.

Round 4's 20 FIXREGRESS items: 01–15 now pass (repaired in `43e59f5ed1` /
`16f0d40d95`); 16–20 still fail.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-FIXREGRESS2-01 | lld-link `/merge:.text=X` (X absent) no longer renames `.text` in place: SizeOfCode/BaseOfCode 0 and the renamed code section moves after `.data` (LLD 23: `.code` first, 512 / 0x1000); regression from `24970e1461` (every merge deferred when LLD default merges exist); also fails `audit9_coff::lld_link_size_of_code_follows_text_renamed_by_merge` | wrong-output | `bald-pe-section-placement/src/merge.rs` `apply` (early `deferred_merges` return) | `lld_link_merge_renaming_text_keeps_it_the_code_section` | fixed (baseline failed; final integrated regression passes) |
| A34-FIXREGRESS2-02 | GNU `--section-ordering-file` naming `.text` moves `.text` after `.data`/`.bss` into one RWE LOAD (`__bss_start` inside `.text`); GNU ld 2.44 keeps `.text .data .bss`; regression from `16f0d40d95` (A34-GNUOPTS-18 repair, `bald-args-ordering-fragment`); also fails `audit26_gc::gnu_section_ordering_fragment_captures_orphan_inputs` | wrong-output | `bald-args-ordering-fragment/src/lib.rs` `apply` (fragment outputs as `overwrite_orphan` statements) | `gnu_section_ordering_fragment_keeps_text_ahead_of_writable_data` | fixed (baseline failed; final integrated regression passes) |
| A34-FIXREGRESS2-03 | GNU LTO: an archive listed twice whose GCC IR member has a COMMON is claimed twice ("duplicate symbol: foo ... libfoo.a(foo.o) and libfoo.a(foo.o)"); GNU ld 2.44/2.42 link (41); regression from `43e59f5ed1` (A34-FIXREGRESS-10 repair: the second listing counts as a COMMON probe); also fails `audit9_groups::repeated_archive_does_not_extract_an_lto_member_with_a_common_twice` | rejection | `bald-link-lto-select/src/probes.rs` `members` | `gnu_repeated_archive_claims_a_gcc_ir_common_member_once` | fixed (baseline failed; final integrated regression passes) |
| A34-FIXREGRESS2-04 | GNU PE `--disable-runtime-pseudo-reloc`: the per-field import descriptors are appended after the copied directory's null descriptor, so the loader never patches the fields (i386 DIR32 and x86-64 `.refptr`; program reads the IAT slot address); regression from `dedf037007` (A34-PEGNU-05: GNU import directory now covers the whole `.idata`); also fails `audit7_mingw::gnu_i386_disabled_pseudo_relocations_bind_dir32_fields_through_the_loader` | wrong-output (run time) | `bald-pe-auto-import-loader/src/lib.rs` `Plan::write`/`reserve` (assume directory = descriptors + trailing null) | `gnu_pe_auto_import_fixup_descriptors_precede_the_null_descriptor` | fixed (baseline failed; final integrated regression passes) |
| A34-FIXREGRESS2-05 | `-z pack-relative-relocs`: a word at an even offset of a byte-aligned input section that lands on an odd address goes to RELR: debug-build panic "RELR address 0x3009 is odd", release-build odd RELR entry (decoded as a bitmap); GNU ld 2.42/2.44 and LLD 23 keep it in `.rela.dyn`; both personalities; regression from `dedf037007` (A34-RELOCPACK-05 repair); also fails `elf_relocation_coordinates::subalign_keeps_unaligned_sites_out_of_relr_without_disabling_other_packing` | crash | `bald-reloc/src/lib.rs` `relr_packable` (alignment ignored); `bald-elf-relr/src/lib.rs` `encode` | `relr_keeps_words_that_land_on_odd_addresses_out` | fixed (baseline failed; final integrated regression passes) |
| A34-FIXREGRESS2-06 | GNU mode ppc64/ppc32/sparc64: aligned words in a byte-aligned input section get `R_*_UADDR*`/`R_SPARC_UA64`; GNU ld 2.44 decides by address (`R_*_RELATIVE` for the aligned ones); over-reach of the A34-RELOCPACK-07 repair (`dedf037007`); also fails `elf_cross_relocation_contracts::ppc64_toc_words_ignore_the_encoded_symbol_in_both_byte_orders` | wrong-output (low) | `bald-reloc/src/lib.rs` `unaligned_dynamic_word` (`align < word_size`) | `gnu_aligned_words_in_byte_aligned_sections_stay_relative` | fixed (baseline failed; final integrated regression passes) |
| A34-FIXREGRESS2-07 | GNU scripts: a symbol assignment after a removed (empty) output section with an address sees that address (`sym` 0x5000); GNU ld 2.44 gives assignments the old `.` (0x1001) while the next section's address sees 0x5000 (`.s1` 0x5030); over-reach of the A34-RAWFMT-06 repair (`dedf037007`); also fails `elf_gnu_open::unused_provides_do_not_move_the_empty_data_cursor` | wrong-output | `bald-layout-script-state/src/lib.rs` `strips_empty_output`/`resume_empty_output` (`o.addr.is_none()` gates) | `gnu_assignment_after_a_removed_addressed_section_keeps_the_old_dot` | fixed (baseline failed; final integrated regression passes) |
| A34-FIXREGRESS2-08 | GNU PE `--export-all-symbols`: `__rtti_`/`__builtin_`/`__nm_` names exported again (GNU ld and LLD 23 filter them), and on i386 the cdecl `_DllMain`/`_DllMainCRTStartup` are hidden (BFD's i386 list has only the `@12` forms); over-reach of the A34-PEGNU-11 repair (`dedf037007`, `gnu_allows`); also fails `pe_z10_symbols::i386_cdecl_startup_and_extra_underscore_rtti_names_are_auto_exported` | wrong-output | `bald-pe-auto-export/src/lib.rs` `gnu_allows` | `gnu_pe_export_all_keeps_bfd_prefix_filters_and_i386_cdecl_entry_names` | fixed (baseline failed; final integrated regression passes) |

GNU PE references: MinGW binutils 2.41.90 (no 2.44 PE linker on this
machine) for -04 and -08, cross-checked with LLD 23 where it implements the
rule (-08's prefix filters) and with bald's own pre-repair output (-04).

## Not counted

Regressions found by the re-run that are already repaired on main (after
the shared binary's `8c40fd26bf`), or that reopen an already-listed case:

- `audit34_gnudefault::read_only_nobits_orphan_follows_bss` (A34-GNUDEFAULT-13,
  marked fixed) failed again: `43e59f5ed1` dropped the read-only NOBITS tie
  bump to repair A34-FIXREGRESS-11. GNU ld 2.44 confirms `.bss .rbss`.
  `93e81843bb` restores a tie of 1 for read-only NOBITS orphans only, which
  by reading the code puts a writable NOBITS orphan (tie 0) ahead of an
  earlier read-only one again, i.e. reopens A34-FIXREGRESS-11 (its test
  case; not re-filed).
- `audit34_scriptlayout::static_tls_le_references_create_no_got` (LLD half
  of A34-SCRIPTLAYOUT-04) and `audit34_reports::lld_memory_regions_do_not_spend_space_on_an_empty_got`
  (A34-REPORTS-19), both marked fixed, failed again: `16f0d40d95` gated
  `tls_only_empty_got` to GNU mode (repairing A34-FIXREGRESS-13), so ld.lld
  mode configures the empty `.got` again and its alignment moves `.data`
  (0x10010 vs LLD 23 0x1000b) and the CCM cursor (112 vs 108 B).
  `0a787e2c47` removes the gate again, which by reading the code drops the
  `.got.plt` that A34-FIXREGRESS-13's case needs (reopened, not re-filed).
- A34-PEGNU-10's repair names the i386 import-library head `_head__lib_dll`
  (GNU: `__head_lib_dll`; `U("_head_")` in `pe-dll.c`); the ledger entry
  already names the i386 underscore rule and is still "failing".

Stale expectations (bald now matches the newest reference, by an
intentional repair): `elf_common_plugin_controls` (GNU ld 2.42 says `0 -1`,
2.44 `0 3` for the LLVMgold COMMON probe, as A34-FIXREGRESS-10);
`big_endian_variants::static_pie_relocates_itself`, `riscv32::static_pie_relocates_itself_with_rela_and_relr`,
`riscv64::relr_resizes_when_its_growth_changes_the_encoding`,
`elf_dynamic_relaxation` (2 tests): RISC-V GNU ld 2.44 ignores
`-z pack-relative-relocs` (A34-RELOCPACK-04); `elf_relocation_edge_fields::ppc64_gnu_nopie_weak_fields_take_loader_records`
(misaligned word: GNU 2.44 writes `R_PPC64_UADDR64`);
`elf_symbol_backlog::retained_got_relocations_describe_the_relaxed_instruction_and_addend`
(GNU 2.44 `mov $imm` + `R_X86_64_32S`, A34-GNUOPTS-05);
`elf_wild_backlog::explicit_stack_warnings_and_default_script_rwx_policy`
(GNU warns for an RWX script LOAD, A34-DIAG-18);
`elf_cross_backlog::aarch64_ie_relaxes_only_a_local_standard_pair` (LLD 23
keeps TLSIE types under `--emit-relocs`, A34-RELOCPACK-06);
`elf_dso_notype_tls::lld_whole_archive_refuses_dynamic_members_but_lazy_search_warns`
(LLD 23 also stops with "target emulation unknown", A34-ELFREL-05);
`elf_default_bounds_backlog::explicit_vmas_and_default_statement_bounds`
(GNU 2.42 and 2.44 give `_edata` 0x600028, as bald); `pe_gnu_creation_flags`
(`.idata` writable, A34-PEGNU-04); `audit34_pe::gnu_pe_builtin_layout_follows_the_default_script`
(A34-PE-05, a known 2.41.90 false positive).

Environment-dependent: `audit15_ifuncfuzz` (no i386 `crti.o`),
`audit9_fuzz::gnu_cxx_lto_libcall_prefers_libgcc_archive_over_unneeded_libgcc_s`
(its assertion about the host GNU ld 2.42 fails), `output_interrupt_registration`.

Performance only (output still correct, so not counted): incremental
relinking now always declines in two families. Mach-O: `16f0d40d95` makes
`-no_adhoc_codesign` the default off arm64/Apple-silicon platforms, and the
fast-relink proof rejects unsigned images ("the output is not an
incremental image bald wrote"; x86_64 and any `-no_adhoc_codesign` link):
`audit_macho`, `audit30_nonelf`, `macho_incremental_binding_safety`,
`macho_interior_relink`, `incremental_macho_*`. PE (lld-link `/incremental`,
any two-object relink): "the patch proofs belong to another cache
generation or committed PE update" (`audit18_sweep`, `audit27_incr`,
`audit29_peincr`, `incremental_pe_*`, `pe_interior_relink`,
`pe_relink_metadata`, `pe_incremental_comdat_safety`); not bisected,
`24970e1461`'s merge deferral is the likeliest cause.

Not investigated: `native_ctf_graphs` (suite not in round 4's run),
`audit10_incremental::replaced_function_has_one_debugger_location`.

Neighbours checked and clean: `.plt` alignment on all 12 GNU targets;
`--rosegment` segments/order (x86-64, AArch64, PIE, `-shared`,
`-z noseparate-code`); LLD `-z lrodata-after-bss` / large sections;
`.symtab`/`.dynsym` type and size merge (weak/global, size 0/non-0, exe,
PIE, `-E`, `-shared`); `--oformat` last-wins (both personalities);
`.symver` export under `-E`/`-shared`/`-pie` with three version scripts;
x86-64 non-PIC `GOTPCRELX` immediates (bald falls back to `lea` above 2 GiB
where GNU 2.44 refuses); i386 `GOT32X` call/jump/immediates (non-PIE,
`-shared`). Seen, out of scope (pre-existing, not a repaired rule): i386
`-pie` `movl abs@GOT(%ebx)` for an `SHN_ABS` symbol becomes `lea
abs@GOTOFF(%ebx)`, which adds the load bias (GNU 2.44: `mov $abs`); GNU
`-z dynamic-undefined-weak` without `-pie` does not publish data-only weak
names (GNU 2.42/2.44 do; A34-FIXREGRESS-08 covered `-pie`).
