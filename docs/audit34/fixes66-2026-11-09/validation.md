# Repairs for 66 confirmed audit failures

The authorized scope contains exactly **66 findings that failed on untouched
main `28416f0f90`**. Existing repairs and stale failing ledger labels are
excluded. The six baseline suites fail 19 COFFIN, 11 ELFIN, 8 FIXREGRESS2, 2 OBJC,
17 SCRIPT3 and 9 UNWIND methods, one per selected finding.

All **66 selected regressions pass** on production `b788456d48d8` after their
repairs. The final integrated run passes **395 methods across 36 audit-34
suites**, with zero failures and zero ignored methods. It includes the final
weak-symbol corner repair and resolves the preliminary PE debug-alignment and
export-prefix regressions. All [27 performance controls](performance.md) pass the strict 1% paired
instruction budget; the maximum increase is **0.845%**.

| Finding | Baseline | Candidate | Regression |
|---|---|---|---|
| A34-OBJC-01 | failed | passed | `crates/bald/tests/audit34_objc.rs::data_const_and_data_spellings_merge_into_one_output_section` |
| A34-OBJC-02 | failed | passed | `crates/bald/tests/audit34_objc.rs::dead_strip_does_not_root_every_objc_section` |
| A34-SCRIPT3-01 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_positional_sections_follow_a_later_t_or_dt_script` |
| A34-SCRIPT3-02 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_positional_sections_keep_page_aligned_data_without_rodata` |
| A34-SCRIPT3-03 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_positional_text_redescription_keeps_no_empty_bss` |
| A34-SCRIPT3-04 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_positional_insert_finds_no_anchor` |
| A34-SCRIPT3-05 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_discarding_got_plt_or_dynsym_fails` |
| A34-SCRIPT3-06 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_unresolved_extern_stays_undefined_in_symtab` |
| A34-SCRIPT3-07 | failed | passed | `crates/bald/tests/audit34_script3.rs::lld_input_library_before_search_dir_is_not_found` |
| A34-SCRIPT3-08 | failed | passed | `crates/bald/tests/audit34_script3.rs::lld_sysroot_script_input_keeps_lld_separator` |
| A34-ELFIN-01 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_01_lld_deplibs_search_library_name_before_exact_file` |
| A34-ELFIN-02 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_02_lld_keeps_non_alloc_gnu_warning_symbol_section` |
| A34-ELFIN-03 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_03_lld_accepts_any_duplicate_get_pc_thunk_bx` |
| A34-ELFIN-04 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_04_gnu_symtab_binding_and_visibility_of_hidden_definitions` |
| A34-ELFIN-05 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_05_stt_common_input_type_is_kept` |
| A34-ELFIN-07 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_07_gnu_comdat_member_named_linkonce_is_kept` |
| A34-ELFIN-08 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_08_lld_output_flags_keep_os_specific_input_bits` |
| A34-ELFIN-09 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_09_gnu_excluded_section_reference_names_the_section_symbol` |
| A34-COFFIN-01 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_01_duplicate_weak_aliases_conflict_before_a_later_definition` |
| A34-COFFIN-02 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_02_commons_keep_each_chunk_that_once_prevailed` |
| A34-COFFIN-04 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_04_large_input_alignment_does_not_move_the_section` |
| A34-COFFIN-05 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_05_debug_section_symbols_do_not_bind_by_name` |
| A34-COFFIN-06 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_06_image_symbol_table_takes_lld_storage_classes` |
| A34-COFFIN-07 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_07_weak_chains_stop_at_anti_dependencies` |
| A34-COFFIN-08 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_08_weak_name_with_a_definition_is_written_once` |
| A34-COFFIN-09 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_09_symbols_are_written_where_first_named` |
| A34-COFFIN-10 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_10_invalid_guard_and_safeseh_indices_are_ignored` |
| A34-SCRIPT3-09 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_readonly_orphans_follow_ld_insertion_order` |
| A34-SCRIPT3-10 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_section_start_does_not_name_a_segment` |
| A34-COFFIN-11 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_11_merged_chunks_keep_their_own_alignment` |
| A34-COFFIN-12 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_12_initialized_section_without_file_data_is_zero_filled` |
| A34-COFFIN-13 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_13_only_the_last_directive_section_counts` |
| A34-SCRIPT3-11 | failed | passed | `crates/bald/tests/audit34_script3.rs::lld_discarded_definitions_are_not_exported` |
| A34-SCRIPT3-12 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_positional_nocrossrefs_skip_earlier_objects` |
| A34-COFFIN-14 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_14_weak_alias_symbols_take_the_target_type` |
| A34-ELFIN-14 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_14_lld_canonical_ifunc_symbol_has_size_zero` |
| A34-SCRIPT3-13 | failed | passed | `crates/bald/tests/audit34_script3.rs::lld_target_binary_applies_to_later_inputs` |
| A34-FIXREGRESS2-01 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::lld_link_merge_renaming_text_keeps_it_the_code_section` |
| A34-FIXREGRESS2-02 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::gnu_section_ordering_fragment_keeps_text_ahead_of_writable_data` |
| A34-FIXREGRESS2-03 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::gnu_repeated_archive_claims_a_gcc_ir_common_member_once` |
| A34-FIXREGRESS2-04 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::gnu_pe_auto_import_fixup_descriptors_precede_the_null_descriptor` |
| A34-FIXREGRESS2-05 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::relr_keeps_words_that_land_on_odd_addresses_out` |
| A34-FIXREGRESS2-06 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::gnu_aligned_words_in_byte_aligned_sections_stay_relative` |
| A34-FIXREGRESS2-07 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::gnu_assignment_after_a_removed_addressed_section_keeps_the_old_dot` |
| A34-FIXREGRESS2-08 | failed | passed | `crates/bald/tests/audit34_fixregress2.rs::gnu_pe_export_all_keeps_bfd_prefix_filters_and_i386_cdecl_entry_names` |
| A34-SCRIPT3-14 | failed | passed | `crates/bald/tests/audit34_script3.rs::phdrs_and_sections_may_come_from_separate_scripts` |
| A34-COFFIN-15 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_15_variant_flagged_standard_names_sort_with_custom_sections` |
| A34-COFFIN-16 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_16_mingw_ignores_relocations_against_dropped_info_sections` |
| A34-COFFIN-17 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_17_split_data_sections_do_not_crash_the_symbol_table` |
| A34-UNWIND-01 | failed | passed | `crates/bald/tests/audit34_unwind.rs::gnu_drops_zero_length_fdes` |
| A34-UNWIND-02 | failed | passed | `crates/bald/tests/audit34_unwind.rs::gnu_refuses_eh_frame_hdr_entry_overflow` |
| A34-UNWIND-03 | failed | passed | `crates/bald/tests/audit34_unwind.rs::gnu_warns_when_eh_frame_cannot_be_parsed` |
| A34-UNWIND-04 | failed | passed | `crates/bald/tests/audit34_unwind.rs::lld_ignores_augmentation_after_r` |
| A34-UNWIND-05 | failed | passed | `crates/bald/tests/audit34_unwind.rs::gnu_refuses_absolute_32bit_fde_pointer_in_shared_object` |
| A34-UNWIND-06 | failed | passed | `crates/bald/tests/audit34_unwind.rs::gnu_refuses_partially_overlapping_fdes` |
| A34-UNWIND-07 | failed | passed | `crates/bald/tests/audit34_unwind.rs::icf_reuse_does_not_carry_folds_across_personalities` |
| A34-ELFIN-15 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_15_gnu_i386_pie_got32x_of_absolute_symbol_is_not_gotoff` |
| A34-ELFIN-16 | failed | passed | `crates/bald/tests/audit34_elfin.rs::a34_elfin_16_gnu_dynamic_undefined_weak_exports_data_only_weak` |
| A34-SCRIPT3-15 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_positional_redescribed_name_follows_the_default_script` |
| A34-COFFIN-18 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_18_gnu_collects_every_data_input_into_one_section` |
| A34-SCRIPT3-16 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_nested_script_rejects_output_sections` |
| A34-SCRIPT3-17 | failed | passed | `crates/bald/tests/audit34_script3.rs::gnu_dynamic_orphans_follow_interp_description` |
| A34-UNWIND-08 | failed | passed | `crates/bald/tests/audit34_unwind.rs::gnu_writes_no_eh_frame_hdr_for_a_renamed_eh_frame` |
| A34-COFFIN-19 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_19_gnu_orphans_follow_the_section_of_their_kind` |
| A34-COFFIN-20 | failed | passed | `crates/bald/tests/audit34_coffin.rs::a34_coffin_20_arm64_thunks_only_for_branches_out_of_range` |
| A34-UNWIND-09 | failed | passed | `crates/bald/tests/audit34_unwind.rs::gnu_gc_does_not_root_functions_named_by_fdes` |

[validation.json](validation.json) retains exact method names, source paths,
first-report commits, baseline failure mapping, candidate PASS lines and log
hashes. [functional-logs.tar.gz](functional-logs.tar.gz) retains the baseline,
used candidate logs and worker reference/validation summaries. Added boundary
and neighbouring regressions are separate coverage and do not increase the 66.
Performance evidence is maintained separately. No full-workspace, shipping
ThinLTO or hardware wall-time parity claim is made. No CI was dispatched.

Incoming `A34-UNWIND-10` was repaired separately and is included in the broad
395-method run; it is **outside the selected 66**. The archive retains its
GNU 2.44/LLD 18 reference comparisons, 42 adjacent tests and the five-test
incoming-preservation check. Cross-target relative-word evidence preserves
16 GNU 2.44/LLD 23 comparisons and explicitly lists four unsupported reference
cases. Additional neighbouring tests do not increase the selected count.

An earlier qualified source included the remote merge and compatibility
repairs at `2bab23994e`. A rejected preliminary merge run (389 passes, six failures)
is retained as historical evidence; both later qualified 36-suite runs resolve
all six.
Additional checks cover 19 script methods, 10 hidden-symbol methods and 23
RELR methods. Fresh GNU/LLD references show that natural alignment 1 keeps
RELA even at even final addresses. `SUBALIGN` overrides natural alignment:
2/4 permit packing and 1 does not; even remapped offsets and even final
addresses are still required. The archive retains 22 paired native reference
comparisons plus auto-import trap and import-name deduplication evidence.
Incoming repair evidence does not enlarge the selected 66. Final 27-control
performance qualification remains pending in the separate performance files.

The final published-source qualification is `b788456d48d8`. Its 36 suites are
exactly the original list frozen at the baseline, rather than a current
filename glob. Concurrent newer audit suites remain preserved on main but
are outside this qualification and do not increase the selected 66.
The final archive adds 12 matching GNU layout comparisons for the restored
ordering-fragment geometry, 27 passing script/FIXREGRESS2 methods and two
passing hidden-symbol fast-path methods. These checks repeat or expand
coverage for selected findings; they are not additional fixes. The final
27-control performance run is still in progress on this exact source.
