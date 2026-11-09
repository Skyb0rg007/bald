# Repairs for 66 confirmed audit failures

All **66 findings that failed on untouched main `28416f0f90` are repaired**.
Their exact regressions pass on frozen production
`c172c4a513d8f4347b90e0aea4ffab883aa10b2a`. Already repaired findings and
stale ledger labels were excluded from this count.

The final integrated run passes **395 methods across the original 36 audit-34
suites**, with zero failures, ignored methods or explicit skip notices. The
suite list is frozen at the baseline; newer incoming suites do not silently
expand the qualification. Final checks pass for **135 clippy packages**, all
**217 changed Rust files** and repository governance across **1,157 crates**.
The broad clippy run uses repository lint settings; stricter scoped worker
checks retain their own flags.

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

[validation.json](validation.json) retains all 66 baseline failure/current PASS
proofs, source and binary hashes, earlier rejected candidates and reference
boundaries. [checks.json](checks.json) records the final scoped checks.
[functional-logs.tar.gz](functional-logs.tar.gz) preserves exact transcripts,
worker summaries, reference comparisons and historical rejected runs.

Six related regressions were repaired separately: FIXREGRESS3-01 through -05
and SCRIPTDYN-04. Their evidence is outside the selected count of 66.
SYMVAL-01 was already repaired and receives verification only. The related
closeout run passes 12 neighbouring methods, plus the dynamic-table discard
and hidden-visibility methods. The partial-CFI and loader-free weak-symbol
follow-ups retain GNU 2.44/LLD 23 reference matrices and their strict scoped
checks. Incoming UNWIND-10 is also outside the selected count.

The known unselected GNU mixed-INSERT gap remains open; no repair is claimed.
Its witness is retained separately. Relative-word references preserve the
natural-alignment/SUBALIGN rules and 22 native comparisons; cross-target
records identify unsupported oracle cases. Geometry and hidden fast-path
follow-ups are additional coverage, not extra counted fixes.

All **28 performance controls pass** on this exact frozen source. The largest
paired median instruction increase is **0.878%**, within the strict 1% budget.
All 24 ordinary controls produce identical bytes; four intentional geometry
changes match GNU semantic references. See [performance.md](performance.md)
for exact counters, binary hashes and the complete source guard. No
full-workspace, shipping ThinLTO or hardware wall-time parity claim is made.
No CI workflow was dispatched or rerun.

The publication merge also preserves later upstream `07bb9e944b`, which reads
`--wrap` symbol names using their existing parse-time lengths in three crates.
That later change is outside the frozen `c172c4a513d8` performance and original
36-suite receipts; those receipts do not claim to qualify the later revision.
Focused post-merge wrap coverage passes **5 tests across two suites**,
with no failures or ignored methods; source governance also passes.
[publication.json](publication.json) records that narrower check and its log hash.
