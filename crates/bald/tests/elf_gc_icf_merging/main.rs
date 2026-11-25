//! Section garbage collection, ICF, SHF_MERGE, COMDAT groups, link-order metadata and start/stop markers.
//!
//! Each module holds the regression tests for one subject.

mod gc_frontier_reuse;
mod gc_pipeline_small_members;
mod gc_start_stop_markers;
mod gc_symbol_roots_and_hooks;
mod gc_unallocated_references;
mod gnu_merge_shard_alignment;
mod icf_dynamic_exports;
mod icf_indirect_targets;
mod icf_instruction_bits;
mod icf_large_prefilter;
mod icf_merge_eligibility;
mod icf_prefilter_cache;
mod icf_relocation_metadata;
mod icf_relocation_values;
mod icf_target_batches;
mod icf_without_addrsig;
mod link_order_and_markers;
mod link_order_summary;
mod lld_icf_section_names;
mod lld_icf_separate_output_sections;
mod lld_script_tail_merge_needs_o2;
mod merge_end_labels;
mod merge_gc_prescan;
mod merge_section_symbol_addends;
mod merge_whole_section_aliases;
mod mold_testsuite_findings;
mod parallel_gc_scan;
mod print_gc_sections_commons;
mod print_gc_sections_skips_relocations;
mod section_group_contracts;
mod section_groups_and_symbol_values;
mod weak_marker_liveness;
mod wild_testsuite_findings;
