//! GNU-personality symbol resolution: archives, --as-needed, COMMON, PROVIDE and script replay order.
//!
//! Each module holds the regression tests for one subject.

mod as_needed_groups_repeated_archives;
mod assert_demand_provide_readiness;
mod assignment_provide_fuzzing;
mod chained_provide_activation;
mod commons_shared_weak_visibility;
mod commons_with_lto_members;
mod defined_override_idioms;
mod demand_cache_fuzzing;
mod gcc_lto_member_extraction;
mod harness_lto_common_as_needed;
mod harness_lto_weak_defsym;
mod harness_rerun;
mod library_demand_state_options;
mod llvmgold_and_cross_rerun;
mod lto_plugin_seed_replay;
mod native_archive_chronology;
mod native_fast_paths;
mod orderings_after_repairs;
mod positional_provide_facts;
mod post_cache_rewrite_resolution;
mod provide_after_definition_regression;
mod provide_defined_root_neighbours;
mod provide_demand_folding;
mod refuzz_after_commit_wave;
mod resolution_chronology;
mod resolution_lto_partial_sweep;
mod roots_versions_commons_as_needed;
mod script_provide_replay;
mod shared_symtab_and_scan_order;
mod symbol_merging_semantics;
mod unreduced_fuzzer_leads;
mod versioned_library_demand;
