//! ld.lld-personality symbol resolution: archive extraction, insertion ranks, symbol table order, --wrap.
//!
//! Each module holds the regression tests for one subject.

mod archive_extraction_fuzzing;
mod commons_lto_partial_groups;
mod default_version_bitcode;
mod extraction_phases;
mod harness_buckets;
mod insertion_ranks;
mod lazy_versioned_definitions;
mod post_gnu_repair_fuzzing;
mod resolution_and_lto_sweep;
mod resolution_lto_option_rerun;
mod symtab_insertion_order;
mod tls_ifunc_protected_fuzzing;
mod visibility_resolution_fuzzing;
mod wrap_and_commons_after_repairs;
mod wrap_facts;
