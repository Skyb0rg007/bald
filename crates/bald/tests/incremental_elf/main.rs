//! Incremental links and relinks of ELF outputs.

mod adversarial_cache_records;
mod aggregate_permissions_after_edits;
mod archive_merging;
mod argument_roles;
mod binding_changes;
mod branch_addends;
mod compression;
mod debug_index_and_dependency_reuse;
mod derived_sections;
mod extended_indices;
mod fingerprint_safety;
mod gc_tables;
mod gnu_copy_slot_overwrite;
mod icf_unwind_coordinates;
mod large_symbol_indices;
mod lto_null_relinks;
mod metadata_after_edits;
mod nobits_sections;
mod requested_reports;
mod size_dependencies;
mod size_observers_folds_and_branch_graphs;
mod symbol_sizes;
mod synthetic_contents;
mod transform_composition;
mod transplant_safety;
mod versioned_copy_symbols;
