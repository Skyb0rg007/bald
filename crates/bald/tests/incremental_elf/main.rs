//! Incremental links and relinks of ELF outputs.
//!
//! Each module holds the regression tests for one subject.

mod archive_merging;
mod argument_roles;
mod binding_changes;
mod branch_addends;
mod compression;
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
mod symbol_sizes;
mod synthetic_contents;
mod transform_composition;
mod transplant_safety;
mod versioned_copy_symbols;
