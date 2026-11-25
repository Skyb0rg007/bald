//! The output symbol table: contents, values and names, symbol versioning and .symver.
//!
//! Each module holds the regression tests for one subject.

mod empty_symbol_strings;
mod executable_symver_definitions;
mod file_symbols_and_retained_got_relocations;
mod gnu_common_overridden_export_size;
mod gnu_empty_file_symbol_only_after_file_symbols;
mod gnu_non_pie_symtab_lists_imported_undefined_weak;
mod gnu_symtab_lists_undefined_entry;
mod gnu_symver_plain_and_default_one_object;
mod gnu_version_needs_latest_first;
mod gnu_weak_default_after_plain_definition;
mod lld_reports_every_undefined_symver_version;
mod lld_same_file_default_version_and_plain_definition;
mod lld_strip_debug_keeps_debug_locals;
mod lld_symver_same_object_duplicate;
mod lld_version_script_asterisks;
mod local_value_initialization;
mod retain_symbols_file;
mod symbol_name_bytes;
mod symbol_value_initialization;
mod symtab_layout_details;
mod undefined_type_precedence;
mod undefined_version_reports_all;
mod variant_calling_conventions;
mod version_folding;
