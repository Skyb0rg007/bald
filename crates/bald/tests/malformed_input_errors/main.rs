//! Malformed inputs and address overflows that must give clean errors rather than panics.
//!
//! Each module holds the regression tests for one subject.

mod bad_symbol_index_in_non_alloc_input;
mod eh_frame_malformed_input_category;
mod eh_frame_reference_past_merge_section;
mod fuzzer_found_inputs;
mod huge_object_relocation_errors;
mod lld_malformed_section_groups;
mod pc_relative_to_absolute_file_symbol;
mod record_domains;
mod script_address_overflow_errors;
mod script_location_counter_overflow;
mod symtab_bindings_must_respect_sh_info;
mod tls_relocation_in_non_alloc_section;
mod unsupported_relocation_tables;
