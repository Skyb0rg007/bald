//! Malformed inputs and address overflows that must give clean errors rather than panics.

mod bad_symbol_index_in_non_alloc_input;
mod eh_frame_malformed_input_category;
mod eh_frame_reference_past_merge_section;
mod empty_and_invalid_symbol_string_tables;
mod fuzzer_found_inputs;
mod huge_object_relocation_errors;
mod invalid_group_member_indices;
mod lld_malformed_section_groups;
mod overflowing_options_and_em_none_inputs;
mod pc_relative_to_absolute_file_symbol;
mod record_domains;
mod script_address_overflow_errors;
mod script_location_counter_overflow;
mod support;
mod symtab_bindings_must_respect_sh_info;
mod tls_relocation_in_non_alloc_section;
mod unsupported_relocation_tables;
