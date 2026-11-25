//! ELF debug output: DWARF, CTF, EH and unwind tables, and checks with gdb, valgrind and objdump.
//!
//! Each module holds the regression tests for one subject.

mod binutils_stub_names;
mod consumer_tools_gdb_valgrind;
mod cross_debug_ranges;
mod ctf_citation_sharing;
mod ctf_differential_oracle;
mod ctf_libctf_graphs;
mod ctf_linking_basics;
mod ctf_nominal_sharing;
mod ctf_parent_dictionary;
mod ctf_tied_prototypes;
mod ctf_type_merging;
mod cxx_exceptions_runtime;
mod debug_across_formats;
mod debug_info_corner_cases;
mod debug_tls_values;
mod dwarf_codeview_side_outputs;
mod eh_frame_output;
mod eh_unwind_fuzzing;
mod eh_unwind_tables;
mod gdb_index_assembly_units;
mod gdb_index_rust_units;
mod gdb_objdump_consumers;
mod gnu_compress_debug_modes;
mod gold_gdb_index_and_split_stack;
mod parallel_debug_twins;
mod partial_cfi_ranges;
mod pic_cfi_words;
mod sanitizer_runtime_features;
mod sanitizer_symbolization_order;
mod separate_debug_file_single_debuglink;
mod split_debug_relocations;
mod unwind_record_relocations;
mod unwind_symbols;
mod zdebug_without_zlib_header;
