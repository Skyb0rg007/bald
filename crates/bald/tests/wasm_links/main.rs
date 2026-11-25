//! WebAssembly links in the wasm-ld personality: PIC and shared modules, threads and TLS, LTO, exports and resolution.
//!
//! Each module holds the regression tests for one subject.

mod accepted_inputs_and_spellings;
mod differential_harness;
mod emit_relocs_symbol_table;
mod export_options_sweep;
mod fuzzer_rerun;
mod index_space_order;
mod lto_shared_memory_tls;
mod lto_with_pic;
mod mllvm_values;
mod native_bitcode_mixing;
mod newer_wasm_features;
mod option_parsing;
mod pic_cxx_exceptions;
mod pic_side_and_pie_modules;
mod producers_metadata;
mod random_programs;
mod realistic_programs;
mod relocatable_name_section;
mod resolution_fuzzing;
mod shared_pie_threads;
mod symbol_order_neighbours;
mod threads_exceptions_pic;
mod threads_tls_exports;
mod wrap_aliases_and_exports;
