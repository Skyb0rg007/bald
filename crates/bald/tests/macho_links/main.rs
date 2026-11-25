//! Mach-O links in the ld64.lld personality: resolution, dead stripping, TBD and dylibs, ObjC/Swift, LTO and output kinds.
//!
//! Each module holds the regression tests for one subject.

mod alias_stub_libraries;
mod archive_extraction_order;
mod arm64_branch_range;
mod arm64_got_load_relaxation;
mod auto_linking_and_modules;
mod bitcode_auto_hidden;
mod bundle_and_static_outputs;
mod clang_input_regressions;
mod coalescing_archive_members;
mod cold_atom_coalescing;
mod cxx_weak_and_objc_flags;
mod dead_strip_liveness;
mod dependency_info_output_name;
mod differential_harness;
mod displaced_literal_addends;
mod fresh_native_inputs;
mod fuzzer_rerun;
mod icf_plain_compact_unwind;
mod init_offsets_self_references;
mod ld64_got_load_and_stubs;
mod ld64_output_parity;
mod lto_fuzzing;
mod lto_local_weak_copy;
mod missing_search_directory_warning;
mod objc_class_loading;
mod objc_swift_metadata;
mod option_target_checks;
mod realistic_compiler_output;
mod relocatable_and_ld64_options;
mod relocatable_optimization_hints;
mod relocatable_weak_copies;
mod resolution_fuzzing;
mod tbd_and_dylib_loading;
mod text_stubs_and_load_commands;
mod tlv_got_refusal;
mod tlv_unwind_objc_harness;
mod weak_import_dead_strip_sweep;
mod weak_import_promotion;
mod weak_local_alias;
mod wrong_architecture_inputs;
