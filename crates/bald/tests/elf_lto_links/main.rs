//! ELF LTO: the GCC plugin and LLVMgold, native and IR mixing, LTO with scripts and versions, cross-architecture LTO.
//!
//! Each module holds the regression tests for one subject.

mod binding_across_lto;
mod command_roots_replay;
mod common_plugin_controls;
mod divergent_seed_replay;
mod gcc_and_clang_plugin_lto;
mod gcc_lto_with_scripts;
mod gcc_native_ir_comdats;
mod gcc_plugin_interface;
mod gcc_plugin_resolutions;
mod gnu_default_version_identity;
mod gnu_lto_late_common;
mod lld_lto_comdat_link_order;
mod lld_lto_runtime_resolution;
mod lld_native_bitcode_mixing;
mod llvmgold_native_ir_mixing;
mod lto_archive_member_identity;
mod lto_common_symbols;
mod lto_on_other_targets;
mod lto_plumbing_rewrites;
mod lto_section_retention;
mod lto_symbol_versioning;
mod lto_with_scripts_fuzzing;
mod non_x86_lto_fuzzing;
mod post_plugin_rescan;
mod project_matrix;
mod project_matrix_languages;
mod project_matrix_thinlto_reload;
mod random_partial_lto_programs;
mod static_resolution_with_lto;
mod thinlto_side_outputs;
mod versioned_as_needed_roots;
