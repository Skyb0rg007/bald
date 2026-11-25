//! PE/COFF links: lld-link and MinGW personalities, COFF resolution, imports and import libraries, PDB and ARM64 PE.
//!
//! Each module holds the regression tests for one subject.

mod arm64_images;
mod coff_lto_weak_import_sweep;
mod coff_resolution_fuzzing;
mod deferred_export_roots;
mod differential_harness;
mod dll_order_neighbours;
mod export_timing_def_positions;
mod gnu_delay_load_readonly_idata;
mod gnu_member_order_sweep;
mod gnu_pe_harness_archives;
mod gnu_pe_harness_sections;
mod gnu_pe_personality;
mod guard_cf_delay_load_pdb;
mod import_libraries_output_def;
mod lld_link_and_mingw_differential;
mod lld_link_lto_comdats;
mod lld_link_msvc_objects;
mod lld_link_option_effects;
mod lld_link_option_sweep;
mod lld_mingw_driver;
mod lto_equal_weak_defaults_regression;
mod lto_output_placement;
mod member_weak_defaults_export_roots;
mod merge_and_auto_import_repair_neighbours;
mod mingw_auto_export_rules;
mod mingw_clang_cl_programs;
mod mingw_gnu_and_lld;
mod mingw_lto_auto_export;
mod mingw_output_features;
mod mingw_parity;
mod mingw_scripts_and_base_relocations;
mod mingw_tool_consumers;
mod msvc_code_padding;
mod msvc_cxx_pdb_publics;
mod msvc_import_descriptors;
mod native_bitcode_mixing;
mod optional_include_imports;
mod resources_and_loaders;
mod runtime_differences;
mod short_import_descriptor_order;
mod timestamp_pdb_reproducibility;
mod unusual_coff_inputs;
mod xlink_response_files;
