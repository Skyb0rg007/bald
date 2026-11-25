//! Links across output formats: multi-format sweeps, runtime-library extraction, --wrap on ELF and PE, arm64 thunks.
//!
//! Each module holds the regression tests for one subject.

mod arm64_macho_coff_thunks;
mod coff_macho_wasm_repair_sweep;
mod coff_macho_wasm_sweep;
mod coff_wasm_mixing_cxx_eh;
mod coff_wasm_mixing_extended;
mod glob_roots_reexport_ordinals;
mod harness_rerun;
mod lld_family_ordering_sweep;
mod macho_patch_imports_wasm_export_order;
mod macho_wasm_refuzz;
mod member_scheduling_and_export_literals;
mod native_bitcode_full_links;
mod native_lto_prevailing_policy;
mod native_runtime_libcall_providers;
mod pe_macho_wasm_refuzz;
mod reexport_and_lazy_weak_sweep;
mod runtime_libcall_catalog;
mod runtime_libcall_extraction_order;
mod target_triple_libcalls;
mod wrap_elf_and_pe;
