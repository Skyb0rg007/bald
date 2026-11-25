//! The relink cache, --incremental, and re-placing patches for ELF, PE and Mach-O.
//!
//! Each module holds the regression tests for one subject.

mod elf_relink_fuzzing;
mod elf_replace_admitted_edits;
mod elf_replace_exhaustive_harness;
mod elf_replace_icf_safe;
mod elf_replace_loader_facts;
mod elf_replace_loader_view;
mod elf_replace_member_load_order;
mod elf_replace_shared_libraries;
mod in_place_and_replacing_patches;
mod macho_dead_strip_weakness;
mod macho_library_use_patches;
mod macho_structural_patches;
mod nonelf_relink_fuzzing;
mod pe_list_section_patches;
mod pe_macho_cold_comparison;
mod relink_cache_after_edits;
mod replaced_object_data_bounds;
mod runtime_relink_differential;
