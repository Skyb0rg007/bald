//! User linker scripts in both personalities: embedded, kernel and firmware layouts, OVERLAY/MEMORY, assignments and defined symbols.
//!
//! Each module holds the regression tests for one subject.

mod bss_alias_and_ordered_provide;
mod defsym_and_assignments;
mod discard_and_positional_insert_regressions;
mod embedded_memory_region_fuzzing;
mod empty_alias_overlay_members;
mod empty_removed_sections;
mod gcc_driven_scripts;
mod generated_script_fuzzing;
mod gnu_embedded_sdk_scripts;
mod gnu_userland_toolchain_scripts;
mod kernel_and_firmware_links;
mod kernel_style_links;
mod linker_symbol_values;
mod lld_bare_metal_orphans;
mod lld_bare_metal_targets;
mod lld_firmware_scripts;
mod lld_full_scripts;
mod lld_script_relro;
mod lld_script_sections;
mod overlay_memory_orphans;
mod plt_sec_and_fde_sweep;
mod real_project_scripts;
mod reserved_linker_symbols;
mod runtime_read_scripts;
mod runtime_read_shared_scripts;
mod script_contents_harness;
mod script_layout_divergences;
mod script_layout_harness;
mod script_layout_semantics;
mod script_layouts_breaking_programs;
mod script_ownership_and_empty_inputs;
mod script_walker_repair_sweep;
mod scripts_with_dynamic_outputs;
mod sdk_bootloader_kernel_scripts;
mod start_stop_marker_visibility;
mod top_level_commands;
mod vdso_and_firmware_scripts;
