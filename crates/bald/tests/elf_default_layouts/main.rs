//! Built-in layouts and default scripts: INSERT and OVERWRITE_SECTIONS, RELRO extents, empty-section bounds.
//!
//! Each module holds the regression tests for one subject.

mod compact_segments_and_orphans;
mod default_script_insert;
mod default_scripts_via_t;
mod empty_insert_markers;
mod empty_label_sections;
mod empty_output_logical_bounds;
mod empty_text_start_bounds;
mod glibc_script_verbose_sweep;
mod gnu_builtin_default_scripts;
mod gnu_builtin_layout;
mod hosted_default_script_fuzzing;
mod insert_and_overwrite_sections;
mod insert_at_relro_end;
mod insert_bounds_and_thumb_aliases;
mod insert_fragments;
mod insert_relro_replay_neighbours;
mod lld_insert_dlopen_and_priority;
mod lld_insert_reflow;
mod non_x86_hosted_script_fuzzing;
mod orphan_diagnostic_sweep;
mod relro_and_thumb_script_sweep;
mod relro_coverage_of_linker_tables;
mod relro_extents;
mod relro_insert_alignment;
mod removed_default_script_sections;
mod segment_layout_without_scripts;
mod static_layout_transforms;
mod tls_relro_gaps;
