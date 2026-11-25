//! ELF command-line options, diagnostics, reports, library search, determinism, GC/ICF, raw output formats and scale.
//!
//! Each module holds the regression tests for one subject.

mod accept_reject_warn;
mod archive_search_semantics;
mod backend_dependent_options;
mod boundary_and_scale;
mod concurrent_why_extract;
mod configure_probes;
mod crash_hunting;
mod demangled_names;
mod driver_option_decisions;
mod gc_icf_ordering;
mod gc_ordering_code_fill;
mod gcc_driven_gnu_options;
mod gnu_help_option_sweep;
mod gnu_option_effects;
mod gnu_warning_switches;
mod icf_gc_symbol_ranks;
mod library_discovery;
mod library_search_probing;
mod lld_option_combination_fuzzing;
mod lld_option_effects;
mod lld_option_outputs;
mod lld_option_sweep;
mod lld_project_flows;
mod memory_pressure;
mod memory_seal_records;
mod merge_section_runtime;
mod option_interaction_matrix;
mod output_code_fill;
mod raw_binary_formats;
mod reproduce_and_version_probes;
mod reproducible_outputs;
mod size_thresholds;
mod special_input_symbols_sections;
mod strip_all_init_array_end;
mod textual_reports;
mod threaded_side_output_determinism;
mod unusual_input_features;
mod unverified_cross_area_leads;
