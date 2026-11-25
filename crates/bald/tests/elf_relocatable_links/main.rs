//! Relocatable output (-r) and --emit-relocs.
//!
//! Each module holds the regression tests for one subject.

mod emit_relocs_after_rewrites;
mod emit_relocs_tls_rewrites;
mod kernel_style_partial_links;
mod partial_link_final_consumer;
mod partial_link_fuzzing;
mod partial_link_runtime;
mod partial_links_with_lto;
mod partial_local_group_signatures;
mod relocatable_and_emit_relocs;
mod relocatable_harness;
mod relocatable_output;
mod relocatable_script_orphan_handling;
