//! Incremental links and relinks of Mach-O outputs, and their TBD stub caches.
//!
//! Each module holds the regression tests for one subject.

mod binding_safety;
mod binding_tables;
mod data_growth;
mod data_in_code;
mod image_uuid_policy;
mod init_offsets_patches;
mod input_identity;
mod input_policy;
mod interior_addresses;
mod large_byte_edits;
mod large_signed_patches;
mod layout_geometry;
mod output_sites;
mod patch_generations;
mod pc_capture;
mod pc_forms;
mod reexport_discovery;
mod resolved_tbd_cache;
mod roots_and_requirements;
mod self_addresses;
mod signature_page_reuse;
mod slot_forms;
mod tbd_stub_cache;
mod unloaded_input_selection;
mod unplaced_input_safety;
