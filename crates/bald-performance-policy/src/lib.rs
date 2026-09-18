//! Pure, allocation-free decisions for measured cross-phase performance routes.
//!
//! Algorithm constants such as wire-format sizes and allocator block geometry
//! stay with their implementations. This crate owns workload cutoffs that
//! select between complete execution strategies, making those decisions
//! reviewable without searching unrelated implementation crates.

pub mod estimate;
pub mod extraction;
pub mod fast_relink;
pub mod input;
pub mod lto;
pub mod macho;
pub use bald_output_policy::memory;
pub mod merge;
pub use bald_output_policy::output;
pub mod symbols;
