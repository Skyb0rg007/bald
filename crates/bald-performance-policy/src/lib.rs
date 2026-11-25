//! Pure, allocation-free workload cutoffs that select between complete
//! execution strategies. Algorithm constants stay with their implementations.

pub mod estimate;
pub mod extraction;
pub mod fast_relink;
pub mod input;
pub mod lto;
pub mod macho;
pub mod merge;
pub mod symbols;
pub mod unwind;

pub mod pool;
