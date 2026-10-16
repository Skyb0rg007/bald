//! Mach-O incremental relinking: the patch that re-places only changed
//! objects (docs/macho-incremental.md).

mod coalescing;
mod optional;
pub mod patch;
pub mod pull;
