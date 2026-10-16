//! Mach-O incremental relinking: the patch that re-places only changed
//! objects (docs/macho-incremental.md).

mod coalescing;
pub mod imports;
pub mod patch;
pub mod pull;
