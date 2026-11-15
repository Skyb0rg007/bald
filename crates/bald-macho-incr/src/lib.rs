//! Mach-O incremental relinking: the patch that re-places only changed
//! objects.

mod coalescing;
pub mod patch;

mod roots;
