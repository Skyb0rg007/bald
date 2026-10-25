//! Patch a Mach-O output in place when only plain section bytes changed.

#[cfg(unix)]
pub mod patch;
pub mod record;

#[cfg(unix)]
pub mod incremental;
