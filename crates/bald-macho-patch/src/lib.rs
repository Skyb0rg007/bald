//! Patch a Mach-O output in place when only plain section bytes changed.

#[cfg(unix)]
mod image;
#[cfg(unix)]
pub mod patch;
pub mod record;
