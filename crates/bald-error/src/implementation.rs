//! Shared uncategorized constructors for cold implementation failures.
//!
//! Keep their `anyhow` payload families in one code-generation module rather
//! than duplicating error vtables in every caller's shared-library relocations.
use anyhow::{Context, Error};

/// Preserve a literal `bail!`/`ensure!` message and its downcastable payload.
#[cold]
#[inline(never)]
pub fn literal(message: &'static str) -> Error {
    Error::msg(message)
}

/// Preserve an owned formatted message and its downcastable payload.
#[cold]
#[inline(never)]
pub fn message(message: String) -> Error {
    Error::msg(message)
}

/// Preserve `Option::context`'s display-only error payload, without a source.
#[cold]
#[inline(never)]
pub fn missing(message: &'static str) -> Error {
    None::<()>.context(message).unwrap_err()
}
