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

/// Preserve `Option::with_context` with an owned formatted diagnostic.
#[cold]
#[inline(never)]
pub fn missing_message(message: String) -> Error {
    None::<()>.context(message).unwrap_err()
}

/// Preserve the typed source and literal context of an integer conversion.
#[cold]
#[inline(never)]
pub fn integer_context(source: std::num::TryFromIntError, message: &'static str) -> Error {
    Err::<(), _>(source).context(message).unwrap_err()
}

/// Preserve the typed source and formatted context of an integer conversion.
#[cold]
#[inline(never)]
pub fn integer_context_message(source: std::num::TryFromIntError, message: String) -> Error {
    Err::<(), _>(source).context(message).unwrap_err()
}

/// Preserve an I/O failure's typed source and formatted operation context.
#[cold]
#[inline(never)]
pub fn io_context_message(source: std::io::Error, message: String) -> Error {
    Err::<(), _>(source).context(message).unwrap_err()
}

/// Preserve a typed subsystem failure, its category and formatted context.
#[cold]
#[inline(never)]
pub fn boundary_context_message(source: crate::Error, message: String) -> Error {
    Err::<(), _>(source).context(message).unwrap_err()
}

/// Preserve an I/O failure's typed source and literal operation context.
#[cold]
#[inline(never)]
pub fn io_context(source: std::io::Error, message: &'static str) -> Error {
    Err::<(), _>(source).context(message).unwrap_err()
}

/// Preserve an anyhow failure's existing chain and literal context.
#[cold]
#[inline(never)]
pub fn anyhow_context(source: Error, message: &'static str) -> Error {
    source.context(message)
}

/// Preserve an anyhow failure's existing chain and owned formatted context.
#[cold]
#[inline(never)]
pub fn anyhow_context_message(source: Error, message: String) -> Error {
    source.context(message)
}

/// Preserve a bare fallible integer conversion's typed error and source chain.
#[cold]
#[inline(never)]
pub fn integer(source: std::num::TryFromIntError) -> Error {
    Error::new(source)
}

/// Preserve a dynamic implementation error's formatted context and typed roots.
#[cold]
#[inline(never)]
pub fn context_message(source: Error, message: String) -> Error {
    Err::<(), _>(source).context(message).unwrap_err()
}
