//! Stable error categories for Bald's public operation boundaries.
//!
//! Implementation crates may continue to use `anyhow` for inexpensive context
//! chains. Operations exposed across a subsystem boundary attach one of these
//! categories so callers do not have to classify human-readable messages.

use std::fmt;

/// A machine-readable failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The command line or another user-supplied operation request is invalid.
    InvalidInvocation,
    /// An input file is malformed or inconsistent with the requested link.
    MalformedInput,
    /// The input or request is valid, but Bald does not implement the feature.
    UnsupportedFeature,
    /// The host environment prevented the operation, including filesystem I/O.
    Environment,
    /// Bald detected a violated internal invariant.
    InternalInvariant,
}

impl ErrorKind {
    /// Stable spelling suitable for diagnostics, logs, and programmatic use.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInvocation => "invalid-invocation",
            Self::MalformedInput => "malformed-input",
            Self::UnsupportedFeature => "unsupported-feature",
            Self::Environment => "environment",
            Self::InternalInvariant => "internal-invariant",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

/// The typed marker stored inside an ordinary `anyhow` context chain.
///
/// Keeping this private makes its vtable a single crate-local object instead
/// of instantiating `anyhow::ErrorImpl<Error>` in every subsystem that returns
/// a categorized failure.
struct Categorized {
    kind: ErrorKind,
    source: anyhow::Error,
}

impl fmt::Display for Categorized {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if formatter.alternate() {
            write!(formatter, "{:#}", self.source)
        } else {
            fmt::Display::fmt(&self.source, formatter)
        }
    }
}

impl fmt::Debug for Categorized {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.source, formatter)
    }
}

// `source` already owns and formats its complete chain. Exposing it again
// through `std::error::Error::source` would duplicate every cause when an
// outer `anyhow` context formats this marker.
impl std::error::Error for Categorized {}

/// An operation result whose error can carry a stable [`ErrorKind`].
pub type Result<T> = std::result::Result<T, anyhow::Error>;

/// Return the stable category attached to `error`, if it passed through a
/// categorized operation boundary.
pub fn kind(error: &anyhow::Error) -> Option<ErrorKind> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<Categorized>().map(|error| error.kind))
}

/// Categorize an existing context chain.
///
/// A category attached by a lower-level boundary takes precedence. Plain I/O
/// errors are recognized automatically; otherwise `default_kind` describes
/// the operation being wrapped.
#[cold]
pub fn categorize(default_kind: ErrorKind, source: impl Into<anyhow::Error>) -> anyhow::Error {
    categorize_anyhow(default_kind, source.into())
}

#[cold]
fn categorize_anyhow(default_kind: ErrorKind, source: anyhow::Error) -> anyhow::Error {
    if kind(&source).is_some() {
        return source;
    }
    let kind = if source
        .chain()
        .any(|cause| cause.downcast_ref::<std::io::Error>().is_some())
    {
        ErrorKind::Environment
    } else {
        default_kind
    };
    anyhow::Error::new(Categorized { kind, source })
}

/// Construct a categorized error from a human-readable message.
#[cold]
pub fn message(kind: ErrorKind, message: impl Into<String>) -> anyhow::Error {
    message_string(kind, message.into())
}

#[cold]
fn message_string(kind: ErrorKind, message: String) -> anyhow::Error {
    categorize_anyhow(kind, anyhow::Error::msg(message))
}

/// Attach an internal-invariant marker inside an `anyhow` implementation
/// chain. The next typed boundary will preserve this category.
#[cold]
pub fn internal(message: impl Into<String>) -> anyhow::Error {
    self::message(ErrorKind::InternalInvariant, message)
}

/// Attach an unsupported-feature marker inside an `anyhow` implementation
/// chain. The next typed boundary will preserve this category.
#[cold]
pub fn unsupported(message: impl Into<String>) -> anyhow::Error {
    self::message(ErrorKind::UnsupportedFeature, message)
}

/// Attach a boundary category while preserving any more precise inner one.
pub trait ResultExt<T> {
    fn with_kind(self, default_kind: ErrorKind) -> Result<T>;
}

impl<T, E> ResultExt<T> for std::result::Result<T, E>
where
    E: Into<anyhow::Error>,
{
    #[inline]
    fn with_kind(self, default_kind: ErrorKind) -> Result<T> {
        self.map_err(|error| categorize(default_kind, error))
    }
}

#[cfg(test)]
mod tests {
    use super::{ErrorKind, ResultExt as _, kind, message};
    use anyhow::Context as _;

    #[test]
    fn inner_category_survives_context_and_outer_boundary() {
        let inner = message(ErrorKind::UnsupportedFeature, "unknown relocation");
        let error = Err::<(), _>(inner)
            .context("cannot relocate input.o")
            .with_kind(ErrorKind::MalformedInput)
            .unwrap_err();

        assert_eq!(kind(&error), Some(ErrorKind::UnsupportedFeature));
        assert_eq!(kind(&error).unwrap().code(), "unsupported-feature");
        assert_eq!(
            format!("{error:#}"),
            "cannot relocate input.o: unknown relocation"
        );
    }

    #[test]
    fn io_errors_are_environmental() {
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let error = Err::<(), _>(io)
            .context("cannot open output")
            .with_kind(ErrorKind::InternalInvariant)
            .unwrap_err();

        assert_eq!(kind(&error), Some(ErrorKind::Environment));
    }

    #[test]
    fn boundary_default_classifies_plain_anyhow_errors() {
        let error = Err::<(), _>(anyhow::anyhow!("bad ELF header"))
            .with_kind(ErrorKind::MalformedInput)
            .unwrap_err();

        assert_eq!(kind(&error), Some(ErrorKind::MalformedInput));
        assert_eq!(error.to_string(), "bad ELF header");
    }

    #[test]
    fn implementation_marker_overrides_boundary_default() {
        let error = Err::<(), _>(super::internal("missing output section"))
            .with_kind(ErrorKind::MalformedInput)
            .unwrap_err();

        assert_eq!(kind(&error), Some(ErrorKind::InternalInvariant));
    }
}
