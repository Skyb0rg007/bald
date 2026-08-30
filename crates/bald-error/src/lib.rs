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

/// An error with a stable category and an ordinary rich context chain.
pub struct Error {
    kind: ErrorKind,
    source: anyhow::Error,
}

impl Error {
    /// Categorize an existing context chain.
    ///
    /// A category attached by a lower-level boundary takes precedence. Plain
    /// I/O errors are recognized automatically; otherwise `default_kind` is
    /// used for the operation being wrapped.
    pub fn new(default_kind: ErrorKind, source: impl Into<anyhow::Error>) -> Self {
        let source = source.into();
        let kind = source
            .chain()
            .find_map(|cause| cause.downcast_ref::<Self>().map(Self::kind))
            .or_else(|| {
                source
                    .chain()
                    .any(|cause| cause.downcast_ref::<std::io::Error>().is_some())
                    .then_some(ErrorKind::Environment)
            })
            .unwrap_or(default_kind);
        Self { kind, source }
    }

    /// Construct a categorized error without allocating an intermediate type.
    pub fn message(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self::new(kind, anyhow::Error::msg(message.into()))
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if formatter.alternate() {
            write!(formatter, "{:#}", self.source)
        } else {
            fmt::Display::fmt(&self.source, formatter)
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.source, formatter)
    }
}

// The retained `anyhow` value already owns and formats its complete chain.
// Exposing that same chain again through `source()` would make an outer
// `anyhow` context print every cause twice. The category wrapper is therefore
// the chain's opaque leaf while still preserving the rich diagnostics above.
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Attach an internal-invariant marker inside an `anyhow` implementation
/// chain. The next typed boundary will preserve this category.
#[cold]
pub fn internal(message: impl Into<String>) -> anyhow::Error {
    Error::message(ErrorKind::InternalInvariant, message).into()
}

/// Attach an unsupported-feature marker inside an `anyhow` implementation
/// chain. The next typed boundary will preserve this category.
#[cold]
pub fn unsupported(message: impl Into<String>) -> anyhow::Error {
    Error::message(ErrorKind::UnsupportedFeature, message).into()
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
        self.map_err(|error| Error::new(default_kind, error))
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, ResultExt as _};
    use anyhow::Context as _;

    #[test]
    fn inner_category_survives_context_and_outer_boundary() {
        let inner = Error::message(ErrorKind::UnsupportedFeature, "unknown relocation");
        let error = Err::<(), _>(inner)
            .context("cannot relocate input.o")
            .with_kind(ErrorKind::MalformedInput)
            .unwrap_err();

        assert_eq!(error.kind(), ErrorKind::UnsupportedFeature);
        assert_eq!(error.code(), "unsupported-feature");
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

        assert_eq!(error.kind(), ErrorKind::Environment);
    }

    #[test]
    fn boundary_default_classifies_plain_anyhow_errors() {
        let error = Err::<(), _>(anyhow::anyhow!("bad ELF header"))
            .with_kind(ErrorKind::MalformedInput)
            .unwrap_err();

        assert_eq!(error.kind(), ErrorKind::MalformedInput);
        assert_eq!(error.to_string(), "bad ELF header");
    }

    #[test]
    fn implementation_marker_overrides_boundary_default() {
        let error = Err::<(), _>(super::internal("missing output section"))
            .with_kind(ErrorKind::MalformedInput)
            .unwrap_err();

        assert_eq!(error.kind(), ErrorKind::InternalInvariant);
    }
}
