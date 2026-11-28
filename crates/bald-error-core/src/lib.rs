//! The `Error`, `ErrorKind` and `Result` types that Bald's linker crates
//! return. Use them through a linker crate, for example `bald_lib::Error`.

use core::fmt;

/// A machine-readable failure category.
///
/// Each kind says what the caller can do about a failure, and must make sense
/// for every output format. Detail specific to one failure or one format
/// belongs on [`Error`], never in a new kind.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ErrorKind {
    /// The command line or another user-supplied operation request is invalid.
    InvalidInvocation,
    /// An input file is malformed, or is valid but does not fit this link,
    /// for example an object for another architecture or a relocation whose
    /// target is out of range.
    InvalidInput,
    /// The inputs are well-formed but do not link together: undefined,
    /// duplicate or otherwise conflicting symbol definitions.
    SymbolResolution,
    /// The link would have succeeded, but an option such as `--fatal-warnings`
    /// made its warnings errors. The warnings are printed as they occur.
    FatalWarnings,
    /// The input or request is valid, but Bald does not implement the feature.
    UnsupportedFeature,
    /// The host environment prevented the operation, including filesystem I/O
    /// and inputs or libraries that cannot be found.
    Environment,
    /// Bald detected a violated internal invariant.
    InternalInvariant,
    /// The link was cancelled before it finished. Nothing returns this yet:
    /// no current option cancels a link.
    Cancelled,
}

impl ErrorKind {
    /// Stable spelling suitable for diagnostics, logs, and programmatic use.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInvocation => "invalid-invocation",
            Self::InvalidInput => "invalid-input",
            Self::SymbolResolution => "symbol-resolution",
            Self::FatalWarnings => "fatal-warnings",
            Self::UnsupportedFeature => "unsupported-feature",
            Self::Environment => "environment",
            Self::InternalInvariant => "internal-invariant",
            Self::Cancelled => "cancelled",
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

impl core::error::Error for Categorized {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        // Display above represents the first error in `source`; continue at
        // its cause so alternate formatting retains the rest of the chain
        // without printing that first message twice.
        let source: &(dyn core::error::Error + 'static) = self.source.as_ref();
        source.source()
    }
}

/// A failure that is guaranteed to carry a stable [`ErrorKind`].
///
/// Only [`kind`](Self::kind) is stable. The message text, and the types in
/// the [`source`](core::error::Error::source) chain, are for display and may
/// change in any release, so do not match on them.
//
// The field is private so an uncategorized chain cannot cross a typed
// operation boundary. The transparent representation keeps this the same
// size and ABI shape as `anyhow::Error`.
#[repr(transparent)]
pub struct Error(anyhow::Error);

impl Error {
    #[inline]
    pub fn kind(&self) -> ErrorKind {
        category_in(&self.0).expect("bald_error_core::Error must contain a category")
    }

    /// Recover the implementation context chain, for Bald code that adds more
    /// `anyhow` context before crossing another typed boundary. That boundary
    /// preserves this error's category.
    #[doc(hidden)]
    #[inline]
    pub fn into_anyhow(self) -> anyhow::Error {
        self.0
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if formatter.alternate() {
            // A newly categorized chain has a private marker at its root.
            // Format the marker's source directly so `anyhow` sees the real
            // context chain rather than treating the marker's Display as a
            // self-contained single message. Match only an outermost marker:
            // `anyhow::Error::downcast_ref` also sees through context added
            // after `into_anyhow`, and taking this path then drops it.
            let outermost: &(dyn core::error::Error + 'static) = self.0.as_ref();
            if let Some(error) = outermost.downcast_ref::<Categorized>() {
                write!(formatter, "{:#}", error.source)
            } else {
                write!(formatter, "{:#}", self.0)
            }
        } else {
            fmt::Display::fmt(&self.0, formatter)
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        // Display represents the first error in the inner chain. Expose its
        // cause—not the first error itself—when an implementation temporarily
        // wraps this boundary error in more `anyhow` context.
        let source: &(dyn core::error::Error + 'static) = self.0.as_ref();
        source.source()
    }
}

/// An operation result whose error is guaranteed to carry a stable category.
pub type Result<T> = core::result::Result<T, Error>;

fn category_in(source: &anyhow::Error) -> Option<ErrorKind> {
    source.chain().find_map(marker_kind)
}

/// Categorize `source` as `kind`, unless a category is already attached
/// somewhere in its chain: the inner one takes precedence.
#[doc(hidden)]
#[cold]
pub fn mark(kind: ErrorKind, source: anyhow::Error) -> Error {
    if category_in(&source).is_some() {
        return Error(source);
    }
    Error(anyhow::Error::new(Categorized { kind, source }))
}

/// The category `cause` carries when it is one of this crate's markers: a
/// categorized link of a chain, or an [`Error`] wrapped as a typed cause.
#[doc(hidden)]
pub fn marker_kind(cause: &(dyn core::error::Error + 'static)) -> Option<ErrorKind> {
    if let Some(error) = cause.downcast_ref::<Categorized>() {
        Some(error.kind)
    } else {
        cause.downcast_ref::<Error>().map(Error::kind)
    }
}

/// The chain inside `cause` when it is one of this crate's markers. Their
/// `source()` skips the error they wrap, so code that searches a chain for a
/// typed cause must also search here.
#[doc(hidden)]
pub fn peek<'a>(cause: &'a (dyn core::error::Error + 'static)) -> Option<&'a anyhow::Error> {
    if let Some(error) = cause.downcast_ref::<Categorized>() {
        Some(&error.source)
    } else {
        cause.downcast_ref::<Error>().map(|error| &error.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, mark, peek};
    use anyhow::Context as _;

    #[test]
    fn an_inner_category_takes_precedence() {
        let inner = mark(ErrorKind::UnsupportedFeature, anyhow::anyhow!("inner"));
        let outer = mark(ErrorKind::InvalidInput, inner.into_anyhow().context("outer"));
        assert_eq!(outer.kind(), ErrorKind::UnsupportedFeature);
        assert_eq!(format!("{outer:#}"), "outer: inner");
        assert_eq!(outer.to_string(), "outer");
    }

    #[test]
    fn a_boundary_error_wrapped_as_a_cause_keeps_its_category() {
        let inner = mark(ErrorKind::Environment, anyhow::anyhow!("denied"));
        let wrapped = Err::<(), Error>(inner).context("cannot open").unwrap_err();
        assert_eq!(mark(ErrorKind::InvalidInput, wrapped).kind(), ErrorKind::Environment);
    }

    #[test]
    fn peek_reaches_inside_markers() {
        let error = mark(ErrorKind::InvalidInput, anyhow::anyhow!("root"));
        let as_cause: &(dyn core::error::Error + 'static) = &error;
        assert_eq!(peek(as_cause).map(ToString::to_string), Some("root".to_owned()));
        assert!(peek(&std::io::Error::other("plain")).is_none());
    }

    #[test]
    fn codes_are_stable() {
        let kinds = [
            ErrorKind::InvalidInvocation,
            ErrorKind::InvalidInput,
            ErrorKind::SymbolResolution,
            ErrorKind::FatalWarnings,
            ErrorKind::UnsupportedFeature,
            ErrorKind::Environment,
            ErrorKind::InternalInvariant,
            ErrorKind::Cancelled,
        ];
        let codes = kinds.map(ErrorKind::code);
        assert_eq!(
            codes,
            [
                "invalid-invocation",
                "invalid-input",
                "symbol-resolution",
                "fatal-warnings",
                "unsupported-feature",
                "environment",
                "internal-invariant",
                "cancelled"
            ]
        );
    }
}
