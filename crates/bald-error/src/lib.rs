//! Stable error categories for Bald's public operation boundaries.
//!
//! Implementation crates may continue to use `anyhow` for inexpensive context
//! chains. Operations exposed across a subsystem boundary attach one of these
//! categories so callers do not have to classify human-readable messages.

mod bytes;
pub mod implementation;

/// Construct an error with a byte-preserving user message.
#[cold]
pub fn message_bytes(kind: ErrorKind, prefix: &str, message: &[u8]) -> Error {
    bytes::message_bytes(kind, prefix, message)
}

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

/// A structured failure produced inside a subsystem before it crosses a
/// public operation boundary.
///
/// Unlike a bare `String`, this retains the category and, for parsers, the
/// source byte offset that produced the diagnostic. An underlying boundary
/// error can also be retained intact—for example when a linker-script
/// `INCLUDE` loader reports an environmental failure.
pub struct Diagnostic {
    kind: ErrorKind,
    offset: Option<usize>,
    message: String,
    source: Option<anyhow::Error>,
}

impl Diagnostic {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, offset: None, message: message.into(), source: None }
    }

    /// A diagnostic whose message is `cause`'s, retained so callers can
    /// recognize it with [`Error::caused_by`] rather than by its wording.
    #[cold]
    pub fn from_cause(kind: ErrorKind, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        let message = cause.to_string();
        Self { kind, offset: None, message, source: Some(anyhow::Error::new(cause)) }
    }

    pub fn at(kind: ErrorKind, offset: usize, message: impl Into<String>) -> Self {
        Self { kind, offset: Some(offset), message: message.into(), source: None }
    }

    const fn kind(&self) -> ErrorKind {
        self.kind
    }

    #[cfg(test)]
    const fn offset(&self) -> Option<usize> {
        self.offset
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// Attach the parser's current source position when the producer did not
    /// already identify a more precise location.
    pub fn at_if_missing(mut self, offset: usize) -> Self {
        if self.offset.is_none() {
            self.offset = Some(offset);
        }
        self
    }

    /// Add subsystem context without discarding a retained source chain.
    pub fn context(mut self, context: impl fmt::Display) -> Self {
        let context = context.to_string();
        if let Some(source) = self.source.take() {
            self.source = Some(source.context(context));
            self.message = self.source.as_ref().map(ToString::to_string).unwrap_or_default();
        } else {
            self.message = format!("{context}: {}", self.message);
        }
        self
    }
}

impl From<String> for Diagnostic {
    fn from(message: String) -> Self {
        Self::new(ErrorKind::MalformedInput, message)
    }
}

impl From<&str> for Diagnostic {
    fn from(message: &str) -> Self {
        Self::new(ErrorKind::MalformedInput, message)
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(source) = &self.source {
            fmt::Display::fmt(source, formatter)
        } else {
            formatter.write_str(&self.message)
        }
    }
}

impl fmt::Debug for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Diagnostic")
            .field("kind", &self.kind)
            .field("offset", &self.offset)
            .field("message", &self.message)
            .field("source", &self.source)
            .finish()
    }
}

impl std::error::Error for Diagnostic {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| source.as_ref())
    }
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

impl std::error::Error for Categorized {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // Display above represents the first error in `source`; continue at
        // its cause so alternate formatting retains the rest of the chain
        // without printing that first message twice.
        let source: &(dyn std::error::Error + 'static) = self.source.as_ref();
        source.source()
    }
}

/// A failure that is guaranteed to carry a stable [`ErrorKind`].
///
/// The inner `anyhow` chain remains available for inexpensive implementation
/// context. The field is private so an uncategorized chain cannot cross a
/// typed operation boundary. The transparent representation keeps this the
/// same size and ABI shape as `anyhow::Error`.
#[repr(transparent)]
pub struct Error(anyhow::Error);

impl Error {
    #[inline]
    pub fn kind(&self) -> ErrorKind {
        category_in(&self.0).expect("crate::Error must contain a category")
    }

    /// Whether a typed `E` is anywhere in this error's chain.
    #[cold]
    pub fn caused_by<E: std::error::Error + 'static>(&self) -> bool {
        chain_has::<E>(&self.0)
    }

    /// Recover the implementation context chain.
    ///
    /// This is intended for code that must add more `anyhow` context before
    /// crossing another typed boundary. That boundary preserves this error's
    /// category.
    #[inline]
    pub fn into_anyhow(self) -> anyhow::Error {
        self.0
    }
}

impl From<Error> for Diagnostic {
    fn from(error: Error) -> Self {
        let kind = error.kind();
        let message = error.to_string();
        Self { kind, offset: None, message, source: Some(error.into_anyhow()) }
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
            let outermost: &(dyn std::error::Error + 'static) = self.0.as_ref();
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

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // Display represents the first error in the inner chain. Expose its
        // cause—not the first error itself—when an implementation temporarily
        // wraps this boundary error in more `anyhow` context.
        let source: &(dyn std::error::Error + 'static) = self.0.as_ref();
        source.source()
    }
}

/// An operation result whose error is guaranteed to carry a stable category.
pub type Result<T> = std::result::Result<T, Error>;

/// Return the stable category attached to a boundary error.
#[inline]
pub fn kind(error: &Error) -> ErrorKind {
    error.kind()
}

/// Return the structured subsystem diagnostic retained by this boundary, when
/// the producer supplied one.
#[inline]
#[cfg(test)]
fn diagnostic(error: &Error) -> Option<&Diagnostic> {
    error.0.chain().find_map(|cause| cause.downcast_ref::<Diagnostic>())
}

/// Categorize an existing context chain.
///
/// A category attached by a lower-level boundary takes precedence. Plain I/O
/// errors are recognized automatically; otherwise `default_kind` describes
/// the operation being wrapped.
#[cold]
pub fn categorize(default_kind: ErrorKind, source: impl Into<anyhow::Error>) -> Error {
    categorize_anyhow(default_kind, source.into())
}

#[cold]
fn categorize_anyhow(default_kind: ErrorKind, source: anyhow::Error) -> Error {
    if category_in(&source).is_some() {
        return Error(source);
    }
    let kind = if source.chain().any(|cause| cause.downcast_ref::<std::io::Error>().is_some()) {
        ErrorKind::Environment
    } else {
        default_kind
    };
    mark_anyhow(kind, source)
}

fn mark_anyhow(kind: ErrorKind, source: anyhow::Error) -> Error {
    if category_in(&source).is_some() {
        return Error(source);
    }
    Error(anyhow::Error::new(Categorized { kind, source }))
}

/// Whether `source`'s chain holds an `E`, looking inside the markers whose
/// `source()` skips the error they wrap (see `Categorized` and `Error`).
fn chain_has<E: std::error::Error + 'static>(source: &anyhow::Error) -> bool {
    source.chain().any(|cause| {
        cause.is::<E>()
            || cause.downcast_ref::<Categorized>().is_some_and(|error| chain_has::<E>(&error.source))
            || cause.downcast_ref::<Error>().is_some_and(|error| chain_has::<E>(&error.0))
    })
}

fn category_in(source: &anyhow::Error) -> Option<ErrorKind> {
    source.chain().find_map(|cause| {
        cause
            .downcast_ref::<Categorized>()
            .map(|error| error.kind)
            .or_else(|| cause.downcast_ref::<Diagnostic>().map(Diagnostic::kind))
            .or_else(|| cause.downcast_ref::<Error>().map(Error::kind))
    })
}

/// Construct a categorized error from a human-readable message.
#[cold]
pub fn message(kind: ErrorKind, message: impl Into<String>) -> Error {
    message_string(kind, message.into())
}

#[cold]
fn message_string(kind: ErrorKind, message: String) -> Error {
    categorize_anyhow(kind, anyhow::Error::msg(message))
}

/// Attach an internal-invariant marker inside an `anyhow` implementation
/// chain. The next typed boundary will preserve this category.
#[cold]
pub fn internal(message: impl Into<String>) -> anyhow::Error {
    self::message(ErrorKind::InternalInvariant, message).into_anyhow()
}

/// Attach an invalid-invocation marker inside an `anyhow` implementation
/// chain. Use this for linker-script and option-policy failures that describe
/// the requested operation rather than malformed object bytes.
#[cold]
pub fn invalid_invocation(message: impl Into<String>) -> anyhow::Error {
    self::message(ErrorKind::InvalidInvocation, message).into_anyhow()
}

/// Attach an unsupported-feature marker inside an `anyhow` implementation
/// chain. The next typed boundary will preserve this category.
#[cold]
pub fn unsupported(message: impl Into<String>) -> anyhow::Error {
    self::message(ErrorKind::UnsupportedFeature, message).into_anyhow()
}

/// Mark a failed invariant check while preserving an existing error and its
/// context chain. `Option` uses the supplied context as the root error;
/// `Result` retains its original source below that context.
pub trait InternalErrorExt<T> {
    fn internal_context<C>(self, context: C) -> anyhow::Result<T>
    where
        C: fmt::Display + Send + Sync + 'static;

    fn with_internal_context<C, F>(self, context: F) -> anyhow::Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
        F: FnOnce() -> C;
}

impl<T> InternalErrorExt<T> for Option<T> {
    #[inline]
    fn internal_context<C>(self, context: C) -> anyhow::Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.ok_or_else(|| internal(context.to_string()))
    }

    #[inline]
    fn with_internal_context<C, F>(self, context: F) -> anyhow::Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
        F: FnOnce() -> C,
    {
        self.ok_or_else(|| internal(context().to_string()))
    }
}

impl<T, E> InternalErrorExt<T> for std::result::Result<T, E>
where
    E: Into<anyhow::Error>,
{
    #[inline]
    fn internal_context<C>(self, context: C) -> anyhow::Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.map_err(|error| mark_anyhow(ErrorKind::InternalInvariant, error.into().context(context)).into_anyhow())
    }

    #[inline]
    fn with_internal_context<C, F>(self, context: F) -> anyhow::Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
        F: FnOnce() -> C,
    {
        self.map_err(|error| mark_anyhow(ErrorKind::InternalInvariant, error.into().context(context())).into_anyhow())
    }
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
    use super::{
        Diagnostic, ErrorKind, InternalErrorExt as _, ResultExt as _, diagnostic, invalid_invocation, kind, message,
    };
    use anyhow::Context as _;

    #[test]
    fn inner_category_survives_context_and_outer_boundary() {
        let inner = message(ErrorKind::UnsupportedFeature, "unknown relocation");
        let error =
            Err::<(), _>(inner).context("cannot relocate input.o").with_kind(ErrorKind::MalformedInput).unwrap_err();

        assert_eq!(kind(&error), ErrorKind::UnsupportedFeature);
        assert_eq!(kind(&error).code(), "unsupported-feature");
        assert_eq!(format!("{error:#}"), "cannot relocate input.o: unknown relocation");
    }

    #[test]
    fn context_added_after_into_anyhow_survives_alternate_display() {
        let error = Err::<(), _>(super::internal("missing section"))
            .context("while placing .text")
            .with_kind(ErrorKind::MalformedInput)
            .unwrap_err();
        assert_eq!(kind(&error), ErrorKind::InternalInvariant);
        assert_eq!(error.to_string(), "while placing .text");
        assert_eq!(format!("{error:#}"), "while placing .text: missing section");

        let inner = message(ErrorKind::UnsupportedFeature, "inner").into_anyhow().context("middle").context("outer");
        let error = super::categorize(ErrorKind::MalformedInput, inner);
        assert_eq!(kind(&error), ErrorKind::UnsupportedFeature);
        assert_eq!(format!("{error:#}"), "outer: middle: inner");
    }

    #[test]
    fn caused_by_finds_a_cause_however_it_was_categorized() {
        #[derive(Debug)]
        struct Cause;
        impl std::fmt::Display for Cause {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("cause")
            }
        }
        impl std::error::Error for Cause {}

        let kind = ErrorKind::MalformedInput;
        let direct = super::categorize(kind, Cause);
        let boundary = Err::<(), _>(Cause).context("outer").with_kind(kind).unwrap_err();
        let diagnostic = super::categorize(kind, Diagnostic::from_cause(kind, Cause));
        let nested = Err::<(), _>(direct.into_anyhow()).context("again").with_kind(kind).unwrap_err();
        let typed = Err::<(), _>(super::categorize(kind, Cause)).context("typed").with_kind(kind).unwrap_err();
        for error in [boundary, diagnostic, nested, typed] {
            assert!(error.caused_by::<Cause>(), "{error:#}");
            assert!(!error.caused_by::<std::io::Error>(), "{error:#}");
        }
        assert!(super::categorize(kind, Cause).caused_by::<Cause>());
    }

    #[test]
    fn io_errors_are_environmental() {
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let error = Err::<(), _>(io).context("cannot open output").with_kind(ErrorKind::InternalInvariant).unwrap_err();

        assert_eq!(kind(&error), ErrorKind::Environment);
        assert_eq!(format!("{error:#}"), "cannot open output: denied");
    }

    #[test]
    fn boundary_default_classifies_plain_anyhow_errors() {
        let error = Err::<(), _>(anyhow::anyhow!("bad ELF header")).with_kind(ErrorKind::MalformedInput).unwrap_err();

        assert_eq!(kind(&error), ErrorKind::MalformedInput);
        assert_eq!(error.to_string(), "bad ELF header");
    }

    #[test]
    fn implementation_marker_overrides_boundary_default() {
        let error =
            Err::<(), _>(super::internal("missing output section")).with_kind(ErrorKind::MalformedInput).unwrap_err();

        assert_eq!(kind(&error), ErrorKind::InternalInvariant);
    }

    #[test]
    fn structured_diagnostic_survives_boundary_with_its_location() {
        let source = Diagnostic::at(ErrorKind::UnsupportedFeature, 17, "unsupported directive");
        let error = Err::<(), _>(source).with_kind(ErrorKind::MalformedInput).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::UnsupportedFeature);
        let retained = diagnostic(&error).expect("structured diagnostic");
        assert_eq!(retained.offset(), Some(17));
        assert_eq!(retained.message(), "unsupported directive");
    }

    #[test]
    fn invocation_marker_overrides_input_default() {
        let error =
            Err::<(), _>(invalid_invocation("bad linker script")).with_kind(ErrorKind::MalformedInput).unwrap_err();
        assert_eq!(kind(&error), ErrorKind::InvalidInvocation);
    }

    #[test]
    fn invariant_context_marks_options_and_preserves_result_sources() {
        let missing = Option::<()>::None.internal_context("missing phase value").unwrap_err();
        let missing = Err::<(), _>(missing).with_kind(ErrorKind::MalformedInput).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::InternalInvariant);

        let source = std::io::Error::other("source detail");
        let failed = Err::<(), _>(source).internal_context("invariant operation failed").unwrap_err();
        let failed = Err::<(), _>(failed).with_kind(ErrorKind::MalformedInput).unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::InternalInvariant);
        assert_eq!(format!("{failed:#}"), "invariant operation failed: source detail");
    }
}
