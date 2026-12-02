//! Building and inspecting Bald's categorized errors.
//!
//! The error type itself, [`Error`] with its [`ErrorKind`], lives in the small
//! `bald-error-core` crate that Bald's linker crates expose. Implementation
//! crates may continue to use `anyhow` for inexpensive context chains.
//! Operations exposed across a subsystem boundary attach one of these
//! categories so callers do not have to classify human-readable messages.

mod bytes;
pub mod implementation;

use bald_error_core::{Error, ErrorKind, Result};
use std::fmt;

/// Construct an error with a byte-preserving user message.
#[cold]
pub fn message_bytes(kind: ErrorKind, prefix: &str, message: &[u8]) -> Error {
    bytes::message_bytes(kind, prefix, message)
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
    /// recognize it with [`caused_by`] rather than by its wording.
    #[cold]
    pub fn from_cause(kind: ErrorKind, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        let message = cause.to_string();
        Self { kind, offset: None, message, source: Some(anyhow::Error::new(cause)) }
    }

    /// A symbol-resolution diagnostic: an undefined, duplicate or conflicting
    /// symbol in otherwise valid input.
    #[cold]
    pub fn resolution(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::SymbolResolution, message)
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
        Self::new(ErrorKind::InvalidInput, message)
    }
}

impl From<&str> for Diagnostic {
    fn from(message: &str) -> Self {
        Self::new(ErrorKind::InvalidInput, message)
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
        // Display above represents the first error in `source`; continue at
        // its cause so alternate formatting does not print it twice. Code
        // searching for a typed cause looks inside with `inner`.
        let source: &(dyn std::error::Error + 'static) = self.source.as_ref()?.as_ref();
        source.source()
    }
}

/// Exact CLI text for byte diagnostics, preserving ordinary context text;
/// `None` for errors without a byte message, which format as usual.
#[cold]
pub fn display_bytes(error: &Error) -> Option<Vec<u8>> {
    bytes::display_bytes(error)
}

/// Print a CLI failure, restoring native path bytes and preserving silent failures.
#[cold]
pub fn report_as(name: &str, color: bool, error: &Error) {
    use std::io::Write;
    bald_env::isolated::recover_for_error();
    if bald_env::isolated::active() {
        let bytes = display_bytes(error).unwrap_or_else(|| format!("{error:#}").into_bytes());
        if bald_env::isolated::record(error.kind().code(), &bald_input_file_name::restore(&bytes)).is_ok() {
            return;
        }
    }
    if already_reported(error) {
        return;
    }
    let kind = kind(error);
    let bytes = display_bytes(error).unwrap_or_else(|| format!("{error:#}").into_bytes());
    if bytes.is_empty() {
        return;
    }
    let mut stderr = std::io::stderr().lock();
    if color {
        let _ = write!(stderr, "{name}: \x1b[1;31merror[{}]:\x1b[0m ", kind.code());
    } else {
        let _ = write!(stderr, "{name}: error[{}]: ", kind.code());
    }
    let _ = stderr.write_all(&bald_input_file_name::restore(&bytes));
    let _ = writeln!(stderr);
}

impl From<Error> for Diagnostic {
    fn from(error: Error) -> Self {
        let kind = error.kind();
        let message = error.to_string();
        Self { kind, offset: None, message, source: Some(error.into_anyhow()) }
    }
}

/// Return the stable category attached to a boundary error.
#[inline]
pub fn kind(error: &Error) -> ErrorKind {
    error.kind()
}

/// Whether a typed `E` is anywhere in `error`'s chain.
#[cold]
pub fn caused_by<E: std::error::Error + 'static>(error: &Error) -> bool {
    let error: &(dyn std::error::Error + 'static) = error;
    bald_error_core::peek(error).is_some_and(chain_has::<E>)
}

/// Whether `source`'s chain holds an `E`, looking inside the wrappers whose
/// `source()` skips the error they wrap.
fn chain_has<E: std::error::Error + 'static>(source: &anyhow::Error) -> bool {
    source.chain().any(|cause| cause.is::<E>() || inner(cause).is_some_and(chain_has::<E>))
}

/// The chain inside a marker or a [`Diagnostic`], whose `source()` skips its
/// first error.
fn inner<'a>(cause: &'a (dyn std::error::Error + 'static)) -> Option<&'a anyhow::Error> {
    bald_error_core::peek(cause).or_else(|| cause.downcast_ref::<Diagnostic>()?.source.as_ref())
}

/// Return the structured subsystem diagnostic retained by this boundary, when
/// the producer supplied one.
#[cfg(test)]
fn diagnostic(error: &Error) -> Option<&Diagnostic> {
    fn find(source: &anyhow::Error) -> Option<&Diagnostic> {
        source.chain().find_map(|cause| {
            cause.downcast_ref::<Diagnostic>().or_else(|| bald_error_core::peek(cause).and_then(find))
        })
    }
    let error: &(dyn std::error::Error + 'static) = error;
    bald_error_core::peek(error).and_then(find)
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
    let kind = category_in(&source).unwrap_or_else(|| {
        if source.chain().any(|cause| cause.downcast_ref::<std::io::Error>().is_some()) {
            ErrorKind::Environment
        } else {
            default_kind
        }
    });
    bald_error_core::mark(kind, source)
}

/// The first category in `source`'s chain: a boundary marker or a
/// [`Diagnostic`]'s own kind.
fn category_in(source: &anyhow::Error) -> Option<ErrorKind> {
    source.chain().find_map(|cause| {
        bald_error_core::marker_kind(cause).or_else(|| cause.downcast_ref::<Diagnostic>().map(Diagnostic::kind))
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

/// Attach a symbol-resolution marker inside an `anyhow` implementation chain:
/// well-formed inputs whose symbols are undefined, duplicated or conflicting.
#[cold]
pub fn resolution(message: impl Into<String>) -> anyhow::Error {
    self::message(ErrorKind::SymbolResolution, message).into_anyhow()
}

const FATAL_WARNINGS: &str = "warnings were treated as errors";

/// A link that failed only because `--fatal-warnings` made its warnings
/// errors. GNU ld and lld print nothing more, so the CLI prints nothing.
#[cold]
pub fn fatal_warnings() -> Error {
    message(ErrorKind::FatalWarnings, FATAL_WARNINGS)
}

/// Whether `error` is [`fatal_warnings`], whose warnings were its report.
#[cold]
pub fn already_reported(error: &Error) -> bool {
    error.kind() == ErrorKind::FatalWarnings && error.to_string() == FATAL_WARNINGS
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
        self.map_err(|error| {
            bald_error_core::mark(ErrorKind::InternalInvariant, error.into().context(context)).into_anyhow()
        })
    }

    #[inline]
    fn with_internal_context<C, F>(self, context: F) -> anyhow::Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
        F: FnOnce() -> C,
    {
        self.map_err(|error| {
            bald_error_core::mark(ErrorKind::InternalInvariant, error.into().context(context())).into_anyhow()
        })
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
            Err::<(), _>(inner).context("cannot relocate input.o").with_kind(ErrorKind::InvalidInput).unwrap_err();

        assert_eq!(kind(&error), ErrorKind::UnsupportedFeature);
        assert_eq!(kind(&error).code(), "unsupported-feature");
        assert_eq!(format!("{error:#}"), "cannot relocate input.o: unknown relocation");
    }

    #[test]
    fn context_added_after_into_anyhow_survives_alternate_display() {
        let error = Err::<(), _>(super::internal("missing section"))
            .context("while placing .text")
            .with_kind(ErrorKind::InvalidInput)
            .unwrap_err();
        assert_eq!(kind(&error), ErrorKind::InternalInvariant);
        assert_eq!(error.to_string(), "while placing .text");
        assert_eq!(format!("{error:#}"), "while placing .text: missing section");

        let inner = message(ErrorKind::UnsupportedFeature, "inner").into_anyhow().context("middle").context("outer");
        let error = super::categorize(ErrorKind::InvalidInput, inner);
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

        let kind = ErrorKind::InvalidInput;
        let direct = super::categorize(kind, Cause);
        let boundary = Err::<(), _>(Cause).context("outer").with_kind(kind).unwrap_err();
        let diagnostic = super::categorize(kind, Diagnostic::from_cause(kind, Cause));
        let nested = Err::<(), _>(direct.into_anyhow()).context("again").with_kind(kind).unwrap_err();
        let typed = Err::<(), _>(super::categorize(kind, Cause)).context("typed").with_kind(kind).unwrap_err();
        for error in [boundary, diagnostic, nested, typed] {
            assert!(super::caused_by::<Cause>(&error), "{error:#}");
            assert!(!super::caused_by::<std::io::Error>(&error), "{error:#}");
        }
        assert!(super::caused_by::<Cause>(&super::categorize(kind, Cause)));
    }

    #[test]
    fn a_diagnostic_source_prints_once() {
        let kind = ErrorKind::InvalidInput;
        let error = super::categorize(kind, Diagnostic::from_cause(kind, std::io::Error::other("cause")));
        assert_eq!(format!("{error:#}"), "cause");
        let error = super::categorize(kind, Diagnostic::from(message(kind, "inner")).context("include"));
        assert_eq!(format!("{error:#}"), "include: inner");
        let wrapped = anyhow::Error::new(Diagnostic::from(message(kind, "inner"))).context("outer");
        assert_eq!(format!("{:#}", super::categorize(kind, wrapped)), "outer: inner");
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
        let error = Err::<(), _>(anyhow::anyhow!("bad ELF header")).with_kind(ErrorKind::InvalidInput).unwrap_err();

        assert_eq!(kind(&error), ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "bad ELF header");
    }

    #[test]
    fn implementation_marker_overrides_boundary_default() {
        let error =
            Err::<(), _>(super::internal("missing output section")).with_kind(ErrorKind::InvalidInput).unwrap_err();

        assert_eq!(kind(&error), ErrorKind::InternalInvariant);
    }

    #[test]
    fn structured_diagnostic_survives_boundary_with_its_location() {
        let source = Diagnostic::at(ErrorKind::UnsupportedFeature, 17, "unsupported directive");
        let error = Err::<(), _>(source).with_kind(ErrorKind::InvalidInput).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::UnsupportedFeature);
        let retained = diagnostic(&error).expect("structured diagnostic");
        assert_eq!(retained.offset(), Some(17));
        assert_eq!(retained.message(), "unsupported directive");
    }

    #[test]
    fn invocation_marker_overrides_input_default() {
        let error =
            Err::<(), _>(invalid_invocation("bad linker script")).with_kind(ErrorKind::InvalidInput).unwrap_err();
        assert_eq!(kind(&error), ErrorKind::InvalidInvocation);
    }

    #[test]
    fn invariant_context_marks_options_and_preserves_result_sources() {
        let missing = Option::<()>::None.internal_context("missing phase value").unwrap_err();
        let missing = Err::<(), _>(missing).with_kind(ErrorKind::InvalidInput).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::InternalInvariant);

        let source = std::io::Error::other("source detail");
        let failed = Err::<(), _>(source).internal_context("invariant operation failed").unwrap_err();
        let failed = Err::<(), _>(failed).with_kind(ErrorKind::InvalidInput).unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::InternalInvariant);
        assert_eq!(format!("{failed:#}"), "invariant operation failed: source detail");
    }
}
