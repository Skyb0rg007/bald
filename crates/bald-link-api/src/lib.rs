use std::ffi::{OsStr, OsString};
use std::num::NonZeroUsize;

/// Host controls shared by the linker libraries. By default, links use
/// automatic worker sizing and run in the calling process.
#[derive(Clone, Debug, Default)]
pub struct ProcessLinkOptions {
    max_threads: Option<NonZeroUsize>,
    isolated_linker: Option<std::path::PathBuf>,
}

impl ProcessLinkOptions {
    /// Run this invocation in a dedicated Bald executable. Required for GNU
    /// LTO plugins, whose fatal callbacks and runtime globals are process-owned.
    /// Supply the appropriate standalone frontend, or the universal `bald`.
    /// Use an executable that supports this library's isolated link requests.
    #[must_use]
    pub fn with_isolated_linker(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.isolated_linker = Some(path.into());
        self
    }

    pub fn isolated_linker(&self) -> Option<&std::path::Path> {
        self.isolated_linker.as_deref()
    }

    /// Cap this call's worker widths, including explicit `--threads` choices.
    /// Concurrent calls have independent budgets; there is no global scheduler.
    #[must_use]
    pub fn with_max_threads(mut self, maximum: NonZeroUsize) -> Self {
        self.max_threads = Some(maximum);
        self
    }

    pub fn max_threads(&self) -> Option<NonZeroUsize> {
        self.max_threads
    }
}

/// Host controls for an argument-based native link. The default driver is
/// the format's standalone Bald frontend.
#[derive(Clone, Debug, Default)]
pub struct LinkOptions {
    host: ProcessLinkOptions,
    program: Option<OsString>,
}

impl LinkOptions {
    /// Run the link in a compatible Bald executable. GNU LTO plugins require isolation.
    #[must_use]
    pub fn with_isolated_linker(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.host = self.host.with_isolated_linker(path);
        self
    }

    pub fn isolated_linker(&self) -> Option<&std::path::Path> {
        self.host.isolated_linker()
    }

    /// Cap this link's worker count, including an explicit `--threads` choice.
    #[must_use]
    pub fn with_max_threads(mut self, maximum: NonZeroUsize) -> Self {
        self.host = self.host.with_max_threads(maximum);
        self
    }

    pub fn max_threads(&self) -> Option<NonZeroUsize> {
        self.host.max_threads()
    }

    /// Select driver conventions by a compatible linker name, such as `ld.bfd`,
    /// `ld.lld`, `ld64.lld`, or `lld-link`, or by a target-prefixed driver name.
    #[must_use]
    pub fn with_program(mut self, program: impl Into<OsString>) -> Self {
        self.program = Some(program.into());
        self
    }

    pub fn program(&self) -> Option<&OsStr> {
        self.program.as_deref()
    }

    #[doc(hidden)]
    pub fn host(&self) -> &ProcessLinkOptions {
        &self.host
    }
}
