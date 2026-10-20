//! Options shared by Bald's synchronous embedded linker frontends.

use std::ffi::{OsStr, OsString};
use std::num::NonZeroUsize;

/// Host controls, separate from linker arguments. Defaults retain automatic
/// worker sizing and the frontend's normal command-line conventions.
#[derive(Clone, Debug, Default)]
pub struct LinkOptions {
    program: Option<OsString>,
    max_threads: Option<NonZeroUsize>,
    isolated_linker: Option<std::path::PathBuf>,
}

impl LinkOptions {
    /// Run this invocation in a dedicated Bald executable. Required for GNU
    /// LTO plugins, whose fatal callbacks and runtime globals are process-owned.
    /// Supply the appropriate standalone frontend, or the universal `bald`.
    pub fn with_isolated_linker(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.isolated_linker = Some(path.into());
        self
    }

    pub fn isolated_linker(&self) -> Option<&std::path::Path> {
        self.isolated_linker.as_deref()
    }

    /// Select invocation conventions, for example `lld-link` or `ld.lld`.
    pub fn with_program(mut self, program: impl Into<OsString>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Cap this call's worker widths, including explicit `--threads` choices.
    /// Concurrent calls have independent budgets; there is no global scheduler.
    pub fn with_max_threads(mut self, maximum: NonZeroUsize) -> Self {
        self.max_threads = Some(maximum);
        self
    }

    pub fn program(&self) -> Option<&OsStr> {
        self.program.as_deref()
    }

    pub fn max_threads(&self) -> Option<NonZeroUsize> {
        self.max_threads
    }
}
