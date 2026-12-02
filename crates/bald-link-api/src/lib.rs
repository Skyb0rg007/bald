use std::ffi::{OsStr, OsString};
use std::num::NonZeroUsize;

/// Host controls, separate from linker arguments. Defaults retain automatic
/// worker sizing and the frontend's normal command-line conventions, and
/// link in the calling process.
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
    /// When setting a worker ceiling, use an executable that supports the
    /// isolated link requests sent by this library version.
    #[must_use]
    pub fn with_isolated_linker(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.isolated_linker = Some(path.into());
        self
    }

    pub fn isolated_linker(&self) -> Option<&std::path::Path> {
        self.isolated_linker.as_deref()
    }

    /// For an argument-based link, use this name as the linker's `argv[0]`. It
    /// selects command-line conventions: `lld-link` takes `/`-style options,
    /// `ld.lld` LLD's GNU grammar, `wasm-ld` wasm-ld's. Only the file name
    /// counts, without any `.exe`, and as in LLD a dash-separated component
    /// also selects one, as in `aarch64-linux-gnu-ld.lld` or
    /// `x86_64-apple-darwin-ld`. A name with no convention of its own keeps
    /// the frontend's normal ones.
    ///
    /// Outside Unix an isolated link cannot set `argv[0]`, so the name must be
    /// the isolated linker's own file name; otherwise the link fails with
    /// `ErrorKind::UnsupportedFeature`.
    #[must_use]
    pub fn with_program(mut self, program: impl Into<OsString>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Cap this call's worker widths, including explicit `--threads` choices.
    /// Concurrent calls have independent budgets; there is no global scheduler.
    #[must_use]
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
