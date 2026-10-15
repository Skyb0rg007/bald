//! Invocation ownership and format frontend capabilities.

use bald_elf_estimate::{InputEstimate, PrimedSizes};
use bald_error::ErrorKind;
use bald_pool_policy::AutomaticRoute;

/// A failed link: the error to report and the status to exit with.
pub struct CliFailure {
    error: bald_error::Error,
    exit_code: i32,
    color: bool,
    /// A line printed after the error, once.
    note: Option<&'static str>,
}

impl CliFailure {
    pub fn new(error: bald_error::Error) -> Self {
        Self {
            error,
            exit_code: 1,
            color: false,
            note: None,
        }
    }

    pub fn categorized(kind: ErrorKind, error: impl Into<anyhow::Error>, exit_code: i32) -> Self {
        Self::new(bald_error::categorize(kind, error)).with_exit_code(exit_code)
    }

    pub fn with_exit_code(self, exit_code: i32) -> Self {
        Self { exit_code, ..self }
    }

    pub fn error(&self) -> &bald_error::Error {
        &self.error
    }

    pub fn exit_code(&self) -> i32 {
        self.exit_code
    }

    pub fn with_color(self, color: bool) -> Self {
        Self { color, ..self }
    }

    /// Add `note` after the error.
    pub fn with_note(self, note: &'static str) -> Self {
        Self {
            note: Some(note),
            ..self
        }
    }

    /// Print the error to stderr, as the command line reports it.
    pub fn report(&self) {
        report_error(self.color, &self.error);
        if let Some(note) = self.note {
            if self.color {
                eprintln!("bald: \x1b[1;36mnote:\x1b[0m {note}");
            } else {
                eprintln!("bald: note: {note}");
            }
        }
    }
}

impl From<bald_error::Error> for CliFailure {
    fn from(error: bald_error::Error) -> Self {
        Self::new(error)
    }
}

/// The process a link runs in.
#[derive(Clone, Copy)]
pub struct Invocation<'program> {
    one_shot: bool,
    start: std::time::Instant,
    program: Option<&'program std::ffi::OsStr>,
}

impl<'program> Invocation<'program> {
    /// Supply the original executable name retained by the argument loader.
    pub fn with_program(self, program: Option<&'program std::ffi::OsStr>) -> Self {
        Self { program, ..self }
    }

    pub fn program(self) -> Option<&'program std::ffi::OsStr> {
        self.program
    }

    pub fn is_one_shot(self) -> bool {
        self.one_shot
    }

    pub fn start(self) -> std::time::Instant {
        self.start
    }

    /// The `bald` executable, whose process exists for this one link
    /// (started at `start`): it may fork (`--fork`), set process-wide memory
    /// and CPU placement policy, leave its storage and worker pools to
    /// process exit, and end with a quick exit (`Completion`).
    pub fn one_shot_process(start: std::time::Instant) -> Self {
        Self {
            one_shot: true,
            start,
            program: None,
        }
    }

    /// One of any number of links in this process, concurrent or in turn:
    /// it never forks (`--fork` is ignored), sets no process-wide policy,
    /// and drops everything it built before `link` returns.
    pub fn embedded() -> Self {
        Self {
            one_shot: false,
            start: std::time::Instant::now(),
            program: None,
        }
    }
}

/// What a successful link leaves to its process.
#[derive(Default)]
pub struct Completion {
    #[cfg(target_os = "linux")]
    pub quick_exit: Option<QuickExit>,
}

/// A one-shot `--quick-exit` link: its storage, its worker count, and the
/// read-only input ranges to discard with the arenas at exit.
pub type QuickExit = (bald_input_storage::LinkStorage, usize, Vec<(usize, usize)>);

fn report_error(color: bool, error: &bald_error::Error) {
    let kind = bald_error::kind(error);
    if color {
        eprintln!("bald: \x1b[1;31merror[{}]:\x1b[0m {error:#}", kind.code());
    } else {
        eprintln!("bald: error[{}]: {error:#}", kind.code());
    }
}

/// Invocation-level values used by worker-sizing decisions.
#[derive(Clone, Copy)]
pub struct LinkRuntime<'a> {
    pub workers: bald_env::WorkerConfig,
    pub riscv64: bool,
    /// Input sizes the invocation priced up front, if it did.
    pub primed_sizes: Option<&'a PrimedSizes>,
}

/// Decisions made before a format driver takes ownership of execution.
#[derive(Clone, Copy)]
pub struct LinkExecution<'a> {
    pub runtime: LinkRuntime<'a>,
    pub layout_tuning: bald_layout_options::Tuning,
    pub defer_pool: bool,
    pub input_estimate: Option<InputEstimate>,
    pub automatic_route: Option<AutomaticRoute>,
}

/// The capabilities a format frontend needs for one link.
pub struct LinkRequest<'arg, 'link, 'call> {
    pub input_context: &'call bald_input_load::InputContext<'link>,
    pub diagnostics: &'call bald_args_diagnostics::Diagnostics,
    pub output_transaction: &'call bald_output_io::OutputTransaction,
    pub args: &'call bald_args_types::Args<'arg>,
    pub timer: &'call mut bald_timing::Timer,
    pub input_format: bald_input_format::InputFormat,
    pub pe_route: Option<bald_pool_policy::PeRoute>,
    pub execution: LinkExecution<'call>,
    pub cache_commit: bald_input_cache_state::CacheCommit<'link>,
}

/// A callable format frontend; the invocation runtime owns shared setup.
pub trait NativeBackend: Sync {
    fn link<'arg: 'link, 'link>(
        &self,
        request: LinkRequest<'arg, 'link, '_>,
    ) -> bald_error::Result<()>;
}
