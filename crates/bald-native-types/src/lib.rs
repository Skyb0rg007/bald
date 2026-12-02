use bald_elf_estimate::{InputEstimate, PrimedSizes};
use bald_error_core::ErrorKind;
use bald_input_format::InputFormat;
use bald_pool_policy::AutomaticRoute;

/// A failed link: the error to report and the status to exit with.
pub struct CliFailure {
    error: bald_error_core::Error,
    exit_code: i32,
    color: Option<bool>,
    /// A line printed after the error, once.
    note: Option<&'static str>,
}

impl CliFailure {
    pub fn new(error: bald_error_core::Error) -> Self {
        Self { error, exit_code: 1, color: None, note: None }
    }

    pub fn categorized(kind: ErrorKind, error: impl Into<anyhow::Error>, exit_code: i32) -> Self {
        Self::new(bald_error::categorize(kind, error)).with_exit_code(exit_code)
    }

    fn with_exit_code(self, exit_code: i32) -> Self {
        Self { exit_code, ..self }
    }

    pub fn into_error(self) -> bald_error_core::Error {
        self.error
    }

    pub fn error(&self) -> &bald_error_core::Error {
        &self.error
    }

    pub fn exit_code(&self) -> i32 {
        self.exit_code
    }

    pub fn with_color(self, color: bool) -> Self {
        Self { color: Some(color), ..self }
    }

    /// Keep a detected frontend's policy when the caller supplied a fallback.
    pub fn with_default_color(self, color: bool) -> Self {
        Self { color: self.color.or(Some(color)), ..self }
    }

    pub fn with_note(self, note: &'static str) -> Self {
        Self { note: Some(note), ..self }
    }

    /// Print the error to stderr, as the command line reports it.
    pub fn report(&self) {
        self.report_as("bald");
    }

    /// Print a cold CLI failure under the selected frontend's name.
    pub fn report_as(&self, name: &str) {
        let color = self.color.unwrap_or(false);
        bald_error::report_as(name, color, &self.error);
        if let Some(note) = self.note {
            if color {
                eprintln!("{name}: \x1b[1;36mnote:\x1b[0m {note}");
            } else {
                eprintln!("{name}: note: {note}");
            }
        }
    }
}

impl From<bald_error_core::Error> for CliFailure {
    fn from(error: bald_error_core::Error) -> Self {
        Self::new(error)
    }
}

/// The process a link runs in.
#[derive(Clone, Copy)]
pub struct Invocation<'program> {
    one_shot: bool,
    maximum: Option<std::num::NonZeroUsize>,
    start: std::time::Instant,
    program: Option<&'program std::ffi::OsStr>,
    target: Option<InputFormat>,
}

impl<'program> Invocation<'program> {
    /// Supply the original executable name retained by the argument loader.
    pub fn with_program(self, program: Option<&'program std::ffi::OsStr>) -> Self {
        Self { program, ..self }
    }

    pub fn program(self) -> Option<&'program std::ffi::OsStr> {
        self.program
    }

    pub fn with_max_threads(self, maximum: Option<std::num::NonZeroUsize>) -> Self {
        Self { maximum, ..self }
    }

    pub fn max_threads(self) -> Option<std::num::NonZeroUsize> {
        self.maximum
    }

    pub fn with_target(self, target: Option<bald_env::isolated::Target>) -> Self {
        use bald_env::isolated::Target;
        let target = target.map(|format| match format {
            Target::Elf => InputFormat::Elf,
            Target::Macho => InputFormat::Macho,
            Target::Coff => InputFormat::Coff,
            Target::Wasm => InputFormat::Wasm,
        });
        Self { target, ..self }
    }

    pub fn target(self) -> Option<InputFormat> {
        self.target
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
        Self { one_shot: true, maximum: None, start, program: None, target: None }
    }

    /// One of any number of links in this process, concurrent or in turn:
    /// it never forks (`--fork` is ignored), sets no process-wide policy,
    /// and releases link-owned resources before returning. LLVM runtime images
    /// and their immutable backend-option registries may remain process-owned.
    pub fn embedded() -> Self {
        Self { one_shot: false, maximum: None, start: std::time::Instant::now(), program: None, target: None }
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
    pub args: &'call mut bald_args_types::Args<'arg>,
    pub timer: &'call mut bald_timing::Timer,
    pub input_format: bald_input_format::InputFormat,
    pub pe_route: Option<bald_pool_policy::PeRoute>,
    pub execution: LinkExecution<'call>,
    pub cache_commit: bald_input_cache_state::CacheCommit<'link>,
}

/// A callable format frontend; the invocation runtime owns shared setup.
pub trait NativeBackend: Sync {
    fn link<'arg: 'link, 'link>(&self, request: LinkRequest<'arg, 'link, '_>) -> bald_error_core::Result<()>;

    fn wasm(&self, _argv: &[&str], _invocation: Invocation, _probe: bool) -> Option<Result<Completion, CliFailure>> {
        None
    }

    fn wasm_help(&self, _invocation: Invocation) -> Option<&'static str> {
        None
    }
}

/// `--help` names the executable, says which formats it links and whose
/// options it takes besides the GNU ld options it lists.
pub fn help_for(text: String, target: Option<InputFormat>, name: Option<&str>) -> String {
    let Some(rest) = text.strip_prefix("bald — a fast ELF linker\n\nUSAGE: bald ") else {
        return text;
    };
    let (name, title) = match target {
        None => ("bald", "a fast linker for ELF, Mach-O, PE/COFF and WebAssembly"),
        Some(InputFormat::Elf) => (name.unwrap_or("bald-elf"), "a fast ELF linker"),
        Some(InputFormat::Macho) => ("bald-macho", "a fast Mach-O linker"),
        Some(InputFormat::Coff) => ("bald-pe", "a fast PE/COFF linker"),
        Some(InputFormat::Wasm) => ("bald-wasm", "a fast WebAssembly linker"),
    };
    let rest = rest.replace("/path/to/bald ", &format!("/path/to/{name} "));
    let rest = if target.is_none() {
        rest.replacen(
            "<input>...\n",
            "<input>...\n\nThe input format is detected automatically. Use ld64-style options for\nMach-O, lld-link-style options for PE/COFF, and wasm-ld-style options for\nWebAssembly.\n",
            1,
        )
    } else if target == Some(InputFormat::Elf) {
        rest.replace("(ld.bfd, ld.lld, ld64.lld, lld-link, wasm-ld)", "(ld.bfd, ld.lld)")
    } else {
        rest
    };
    format!("{name} — {title}\n\nUSAGE: {name} {rest}")
}

pub fn print_reply(
    text: String,
    target: Option<InputFormat>,
    wasm_help: Option<&str>,
    name: Option<&str>,
) -> Result<Completion, CliFailure> {
    let detailed = text.contains("\nOPTIONS:\n");
    let text = help_for(text, target, name);
    let mut stdout = std::io::stdout().lock();
    use std::io::Write as _;
    let mut write = || -> std::io::Result<()> {
        stdout.write_all(text.as_bytes())?;
        if detailed && let Some(help) = wasm_help {
            writeln!(stdout, "\nWebAssembly options:\n{help}")?;
        }
        Ok(())
    };
    write().map_err(|error| {
        CliFailure::categorized(
            ErrorKind::Environment,
            anyhow::Error::new(error).context("cannot write command output"),
            1,
        )
    })?;
    Ok(Completion::default())
}
