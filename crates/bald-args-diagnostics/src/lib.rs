use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// Resolve the last diagnostic color setting before the positional separator.
pub fn requested_color(args: &[&str]) -> bool {
    color_from(args.iter().copied().take_while(|arg| *arg != "--"))
}

/// Resolve early error color using the selected frontend's operand grammar.
/// Scan only through the last candidate and do no grammar work without one.
pub fn color_with_operands(args: &[&str], separate_value: impl Fn(&str) -> bool) -> bool {
    let end = args.iter().rposition(|arg| is_color_option(arg)).map_or(0, |at| at + 1);
    let mut at = 0;
    color_from(std::iter::from_fn(|| {
        let arg = *args[..end].get(at)?;
        if arg == "--" {
            at = end;
            return None;
        }
        at += 1 + usize::from(separate_value(arg));
        Some(arg)
    }))
}

enum Color {
    Always,
    Never,
    Auto,
}
#[inline]
fn color_setting(arg: &str) -> Option<Color> {
    match arg {
        "--color-diagnostics" | "-color-diagnostics" | "--color-diagnostics=always" | "-color-diagnostics=always" => {
            Some(Color::Always)
        }
        "--no-color-diagnostics"
        | "-no-color-diagnostics"
        | "--color-diagnostics=never"
        | "-color-diagnostics=never" => Some(Color::Never),
        "--color-diagnostics=auto" | "-color-diagnostics=auto" => Some(Color::Auto),
        _ => None,
    }
}

/// Recognize settings before consulting a command's operand grammar.
#[inline]
pub fn is_color_option(arg: &str) -> bool {
    color_setting(arg).is_some()
}

/// Resolve color from option tokens supplied by the selected grammar.
pub fn color_from<'a>(args: impl Iterator<Item = &'a str>) -> bool {
    match args.filter_map(color_setting).last() {
        Some(Color::Always) => true,
        Some(Color::Auto) => std::io::IsTerminal::is_terminal(&std::io::stderr()),
        Some(Color::Never) | None => false,
    }
}

/// Per-link warning and diagnostic policy.
pub struct Diagnostics {
    warnings: AtomicU64,
    fatal_warning_baseline: AtomicU64,
    /// lld's `--fatal-warnings` (`/WX`): warnings are reported as errors.
    fatal: AtomicBool,
    recoverable_errors: AtomicBool,
    retained: Mutex<Option<Vec<String>>>,
    color: AtomicBool,
    quiet: AtomicBool,
    // Bit 0 enables demangling; bit 1 selects LLVM rather than GNU spelling.
    name_style: AtomicU8,
    error_limit: AtomicUsize,
    /// `--warn-backrefs`, and the `--warn-backrefs-exclude` globs.
    backrefs: AtomicBool,
    backrefs_exclude: Mutex<Vec<String>>,
}

/// GNU force_make_executable lets a completed ELF link publish even after fatal warnings.
pub fn warnings_block_output(fatal: bool, count: u64, gnu_force_output: bool) -> bool {
    fatal && count != 0 && !gnu_force_output
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            warnings: AtomicU64::new(0),
            fatal_warning_baseline: AtomicU64::new(0),
            fatal: AtomicBool::new(false),
            recoverable_errors: AtomicBool::new(false),
            retained: Mutex::new(None),
            color: AtomicBool::new(false),
            quiet: AtomicBool::new(false),
            // ld and mold demangle symbol names in diagnostics by default.
            name_style: AtomicU8::new(1),
            error_limit: AtomicUsize::new(20),
            backrefs: AtomicBool::new(false),
            backrefs_exclude: Mutex::new(Vec::new()),
        }
    }
}

impl Diagnostics {
    /// Report something the link survived. `--fatal-warnings` relies on every
    /// warning going through this value.
    pub fn warn(&self, what: std::fmt::Arguments<'_>) {
        self.emit(what, true);
    }

    /// GNU's retained error is suppressible, but is not a fatal-warning input.
    pub fn recovered_error(&self, what: std::fmt::Arguments<'_>) {
        self.emit(what, false);
    }

    pub fn replay_warning(&self, text: &str) {
        if let Some(text) = text.strip_prefix(RECOVERED_ERROR) {
            self.recovered_error(format_args!("{text}"));
        } else {
            self.warn(format_args!("{text}"));
        }
    }

    #[cold]
    fn emit(&self, what: std::fmt::Arguments<'_>, warning: bool) {
        if self.quiet.load(Ordering::Relaxed) {
            return;
        }
        if warning {
            self.warnings.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut retained) = self.retained.lock()
            && let Some(messages) = retained.as_mut()
        {
            messages.push(if warning { what.to_string() } else { format!("{RECOVERED_ERROR}{what}") });
        }
        // lld prints a warning `--fatal-warnings` made an error as one.
        let warning = warning && !self.fatal.load(Ordering::Relaxed);
        let prefix = match (warning, self.color.load(Ordering::Relaxed)) {
            (true, true) => "bald: \x1b[1;35mwarning:\x1b[0m ",
            (true, false) => "bald: warning: ",
            (false, true) => "bald: \x1b[1;31merror:\x1b[0m ",
            (false, false) => "bald: error: ",
        };
        // Input labels carry native names in their link-internal encoding.
        let text = format!("{prefix}{what}\n");
        let text = bald_input_file_name::restore(text.as_bytes());
        let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), &text);
    }

    /// Retain warnings for replay by a successful incremental link.
    pub fn retain_warnings(&self) {
        *self.retained.lock().unwrap() = Some(Vec::new());
    }

    pub fn take_retained_warnings(&self) -> Vec<String> {
        self.retained.lock().unwrap().take().unwrap_or_default()
    }

    pub fn set_color(&self, enabled: bool) {
        self.color.store(enabled, Ordering::Relaxed);
    }

    /// `-w`/`--no-warnings`: stop displaying and counting warnings.
    pub fn silence(&self) {
        self.quiet.store(true, Ordering::Relaxed);
    }

    /// ld64's fatal-warning policy takes precedence over its quiet switch.
    pub fn resume_warnings(&self) {
        self.quiet.store(false, Ordering::Relaxed);
    }

    /// Whether `-w`/`--no-warnings` silenced warnings.
    pub fn silenced(&self) -> bool {
        self.quiet.load(Ordering::Relaxed)
    }

    /// `--demangle` / `--no-demangle`.
    pub fn set_demangle(&self, enabled: bool) {
        let style = self.name_style.load(Ordering::Relaxed);
        self.name_style.store((style & !1) | u8::from(enabled), Ordering::Relaxed);
    }

    pub fn demangles(&self) -> bool {
        self.name_style.load(Ordering::Relaxed) & 1 != 0
    }

    /// Configure the frontend before diagnostic-producing workers start.
    pub fn set_lld(&self, lld: bool) {
        let style = self.name_style.load(Ordering::Relaxed);
        self.name_style.store((style & !2) | (u8::from(lld) << 1), Ordering::Relaxed);
    }

    /// A symbol name as a diagnostic should show it.
    pub fn symbol<'a>(&self, name: &'a [u8]) -> std::borrow::Cow<'a, str> {
        let style = self.name_style.load(Ordering::Relaxed);
        symbol_name(name, style & 1 != 0, style & 2 != 0)
    }

    /// GNU enables fatal warnings from this point in the command line.
    /// ld.lld's `--fatal-warnings` and lld-link's `/WX`: report each warning
    /// as an error, as lld does; GNU ld keeps calling them warnings.
    pub fn report_warnings_as_errors(&self) {
        self.fatal.store(true, Ordering::Relaxed);
    }

    pub fn warnings_are_errors(&self) -> bool {
        self.fatal.load(Ordering::Relaxed)
    }

    pub fn begin_fatal_warnings(&self) {
        self.fatal_warning_baseline.store(self.warnings(), Ordering::Relaxed);
    }

    pub fn fatal_warnings(&self) -> u64 {
        self.warnings().saturating_sub(self.fatal_warning_baseline.load(Ordering::Relaxed))
    }

    pub fn allow_recovered_errors(&self) {
        self.recoverable_errors.store(true, Ordering::Relaxed);
    }

    pub fn recovering_errors(&self) -> bool {
        self.recoverable_errors.load(Ordering::Relaxed)
    }

    pub fn warnings(&self) -> u64 {
        self.warnings.load(Ordering::Relaxed)
    }

    /// `--warn-backrefs` / `--no-warn-backrefs`.
    pub fn set_warn_backrefs(&self, enabled: bool) {
        self.backrefs.store(enabled, Ordering::Relaxed);
    }

    /// `--warn-backrefs-exclude=<glob>`.
    pub fn exclude_backrefs(&self, glob: &str) {
        if let Ok(mut globs) = self.backrefs_exclude.lock() {
            globs.push(glob.to_string());
        }
    }

    /// Every `--warn-backrefs-exclude` glob, whether or not reporting is on.
    pub fn backrefs_exclude_globs(&self) -> Vec<String> {
        self.backrefs_exclude.lock().map(|globs| globs.clone()).unwrap_or_default()
    }

    /// The globs naming members not to report, under `--warn-backrefs`.
    pub fn backrefs_exclude(&self) -> Option<Vec<String>> {
        let globs = self.backrefs_exclude.lock().ok()?;
        self.backrefs.load(Ordering::Relaxed).then(|| globs.clone())
    }

    /// Zero means all messages, as it does in lld.
    pub fn set_error_limit(&self, limit: usize) {
        self.error_limit.store(limit, Ordering::Relaxed);
    }

    /// Trim a list of diagnostics to the configured limit, adding the line
    /// that says what was left out.
    pub fn apply_error_limit(&self, mut messages: Vec<String>) -> Vec<String> {
        let limit = self.error_limit.load(Ordering::Relaxed);
        if limit == 0 || messages.len() <= limit {
            return messages;
        }
        let dropped = messages.len() - limit;
        messages.truncate(limit);
        messages.push(format!("too many errors emitted, stopping now (use --error-limit=0 to see all {dropped} more)"));
        messages
    }
}

/// Render a symbol using its frontend's GNU or LLVM demangling policy.
/// Names that do not parse, and names under `--no-demangle`, stay literal.
pub fn symbol_name(name: &[u8], demangle: bool, lld: bool) -> std::borrow::Cow<'_, str> {
    if demangle && let Some(text) = if lld { bald_demangle::llvm(name) } else { bald_demangle::gnu(name) } {
        return std::borrow::Cow::Owned(text);
    }
    String::from_utf8_lossy(name)
}

/// What a symbol-resolution error reports, for the policies that treat
/// some kinds as recoverable (`--noinhibit-exec`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResolveErrorKind {
    Other,
    /// A symbol defined more than once.
    Duplicate,
    /// A thread-local definition or reference meets a non-thread-local one.
    TlsMismatch,
}

/// A symbol-resolution error. Errors order by message, so reports are
/// stable however shards produced them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolveError {
    pub message: String,
    pub kind: ResolveErrorKind,
}
impl ResolveError {
    pub fn new(kind: ResolveErrorKind, message: String) -> Self {
        Self { message, kind }
    }
    pub fn other(message: String) -> Self {
        Self::new(ResolveErrorKind::Other, message)
    }
}

/// A duplicate has already retained its first definition; only severity varies.
#[cold]
pub fn report_duplicate(warnings: Option<&Diagnostics>, errors: &mut Vec<ResolveError>, message: String, lld: bool) {
    if let Some(diagnostics) = warnings {
        if lld {
            diagnostics.warn(format_args!("{message}"));
        } else {
            diagnostics.recovered_error(format_args!("{message}"));
        }
    } else {
        errors.push(ResolveError::new(ResolveErrorKind::Duplicate, message));
    }
}

// Stored only inside the existing private warning envelope, never a disk path.
const RECOVERED_ERROR: &str = "\0bald-recovered-error\0";
