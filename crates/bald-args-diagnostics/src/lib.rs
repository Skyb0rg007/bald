use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Per-link warning and diagnostic policy.
pub struct Diagnostics {
    warnings: AtomicU64,
    color: AtomicBool,
    quiet: AtomicBool,
    error_limit: AtomicUsize,
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            warnings: AtomicU64::new(0),
            color: AtomicBool::new(false),
            quiet: AtomicBool::new(false),
            error_limit: AtomicUsize::new(20),
        }
    }
}

impl Diagnostics {
    /// Report something the link survived. `--fatal-warnings` relies on every
    /// warning going through this value.
    pub fn warn(&self, what: std::fmt::Arguments<'_>) {
        if self.quiet.load(Ordering::Relaxed) {
            return;
        }
        self.warnings.fetch_add(1, Ordering::Relaxed);
        if self.color.load(Ordering::Relaxed) {
            eprintln!("bald: \x1b[1;35mwarning:\x1b[0m {what}");
        } else {
            eprintln!("bald: warning: {what}");
        }
    }

    pub fn set_color(&self, enabled: bool) {
        self.color.store(enabled, Ordering::Relaxed);
    }

    /// `-w`/`--no-warnings`: stop displaying and counting warnings.
    pub fn silence(&self) {
        self.quiet.store(true, Ordering::Relaxed);
    }

    pub fn warnings(&self) -> u64 {
        self.warnings.load(Ordering::Relaxed)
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
        messages.push(format!(
            "too many errors emitted, stopping now (use --error-limit=0 to see all {dropped} more)"
        ));
        messages
    }
}
