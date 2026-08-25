use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Warnings issued so far. `--fatal-warnings` turns a non-zero count into a
/// failed link, which only works if every warning goes through one place.
static WARNINGS: AtomicU64 = AtomicU64::new(0);
static QUIET: AtomicBool = AtomicBool::new(false);

/// Report something the link survived. Prefer this over `eprintln!`: a
/// warning nobody counted cannot be made fatal.
pub fn warn(what: std::fmt::Arguments) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    WARNINGS.fetch_add(1, Ordering::Relaxed);
    eprintln!("bald: warning: {what}");
}

/// `-w`/`--no-warnings`: stop displaying and counting warnings.
pub fn silence_warnings() {
    QUIET.store(true, Ordering::Relaxed);
}

/// How many warnings the link has issued.
pub fn warnings() -> u64 {
    WARNINGS.load(Ordering::Relaxed)
}

/// `--error-limit`: how many messages of a list to print before saying how
/// many more there were. Zero means all of them, as it does in lld.
static ERROR_LIMIT: AtomicU64 = AtomicU64::new(20);

pub fn set_error_limit(limit: usize) {
    ERROR_LIMIT.store(limit as u64, Ordering::Relaxed);
}

/// Trim a list of diagnostics to the limit, adding the line that says what
/// was left out.
pub fn apply_error_limit(mut messages: Vec<String>) -> Vec<String> {
    let limit = ERROR_LIMIT.load(Ordering::Relaxed) as usize;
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
