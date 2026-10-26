//! Entry-point callbacks for deferring and restoring initial allocator advice.

use std::sync::atomic::{AtomicBool, Ordering};

static DEFERRER: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();
static ADVISER: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();
static DEFERRED: std::sync::Once = std::sync::Once::new();
static ADVISED: std::sync::Once = std::sync::Once::new();
static RESTORE_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Install only from the entry point that owns the process allocator policy.
pub fn install_deferrer(deferrer: fn()) {
    let _ = DEFERRER.set(deferrer);
}

/// Install after the process callback successfully defers the initial advice.
pub fn install(adviser: fn()) {
    let _ = ADVISER.set(adviser);
}

/// A small fully priced link can defer advice before creating its worker pool.
pub fn defer() {
    if !RESTORE_REQUESTED.load(Ordering::Acquire)
        && let Some(deferrer) = DEFERRER.get()
    {
        DEFERRED.call_once(|| {
            deferrer();
            // A concurrent restoration request must also cover this deferral.
            if RESTORE_REQUESTED.load(Ordering::Acquire) {
                advise();
            }
        });
    }
}

/// Metadata-intensive work retains the original initial-arena backing policy.
pub fn advise() {
    RESTORE_REQUESTED.store(true, Ordering::Release);
    if let Some(adviser) = ADVISER.get() {
        ADVISED.call_once(adviser);
    }
}
