//! Test-only process crash at a chosen prefix of a real MAP_SHARED store.
use bald_env::MappedCommitTest;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) fn before_store(kind: &str, offset: usize, field: &mut [u8], bytes: &[u8]) {
    static MODE: OnceLock<MappedCommitTest> = OnceLock::new();
    static STEP: AtomicUsize = AtomicUsize::new(0);
    let mode = MODE.get_or_init(bald_env::mapped_commit_test);
    if matches!(mode, MappedCommitTest::Off) {
        return;
    }
    let step = STEP.fetch_add(1, Ordering::Relaxed);
    eprintln!("mapped-store {kind} {offset} {}", bytes.len());
    if matches!(mode, MappedCommitTest::Trace)
        && kind == "field"
        && bytes.len() == 8
        && field.iter().zip(bytes).filter(|(old, new)| old != new).take(2).count() == 2
    {
        eprintln!("splittable-field {step}");
    }
    if let MappedCommitTest::Cut { step: target, prefix } = *mode
        && step == target
    {
        eprintln!("mapped-cut {field:02x?} {bytes:02x?}");
        field[..prefix].copy_from_slice(&bytes[..prefix]);
        #[cfg(target_os = "linux")]
        // SAFETY: _exit takes only an exit status and skips process cleanup.
        unsafe {
            libc::_exit(86)
        }
        #[cfg(not(target_os = "linux"))]
        std::process::exit(86);
    }
}
