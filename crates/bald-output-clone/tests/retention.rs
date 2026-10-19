#[test]
fn missing_executor_keeps_recording_on_the_caller_after_retention() {
    let caller = std::thread::current().id();
    let retained = std::sync::atomic::AtomicBool::new(false);
    let result = bald_output_clone::cleanup::with_retention(
        None,
        || retained.store(true, std::sync::atomic::Ordering::SeqCst),
        || {
            assert_eq!(std::thread::current().id(), caller);
            assert!(retained.load(std::sync::atomic::Ordering::SeqCst));
            42
        },
    );
    assert_eq!(result, 42);
}

#[test]
#[cfg(target_os = "macos")]
fn retention_and_recording_use_the_provided_executor_and_both_finish() {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .thread_name(|i| format!("bald-retention-test-{i}"))
        .build()
        .unwrap();
    let retained = std::sync::atomic::AtomicBool::new(false);
    let check = || {
        assert!(
            std::thread::current()
                .name()
                .unwrap()
                .starts_with("bald-retention-test-")
        )
    };
    let result = bald_output_clone::cleanup::with_retention(
        Some(&pool),
        || {
            check();
            retained.store(true, std::sync::atomic::Ordering::SeqCst);
        },
        || {
            check();
            73
        },
    );
    assert_eq!(result, 73);
    assert!(retained.load(std::sync::atomic::Ordering::SeqCst));
}
