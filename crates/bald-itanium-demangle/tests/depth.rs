use bald_itanium_demangle::{demangle, demangle_llvm};

fn nested(depth: usize) -> Vec<u8> {
    format!("_ZN1BI{}i{}E1gEv", "1AI".repeat(depth), "E".repeat(depth)).into_bytes()
}

#[test]
fn deep_templates_match_libibertys_complete_spelling() {
    for depth in [120, 127, 128, 250, 500] {
        let expected = format!("B<{}int>{}::g()", "A<".repeat(depth), " >".repeat(depth));
        assert_eq!(
            demangle(&nested(depth)).as_deref(),
            Some(expected.as_str()),
            "depth {depth}"
        );
        assert!(
            demangle_llvm(&nested(depth)).is_some(),
            "LLVM depth {depth}"
        );
    }
}

#[test]
fn deep_retry_is_safe_on_a_small_worker_stack_and_still_bounded() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            assert!(demangle(&nested(250)).is_some());
            assert!(demangle(&nested(10_000)).is_none());
        })
        .unwrap()
        .join()
        .unwrap();
}
