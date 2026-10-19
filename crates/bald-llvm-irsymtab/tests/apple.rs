use bald_llvm_irsymtab::{apple_producer, producer_major, target_triple};

#[test]
fn apple_arm64_bitcode_requires_the_apple_backend() {
    // Apple clang 17 (clang-1700.4.4.1), -target arm64-apple-macosx26.0.0
    // -flto -c: this module carries probe-stack="__chkstk_darwin", whose
    // lowering is absent from upstream LLVM even in newer numbered releases.
    let bytes = include_bytes!("fixtures/apple-arm64-probe-stack.bc");
    assert!(apple_producer(bytes));
    assert_eq!(producer_major(bytes), None);
    assert_eq!(
        target_triple(bytes),
        Some(b"arm64-apple-macosx26.0.0".as_slice())
    );
}
