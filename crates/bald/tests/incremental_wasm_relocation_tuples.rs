//! Independent 64-bit relocation addends cannot cancel in the patch proof.
use bald_test_support_incremental::{compile_asm, fixture, fresh_equal, link};

#[test]
fn paired_wasm64_addend_edits_are_not_transplanted() {
    let temp = fixture();
    let dir = temp.path();
    let args = [
        "--wasm",
        "-mwasm64",
        "--no-entry",
        "--threads=1",
        "--stats",
        "--incremental",
        "--export=run",
        "edit.o",
    ];
    // These distinct pairs collided in the old multiply-xor fingerprint.
    for (a, b) in [
        (1i64, 2i64),
        (81985529216486895, -8579784930418972955),
        (1, 2),
    ] {
        compile_asm(
            dir,
            "wasm64",
            "edit",
            &format!(
                ".text\n.globl run\n.functype run () -> (i64)\nrun:\n.functype run () -> (i64)\ni64.const datum{a:+}\ni64.const datum{b:+}\ni64.add\nend_function\n.section .data.datum,\"\",@\n.globl datum\ndatum:\n.int64 42\n.size datum,8\n"
            ),
        );
        link(dir, &args, false);
        fresh_equal(dir, &args);
        assert!(link(dir, &args, false).contains("null-link:"));
    }
}
