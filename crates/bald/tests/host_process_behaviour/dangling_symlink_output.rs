#![cfg(target_os = "linux")]
//! An output path that is a dangling symbolic link: a Mach-O link through
//! it succeeds, and treats the link the same with and without a cache.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;

#[test]
fn macho_output_through_a_dangling_symlink_is_written_alike_with_and_without_a_cache() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let ld64 = t.bald("ld64.lld");
    let obj = t.obj_for("main", "x86_64-apple-darwin", &[], ".globl _main\n_main: ret\n");
    let args = ["-static", "-e", "_main", "-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", &obj];
    let mut expected = None;
    for cache in [false, true] {
        for stale in ["out", "missing"] {
            let _ = std::fs::remove_file(t.path(stale));
        }
        std::os::unix::fs::symlink("missing", t.path("out")).unwrap();
        let result = t.link_to(&ld64, "out", &args, cache);
        assert!(result.status.success(), "cache={cache}: {}", String::from_utf8_lossy(&result.stderr));
        let symlink = t.path("out").symlink_metadata().unwrap().file_type().is_symlink();
        assert_eq!(symlink, *expected.get_or_insert(symlink), "cache={cache}");
        assert_eq!(&std::fs::read(t.path("out")).unwrap()[..4], b"\xcf\xfa\xed\xfe", "cache={cache}");
    }
}
