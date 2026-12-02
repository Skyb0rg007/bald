#![cfg(target_os = "linux")]
//! An input reached through a symbolic link of another name is still the
//! output file: the link is refused and the input keeps its bytes, for ELF
//! and PE, with and without a cache, whether or not the link would resolve.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;

#[test]
fn symlinked_input_named_as_output_survives_the_refusal() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let bald = t.bald("ld.bfd");
    for (target, flags) in
        [("x86_64-linux-gnu", &[][..]), ("x86_64-w64-windows-gnu", &["-m", "i386pep", "--entry=_start"][..])]
    {
        for source in [".globl _start\n_start: ret\n", ".globl _start\n_start: call missing\n"] {
            for cache in [false, true] {
                let object = t.obj_for("input", target, &[], source);
                let original = std::fs::read(t.path(&object)).unwrap();
                let _ = std::fs::remove_file(t.path("alias.o"));
                std::os::unix::fs::symlink(&object, t.path("alias.o")).unwrap();
                let output = t.link_to(&bald, &object, &[flags, &["alias.o"]].concat(), cache);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let what = (target, source, cache);
                assert!(!output.status.success(), "{what:?}");
                assert!(stderr.contains("same as output file"), "{what:?}: {stderr}");
                assert_eq!(std::fs::read(t.path(&object)).unwrap(), original, "{what:?}");
            }
        }
    }
}
