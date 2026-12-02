//! `-z start-stop-gc` is LLD's default and not GNU ld's, and the last of
//! `-z start-stop-gc` / `-z nostart-stop-gc` wins.

use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;

/// An independently rooted section supplies valid markers in LLD mode too.
#[test]
fn start_stop_gc_defaults_follow_the_personality_and_the_last_option() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let markers = t.obj(
        "markers",
        ".text\n.globl _start\n_start: lea __start_items(%rip),%rax\n\
         lea __stop_items(%rip),%rax\nret\n.section items,\"a\"\n.quad 17\n",
    );
    for (personality, flags, live) in [
        ("ld.lld", &[][..], false),
        ("ld.lld", &["-z", "nostart-stop-gc"], true),
        ("ld.bfd", &[], true),
        ("ld.bfd", &["-z", "start-stop-gc"], false),
        ("ld.lld", &["-z", "start-stop-gc", "-z", "nostart-stop-gc"], true),
        ("ld.lld", &["-z", "nostart-stop-gc", "-z", "start-stop-gc"], false),
    ] {
        let out = t.link_to(&t.bald(personality), "image", &[&["--gc-sections", &markers], flags].concat(), false);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), live, "{personality} {flags:?}: {stderr}");
        if live {
            assert!(readelf_stdout(&["-SW"], &t.path("image")).contains("items"), "{personality} {flags:?}");
        } else {
            assert!(stderr.contains("__start_items"), "{personality} {flags:?}: {stderr}");
        }
    }
    let kept = t.obj(
        "kept",
        ".text\n.globl _start\n_start: lea __start_items(%rip),%rax\nret\n\
         .section items,\"a\"\n.globl keep\nkeep: .quad 17\n",
    );
    t.link_to_ok(&t.bald("ld.lld"), "image", &["--gc-sections", "-u", "keep", &kept], false);
}
