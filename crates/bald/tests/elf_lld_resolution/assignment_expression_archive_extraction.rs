#![cfg(target_os = "linux")]
//! An assignment `x = s` that names an archive symbol extracts the first
//! archive defining `s` under bald's ld.lld, whether `--defsym` or a script
//! after the archives makes it.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

#[test]
fn assignment_expressions_take_the_first_archive_definition() {
    if !have(&["clang", "ar"]) {
        return;
    }
    let t = AsmLinks::new();
    let lld = t.bald("ld.lld");
    let main = t.obj("main", ".globl _start\n_start: ret\n");
    for value in [7, 9] {
        let member = t.obj(&format!("m{value}"), &format!(".data\n.globl s\ns: .quad {value}\n"));
        t.archive(&format!("lib{value}"), &[&member]);
    }
    t.write("expr.ld", "x = s;");
    for (archives, expected) in [(["lib7.a", "lib9.a"], 7u64), (["lib9.a", "lib7.a"], 9)] {
        for assignment in ["--defsym=x=s", "expr.ld"] {
            t.link_ok(&lld, &[&main, archives[0], archives[1], assignment]);
            let image = Image::read(&t.path("out"));
            let x = image.symbol("x");
            assert_eq!(x, image.symbol("s"), "{archives:?} {assignment}");
            assert_eq!(image.bytes_at(x, 8), expected.to_le_bytes(), "{archives:?} {assignment}");
        }
    }
}
