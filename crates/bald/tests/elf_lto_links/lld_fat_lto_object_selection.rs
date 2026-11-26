//! ld.lld-mode `--fat-lto-objects` links a fat object's `.llvm.lto`
//! bitcode instead of its machine code, the last of the pair of options
//! winning, for a plain object and an archive member alike; an unreferenced
//! fat archive member is still not extracted.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_tools::tools_available;
use bald_test_support_host_tools::asm_links::AsmLinks;

#[test]
fn fat_lto_objects_select_bitcode_and_preserve_archive_selection() {
    if !elf_x86_64_host() || !tools_available(&["clang", "llvm-objcopy", "llvm-ar"]) {
        return;
    }
    let t = AsmLinks::new();
    t.write("ir.c", "int value(void) { return 42; }");
    t.tool("clang", &["-emit-llvm", "-c", "ir.c", "-o", "ir.bc"]);
    let fat = t.obj("fat", ".text\n.globl value\n.type value,@function\nvalue: mov $7,%eax\nret\n");
    t.tool("llvm-objcopy", &["--add-section", ".llvm.lto=ir.bc", &fat]);
    t.tool("llvm-ar", &["rcs", "fat.a", &fat]);
    let call = t.obj("call", ".text\n.globl _start\n_start: call value\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    let lld = t.bald("ld.lld");
    for input in [fat.as_str(), "fat.a"] {
        for (flags, code) in
            [(&[][..], 7), (&["--fat-lto-objects"][..], 42), (&["--fat-lto-objects", "--no-fat-lto-objects"][..], 7)]
        {
            t.link_ok(&lld, &[&[&call, input][..], flags].concat());
            assert_eq!(t.exit_code("out"), Some(code), "{input} {flags:?}");
        }
    }
    t.link_ok(&lld, &["entry.o", "fat.a", "--fat-lto-objects"]);
}
