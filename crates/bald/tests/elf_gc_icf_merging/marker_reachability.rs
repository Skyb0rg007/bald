//! Marker GC follows reachability: unreachable marker cycles are no roots.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

#[test]
fn unreachable_marker_cycles_do_not_create_roots() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    for count in 1..=3 {
        let object = t.obj(
            "cycle",
            &format!(
                ".text\n.globl _start\n.weak __start_alpha\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n{}\
                 .section alpha,\"a\",@progbits\n.quad later\n\
                 .section .text.later,\"ax\",@progbits\nlater:ret\n.quad __start_beta,__start_beta\n\
                 .section beta,\"a\",@progbits\n.quad missing_definition\n",
                ".quad __start_alpha\n".repeat(count)
            ),
        );
        let flags = ["-flavor", "ld.bfd", "--gc-sections", "-z", "start-stop-gc", &object];
        t.incremental_pair(&t.bald("ld.bfd"), &flags, true);
        let image = Image::read(&t.path("out"));
        assert!(!image.has("alpha") && !image.has("beta"), "count={count}");
    }
}
