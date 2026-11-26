#![cfg(target_os = "linux")]
//! A writable executable `.text.*` input keeps `.text` ahead of `.data` in
//! LLD's default AArch64 layout, in LLD and bald's ld.lld.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};

#[test]
fn rwx_text_input_stays_before_data() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let source = ".section .text.patch,\"awx\",@progbits\n.globl _start\n_start: nop\n.data\n.quad 7\n";
    let obj = t.obj_for("rwx", "aarch64-linux-gnu", &[], source);
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_ok(&linker, &[&obj]);
        let image = Image::read(&t.path("out"));
        assert!(image.expect(".text").addr < image.expect(".data").addr, "{}", linker.display());
    }
}
