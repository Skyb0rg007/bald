#![cfg(target_os = "linux")]
//! A GNU-personality AArch64 PIE (`aarch64-linux-gnu-ld`) whose script
//! places `*(*.data)` and `*(.rela*)`: inputs keep their order and offsets in
//! `.data` around the dynamic relocations `-z notext` needs.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

#[test]
fn script_data_inputs_keep_their_order_next_to_dynamic_relocations() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let a = t.obj_for(
        "a",
        "aarch64-linux-gnu",
        &[],
        ".text\n.globl _start\n_start: nop\n.section .a.data,\"aw\"\nA: .quad _start\n.section .b.data,\"aw\"\nB: .quad 7\n",
    );
    let c = t.obj_for("c", "aarch64-linux-gnu", &[], ".section .c.data,\"aw\"\nC: .quad 9\n");
    t.write("s.ld", "SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(*.data) } .rela.dyn : { *(.rela*) } }");
    let args = ["-pie", "--no-dynamic-linker", "-z", "notext", "-T", "s.ld", &a, &c];
    t.link_ok(&t.bald("aarch64-linux-gnu-ld.bfd"), &args);
    let image = Image::read(&t.path("out"));
    let base = image.symbol("A");
    assert_eq!(["A", "B", "C"].map(|name| image.symbol(name) - base), [0, 8, 40]);
    assert_eq!(base, image.expect(".data").addr);
}
