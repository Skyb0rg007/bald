//! RISC-V word arithmetic computes differences modulo the field width.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

#[test]
fn riscv_set32_sub32_pairs_at_high_addresses_survive_cached_edits() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    for target in ["riscv32-linux-gnu", "riscv64-linux-gnu"] {
        for personality in ["--personality=gnu", "--personality=lld"] {
            for high in [4u64, 8, 4] {
                let source = format!(
                    ".option norvc\n.text\n.globl _start,lo,hi\n_start:\nlo:\n{}hi:ret\n{}\
                     .data\n.globl field\nfield:.word 0\n\
                     .reloc field,R_RISCV_SET32,hi\n.reloc field,R_RISCV_SUB32,lo\n",
                    ".byte 0\n".repeat(high as usize),
                    ".byte 0\n".repeat(12 - high as usize)
                );
                let object = t.obj_for("labels", target, &[], &source);
                t.incremental_pair(&t.bald("bald"), &[personality, "-Ttext=0x80001000", &object], true);
                let image = Image::read(&t.path("out"));
                let what = format!("{target} {personality} high={high}");
                assert_eq!(image.symbol("hi") - image.symbol("lo"), high, "{what}");
                let field = image.bytes_at(image.symbol("field"), 4);
                assert_eq!(u64::from(u32::from_le_bytes(field.try_into().unwrap())), high, "{what}");
            }
        }
    }
}
