//! A TLS output section may share VMAs with another section, but its load
//! address is still checked for overlap. The reference LLD accepts every
//! layout here.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};

#[test]
fn tls_vma_overlap_keeps_lma_overlap_checks() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj(
        "tls",
        ".globl _start\n.text\n_start:ret\n.section .x1,\"aw\"\n.long 5\n.section .tl,\"awT\",@progbits\n.long 6\n",
    );
    for start in ["0x50000", "0x50002"] {
        for lma in ["0x60000", "0x50000"] {
            t.write(
                "script.ld",
                &format!(
                    "SECTIONS {{ .text 0x10000 : {{ *(.text) }} .x 0x50000 : {{ *(.x1) }} .y {start} : AT({lma}) {{ *(.tl) }} }}"
                ),
            );
            for (linker, reference) in [(t.bald("ld.lld"), false), (reference_lld_path(Flavor::LdLld), true)] {
                let output = t.link(&linker, &["-T", "script.ld", &object]);
                let expected = lma == "0x60000" || reference;
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(output.status.success(), expected, "{start} {lma} {}: {stderr}", linker.display());
            }
        }
    }
}
