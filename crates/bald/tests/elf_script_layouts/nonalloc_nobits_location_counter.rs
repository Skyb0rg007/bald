//! A NOBITS input in a non-allocated (`INFO`, `COPY`, `OVERLAY`) output
//! section does not move the location counter of the sections after it,
//! unless allocated inputs share that output section.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

#[test]
fn nonalloc_nobits_section_preserves_the_counter() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let bald = t.bald("ld.bfd");
    let object = t.obj(
        "nobits",
        ".globl _start\n.text\n_start: .byte 0xa1\n.section .nl,\"aw\",@nobits\n.zero 32\n.data\n.long 0x7e675849\n",
    );
    for kind in ["INFO", "COPY", "OVERLAY"] {
        for address in ["", "0x100000"] {
            t.write(
                "script.ld",
                &format!("SECTIONS {{ .text 0x1000 : {{ *(.text) }} .x {address} ({kind}) : {{ *(.nl) }} .data : {{ *(.data) }} }}"),
            );
            for raw in [false, true] {
                let mut args = vec!["-T", "script.ld", &object];
                if raw {
                    args.push("--oformat=binary");
                }
                t.link_ok(&bald, &args);
                let what = (kind, address, raw);
                if raw {
                    assert_eq!(std::fs::read(t.path("out")).unwrap(), [0xa1, 0x49, 0x58, 0x67, 0x7e], "{what:?}");
                } else {
                    assert_eq!(Image::read(&t.path("out")).expect(".data").addr, 0x1001, "{what:?}");
                }
            }
        }
    }
}

#[test]
fn mixed_inputs_still_advance_the_counter() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let bald = t.bald("ld.bfd");
    let object = t.obj(
        "mixed",
        ".globl _start\n.text\n_start:ret\n.section .nl,\"aw\",@nobits\n.zero 32\n.data\n.long 42\n\
         .section .tail,\"aw\"\n.byte 7\n",
    );
    for order in ["*(.nl) *(.data)", "*(.data) *(.nl)"] {
        t.write(
            "mixed.ld",
            &format!(
                "SECTIONS {{ .text 0x1000 : {{ *(.text) }} .x 0x2000 (INFO) : {{ {order} }} .tail : {{ *(.tail) }} }}"
            ),
        );
        t.link_ok(&bald, &["-T", "mixed.ld", &object]);
        assert_eq!(Image::read(&t.path("out")).expect(".tail").addr, 0x2024, "{order}");
    }
}
