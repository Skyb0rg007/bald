#![cfg(target_os = "linux")]
//! `--section-start` of an orphan read-only section, below or above the
//! default layout, leaves `_edata`, `__bss_start` and `_end` bounding
//! `.bss`, as in GNU ld 2.44.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};

#[test]
fn bss_boundary_symbols_ignore_a_relocated_orphan() {
    if !elf_x86_64_host() || !have(&["as"]) || !gnu_ld().is_file() {
        eprintln!("skipping: needs as and GNU ld 2.44 on an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    t.write(
        "m.s",
        ".globl _start\n.text\n_start: ret\n.section myset,\"a\"\n.long 0\n.data\ny: .long 0\n.bss\nx: .zero 64\n\
         .data\n.quad _end, _edata, __bss_start\n",
    );
    t.tool("as", &["m.s", "-o", "m.o"]);
    for address in ["0x200000", "0x800000", "0x2000000"] {
        for linker in [gnu_ld(), t.bald("ld.bfd")] {
            let start = format!("--section-start=myset={address}");
            t.link_ok(&linker, &["m.o", &start]);
            let image = Image::read(&t.path("out"));
            let what = format!("{address} {}", linker.display());
            assert_eq!(image.symbol("_edata"), image.symbol("__bss_start"), "{what}");
            assert!(image.symbol("_end") >= image.symbol("x") + 64, "{what}");
            assert!(image.symbol("_end") < 0x800000, "{what}");
        }
    }
}
