//! `--oformat=binary` bytes and the location counter after the image match
//! GNU ld 2.44 across section orders, load addresses, NOLOAD, overlays and
//! memory regions, fresh and retained.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};

#[test]
fn raw_binary_address_and_zero_fill_matrix() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let t = AsmLinks::new();
    let (gnu, bald) = (gnu_ld(), t.bald("ld.bfd"));
    let obj = t.obj(
        "raw",
        ".text\n.globl _start\n_start:.byte 0xa1\n.data\n.long 0x7e675849\n.bss\n.space 7\n\
         .section .after,\"a\"\n.byte 0xe5\n",
    );
    for body in [
        ". = 0x1000; .bss : { *(.bss) } .text : { *(.text) } .data : { *(.data) }",
        ". = 0x1000; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) }",
        ". = 0x1000; .text : { *(.text) *(.bss) } .data : { *(.data) }",
        ". = 0x1000; .text : { *(.text) } .data (NOLOAD) : { *(.data) } .after : { *(.after) }",
        ".text 0x4000 : AT(0x100) { *(.text) } .data 0x8000 : AT(0x108) { *(.data) }",
        ".text 0x4000 : AT(0x100) { *(.text) } .bss : { *(.bss) } .data 0x8000 : AT(0x110) { *(.data) }",
        "OVERLAY 0x4000 : AT(0x100) { .text { *(.text) } .data { *(.data) } }",
        ". = 0x1000; .text : { LONG(SIZEOF_HEADERS); *(.text) }",
    ] {
        t.write("raw.ld", &format!("SECTIONS {{ {body} after = .; .after : {{ *(.after) }} }}"));
        let images = [&gnu, &bald].map(|linker| {
            let raw = t.link_to_ok(linker, "raw", &["-T", "raw.ld", "--oformat=binary", &obj], false);
            t.link_to_ok(linker, "elf", &["-N", "-T", "raw.ld", &obj], false);
            (raw, Image::read(&t.path("elf")).symbol("after"))
        });
        assert!(images[0] == images[1], "{body}");
    }
    t.write(
        "regions.ld",
        "MEMORY { ROM (rx) : ORIGIN = 0x1000, LENGTH = 0x1000\n RAM (rw) : ORIGIN = 0x4000, LENGTH = 0x1000 }\n\
         SECTIONS { .text : { *(.text) } > ROM\n .data : { *(.data) } > RAM AT> ROM\n\
         .bss (NOLOAD) : { *(.bss) } > RAM\n .after : { *(.after) } > RAM AT> ROM }",
    );
    let [reference, candidate] =
        [&gnu, &bald].map(|linker| t.link_to_ok(linker, "raw", &["-T", "regions.ld", "--oformat=binary", &obj], false));
    assert!(candidate == reference, "memory regions");
    for byte in [17, 17, 29] {
        t.write(
            "regions.ld",
            &format!(
                "SECTIONS {{ .text 0x4000 : AT(0x100) {{ LONG(SIZEOF_HEADERS); BYTE({byte}); *(.text) }} \
                 .data 0x8000 : AT(0x110) {{ *(.data) }} }}"
            ),
        );
        let args = ["-T", "regions.ld", "--oformat=binary", &obj];
        let warm = t.link_to_ok(&bald, "retained.raw", &[&args[..], &["--stats"]].concat(), true);
        let fresh = t.link_to_ok(&bald, "fresh.raw", &args, false);
        let reference = t.link_to_ok(&gnu, "reference.raw", &args, false);
        assert!(warm == fresh, "BYTE({byte}): retained differs from fresh");
        assert!(warm == reference, "BYTE({byte}): retained differs from GNU ld");
    }
}
