//! Address, alignment and load-address queries of empty output sections,
//! and the location counter after them, compared with GNU ld 2.44 and LLD.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use std::collections::BTreeMap;

const SCRIPTS: [&str; 6] = [
    "SECTIONS { . = 0x20001; .text : { *(.text) } .e ALIGN(4096) : { } .data ALIGN(8) : { *(.data) } end = .; }",
    "SECTIONS { . = 0x20000; .text : { *(.text) } .e : ALIGN(64) { mark = .; } a = ALIGNOF(.e); .data : { *(.data) } end = .; }",
    "SECTIONS { . = 0x20000; .text : { *(.text) } .e : ALIGN(64) { } a = ALIGNOF(.e); }",
    "SECTIONS { . = 0x20000; .text : { *(.text) } .e : AT(0x1234) { } a = LOADADDR(.e); .data : { *(.data) } end = .; }",
    "SECTIONS { . = 0x20000; .text : { *(.text) } .e ALIGN(4096) : { mark = .; } .data : { *(.data) } end = .; }",
    "MEMORY { ROM (rx) : ORIGIN = 0x10000, LENGTH = 64K RAM (rw) : ORIGIN = 0x30000, LENGTH = 64K } \
     SECTIONS { .text : { *(.text) } > ROM .e : { *(.absent) } > RAM AT> ROM a = ADDR(.e); .data : { *(.data) } > RAM end = .; }",
];

#[test]
fn empty_section_queries_and_the_counter_after_them_match_the_references() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs GNU ld 2.44 on an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj("empty", ".text\n.globl _start\n_start: ret\n.data\n.long 7\n");
    let [gnu, lld, bald_gnu, bald_lld] = t.gnu_lld_and_bald();
    for script in SCRIPTS {
        t.write("empty.ld", script);
        let observe = |linkers: &AsmLinks| -> BTreeMap<String, u64> {
            let symbols = Image::read(&linkers.path("out")).symbols();
            symbols.into_iter().filter(|(name, _)| ["a", "end", "mark"].contains(&name.as_str())).collect()
        };
        for pair in [[gnu.clone(), bald_gnu.clone()], [lld.clone(), bald_lld.clone()]] {
            t.agree(&pair, &["-T", "empty.ld", &object], observe);
        }
    }
}
