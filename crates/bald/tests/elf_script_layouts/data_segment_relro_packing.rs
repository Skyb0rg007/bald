#![cfg(target_os = "linux")]
//! GNU `DATA_SEGMENT_RELRO_END` backwards packing, explicit-padding rollback
//! and offset controls, compared with GNU ld 2.44 across thread counts and
//! warm caches.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use std::collections::BTreeMap;

type Layout = (Vec<u64>, BTreeMap<&'static str, (u64, u64, u64, Vec<u8>)>);

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs GNU ld 2.44 on an x86-64 Linux ELF host");
        return None;
    }
    Some(AsmLinks::new())
}

fn object(t: &AsmLinks, text_align: u32, data_align: u32, size: u32, extra: &str) {
    t.write(
        "in.s",
        &format!(
            ".text\n.balign {text_align}\n.globl _start\n_start: ret\n\
             .data\n.balign {data_align}\n.globl datum\ndatum: .fill {size},1,77\n\
             {extra}\n.section .note.GNU-stack,\"\",@progbits\n"
        ),
    );
    t.tool("as", &["in.s", "-o", "in.o"]);
}

fn layout(t: &AsmLinks) -> Layout {
    let image = Image::read(&t.path("out"));
    let symbols = image.symbols();
    let values = ["value", "_start", "datum"].map(|name| symbols[name]).to_vec();
    let sections = [".text", ".data", ".tail", ".tbss"]
        .into_iter()
        .filter(|name| image.has(name))
        .map(|name| {
            let s = image.expect(name);
            (name, (s.addr, s.size, s.align, image.contents(s).to_vec()))
        })
        .collect();
    (values, sections)
}

/// GNU ld's layout of `script`, which bald must match with each of
/// `threads` and, when `warm`, twice more with a warm cache.
fn compare(t: &AsmLinks, script: &str, threads: &[&str], warm: bool) {
    t.write("script.ld", script);
    let args = ["-T", "script.ld", "in.o"];
    t.link_ok(&gnu_ld(), &args);
    let expected = layout(t);
    let bald = t.bald("ld.bfd");
    for &threads in threads {
        t.link_ok(&bald, &[&[threads][..], &args].concat());
        assert_eq!(layout(t), expected, "{threads} {script}");
    }
    if warm {
        for _ in 0..2 {
            t.link_to_ok(&bald, "out", &[&["--threads=1"][..], &args].concat(), true);
            assert_eq!(layout(t), expected, "warm {script}");
        }
    }
}

#[test]
fn mixed_alignment_and_explicit_padding_pack_like_gnu() {
    let Some(t) = setup() else { return };
    for text in [1, 4, 16] {
        for data in [1, 8, 32] {
            for size in [1, 17] {
                object(&t, text, data, size, "");
                for gap in [0, 3] {
                    for tail in [0, 5] {
                        for (page, common) in [(3, 3), (24, 12), (4096, 4096), (6000, 4096)] {
                            // Both starts round to one page-sized boundary
                            // and give GNU ld identical layouts.
                            let dots: &[&str] = if page < 4096 { &["0x10003", "0x10013"] } else { &["0x10003"] };
                            // Thread counts do not change the layout; check
                            // four threads on one row of each page size.
                            let threads: &[&str] = if (text, data, size, gap, tail) == (16, 32, 17, 3, 5) {
                                &["--threads=1", "--threads=4"]
                            } else {
                                &["--threads=1"]
                            };
                            for dot in dots {
                                let script = format!(
                                    "SECTIONS {{ . = {dot}; . = DATA_SEGMENT_ALIGN({page},{common}); \
                                     value = .; .text : {{ *(.text) }} . += {gap}; \
                                     .data : {{ *(.data) }} . += {tail}; \
                                     . = DATA_SEGMENT_RELRO_END(0,.); . = DATA_SEGMENT_END(.); }}"
                                );
                                compare(&t, &script, threads, false);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn relro_offsets_fixed_addresses_and_tls_nobits_pack_like_gnu() {
    let Some(t) = setup() else { return };
    for offset in [0, 8, 24] {
        for tls in [false, true] {
            for fixed in [false, true] {
                let mut extra = String::from(".section .tail,\"aw\",@progbits\n.balign 8\n.fill 64,1,91\n");
                if tls {
                    extra += ".section .tbss,\"awT\",@nobits\n.balign 32\n.zero 48\n";
                }
                object(&t, 4, 8, 17, &extra);
                let address = if fixed { "0x12000" } else { "" };
                let script = format!(
                    "SECTIONS {{ . = 0x10003; . = DATA_SEGMENT_ALIGN(4096,4096); \
                     value = .; .text : {{ *(.text) }} .data {address} : {{ *(.data) }} \
                     .tbss : {{ *(.tbss) }} . = DATA_SEGMENT_RELRO_END({offset},.); \
                     .tail : {{ *(.tail) }} . = DATA_SEGMENT_END(.); }}"
                );
                compare(&t, &script, &["--threads=1", "--threads=4"], true);
            }
        }
    }
}
