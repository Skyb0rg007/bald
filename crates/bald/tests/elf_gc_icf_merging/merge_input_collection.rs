//! `--gc-sections` over `SHF_MERGE` inputs, by both bald personalities, GNU
//! ld 2.44 and LLD, with warm and fresh incremental bald links agreeing.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::elf_symbols::Symbol;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::HashMap;
use std::path::PathBuf;

const GC: [&str; 3] = ["--gc-sections", "-e", "_start"];

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    Some(AsmLinks::new())
}

/// Each bald personality with its reference: GNU ld for `bald`, LLD for
/// `ld.lld`.
fn flavors(t: &AsmLinks) -> [(&'static str, PathBuf, PathBuf); 2] {
    [("bald", t.bald("ld.bfd"), gnu_ld()), ("ld.lld", t.bald("ld.lld"), reference_lld_path(Flavor::LdLld))]
}

fn rodata(image: &Image) -> Vec<u8> {
    image.contents(image.expect(".rodata")).to_vec()
}

fn symbols(t: &AsmLinks) -> HashMap<String, Symbol> {
    Image::read(&t.path("out")).symbol_records(false)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn named_unreferenced_merge_inputs_are_collected() {
    let Some(t) = setup() else { return };
    let obj = t.obj(
        "merge",
        ".text\n.globl _start\n_start: leaq live_string(%rip), %rax\nmovl live_number(%rip), %edi\nmovl $60, %eax\n\
         syscall\n.globl live_string, live_number\n.section .rodata.str.live,\"aMS\",@progbits,1\n\
         live_string: .asciz \"live\"\n.section .rodata.cst8.live,\"aM\",@progbits,8\nlive_number: .quad 7\n\
         .section .rodata.str.dead,\"aMS\",@progbits,1\ndead_local: .asciz \"DEAD-NAMED-STRING\"\n\
         .globl dead_global\n.hidden dead_global\ndead_global: .asciz \"DEAD-GLOBAL-STRING\"\n\
         .section .rodata.cst8.dead,\"aM\",@progbits,8\ndead_constant: .quad 0x123456789abcdef0\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let args = [&GC[..], &[obj.as_str()]].concat();
    for (flavor, bald, reference) in flavors(&t) {
        for (linker, is_reference) in [(&reference, true), (&bald, false)] {
            t.link_to_ok(linker, "out", &args, false);
            let image = Image::read(&t.path("out"));
            let rodata = rodata(&image);
            assert!(!contains(&rodata, b"DEAD-"), "{flavor} reference={is_reference}");
            assert!(!contains(&rodata, &0x1234_5678_9abc_def0u64.to_le_bytes()), "{flavor} reference={is_reference}");
            if !is_reference || flavor == "ld.lld" {
                let symbols = image.symbol_records(false);
                for name in ["dead_local", "dead_global", "dead_constant"] {
                    assert!(!symbols.contains_key(name), "{flavor} reference={is_reference}: {name}");
                }
            }
            assert_eq!(t.exit_code("out"), Some(7), "{flavor} reference={is_reference}");
        }
        for _ in 0..2 {
            t.incremental_pair(&bald, &args, true);
        }
        t.link_to_ok(&bald, "out", &["-e", "_start", &obj], false);
        assert!(symbols(&t).contains_key("dead_global"), "{flavor}");
    }
}

/// Bald follows GNU's whole-section merge GC in both personalities; pinned
/// LLD alone collects live-section pieces. Whole-section outputs retain the
/// precise local target; LLD maps this omitted fragment's section-relative
/// debug relocation to the surviving section's start instead.
#[test]
fn live_merge_sections_keep_neighbours_but_dead_sections_are_collected() {
    let Some(t) = setup() else { return };
    for value in ['A', 'B'] {
        let obj = t.obj(
            "same",
            &format!(
                ".text\n.globl _start\n_start: movzbl live(%rip), %edi\nmovl $60, %eax\nsyscall\n\
                 .section .rodata.str,\"aMS\",@progbits,1\n.globl live\nlive: .asciz \"{value}\"\n\
                 dead_local: .asciz \"DROP-SAME-INPUT\"\n.section .rodata.str.dead,\"aMS\",@progbits,1\n\
                 wholly_dead: .asciz \"DROP-WHOLE-INPUT\"\n.section .debug_info,\"\",@progbits\n\
                 .quad dead_local, wholly_dead\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
        let args = [&GC[..], &[obj.as_str()]].concat();
        for (flavor, bald, reference) in flavors(&t) {
            for is_reference in [true, false] {
                if is_reference {
                    t.link_to_ok(&reference, "out", &args, false);
                } else {
                    t.incremental_pair(&bald, &args, true);
                }
                let whole_section = flavor == "bald" || !is_reference;
                let image = Image::read(&t.path("out"));
                let mut strings: Vec<Vec<u8>> = rodata(&image).split(|byte| *byte == 0).map(<[u8]>::to_vec).collect();
                strings.sort();
                let mut expected = vec![vec![value as u8], b"".to_vec()];
                if whole_section {
                    expected.push(b"DROP-SAME-INPUT".to_vec());
                }
                expected.sort();
                assert_eq!(strings, expected, "{flavor} reference={is_reference}");
                let symbols = image.symbol_records(false);
                assert_eq!(symbols.contains_key("dead_local"), whole_section, "{flavor} reference={is_reference}");
                assert!(!symbols.contains_key("wholly_dead"));
                assert_eq!(t.exit_code("out"), Some(value as i32));
                let debug = image.contents(image.expect(".debug_info"));
                let words: Vec<u64> =
                    debug.chunks(8).map(|word| u64::from_le_bytes(word.try_into().unwrap())).collect();
                let target = symbols[if whole_section { "dead_local" } else { "live" }].value;
                assert_eq!(words, [target, 0], "{flavor} reference={is_reference}: {symbols:?}");
            }
        }
    }
}

#[test]
fn explicit_and_exported_merge_roots_survive() {
    let Some(t) = setup() else { return };
    let obj = t.obj(
        "roots",
        ".text\n.globl _start\n_start: movl $7, %edi\nmovl $60, %eax\nsyscall\n\
         .section .rodata.named,\"aMS\",@progbits,1\n.globl named\nnamed: .asciz \"KEEP-NAMED\"\n\
         .section .rodata.dead,\"aMS\",@progbits,1\n.hidden dead\n.globl dead\ndead: .asciz \"DROP-NAMED\"\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    t.write(
        "keep.ld",
        "SECTIONS { . = 0x400000; .text : { *(.text) } .rodata : { KEEP(*(.rodata.named)) *(.rodata.dead) } }",
    );
    for (flavor, bald, reference) in flavors(&t) {
        for extra in [&["-u", "named"][..], &["-pie", "--export-dynamic-symbol=named"], &["-shared"]] {
            let args = [&GC[..], extra, &[obj.as_str()]].concat();
            for linker in [&reference, &bald] {
                t.link_to_ok(linker, "out", &args, false);
                let image = Image::read(&t.path("out"));
                let symbols = image.symbol_records(false);
                let named = symbols.get("named").unwrap_or_else(|| panic!("{flavor} {extra:?} {linker:?}"));
                assert_eq!(image.bytes_at(named.value, 11), b"KEEP-NAMED\0");
                assert!(!contains(&rodata(&image), b"DROP-NAMED"), "{flavor} {extra:?} {linker:?}");
            }
            t.incremental_pair(&bald, &args, true);
        }
        for linker in [&reference, &bald] {
            t.link_to_ok(linker, "out", &[&GC[..], &["-T", "keep.ld", &obj]].concat(), false);
            assert!(symbols(&t).contains_key("named"), "{flavor} {linker:?}");
        }
    }
}
