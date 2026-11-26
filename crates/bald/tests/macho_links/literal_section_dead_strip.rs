#![cfg(target_os = "linux")]
//! `-dead_strip` over x86-64 literal sections, by bald and ld64.lld, with
//! warm and fresh incremental bald links agreeing.

use crate::support::macho_tools;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::lld_pairs::Image;
use std::path::PathBuf;

const BASE: [&str; 11] = [
    "-arch",
    "x86_64",
    "-platform_version",
    "macos",
    "13",
    "13",
    "-dylib",
    "-install_name",
    "/usr/lib/libtest.dylib",
    "-exported_symbol",
    "_live",
];

/// ld64.lld and then bald as ld64.lld, each with whether it is the reference.
fn linkers(t: &AsmLinks) -> [(PathBuf, bool); 2] {
    [(reference_lld_path(Flavor::Ld64Lld), true), (t.bald("ld64.lld"), false)]
}

/// The address and bytes of section `segment,name` of `out`.
fn section(t: &AsmLinks, segment: &str, name: &str) -> (u64, Vec<u8>) {
    let image = Image::read(&t.path("out"));
    let found = image.section(segment, name).unwrap_or_else(|| panic!("no {segment},{name}"));
    let start = found.file_offset as usize;
    (found.address, image.data[start..start + found.size as usize].to_vec())
}

#[test]
fn x86_section_relocations_keep_only_reached_literals() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let dead_strip = [&BASE[..], &["-dead_strip", "literals.o"]].concat();
    for reverse in [false, true] {
        let text = ".text\n.globl _live, _dead\n_live:\nleaq Llive(%rip), %rax\ncmpb $5, Llive(%rip)\n\
                    movsd Lnumber(%rip), %xmm0\nret\n_dead:\nleaq Ldead(%rip), %rax\nmovsd Lunused(%rip), %xmm0\nret\n";
        let mut strings = ["Llive: .asciz \"live\"", "Ldead: .asciz \"DEAD-LITERAL\""];
        let mut numbers = ["Lnumber: .quad 0x400921fb54442d18", "Lunused: .quad 0x4005bf0a8b145769"];
        if reverse {
            strings.reverse();
            numbers.reverse();
        }
        let literals = format!(
            ".section __TEXT,__cstring,cstring_literals\n{}\n.section __TEXT,__literal8,8byte_literals\n.p2align 3\n{}\n",
            strings.join("\n"),
            numbers.join("\n")
        );
        let source = if reverse { format!("{literals}{text}") } else { format!("{text}{literals}") };
        t.obj_for("literals", "x86_64-apple-macos", &[], &format!("{source}\n.subsections_via_symbols\n"));
        for (linker, reference) in linkers(&t) {
            t.link_to_ok(&linker, "out", &dead_strip, false);
            let literal = if reference { "__literals" } else { "__literal8" };
            let (cstring, kept) = section(&t, "__TEXT", "__cstring");
            assert_eq!(kept, b"live\0", "reference={reference} reverse={reverse}");
            let (number, kept) = section(&t, "__TEXT", literal);
            assert_eq!(kept, 0x4009_21fb_5444_2d18u64.to_le_bytes(), "reference={reference} reverse={reverse}");
            let (address, code) = section(&t, "__TEXT", "__text");
            for (field, next_pc, expected) in [(3, 7, cstring), (9, 14, cstring), (18, 22, number)] {
                let displacement = i32::from_le_bytes(code[field..field + 4].try_into().unwrap());
                let target = (address + next_pc).wrapping_add_signed(i64::from(displacement));
                assert_eq!(target, expected, "reference={reference} reverse={reverse} field={field}");
            }
        }
        let bald = t.bald("ld64.lld");
        for _ in 0..2 {
            t.incremental_pair(&bald, &dead_strip, true);
        }
        t.link_to_ok(&bald, "out", &[&BASE[..], &["literals.o"]].concat(), false);
        let (_, cstring) = section(&t, "__TEXT", "__cstring");
        assert!(cstring.windows(12).any(|window| window == b"DEAD-LITERAL"), "{cstring:?}");
    }
}

#[test]
fn fixed_width_literal_boundaries() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let args = [&BASE[..], &["-dead_strip", "fixed.o"]].concat();
    for (width, kind, instruction) in
        [(4u8, "4byte_literals", "movss"), (8, "8byte_literals", "movsd"), (16, "16byte_literals", "movups")]
    {
        let keep: Vec<u8> = (16..16 + width).collect();
        let dead: Vec<u8> = (32..32 + width).collect();
        let data: Vec<String> = keep.iter().chain(&dead).map(u8::to_string).collect();
        t.obj_for(
            "fixed",
            "x86_64-apple-macos",
            &[],
            &format!(
                ".text\n.globl _live\n_live:\n{instruction} Lvalue(%rip), %xmm0\nret\n\
                 .section __TEXT,__literal{width},{kind}\nLvalue:\n.byte {}\n.subsections_via_symbols\n",
                data.join(",")
            ),
        );
        for (linker, reference) in linkers(&t) {
            t.link_to_ok(&linker, "out", &args, false);
            let name = if reference { "__literals".to_owned() } else { format!("__literal{width}") };
            assert_eq!(section(&t, "__TEXT", &name).1, keep, "reference={reference} width={width}");
        }
    }
}
