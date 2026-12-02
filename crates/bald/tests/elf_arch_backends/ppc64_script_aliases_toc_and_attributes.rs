#![cfg(target_os = "linux")]
//! PPC64 linker-script aliases of ELFv1 descriptors, script-defined `.TOC.`,
//! dynamic DTPREL words and merged `.gnu.attributes`.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::reference_ppc64_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::HashMap;
use std::path::PathBuf;

const BE: &str = "powerpc64-linux-gnu";
const LE: &str = "powerpc64le-linux-gnu";

fn setup() -> Option<AsmLinks> {
    AsmLinks::ready(&["clang", "llvm-nm", "llvm-objcopy", "readelf"], false)
}

fn addresses(t: &AsmLinks) -> HashMap<String, u64> {
    t.tool("llvm-nm", &["-n", "out"])
        .lines()
        .filter_map(|line| match line.split_whitespace().collect::<Vec<_>>()[..] {
            [address, _, name] => Some((name.to_owned(), u64::from_str_radix(address, 16).unwrap())),
            _ => None,
        })
        .collect()
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// The target of the `bl` at the start of `.text`.
fn branch_target(t: &AsmLinks, start: u64) -> u64 {
    let displacement = i64::from(((be32(&t.dump(".text"), 0) & 0x3ff_fffc) << 6) as i32 >> 6);
    start.wrapping_add_signed(displacement)
}

/// The nested GNU attributes are built directly: clang's integrated
/// assembler does not implement `.gnu_attribute` on every target.
#[test]
fn gnu_attributes_merge_into_one_subsection() {
    let Some(t) = setup() else { return };
    for (target, big) in [(BE, true), (LE, false)] {
        let word = |value: u32| if big { value.to_be_bytes() } else { value.to_le_bytes() };
        let objects: Vec<String> = [1u8, 5]
            .iter()
            .enumerate()
            .map(|(index, &value)| {
                let attributes = [&b"A"[..], &word(15), b"gnu\0\x01", &word(7), &[4, value]].concat();
                let bytes: Vec<String> = attributes.iter().map(u8::to_string).collect();
                let source = format!(".text\n.section .gnu.attributes,\"\",@progbits\n.byte {}\n", bytes.join(","));
                t.obj_for(&format!("attr{index}"), target, &[], &source)
            })
            .collect();
        for flags in [&[][..], &["-r"]] {
            let inputs: Vec<&str> = objects.iter().map(String::as_str).collect();
            t.link_ok(&t.bald("ld.bfd"), &[flags, &inputs].concat());
            let data = t.dump(".gnu.attributes");
            assert_eq!(data[0], b'A', "{target}");
            let raw = data[1..5].try_into().unwrap();
            let length = if big { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) };
            assert_eq!(length as usize, data.len() - 1, "{target} {flags:?}");
            assert_eq!(data[data.len() - 2..], [4, 5], "{target} {flags:?}");
        }
    }
}

#[test]
fn an_elfv1_script_alias_calls_the_descriptor_code() {
    let Some(t) = setup() else { return };
    let object = t.obj_for(
        "descriptor",
        BE,
        &[],
        ".abiversion 1\n.text\n.globl _start\n_start: bl alias\nnop\n.globl code\ncode: blr\n\
         .section .opd,\"aw\",@progbits\n.p2align 3\n.globl sf\n.type sf,@function\nsf: .quad code, .TOC., 0\n",
    );
    t.write("s.ld", "alias = sf;");
    t.link_ok(&t.bald("ld.bfd"), &[&object, "-T", "s.ld"]);
    let symbols = addresses(&t);
    assert_eq!(branch_target(&t, symbols["_start"]), symbols["code"]);
}

#[test]
fn a_script_assigned_toc_addresses_toc_relative_data() {
    let Some(t) = setup() else { return };
    let object = t.obj_for(
        "toc",
        LE,
        &[],
        ".abiversion 2\n.text\n.globl _start\n_start:\naddis 3, 2, value@toc@ha\naddi 3, 3, value@toc@l\nblr\n\
         .data\n.globl value\nvalue: .quad 7\n",
    );
    t.write(
        "s.ld",
        "SECTIONS { . = 0x100000; .text : { *(.text) } .data : { *(.data) } .got : { *(.got) } .TOC. = ADDR(.data) + 0x100; }",
    );
    t.link_ok(&t.bald("ld.bfd"), &[&object, "-T", "s.ld"]);
    let text = t.dump(".text");
    let half = |at: usize| i64::from(i16::from_le_bytes([text[at], text[at + 1]]));
    assert_eq!((half(0) << 16) + half(4), -0x100);
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_fails(&linker, &[&object, "-T", "s.ld"], ".TOC.");
    }
}

#[test]
fn shared_dtprel_words_stay_dynamic_and_toc_stays_local() {
    let Some(t) = setup() else { return };
    let object = t.obj_for(
        "tlsword",
        LE,
        &[],
        ".abiversion 2\n.section .tdata,\"awT\",@progbits\n.globl gd\n.type gd,@tls_object\ngd: .quad 7\n\
         .data\n.quad gd@dtprel+8, .TOC.\n",
    );
    let bald = t.bald("ld.bfd");
    t.link_ok(&bald, &["-shared", &object]);
    let relocations = t.readelf("-rW");
    assert!(relocations.contains("R_PPC64_DTPREL64"), "{relocations}");
    let rows = |text: String| -> Vec<Vec<String>> {
        text.lines().map(|line| line.split_whitespace().map(str::to_owned).collect()).collect()
    };
    assert!(rows(relocations).iter().any(|row| row.windows(3).any(|w| w == ["gd", "+", "8"])));
    let toc = |t: &AsmLinks, binding: &str, index: fn(&str) -> bool| {
        let table = t.readelf("-sW");
        let found = rows(table.clone()).iter().any(|row| {
            row.len() == 8 && row[7] == ".TOC." && row[4] == binding && row[5] == "DEFAULT" && index(&row[6])
        });
        assert!(found, "{binding} .TOC.:\n{table}");
    };
    toc(&t, "LOCAL", |index| index.parse::<u16>().is_ok());
    t.link_ok(&bald, &["entry.o", "--defsym=.TOC.=123"]);
    toc(&t, "GLOBAL", |index| index == "ABS");
}

/// GNU treats script names as raw call addresses here; bald's recorded bare
/// aliases preserve descriptor identity.
#[test]
fn elfv1_alias_chains_keep_descriptor_identity_for_calls_and_stored_pointers() {
    let Some(t) = setup() else { return };
    let bald = t.bald("ld.bfd");
    for partial in [false, true] {
        let mut object = t.obj_for(
            "descriptors",
            BE,
            &[],
            ".abiversion 1\n.text\n.globl _start\n_start: bl alias\nnop\n.globl code, other\ncode: li 3,41\nblr\n\
             other: li 3,42\nblr\n.section .opd,\"aw\",@progbits\n.p2align 3\n.globl sf, second\n.type sf,@function\n\
             sf: .quad code, .TOC., 0\n.type second,@function\nsecond: .quad other, .TOC., 0\n\
             .data\n.globl pointer\npointer: .quad alias\n",
        );
        if partial {
            t.link_to_ok(&bald, "combined.o", &["-r", &object], false);
            object = "combined.o".to_owned();
        }
        for (definition, target) in
            [("alias = sf;", "code"), ("middle = second; alias = middle;", "other"), ("alias = sf + 24;", "other")]
        {
            t.write("alias.ld", definition);
            t.link_fails(
                &reference_lld_path(Flavor::LdLld),
                &[&object, "-T", "alias.ld"],
                "ABI version 1 is not supported",
            );
            let drivers: Vec<(bool, PathBuf)> =
                reference_ppc64_ld().map(|gnu| (true, gnu)).into_iter().chain([(false, bald.clone())]).collect();
            for (gnu, driver) in drivers {
                t.link_ok(&driver, &[&object, "-T", "alias.ld"]);
                let symbols = addresses(&t);
                let pointer = be64(&t.dump(".data"), 0);
                let what = format!("{} partial={partial} {definition}", driver.display());
                assert_eq!(pointer, symbols[if target == "code" { "sf" } else { "second" }], "{what}");
                let expected = if gnu || definition.contains("+ 24") { pointer } else { symbols[target] };
                assert_eq!(branch_target(&t, symbols["_start"]), expected, "{what}");
                let opd = t.dump(".opd");
                let descriptor = (pointer - symbols["sf"]) as usize;
                assert_eq!(be64(&opd, descriptor), symbols[target], "{what}");
                assert_eq!(be64(&opd, descriptor + 16), 0, "{what}");
            }
        }
    }
}

#[test]
fn a_far_call_to_an_alias_addend_uses_the_script_toc_and_descriptor() {
    let Some(t) = setup() else { return };
    let object = t.obj_for(
        "far-descriptor",
        BE,
        &[],
        ".abiversion 1\n.text\n.globl _start\n_start: bl alias+4\nnop\n.section .far,\"ax\",@progbits\n.globl code\n\
         code: nop\nblr\n.section .opd,\"aw\",@progbits\n.p2align 3\n.globl sf\n.type sf,@function\n\
         sf: .quad code, .TOC., 0\n.quad code+4, .TOC., 0\n.data\n.quad alias+24\n",
    );
    t.write(
        "far.ld",
        "alias = sf; SECTIONS { .text 0x10000 : { *(.text) } .far 0x3000000 : { *(.far) } \
         .opd 0x4000000 : { *(.opd) } .data 0x5000000 : { *(.data) } .TOC. = 0x5008000; }",
    );
    let bald = t.bald("ld.bfd");
    for partial in [false, true] {
        let source = if partial {
            t.link_to_ok(&bald, "far-part.o", &["-r", &object], false);
            "far-part.o"
        } else {
            &object
        };
        t.link_ok(&bald, &[source, "-T", "far.ld"]);
        let text = t.dump(".text");
        assert_eq!(be32(&text, 0) & 0x3ff_fffc, 8, "partial={partial}");
        assert_eq!((be32(&text, 16), be32(&text, 20)), (0x7d89_03a6, 0x4e80_0420), "partial={partial}");
        let half = |at: usize| i64::from(be32(&text, at) as u16 as i16);
        assert_eq!(0x500_8000 + (half(8) << 16) + half(12), 0x300_0004, "partial={partial}");
        assert_eq!(be64(&t.dump(".data"), 0), 0x400_0018, "partial={partial}");
        let opd = t.dump(".opd");
        assert_eq!((be64(&opd, 24), be64(&opd, 32), be64(&opd, 40)), (0x300_0004, 0x500_8000, 0), "partial={partial}");
    }
}
