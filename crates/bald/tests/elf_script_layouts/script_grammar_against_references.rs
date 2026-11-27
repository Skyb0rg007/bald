#![cfg(target_os = "linux")]
//! Script grammar corners, `TYPE =` read from `MEMORY`, positional new
//! sections, script paths spelled like LLD segment options and raw binary
//! output, linked by bald (fresh, cold and warm) and the reference GNU ld
//! 2.44 or LLD, which must agree.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::Flavor;
use std::path::Path;
use std::process::Command;

const ENTRY: &str = ".global _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n.data\n.quad 1\n.bss\n.space 8\n.section .tag,\"a\"\n.byte 7,8,9\n";

fn fixture() -> Option<AsmLinks> {
    let t = AsmLinks::ready(&["clang"], true)?;
    t.obj("entry", ENTRY);
    Some(t)
}

/// Link `text` as `s.ld` (positional or `-T`) with `entry.o` by each
/// reference and its bald twin, `-shared` for `INHIBIT_COMMON_ALLOCATION`.
fn compare<T: PartialEq + std::fmt::Debug>(
    t: &AsmLinks,
    pairs: &[[std::path::PathBuf; 2]],
    text: &str,
    positional: bool,
    decode: impl Fn(&Path) -> T,
) {
    t.write("s.ld", text);
    let mut args = if text.contains("INHIBIT_COMMON_ALLOCATION") { vec!["-shared"] } else { vec![] };
    args.push("entry.o");
    args.extend(if positional { &["s.ld"][..] } else { &["-T", "s.ld"][..] });
    for [reference, bald] in pairs {
        let _ = std::fs::remove_file(t.path("ref"));
        t.frontend_pair(bald, reference, &args, &decode);
    }
}

/// Type and contents of `.new`, if the image has one.
fn new_section(path: &Path) -> Option<(u32, Vec<u8>)> {
    let image = Image::read(path);
    image.has(".new").then(|| (image.expect(".new").kind, image.contents(image.expect(".new")).to_vec()))
}

/// A section's address, size, alignment and payload.
type Placed = (u64, u64, u64, Vec<u8>);

/// `symbol`'s value and section name, and `section`'s placement when present.
fn metadata(path: &Path, symbol: &str, section: &str) -> ((u64, String), Option<Placed>) {
    let image = Image::read(path);
    let record = image.symbol_record(symbol);
    let placed = image.has(section).then(|| {
        let header = image.expect(section);
        (header.addr, header.size, header.align, image.contents(header).to_vec())
    });
    ((record.value, image.section_name(record.shndx).to_owned()), placed)
}

#[test]
fn empty_statements_inputs_and_insert_commands_match_references() {
    let Some(t) = fixture() else { return };
    for (index, pair) in t.pairs().into_iter().enumerate() {
        for positional in [false, true] {
            for text in [
                "SECTIONS { ; }",
                "SECTIONS { x = 1; ; }",
                "SECTIONS { .text : { *(.text) } ; }",
                "INHIBIT_COMMON_ALLOCATION",
                "INPUT()",
                "GROUP()",
                "INPUT(AS_NEEDED())",
                "INSERT AFTER .text;",
                "x = 1; INSERT AFTER .text;",
                "SECTIONS { .new : { *(.tag) } } ; INSERT AFTER .text;",
                "SECTIONS { .new : { *(.tag) } } INSERT AFTER .text;",
            ] {
                if index == 0 && positional && text.contains("INSERT") {
                    continue; // GNU positional INSERT anchoring is a separate layout contract.
                }
                compare(&t, std::slice::from_ref(&pair), text, positional, new_section);
            }
        }
    }
}

#[test]
fn output_section_type_reads_memory_regions() {
    let Some(t) = fixture() else { return };
    for expression in ["ORIGIN(r)", "LENGTH(r)", "ORIGIN(alias) + LENGTH(r)"] {
        let text = format!(
            "MEMORY {{ r : ORIGIN = 1, LENGTH = 6 }} REGION_ALIAS(\"alias\", r) \
             SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} .tag (TYPE = {expression}) : {{ *(.tag) }} }}"
        );
        compare(&t, &t.pairs(), &text, false, |path| Image::read(path).expect(".tag").kind);
    }
}

/// GNU places a positional script's new section at the tail of its default
/// layout (and the image runs); LLD lays it out as an explicit script.
#[test]
fn positional_new_sections_use_gnu_tail_and_lld_explicit_layout() {
    let Some(t) = fixture() else { return };
    for (index, pair) in t.pairs().into_iter().enumerate() {
        for name in [".mine", "mine"] {
            let text = format!("SECTIONS {{ {name} : {{ target = .; *(.tag) }} }}");
            compare(&t, std::slice::from_ref(&pair), &text, true, |path| {
                if index == 0 {
                    assert_eq!(Command::new(path).output().unwrap().status.code(), Some(7), "{}", path.display());
                }
                metadata(path, "target", name)
            });
        }
    }
}

#[test]
fn lld_segment_spellings_after_t_are_script_paths() {
    let Some(t) = fixture() else { return };
    let [reference, bald] = t.lld_pair(Flavor::LdLld);
    for name in ["rodata-segment", "ldata-segment", "rodata-segment=0x400000", "ldata-segment=0x400000"] {
        t.write(name, "SECTIONS { . = 0x400000; .text : { *(.text) } } marker = 17;");
        let option = format!("-T{name}");
        let [expected, actual] = [(&reference, "reference"), (&bald, "candidate")].map(|(linker, output)| {
            t.link_to_ok(linker, output, &[&option, "entry.o"], false);
            metadata(&t.path(output), "marker", ".text")
        });
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn first_raw_format_ignores_a_later_native_format() {
    let Some(t) = fixture() else { return };
    t.write(
        "first.ld",
        "OUTPUT_FORMAT(binary) SECTIONS { .text : { *(.text) } .tag : { *(.tag) } /DISCARD/ : { *(.data .bss .note.GNU-stack) } }",
    );
    t.write("later.ld", "OUTPUT_FORMAT(elf32-i386)");
    let [reference, bald] = t.lld_pair(Flavor::LdLld);
    let [expected, actual] = [(&reference, "reference"), (&bald, "candidate")]
        .map(|(linker, output)| t.link_to_ok(linker, output, &["entry.o", "first.ld", "later.ld"], false));
    assert_eq!(actual, expected);
}

#[test]
fn positional_lld_binary_output_matches_lld() {
    let Some(t) = fixture() else { return };
    for byte in [7, 19] {
        let text = format!(
            "OUTPUT_FORMAT(binary) SECTIONS {{ .text : {{ *(.text) }} .tag : {{ BYTE({byte}) *(.tag) }} \
             /DISCARD/ : {{ *(.data .bss .note.GNU-stack) }} }}"
        );
        compare(&t, &[t.lld_pair(Flavor::LdLld)], &text, true, |path| std::fs::read(path).unwrap());
    }
}
