//! Script contracts compared with GNU ld 2.44 and LLD: region aliases,
//! orphans beside NOLOAD/INFO descriptions, PHDRS inheritance, address
//! alignment and load addresses of empty backend sections.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHF_ALLOC, Section};
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const START: &str = ".text\n.global _start\n_start: mov $60,%eax; mov $23,%edi; syscall\n";
const PT_LOAD: u32 = 1;

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    let t = AsmLinks::new();
    t.obj("start", START);
    Some(t)
}

/// The reference linker or bald, under the GNU or LLD personality.
fn linker(t: &AsmLinks, lld: bool, reference: bool) -> PathBuf {
    match (reference, lld) {
        (true, true) => reference_lld_path(Flavor::LdLld),
        (true, false) => gnu_ld(),
        (false, true) => t.bald("ld.lld"),
        (false, false) => t.bald("ld.bfd"),
    }
}

fn link(t: &AsmLinks, linker: &Path, script: &str, flags: &[&str], objects: &[&str]) {
    t.write("script.ld", script);
    t.link_ok(linker, &[&["-T", "script.ld"], flags, objects].concat());
}

fn image(t: &AsmLinks) -> Image {
    Image::read(&t.path("out"))
}

fn first(image: &Image, name: &str) -> Section {
    image.sections.iter().find(|section| section.name == name).unwrap_or_else(|| panic!("no {name}")).clone()
}

fn named(image: &Image, name: &str) -> Vec<Section> {
    image.sections.iter().filter(|section| section.name == name).cloned().collect()
}

/// `objdump -h` size, VMA and LMA by section name.
fn lmas(t: &AsmLinks) -> HashMap<String, (u64, u64, u64)> {
    let output = output_ok(Command::new("objdump").arg("-h").arg(t.path("out")), "objdump -h");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 7 || !fields[0].bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let hex = |field: &str| u64::from_str_radix(field, 16).unwrap();
            Some((fields[1].to_owned(), (hex(fields[2]), hex(fields[3]), hex(fields[4]))))
        })
        .collect()
}

fn raw_binary(t: &AsmLinks) -> Vec<u8> {
    output_ok(Command::new("objcopy").args(["-O", "binary"]).arg(t.path("out")).arg(t.path("out.bin")), "objcopy");
    std::fs::read(t.path("out.bin")).unwrap()
}

/// The PT_LOAD headers holding `address`, by index.
fn loads_holding(image: &Image, address: u64) -> Vec<usize> {
    (image.segments.iter().enumerate())
        .filter(|(_, segment)| {
            segment.kind == PT_LOAD && segment.vaddr <= address && address < segment.vaddr + segment.memsz
        })
        .map(|(index, _)| index)
        .collect()
}

#[test]
fn preceding_defsym_keeps_the_input_pattern_index() {
    let Some(t) = setup() else { return };
    t.obj("extra", ".section .extra,\"a\"\n.byte 0x55\n");
    let script =
        "size = DEFINED(size) ? size : 0x80; SECTIONS { .text 0x400000 : { *(.text) } .payload : { *(.extra) } }";
    for lld in [false, true] {
        link(&t, &linker(&t, lld, false), script, &["--defsym=size=0x40"], &["start.o", "extra.o"]);
        let image = image(&t);
        assert_eq!(first(&image, ".payload").size, 1, "lld={lld}");
        assert!(!image.has(".extra"), "lld={lld}");
        assert_eq!(t.symbol_value("size"), 0x40, "lld={lld}");
    }
}

#[test]
fn region_redeclared_through_a_long_alias_chain_moves_the_region() {
    let Some(t) = setup() else { return };
    for count in [7, 8, 9, 16, 128] {
        let aliases: String = (0..count)
            .map(|i| {
                let target = if i == 0 { "ram".to_owned() } else { format!("a{}", i - 1) };
                format!("REGION_ALIAS(\"a{i}\", {target}) ")
            })
            .collect();
        let last = count - 1;
        let declaration = format!("MEMORY {{ a{last} (rx) : ORIGIN = 0x500000, LENGTH = 0x20000 }} ");
        t.write("redeclare.ld", &declaration);
        for include in [false, true] {
            let script = format!(
                "MEMORY {{ ram (rw) : ORIGIN = 0x400000, LENGTH = 0x10000 }} {aliases}{}\
                 SECTIONS {{ .text : {{ *(.text) }} > a{last} .data : {{ BYTE(1); }} > ram \
                 origin = ORIGIN(ram); length = LENGTH(ram); alias_origin = ORIGIN(a{last}); }}",
                if include { "INCLUDE redeclare.ld " } else { &declaration }
            );
            for reference in [true, false] {
                let why = format!("count={count} include={include} reference={reference}");
                link(&t, &linker(&t, false, reference), &script, &[], &["start.o"]);
                assert_eq!(first(&image(&t), ".text").addr, 0x500000, "{why}");
                assert_eq!(t.symbol_value("origin"), 0x500000, "{why}");
                assert_eq!(t.symbol_value("alias_origin"), 0x500000, "{why}");
                assert_eq!(t.symbol_value("length"), 0x20000, "{why}");
                assert_eq!(t.exit_code("out"), Some(23), "{why}");
            }
        }
    }
}

#[test]
fn assignments_inside_and_outside_sections_take_hidden_function_metadata() {
    let Some(t) = setup() else { return };
    t.obj("alias", ".text\n.globl f\n.hidden f\n.type f,@function\nf: ret\n");
    let script = "a = f; b = f + 1; c = b; SECTIONS { .text 0x1000 : { inner = f; inner_expr = f + 1; *(.text) } }";
    for reference in [true, false] {
        link(&t, &linker(&t, false, reference), script, &["-shared"], &["alias.o"]);
        let exports = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
        for name in ["a", "b", "c", "inner", "inner_expr"] {
            assert_eq!(t.symbol(name)[3..5], ["FUNC", "LOCAL"], "{name} reference={reference}");
            assert!(!exports.lines().any(|line| line.split_whitespace().last() == Some(name)), "{name} exported");
        }
    }
}

#[test]
fn orphans_keep_their_allocation_and_contents_class() {
    let Some(t) = setup() else { return };
    t.obj("payload", ".section .payload,\"a\"\n.byte 0x55,0x66\n.section .from,\"a\"\n.byte 0x77\n");
    let padding: String = (0..8200).map(|i| format!(".section .padding{i},\"a\"\n.byte 0\n")).collect();
    t.obj("padding", &padding);
    for extra in [&[][..], &["padding.o"][..]] {
        for attr in ["NOLOAD", "INFO"] {
            for claim in ["", "*(.from)"] {
                let script = format!(
                    "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .payload ({attr}) : {{ BYTE(9); {claim} }} \
                     address = ADDR(.payload); /DISCARD/ : {{ *(.padding*) }} }}"
                );
                for reference in [true, false] {
                    let why = format!("{extra:?} {attr} {claim:?} reference={reference}");
                    let objects = [&["start.o", "payload.o"][..], extra].concat();
                    link(&t, &linker(&t, false, reference), &script, &[], &objects);
                    let image = image(&t);
                    let rows = named(&image, ".payload");
                    assert_eq!(rows.len(), 2, "{why}");
                    let orphan = rows.iter().position(|row| row.kind == 1 && row.flags & SHF_ALLOC != 0);
                    let orphan = orphan.unwrap_or_else(|| panic!("{why}: no allocated orphan"));
                    assert_eq!(rows[orphan].size, 2, "{why}");
                    assert_eq!(image.contents(&rows[orphan]), [0x55, 0x66], "{why}");
                    assert_eq!(t.symbol_value("address"), rows[1 - orphan].addr, "{why}");
                }
            }
        }
    }
}

#[test]
fn noload_description_does_not_allocate_a_nonalloc_orphan() {
    let Some(t) = setup() else { return };
    t.obj("nonalloc", ".section .payload,\"\"\n.byte 0x55,0x66\n");
    let script = "SECTIONS { .text 0x400000 : { *(.text) } .payload (NOLOAD) : { BYTE(9); } }";
    for reference in [true, false] {
        link(&t, &linker(&t, false, reference), script, &[], &["start.o", "nonalloc.o"]);
        let image = image(&t);
        let rows = named(&image, ".payload");
        assert_eq!(rows.len(), 2, "reference={reference}");
        let orphan = rows.iter().find(|row| row.flags & SHF_ALLOC == 0).unwrap();
        assert_eq!(orphan.kind, 1, "reference={reference}");
        assert_eq!(image.contents(orphan), [0x55, 0x66], "reference={reference}");
    }
}

#[test]
fn empty_and_input_initialized_descriptions_keep_gnu_classes() {
    let Some(t) = setup() else { return };
    t.obj("from", ".section .from,\"a\"\n.byte 0x77\n");
    let payload = |t: &AsmLinks| {
        let image = image(t);
        named(&image, ".payload")
            .iter()
            .map(|row| (row.kind, row.flags & SHF_ALLOC, row.size, image.contents(row).to_vec()))
            .collect::<Vec<_>>()
    };
    for flags in ["a", ""] {
        t.obj("payload", &format!(".section .payload,\"{flags}\"\n.byte 0x55,0x66\n"));
        for attr in ["NOLOAD", "INFO"] {
            for pattern in [".missing", ".from"] {
                let script =
                    format!("SECTIONS {{ .text 0x400000 : {{ *(.text) }} .payload ({attr}) : {{ *({pattern}) }} }}");
                let objects = ["start.o", "payload.o", "from.o"];
                link(&t, &gnu_ld(), &script, &[], &objects);
                let expected = payload(&t);
                link(&t, &t.bald("ld.bfd"), &script, &[], &objects);
                assert_eq!(payload(&t), expected, "{flags:?} {attr} {pattern}");
            }
        }
    }
}

#[test]
fn forward_phdr_inheritance_maps_the_entry() {
    let Some(t) = setup() else { return };
    let script = "PHDRS { code PT_LOAD; } SECTIONS { . = 0x400000; .text : { *(.text) } .tail : { BYTE(1); } :code }";
    for reference in [true, false] {
        link(&t, &linker(&t, false, reference), script, &[], &["start.o"]);
        let entry = t.symbol_value("_start");
        assert!(!loads_holding(&image(&t), entry).is_empty(), "reference={reference}");
        assert_eq!(t.exit_code("out"), Some(23), "reference={reference}");
    }
}

/// Empty active descriptions still change inheritance. NONE clears it;
/// nonallocated descriptions participate too, as GNU ld does.
#[test]
fn forward_phdr_inheritance_uses_effective_descriptions() {
    let Some(t) = setup() else { return };
    t.obj("data", ".data\n.quad 1\n");
    let cases = [
        ("rejected-rw", ".drop : ONLY_IF_RW { *(.text) } :bad", Some(1)),
        ("rejected-ro", ".drop : ONLY_IF_RO { *(.data) } :bad", Some(1)),
        ("rejected-none", ".drop : ONLY_IF_RW { *(.text) } :NONE", Some(1)),
        ("two-rejected", ".a : ONLY_IF_RW { *(.text) } :bad .b : ONLY_IF_RO { *(.data) } :NONE", Some(1)),
        ("empty", ".empty : { *(.absent) } :bad", Some(0)),
        ("nonallocated", ".debug 0 (INFO) : { BYTE(1); } :bad", Some(0)),
        ("none", ".empty : { *(.absent) } :NONE", None),
    ];
    for (name, prefix, expected) in cases {
        let script = format!(
            "PHDRS {{ bad PT_LOAD FLAGS(6); good PT_LOAD FLAGS(5); }} SECTIONS {{ . = 0x400000; {prefix} \
             .text : {{ *(.text) }} .data ALIGN(0x1000) : {{ *(.data) }} :good }}"
        );
        for reference in [true, false] {
            let why = format!("{name} reference={reference}");
            link(&t, &linker(&t, false, reference), &script, &[], &["start.o", "data.o"]);
            let image = image(&t);
            let owners = loads_holding(&image, t.symbol_value("_start"));
            assert_eq!(owners, expected.into_iter().collect::<Vec<_>>(), "{why}");
            if expected == Some(1) {
                assert!(image.segments[1].flags & 1 != 0, "{why}: entry segment not executable");
                assert_eq!(t.exit_code("out"), Some(23), "{why}");
            }
        }
    }
}

#[test]
fn address_align_uses_dot_not_the_memory_cursor() {
    let Some(t) = setup() else { return };
    t.obj("data", ".data\n.byte 7\n");
    let script = "MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 0x10000 } \
                  SECTIONS { . = 0x4000; .text ALIGN(0x100) : { *(.text) } .data : { *(.data) } > ram }";
    for (lld, data) in [(false, 0x1000), (true, 0x400c)] {
        for reference in [true, false] {
            link(&t, &linker(&t, lld, reference), script, &[], &["start.o", "data.o"]);
            let image = image(&t);
            assert_eq!(first(&image, ".text").addr, 0x4000, "lld={lld} reference={reference}");
            assert_eq!(first(&image, ".data").addr, data, "lld={lld} reference={reference}");
        }
    }
}

#[test]
fn fixed_orphan_follows_the_script_commands() {
    let Some(t) = setup() else { return };
    t.obj("data", ".data\n.byte 7\n.section .extra,\"ax\"\n.byte 9\n");
    let script = "SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } finish = .; }";
    for reference in [true, false] {
        link(&t, &linker(&t, false, reference), script, &["--section-start=.extra=0x500000"], &["start.o", "data.o"]);
        let image = image(&t);
        assert_eq!(first(&image, ".extra").addr, 0x500000, "reference={reference}");
        assert_eq!(first(&image, ".data").addr, 0x40000c, "reference={reference}");
        assert_eq!(t.symbol_value("finish"), 0x40000d, "reference={reference}");
    }
}

#[test]
fn segment_start_consumes_the_section_address_override() {
    let Some(t) = setup() else { return };
    t.obj("parts", ".text\n.global _start\n_start: ret\n.data\n.byte 7\n.bss\n.space 8\n");
    for (name, address) in [("text", 0x4000), ("data", 0x4001), ("bss", 0x4002)] {
        let script = format!(
            "a = SEGMENT_START(\"{name}\", 0x2000); \
             SECTIONS {{ . = a; .text : {{ *(.text) }} .data : {{ *(.data) }} .bss : {{ *(.bss) }} }}"
        );
        for reference in [true, false] {
            link(&t, &linker(&t, false, reference), &script, &[&format!("-T{name}=0x4000")], &["parts.o"]);
            assert_eq!(first(&image(&t), &format!(".{name}")).addr, address, "{name} reference={reference}");
        }
    }
}

#[test]
fn explicit_vma_still_aligns_the_same_region_lma() {
    let Some(t) = setup() else { return };
    let script = "MEMORY { ram (rwx) : ORIGIN = 0x1003, LENGTH = 0x10000 } \
                  SECTIONS { .text 0x1200 : ALIGN(0x100) { *(.text) } > ram AT> ram }";
    for reference in [true, false] {
        link(&t, &linker(&t, false, reference), script, &[], &["start.o"]);
        let (_, vma, lma) = lmas(&t)[".text"];
        assert_eq!((vma, lma), (0x1200, 0x1100), "reference={reference}");
    }
}

#[test]
fn phdr_only_load_excludes_the_elf_header() {
    let Some(t) = setup() else { return };
    let script = "PHDRS { p PT_LOAD PHDRS; } SECTIONS { .text SIZEOF_HEADERS : { *(.text) } :p }";
    for reference in [true, false] {
        link(&t, &linker(&t, false, reference), script, &[], &["start.o"]);
        let image = image(&t);
        let load = &image.segments[0];
        assert_eq!((load.offset, load.filesz, load.memsz), (64, 56 + 12, 56 + 12), "reference={reference}");
    }
}

#[test]
fn empty_x86_backend_sections_propagate_the_lma() {
    let Some(t) = setup() else { return };
    for (target, emulation) in [("x86_64-linux-gnu", &[][..]), ("i386-linux-gnu", &["-melf_i386"][..])] {
        t.obj_for("code", target, &[], ".text\n.globl _start\n_start: .space 12,0x90\n");
        t.obj_for("data", target, &[], ".data\n.byte 7\n.section .tail,\"aw\"\n.byte 3\n");
        for memory in [false, true] {
            for fixed in ["", "0x4000"] {
                let (prefix, region) = if memory {
                    ("MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 0x10000 }", "> ram")
                } else {
                    ("", "")
                };
                let script = format!(
                    "{prefix}SECTIONS {{ .text 0x1000 : AT(0x2000) {{ *(.text) }} {region} \
                     .data {fixed} : {{ *(.data) }} {region} .tail : {{ *(.tail) }} {region} }}"
                );
                let why = format!("{target} memory={memory} fixed={fixed:?}");
                link(&t, &gnu_ld(), &script, emulation, &["code.o", "data.o"]);
                let (expected, bytes) = (lmas(&t), raw_binary(&t));
                link(&t, &t.bald("ld.bfd"), &script, emulation, &["code.o", "data.o"]);
                assert_eq!(lmas(&t), expected, "{why}");
                assert!(raw_binary(&t) == bytes, "{why}: raw image differs");
            }
        }
    }
}

#[test]
fn empty_got_load_cursor_transitions_across_cached_relinks() {
    let Some(t) = setup() else { return };
    let script = "MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 0x10000 } \
                  SECTIONS { .text 0x1000 : { *(.text) } >ram AT>ram .data : { *(.data) } >ram AT>ram \
                  .got : { *(.got) } >ram AT>ram .got.plt : { *(.got.plt) } >ram AT>ram \
                  .tail : { *(.tail) } >ram AT>ram }";
    t.obj("data", ".data\n.globl datum\ndatum: .quad 7\n.section .tail,\"aw\"\n.quad 0x12345678\n");
    t.write("script.ld", script);
    let args = ["-T", "script.ld", "--no-relax", "code.o", "data.o"];
    for used in [false, true, false, true] {
        let body = if used { "mov datum@GOTPCREL(%rip),%rax; ret\n" } else { "ret\n" };
        t.obj("code", &format!(".text\n.globl _start\n_start: {body}"));
        t.link_ok(&gnu_ld(), &args);
        let (expected, bytes) = (lmas(&t), raw_binary(&t));
        t.link_to_ok(&t.bald("ld.bfd"), "out", &args, true);
        assert_eq!(lmas(&t), expected, "used={used}");
        assert!(raw_binary(&t) == bytes, "used={used}: raw image differs");
    }
}
