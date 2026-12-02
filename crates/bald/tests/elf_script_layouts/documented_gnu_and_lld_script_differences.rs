//! Script behaviours where GNU ld 2.44 and LLD 23 differ by design: each
//! bald personality follows its own reference.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use std::path::Path;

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

fn lld(linker: &Path) -> bool {
    linker.file_name().is_some_and(|name| name.to_string_lossy().starts_with("ld.lld"))
}

fn section(t: &AsmLinks, name: &str) -> Vec<u8> {
    let image = Image::read(&t.path("out"));
    image.contents(image.expect(name)).to_vec()
}

/// LLD's scalar assignments are absolute; GNU's remain relative to
/// `.data`. Each frontend retains its own RELRO policy.
#[test]
fn script_symbol_geometry_and_relro_follow_each_personality() {
    let Some(t) = setup() else { return };
    let object = t.obj(
        "layout",
        ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\",@progbits\n.long 7\n\
         .data\n.quad 9\n.section .data.rel.ro,\"aw\",@progbits\n.quad _start\n",
    );
    t.write(
        "s.ld",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } \
         .data : { start = .; *(.data) end = .; size = end - start; \
         number = 4; origin = SEGMENT_START(\"text-segment\", 0x70000); } \
         .data.rel.ro : { *(.data.rel.ro) } }",
    );
    let mut expected = None;
    for linker in t.gnu_lld_and_bald() {
        t.link_ok(&linker, &["-shared", &object, "-T", "s.ld"]);
        let symbols = Image::read(&t.path("out")).symbols();
        let lld = lld(&linker);
        let values: Vec<u64> = ["end", "size", "number"]
            .iter()
            .map(|name| symbols[*name] - if lld && *name != "end" { 0 } else { symbols["start"] })
            .chain([symbols["origin"]])
            .collect();
        assert_eq!(expected.get_or_insert_with(|| values.clone()), &values, "{linker:?}");
        let headers = t.readelf("-lW");
        if lld {
            assert!(headers.contains("GNU_RELRO"), "{linker:?}: {headers}");
        } else {
            let rwe = headers.lines().any(|line| line.contains("LOAD") && line.contains("RWE"));
            assert!(rwe && !headers.contains("GNU_RELRO"), "{linker:?}: {headers}");
        }
    }
}

#[test]
fn script_start_and_segment_start_follow_each_personality() {
    let Some(t) = setup() else { return };
    let object = t.obj("start", ".text\n.globl _start\n_start: ret\n");
    t.write("s.ld", "SECTIONS { .text : { *(.text) } segment = SEGMENT_START(\"text-segment\", 0x70000); }");
    for (mode, start, segment) in [("ld.bfd", 0, 0x900000), ("ld.lld", 0x900000, 0x70000)] {
        t.link_ok(&t.bald(mode), &[&object, "-T", "s.ld", "--image-base=0x900000"]);
        let image = Image::read(&t.path("out"));
        assert_eq!((image.symbol("_start"), image.symbol("segment")), (start, segment), "{mode}");
    }
}

#[test]
fn sort_by_name_pattern_union_follows_each_personality() {
    let Some(t) = setup() else { return };
    let object = t.obj(
        "sort",
        ".text\n.globl _start\n_start: ret\n.section .piece.z,\"aw\",@progbits\n.byte 2\n\
         .section .piece.a,\"aw\",@progbits\n.byte 1\n",
    );
    t.write(
        "s.ld",
        "SECTIONS { . = 0x10000; .text : { *(.text) } \
         .sorted : { *(SORT_BY_NAME(.piece.z*) SORT_BY_NAME(.piece.a*)) } }",
    );
    for linker in t.gnu_lld_and_bald() {
        t.link_ok(&linker, &[&object, "-T", "s.ld"]);
        assert_eq!(section(&t, ".sorted"), if lld(&linker) { [2, 1] } else { [1, 2] }, "{linker:?}");
    }
}

#[test]
fn init_priority_sort_follows_each_personality() {
    let Some(t) = setup() else { return };
    let arrays: String =
        [(".init_array", 99), (".init_array.1", 1), (".init_array.65535", 65535), (".init_array.0", 0)]
            .iter()
            .map(|(name, value)| format!(".section {name},\"aw\",@init_array\n.quad {value}\n"))
            .collect();
    let object = t.obj("priority", &format!(".text\n.globl _start\n_start: ret\n{arrays}"));
    t.write(
        "s.ld",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .init_array : { *(SORT_BY_INIT_PRIORITY(.init_array*)) } }",
    );
    let lld_order: Vec<u8> = [0u64, 1, 65535, 99].iter().flat_map(|value| value.to_le_bytes()).collect();
    let mut gnu_order = None;
    for linker in t.gnu_lld_and_bald() {
        t.link_ok(&linker, &[&object, "-T", "s.ld"]);
        let contents = section(&t, ".init_array");
        if lld(&linker) {
            assert_eq!(contents, lld_order, "{linker:?}");
        } else {
            assert_eq!(gnu_order.get_or_insert_with(|| contents.clone()), &contents, "{linker:?}");
        }
    }
}
