//! MEMORY regions whose bounds depend on symbols and other regions, a
//! NOLOAD region in raw output, region overflow totals, and the GOT a
//! static script link creates, compared with GNU ld 2.44.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use std::path::PathBuf;

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    let t = AsmLinks::new();
    let linkers = [gnu_ld(), t.bald("ld.bfd")];
    Some((t, linkers))
}

#[test]
fn memory_bounds_resolve_symbols_defsyms_and_other_regions() {
    let Some((t, linkers)) = setup() else { return };
    let defsyms: &[&str] = &["--defsym=base=0x10000", "--defsym=extent=0x100"];
    for (prefix, origin, length, args, start, value) in [
        ("base = 0x10000; extent = 0x100;", "base", "extent", &[][..], 0x10000, 0x10100),
        ("", "base", "extent", defsyms, 0x10000, 0x10100),
        ("", "ORIGIN(later)", "LENGTH(later)", &[], 0, u64::MAX),
        ("base = next; next = 0x10000;", "base", "0x100", &[], 0, 0x100),
    ] {
        t.write(
            "s.ld",
            &format!(
                "{prefix}\nMEMORY {{ first : ORIGIN = {origin}, LENGTH = {length}\n \
                 later : ORIGIN = 0x10000, LENGTH = 0x100 }}\n\
                 SECTIONS {{ .text : {{ *(.text) }} > first value = ORIGIN(first) + LENGTH(first); }}"
            ),
        );
        for linker in &linkers {
            t.link_ok(linker, &[&["entry.o", "-T", "s.ld"], args].concat());
            let image = Image::read(&t.path("out"));
            let what = format!("{linker:?} {prefix:?} {origin} {args:?}");
            assert_eq!((image.symbol("_start"), image.symbol("value")), (start, value), "{what}");
        }
    }
    for expression in ["missing", "ORIGIN(first)"] {
        t.write(
            "s.ld",
            &format!("MEMORY {{ first : ORIGIN = {expression}, LENGTH = 16\nlater : ORIGIN = 0, LENGTH = 16 }}"),
        );
        let output = t.link(&t.bald("ld.bfd"), &["entry.o", "-T", "s.ld"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && !stderr.contains("panicked"), "{expression}: {stderr}");
    }
}

#[test]
fn noload_region_section_takes_no_raw_bytes() {
    let Some((t, linkers)) = setup() else { return };
    let object = t.obj(
        "raw",
        ".section .first,\"aw\",@progbits\n.byte 1\n.section .reserve,\"aw\",@nobits\n.zero 32\n\
         .section .last,\"aw\",@progbits\n.byte 2\n",
    );
    for at in ["", "AT> ram"] {
        t.write(
            "s.ld",
            &format!(
                "MEMORY {{ ram : ORIGIN = 0x1000, LENGTH = 0x100 }}\nSECTIONS {{ .first : {{ *(.first) }} > ram\n\
                 .reserve (NOLOAD) : {{ *(.reserve) }} > ram {at}\n.last : {{ *(.last) }} > ram }}"
            ),
        );
        for linker in &linkers {
            t.link_ok(linker, &[&object, "-T", "s.ld", "--oformat=binary"]);
            assert_eq!(std::fs::read(t.path("out")).unwrap(), [1, 2], "{linker:?} {at:?}");
            t.link_ok(linker, &[&object, "-T", "s.ld"]);
            let last = Image::read(&t.path("out")).expect(".last").clone();
            assert_eq!((last.kind, last.addr), (1, 0x1021), "{linker:?} {at:?}");
        }
    }
}

#[test]
fn region_overflow_reports_each_regions_total() {
    let Some((t, linkers)) = setup() else { return };
    let object = t.obj(
        "overflow",
        ".section .one,\"aw\",@progbits\n.zero 20\n.section .two,\"aw\",@progbits\n.zero 30\n\
         .section .three,\"aw\",@progbits\n.zero 12\n",
    );
    t.write(
        "s.ld",
        "MEMORY { ram : ORIGIN = 0x1000, LENGTH = 16\nother : ORIGIN = 0x2000, LENGTH = 8 }\n\
         SECTIONS { .one : { *(.one) } > ram\n.two : { *(.two) } > ram\n.three : { *(.three) } > other }",
    );
    for linker in &linkers {
        let output = t.link(linker, &[&object, "-T", "s.ld"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{linker:?}");
        for needle in [".one", ".three", "ram' overflowed by 34 bytes", "other' overflowed by 4 bytes"] {
            assert!(stderr.contains(needle), "{linker:?} {needle}: {stderr}");
        }
    }
}

#[test]
fn static_script_link_places_a_writable_got_after_data() {
    let Some((t, linkers)) = setup() else { return };
    let object = t.obj(
        "got",
        ".text\n.globl _start\n_start: mov value@GOTPCREL(%rip), %rax\nret\n.data\n.globl value\nvalue: .quad 7\n",
    );
    t.write("s.ld", "SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } }");
    for linker in &linkers {
        t.link_ok(linker, &["--no-relax", &object, "-T", "s.ld"]);
        let image = Image::read(&t.path("out"));
        let index = |name: &str| image.sections.iter().rposition(|s| s.name == name).unwrap();
        for name in [".got", ".got.plt"] {
            let section = image.expect(name);
            assert_eq!((section.kind, section.flags), (1, 3), "{linker:?} {name}");
        }
        assert!(index(".got") > index(".data"), "{linker:?}");
        let got = image.contents(image.expect(".got"));
        assert_eq!(got, image.symbol("value").to_le_bytes(), "{linker:?}");
        assert_eq!(image.expect(".got.plt").size, 24, "{linker:?}");
    }
}
