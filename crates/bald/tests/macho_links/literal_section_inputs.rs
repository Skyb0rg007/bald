use crate::support::{Ld64Pairs, header_section, macho_tools, macos11_pairs, section_bytes};
use std::collections::BTreeSet;

const MAIN: &str = ".text\n.globl _main\n_main:ret\n.subsections_via_symbols\n";

#[test]
fn unterminated_cstring_sections_are_rejected() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let main = t.asm(arch, MAIN);
        let bad = t.asm(arch, ".section __TEXT,__cstring,cstring_literals\n.ascii \"unterminated\"\n");
        for reference in [false, true] {
            let (_, log) = t.link(arch, reference, &[&main, &bad], &["-dylib"], false);
            assert!(log.contains("null terminated"), "{arch} reference={reference}: {log}");
        }
        let good = t.asm(arch, ".section __TEXT,__cstring,cstring_literals\n.asciz \"terminated\"\n");
        t.link_ok(arch, false, &[&main, &good], &["-dylib"]);
    }
}

/// Rejected as Bald's `-r` rejects them; LLD silently loses the bytes.
#[test]
fn conflicting_section_types_cannot_discard_initialized_data() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let main = t.asm(arch, MAIN);
        let zero = t.asm(arch, ".zerofill __DATA,__mixed,_zero,8,3\n");
        let data = t.asm(arch, ".section __DATA,__mixed,regular\n.globl _value\n_value:.quad 123\n");
        for objects in [[&main, &zero, &data], [&main, &data, &zero]] {
            let (_, log) = t.link(arch, false, &objects.map(|p| p.as_path()), &["-dylib"], false);
            assert!(log.contains("conflicting section types"), "{arch}: {log}");
        }
    }
}

#[test]
fn objc_cstring_sections_merge_with_cstrings_unless_separated() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.asm(
        ".section __TEXT,__cstring,cstring_literals\n.globl _plain\n_plain: .asciz \"same\"\n\
         .section __TEXT,__objc_classname,cstring_literals\n.globl _class\n_class: .asciz \"same\"\n\
         .section __TEXT,__objc_methtype,cstring_literals\n.globl _type\n_type: .asciz \"same\"\n\
         .subsections_via_symbols\n",
    );
    for (flags, separate) in [
        (&[][..], false),
        (&["--no-separate-cstring-literal-sections"], false),
        (&["--separate-cstring-literal-sections"], true),
        (&["--separate-cstring-literal-sections", "--no-separate-cstring-literal-sections"], false),
    ] {
        for reference in [false, true] {
            let image = t.link(reference, &[&obj], &[&["-dylib"], flags].concat());
            let addresses: BTreeSet<u64> = ["_plain", "_class", "_type"].iter().map(|n| image.value(n)).collect();
            assert_eq!(addresses.len(), if separate { 3 } else { 1 }, "{flags:?} reference={reference}");
            assert_eq!(section_bytes(&image, "__TEXT", "__cstring"), b"same\0", "{flags:?} reference={reference}");
            for name in ["__objc_classname", "__objc_methtype"] {
                let present = header_section(&image, "__TEXT", name).is_some();
                assert_eq!(present, separate, "{flags:?} {name} reference={reference}");
            }
        }
    }
}
