//! Roots of `-r --gc-sections` through two relocatable stages and a final
//! executable, against GNU ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

const INPUT: &str = ".section .text.root,\"ax\",@progbits\n.globl _start\n_start: call live\nmov $weak_missing,%ecx\n\
    test %ecx,%ecx\njz 1f\nmov $99,%eax\n1: mov %eax,%edi\nmov $60,%eax\nsyscall\n.weak weak_missing\n\
    .section .text.live,\"axG\",@progbits,live,comdat\n.globl live\nlive: mov $42,%eax\nret\n\
    .section .text.dead,\"ax\",@progbits\n.globl dead\ndead: call missing_strong\nret\n\
    .section .data.kept,\"aw\",@progbits\n.globl kept\nkept: .quad live\n.section .note.GNU-stack,\"\",@progbits\n";

/// Every RELA section names real sections, and each record a real symbol
/// whose section index is in range or reserved.
fn relocations_in_bounds(t: &AsmLinks, output: &str) {
    let image = Image::read(&t.path(output));
    let count = image.sections.len();
    for section in image.sections.iter().filter(|section| section.kind == 4) {
        assert!((section.link as usize) < count && (section.info as usize) < count, "{output}: {}", section.name);
        let table = &image.sections[section.link as usize];
        for (info, symbol, _) in image.rela_entries(&section.name) {
            assert!(info >> 32 < table.size / table.entsize, "{output}: {} index {}", section.name, info >> 32);
            assert!(usize::from(symbol.shndx) < count || symbol.shndx >= 0xff00, "{output}: {symbol:?}");
        }
    }
}

#[test]
fn partial_gc_roots_survive_two_stages_and_execute() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = t.obj("input", INPUT);
    t.write("keep.ld", "SECTIONS { .text : { KEEP(*(.text.root)) KEEP(*(.text)) *(.text*) } .data : { *(.data*) } }");
    let [gnu, lld, bald, bald_lld] = t.gnu_lld_and_bald();
    for (linker, gnu_options) in [(&gnu, true), (&lld, false), (&bald, true), (&bald_lld, false)] {
        let mut roots: Vec<&[&str]> = vec![
            &["-e", "_start"],
            &["-u", "_start"],
            &["-u", "kept", "-u", "_start"],
            &["-T", "keep.ld", "-u", "live"],
            &["--defsym=alias=_start", "-u", "alias"],
        ];
        if gnu_options {
            roots.push(&["--require-defined=_start"]);
        }
        for root in roots {
            for flags in [[&["--gc-sections"], root].concat(), [root, &["--gc-sections"]].concat()] {
                let mut input = obj.clone();
                for stage in 0..2 {
                    let out = format!("partial{stage}.o");
                    t.link_to_ok(linker, &out, &[&["-r"], &flags[..], &[&input]].concat(), false);
                    relocations_in_bounds(&t, &out);
                    let symbols = Image::read(&t.path(&out)).symbol_records(false);
                    let why = format!("{} {flags:?} stage {stage}", linker.display());
                    assert!(symbols.contains_key("_start") && symbols.contains_key("live"), "{why}");
                    assert!(!symbols.contains_key("dead"), "{why}");
                    if let Some(missing) = symbols.get("missing_strong") {
                        assert_eq!(missing.shndx, 0, "{why}");
                    }
                    input = out;
                }
                t.link_to_ok(linker, "image", &["--gc-sections", "-e", "_start", &input], false);
                assert_eq!(t.exit_code("image"), Some(42), "{} {flags:?}", linker.display());
                t.link_to_ok(linker, "direct", &["--gc-sections", "-e", "_start", &obj], false);
                assert_eq!(t.exit_code("direct"), Some(42), "{} {flags:?}", linker.display());
            }
        }
        // Keeping only a data pointer retains its COMDAT function through
        // relocation closure; removing that root allows both to disappear.
        for (root, kept) in [("kept", true), ("live", false)] {
            t.link_to_ok(linker, "root-control.o", &["-r", "--gc-sections", "-u", root, &obj], false);
            relocations_in_bounds(&t, "root-control.o");
            let symbols = Image::read(&t.path("root-control.o")).symbol_records(false);
            let why = format!("{} -u {root}: {:?}", linker.display(), symbols.keys());
            assert_eq!(symbols.contains_key("kept"), kept, "{why}");
            assert!(symbols.contains_key("live"), "{why}");
            assert!(!symbols.contains_key("_start") && !symbols.contains_key("dead"), "{why}");
        }
    }
}
