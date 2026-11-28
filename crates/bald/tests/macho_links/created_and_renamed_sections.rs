use crate::support::{Ld64Pairs, MACOS13, header_section, macho_tools, section_bytes};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::chained_imports;
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::{assert_success, llvm_tool};

#[test]
fn created_pieces_append_to_one_output_section() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.asm(
        ".text\n.globl _entry\n_entry:ret\n.data\n.globl _d\n_d:.byte 1,2,3,4\n.zerofill __DATA,__bss,_z,4,2\n\
         .section __TEXT,__info_plist\n.asciz \"obj\"\n",
    );
    t.write("eight", "ABCDEFGH");
    t.write("two", "xy");
    let plist = ("__TEXT", "__info_plist");
    for (flags, (segment, name), expected) in [
        (&["-sectcreate", "__TEXT", "__info_plist", "eight"][..], plist, &b"obj\0ABCDEFGH"[..]),
        (
            &["-sectcreate", "__TEXT", "__info_plist", "eight", "-sectcreate", "__TEXT", "__info_plist", "two"],
            plist,
            b"obj\0ABCDEFGHxy",
        ),
        (&["-sectcreate", "__DATA", "__data", "eight"], ("__DATA", "__data"), b"\x01\x02\x03\x04ABCDEFGH"),
        (&["-add_empty_section", "__TEXT", "__info_plist"], plist, b"obj\0"),
    ] {
        for reference in [false, true] {
            let image = t.link(reference, &[&obj], &[&["-dylib"], flags].concat());
            let count = image.sections().iter().filter(|s| s.segment == segment && s.name == name).count();
            assert_eq!(count, 1, "{flags:?} reference={reference}");
            assert_eq!(section_bytes(&image, segment, name), expected, "{flags:?} reference={reference}");
        }
        // Fixed byte pieces stay exact even when ordinary atoms reserve space.
        let image = t.link(false, &[&obj], &[&["-dylib", "--incremental"], flags].concat());
        assert_eq!(section_bytes(&image, segment, name), expected, "{flags:?} --incremental");
    }
    let common = t.asm(".comm _common,4,2\n");
    for (input, name) in [(&obj, "__bss"), (&common, "__common")] {
        for reference in [false, true] {
            let out = t.link_as(
                reference,
                "arm64",
                MACOS13,
                &[input],
                &["-dylib", "-sectcreate", "__DATA", name, "eight"],
                true,
            );
            let image = Image::read(&out);
            let section = header_section(&image, "__DATA", name).unwrap();
            assert_eq!((section.size, section.flags), (12, 1), "{name} reference={reference}");
            if name == "__bss" {
                assert_success(
                    &llvm_tool("llvm-readobj").arg("--file-headers").arg(&out).output().unwrap(),
                    "llvm-readobj",
                );
            }
        }
    }
    let pieces: Vec<String> = (0..16).map(|i| format!("__piece{i}")).collect();
    let mut flags: Vec<&str> = pieces.iter().flat_map(|p| ["-sectcreate", "__DATA", p, "two"]).collect();
    flags.extend(["-sectcreate", "__DATA", "__piece0", "eight", "-dylib"]);
    for reference in [false, true] {
        let image = t.link(reference, &[&obj], &flags);
        assert_eq!(section_bytes(&image, "__DATA", "__piece0"), b"xyABCDEFGH", "reference={reference}");
        for piece in &pieces[1..] {
            assert_eq!(section_bytes(&image, "__DATA", piece), b"xy", "{piece} reference={reference}");
        }
    }
}

#[test]
fn renames_apply_to_input_and_synthetic_sections_in_order() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("arm64", "extern int ext; int *const cp=&ext; int d=7; int main(void){return *cp+d;}", &[]);
    for (flags, expected) in [
        (
            &["-rename_segment", "__DATA", "__MYD"][..],
            [("__MYD", "__data"), ("__DATA_CONST", "__const"), ("__DATA_CONST", "__got")],
        ),
        (&["-rename_segment", "__DATA_CONST", "__RO"], [("__DATA", "__data"), ("__RO", "__const"), ("__RO", "__got")]),
        (
            &["-rename_section", "__DATA", "__const", "__DATA", "__cx"],
            [("__DATA", "__data"), ("__DATA", "__cx"), ("__DATA_CONST", "__got")],
        ),
        (
            &["-rename_segment", "__DATA", "__MYD", "-rename_segment", "__DATA_CONST", "__RO"],
            [("__MYD", "__data"), ("__RO", "__const"), ("__RO", "__got")],
        ),
    ] {
        for reference in [false, true] {
            let all = [&["-undefined", "dynamic_lookup"], flags].concat();
            let out = t.link_as(reference, "arm64", MACOS13, &[&obj], &all, true);
            let image = Image::read(&out);
            for (segment, name) in expected {
                assert!(
                    header_section(&image, segment, name).is_some(),
                    "{flags:?} {segment},{name} reference={reference}"
                );
            }
            let imports = chained_imports(&image.data);
            assert!(imports.iter().any(|(name, _)| name == "_ext"), "{flags:?} reference={reference}: {imports:?}");
        }
    }
    for reference in [false, true] {
        let flags = ["-undefined", "dynamic_lookup", "-rename_section", "__DATA", "__data", "__DATA_CONST", "__got"];
        t.fails(reference, &[&obj], &flags);
    }
}

#[test]
fn renamed_pieces_merge_and_relocations_follow_them() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.asm(
        ".text\n.globl _main\n_main: ret\n.data\n.globl _dd\n_dd: .long 8\n.section __DATA,__mydata\n.globl _md\n\
         _md: .long 7\n.section CUSTOM,__custom\n.globl _custom\n_custom: .long 9\n.section __DATA,__ptr\n\
         .globl _pointer\n_pointer: .quad _md\n.section __TEXT,__cstring,cstring_literals\n.globl _string\n\
         _string: .asciz \"rename\"\n",
    );
    let renames = [
        "-rename_section",
        "__DATA",
        "__mydata",
        "__DATA",
        "__data",
        "-rename_segment",
        "CUSTOM",
        "__DATA",
        "-rename_section",
        "__TEXT",
        "__cstring",
        "__DATA",
        "__cs",
    ];
    for reference in [false, true] {
        let image = t.link(reference, &[&obj], &[&["-no_fixup_chains"], &renames[..]].concat());
        let data = header_section(&image, "__DATA", "__data").unwrap();
        assert_eq!(data.size, 8, "reference={reference}");
        let bytes = section_bytes(&image, "__DATA", "__data");
        for (name, value) in [("_dd", 8), ("_md", 7)] {
            let offset = (image.value(name) - data.address) as usize;
            assert_eq!(bytes[offset..offset + 4], u32::to_le_bytes(value), "{name} reference={reference}");
        }
        assert_eq!(section_bytes(&image, "__DATA", "__custom"), 9u32.to_le_bytes(), "reference={reference}");
        let mask = (1 << 36) - 1;
        let pointer = Le::get_at::<u64>(&section_bytes(&image, "__DATA", "__ptr"), 0);
        assert_eq!(pointer & mask, image.value("_md") & mask, "reference={reference}");
        assert_eq!(section_bytes(&image, "__DATA", "__cs"), b"rename\0", "reference={reference}");
        assert!(header_section(&image, "__DATA", "__mydata").is_none(), "reference={reference}");
        assert!(header_section(&image, "CUSTOM", "__data").is_none(), "reference={reference}");
    }
    t.fails(false, &[&obj], &["-rename_segment", "__TEXT", "MOVED"]);
    t.write("extra", "END!");
    let flags = [
        "--incremental",
        "-rename_section",
        "__DATA",
        "__mydata",
        "__DATA",
        "__data",
        "-sectcreate",
        "__DATA",
        "__mydata",
        "extra",
        "-no_fixup_chains",
    ];
    let image = t.link(false, &[&obj], &flags);
    assert_eq!(section_bytes(&image, "__DATA", "__data"), b"\x08\0\0\0\x07\0\0\0END!");
}
