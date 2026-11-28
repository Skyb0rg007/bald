use crate::support::{Ld64Pairs, MACOS13, command_string, macho_tools};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::{LC_ID_DYLIB, symbol_table};
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::{assert_success, llvm_tool, objdump};
use std::ffi::OsStr;

const CPU_SUBTYPE_X86_64_LIB64: u32 = 0x8000_0003;
const MH_BINDS_TO_WEAK: u32 = 0x1_0000;

fn cpu_subtype(image: &Image) -> u32 {
    Le::get_at::<u32>(&image.data, 8)
}

#[test]
fn header_symbols_can_name_an_absent_text_section() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let data = t.c("arm64", "int dd=5; int *pd=&dd;", &[]);
    for flags in [&["-dylib", "-dead_strip"][..], &["-bundle", "-dead_strip", "-no_exported_symbols"]] {
        for reference in [false, true] {
            let out = t.link_as(reference, "arm64", MACOS13, &[&data], flags, true);
            assert_success(&llvm_tool("llvm-readobj").arg("--symbols").arg(&out).output().unwrap(), "llvm-readobj");
            let image = Image::read(&out);
            assert!(image.section("__TEXT", "__text").is_none(), "{flags:?} reference={reference}");
            for symbol in symbol_table(&image.data).into_iter().filter(|s| s.n_type & 0xe0 == 0) {
                if ["__mh_dylib_header", "__mh_bundle_header"].contains(&symbol.name.as_str()) {
                    assert_eq!((symbol.n_type & 0xe, symbol.n_sect), (2, 0), "{flags:?} reference={reference}");
                }
            }
        }
    }
}

#[test]
fn bundle_loader_requires_bundle_output() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("arm64", "int main(void){return 0;}", &[]);
    let loader = t.path("loader");
    std::fs::copy(t.link_as(true, "arm64", MACOS13, &[&obj], &["-export_dynamic"], true), &loader).unwrap();
    let loader = loader.to_str().unwrap();
    for kind in ["-dylib", "-execute"] {
        for reference in [false, true] {
            t.fails(reference, &[&obj], &[kind, "-bundle_loader", loader]);
        }
    }
    for reference in [false, true] {
        t.link(reference, &[&obj], &["-bundle", "-bundle_loader", loader]);
    }
}

#[test]
fn final_output_and_dylinker_install_name_name_a_dylib() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("arm64", "int x;", &[]);
    for (flags, expected) in [
        (&["-final_output", "/f/g"][..], "/f/g"),
        (&["-dylinker_install_name", "/d"], "/d"),
        (&["-final_output", "/f/g", "-install_name", "/explicit"], "/explicit"),
        (&["-install_name", "/explicit", "-final_output", "/f/g"], "/explicit"),
    ] {
        for reference in [false, true] {
            let image = t.link(reference, &[&obj], &[&["-dylib"], flags].concat());
            let id = image.commands(LC_ID_DYLIB);
            assert_eq!(command_string(id[0]), expected, "{flags:?} reference={reference}");
        }
    }
}

/// The x86_64 CPU subtype of a dynamic executable carries LIB64; a dylib's
/// and a pre-10.5 executable's do not.
#[test]
fn x86_64_dynamic_executables_set_lib64() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("x86_64", "int main(void){return 0;}", &[]);
    for (flags, expected) in [
        (&[][..], CPU_SUBTYPE_X86_64_LIB64),
        (&["-no_pie"], CPU_SUBTYPE_X86_64_LIB64),
        (&["-dylib"], 3),
        (&["-platform_version", "macos", "10.4", "10.4"], 3),
    ] {
        for reference in [false, true] {
            let image = Image::read(&t.link_as(reference, "x86_64", MACOS13, &[&obj], flags, true));
            assert_eq!(cpu_subtype(&image), expected, "{flags:?} reference={reference}");
        }
    }
}

#[test]
fn an_explicit_arch_is_not_upgraded_by_one_special_object() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let mut ordinary = None;
    for (arch, special, expected) in [("arm64", "arm64e", 0), ("x86_64", "x86_64h", CPU_SUBTYPE_X86_64_LIB64)] {
        let main = t.c(arch, "int global; void *ptr=&global; int main(void){return global;}", &[]);
        let extra = t.c(special, "int extra(void){return 1;}", &[]);
        for reference in [false, true] {
            let image = Image::read(&t.link_as(reference, arch, MACOS13, &[&main, &extra], &[], true));
            assert_eq!(cpu_subtype(&image), expected, "{arch} {special} reference={reference}");
        }
        ordinary = Some(main);
    }
    let ordinary = ordinary.unwrap();
    for arch in ["i386", "armv7", "arm64_32", "foo"] {
        for reference in [false, true] {
            t.link_as(reference, arch, MACOS13, &[&ordinary], &[], false);
        }
    }
    for reference in [false, true] {
        t.run(reference, &["-dylib", ordinary.to_str().unwrap(), "-o", "noarch"].map(OsStr::new), false);
    }
}

#[test]
fn an_executables_own_weak_slots_coalesce() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    for arch in ["arm64", "x86_64"] {
        let obj = t.c(
            arch,
            "__attribute__((weak)) int wv=1; __attribute__((weak)) int wf(void){return 2;} int *pw=&wv; \
             int(*pf)(void)=wf; int main(void){return *pw+pf();}",
            &[],
        );
        for reference in [false, true] {
            let out = t.link_as(reference, arch, MACOS13, &[&obj], &["-no_fixup_chains"], true);
            assert!(Image::read(&out).header_flags() & MH_BINDS_TO_WEAK != 0, "{arch} reference={reference}");
            let weak = objdump(&["--macho", "--weak-bind"], &out);
            assert!(weak.contains("_wv") && weak.contains("_wf"), "{arch} reference={reference}:\n{weak}");
        }
    }
}
