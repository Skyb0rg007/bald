use crate::support::{llvm_archive, macho_tools, macos11_pairs};
use bald_test_support_macho::macho::{assert_success, llvm_tool};
use std::path::{Path, PathBuf};

const MAIN: &str = ".text\n.globl _main\n_main:ret\n";

fn archive(members: &[&Path]) -> PathBuf {
    llvm_archive(&members[0].with_extension("a"), members)
}

#[test]
fn library_object_names_are_searched_verbatim() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    let search = format!("-L{}", t.md.dir.path().display());
    for arch in ["arm64", "x86_64"] {
        let main = t.asm(arch, MAIN);
        let obj = t.asm(arch, ".text\n.globl _crt\n_crt:ret\n");
        let library = format!("-l{}", obj.file_name().unwrap().to_str().unwrap());
        for reference in [false, true] {
            for order in ["-search_paths_first", "-search_dylibs_first"] {
                let (image, _) = t.link_ok(arch, reference, &[&main], &["-dylib", &search, &library, order]);
                assert!(image.has("_crt"), "{arch} {order} reference={reference}");
            }
        }
    }
}

#[test]
fn objc_does_not_force_load_metadata_only_members() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let main = t.asm(arch, MAIN);
        for section in ["__cfstring", "__objc_methname", "__objc_imageinfo"] {
            // The missing reference makes an unwanted extraction observable.
            let obj = t.asm(arch, &format!(".section __DATA,{section}\n.quad _missing\n"));
            let archive = archive(&[&obj]);
            for reference in [false, true] {
                t.link_ok(arch, reference, &[&main, &archive], &["-dylib", "-ObjC"]);
            }
        }
        for section in ["__objc_classlist", "__objc_catlist"] {
            let obj = t.asm(
                arch,
                &format!(
                    ".data\n.globl _OBJC_CLASS_$_Fixture\n_OBJC_CLASS_$_Fixture:.quad 0\n\
                     .section __DATA,{section},regular,no_dead_strip\n.quad _OBJC_CLASS_$_Fixture\n"
                ),
            );
            let archive = archive(&[&obj]);
            for reference in [false, true] {
                let (image, _) = t.link_ok(arch, reference, &[&main, &archive], &["-dylib", "-ObjC"]);
                assert!(image.has("_OBJC_CLASS_$_Fixture"), "{arch} {section} reference={reference}");
            }
        }
    }
}

/// The libLTO path is given explicitly so the same test works on Linux.
#[test]
fn mixed_archives_keep_native_members_force_loaded() {
    if !macho_tools() {
        return;
    }
    let libdir = llvm_tool("llvm-config").arg("--libdir").output().unwrap();
    assert_success(&libdir, "llvm-config");
    let libdir = PathBuf::from(String::from_utf8_lossy(&libdir.stdout).trim());
    let Some(library) = ["libLTO.so", "libLTO.dylib"].iter().map(|name| libdir.join(name)).find(|p| p.is_file()) else {
        eprintln!("skipping: no libLTO in {}", libdir.display());
        return;
    };
    let library = library.to_str().unwrap();
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let main = t.asm(arch, MAIN);
        let bitcode = t.cc(arch, "int bitcode_member(void) { return 7; }\n", &["-emit-llvm"], "c");
        let native = t.asm(
            arch,
            ".text\n.globl _native,_OBJC_CLASS_$_Fixture\n_native:\n_OBJC_CLASS_$_Fixture:ret\n\
             .section __DATA,__objc_classlist,regular,no_dead_strip\n.quad _native\n",
        );
        let archive = archive(&[&native, &bitcode]);
        let path = archive.to_str().unwrap();
        for mode in [&["-ObjC"][..], &["-all_load"], &["-force_load", path]] {
            let inputs: &[&Path] = if mode.len() == 2 { &[&main] } else { &[&main, &archive] };
            for reference in [false, true] {
                let flags = [&["-dylib"], mode, &["-lto_library", library]].concat();
                let (image, _) = t.link_ok(arch, reference, inputs, &flags);
                assert!(image.has("_native"), "{arch} {mode:?} reference={reference}");
            }
        }
    }
}
