#![cfg(target_os = "linux")]
//! Which archive members `-ObjC`, `-all_load` and `-force_load` activate by
//! their language metadata, and how an activated member and a dylib
//! provider order, in retained and fresh links as in ld64.lld.

use crate::dylib_link_fixture::{ARCHES, DylibLinks, Image, binding_program, returning};
use bald_test_support_base::bald_executable;
use bald_test_support_macho::macho::{have_tools, ld64};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn language_metadata_activates_members_in_any_archive_order() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    let sections = [
        ("__TEXT,__swift5_types", true),
        ("__TEXT,__swift5_proto", true),
        ("__DATA,__objc_classlist", true),
        ("__DATA,__objc_catlist", true),
        ("__DATA,__objc_imageinfo", false),
        ("__TEXT,__objc_methname", false),
        ("__DATA,__cfstring", false),
    ];
    for arch in ARCHES {
        let main = t.main(arch);
        for (section, active) in sections {
            let symbol = if section == "__DATA,__objc_classlist" { "_OBJC_CLASS_$_Fixture" } else { "_selected" };
            let word = if section.starts_with("__TEXT,") { ".long 0" } else { ".quad 0" };
            let target = if active { "_dependent" } else { "_missing" };
            let member = t.cc(
                arch,
                &format!(".text\n.globl {symbol}\n{symbol}:ret\n.section {section}\n{word}\n.data\n.quad {target}\n"),
            );
            let dependent = t.cc(arch, ".data\n.globl _dependent\n_dependent:.quad 42\n");
            let archive = t.archive("language.a", &[&member, &dependent]);
            let archive_name = archive.display().to_string();
            let mut modes = vec![vec![], vec!["-ObjC"]];
            if active {
                modes.extend([vec!["-all_load"], vec!["-force_load", &archive_name]]);
            }
            for repeated in [false, true] {
                let mut objects = vec![main.as_path(), archive.as_path()];
                if repeated {
                    objects.push(&archive);
                }
                for flags in &modes {
                    let expected = active && !flags.is_empty();
                    let what = (arch, section, flags, repeated);
                    for reference in [true, false] {
                        let symbols = Image::read(&t.link(arch, &objects, flags, reference, false)).symbols;
                        assert_eq!(symbols.contains_key(symbol), expected, "{what:?} reference {reference}");
                        assert_eq!(symbols.contains_key("_dependent"), expected, "{what:?} reference {reference}");
                    }
                    assert_eq!(
                        Image::read(&t.warm(arch, &objects, flags)).symbols.contains_key(symbol),
                        expected,
                        "{what:?}"
                    );
                }
            }
        }
    }
}

/// Whether `_provider` is defined here, whether `_pointer` holds it, its
/// body and its bindings.
type Provision = (bool, bool, Option<Vec<u8>>, Vec<(&'static str, Vec<String>)>);

fn provision(path: &Path) -> Provision {
    let image = Image::read(path);
    let address = image.defined_address("_provider");
    let pointer = image.u64(image.symbols["_pointer"]);
    assert!(pointer == 0 || Some(pointer) == address, "{}: {pointer:#x} {address:?}", path.display());
    (address.is_some(), pointer != 0, image.body("_provider"), binding_program(path, "_provider"))
}

#[test]
fn activated_members_and_dylib_providers_order_as_in_ld64_lld() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let caller = t.cc(arch, ".data\n.globl _pointer\n_pointer:.quad _provider\n");
        let dylib =
            t.stub(arch, "provider", &format!("exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _provider ]\n"));
        for weak in [false, true] {
            let definition = if weak { ".weak_definition _provider\n" } else { "" };
            let member = t.cc(
                arch,
                &format!(
                    ".text\n.globl _provider\n{definition}_provider:{}\n.section __TEXT,__swift5_types\n.long 0\n",
                    returning(arch, if weak { 44 } else { 55 })
                ),
            );
            let archive = t.archive("providers.a", &[&member]);
            let alias = t.path("providers-alias.a");
            let _ = std::fs::remove_file(&alias);
            std::os::unix::fs::symlink(&archive, &alias).unwrap();
            let alias_name = alias.display().to_string();
            for ordered in [[&dylib, &archive], [&archive, &dylib]] {
                for mode in [&[][..], &["-ObjC"], &["-all_load"], &["-force_load", &alias_name]] {
                    let inputs = [caller.as_path(), ordered[0], ordered[1], &alias];
                    let expected = t.path("provider-reference.dylib");
                    let mut common: Vec<&OsStr> =
                        ["-arch", arch, "-dylib", "-platform_version", "macos", "11", "11", "-no_deduplicate"]
                            .map(AsRef::<OsStr>::as_ref)
                            .to_vec();
                    common.extend(mode.iter().map(AsRef::<OsStr>::as_ref));
                    common.extend(inputs.iter().map(AsRef::<OsStr>::as_ref));
                    let what = (arch, weak, &inputs, mode);
                    let output = Command::new(ld64())
                        .env("BALD_CACHE", "0")
                        .args(&common)
                        .arg("-o")
                        .arg(&expected)
                        .output()
                        .unwrap();
                    if !output.status.success() {
                        assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate symbol"), "{what:?}");
                        let rejected = t.path("provider-rejected.dylib");
                        let output = t.run(
                            &bald_executable(),
                            &[&common[..], &["-o".as_ref(), rejected.as_os_str()]].concat(),
                            false,
                        );
                        assert!(!output.status.success(), "{what:?}");
                        assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate symbol"), "{what:?}");
                        continue;
                    }
                    let warm = t.warm(arch, &inputs, mode);
                    let fresh = t.fresh(arch, &inputs, mode);
                    assert_eq!(provision(&warm), provision(&expected), "{what:?}");
                    assert_eq!(provision(&warm), provision(&fresh), "{what:?}");
                }
            }
        }
    }
}

/// Native language metadata activates IR and a transitive autolinked
/// library in the same closure.
#[test]
fn native_metadata_activates_ir_and_autolinked_libraries() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let Ok(config) = Command::new("llvm-config").arg("--libdir").output() else {
        eprintln!("skipping: llvm-config missing");
        return;
    };
    let library = PathBuf::from(String::from_utf8_lossy(&config.stdout).trim()).join("libLTO.so");
    assert!(library.is_file(), "{}", library.display());
    let library = library.display().to_string();
    let t = DylibLinks::new();
    let search = format!("-L{}", t.path("").display());
    for arch in ARCHES {
        let bitcode = t.md.compile(
            &["clang", "-target", &format!("{arch}-apple-macos11"), "-emit-llvm"],
            "bitcode.c",
            "int bitcode_anchor(void) { return 42; }\n",
            &[],
        );
        let dependency = t.cc(arch, ".data\n.globl _transitive\n_transitive:.quad 42\n");
        t.archive("libtransitive.a", &[&dependency]);
        let native = t.cc(
            arch,
            ".text\n.globl _OBJC_CLASS_$_Mixed\n_OBJC_CLASS_$_Mixed:ret\n\
             .section __DATA,__objc_classlist,regular,no_dead_strip\n.quad _OBJC_CLASS_$_Mixed\n\
             .data\n.quad _bitcode_anchor,_transitive\n.linker_option \"-ltransitive\"\n",
        );
        let archive = t.archive("mixed.a", &[&native, &bitcode]);
        let archive_name = archive.display().to_string();
        for mode in [&["-ObjC"][..], &["-all_load"], &["-force_load", &archive_name]] {
            let flags = [mode, &[&search, "-lto_library", &library]].concat();
            let main = t.main(arch);
            let inputs = [main.as_path(), archive.as_path()];
            let images =
                [t.reference(arch, &inputs, &flags), t.fresh(arch, &inputs, &flags), t.warm(arch, &inputs, &flags)];
            for image in images {
                let symbols = Image::read(&image).symbols;
                for name in ["_OBJC_CLASS_$_Mixed", "_bitcode_anchor", "_transitive"] {
                    assert!(symbols.contains_key(name), "{arch} {mode:?} {name} in {}", image.display());
                }
            }
        }
    }
}
