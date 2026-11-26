#![cfg(target_os = "linux")]
//! Warnings bald shares with ld64.lld, and their promotion to errors by
//! `-fatal_warnings`, with warm and fresh incremental bald links agreeing.

use crate::support::macho_tools;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::lld_pairs::Image;
use std::path::{Path, PathBuf};

fn dylib(arch: &str) -> Vec<&str> {
    vec!["-arch", arch, "-platform_version", "macos", "13", "13", "-dylib", "-install_name", "/usr/lib/libtest.dylib"]
}

fn linkers(t: &AsmLinks) -> [PathBuf; 2] {
    [reference_lld_path(Flavor::Ld64Lld), t.bald("ld64.lld")]
}

/// The link's success and stderr.
fn link(t: &AsmLinks, linker: &Path, args: &[&str]) -> (bool, String) {
    let output = t.link_to(linker, "out", args, false);
    (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn unsafe_dylibs_obey_fatal_warnings() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    t.obj_for("lib", "arm64-apple-macos", &[], ".globl _f\n_f: ret\n");
    let base = dylib("arm64");
    for safe in [false, true] {
        let build = [&base[..], if safe { &["-application_extension"][..] } else { &[] }, &["lib.o"]].concat();
        t.link_to_ok(&reference_lld_path(Flavor::Ld64Lld), "library.dylib", &build, false);
        let flags = if safe { "" } else { "flags: [ not_app_extension_safe ]\n" };
        t.write(
            "library.tbd",
            &format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /usr/lib/libinput.dylib\n{flags}...\n"
            ),
        );
        let attributes = if safe { "" } else { "\"not_app_extension_safe\"" };
        t.write(
            "library.json.tbd",
            &format!(
                "{{\"tapi_tbd_version\": 5, \"main_library\": {{\"target_info\": [{{\"target\": \"arm64-macos\"}}], \
                 \"install_names\": [{{\"name\": \"/usr/lib/libinput.dylib\"}}], \
                 \"flags\": [{{\"attributes\": [{attributes}]}}]}}}}"
            ),
        );
        for library in ["library.dylib", "library.tbd", "library.json.tbd"] {
            let args = [&base[..], &["-application_extension", library]].concat();
            for linker in linkers(&t) {
                let (success, stderr) = link(&t, &linker, &args);
                assert!(success, "{linker:?} {library}:\n{stderr}");
                assert_eq!(stderr.contains("unsafe dylib"), !safe, "{linker:?} {library}:\n{stderr}");
                let (success, stderr) = link(&t, &linker, &[&args[..], &["-fatal_warnings"]].concat());
                assert_eq!(success, safe, "{linker:?} {library}:\n{stderr}");
            }
            for _ in 0..2 {
                let warning = t.incremental_pair(&t.bald("ld64.lld"), &args, true);
                assert_eq!(warning.contains("unsafe dylib"), !safe, "{library}:\n{warning}");
            }
        }
    }
}

#[test]
fn invalid_directive_versions_obey_fatal_warnings() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let base = [&dylib("arm64")[..], &["directive.tbd"]].concat();
    for (directive, field) in [
        ("$ld$install_name$osBAD$/new", Some("os")),
        ("$ld$previous$/old$$1$BAD$14$_f$", Some("start")),
        ("$ld$previous$/old$$1$10$BAD$_f$", Some("end")),
        ("$ld$previous$/old$BAD$1$10$14$_f$", Some("compatibility")),
        ("$ld$hide$osBAD$_f", Some("hidden")),
        ("$ld$previous$/old$BAD$2$10$14$_f$", None),
        ("$ld$previous$/old$BAD$1$14$15$_f$", None),
        ("$ld$install_name$os12$/new", None),
    ] {
        t.write(
            "directive.tbd",
            &format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /usr/lib/libinput.dylib\n\
                 exports:\n  - targets: [ arm64-macos ]\n    symbols: [ '{directive}' ]\n...\n"
            ),
        );
        for linker in linkers(&t) {
            for fatal in [false, true] {
                let args = [&base[..], if fatal { &["-fatal_warnings"][..] } else { &[] }].concat();
                let (success, stderr) = link(&t, &linker, &args);
                assert_eq!(success, !(fatal && field.is_some()), "{directive} {linker:?}:\n{stderr}");
                if let Some(field) = field {
                    assert!(stderr.contains(&format!("failed to parse {field} version")), "{directive}:\n{stderr}");
                }
            }
        }
        for _ in 0..2 {
            let warning = t.incremental_pair(&t.bald("ld64.lld"), &base, true);
            assert_eq!(warning.contains("failed to parse"), field.is_some(), "{directive}:\n{warning}");
        }
    }
}

#[test]
fn objc_imageinfo_warns_and_normalizes() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let base = [&dylib("arm64")[..], &["info.o"]].concat();
    for (record, warning) in [
        (".byte 0", Some("invalid __objc_imageinfo size")),
        (".long 1, 0", Some("invalid __objc_imageinfo version")),
        (".long 0, 64", None),
    ] {
        t.obj_for(
            "info",
            "arm64-apple-macos",
            &[],
            &format!(".section __DATA,__objc_imageinfo,regular,no_dead_strip\n{record}\n"),
        );
        for linker in linkers(&t) {
            let (success, stderr) = link(&t, &linker, &base);
            assert!(success, "{linker:?} {record}:\n{stderr}");
            if let Some(warning) = warning {
                assert!(stderr.contains(warning), "{linker:?} {record}:\n{stderr}");
            }
            let image = Image::read(&t.path("out"));
            let info = image.sections().into_iter().find(|section| section.name == "__objc_imageinfo").unwrap();
            let start = info.file_offset as usize;
            let data = &image.data[start..start + info.size as usize];
            let expected: &[u8] = if warning.is_some() { &[0; 8] } else { &[0, 0, 0, 0, 64, 0, 0, 0] };
            assert_eq!(data, expected, "{linker:?} {record}");
            let (success, stderr) = link(&t, &linker, &[&base[..], &["-fatal_warnings"]].concat());
            assert_eq!(success, warning.is_none(), "{linker:?} {record}:\n{stderr}");
        }
    }
}

#[test]
fn private_exports_obey_fatal_warnings() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let bald = t.bald("ld64.lld");
    for (arch, target) in [("x86_64", "x86_64-apple-macos"), ("arm64", "arm64-apple-macos")] {
        t.obj_for("hidden", target, &[], ".globl _private\n.private_extern _private\n_private: ret\n");
        t.obj_for("public", target, &[], ".globl _public\n_public: ret\n");
        t.obj_for(
            "weak-hidden",
            target,
            &[],
            ".globl _weak\n.weak_definition _weak\n.private_extern _weak\n_weak: ret\n",
        );
        t.obj_for("weak-visible", target, &[], ".globl _weak\n.weak_definition _weak\n_weak: ret\n");
        let base = dylib(arch);
        let flags = [&base[..], &["-exported_symbol", "_private", "hidden.o"]].concat();
        let fatal = [&flags[..], &["-fatal_warnings"]].concat();
        for linker in linkers(&t) {
            let (success, stderr) = link(&t, &linker, &flags);
            assert!(success, "{linker:?} {arch}:\n{stderr}");
            assert!(stderr.contains("cannot export hidden symbol _private"), "{linker:?} {arch}:\n{stderr}");
            let (success, stderr) = link(&t, &linker, &fatal);
            assert!(!success, "{linker:?} {arch}:\n{stderr}");
            for inputs in [&["hidden.o"][..], &["-exported_symbol", "_public", "public.o"]] {
                let (success, stderr) = link(&t, &linker, &[&base[..], inputs, &["-fatal_warnings"]].concat());
                assert!(success, "{linker:?} {arch} {inputs:?}:\n{stderr}");
            }
        }
        let mut warning = String::new();
        for _ in 0..2 {
            warning = t.incremental_pair(&bald, &flags, true);
            assert_eq!(warning.matches("cannot export hidden symbol _private").count(), 1, "{arch}:\n{warning}");
        }
        assert!(warning.contains("null-link"), "{arch}:\n{warning}");
        t.incremental_pair(&bald, &fatal, false);
        for linker in linkers(&t) {
            for objects in [["weak-hidden.o", "weak-visible.o"], ["weak-visible.o", "weak-hidden.o"]] {
                let args = [&base[..], &["-exported_symbol", "_weak", "-fatal_warnings"], &objects].concat();
                let (success, stderr) = link(&t, &linker, &args);
                assert!(success, "{linker:?} {arch} {objects:?}:\n{stderr}");
            }
        }
    }
}

#[test]
fn ignored_options_obey_fatal_warnings() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let bald = t.bald("ld64.lld");
    t.write(
        "libSystem.tbd",
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n\
         install-name: /usr/lib/libSystem.B.dylib\n...\n",
    );
    for (arch, target) in [("x86_64", "x86_64-apple-macos"), ("arm64", "arm64-apple-macos")] {
        t.obj_for("main", target, &[], ".globl _main\n_main: ret\n");
        let base =
            ["-arch", arch, "-platform_version", "macos", "13", "13", "-e", "_main", "-L.", "-lSystem", "main.o"];
        for (option, warning) in [
            (&["-mark_dead_strippable_dylib"][..], "only has effect with -dylib"),
            (&["-why_live", "_main"], "no effect without -dead_strip"),
        ] {
            let args = [&base[..], option].concat();
            let fatal = [&args[..], &["-fatal_warnings"]].concat();
            for linker in linkers(&t) {
                let (success, stderr) = link(&t, &linker, &args);
                assert!(success, "{linker:?} {arch} {option:?}:\n{stderr}");
                assert!(stderr.contains(warning), "{linker:?} {arch} {option:?}:\n{stderr}");
                let (success, stderr) = link(&t, &linker, &fatal);
                assert!(!success, "{linker:?} {arch} {option:?}:\n{stderr}");
            }
            for (args, success) in [(&args, true), (&args, true), (&fatal, false), (&args, true)] {
                t.incremental_pair(&bald, args, success);
            }
        }
        for flags in [&["-dylib", "-mark_dead_strippable_dylib"][..], &["-why_live", "_main", "-dead_strip"], &[]] {
            for linker in linkers(&t) {
                let (success, stderr) = link(&t, &linker, &[&base[..], flags, &["-fatal_warnings"]].concat());
                assert!(success, "{linker:?} {arch} {flags:?}:\n{stderr}");
            }
        }
    }
}
