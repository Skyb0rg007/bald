use crate::support::{Ld64Pairs, MACOS13, llvm_archive, macho_tools, macos11_pairs};
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::exports_text;

const ARCHES: [&str; 2] = ["arm64", "x86_64"];
const MAIN: &str = ".text\n.globl _main\n_main:ret\n.subsections_via_symbols\n";
const API: &str = ".text\n.globl _api\n_api:ret\n.subsections_via_symbols\n";
const MH_WEAK_DEFINES: u32 = 0x8000;

#[test]
fn a_forced_common_is_a_definition() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ARCHES {
        let main = t.asm(arch, MAIN);
        let common = t.asm(arch, ".comm _common,8,3\n");
        for gc in [&[][..], &["-dead_strip"]] {
            for reference in [false, true] {
                let flags = [&["-dylib"], gc, &["-u", "_common"]].concat();
                let (image, _) = t.link_ok(arch, reference, &[&main, &common], &flags);
                assert!(image.has("_common") && image.value("_common") > 0, "{arch} {flags:?} reference={reference}");
            }
        }
    }
}

#[test]
fn forced_boundary_symbols_are_synthesized_without_input_symbols() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ARCHES {
        let main = t.asm(arch, MAIN);
        for name in [
            "section$start$__DATA$__created",
            "section$end$__DATA$__created",
            "segment$start$__DATA",
            "segment$end$__DATA",
        ] {
            for reference in [false, true] {
                let (image, _) = t.link_ok(arch, reference, &[&main], &["-dylib", "-u", name]);
                assert!(image.segment("__DATA").is_some(), "{arch} {name} reference={reference}");
                if name.starts_with("section$") {
                    let created = image.section("__DATA", "__created");
                    assert_eq!(created.map(|s| s.size), Some(0), "{arch} {name} reference={reference}");
                }
            }
        }
    }
}

#[test]
fn explicit_exports_extract_archive_members() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ARCHES {
        let main = t.asm(arch, MAIN);
        let api = t.asm(arch, ".text\n.globl _api\n_api:ret\n");
        let archive = llvm_archive(&t.path(&format!("{arch}.a")), &[&api]);
        for reference in [false, true] {
            let (image, _) = t.link_ok(arch, reference, &[&main, &archive], &["-dylib", "-exported_symbol", "_api"]);
            assert!(image.has("_api"), "{arch} reference={reference}");
        }
    }
}

#[test]
fn explicit_exports_root_executable_code() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ARCHES {
        let main = t.asm(arch, MAIN);
        let api = t.asm(arch, API);
        for pattern in ["_api", "_ap*"] {
            for reference in [false, true] {
                let flags = ["-e", "_main", "-static", "-dead_strip", "-exported_symbol", pattern];
                let (image, _) = t.link_ok(arch, reference, &[&main, &api], &flags);
                assert!(image.has("_api"), "{arch} {pattern} reference={reference}");
            }
        }
    }
}

#[test]
fn localized_dylib_code_can_be_dead_stripped() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for (arch, call) in [("arm64", "bl"), ("x86_64", "callq")] {
        let main = t.asm(arch, MAIN);
        let hidden =
            t.asm(arch, &format!(".text\n.globl _hidden\n_hidden:{call} _missing\nret\n.subsections_via_symbols\n"));
        for localize in [["-unexported_symbol", "_hidden"], ["-exported_symbol", "_main"]] {
            for reference in [false, true] {
                let flags = [&["-dylib", "-dead_strip"][..], &localize].concat();
                let (image, _) = t.link_ok(arch, reference, &[&main, &hidden], &flags);
                assert!(!image.has("_hidden"), "{arch} {localize:?} reference={reference}");
            }
        }
    }
}

#[test]
fn missing_explicit_exports_are_diagnosed() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ARCHES {
        let main = t.asm(arch, MAIN);
        for reference in [false, true] {
            let (_, log) = t.link(arch, reference, &[&main], &["-dylib", "-exported_symbol", "_missing"], false);
            assert!(log.contains("_missing"), "{arch} reference={reference}: {log}");
        }
        t.link_ok(arch, false, &[&main], &["-dylib", "-exported_symbol", "_optional*"]);
        t.link_ok(arch, false, &[&main], &["-dylib", "-exported_symbol", "_missing", "-undefined", "dynamic_lookup"]);
        let common = t.asm(arch, ".comm _common,8,3\n");
        t.link_ok(arch, false, &[&main, &common], &["-dylib", "-exported_symbol", "_common"]);
        let (image, _) =
            t.link_ok(arch, false, &[&main, &common], &["-dylib", "-dead_strip", "-exported_symbol", "_common"]);
        assert!(image.has("_common"), "{arch}");
    }
}

#[test]
fn ordinary_strong_definitions_are_exported() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("arm64", "int public_data=7; int public_fn(void){return public_data;}", &[]);
    for reference in [false, true] {
        let image = t.link_as(reference, "arm64", MACOS13, &[&obj], &["-dylib"], true);
        let exports = exports_text(&image);
        assert!(exports.contains("_public_fn") && exports.contains("_public_data"), "reference={reference}: {exports}");
    }
}

#[test]
fn export_lists_unhide_auto_hidden_but_not_private_weak_definitions() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.asm(
        ".text\n.globl _x\n.weak_def_can_be_hidden _x\n_x: ret\n.globl _private\n.private_extern _private\n\
         .weak_definition _private\n_private: ret\n",
    );
    for reference in [false, true] {
        let hidden = t.link_as(reference, "arm64", MACOS13, &[&obj], &["-dylib"], true);
        let exports = exports_text(&hidden);
        assert!(!exports.contains("_x"), "reference={reference}: {exports}");
        let flags = ["-dylib", "-exported_symbol", "_x", "-exported_symbol", "_private"];
        let exposed = t.link_as(reference, "arm64", MACOS13, &[&obj], &flags, true);
        let exports = exports_text(&exposed);
        assert!(exports.contains("_x") && !exports.contains("_private"), "reference={reference}: {exports}");
        let flags = Image::read(&exposed).header_flags();
        assert!(flags & MH_WEAK_DEFINES != 0, "reference={reference}");
    }
}
