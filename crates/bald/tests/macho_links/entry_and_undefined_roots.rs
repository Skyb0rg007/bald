use crate::support::macho_tools;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::lld_pairs::{LC_MAIN, LldPairs};

#[test]
fn dynamic_executables_enter_main_and_require_it() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        let obj = t.asm(arch, ".text\n.globl _main, __start\n_main: ret\n__start: ret\n.subsections_via_symbols\n");
        let stub = t.stub("");
        for image in t.both(arch, &[&obj, &stub], &["-dead_strip"]) {
            assert!(image.has("_main"), "{arch}");
            assert!(!image.has("__start"), "{arch}");
            let entry = Le::get_at::<u64>(image.commands(LC_MAIN)[0], 8);
            let text = image.section("__TEXT", "__text").unwrap();
            assert_eq!(entry, image.value("_main") - text.address + u64::from(text.file_offset), "{arch}");
        }
        let missing = t.asm(arch, ".text\n.globl __start\n__start: ret\n");
        t.both_fail(arch, &[&missing, &stub], &[]);
    }
}

#[test]
fn static_executables_enter_start_and_require_it() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm(
        "arm64",
        ".text\n.globl start, _main, __start\nstart: ret\n_main: ret\n__start: ret\n.subsections_via_symbols\n",
    );
    let (image, _) = t.link_ok("arm64", false, &[&obj], &["-static", "-dead_strip"]);
    assert!(image.has("start"));
    assert!(!image.has("_main"));
    assert!(!image.has("__start"));
    let missing = t.asm("arm64", ".text\n.globl _start\n_start: ret\n");
    t.link("arm64", false, &[&missing], &["-static"], false);
}

#[test]
fn dylibs_and_bundles_root_no_entry_symbols() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm(
        "arm64",
        ".text\n.globl _main, __start, _api\n_main: ret\n__start: ret\n_api: ret\n.subsections_via_symbols\n",
    );
    for mode in ["-dylib", "-bundle"] {
        for image in t.both("arm64", &[&obj], &[mode, "-dead_strip", "-exported_symbol", "_api"]) {
            assert!(image.has("_api"), "{mode}");
            assert!(!image.has("_main"), "{mode}");
            assert!(!image.has("__start"), "{mode}");
        }
    }
}

#[test]
fn forced_undefined_names_follow_the_undefined_treatment() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm("arm64", ".text\n.globl _api\n_api: ret\n");
    for treatment in ["dynamic_lookup", "warning", "suppress"] {
        for reference in [false, true] {
            let flags = ["-dylib", "-flat_namespace", "-undefined", treatment, "-u", "_missing"];
            let (image, log) = t.link_ok("arm64", reference, &[&obj], &flags);
            assert!(image.has("_missing"), "{treatment} reference={reference}");
            if treatment == "warning" {
                assert!(log.contains("warning"), "reference={reference}: {log}");
            }
        }
    }
    t.both_fail("arm64", &[&obj], &["-dylib", "-u", "_missing"]);
}
