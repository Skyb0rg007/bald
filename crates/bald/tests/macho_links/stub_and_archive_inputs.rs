use crate::support::macho_tools;
use bald_test_support_base::elf_tools::tools_available;
use bald_test_support_macho::lld_pairs::LldPairs;
use bald_test_support_macho::macho::{assert_success, ld64};
use std::process::Command;

const REFERENCE: &str = ".data\n.globl _ref\n_ref: .quad _foo\n";

#[test]
fn block_sequence_arm64e_stubs_serve_arm64_links() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm("arm64", REFERENCE);
    let stub = t.write(
        "block.tbd",
        "--- !tapi-tbd\ntbd-version: 4\ntargets:\n  - arm64e-macos\ninstall-name: /block\nexports:\n  - symbols:\n      \
         - _foo\n    targets:\n      - arm64e-macos\n...\n",
    );
    for image in t.both("arm64", &[&obj, &stub], &["-dylib"]) {
        assert!(image.has("_foo"));
    }
}

#[test]
fn stub_dylib_filetype_links_like_a_dylib() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm("arm64", ".text\n.globl _foo\n_foo: ret\n");
    let library = t.path("stub.dylib");
    let built = Command::new(ld64())
        .args(["-arch", "arm64", "-platform_version", "macos", "13", "13", "-dylib"])
        .arg(&obj)
        .arg("-o")
        .arg(&library)
        .output()
        .unwrap();
    assert_success(&built, "ld64.lld -dylib");
    let mut data = std::fs::read(&library).unwrap();
    data[12..16].copy_from_slice(&9u32.to_le_bytes());
    std::fs::write(&library, data).unwrap();
    let user = t.asm("arm64", REFERENCE);
    t.both("arm64", &[&user, &library], &["-dylib"]);
}

#[test]
fn archives_skip_unselected_members_that_are_not_objects() {
    if !macho_tools() || !tools_available(&["llvm-ar"]) {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm("arm64", ".text\n.globl _foo\n_foo: ret\n");
    let text = t.write("lib.rmeta", "metadata, not an object\n");
    let foreign = t.cc("i386", "int foreign;", &[], "c");
    let archive = t.path("mixed.a");
    let built = Command::new("llvm-ar").arg("rcs").arg(&archive).args([&text, &foreign, &obj]).output().unwrap();
    assert_success(&built, "llvm-ar");
    let user = t.asm("arm64", REFERENCE);
    let force = archive.to_str().unwrap();
    for flags in [&["-dylib"][..], &["-dylib", "-all_load"], &["-dylib", "-force_load", force]] {
        t.both("arm64", &[&user, &archive], flags);
    }
    let (_, log) = t.link_ok("arm64", false, &[&user, &archive], &["-dylib", "-all_load"]);
    assert!(log.contains("warning"), "{log}");
    t.link("arm64", false, &[&user, &archive], &["-dylib", "-all_load", "-fatal_warnings"], false);
}
