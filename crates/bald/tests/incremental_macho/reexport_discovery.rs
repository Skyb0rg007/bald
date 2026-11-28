// Mach-O patch links are recorded on Unix only (bald_macho_driver: record_patch).
#![cfg(unix)]

use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_incremental::{checked, compile_asm, fixture, link};
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_macho::image::{c_str, load_commands};
use std::path::Path;

fn stub(install: &str, symbols: &str) -> String {
    format!(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: {install}\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {symbols} ]\n"
    )
}

fn ordinal(dir: &Path, fresh: bool) -> u8 {
    let image = std::fs::read(dir.join(if fresh { "scratch/out" } else { "out" })).unwrap();
    let table = load_commands(&image).into_iter().find(|c| c.cmd == 2).unwrap();
    let symbols = Le::get_at::<u32>(&image, table.offset + 8) as usize;
    let strings = Le::get_at::<u32>(&image, table.offset + 16) as usize;
    for i in 0..Le::get_at::<u32>(&image, table.offset + 12) as usize {
        let at = symbols + i * 16;
        if image[at + 4] & 14 == 0 && c_str(&image, strings + Le::get_at::<u32>(&image, at) as usize) == "_value" {
            return image[at + 7];
        }
    }
    panic!("missing import");
}

fn args() -> Vec<&'static str> {
    vec![
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "-dylib",
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "11",
        "11",
        "-install_name",
        "/probe",
        "edit.o",
        "fill.o",
        "root.tbd",
        "other.tbd",
    ]
}

fn edit(dir: &Path, symbol: &str, extra: &str) {
    compile_asm(
        dir,
        "arm64-apple-macos11",
        "edit",
        &format!(
            ".text\n.globl _foo\n_foo:b {symbol}\n.data\n.globl _keep\n_keep:.quad _anchor{extra}\n.subsections_via_symbols\n"
        ),
    );
}

fn setup(dir: &Path) {
    compile_asm(dir, "arm64-apple-macos11", "fill", ".data\n.globl _padding\n_padding:.space 16384\n");
}

fn inlined(reexported: bool) {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    let mut root = stub(dir.join("root.tbd").to_str().unwrap(), "_anchor");
    if reexported {
        root.push_str("reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ /private/child.dylib ]\n");
    }
    root.push_str(&stub("/private/child.dylib", "_value"));
    root.push_str("...\n");
    std::fs::write(dir.join("root.tbd"), root).unwrap();
    std::fs::write(dir.join("other.tbd"), stub(dir.join("other.tbd").to_str().unwrap(), "_value") + "...\n").unwrap();
    edit(dir, "_anchor", "");
    link(dir, &args(), false);
    edit(dir, "_value", "");
    let log = link(dir, &args(), false);
    assert!(log.contains("patch-link:"), "{log}");
    link(dir, &args(), true);
    // LLD 23.1.1 chooses the earlier eligible library, including a reexporter.
    // An unrelated inline document still cannot provide this import.
    assert_eq!(ordinal(dir, true), if reexported { 1 } else { 2 });
    assert_eq!(ordinal(dir, false), ordinal(dir, true));
}

#[test]
fn unrelated_inline_document_is_not_an_export_provider() {
    inlined(false);
}

#[test]
fn direct_export_precedes_private_inline_reexport() {
    inlined(true);
}

#[test]
fn newly_available_reexport_invalidates_null_link() {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    let sdk = dir.join("sdk");
    std::fs::create_dir_all(sdk.join("private")).unwrap();
    // Missing text-stub dependencies now reject, matching LLVM. Binary dylibs
    // retain optional discovery, so this fixture keeps its original negative-
    // probe/null-link invalidation purpose using a binary umbrella instead.
    compile_asm(dir, "arm64-apple-macos11", "root_definition", ".data\n.globl _anchor\n_anchor:.quad 0\n");
    compile_asm(dir, "arm64-apple-macos11", "child_definition", ".data\n.globl _value\n_value:.long 7\n");
    let mut child = reference_lld(Flavor::Ld64Lld);
    checked(child.current_dir(dir).args([
        "-arch",
        "arm64",
        "-dylib",
        "-platform_version",
        "macos",
        "11",
        "11",
        "-install_name",
        "/private/child.dylib",
        "child_definition.o",
        "-o",
        "sdk/private/child.dylib",
    ]));
    let mut root = reference_lld(Flavor::Ld64Lld);
    checked(root.current_dir(dir).args([
        "-arch",
        "arm64",
        "-dylib",
        "-platform_version",
        "macos",
        "11",
        "11",
        "-install_name",
        dir.join("root.dylib").to_str().unwrap(),
        "root_definition.o",
        "-reexport_library",
        "sdk/private/child.dylib",
        "-o",
        "root.dylib",
    ]));
    std::fs::remove_file(sdk.join("private/child.dylib")).unwrap();
    let other = stub(dir.join("other.tbd").to_str().unwrap(), "_anchor_other") + "    weak-symbols: [ _value ]\n...\n";
    std::fs::write(dir.join("other.tbd"), other).unwrap();
    edit(dir, "_value", ",_anchor_other");
    let mut arguments = args();
    for argument in &mut arguments {
        if *argument == "root.tbd" {
            *argument = "root.dylib";
        }
    }
    arguments.extend(["-syslibroot", sdk.to_str().unwrap()]);
    link(dir, &arguments, false);
    assert_eq!(ordinal(dir, false), 2);
    assert!(link(dir, &arguments, false).contains("null-link:"));
    std::fs::write(sdk.join("private/child.tbd"), stub("/private/child.dylib", "_value") + "...\n").unwrap();
    let log = link(dir, &arguments, false);
    assert!(!log.contains("null-link:"), "{log}");
    link(dir, &arguments, true);
    assert_eq!(ordinal(dir, true), 1);
    assert_eq!(ordinal(dir, false), ordinal(dir, true));
}
