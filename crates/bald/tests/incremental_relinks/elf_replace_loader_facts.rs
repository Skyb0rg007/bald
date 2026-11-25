#![cfg(target_os = "linux")]
use crate::support::{checked, edit_and_relink, readelf, scratch};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

/// The same holds for a weak `.symver` reference and for ld.lld links (a
/// plain-named reference that goes links in full: `new_fn loses its last import
/// reference`).
#[test]
fn gnu_patch_drops_a_version_only_a_symver_reference_required() {
    if !available("gcc") || !available("readelf") {
        eprintln!("skipping: gcc or readelf not available");
        return;
    }
    let temp = scratch(&["ld"]);
    let dir = temp.path();
    std::fs::write(dir.join("lib.c"), "int old_fn(int x) { return x * 10; }\nint new_fn(int x) { return x + 7; }\n")
        .unwrap();
    std::fs::write(dir.join("lib.map"), "V1 { global: old_fn; local: *; };\nV2 { global: new_fn; } V1;\n").unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "lib.c", "-Wl,--version-script=lib.map", "-o", "libv.so"]);
    // An older build of the library, before `new_fn` was added in `V2`.
    std::fs::create_dir(dir.join("old")).unwrap();
    std::fs::write(dir.join("old.map"), "V1 { global: old_fn; local: *; };\n").unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "lib.c", "-Wl,--version-script=old.map", "-o", "old/libv.so"]);
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nint f(int); int old_fn(int);\nint main(void) { printf(\"f=%d %d\\n\", f(3), old_fn(1)); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("f.c"),
        "__asm__(\".symver new_fn,new_fn@V2\");\nint new_fn(int);\n\
         int f(int x) { volatile int s = 0; for (int i = 0; i < x; i++) s += i * 3; return s + new_fn(x); }\n",
    )
    .unwrap();
    checked(dir, "gcc", "0", &["-O1", "-fPIE", "-c", "main.c", "f.c"]);
    let edited =
        "int f(int x) { volatile int s = 1; for (int i = 0; i < x; i++) s = s * 3 + i ^ (s >> 2); return s; }\n";
    let bin = format!("-B{}", dir.display());
    let stats = edit_and_relink(
        dir,
        "gcc",
        &["gcc", "-O1", "-fPIE"],
        ("f.c", edited),
        &[&bin, "main.o", "f.o"],
        &["-L.", "-lv", "-Wl,-rpath,old"],
    );
    let requires_v2 = |image: &str| readelf(&dir.join(image), "-V").contains("Name: V2");
    assert!(!requires_v2("fresh"), "fresh: {}", readelf(&dir.join("fresh"), "-V"));
    let run = |image: &str| Command::new(dir.join(image)).current_dir(dir).output().unwrap();
    let fresh = run("fresh");
    assert!(fresh.status.success(), "fresh: {}", String::from_utf8_lossy(&fresh.stderr));
    let patched = run("out");
    assert!(
        patched.status.success() && !requires_v2("out"),
        "the patched image still requires V2 of libv.so: {}\n{}\n{stats}",
        String::from_utf8_lossy(&patched.stderr),
        readelf(&dir.join("out"), "-V"),
    );
}

/// GNU ld (and a fresh bald link) merge the x86 feature properties every input
/// must have (`GNU_PROPERTY_X86_FEATURE_1_AND`: IBT, SHSTK) by AND and the ISA
/// levels any input needs (`GNU_PROPERTY_X86_ISA_1_NEEDED`) by OR, over all
/// inputs, so rebuilding the one input that restricted the note can widen it.
#[cfg(target_arch = "x86_64")]
#[test]
fn patch_merges_cet_properties_again_when_the_restricting_object_changes() {
    if !available("gcc") || !available("readelf") {
        eprintln!("skipping: gcc or readelf not available");
        return;
    }
    let temp = scratch(&["ld"]);
    let dir = temp.path();
    std::fs::write(
        dir.join("main.c"),
        "int f(int);\nvoid _start(void) { long status = f(3) & 255;\n\
         __asm__ volatile (\"syscall\" : : \"a\"(60L), \"D\"(status) : \"rcx\", \"r11\", \"memory\");\n\
         __builtin_unreachable(); }\n",
    )
    .unwrap();
    let source =
        "int f(int x) { volatile int s = 1; for (int i = 0; i < x; i++) s = s * 3 + i ^ (s >> 2); return s; }\n";
    std::fs::write(dir.join("f.c"), source).unwrap();
    checked(dir, "gcc", "0", &["-O1", "-fcf-protection=full", "-c", "main.c"]);
    checked(dir, "gcc", "0", &["-O1", "-fcf-protection=branch", "-c", "f.c"]);
    // Only these two inputs participate in the AND property. Distribution CRT
    // objects need not carry CET notes, even when GCC accepts the flags.
    let bin = format!("-B{}", dir.display());
    let stats = edit_and_relink(
        dir,
        "gcc",
        &["gcc", "-O1", "-fcf-protection=full"],
        ("f.c", source),
        &[&bin, "main.o", "f.o"],
        &["-nostdlib", "-Wl,-e,_start"],
    );
    let features = |image: &str| {
        let notes = readelf(&dir.join(image), "-n");
        notes.lines().find(|line| line.contains("x86 feature:")).map(|line| line.trim().to_owned()).unwrap_or_default()
    };
    assert!(features("fresh").contains("SHSTK"), "fresh: {}", features("fresh"));
    assert_eq!(features("out"), features("fresh"), "the patched image keeps the old CET properties\n{stats}");
    checked(dir, "gcc", "0", &["-nostdlib", "main.o", "f.o", "-Wl,-e,_start", "-o", "reference"]);
    assert_eq!(features("fresh"), features("reference"));
    let run = |image| Command::new(dir.join(image)).status().unwrap().code();
    assert_eq!(run("out"), run("reference"));
    assert_eq!(run("fresh"), run("reference"));
}
