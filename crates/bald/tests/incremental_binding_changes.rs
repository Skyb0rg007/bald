//! Edits must resolve conditional and versioned bindings as a full link does.
#![cfg(not(windows))]
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_elf::elf_harness::driver;
use std::path::PathBuf;

fn check(old: &str, new: &str, script: Option<&str>, expected: i32) {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = ["-O1", "-ffunction-sections", "-fasynchronous-unwind-tables"];
    let main = t.obj("main.c", "int g(void); int main(void){return g();}", &flags);
    let edit = t.obj("edit.c", old, &flags);
    let mut inputs: Vec<PathBuf> = vec![main, edit];
    if let Some(text) = script {
        let path = t.path("provide.ld");
        std::fs::write(&path, text).unwrap();
        inputs.push(path);
    }
    for (source, cold) in [(None, false), (Some(new), false), (None, true)] {
        if let Some(source) = source {
            t.obj("edit.c", source, &flags);
        }
        let exe = t.path(if cold { "fresh" } else { "out" });
        output_ok(
            driver(&t, "cc")
                .args(["-static", "-Wl,--incremental,--no-fork,--eh-frame-hdr"])
                .args(&inputs)
                .arg("-o")
                .arg(&exe)
                .env(
                    "BALD_CACHE",
                    if cold { "0".into() } else { t.path("cache") },
                ),
            "binding relink",
        );
        if source.is_some() || cold {
            assert_eq!(run(&exe).status.code(), Some(expected));
        }
    }
}
#[test]
fn weak_reference_activates_provide() {
    check(
        "int k=42; int g(void){return 1;}",
        "int k=42; extern int supplied __attribute__((weak)); int g(void){return &supplied ? supplied : 7;}",
        Some("PROVIDE(supplied = k);"),
        42,
    );
}
#[test]
fn object_definition_replaces_provided_alias() {
    check(
        "int f(void){return 1;} int alias(void); int g(void){return alias();}",
        "int f(void){return 1;} int alias(void){return 42;} int g(void){return alias();}",
        Some("PROVIDE(alias = f);"),
        42,
    );
}
#[test]
fn default_version_can_be_removed() {
    check(
        "int impl(void){return 1;} __asm__(\".symver impl,g@@V1\");",
        "int g(void){return 42;}",
        None,
        42,
    );
}
#[test]
fn new_weak_eh_frame_header_reference() {
    check(
        "int g(void){return 1;}",
        "extern char __GNU_EH_FRAME_HDR[] __attribute__((weak)); int g(void){return __GNU_EH_FRAME_HDR ? 42 : 7;}",
        None,
        42,
    );
}

#[test]
fn new_archive_reference_observes_command_order() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = ["-O1", "-ffunction-sections", "-fasynchronous-unwind-tables"];
    let main = t.obj("main.c", "int g(void); int main(void){return g();}", &flags);
    let edit = t.obj("edit.c", "int g(void){return 1;}", &flags);
    let a = t.obj("a.c", "int zf(void){return 11;}", &flags);
    let b = t.obj("b.c", "int zf(void){return 42;}", &flags);
    t.archive("libA.a", &[&a], "rcs");
    t.archive("libB.a", &[&b], "rcs");
    let inputs = [main, t.path("libA.a"), edit, t.path("libB.a")];
    for changed in [false, true] {
        if changed {
            t.obj("edit.c", "int zf(void); int g(void){return zf();}", &flags);
        }
        let exe = t.path("out");
        output_ok(
            driver(&t, "cc")
                .args(["-static", "-Wl,--incremental,--no-fork,--eh-frame-hdr"])
                .args(&inputs)
                .arg("-o")
                .arg(&exe)
                .env("BALD_CACHE", t.path("cache")),
            "archive binding relink",
        );
        assert_eq!(run(&exe).status.code(), Some(if changed { 42 } else { 1 }));
    }
}

#[test]
fn default_version_can_move_between_implementations() {
    check(
        "int a(void){return 1;} int b(void){return 42;} __asm__(\".symver a,g@@V1\"); __asm__(\".symver b,g@V2\");",
        "int a(void){return 1;} int b(void){return 42;} __asm__(\".symver a,g@V1\"); __asm__(\".symver b,g@@V2\");",
        None,
        42,
    );
}
