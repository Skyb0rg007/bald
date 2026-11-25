#![cfg(target_os = "linux")]
//! GNU ld splits a plain `foo` from a later `foo@@VA` by symbol order, and
//! `as` writes `foo@@VA` after an object's plain names, so one object may
//! define both: `foo@@VA` is the `.symver` body and plain `foo` is its own.
//! bald compared files only and reported a duplicate `foo@@VA`.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn a_plain_definition_and_a_default_version_share_one_object() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "a.c",
        "int foo_impl(void) { return 1; }\n__asm__(\".symver foo_impl,foo@@VA\");\nint foo(void) { return 2; }\n",
        &["-fPIC"],
    );
    for (script, exports) in [
        ("VA { global: foo_impl; local: *; };", &["foo_impl@@VA"][..]),
        ("VA { }; VB { global: foo; };", &["foo@@VA", "foo@@VB", "foo_impl"]),
    ] {
        let map = t.path("v.map");
        std::fs::write(&map, script).unwrap();
        let library = t.path("x.so");
        let output = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(["--personality=gnu", "-shared"])
            .arg(format!("--version-script={}", map.display()))
            .arg(&object)
            .arg("-o")
            .arg(&library)
            .output()
            .unwrap();
        assert!(output.status.success(), "{script}: {}", String::from_utf8_lossy(&output.stderr));
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &library);
        let value = |name: &str| {
            symbols
                .lines()
                .find(|line| line.ends_with(&format!(" {name}")))
                .map(|line| line.split_whitespace().nth(1).unwrap().to_owned())
        };
        for name in exports {
            assert!(value(name).is_some(), "{script}: {name} missing:\n{symbols}");
        }
        if script.contains("VB") {
            assert_eq!(value("foo@@VA"), value("foo_impl"), "{symbols}");
            assert_ne!(value("foo@@VA"), value("foo@@VB"), "{symbols}");
        }
    }
}
