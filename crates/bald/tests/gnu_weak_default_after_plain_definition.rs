#![cfg(target_os = "linux")]
//! GNU ld keeps a weak default version (`bar@@V1`) read after an earlier
//! file's plain `bar` as its own definition, and hides the plain one when
//! the version script names `bar` in V1. bald let the plain body win the
//! default: the library exported `bar@@V1` as the plain `bar`.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn a_later_weak_default_keeps_its_own_body() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let plain = t.obj("plain.c", "int bar(void) { return 3; }\n", &["-fPIC"]);
    let versioned = t.obj(
        "ver.c",
        "__attribute__((weak)) int bar_v1(void) { return 2; }\n__asm__(\".symver bar_v1,bar@@V1\");\n",
        &["-fPIC"],
    );
    let map = t.path("v.map");
    std::fs::write(&map, "V1 { global: bar; };\n").unwrap();
    let library = t.path("libbar.so");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(["--personality=gnu", "-shared"])
            .arg(format!("--version-script={}", map.display()))
            .args([&plain, &versioned])
            .arg("-o")
            .arg(&library),
        "bald -shared",
    );
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &library);
    let value = |name: &str| {
        symbols
            .lines()
            .find(|line| line.ends_with(&format!(" {name}")))
            .map(|line| line.split_whitespace().nth(1).unwrap().to_owned())
    };
    assert!(value("bar@@V1").is_some(), "{symbols}");
    assert_eq!(value("bar@@V1"), value("bar_v1"), "{symbols}");
    assert!(value("bar").is_none(), "the plain bar is hidden:\n{symbols}");
}
