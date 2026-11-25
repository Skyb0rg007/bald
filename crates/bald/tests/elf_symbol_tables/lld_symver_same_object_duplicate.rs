#![cfg(target_os = "linux")]
//! Two bodies for `bar@@V3` and `bar@V3` are a duplicate definition in
//! LLD, as in GNU ld, whether one object or two holds them. bald's LLD
//! personality accepted the one-object pair and dropped `bar@V3`'s body.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

#[test]
fn a_default_and_a_hidden_version_with_two_bodies_are_duplicates() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "s.c",
        "int bar_a(void) { return 2; } __asm__(\".symver bar_a,bar@@V3\");\n\
         int bar_b(void) { return 3; } __asm__(\".symver bar_b,bar@V3\");\n",
        &["-fPIC"],
    );
    let map = t.path("v.map");
    std::fs::write(&map, "V3 { };\n").unwrap();
    for personality in ["lld", "gnu"] {
        let output = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args([&format!("--personality={personality}"), "-shared"])
            .arg(format!("--version-script={}", map.display()))
            .arg(&object)
            .arg("-o")
            .arg(t.path("x.so"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains("duplicate symbol: bar@@V3"), "{personality}: {stderr}");
    }
}
