#![cfg(target_os = "linux")]
//! LLD warns, once, when a version script uses `*` for both `global` and
//! `local`, or as a global of two nodes; `--fatal-warnings` then fails the
//! link. bald's LLD personality said nothing.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

#[test]
fn a_repeated_asterisk_warns_as_in_lld() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("a.c", "int foo(void) { return 1; }\n", &["-fPIC"]);
    for (script, warning) in [
        ("V1 { global: *; local: *; };", Some("is used for both 'local' and 'global' scopes")),
        ("{ global: *; local: *; };", Some("is used for both 'local' and 'global' scopes")),
        ("V1 { global: *; };\nV2 { global: *; };", Some("is used for multiple version definitions")),
        ("{ global: foo*; local: *; };", None),
    ] {
        let map = t.path("v.map");
        std::fs::write(&map, script).unwrap();
        let output = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(["--personality=lld", "-shared", "--fatal-warnings"])
            .arg(format!("--version-script={}", map.display()))
            .arg(&object)
            .arg("-o")
            .arg(t.path("out.so"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        match warning {
            Some(warning) => {
                assert!(!output.status.success(), "{script}");
                assert_eq!(stderr.matches("wildcard pattern '*'").count(), 1, "{script}:\n{stderr}");
                assert!(stderr.contains(warning), "{script}:\n{stderr}");
            }
            None => assert!(output.status.success(), "{script}:\n{stderr}"),
        }
    }
}
