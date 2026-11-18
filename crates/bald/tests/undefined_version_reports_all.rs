#![cfg(target_os = "linux")]
//! With --no-undefined-version, GNU ld and lld report every name a version
//! script assigns but nothing defines. bald stopped at the first.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn every_missing_version_script_name_is_reported() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.c", "int foo(void) { return 1; }\n", &["-fPIC"]);
    let map = t.path("v.map");
    std::fs::write(&map, "V1 { global: foo; n1; n2; };\n").unwrap();
    let script = format!("--version-script={}", map.display());
    for personality in ["--personality=gnu", "--personality=lld"] {
        let (_, output) = t.link(&[personality, "-shared", &script, "--no-undefined-version"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        // Each in its reference linker's words.
        let reported = |name: &str| {
            stderr.contains(&format!("{name}: undefined version: V1"))
                || stderr.contains(&format!("version script assignment of 'V1' to symbol '{name}' failed"))
        };
        assert!(reported("n1") && reported("n2"), "{personality}: {stderr}");
        let gnu = personality.ends_with("gnu");
        assert_eq!(stderr.contains("undefined version: V1"), gnu, "{personality}: {stderr}");
    }
}
