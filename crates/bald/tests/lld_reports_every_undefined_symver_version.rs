#![cfg(target_os = "linux")]
//! A `.symver` naming a version no script node declares: lld reports each
//! such symbol ("symbol f@VA has undefined version VA"), GNU ld the first
//! ("version node not found for symbol f@VA").

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn undefined_symver_versions_are_reported_per_personality() {
    let dir = std::env::temp_dir().join(format!("bald-undefined-symver-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("u.s"), ".globl f1,f2\nf1: ret\nf2: ret\n.symver f1,f@VA\n.symver f2,g@@VB\n").unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["u.s", "-o", "u.o"]).status().unwrap().success());
    let stderr = |personality: &str| {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args([personality, "-shared", "u.o", "-o", "out.so"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let lld = stderr("--personality=lld");
    assert!(lld.contains("u.o: symbol f@VA has undefined version VA"), "{lld}");
    assert!(lld.contains("u.o: symbol g@@VB has undefined version VB"), "{lld}");
    let gnu = stderr("--personality=gnu");
    assert!(gnu.contains("version node not found for symbol f@VA") && !gnu.contains("g@@VB"), "{gnu}");
}
