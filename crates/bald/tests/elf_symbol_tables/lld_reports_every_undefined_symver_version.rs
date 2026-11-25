#![cfg(target_os = "linux")]
//! A `.symver` naming a version no script node declares: lld reports each
//! such symbol ("symbol f@VA has undefined version VA"), GNU ld the first
//! ("version node not found for symbol f@VA").

use crate::support::Dir;

#[test]
fn undefined_symver_versions_are_reported_per_personality() {
    let d = Dir::new("bald-undefined-symver");
    d.assemble("u", ".globl f1,f2\nf1: ret\nf2: ret\n.symver f1,f@VA\n.symver f2,g@@VB\n");
    let stderr = |personality: &str| {
        let out = d.bald(&[personality, "-shared", "u.o", "-o", "out.so"]);
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let lld = stderr("--personality=lld");
    assert!(lld.contains("u.o: symbol f@VA has undefined version VA"), "{lld}");
    assert!(lld.contains("u.o: symbol g@@VB has undefined version VB"), "{lld}");
    let gnu = stderr("--personality=gnu");
    assert!(gnu.contains("version node not found for symbol f@VA") && !gnu.contains("g@@VB"), "{gnu}");
}
