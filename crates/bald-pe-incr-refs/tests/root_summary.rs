use bald_coff::CoffObject;
use bald_pe_incr_refs::policy::{invariants, invariants_and_roots};
use std::process::Command;

#[test]
fn cold_boundary_discovery_preserves_invariants_and_all_public_root_cases() {
    if Command::new("clang").arg("--version").output().is_err() {
        return;
    }
    for target in [
        "i686-w64-windows-gnu",
        "x86_64-w64-windows-gnu",
        "aarch64-pc-windows-msvc",
    ] {
        for (source, boundary) in [
            (".data\n.globl interior\ninterior:.long 1\n", false),
            (".data\n.long 1\n.globl public_end\npublic_end:\n", true),
            (".section .empty,\"dr\"\n.globl empty\nempty:\n", true),
            (
                ".data\n.globl interior\ninterior:.long 1\nprivate_end:\n",
                false,
            ),
            (".globl absolute\n.set absolute,7\n", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let input = dir.path().join("source.s");
            let output = dir.path().join("source.obj");
            std::fs::write(&input, source).unwrap();
            let result = Command::new("clang")
                .args(["-target", target, "-c"])
                .arg(&input)
                .arg("-o")
                .arg(&output)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let bytes = std::fs::read(output).unwrap();
            let object = CoffObject::parse("input.obj", &bytes).unwrap();
            let old = invariants(&object);
            let cold = invariants_and_roots(&object);
            assert_eq!(
                (old.digest, old.private_weak),
                (cold.digest, cold.private_weak)
            );
            assert!(!old.public_boundary);
            assert_eq!(cold.public_boundary, boundary, "{target}: {source}");
        }
    }
}
