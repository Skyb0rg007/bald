//! Retiring records by code range requires an input-owned relocated begin RVA.
use bald_coff::CoffObject;
use bald_pe_incr_refs::policy::{invariants_digest, invariants_scoped};
use std::process::Command;

#[test]
fn opaque_tables_fix_the_whole_input_but_owned_tables_allow_body_edits() {
    for arch in ["x86_64", "aarch64"] {
        let dir = tempfile::tempdir().unwrap();
        for suffix in ["", "$A", ".entry"] {
            for begin in ["0x3000", "external@IMGREL", "entry@IMGREL"] {
                let mut proofs = Vec::new();
                for extra in ["", "nop\n"] {
                    let source = format!(
                        ".text\n.globl entry\nentry:{extra}ret\n\
                         .section .pdata{suffix},\"dr\"\n.long {begin},1{}\n",
                        if arch == "x86_64" { ",0" } else { "" }
                    );
                    let input = dir.path().join("input.s");
                    let output = dir.path().join("input.obj");
                    std::fs::write(&input, source).unwrap();
                    let result = Command::new("clang")
                        .args(["-target", &format!("{arch}-windows-msvc"), "-c"])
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
                    let data = std::fs::read(output).unwrap();
                    let object = CoffObject::parse("input", &data).unwrap();
                    let plain = invariants_digest(&object);
                    let scoped = invariants_scoped(&object, |_, _| true, &[]);
                    assert_eq!(plain, scoped);
                    proofs.push(plain);
                }
                assert_eq!(
                    proofs[0] == proofs[1],
                    begin == "entry@IMGREL",
                    "{arch}: {suffix}: {begin}"
                );
            }
        }
    }
}
