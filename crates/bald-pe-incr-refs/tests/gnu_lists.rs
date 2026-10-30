//! GNU lists cannot retain NULL holes; CRT lists may.
use bald_coff::CoffObject;
use bald_pe_incr_refs::policy::invariants_digest;
use std::process::Command;

#[test]
fn geometry_is_fixed_only_for_null_terminated_lists() {
    let dir = tempfile::tempdir().unwrap();
    for section in [".ctors", ".ctors.123", ".dtors", ".dtors.123", ".CRT$XCU"] {
        let mut digests = Vec::new();
        for (count, body) in [(2, "ret"), (2, "nop; ret"), (1, "ret"), (0, "ret")] {
            let source = dir.path().join("a.s");
            let output = dir.path().join("a.obj");
            let table = if count == 0 {
                String::new()
            } else {
                format!(".section {section},\"dw\"\n.rept {count}\n.quad entry\n.endr\n")
            };
            std::fs::write(
                &source,
                format!(".text\n.globl entry\nentry: {body}\n{table}"),
            )
            .unwrap();
            let result = Command::new("clang")
                .args(["-target", "x86_64-windows-gnu", "-c"])
                .arg(&source)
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
            digests.push(invariants_digest(&CoffObject::parse("a", &bytes).unwrap()));
        }
        assert_eq!(digests[0], digests[1], "body edits keep their route");
        for other in &digests[2..] {
            assert_eq!(digests[0] == *other, section == ".CRT$XCU", "{section}");
        }
    }
}
