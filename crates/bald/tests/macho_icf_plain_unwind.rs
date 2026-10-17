//! Compact unwind rules remain significant without a personality or LSDA.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_macho::macho::{Md, have_tools, sym_addr};
use std::process::Command;

#[test]
fn ordinary_unwind_encodings_and_missing_records_prevent_folding() {
    if !have_tools() {
        eprintln!("skipping: Mach-O tools unavailable");
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let t = Md::new();
        let mut source = String::from(".text\n.subsections_via_symbols\n");
        for name in ["a", "b", "c", "missing"] {
            source += &format!(".globl _{name}\n.private_extern _{name}\n_{name}: ret\n");
        }
        source += ".section __LD,__compact_unwind,regular,debug\n.p2align 3\n";
        let other = if arch == "arm64" {
            0x04000000
        } else {
            0x01000000
        };
        for (name, encoding) in [("a", 0x02000000), ("b", other), ("c", 0x02000000)] {
            source += &format!(
                ".quad _{name}\n.long {}\n.long {encoding}\n.quad 0,0\n",
                if arch == "arm64" { 4 } else { 1 }
            );
        }
        for mode in ["--icf=all", "-O1"] {
            for revision in [1, 2, 3, 4] {
                // Reuse code analysis after an unrelated data edit, then change
                // only the frame rules and restore them. Metadata must be fresh.
                let source = if revision == 3 {
                    source.replace(&format!(".long {other}\n"), ".long 33554432\n")
                } else {
                    source.clone()
                };
                let object = t.compile(
                    &["clang", "-target", &format!("{arch}-apple-macos11")],
                    "plain.s",
                    &format!("{source}.section __DATA,__data\n.quad {revision}\n"),
                    &[],
                );
                let image = t.path("out.dylib");
                let out = output_ok(
                    Command::new(bald_executable())
                        .args(["-dylib", "-arch", arch, mode, "--stats", "--no-fork"])
                        .arg(&object)
                        .arg("-o")
                        .arg(&image)
                        .env("BALD_CACHE", t.path(mode)),
                    "link ordinary compact unwind records",
                );
                let a = sym_addr(&image, "_a");
                assert_eq!(a, sym_addr(&image, "_c"), "{arch}/{mode}: clones");
                assert_eq!(
                    a == sym_addr(&image, "_b"),
                    revision == 3,
                    "{arch}/{mode}/{revision}: unwind rules"
                );
                assert_ne!(
                    a,
                    sym_addr(&image, "_missing"),
                    "{arch}/{mode}: missing frame"
                );
                if revision == 2 {
                    let stats = String::from_utf8_lossy(&out.stderr);
                    assert!(
                        stats.contains("incremental icf-candidates: reused 4"),
                        "{stats}"
                    );
                }
            }
        }
    }
}
