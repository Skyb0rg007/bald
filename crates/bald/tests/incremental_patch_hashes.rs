//! Output-compared bodies omit only redundant hashes, retaining every other proof.
use bald_input_fingerprint::{SectionCheck, fingerprint, fingerprint_for_patch};
use std::path::Path;
use std::process::Command;

fn assemble(dir: &Path, name: &str, value: u8, extra: &str) -> Vec<u8> {
    bald_test_support_incremental::compile_asm(
        dir,
        "x86_64-linux-gnu",
        name,
        &format!(
            ".text\n.globl entry\nentry: ret\n.data\n.globl payload\npayload:\n.quad entry\n.fill 32,1,0\n.fill 4096,1,{value}\n.section .rodata.cst8,\"aM\",@progbits,8\n.quad 0x12345678\n{extra}\n.section .note.GNU-stack,\"\",@progbits\n"
        ),
    );
    std::fs::read(dir.join(format!("{name}.o"))).unwrap()
}

#[test]
fn omitting_one_body_hash_keeps_other_hashes_windows_and_structure() {
    let temp = tempfile::tempdir().unwrap();
    let mut data = assemble(temp.path(), "base", 7, "");
    let full = fingerprint(&data).unwrap();
    let body = full
        .secs
        .iter()
        .position(|s| s.alloc && s.body.len > 4096)
        .unwrap();
    let selective = fingerprint_for_patch(&data, &|i| i == body).unwrap();
    assert_eq!(selective.arch, full.arch);
    assert_eq!(selective.shdr_hash, full.shdr_hash);
    assert_eq!(selective.strtab_hash, full.strtab_hash);
    assert_eq!(selective.masked_symtab_hash, full.masked_symtab_hash);
    assert_eq!(selective.branch_hash, full.branch_hash);
    assert_eq!(selective.aggregate_hash, full.aggregate_hash);
    assert_eq!(selective.rela_target, full.rela_target);
    assert_eq!(selective.size_relocations, full.size_relocations);
    assert_eq!(selective.sym_sizes, full.sym_sizes);
    for (i, (selected, original)) in selective.secs.iter().zip(&full.secs).enumerate() {
        assert_eq!(
            selected.sechash,
            if i == body { 0 } else { original.sechash }
        );
        assert_eq!(selected.winhash, original.winhash);
        assert_eq!(selected.body.offset, original.body.offset);
        assert_eq!(selected.body.len, original.body.len);
        assert_eq!(selected.eligible, original.eligible);
        assert!(if i == body {
            matches!(selected.check, SectionCheck::Output)
        } else {
            matches!(selected.check, SectionCheck::Hashed)
        });
    }
    assert_ne!(full.secs[body].sechash, 0);
    assert!(full.secs[body].relocated);
    data[full.secs[body].body.offset] ^= 1;
    let changed = fingerprint_for_patch(&data, &|i| i == body).unwrap();
    assert_ne!(changed.secs[body].winhash, full.secs[body].winhash);
}

#[test]
fn body_patch_and_new_section_fallback_agree_with_cold_output() {
    for incremental in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        for (name, value, extra) in [
            ("base", 7, ""),
            ("body", 9, ""),
            ("extra", 11, ".section .new_tail,\"a\",@progbits\n.quad 77"),
        ] {
            assemble(dir, name, value, extra);
        }
        let link = |cold: bool| {
            let result = Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" })
                .args(if incremental {
                    &["--incremental"][..]
                } else {
                    &[][..]
                })
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--build-id=none",
                    "-e",
                    "entry",
                    "input.o",
                    "-o",
                    "out",
                ])
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8(result.stderr).unwrap()
        };
        std::fs::copy(dir.join("base.o"), dir.join("input.o")).unwrap();
        link(false);
        std::fs::copy(dir.join("body.o"), dir.join("input.o")).unwrap();
        let log = link(false);
        assert!(log.contains("patch-link"), "{log}");
        let patched = std::fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(patched, std::fs::read(dir.join("out")).unwrap());
        link(false);
        std::fs::copy(dir.join("extra.o"), dir.join("input.o")).unwrap();
        let log = link(false);
        assert!(!log.contains("patch-link"), "{log}");
        let replanned = std::fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(replanned, std::fs::read(dir.join("out")).unwrap());
    }
}
