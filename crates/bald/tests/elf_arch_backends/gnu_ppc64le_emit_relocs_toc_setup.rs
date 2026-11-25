//! A non-PIC ELFv2 global entry's `addis r2,r12,.TOC.-0b@ha` becomes
//! `lis r2,.TOC.@ha` in GNU ld's output, and GNU's `--emit-relocs` records
//! follow it: `R_PPC64_ADDR16_HA`/`_LO .TOC.`. bald rewrote the code but
//! kept PC-relative `R_PPC64_REL16_*` records, which re-applied give the
//! wrong value.
use std::process::Command;

const SOURCE: &str = ".abiversion 2\n.text\n.globl _start\n.type _start,@function\n_start:\n\
    0: addis 2,12,.TOC.-0b@ha\n addi 2,2,.TOC.-0b@l\n.localentry _start,.-_start\n blr\n\
    .data\nx: .quad 1\n.section .toc,\"aw\"\n.quad x\n";

#[test]
fn emitted_records_follow_the_absolute_toc_setup() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("t.s"), SOURCE).unwrap();
    let Ok(status) = Command::new("powerpc64le-linux-gnu-as").arg(path("t.s")).arg("-o").arg(path("t.o")).status()
    else {
        return;
    };
    assert!(status.success());
    let output = Command::new(bald_test_support_base::bald_executable())
        .args(["--personality=gnu", "-m", "elf64lppc", "--emit-relocs", "-o"])
        .arg(path("out"))
        .arg(path("t.o"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let relocs = Command::new("readelf").arg("-rW").arg(path("out")).output().unwrap();
    let text = String::from_utf8_lossy(&relocs.stdout);
    assert!(text.contains("R_PPC64_ADDR16_HA") && text.contains("R_PPC64_ADDR16_LO"), "{text}");
    assert!(!text.contains("R_PPC64_REL16"), "{text}");
}
