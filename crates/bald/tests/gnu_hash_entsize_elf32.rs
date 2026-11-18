#![cfg(target_os = "linux")]
//! GNU ld gives `.gnu.hash` an sh_entsize of 4 in ELFCLASS32 outputs and 0
//! in ELFCLASS64 ones (`arch_size == 64 ? 0 : 4` in bfd/elf.c); lld writes 0
//! for both. GNU-mode bald wrote 0 everywhere.
use std::process::Command;

fn entsize(dir: &std::path::Path, personality: &str, emulation: &str, object: &str) -> String {
    let out = dir.join(format!("{personality}-{emulation}.so"));
    let output = Command::new(bald_test_support_base::bald_executable())
        .args([personality, "-m", emulation, "-shared", "-o"])
        .arg(&out)
        .arg(dir.join(object))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let sections = Command::new("readelf").arg("-SW").arg(&out).output().unwrap();
    let text = String::from_utf8_lossy(&sections.stdout).into_owned();
    let line = text.lines().find(|line| line.contains(".gnu.hash")).unwrap().to_owned();
    line.split_whitespace().skip_while(|f| *f != "GNU_HASH").nth(4).unwrap().to_owned()
}

#[test]
fn elf32_gnu_hash_has_word_entries_in_gnu_mode() {
    let dir = tempfile::tempdir().unwrap();
    for (flag, name) in [("--32", "s32.o"), ("--64", "s64.o")] {
        std::fs::write(dir.path().join("s.s"), ".globl f\nf: ret\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
        let Ok(status) =
            Command::new("as").arg(flag).arg(dir.path().join("s.s")).arg("-o").arg(dir.path().join(name)).status()
        else {
            return;
        };
        if !status.success() {
            return;
        }
    }
    assert_eq!(entsize(dir.path(), "--personality=gnu", "elf_i386", "s32.o"), "04");
    assert_eq!(entsize(dir.path(), "--personality=lld", "elf_i386", "s32.o"), "00");
    assert_eq!(entsize(dir.path(), "--personality=gnu", "elf_x86_64", "s64.o"), "00");
}
