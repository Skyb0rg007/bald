#![cfg(target_os = "linux")]
//! `--orphan-handling=error|warn` applies to a `-r -T` link too: GNU ld
//! 2.44 names the input sections the script does not place; LLD 23 also
//! its own `.note.GNU-stack` and symbol and section-name tables.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn relocatable_script_reports_orphans() {
    let dir = std::env::temp_dir().join(format!("bald-r-orphans-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("x.s"), ".text\nret\n.section .foo,\"a\"\n.byte 1\n").unwrap();
    std::fs::write(dir.join("a.lds"), "SECTIONS { .text : { *(.text) } }\n").unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["x.s", "-o", "x.o"]).status().unwrap().success());
    let link = |personality: &str, handling: &str| {
        let output = Command::new(bald_bfd_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["-flavor", bald_test_support_drivers::elf_flavor(personality), "-r", "-T", "a.lds"])
            .arg(format!("--orphan-handling={handling}"))
            .args(["x.o", "-o", "out.o"])
            .output()
            .unwrap();
        (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    let (ok, stderr) = link("gnu", "error");
    assert!(!ok && stderr.contains("`.foo'") && stderr.contains("`.data'"), "{stderr}");
    assert!(!stderr.contains("`.got'") && !stderr.contains("`.symtab'"), "{stderr}");
    let (ok, stderr) = link("lld", "warn");
    assert!(ok && stderr.contains("`.foo'") && stderr.contains("`.note.GNU-stack'"), "{stderr}");
    assert!(stderr.contains("`.symtab'") && !stderr.contains("`.comment'"), "{stderr}");
    assert!(link("lld", "place").0);
}
