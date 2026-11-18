#![cfg(target_os = "linux")]
//! GNU ld 2.44 lists an undefined weak symbol in a non-PIE dynamic
//! executable's `.symtab` when `.dynsym` imports it; one only an absolute
//! relocation names stays out, as in a static executable.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn gnu_non_pie_symtab_lists_imported_undefined_weak() {
    let dir = std::env::temp_dir().join(format!("bald-nonpie-weak-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let assemble = |name: &str, source: &str| {
        std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
        let status = Command::new("as")
            .current_dir(&dir)
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap();
        assert!(status.success());
    };
    assemble("l", ".globl f\nf: ret\n.section .note.GNU-stack,\"\",@progbits\n");
    assemble(
        "m",
        ".weak w, wd, wc\n.globl _start\n_start: call f\nmovq $w, %rax\nmovq wd@GOTPCREL(%rip), %rax\ncall wc\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let link = |args: &[&str]| {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .arg("--personality=gnu")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    link(&["-shared", "l.o", "-o", "l.so"]);
    link(&["-no-pie", "m.o", "./l.so", "-o", "out"]);
    let readelf = Command::new("readelf").current_dir(&dir).args(["-sW", "out"]).output().unwrap();
    let text = String::from_utf8(readelf.stdout).unwrap();
    let symtab = &text[text.find("'.symtab'").expect(&text)..];
    let undefined: Vec<&str> = symtab
        .lines()
        .filter(|line| line.split_whitespace().nth(6) == Some("UND"))
        .filter_map(|line| line.split_whitespace().nth(7))
        .collect();
    for name in ["wd", "wc", "f"] {
        assert!(undefined.iter().any(|&symbol| symbol == name), "{name} missing: {undefined:?}");
    }
    assert!(!undefined.iter().any(|&symbol| symbol == "w"), "{undefined:?}");
}
