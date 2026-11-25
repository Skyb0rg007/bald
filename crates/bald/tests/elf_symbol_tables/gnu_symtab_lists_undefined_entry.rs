#![cfg(target_os = "linux")]
//! GNU ld 2.44 treats the entry symbol as a `-u` name: when nothing defines
//! it, `.symtab` lists it as `GLOBAL UND`. `-shared` does so only for an
//! explicit `-e`, and `-r` output never does.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn gnu_symtab_lists_undefined_entry() {
    let dir = std::env::temp_dir().join(format!("bald-undef-entry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.s"), ".globl main\nmain: ret\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
    let status = Command::new("as").current_dir(&dir).args(["a.s", "-o", "a.o"]).status().unwrap();
    assert!(status.success());
    let undefined = |args: &[&str]| {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .arg("--personality=gnu")
            .args(args)
            .args(["a.o", "-o", "out"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        let readelf = Command::new("readelf").current_dir(&dir).args(["-sW", "out"]).output().unwrap();
        let text = String::from_utf8(readelf.stdout).unwrap();
        let names: Vec<String> = text
            .lines()
            .filter(|line| line.split_whitespace().nth(6) == Some("UND"))
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() > 7).then(|| format!("{} {}", fields[4], fields[7]))
            })
            .collect();
        names
    };
    assert_eq!(undefined(&[]), ["GLOBAL _start"]);
    assert_eq!(undefined(&["-pie"]), ["GLOBAL _start"]);
    assert_eq!(undefined(&["-e", "nosym"]), ["GLOBAL nosym"]);
    assert_eq!(undefined(&["-shared", "-e", "nosym"]), ["GLOBAL nosym"]);
    assert!(undefined(&["-shared"]).is_empty());
    assert!(undefined(&["-e", "main"]).is_empty());
    assert!(undefined(&["-r"]).is_empty());
}
