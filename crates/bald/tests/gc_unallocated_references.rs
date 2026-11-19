#![cfg(target_os = "linux")]
//! Under --gc-sections, lld and GNU ld keep an unresolved weak name in
//! `.symtab` only for a reference from loaded code or data. A relocation in
//! a debug (or another unallocated) section alone does not keep it, unless
//! --emit-relocs copies that relocation into the output.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;

const SOURCE: &str = r#"
    .text
    .globl _start
_start:
    call text_ref@PLT
    ret
    .weak text_ref
    .weak debug_only
    .weak note_only
    .section .debug_info,"",@progbits
    .quad debug_only
    .section .mynote,"",@progbits
    .quad note_only
"#;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn symtab_names(file: &Path) -> Vec<String> {
    let out = Command::new("readelf").args(["-sW"]).arg(file).output().expect("run readelf");
    assert!(out.status.success(), "readelf failed: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let symtab = text.split("Symbol table '.symtab'").nth(1).unwrap_or_default();
    symtab.lines().filter_map(|line| line.split_whitespace().nth(7)).map(str::to_owned).collect()
}

fn link(dir: &Path, personality: &str, extra: &[&str]) -> Vec<String> {
    let linker = dir.join(personality);
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).expect("symlink bald");
    }
    let output = dir.join(format!("{personality}{}.out", extra.join("")));
    let status = Command::new(&linker)
        .args(["--gc-sections", "-pie"])
        .args(extra)
        .arg(dir.join("input.o"))
        .arg("-o")
        .arg(&output)
        .status()
        .expect("run bald");
    assert!(status.success(), "{personality} link failed");
    symtab_names(&output)
}

#[test]
fn gc_sections_drops_names_only_unallocated_sections_reference() {
    if !available("as") || !available("readelf") {
        eprintln!("skipping: as or readelf is not available");
        return;
    }
    let dir = scratch("gc-unallocated");
    std::fs::write(dir.join("input.s"), SOURCE).expect("write source");
    let status =
        Command::new("as").arg(dir.join("input.s")).arg("-o").arg(dir.join("input.o")).status().expect("run as");
    assert!(status.success(), "as failed");
    for personality in ["ld.lld", "bald"] {
        let names = link(&dir, personality, &[]);
        assert!(names.iter().any(|name| name == "text_ref"), "{personality}: {names:?}");
        assert!(!names.iter().any(|name| name == "debug_only" || name == "note_only"), "{personality}: {names:?}");
    }
    // lld keeps them when the unallocated relocations are emitted too.
    let names = link(&dir, "ld.lld", &["--emit-relocs"]);
    for name in ["text_ref", "debug_only", "note_only"] {
        assert!(names.iter().any(|kept| kept == name), "--emit-relocs: {names:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}
