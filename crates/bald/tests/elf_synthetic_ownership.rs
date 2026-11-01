#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

#[test]
fn positional_synthetic_names_preserve_runtime_tables() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("x.c"), "#include <stdio.h>\nlong tag __attribute__((section(\".tag\")))=7; int main(){printf(\"%ld\\n\",tag);}").unwrap();
    std::os::unix::fs::symlink(bald_executable(), t.path("ld")).unwrap();
    for mode in ["-no-pie", "-pie", "-static"] {
        for name in [
            ".got",
            ".got.plt",
            ".dynamic",
            ".eh_frame",
            ".interp",
            ".rela.dyn",
        ] {
            if mode == "-static" && name == ".interp" {
                continue;
            }
            std::fs::write(
                t.path("s.ld"),
                format!("SECTIONS {{ {name} : {{ *(.tag) }} }}"),
            )
            .unwrap();
            let out = Command::new("gcc")
                .arg(format!("-B{}/", t.path("").display()))
                .arg(mode)
                .arg(t.path("x.c"))
                .arg(t.path("s.ld"))
                .arg("-o")
                .arg(t.path("out"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let run = Command::new(t.path("out"))
                .output()
                .unwrap_or_else(|e| panic!("{mode} {name}: {e}"));
            assert!(run.status.success(), "{name}: {:?}", run.status);
            assert_eq!(run.stdout, b"7\n", "{name}");
        }
    }
}

#[test]
fn unclaimed_copy_storage_is_inside_script_bss() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let library = t.obj(
        "lib.s",
        ".data\n.globl copied\n.type copied,@object\n.size copied,4\ncopied: .long 7\n",
        &[],
    );
    let object = t.obj("use.s", ".text\n.globl _start\n_start: mov copied(%rip),%edi\nmov $60,%eax\nsyscall\n.bss\n.balign 8\n.space 8\n", &[]);
    std::os::unix::fs::symlink(bald_executable(), t.path("ld.lld")).unwrap();
    let out = Command::new(t.path("ld.lld"))
        .arg("-shared")
        .arg(library)
        .arg("-o")
        .arg(t.path("lib.so"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for common in ["", "*(COMMON)"] {
        std::fs::write(t.path("s.ld"), format!("SECTIONS {{ . = 0x400000 + SIZEOF_HEADERS; .text : {{ *(.text) }} . = ALIGN(0x1000); .bss : {{ *(.bss) {common} }} }}")).unwrap();
        let out = Command::new(t.path("ld.lld"))
            .args([
                "--no-fork",
                "-dynamic-linker",
                "/lib64/ld-linux-x86-64.so.2",
                "-T",
            ])
            .arg(t.path("s.ld"))
            .arg(object.clone())
            .arg(t.path("lib.so"))
            .arg("-o")
            .arg(t.path("out"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let listing = bald_test_support_base::elf_tools::readelf_stdout(&["-SW"], &t.path("out"));
        assert!(!listing.contains(".dynbss"), "{listing}");
        let line = listing.lines().find(|l| l.contains(".bss ")).unwrap();
        assert!(line.split_whitespace().any(|v| v == "00000c"), "{line}");
        assert_eq!(
            Command::new(t.path("out")).status().unwrap().code(),
            Some(7)
        );
    }
}

#[test]
fn insert_around_empty_lld_synthetic_sections() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("empty.s", ".text\n.globl _start\n_start: ret\n", &[]);
    std::os::unix::fs::symlink(bald_executable(), t.path("ld.lld")).unwrap();
    for anchor in [".bss.rel.ro", ".gnu.version", ".gnu.version_r"] {
        for position in ["BEFORE", "AFTER"] {
            std::fs::write(
                t.path("s.ld"),
                format!("SECTIONS {{ .tag : {{ LONG(7) }} }} INSERT {position} {anchor};"),
            )
            .unwrap();
            let out = Command::new(t.path("ld.lld"))
                .args(["--no-fork", "-shared", "-T"])
                .arg(t.path("s.ld"))
                .arg(&object)
                .arg("-o")
                .arg(t.path("out"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{anchor} {position}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
