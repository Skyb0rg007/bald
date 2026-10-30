#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::{bald_executable, elf_core::TestDir};
use std::process::Command;

#[test]
fn gnu_backend_orphans_follow_target_and_output_kind() {
    let t = TestDir::new();
    let source = t.path("empty.s");
    std::fs::write(&source, ".text\n.globl _start\n_start: nop\n").unwrap();
    let script = t.path("script.ld");
    std::fs::write(&script, "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } /DISCARD/ : { *(.note*) *(.comment) } }").unwrap();
    for (triple, reference) in [
        ("x86_64-linux-gnu", "ld"),
        ("aarch64-linux-gnu", "aarch64-linux-gnu-ld"),
        ("riscv64-linux-gnu", "riscv64-linux-gnu-ld"),
    ] {
        if Command::new(reference).arg("--version").output().is_err() {
            continue;
        }
        let object = t.path("empty.o");
        let out = Command::new("clang")
            .args(["-target", triple, "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        for mode in ["", "-pie", "-shared"] {
            let mut reports = Vec::new();
            for linker in [std::path::PathBuf::from(reference), bald_executable()] {
                let mut command = Command::new(linker);
                command
                    .env("BALD_CACHE", "0")
                    .args(["--orphan-handling=warn", "--no-dynamic-linker", "-T"])
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(t.path("out"));
                if !mode.is_empty() {
                    command.arg(mode);
                }
                let out = command.output().unwrap();
                assert!(out.status.success(), "{out:?}");
                let stderr = String::from_utf8_lossy(&out.stderr);
                let mut names: Vec<_> = stderr
                    .lines()
                    .filter(|line| line.contains("orphan section"))
                    .filter_map(|line| line.split('`').nth(1)?.split('\'').next())
                    .filter(|name| name.contains("got") || name.contains("iplt"))
                    .map(str::to_owned)
                    .collect();
                names.sort();
                names.dedup();
                reports.push(names);
            }
            assert_eq!(reports[0], reports[1], "{triple} {mode}");
        }
    }
}

#[test]
fn kernel_pie_script_places_backend_tables_without_iplt_patterns() {
    let t = TestDir::new();
    let source = t.path("start.s");
    std::fs::write(&source, ".text\n.globl _start\n_start: ret\n").unwrap();
    let object = t.path("start.o");
    assert!(
        Command::new("as")
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .status()
            .unwrap()
            .success()
    );
    let script = t.path("kernel.ld");
    std::fs::write(&script, "SECTIONS { .text : { *(.text) } .got.plt : { *(.got.plt) } .got : { *(.got) } .plt : { *(.plt) *(.plt.*) } .rela.dyn : { *(.rela.*) } .data : { *(.data) } .bss : { *(.bss) } /DISCARD/ : { *(.dynamic) *(.dynsym) *(.dynstr) *(.dynbss) *(.hash) *(.gnu.hash) *(.gnu.version*) *(.note.*) *(.eh_frame) *(.sframe) *(.data.rel.ro) *(.interp) *(.comment) } }").unwrap();
    for linker in [std::path::PathBuf::from("ld"), bald_executable()] {
        for mode in ["-pie", "-shared"] {
            let out = Command::new(&linker)
                .env("BALD_CACHE", "0")
                .args([mode, "--no-dynamic-linker", "--orphan-handling=error", "-T"])
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(t.path("out"))
                .output()
                .unwrap();
            assert!(out.status.success(), "{linker:?} {mode}: {out:?}");
            assert!(
                !String::from_utf8_lossy(&out.stderr).contains("orphan section"),
                "{out:?}"
            );
        }
    }
}
