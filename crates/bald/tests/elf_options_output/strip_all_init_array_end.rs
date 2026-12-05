#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::Command;

fn lld_driver(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    bald_as(&bin, "ld.lld")
}

/// `(exit code, stdout)` of a program in `dir`; `None` on a signal.
fn run_program(dir: &Path, name: &str) -> (Option<i32>, String) {
    let out = Command::new(dir.join(name)).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
}

const INIT_ARRAY_END: &str = "\
.globl _start
_start:
 lea __init_array_end(%rip), %rax
 lea __init_array_start(%rip), %rcx
 sub %rcx, %rax
 lea 40(%rax), %rdi
 mov $60, %eax
 syscall
.section .init_array,\"aw\"
.quad 0
.section .note.GNU-stack,\"\",@progbits
";

#[test]
fn lld_strip_all_with_an_init_array_end_reference_links_and_runs() {
    let scratch = TestDir::new();
    let dir = scratch.dir.path().to_path_buf();
    std::fs::write(dir.join("a.s"), INIT_ARRAY_END).unwrap();
    let out = Command::new("as").current_dir(&dir).args(["a.s", "-o", "a.o"]).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    let lld = lld_driver(&dir);
    let mut failures = Vec::new();
    for mode in [&["-s"][..], &["-pie", "-s"], &["--strip-all", "-static"]] {
        let out = Command::new(&lld)
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(mode)
            .args(["a.o", "-o", "a.out"])
            .output()
            .unwrap();
        let _ = std::fs::remove_file(dir.join("a.out.bald-cache.d/a.out.bald-cache"));
        if !out.status.success() {
            failures.push(format!(
                "{mode:?}: {}",
                String::from_utf8_lossy(&out.stderr).lines().take(2).collect::<Vec<_>>().join(" | ")
            ));
            continue;
        }
        let ran = run_program(&dir, "a.out");
        if ran.0 != Some(48) {
            failures.push(format!("{mode:?}: program returned {:?}", ran.0));
        }
    }
    // The everyday form: a static glibc program linked with -s.
    std::fs::write(dir.join("m.c"), "#include <stdio.h>\nint main(void){puts(\"hi\");return 7;}\n").unwrap();
    let out = Command::new("gcc")
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}/", dir.join("bin").display()))
        .args(["-fuse-ld=lld", "-static", "-s", "m.c", "-o", "m.out"])
        .output()
        .unwrap();
    if out.status.success() {
        let ran = run_program(&dir, "m.out");
        if ran != (Some(7), "hi\n".to_owned()) {
            failures.push(format!("gcc -fuse-ld=lld -static -s: program gave {ran:?}"));
        }
    } else {
        failures.push(format!(
            "gcc -fuse-ld=lld -static -s: {}",
            String::from_utf8_lossy(&out.stderr).lines().take(2).collect::<Vec<_>>().join(" | ")
        ));
    }
    assert!(
        failures.is_empty(),
        "LLD 23 links and runs each of these; bald (ld.lld) did not:\n{}",
        failures.join("\n")
    );
}
