#![cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_arch = "x86_64",
    not(target_feature = "crt-static")
))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn allocator_startup_honors_explicit_commit_overrides() {
    if !available("strace") {
        eprintln!("skipping: strace is unavailable");
        return;
    }
    let t = TestDir::new();
    for forced in ["0", "1"] {
        let trace = t.path("allocator.trace");
        let mut command = Command::new("strace");
        command
            .args(["-f", "-e", "trace=madvise", "-o"])
            .arg(&trace)
            .arg(bald_executable())
            .arg("--version");
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("MIMALLOC_") {
                command.env_remove(key);
            }
        }
        command
            .env("MIMALLOC_ALLOW_THP", "1")
            .env("MIMALLOC_ALLOW_LARGE_OS_PAGES", "0");
        command.env("MIMALLOC_ARENA_EAGER_COMMIT", forced);
        let output = command.output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() && error.contains("Operation not permitted") {
            eprintln!("skipping: ptrace is unavailable");
            return;
        }
        assert!(output.status.success(), "{error}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("bald"));
        let advice = std::fs::read_to_string(&trace).unwrap();
        assert_eq!(
            advice.contains("MADV_HUGEPAGE"),
            forced == "1",
            "forced={forced:?}: {advice}"
        );
    }
}

#[test]
fn bulk_link_restores_initial_heap_advice_unless_explicitly_disabled() {
    if !available("strace") || !available("as") {
        eprintln!("skipping: strace or assembler is unavailable");
        return;
    }
    let t = TestDir::new();
    for (name, source) in [
        (
            "start",
            ".text\n.globl _start\n_start:\nmov $60,%rax\nmov $42,%rdi\nsyscall\n",
        ),
        ("pad", ".section .debug_blob,\"\",@progbits\n.zero 524288\n"),
    ] {
        let assembly = t.path(&format!("{name}.s"));
        std::fs::write(&assembly, source).unwrap();
        assert!(
            Command::new("as")
                .arg(&assembly)
                .arg("-o")
                .arg(t.path(&format!("{name}.o")))
                .status()
                .unwrap()
                .success()
        );
    }
    let mut dense =
        String::from(".text\n.globl _start\n_start:\nmov $60,%rax\nmov $42,%rdi\nsyscall\n");
    for section in 0..8_192 {
        use std::fmt::Write as _;
        writeln!(dense, ".section .dense_{section},\"\",@progbits\n.byte 0").unwrap();
    }
    std::fs::write(t.path("dense.s"), dense).unwrap();
    assert!(
        Command::new("as")
            .arg(t.path("dense.s"))
            .arg("-o")
            .arg(t.path("dense.o"))
            .status()
            .unwrap()
            .success()
    );
    for dense in [false, true] {
        for forced in [
            None,
            Some("MIMALLOC_ARENA_EAGER_COMMIT"),
            Some("MIMALLOC_EAGER_REGION_COMMIT"),
            Some("MIMALLOC_ALLOW_THP"),
        ] {
            let trace = t.path("bulk.trace");
            let binary = t.path("bulk.out");
            let mut command = Command::new("strace");
            command
                .args(["-f", "-e", "trace=madvise", "-o"])
                .arg(&trace)
                .arg(bald_executable());
            if dense {
                command.arg(t.path("dense.o"));
            } else {
                command.arg(t.path("start.o"));
                // A fully priced fan-in over 16 MiB exercises the existing large-link census.
                for _ in 0..64 {
                    command.arg(t.path("pad.o"));
                }
            }
            command.arg("-o").arg(&binary).env("BALD_CACHE", "0");
            for (key, _) in std::env::vars_os() {
                if key.to_string_lossy().starts_with("MIMALLOC_") {
                    command.env_remove(key);
                }
            }
            command.env("MIMALLOC_ALLOW_LARGE_OS_PAGES", "0");
            if let Some(value) = forced {
                command.env(value, "0");
            }
            let output = command.output().unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            if !output.status.success() && error.contains("Operation not permitted") {
                eprintln!("skipping: ptrace is unavailable");
                return;
            }
            assert!(output.status.success(), "{error}");
            assert_eq!(Command::new(&binary).status().unwrap().code(), Some(42));
            let advice = std::fs::read_to_string(&trace).unwrap();
            assert_eq!(
                advice.contains("1073741824, MADV_HUGEPAGE"),
                forced.is_none(),
                "{advice}"
            );
        }
    }
}
