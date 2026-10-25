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
