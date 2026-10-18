//! Shared tool invocation and scratch-link checks for incremental integration tests.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

pub fn checked(command: &mut Command) -> String {
    let output = command.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}

pub fn compile(dir: &Path, triple: &str, name: &str, source: &str, c: bool) {
    let input = format!("{name}.{}", if c { "c" } else { "s" });
    std::fs::write(dir.join(&input), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        triple,
        "-O1",
        "-ffreestanding",
        "-fno-stack-protector",
        "-c",
        &input,
        "-o",
        &format!("{name}.o"),
    ]));
}

pub fn link(dir: &Path, args: &[&str], fresh: bool) -> String {
    checked(
        Command::new(bald_test_support_base::bald_executable())
            .current_dir(dir)
            .args(args)
            .args(["-o", if fresh { "scratch/out" } else { "out" }])
            .env("BALD_CACHE", cache(dir, fresh)),
    )
}

pub fn fresh_equal(dir: &Path, args: &[&str]) {
    link(dir, args, true);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("scratch/out")).unwrap()
    );
}

pub fn relocated(log: &str) -> usize {
    log.lines()
        .filter_map(|l| l.split(" bytes; ").nth(1))
        .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}

pub fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("scratch")).unwrap();
    temp
}

pub fn hits(log: &str, phase: &str) -> usize {
    log.lines()
        .filter_map(|l| l.split(&format!("incremental {phase}: reused ")).nth(1))
        .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}

/// Select an isolated warm cache or disable caching for the reference link.
pub fn cache(dir: &Path, fresh: bool) -> OsString {
    if fresh {
        "0".into()
    } else {
        dir.join("cache").into_os_string()
    }
}

/// Assemble without adding the C compiler options used by `compile`.
pub fn compile_asm(dir: &Path, triple: &str, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        triple,
        "-c",
        &format!("{name}.s"),
        "-o",
        &format!("{name}.o"),
    ]));
}
