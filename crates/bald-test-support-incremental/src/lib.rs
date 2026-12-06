//! Shared tool invocation and scratch-link checks for incremental integration tests.

use bald_binary_read::endian::{ByteOrder, Le};
pub mod crel;
pub mod loader_view;

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

pub fn checked(command: &mut Command) -> String {
    let output = command.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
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

/// Relink unchanged inputs, which must take the null-link path; a failure
/// shows Bald's reasons.
pub fn null_link(dir: &Path, args: &[&str]) {
    let log = link(dir, args, false);
    assert!(log.contains("null-link:"), "{args:?} relinked unchanged inputs without a null link:\n{log}");
}

pub fn fresh_equal(dir: &Path, args: &[&str]) {
    link(dir, args, true);
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), std::fs::read(dir.join("scratch/out")).unwrap());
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
    if fresh { "0".into() } else { dir.join("cache").into_os_string() }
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

pub fn constant_return_value(mut address: u64, arm: bool, read: impl Fn(u64) -> Vec<u8>) -> u32 {
    for _ in 0..8 {
        let code = read(address);
        if arm {
            let word = Le::get_at::<u32>(&code, 0);
            if word & 0xfc000000 == 0x14000000 {
                address = address.wrapping_add_signed(i64::from((word << 6) as i32 >> 4));
                continue;
            }
            assert_eq!(word & 0xffe0001f, 0x52800000);
            return (word >> 5) & 0xffff;
        }
        if code[0] == 0xe9 {
            address = address.wrapping_add_signed(5 + i64::from(Le::get_at::<i32>(&code, 1)));
            continue;
        }
        assert_eq!(code[0], 0xb8);
        return Le::get_at::<u32>(&code, 1);
    }
    panic!("cyclic entry thunk")
}

pub fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> std::process::Output {
    std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
    Command::new("clang")
        .args(["-target", triple, "-c"])
        .arg(dir.join(format!("{name}.s")))
        .arg("-o")
        .arg(dir.join(format!("{name}.o")))
        .output()
        .unwrap()
}

pub fn macho_library(
    dir: &Path,
    install: &str,
    arguments: &[&str],
    incremental: bool,
    fresh: bool,
) -> std::process::Output {
    let mut command = Command::new(bald_test_support_base::bald_executable());
    command.current_dir(dir).args([
        "--no-fork",
        "--stats",
        "-dylib",
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "11",
        "11",
        "-install_name",
        install,
        "-o",
        if fresh { "fresh/out" } else { "out" },
    ]);
    if incremental {
        command.arg("--incremental");
    }
    command.args(arguments).env("BALD_CACHE", cache(dir, fresh)).output().unwrap()
}
