//! Helpers shared by this binary's modules.

use bald_relink_cost::History;
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;
use std::process::Output;

pub(crate) fn gcc(dir: &Path, cache: &str, args: &[&str]) -> String {
    let output = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", cache)
        .arg(format!("-B{}", dir.display()))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub(crate) fn gnu_dir() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld")).unwrap();
    temp
}

/// The Mach-O header's `flags` word.
pub(crate) fn header_flags(image: &Path) -> u32 {
    let data = std::fs::read(image).unwrap();
    u32::from_le_bytes(data[24..28].try_into().unwrap())
}

pub(crate) fn history(dir: &Path) -> History {
    let bytes = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    History::decode(&bytes, word(1), word(2)).unwrap()
}

/// Whether the image's load command for `libp.dylib` is `LC_LOAD_WEAK_DYLIB`.
pub(crate) fn libp_weak(image: &Path) -> bool {
    let data = std::fs::read(image).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let mut at = 32;
    for _ in 0..u32_at(16) {
        let (cmd, size) = (u32_at(at), u32_at(at + 4) as usize);
        if cmd == 0xc || cmd == 0x8000_0018 {
            let name = &data[at + u32_at(at + 8) as usize..at + size];
            if name.split(|&b| b == 0).next().unwrap().ends_with(b"libp.dylib") {
                return cmd != 0xc;
            }
        }
        at += size;
    }
    panic!("no load command for libp.dylib in {}", image.display());
}

pub(crate) fn readelf(image: &Path, flag: &str) -> String {
    let output = Command::new("readelf").args(["-W", flag]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Runs `program`; returns its stdout.
pub(crate) fn stdout_of(program: &Path) -> String {
    let output = Command::new(program).output().unwrap();
    assert!(output.status.success(), "{}: {}", program.display(), String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub(crate) fn success(output: Output) -> String {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stderr).unwrap()
}

pub(crate) fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Runs `exe` under wine and returns its exit code.
pub(crate) fn wine_exit(dir: &Path, exe: &str) -> Option<i32> {
    Command::new("wine").current_dir(dir).arg(exe).env("WINEDEBUG", "-all").output().unwrap().status.code()
}

pub(crate) fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}
