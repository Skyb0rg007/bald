//! Native filename bytes keep their identity in reports, dependency output
//! and retained relink probes. Each case pairs an invalid-UTF-8 name with a
//! distinct U+FFFD decoy whose lossy spelling is identical.
#![cfg(target_os = "linux")]
use bald_test_support_elf::elf_script::system_ld;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Output};

const DECOY: &[u8] = "\u{fffd}".as_bytes();

fn native(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

fn assemble(dir: &Path, name: &[u8], source: &str) {
    let source_path = dir.join("input.s");
    std::fs::write(&source_path, source).unwrap();
    let output = Command::new("clang")
        .args(["-target", "x86_64-linux-gnu", "-c"])
        .arg(&source_path)
        .arg("-o")
        .arg(dir.join(native(name)))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn archive(dir: &Path, name: &[u8], members: &[&[u8]]) {
    let output = Command::new("ar")
        .current_dir(dir)
        .arg("rcs")
        .arg(native(name))
        .args(members.iter().map(|member| native(member)))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn run(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn bald(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command.current_dir(dir).env("BALD_CACHE", "0");
    command
}

fn exit_code(path: &Path) -> i32 {
    Command::new(path).status().unwrap().code().unwrap()
}

/// A SEARCH_DIR the first link probed without finding the library must
/// invalidate a cached relink once the library appears there; the recorded
/// negative probe is the native path, not its lossy spelling.
#[test]
fn relink_rechecks_native_negative_library_probes() {
    for search in [b"raw\xff".as_slice(), b"raw"] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("good")).unwrap();
        std::fs::create_dir(dir.join(native(search))).unwrap();
        let decoy = [b"raw".as_slice(), DECOY].concat();
        if search != b"raw" {
            std::fs::create_dir(dir.join(native(&decoy))).unwrap();
        }
        let start = ".globl _start\n_start: call lib\n mov $60, %eax\n mov %ebx, %edi\n syscall\n";
        assemble(dir, b"main.o", start);
        let library = |value: u8| format!(".globl lib\nlib: mov ${value}, %ebx\n ret\n");
        assemble(dir, b"good/l.o", &library(1));
        archive(dir, b"good/libfoo.a", &[b"good/l.o"]);
        let script = [
            b"SEARCH_DIR(\"".as_slice(),
            search,
            b"\") SEARCH_DIR(\"good\")\n",
        ]
        .concat();
        std::fs::write(dir.join("search.ld"), script).unwrap();
        let args = ["-static", "-T", "search.ld", "main.o", "-lfoo", "-o"];
        let cache = dir.join("cache");
        let link = |out: &str, cached: bool| {
            let mut command = bald(dir);
            if cached {
                command.env("BALD_CACHE", &cache);
            }
            run(command.args(args).arg(out));
            exit_code(&dir.join(out))
        };
        assert_eq!(link("cached", true), 1);
        let member = [search, b"/l.o"].concat();
        assemble(dir, &member, &library(2));
        archive(dir, &[search, b"/libfoo.a"].concat(), &[&member]);
        assert_eq!(link("cached", true), 2, "{search:?}");
        assert_eq!(link("fresh", false), 2, "{search:?}");
        assert_eq!(
            std::fs::read(dir.join("cached")).unwrap(),
            std::fs::read(dir.join("fresh")).unwrap()
        );
        // The decoy is a different directory that no SEARCH_DIR names.
        if search != b"raw" {
            let decoy_member = [decoy.as_slice(), b"/l.o"].concat();
            assemble(dir, &decoy_member, &library(3));
            let decoy_archive = [decoy.as_slice(), b"/libfoo.a"].concat();
            archive(dir, &decoy_archive, &[&decoy_member]);
            assert_eq!(link("cached", true), 2);
            assert_eq!(link("fresh", false), 2);
        }
        if let Some(ld) = system_ld() {
            run(Command::new(ld).current_dir(dir).args(args).arg("gnu"));
            assert_eq!(exit_code(&dir.join("gnu")), 2);
        }
    }
}
