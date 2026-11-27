//! `link` takes OS strings, so input paths need not be UTF-8.
#![cfg(unix)]
use bald_elf_lib::{ErrorKind, LinkOptions, link};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn compiler() -> PathBuf {
    let homebrew = Path::new("/opt/homebrew/opt/llvm/bin/clang");
    if homebrew.is_file() { homebrew.to_owned() } else { PathBuf::from("clang") }
}

#[test]
fn a_non_utf8_input_path_is_an_input() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("out");
    let missing = directory.path().join(OsStr::from_bytes(b"missing\xff.o"));
    let error = link([missing.as_os_str(), OsStr::new("-o"), output.as_os_str()], &LinkOptions::default()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Environment, "{error:#}");
    assert!(format!("{error:#}").contains("cannot read input"), "{error:#}");
    assert!(format!("{error:#}").contains("missing\u{fffd}.o"), "{error:#}");

    let source = directory.path().join("input.s");
    let object = directory.path().join("input.o");
    std::fs::write(&source, ".globl _start\n_start: ret\n").unwrap();
    let Ok(status) =
        Command::new(compiler()).args(["-c", "--target=x86_64-linux-gnu"]).arg(&source).arg("-o").arg(&object).status()
    else {
        eprintln!("skipping the successful link: no clang");
        return;
    };
    assert!(status.success());
    let native = directory.path().join(OsStr::from_bytes(b"input\xff.o"));
    // macOS's APFS rejects names that are not UTF-8.
    if let Err(error) = std::fs::rename(&object, &native) {
        assert_eq!(error.raw_os_error(), Some(libc_eilseq()), "{error}");
        eprintln!("skipping the successful link: this filesystem rejects non-UTF-8 names");
        return;
    }
    link([native.as_os_str(), OsStr::new("-o"), output.as_os_str()], &LinkOptions::default()).unwrap();
    assert!(output.is_file());
}

#[test]
fn a_non_utf8_option_is_rejected_as_on_the_command_line() {
    let error = link([OsStr::from_bytes(b"-\xffoption")], &LinkOptions::default()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInvocation, "{error:#}");
    assert_eq!(error.to_string(), "non-UTF-8 option or response filename is unsupported");
}

const fn libc_eilseq() -> i32 {
    if cfg!(target_os = "linux") { 84 } else { 92 }
}
