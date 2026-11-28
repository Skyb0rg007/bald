#![cfg(target_os = "linux")]
//! Inputs a fuzzer damaged where bald panicked: each now gives a clean error.

use crate::support::word;
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cc(dir: &Path, name: &str, source: &str, args: &[&str]) -> PathBuf {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let output = dir.join(format!("{name}.o"));
    let out = Command::new("cc").current_dir(dir).args(args).arg(format!("{name}.c")).arg("-o").arg(&output).output();
    assert!(out.unwrap().status.success());
    output
}

/// ELF64 section headers: (header offset, name, sh_offset, sh_size).
fn sections(bytes: &[u8]) -> Vec<(usize, String, usize, usize)> {
    let (shoff, shentsize, shnum) =
        (word(bytes, 0x28, 8) as usize, word(bytes, 0x3a, 2) as usize, word(bytes, 0x3c, 2) as usize);
    let strings = shoff + word(bytes, 0x3e, 2) as usize * shentsize;
    let strtab = word(bytes, strings + 0x18, 8) as usize;
    (0..shnum)
        .map(|i| {
            let header = shoff + i * shentsize;
            let name = strtab + word(bytes, header, 4) as usize;
            let end = bytes[name..].iter().position(|&b| b == 0).unwrap();
            let name = String::from_utf8_lossy(&bytes[name..name + end]).into_owned();
            (header, name, word(bytes, header + 0x18, 8) as usize, word(bytes, header + 0x20, 8) as usize)
        })
        .collect()
}

fn find(bytes: &[u8], name: &str) -> (usize, usize, usize) {
    let (header, _, offset, size) = sections(bytes).into_iter().find(|(_, n, ..)| n == name).unwrap();
    (header, offset, size)
}

#[track_caller]
fn fails_cleanly(dir: &Path, args: &[&str]) {
    let out = Command::new(bald_executable())
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .env("RUST_BACKTRACE", "0")
        .args(["--personality=gnu", "--no-fork", "-o", "out"])
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("error") && !stderr.contains("panicked"), "{stderr}");
}

/// A shared library whose `.gnu.hash` misses a name its `.dynsym` lists
/// (one entry's name moved to the tail of another's) defines none there.
#[test]
fn a_library_whose_hash_table_misses_a_listed_name() {
    let dir = dir("gnuhash-mismatch");
    std::fs::write(dir.join("l.c"), "int libfn(void) { return 1; }\nint libdata = 2;\n").unwrap();
    let out = Command::new("cc")
        .current_dir(&dir)
        .args(["-shared", "-fPIC", "-Wl,--hash-style=gnu", "l.c", "-o", "libl.so"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let mut bytes = std::fs::read(dir.join("libl.so")).unwrap();
    let (_, dynstr, size) = find(&bytes, ".dynstr");
    let strings = &bytes[dynstr..dynstr + size];
    let at = |name: &[u8]| strings.windows(name.len()).position(|w| w == name).unwrap();
    let (libfn, data) = (at(b"libfn\0") as u32, at(b"libdata\0") as u32 + 3);
    let (_, dynsym, size) = find(&bytes, ".dynsym");
    let entry = (dynsym..dynsym + size).step_by(24).find(|&e| word(&bytes, e, 4) as u32 == libfn).unwrap();
    bytes[entry..entry + 4].copy_from_slice(&data.to_le_bytes());
    std::fs::write(dir.join("libl.so"), bytes).unwrap();
    // An object defines the name the damaged entry now reads as: the
    // library lists it, and its hash table does not find it.
    cc(
        &dir,
        "m",
        "int data = 3;\nextern int libdata;\nint _start(void) { return libdata + data; }\n",
        &["-c", "-fPIC"],
    );
    let out = Command::new(bald_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .env("RUST_BACKTRACE", "0")
        .args(["--personality=gnu", "--no-fork", "-pie", "-e", "_start", "-o", "out", "m.o", "libl.so"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked") && out.status.code().is_some_and(|code| code <= 1), "{stderr}");
}

/// A debug relocation that names no symbol is skipped by the source-line
/// lookup an undefined reference's diagnostic makes.
#[test]
fn a_debug_relocation_past_the_symbol_table() {
    let dir = dir("debugreloc-badsym");
    let object = cc(&dir, "a", "int missing(void);\nint _start(void) { return missing(); }\n", &["-c", "-g", "-O0"]);
    let mut bytes = std::fs::read(&object).unwrap();
    let (_, rela, _) = find(&bytes, ".rela.debug_info");
    bytes[rela + 12..rela + 16].copy_from_slice(&0x0000_ff00u32.to_le_bytes());
    std::fs::write(&object, bytes).unwrap();
    fails_cleanly(&dir, &["a.o"]);
}

/// An unallocated `.eh_frame` whose relocation names no symbol is an
/// error, not an index past the object's symbols.
#[test]
fn an_unallocated_eh_frame_relocation_past_the_symbol_table() {
    let dir = dir("ehframe-badsym");
    let object = cc(&dir, "a", "int _start(void) { return 1; }\n", &["-c", "-O0", "-fasynchronous-unwind-tables"]);
    let mut bytes = std::fs::read(&object).unwrap();
    let (header, ..) = find(&bytes, ".eh_frame");
    bytes[header + 8..header + 16].copy_from_slice(&0u64.to_le_bytes());
    let (_, rela, _) = find(&bytes, ".rela.eh_frame");
    bytes[rela + 12..rela + 16].copy_from_slice(&0x0000_0302u32.to_le_bytes());
    std::fs::write(&object, bytes).unwrap();
    fails_cleanly(&dir, &["a.o"]);
}
