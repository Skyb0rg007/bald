#![cfg(unix)]
//! Native Unix path bytes, which a lossy UTF-8 reading would confuse with
//! a decoy whose name holds U+FFFD instead.

use crate::retained_link_fixture::{ARCHES, RetainedLinks, args};
use crate::stub_reexport_reachability::client_flags;
use crate::support::{llvm_archive, macho_tools};
use bald_test_support_macho::image::read_at_vmaddr;
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::{assert_success, llvm_tool};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The raw `<stem>\xff<suffix>` and decoy `<stem>\u{fffd}<suffix>` paths.
fn raw_and_decoy(t: &RetainedLinks, stem: &str, suffix: &str) -> (PathBuf, PathBuf) {
    let raw = [stem.as_bytes(), b"\xff", suffix.as_bytes()].concat();
    let dir = t.md.dir.path();
    (dir.join(OsStr::from_bytes(&raw)), dir.join(format!("{stem}\u{fffd}{suffix}")))
}

/// Whether `dir`'s filesystem keeps non-UTF-8 names; APFS refuses them with
/// `EILSEQ`, so these tests only run where native bytes can exist.
fn native_names(dir: &Path) -> bool {
    let probe = dir.join(OsStr::from_bytes(b"probe\xff"));
    match std::fs::write(&probe, []) {
        Ok(()) => {
            std::fs::remove_file(&probe).unwrap();
            true
        }
        Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => {
            eprintln!("skipping: the filesystem refuses non-UTF-8 names");
            false
        }
        Err(error) => panic!("cannot create {}: {error}", probe.display()),
    }
}

/// Assemble `folder/m.o` defining `_answer` as `value`.
fn member(arch: &str, folder: &Path, value: u64) {
    std::fs::write(folder.join("m.s"), format!(".data\n.globl _answer\n_answer: .quad {value}\n")).unwrap();
    let out = Command::new("clang")
        .args(["-target", &format!("{arch}-apple-macos11"), "-c"])
        .arg(folder.join("m.s"))
        .arg("-o")
        .arg(folder.join("m.o"))
        .output()
        .unwrap();
    assert_success(&out, "clang");
}

fn answer(image: &Path) -> u64 {
    let image = Image::read(image);
    let bytes = read_at_vmaddr(&image.data, image.value("_answer"), 8).unwrap();
    u64::from_le_bytes(bytes.try_into().unwrap())
}

/// A thin archive in a non-UTF-8 directory loads its member from there,
/// rereading each edit, never from the decoy directory.
#[test]
fn thin_archive_members_follow_native_parent_and_edits() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    if !native_names(t.md.dir.path()) {
        return;
    }
    let (raw, decoy) = raw_and_decoy(&t, "d", "");
    std::fs::create_dir(&raw).unwrap();
    std::fs::create_dir(&decoy).unwrap();
    let archive = raw.join("libt.a");
    for arch in ARCHES {
        let main = t.asm(arch, ".data\n.globl _root\n_root: .quad _answer\n");
        member(arch, &raw, 7);
        member(arch, &decoy, 99);
        let out = llvm_tool("llvm-ar").current_dir(&raw).args(["crsT", "libt.a", "m.o"]).output().unwrap();
        assert_success(&out, "llvm-ar");
        for value in [7, 13, 21] {
            member(arch, &raw, value);
            let (reference, _) = t.reference(&[&main, &archive], &client_flags(arch), true);
            assert_eq!(answer(&reference), value, "ld64.lld {arch}");
            let (image, _) = t.compare(&[&main, &archive], &client_flags(arch), true);
            assert_eq!(answer(&image), value, "bald {arch}");
        }
    }
}

/// An explicit archive at a non-UTF-8 path does not satisfy an autolinked
/// `-lX` that finds the decoy's archive of the same lossy name.
#[test]
fn autolink_deduplication_tells_native_from_replacement_paths() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    if !native_names(t.md.dir.path()) {
        return;
    }
    let (raw, decoy) = raw_and_decoy(&t, "d", "");
    std::fs::create_dir(&raw).unwrap();
    std::fs::create_dir(&decoy).unwrap();
    for arch in ARCHES {
        let obj = t.asm(arch, ".linker_option \"-lX\"\n.data\n.globl _root\n_root: .quad _other\n");
        let real = t.asm(arch, ".data\n.globl _real\n_real: .quad 7\n");
        let other = t.asm(arch, ".data\n.globl _other\n_other: .quad 9\n");
        let _ = std::fs::remove_file(raw.join("libX.a"));
        let _ = std::fs::remove_file(decoy.join("libX.a"));
        let explicit = llvm_archive(&raw.join("libX.a"), &[&real]);
        llvm_archive(&decoy.join("libX.a"), &[&other]);
        let flags = args(client_flags(arch).iter().map(OsStr::new).chain(["-L".as_ref(), decoy.as_os_str()]));
        t.reference(&[&obj, &explicit], &flags, true);
        let (image, _) = t.compare(&[&obj, &explicit], &flags, true);
        assert!(Image::read(&image).has("_other"));
    }
}

/// `-dependency_info` records each input and the output by its native
/// bytes, keeping a non-UTF-8 name apart from its decoy.
#[test]
fn dependency_info_records_native_input_and_output_names() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    if !native_names(t.md.dir.path()) {
        return;
    }
    let (raw, decoy) = raw_and_decoy(&t, "a", ".o");
    let ledger = t.path("dependencies");
    for arch in ARCHES {
        std::fs::copy(t.asm(arch, ".data\n.globl _root\n_root: .quad 7\n"), &raw).unwrap();
        std::fs::copy(t.asm(arch, ".data\n.globl _helper\n_helper: .quad 9\n"), &decoy).unwrap();
        let flags =
            args(client_flags(arch).iter().map(OsStr::new).chain(["-dependency_info".as_ref(), ledger.as_os_str()]));
        for reference in [true, false] {
            let (output, out) = t.link(reference, &[&raw, &decoy], &flags, "out-é");
            assert_success(&output, if reference { "ld64.lld" } else { "bald" });
            let bytes = std::fs::read(&ledger).unwrap();
            let records: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
            for (kind, path) in [(0x10, &raw), (0x10, &decoy), (0x40, &out)] {
                let record = [&[kind][..], path.as_os_str().as_bytes()].concat();
                assert!(records.contains(&&record[..]), "reference={reference} {path:?}");
            }
        }
    }
}
