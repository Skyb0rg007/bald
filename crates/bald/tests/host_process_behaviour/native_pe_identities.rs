#![cfg(target_os = "linux")]
//! Native PE input, library and PDB paths, by bald and lld-link.

use crate::native_links::{NativeLinks, bytes, contains, joined, ok, read};
use bald_test_support_host_tools::have;
use bald_test_support_lld::Flavor;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

const TARGET: &str = "x86_64-windows-msvc";

/// Both same-basename archives must load, despite the native path's lossy
/// alias. Native positional and native `/DEFAULTLIB` use the same
/// byte-preserving path search.
#[test]
fn native_lib_and_defaultlib_paths_keep_their_identity() {
    if !have(&["clang", "llvm-ar"]) {
        return;
    }
    let t = NativeLinks::new();
    let entry = t.obj(b"entry.obj", b".text\n.globl entry\nentry: call selected; call decoy; ret\n", TARGET, &[]);
    let selected = t.obj(b"selected.obj", b".text\n.globl selected\nselected: mov $11,%eax; ret\n", TARGET, &[]);
    let decoy = t.obj(b"decoy.obj", b".text\n.globl decoy\ndecoy: mov $99,%eax; ret\n", TARGET, &[]);
    let (native_dir, alias_dir) = (t.native(b"w\xff"), t.native("w\u{fffd}".as_bytes()));
    for directory in [&native_dir, &alias_dir] {
        std::fs::create_dir(directory).unwrap();
    }
    let (native_lib, alias_lib) = (native_dir.join("x.lib"), alias_dir.join("x.lib"));
    t.llvm_ar("rcs", &native_lib, &[&selected]);
    t.llvm_ar("rcs", &alias_lib, &[&decoy]);
    let directive = [b" /defaultlib:\"", bytes(&alias_lib), b"\""].concat();
    let directive: Vec<String> = directive.iter().map(u8::to_string).collect();
    let source = format!(".section .drectve,\"yn\"\n.byte {}\n", directive.join(","));
    let directives = t.obj(b"directives.obj", source.as_bytes(), TARGET, &[]);
    let flags = ["/entry:entry", "/subsystem:console", "/timestamp:0", "/manifest:no"];
    let raw_input = native_dir.join(OsStr::from_bytes(b"entry\xff.obj"));
    for reference in [true, false] {
        let link = || {
            let mut command = t.linker(Flavor::LldLink, reference);
            command.args(flags);
            command
        };
        ok(link().current_dir(&native_dir).arg("/out:both.exe").arg(&entry).arg(&directives).arg("x.lib"));
        std::fs::copy(&entry, &raw_input).unwrap();
        ok(link().env("LIB", &native_dir).arg("/out:lib.exe").arg(&raw_input).arg("/defaultlib:x").arg(&alias_lib));
        let defaultlib = joined(&[b"/defaultlib:", bytes(&native_lib)]);
        ok(link().arg("/out:direct.exe").arg(&entry).arg(defaultlib).arg(&alias_lib));
    }
}

#[test]
fn codeview_and_pdb_paths_under_a_native_cwd() {
    if !have(&["clang", "llvm-ar"]) {
        return;
    }
    let t = NativeLinks::new();
    let entry = t.obj(b"pdb.obj", b".text\n.globl entry\nentry: ret\n", TARGET, &[]);
    let unused = t.obj(b"unused.obj", b".text\n.globl unused\nunused: ret\n", TARGET, &[]);
    for directory in [t.native(b"pdb\xff"), t.native("pdb\u{fffd}".as_bytes())] {
        std::fs::create_dir(&directory).unwrap();
        std::fs::copy(&entry, directory.join(OsStr::from_bytes(b"a\xff.obj"))).unwrap();
        let archive = directory.join(OsStr::from_bytes(b"library \xff.lib"));
        t.llvm_ar("rcs", &archive, &[&unused]);
        let dir = bytes(&directory);
        for reference in [true, false, false] {
            ok(t.linker(Flavor::LldLink, reference)
                .current_dir(&directory)
                .env("BALD_CACHE", t.root().join("cache"))
                .args(["/entry:entry", "/subsystem:console", "/nodefaultlib", "/manifest:no", "/timestamp:0"])
                .args(["/debug", "/pdb:a.pdb", "/out:a.exe"])
                .arg(OsStr::from_bytes(b"a\xff.obj"))
                .arg(joined(&[b"/defaultlib:", bytes(&archive)])));
            let image = read(&directory.join("a.exe"));
            let rsds = image.windows(4).position(|window| window == b"RSDS").unwrap() + 24;
            let end = rsds + image[rsds..].iter().position(|byte| *byte == 0).unwrap();
            assert_eq!(&image[rsds..end], bytes(&directory.join("a.pdb")), "reference={reference}");
            let pdb = read(&directory.join("a.pdb"));
            for suffix in [b"/a\xff.obj\0".as_slice(), b"/a.pdb\0"] {
                assert!(contains(&pdb, &[dir, suffix].concat()), "reference={reference} {}", suffix.escape_ascii());
            }
            assert!(contains(&pdb, &[b"cwd\0", dir, b"\0"].concat()), "reference={reference}");
            assert!(!contains(&pdb, b"--bald-internal-"), "reference={reference}");
            assert!(contains(&pdb, &[b"/defaultlib:", bytes(&archive)].concat()), "reference={reference}");
        }
    }
}

#[test]
fn native_archive_member_names_reach_the_pdb_and_map() {
    if !have(&["clang", "llvm-ar"]) {
        return;
    }
    let t = NativeLinks::new();
    let entry = t.obj(b"entry.obj", b".text\n.globl entry\nentry: call selected; ret\n", TARGET, &[]);
    let member = t.obj(b"member\xff.obj", b".text\n.globl selected\nselected: ret\n", TARGET, &[]);
    let archive = t.root().join("members.lib");
    t.llvm_ar("rcs", &archive, &[&member]);
    for reference in [true, false] {
        ok(t.linker(Flavor::LldLink, reference)
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib", "/manifest:no", "/timestamp:0", "/debug"])
            .args(["/pdb:members.pdb", "/lldmap:map.txt", "/out:members.exe"])
            .arg(&entry)
            .arg(&archive));
        assert!(contains(&read(&t.root().join("map.txt")), b"member\xff.obj"), "reference={reference}");
        let pdb = read(&t.root().join("members.pdb"));
        assert!(contains(&pdb, b"member\xff.obj\0"), "reference={reference}");
        assert!(contains(&pdb, &[bytes(&archive), b"\0"].concat()), "reference={reference}");
        assert!(!contains(&pdb, b"<non-UTF-8>"), "reference={reference}");
    }
}
