#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 3): output that differs from what the
//! pinned ld64.lld 23 (and Apple's ld64) write.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{LC_SEGMENT_64, LC_SYMTAB, c_str, le32, load_commands};
use bald_test_support_macho::macho::{Md, have_tools};

const N_EXT: u8 = 0x01;
const N_REF_TO_WEAK: u16 = 0x80;
const MH_WEAK_DEFINES: u32 = 0x8000;
const MH_BINDS_TO_WEAK: u32 = 0x1_0000;

/// Every LC_SYMTAB entry as (name, n_type, n_desc).
fn symbols_with_desc(d: &[u8]) -> Vec<(String, u8, u16)> {
    let Some(symtab) = load_commands(d).into_iter().find(|c| c.cmd == LC_SYMTAB) else {
        return Vec::new();
    };
    let symoff = le32(d, symtab.offset + 8) as usize;
    let nsyms = le32(d, symtab.offset + 12) as usize;
    let stroff = le32(d, symtab.offset + 16) as usize;
    (0..nsyms)
        .map(|i| {
            let e = symoff + i * 16;
            (c_str(d, stroff + le32(d, e) as usize), d[e + 4], u16::from_le_bytes([d[e + 6], d[e + 7]]))
        })
        .collect()
}

/// The (address, flags) of the first section named `name`.
fn section_flags(d: &[u8], name: &str) -> Option<(u64, u32)> {
    load_commands(d).into_iter().filter(|c| c.cmd == LC_SEGMENT_64).find_map(|c| {
        (0..le32(d, c.offset + 64) as usize).find_map(|i| {
            let h = c.offset + 72 + i * 80;
            (c_str(&d[h..h + 16], 0) == name)
                .then(|| (u64::from_le_bytes(d[h + 32..h + 40].try_into().unwrap()), le32(d, h + 64)))
        })
    })
}

/// A libSystem stub exporting `_puts` plus a weak definition `_weak_in_lib`.
fn write_system_stub(t: &Md) -> PathBuf {
    let dir = t.path("sdk");
    std::fs::create_dir_all(&dir).unwrap();
    let targets = "arm64-macos, x86_64-macos";
    std::fs::write(
        dir.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {targets} ]\n\
             install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
             exports:\n  - targets: [ {targets} ]\n    symbols: [ _puts, _objc_msgSend, dyld_stub_binder ]\n    \
             weak-symbols: [ _weak_in_lib ]\n...\n"
        ),
    )
    .unwrap();
    dir
}

/// Link with bald (`BALD_CACHE=0`) for `arch`, macOS 13, against the stub.
fn link(t: &Md, out: &str, arch: &str, objs: &[&Path], extra: &[&str]) -> (PathBuf, Output) {
    let sdk = write_system_stub(t);
    let path = t.path(out);
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "13", "13", "-o"])
        .arg(&path)
        .args(objs)
        .args(extra)
        .arg("-lSystem")
        .arg("-L")
        .arg(&sdk)
        .output()
        .unwrap();
    (path, output)
}

fn link_ok(t: &Md, out: &str, arch: &str, objs: &[&Path], extra: &[&str]) -> Vec<u8> {
    let (path, output) = link(t, out, arch, objs, extra);
    assert!(
        output.status.success(),
        "bald failed to link {out} ({arch} {extra:?}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(path).unwrap()
}

fn target(arch: &str) -> String {
    format!("{arch}-apple-macos13")
}

/// Severity: wrong-output.
/// An undefined symbol that resolves to a weak definition in a linked dylib
/// carries `N_REF_TO_WEAK` (0x80) in its `n_desc`, as ld64 and ld64.lld 23
/// write it (`nm -m` shows "weak external"), on arm64 and x86_64, in
/// executables, dylibs and bundles and with both fixup formats. bald writes
/// only the library ordinal (`n_desc` 0x100), so tools and dyld see a
/// reference to a strong definition. Round 1/2 dismissed this as equivalent.
#[test]
fn undefined_reference_to_dylib_weak_definition_sets_n_ref_to_weak() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for kind in [&[][..], &["-dylib"][..], &["-bundle"][..]] {
            let t = Md::new();
            let o = t.cc_for(
                &target(arch),
                "main.c",
                "extern int weak_in_lib(void);\nint main(void) { return weak_in_lib(); }\n",
            );
            let d = link_ok(&t, "out", arch, &[&o], kind);
            let syms = symbols_with_desc(&d);
            let (_, _, desc) = syms
                .iter()
                .find(|(name, ..)| name == "_weak_in_lib")
                .unwrap_or_else(|| panic!("no _weak_in_lib symbol: {syms:?}"));
            assert_ne!(
                desc & N_REF_TO_WEAK,
                0,
                "{arch} {kind:?}: undefined _weak_in_lib (weak in libSystem) lacks N_REF_TO_WEAK: n_desc {desc:#x}"
            );
        }
    }
}

/// Severity: wrong-output.
/// `__mh_dylib_header` and `__mh_bundle_header` are private to their image:
/// ld64 defines them private-extern (written non-external), and ld64.lld 23
/// keeps them out of the symbol table altogether. bald writes them as
/// external, `REFERENCED_DYNAMICALLY` definitions (`nm -g` lists them,
/// `LC_DYSYMTAB` counts them among the exported definitions) in arm64 and
/// x86_64 dylibs and bundles linked without an export list (with one, bald
/// already writes them non-external).
#[test]
fn dylib_and_bundle_header_symbols_are_not_external() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for (kind, header) in [("-dylib", "__mh_dylib_header"), ("-bundle", "__mh_bundle_header")] {
            let t = Md::new();
            let o = t.cc_for(&target(arch), "f.c", "int f(void) { return 1; }\n");
            let d = link_ok(&t, "out", arch, &[&o], &[kind]);
            if let Some((_, n_type, desc)) = symbols_with_desc(&d).into_iter().find(|(name, ..)| name == header) {
                assert_eq!(
                    n_type & N_EXT,
                    0,
                    "{arch} {kind}: {header} must not be an external symbol (n_type {n_type:#x}, n_desc {desc:#x})"
                );
            }
        }
    }
}

/// Severity: wrong-output.
/// The output `__objc_imageinfo` is a section the linker synthesizes from
/// the merged image-info records: ld64 and ld64.lld 23 give it no section
/// attributes (flags 0), on arm64 and x86_64. bald copies the input's
/// `S_ATTR_NO_DEAD_STRIP` (flags 0x10000000) into the final image.
#[test]
fn objc_imageinfo_output_section_has_no_attributes() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let t = Md::new();
        let o = t.cc_for(
            &target(arch),
            "main.s",
            ".text\n.globl _main\n_main: ret\n\
             .section __DATA,__objc_imageinfo,regular,no_dead_strip\n.long 0, 64\n\
             .subsections_via_symbols\n",
        );
        let d = link_ok(&t, "out", arch, &[&o], &[]);
        let (_, flags) = section_flags(&d, "__objc_imageinfo").expect("no __objc_imageinfo");
        assert_eq!(flags, 0, "{arch}: __objc_imageinfo flags must be 0 (S_REGULAR, no attributes), not {flags:#x}");
    }
}

/// Severity: wrong-output.
/// Each synthesized Objective-C selector stub in `__objc_stubs` gets a
/// private-extern `_objc_msgSend$<selector>` symbol (written non-external),
/// as ld64 and ld64.lld 23 write them on arm64 and x86_64, so debuggers,
/// profilers and `nm` can name the stub. bald writes the stubs with no
/// symbols.
#[test]
fn objc_selector_stubs_have_symbols() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    for (arch, call) in [("arm64", "bl"), ("x86_64", "callq")] {
        let t = Md::new();
        let o = t.cc_for(
            &target(arch),
            "main.s",
            &format!(".text\n.globl _main\n_main: {call} \"_objc_msgSend$foo\"\n ret\n.subsections_via_symbols\n"),
        );
        let d = link_ok(&t, "out", arch, &[&o], &[]);
        let (stubs, _) = section_flags(&d, "__objc_stubs").expect("no __objc_stubs");
        let syms = symbols_with_desc(&d);
        assert!(
            syms.iter().any(|(name, n_type, _)| name == "_objc_msgSend$foo" && n_type & 0x0e == 0x0e),
            "{arch}: no defined _objc_msgSend$foo symbol for the stub at {:#x}: {syms:?}",
            stubs
        );
    }
}

/// Severity: rejection.
/// ld64.lld 23 accepts `-objc_stubs_small`: on arm64 it writes 12-byte
/// selector stubs that branch to `_objc_msgSend`'s stub, and on x86_64 it
/// warns and uses the fast form. bald refuses the option outright ("Objective-C
/// stubs are the fast form only"), so a link that Xcode's driver issues with
/// it fails. Undocumented in docs/compatibility.md.
#[test]
fn objc_stubs_small_is_accepted() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc_for(
        &target("arm64"),
        "main.s",
        ".text\n.globl _main\n_main: bl \"_objc_msgSend$foo\"\n ret\n.subsections_via_symbols\n",
    );
    let (_, output) = link(&t, "out", "arm64", &[&o], &["-objc_stubs_small"]);
    assert!(
        output.status.success(),
        "-objc_stubs_small must link, as in ld64.lld 23: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Severity: wrong-output.
/// An image that exports a weak definition sets both `MH_WEAK_DEFINES` and
/// `MH_BINDS_TO_WEAK` (ld64: "uses or defines weak externals"; ld64.lld 23:
/// `exports->hasWeakSymbol`), whether or not the image itself refers to that
/// definition, for executables, dylibs and bundles on arm64 and x86_64.
/// bald sets `MH_BINDS_TO_WEAK` only when some location is weak-bound, so
/// an image that merely exports an unreferenced weak definition has
/// `MH_WEAK_DEFINES` alone. Neighbour of cba500740 (weak-export header
/// flags), which refreshed only the incremental path.
#[test]
fn exported_weak_definition_sets_binds_to_weak() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for kind in [&[][..], &["-dylib"][..], &["-bundle"][..]] {
            let t = Md::new();
            let o = t.cc_for(
                &target(arch),
                "w.c",
                "__attribute__((weak)) int wx(void) { return 3; }\nint main(void) { return 0; }\n",
            );
            let d = link_ok(&t, "out", arch, &[&o], kind);
            let flags = le32(&d, 24);
            assert_ne!(flags & MH_WEAK_DEFINES, 0, "{arch} {kind:?}: test needs an exported weak definition");
            assert_ne!(
                flags & MH_BINDS_TO_WEAK,
                0,
                "{arch} {kind:?}: exported weak definition without MH_BINDS_TO_WEAK: flags {flags:#x}"
            );
        }
    }
}
