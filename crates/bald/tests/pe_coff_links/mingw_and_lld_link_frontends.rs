//! PE frontends against their references in complete links: `.drectve`
//! exports, sizes and section attributes as MinGW GNU ld 2.44 reads them,
//! LLVM MinGW's directive grammar and export roots, lld-link's export
//! validation, and each frontend's file and section alignment.

use crate::lld_link_fixture::{Image, le, u32_at};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_pe::pe::reference_mingw_ld;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const GNU_DLL: [&str; 3] = ["--shared", "--entry=mainCRTStartup", "--exclude-all-symbols"];

/// The fixture, with MinGW GNU ld and bald as it when `gnu`.
fn setup(gnu: bool) -> Option<(AsmLinks, [PathBuf; 2])> {
    let t = AsmLinks::ready(&["clang", "llvm-ar"], false)?;
    let mingw = t.bald("x86_64-w64-mingw32-ld");
    if !gnu {
        return Some((t, [mingw.clone(), mingw]));
    }
    let Some(reference) = reference_mingw_ld() else {
        eprintln!("skipping: MinGW GNU ld missing");
        return None;
    };
    Some((t, [reference, mingw]))
}

/// `entry.o`: `mainCRTStartup`, with `foo`, `bar` and a `.mydata` word
/// when `code`, and a `.drectve` holding `directives`.
fn object(t: &AsmLinks, directives: &str, code: bool) {
    let mut text = String::from(".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n");
    if code {
        text.push_str(".globl foo,bar\nfoo: ret\nbar: ret\n.section .mydata,\"dw\"\n.long 7\n");
    }
    if !directives.is_empty() {
        text.push_str(&format!(".section .drectve,\"yn\"\n.ascii \" {directives}\"\n"));
    }
    t.obj_for("entry", "x86_64-w64-windows-gnu", &[], &text);
}

/// `libfoo.a`, whose one member defines `foo`.
fn library(t: &AsmLinks) {
    let member = t.obj_for("member", "x86_64-w64-windows-gnu", &[], ".text\n.globl foo\nfoo: ret\n");
    t.tool("llvm-ar", &["rcs", "libfoo.a", &member]);
}

/// Each exported address's ordinal and name (empty when unnamed).
fn exports(path: &Path) -> Vec<(u32, Vec<u8>)> {
    let image = Image::read(path);
    let (table, _) = image.directory(0);
    if table == 0 {
        return Vec::new();
    }
    let [base, functions, names, eat, npt, ordinals] = [16, 20, 24, 28, 32, 36].map(|at| image.u32(table + at));
    let named: HashMap<u32, Vec<u8>> = (0..names)
        .map(|index| {
            let at = image.at(image.u32(npt + 4 * index));
            let name = image.data[at..].split(|&byte| byte == 0).next().unwrap().to_vec();
            (u32::from(u16::from_le_bytes(image.bytes(ordinals + 2 * index, 2).try_into().unwrap())), name)
        })
        .collect();
    let exported = (0..functions).filter(|index| image.u32(eat + 4 * index) != 0);
    exported.map(|index| (base + index, named.get(&index).cloned().unwrap_or_default())).collect()
}

/// The optional header's offset, once every section's raw data is in the file.
fn optional(image: &Image) -> usize {
    for section in &image.sections {
        assert!((section.offset + section.raw) as usize <= image.data.len(), "{:?} overruns the file", section.name);
    }
    image.optional
}

/// SectionAlignment and FileAlignment.
fn alignment(path: &Path) -> (u32, u32) {
    let image = Image::read(path);
    let at = optional(&image) + 32;
    (u32_at(&image.data, at), u32_at(&image.data, at + 4))
}

/// The stack and heap reserve and commit sizes, and `.mydata`'s characteristics.
fn sizes(path: &Path) -> ([u64; 4], u32) {
    let image = Image::read(path);
    let at = optional(&image) + 72;
    let sizes = [0, 8, 16, 24].map(|field| le(&image.data[at + field..at + field + 8]));
    (sizes, image.find(b".mydata").unwrap().characteristics)
}

#[test]
fn gnu_dll_header_and_automatic_exports_follow_independent_controls() {
    let Some((t, [gnu, bald])) = setup(true) else { return };
    object(&t, "", true);
    for flags in [
        &["--dll", "-no-pie"][..],
        &["--dll", "-pie"],
        &["-pie", "--dll"],
        &["-shared", "-no-pie", "--dll"],
        &["--dll", "-shared", "-no-pie"],
        &["-pie"],
        &["-pie", "--exclude-all-symbols"],
    ] {
        let args = [&["-e", "mainCRTStartup", "entry.o"][..], flags].concat();
        assert!(
            t.frontend_pair(&bald, &gnu, &args, |path| {
                let image = Image::read(path);
                let dll = le(&image.data[image.optional - 2..image.optional]) & 0x2000 != 0;
                (dll, exports(path))
            }),
            "{flags:?}"
        );
    }
}

#[test]
fn gnu_directive_exports_use_def_grammar_and_extract_members() {
    let Some((t, [gnu, bald])) = setup(true) else { return };
    for directive in [
        "-export:foo @3 NONAME",
        "-export:foo,@3",
        "-export:foo==bar",
        "-export:foo,NONAME,@3",
        "-export:foo @3 @4",
        "-export:foo @3 NONAME @4",
        "-export:foo @0",
        "-export:foo @65536",
    ] {
        object(&t, directive, true);
        t.frontend_pair(&bald, &gnu, &[&GNU_DLL[..], &["entry.o"]].concat(), exports);
    }
    object(&t, "-export:foo==listed", false);
    library(&t);
    t.frontend_pair(&bald, &gnu, &[&GNU_DLL[..], &["entry.o", "libfoo.a"]].concat(), exports);
    t.frontend_pair(&bald, &gnu, &[&GNU_DLL[..], &["--undefined=foo", "entry.o", "libfoo.a"]].concat(), exports);
}

#[test]
fn gnu_directive_sizes_and_attributes_override_definitions() {
    let Some((t, [gnu, bald])) = setup(true) else { return };
    t.write("module.def", "STACKSIZE 0x800000,0x7000\nHEAPSIZE 0x900000,0x6000\n");
    for directive in [
        "-stack 0x300000,0x5000",
        "-heap 7340032",
        "-stack 0x300000,0x5000 -stack 0x400000",
        "-attr .mydata READ",
        "-stack:0x300000,0x5000 ",
        "-stack\t0x300000 ",
        "-stack -1 ",
    ] {
        object(&t, directive, true);
        let args = ["--entry=mainCRTStartup", "--stack=0x200000,0x1000", "entry.o", "module.def"];
        t.frontend_pair(&bald, &gnu, &args, sizes);
    }
}

#[test]
fn llvm_mingw_uses_llvm_directives_and_export_roots() {
    let Some((t, _)) = setup(false) else { return };
    let [lld, bald] = t.lld_pair(Flavor::LdLld);
    let dll = [&["-m", "i386pep"][..], &GNU_DLL[..]].concat();
    for directive in ["-export:foo @3 NONAME", "-export:foo,@3", "-export:foo==bar"] {
        object(&t, directive, true);
        t.frontend_pair(&bald, &lld, &[&dll[..], &["entry.o"]].concat(), exports);
    }
    object(&t, "-export:foo", false);
    library(&t);
    t.frontend_pair(&bald, &lld, &[&dll[..], &["entry.o", "libfoo.a"]].concat(), exports);
}

#[test]
fn lld_link_export_validation_and_independent_alignment() {
    let Some((t, [gnu, mingw])) = setup(true) else { return };
    let [lld, bald] = t.lld_pair(Flavor::LldLink);
    object(&t, "", true);
    let common = ["/entry:mainCRTStartup", "/nodefaultlib", "/dll", "entry.o"];
    for value in ["foo,NONAME,@3", "foo,==bar", "foo,@3,NONAME"] {
        t.frontend_pair(&bald, &lld, &[&common[..], &[&format!("/export:{value}")]].concat(), exports);
    }
    for (file, section) in [(0x2000, 0x1000), (0x200, 0x10), (0x10, 0x1000), (0x20000, 0x1000)] {
        let flags = [format!("/filealign:{file}"), format!("/align:{section}")];
        t.frontend_pair(&bald, &lld, &[&common[..], &[&flags[0], &flags[1]]].concat(), alignment);
        let flags = [format!("--file-alignment={file}"), format!("--section-alignment={section}")];
        t.frontend_pair(&mingw, &gnu, &["--entry=mainCRTStartup", "entry.o", &flags[0], &flags[1]], alignment);
    }
}
