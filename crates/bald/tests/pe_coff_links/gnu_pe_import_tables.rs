//! GNU ld 2.44 PE import tables and SizeOfInitializedData:
//! - a script's own `.idata`, holding only its null descriptor, is an
//!   import-less image's whole import table: no second `.idata`, no empty
//!   `.reloc` header, and no IAT directory entry;
//! - the default layout aligns a dlltool library's lookup table once, after
//!   the null descriptor it adds;
//! - SizeOfInitializedData counts only SEC_DATA output, which script data
//!   statements alone (the ctor lists in `.rdata`) do not give.
#![cfg(target_os = "linux")]

use crate::lld_link_fixture::{Image, u32_at};
use bald_test_support_pe::pe::{P, has, tools};
use std::process::Command;

const SCRIPT: &str = "SECTIONS
{
  . = SIZEOF_HEADERS;
  . = ALIGN(__section_alignment__);
  .text __image_base__ + __section_alignment__ : { *(.text) }
  .rdata BLOCK(__section_alignment__) : { *(.rdata) LONG (-1); LONG (0); }
  .idata BLOCK(__section_alignment__) :
  {
    KEEP (SORT(*)(.idata$2))
    KEEP (SORT(*)(.idata$3))
    LONG (0); LONG (0); LONG (0); LONG (0); LONG (0);
    . = ALIGN(8);
    KEEP (SORT(*)(.idata$4))
    SORT(*)(.idata$5)
    KEEP (SORT(*)(.idata$6))
    KEEP (SORT(*)(.idata$7))
  }
  .reloc BLOCK(__section_alignment__) : { *(.reloc) }
}
";

fn available() -> bool {
    tools() && has("x86_64-w64-mingw32-as") && has("x86_64-w64-mingw32-dlltool")
}

fn run(t: &P, program: &str, args: &[&str]) {
    let output = Command::new(program).current_dir(t.dir.path()).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

fn assemble(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    run(t, "x86_64-w64-mingw32-as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
}

fn gnu_ld(t: &P, args: &[&str]) {
    let bald = bald_test_support_base::bald_executable();
    let mut all = vec!["-flavor", "ld.bfd", "--no-fork", "-m", "i386pep"];
    all.extend_from_slice(args);
    let output = Command::new(bald).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(&all).output().unwrap();
    assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
}

/// SizeOfInitializedData.
fn size_of_initialized_data(image: &Image) -> u32 {
    u32_at(&image.data, image.optional + 8)
}

#[test]
fn gnu_pe_script_idata_is_an_import_less_images_import_table() {
    if !available() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("mini.x"), SCRIPT).unwrap();
    assemble(&t, "s", ".text\n.globl start\nstart: ret\n");
    gnu_ld(&t, &["-e", "start", "-T", "mini.x", "s.o", "-o", "s.exe"]);
    let image = Image::read(&t.path("s.exe"));
    let names: Vec<&[u8]> = image.sections.iter().map(|section| &section.name[..]).collect();
    assert_eq!(names, [&b".text"[..], b".rdata", b".idata"]);
    let idata = image.sections[2].rva;
    assert_eq!(image.directory(1), (idata, 0x18), "import directory");
    assert_eq!(image.directory(12), (0, 0), "IAT directory");
    // `.rdata` holds only data statements; `.idata` counts even so.
    assert_eq!(size_of_initialized_data(&image), 0x200);
}

#[test]
fn gnu_pe_default_layout_aligns_the_lookup_table_once() {
    if !available() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("k.def"), "LIBRARY k.dll\nEXPORTS\nfoo\nbar\n").unwrap();
    run(&t, "x86_64-w64-mingw32-dlltool", &["-d", "k.def", "-l", "libk.a"]);
    assemble(&t, "m", ".text\n.globl start\nstart: call foo\ncall bar\nret\n.data\n.quad start\n");
    gnu_ld(&t, &["-e", "start", "m.o", "libk.a", "-o", "m.exe"]);
    let image = Image::read(&t.path("m.exe"));
    let (size, idata) = image.find(b".idata").map(|section| (section.size, section.rva)).unwrap();
    // ld 2.44: descriptor, null descriptor, lookup table at 0x28, IAT at 0x40.
    assert_eq!(size, 0x74);
    assert_eq!(image.directory(12), (idata + 0x40, 0x18));
    // .data, .idata and .reloc; `.rdata`'s ctor lists are data statements.
    assert_eq!(size_of_initialized_data(&image), 0x600);
}
