//! GNU ld 2.44 PE import tables and SizeOfInitializedData:
//! - a script's own `.idata`, holding only its null descriptor, is an
//!   import-less image's whole import table: no second `.idata`, no empty
//!   `.reloc` header, and no IAT directory entry;
//! - the default layout aligns a dlltool library's lookup table once, after
//!   the null descriptor it adds;
//! - SizeOfInitializedData counts only SEC_DATA output, which script data
//!   statements alone (the ctor lists in `.rdata`) do not give.
#![cfg(target_os = "linux")]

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
    let mut all = vec!["--no-fork", "--personality=gnu", "-m", "i386pep"];
    all.extend_from_slice(args);
    let output = Command::new(bald).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(&all).output().unwrap();
    assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
}

struct Image {
    bytes: Vec<u8>,
}

impl Image {
    fn read(t: &P, name: &str) -> Self {
        Self { bytes: std::fs::read(t.path(name)).unwrap() }
    }
    fn u16(&self, at: usize) -> usize {
        usize::from(u16::from_le_bytes([self.bytes[at], self.bytes[at + 1]]))
    }
    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap())
    }
    fn optional(&self) -> usize {
        self.u32(0x3c) as usize + 24
    }
    fn size_of_initialized_data(&self) -> u32 {
        self.u32(self.optional() + 8)
    }
    /// Data directory `index`: (RVA, size).
    fn directory(&self, index: usize) -> (u32, u32) {
        let at = self.optional() + 112 + index * 8;
        (self.u32(at), self.u32(at + 4))
    }
    /// Each section's name, virtual size and RVA.
    fn sections(&self) -> Vec<(String, u32, u32)> {
        let coff = self.u32(0x3c) as usize + 4;
        let table = self.optional() + self.u16(coff + 16);
        (0..self.u16(coff + 2))
            .map(|index| {
                let at = table + index * 40;
                let name = String::from_utf8_lossy(&self.bytes[at..at + 8]).trim_end_matches('\0').to_string();
                (name, self.u32(at + 8), self.u32(at + 12))
            })
            .collect()
    }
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
    let image = Image::read(&t, "s.exe");
    let names: Vec<String> = image.sections().into_iter().map(|(name, ..)| name).collect();
    assert_eq!(names, [".text", ".rdata", ".idata"]);
    let idata = image.sections()[2].2;
    assert_eq!(image.directory(1), (idata, 0x18), "import directory");
    assert_eq!(image.directory(12), (0, 0), "IAT directory");
    // `.rdata` holds only data statements; `.idata` counts even so.
    assert_eq!(image.size_of_initialized_data(), 0x200);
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
    let image = Image::read(&t, "m.exe");
    let (_, size, idata) = image.sections().into_iter().find(|(name, ..)| name == ".idata").unwrap();
    // ld 2.44: descriptor, null descriptor, lookup table at 0x28, IAT at 0x40.
    assert_eq!(size, 0x74);
    assert_eq!(image.directory(12), (idata + 0x40, 0x18));
    // .data, .idata and .reloc; `.rdata`'s ctor lists are data statements.
    assert_eq!(image.size_of_initialized_data(), 0x600);
}
