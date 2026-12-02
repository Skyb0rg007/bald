//! GNU ld 2.44 PE details: SizeOfHeaders is the exact header size (PE32's
//! 224-byte optional header, and a `.reloc` slot only when relocations
//! are enabled), and an unrecognized `.drectve` option is quoted the way
//! `pe-dll.c` quotes it, without the section's NUL padding.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, has, tools};
use std::process::{Command, Output};

fn assemble(t: &P, arch: &str, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    let output = Command::new(format!("{arch}-w64-mingw32-as"))
        .current_dir(t.dir.path())
        .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
        .output()
        .unwrap();
    assert!(output.status.success(), "as: {}", String::from_utf8_lossy(&output.stderr));
}

fn gnu_ld(t: &P, args: &[&str]) -> Output {
    let output = Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["-flavor", "ld.bfd", "--no-fork"])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn size_of_headers(t: &P, image: &str) -> u32 {
    let bytes = std::fs::read(t.path(image)).unwrap();
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    word(word(0x3c) as usize + 24 + 60)
}

#[test]
fn gnu_pe_size_of_headers_is_exact() {
    if !tools() || !has("x86_64-w64-mingw32-as") || !has("i686-w64-mingw32-as") {
        return;
    }
    let t = P::new();
    // 16 section headers for PE32, 15 for PE32+: both fit in 0x400 bytes
    // only without a spare .reloc slot.
    let sections = |count: usize, entry: &str| {
        let mut source = format!(".text\n.globl {entry}\n{entry}: ret\n");
        for index in 1..=count {
            source.push_str(&format!(".section .s{index},\"dr\"\n.long {index}\n"));
        }
        source
    };
    assemble(&t, "i686", "p32", &sections(13, "_start"));
    assemble(&t, "x86_64", "p64", &sections(12, "start"));
    let fixed = ["--disable-reloc-section"];
    gnu_ld(&t, &["-m", "i386pe", "-e", "_start", fixed[0], "p32.o", "-o", "a.exe"]);
    gnu_ld(&t, &["-m", "i386pep", "-e", "start", fixed[0], "p64.o", "-o", "b.exe"]);
    gnu_ld(&t, &["-m", "i386pe", "-e", "_start", "p32.o", "-o", "c.exe"]);
    assert_eq!(size_of_headers(&t, "a.exe"), 0x400);
    assert_eq!(size_of_headers(&t, "b.exe"), 0x400);
    assert_eq!(size_of_headers(&t, "c.exe"), 0x600);
}

#[test]
fn gnu_pe_unrecognized_drectve_is_quoted_like_gnu() {
    if !tools() || !has("x86_64-w64-mingw32-as") {
        return;
    }
    let t = P::new();
    assemble(&t, "x86_64", "d", ".section .drectve\n.ascii \" -foo -bar:1 -export:g\"\n.text\n.globl g\ng: ret\n");
    assemble(&t, "x86_64", "n", ".section .drectve\n.ascii \" -foo\"\n.balign 8, 0\n.text\n.globl g\ng: ret\n");
    let warnings = |object: &str| {
        let output = gnu_ld(&t, &["-m", "i386pep", "--shared", object, "-o", "out.dll"]);
        String::from_utf8(output.stderr).unwrap()
    };
    let text = warnings("d.o");
    assert!(text.contains(".drectve `-foo ' unrecognized"), "{text}");
    assert!(text.contains(".drectve `-bar:1 ' unrecognized"), "{text}");
    let text = warnings("n.o");
    assert!(text.contains(".drectve `-foo' unrecognized"), "{text:?}");
    assert!(!text.contains('\0'), "{text:?}");
}

/// bfd's fixed MS-DOS header fields (peXXigen.c): e_cblp 0x90, e_cp 3,
/// e_maxalloc 0xffff and e_sp 0xb8.
#[test]
fn gnu_pe_dos_header_matches_bfd() {
    if !tools() || !has("x86_64-w64-mingw32-as") {
        return;
    }
    let t = P::new();
    assemble(&t, "x86_64", "s", ".text\n.globl start\nstart: ret\n");
    gnu_ld(&t, &["-m", "i386pep", "-e", "start", "s.o", "-o", "s.exe"]);
    let bytes = std::fs::read(t.path("s.exe")).unwrap();
    let half = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    assert_eq!([half(2), half(4), half(8), half(0xc), half(0x10), half(0x18)], [0x90, 3, 4, 0xffff, 0xb8, 0x40]);
}

/// GNU puts an orphan `.buildid` right after `.rdata`, ahead of i386's
/// `.eh_frame` statement.
#[test]
fn gnu_pe_i386_build_id_precedes_eh_frame() {
    if !tools() || !has("i686-w64-mingw32-as") {
        return;
    }
    let t = P::new();
    assemble(
        &t,
        "i686",
        "b",
        ".text\n.globl _start\n_start: ret\n.section .eh_frame,\"dr\"\n.long 0\n.section .rdata,\"dr\"\n.long 1\n",
    );
    gnu_ld(&t, &["-m", "i386pe", "-e", "_start", "--build-id", "b.o", "-o", "b.exe"]);
    let bytes = std::fs::read(t.path("b.exe")).unwrap();
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let half = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let coff = word(0x3c) + 4;
    let table = coff + 20 + half(coff + 16);
    let names: Vec<String> = (0..half(coff + 2))
        .map(|index| String::from_utf8_lossy(&bytes[table + index * 40..][..8]).trim_end_matches('\0').to_string())
        .collect();
    let at = |name: &str| names.iter().position(|n| n == name).expect(name);
    assert!(at(".rdata") < at(".buildid") && at(".buildid") < at(".eh_fram"), "{names:?}");
}
