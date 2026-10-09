#![cfg(not(windows))]

//! ELF end-to-end tests: rebuilding `.eh_frame` from unusual inputs.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};
use bald_test_support_elf::elf_harness::{assert_success, driver, x86_64_host};
use bald_test_support_elf::elf_script::system_ld;
use std::path::Path;
use std::process::Command;

/// (file offset, size) of section `name`, from `readelf -SW`.
fn section(image: &Path, name: &str) -> (usize, usize) {
    let table = readelf_stdout(&["-SW"], image);
    let line = table
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == name))
        .unwrap_or_else(|| panic!("no {name} in\n{table}"));
    let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
    let hex = |s: &str| usize::from_str_radix(s, 16).unwrap();
    (hex(fields[3]), hex(fields[4]))
}

/// `.eh_frame_hdr`'s search-table entries, as (pc, FDE) offsets from it.
fn search_table(image: &Path) -> Vec<(i32, i32)> {
    let (offset, _) = section(image, ".eh_frame_hdr");
    let bytes = std::fs::read(image).unwrap();
    let word = |at: usize| i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let count = word(offset + 8) as usize;
    (0..count)
        .map(|i| (word(offset + 12 + 8 * i), word(offset + 16 + 8 * i)))
        .collect()
}

/// Rewrite the 24-byte records of an ELF64 object's relocation section
/// `name`.
fn edit_relocations(object: &Path, name: &str, edit: impl FnOnce(&mut Vec<Vec<u8>>)) {
    let mut d = std::fs::read(object).unwrap();
    let u16_at =
        |d: &[u8], at: usize| u16::from_le_bytes(d[at..at + 2].try_into().unwrap()) as usize;
    let u64_at =
        |d: &[u8], at: usize| u64::from_le_bytes(d[at..at + 8].try_into().unwrap()) as usize;
    let (shoff, shentsize, shnum, shstrndx) = (
        u64_at(&d, 0x28),
        u16_at(&d, 0x3a),
        u16_at(&d, 0x3c),
        u16_at(&d, 0x3e),
    );
    let header = |i: usize| shoff + i * shentsize;
    let strtab = u64_at(&d, header(shstrndx) + 0x18);
    for i in 0..shnum {
        let at = header(i);
        let start = strtab + u32::from_le_bytes(d[at..at + 4].try_into().unwrap()) as usize;
        let end = start + d[start..].iter().position(|&b| b == 0).unwrap();
        if &d[start..end] != name.as_bytes() {
            continue;
        }
        let (offset, size) = (u64_at(&d, at + 0x18), u64_at(&d, at + 0x20));
        let mut records: Vec<Vec<u8>> = d[offset..offset + size]
            .chunks(24)
            .map(<[u8]>::to_vec)
            .collect();
        edit(&mut records);
        d[offset..offset + size].copy_from_slice(&records.concat());
        std::fs::write(object, d).unwrap();
        return;
    }
    panic!("no {name} in {}", object.display());
}

const THROWS: &str = r#"#include <cstdio>
#include <stdexcept>
__attribute__((noinline)) int f1(int x) { if (x > 100) throw std::runtime_error("a"); return x * 7 + 1; }
__attribute__((noinline)) int f2(int x) { if (x > 100) throw std::runtime_error("a"); return x * 7 + 1; }
template <class T> __attribute__((noinline)) T tmpl(T x) { if (x > 100) throw x; return x + 5; }
int use_other(int);
int main(int c, char **) {
    int r = f1(c) + f2(c) + tmpl(c);
    try { f1(1000); } catch (std::exception &e) { std::printf("c1 %s\n", e.what()); }
    try { f2(1000); } catch (std::exception &e) { std::printf("c2 %s\n", e.what()); }
    try { tmpl(1000); } catch (int v) { std::printf("c3 %d\n", v); }
    std::printf("%d %d\n", r, use_other(c));
}
"#;

const OTHER: &str = r#"template <class T> __attribute__((noinline)) T tmpl(T x) { if (x > 100) throw x; return x + 5; }
int use_other(int c) { return tmpl(c); }
"#;

fn compile_cxx(t: &TestDir, name: &str, source: &str) -> std::path::PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    output_ok(
        Command::new("g++")
            .args(["-O1", "-c", "-o"])
            .arg(&obj)
            .arg(&src),
        "g++",
    );
    obj
}

/// Relocations in a tool-rewritten object need not be in offset order; the
/// record walk assumed they were and failed with an internal error. They are
/// sorted, as lld sorts them.
#[test]
fn unsorted_eh_frame_relocations_are_sorted() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let a = compile_cxx(&t, "a.cc", THROWS);
    let b = compile_cxx(&t, "b.cc", OTHER);
    edit_relocations(&a, ".rela.eh_frame", |records| records.reverse());
    let exe = t.path("out");
    let out = driver(&t, "g++")
        .arg("-o")
        .arg(&exe)
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert_success(&out);
    assert_eq!(
        String::from_utf8_lossy(&run(&exe).stdout),
        "c1 a\nc2 a\nc3 1000\n22 6\n"
    );
}

/// A relocatable link that discards a duplicate COMDAT function turns its
/// FDE's reference into R_*_NONE (lld's `-r` does). That FDE describes
/// nothing: like GNU ld and lld, the final link drops it, rather than
/// indexing a bogus address in the search table.
#[test]
fn fdes_whose_function_a_relocatable_link_discarded_are_dropped() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "two.s",
        "\t.text\n\t.globl _start\n_start:\n\t.cfi_startproc\n\tmov $60, %eax\n\
         \txor %edi, %edi\n\tsyscall\n\t.cfi_endproc\n\
         gone:\n\t.cfi_startproc\n\tret\n\t.cfi_endproc\n",
        &[],
    );
    // As `-r` leaves it: the second FDE's pc_begin relocation is NONE.
    edit_relocations(&object, ".rela.eh_frame", |records| records[1][8..].fill(0));
    let exe = t.link_ok(&[]);
    assert_eq!(search_table(&exe).len(), 1);
    assert_eq!(readelf_stdout(&["-wf"], &exe).matches(" FDE ").count(), 1);
}

/// A function that ends where it starts (basic-block sections leave such
/// FDEs) shares its address with the next one: like lld, it gets no
/// search-table entry, where two entries for one address made the lookup
/// ambiguous.
#[test]
fn empty_fdes_stay_out_of_the_search_table() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "z.s",
        "\t.text\n\t.globl _start\nempty:\n\t.cfi_startproc\n\t.cfi_endproc\n\
         _start:\n\t.cfi_startproc\n\tmov $60, %eax\n\txor %edi, %edi\n\tsyscall\n\
         \t.cfi_endproc\n",
        &[],
    );
    let exe = t.link_ok(&[]);
    let table = search_table(&exe);
    assert_eq!(table.len(), 1, "{table:?}");
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// Records after a zero terminator inside an input `.eh_frame` are not
/// read; ld says so, and so does bald.
#[test]
fn records_after_a_terminator_are_reported() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "term.s",
        "\t.section .eh_frame,\"a\",@unwind\n\t.long 0\n\t.text\n\t.globl _start\n\
         _start:\n\t.cfi_startproc\n\tmov $60, %eax\n\txor %edi, %edi\n\tsyscall\n\
         \t.cfi_endproc\n",
        &[],
    );
    let (_, out) = t.link(&[]);
    assert_success(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("term.o: .eh_frame: ignoring the records after the zero terminator"),
        "{stderr}"
    );
}

/// GNU ld's own default script with its `.eh_frame` description replaced.
fn default_script_with_eh_frame(t: &TestDir, eh_frame: &str) -> Option<std::path::PathBuf> {
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to take the default script from");
        return None;
    };
    let out = Command::new(ld).arg("--verbose").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let script = text
        .split("==================================================")
        .nth(1)?;
    let line = script
        .lines()
        .find(|line| line.trim_start().starts_with(".eh_frame ") && line.contains("ONLY_IF_RO"))?;
    let path = t.path("eh.ld");
    std::fs::write(&path, script.replacen(line, eh_frame, 1)).unwrap();
    Some(path)
}

fn link_with_script(t: &TestDir, script: &Path, exe: &Path, inputs: &[&Path], extra: &[&str]) {
    let out = driver(t, "g++")
        .args(["-no-pie", "-o"])
        .arg(exe)
        .args(inputs)
        .arg(format!("-Wl,-T,{}", script.display()))
        .args(extra)
        .output()
        .unwrap();
    assert_success(&out);
}

/// Script symbols and data commands in `.eh_frame` sit around the rebuilt
/// records, which used to be laid out as if they took no room: `__eh_end`
/// equalled `__eh_start`, and a LONG overwrote the first CIE.
#[test]
fn script_symbols_and_data_take_their_place_around_the_records() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let Some(script) = default_script_with_eh_frame(
        &t,
        "  .eh_frame : { __eh_start = .; LONG(0xdeadbeef) KEEP (*(.eh_frame)) __eh_end = .; LONG(0) }",
    ) else {
        return;
    };
    let a = compile_cxx(&t, "a.cc", THROWS);
    let b = compile_cxx(&t, "b.cc", OTHER);
    let exe = t.path("out");
    link_with_script(&t, &script, &exe, &[&a, &b], &[]);
    assert_eq!(
        String::from_utf8_lossy(&run(&exe).stdout),
        "c1 a\nc2 a\nc3 1000\n22 6\n"
    );
    let (start, end) = (sym_addr(&exe, "__eh_start"), sym_addr(&exe, "__eh_end"));
    assert!(end > start + 0x40, "{start:#x}..{end:#x}");
    assert_eq!(read_at_va(&exe, start, 4), 0xdeadbeef_u32.to_le_bytes());
}

/// Input sections a script puts ahead of the records in `.eh_frame` come
/// first, as in ld. They were laid over the records, and the two writers
/// raced: the output changed from link to link.
#[test]
fn inputs_beside_the_records_neither_overlap_nor_race() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let Some(script) =
        default_script_with_eh_frame(&t, "  .eh_frame : { KEEP (*(.foo)) KEEP (*(.eh_frame)) }")
    else {
        return;
    };
    let foo = t.obj("foo.s", ".section .foo,\"a\"\n.fill 64,1,0x5a\n", &[]);
    let a = compile_cxx(&t, "a.cc", THROWS);
    let b = compile_cxx(&t, "b.cc", OTHER);
    let exe = t.path("out");
    let mut digests = std::collections::BTreeSet::new();
    for threads in [1, 2, 7, 16, 32] {
        let threads = format!("-Wl,--threads={threads}");
        link_with_script(&t, &script, &exe, &[&foo, &a, &b], &[&threads]);
        digests.insert(std::fs::read(&exe).unwrap());
    }
    assert_eq!(digests.len(), 1, "the output differs between links");
    assert_eq!(
        String::from_utf8_lossy(&run(&exe).stdout),
        "c1 a\nc2 a\nc3 1000\n22 6\n"
    );
    let (offset, size) = section(&exe, ".eh_frame");
    let bytes = std::fs::read(&exe).unwrap();
    assert_eq!(&bytes[offset..offset + 64], &[0x5a; 64]);
    assert!(size > 64 + 0x40);
}

/// Input sections named like a section the linker makes (`.plt`, `.got`,
/// `.dynsym`, `.interp`, a build-ID note, ...) join it, after the linker's
/// contents, as GNU ld takes them. They were laid over those contents (and
/// raced their writer), or ran past the section with an internal error.
#[test]
fn inputs_named_like_linker_sections_follow_its_contents() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.path("libs.so");
    std::fs::write(t.path("lib.c"), "int shared_fn(int x) { return x + 1; }\n").unwrap();
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&lib)
            .arg(t.path("lib.c")),
        "gcc -shared",
    );
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nextern int shared_fn(int);\n\
         int main(void) { printf(\"hi %d\\n\", shared_fn(3)); return 0; }\n",
        &[],
    );
    for (name, flags) in [
        (".plt", "ax"),
        (".got", "aw"),
        (".got.plt", "aw"),
        (".dynsym", "a"),
        (".gnu.hash", "a"),
        (".gnu.version", "a"),
        (".note.gnu.build-id", "a"),
        (".eh_frame_hdr", "a"),
    ] {
        let extra = t.obj(
            "extra.s",
            &format!(".section {name},\"{flags}\"\n.fill 64,1,0x5a\n"),
            &[],
        );
        let exe = t.path("out");
        let mut digests = std::collections::BTreeSet::new();
        for threads in [1, 2, 16, 32] {
            let out = driver(&t, "gcc")
                .arg(format!("-Wl,--threads={threads},--build-id"))
                .arg("-o")
                .arg(&exe)
                .arg(&main)
                .arg(&extra)
                .arg(&lib)
                .arg(format!("-Wl,-rpath,{}", t.path("").display()))
                .output()
                .unwrap();
            assert_success(&out);
            digests.insert(std::fs::read(&exe).unwrap());
        }
        assert_eq!(digests.len(), 1, "{name}: the output differs between links");
        assert_eq!(
            String::from_utf8_lossy(&run(&exe).stdout),
            "hi 4\n",
            "{name}"
        );
        let (offset, size) = section(&exe, name);
        let bytes = std::fs::read(&exe).unwrap();
        assert_eq!(
            &bytes[offset + size - 64..offset + size],
            &[0x5a; 64],
            "{name}"
        );
    }
}

/// bald writes the linker's own contents of a section at its start, so in
/// a description of the section's own name they go ahead of the inputs
/// its other patterns claim, which follow them rather than being laid over
/// them. (ld keeps the script's order; GNU's own scripts never put an
/// input first.)
#[test]
fn a_script_section_of_a_linker_sections_name_holds_its_contents_first() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("foo.s", ".section .foo,\"a\"\n.byte 0x5a\n", &[]);
    t.compile(
        "main.s",
        "\t.text\n\t.globl _start\n_start:\n\tmov $60, %eax\n\txor %edi, %edi\n\tsyscall\n",
        &[],
    );
    let script = t.path("s.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text : { *(.text) } .note.gnu.build-id : { *(.foo) *(.note.gnu.build-id) } }\n",
    )
    .unwrap();
    let (exe, out) = t.link(&["-T", script.to_str().unwrap(), "--build-id"]);
    assert_success(&out);
    let (offset, size) = section(&exe, ".note.gnu.build-id");
    let bytes = std::fs::read(&exe).unwrap();
    // The note (namesz 4, descsz 20, NT_GNU_BUILD_ID, "GNU"), then .foo.
    assert_eq!(size, 16 + 20 + 1);
    assert_eq!(
        &bytes[offset..offset + 16],
        b"\x04\0\0\0\x14\0\0\0\x03\0\0\0GNU\0"
    );
    assert_eq!(bytes[offset + 36], 0x5a);
}
