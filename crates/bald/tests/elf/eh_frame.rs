#![cfg(not(windows))]

//! ELF end-to-end tests: rebuilding `.eh_frame` from unusual inputs.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_harness::{assert_success, driver, x86_64_host};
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
