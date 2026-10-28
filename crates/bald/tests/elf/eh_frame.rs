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

#[test]
fn icf_matches_unwind_rules_with_unsorted_relocations() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::from(
        ".text\n.globl _start\n_start: lea probes(%rip),%r12\ncall f\nmov %eax,%ebx\ncall k\n\
         add %ebx,%eax\nsub $42,%eax\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
    );
    for (name, cfa) in [("f", 8), ("g", 8), ("h", 16), ("k", 16)] {
        source.push_str(&format!(
            ".section .text.{name},\"ax\",@progbits\n.globl {name}\n{name}:\n\
             .cfi_startproc\n.cfi_def_cfa_offset {cfa}\nmov $42,%eax\nret\n.cfi_endproc\n"
        ));
    }
    source.push_str(".data\n.globl probes\nprobes: .quad f,g,h,k\n");
    let object = t.compile("icf.s", &source, &[]);
    for reversed in [false, true] {
        if reversed {
            edit_relocations(&object, ".rela.eh_frame", |records| records.reverse());
        }
        for threads in [1, 4] {
            let cache = t.path(&format!("icf-{reversed}-{threads}.cache"));
            for (attempt, cached) in [false, true, true].into_iter().enumerate() {
                let image = t.path("icf.out");
                let linked = output_ok(
                    Command::new(bald_test_support_base::bald_executable())
                        .env(
                            "BALD_CACHE",
                            if cached {
                                cache.as_path()
                            } else {
                                Path::new("0")
                            },
                        )
                        .args([
                            "--no-fork",
                            "--incremental",
                            "--stats",
                            "--icf=all",
                            "--eh-frame-hdr",
                            "--build-id=uuid",
                            &format!("--threads={threads}"),
                        ])
                        .arg(&object)
                        .arg("-o")
                        .arg(&image),
                    "link ICF unwind ordering regression",
                );
                if attempt == 2 {
                    let stderr = String::from_utf8_lossy(&linked.stderr);
                    let line = stderr
                        .lines()
                        .find(|line| line.contains("incremental icf-candidates:"))
                        .unwrap_or_else(|| panic!("missing ICF cache metrics: {stderr}"));
                    let reused: usize = line
                        .split_once("reused ")
                        .unwrap()
                        .1
                        .split_whitespace()
                        .next()
                        .unwrap()
                        .parse()
                        .unwrap();
                    assert!(reused > 0, "{line}");
                }
                assert_eq!(run(&image).status.code(), Some(42));
                let pointers = read_at_va(&image, sym_addr(&image, "probes"), 32);
                let addresses: Vec<_> = pointers
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|bytes| u64::from_le_bytes(*bytes))
                    .collect();
                assert_eq!(
                    addresses[0], addresses[1],
                    "matching CFI: reversed={reversed}"
                );
                assert_eq!(
                    addresses[2], addresses[3],
                    "matching CFI: reversed={reversed}"
                );
                assert_ne!(addresses[0], addresses[2], "distinct unwind rules");
            }
        }
    }
}

#[test]
fn unsorted_unwind_edges_collect_dead_functions_across_record_runs() {
    use bald_test_support_base::bald_executable;
    use std::fmt::Write as _;
    if !cfg!(target_os = "linux") || !x86_64_host() {
        return;
    }
    let Some(reference_ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut source = String::new();
    for i in 0..6144 {
        writeln!(source, ".section .text.f{i},\"ax\",@progbits\nf{i}:\n.cfi_startproc\nmov $42,%eax\nadd ${i},%eax\nsub ${i},%eax\nret\n.cfi_endproc").unwrap();
    }
    source.push_str(".data\ntable:\n");
    for i in 0..6144 {
        if i % 4 != 0 {
            writeln!(source, ".quad f{i}").unwrap();
        }
    }
    source.push_str(".section .text.start,\"ax\",@progbits\n.globl _start\n_start:\nlea table(%rip),%rbx\ncall *(%rbx)\ncmp $42,%eax\njne 1f\ncall *36856(%rbx)\ncmp $42,%eax\njne 1f\nmov $42,%edi\njmp 2f\n1: mov $99,%edi\n2: mov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n");
    let object = t.obj("cursor.s", &source, &[]);
    let image = t.path("cursor");
    let cache_path = t.path("cursor.cache");
    for reversed in [false, true] {
        if reversed {
            edit_relocations(&object, ".rela.eh_frame", |records| records.reverse());
        }
        for gc in [false, true] {
            let flag = if gc {
                "--gc-sections"
            } else {
                "--no-gc-sections"
            };
            let expected = if gc { 4608 } else { 6144 };
            if !reversed {
                output_ok(
                    Command::new(reference_ld)
                        .args([flag, "--eh-frame-hdr"])
                        .arg(&object)
                        .arg("-o")
                        .arg(&image),
                    "link cursor oracle",
                );
                assert_eq!(run(&image).status.code(), Some(42));
                assert_eq!(search_table(&image).len(), expected);
            }
            for (threads, cache) in [(1, false), (4, false), (4, true), (4, true)] {
                output_ok(
                    Command::new(bald_executable())
                        .env(
                            "BALD_CACHE",
                            if cache {
                                cache_path.as_path()
                            } else {
                                Path::new("0")
                            },
                        )
                        .args([
                            "--no-fork",
                            "--eh-frame-hdr",
                            // Force a full link so repeated cache-enabled
                            // runs exercise saved GC/FDE precomputation.
                            "--build-id=uuid",
                            flag,
                            &format!("--threads={threads}"),
                        ])
                        .arg(&object)
                        .arg("-o")
                        .arg(&image),
                    "link cursor runs",
                );
                assert_eq!(run(&image).status.code(), Some(42));
                let table = search_table(&image);
                assert_eq!(table.len(), expected, "gc={gc}, reversed={reversed}");
                assert!(table.windows(2).all(|pair| pair[0].0 < pair[1].0));
            }
        }
    }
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
    let exe = t.link_ok(&["--eh-frame-hdr"]);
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
    let exe = t.link_ok(&["--eh-frame-hdr"]);
    let table = search_table(&exe);
    assert_eq!(table.len(), 1, "{table:?}");
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// GNU ld ignores records after an input `.eh_frame` zero terminator
/// without warning; only the terminator survives here.
#[test]
fn records_after_a_terminator_are_ignored_silently() {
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
    let (exe, out) = t.link(&[]);
    assert_success(&out);
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(section(&exe, ".eh_frame").1, 4);
    assert_eq!(readelf_stdout(&["-wf"], &exe).matches(" FDE ").count(), 0);
    assert_eq!(run(&exe).status.code(), Some(0));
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

/// Notes retain the script's input order even in a description of their own name.
#[test]
fn a_note_section_of_its_own_name_preserves_the_script_input_order() {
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
    // .foo, alignment padding, then the build-ID note.
    assert_eq!(size, 4 + 16 + 20);
    assert_eq!(&bytes[offset..offset + 4], &[0x5a, 0, 0, 0]);
    assert_eq!(
        &bytes[offset + 4..offset + 20],
        b"\x04\0\0\0\x14\0\0\0\x03\0\0\0GNU\0"
    );
}

/// clang types `.eh_frame` `SHT_X86_64_UNWIND`; gcc's startup files type it
/// `SHT_PROGBITS`. Both are one output section.
#[test]
fn clang_unwind_sections_join_gcc_ones() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = t.path("a.c");
    std::fs::write(&source, "int main(void) { return 7; }\n").unwrap();
    let object = t.path("a.o");
    let mut clang = Command::new("clang");
    clang.args(["-c", "-fasynchronous-unwind-tables", "-o"]);
    if clang.arg(&object).arg(&source).output().is_err() {
        return;
    }
    assert!(readelf_stdout(&["-SW"], &object).contains("X86_64_UNWIND"));
    let mut link = driver(&t, "cc");
    let out = link
        .arg("-o")
        .arg(t.path("out"))
        .arg(&object)
        .output()
        .unwrap();
    assert_success(&out);
    assert_eq!(run(&t.path("out")).status.code(), Some(7));
}

/// A CIE names its personality routine through a `DW.ref.*` pointer in a
/// section nothing else names: `--gc-sections` keeps it, or the first throw
/// jumps to a dead address.
#[test]
fn personality_pointers_survive_section_collection() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = t.path("e.cc");
    std::fs::write(
        &source,
        "struct D { ~D(); };\nD::~D() { __builtin_printf(\"dropped\\n\"); }\n\
         int f(int x) { D d; if (x > 1) throw x; return x; }\n\
         int main(int c, char **) { try { return f(c); } catch (int e) { \
         __builtin_printf(\"caught %d\\n\", e); return 0; } }\n",
    )
    .unwrap();
    let object = t.path("e.o");
    output_ok(
        Command::new("c++")
            .args([
                "-O1",
                "-fPIE",
                "-ffunction-sections",
                "-fdata-sections",
                "-c",
                "-o",
            ])
            .arg(&object)
            .arg(&source),
        "compile C++",
    );
    let mut link = driver(&t, "c++");
    let out = link
        .args(["-pie", "-Wl,--gc-sections", "-o"])
        .arg(t.path("out"))
        .arg(&object)
        .output()
        .unwrap();
    assert_success(&out);
    let ran = Command::new(t.path("out")).arg("x").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "dropped\ncaught 2\n");
}
