#![cfg(not(windows))]

//! ELF end-to-end tests: the program headers of linker-script layouts,
//! against GNU ld (bald run as ld) and lld (bald run as ld.lld).

use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_harness::{write_file, x86_64_host};
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Exits with the 32-bit value at `x` (7), read PC-relatively, so it runs
/// as a PIE with no dynamic relocations.
const PROGRAM: &str = ".text\n.globl _start\n_start: lea x(%rip), %rax\nmov (%rax), %edi\n\
     mov $60, %eax\nsyscall\n.section .rodata,\"a\"\n.quad 1\n.data\n.p2align 2\nx: .long 7\n";

/// One program header as readelf prints it.
#[derive(Debug)]
struct Phdr {
    kind: String,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    /// `R`, `RE`, `RWE` and so on: readelf's flags without the blanks.
    flags: String,
    align: u64,
}

fn hex(field: &str) -> u64 {
    u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap()
}

/// The program headers of `image`, in table order.
fn phdrs(image: &Path) -> Vec<Phdr> {
    let listing = readelf_stdout(&["-lW"], image);
    listing
        .lines()
        .skip_while(|line| !line.starts_with("Program Headers:"))
        .skip(2)
        .take_while(|line| !line.trim().is_empty())
        .filter(|line| !line.trim_start().starts_with('['))
        .map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            Phdr {
                kind: f[0].to_owned(),
                offset: hex(f[1]),
                vaddr: hex(f[2]),
                filesz: hex(f[4]),
                flags: f[6..f.len() - 1].concat(),
                align: hex(f[f.len() - 1]),
            }
        })
        .collect()
}

fn kinds(image: &Path) -> Vec<String> {
    phdrs(image).into_iter().map(|p| p.kind).collect()
}

/// The LOADs of `image` as (flags, p_align).
fn loads(image: &Path) -> Vec<(String, u64)> {
    (phdrs(image).into_iter()).filter(|p| p.kind == "LOAD").map(|p| (p.flags, p.align)).collect()
}

#[derive(Clone, Copy, Debug)]
enum Linker {
    /// bald run as ld.
    Bald,
    /// bald run as ld.lld.
    BaldLld,
    GnuLd,
    Lld,
}

/// Link `inputs` with `linker` into `t`/`name`.
fn link(t: &TestDir, linker: Linker, args: &[&str], inputs: &[&Path], name: &str) -> Output {
    let program: PathBuf = match linker {
        Linker::Bald => bald_test_support_base::bald_executable(),
        Linker::BaldLld => {
            let ld_lld = t.path("ld.lld");
            if !ld_lld.exists() {
                bald_test_support_base::fs::make_file_link(bald_test_support_base::bald_executable(), &ld_lld).unwrap();
            }
            ld_lld
        }
        Linker::GnuLd => system_ld().expect("GNU ld").into(),
        Linker::Lld => reference_lld_path(Flavor::LdLld),
    };
    let out = Command::new(program).args(args).args(inputs).arg("-o").arg(t.path(name)).output().unwrap();
    assert!(out.status.success(), "{linker:?} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A dynamic image whose script leaves no room for the headers below its
/// first section, and that has no interpreter (a PIE under
/// `--no-dynamic-linker`, a shared library), gets no PT_PHDR from GNU ld or
/// lld, and no entry in its place. bald wrote a PT_NULL where the PT_PHDR
/// would have gone, run as ld and as ld.lld. With an interpreter the
/// headers get a LOAD of their own below the first section, as in GNU ld
/// (lld maps them nowhere and keeps PT_INTERP without PT_PHDR, an image
/// glibc's loader cannot start), so PT_PHDR and PT_INTERP stay.
#[test]
fn script_without_room_for_headers_writes_no_null_program_header() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.obj("p.s", PROGRAM, &[]);
    let script = write_file(
        &t,
        "s.ld",
        "SECTIONS { . = 0x10000; .rodata : { *(.rodata) } .text ALIGN(0x1000) : { *(.text) }\n\
         .dynamic ALIGN(0x1000) : { *(.dynamic) } .data ALIGN(0x1000) : { *(.data) } }\n",
    );
    let script = script.to_str().unwrap();
    let have_gnu = system_ld().is_some();
    for (args, runs) in [(&["-pie", "--no-dynamic-linker"][..], true), (&["-shared"][..], false)] {
        let args: Vec<&str> = args.iter().copied().chain(["-T", script]).collect();
        for linker in [Linker::Bald, Linker::BaldLld, Linker::GnuLd, Linker::Lld] {
            if matches!(linker, Linker::GnuLd) && !have_gnu {
                continue;
            }
            link(&t, linker, &args, &[&obj], "out");
            let image = t.path("out");
            let kinds = kinds(&image);
            assert!(!kinds.iter().any(|k| k == "NULL" || k == "PHDR"), "{linker:?} {args:?}: {kinds:?}");
            if runs && matches!(linker, Linker::Bald | Linker::BaldLld) {
                assert_eq!(run(&image).status.code(), Some(7), "{linker:?} {args:?}");
            }
        }
        // Run as ld, the table is GNU ld's (whose LOADs it shares here).
        if have_gnu {
            link(&t, Linker::Bald, &args, &[&obj], "ours");
            link(&t, Linker::GnuLd, &args, &[&obj], "theirs");
            let keep = |k: &String| k != "GNU_STACK";
            let ours: Vec<String> = kinds(&t.path("ours")).into_iter().filter(keep).collect();
            let theirs: Vec<String> = kinds(&t.path("theirs")).into_iter().filter(keep).collect();
            assert_eq!(ours, theirs, "{args:?}");
        }
    }
    let loader = "/lib64/ld-linux-x86-64.so.2";
    let args = ["-pie", "--dynamic-linker", loader, "-T", script];
    for linker in [Linker::Bald, Linker::BaldLld, Linker::GnuLd, Linker::Lld] {
        if matches!(linker, Linker::GnuLd) && !have_gnu {
            continue;
        }
        link(&t, linker, &args, &[&obj], "interp");
        let image = t.path("interp");
        let headers = phdrs(&image);
        if matches!(linker, Linker::BaldLld | Linker::Lld) {
            assert_eq!(headers[0].kind, "INTERP", "{linker:?}: {headers:?}");
            assert!(!headers.iter().any(|p| p.kind == "PHDR" || p.kind == "NULL"));
            assert!(headers.iter().filter(|p| p.kind == "LOAD").all(|p| p.offset != 0));
            continue;
        }
        assert_eq!(
            headers[..2].iter().map(|p| p.kind.as_str()).collect::<Vec<_>>(),
            ["PHDR", "INTERP"],
            "{linker:?}: {headers:?}"
        );
        // The LOAD of the headers starts the file, below 0x10000.
        let load = headers.iter().find(|p| p.kind == "LOAD").unwrap();
        assert!(
            load.offset == 0 && load.vaddr < 0x10000 && load.filesz >= headers[0].filesz + 0x40,
            "{linker:?}: {headers:?}"
        );
        if Path::new(loader).exists() && !matches!(linker, Linker::GnuLd) {
            assert_eq!(run(&image).status.code(), Some(7), "{linker:?}");
        }
    }
    link(&t, Linker::Lld, &args, &[&obj], "lld-interp");
    let lld = kinds(&t.path("lld-interp"));
    assert!(lld.contains(&"INTERP".to_owned()) && !lld.contains(&"PHDR".to_owned()), "{lld:?}");
}

/// `-N` and `-n` turn off demand paging for script layouts too: GNU ld
/// (`_bfd_elf_map_sections_to_segments` without D_PAGED) ends a segment
/// only for a load-address break, a skipped page or loaded bytes after
/// NOBITS ones, so code, read-only data and data a page apart make one RWE
/// LOAD; lld ends one only where permissions change, and under `-N` every
/// section is RWX, so one RWE LOAD there and R E, R, RW under `-n`. GNU
/// ld's `-N` also makes code writable. bald made three page-aligned LOADs
/// in every case. p_align is the widest
/// section's alignment, as in both. GNU-mode Bald also preserves Linux page
/// congruence so these fixed-VMA images execute. LLD mode packs nonpaging
/// images as LLD does; such scripts need not be loadable by Linux's ELF loader.
/// A separate SIZEOF_HEADERS control below gives every linker a runnable -N
/// image without requiring LLD mode to use GNU's file-offset policy.
#[test]
fn script_layouts_follow_omagic_and_nmagic_segments() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.obj("p.s", PROGRAM, &[]);
    let spread = write_file(
        &t,
        "spread.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .rodata 0x401000 : { *(.rodata) }\n\
         .data 0x402000 : { *(.data) } }\n",
    );
    // A page skipped after the code ends GNU ld's segment; lld's -N LOAD
    // spans the gap.
    let gap = write_file(
        &t,
        "gap.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .rodata 0x403000 : { *(.rodata) }\n\
         .data 0x404000 : { *(.data) } }\n",
    );
    let have_gnu = system_ld().is_some();
    type Loads<'a> = &'a [(&'a str, u64)];
    let cases: [(&Path, &str, Loads<'_>, Loads<'_>); 4] = [
        (&spread, "-N", &[("RWE", 4)], &[("RWE", 4)]),
        (&spread, "-n", &[("RWE", 4)], &[("RE", 1), ("R", 1), ("RW", 4)]),
        // GNU ld's -N makes code writable.
        (&gap, "-N", &[("RWE", 1), ("RW", 4)], &[("RWE", 4)]),
        (&gap, "-n", &[("RE", 1), ("RW", 4)], &[("RE", 1), ("R", 1), ("RW", 4)]),
    ];
    let owned = |list: Loads<'_>| -> Vec<(String, u64)> {
        (list.iter()).map(|&(flags, align)| (flags.to_owned(), align)).collect()
    };
    for (script, flag, gnu, lld) in cases {
        let args = [flag, "-T", script.to_str().unwrap()];
        for (linker, expected, reference) in [(Linker::Bald, gnu, Linker::GnuLd), (Linker::BaldLld, lld, Linker::Lld)] {
            link(&t, linker, &args, &[&obj], "ours");
            let ours = t.path("ours");
            assert_eq!(loads(&ours), owned(expected), "{linker:?} {args:?}");
            for p in phdrs(&ours).iter().filter(|p| p.kind == "LOAD") {
                assert_eq!(p.offset % p.align.max(1), p.vaddr % p.align.max(1), "{linker:?} {args:?}");
                if matches!(linker, Linker::Bald) {
                    assert_eq!(p.offset % 0x1000, p.vaddr % 0x1000, "{linker:?} {args:?}");
                }
            }
            if matches!(linker, Linker::Bald) {
                assert_eq!(run(&ours).status.code(), Some(7), "{linker:?} {args:?}");
            }
            if matches!(reference, Linker::GnuLd) && !have_gnu {
                continue;
            }
            link(&t, reference, &args, &[&obj], "theirs");
            assert_eq!(loads(&t.path("theirs")), owned(expected), "{reference:?} {args:?}");
        }
    }
    // Under -N one LOAD spans the script's virtual gaps. Matching the first
    // VMA to its header-sized file offset makes the whole image page-congruent
    // without adding page padding, for GNU, LLD23 and both Bald personalities.
    let runnable = write_file(
        &t,
        "runnable.ld",
        "SECTIONS { .text (0x400000 + SIZEOF_HEADERS) : { *(.text) }\n\
         .rodata 0x401000 : { *(.rodata) } .data 0x402000 : { *(.data) } }\n",
    );
    for linker in [Linker::Bald, Linker::BaldLld, Linker::GnuLd, Linker::Lld] {
        if matches!(linker, Linker::GnuLd) && !have_gnu {
            continue;
        }
        link(&t, linker, &["-N", "-T", runnable.to_str().unwrap()], &[&obj], "runnable");
        let image = t.path("runnable");
        assert_eq!(loads(&image), owned(&[("RWE", 4)]), "{linker:?}");
        for p in phdrs(&image).iter().filter(|p| p.kind == "LOAD") {
            assert_eq!(p.offset % 0x1000, p.vaddr % 0x1000, "{linker:?}");
        }
        assert_eq!(run(&image).status.code(), Some(7), "{linker:?}");
    }
}

/// A declared segment holding the program-header table (`PHDRS`) takes the
/// table's alignment, the word, and one holding the ELF header
/// (`FILEHDR`) at least 1: lld aligns a segment to its widest member, the
/// headers included, and GNU ld gives both the word. Run as ld.lld, bald
/// wrote 0 for both.
#[test]
fn declared_header_segments_take_the_headers_alignment() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.obj("p.s", PROGRAM, &[]);
    let script = write_file(
        &t,
        "phdrs.ld",
        "PHDRS { hdr PT_PHDR PHDRS; ehdr PT_NOTE FILEHDR; interp PT_INTERP;\n\
         text PT_LOAD FILEHDR PHDRS; data PT_LOAD; dyn PT_DYNAMIC; }\n\
         SECTIONS { . = SIZEOF_HEADERS; .interp : { *(.interp) } :text :interp\n\
         .text : { *(.text) } :text .rodata : { *(.rodata) } :text\n\
         . = ALIGN(0x1000); .data : { *(.data) } :data .dynamic : { *(.dynamic) } :data :dyn }\n",
    );
    let loader = "/lib64/ld-linux-x86-64.so.2";
    let args = ["-pie", "--dynamic-linker", loader, "-T", script.to_str().unwrap()];
    let aligns = |image: &Path| -> Vec<(String, u64)> {
        (phdrs(image).into_iter())
            .filter(|p| matches!(p.kind.as_str(), "PHDR" | "NOTE"))
            .map(|p| (p.kind, p.align))
            .collect()
    };
    let mut cases = vec![(Linker::BaldLld, Linker::Lld, 1)];
    if system_ld().is_some() {
        cases.push((Linker::Bald, Linker::GnuLd, 8));
    }
    for (ours, reference, filehdr) in cases {
        let expected = vec![("PHDR".to_owned(), 8), ("NOTE".to_owned(), filehdr)];
        link(&t, reference, &args, &[&obj], "theirs");
        assert_eq!(aligns(&t.path("theirs")), expected, "{reference:?}");
        link(&t, ours, &args, &[&obj], "ours");
        assert_eq!(aligns(&t.path("ours")), expected, "{ours:?}");
        if Path::new(loader).exists() {
            assert_eq!(run(&t.path("ours")).status.code(), Some(7), "{ours:?}");
        }
    }
}
