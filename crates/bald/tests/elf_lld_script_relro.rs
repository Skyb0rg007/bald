//! Linker-script layouts run as ld.lld, against the reference ld.lld:
//! which sections lld treats as RELRO, and so where it places them.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Writes `.data` at run time, then exits with 7 read through a pointer in
/// `.data.rel.ro`.
const STATIC: &str = ".text\n.globl _start\n_start:\n movl $5, counter(%rip)\n\
 mov ptr(%rip), %rax\n mov (%rax), %edi\n add $2, %edi\n mov $60, %eax\n syscall\n\
.section .data.rel.ro,\"aw\"\nptr: .quad counter\n.data\ncounter: .long 0\n\
.section .note.GNU-stack,\"\",@progbits\n";

/// As [`STATIC`], with `seven`'s 2 from a shared library through the GOT,
/// and an `.init_array`.
const DYNAMIC: &str = ".text\n.globl _start\n_start:\n movl $5, counter(%rip)\n\
 call *seven@GOTPCREL(%rip)\n mov ptr(%rip), %rcx\n add (%rcx), %eax\n mov %eax, %edi\n\
 mov $60, %eax\n syscall\nret0: ret\n\
.section .data.rel.ro,\"aw\"\nptr: .quad counter\n\
.section .init_array,\"aw\",@init_array\n.quad ret0\n.data\ncounter: .long 0\n\
.section .note.GNU-stack,\"\",@progbits\n";

/// `seven` for a shared library: writes `.data`, returns 2 read through
/// `.data.rel.ro`.
const LIBRARY: &str = ".text\n.globl seven\n.type seven,@function\nseven:\n\
 movl $5, counter(%rip)\n mov ptr(%rip), %rax\n mov (%rax), %eax\n sub $3, %eax\n ret\n\
.section .data.rel.ro,\"aw\"\nptr: .quad counter\n.data\ncounter: .long 0\n\
.section .note.GNU-stack,\"\",@progbits\n";

const INTERP: &str = "/lib64/ld-linux-x86-64.so.2";

/// Which linker writes an image.
#[derive(Clone, Copy, Debug)]
enum Linker {
    /// bald run as ld.lld.
    BaldLld,
    /// The reference ld.lld.
    Lld,
}

fn link(t: &TestDir, linker: Linker, args: &[&str], out: &str) -> PathBuf {
    let mut command = match linker {
        Linker::BaldLld => {
            let ld_lld = t.path("ld.lld");
            if !ld_lld.exists() {
                std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
            }
            let mut command = Command::new(ld_lld);
            command.env("BALD_CACHE", "off").arg("--no-fork");
            command
        }
        Linker::Lld => reference_lld(Flavor::LdLld),
    };
    let image = t.path(out);
    let output = command.args(args).arg("-o").arg(&image).output().unwrap();
    assert!(
        output.status.success(),
        "{linker:?} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    image
}

fn script(t: &TestDir, name: &str, body: &str) -> String {
    let path = t.path(name);
    std::fs::write(&path, body).unwrap();
    path.to_str().unwrap().to_owned()
}

fn dynamic_sections(base: &str) -> String {
    format!(
        ". = {base} + SIZEOF_HEADERS; .interp : {{ *(.interp) }} .dynsym : {{ *(.dynsym) }} \
         .dynstr : {{ *(.dynstr) }} .hash : {{ *(.hash) }} .gnu.hash : {{ *(.gnu.hash) }} \
         .rela.dyn : {{ *(.rela.dyn) }} . = ALIGN(0x1000); \
         .text : {{ *(.text) . = ALIGN(0x1000); }}"
    )
}

/// The allocated sections with bytes, in address order.
fn allocated(image: &Path) -> Vec<String> {
    let mut rows: Vec<(u64, String)> = readelf_stdout(&["-SW"], image)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
            let f: Vec<&str> = rest.split_whitespace().collect();
            let hex = |s: &str| u64::from_str_radix(s, 16).ok();
            let (addr, size) = (hex(f.get(2)?)?, hex(f.get(4)?)?);
            (addr != 0 && size != 0).then(|| (addr, f[0].to_owned()))
        })
        .collect();
    rows.sort();
    rows.into_iter().map(|(_, name)| name).collect()
}

/// Run as ld.lld, orphans rank as RELRO as lld's `isRelroSection` says:
/// not at all under `-z norelro` (an orphan `.data.rel.ro` follows `.data`
/// there), `.got.plt` too under `-z now`, and `.got` ahead of `.got.plt`.
/// bald ranked by name alone, whatever `-z` said, and kept `.got.plt`
/// ahead of `.got`.
#[test]
fn lld_orphans_rank_as_relro_by_z_flags() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let fixed = t.obj("static.s", STATIC, &[]);
    let dynamic = t.obj("dynamic.s", DYNAMIC, &[]);
    let library = t.obj("library.s", LIBRARY, &[]);
    let (fixed, dynamic) = (fixed.to_str().unwrap(), dynamic.to_str().unwrap());
    link(
        &t,
        Linker::Lld,
        &[
            "-shared",
            "-soname",
            "libseven.so",
            library.to_str().unwrap(),
        ],
        "libseven.so",
    );
    let search = format!("-L{}", t.path("").display());
    let orphan = script(
        &t,
        "orphan.ld",
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) . = ALIGN(0x1000); } \
         .data : { *(.data) } }",
    );
    let orphans = script(
        &t,
        "dynamic-orphans.ld",
        &format!(
            "SECTIONS {{ {} .data : {{ *(.data) }} }}",
            dynamic_sections("0x400000")
        ),
    );
    let lib = ["-lseven", "-dynamic-linker", INTERP];
    let cases: [Vec<&str>; 4] = [
        vec!["-T", &orphan, fixed, "-z", "norelro"],
        [
            &["-T", &orphans, dynamic, &search][..],
            &lib,
            &["-z", "norelro"],
        ]
        .concat(),
        [
            &["-T", &orphans, dynamic, &search][..],
            &lib,
            &["-z", "now"],
        ]
        .concat(),
        [&["-T", &orphans, dynamic, &search][..], &lib].concat(),
    ];
    for args in &cases {
        let ours = link(&t, Linker::BaldLld, args, "ours");
        let theirs = link(&t, Linker::Lld, args, "theirs");
        assert_eq!(allocated(&ours), allocated(&theirs), "{args:?}");
    }
}
