//! RELRO in linker-script layouts, run as ld.lld and as ld. lld (unlike
//! GNU ld) needs no DATA_SEGMENT_RELRO_END: under `-z relro` its RELRO
//! sections — named in the script or placed as orphans — make a
//! PT_GNU_RELRO spanning exactly them, and the first section past them
//! starts a new LOAD. GNU ld makes no PT_GNU_RELRO without the mark. Each
//! image is compared with the reference linker's by which sections every
//! LOAD and the PT_GNU_RELRO hold, and run: the RELRO region must not
//! cover a page that holds data written at run time.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_script::system_ld;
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
    /// bald run as ld.
    BaldGnu,
    /// The reference GNU ld.
    Gnu,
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
        Linker::BaldGnu => {
            let mut command = Command::new(bald_executable());
            command.env("BALD_CACHE", "off").arg("--no-fork");
            command
        }
        Linker::Gnu => Command::new(system_ld().unwrap()),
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

/// Per LOAD and PT_GNU_RELRO, in order: its type and flags, and the
/// non-empty sections it holds, but lld's `.relro_padding` (bald pads
/// without a section). For the PT_GNU_RELRO also whether it ends where its
/// last section does, on a page, or elsewhere past it.
fn shape(image: &Path) -> Vec<String> {
    let sizes: Vec<(String, u64, u64)> = readelf_stdout(&["-SW"], image)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
            let f: Vec<&str> = rest.split_whitespace().collect();
            let hex = |s: &str| u64::from_str_radix(s, 16).ok();
            Some((f.first()?.to_string(), hex(f.get(2)?)?, hex(f.get(4)?)?))
        })
        .collect();
    let listing = readelf_stdout(&["-lW"], image);
    let headers: Vec<Vec<&str>> = (listing.lines())
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| {
            f.first()
                .is_some_and(|w| w.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                && f.len() >= 8
                && f[1].starts_with("0x")
        })
        .collect();
    let mapping: Vec<Vec<&str>> = (listing.lines())
        .skip_while(|l| !l.contains("Section to Segment mapping"))
        .skip(2)
        .map(|l| l.split_whitespace().skip(1).collect())
        .collect();
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    (headers.iter().zip(&mapping))
        .filter(|(h, _)| matches!(h[0], "LOAD" | "GNU_RELRO"))
        .map(|(h, sections)| {
            let held: Vec<&str> = (sections.iter())
                .copied()
                .filter(|name| sizes.iter().any(|(n, _, size)| n == name && *size != 0))
                .filter(|name| *name != ".relro_padding")
                .collect();
            let flags: String = h[6..h.len() - 1].concat();
            let mut row = format!("{} {flags} {}", h[0], held.join(" "));
            if h[0] == "GNU_RELRO" {
                let end = hex(h[2]) + hex(h[5]);
                let last = held
                    .last()
                    .and_then(|name| sizes.iter().find(|(n, ..)| n == name));
                let exact = last.is_some_and(|(_, addr, size)| addr + size == end);
                row += if exact {
                    " (ends with its sections)"
                } else if end % 0x1000 == 0 {
                    " (ends on a page)"
                } else {
                    " (ends past them)"
                };
            }
            row
        })
        .collect()
}

fn run(image: &Path, library_dir: &Path) -> Option<i32> {
    Command::new(image)
        .env("LD_LIBRARY_PATH", library_dir)
        .status()
        .unwrap()
        .code()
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

/// Run as ld.lld, a script's RELRO sections — named in it or orphans — get
/// lld's PT_GNU_RELRO, exactly their extent, and the section past them a
/// LOAD of its own; `-z norelro` gives neither. bald made one RW LOAD and no
/// PT_GNU_RELRO unless the script had DATA_SEGMENT_RELRO_END.
#[test]
fn lld_script_relro_sections_end_a_load_and_make_a_gnu_relro() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let fixed = t.obj("static.s", STATIC, &[]);
    let dynamic = t.obj("dynamic.s", DYNAMIC, &[]);
    let library = t.obj("library.s", LIBRARY, &[]);
    let fixed = fixed.to_str().unwrap();
    let dynamic = dynamic.to_str().unwrap();
    let library = library.to_str().unwrap();
    link(
        &t,
        Linker::Lld,
        &["-shared", "-soname", "libseven.so", library],
        "libseven.so",
    );
    let library_dir = t.path("");
    let search = format!("-L{}", library_dir.display());
    let head = ". = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) . = ALIGN(0x1000); }";
    let named = script(
        &t,
        "named.ld",
        &format!(
            "SECTIONS {{ {head} .data.rel.ro : {{ *(.data.rel.ro) }} .data : {{ *(.data) }} }}"
        ),
    );
    let orphan = script(
        &t,
        "orphan.ld",
        &format!("SECTIONS {{ {head} .data : {{ *(.data) }} }}"),
    );
    let all_named = |base: &str| {
        format!(
            "SECTIONS {{ {} .init_array : {{ *(.init_array) }} \
             .data.rel.ro : {{ *(.data.rel.ro) }} .dynamic : {{ *(.dynamic) }} \
             .got : {{ *(.got) }} .got.plt : {{ *(.got.plt) }} .data : {{ *(.data) }} }}",
            dynamic_sections(base)
        )
    };
    let dynamic_named = script(&t, "dynamic-named.ld", &all_named("0x400000"));
    let pie_named = script(&t, "pie-named.ld", &all_named("0"));
    let dynamic_orphans = script(
        &t,
        "dynamic-orphans.ld",
        &format!(
            "SECTIONS {{ {} .data : {{ *(.data) }} }}",
            dynamic_sections("0x400000")
        ),
    );
    let pie_orphans = script(
        &t,
        "pie-orphans.ld",
        &format!(
            "SECTIONS {{ {} .data : {{ *(.data) }} }}",
            dynamic_sections("0")
        ),
    );
    let with_lib = |s: &str, extra: &[&str]| -> Vec<String> {
        let mut args: Vec<String> = [
            "-T",
            s,
            dynamic,
            &search,
            "-lseven",
            "-dynamic-linker",
            INTERP,
        ]
        .map(str::to_owned)
        .to_vec();
        args.extend(extra.iter().map(|a| (*a).to_owned()));
        args
    };
    let mut cases: Vec<Vec<String>> = Vec::new();
    for s in [&named, &orphan] {
        for extra in [&[][..], &["-z", "norelro"]] {
            let mut args: Vec<String> = ["-T", s, fixed].map(str::to_owned).to_vec();
            args.extend(extra.iter().map(|a| (*a).to_owned()));
            cases.push(args);
        }
    }
    for s in [&dynamic_named, &dynamic_orphans] {
        cases.push(with_lib(s, &[]));
        cases.push(with_lib(s, &["-z", "now"]));
        cases.push(with_lib(s, &["-z", "norelro"]));
    }
    for s in [&pie_named, &pie_orphans] {
        cases.push(with_lib(s, &["-pie"]));
        cases.push(with_lib(s, &["-pie", "-z", "now"]));
    }
    for args in &cases {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let ours = link(&t, Linker::BaldLld, &args, "ours");
        let theirs = link(&t, Linker::Lld, &args, "theirs");
        assert_eq!(shape(&ours), shape(&theirs), "{args:?}");
        assert_eq!(run(&ours, &library_dir), Some(7), "{args:?}");
        assert_eq!(run(&theirs, &library_dir), Some(7), "lld {args:?}");
    }
    // RELRO sections past other data: lld 23 gives each run a PT_GNU_RELRO
    // (the loader honours one) and ends a LOAD after the first run alone;
    // bald protects the first run.
    let split = script(
        &t,
        "split.ld",
        &format!(
            "SECTIONS {{ {} .init_array : {{ *(.init_array) }} .data : {{ *(.data) }} \
             .data.rel.ro : {{ *(.data.rel.ro) }} }}",
            dynamic_sections("0x400000")
        ),
    );
    let args = with_lib(&split, &[]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let ours = link(&t, Linker::BaldLld, &args, "ours");
    let theirs = link(&t, Linker::Lld, &args, "theirs");
    let mut first_relro = shape(&theirs);
    let relro = |row: &String| row.starts_with("GNU_RELRO");
    let first = first_relro.iter().position(relro).unwrap();
    let mut at = 0;
    first_relro.retain(|row| {
        at += 1;
        at <= first + 1 || !relro(row)
    });
    assert_eq!(shape(&ours), first_relro);
    assert_eq!(run(&ours, &library_dir), Some(7));
    assert_eq!(run(&theirs, &library_dir), Some(7));
    // A shared library whose RELRO sections are orphans, loaded by a
    // program lld links.
    let library_script = script(
        &t,
        "library.ld",
        &format!(
            "SECTIONS {{ {} .data : {{ *(.data) }} }}",
            dynamic_sections("0")
        ),
    );
    for relro in ["relro", "norelro"] {
        let args = [
            "-shared",
            "-soname",
            "libseven.so",
            "-z",
            relro,
            "-T",
            &library_script,
            library,
        ];
        let ours = link(&t, Linker::BaldLld, &args, "libseven.so");
        let theirs = link(&t, Linker::Lld, &args, "theirs.so");
        assert_eq!(shape(&ours), shape(&theirs), "{args:?}");
        let program = link(
            &t,
            Linker::Lld,
            &[dynamic, &search, "-lseven", "-dynamic-linker", INTERP],
            "program",
        );
        assert_eq!(run(&program, &library_dir), Some(7), "{args:?}");
    }
}

/// A GNU-style script with DATA_SEGMENT_ALIGN and DATA_SEGMENT_RELRO_END,
/// run as ld.lld, laid out as lld 23 lays it out: DATA_SEGMENT_ALIGN is `.`
/// aligned up to the page, DATA_SEGMENT_RELRO_END the next page, and the
/// RELRO region runs (as lld's `.relro_padding`) to that page, where
/// `.got.plt` starts a LOAD; under `-z now` `.got.plt` is RELRO too and the
/// region ends with it. bald laid such a script out as GNU ld does, the
/// RELRO sections moved up to end on the page and one RW LOAD for all.
#[test]
fn lld_data_segment_scripts_pad_relro_to_the_page() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let dynamic = t.obj("dynamic.s", DYNAMIC, &[]);
    let library = t.obj("library.s", LIBRARY, &[]);
    let dynamic = dynamic.to_str().unwrap();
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
    let library_dir = t.path("");
    let search = format!("-L{}", library_dir.display());
    let marked = |base: &str| {
        format!(
            "SECTIONS {{ {} . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE)); \
             .init_array : {{ *(.init_array) }} .data.rel.ro : {{ *(.data.rel.ro) }} \
             .dynamic : {{ *(.dynamic) }} .got : {{ *(.got) }} \
             . = DATA_SEGMENT_RELRO_END(0, .); .got.plt : {{ *(.got.plt) }} \
             .data : {{ *(.data) }} . = DATA_SEGMENT_END(.); }}",
            dynamic_sections(base)
        )
    };
    let fixed = script(&t, "marked.ld", &marked("0x400000"));
    let pie = script(&t, "marked-pie.ld", &marked("0"));
    let lib = ["-lseven", "-dynamic-linker", INTERP];
    for (s, extra) in [
        (&fixed, &[][..]),
        (&fixed, &["-z", "now"]),
        (&fixed, &["-z", "norelro"]),
        (&pie, &["-pie"]),
        (&pie, &["-pie", "-z", "now"]),
    ] {
        let args = [&["-T", s.as_str(), dynamic, &search][..], &lib, extra].concat();
        let ours = link(&t, Linker::BaldLld, &args, "ours");
        let theirs = link(&t, Linker::Lld, &args, "theirs");
        assert_eq!(shape(&ours), shape(&theirs), "{args:?}");
        assert_eq!(run(&ours, &library_dir), Some(7), "{args:?}");
        assert_eq!(run(&theirs, &library_dir), Some(7), "lld {args:?}");
    }
}

/// Run as ld, the same scripts keep GNU ld's segments: no PT_GNU_RELRO
/// without DATA_SEGMENT_RELRO_END, and with it one that ends on a page.
#[test]
fn gnu_script_relro_needs_data_segment_relro_end() {
    if !elf_x86_64_host() {
        return;
    }
    let Some(_) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let fixed = t.obj("static.s", STATIC, &[]);
    let dynamic = t.obj("dynamic.s", DYNAMIC, &[]);
    let library = t.obj("library.s", LIBRARY, &[]);
    let (fixed, dynamic) = (fixed.to_str().unwrap(), dynamic.to_str().unwrap());
    link(
        &t,
        Linker::Gnu,
        &[
            "-shared",
            "-soname",
            "libseven.so",
            library.to_str().unwrap(),
        ],
        "libseven.so",
    );
    let library_dir = t.path("");
    let search = format!("-L{}", library_dir.display());
    let head = ". = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) . = ALIGN(0x1000); }";
    let named = script(
        &t,
        "named.ld",
        &format!(
            "SECTIONS {{ {head} .data.rel.ro : {{ *(.data.rel.ro) }} .data : {{ *(.data) }} }}"
        ),
    );
    let orphan = script(
        &t,
        "orphan.ld",
        &format!("SECTIONS {{ {head} .data : {{ *(.data) }} }}"),
    );
    let marked = script(
        &t,
        "marked.ld",
        &format!(
            "SECTIONS {{ {} . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE)); \
             .init_array : {{ *(.init_array) }} .data.rel.ro : {{ *(.data.rel.ro) }} \
             .dynamic : {{ *(.dynamic) }} .got : {{ *(.got) }} \
             . = DATA_SEGMENT_RELRO_END(0, .); .got.plt : {{ *(.got.plt) }} \
             .data : {{ *(.data) }} . = DATA_SEGMENT_END(.); }}",
            dynamic_sections("0x400000")
        ),
    );
    let cases: [Vec<&str>; 5] = [
        vec!["-T", &named, fixed],
        vec!["-T", &orphan, fixed],
        vec![
            "-T",
            &marked,
            dynamic,
            &search,
            "-lseven",
            "-dynamic-linker",
            INTERP,
        ],
        vec![
            "-T",
            &marked,
            dynamic,
            &search,
            "-lseven",
            "-dynamic-linker",
            INTERP,
            "-z",
            "now",
        ],
        vec![
            "-T",
            &marked,
            dynamic,
            &search,
            "-lseven",
            "-dynamic-linker",
            INTERP,
            "-z",
            "norelro",
        ],
    ];
    for args in &cases {
        let ours = link(&t, Linker::BaldGnu, args, "ours");
        let theirs = link(&t, Linker::Gnu, args, "theirs");
        assert_eq!(shape(&ours), shape(&theirs), "{args:?}");
        assert_eq!(run(&ours, &library_dir), Some(7), "{args:?}");
        assert_eq!(run(&theirs, &library_dir), Some(7), "GNU ld {args:?}");
    }
}

#[test]
fn synthetic_only_relro_hosts_anchor_array_orphans() {
    if !elf_x86_64_host() { return; }
    let mut t = TestDir::new();
    let object = t.obj("dynamic.s", DYNAMIC, &[]);
    let library = t.obj("library.s", LIBRARY, &[]);
    link(&t, Linker::Lld, &["-shared", library.to_str().unwrap()], "libseven.so");
    for now in [false, true] {
        let script = script(&t, "tables.ld", "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } . = 0x420000; .dynamic : { *(.dynamic) } .got : { *(.got) } .data : { *(.data) } }");
        let args = ["-T", &script, object.to_str().unwrap(), t.path("libseven.so").to_str().unwrap(), "-dynamic-linker", INTERP, "-z", if now { "now" } else { "lazy" }].map(str::to_owned);
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        let ours = link(&t, Linker::BaldLld, &refs, "ours");
        let theirs = link(&t, Linker::Lld, &refs, "theirs");
        assert_eq!(allocated(&ours), allocated(&theirs));
        assert_eq!(run(&ours, &t.path("")), Some(7));
    }
}
