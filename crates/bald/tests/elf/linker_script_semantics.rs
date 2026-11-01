#![cfg(not(windows))]

//! ELF end-to-end tests: what a linker script's expressions, alignments and
//! symbols mean, checked against GNU ld's answers.

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_elf::elf_harness::{
    assert_success, driver, readelf_ok, write_file, x86_64_host,
};
use bald_test_support_elf::elf_script::{section_table, symbol_value, system_ld};
use std::path::{Path, PathBuf};
use std::process::Output;

/// An object with a little of everything: code, read-only data, data, bss.
const OBJECT: &str = ".text\n.globl _start\n_start: ret\n\
    .section .rodata,\"a\"\n.quad 1\n.data\n.quad 2\n.bss\n.zero 8\n";

/// Link `t`'s objects with `script` as `-T`, plus `args`.
fn link(t: &TestDir, name: &str, script: &str, args: &[&str]) -> (PathBuf, Output) {
    let script = write_file(t, &format!("{name}.ld"), script);
    let mut all = vec!["-T", script.to_str().unwrap()];
    all.extend(args);
    let (out, output) = t.link(&all);
    let named = t.path(name);
    if output.status.success() {
        std::fs::rename(&out, &named).unwrap();
    }
    (named, output)
}

fn link_ok(t: &TestDir, name: &str, script: &str, args: &[&str]) -> PathBuf {
    let (out, output) = link(t, name, script, args);
    assert!(
        output.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    out
}

fn link_err(t: &TestDir, name: &str, script: &str, args: &[&str]) -> String {
    let (_, output) = link(t, name, script, args);
    assert!(!output.status.success(), "bald accepted {name}");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn sym(exe: &Path, name: &str) -> u64 {
    symbol_value(exe, name).unwrap_or_else(|| panic!("no symbol {name}"))
}

/// A section's raw contents.
fn contents(exe: &Path, section: &str) -> Vec<u8> {
    let out = std::process::Command::new("objcopy")
        .args(["-O", "binary", "--only-section", section])
        .arg(exe)
        .arg(exe.with_extension("bin"))
        .output()
        .expect("objcopy");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(exe.with_extension("bin")).unwrap()
}

/// A `PROVIDE` the script itself reads is taken up, as an object's
/// reference would take it up, and so is one another taken `PROVIDE`
/// reads; `DEFINED()` alone takes up nothing. A name nothing defines is an
/// error to read, not a zero.
#[test]
fn provides_read_by_the_script_are_defined() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(
        &t,
        "provide",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) LONG(p) LONG(a) }\n\
         PROVIDE(p = 7); q = p;\n\
         PROVIDE(a = b + 1); PROVIDE(b = 5); PROVIDE(unread = 9);\n\
         r = DEFINED(e) ? 1 : 2; PROVIDE(e = 3);\n\
         s = DEFINED(f) ? f : 4; PROVIDE(f = 3); }\n",
        &[],
    );
    assert_eq!((sym(&exe, "p"), sym(&exe, "q")), (7, 7));
    assert_eq!((sym(&exe, "a"), sym(&exe, "b")), (6, 5));
    assert_eq!((sym(&exe, "r"), sym(&exe, "s")), (2, 4));
    for unused in ["unread", "e", "f"] {
        assert_eq!(symbol_value(&exe, unused), None, "{unused}");
    }
    assert_eq!(contents(&exe, ".data")[8..], [7, 0, 0, 0, 6, 0, 0, 0]);
    let overlay = link_ok(
        &t,
        "overlay",
        "SECTIONS { .text : { *(.text) }\n\
         OVERLAY 0x10000 : AT(0x20000) { .ov1 { *(.rodata) } .ov2 { *(.data) } }\n\
         x = __load_start_ov1; y = __load_stop_ov1; }\n",
        &[],
    );
    assert_eq!((sym(&overlay, "x"), sym(&overlay, "y")), (0x20000, 0x20008));
    let error = link_err(
        &t,
        "undefined",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) LONG(nosuch) } }\n",
        &[],
    );
    assert!(error.contains("undefined symbol `nosuch`"), "{error}");
}

/// `ALIGN(n)` rounds to any multiple of n, while an alignment — SUBALIGN or
/// `: ALIGN(n)` after the colon — is rounded up to a power of two, and an
/// address `.name ALIGN(n) :` moves the section without raising its
/// sh_addralign. The values are GNU ld's.
#[test]
fn alignments_round_as_ld_rounds_them() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(
        &t,
        "align",
        "SECTIONS { . = 0x1000; .text : { *(.text) . = ALIGN(12); x = .; }\n\
         .data : ALIGN(12) { *(.data) } .rodata : SUBALIGN(12) { *(.rodata) }\n\
         .bss ALIGN(12) : { *(.bss) } .r2 ALIGN(16) : { *(.r2) . += 1; }\n\
         .r3 : ALIGN(5) { . += 1; } }\n",
        &[],
    );
    assert_eq!(sym(&exe, "x"), 0x1008);
    let secs = section_table(&exe);
    let addr = |name: &str| secs.iter().find(|s| s.0 == name).unwrap().1;
    assert_eq!(
        [".text", ".data", ".rodata", ".bss", ".r2", ".r3"].map(addr),
        [0x1000, 0x1010, 0x1020, 0x102c, 0x1040, 0x1048]
    );
    let aligns = readelf_ok(&["-SW"], &exe);
    let align = |name: &str| -> u64 {
        let line = aligns
            .lines()
            .find(|l| l.contains(&format!(" {name} ")))
            .unwrap();
        line.split_whitespace().last().unwrap().parse().unwrap()
    };
    assert_eq!(
        [".text", ".data", ".rodata", ".bss", ".r2", ".r3"].map(align),
        [1, 16, 16, 1, 1, 8]
    );
}

/// A MEMORY region may end at the very top of the 64-bit address space, or
/// span all of it: origin + length overflowing 64 bits is no overflow of
/// the region. One that really is too small still is.
#[test]
fn memory_regions_may_reach_the_top_of_the_address_space() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    for (i, (origin, length)) in [
        (0xffff_ffff_8000_0000u64, 0x8000_0000u64),
        (0x1000, u64::MAX),
    ]
    .into_iter()
    .enumerate()
    {
        let exe = link_ok(
            &t,
            &format!("top{i}"),
            &format!(
                "MEMORY {{ m (rwx) : ORIGIN = {origin:#x}, LENGTH = {length:#x} }}\n\
                 SECTIONS {{ .text : {{ *(.text) }} > m .data : {{ *(.data) }} > m }}\n"
            ),
            &[],
        );
        let secs = section_table(&exe);
        assert_eq!(secs.iter().find(|s| s.0 == ".text").unwrap().1, origin);
    }
    let error = link_err(
        &t,
        "small",
        "MEMORY { m (rwx) : ORIGIN = 0xffffffff80000000, LENGTH = 0x10 }\n\
         SECTIONS { .text : { *(.text) } > m .data : { *(.data) . += 0x20; } > m }\n",
        &[],
    );
    assert!(error.contains("will not fit in region"), "{error}");
}

/// The allocated sections of an image, in address order, with addresses.
fn layout(exe: &Path) -> Vec<(String, u64)> {
    let mut secs: Vec<(String, u64)> = section_table(exe)
        .into_iter()
        .filter(|s| s.0.starts_with('.') && !s.0.contains("tab") && s.0 != ".comment")
        .map(|s| (s.0, s.1))
        .collect();
    secs.sort_by_key(|s| s.1);
    secs
}

/// `ONLY_IF_RO`/`ONLY_IF_RW` decide a description as a whole, as ld does:
/// one writable input among those it would take drops an `ONLY_IF_RO`
/// description entirely, and its inputs fall to the descriptions after it,
/// or become orphans. The layouts are GNU ld's.
#[test]
fn only_if_constraints_decide_the_whole_description() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let cases: [(&str, &[(&str, u64)]); 5] = [
        (
            ".ro : ONLY_IF_RO { *(.rodata) *(.data) }",
            &[(".text", 0), (".rodata", 1), (".data", 9), (".bss", 0x11)],
        ),
        (
            ".rw : ONLY_IF_RW { *(.rodata) } .rw2 : ONLY_IF_RW { *(.rodata) *(.data) }",
            &[(".text", 0), (".rw2", 1), (".bss", 0x11)],
        ),
        (
            ".data : ONLY_IF_RO { *(.rodata) *(.data) } \
             .data2 : ONLY_IF_RW { *(.rodata) *(.data) }",
            &[(".text", 0), (".data2", 1), (".bss", 0x11)],
        ),
        (
            ".data : ONLY_IF_RO { *(.data) } .rodata : { *(.rodata) }",
            &[(".text", 0), (".rodata", 1), (".data", 9), (".bss", 0x11)],
        ),
        (
            ".eh : ONLY_IF_RO { *(.rodata) *(.data) } .rodata : { *(.rodata) } \
             .eh : ONLY_IF_RW { *(.rodata) *(.data) }",
            &[(".text", 0), (".rodata", 1), (".eh", 9), (".bss", 0x11)],
        ),
    ];
    for (i, (descriptions, want)) in cases.into_iter().enumerate() {
        let exe = link_ok(
            &t,
            &format!("only{i}"),
            &format!("SECTIONS {{ .text : {{ *(.text) }} {descriptions} }}\n"),
            &[],
        );
        let want: Vec<(String, u64)> = want.iter().map(|&(n, a)| (n.to_string(), a)).collect();
        assert_eq!(layout(&exe), want, "{descriptions}");
    }
}

/// ld's own default script with `+ SIZEOF_HEADERS` taken out leaves no
/// room for the headers on the first section's page. A dynamic executable
/// needs them loaded — the loader reads its PT_PHDR — so the first LOAD
/// reaches a page lower to cover them, as ld's does, and the program runs.
/// A shared library under a script with no room gets no PT_PHDR at all.
#[test]
fn program_headers_are_loaded_below_a_script_that_leaves_no_room() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to take the default script from");
        return;
    };
    let out = std::process::Command::new(ld)
        .arg("--verbose")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(script) = text
        .split("==================================================")
        .nth(1)
    else {
        eprintln!("skipping: could not find the default script in `ld --verbose`");
        return;
    };
    let mut t = TestDir::new();
    let script = write_file(&t, "nohdr.ld", script.replace(" + SIZEOF_HEADERS", ""));
    let src = write_file(
        &t,
        "h.c",
        "#include <stdio.h>\nint main(void){ printf(\"ok\\n\"); return 3; }\n",
    );
    let exe = t.path("h.out");
    let build = driver(&t, "gcc")
        .args(["-no-pie", "-O1", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg(format!("-Wl,-T,{}", script.display()))
        .output()
        .unwrap();
    assert_success(&build);
    let r = bald_test_support_base::elf_core::run(&exe);
    assert_eq!(
        r.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let phdrs = readelf_ok(&["-lW"], &exe);
    let field = |line: &str, i: usize| {
        u64::from_str_radix(
            line.split_whitespace()
                .nth(i)
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap()
    };
    let phdr = phdrs
        .lines()
        .find(|l| l.trim_start().starts_with("PHDR"))
        .unwrap();
    let load = phdrs
        .lines()
        .find(|l| l.trim_start().starts_with("LOAD"))
        .unwrap();
    // The first LOAD maps file offset 0, and the PT_PHDR is where it puts
    // the table.
    assert_eq!(field(load, 1), 0, "{phdrs}");
    assert_eq!(field(phdr, 2), field(load, 2) + 0x40, "{phdrs}");

    t.compile("lib.c", "int g(void) { return 4; }\n", &["-fPIC"]);
    let lib = link_ok(
        &t,
        "lib.so",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } }\n",
        &["-shared"],
    );
    let phdrs = readelf_ok(&["-lW"], &lib);
    assert!(!phdrs.contains("PHDR"), "{phdrs}");

    // A script that reads SIZEOF_HEADERS has ld load the headers, here in
    // a segment of their own on the page below the first section.
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(
        &t,
        "sizeof",
        "SECTIONS { . = 0x401000; .text : { *(.text) } .data : { *(.data) }\n\
         hs = SIZEOF_HEADERS; }\n",
        &[],
    );
    let phdrs = readelf_ok(&["-lW"], &exe);
    let load = phdrs
        .lines()
        .find(|l| l.trim_start().starts_with("LOAD"))
        .unwrap();
    assert_eq!((field(load, 1), field(load, 2)), (0, 0x400000), "{phdrs}");
}

/// A PHDRS segment of nothing but headers sits where the LOAD holding the
/// headers puts them, spans the table (and the ELF header only with
/// FILEHDR), and a PT_PHDR is readable by default — GNU ld's values.
#[test]
fn header_only_phdrs_segments_describe_the_loaded_headers() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    for (i, (filehdr, offset, size)) in [("", 0x40, 3 * 56), ("FILEHDR", 0, 0x40 + 3 * 56)]
        .into_iter()
        .enumerate()
    {
        let exe = link_ok(
            &t,
            &format!("phdrs{i}"),
            &format!(
                "PHDRS {{ headers PT_PHDR {filehdr} PHDRS; text PT_LOAD FILEHDR PHDRS; \
                 data PT_LOAD; }}\n\
                 SECTIONS {{ . = 0x400000 + SIZEOF_HEADERS; .text : {{ *(.text) }} :text \
                 .data : {{ *(.data) }} :data }}\n"
            ),
            &[],
        );
        let phdrs = readelf_ok(&["-lW"], &exe);
        let line = phdrs
            .lines()
            .find(|l| l.trim_start().starts_with("PHDR"))
            .unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
        assert_eq!(
            (hex(f[1]), hex(f[2]), hex(f[3]), hex(f[4]), hex(f[5]), f[6]),
            (
                offset,
                0x400000 + offset,
                0x400000 + offset,
                size,
                size,
                "R"
            ),
            "{phdrs}"
        );
    }
}

/// `:NONE` is ld's name for no segment at all: it needs no declaration,
/// and the section it tags joins none of the declared segments.
#[test]
fn none_phdr_puts_a_section_in_no_segment() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(
        &t,
        "none",
        "PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(6); }\n\
         SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text\n\
         . = ALIGN(0x1000); .data : { *(.data) } :data .bss : { *(.bss) }\n\
         .comment 0 : { *(.comment) } :NONE }\n",
        &[],
    );
    let phdrs = readelf_ok(&["-lW"], &exe);
    let loads: Vec<&str> = phdrs
        .lines()
        .filter(|l| l.trim_start().starts_with("LOAD"))
        .collect();
    assert_eq!(loads.len(), 2, "{phdrs}");
    assert!(phdrs.contains("01     .data .bss"), "{phdrs}");
}

/// A LOAD's `AT` moves its sections' load addresses, so the PT_TLS and
/// PT_NOTE over them carry the moved address as p_paddr, as in GNU ld (BFD
/// tools derive `.tdata`'s load address from PT_TLS too).
#[test]
fn phdrs_at_moves_the_other_segments_over_its_sections() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".text\n.globl _start\n_start: ret\n\
         .section .note.x,\"a\",@note\n.long 4,4,1\n.ascii \"abc\\0\"\n.long 0\n\
         .data\n.long 7\n.section .tdata,\"awT\"\n.long 3\n",
        &[],
    );
    let exe = link_ok(
        &t,
        "at",
        "PHDRS { text PT_LOAD FILEHDR PHDRS AT(0x1000000); data PT_LOAD AT(0x2000000);\n\
         note PT_NOTE; tls PT_TLS; }\n\
         SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text\n\
         .note : { *(.note.*) } :text :note . = ALIGN(0x1000);\n\
         .tdata : { *(.tdata) } :data :tls .data : { *(.data) } :data }\n",
        &[],
    );
    let phdrs = readelf_ok(&["-lW"], &exe);
    let paddr = |kind: &str| {
        let line = (phdrs.lines())
            .find(|l| l.trim_start().starts_with(kind))
            .unwrap_or_else(|| panic!("no {kind}:\n{phdrs}"));
        let f: Vec<&str> = line.split_whitespace().collect();
        (
            u64::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap(),
            u64::from_str_radix(f[3].trim_start_matches("0x"), 16).unwrap(),
        )
    };
    let (vaddr, note) = paddr("NOTE");
    assert_eq!(note, 0x1000000 + (vaddr - 0x400000), "{phdrs}");
    assert_eq!(paddr("TLS"), (0x401000, 0x2000000), "{phdrs}");
}

/// `. = ALIGN(. != 0 ? x : 1)` and `. = 0` keep no empty output section, as
/// in GNU ld: `ld --verbose`'s `.ldata` tail must not leave an empty section
/// a page past `.bss` with `_end` after it.
#[test]
fn conditional_dot_alignment_keeps_no_empty_section() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    for body in [
        "*(.ldata) . = ALIGN(. != 0 ? 64 / 8 : 1);",
        "*(.ldata) . = 0;",
    ] {
        let exe = link_ok(
            &t,
            "ldata",
            &format!(
                "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} .data : {{ *(.data) }}\n\
                 .bss : {{ *(.bss) }} .ldata ALIGN(0x1000) + (. & 0xfff) :\n\
                 {{ {body} }} _end = .; }}\n"
            ),
            &[],
        );
        let sections = section_table(&exe);
        assert!(
            sections.iter().all(|(name, _, _)| name != ".ldata"),
            "{body}: {sections:?}"
        );
        let (_, addr, size) = (sections.iter())
            .find(|(name, _, _)| name == ".bss")
            .unwrap()
            .clone();
        assert_eq!(sym(&exe, "_end"), addr + size, "{body}: {sections:?}");
    }
}

/// A `:phdr` on a section that comes out empty still says where the
/// sections after it go, and an orphan with nothing in it (the empty
/// `.data` and `.bss` every `as` object carries) joins no segment: GNU ld
/// drops both sections and keeps the assignment.
#[test]
fn empty_sections_keep_declared_segments_intact() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(
        &t,
        "empty",
        "PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; }\n\
         SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text*) } :text\n\
         .rodata : { *(.rodata*) } . = ALIGN(0x1000); .empty : { *(.nothing) } :data\n\
         .data : { *(.data) } .bss : { *(.bss) } }\n",
        &[],
    );
    let phdrs = readelf_ok(&["-lW"], &exe);
    assert!(phdrs.contains("00     .text .rodata \n"), "{phdrs}");
    assert!(phdrs.contains("01     .data .bss \n"), "{phdrs}");
    let mut t = TestDir::new();
    t.compile(
        "t.s",
        ".globl _start\n_start: ret\n.section .tdata,\"awT\"\n.long 5\n",
        &[],
    );
    let exe = link_ok(
        &t,
        "tls",
        "PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; tls PT_TLS; }\n\
         SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text*) } :text\n\
         . = ALIGN(0x1000); .tdata : { *(.tdata) } :data :tls }\n",
        &[],
    );
    let phdrs = readelf_ok(&["-lW"], &exe);
    let line = |kind: &str| {
        let mut line = phdrs.lines().filter(|l| l.trim_start().starts_with(kind));
        line.next_back()
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
    };
    let (tls, data) = (line("TLS"), line("LOAD"));
    assert_eq!((tls[4], tls[5]), ("0x000004", "0x000004"), "{phdrs}");
    assert_eq!(
        (data[4], data[5], data[6]),
        ("0x000004", "0x000004", "RW"),
        "{phdrs}"
    );
}

/// `-Trodata-segment=` and `-Tldata-segment=` are what a script's
/// `SEGMENT_START("rodata-segment", ...)` and `("ldata-segment", ...)`
/// read, as in GNU ld.
#[test]
fn segment_options_reach_a_scripts_segment_start() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let script = "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) }\n\
         x_seg = SEGMENT_START(\"rodata-segment\", 0x111000);\n\
         y_seg = SEGMENT_START(\"ldata-segment\", 0x222000); .data : { *(.data) } }\n";
    for (name, args, want) in [
        ("defaults", &[][..], [0x111000, 0x222000]),
        (
            "given",
            &["-Trodata-segment=0x500000", "-Tldata-segment=0x600000"],
            [0x500000, 0x600000],
        ),
    ] {
        let exe = link_ok(&t, name, script, args);
        let got = ["x_seg", "y_seg"].map(|symbol| symbol_value(&exe, symbol).unwrap());
        assert_eq!(got, want, "{name}");
    }
}

/// The command line's addresses reach a script's layout as they do ld's:
/// `-Ttext=`/`-Tdata=`/`-Tbss=` place their section over the script's own
/// address, `-Ttext-segment=` is what `SEGMENT_START("text-segment", ...)`
/// reads, and a PIE without a script starts there too.
#[test]
fn command_line_addresses_reach_a_script_layout() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let script = "SECTIONS { . = SEGMENT_START(\"text-segment\", 0x400000);\n\
         .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) }\n\
         .bss : { *(.bss) } }\n";
    let addresses = |exe: &Path| -> Vec<u64> {
        let secs = section_table(exe);
        [".text", ".rodata", ".data", ".bss"]
            .map(|name| secs.iter().find(|s| s.0 == name).unwrap().1)
            .to_vec()
    };
    let cases: [(&[&str], [u64; 4]); 5] = [
        (&[], [0x400000, 0x400001, 0x400009, 0x400011]),
        (
            &["-Ttext=0x500000"],
            [0x500000, 0x500001, 0x500009, 0x500011],
        ),
        (
            &["-Tdata=0x600000"],
            [0x400000, 0x400001, 0x600000, 0x600008],
        ),
        (
            &["-Tbss=0x700000"],
            [0x400000, 0x400001, 0x400009, 0x700000],
        ),
        (
            &["-Ttext-segment=0x800000"],
            [0x800000, 0x800001, 0x800009, 0x800011],
        ),
    ];
    for (i, (args, want)) in cases.into_iter().enumerate() {
        let exe = link_ok(&t, &format!("seg{i}"), script, args);
        assert_eq!(addresses(&exe), want, "{args:?}");
    }
    let (out, output) = t.link(&["-pie", "-Ttext-segment=0x800000"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let phdrs = readelf_ok(&["-lW"], &out);
    let load = phdrs
        .lines()
        .find(|l| l.trim_start().starts_with("LOAD"))
        .unwrap();
    assert!(load.contains("0x0000000000800000"), "{phdrs}");
}

/// A script's plain assignment defines a symbol a shared library exports,
/// as an object's definition would; HIDDEN and PROVIDE_HIDDEN define
/// hidden ones, kept out of .dynsym.
#[test]
fn script_symbols_take_their_visibility_into_dynamic_output() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "u.c",
        "extern int ph;\nlong f(void) { return (long)&ph; }\n",
        &["-fPIC"],
    );
    for (i, script) in [
        "HIDDEN(h = 3); PROVIDE_HIDDEN(ph = 4); g = 5;\n",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } }\n\
         HIDDEN(h = 3); g = 5; PROVIDE_HIDDEN(ph = 4);\n",
    ]
    .into_iter()
    .enumerate()
    {
        let lib = link_ok(&t, &format!("vis{i}.so"), script, &["-shared"]);
        let dynsym = readelf_ok(&["--dyn-syms", "-W"], &lib);
        let names: Vec<&str> = dynsym
            .lines()
            .filter_map(|l| l.split_whitespace().nth(7))
            .collect();
        assert!(names.contains(&"g"), "{dynsym}");
        assert!(!names.contains(&"h") && !names.contains(&"ph"), "{dynsym}");
        let symtab = readelf_ok(&["-sW"], &lib);
        for hidden in ["h", "ph"] {
            let line = symtab
                .lines()
                .find(|l| l.split_whitespace().nth(7) == Some(hidden))
                .unwrap_or_else(|| panic!("no {hidden}:\n{symtab}"));
            let f: Vec<&str> = line.split_whitespace().collect();
            assert!(f[4] == "LOCAL" || f[5] == "HIDDEN", "{line}");
        }
    }
}

/// What ld refuses, bald refuses: the size of a section that does not
/// exist, and a section that runs the location counter past the top of
/// the address space (a wrap to the bottom, which is backwards).
/// An output section that ends up empty is dropped without moving `.`, as
/// GNU ld drops it, but `ADDR` and `ALIGNOF` read the address and alignment
/// it would have had: `.` aligned to its `ALIGN`, its inputs' alignment, or
/// that of the linker's own section, which GNU ld's x86-64 backend makes
/// with an alignment of 8 even when empty. Section names there may hold
/// `-`, as GNU ld reads them.
#[test]
fn empty_sections_have_an_address_and_alignment_but_take_no_room() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".text\n.globl _start\n_start: ret\n.data\n.quad 2\n\
         .section .zs,\"aw\"\n.balign 16\n",
        &[],
    );
    let exe = link_ok(
        &t,
        "empty",
        "SECTIONS { . = 0x400000; .text : { *(.text) } .got.plt : { *(.got.plt) }\n\
         .zs : { *(.zs) } .mine : ALIGN(32) { *(.mine) } .fixed 0x500000 : { *(.fixed) }\n\
         .data : { *(.data) } .after-data : { *(.after) }\n\
         got = ADDR(.got.plt); got_align = ALIGNOF(.got.plt);\n\
         zs = ADDR(.zs); zs_align = ALIGNOF(.zs); mine = ADDR(.mine); mine_align = ALIGNOF(.mine);\n\
         fixed = ADDR(.fixed); data = ADDR(.data); after = ADDR(.after-data);\n\
         after_size = SIZEOF(.after-data); }\n",
        &[],
    );
    let values: Vec<u64> = [
        "got",
        "got_align",
        "zs",
        "zs_align",
        "mine",
        "mine_align",
        "fixed",
        "data",
        "after",
        "after_size",
    ]
    .iter()
    .map(|name| sym(&exe, name))
    .collect();
    assert_eq!(
        values,
        [
            0x400008, 8, 0x400010, 16, 0x400020, 32, 0x500000, 0x400001, 0x400009, 0
        ]
    );
}

#[test]
fn undefined_sections_and_wrapping_dots_are_errors() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    for (name, script, want) in [
        (
            "sizeof",
            "SECTIONS { .text : { *(.text) } x = SIZEOF(.nonexistent); }\n",
            "undefined section `.nonexistent'",
        ),
        (
            "alignof",
            "SECTIONS { .text : { *(.text) } x = ALIGNOF(.nonexistent); }\n",
            "undefined section `.nonexistent'",
        ),
        (
            "wrap",
            "SECTIONS { . = 0xfffffffffffffff0; .text : { *(.text) . += 0x20; } }\n",
            "cannot move location counter backwards",
        ),
        (
            "top",
            "SECTIONS { . = 0xfffffffffffffff0; .text : { *(.text) . += 0xf; } }\n",
            "cannot move location counter backwards",
        ),
    ] {
        let error = link_err(&t, name, script, &[]);
        assert!(error.contains(want), "{name}: {error}");
    }
    // A section the script describes is defined even when it ends up empty.
    let exe = link_ok(
        &t,
        "empty",
        "SECTIONS { .text : { *(.text) } .none : { *(.none) } x = SIZEOF(.none); }\n",
        &[],
    );
    assert_eq!(sym(&exe, "x"), 0);
    // So is a section GNU ld's x86-64 backend makes in every link, even a
    // static one that needs none: measuring it gives zero. One it makes
    // only when the link needs it (`.dynamic`, `.eh_frame_hdr`) is
    // undefined there, as in GNU ld and lld.
    let exe = link_ok(
        &t,
        "linker_made",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } }\n\
         ASSERT(SIZEOF(.got.plt) == 0, \"plt\");\n\
         x = SIZEOF(.got) + SIZEOF(.rela.dyn) + SIZEOF(.igot.plt);\n\
         y = ALIGNOF(.got.plt);\n",
        &[],
    );
    assert_eq!((sym(&exe, "x"), sym(&exe, "y")), (0, 8));
    for section in [".dynamic", ".eh_frame_hdr", ".plt"] {
        let script = format!("SECTIONS {{ .text : {{ *(.text) }} }}\nx = SIZEOF({section});\n");
        let error = link_err(&t, "unmade", &script, &[]);
        assert!(
            error.contains(&format!("undefined section `{section}'")),
            "{error}"
        );
    }
    // ld reports an undefined section only where it evaluates the name: an
    // untaken `?:` arm and an unused PROVIDE may name anything.
    for (name, script) in [
        (
            "untaken",
            "SECTIONS { .text : { *(.text) } x = DEFINED(nope) ? SIZEOF(.gone) : 4; }\n",
        ),
        (
            "dot",
            "SECTIONS { .text : { *(.text) . += DEFINED(nope) ? ALIGNOF(.gone) : 0; } }\n",
        ),
        (
            "provide",
            "SECTIONS { .text : { *(.text) } PROVIDE(unused = ADDR(.gone)); }\n",
        ),
    ] {
        link_ok(&t, name, script, &[]);
    }
    let error = link_err(
        &t,
        "taken",
        "SECTIONS { .text : { *(.text) } x = DEFINED(_start) ? LOADADDR(.gone) : 4; }\n",
        &[],
    );
    assert!(error.contains("undefined section `.gone'"), "{error}");
}

/// A symbol's value and whether it is absolute (`st_shndx` ABS).
fn sym_entry(exe: &Path, name: &str) -> (u64, bool) {
    let symtab = readelf_ok(&["-sW"], exe);
    let line = symtab
        .lines()
        .find(|l| l.split_whitespace().nth(7) == Some(name))
        .unwrap_or_else(|| panic!("no symbol {name}:\n{symtab}"));
    let f: Vec<&str> = line.split_whitespace().collect();
    (u64::from_str_radix(f[1], 16).unwrap(), f[6] == "ABS")
}

/// A `--defsym`, its value given `dv`'s address, and whether it is absolute.
type DefsymCase = (&'static str, fn(u64) -> u64, bool);

/// `dv` is 8 bytes into a 16-byte `.data`.
const DEFSYM_OBJECT: &str = ".text\n.globl _start\n_start: ret\n\
    .data\n.quad 2\n.globl dv\ndv: .quad 3\n";

/// `--defsym name=expr` is the script assignment `name = expr;` outside
/// SECTIONS, with or without a `-T` script: symbol references in any order,
/// and a section-relative result only where GNU ld gives one (a bare
/// symbol, or one plus a size); arithmetic on a symbol is absolute. The
/// table is GNU ld 2.42's answers, checked against the system ld when there
/// is one.
#[test]
fn defsym_expressions_are_script_assignments() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile("d.s", DEFSYM_OBJECT, &[]);
    // (name=expr, value from dv's address, absolute)
    let table: [DefsymCase; 11] = [
        ("a=dv+0x10", |dv| dv + 0x10, true),
        ("b=dv", |dv| dv, false),
        ("c=ABSOLUTE(dv)+4", |dv| dv + 4, true),
        ("n=-1", |_| u64::MAX, true),
        ("s=(1<<12)", |_| 0x1000, true),
        ("al=ALIGN(dv,16)", |dv| dv.next_multiple_of(16), true),
        ("f=g+1", |dv| dv + 1, true),
        ("g=dv", |dv| dv, false),
        ("z=dv-dv", |_| 0, true),
        ("r=dv+SIZEOF(.data)", |dv| dv + 16, false),
        ("h=a", |dv| dv + 0x10, true),
    ];
    let defsyms: Vec<String> = table
        .iter()
        .map(|(d, _, _)| format!("--defsym={d}"))
        .collect();
    let mut args: Vec<&str> = vec!["-e", "_start"];
    args.extend(defsyms.iter().map(String::as_str));
    let check = |exe: &Path, linker: &str| {
        let dv = sym(exe, "dv");
        for (defsym, value, absolute) in &table {
            let name = defsym.split('=').next().unwrap();
            assert_eq!(
                sym_entry(exe, name),
                (value(dv), *absolute),
                "{linker}: {defsym}"
            );
        }
    };
    check(&t.link_ok(&args), "bald");
    let script = "SECTIONS { . = 0x500000; .text : { *(.text) } .data : { *(.data) } }\n";
    check(&link_ok(&t, "script", script, &args), "bald -T");
    if let Some(ld) = system_ld() {
        let exe = t.path("ld.out");
        let out = std::process::Command::new(ld)
            .args(&args)
            .arg("-o")
            .arg(&exe)
            .arg(&object)
            .output()
            .unwrap();
        assert_success(&out);
        check(&exe, ld);
    }

    for (defsym, want) in [
        ("x=nosuch+1", "undefined symbol `nosuch`"),
        ("x=.+1", "location counter"),
        ("x=dv+", "--defsym x=dv+"),
    ] {
        let (_, out) = t.link(&["-e", "_start", "--defsym", defsym]);
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && error.contains(want),
            "{defsym}: {error}"
        );
    }
}

/// In a PIE, a `--defsym` whose value depends on where the image is loaded
/// is relocated (a RELATIVE relocation fixes up a pointer to it, and the
/// program reads the right address however it reaches the symbol), and one
/// that does not is left alone, as is an explicit `ABSOLUTE(dv)` (as in ld
/// and lld). The symbol table says what GNU ld's does:
/// `dv + 8` is absolute there. (ld then leaves the pointer unrelocated,
/// which breaks it at run time; lld relocates it, as bald does.) A
/// PC-relative reference to any of them is accepted, as ld accepts one.
#[test]
fn defsym_expressions_in_pie_relocate_what_moves_with_the_image() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "p.s",
        ".text\n.globl _start\n_start: leaq x(%rip), %rax\nret\n\
         .data\n.globl dv\ndv: .quad x\n",
        &[],
    );
    // (defsym, absolute in the symbol table, relocated)
    for (defsym, absolute, relocated) in [
        ("x=dv", false, true),
        ("x=dv+SIZEOF(.data)", false, true),
        ("x=dv+8", true, true),
        ("x=ABSOLUTE(dv)", true, false),
        ("x=dv-dv", true, false),
        ("x=SIZEOF(.data)+1", true, false),
    ] {
        let exe = t.link_ok(&["-pie", "--defsym", defsym]);
        let relocs = readelf_ok(&["-rW"], &exe);
        let (value, abs) = sym_entry(&exe, "x");
        assert_eq!(abs, absolute, "{defsym}");
        assert_eq!(
            relocs.contains("R_X86_64_RELATIVE"),
            relocated,
            "{defsym}: {relocs}"
        );
        assert_eq!(
            contents(&exe, ".data")[..8],
            value.to_le_bytes(),
            "{defsym}"
        );
    }
    // A script's own constant is fixed the same way; it used to be relocated
    // like an address.
    let exe = link_ok(
        &t,
        "abs",
        "x = 0x5000;\nSECTIONS { } INSERT AFTER .text;\n",
        &["-pie"],
    );
    assert!(!readelf_ok(&["-rW"], &exe).contains("R_X86_64_RELATIVE"));
    // A segment's start and a region's origin are addresses in the image:
    // GNU ld's default PIE script defines `__executable_start` this way.
    for (name, script) in [
        (
            "segment",
            "SECTIONS { PROVIDE (x = SEGMENT_START(\"text-segment\", 0));\n\
             . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;\n\
             .text : { *(.text) } .data : { *(.data) } }\n",
        ),
        (
            "origin",
            "MEMORY { m : ORIGIN = 0x1000, LENGTH = 1M }\n\
             x = ORIGIN(m) + 0x10;\n\
             SECTIONS { .text : { *(.text) } > m .data : { *(.data) } > m }\n",
        ),
    ] {
        let exe = link_ok(&t, name, script, &["-pie"]);
        let relocs = readelf_ok(&["-rW"], &exe);
        assert!(relocs.contains("R_X86_64_RELATIVE"), "{name}: {relocs}");
    }
}

/// What a `--defsym` expression or alias reads survives `--gc-sections`, as
/// in lld: its value comes from that section. (GNU ld collects it and
/// leaves the expression reading a stale zero.)
#[test]
fn defsym_expressions_keep_what_they_read_under_gc_sections() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "g.s",
        ".text\n.globl _start\n_start: ret\n\
         .section .data.kept,\"aw\"\n.globl kept\nkept: .quad 1\n\
         .section .data.alias,\"aw\"\n.globl aliased\naliased: .quad 2\n",
        &[],
    );
    let exe = t.link_ok(&[
        "--gc-sections",
        "--defsym",
        "x=kept+4",
        "--defsym",
        "y=aliased",
    ]);
    assert_eq!(sym_entry(&exe, "x"), (sym(&exe, "kept") + 4, true));
    assert_ne!(sym(&exe, "kept"), 0);
    assert_eq!(sym_entry(&exe, "y"), (sym(&exe, "aliased"), false));
    assert_ne!(sym(&exe, "aliased"), 0);
}

/// A `--defsym` alias may name a symbol the linker makes, which nothing
/// else references, as GNU ld allows: `__start_`/`__stop_` markers,
/// `__ehdr_start`, `_end` and the like, through another alias too. Under
/// `--gc-sections` the marker keeps the sections it bounds, as an alias
/// keeps what it reads.
#[test]
fn defsym_aliases_name_linker_made_symbols() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl _start\n_start: ret\n\
         .section foo,\"aw\"\n.quad 1\n.quad 2\n.data\n.quad 3\n.bss\n.zero 8\n",
        &[],
    );
    let names = [
        ("a", "__start_foo"),
        ("b", "__stop_foo"),
        ("c", "_end"),
        ("d", "__ehdr_start"),
        ("e", "etext"),
        ("f", "__bss_start"),
        ("g", "_edata"),
        ("h", "a"),
    ];
    let defsyms: Vec<String> = (names.iter())
        .map(|(alias, target)| format!("--defsym={alias}={target}"))
        .collect();
    for gc in [false, true] {
        let mut args: Vec<&str> = defsyms.iter().map(String::as_str).collect();
        if gc {
            args.push("--gc-sections");
        }
        let exe = t.link_ok(&args);
        let secs = section_table(&exe);
        let foo = secs.iter().find(|s| s.0 == "foo").expect("foo kept");
        assert_eq!(sym(&exe, "a"), foo.1, "gc={gc}");
        assert_eq!(sym(&exe, "b"), foo.1 + 16, "gc={gc}");
        for (alias, target) in names {
            assert_eq!(
                sym(&exe, alias),
                sym(&exe, target),
                "gc={gc}: {alias}={target}"
            );
        }
    }
}

/// An expression may read the symbols the linker makes as well as alias
/// them, as in GNU ld and lld: `--defsym top=_end+0x100`, or a script's
/// `n = (__stop_foo - __start_foo) / 8;`, in an executable, a PIE (where
/// the value moves with the image) and under a replacing script.
#[test]
fn expressions_read_linker_made_symbols() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl _start\n_start: ret\n\
         .section foo,\"aw\"\n.quad 1\n.quad 2\n.data\n.quad 3\n.bss\n.zero 8\n\
         .section .init_array,\"aw\",@init_array\n.quad 0\n\
         .section .data.refs,\"aw\"\n.quad __start_foo, __stop_foo, _end, __ehdr_start\n\
         .quad _etext, __bss_start, _edata, __executable_start\n\
         .quad __init_array_start, __init_array_end\n",
        &[],
    );
    let names = [
        ("a", "__start_foo", 1),
        ("b", "__stop_foo", 2),
        ("c", "_end", 3),
        ("d", "__ehdr_start", 4),
        ("e", "_etext", 5),
        ("f", "__bss_start", 6),
        ("g", "_edata", 7),
        ("h", "__executable_start", 8),
        ("i", "__init_array_start", 9),
        ("j", "__init_array_end", 10),
    ];
    let defsyms: Vec<String> = (names.iter())
        .map(|(name, target, add)| format!("--defsym={name}={target}+{add}"))
        .collect();
    for pie in [false, true] {
        let mut args: Vec<&str> = defsyms.iter().map(String::as_str).collect();
        if pie {
            args.push("-pie");
        }
        let exe = t.link_ok(&args);
        let foo = section_table(&exe);
        let foo = foo.iter().find(|s| s.0 == "foo").expect("foo kept");
        assert_eq!(sym(&exe, "a"), foo.1 + 1, "pie={pie}");
        assert_eq!(sym(&exe, "b"), foo.1 + 18, "pie={pie}");
        for (name, target, add) in names {
            assert_eq!(
                sym(&exe, name),
                sym(&exe, target) + add,
                "pie={pie}: {name}={target}+{add}"
            );
        }
    }
    // A replacing script leaves the standard bounds to its own assignments,
    // as GNU ld and lld do: reading `_end` there is an error.
    let script = "SECTIONS { . = 0x400000; .text : { *(.text) } foo : { *(foo) }\n\
         n = (__stop_foo - __start_foo) / 8;\n\
         .data : { *(.data) } .bss : { *(.bss) }\n\
         top = _end + 0x100; }\n";
    let err = link_err(&t, "unbounded", script, &[]);
    assert!(err.contains("_end"), "{err}");
    let bounds = "_etext = ADDR(.text) + SIZEOF(.text); __bss_start = ADDR(.bss);\n\
         _edata = __bss_start; _end = .;\n";
    let exe = link_ok(
        &t,
        "bounds",
        &script.replace("top =", &format!("{bounds} top =")),
        &[],
    );
    assert_eq!(sym(&exe, "n"), 2);
    assert_eq!(sym(&exe, "top"), sym(&exe, "_end") + 0x100);
}

/// A MEMORY region may start where an earlier one ends, as in ld and lld.
#[test]
fn memory_regions_read_earlier_regions() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(
        &t,
        "regions",
        "MEMORY { a : ORIGIN = 0x400000, LENGTH = 0x10000\n\
         b : ORIGIN = ORIGIN(a) + LENGTH(a), LENGTH = 0x10000 }\n\
         SECTIONS { .text : { *(.text) } > a .data : { *(.data) } > b\n\
         x = ORIGIN(b); }\n",
        &[],
    );
    assert_eq!(sym(&exe, "x"), 0x410000);
    let data = section_table(&exe);
    let data = data.iter().find(|s| s.0 == ".data").unwrap();
    assert_eq!(data.1, 0x410000);
}

/// A MEMORY region declared twice is GNU ld's warning, and the second
/// ORIGIN and LENGTH are the ones it uses (lld refuses the script).
#[test]
fn memory_region_redeclaration_warns_and_takes_the_last() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let (exe, out) = link(
        &t,
        "dupm",
        "MEMORY { ROM (rx) : ORIGIN = 0x400000, LENGTH = 1M }\n\
         MEMORY { ROM (rx) : ORIGIN = 0x800000, LENGTH = 1M }\n\
         SECTIONS { .text : { *(.text*) } > ROM }\n",
        &[],
    );
    assert_success(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("warning: ") && stderr.contains("redeclaration of memory region `ROM`"),
        "{stderr}"
    );
    let text = section_table(&exe);
    assert_eq!(text.iter().find(|s| s.0 == ".text").unwrap().1, 0x800000);
}

/// Redeclaring a region through a REGION_ALIAS name redeclares the region
/// it aliases: GNU ld warns, naming the alias, and moves the region.
#[test]
fn memory_region_redeclared_through_an_alias_moves_the_region() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let (exe, out) = link(
        &t,
        "aliasm",
        "MEMORY { ROM (rx) : ORIGIN = 0x400000, LENGTH = 1M }\n\
         REGION_ALIAS(\"R2\", ROM)\n\
         MEMORY { R2 (rx) : ORIGIN = 0x900000, LENGTH = 1M }\n\
         SECTIONS { .text : { *(.text*) } > ROM }\n",
        &[],
    );
    assert_success(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("redeclaration of memory region `R2`"),
        "{stderr}"
    );
    let text = section_table(&exe);
    assert_eq!(text.iter().find(|s| s.0 == ".text").unwrap().1, 0x900000);
}

fn check_relocatable_object_reference(source: &str, expected: i32) {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.obj("referenced.s", source, &[]);
    let script = write_file(
        &t,
        "reference.ld",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } } result = datum;",
    );
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let partial = t.path("reference-partial.o");
        assert_success(
            &std::process::Command::new(&linker)
                .args(["-r", "-T"])
                .arg(&script)
                .arg("-o")
                .arg(&partial)
                .arg(&object)
                .output()
                .unwrap(),
        );
        for consumer in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("reference.out");
            assert_success(
                &std::process::Command::new(consumer)
                    .arg("-o")
                    .arg(&output)
                    .arg(&partial)
                    .output()
                    .unwrap(),
            );
            assert_eq!(
                std::process::Command::new(output).status().unwrap().code(),
                Some(expected)
            );
        }
    }
}

#[test]
fn relocatable_scripts_can_read_absolute_object_symbols() {
    check_relocatable_object_reference(
        ".text\n.globl _start\n_start: mov $result,%edi\n mov $60,%eax\n syscall\n.globl datum\n.set datum,67\n",
        67,
    );
}

#[test]
fn relocatable_scripts_keep_section_relative_object_references() {
    check_relocatable_object_reference(
        ".text\n.globl _start\n_start: mov result(%rip),%edi\n mov $60,%eax\n syscall\n.data\n.quad 0\n.globl datum\ndatum: .long 42\n",
        42,
    );
}

/// Both script evaluation and its alias's section association must follow
/// SHT_SYMTAB_SHNDX. Using the raw escape index can silently alias an unrelated
/// section, producing an executable that reads an unmapped address.
#[test]
fn scripts_read_object_symbols_with_extended_section_indices() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut source = String::new();
    for i in 0..65_536 {
        source.push_str(&format!(".section .pad{i},\"\"\n"));
    }
    source.push_str(
        ".section .last,\"aw\"\n.quad 0\n.globl datum\ndatum: .long 42\n\
         .text\n.globl _start\n_start: mov result(%rip),%edi\n\
         mov $60,%eax\nsyscall\n",
    );
    let object = t.obj("extended.s", &source, &[]);
    let bald = bald_test_support_base::bald_executable();
    for partial in [false, true] {
        let script = write_file(
            &t,
            "extended.ld",
            if partial {
                "SECTIONS { .text : { *(.text) } .data : { *(.last) } result = datum; }"
            } else {
                "SECTIONS { .data : { *(.last) } result = datum; } INSERT AFTER .text;"
            },
        );
        for linker in [PathBuf::from(ld), bald.clone()] {
            let linked = t.path("extended-linked.o");
            let mut command = std::process::Command::new(linker);
            if partial {
                command.arg("-r");
            }
            assert_success(
                &command
                    .arg("-T")
                    .arg(&script)
                    .arg("-o")
                    .arg(&linked)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            assert_eq!(sym(&linked, "result"), sym(&linked, "datum"));
            if partial {
                for consumer in [PathBuf::from(ld), bald.clone()] {
                    let executable = t.path("extended.out");
                    assert_success(
                        &std::process::Command::new(consumer)
                            .arg("-o")
                            .arg(&executable)
                            .arg(&linked)
                            .output()
                            .unwrap(),
                    );
                    assert_eq!(
                        std::process::Command::new(executable)
                            .status()
                            .unwrap()
                            .code(),
                        Some(42)
                    );
                }
            } else {
                assert_eq!(
                    std::process::Command::new(linked).status().unwrap().code(),
                    Some(42)
                );
            }
        }
    }
}

fn check_common_script(script: &str, reads_common: bool, partial: bool) {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let target = if reads_common { "result" } else { "datum" };
    let source = format!(
        ".text\n.globl _start\n_start: movl $42,datum(%rip)\n\
         mov {target}(%rip),%edi\nmov $60,%eax\nsyscall\n.comm datum,8,8\n"
    );
    let object = t.obj("common.s", &source, &[]);
    let script = write_file(&t, "common.ld", script);
    let mut expected = None;
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let executable = t.path("common.out");
        let mut command = std::process::Command::new(linker);
        if partial {
            command.args(["-r", "-d"]);
        }
        assert_success(
            &command
                .arg("-T")
                .arg(&script)
                .arg("-o")
                .arg(&executable)
                .arg(&object)
                .output()
                .unwrap(),
        );
        if reads_common {
            assert_eq!(sym(&executable, "result"), sym(&executable, "datum"));
        }
        let symbols = readelf_ok(&["-sW"], &executable);
        let datum = symbols
            .lines()
            .find(|line| line.split_whitespace().nth(7) == Some("datum"))
            .unwrap();
        assert!(
            datum
                .split_whitespace()
                .nth(6)
                .unwrap()
                .parse::<u32>()
                .is_ok(),
            "allocated COMMON must name a real section: {datum}"
        );
        // Compare the explicitly placed section's offset to GNU ld, catching
        // double rebasing even when both references use the same wrong value.
        if let Some(base) = symbol_value(&executable, "common_section") {
            let offset = sym(&executable, "datum") - if partial { 0 } else { base };
            if let Some(previous) = expected {
                assert_eq!(offset, previous);
            }
            expected = Some(offset);
        }
        if partial {
            let final_output = t.path("common-final.out");
            assert_success(
                &std::process::Command::new(ld)
                    .arg("-o")
                    .arg(&final_output)
                    .arg(&executable)
                    .output()
                    .unwrap(),
            );
            std::fs::rename(final_output, &executable).unwrap();
        }
        assert_eq!(
            std::process::Command::new(executable)
                .status()
                .unwrap()
                .code(),
            Some(42)
        );
    }
}

#[test]
fn insert_scripts_can_read_allocated_common_symbols() {
    check_common_script(
        "SECTIONS { result = datum; } INSERT AFTER .text;",
        true,
        false,
    );
}

#[test]
fn replacing_scripts_follow_common_block_alignment() {
    check_common_script(
        "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
         .bss 0x401003 : { BYTE(0); . = ALIGN(16); *(COMMON) }\n\
         common_section = ADDR(.bss); result = datum; }",
        true,
        false,
    );
}

#[test]
fn replacing_scripts_rebase_common_offsets_once() {
    check_common_script(
        "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
         .bss : { BYTE(0); *(COMMON) } common_section = ADDR(.bss); }",
        false,
        false,
    );
}

#[test]
fn partial_scripts_follow_allocated_common_block_alignment() {
    check_common_script(
        "SECTIONS { .text : { *(.text) }\n\
         .bss 0x1003 : { BYTE(0); . = ALIGN(16); *(COMMON) }\n\
         common_section = ADDR(.bss); result = datum; }",
        true,
        true,
    );
}

#[test]
fn partial_scripts_rebase_allocated_common_offsets_once() {
    check_common_script(
        "SECTIONS { .text : { *(.text) }\n\
         .bss 0x1003 : { BYTE(0); . = ALIGN(16); *(COMMON) }\n\
         common_section = ADDR(.bss); }",
        false,
        true,
    );
}

#[test]
fn common_symbols_belong_to_the_section_selected_by_the_script() {
    check_common_script(
        "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
         .storage : { *(COMMON) } result = datum; }",
        true,
        false,
    );
}

#[test]
fn partial_define_common_emits_allocated_symbols() {
    check_common_script("SECTIONS { }", false, true);
}

#[test]
fn common_blocks_follow_script_command_order() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "common-order.s",
        ".text\n.globl _start\n_start: ret\n.comm datum,8,16\n\
         .section .tail,\"aw\"\n.byte 0x6b\n",
        &[],
    );
    for mode in ["replace", "insert", "partial"] {
        let prefix = if mode == "replace" {
            ". = 0x400000;"
        } else {
            ""
        };
        let suffix = if mode == "insert" {
            "INSERT AFTER .text;"
        } else {
            ""
        };
        let script = write_file(
            &t,
            "common-order.ld",
            format!(
                "SECTIONS {{ {prefix} .text : {{ *(.text) }}\n\
                 .storage ALIGN(32) : {{ BYTE(0x11); . = ALIGN(16); begin = .;\n\
                 *(COMMON) end = .; . += 3; after = .; BYTE(0x5a);\n\
                 *(.tail) tail_end = .; *(COMMON) repeat_end = .;\n\
                 . = ALIGN(32); aligned = .; LONG(end - begin);\n\
                 LONG(datum - begin); finish = .; }}\n\
                 }} {suffix}"
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("common-order.out");
            let mut command = std::process::Command::new(linker);
            if mode == "partial" {
                command.args(["-r", "-d"]);
            }
            assert_success(
                &command
                    .arg("-T")
                    .arg(&script)
                    .arg("-o")
                    .arg(&output)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            let begin = sym(&output, "begin");
            assert_eq!(sym(&output, "datum"), begin, "{mode}");
            assert_eq!(sym(&output, "end") - begin, 8, "{mode}");
            assert_eq!(sym(&output, "after") - begin, 11, "{mode}");
            assert_eq!(sym(&output, "tail_end") - begin, 13, "{mode}");
            assert_eq!(sym(&output, "repeat_end"), sym(&output, "tail_end"));
            let bytes = contents(&output, ".storage");
            let symbols: Vec<_> = ["begin", "end", "after", "tail_end", "aligned", "finish"]
                .into_iter()
                .map(|name| sym(&output, name) - begin)
                .collect();
            let observed = (symbols, bytes);
            assert_reference_snapshot(&mut expected, observed, format_args!("{mode}"));
        }
    }
}

#[test]
fn common_only_script_sections_keep_their_boundary_symbols() {
    for partial in [false, true] {
        check_common_script(
            "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
             .storage : { begin = .; *(COMMON) end = .; }\n\
             ASSERT(end - begin == 8, \"COMMON span\") result = datum; }",
            true,
            partial,
        );
    }
}

#[test]
fn common_placement_skips_dropped_script_descriptions() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "common-constraint.s",
        ".text\n.globl _start\n_start: ret\n.data\n.quad 1\n.comm datum,8,8\n",
        &[],
    );
    let script = write_file(
        &t,
        "common-constraint.ld",
        "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
         .bad : ONLY_IF_RO { *(.data) *(COMMON) }\n\
         .storage : { *(.data) . = ALIGN(8); begin = .; *(COMMON) end = .; } }",
    );
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let output = t.path("common-constraint.out");
        assert_success(
            &std::process::Command::new(linker)
                .arg("-T")
                .arg(&script)
                .arg("-o")
                .arg(&output)
                .arg(&object)
                .output()
                .unwrap(),
        );
        assert_eq!(sym(&output, "datum"), sym(&output, "begin"));
        assert_eq!(sym(&output, "end") - sym(&output, "begin"), 8);
        assert!(!section_table(&output).iter().any(|s| s.0 == ".bad"));
    }
}

#[test]
fn partial_script_data_commands_read_script_and_object_symbols() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "partial-data.s",
        ".data\n.long 0x1234\n.globl item\nitem: .long 0x5678\n",
        &[],
    );
    let script = write_file(
        &t,
        "partial-data.ld",
        "SECTIONS { absolute = 0x12345678; .storage 0x2000 : {\n\
         begin = .; *(.data) end = .; LONG(end - begin); LONG(item - begin);\n\
         QUAD(ABSOLUTE(item)); LONG(absolute); LONG(. - begin); } }",
    );
    let mut expected = None;
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let output = t.path("partial-data.out");
        assert_success(
            &std::process::Command::new(linker)
                .arg("-r")
                .arg("-T")
                .arg(&script)
                .arg("-o")
                .arg(&output)
                .arg(&object)
                .output()
                .unwrap(),
        );
        let bytes = contents(&output, ".storage");
        if let Some(previous) = &expected {
            assert_eq!(&bytes, previous);
        }
        expected = Some(bytes);
    }
}

#[test]
fn common_symbols_count_as_writable_for_script_constraints() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    for (name, source) in [
        ("common", ".comm datum,8,8\n"),
        ("empty", ""),
        ("overridden", ".comm datum,8,8\n"),
    ] {
        let mut t = TestDir::new();
        let object = t.obj(
            "constraint.s",
            &format!(".text\n.globl _start\n_start: ret\n{source}"),
            &[],
        );
        let override_object = (name == "overridden")
            .then(|| t.obj("override.s", ".data\n.globl datum\ndatum: .quad 0\n", &[]));
        for constraint in ["ONLY_IF_RO", "ONLY_IF_RW"] {
            let script = write_file(
                &t,
                "constraint.ld",
                format!(
                    "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }}\n\
                     .check : {constraint} {{ begin = .; *(COMMON) end = .; }}\n\
                     .fallback : {{ *(COMMON) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("constraint.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .arg("-T")
                        .arg(&script)
                        .arg("-o")
                        .arg(&output)
                        .arg(&object)
                        .args(override_object.as_ref())
                        .output()
                        .unwrap(),
                );
                let observed = ["begin", "end"].map(|symbol| symbol_value(&output, symbol));
                if let Some(previous) = expected {
                    assert_eq!(observed, previous, "{name} {constraint}");
                }
                expected = Some(observed);
            }
        }
    }
}

#[test]
fn common_symbols_name_their_actual_output_section() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "common-section.s",
        ".text\n.globl _start\n_start: ret\n\
        .comm datum,8,8\n.bss\n.zero 3\n",
        &[],
    );
    for args in [&[][..], &["-shared"][..]] {
        let output = link_ok(
            &t,
            "common-section",
            "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
         .storage : { *(COMMON) } .bss : { *(.bss) } }",
            args,
        );
        let headers = readelf_ok(&["-SW"], &output);
        let section = headers
            .lines()
            .find(|l| l.contains(" .storage "))
            .unwrap()
            .split_once(']')
            .unwrap()
            .0
            .trim()
            .trim_start_matches('[')
            .trim();
        let symbols = readelf_ok(&["-sW"], &output);
        let datum = symbols
            .lines()
            .find(|l| l.split_whitespace().nth(7) == Some("datum"))
            .unwrap();
        assert_eq!(
            datum.split_whitespace().nth(6),
            Some(section),
            "{symbols}\n{headers}"
        );
        if !args.is_empty() {
            let dynamic = readelf_ok(&["--dyn-syms", "-W"], &output);
            let datum = dynamic
                .lines()
                .find(|l| l.split_whitespace().nth(7) == Some("datum"))
                .unwrap();
            assert_eq!(datum.split_whitespace().nth(6), Some(section), "{dynamic}");
        }
    }
}

#[test]
fn common_storage_makes_data_command_sections_writable() {
    check_common_script(
        "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
         . = ALIGN(4096); .storage : { BYTE(0); *(COMMON) } result = datum; }",
        true,
        false,
    );
    check_common_script(
        "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
         . = ALIGN(4096); .storage (NOLOAD) : { BYTE(0); *(COMMON) } result = datum; }",
        true,
        false,
    );
}

#[test]
fn input_section_flags_prefix_filters_ordinary_sections() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "filtered.s",
        ".text\n.globl _start\n_start: ret\n\
         .section .one,\"a\"\n.quad 17\n.section .two,\"aw\"\n.quad 34\n",
        &[],
    );
    for spec in [
        "INPUT_SECTION_FLAGS(SHF_WRITE & !SHF_EXECINSTR) *(.one .two)",
        "KEEP(INPUT_SECTION_FLAGS(SHF_WRITE & !SHF_EXECINSTR) *(.one .two))",
    ] {
        let script = write_file(
            &t,
            "filtered.ld",
            format!(
                "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }}\n\
                 .picked : {{ {spec} }} .rest : {{ *(.one .two) }} }}"
            ),
        );
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("filtered.out");
            assert_success(
                &std::process::Command::new(linker)
                    .arg("-T")
                    .arg(&script)
                    .arg("-o")
                    .arg(&output)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            assert_eq!(contents(&output, ".picked"), 34u64.to_le_bytes(), "{spec}");
            assert_eq!(contents(&output, ".rest"), 17u64.to_le_bytes(), "{spec}");
        }
    }
}

#[test]
fn scripts_discard_allocated_common_symbols() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    for (source, args, accepted, tentative) in [
        ("", &[][..], true, false),
        ("", &["-shared"][..], true, false),
        ("", &["-r", "-d"][..], true, false),
        (
            ".data\n.quad datum\n",
            &["-shared", "--no-define-common"][..],
            true,
            false,
        ),
        (".text\n.quad datum\n", &[][..], false, false),
        (".text\n.quad datum\n", &["-r", "-d"][..], false, false),
        (".text\n.quad datum\n", &["-shared"][..], false, false),
        (".text\n.quad datum\n", &["-r"][..], true, true),
        (
            ".section .debug_info,\"\"\n.quad datum+3\n",
            &[][..],
            true,
            false,
        ),
        (
            ".section .debug_info,\"\"\n.quad datum+3\n",
            &["-r", "-d"][..],
            true,
            false,
        ),
        (
            ".section .debug_info,\"\"\n.quad datum+3\n",
            &["--emit-relocs"][..],
            true,
            false,
        ),
        (
            ".section .dead,\"a\"\n.quad datum\n",
            &["--gc-sections"][..],
            true,
            false,
        ),
    ] {
        let mut t = TestDir::new();
        let object = t.obj(
            "discard-common.s",
            &format!(".text\n.globl _start\n_start: ret\n.comm datum,8,8\n{source}"),
            &[],
        );
        let script = write_file(
            &t,
            "discard-common.ld",
            "SECTIONS { . = 0x400000; .text : { *(.text) }\n\
             /DISCARD/ : { *(COMMON) } .storage : { *(COMMON) } }",
        );
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("discard-common.out");
            let result = std::process::Command::new(linker)
                .args(args)
                .args(["-e", "_start", "-T"])
                .arg(&script)
                .arg("-o")
                .arg(&output)
                .arg(&object)
                .output()
                .unwrap();
            assert_eq!(
                result.status.success(),
                accepted,
                "{source:?} {args:?}: {result:?}"
            );
            if !accepted {
                let error = String::from_utf8_lossy(&result.stderr);
                assert!(
                    error.contains("datum") && error.contains("discarded"),
                    "{error}"
                );
                continue;
            }
            assert!(
                !section_table(&output)
                    .iter()
                    .any(|s| s.0 == ".storage" && s.2 != 0)
            );
            let symbols = readelf_ok(&["--symbols", "-W"], &output);
            let datum = symbols
                .split("Symbol table '.symtab'")
                .nth(1)
                .unwrap()
                .lines()
                .find(|l| l.split_whitespace().nth(7) == Some("datum"));
            if !args.contains(&"--no-define-common") {
                assert_eq!(datum.is_some(), tentative, "{symbols}");
            }
            if let Some(datum) = datum
                && tentative
            {
                assert_eq!(datum.split_whitespace().nth(6), Some("COM"));
            }
            if args.contains(&"-shared") {
                let symbols = readelf_ok(&["--dyn-syms", "-W"], &output);
                let datum = symbols
                    .lines()
                    .find(|l| l.split_whitespace().nth(7) == Some("datum"))
                    .unwrap();
                let unallocated = args.contains(&"--no-define-common");
                assert_eq!(
                    datum.split_whitespace().nth(6),
                    Some(if unallocated { "UND" } else { "ABS" }),
                    "{symbols}"
                );
                assert_eq!(datum.split_whitespace().nth(1), Some("0000000000000000"));
                assert_eq!(
                    datum.split_whitespace().nth(2),
                    Some(if unallocated { "0" } else { "8" })
                );
            }
            if source.contains("debug_info") {
                assert!(readelf_ok(&["-x", ".debug_info"], &output).contains("00000000 00000000"));
                if !args.is_empty() {
                    assert!(readelf_ok(&["-Wr"], &output).contains("R_X86_64_NONE"));
                }
            }
        }
    }
}

#[test]
fn common_discards_preserve_prior_placements_and_nonmatching_specs() {
    for descriptions in [
        ".storage : { *(COMMON) } /DISCARD/ : { *(COMMON) }",
        "/DISCARD/ : { nonexistent*.o(COMMON) } .storage : { *(COMMON) }",
        "/DISCARD/ : { *(EXCLUDE_FILE(*common*) COMMON) } .storage : { *(COMMON) }",
    ] {
        for partial in [false, true] {
            check_common_script(
                &format!(
                    "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} {descriptions} result = datum; }}"
                ),
                true,
                partial,
            );
        }
    }
}

#[test]
fn discarded_common_values_are_zero_in_script_expressions() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "zero-common.s",
        ".text\n.globl _start\n_start: ret\n.comm datum,8,8\n",
        &[],
    );
    let script = write_file(
        &t,
        "zero-common.ld",
        "SECTIONS { . = 0x400000; .text : { *(.text) } /DISCARD/ : { *(COMMON) } alias = datum; .values : { QUAD(datum) } ASSERT(alias == 0, \"discarded value\") }",
    );
    for args in [&[][..], &["-r", "-d"][..], &["-shared"][..]] {
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("zero-common.out");
            assert_success(
                &std::process::Command::new(linker)
                    .args(args)
                    .arg("-T")
                    .arg(&script)
                    .arg("-o")
                    .arg(&output)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            assert_eq!(sym(&output, "alias"), 0);
            assert_eq!(contents(&output, ".values"), [0; 8]);
        }
    }
}

#[test]
fn discarded_common_does_not_satisfy_later_script_constraints() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "constraint-discard.s",
        ".text\n.globl _start\n_start: ret\n.comm datum,8,8\n",
        &[],
    );
    for prefix in ["", ".reject : ONLY_IF_RO { *(COMMON) }"] {
        for constraint in ["ONLY_IF_RO", "ONLY_IF_RW"] {
            let script = write_file(
                &t,
                "constraint-discard.ld",
                format!(
                    "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} {prefix} /DISCARD/ : {{ *(COMMON) }} .after : {constraint} {{ begin = .; *(COMMON) end = .; }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("constraint-discard.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .arg("-T")
                        .arg(&script)
                        .arg("-o")
                        .arg(&output)
                        .arg(&object)
                        .output()
                        .unwrap(),
                );
                let observed = ["begin", "end"].map(|name| symbol_value(&output, name));
                if let Some(previous) = expected {
                    assert_eq!(observed, previous, "{prefix} {constraint}");
                }
                expected = Some(observed);
            }
        }
    }
}

#[test]
fn common_discard_ignores_flag_filters_and_keeps_strong_overrides() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    for overridden in [false, true] {
        let mut t = TestDir::new();
        let common = t.obj(
            "discard-flags.s",
            ".text\n.globl _start\n_start: ret\n.comm datum,8,8\n.data\n.quad datum\n",
            &[],
        );
        let strong =
            overridden.then(|| t.obj("strong.s", ".data\n.globl datum\ndatum: .quad 42\n", &[]));
        for flags in ["SHF_WRITE", "!SHF_WRITE", "SHF_EXECINSTR", "!SHF_ALLOC"] {
            let script = write_file(
                &t,
                "discard-flags.ld",
                format!(
                    "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} /DISCARD/ : {{ INPUT_SECTION_FLAGS({flags}) *(COMMON) }} .storage : {{ *(COMMON) }} }}"
                ),
            );
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("discard-flags.out");
                let result = std::process::Command::new(linker)
                    .arg("-T")
                    .arg(&script)
                    .arg("-o")
                    .arg(&output)
                    .arg(&common)
                    .args(strong.as_ref())
                    .output()
                    .unwrap();
                assert_eq!(result.status.success(), overridden, "{flags}: {result:?}");
                if overridden {
                    assert!(symbol_value(&output, "datum").is_some());
                }
            }
        }
    }
}

#[test]
fn partial_common_discards_write_debug_range_tombstones() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj("ranges-common.s", ".text\n.globl _start\n_start: ret\n.comm datum,8,8\n.section .debug_ranges,\"\"\n.quad datum+3\n", &[]);
    let script = write_file(
        &t,
        "ranges-common.ld",
        "SECTIONS { .text : { *(.text) } /DISCARD/ : { *(COMMON) } .debug_ranges : { BYTE(0x7f); *(.debug_ranges) BYTE(0x6e); } }",
    );
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let output = t.path("ranges-common.out");
        assert_success(
            &std::process::Command::new(linker)
                .args(["-r", "-d", "-T"])
                .arg(&script)
                .arg("-o")
                .arg(&output)
                .arg(&object)
                .output()
                .unwrap(),
        );
        let bytes = readelf_ok(&["-x", ".debug_ranges"], &output);
        let hex: String = bytes
            .lines()
            .find(|line| line.trim_start().starts_with("0x"))
            .unwrap()
            .split_whitespace()
            .skip(1)
            .take(3)
            .collect();
        assert_eq!(hex, "7f01000000000000006e", "{bytes}");
        let relas = readelf_ok(&["-Wr"], &output);
        assert!(relas.contains("R_X86_64_NONE"), "{relas}");
    }
}

#[test]
fn partial_scripts_write_data_and_fill_in_nonallocated_sections() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "debug-script.s",
        ".text\n.globl _start\n_start: ret\n.section .debug_info,\"\"\n.byte 0x11\n",
        &[],
    );
    let script = write_file(
        &t,
        "debug-script.ld",
        "SECTIONS { .text : { *(.text) } .debug_info : { BYTE(0xaa); *(.debug_info) FILL(0x65); . += 3; BYTE(0xbb); } }",
    );
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let output = t.path("debug-script.out");
        assert_success(
            &std::process::Command::new(linker)
                .args(["-r", "-T"])
                .arg(&script)
                .arg("-o")
                .arg(&output)
                .arg(&object)
                .output()
                .unwrap(),
        );
        let bytes = readelf_ok(&["-x", ".debug_info"], &output);
        assert!(bytes.contains("aa116565 65bb"), "{bytes}");
    }
}

#[test]
fn common_placement_honors_input_section_flags() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "filtered-common.s",
        ".text\n.globl _start\n_start: ret\n.comm datum,8,8\n",
        &[],
    );
    for flags in [
        "SHF_WRITE",
        "SHF_ALLOC",
        "SHF_EXECINSTR",
        "!SHF_WRITE",
        "!SHF_ALLOC",
    ] {
        for args in [&[][..], &["-r", "-d"][..]] {
            let script = write_file(
                &t,
                "filtered-common.ld",
                format!(
                    "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }}\n\
                     .filtered : {{ BYTE(1); INPUT_SECTION_FLAGS({flags}) *(COMMON) }}\n\
                     .fallback : {{ BYTE(2); *(COMMON) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("filtered-common.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .args(args)
                        .arg("-T")
                        .arg(&script)
                        .arg("-o")
                        .arg(&output)
                        .arg(&object)
                        .output()
                        .unwrap(),
                );
                let observed: Vec<_> = section_table(&output)
                    .into_iter()
                    .filter(|s| s.0 == ".filtered" || s.0 == ".fallback")
                    .collect();
                if let Some(previous) = expected {
                    assert_eq!(observed, previous, "{flags} {args:?}");
                }
                expected = Some(observed);
            }
        }
    }
}

#[test]
fn common_blocks_follow_script_subalign() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "subalign-common.s",
        ".text\n.globl _start\n_start: ret\n.comm datum,8,16\n.comm other,3,8\n",
        &[],
    );
    for alignment in [1, 2, 4, 8, 12, 32] {
        let script = write_file(
            &t,
            "subalign-common.ld",
            format!(
                "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }}\n\
             .storage : SUBALIGN({alignment}) {{ BYTE(1); begin = .;\n\
             *(COMMON) end = .; BYTE(2); }} }}"
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("subalign-common.out");
            assert_success(
                &std::process::Command::new(linker)
                    .arg("--sort-common=descending")
                    .arg("-T")
                    .arg(&script)
                    .arg("-o")
                    .arg(&output)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            let values = ["begin", "datum", "other", "end"].map(|name| sym(&output, name));
            let observed = (values, contents(&output, ".storage"));
            assert_reference_snapshot(
                &mut expected,
                observed,
                format_args!("SUBALIGN({alignment})"),
            );
        }
    }
}

#[test]
fn script_data_survives_discarding_every_input_section() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj("discard-input.s", ".text\n.byte 0\n", &[]);
    let script = write_file(
        &t,
        "discard-input.ld",
        "SECTIONS { /DISCARD/ : { *(.text .data .bss) }\n\
         .storage 0x400000 : { begin = .; BYTE(0x11); . += 3; LONG(0x12345678); end = .; } }",
    );
    for args in [&[][..], &["-r"][..]] {
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("discard-input.out");
            assert_success(
                &std::process::Command::new(linker)
                    .args(args)
                    .arg("-T")
                    .arg(&script)
                    .arg("-o")
                    .arg(&output)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            assert_eq!(sym(&output, "end") - sym(&output, "begin"), 8);
            let observed = contents(&output, ".storage");
            assert_eq!(observed, [0x11, 0, 0, 0, 0x78, 0x56, 0x34, 0x12]);
            if let Some(previous) = &expected {
                assert_eq!(&observed, previous);
            }
            expected = Some(observed);
        }
    }
}

#[test]
fn wildcard_script_patterns_claim_common_storage() {
    for pattern in ["COM*", "C?MMON", "[C]OMMON", "SORT_BY_NAME(COM*)"] {
        check_common_script(
            &format!(
                "SECTIONS {{ . = 0x400000; .text : {{ *(.text) }}\n\
                .storage : {{ begin = .; *({pattern}) end = .; }}\n\
                ASSERT(end - begin == 8, \"COMMON wildcard\") result = datum; }}"
            ),
            true,
            false,
        );
    }
}

#[test]
fn partial_scripts_replay_nonallocated_symbols_and_alignment_in_order() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "debug-order.s",
        ".text\n.globl _start\n_start: ret\n.section .debug_info,\"\"\n.byte 17,18,19\n",
        &[],
    );
    for (address, kind, body) in [
        ("", "", "*(.debug_info)"),
        (
            "0",
            "(INFO)",
            "BYTE(170); *(.debug_info) FILL(0x65); . = ALIGN(8);",
        ),
        (
            "0x8001",
            "(INFO)",
            "BYTE(170); *(.debug_info) FILL(0x65); . = ALIGN(8);",
        ),
    ] {
        let script = write_file(
            &t,
            "debug-order.ld",
            format!(
                "SECTIONS {{ .text 0x1000 : {{ *(.text) }} \
                 .debug_info {address} {kind} : {{ begin = .; start = ABSOLUTE(.); \
                 {body} end = .; finish = ABSOLUTE(.); }} \
                 after = ABSOLUTE(.); .next : {{ next = ABSOLUTE(.); BYTE(3) }} }}"
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("debug-order.out");
            assert_success(
                &std::process::Command::new(linker)
                    .args(["-r", "-T"])
                    .arg(&script)
                    .arg("-o")
                    .arg(&output)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            let values =
                ["begin", "end", "start", "finish", "after", "next"].map(|name| sym(&output, name));
            let dump = readelf_ok(&["-x", ".debug_info"], &output);
            let bytes: Vec<_> = dump
                .lines()
                .filter(|line| line.trim_start().starts_with("0x"))
                .map(|line| {
                    line.split_whitespace()
                        .skip(1)
                        .take_while(|word| {
                            word.len().is_multiple_of(2)
                                && word.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })
                        .collect::<String>()
                })
                .collect();
            let observed = (values, bytes);
            assert_reference_snapshot(
                &mut expected,
                observed,
                format_args!("{address} {kind} {body}"),
            );
        }
    }
}

fn script_section_snapshot(path: &Path, name: &str) -> (String, u64, u64, String, Vec<String>) {
    let sections = readelf_ok(&["-SW"], path);
    let fields: Vec<_> = sections
        .lines()
        .find(|line| line.split_whitespace().any(|word| word == name))
        .unwrap_or_else(|| panic!("missing {name}: {sections}"))
        .split_whitespace()
        .collect();
    let start = fields.iter().position(|&word| word == name).unwrap();
    let flags = fields[start + 6];
    let flags = if flags.chars().all(|c| c.is_ascii_alphabetic()) {
        flags
    } else {
        ""
    };
    let bytes = section_hex_words(path, name);
    (
        fields[start + 1].into(),
        u64::from_str_radix(fields[start + 2], 16).unwrap(),
        u64::from_str_radix(fields[start + 4], 16).unwrap(),
        flags.into(),
        bytes,
    )
}

#[test]
fn output_section_types_and_script_data_match_gnu() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "section-types.s",
        ".text\n.globl _start\n_start: ret\n.section .payload,\"aw\"\n.byte 17,18,19\n\
         .section .debug_info,\"\"\n.byte 33,34,35\n.section .zero,\"aw\",@nobits\n.space 3\n",
        &[],
    );
    for partial in [false, true] {
        for kind in ["", "(INFO)", "(COPY)", "(DSECT)", "(OVERLAY)", "(NOLOAD)"] {
            for input in [".payload", ".debug_info", ".zero", ""] {
                for writes_bytes in [false, true] {
                    if input.is_empty() && !writes_bytes {
                        continue;
                    }
                    let body = format!(
                        "{} {}",
                        if input.is_empty() {
                            String::new()
                        } else {
                            format!("*({input})")
                        },
                        if writes_bytes { "BYTE(170);" } else { "" }
                    );
                    let script = write_file(
                        &t,
                        "section-types.ld",
                        format!(
                            "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .storage 0x8001 {kind} : {{\
                         begin = .; start = ABSOLUTE(.); {body} end = .; finish = ABSOLUTE(.); }}\
                         after = ABSOLUTE(.); /DISCARD/ : {{ *(.payload .debug_info .zero .data .bss) }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("section-types.out");
                        let mut command = std::process::Command::new(linker);
                        if partial {
                            command.arg("-r");
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let values = ["begin", "end", "start", "finish", "after"]
                            .map(|name| sym(&output, name));
                        let observed = (script_section_snapshot(&output, ".storage"), values);
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("partial={partial}, {kind}, {input}, data={writes_bytes}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn unused_section_provides_do_not_evaluate_their_expressions() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj("unused-provide.s", ".text\n.globl _start\n_start: ret\n.globl overridden\n.set overridden,7\n.section .debug_info,\"\"\n.byte 33\n", &[]);
    for mode in ["final", "partial", "insert"] {
        for section in [".text", ".debug_info"] {
            let script = write_file(
                &t,
                "unused-provide.ld",
                format!(
                    "SECTIONS {{ {section} {} : {{ PROVIDE(unused = missing_symbol);\
                 PROVIDE_HIDDEN(unused_hidden = missing_hidden_symbol); *({section})\
                 PROVIDE(overridden = another_missing_symbol);\
                 PROVIDE(used = ABSOLUTE(9)); PROVIDE(indirect = ABSOLUTE(used)); }} value = indirect; }} {}",
                    if mode == "insert" { "" } else { "0x400000" },
                    if mode == "insert" {
                        "INSERT AFTER .data;"
                    } else {
                        ""
                    }
                ),
            );
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("unused-provide.out");
                let mut command = std::process::Command::new(linker);
                if mode == "partial" {
                    command.arg("-r");
                }
                run_script(&mut command, &script, [&object].as_slice(), &output);
                assert_eq!(sym(&output, "overridden"), 7);
                assert_eq!(sym(&output, "value"), 9);
                assert!(symbol_value(&output, "unused").is_none());
                assert!(symbol_value(&output, "unused_hidden").is_none());
            }
        }
    }
}

#[test]
fn referenced_section_provides_still_evaluate_their_expressions() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "used-provide.s",
        ".text\n.globl _start\n_start: ret\n.quad used\n",
        &[],
    );
    let script = write_file(
        &t,
        "used-provide.ld",
        "SECTIONS { .text 0x400000 : { *(.text) PROVIDE(used = missing_symbol); } }",
    );
    for partial in [false, true] {
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("used-provide.out");
            let mut command = std::process::Command::new(linker);
            if partial {
                command.arg("-r");
            }
            let result = command
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&output)
                .output()
                .unwrap();
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("missing_symbol"));
        }
    }
}

#[test]
fn section_dot_cannot_move_before_its_start() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "backwards-section.s",
        ".text\n.globl _start\n_start: ret\n",
        &[],
    );
    for partial in [false, true] {
        for (prefix, movement) in [
            ("", ". = ABSOLUTE(0x7000);"),
            ("BYTE(1);", ". = ABSOLUTE(0x7000);"),
            ("", ". += -1;"),
            ("BYTE(1);", ". += -1;"),
        ] {
            let script = write_file(
                &t,
                "backwards-section.ld",
                format!(
                    "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .storage 0x8000 : {{ {prefix} {movement} BYTE(170); }} }}"
                ),
            );
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let mut command = std::process::Command::new(linker);
                if partial {
                    command.arg("-r");
                }
                let result = command
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(t.path("backwards-section.out"))
                    .output()
                    .unwrap();
                assert!(
                    !result.status.success(),
                    "accepted a backwards dot: {prefix}"
                );
                assert!(String::from_utf8_lossy(&result.stderr).contains("backwards"));
            }
        }
    }
}

#[test]
fn final_nonallocated_sections_replay_data_symbols_and_dynamic_padding() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "nonalloc-final.s",
        ".text\n.globl _start\n_start: ret\n.section .debug_info,\"\"\n.byte 17,18,19\n",
        &[],
    );
    for partial in [false, true] {
        for address in ["0", "0x8001"] {
            let script = write_file(
                &t,
                "nonalloc-final.ld",
                format!(
                    "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .metadata {address} (INFO) : {{\
                 begin = .; BYTE(170); *(.debug_info) FILL(0x65); . = ALIGN(8); aligned = .;\
                 . += 3; . = aligned + 5; BYTE(187); LONG(end - begin); end = .; }}\
                 after = ABSOLUTE(.); .tail : {{ tail = ABSOLUTE(.); BYTE(204); }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("nonalloc-final.out");
                let mut command = std::process::Command::new(linker);
                if partial {
                    command.arg("-r");
                }
                run_script(&mut command, &script, [&object].as_slice(), &output);
                let values =
                    ["begin", "aligned", "end", "after", "tail"].map(|name| sym(&output, name));
                let observed = (script_section_snapshot(&output, ".metadata"), values);
                if let Some(previous) = &expected {
                    assert_eq!(&observed, previous);
                }
                expected = Some(observed);
            }
        }
    }
}

#[test]
fn nonallocated_section_types_keep_memory_region_selection() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "info-memory.s",
        ".text\n.globl _start\n_start: ret\n\
        .section .payload,\"aw\"\n.byte 17,18,19\n.section .ro_payload,\"a\"\n.byte 33,34,35\n\
        .section .debug_info,\"\"\n.byte 49,50,51\n",
        &[],
    );
    for partial in [false, true] {
        for attributes in ["r", "a", "i"] {
            for input in [".payload", ".ro_payload", ".debug_info"] {
                for data in ["", "BYTE(170);"] {
                    for at in ["", "AT(0x700000)"] {
                        let script = write_file(
                            &t,
                            "info-memory.ld",
                            format!(
                                "MEMORY {{ ROM ({attributes}) : ORIGIN = 0x400000, LENGTH = 64K \
                             RAM (rw) : ORIGIN = 0x500000, LENGTH = 64K }}\
                             SECTIONS {{ .text 0x600000 : {{ *(.text) }}\
                             .metadata (INFO) : {at} {{ {data} *({input}) }}\
                             .tail : {{ BYTE(1) }} > RAM \
                             metadata_start = ABSOLUTE(ADDR(.metadata));\
                             metadata_load = ABSOLUTE(LOADADDR(.metadata));\
                             tail_start = ABSOLUTE(ADDR(.tail)); tail_load = ABSOLUTE(LOADADDR(.tail));\
                             /DISCARD/ : {{ *(.payload .ro_payload .debug_info .data .bss) }} }}"
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("info-memory.out");
                            let mut command = std::process::Command::new(linker);
                            if partial {
                                command.arg("-r");
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let values =
                                ["metadata_start", "metadata_load", "tail_start", "tail_load"]
                                    .map(|name| sym(&output, name));
                            let observed = (script_section_snapshot(&output, ".metadata"), values);
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!(
                                    "partial={partial}, ({attributes}), {input}, {data}, {at}"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn noload_sections_suppress_input_relocations_and_undefined_references() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "noload-relocs.s",
        ".text\n.globl _start\n_start: ret\n\
        .section .payload,\"aw\"\n.quad _start+3,missing+7,datum\n\
        .section .debug_info,\"\"\n.quad _start+3,missing+7,datum\n.comm datum,8,8\n",
        &[],
    );
    for input in [".payload", ".debug_info"] {
        for args in [&[][..], &["--emit-relocs"][..], &["-r", "-d"][..]] {
            let script = write_file(
                &t,
                "noload-relocs.ld",
                format!(
                    "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .metadata 0x8000 (NOLOAD) : {{ *({input}) }}\
                 /DISCARD/ : {{ *(COMMON .payload .debug_info .data .bss) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("noload-relocs.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .args(args)
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&output)
                        .output()
                        .unwrap(),
                );
                let relas = readelf_ok(&["-Wr"], &output);
                assert!(!relas.contains(".rela.metadata"), "{relas}");
                let observed = script_section_snapshot(&output, ".metadata");
                if let Some(previous) = &expected {
                    assert_eq!(&observed, previous);
                }
                expected = Some(observed);
            }
        }
    }
}

#[test]
fn noload_only_excuses_references_in_its_own_inputs() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "noload-live-ref.s",
        ".text\n.globl _start\n_start: ret\n.quad missing\n\
        .section .payload,\"aw\"\n.quad missing\n",
        &[],
    );
    let script = write_file(
        &t,
        "noload-live-ref.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .metadata (NOLOAD) : { *(.payload) } }",
    );
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let result = std::process::Command::new(linker)
            .arg("-T")
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(t.path("noload-live-ref.out"))
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("missing"));
    }
}

#[test]
fn discarded_input_references_do_not_keep_discarded_common_live() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "dead-common-ref.s",
        ".text\n.globl _start\n_start: ret\n\
        .section .junk,\"aw\"\n.quad datum\n.comm datum,8,8\n",
        &[],
    );
    let script = write_file(
        &t,
        "dead-common-ref.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } /DISCARD/ : { *(COMMON .junk) } }",
    );
    for args in [&[][..], &["-r", "-d"][..]] {
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("dead-common-ref.out");
            assert_success(
                &std::process::Command::new(linker)
                    .args(args)
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .unwrap(),
            );
            assert!(symbol_value(&output, "datum").is_none());
        }
    }
}

#[test]
fn script_body_overflow_is_a_diagnostic_instead_of_a_panic() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj("overflow.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for args in [&[][..], &["-r"][..]] {
        for command in [". += 3;", "QUAD(0);", ". = ALIGN(16);", ". = ALIGN(12);"] {
            let script = write_file(
                &t,
                "overflow.ld",
                format!(
                    "SECTIONS {{ .text : {{ *(.text) . += 0x7fffffffffffffff; . += 0x7fffffffffffffff; {command} }} /DISCARD/ : {{ *(*) }} }}"
                ),
            );
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let result = std::process::Command::new(&linker)
                    .args(args)
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(t.path("overflow.out"))
                    .output()
                    .unwrap();
                assert!(
                    !result.status.success(),
                    "{linker:?} accepted overflowing {command}"
                );
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert!(!stderr.contains("panicked"), "{stderr}");
                if linker == bald_test_support_base::bald_executable() {
                    assert!(stderr.contains("address space"), "{stderr}");
                    assert!(!stderr.contains("internal"), "{stderr}");
                }
            }
        }
    }
}

#[test]
fn discarded_local_references_in_noload_and_discarded_inputs_are_ignored() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "discard-local.s",
        ".text\n.globl _start\n_start: ret\n\
        .section .drop,\"aw\"\nlocal: .byte 1\n.section .payload,\"aw\"\n.quad local\n",
        &[],
    );
    for args in [&[][..], &["-r"][..], &["--emit-relocs"][..]] {
        for noload in [true, false] {
            let body = if noload {
                ".payload (NOLOAD) : { *(.payload) }"
            } else {
                "/DISCARD/ : { *(.payload) }"
            };
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let bald = linker == bald_test_support_base::bald_executable();
                let discard = if bald { "" } else { "/DISCARD/ : { *(.drop) }" };
                let script = write_file(
                    &t,
                    "discard-local.ld",
                    format!("SECTIONS {{ .text 0x400000 : {{ *(.text) }} {body} {discard} }}"),
                );
                let output = t.path("discard-local.out");
                let mut command = std::process::Command::new(linker);
                if bald {
                    command.arg("--discard-section=.drop");
                }
                assert_success(
                    &command
                        .args(args)
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&output)
                        .output()
                        .unwrap(),
                );
                assert!(!readelf_ok(&["-SW"], &output).contains(".drop"));
                if noload {
                    let observed = script_section_snapshot(&output, ".payload");
                    if let Some(previous) = &expected {
                        assert_eq!(&observed, previous);
                    }
                    expected = Some(observed);
                    assert!(!readelf_ok(&["-Wr"], &output).contains(".rela.payload"));
                }
            }
        }
    }
}

#[test]
fn discarded_local_references_in_live_inputs_remain_errors() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "discard-live-local.s",
        ".text\n.globl _start\n_start: ret\n\
        .section .drop,\"aw\"\nlocal: .byte 1\n.section .payload,\"aw\"\n.quad local\n",
        &[],
    );
    let script = write_file(
        &t,
        "discard-live-local.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .payload : { *(.payload) } }",
    );
    let result = std::process::Command::new(bald_test_support_base::bald_executable())
        .arg("--discard-section=.drop")
        .arg("-T")
        .arg(script)
        .arg(object)
        .arg("-o")
        .arg(t.path("discard-live-local.out"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("defined in discarded section"));
}

/// A live reference to a global whose section `/DISCARD/` removed is an
/// error, as in GNU ld and lld, not a silent address zero.
#[test]
fn script_discarded_global_definitions_refuse_live_references() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let caller = t.obj(
        "discard-global-caller.s",
        ".section .text.s,\"ax\"\n.globl _start\n_start: call g\n",
        &[],
    );
    let callee = t.obj(
        "discard-global-callee.s",
        ".section .text.g,\"ax\"\n.globl g\ng: ret\n",
        &[],
    );
    let script = write_file(
        &t,
        "discard-global.ld",
        "SECTIONS { /DISCARD/ : { *discard-global-callee.o(*) } .text : { *(.text*) } }",
    );
    // --noinhibit-exec reports the reference and writes the output anyway,
    // as GNU ld does.
    for noinhibit in [false, true] {
        let output = t.path(&format!("discard-global-{noinhibit}.out"));
        let result = std::process::Command::new(bald_test_support_base::bald_executable())
            .arg("-T")
            .arg(&script)
            .arg(&caller)
            .arg(&callee)
            .args(noinhibit.then_some("--noinhibit-exec"))
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(result.status.success(), noinhibit);
        assert_eq!(output.exists(), noinhibit);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("`g' referenced in section `.text.s'")
                && stderr.contains("defined in discarded section `.text.g'"),
            "{stderr}"
        );
    }
}

#[test]
fn insert_nonallocated_bodies_replay_at_their_actual_addresses() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "insert-metadata.s",
        ".text\n.globl _start\n_start: ret\n\
        .section .debug_info\n.byte 1,2\n.global marker\nmarker: .byte 3\n",
        &[],
    );
    for kind in ["INFO", "COPY", "DSECT", "OVERLAY"] {
        for address in ["", "0", "0x8001"] {
            for direction in ["AFTER", "BEFORE"] {
                if address.is_empty() && direction == "BEFORE" {
                    continue;
                }
                let script = write_file(
                    &t,
                    "insert-metadata.ld",
                    format!(
                        "SECTIONS {{ .metadata {address} ({kind}) : {{ begin = .; BYTE(0xaa) . = ALIGN(4); *(.debug_info) \
                    FILL(0x65) . = ALIGN(8); aligned = .; . += 3; . = aligned + 5; \
                    LONG(end - begin); LONG(marker - begin); end = .; }} \
                    after = ABSOLUTE(.); .tail (INFO) : {{ BYTE(0xcc) }} }} INSERT {direction} .text;"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("insert-metadata.out");
                    assert_success(
                        &std::process::Command::new(&linker)
                            .arg("--section-start=.text=0x401001")
                            .arg("-T")
                            .arg(&script)
                            .arg(&object)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let observed = (
                        script_section_snapshot(&output, ".metadata"),
                        script_section_snapshot(&output, ".tail"),
                        ["begin", "aligned", "end", "marker", "after"]
                            .map(|name| sym(&output, name)),
                    );
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{kind} {address} {direction} {linker:?}"),
                    );
                }
            }
        }
    }
}

#[test]
fn insert_trailing_commands_run_before_the_following_allocated_sections() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "insert-command-order.s",
        ".text\n.globl _start\n_start: ret\n.data\n.quad 1\n",
        &[],
    );
    for body in ["", ".metadata (INFO) : { BYTE(1) }"] {
        let script = write_file(
            &t,
            "insert-command-order.ld",
            format!(
                "SECTIONS {{ {body} observed = ABSOLUTE(.); \
            ASSERT(observed == ADDR(.text) + SIZEOF(.text) + {extra}, \"trailing commands ran too late\") }} INSERT AFTER .text;",
                extra = usize::from(!body.is_empty()),
            ),
        );
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("insert-command-order.out");
            assert_success(
                &std::process::Command::new(linker)
                    .arg("--section-start=.text=0x401001")
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(output)
                    .output()
                    .unwrap(),
            );
        }
    }
}

#[test]
fn script_only_storage_flags_follow_the_first_initializing_command() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "script-only-flags.s",
        ".text\n.globl _start\n_start: ret\n",
        &[],
    );
    for args in [&[][..], &["-r"][..]] {
        for kind in ["", "(INFO)", "(COPY)", "(DSECT)", "(OVERLAY)", "(NOLOAD)"] {
            for prefix in [
                "",
                "*(.absent)",
                "first = .;",
                ". += 0;",
                "FILL(0x65);",
                "PROVIDE(unused = .);",
                "ASSERT(1, \"ok\");",
            ] {
                let script = write_file(
                    &t,
                    "script-only-flags.ld",
                    format!(
                        "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .storage 0x8001 {kind} : {{ {prefix} BYTE(0xaa); last = .; }} /DISCARD/ : {{ *(.data .bss) }} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("script-only-flags.out");
                    assert_success(
                        &std::process::Command::new(&linker)
                            .args(args)
                            .arg("-T")
                            .arg(&script)
                            .arg(&object)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let observed = script_section_snapshot(&output, ".storage");
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{args:?} {kind} {prefix} {linker:?}"),
                    );
                }
            }
        }
    }
}

#[test]
fn common_allocation_keeps_nonallocated_types_and_replays_insert_offsets() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "common-info.s",
        ".text\n.globl _start\n_start: ret\n.comm datum,8,8\n",
        &[],
    );
    for mode in ["final", "partial", "insert"] {
        for kind in ["INFO", "COPY", "DSECT", "OVERLAY"] {
            for address in ["0", "0x8001"] {
                for data in ["", "BYTE(0xaa);"] {
                    let text = if mode == "insert" {
                        ""
                    } else {
                        ".text 0x400000 : { *(.text) }"
                    };
                    let insert = if mode == "insert" {
                        "INSERT AFTER .text;"
                    } else {
                        ""
                    };
                    let script = write_file(
                        &t,
                        "common-info.ld",
                        format!(
                            "SECTIONS {{ {text} .metadata {address} ({kind}) : {{ begin = .; {data} *(COMMON) end = .; }} \
                        observed = ABSOLUTE(datum); after = ABSOLUTE(.); \
                        .tail (INFO) : {{ LONG(datum - begin); }} /DISCARD/ : {{ *(.data .bss) }} }} {insert}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("common-info.out");
                        let mut command = std::process::Command::new(&linker);
                        if mode == "partial" {
                            command.args(["-r", "-d"]);
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed = (
                            script_section_snapshot(&output, ".metadata"),
                            script_section_snapshot(&output, ".tail"),
                            ["begin", "end", "datum", "observed", "after"]
                                .map(|name| sym(&output, name)),
                        );
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{mode} {kind} {address} {data} {linker:?}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn insert_nonallocated_fixed_offsets_keep_data_and_fill_sites() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "insert-static-metadata.s",
        ".text\n.globl _start\n_start: ret\n\
        .section .debug_info\n.byte 1,2\n.global marker\nmarker: .byte 3\n",
        &[],
    );
    let script = write_file(
        &t,
        "insert-static-metadata.ld",
        "SECTIONS { \
        .metadata (INFO) : { begin = .; BYTE(0xaa); *(.debug_info) FILL(0x65); . += 3; \
        LONG(end - begin); LONG(marker - begin); end = .; } after = ABSOLUTE(.); } INSERT AFTER .text;",
    );
    let mut expected = None;
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let output = t.path("insert-static-metadata.out");
        assert_success(
            &std::process::Command::new(linker)
                .arg("--section-start=.text=0x401001")
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&output)
                .output()
                .unwrap(),
        );
        let observed = (
            script_section_snapshot(&output, ".metadata"),
            ["begin", "end", "marker", "after"].map(|name| sym(&output, name)),
        );
        if let Some(previous) = &expected {
            assert_eq!(&observed, previous);
        }
        expected = Some(observed);
    }
}

/// Snapshot every section bearing a name, including each distinct contents block.
fn repeated_section_snapshots(
    path: &Path,
    name: &str,
) -> Vec<(String, u64, u64, String, u64, Vec<String>)> {
    let mut result: Vec<_> = readelf_ok(&["-SW"], path)
        .lines()
        .filter_map(|line| {
            let close = line.find(']')?;
            let fields: Vec<_> = line[close + 1..].split_whitespace().collect();
            if fields.first().copied() != Some(name) {
                return None;
            }
            let index = line[..close].trim().trim_start_matches('[').trim();
            let flags = fields[6];
            let flags = if flags.chars().all(|c| c.is_ascii_alphabetic()) {
                flags
            } else {
                ""
            };
            let bytes = section_hex_words(path, index);
            Some((
                fields[1].into(),
                u64::from_str_radix(fields[2], 16).unwrap(),
                u64::from_str_radix(fields[4], 16).unwrap(),
                flags.into(),
                fields.last().unwrap().parse().unwrap(),
                bytes,
            ))
        })
        .collect();
    result.sort();
    result
}

/// Compare a symbol's actual section identity, allowing unrelated section indices to differ.
fn script_symbol_snapshot(path: &Path, name: &str) -> (u64, String, String, String) {
    let symbols = readelf_ok(&["-sW"], path);
    let fields: Vec<_> = symbols
        .lines()
        .find(|line| line.split_whitespace().last() == Some(name))
        .unwrap()
        .split_whitespace()
        .collect();
    let section = if let Ok(index) = fields[6].parse::<usize>() {
        let sections = readelf_ok(&["-SW"], path);
        let names: Vec<_> = sections
            .lines()
            .filter_map(|line| {
                let close = line.find(']')?;
                let index = line[..close]
                    .trim()
                    .trim_start_matches('[')
                    .trim()
                    .parse::<usize>()
                    .ok()?;
                let name = line[close + 1..].split_whitespace().next()?;
                Some((index, name))
            })
            .collect();
        let section_name = names.iter().find(|&&(i, _)| i == index).unwrap().1;
        let description = ["begin1", "begin2"]
            .into_iter()
            .find(|name| {
                symbols.lines().any(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    fields.last().copied() == Some(*name)
                        && fields
                            .get(6)
                            .is_some_and(|field| field.parse::<usize>() == Ok(index))
                })
            })
            .unwrap_or("");
        format!("{section_name}:{description}")
    } else {
        fields[6].into()
    };
    (
        u64::from_str_radix(fields[1], 16).unwrap(),
        fields[4].into(),
        fields[5].into(),
        section,
    )
}

#[test]
fn repeated_live_output_descriptions_preserve_boundaries_and_symbol_sections() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    // Reverse input order ensures identities come from the script, not encounter order.
    let object = t.obj("repeated.s", ".text\n.global _start\n_start: ret\n.section .two,\"aw\"\n.global marker2\nmarker2: .byte 4,5\n.section .one,\"aw\"\n.global marker1\nmarker1: .byte 1,2,3\n", &[]);
    let common_object = t.obj("repeated-common.s", ".comm arena,5,4\n", &[]);
    for partial in [false, true] {
        for (kind1, kind2, address1, address2, common1, common2) in [
            ("", "", "", "", "", ""),
            ("", "", "0x9001", "0xa003", "", ""),
            ("(INFO)", "(INFO)", "0x9001", "0xa003", "", ""),
            ("(NOLOAD)", "", "", "", "", ""),
            ("", "(NOLOAD)", "", "", "", ""),
            ("(INFO)", "", "", "", "", ""),
            ("", "(INFO)", "", "", "", ""),
            ("", "", "", "", "*(COMMON)", ""),
            ("", "", "", "", "", "*(COMMON)"),
            ("", "", "", "", "BYTE(0xaa);", "BYTE(0xbb);"),
        ] {
            let script = write_file(
                &t,
                "repeated.ld",
                format!(
                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .storage {address1} {kind1} : {{ begin1 = .; *(.one) {common1} end1 = .; }} middle = ABSOLUTE(.); .storage {address2} {kind2} : {{ begin2 = .; *(.two) {common2} end2 = .; }} finish = ABSOLUTE(.); distance = end2 - begin2; /DISCARD/ : {{ *(.data .bss) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("repeated.out");
                let mut command = std::process::Command::new(&linker);
                if partial {
                    command.arg("-r");
                }
                command.arg("-T").arg(&script).arg(&object);
                if common1 == "*(COMMON)" || common2 == "*(COMMON)" {
                    command.arg(&common_object);
                }
                assert_success(&command.arg("-o").arg(&output).output().unwrap());
                let observed = (
                    repeated_section_snapshots(&output, ".storage"),
                    [
                        "begin1", "end1", "middle", "begin2", "end2", "finish", "distance",
                        "marker1", "marker2",
                    ]
                    .map(|name| script_symbol_snapshot(&output, name)),
                );
                assert_reference_snapshot(
                    &mut expected,
                    observed,
                    format_args!(
                        "{partial} {kind1} {kind2} {address1} {address2} {common1} {common2}"
                    ),
                );
            }
        }
    }
}

#[test]
fn repeated_descriptions_keep_relocation_targets_and_noload_routes_distinct() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj("repeated-relocs.s", ".text\n.global _start\n_start: ret\n.section .one,\"aw\"\n.global marker1\nmarker1: .quad marker2,alias2\n.section .two,\"aw\"\n.global marker2\nmarker2: .quad marker1\n", &[]);
    let script = write_file(
        &t,
        "repeated-relocs.ld",
        "SECTIONS { .text 0x8000 : { *(.text) } .storage : { begin1 = .; *(.one) end1 = .; } middle = ABSOLUTE(.); .storage : { begin2 = .; *(.two) alias2 = marker2; end2 = .; } finish = ABSOLUTE(.); named = ADDR(.storage); named_size = SIZEOF(.storage); named_load = LOADADDR(.storage); }",
    );
    for (partial, override_address) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("repeated-relocs.out");
            let mut command = std::process::Command::new(&linker);
            if override_address {
                command.arg("--section-start=.storage=0x9001");
            }
            if partial {
                command.arg("-r");
            }
            run_script(&mut command, &script, [&object].as_slice(), &output);
            let observed = (
                repeated_section_snapshots(&output, ".storage"),
                [
                    "marker1",
                    "marker2",
                    "alias2",
                    "named",
                    "named_size",
                    "named_load",
                ]
                .map(|name| script_symbol_snapshot(&output, name)),
            );
            if let Some(previous) = &expected {
                assert_eq!(&observed, previous);
            }
            expected = Some(observed);
            if partial {
                let final_output = t.path("repeated-relocs-final.out");
                assert_success(
                    &std::process::Command::new(ld)
                        .arg(&output)
                        .arg("-o")
                        .arg(&final_output)
                        .output()
                        .unwrap(),
                );
                assert_eq!(sym(&final_output, "alias2"), sym(&final_output, "marker2"));
                let bytes = contents(&final_output, ".storage");
                assert_eq!(
                    u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                    sym(&final_output, "marker2")
                );
                assert_eq!(
                    u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                    sym(&final_output, "alias2")
                );
                assert_eq!(
                    u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
                    sym(&final_output, "marker1")
                );
            }
        }
    }
    let undefined = t.obj("repeated-undefined.s", ".text\n.global _start\n_start: ret\n.section .one,\"aw\"\n.quad missing_one\n.section .two,\"aw\"\n.quad missing_two\n", &[]);
    for suppressed in ["one", "two"] {
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let script = write_file(
                &t,
                "repeated-undefined.ld",
                format!(
                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .storage {} : {{ *(.one) }} .storage {} : {{ *(.two) }} }}",
                    if suppressed == "one" { "(NOLOAD)" } else { "" },
                    if suppressed == "two" { "(NOLOAD)" } else { "" }
                ),
            );
            let result = std::process::Command::new(linker)
                .arg("-T")
                .arg(script)
                .arg(&undefined)
                .arg("-o")
                .arg(t.path("undefined.out"))
                .output()
                .unwrap();
            assert!(!result.status.success());
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(!error.contains(&format!("missing_{suppressed}")), "{error}");
            assert!(
                error.contains(if suppressed == "one" {
                    "missing_two"
                } else {
                    "missing_one"
                }),
                "{error}"
            );
        }
    }
}

#[test]
fn repeated_descriptions_preserve_load_addresses_and_declared_segments() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj("repeated-regions.s", ".text\n.global _start\n_start: ret\n.section .two,\"aw\"\n.byte 4,5\n.section .one,\"aw\"\n.byte 1,2,3\n", &[]);
    let script = write_file(
        &t,
        "repeated-regions.ld",
        "MEMORY { rom (rx) : ORIGIN = 0x8000, LENGTH = 0x1000 ram1 (rw) : ORIGIN = 0x9000, LENGTH = 0x1000 ram2 (rw) : ORIGIN = 0xa000, LENGTH = 0x1000 } PHDRS { code PT_LOAD FLAGS(5); first PT_LOAD FLAGS(4); second PT_LOAD FLAGS(6); } SECTIONS { .text : { *(.text) } >rom :code .storage : { begin1 = .; *(.one) end1 = .; } >ram1 AT>rom :first middle = ABSOLUTE(.); .storage : { begin2 = .; *(.two) end2 = .; } >ram2 AT>rom :second finish = ABSOLUTE(.); load1 = LOADADDR(.storage); }",
    );
    let mut expected = None;
    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
        let output = t.path("repeated-regions.out");
        assert_success(
            &std::process::Command::new(linker)
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&output)
                .output()
                .unwrap(),
        );
        let headers = readelf_ok(&["-lW"], &output);
        let segments: Vec<Vec<String>> = headers
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD "))
            .map(|line| line.split_whitespace().skip(2).map(str::to_owned).collect())
            .collect();
        let observed = (
            repeated_section_snapshots(&output, ".storage"),
            [
                "begin1", "end1", "middle", "begin2", "end2", "finish", "load1",
            ]
            .map(|name| script_symbol_snapshot(&output, name)),
            segments,
        );
        if let Some(previous) = &expected {
            assert_eq!(&observed, previous);
        }
        expected = Some(observed);
    }
}

#[test]
fn parallel_binning_preserves_repeated_output_description_identity() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let mut source = String::from(".text\n.global _start\n_start: ret\n");
    for family in ["two", "one"] {
        for index in 0..4096 {
            source.push_str(&format!(
                ".section .{family}.{index},\"aw\"\n.byte {}\n",
                index % 256
            ));
        }
    }
    let object = t.obj("parallel-repeated.s", &source, &[]);
    for insert in [false, true] {
        let script = write_file(
            &t,
            "parallel-repeated.ld",
            format!(
                "SECTIONS {{ {} .storage : {{ begin1 = .; *(.one.*) end1 = .; }} middle = ABSOLUTE(.); .storage : {{ begin2 = .; *(.two.*) end2 = .; }} finish = ABSOLUTE(.); }} {}",
                if insert {
                    ""
                } else {
                    ".text 0x8000 : { *(.text) }"
                },
                if insert { "INSERT AFTER .text;" } else { "" }
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("parallel-repeated.out");
            assert_success(
                &std::process::Command::new(linker)
                    .args(["-z", "noseparate-code"])
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .unwrap(),
            );
            let observed = (
                repeated_section_snapshots(&output, ".storage")
                    .into_iter()
                    .map(|(ty, _, size, flags, align, bytes)| (ty, size, flags, align, bytes))
                    .collect::<Vec<_>>(),
                [
                    sym(&output, "end1") - sym(&output, "begin1"),
                    sym(&output, "end2") - sym(&output, "begin2"),
                    sym(&output, "begin2") - sym(&output, "begin1"),
                    sym(&output, "middle") - sym(&output, "begin1"),
                    sym(&output, "finish") - sym(&output, "begin1"),
                ],
            );
            if let Some(previous) = &expected {
                assert_eq!(&observed, previous);
            }
            expected = Some(observed);
        }
    }
}

#[test]
fn repeated_array_descriptions_keep_their_runtime_section_type() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj("repeated-array.s", ".text\n.global _start\n_start: ret\n.section .one,\"aw\"\n.quad 1\n.section .two,\"aw\"\n.quad 2\n", &[]);
    for name in [".init_array", ".fini_array", ".preinit_array"] {
        for partial in [false, true] {
            let script = write_file(
                &t,
                "repeated-array.ld",
                format!(
                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {name} : {{ *(.one) }} {name} : {{ *(.two) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("repeated-array.out");
                let mut command = std::process::Command::new(linker);
                if partial {
                    command.arg("-r");
                }
                run_script(&mut command, &script, [&object].as_slice(), &output);
                let observed = repeated_section_snapshots(&output, name);
                if let Some(previous) = &expected {
                    assert_eq!(&observed, previous);
                }
                expected = Some(observed);
            }
        }
    }
}

#[test]
fn adjacent_nonallocated_sections_resume_the_counter_unless_a_command_commits_it() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "nonallocated-cursors.s",
        ".text\n.global _start\n_start: ret\n.section .debug_info\n.byte 1,2,3\n",
        &[],
    );
    for insert in [false, true] {
        for partial in [false, true]
            .into_iter()
            .filter(|partial| !insert || !partial)
        {
            for address in ["", "0x9001"] {
                for separator in [
                    "",
                    "after = ABSOLUTE(.);",
                    "constant = 5;",
                    "ASSERT(1, \"okay\")",
                    ". = .;",
                    "PROVIDE(unused = .);",
                    "/DISCARD/ : { *(.none) }",
                    ".empty : { *(.none) }",
                ] {
                    let script = write_file(
                        &t,
                        "nonallocated-cursors.ld",
                        format!(
                            "SECTIONS {{ {} .metadata {address} (INFO) : {{ begin = .; *(.debug_info) end = .; }} {separator} .tail (INFO) : {{ tail_start = .; BYTE(0xcc); }} finish = ABSOLUTE(.); /DISCARD/ : {{ *(.data .bss) }} }} {}",
                            if insert {
                                ""
                            } else {
                                ".text 0x401001 : { *(.text) }"
                            },
                            if insert { "INSERT AFTER .text;" } else { "" }
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("nonallocated-cursors.out");
                        let mut command = std::process::Command::new(linker);
                        if partial {
                            command.arg("-r");
                        }
                        if insert {
                            command.arg("--section-start=.text=0x401001");
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed = (
                            ["begin", "end", "tail_start", "finish"].map(|name| sym(&output, name)),
                            script_section_snapshot(&output, ".metadata"),
                            script_section_snapshot(&output, ".tail"),
                        );
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{insert} {partial} {address} {separator}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn empty_descriptions_evaluate_symbols_at_their_declared_address() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "empty-cursors.s",
        ".text\n.global _start\n_start: ret\n.section .zero,\"aw\"\n.balign 16\n",
        &[],
    );
    for partial in [false, true] {
        for address in ["", "0x9001", "ALIGN(32)"] {
            for alignment in ["", "ALIGN(8)"] {
                for inputs in ["", "*(.zero)"] {
                    let script = write_file(
                        &t,
                        "empty-cursors.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .empty {address} : {alignment} {{ {inputs} a = ABSOLUTE(.); b = ABSOLUTE(ADDR(.empty)); }} after = ABSOLUTE(.); .tail : {{ tail_start = ABSOLUTE(.); BYTE(0xcc); }} /DISCARD/ : {{ *(.data .bss .zero) }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("empty-cursors.out");
                        let mut command = std::process::Command::new(linker);
                        if partial {
                            command.arg("-r");
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed =
                            ["a", "b", "after", "tail_start"].map(|name| sym(&output, name));
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{partial} {address} {alignment} {inputs}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn partial_empty_descriptions_retain_relative_symbol_sections() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "empty-partial.s",
        ".text\n.global _start\n_start: ret\n",
        &[],
    );
    for body in ["a = .; b = 5;", "FILL(0x78); a = .; b = 5;"] {
        let script = write_file(
            &t,
            "empty-partial.ld",
            format!(
                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .empty 0x9001 : ALIGN(8) {{ {body} }} after = ABSOLUTE(.); /DISCARD/ : {{ *(.data .bss) }} }}"
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("empty-partial.out");
            assert_success(
                &std::process::Command::new(linker)
                    .arg("-r")
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .unwrap(),
            );
            let observed = (
                script_section_snapshot(&output, ".empty"),
                ["a", "b", "after"].map(|name| script_symbol_snapshot(&output, name)),
            );
            if let Some(previous) = &expected {
                assert_eq!(&observed, previous);
            }
            expected = Some(observed);
        }
    }
}

#[test]
fn noload_dynamic_sources_do_not_initialize_discarded_words() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let provider = t.obj("noload-provider.s", ".text\n.global external_function\n.type external_function,@function\nexternal_function: ret\n.data\n.global external_data,external_got\n.type external_data,@object\n.size external_data,8\nexternal_data: .quad 1\n.type external_got,@object\n.size external_got,8\nexternal_got: .quad 2\n", &[]);
    let library = t.path("noload-provider.so");
    assert_success(
        &std::process::Command::new(ld)
            .arg("-shared")
            .arg(&provider)
            .arg("-o")
            .arg(&library)
            .output()
            .unwrap(),
    );
    for scripted in [false, true] {
        for keep_absolute in [false, true] {
            for args in [
                &["-shared"][..],
                &["-shared", "-Bsymbolic"][..],
                &["-pie"][..],
                &["-pie", "-z", "pack-relative-relocs"][..],
            ] {
                let object = t.obj("noload-dynamic.s", &format!(".text\n.global _start,live\n_start:\nlive: ret\n.section .payload,\"awx\"\n.quad external_data,live\ncall external_function@PLT\nmov external_got@GOTPCREL(%rip),%rax\n.section .bss,\"aw\",@nobits\nbss_word: .zero 8\n.reloc bss_word,R_X86_64_64,external_data\nbss_relative: .zero 8\n.reloc bss_relative,R_X86_64_64,live\n.section .kept,\"aw\"\n{}\n", if keep_absolute { ".quad external_data,live" } else { "" }), &[]);

                let script = write_file(
                    &t,
                    "noload-dynamic.ld",
                    "SECTIONS { . = SIZEOF_HEADERS; .text : { *(.text) } .storage : { *(.kept) } .storage (NOLOAD) : { *(.payload) } }",
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("noload-dynamic.out");
                    let mut command = std::process::Command::new(linker);
                    command.args(args);
                    if scripted {
                        command.arg("-T").arg(&script);
                    }
                    assert_success(
                        &command
                            .arg(&object)
                            .arg(&library)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let relocations = readelf_ok(&["-rW"], &output);
                    let mut active: Vec<_> = relocations
                        .lines()
                        .filter_map(|line| {
                            let fields: Vec<_> = line.split_whitespace().collect();
                            let kind = *fields.get(2)?;
                            (kind.starts_with("R_") && !kind.ends_with("_NONE")).then(|| {
                                (
                                    kind.to_owned(),
                                    if fields.len() >= 6 {
                                        fields[4].to_owned()
                                    } else {
                                        String::new()
                                    },
                                )
                            })
                        })
                        .collect();
                    active.sort();
                    let dynamic_symbols = readelf_ok(&["--dyn-syms", "-W"], &output);
                    let mut imports: Vec<_> = dynamic_symbols
                        .lines()
                        .filter_map(|line| {
                            let fields: Vec<_> = line.split_whitespace().collect();
                            (fields.get(6) == Some(&"UND") && fields.len() == 8)
                                .then(|| fields[7].to_owned())
                        })
                        .collect();
                    imports.sort();
                    let observed = (active, imports);
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{scripted} {keep_absolute} {args:?}\n{relocations}"),
                    );
                }
            }
        }
    }
}

#[test]
fn insert_addresses_are_validated_after_input_allocation_is_known() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "insert-natural-metadata.s",
        ".text\n.global _start\n_start: ret\n.section .debug_info\n.byte 1,2,3\n",
        &[],
    );
    for address in ["0x9001", "0xa003"] {
        let script = write_file(
            &t,
            "insert-natural-metadata.ld",
            format!(
                "SECTIONS {{ .metadata {address} : {{ begin = .; *(.debug_info) end = .; }} after = ABSOLUTE(.); }} INSERT AFTER .text;"
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("insert-natural-metadata.out");
            assert_success(
                &std::process::Command::new(linker)
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .unwrap(),
            );
            let observed = (
                script_section_snapshot(&output, ".metadata"),
                ["begin", "end", "after"].map(|name| sym(&output, name)),
            );
            if let Some(previous) = &expected {
                assert_eq!(&observed, previous);
            }
            expected = Some(observed);
        }
    }
    let script = write_file(
        &t,
        "insert-allocated-address.ld",
        "SECTIONS { .payload 0x9001 : { *(.text) } } INSERT AFTER .data;",
    );
    let result = std::process::Command::new(bald_test_support_base::bald_executable())
        .arg("-T")
        .arg(&script)
        .arg(&object)
        .arg("-o")
        .arg(t.path("insert-allocated.out"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("INSERT script cannot give"));
}

#[test]
fn file_selected_common_preserves_ownership_and_each_script_position() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let a = t.obj(
        "common-owner-a.s",
        ".text\n.global _start\n_start: ret\n.comm aa,3,1\n.comm merged,4,4\n",
        &[],
    );
    let b = t.obj(
        "common-owner-b.s",
        ".comm bb,5,8\n.comm merged,16,16\n",
        &[],
    );
    for body in [
        ".a : { *common-owner-a.o(COMMON) } .b : { *common-owner-b.o(COMMON) }",
        ".a : { EXCLUDE_FILE(*common-owner-b.o) *(COMMON) } .b : { *(COMMON) }",
        ".a : { first = .; *common-owner-a.o(COMMON) middle = .; *common-owner-b.o(COMMON) last = .; }",
        ".a : { BYTE(1); *common-owner-a.o(COMMON) BYTE(2); *common-owner-b.o(COMMON) BYTE(3); }",
        ".a : { *common-owner-a.o(COMMON) } .a : { *common-owner-b.o(COMMON) }",
        "/DISCARD/ : { *common-owner-a.o(COMMON) } .b : { *(COMMON) }",
        ".a : { INPUT_SECTION_FLAGS(SHF_WRITE) *common-owner-a.o(COMMON) } .b : { *(COMMON) }",
        ".a : { *common-owner-a.o(COMMON) }",
        ".a : { first = .; *common-owner-a.o(COMMON) last = .; BYTE(2); }",
        ".a : SUBALIGN(1) { BYTE(1); *common-owner-a.o(COMMON) BYTE(2); *common-owner-b.o(COMMON) BYTE(3); }",
        ".a : SUBALIGN(8) { BYTE(1); *common-owner-a.o(COMMON) BYTE(2); *common-owner-b.o(COMMON) BYTE(3); }",
        ".a : SUBALIGN(32) { BYTE(1); *common-owner-a.o(COMMON) BYTE(2); *common-owner-b.o(COMMON) BYTE(3); }",
        ".a (NOLOAD) : { BYTE(1); *common-owner-a.o(COMMON) } .b : { *common-owner-b.o(COMMON) }",
        ".a (INFO) : { *common-owner-a.o(COMMON) } .b : { *common-owner-b.o(COMMON) }",
        ".a : ONLY_IF_RW { *common-owner-a.o(COMMON) } .b : ONLY_IF_RW { *common-owner-b.o(COMMON) } .fallback : { *(COMMON) }",
        ".a : ONLY_IF_RW { *common-owner-a.o(COMMON) } .b : ONLY_IF_RO { *common-owner-b.o(COMMON) } .fallback : { *(COMMON) }",
        ".a : ONLY_IF_RW { INPUT_SECTION_FLAGS(SHF_WRITE) *common-owner-a.o(COMMON) } .b : ONLY_IF_RW { *common-owner-b.o(COMMON) } .fallback : { *(COMMON) }",
        ".a 0x8003 : { *common-owner-a.o(COMMON) }",
    ] {
        for args in [
            &[][..],
            &["-r", "-d"][..],
            &["--sort-common=ascending"][..],
            &["--sort-common=descending"][..],
        ] {
            for inputs in [[&a, &b], [&b, &a]] {
                let script = write_file(
                    &t,
                    "selected-common.ld",
                    format!(
                        "SECTIONS {{ /DISCARD/ : {{ *(.data .bss) }} .text 0x8000 : {{ *(.text) }} {body} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("selected-common.out");
                    assert_success(
                        &std::process::Command::new(linker)
                            .args(args)
                            .arg("-T")
                            .arg(&script)
                            .args(inputs)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let mut sections: Vec<_> = section_table(&output)
                        .into_iter()
                        .filter(|s| [".a", ".b", ".bss", ".fallback"].contains(&s.0.as_str()))
                        .collect();
                    sections.sort();
                    let observed = (
                        sections,
                        ["aa", "bb", "merged", "first", "middle", "last"]
                            .map(|name| symbol_value(&output, name)),
                    );
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{body} {args:?} {inputs:?}"),
                    );
                }
            }
        }
    }
}

#[test]
fn equal_size_common_owners_keep_the_first_input_declaration() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for (a_size, a_align, b_size, b_align) in
        [(8, 4, 8, 16), (4, 16, 8, 1), (8, 4, 8, 4), (0, 1, 0, 16)]
    {
        let a = t.obj(
            "tie-common-a.s",
            &format!(".text\n.global _start\n_start: ret\n.comm merged,{a_size},{a_align}\n"),
            &[],
        );
        let b = t.obj(
            "tie-common-b.s",
            &format!(".comm merged,{b_size},{b_align}\n"),
            &[],
        );
        for body in [
            ".a : { *tie-common-a.o(COMMON) } .b : { *tie-common-b.o(COMMON) }",
            "/DISCARD/ : { *tie-common-a.o(COMMON) } .b : { *(COMMON) }",
        ] {
            for inputs in [[&a, &b], [&b, &a]] {
                let script = write_file(
                    &t,
                    "tie-common.ld",
                    format!(
                        "SECTIONS {{ /DISCARD/ : {{ *(.data .bss) }} .text 0x8000 : {{ *(.text) }} {body} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("tie-common.out");
                    assert_success(
                        &std::process::Command::new(linker)
                            .arg("-T")
                            .arg(&script)
                            .args(inputs)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let mut sections: Vec<_> = section_table(&output)
                        .into_iter()
                        .filter(|s| [".a", ".b"].contains(&s.0.as_str()))
                        .collect();
                    sections.sort();
                    let observed = (sections, symbol_value(&output, "merged"));
                    if let Some(previous) = &expected {
                        assert_eq!(
                            &observed,
                            previous,
                            "{body} {:?} {inputs:?}",
                            (a_size, a_align, b_size, b_align)
                        );
                    }
                    expected = Some(observed);
                }
            }
        }
    }
}

#[test]
fn file_selected_common_survives_gc_and_relocation_rewriting() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let a = t.obj("live-common-a.s", ".text\n.global _start\n_start:\nmovb $2,aa(%rip)\nmovb $3,bb(%rip)\nmovb $35,merged(%rip)\nmovzbl payload(%rip),%edi\nmovzbl aa(%rip),%eax\nadd %eax,%edi\nmovzbl bb(%rip),%eax\nadd %eax,%edi\nmovzbl merged(%rip),%eax\nadd %eax,%edi\nmov $60,%eax\nsyscall\n.comm aa,3,1\n.comm merged,4,4\n.section .payload,\"aw\"\npayload: .byte 2\n", &[]);
    let b = t.obj("live-common-b.s", ".comm bb,5,8\n.comm merged,16,16\n", &[]);
    let script = write_file(
        &t,
        "live-common.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .a : { *live-common-a.o(.payload COMMON) } .b : { *live-common-b.o(COMMON) } }",
    );
    for args in [&[][..], &["--gc-sections"][..], &["-r", "-d"][..]] {
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("live-common.out");
            assert_success(
                &std::process::Command::new(linker)
                    .args(["-e", "_start"])
                    .args(args)
                    .arg("-T")
                    .arg(&script)
                    .arg(&a)
                    .arg(&b)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .unwrap(),
            );
            let observed = ["aa", "bb", "merged"].map(|name| sym(&output, name));
            if let Some(previous) = expected {
                assert_eq!(observed, previous, "{args:?}");
            }
            expected = Some(observed);
            if args.contains(&"-r") {
                let final_output = t.path("live-common-final.out");
                assert_success(
                    &std::process::Command::new(ld)
                        .arg(&output)
                        .arg("-o")
                        .arg(&final_output)
                        .output()
                        .unwrap(),
                );
                std::fs::rename(final_output, &output).unwrap();
            }
            assert_eq!(
                std::process::Command::new(&output).status().unwrap().code(),
                Some(42)
            );
        }
    }
}

#[test]
fn outer_exclude_file_prefix_applies_to_the_following_input_spec() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let a = t.obj("excluded-a.s", ".text\n.global _start\n_start: ret\n.section .payload,\"aw\"\n.global payload_a\npayload_a: .byte 1\n", &[]);
    let b = t.obj(
        "excluded-b.s",
        ".section .payload,\"aw\"\n.global payload_b\npayload_b: .byte 2\n",
        &[],
    );
    for input in [
        "EXCLUDE_FILE(*excluded-b.o) *(.payload)",
        "KEEP(EXCLUDE_FILE(*excluded-b.o) *(.payload))",
        "*(EXCLUDE_FILE(*excluded-b.o) .payload)",
    ] {
        for args in [&[][..], &["-r"][..]] {
            let script = write_file(
                &t,
                "excluded.ld",
                format!(
                    "SECTIONS {{ /DISCARD/ : {{ *(.data .bss) }} .text 0x8000 : {{ *(.text) }} .a : {{ {input} }} .b : {{ *(.payload) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("excluded.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .args(args)
                        .arg("-T")
                        .arg(&script)
                        .arg(&a)
                        .arg(&b)
                        .arg("-o")
                        .arg(&output)
                        .output()
                        .unwrap(),
                );
                let observed = (
                    contents(&output, ".a"),
                    contents(&output, ".b"),
                    ["payload_a", "payload_b"].map(|name| sym(&output, name)),
                );
                assert_reference_snapshot(
                    &mut expected,
                    observed,
                    format_args!("{input} {args:?}"),
                );
            }
        }
    }
}

#[test]
fn partial_subalign_retains_natural_section_header_alignment() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for source in [
        ".section .payload,\"aw\"\n.balign 16\n.global datum\ndatum: .quad 1,2\n",
        ".section .payload,\"aw\",@nobits\n.balign 16\n.global datum\ndatum: .zero 16\n",
        ".comm datum,16,16\n",
    ] {
        let object = t.obj(
            "subalign-kind.s",
            &format!(".text\n.global _start\n_start: ret\n{source}"),
            &[],
        );
        for alignment in [8, 32, 64] {
            for args in [&[][..], &["-r", "-d"][..], &["-r"][..]] {
                let script = write_file(
                    &t,
                    "subalign-kind.ld",
                    format!(
                        "SECTIONS {{ /DISCARD/ : {{ *(.data .bss) }} .text 0x8000 : {{ *(.text) }} .a : SUBALIGN({alignment}) {{ BYTE(1); *(.payload COMMON) BYTE(2); }} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("subalign-kind.out");
                    assert_success(
                        &std::process::Command::new(linker)
                            .args(args)
                            .arg("-T")
                            .arg(&script)
                            .arg(&object)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let headers = readelf_ok(&["-SW"], &output);
                    let header: Vec<_> = headers
                        .lines()
                        .filter_map(|line| {
                            line.split_once(']')
                                .map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>())
                        })
                        .find(|fields| fields.first() == Some(&".a"))
                        .unwrap();
                    let observed = (
                        section_table(&output)
                            .into_iter()
                            .find(|s| s.0 == ".a")
                            .unwrap(),
                        header[9].to_owned(),
                        sym(&output, "datum"),
                        contents(&output, ".a"),
                    );
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{source} {alignment} {args:?}"),
                    );
                }
            }
        }
    }
}

#[test]
fn parallel_binning_keeps_file_selected_common_and_fallback_groups_distinct() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut source =
        ".text\n.global _start\n_start: ret\n.comm aa,3,1\n.comm merged,4,4\n".to_owned();
    for index in 0..8193 {
        source.push_str(&format!(".section .padding{index:05},\"aw\"\n.byte 1\n"));
    }
    let a = t.obj("parallel-common-a.s", &source, &[]);
    let b = t.obj(
        "parallel-common-b.s",
        ".comm bb,5,8\n.comm merged,16,16\n",
        &[],
    );
    for body in [
        ".a : { *parallel-common-a.o(COMMON) } .a : { *parallel-common-b.o(COMMON) }",
        ".a : { first = .; *parallel-common-a.o(COMMON) last = .; BYTE(2); }",
    ] {
        for args in [&[][..], &["-r", "-d"][..]] {
            let script = write_file(
                &t,
                "parallel-common.ld",
                format!(
                    "SECTIONS {{ /DISCARD/ : {{ *(.data .bss) }} .text 0x8000 : {{ *(.text) }} {body} .padding : {{ *(.padding*) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("parallel-common.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .args(args)
                        .arg("-T")
                        .arg(&script)
                        .arg(&a)
                        .arg(&b)
                        .arg("-o")
                        .arg(&output)
                        .output()
                        .unwrap(),
                );
                let mut sections: Vec<_> = section_table(&output)
                    .into_iter()
                    .filter(|s| [".a", ".padding"].contains(&s.0.as_str()))
                    .collect();
                sections.sort();
                let observed = (
                    sections,
                    ["aa", "bb", "merged", "first", "last"].map(|name| symbol_value(&output, name)),
                );
                assert_reference_snapshot(&mut expected, observed, format_args!("{body} {args:?}"));
            }
        }
    }
}

#[test]
fn common_file_selectors_match_archive_member_owners() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let a = t.obj(
        "archive-common-a.s",
        ".comm aa,3,1\n.comm merged,4,4\n",
        &[],
    );
    let b = t.obj(
        "archive-common-b.s",
        ".comm bb,5,8\n.comm merged,16,16\n",
        &[],
    );
    let start = t.obj(
        "archive-common-start.s",
        ".text\n.global _start\n_start: ret\n.data\n.quad aa,bb,merged\n",
        &[],
    );
    let archive = t.path("lib-common.a");
    assert_success(
        &std::process::Command::new("ar")
            .arg("rcs")
            .arg(&archive)
            .arg(&a)
            .arg(&b)
            .output()
            .unwrap(),
    );
    for body in [
        ".a : { *archive-common-a.o(COMMON) } .b : { *archive-common-b.o(COMMON) }",
        ".a : { EXCLUDE_FILE(*archive-common-a.o) *(COMMON) } .b : { *(COMMON) }",
    ] {
        let script = write_file(
            &t,
            "archive-common.ld",
            format!("SECTIONS {{ .text 0x8000 : {{ *(.text) }} .data : {{ *(.data) }} {body} }}"),
        );
        for whole in [false, true] {
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("archive-common.out");
                let mut command = std::process::Command::new(linker);
                command.arg("-T").arg(&script).arg(&start);
                if whole {
                    command.arg("--whole-archive");
                }
                command.arg(&archive);
                if whole {
                    command.arg("--no-whole-archive");
                }
                assert_success(&command.arg("-o").arg(&output).output().unwrap());
                let observed = (
                    section_table(&output)
                        .into_iter()
                        .filter(|s| [".a", ".b"].contains(&s.0.as_str()))
                        .collect::<Vec<_>>(),
                    ["aa", "bb", "merged"].map(|name| sym(&output, name)),
                    contents(&output, ".data"),
                );
                assert_reference_snapshot(&mut expected, observed, format_args!("{body} {whole}"));
            }
        }
    }
}

#[test]
fn bare_file_specs_route_their_common_symbols() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let start = t.obj(
        "bare-common-start.s",
        ".text\n.global _start\n_start: ret\n",
        &[],
    );
    let a = t.obj("bare-common-a.s", ".comm aa,3,1\n.comm merged,4,4\n", &[]);
    let b = t.obj("bare-common-b.s", ".comm bb,5,8\n.comm merged,16,16\n", &[]);
    for body in [
        ".a : { *bare-common-a.o } .b : { *bare-common-b.o }",
        ".a : { *bare-common-a.o(*) } .b : { *bare-common-b.o(*) }",
    ] {
        for args in [&[][..], &["-r", "-d"][..]] {
            for owners in [[&a, &b], [&b, &a]] {
                let script = write_file(
                    &t,
                    "bare-common.ld",
                    format!(
                        "SECTIONS {{ /DISCARD/ : {{ *bare-common-a.o(.text .data .bss) *bare-common-b.o(.text .data .bss) }} .text 0x8000 : {{ *(.text) }} {body} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("bare-common.out");
                    assert_success(
                        &std::process::Command::new(linker)
                            .args(args)
                            .arg("-T")
                            .arg(&script)
                            .arg(&start)
                            .args(owners)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let mut sections: Vec<_> = section_table(&output)
                        .into_iter()
                        .filter(|s| [".a", ".b"].contains(&s.0.as_str()))
                        .collect();
                    sections.sort();
                    let observed = (
                        sections,
                        ["aa", "bb", "merged"].map(|name| sym(&output, name)),
                    );
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{body} {args:?} {owners:?}"),
                    );
                }
            }
        }
    }
}

fn rejected_symbol_view(
    image: &Path,
    name: &str,
    dynamic: bool,
) -> Option<(u64, String, String, String)> {
    let table = readelf_ok(
        if dynamic {
            &["--dyn-syms", "-W"]
        } else {
            &["-sW"]
        },
        image,
    );
    let fields: Vec<_> = table
        .lines()
        .find(|line| line.split_whitespace().last() == Some(name))?
        .split_whitespace()
        .collect();
    Some((
        u64::from_str_radix(fields[1], 16).unwrap(),
        fields[4].into(),
        fields[5].into(),
        match fields[6] {
            "UND" | "ABS" => fields[6].into(),
            _ => "section".into(),
        },
    ))
}

#[test]
fn rejected_constraints_evaluate_body_assignments_and_temporary_counters() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.obj("rejected-symbols.s", ".text\n.global _start\n_start: ret\n.data\n.global existing\nexisting: .byte 2\n.quad supplied\n.weak weak_symbol\n.quad weak_symbol\n.section .rodata,\"a\"\n.byte 1\n", &[]);
    for (constraint, input) in [("ONLY_IF_RO", ".data"), ("ONLY_IF_RW", ".rodata")] {
        for body in [
            "a = .; b = 7; c = ABSOLUTE(.); HIDDEN(h = 9); PROVIDE(unused = missing); PROVIDE(supplied = 17); weak_symbol = 18;",
            "supplied = 17; weak_symbol = 18; existing = ABSOLUTE(23); a = existing;",
            "supplied = 17; weak_symbol = 18; existing = 7; a = existing; c = ABSOLUTE(existing);",
            "supplied = 17; weak_symbol = 18; existing = existing; a = existing;",
            "supplied = 17; weak_symbol = 18; existing = ADDR(.text); a = existing;",
            "HIDDEN(supplied = 17); weak_symbol = 18; HIDDEN(h = ABSOLUTE(9));",
            "supplied = 17; weak_symbol = 18; BYTE(1); QUAD(0); a = .; c = ABSOLUTE(.);",
            "PROVIDE(supplied = ABSOLUTE(17)); PROVIDE(weak_symbol = 18);",
        ] {
            for args in [&[][..], &["-r"][..], &["--emit-relocs"][..]] {
                let script = write_file(
                    &t,
                    "rejected-symbols.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .rejected 0x9000 : {constraint} {{ *({input}) {body} }} after = ABSOLUTE(.); .rodata : {{ *(.rodata) }} .data : {{ *(.data) }} }}"
                    ),
                );
                let mut previous = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let out = t.path("rejected-symbols.out");
                    assert_success(
                        &std::process::Command::new(linker)
                            .args(args)
                            .arg("-T")
                            .arg(&script)
                            .arg(&object)
                            .arg("-o")
                            .arg(&out)
                            .output()
                            .unwrap(),
                    );
                    let symbols = [
                        "a",
                        "b",
                        "c",
                        "h",
                        "unused",
                        "supplied",
                        "weak_symbol",
                        "existing",
                        "after",
                    ]
                    .map(|n| rejected_symbol_view(&out, n, false));
                    assert!(!section_table(&out).iter().any(|s| s.0 == ".rejected"));
                    let bytes = (!args.contains(&"-r")).then(|| contents(&out, ".data"));
                    if let Some(expected) = &previous {
                        assert_eq!(
                            &(symbols.clone(), bytes.clone()),
                            expected,
                            "{constraint} {body} {args:?}"
                        );
                    }
                    previous = Some((symbols, bytes));
                }
            }
        }
    }
}

#[test]
fn rejected_constraints_reject_dot_assignments_and_evaluate_data_expressions() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.obj("rejected-errors.s", OBJECT, &[]);
    for (constraint, input) in [("ONLY_IF_RO", ".data"), ("ONLY_IF_RW", ".rodata")] {
        for body in [
            ". = .;",
            ". += 0;",
            ". += 5;",
            ". = ABSOLUTE(.);",
            "BYTE(missing);",
        ] {
            for args in [&[][..], &["-r"][..], &["-shared"][..]] {
                let script = write_file(
                    &t,
                    "rejected-errors.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .rejected : {constraint} {{ *({input}) {body} }} .rodata : {{ *(.rodata) }} .data : {{ *(.data) }} }}"
                    ),
                );
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = std::process::Command::new(linker)
                        .args(args)
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(t.path("rejected-errors.out"))
                        .output()
                        .unwrap();
                    assert!(!output.status.success(), "{constraint} {body} {args:?}");
                    let diagnostic = String::from_utf8_lossy(&output.stderr);
                    assert!(
                        diagnostic.contains(if body.contains("missing") {
                            "undefined symbol"
                        } else {
                            "invalid assignment to location counter"
                        }),
                        "{diagnostic}"
                    );
                }
            }
        }
    }
}

#[test]
fn rejected_constraints_keep_existing_dynamic_exports_and_bindings() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.obj("rejected-dynamic.s", ".text\n.global _start\n_start: ret\n.data\n.global existing\nexisting: .byte 2\n.quad supplied\n.weak weak_symbol\n.quad weak_symbol\n", &[]);
    for body in [
        "a = 7; supplied = 17; weak_symbol = 18; existing = 23;",
        "a = ABSOLUTE(7); supplied = ABSOLUTE(17); weak_symbol = ABSOLUTE(18); existing = ABSOLUTE(23);",
        "a = ADDR(.text); supplied = ADDR(.text); weak_symbol = ADDR(.text); existing = ADDR(.text);",
        "HIDDEN(a = ABSOLUTE(7)); HIDDEN(supplied = 17); weak_symbol = 18; existing = 23;",
        "a = 7; supplied = 1 ? 17 : ABSOLUTE(4); weak_symbol = 18; existing = 23;",
        "a = 7; supplied = 0 ? 17 : ABSOLUTE(4); weak_symbol = ABSOLUTE(18); existing = 23;",
    ] {
        for opts in [&["-shared"][..], &["-shared", "-Bsymbolic"][..]] {
            let script = write_file(
                &t,
                "rejected-dynamic.ld",
                format!(
                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .rejected : ONLY_IF_RO {{ *(.data) {body} }} .data : {{ *(.data) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let out = t.path("rejected-dynamic.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .args(opts)
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&out)
                        .output()
                        .unwrap(),
                );
                let observed = ["a", "supplied", "weak_symbol", "existing"].map(|n| {
                    (
                        rejected_symbol_view(&out, n, true),
                        rejected_symbol_view(&out, n, false),
                    )
                });
                let mut relocations: Vec<_> = readelf_ok(&["-rW"], &out)
                    .lines()
                    .filter_map(|line| {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        if fields.get(2) == Some(&"R_X86_64_64") {
                            Some((fields[2].to_owned(), fields[4].to_owned()))
                        } else if fields.get(2) == Some(&"R_X86_64_RELATIVE") {
                            Some((fields[2].to_owned(), fields.last().unwrap().to_string()))
                        } else {
                            None
                        }
                    })
                    .collect();
                relocations.sort();
                let observed = (observed, relocations);
                assert_reference_snapshot(&mut expected, observed, format_args!("{body} {opts:?}"));
            }
        }
    }
}

#[test]
fn rejected_temporary_counters_resume_before_outputs_and_outer_dot_assignments() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.obj("rejected-counters.s", OBJECT, &[]);
    for data in ["BYTE(1);", "SHORT(2);", "QUAD(3);"] {
        for between in [
            "",
            "after = ABSOLUTE(.);",
            ". += 5;",
            "after = ABSOLUTE(.); . += 5;",
        ] {
            for opts in [&[][..], &["-r"][..]] {
                let script = write_file(
                    &t,
                    "rejected-counters.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .rejected 0x9000 : ONLY_IF_RO {{ *(.data) {data} a = .; }} {between} .data : {{ start = ABSOLUTE(.); *(.data) }} .rodata : {{ *(.rodata) }} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let out = t.path("rejected-counters.out");
                    assert_success(
                        &std::process::Command::new(linker)
                            .args(opts)
                            .arg("-T")
                            .arg(&script)
                            .arg(&object)
                            .arg("-o")
                            .arg(&out)
                            .output()
                            .unwrap(),
                    );
                    let observed =
                        ["a", "after", "start"].map(|n| rejected_symbol_view(&out, n, false));
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{data} {between} {opts:?}"),
                    );
                }
            }
        }
    }
}

#[test]
fn rejected_self_aliases_converge_when_gc_collects_the_original_definition() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.obj(
        "rejected-self.s",
        ".text\n.global _start\n_start: ret\n.data\n.global existing\nexisting: .byte 2\n",
        &[],
    );
    for expression in ["existing", "existing + 4"] {
        for opts in [&[][..], &["--gc-sections"][..]] {
            let script = write_file(
                &t,
                "rejected-self.ld",
                format!(
                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .rejected : ONLY_IF_RO {{ *(.data) existing = {expression}; a = existing; }} .data : {{ *(.data) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let out = t.path("rejected-self.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .args(opts)
                        .args(["-e", "_start"])
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&out)
                        .output()
                        .unwrap(),
                );
                let observed = ["a", "existing"].map(|n| rejected_symbol_view(&out, n, false));
                assert_reference_snapshot(
                    &mut expected,
                    observed,
                    format_args!("{expression} {opts:?}"),
                );
            }
        }
    }
}

fn synthetic_header(path: &Path, name: &str) -> (String, u64, String, u64) {
    let headers = readelf_ok(&["-SW"], path);
    let line = headers
        .lines()
        .find(|line| line.split_whitespace().any(|word| word == name))
        .unwrap_or_else(|| panic!("missing {name}: {headers}"));
    let fields: Vec<_> = line[line.find(']').unwrap() + 1..]
        .split_whitespace()
        .collect();
    let flags = fields[6];
    (
        fields[1].into(),
        u64::from_str_radix(fields[4], 16).unwrap(),
        if flags.chars().all(|c| c.is_ascii_alphabetic()) {
            flags.into()
        } else {
            String::new()
        },
        fields.last().unwrap().parse().unwrap(),
    )
}

#[test]
fn file_selected_linker_storage_belongs_to_the_first_regular_input() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let a = t.obj(
        "linker-owner-a.s",
        ".text\n.global _start\n_start: mov foo@GOTPCREL(%rip), %rax\nret\n",
        &["-Wa,-mrelax-relocations=no"],
    );
    let b = t.obj(
        "linker-owner-b.s",
        ".data\n.global foo\nfoo: .quad 42\n",
        &[],
    );
    for reversed in [false, true] {
        for symbolic in [false, true] {
            for selector in [
                "*linker-owner-a.o(.got)",
                "*linker-owner-b.o(.got)",
                "*(.got)",
                "*(EXCLUDE_FILE(*linker-owner-a.o) .got)",
                "*(EXCLUDE_FILE(*linker-owner-b.o) .got)",
                "KEEP(*linker-owner-a.o(.got))",
                "EXCLUDE_FILE(*linker-owner-a.o) *(.got)",
                "*linker-owner-?.o(.got)",
            ] {
                let script = write_file(
                    &t,
                    "synthetic-owner.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {{ begin = .; {selector} end = .; LONG(0x12345678) tail = .; }} .data : {{ *(.data) }} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("synthetic-owner.out");
                    let mut command = std::process::Command::new(linker);
                    command.arg("-shared");
                    if symbolic {
                        command.arg("-Bsymbolic");
                    }
                    let inputs = if reversed { [&b, &a] } else { [&a, &b] };
                    run_script(&mut command, &script, &inputs, &output);
                    let observed = (
                        sym(&output, "end") - sym(&output, "begin"),
                        sym(&output, "tail") - sym(&output, "end"),
                        synthetic_header(&output, ".host"),
                    );
                    let bytes = contents(&output, ".host");
                    assert_eq!(&bytes[bytes.len() - 4..], &0x12345678u32.to_le_bytes());
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{reversed} {symbolic} {selector}"),
                    );
                }
            }
        }
    }
}

#[test]
fn synthetic_inputs_participate_in_output_constraints() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "synthetic-constraints.s",
            ".text\n.global _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for mode in ["static", "shared", "partial"] {
            for name in [
                ".got",
                ".got.plt",
                ".igot.plt",
                ".iplt",
                ".plt",
                ".dynsym",
                ".dynstr",
                ".dynamic",
                ".note.gnu.build-id",
            ] {
                for writable in [false, true] {
                    let constraint = if writable { "ONLY_IF_RW" } else { "ONLY_IF_RO" };
                    let script = write_file(
                        &t,
                        "synthetic-constraints.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {constraint} {{ *synthetic-constraints.o({name}) LONG(0x12345678) }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("synthetic-constraints.out");
                        let mut command = std::process::Command::new(linker);
                        // Compare constraints with the same synthetic tables,
                        // independent of the system linker's hash default.
                        command.arg("--hash-style=both");
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        if mode == "shared" {
                            command.arg("-shared");
                        }
                        if mode == "partial" {
                            command.arg("-r");
                        }
                        if name == ".note.gnu.build-id" {
                            command.arg("--build-id=sha1");
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let present = section_table(&output).iter().any(|(n, _, _)| n == ".host");
                        let observed = present.then(|| synthetic_header(&output, ".host"));
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("elf32={elf32} {mode} {name} {constraint}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn empty_backend_inputs_keep_permissions_alignment_and_do_not_pad_data() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "empty-backend.s",
            ".text\n.global _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for shared in [false, true] {
            for name in [".got", ".plt", ".igot.plt", ".iplt"] {
                for prefix in ["", "BYTE(0x11)"] {
                    let script = write_file(
                        &t,
                        "empty-backend.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {{ {prefix} begin = .; *empty-backend.o({name}) end = .; LONG(0x12345678) }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("empty-backend.out");
                        let mut command = std::process::Command::new(linker);
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        if shared {
                            command.arg("-shared");
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed = (
                            synthetic_header(&output, ".host"),
                            sym(&output, "end") - sym(&output, "begin"),
                            contents(&output, ".host"),
                        );
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("elf32={elf32} shared={shared} {name} {prefix}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn build_id_notes_take_the_type_of_the_first_input_or_data_command() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "synthetic-note.s",
        ".text\n.global _start\n_start: ret\n",
        &[],
    );
    for shared in [false, true] {
        for prefix in [
            "",
            "begin = .;",
            "LONG(0x11223344)",
            "begin = .; LONG(0x11223344)",
        ] {
            for suffix in ["", "LONG(0x55667788)"] {
                let script = write_file(
                    &t,
                    "synthetic-note.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {{ {prefix} *synthetic-note.o(.note.gnu.build-id) {suffix} }} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("synthetic-note.out");
                    let mut command = std::process::Command::new(linker);
                    if shared {
                        command.arg("-shared");
                    }
                    assert_success(
                        &command
                            .arg("--build-id=sha1")
                            .arg("-T")
                            .arg(&script)
                            .arg(&object)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let observed = synthetic_header(&output, ".host");
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{shared} {prefix} {suffix}"),
                    );
                }
            }
        }
    }
}

#[test]
fn script_selected_got_plt_keeps_reserved_loader_words_without_call_entries() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let a = t.obj(
            "reserved-got-a.s",
            if elf32 {
                ".text\n.global _start\n_start: mov foo@GOT(%ebx), %eax\nret\n"
            } else {
                ".text\n.global _start\n_start: mov foo@GOTPCREL(%rip), %rax\nret\n"
            },
            if elf32 {
                &["-m32", "-Wa,-mrelax-relocations=no"]
            } else {
                &["-Wa,-mrelax-relocations=no"]
            },
        );
        let b = t.obj(
            "reserved-got-b.s",
            ".data\n.global foo\nfoo: .quad 42\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for reversed in [false, true] {
            for selector in [
                "*(.got.plt)",
                "*reserved-got-a.o(.got.plt)",
                "*reserved-got-b.o(.got.plt)",
            ] {
                for prefix in ["", "BYTE(0x11)"] {
                    let script = write_file(
                        &t,
                        "reserved-got.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {{ {prefix} begin = .; {selector} end = .; LONG(0x12345678) }} .data : {{ *(.data) }} table = _GLOBAL_OFFSET_TABLE_; }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("reserved-got.out");
                        let mut command = std::process::Command::new(linker);
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        let inputs = if reversed { [&b, &a] } else { [&a, &b] };
                        run_script(command.arg("-shared"), &script, &inputs, &output);
                        let span = sym(&output, "end") - sym(&output, "begin");
                        let observed = (span, synthetic_header(&output, ".host"));
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("elf32={elf32} {reversed} {selector} {prefix}"),
                        );
                        let bytes = contents(&output, ".host");
                        assert_eq!(&bytes[bytes.len() - 4..], &0x12345678u32.to_le_bytes());
                        if span != 0 {
                            let word = if elf32 { 4 } else { 8 };
                            let start = bytes.len() - 4 - 3 * word;
                            if elf32 {
                                assert_eq!(
                                    sym(&output, "table"),
                                    sym(&output, "end") - 3 * word as u64
                                );
                            }
                            let value = if elf32 {
                                u32::from_le_bytes(bytes[start..start + word].try_into().unwrap())
                                    as u64
                            } else {
                                u64::from_le_bytes(bytes[start..start + word].try_into().unwrap())
                            };
                            let dynamic = section_table(&output)
                                .into_iter()
                                .find(|(name, _, _)| name == ".dynamic")
                                .unwrap()
                                .1;
                            assert_eq!(value, dynamic);
                            assert!(
                                bytes[start + word..start + 3 * word]
                                    .iter()
                                    .all(|&byte| byte == 0)
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn scripts_read_got_and_dynamic_symbols_as_their_storage_moves() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let a = t.obj(
            "backend-values-a.s",
            if elf32 {
                ".text\n.global _start\n_start: mov foo@GOT(%ebx), %eax\nret\n"
            } else {
                ".text\n.global _start\n_start: mov foo@GOTPCREL(%rip), %rax\nret\n"
            },
            if elf32 {
                &["-m32", "-Wa,-mrelax-relocations=no"]
            } else {
                &["-Wa,-mrelax-relocations=no"]
            },
        );
        let b = t.obj(
            "backend-values-b.s",
            ".data\n.global foo\nfoo: .quad 42\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for reversed in [false, true] {
            for inside_section in [false, true] {
                for selector in ["*(.got.plt)", "*backend-values-a.o(.got.plt)"] {
                    let aliases = "got_alias = _GLOBAL_OFFSET_TABLE_; dynamic_alias = _DYNAMIC;";
                    let script = write_file(
                        &t,
                        "backend-values.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {{ BYTE(0x11) {} begin = .; {selector} end = .; LONG(_DYNAMIC) }} .data : {{ *(.data) }} .dynamic : {{ *(.dynamic) }} {} }}",
                            if inside_section { aliases } else { "" },
                            if inside_section { "" } else { aliases }
                        ),
                    );
                    let mut expected_span = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("backend-values.out");
                        let mut command = std::process::Command::new(linker);
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        let inputs = if reversed { [&b, &a] } else { [&a, &b] };
                        run_script(command.arg("-shared"), &script, &inputs, &output);
                        assert_eq!(
                            sym(&output, "got_alias"),
                            sym(&output, "_GLOBAL_OFFSET_TABLE_")
                        );
                        let dynamic = section_table(&output)
                            .into_iter()
                            .find(|(name, _, _)| name == ".dynamic")
                            .unwrap()
                            .1;
                        assert_eq!(sym(&output, "dynamic_alias"), dynamic);
                        if let Some(value) = symbol_value(&output, "_DYNAMIC") {
                            assert_eq!(value, dynamic);
                        }
                        let bytes = contents(&output, ".host");
                        assert_eq!(
                            u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()) as u64,
                            dynamic
                        );
                        let span = sym(&output, "end") - sym(&output, "begin");
                        if let Some(previous) = expected_span {
                            assert_eq!(span, previous);
                        }
                        expected_span = Some(span);
                    }
                }
            }
        }
    }
}

#[test]
fn shared_script_aliases_keep_their_declared_section_outside_its_address_range() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "relative-alias.s",
            ".text\n.global _start\n_start: ret\n.data\n.quad 42\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for symbolic in [false, true] {
            for stripped in [false, true] {
                for expression in ["7", "0x10000", ". + 0x10000", ". - 0x1000"] {
                    let script = write_file(
                        &t,
                        "relative-alias.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {{ *(.data) alias = {expression}; }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("relative-alias.so");
                        let mut command = std::process::Command::new(linker);
                        command.arg("-shared");
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        if symbolic {
                            command.arg("-Bsymbolic");
                        }
                        if stripped {
                            command.arg("-s");
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let mut observed = script_symbol_snapshot(&output, "alias");
                        let host = section_table(&output)
                            .into_iter()
                            .find(|(name, _, _)| name == ".host")
                            .unwrap()
                            .1;
                        observed.0 = observed.0.wrapping_sub(host);
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {symbolic} {stripped} {expression}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn dlopen_relocates_out_of_range_script_aliases() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "loader-alias.s",
        ".data\n.global pointer\npointer: .quad alias\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "loader-alias.ld",
        "SECTIONS { . = SIZEOF_HEADERS; .host : { * (.data) alias = 0x10000; } }\n",
    );
    let source = write_file(
        &t,
        "loader-alias.c",
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 3) return 1;
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "%s\n", dlerror()); return 2; }
    struct link_map *map;
    if (dlinfo(h, RTLD_DI_LINKMAP, &map)) return 3;
    uintptr_t expected = map->l_addr + strtoull(argv[2], 0, 16);
    uintptr_t actual = (uintptr_t)dlsym(h, "alias");
    uintptr_t *pointer = dlsym(h, "pointer");
    return actual != expected || !pointer || *pointer != expected;
}
"#,
    );
    let executable = t.path("loader-alias");
    assert_success(
        &std::process::Command::new("cc")
            .arg(&source)
            .args(["-ldl", "-o"])
            .arg(&executable)
            .output()
            .unwrap(),
    );
    for symbolic in [false, true] {
        for stripped in [false, true] {
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let library = t.path("loader-alias.so");
                let mut command = std::process::Command::new(linker);
                command.arg("-shared");
                if symbolic {
                    command.arg("-Bsymbolic");
                }
                if stripped {
                    command.arg("-s");
                }
                assert_success(
                    &command
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&library)
                        .output()
                        .unwrap(),
                );
                assert_success(
                    &std::process::Command::new(&executable)
                        .arg(&library)
                        .arg(format!("{:x}", sym(&library, "alias")))
                        .output()
                        .unwrap(),
                );
            }
        }
    }
}

#[test]
fn empty_backend_headers_cursors_and_boundary_owners_match_gnu() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "backend-empty.s",
            ".text\n.global _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for args in [&[][..], &["-shared"][..], &["-r"][..]] {
            for name in [".got", ".got.plt", ".plt", ".igot.plt", ".iplt"] {
                for keep in [false, true] {
                    for assignments in [false, true] {
                        let input = format!("*backend-empty.o({name})");
                        let input = if keep {
                            format!("KEEP({input})")
                        } else {
                            input
                        };
                        let script = write_file(
                            &t,
                            "backend-empty.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .dynamic : {{ *(.dynamic) }} .host : {{ {} {input} {} }} before = ABSOLUTE(.); alignment = ALIGNOF(.host); address = ADDR(.host); extent = SIZEOF(.host); .after : {{ LONG(123) }} }}",
                                if assignments {
                                    "begin = .; fixed = 123; far = . + 0x10000;"
                                } else {
                                    ""
                                },
                                if assignments { "end = .;" } else { "" }
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("backend-empty.out");
                            let mut command = std::process::Command::new(linker);
                            // Hash defaults differ: GNU on this host emits only GNU hash,
                            // while Bald emits both. Match dynamic-table sizes before
                            // comparing padding to the empty backend's aligned address.
                            command.args(args).arg("--hash-style=both");
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let headers = readelf_ok(&["-SW"], &output);
                            let host = headers
                                .lines()
                                .any(|line| line.split_whitespace().any(|field| field == ".host"));
                            let after = section_table(&output)
                                .into_iter()
                                .find(|(name, _, _)| name == ".after")
                                .unwrap()
                                .1;
                            let address = sym(&output, "address");
                            let observed = (
                                host.then(|| synthetic_header(&output, ".host")),
                                sym(&output, "alignment"),
                                sym(&output, "extent"),
                                sym(&output, "before").wrapping_sub(address),
                                after.wrapping_sub(address),
                                assignments.then(|| {
                                    ["begin", "end", "fixed", "far", "address"].map(|name| {
                                        let mut symbol = script_symbol_snapshot(&output, name);
                                        symbol.0 = symbol.0.wrapping_sub(address);
                                        symbol
                                    })
                                }),
                            );
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {args:?} {name} {keep} {assignments}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn empty_counter_commands_keep_only_explicit_dot_identity_headers() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "empty-counter.s",
        ".text\n.global _start\n_start: ret\n",
        &[],
    );
    for start in ["0x8001", "0x8008"] {
        for body in [
            ". = .;",
            ". += 0;",
            ". = . + 0;",
            ". = ALIGN(1);",
            ". = ALIGN(8);",
            ". = ALIGN(16);",
            ". = MAX(., .);",
            ". = MIN(., .);",
            ". = ABSOLUTE(.);",
            ". = . - 0;",
            ". = . * 1;",
            "FILL(1);",
            "a = 123;",
        ] {
            let script = write_file(
                &t,
                "empty-counter.ld",
                format!(
                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} . = {start}; .host : {{ {body} }} .after : {{ LONG(123) }} }}"
                ),
            );
            let mut expected = None;
            for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                let output = t.path("empty-counter.out");
                assert_success(
                    &std::process::Command::new(linker)
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&output)
                        .output()
                        .unwrap(),
                );
                let header = readelf_ok(&["-SW"], &output);
                let observed = header
                    .lines()
                    .any(|line| line.split_whitespace().any(|field| field == ".host"))
                    .then(|| script_section_snapshot(&output, ".host"));
                assert_reference_snapshot(&mut expected, observed, format_args!("{body}"));
            }
        }
    }
}

#[test]
fn empty_regular_and_common_inputs_require_a_matching_keep_to_retain_headers() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for flags in ["a", "aw", "ax", "common"] {
            let input = if flags == "common" {
                ".comm zero,0,16\n".into()
            } else {
                format!(".section .raw,\"{flags}\"\n.balign 16\n")
            };
            let object = t.obj(
                "regular-empty.s",
                &format!(".text\n.global _start\n_start: ret\n{input}"),
                if elf32 { &["-m32"] } else { &[] },
            );
            for args in [&[][..], &["-shared"][..], &["-r"][..]] {
                for keeper in [0, 1, 2] {
                    for assignments in [false, true] {
                        let name = if flags == "common" { "COMMON" } else { ".raw" };
                        let selector = format!("*({name})");
                        let selector = match keeper {
                            1 => format!("KEEP({selector})"),
                            2 => format!("KEEP(*(.missing)) {selector}"),
                            _ => selector,
                        };
                        let script = write_file(
                            &t,
                            "regular-empty.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .dynamic : {{ *(.dynamic) }} .host : {{ {} {selector} {} }} address = ADDR(.host); alignment = ALIGNOF(.host); .after : {{ LONG(123) }} }}",
                                if assignments {
                                    "begin = .; fixed = 123; far = . + 0x10000;"
                                } else {
                                    ""
                                },
                                if assignments { "end = .;" } else { "" }
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("regular-empty.out");
                            let mut command = std::process::Command::new(linker);
                            command.args(args);
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let headers = readelf_ok(&["-SW"], &output);
                            let header = headers
                                .lines()
                                .any(|line| line.split_whitespace().any(|field| field == ".host"));
                            let address = sym(&output, "address");
                            let observed = (
                                header,
                                sym(&output, "alignment"),
                                assignments.then(|| {
                                    ["begin", "end", "fixed", "far", "address"].map(|name| {
                                        let mut symbol = script_symbol_snapshot(&output, name);
                                        symbol.0 = symbol.0.wrapping_sub(address);
                                        symbol
                                    })
                                }),
                            );
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {flags} {args:?} {keeper} {assignments}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn repeated_empty_descriptions_use_their_own_header_retention_rules() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "empty-repeated.s",
        ".text\n.global _start\n_start: ret\n.section .one,\"aw\"\n.section .two,\"aw\"\n",
        &[],
    );
    for (first, second) in [
        (". = .;", "begin2 = .; *(.two) end2 = .;"),
        ("begin1 = .; *(.one) end1 = .;", ". = .;"),
        ("KEEP(*(.one))", "*(.two)"),
        ("*(.one)", "KEEP(*(.two))"),
    ] {
        let script = write_file(
            &t,
            "empty-repeated.ld",
            format!(
                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host : {{ {first} }} .host : {{ {second} }} .after : {{ LONG(123) }} }}"
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("empty-repeated.out");
            assert_success(
                &std::process::Command::new(linker)
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .unwrap(),
            );
            let observed = repeated_section_snapshots(&output, ".host");
            assert_reference_snapshot(&mut expected, observed, format_args!("{first} / {second}"));
        }
    }
}

#[test]
fn subalign_does_not_raise_empty_backend_input_alignment() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "backend-subalign.s",
            ".text\n.global _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for shared in [false, true] {
            for name in [".got", ".got.plt", ".plt", ".igot.plt", ".iplt"] {
                for subalign in [4, 32, 64] {
                    for bytes in [false, true] {
                        for keep in [false, true] {
                            let input = format!("*({name})");
                            let input = if keep {
                                format!("KEEP({input})")
                            } else {
                                input
                            };
                            let script = write_file(
                                &t,
                                "backend-subalign.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .dynamic : {{ *(.dynamic) }} .host : SUBALIGN({subalign}) {{ {} begin = .; {input} end = .; {} }} alignment = ALIGNOF(.host); address = ADDR(.host); .after : {{ LONG(123) }} }}",
                                    if bytes { "BYTE(0x11);" } else { "" },
                                    if bytes { "LONG(0x12345678);" } else { "" }
                                ),
                            );
                            let mut expected = None;
                            for linker in
                                [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                            {
                                let output = t.path("backend-subalign.out");
                                let mut command = std::process::Command::new(linker);
                                if shared {
                                    command.arg("-shared");
                                }
                                if elf32 {
                                    command.args(["-m", "elf_i386"]);
                                }
                                run_script(&mut command, &script, [&object].as_slice(), &output);
                                let address = sym(&output, "address");
                                let headers = readelf_ok(&["-SW"], &output);
                                let header = headers.lines().any(|line| {
                                    line.split_whitespace().any(|field| field == ".host")
                                });
                                let observed = (
                                    sym(&output, "alignment"),
                                    sym(&output, "begin").wrapping_sub(address),
                                    sym(&output, "end").wrapping_sub(address),
                                    header.then(|| synthetic_header(&output, ".host")),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {shared} {name} {subalign} {bytes} {keep}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn discarded_empty_inputs_leave_memory_and_load_region_cursors_unchanged() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "empty-region.s",
            ".text\n.global _start\n_start: ret\n.section .raw,\"aw\"\n.balign 16\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for name in [".got", ".got.plt", ".raw"] {
            for keep in [false, true] {
                for assignments in [false, true] {
                    for load_region in [false, true] {
                        let input = format!("*({name})");
                        let input = if keep {
                            format!("KEEP({input})")
                        } else {
                            input
                        };
                        let script = write_file(
                            &t,
                            "empty-region.ld",
                            format!(
                                "MEMORY {{ ROM (rx) : ORIGIN = 0x8000, LENGTH = 0x1000 RAM (rw) : ORIGIN = 0x9001, LENGTH = 0x1000 LOAD (r) : ORIGIN = 0xa003, LENGTH = 0x1000 }} SECTIONS {{ .text : {{ *(.text) }} >ROM .host : {{ {} {input} {} }} >RAM {} address = ADDR(.host); load = LOADADDR(.host); .after : {{ BYTE(1) }} >RAM {} tail = ADDR(.after); tail_load = LOADADDR(.after); /DISCARD/ : {{ *(.raw) }} }}",
                                if assignments { "begin = .;" } else { "" },
                                if assignments { "end = .;" } else { "" },
                                if load_region { "AT>LOAD" } else { "" },
                                if load_region { "AT>LOAD" } else { "" }
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("empty-region.out");
                            let mut command = std::process::Command::new(linker);
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let observed = ["address", "load", "tail", "tail_load"]
                                .map(|name| sym(&output, name));
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {name} {keep} {assignments} {load_region}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn kept_empty_inputs_own_pending_outer_dot_symbols() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "kept-empty-dot.s",
            ".text\n.global _start\n_start: ret\n.section .raw,\"aw\"\n.balign 16\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for args in [&[][..], &["-shared"][..], &["-r"][..]] {
            for name in [".got", ".raw", ".plt"] {
                for keep in [false, true] {
                    let input = if keep {
                        format!("KEEP(*({name}))")
                    } else {
                        format!("KEEP(*(.missing)) *({name})")
                    };
                    let script = write_file(
                        &t,
                        "kept-empty-dot.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .dynamic : {{ *(.dynamic) }} . = ALIGN(32); before = .; .host : {{ {input} }} address = ADDR(.host); .after : {{ LONG(123) }} /DISCARD/ : {{ *(.raw) }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("kept-empty-dot.out");
                        let mut command = std::process::Command::new(linker);
                        command.args(args);
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let mut observed = script_symbol_snapshot(&output, "before");
                        observed.0 = observed.0.wrapping_sub(sym(&output, "address"));
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {args:?} {name} {keep}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn partial_links_create_unavailable_backend_headers_only_when_addresses_are_read() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "partial-backend.s",
            ".text\n.global _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for name in [
            ".got",
            ".got.plt",
            ".plt",
            ".iplt",
            ".igot.plt",
            ".dynamic",
            ".dynsym",
            ".hash",
        ] {
            for query in [
                "",
                "address = ADDR(.host);",
                "address = LOADADDR(.host);",
                "extent = SIZEOF(.host);",
                "alignment = ALIGNOF(.host);",
            ] {
                let script = write_file(
                    &t,
                    "partial-backend.ld",
                    format!(
                        "SECTIONS {{ .text : {{ *(.text) }} .host : {{ *({name}) }} {query} .after : {{ BYTE(1) }} }}"
                    ),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("partial-backend.out");
                    let mut command = std::process::Command::new(linker);
                    command.arg("-r");
                    if elf32 {
                        command.args(["-m", "elf_i386"]);
                    }
                    run_script(&mut command, &script, [&object].as_slice(), &output);
                    let headers = readelf_ok(&["-SW"], &output);
                    let header = headers
                        .lines()
                        .any(|line| line.split_whitespace().any(|field| field == ".host"));
                    let observed = header.then(|| synthetic_header(&output, ".host"));
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{elf32} {name} {query}"),
                    );
                }
            }
        }
    }
}

#[test]
fn partial_link_note_headers_require_actual_requested_notes() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "partial-notes.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for input in [
            "*(.note.gnu.build-id)",
            "*(.note.package)",
            "*(.note.gnu.property)",
            "*(.note.android.memtag)",
            "*(.note.*)",
            "missing*.o(.note.*)",
        ] {
            for args in [
                &[][..],
                &["--build-id=0x11223344"][..],
                &["--package-metadata={}"][..],
                &["-z", "ibt"][..],
            ] {
                for query in [
                    "",
                    "address = ADDR(.host);",
                    "address = LOADADDR(.host);",
                    "extent = SIZEOF(.host);",
                    "alignment = ALIGNOF(.host);",
                ] {
                    let script = write_file(
                        &t,
                        "partial-notes.ld",
                        format!(
                            "SECTIONS {{ .text : {{ *(.text) }} .host : {{ {input} }} {query} .tail : {{ BYTE(1) }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("partial-notes.out");
                        let mut command = std::process::Command::new(linker);
                        command.arg("-r").args(args);
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed = [
                            ".host",
                            ".note.gnu.build-id",
                            ".note.package",
                            ".note.gnu.property",
                            ".note.android.memtag",
                        ]
                        .map(|name| repeated_section_snapshots(&output, name));
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {input} {args:?} {query}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn requested_build_id_and_package_notes_obey_script_discard_order() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "discard-notes.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for args in [&[][..], &["-r"][..], &["-shared"][..]] {
            for name in [".note.gnu.build-id", ".note.package"] {
                for selector in [
                    format!("*({name})"),
                    format!("missing*.o({name})"),
                    format!("*discard-notes.o({name})"),
                ] {
                    for discard_first in [false, true] {
                        let discard = format!("/DISCARD/ : {{ {selector} }}");
                        let script = write_file(
                            &t,
                            "discard-notes.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {} .host : {{ *({name}) }} {} .tail : {{ BYTE(1) }} }}",
                                if discard_first { &discard } else { "" },
                                if discard_first { "" } else { &discard }
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("discard-notes.out");
                            let mut command = std::process::Command::new(linker);
                            command
                                .args(args)
                                .args(["--build-id=0x11223344", "--package-metadata={}"]);
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let observed = [".host", name].map(|name| {
                                repeated_section_snapshots(&output, name)
                                    .into_iter()
                                    .map(|(kind, _, size, flags, align, bytes)| {
                                        (kind, size, flags, align, bytes)
                                    })
                                    .collect::<Vec<_>>()
                            });
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {args:?} {name} {selector} {discard_first}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn partial_note_payloads_follow_body_commands_and_noload() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "note-bodies.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for (name, args) in [
            (".note.gnu.build-id", &["--build-id=0x11"][..]),
            (".note.package", &["--package-metadata={}"][..]),
            (".note.gnu.property", &["-z", "ibt"][..]),
        ] {
            for own_name in [false, true] {
                for noload in [false, true] {
                    for (before, after) in [
                        ("BYTE(0xee);", ""),
                        ("FILL(0xdeadbeef); BYTE(0xaa);", ""),
                        (". += 3;", ""),
                        (". = MAX(., ADDR(.text) + 0x40);", ""),
                        ("", "BYTE(0xdd);"),
                    ] {
                        let output_name = if own_name { name } else { ".host" };
                        let script = write_file(
                            &t,
                            "note-bodies.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {output_name} 0x8001 {} : {{ begin = .; {before} *({name}) {after} end = .; }} .tail : {{ LONG(0x12345678) }} }}",
                                if noload { "(NOLOAD)" } else { "" }
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("note-bodies.out");
                            let linker_is_bald =
                                linker == bald_test_support_base::bald_executable();
                            let mut command = std::process::Command::new(linker);
                            command.arg("-r").args(args);
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let header = repeated_section_snapshots(&output, output_name);
                            let tail = repeated_section_snapshots(&output, ".tail");
                            let dots =
                                ["begin", "end"].map(|name| script_symbol_snapshot(&output, name));
                            // GNU 2.42 corrupts following data/symbols when writing NOLOAD
                            // notes. Compare headers, and independently check Bald's intact data.
                            let observed = if noload {
                                if linker_is_bald {
                                    assert_eq!(tail[0].5, vec!["78563412".to_owned()]);
                                    assert_eq!(dots[1].0, header[0].2);
                                    assert_eq!(dots[1].1, "GLOBAL");
                                }
                                (header, Vec::new(), None)
                            } else {
                                (header, tail, Some(dots))
                            };
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!(
                                    "{elf32} {name} {own_name} {noload} {before} / {after}"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn partial_build_id_hashes_are_written_after_complete_output() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "hash-notes.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for (style, length) in [("sha1", 40), ("md5", 32)] {
            for name in [".note.gnu.build-id", ".host"] {
                let mut ids = Vec::new();
                for byte in [17, 17, 23] {
                    let script = write_file(
                        &t,
                        "hash-notes.ld",
                        format!(
                            "SECTIONS {{ .text : {{ *(.text) }} {name} : {{ *(.note.gnu.build-id) }} .changed : {{ BYTE({byte}) }} }}"
                        ),
                    );
                    let output = t.path("hash-notes.out");
                    let mut command =
                        std::process::Command::new(bald_test_support_base::bald_executable());
                    command.arg("-r").arg(format!("--build-id={style}"));
                    if elf32 {
                        command.args(["-m", "elf_i386"]);
                    }
                    run_script(&mut command, &script, [&object].as_slice(), &output);
                    let notes = readelf_ok(&["-n"], &output);
                    let id = notes
                        .lines()
                        .find_map(|line| line.trim().strip_prefix("Build ID: "))
                        .unwrap_or_else(|| panic!("missing build ID: {notes}"));
                    assert_eq!(id.len(), length);
                    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
                    assert!(id.bytes().any(|b| b != b'0'));
                    ids.push(id.to_owned());
                    assert_eq!(repeated_section_snapshots(&output, name).len(), 1);
                }
                assert_eq!(ids[0], ids[1], "same contents must produce the same ID");
                assert_ne!(ids[1], ids[2], "late script data must affect the ID");
            }
        }
    }
}

#[test]
fn partial_section_headers_describe_the_actual_address_alignment() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "header-alignment.s",
            ".text\n.globl _start\n_start: ret\n.section .payload,\"aw\"\n.p2align 5\n.byte 7\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for args in [&[][..], &["-r"][..], &["-shared"][..]] {
            for address in [0x8001, 0x8002, 0x8004, 0x8008, 0x8010, 0x8020] {
                for body in ["*(.payload)", "BYTE(0x11); *(.payload)"] {
                    let script = write_file(
                        &t,
                        "header-alignment.ld",
                        format!(
                            "SECTIONS {{ .text 0x7000 : {{ *(.text) }} .host {address} : {{ {body} }} measured = ALIGNOF(.host); }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("header-alignment.out");
                        let mut command = std::process::Command::new(linker);
                        command.args(args);
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed = (
                            repeated_section_snapshots(&output, ".host"),
                            script_symbol_snapshot(&output, "measured"),
                        );
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {args:?} {address} {body}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn requested_android_notes_obey_discard_and_have_valid_partial_payloads() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "android-notes.s",
        ".text\n.globl _start\n_start: ret\n",
        &[],
    );
    for args in [&[][..], &["-r"][..], &["-shared"][..]] {
        for mode in ["none", "sync", "async"] {
            for discard in [false, true] {
                let script = write_file(
                    &t,
                    "android-notes.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {} .host : {{ *(.note.android.memtag) }} }}",
                        if discard {
                            "/DISCARD/ : { *(.note.android.memtag) }"
                        } else {
                            ""
                        }
                    ),
                );
                let output = t.path("android-notes.out");
                assert_success(
                    &std::process::Command::new(bald_test_support_base::bald_executable())
                        .args(args)
                        .args(["--android-memtag-heap", "--android-memtag-stack"])
                        .arg(format!("--android-memtag-mode={mode}"))
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&output)
                        .output()
                        .unwrap(),
                );
                let headers = readelf_ok(&["-SW"], &output);
                assert!(
                    !headers.contains(".note.android.memtag"),
                    "backend note must not keep a duplicate header: {headers}"
                );
                let host = repeated_section_snapshots(&output, ".host");
                if discard {
                    assert!(host.is_empty());
                } else {
                    assert_eq!(host.len(), 1);
                    assert_eq!(host[0].0, "NOTE");
                    assert_eq!(host[0].2, 24);
                    let notes = readelf_ok(&["-n"], &output);
                    assert!(
                        notes.contains("Android"),
                        "invalid Android payload: {notes}"
                    );
                }
            }
        }
    }
}

#[test]
fn literal_build_id_payload_sizes_match_gnu_without_padding() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "literal-note.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for args in [&[][..], &["-r"][..], &["-shared"][..]] {
            for id in ["11", "112233", "1122334455", "11223344556677"] {
                for renamed in [false, true] {
                    let script = write_file(
                        &t,
                        "literal-note.ld",
                        if renamed {
                            "SECTIONS { .text 0x8000 : { *(.text) } .host : { *(.note.gnu.build-id) } }"
                        } else {
                            "SECTIONS { .text 0x8000 : { *(.text) } }"
                        },
                    );
                    let name = if renamed {
                        ".host"
                    } else {
                        ".note.gnu.build-id"
                    };
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("literal-note.out");
                        let mut command = std::process::Command::new(linker);
                        command.args(args).arg(format!("--build-id=0x{id}"));
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed: Vec<_> = repeated_section_snapshots(&output, name)
                            .into_iter()
                            .map(|(kind, _, size, flags, align, bytes)| {
                                (kind, size, flags, align, bytes)
                            })
                            .collect();
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {args:?} {id} {renamed}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn final_note_payloads_follow_their_own_patterns_and_keep_types() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "final-note-body.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for mode in [&[][..], &["-shared"][..]] {
            for (name, args) in [
                (".note.gnu.build-id", &["--build-id=0x112233"][..]),
                (".note.package", &["--package-metadata={}"][..]),
                (".note.gnu.property", &["-z", "ibt"][..]),
            ] {
                for own in [false, true] {
                    for (before, after) in [
                        ("BYTE(0xee);", ""),
                        ("FILL(0xdeadbeef); BYTE(0xaa);", ""),
                        (". += 3;", ""),
                        (". = MAX(., ADDR(.text) + 0x1040);", ""),
                        ("", "BYTE(0xdd);"),
                        ("", ""),
                    ] {
                        let host = if own { name } else { ".host" };
                        let script = write_file(
                            &t,
                            "final-note-body.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 : {{ begin = .; {before} *({name}) {after} end = .; }} }}"
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("final-note-body.out");
                            let mut command = std::process::Command::new(linker);
                            command.args(mode).args(args);
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let headers = readelf_ok(&["-lW"], &output);
                            let mut notes: Vec<_> = headers
                                .lines()
                                .filter_map(|line| {
                                    let fields: Vec<_> = line.split_whitespace().collect();
                                    matches!(fields.first().copied(), Some("NOTE" | "GNU_PROPERTY"))
                                        .then(|| {
                                            fields
                                                .iter()
                                                .enumerate()
                                                .filter(|(index, _)| *index != 1)
                                                .map(|(_, field)| (*field).to_owned())
                                                .collect::<Vec<_>>()
                                        })
                                })
                                .collect();
                            notes.sort();
                            let observed = (
                                repeated_section_snapshots(&output, host),
                                ["begin", "end"].map(|name| sym(&output, name)),
                                notes,
                            );
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {mode:?} {name} {own} {before} / {after}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rebuilt_property_notes_preserve_the_input_section_type() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for input_type in ["note", "progbits"] {
            let object = t.obj("typed-property.s", &format!(".text\n.globl _start\n_start: ret\n.section .note.gnu.property,\"a\",@{input_type}\n.p2align {}\n.long 4, {}, 5\n.asciz \"GNU\"\n.long 0xc0000002, 4, 1{}\n", if elf32 { 2 } else { 3 }, if elf32 { 12 } else { 16 }, if elf32 { "" } else { ",0" }), if elf32 { &["-m32"] } else { &[] });
            for mode in [&[][..], &["-shared"][..], &["-r"][..]] {
                for own in [false, true] {
                    for before in ["", "BYTE(0xee);"] {
                        let host = if own { ".note.gnu.property" } else { ".host" };
                        let script = write_file(
                            &t,
                            "typed-property.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9000 : {{ {before} *(.note.gnu.property) }} }}"
                            ),
                        );
                        let mut expected = None;
                        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                        {
                            let output = t.path("typed-property.out");
                            let mut command = std::process::Command::new(linker);
                            command.args(mode);
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let observed = repeated_section_snapshots(&output, host);
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {input_type} {mode:?} {own} {before}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn final_noload_notes_do_not_write_past_the_file_contents() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "noload-note.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for mode in [&[][..], &["-shared"][..]] {
            for (name, args) in [
                (".note.gnu.build-id", &["--build-id=0x112233"][..]),
                (".note.gnu.build-id", &["--build-id=sha1"][..]),
                (".note.package", &["--package-metadata={}"][..]),
                (".note.gnu.property", &["-z", "ibt"][..]),
                (".note.android.memtag", &["--android-memtag-mode=sync"][..]),
            ] {
                for own in [false, true] {
                    for tail in ["", ".tail 0x9100 : { LONG(0x12345678) }"] {
                        let host = if own { name } else { ".host" };
                        let script = write_file(
                            &t,
                            "noload-note.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9000 (NOLOAD) : {{ begin = .; *({name}) end = .; }} {tail} }}"
                            ),
                        );
                        let mut command =
                            std::process::Command::new(bald_test_support_base::bald_executable());
                        command.args(mode).args(args);
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        let exe = t.path("noload-note.out");
                        assert_success(
                            &command
                                .arg("-T")
                                .arg(&script)
                                .arg(&object)
                                .arg("-o")
                                .arg(&exe)
                                .output()
                                .unwrap(),
                        );
                        let section = repeated_section_snapshots(&exe, host);
                        assert_eq!(section.len(), 1);
                        assert_eq!(section[0].0, "NOBITS");
                        assert_eq!(sym(&exe, "end") - sym(&exe, "begin"), section[0].2);
                        assert_eq!(
                            repeated_section_snapshots(&exe, ".text")[0].5,
                            vec!["c3".to_owned()]
                        );
                        if !tail.is_empty() {
                            assert_eq!(
                                repeated_section_snapshots(&exe, ".tail")[0].5,
                                vec!["78563412".to_owned()]
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn final_build_id_hashes_preserve_script_prefixes() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "prefixed-hash.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for own in [false, true] {
            let host = if own { ".note.gnu.build-id" } else { ".host" };
            let mut previous = None;
            for data in [17, 17, 23] {
                let script = write_file(
                    &t,
                    "prefixed-hash.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9000 : {{ BYTE(0xee); *(.note.gnu.build-id) LONG({data}); }} }}"
                    ),
                );
                let exe = t.path("prefixed-hash.out");
                let mut command =
                    std::process::Command::new(bald_test_support_base::bald_executable());
                command.arg("--build-id=sha1");
                if elf32 {
                    command.args(["-m", "elf_i386"]);
                }
                assert_success(
                    &command
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&exe)
                        .output()
                        .unwrap(),
                );
                let section = repeated_section_snapshots(&exe, host);
                let payload = section[0].5.concat();
                assert_eq!(section[0].2, 44);
                assert!(
                    payload.starts_with("ee000000040000001400000003000000474e5500"),
                    "{payload}"
                );
                let hash = &payload[40..80];
                assert_ne!(hash, "0".repeat(40));
                if let Some(old) = &previous {
                    if data == 17 {
                        assert_eq!(hash, old);
                    } else {
                        assert_ne!(hash, old);
                    }
                }
                previous = Some(hash.to_owned());
            }
        }
    }
}

#[test]
fn cancelled_property_notes_drop_partial_headers_unless_addresses_are_read() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let flags = if elf32 { &["-m32"][..] } else { &[][..] };
        let property = t.obj("cancel-property.s", &format!(".text\n.globl _start\n_start: ret\n.section .note.gnu.property,\"a\",@note\n.p2align {}\n.long 4, {}, 5\n.asciz \"GNU\"\n.long 0xc0000002,4,1{}\n", if elf32 { 2 } else { 3 }, if elf32 { 12 } else { 16 }, if elf32 { "" } else { ",0" }), flags);
        let plain = t.obj("cancel-plain.s", ".text\n.globl extra\nextra: ret\n", flags);
        for own in [false, true] {
            for query in ["", "ADDR", "LOADADDR", "SIZEOF", "ALIGNOF"] {
                for keep in [false, true] {
                    let host = if own { ".note.gnu.property" } else { ".host" };
                    let selector = if keep {
                        "KEEP(*(.note.gnu.property))"
                    } else {
                        "*(.note.gnu.property)"
                    };
                    let read = if query.is_empty() {
                        String::new()
                    } else {
                        format!("probe = {query}({host});")
                    };
                    let script = write_file(
                        &t,
                        "cancelled-property.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9000 : {{ {selector} }} .tail : {{ here = .; BYTE(0xee); }} {read} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("cancelled-property.out");
                        let mut command = std::process::Command::new(linker);
                        command.arg("-r");
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        assert_success(
                            &command
                                .arg("-T")
                                .arg(&script)
                                .arg(&property)
                                .arg(&plain)
                                .arg("-o")
                                .arg(&output)
                                .output()
                                .unwrap(),
                        );
                        let observed = (
                            repeated_section_snapshots(&output, host),
                            repeated_section_snapshots(&output, ".tail"),
                            sym(&output, "here"),
                            if query.is_empty() {
                                None
                            } else {
                                Some(sym(&output, "probe"))
                            },
                        );
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {own} {query} {keep}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn empty_partial_note_descriptions_have_name_derived_types() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let object = t.obj(
        "empty-note-type.s",
        ".text\n.globl _start\n_start: ret\n",
        &[],
    );
    for name in [
        ".note.gnu.build-id",
        ".note.package",
        ".note.foo",
        ".notefoo",
        ".note",
        "note.foo",
    ] {
        for query in ["ADDR", "LOADADDR"] {
            for body in [
                "*(missing)",
                "boundary = .; *(missing)",
                "FILL(0x11); *(missing)",
            ] {
                let script = write_file(
                    &t,
                    "empty-note-type.ld",
                    format!("SECTIONS {{ {name} : {{ {body} }} probe = {query}({name}); }}"),
                );
                let mut expected = None;
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("empty-note-type.out");
                    assert_success(
                        &std::process::Command::new(linker)
                            .arg("-r")
                            .arg("-T")
                            .arg(&script)
                            .arg(&object)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    let observed = repeated_section_snapshots(&output, name);
                    assert_reference_snapshot(
                        &mut expected,
                        observed,
                        format_args!("{name} {query} {body}"),
                    );
                }
            }
        }
    }
}

#[test]
fn absent_property_padding_preserves_following_section_addresses() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let flags = if elf32 { &["-m32"][..] } else { &[][..] };
        let property = t.obj("absent-padding-property.s", &format!(".text\n.globl _start\n_start: ret\n.section .note.gnu.property,\"a\",@note\n.p2align {}\n.long 4, {}, 5\n.asciz \"GNU\"\n.long 0xc0000002,4,1{}\n", if elf32 { 2 } else { 3 }, if elf32 { 12 } else { 16 }, if elf32 { "" } else { ",0" }), flags);
        let plain = t.obj(
            "absent-padding-plain.s",
            ".text\n.globl extra\nextra: ret\n",
            flags,
        );
        for own in [false, true] {
            let host = if own { ".note.gnu.property" } else { ".host" };
            for mode in ["-r", ""] {
                for padding in [
                    ". += 7;",
                    ". = ALIGN(8);",
                    ". += SIZEOF(.text);",
                    ". = . + late;",
                    ". += 0;",
                    ". = ALIGN(1);",
                    "FILL(0x1234); . += 7;",
                    "begin = .; . += 7; end = .;",
                    ". = MAX(., ADDR(.text) + 0x1040);",
                    ". += 7; BYTE(0xee);",
                    "BYTE(0xee); . += 7;",
                    "LONG(0x12345678);",
                ] {
                    let script = write_file(
                        &t,
                        "absent-padding.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 : {{ *(.note.gnu.property) {padding} }} .tail : {{ here = .; BYTE(0x5a); }} probe = ALIGNOF({host}); late = 7; }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("absent-padding.out");
                        let mut command = std::process::Command::new(linker);
                        if !mode.is_empty() {
                            command.arg(mode);
                        }
                        if elf32 {
                            command.args(["-m", "elf_i386"]);
                        }
                        assert_success(
                            &command
                                .arg("-T")
                                .arg(&script)
                                .arg(&property)
                                .arg(&plain)
                                .arg("-o")
                                .arg(&output)
                                .output()
                                .unwrap(),
                        );
                        let mut host_snapshot = repeated_section_snapshots(&output, host);
                        if own && mode == "-r" && padding.starts_with("FILL") {
                            if expected.is_some() {
                                assert_eq!(host_snapshot[0].5.concat(), "12341234123412");
                            }
                            host_snapshot[0].5.clear();
                        }
                        let observed = (
                            host_snapshot,
                            repeated_section_snapshots(&output, ".tail"),
                            sym(&output, "here"),
                            sym(&output, "probe"),
                        );
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {own} {mode} {padding}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn rebuilt_riscv_attributes_follow_script_patterns() {
    if !x86_64_host() {
        return;
    }
    if std::process::Command::new("riscv64-linux-gnu-as")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let t = TestDir::new();
    for elf32 in [false, true] {
        let object = assemble_attributes(
            &t,
            "placed-attributes",
            ".attribute stack_align, 16\n.text\n.globl _start\n_start: ret\n",
            elf32,
        );
        for partial in [false, true] {
            let reference = t.path("attributes-reference.out");
            let mut reference_command =
                std::process::Command::new(bald_test_support_base::bald_executable());
            if partial {
                reference_command.arg("-r");
            }
            assert_success(
                &reference_command
                    .arg(&object)
                    .arg("-o")
                    .arg(&reference)
                    .output()
                    .unwrap(),
            );
            let reference = repeated_section_snapshots(&reference, ".riscv.attributes");
            let payload = reference[0].5.concat();
            let length = reference[0].2;
            for own in [false, true] {
                let host = if own { ".riscv.attributes" } else { ".attrs" };
                for (before, after) in [
                    ("", ""),
                    ("BYTE(0xee);", ""),
                    (". += 3;", ""),
                    ("", "LONG(0x12345678);"),
                    ("BYTE(0xee);", "LONG(0x12345678);"),
                ] {
                    let script = write_file(
                        &t,
                        "placed-attributes.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9000 : {{ {before} begin = .; *(.riscv.attributes) end = .; {after} }} .tail : {{ BYTE(0x5a); }} }}"
                        ),
                    );
                    let output = t.path("placed-attributes.out");
                    let mut command =
                        std::process::Command::new(bald_test_support_base::bald_executable());
                    if partial {
                        command.arg("-r");
                    }
                    run_script(&mut command, &script, [&object].as_slice(), &output);
                    let snapshots = repeated_section_snapshots(&output, host);
                    assert_eq!(
                        snapshots.len(),
                        1,
                        "{elf32} {partial} {own} {before} {after}"
                    );
                    let prefix = match before {
                        "BYTE(0xee);" => "ee",
                        ". += 3;" => "000000",
                        _ => "",
                    };
                    let suffix = if after.is_empty() { "" } else { "78563412" };
                    assert_eq!(
                        snapshots[0].5.concat(),
                        format!("{prefix}{payload}{suffix}"),
                        "{elf32} {partial} {own} {before} {after}"
                    );
                    assert_eq!(
                        snapshots[0].2,
                        length + (prefix.len() + suffix.len()) as u64 / 2
                    );
                    assert_eq!(sym(&output, "end") - sym(&output, "begin"), length);
                    if !own {
                        assert!(
                            repeated_section_snapshots(&output, ".riscv.attributes").is_empty()
                        );
                    }
                    // GNU overwrites script data in own-name attribute descriptions.
                    // Renamed descriptions and unadorned own-name descriptions are valid oracles.
                    if !own || (before.is_empty() && after.is_empty()) {
                        let oracle = t.path("placed-attributes-gnu.out");
                        let mut command = std::process::Command::new("riscv64-linux-gnu-ld");
                        if elf32 {
                            command.args(["-m", "elf32lriscv"]);
                        }
                        if partial {
                            command.arg("-r");
                        }
                        assert_success(
                            &command
                                .arg("-T")
                                .arg(&script)
                                .arg(&object)
                                .arg("-o")
                                .arg(&oracle)
                                .output()
                                .unwrap(),
                        );
                        assert_eq!(
                            snapshots,
                            repeated_section_snapshots(&oracle, host),
                            "{elf32} {partial} {own} {before} {after}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn counter_operands_wait_for_section_and_symbol_values() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "counter-operands.s",
            ".text\n.p2align 3\n.globl _start\n_start: .byte 0xc3,0x90\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for partial in [false, true] {
            for operand in [
                "SIZEOF(.text)",
                "ALIGNOF(.text)",
                "DEFINED(_start)",
                "SIZEOF_HEADERS",
                "ADDR(.text)",
                "LOADADDR(.text)",
                "ALIGN(4)",
                "(1 ? SIZEOF(.text) : 0)",
                "(1 + 2) * 3",
                "CONSTANT(COMMONPAGESIZE)",
            ] {
                let script = write_file(
                    &t,
                    "counter-operands.ld",
                    format!(
                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .pad 0x9001 : {{ before = .; . += {operand}; after = .; }} .tail 0x20000 : {{ BYTE(0x5a); }} }}"
                    ),
                );
                for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                    let output = t.path("counter-operands.out");
                    let mut command = script_command(linker, elf32, partial);
                    run_script(&mut command, &script, [&object].as_slice(), &output);
                    let size = match operand {
                        "SIZEOF(.text)" | "(1 ? SIZEOF(.text) : 0)" => 2,
                        "ALIGNOF(.text)" => 8,
                        "DEFINED(_start)" => 1,
                        "ADDR(.text)" => 0x11001,
                        "LOADADDR(.text)" => 0x11001,
                        "ALIGN(4)" => 3,
                        "(1 + 2) * 3" => 9,
                        "CONSTANT(COMMONPAGESIZE)" => 0x1000,
                        "SIZEOF_HEADERS" => {
                            let bytes = std::fs::read(&output).unwrap();
                            let (header, phdr, field) =
                                if elf32 { (52, 32, 44) } else { (64, 56, 56) };
                            header
                                + phdr * u16::from_le_bytes([bytes[field], bytes[field + 1]]) as u64
                        }
                        _ => unreachable!(),
                    };
                    let observed = repeated_section_snapshots(&output, ".pad");
                    assert_eq!(observed[0].2, size, "{elf32} {partial} {operand}");
                    assert_eq!(
                        sym(&output, "after") - sym(&output, "before"),
                        size,
                        "{elf32} {partial} {operand}"
                    );
                }
            }
        }
    }
}

#[test]
fn script_only_note_storage_uses_name_derived_types() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "script-only-note.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for partial in [false, true] {
            for name in [
                ".note",
                ".notefoo",
                ".note.foo",
                ".note.gnu.build-id",
                ".note.package",
                "note.foo",
            ] {
                for (kind, body) in [
                    ("", "BYTE(0xee); LONG(0x12345678);"),
                    ("", ". += 7;"),
                    ("", ". += 0;"),
                    ("(INFO)", "BYTE(0xee); LONG(0x12345678);"),
                    ("(NOLOAD)", "BYTE(0xee); LONG(0x12345678);"),
                ] {
                    let script = write_file(
                        &t,
                        "script-only-note.ld",
                        format!(
                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {name} 0x9001 {kind} : {{ begin = .; {body} end = .; }} .tail 0xa000 : {{ BYTE(0x5a); }} }}"
                        ),
                    );
                    let mut expected = None;
                    for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
                        let output = t.path("script-only-note.out");
                        let mut command = script_command(linker, elf32, partial);
                        run_script(&mut command, &script, [&object].as_slice(), &output);
                        let observed = (
                            repeated_section_snapshots(&output, name),
                            sym(&output, "begin"),
                            sym(&output, "end"),
                        );
                        assert_reference_snapshot(
                            &mut expected,
                            observed,
                            format_args!("{elf32} {partial} {name} {kind} {body}"),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn nonallocated_notes_preserve_script_data_and_metadata() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj(
            "nonallocated-note.s",
            ".text\n.globl _start\n_start: ret\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for partial in [false, true] {
            for (name, args, align) in [
                (".note.gnu.build-id", &["--build-id=0x112233"][..], 4u64),
                (".note.package", &["--package-metadata={}"][..], 4),
                (
                    ".note.gnu.property",
                    &["-z", "ibt"][..],
                    if elf32 { 4 } else { 8 },
                ),
                (
                    ".note.android.memtag",
                    &["--android-memtag-mode=sync"][..],
                    4,
                ),
            ] {
                let reference = t.path("nonallocated-note-reference.out");
                let mut command =
                    std::process::Command::new(bald_test_support_base::bald_executable());
                if partial {
                    command.arg("-r");
                }
                if elf32 {
                    command.args(["-m", "elf_i386"]);
                }
                assert_success(
                    &command
                        .args(args)
                        .arg(&object)
                        .arg("-o")
                        .arg(&reference)
                        .output()
                        .unwrap(),
                );
                let reference = repeated_section_snapshots(&reference, name);
                let payload = reference[0].5.concat();
                let length = reference[0].2;
                for own in [false, true] {
                    let host = if own { name } else { ".host" };
                    for kind in ["INFO", "COPY", "DSECT"] {
                        for prefix in [false, true] {
                            let before = if prefix { "LONG(0x12345678);" } else { "" };
                            let script = write_file(
                                &t,
                                "nonallocated-note.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 ({kind}) : {{ {before} begin = .; *({name}) end = .; LONG(0x87654321); }} .tail 0xa000 : {{ BYTE(0x5a); }} }}"
                                ),
                            );
                            let output = t.path("nonallocated-note.out");
                            let mut command = std::process::Command::new(
                                bald_test_support_base::bald_executable(),
                            );
                            if partial {
                                command.arg("-r");
                            }
                            if elf32 {
                                command.args(["-m", "elf_i386"]);
                            }
                            assert_success(
                                &command
                                    .args(args)
                                    .arg("-T")
                                    .arg(&script)
                                    .arg(&object)
                                    .arg("-o")
                                    .arg(&output)
                                    .output()
                                    .unwrap(),
                            );
                            let observed = repeated_section_snapshots(&output, host);
                            let prefix_size = if prefix { 4 } else { 0 };
                            let start =
                                ((0x9001 + prefix_size + align - 1) & !(align - 1)) - 0x9001;
                            let expected = format!(
                                "{}{}{}21436587",
                                if prefix { "78563412" } else { "" },
                                "00".repeat((start - prefix_size) as usize),
                                payload
                            );
                            assert_eq!(
                                observed[0].5.concat(),
                                expected,
                                "{elf32} {partial} {name} {own} {kind} {prefix}"
                            );
                            assert_eq!(observed[0].2, start + length + 4);
                            assert!(!observed[0].3.contains('A'));
                            assert_eq!(
                                sym(&output, "end") - sym(&output, "begin"),
                                start - prefix_size + length
                            );
                            if !own {
                                assert!(repeated_section_snapshots(&output, name).is_empty());
                            }
                            if !partial {
                                let headers = readelf_ok(&["-lW"], &output);
                                assert!(
                                    !headers
                                        .lines()
                                        .any(|line| line.trim_start().starts_with("GNU_PROPERTY")
                                            || line.trim_start().starts_with("NOTE ")),
                                    "{headers}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn nonallocated_allocated_inputs_advance_following_sections() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj("typed-counter.s", ".text\n.globl _start\n_start: ret\n.section .payload,\"a\"\n.byte 1,2,3\n.section .note.sample,\"a\",@note\n.long 4,4,1\n.asciz \"GNU\"\n.long 1234\n.section .init_array,\"aw\",@init_array\n.long 0\n.comm shared_common,8,8\n.section .debug_info,\"\"\n.byte 4,5,6\n", if elf32 { &["-m32"] } else { &[] });
        for partial in [false, true] {
            for kind in ["INFO", "COPY", "DSECT", "OVERLAY"] {
                for input in [
                    ".payload",
                    ".note.sample",
                    ".init_array",
                    ".debug_info",
                    "COMMON",
                ] {
                    for (before, after) in [("", ""), ("BYTE(0xee);", ""), ("", "BYTE(0xee);")] {
                        for commit in [false, true] {
                            let script = write_file(
                                &t,
                                "typed-counter.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .host 0x9001 ({kind}) : {{ {before} begin = .; *({input}) end = .; {after} }} {} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.payload .note.sample .init_array .debug_info COMMON) }} }}",
                                    if commit {
                                        "observed = ABSOLUTE(.);"
                                    } else {
                                        ""
                                    }
                                ),
                            );
                            let mut expected = None;
                            for linker in
                                [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                            {
                                let output = t.path("typed-counter.out");
                                let mut command = std::process::Command::new(linker);
                                if partial {
                                    command.arg("-r");
                                }
                                if partial && input == "COMMON" {
                                    command.arg("-d");
                                }
                                if elf32 {
                                    command.args(["-m", "elf_i386"]);
                                }
                                run_script(&mut command, &script, [&object].as_slice(), &output);
                                let observed = (
                                    repeated_section_snapshots(&output, ".host"),
                                    repeated_section_snapshots(&output, ".tail"),
                                    ["begin", "end", "tail"].map(|name| sym(&output, name)),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {partial} {kind} {input} {before} {after} {commit}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn ordinary_typed_inputs_obey_script_section_kinds() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj("data-types.s", ".text\n.globl _start\n_start: ret\n.section .note.sample,\"a\",@note\n.long 4,4,1\n.asciz \"GNU\"\n.long 1234\n.section .init_array,\"aw\",@init_array\n.long 0\n.section .fini_array,\"aw\",@fini_array\n.long 0\n.section .preinit_array,\"aw\",@preinit_array\n.long 0\n", if elf32 { &["-m32"] } else { &[] });
        for partial in [false, true] {
            for input in [
                ".note.sample",
                ".init_array",
                ".fini_array",
                ".preinit_array",
            ] {
                for host in [".host", ".note.host", ".init_array", ".fini_array"] {
                    for kind in ["", "(INFO)", "(COPY)", "(NOLOAD)"] {
                        for (before, after) in [("", ""), ("BYTE(0xee);", ""), ("", "BYTE(0xee);")]
                        {
                            let script = write_file(
                                &t,
                                "data-types.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9000 {kind} : {{ {before} begin = .; *({input}) end = .; {after} }} /DISCARD/ : {{ *(.note.sample .init_array .fini_array .preinit_array) }} }}"
                                ),
                            );
                            let mut expected = None;
                            for linker in
                                [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                            {
                                let output = t.path("data-types.out");
                                let mut command = script_command(linker, elf32, partial);
                                run_script(&mut command, &script, [&object].as_slice(), &output);
                                let observed = repeated_section_snapshots(&output, host);
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {partial} {input} {host} {kind} {before} {after}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn attribute_section_kinds_preserve_types_and_following_addresses() {
    if !x86_64_host() {
        return;
    }
    if std::process::Command::new("riscv64-linux-gnu-as")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let t = TestDir::new();
    for elf32 in [false, true] {
        let object = assemble_attributes(
            &t,
            "attribute-kinds",
            ".attribute stack_align, 16\n.text\n.globl _start\n_start: ret\n",
            elf32,
        );
        for partial in [false, true] {
            let reference = link_reference(&t, "attribute-kinds-reference.out", &object, partial);
            let reference = repeated_section_snapshots(&reference, ".riscv.attributes");
            let payload = reference[0].5.concat();
            let length = reference[0].2;
            for own in [false, true] {
                let host = if own { ".riscv.attributes" } else { ".attrs" };
                for kind in ["", "(INFO)", "(COPY)", "(DSECT)", "(OVERLAY)", "(NOLOAD)"] {
                    for (before, prefix, bytes) in [
                        ("", 0, ""),
                        ("BYTE(0xee);", 1, "ee"),
                        (". += 3;", 3, "000000"),
                        (". += SIZEOF(.text);", 4, "00000000"),
                        (". += 0;", 0, ""),
                    ] {
                        let script = write_file(
                            &t,
                            "attribute-kinds.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 {kind} : {{ {before} begin = .; *(.riscv.attributes) end = .; }} .tail : {{ tail = .; BYTE(0x5a); }} }}"
                            ),
                        );
                        let mut expected = None;
                        for (candidate, linker) in [
                            (false, PathBuf::from("riscv64-linux-gnu-ld")),
                            (true, bald_test_support_base::bald_executable()),
                        ] {
                            let output = t.path("attribute-kinds.out");
                            let mut command = std::process::Command::new(linker);
                            if elf32 && !candidate {
                                command.args(["-m", "elf32lriscv"]);
                            }
                            if partial {
                                command.arg("-r");
                            }
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            let mut section = repeated_section_snapshots(&output, host);
                            if candidate {
                                assert_eq!(section[0].2, length + prefix);
                                let contents = if section[0].0 == "NOBITS" {
                                    String::new()
                                } else if kind == "(NOLOAD)" {
                                    "00".repeat((length + prefix) as usize)
                                } else {
                                    format!("{bytes}{payload}")
                                };
                                assert_eq!(
                                    section[0].5.concat(),
                                    contents,
                                    "{elf32} {partial} {own} {kind} {before}"
                                );
                            }
                            // GNU truncates own-name attribute payloads with data/padding.
                            if own && prefix != 0 {
                                section[0].2 = 0;
                                section[0].5.clear();
                            }
                            let observed = (
                                section,
                                repeated_section_snapshots(&output, ".tail"),
                                ["begin", "end", "tail"].map(|name| sym(&output, name)),
                            );
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {partial} {own} {kind} {before}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn readonly_noload_blocks_do_not_capture_writable_orphans() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj("readonly-noload.s", ".text\n.globl _start\n_start: ret\n.section .payload,\"a\"\n.byte 1,2,3\n.section .instructions,\"ax\"\n.byte 0x90,0x90,0x90\n.section .writable,\"aw\"\n.byte 4,5,6\n.section .note.sample,\"a\",@note\n.long 4,4,1\n.asciz \"GNU\"\n.long 1234\n", if elf32 { &["-m32"] } else { &[] });
        for partial in [false, true] {
            for input in [".payload", ".instructions", ".writable", ".note.sample"] {
                for own in [false, true] {
                    let host = if own { input } else { ".host" };
                    for prefix in ["", "BYTE(0xee);", ". += 3;"] {
                        for writable_tail in [false, true] {
                            let marker = if writable_tail { "tail = .;" } else { "" };
                            let script = write_file(
                                &t,
                                "readonly-noload.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 (NOLOAD) : {{ {prefix} begin = .; *({input}) end = .; }} .tail : {{ {marker} BYTE(0x5a); }} /DISCARD/ : {{ *(.payload .instructions .writable .note.sample) }} }}"
                                ),
                            );
                            let mut expected = None;
                            for linker in
                                [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                            {
                                let output = t.path("readonly-noload.out");
                                let mut command = script_command(linker, elf32, partial);
                                run_script(&mut command, &script, [&object].as_slice(), &output);
                                let observed = (
                                    repeated_section_snapshots(&output, host),
                                    repeated_section_snapshots(&output, ".tail"),
                                    ["begin", "end"].map(|name| sym(&output, name)),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {partial} {input} {own} {prefix} {writable_tail}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn attribute_hosts_preserve_ordinary_input_permissions() {
    if !x86_64_host() {
        return;
    }
    if std::process::Command::new("riscv64-linux-gnu-as")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let t = TestDir::new();
    for elf32 in [false, true] {
        let object = assemble_attributes(
            &t,
            "mixed-attributes",
            ".attribute stack_align,16\n.text\n.globl _start\n_start: ret\n.section .ro_payload,\"a\"\n.byte 1,2,3\n.section .rw_payload,\"aw\"\n.byte 1,2,3\n.section .debug_payload,\"\"\n.byte 1,2,3\n",
            elf32,
        );
        for partial in [false, true] {
            let reference = link_reference(&t, "mixed-attributes-reference.out", &object, partial);
            let reference = repeated_section_snapshots(&reference, ".riscv.attributes");
            let payload = reference[0].5.concat();
            let length = reference[0].2;
            for own in [false, true] {
                let host = if own { ".riscv.attributes" } else { ".attrs" };
                for input in [".ro_payload", ".rw_payload", ".debug_payload"] {
                    for kind in ["", "(INFO)", "(COPY)", "(NOLOAD)"] {
                        for first in [false, true] {
                            let body = if first {
                                format!("*({input}) middle = .; *(.riscv.attributes)")
                            } else {
                                format!("*(.riscv.attributes) middle = .; *({input})")
                            };
                            let script = write_file(
                                &t,
                                "mixed-attributes.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 {kind} : {{ begin = .; {body} end = .; }} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.ro_payload .rw_payload .debug_payload) }} }}"
                                ),
                            );
                            let mut expected = None;
                            for (candidate, linker) in [
                                (false, PathBuf::from("riscv64-linux-gnu-ld")),
                                (true, bald_test_support_base::bald_executable()),
                            ] {
                                let output = t.path("mixed-attributes.out");
                                let mut command = std::process::Command::new(linker);
                                if elf32 && !candidate {
                                    command.args(["-m", "elf32lriscv"]);
                                }
                                if partial {
                                    command.arg("-r");
                                }
                                run_script(&mut command, &script, [&object].as_slice(), &output);
                                let mut sections = repeated_section_snapshots(&output, host);
                                if candidate {
                                    assert_eq!(sections[0].2, length + 3);
                                    let bytes = if sections[0].0 == "NOBITS" {
                                        String::new()
                                    } else if kind == "(NOLOAD)" {
                                        "00".repeat((length + 3) as usize)
                                    } else if first {
                                        format!("010203{payload}")
                                    } else {
                                        format!("{payload}010203")
                                    };
                                    assert_eq!(
                                        sections[0].5.concat(),
                                        bytes,
                                        "{elf32} {partial} {own} {input} {kind} {first}"
                                    );
                                }
                                // GNU overwrites/truncates mixed own-name attribute contents.
                                if own {
                                    sections[0].2 = 0;
                                    sections[0].5.clear();
                                }
                                let observed = (
                                    sections,
                                    repeated_section_snapshots(&output, ".tail"),
                                    ["begin", "middle", "end", "tail"]
                                        .map(|name| sym(&output, name)),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!("{elf32} {partial} {own} {input} {kind} {first}"),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rebuilt_notes_honor_subalignment() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for property in [false, true] {
            let name = if property {
                ".note.gnu.property"
            } else {
                ".note.gnu.build-id"
            };
            let source = if property {
                format!(
                    ".text\n.globl _start\n_start: ret\n.section .note.gnu.property,\"a\",@note\n.balign {}\n.long 4,{},5\n.asciz \"GNU\"\n.long 0xc0000002,4,3\n{}",
                    if elf32 { 4 } else { 8 },
                    if elf32 { 12 } else { 16 },
                    if elf32 { "" } else { ".long 0\n" }
                )
            } else {
                ".text\n.globl _start\n_start: ret\n".into()
            };
            let object = t.obj(
                "subalign-notes.s",
                &source,
                if elf32 { &["-m32"] } else { &[] },
            );
            let args: &[&str] = if property {
                &[]
            } else {
                &["--build-id=0x01020304"]
            };
            let reference = t.path("subalign-notes-reference.out");
            let mut command = std::process::Command::new(bald_test_support_base::bald_executable());
            if elf32 {
                command.args(["-m", "elf_i386"]);
            }
            assert_success(
                &command
                    .args(args)
                    .arg(&object)
                    .arg("-o")
                    .arg(&reference)
                    .output()
                    .unwrap(),
            );
            let reference = repeated_section_snapshots(&reference, name);
            let payload = reference[0].5.concat();
            let length = reference[0].2;
            for partial in [false, true] {
                for own in [false, true] {
                    let host = if own { name } else { ".host" };
                    for subalign in [1u64, 4, 16] {
                        for kind in ["", "(INFO)", "(COPY)", "(NOLOAD)"] {
                            for (prefix, prefix_size, bytes) in [
                                ("", 0, ""),
                                ("BYTE(0xee);", 1, "ee"),
                                (". += 3;", 3, "000000"),
                            ] {
                                let script = write_file(
                                    &t,
                                    "subalign-notes.ld",
                                    format!(
                                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 {kind} : SUBALIGN({subalign}) {{ {prefix} begin = .; *({name}) end = .; }} .tail : {{ tail = .; BYTE(0x5a); }} }}"
                                    ),
                                );
                                let mut expected = None;
                                for (candidate, linker) in [
                                    (false, PathBuf::from(ld)),
                                    (true, bald_test_support_base::bald_executable()),
                                ] {
                                    let output = t.path("subalign-notes.out");
                                    let mut command = script_command(linker, elf32, partial);
                                    assert_success(
                                        &command
                                            .args(args)
                                            .arg("-T")
                                            .arg(&script)
                                            .arg(&object)
                                            .arg("-o")
                                            .arg(&output)
                                            .output()
                                            .unwrap(),
                                    );
                                    let sections = repeated_section_snapshots(&output, host);
                                    if candidate {
                                        let start = (0x9001u64 + prefix_size)
                                            .next_multiple_of(subalign)
                                            - 0x9001;
                                        assert_eq!(
                                            sections[0].2,
                                            start + length,
                                            "{elf32} {property} {partial} {own} {subalign} {kind} {prefix}"
                                        );
                                        let expected_bytes = if sections[0].0 == "NOBITS" {
                                            String::new()
                                        } else if kind == "(NOLOAD)" {
                                            "00".repeat((start + length) as usize)
                                        } else {
                                            format!(
                                                "{bytes}{}{payload}",
                                                "00".repeat((start - prefix_size) as usize)
                                            )
                                        };
                                        assert_eq!(sections[0].5.concat(), expected_bytes);
                                    }
                                    let mut tail = repeated_section_snapshots(&output, ".tail");
                                    if candidate {
                                        assert_eq!(tail[0].5.concat(), "5a");
                                    }
                                    // GNU's partial build-id writer can overwrite NOLOAD's successor.
                                    if partial && !property && kind == "(NOLOAD)" {
                                        tail[0].5.clear();
                                    }
                                    let observed = (
                                        sections,
                                        tail,
                                        ["begin", "end", "tail"].map(|name| sym(&output, name)),
                                    );
                                    assert_reference_snapshot(
                                        &mut expected,
                                        observed,
                                        format_args!(
                                            "{elf32} {property} {partial} {own} {subalign} {kind} {prefix}"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rebuilt_attributes_distinguish_subalignment_from_script_storage() {
    if std::process::Command::new("riscv64-linux-gnu-as")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let t = TestDir::new();
    for elf32 in [false, true] {
        let object = assemble_attributes(
            &t,
            "subalign-attributes",
            ".attribute stack_align,16\n.text\n.globl _start\n_start: ret\n",
            elf32,
        );
        for partial in [false, true] {
            let reference =
                link_reference(&t, "subalign-attributes-reference.out", &object, partial);
            let reference = repeated_section_snapshots(&reference, ".riscv.attributes");
            let payload = reference[0].5.concat();
            let length = reference[0].2;
            for own in [false, true] {
                let host = if own { ".riscv.attributes" } else { ".host" };
                for subalign in [1u64, 4, 16] {
                    for kind in ["", "(INFO)", "(NOLOAD)"] {
                        for (prefix, prefix_size, bytes) in [
                            ("", 0, ""),
                            ("BYTE(0xee);", 1, "ee"),
                            (". += 3;", 3, "000000"),
                            (". = ALIGN(16);", 15, "000000000000000000000000000000"),
                        ] {
                            let script = write_file(
                                &t,
                                "subalign-attributes.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 {kind} : SUBALIGN({subalign}) {{ {prefix} begin = .; *(.riscv.attributes) end = .; }} .tail : {{ tail = .; BYTE(0x5a); }} }}"
                                ),
                            );
                            let mut expected = None;
                            for (candidate, linker) in [
                                (false, PathBuf::from("riscv64-linux-gnu-ld")),
                                (true, bald_test_support_base::bald_executable()),
                            ] {
                                let output = t.path("subalign-attributes.out");
                                let mut command = std::process::Command::new(linker);
                                if elf32 && !candidate {
                                    command.args(["-m", "elf32lriscv"]);
                                }
                                if partial {
                                    command.arg("-r");
                                }
                                run_script(&mut command, &script, [&object].as_slice(), &output);
                                let mut sections = repeated_section_snapshots(&output, host);
                                let start =
                                    (0x9001u64 + prefix_size).next_multiple_of(subalign) - 0x9001;
                                if candidate {
                                    assert_eq!(
                                        sections[0].2,
                                        start + length,
                                        "{elf32} {partial} {own} {subalign} {kind} {prefix}"
                                    );
                                    let bytes = if sections[0].0 == "NOBITS" {
                                        String::new()
                                    } else if kind == "(NOLOAD)" {
                                        "00".repeat((start + length) as usize)
                                    } else {
                                        format!(
                                            "{bytes}{}{payload}",
                                            "00".repeat((start - prefix_size) as usize)
                                        )
                                    };
                                    assert_eq!(
                                        sections[0].5.concat(),
                                        bytes,
                                        "{elf32} {partial} {own} {subalign} {kind} {prefix}"
                                    );
                                }
                                // GNU rebuilds own-name attributes at zero and truncates padding.
                                if own && start != 0 {
                                    sections[0].2 = 0;
                                    sections[0].5.clear();
                                }
                                let observed = (
                                    sections,
                                    repeated_section_snapshots(&output, ".tail"),
                                    ["begin", "end", "tail"].map(|name| sym(&output, name)),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {partial} {own} {subalign} {kind} {prefix}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn generated_note_hosts_anchor_note_orphans_before_header_typing() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for property in [false, true] {
            let metadata = if property {
                ".note.gnu.property"
            } else {
                ".note.gnu.build-id"
            };
            let mut source = ".text\n.globl _start\n_start: ret\n".to_string();
            if property {
                source += &format!(
                    ".section .note.gnu.property,\"a\",@note\n.balign {}\n.long 4,{},5\n.asciz \"GNU\"\n.long 0xc0000002,4,3\n{}",
                    if elf32 { 4 } else { 8 },
                    if elf32 { 12 } else { 16 },
                    if elf32 { "" } else { ".long 0\n" }
                );
            }
            source += ".section .note.sample,\"a\",@note\n.balign 4\n.long 4,4,7\n.asciz \"GNU\"\n.long 0x1234\n";
            let object = t.obj(
                "metadata-orphan.s",
                &source,
                if elf32 { &["-m32"] } else { &[] },
            );
            let args: &[&str] = if property {
                &[]
            } else {
                &["--build-id=0x01020304"]
            };
            for partial in [false, true] {
                for own in [false, true] {
                    let host = if own { metadata } else { ".host" };
                    for kind in ["", "(INFO)", "(COPY)", "(NOLOAD)"] {
                        for (before, after) in [("", ""), ("BYTE(0xee);", ""), ("", "BYTE(0xee);")]
                        {
                            let script = write_file(
                                &t,
                                "metadata-orphan.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 {kind} : {{ {before} begin = .; *({metadata}) end = .; {after} }} .tail : {{ tail = .; BYTE(0x5a); }} }}"
                                ),
                            );
                            let mut expected = None;
                            for (candidate, linker) in [
                                (false, PathBuf::from(ld)),
                                (true, bald_test_support_base::bald_executable()),
                            ] {
                                let output = t.path("metadata-orphan.out");
                                let mut command = script_command(linker, elf32, partial);
                                assert_success(
                                    &command
                                        .args(args)
                                        .arg("-T")
                                        .arg(&script)
                                        .arg(&object)
                                        .arg("-o")
                                        .arg(&output)
                                        .output()
                                        .unwrap(),
                                );
                                let mut orphan =
                                    repeated_section_snapshots(&output, ".note.sample");
                                let mut tail = repeated_section_snapshots(&output, ".tail");
                                if candidate {
                                    assert_eq!(
                                        orphan[0].5.concat(),
                                        "040000000400000007000000474e550034120000"
                                    );
                                    assert_eq!(tail[0].5.concat(), "5a");
                                }
                                // GNU can overwrite neighboring bytes with a partial NOLOAD build-id.
                                if partial && !property && kind == "(NOLOAD)" {
                                    orphan[0].5.clear();
                                    tail[0].5.clear();
                                }
                                let observed = (
                                    repeated_section_snapshots(&output, host),
                                    orphan,
                                    tail,
                                    ["begin", "end", "tail"].map(|name| sym(&output, name)),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {property} {partial} {own} {kind} {before} {after}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn attribute_alignment_at_symbolic_addresses_preserves_section_order() {
    if std::process::Command::new("riscv64-linux-gnu-as")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let t = TestDir::new();
    for elf32 in [false, true] {
        let object = assemble_attributes(
            &t,
            "symbolic-attributes",
            ".attribute stack_align,16\n.text\n.globl _start\n_start: ret\n",
            elf32,
        );
        let reference = t.path("symbolic-attributes-reference.out");
        assert_success(
            &std::process::Command::new(bald_test_support_base::bald_executable())
                .arg(&object)
                .arg("-o")
                .arg(&reference)
                .output()
                .unwrap(),
        );
        let reference = repeated_section_snapshots(&reference, ".riscv.attributes");
        let payload = reference[0].5.concat();
        let length = reference[0].2;
        for partial in [false, true] {
            for own in [false, true] {
                let host = if own { ".riscv.attributes" } else { ".host" };
                for kind in ["", "(INFO)", "(NOLOAD)"] {
                    for address in [0x9000u64, 0x9001] {
                        for subalign in [1, 16] {
                            for declared in ["attraddr", "ALIGN(attraddr)", ". + attraddr - 0x8004"]
                            {
                                let script = write_file(
                                    &t,
                                    "symbolic-attributes.ld",
                                    format!(
                                        "SECTIONS {{ attraddr = {address}; .text 0x8000 : {{ *(.text) }} {host} {declared} {kind} : SUBALIGN({subalign}) {{ begin = .; . = ALIGN(16); aligned = .; *(.riscv.attributes) end = .; }} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.data .bss) }} }}"
                                    ),
                                );
                                let mut expected = None;
                                for (candidate, linker) in [
                                    (false, PathBuf::from("riscv64-linux-gnu-ld")),
                                    (true, bald_test_support_base::bald_executable()),
                                ] {
                                    let output = t.path("symbolic-attributes.out");
                                    let mut command = std::process::Command::new(linker);
                                    if elf32 && !candidate {
                                        command.args(["-m", "elf32lriscv"]);
                                    }
                                    if partial {
                                        command.arg("-r");
                                    }
                                    run_script(
                                        &mut command,
                                        &script,
                                        [&object].as_slice(),
                                        &output,
                                    );
                                    let mut sections = repeated_section_snapshots(&output, host);
                                    let prefix = address.next_multiple_of(16) - address;
                                    if candidate {
                                        assert_eq!(sections[0].2, prefix + length);
                                        let bytes = if sections[0].0 == "NOBITS" {
                                            String::new()
                                        } else if kind == "(NOLOAD)" {
                                            "00".repeat((prefix + length) as usize)
                                        } else {
                                            format!("{}{payload}", "00".repeat(prefix as usize))
                                        };
                                        assert_eq!(sections[0].5.concat(), bytes);
                                    }
                                    // GNU truncates own-name attributes when alignment adds storage.
                                    if own && prefix != 0 {
                                        sections[0].2 = 0;
                                        sections[0].5.clear();
                                    }
                                    let observed = (
                                        sections,
                                        repeated_section_snapshots(&output, ".tail"),
                                        ["attraddr", "begin", "aligned", "end", "tail"]
                                            .map(|name| sym(&output, name)),
                                    );
                                    assert_reference_snapshot(
                                        &mut expected,
                                        observed,
                                        format_args!(
                                            "{elf32} {partial} {own} {kind} {address:#x} {subalign}"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn explicit_script_addresses_keep_compatible_header_alignment() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for natural in [8, 32] {
            let object = t.obj("address-alignment.s", &format!(".text\n.globl _start\n_start: ret\n.section .payload,\"a\",@progbits\n.balign {natural}\n.byte 1,2,3\n"), if elf32 {&["-m32"]} else {&[]});
            for partial in [false, true] {
                for subalign in [1, 16, 64] {
                    for address in ["0x9000", "0x9001", "base", "ALIGN(base)"] {
                        for kind in ["", "(NOLOAD)"] {
                            let script = write_file(
                                &t,
                                "address-alignment.ld",
                                format!(
                                    "SECTIONS {{ base = 0x9000; .text 0x8000 : {{ *(.text) }} .host {address} {kind} : SUBALIGN({subalign}) {{ begin = .; *(.payload) end = .; }} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.data .bss) }} }}"
                                ),
                            );
                            let mut expected = None;
                            for linker in
                                [PathBuf::from(ld), bald_test_support_base::bald_executable()]
                            {
                                let output = t.path("address-alignment.out");
                                let mut command = script_command(linker, elf32, partial);
                                run_script(&mut command, &script, [&object].as_slice(), &output);
                                let observed = (
                                    repeated_section_snapshots(&output, ".host"),
                                    repeated_section_snapshots(&output, ".tail"),
                                    ["begin", "end", "tail"].map(|name| sym(&output, name)),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {natural} {partial} {subalign} {address} {kind}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rebuilt_notes_obey_wildcard_sort_modes() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let sorts = [
        "SORT_BY_NAME(.note.*)",
        "SORT_BY_ALIGNMENT(.note.*)",
        "REVERSE(.note.*)",
        "SORT_BY_ALIGNMENT(SORT_BY_NAME(.note.*))",
        "SORT_BY_NAME(SORT_BY_ALIGNMENT(.note.*))",
        "SORT_BY_INIT_PRIORITY(REVERSE(.note.*))",
    ];
    for elf32 in [false, true] {
        for property in [false, true] {
            let metadata = if property {
                format!(
                    ".section .note.gnu.property,\"a\",@note\n.balign {}\n.long 4,{},5\n.asciz \"GNU\"\n.long 0xc0000002,4,3\n{}",
                    if elf32 { 4 } else { 8 },
                    if elf32 { 12 } else { 16 },
                    if elf32 { "" } else { ".long 0\n" }
                )
            } else {
                String::new()
            };
            let generated = if property {
                ".note.gnu.property"
            } else {
                ".note.gnu.build-id"
            };
            for (aa, za, an, zn) in [
                (1, 6, ".note.a", ".note.z"),
                (2, 2, ".note.a", ".note.z"),
                (3, 3, ".note.a", ".note.z"),
                (2, 6, ".note.10", ".note.2"),
            ] {
                for reverse in [false, true] {
                    let a = format!(
                        ".section {an},\"a\",@note\n.p2align {aa}\n.globl anote\nanote: .long 4,4,77\n.asciz \"AAA\"\n.long 0xaaaa\n"
                    );
                    let z = format!(
                        ".section {zn},\"a\",@note\n.p2align {za}\n.globl znote\nznote: .long 4,4,88\n.asciz \"ZZZ\"\n.long 0xbbbb\n"
                    );
                    let source = if reverse {
                        format!(".text\n.globl _start\n_start: ret\n{z}{metadata}{a}")
                    } else {
                        format!(".text\n.globl _start\n_start: ret\n{a}{metadata}{z}")
                    };
                    let object = t.obj(
                        "sorted-notes.s",
                        &source,
                        if elf32 { &["-m32"] } else { &[] },
                    );
                    for partial in [false, true] {
                        for own in [false, true] {
                            let host = if own { generated } else { ".host" };
                            for sort in sorts {
                                for subalign in [1, 128] {
                                    for address in [0x9000, 0x9001] {
                                        let script = write_file(
                                            &t,
                                            "sorted-notes.ld",
                                            format!(
                                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} {address} : SUBALIGN({subalign}) {{ begin = .; *({sort}) end = .; }} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.data .bss) }} }}"
                                            ),
                                        );
                                        let mut expected = None;
                                        for (name, linker) in [
                                            ("gnu-sorted.out", PathBuf::from(ld)),
                                            (
                                                "bald-sorted.out",
                                                bald_test_support_base::bald_executable(),
                                            ),
                                        ] {
                                            let output = t.path(name);
                                            let mut command =
                                                script_command(linker, elf32, partial);
                                            if !property {
                                                command.arg("--build-id=0x01020304");
                                            }
                                            run_script(
                                                &mut command,
                                                &script,
                                                [&object].as_slice(),
                                                &output,
                                            );
                                            let observed = (
                                                repeated_section_snapshots(&output, host),
                                                repeated_section_snapshots(&output, ".tail"),
                                                ["begin", "end", "anote", "znote", "tail"]
                                                    .map(|name| sym(&output, name)),
                                            );
                                            assert_reference_snapshot(
                                                &mut expected,
                                                observed,
                                                format_args!(
                                                    "{elf32} {property} {aa} {za} {reverse} {partial} {own} {sort} {subalign} {address}"
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn metadata_hosts_retain_natural_alignment_and_body_boundaries() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let object = t.obj("metadata-host-alignment.s", ".text\n.globl _start\n_start: ret\n.section .note.a,\"a\",@note\n.p2align 6\n.globl anote\nanote: .long 4,4,77\n.asciz \"AAA\"\n.long 0xaaaa\n", if elf32 { &["-m32"] } else { &[] });
        for partial in [false, true] {
            for own in [false, true] {
                let host = if own { ".note.gnu.build-id" } else { ".host" };
                for sort in [".note.*", "SORT_BY_ALIGNMENT(.note.*)", "REVERSE(.note.*)"] {
                    for subalign in [1, 4, 128] {
                        for address in [0x9000, 0x9001] {
                            for prefix in ["", "BYTE(0xa5);"] {
                                let script = write_file(
                                    &t,
                                    "metadata-host-alignment.ld",
                                    format!(
                                        "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} {address} : SUBALIGN({subalign}) {{ {prefix} begin = .; *({sort}) end = .; BYTE(0x7b); after = .; }} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.data .bss) }} }}"
                                    ),
                                );
                                let mut expected = None;
                                for (name, linker) in [
                                    ("gnu-aligned.out", PathBuf::from(ld)),
                                    (
                                        "bald-aligned.out",
                                        bald_test_support_base::bald_executable(),
                                    ),
                                ] {
                                    let output = t.path(name);
                                    let mut command = note_command(linker, elf32, partial);
                                    run_script(&mut command, &script, &[&object], &output);
                                    let observed = (
                                        repeated_section_snapshots(&output, host),
                                        repeated_section_snapshots(&output, ".tail"),
                                        ["begin", "end", "after", "anote", "tail"]
                                            .map(|name| sym(&output, name)),
                                    );
                                    assert_reference_snapshot(
                                        &mut expected,
                                        observed,
                                        format_args!(
                                            "{elf32} {partial} {own} {sort} {subalign} {address} {prefix}"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn loaded_note_orphans_form_alignment_groups() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for (first, second) in [(2, 6), (6, 2), (4, 4)] {
            for reverse in [false, true] {
                let note = |name: &str, symbol: &str, power: u32, kind: u32| {
                    format!(
                        ".section {name},\"a\",@note\n.p2align {power}\n.globl {symbol}\n{symbol}: .long 4,4,{kind}\n.asciz \"TAG\"\n.long {kind}\n"
                    )
                };
                let a = note(".orphan.note.a", "orphan_a", first, 71);
                let b = note(".orphan.note.b", "orphan_b", second, 72);
                let source = format!(
                    ".text\n.globl _start\n_start: ret\n.section .rodata.first,\"a\",@progbits\n.byte 0x11\n.section .interp.input,\"a\",@progbits\n.asciz \"/dummy\"\n{}{}{}{}\n.section .orphan.ro,\"a\",@progbits\n.globl orphan_ro\norphan_ro: .byte 0xa8\n.section .orphan.rw,\"aw\",@progbits\n.globl orphan_rw\norphan_rw: .byte 0xb9\n",
                    note(".note.kept.a", "kept_a", 2, 61),
                    note(".note.kept.b", "kept_b", 3, 62),
                    if reverse { &b } else { &a },
                    if reverse { &a } else { &b }
                );
                let object = t.obj(
                    "note-orphan-groups.s",
                    &source,
                    if elf32 { &["-m32"] } else { &[] },
                );
                for partial in [false, true] {
                    for generated in [false, true] {
                        for prefix in ["", "BYTE(0xa5);"] {
                            for separated in [false, true] {
                                for interp in [false, true] {
                                    let interpreter = if interp {
                                        ".interp : { *(.interp.input) }"
                                    } else {
                                        "/DISCARD/ : { *(.interp.input) }"
                                    };
                                    let separator = if separated {
                                        ".between : { BYTE(0x6e); }"
                                    } else {
                                        ""
                                    };
                                    let generated_host = if generated {
                                        format!(
                                            ".note.gnu.build-id : {{ {prefix} *(.note.gnu.build-id) }}"
                                        )
                                    } else {
                                        String::new()
                                    };
                                    let script = write_file(
                                        &t,
                                        "note-orphan-groups.ld",
                                        format!(
                                            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {interpreter} .rodata : {{ *(.rodata.first) }} .keepa : {{ *(.note.kept.a) }} {separator} .keepb : {{ *(.note.kept.b) }} {generated_host} .tail : {{ BYTE(0x5a); }} /DISCARD/ : {{ *(.data .bss) }} }}"
                                        ),
                                    );
                                    let mut expected = None;
                                    for (name, linker) in [
                                        ("gnu-note-groups.out", PathBuf::from(ld)),
                                        (
                                            "bald-note-groups.out",
                                            bald_test_support_base::bald_executable(),
                                        ),
                                    ] {
                                        let output = t.path(name);
                                        let mut command = script_command(linker, elf32, partial);
                                        if generated {
                                            command.arg("--build-id=0x01020304");
                                        }
                                        run_script(
                                            &mut command,
                                            &script,
                                            [&object].as_slice(),
                                            &output,
                                        );
                                        let sections = [
                                            ".keepa",
                                            ".keepb",
                                            ".note.gnu.build-id",
                                            ".orphan.note.a",
                                            ".orphan.note.b",
                                            ".orphan.ro",
                                            ".orphan.rw",
                                            ".tail",
                                            ".between",
                                            ".interp",
                                        ]
                                        .map(|name| repeated_section_snapshots(&output, name));
                                        let values = [
                                            "kept_a",
                                            "kept_b",
                                            "orphan_a",
                                            "orphan_b",
                                            "orphan_ro",
                                            "orphan_rw",
                                        ]
                                        .map(|name| sym(&output, name));
                                        let observed = (sections, values);
                                        assert_reference_snapshot(
                                            &mut expected,
                                            observed,
                                            format_args!(
                                                "{elf32} {first} {second} {reverse} {partial} {generated} {prefix} {separated} {interp}"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn reserved_section_names_do_not_create_phantom_backend_storage() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let names = [
        ".interp",
        ".got",
        ".got.plt",
        ".igot",
        ".igot.plt",
        ".plt",
        ".iplt",
        ".glink",
        ".dynamic",
        ".dynsym",
        ".dynstr",
        ".hash",
        ".gnu.hash",
        ".gnu.version",
        ".gnu.version_d",
        ".gnu.version_r",
        ".rela.dyn",
        ".rel.dyn",
        ".relr.dyn",
        ".rela.plt",
        ".rel.plt",
        ".rela.iplt",
        ".rel.iplt",
        ".eh_frame",
        ".eh_frame_hdr",
        ".note.gnu.build-id",
        ".note.gnu.property",
        ".note.package",
        ".note.android.memtag",
    ];
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for alignment in [1, 64] {
            let object = t.obj("reserved-storage.s", &format!(".text\n.globl _start\n_start: ret\n.section .payload,\"a\",@progbits\n.balign {alignment}\n.globl raw_begin\nraw_begin: .byte 0xa1,0xb2,0xc3\n"), if elf32 { &["-m32"] } else { &[] });
            for partial in [false, true] {
                for name in names {
                    for prefix in ["", "BYTE(0x5d);"] {
                        let script = write_file(
                            &t,
                            "reserved-storage.ld",
                            format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {name} 0x9000 : {{ {prefix} begin = .; *(.payload) end = .; BYTE(0x7b); }} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.data .bss) }} }}"
                            ),
                        );
                        let mut expected = None;
                        for (output_name, linker) in [
                            ("gnu-reserved.out", PathBuf::from(ld)),
                            (
                                "bald-reserved.out",
                                bald_test_support_base::bald_executable(),
                            ),
                        ] {
                            let output = t.path(output_name);
                            let mut command = script_command(linker, elf32, partial);
                            run_script(&mut command, &script, [&object].as_slice(), &output);
                            // GNU assigns ABI-specific header types/flags to some reserved
                            // names even without a generated table. Check the requested
                            // storage and symbol boundaries independently of those defaults.
                            let storage: Vec<_> = repeated_section_snapshots(&output, name)
                                .into_iter()
                                .map(|(_, address, size, _, _, bytes)| (address, size, bytes))
                                .collect();
                            let observed = (
                                storage,
                                repeated_section_snapshots(&output, ".tail"),
                                ["begin", "end", "raw_begin", "tail"]
                                    .map(|name| sym(&output, name)),
                            );
                            assert_reference_snapshot(
                                &mut expected,
                                observed,
                                format_args!("{elf32} {alignment} {partial} {name} {prefix}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rebuilt_input_sorts_preserve_merged_blocks_and_scope_boundaries() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        for reverse in [false, true] {
            let a = ".section .note.str.a,\"aMS\",@progbits,1\n.asciz \"long-word\"\n";
            let b = ".section .note.str.b,\"aMS\",@progbits,1\n.asciz \"word\"\n";
            let source = format!(
                ".text\n.globl _start\n_start: ret\n{}{}",
                if reverse { b } else { a },
                if reverse { a } else { b }
            );
            let object = t.obj(
                "sorted-merged.s",
                &source,
                if elf32 { &["-m32"] } else { &[] },
            );
            for partial in [false, true] {
                for own in [false, true] {
                    let host = if own { ".note.gnu.build-id" } else { ".host" };
                    for sort in [
                        ".note.*",
                        "SORT_BY_ALIGNMENT(.note.*)",
                        "REVERSE(.note.*)",
                        "SORT_BY_NAME(SORT_BY_ALIGNMENT(.note.*))",
                    ] {
                        for subalign in [1, 4, 16] {
                            let script = write_file(
                                &t,
                                "sorted-merged.ld",
                                format!(
                                    "SECTIONS {{ .text 0x8000 : {{ *(.text) }} /DISCARD/ : {{ *(.data .bss) }} {host} 0x9000 : SUBALIGN({subalign}) {{ BYTE(0x5d); begin = .; *({sort}) end = .; BYTE(0x7b); after = .; }} .tail : {{ tail = .; BYTE(0x5a); }} }}"
                                ),
                            );
                            let mut expected = None;
                            for (name, linker) in [
                                ("gnu-merged-sort.out", PathBuf::from(ld)),
                                (
                                    "bald-merged-sort.out",
                                    bald_test_support_base::bald_executable(),
                                ),
                            ] {
                                let output = t.path(name);
                                let mut command = note_command(linker, elf32, partial);
                                run_script(&mut command, &script, &[&object], &output);
                                let observed = (
                                    repeated_section_snapshots(&output, host),
                                    repeated_section_snapshots(&output, ".tail"),
                                    ["begin", "end", "after", "tail"]
                                        .map(|name| sym(&output, name)),
                                );
                                assert_reference_snapshot(
                                    &mut expected,
                                    observed,
                                    format_args!(
                                        "{elf32} {reverse} {partial} {own} {sort} {subalign}"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn file_sort_uses_archive_provenance_instead_of_parentheses() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let names = [("a(z)", "a!"), ("p(z)/leaf", "p!/leaf"), ("α(z)", "α!")];
    let sorts = [
        "SORT(*)(.note.*)",
        "REVERSE(SORT(*))(.note.*)",
        "SORT(*)(SORT_BY_NAME(.note.*))",
        "SORT(*)(SORT_BY_ALIGNMENT(.note.*))",
        "SORT(*)(REVERSE(.note.*))",
        "REVERSE(SORT(*))(SORT_BY_ALIGNMENT(.note.*))",
    ];
    for elf32 in [false, true] {
        for (case, (left, right)) in names.iter().enumerate() {
            let mut objects = Vec::new();
            for (index, (name, power, value)) in [("left_note", 2, 0x22), ("right_note", 6, 0x11)]
                .iter()
                .enumerate()
            {
                let unique = if index == 0 && case != 1 {
                    format!(".type {name},@gnu_unique_object\n")
                } else {
                    String::new()
                };
                let object = t.obj(
                    &format!("file-origin-{elf32}-{case}-{index}.s"),
                    &format!(
                        ".section .note.payload.{name},\"a\",@note\n.p2align {power}\n.globl {name}\n{unique}{name}: .long 4,4,77\n.asciz \"TAG\"\n.long {value}\n"
                    ),
                    if elf32 { &["-m32"] } else { &[] },
                );
                let path = t.path(&format!(
                    "origin-{elf32}-{case}/objects/{}",
                    if index == 0 { left } else { right }
                ));
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::copy(object, &path).unwrap();
                objects.push(path);
            }
            for mode in [
                "objects",
                "start-lib",
                "archive",
                "whole",
                "thin",
                "thin-whole",
            ] {
                let inputs: Vec<_> = if matches!(mode, "objects" | "start-lib") {
                    objects.clone()
                } else {
                    objects
                        .iter()
                        .enumerate()
                        .map(|(index, object)| {
                            let archive = t.path(&format!(
                                "origin-{elf32}-{case}/{mode}/{}",
                                if index == 0 { left } else { right }
                            ));
                            std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
                            assert_success(
                                &std::process::Command::new("ar")
                                    .arg(if mode.starts_with("thin") {
                                        "rcsT"
                                    } else {
                                        "rcs"
                                    })
                                    .arg(&archive)
                                    .arg(object)
                                    .output()
                                    .unwrap(),
                            );
                            archive
                        })
                        .collect()
                };
                for partial in [false, true] {
                    for generated in [false, true] {
                        for own in [false, true] {
                            for subalign in [1, 128] {
                                for sort in sorts {
                                    let host = if own { ".note.gnu.build-id" } else { ".host" };
                                    let script = write_file(
                                        &t,
                                        "file-origin.ld",
                                        format!(
                                            "SECTIONS {{ {host} 0x9001 : SUBALIGN({subalign}) {{ begin = .; {sort} end = .; BYTE(0x7b); }} .tail : {{ tail = .; BYTE(0x5a); }} /DISCARD/ : {{ *(.text .data .bss) }} }}"
                                        ),
                                    );
                                    let mut expected = None;
                                    for gnu in [true, false] {
                                        let output = t.path(if gnu {
                                            "file-origin-gnu"
                                        } else {
                                            "file-origin-bald"
                                        });
                                        let mut command = if gnu {
                                            std::process::Command::new(ld)
                                        } else {
                                            std::process::Command::new(
                                                bald_test_support_base::bald_executable(),
                                            )
                                        };
                                        if elf32 {
                                            command.args(["-m", "elf_i386"]);
                                        }
                                        if partial {
                                            command.arg("-r");
                                        }
                                        if generated {
                                            command.arg("--build-id=0x01020304");
                                        }
                                        command.args([
                                            "--undefined=left_note",
                                            "--undefined=right_note",
                                        ]);
                                        if mode.ends_with("whole") {
                                            command.arg("--whole-archive");
                                        }
                                        // GNU bfd has no start-lib option. With both roots required,
                                        // eagerly naming the same objects gives the reference layout.
                                        if mode == "start-lib" && !gnu {
                                            command.arg("--start-lib");
                                        }
                                        command.args(&inputs);
                                        if mode == "start-lib" && !gnu {
                                            command.arg("--end-lib");
                                        }
                                        if mode.ends_with("whole") {
                                            command.arg("--no-whole-archive");
                                        }
                                        assert_success(
                                            &command
                                                .arg("-T")
                                                .arg(&script)
                                                .arg("-o")
                                                .arg(&output)
                                                .output()
                                                .unwrap(),
                                        );
                                        let observed = (
                                            repeated_section_snapshots(&output, host),
                                            repeated_section_snapshots(&output, ".tail"),
                                            ["begin", "end", "left_note", "right_note", "tail"]
                                                .map(|name| sym(&output, name)),
                                            std::fs::read(&output).unwrap()[7],
                                        );
                                        assert_reference_snapshot(
                                            &mut expected,
                                            observed,
                                            format_args!(
                                                "{elf32} {case} {mode} {partial} {generated} {own} {subalign} {sort}"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn virtual_common_blocks_keep_the_merged_property_note() {
    if !x86_64_host() {
        return;
    }
    // `*(.bss COMMON)` places each file's COMMON after its own .bss, through
    // a virtual block per owning file. Those blocks carry no notes and must
    // not count as objects lacking the IBT/SHSTK property, as GNU ld keeps it.
    const PROPERTY: &str = ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4, 16, 5\n\
        .asciz \"GNU\"\n.long 0xc0000002, 4, 3\n.p2align 3\n";
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        &format!(".text\n.globl _start\n_start: ret\n.bss\n.zero 8\n.comm ca,8,8\n{PROPERTY}"),
        &[],
    );
    t.compile(
        "b.s",
        &format!(".text\nret\n.bss\n.zero 4\n.comm cb,16,8\n{PROPERTY}"),
        &[],
    );
    let script = "SECTIONS { .text 0x400000 : { *(.text) } .bss : { *(.bss COMMON) } }";
    let out = link_ok(&t, "property", script, &[]);
    let secs = section_table(&out);
    assert!(
        secs.iter().any(|(name, ..)| name == ".note.gnu.property"),
        "{secs:?}"
    );
    if let Some(ld) = system_ld() {
        let gnu = t.path("property-gnu");
        let script = write_file(&t, "property-gnu.ld", script);
        assert_success(
            &std::process::Command::new(ld)
                .arg("-T")
                .arg(&script)
                .args([t.path("a.o"), t.path("b.o")])
                .arg("-o")
                .arg(&gnu)
                .output()
                .unwrap(),
        );
        let gnu_secs = section_table(&gnu);
        assert!(
            gnu_secs
                .iter()
                .any(|(name, ..)| name == ".note.gnu.property")
        );
        for symbol in ["ca", "cb"] {
            assert_eq!(
                symbol_value(&out, symbol),
                symbol_value(&gnu, symbol),
                "{symbol}"
            );
        }
    }
}

fn run_script<P: AsRef<std::ffi::OsStr>>(
    command: &mut std::process::Command,
    script: &Path,
    inputs: &[P],
    output: &Path,
) {
    assert_success(
        &command
            .arg("-T")
            .arg(script)
            .args(inputs)
            .arg("-o")
            .arg(output)
            .output()
            .unwrap(),
    );
}

fn link_reference(t: &TestDir, name: &str, object: &Path, partial: bool) -> PathBuf {
    let output = t.path(name);
    let mut command = std::process::Command::new(bald_test_support_base::bald_executable());
    if partial {
        command.arg("-r");
    }
    assert_success(&command.arg(object).arg("-o").arg(&output).output().unwrap());
    output
}

fn note_command(linker: PathBuf, elf32: bool, partial: bool) -> std::process::Command {
    let mut command = script_command(linker, elf32, partial);
    command.arg("--build-id=0x01020304");
    command
}

fn script_command(linker: PathBuf, elf32: bool, partial: bool) -> std::process::Command {
    let mut command = std::process::Command::new(linker);
    if elf32 {
        command.args(["-m", "elf_i386"]);
    }
    if partial {
        command.arg("-r");
    }
    command
}

fn assemble_attributes(t: &TestDir, name: &str, source: &str, elf32: bool) -> PathBuf {
    let source = write_file(t, &format!("{name}.s"), source);
    let object = t.path(&format!("{name}.o"));
    assert_success(
        &std::process::Command::new("riscv64-linux-gnu-as")
            .args(if elf32 {
                &["-march=rv32i", "-mabi=ilp32"][..]
            } else {
                &["-march=rv64i", "-mabi=lp64"][..]
            })
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap(),
    );
    object
}

fn assert_reference_snapshot<T: std::fmt::Debug + PartialEq>(
    expected: &mut Option<T>,
    observed: T,
    context: std::fmt::Arguments<'_>,
) {
    if let Some(previous) = expected.as_ref() {
        assert_eq!(&observed, previous, "{context}");
    }
    *expected = Some(observed);
}

fn section_hex_words(path: &Path, selector: &str) -> Vec<String> {
    readelf_ok(&["-x", selector], path)
        .lines()
        .filter(|line| line.trim_start().starts_with("0x"))
        .map(|line| {
            line.split_whitespace()
                .skip(1)
                .take_while(|word| {
                    word.len().is_multiple_of(2) && word.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .collect()
        })
        .collect()
}

/// The flags column `readelf -SW` prints for `section`.
fn section_flags(exe: &Path, section: &str) -> String {
    let table = readelf_ok(&["-SW"], exe);
    let line = (table.lines())
        .find(|l| l.contains(&format!(" {section} ")))
        .unwrap_or_else(|| panic!("no section {section}:\n{table}"));
    let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
    fields[6].to_string()
}

/// A body of nothing but data commands takes the flags BFD's special-section
/// table gives its name, as GNU ld's does: `.data : { QUAD(0) }` is writable
/// (a program incrementing it must not fault), `.text.x` executable, `.tdata`
/// TLS and x86-64's `.ldata` writable. Other names stay read-only, and an
/// assignment ahead of the data still makes them writable.
#[test]
fn data_only_bodies_take_their_flags_from_their_names() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".text\n.globl _start\n_start: incq counter(%rip)\n mov counter(%rip), %rdi\n\
         add $41, %rdi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let exe = link_ok(
        &t,
        "flags",
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) }\n\
         . = ALIGN(0x1000); counter = .; .data : { QUAD(0) }\n\
         .text.x : { QUAD(0) } .tdata : { QUAD(0) } .ldata : { QUAD(0) }\n\
         .lrodata : { QUAD(0) } .foo : { QUAD(0) } .bar : { x = .; QUAD(0) } }\n",
        &[],
    );
    let flags =
        [".data", ".text.x", ".tdata", ".foo", ".bar"].map(|name| section_flags(&exe, name));
    assert_eq!(flags, ["WA", "AX", "WAT", "A", "WA"]);
    // x86-64's `.ldata` is writable too (ld also marks it large, `l`).
    assert!(section_flags(&exe, ".ldata").starts_with("WA"));
    assert_eq!(
        std::process::Command::new(&exe).status().unwrap().code(),
        Some(42)
    );
}

/// Inside a section `.` is relative to it, and so is `ALIGN(., n)`: from
/// .s at 0x1003, three bytes in, it moves to offset 16 (0x1013), where
/// `ALIGN(n)` would round the address. GNU ld's values.
#[test]
fn align_of_dot_in_a_section_aligns_the_offset() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let exe = link_ok(
        &t,
        "align",
        "SECTIONS { . = 0x1000; .text : { *(.text) }\n\
         .s 0x1003 : { BYTE(1) BYTE(2) BYTE(3) . = ALIGN(., 16); x = .; BYTE(4) }\n\
         .t 0x2005 : { . = ALIGN(., 8); z = .; BYTE(1) } y = ALIGN(., 16); }\n",
        &[],
    );
    assert_eq!(
        [sym(&exe, "x"), sym(&exe, "z"), sym(&exe, "y")],
        [0x1013, 0x2005, 0x2010]
    );
    let secs = section_table(&exe);
    assert!(secs.iter().any(|s| s.0 == ".s" && s.2 == 0x11), "{secs:?}");
}

/// A description named for a section the linker makes keeps it even when
/// none of its patterns match it: the dynamic relocations stay in
/// `.rela.dyn`, where the script put it, between `__rela_start` and
/// `__rela_end` (ld names them for their section, `.rela.data`, which the
/// body's patterns name), instead of becoming an orphan.
#[test]
fn linker_made_sections_stay_in_their_own_description() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n.text\n_start: ret\n.data\n.quad _start\n",
        &[],
    );
    let exe = link_ok(
        &t,
        "rela",
        "SECTIONS { . = SIZEOF_HEADERS;\n\
         .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) } .gnu.hash : { *(.gnu.hash) }\n\
         .rela.dyn : { __rela_start = .; *(.rela.text .rela.text.*)\n\
         *(.rela.data .rela.data.*) __rela_end = .; }\n\
         .text : { *(.text) } .dynamic : { *(.dynamic) } .data : { *(.data) } }\n",
        &["-pie"],
    );
    let secs = section_table(&exe);
    let index = |name: &str| secs.iter().position(|s| s.0 == name).unwrap();
    assert_eq!(index(".rela.dyn"), index(".gnu.hash") + 1, "{secs:?}");
    let rela = &secs[index(".rela.dyn")];
    assert_eq!(rela.2, 24, "{secs:?}");
    assert_eq!(
        [sym(&exe, "__rela_start"), sym(&exe, "__rela_end")],
        [rela.1, rela.1 + 24]
    );
}

/// `DATA_SEGMENT_RELRO_END(24, .)` ends the RELRO region 24 bytes into what
/// follows (`.got.plt`'s reserved words): `.` stops 24 bytes short of the
/// page. Under `-z norelro` it is `.` itself and DATA_SEGMENT_ALIGN keeps
/// the page offset. GNU ld's addresses.
#[test]
fn relro_end_leaves_its_offset_and_norelro_ignores_it() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".text\n.globl _start\n_start: ret\n.section .data.rel.ro,\"aw\"\n.quad 1\n\
         .data\n.quad 2\n",
        &[],
    );
    let script = "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) }\n\
         . = DATA_SEGMENT_ALIGN(0x1000, 0x1000); .data.rel.ro : { *(.data.rel.ro) }\n\
         . = DATA_SEGMENT_RELRO_END(24, .); after = .;\n\
         .data : { *(.data) } . = DATA_SEGMENT_END(.); }\n";
    let addr = |exe: &Path, name: &str| {
        let secs = section_table(exe);
        secs.iter().find(|s| s.0 == name).unwrap().1
    };
    let relro = link_ok(&t, "relro", script, &["-z", "relro"]);
    assert_eq!(sym(&relro, "after"), 0x401fe8);
    assert_eq!(addr(&relro, ".data.rel.ro"), 0x401fe0);
    let norelro = link_ok(&t, "norelro", script, &["-z", "norelro"]);
    let (text, start) = (addr(&norelro, ".text"), addr(&norelro, ".data.rel.ro"));
    assert_eq!(
        start,
        (text + 1).next_multiple_of(0x1000) + ((text + 1) & 0xfff)
    );
    assert_eq!(sym(&norelro, "after"), start + 8);
}

/// `--wrap=foo` renames what a `--defsym` alias and a script expression
/// read, as it renames an undefined reference, in GNU ld and lld alike:
/// `foo` reads `__wrap_foo` and `__real_foo` reads `foo`. Assigned names
/// keep their spelling.
#[test]
fn wrap_renames_defsym_and_script_reads() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "w.s",
        ".text\n.globl _start\n_start: ret\n.globl foo\nfoo: ret\n\
         .globl __wrap_foo\n__wrap_foo: nop\nret\n",
        &[],
    );
    let assigns = "s1 = foo; s2 = __real_foo; s3 = DEFINED(__real_foo) ? __real_foo : 1;";
    let input = write_file(&t, "input.ld", assigns);
    let defsyms = ["--wrap=foo", "--defsym=a1=foo", "--defsym=a2=__real_foo"];
    for (name, implicit) in [("as-t", false), ("as-input", true)] {
        let mut args = defsyms.to_vec();
        if implicit {
            args.push(input.to_str().unwrap());
        }
        let exe = if implicit {
            t.link_ok(&args)
        } else {
            link_ok(&t, name, assigns, &args)
        };
        let (foo, wrapper) = (sym(&exe, "foo"), sym(&exe, "__wrap_foo"));
        assert_ne!(foo, wrapper);
        for (symbol, want) in [("a1", wrapper), ("a2", foo), ("s1", wrapper), ("s2", foo)] {
            assert_eq!(sym(&exe, symbol), want, "{name}: {symbol}");
        }
        assert_eq!(sym(&exe, "s3"), foo, "{name}: s3");
    }
}

/// The later of `-T s.ld` and `--defsym` decides a name both assign, as
/// GNU ld and lld assign them in command-line order. A script's PROVIDE
/// never competes with a `--defsym`.
#[test]
fn later_of_script_and_defsym_assignment_wins() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("m.s", OBJECT, &[]);
    let assigns = "marker = 0x1000; PROVIDE(kept = 0x10);";
    let sections = format!("SECTIONS {{ .text : {{ *(.text) }} }}\n{assigns}");
    for (kind, script) in [("plain", assigns.to_string()), ("sections", sections)] {
        let script = write_file(&t, &format!("{kind}.ld"), &script);
        let script = script.to_str().unwrap();
        // Each value, and whether it counts from `_start`.
        for (defsym, relative, value) in [
            ("marker=0x2000", false, 0x2000),
            ("marker=_start", true, 0),
            ("marker=_start+1", true, 1),
        ] {
            let after = t.link_ok(&["-T", script, "--defsym", defsym, "--defsym", "kept=7"]);
            let want = value + if relative { sym(&after, "_start") } else { 0 };
            assert_eq!(sym(&after, "marker"), want, "{kind}: -T then {defsym}");
            assert_eq!(sym(&after, "kept"), 7, "{kind}: -T then {defsym}");
            let before = t.link_ok(&["--defsym", defsym, "--defsym", "kept=7", "-T", script]);
            assert_eq!(sym(&before, "marker"), 0x1000, "{kind}: {defsym} then -T");
            assert_eq!(sym(&before, "kept"), 7, "{kind}: {defsym} then -T");
        }
        let both = ["--defsym=marker=2", "-T", script, "--defsym=marker=3"];
        assert_eq!(sym(&t.link_ok(&both), "marker"), 3, "{kind}: both sides");
    }
}

/// Without a `.dynamic` in the output, nothing defines `_DYNAMIC`: a
/// strong reference to it is undefined in a static executable, as in GNU
/// ld and lld, while a weak one stays zero for glibc's static startup.
#[test]
fn dynamic_is_undefined_without_a_dynamic_section() {
    if !x86_64_host() {
        return;
    }
    let source =
        |weak: &str| format!("{weak}.text\n.globl _start\n_start: lea _DYNAMIC(%rip), %rax\nret\n");
    let mut strong = TestDir::new();
    strong.compile("s.s", &source(""), &[]);
    let (_, output) = strong.link(&["-static"]);
    assert!(
        !output.status.success(),
        "a strong _DYNAMIC links statically"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("_DYNAMIC"), "{stderr}");
    let pie = strong.link_ok(&["-pie"]);
    let dynamic = section_table(&pie).into_iter().find(|s| s.0 == ".dynamic");
    assert_eq!(sym(&pie, "_DYNAMIC"), dynamic.expect(".dynamic").1);
    let mut weak = TestDir::new();
    weak.compile("w.s", &source(".weak _DYNAMIC\n"), &[]);
    let exe = weak.link_ok(&["-static"]);
    assert_eq!(symbol_value(&exe, "_DYNAMIC").unwrap_or(0), 0);
}

#[test]
fn insert_groups_can_own_their_anchor() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.obj("own-anchor.s", ".text\n.globl _start\n_start: ret\n.section .first,\"aw\"\n.byte 1\n.section .last,\"aw\"\n.byte 2\n.data\n.byte 3\n", &[]);
    for direction in ["BEFORE", "AFTER"] {
        let script = write_file(
            &t,
            "own-anchor.ld",
            format!(
                "SECTIONS {{ .first : {{ *(.first) }} .text : {{ *(.text) }} .last : {{ *(.last) }} }} INSERT {direction} .text;"
            ),
        );
        let mut expected = None;
        for linker in [PathBuf::from(ld), bald_test_support_base::bald_executable()] {
            let output = t.path("own-anchor.out");
            assert_success(
                &std::process::Command::new(linker)
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .unwrap(),
            );
            let names: Vec<_> = section_table(&output)
                .into_iter()
                .filter(|section| {
                    [".first", ".text", ".last", ".data"].contains(&section.0.as_str())
                })
                .map(|section| section.0)
                .collect();
            assert_reference_snapshot(&mut expected, names, format_args!("{direction}"));
        }
    }
}

/// In an output section an unspaced `sym=.;` is one filename token to both
/// reference lexers: GNU ld 2.44 fails with "cannot find empty_start=.",
/// and LLD 23 links, matching no file and leaving the symbol undefined.
#[test]
fn unspaced_output_section_assignment_is_a_filename() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let script = "SECTIONS { .text : { empty_start=.; *(.text) } }";
    let err = link_err(&t, "unspaced", script, &[]);
    assert!(err.contains("empty_start=."), "{err}");
    let spaced = link_ok(&t, "spaced", &script.replace('=', " = "), &[]);
    let text = section_table(&spaced)
        .into_iter()
        .find(|section| section.0 == ".text")
        .unwrap();
    assert_eq!(sym(&spaced, "empty_start"), text.1);
    let path = write_file(&t, "lld.ld", script);
    let exe = t.path("lld-out");
    let out = std::process::Command::new(bald_test_support_base::bald_executable())
        .args(["-flavor", "gnu", "-T"])
        .arg(&path)
        .arg("-o")
        .arg(&exe)
        .arg(t.path("a.o"))
        .output()
        .unwrap();
    assert_success(&out);
    assert_eq!(symbol_value(&exe, "empty_start"), None);
}

#[test]
fn adjacent_notes_share_a_header_before_address_replay() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("adjacent-notes.s", ".globl _start\n_start: ret\n.section .note.a,\"a\",@note\n.balign 4\n.long 4,4,1\n.asciz \"GNU\"\n.long 0\n.section .note.b,\"a\",@note\n.balign 4\n.long 4,4,2\n.asciz \"GNU\"\n.long 0\n", &[]);
    for descriptions in ["", ".note.a : { *(.note.a) } .note.b : { *(.note.b) }"] {
        let script = format!(
            "SECTIONS {{ . = 0x400000 + SIZEOF_HEADERS; {descriptions} .text : {{ *(.text) }} }}"
        );
        let exe = link_ok(&t, "adjacent-notes", &script, &[]);
        let headers = readelf_ok(&["-lW"], &exe);
        assert_eq!(
            headers
                .lines()
                .filter(|line| line.trim_start().starts_with("NOTE "))
                .count(),
            1,
            "{headers}"
        );
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).unwrap();
        }
        let path = write_file(&t, "lld-notes.ld", &script);
        assert_success(
            &std::process::Command::new(&lld)
                .arg("-T")
                .arg(path)
                .args(&t.objects)
                .arg("-o")
                .arg(&exe)
                .output()
                .unwrap(),
        );
        assert_eq!(
            readelf_ok(&["-lW"], &exe)
                .lines()
                .filter(|line| line.trim_start().starts_with("NOTE "))
                .count(),
            1
        );
    }
}

#[test]
fn synthetic_bss_hosts_keep_program_header_accounting() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("synthetic-bss.s", ".text\n.globl f\nf: .cfi_startproc\nret\n.cfi_endproc\n.bss\n.zero 8\n.section .tm_clone_table,\"aw\"\n.quad 0\n", &[]);
    for name in [".dynamic", ".eh_frame_hdr", ".got.plt"] {
        let script =
            format!("SECTIONS {{ {name} : {{ *({name}) *(.bss .bss.*) }} }} INSERT AFTER .data;");
        link_ok(&t, "synthetic-bss", &script, &["-shared", "--eh-frame-hdr"]);
    }
}

#[test]
fn empty_dynamic_relocation_claim_does_not_capture_plt() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("plt-only.s", ".text\n.globl f\nf: call g@PLT\nret\n", &[]);
    for name in [".rela.dyn", ".claimed"] {
        let script = format!("SECTIONS {{ {name} : {{ *(.rela.dyn) }} }} INSERT AFTER .data;");
        let exe = link_ok(&t, "plt-only", &script, &["-shared"]);
        assert!(readelf_ok(&["-SW"], &exe).contains(".rela.plt"));
    }
}

#[test]
fn low_text_addresses_leave_headers_unmapped() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("low-text.s", OBJECT, &[]);
    for address in ["0", "0x10", "0x100", "0x800"] {
        let (exe, result) = t.link(&[&format!("-Ttext={address}")]);
        assert_success(&result);
        assert_eq!(
            section_table(&exe)
                .iter()
                .find(|s| s.0 == ".text")
                .unwrap()
                .1,
            u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap()
        );
    }
}

#[test]
fn lld_header_page_offsets_and_unmapped_header_size() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile("header-page.s", OBJECT, &[]);
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).unwrap();
    for arg in ["-Ttext=0x200200", "--section-start=.data=0x200300"] {
        let exe = t.path("header-page");
        assert_success(
            &std::process::Command::new(&lld)
                .arg(arg)
                .arg(&obj)
                .arg("-o")
                .arg(&exe)
                .output()
                .unwrap(),
        );
    }
    let script = write_file(
        &t,
        "unmapped.ld",
        "SECTIONS { . = 0x400000; .text : { *(.text) } h = SIZEOF_HEADERS; .data : { *(.data) } }",
    );
    let exe = t.path("unmapped");
    assert_success(
        &std::process::Command::new(&lld)
            .arg(&obj)
            .arg("-T")
            .arg(script)
            .arg("-o")
            .arg(&exe)
            .output()
            .unwrap(),
    );
    assert_eq!(sym(&exe, "h"), 0x158);
}

#[test]
fn congruent_user_loads_cannot_remove_execute_permission() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "page-permissions.s",
        ".globl _start\n_start: ret\n.data\n.quad 7\n",
        &[],
    );
    for (text, data) in [("0x400000", "0x400100"), ("0x10000", "0x10800")] {
        let (_, result) = t.link(&[&format!("-Ttext={text}"), &format!("-Tdata={data}")]);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("share a 0x1000-byte page"));
    }
}

#[test]
fn arm_xosegment_preserves_purecode_layout() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = write_file(
        &t,
        "pure.s",
        ".globl _start\n.section .text.p,\"axy\"\n_start: bx lr\n.section .rodata,\"a\"\n.long 1\n.data\n.long 2\n",
    );
    let object = t.path("pure.o");
    let result = std::process::Command::new("llvm-mc")
        .args(["-triple=armv7a-none-eabi", "-filetype=obj"])
        .arg(source)
        .arg("-o")
        .arg(&object)
        .output();
    let Ok(result) = result else {
        return;
    };
    assert_success(&result);
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).unwrap();
    for partial in [false, true] {
        let mut images = Vec::new();
        for xo in [false, true] {
            let exe = t.path("pure");
            let mut command = std::process::Command::new(&lld);
            if partial {
                command.arg("-r");
            }
            if xo {
                command.arg("--xosegment");
            }
            assert_success(&command.arg(&object).arg("-o").arg(&exe).output().unwrap());
            images.push(std::fs::read(exe).unwrap());
        }
        assert_eq!(images[0], images[1]);
    }
}

mod correctness_batch;

#[test]
fn low_data_does_not_rewind_readonly_layout() {
    if !x86_64_host() { return; }
    for elf32 in [false, true] {
        let mut t = TestDir::new();
        t.compile("low-data.s", OBJECT, if elf32 { &["-m32"] } else { &[] });
        for address in ["0x10", "0x100", "0x800"] {
            let placement = format!("-Tdata={address}");
            let mut args = vec!["-Ttext=0x400000", placement.as_str()];
            if elf32 { args.extend(["-m", "elf_i386"]); }
            let (exe, result) = t.link(&args);
            assert_success(&result);
            let sections = section_table(&exe);
            assert_eq!(sections.iter().find(|s| s.0 == ".rodata").unwrap().1, 0x401000);
        }
    }
}

#[test]
fn raw_images_allow_sections_on_the_same_page() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "boot.s",
        ".globl _start\n_start: nop\n.data\n.byte 42\n",
        &[],
    );
    for format in ["binary", "ihex", "srec"] {
        let (exe, result) = t.link(&[
            &format!("--oformat={format}"),
            "-Ttext=0x7c00",
            "-Tdata=0x7d00",
        ]);
        assert_success(&result);
        if format == "binary" {
            let bytes = std::fs::read(exe).unwrap();
            assert_eq!(bytes.len(), 257);
            assert_eq!(bytes[0], 0x90);
            assert_eq!(bytes[256], 42);
        }
    }
}

#[test]
fn large_code_end_is_after_empty_bss() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "large.s",
        ".globl _start\n_start: ret\n.section .ltext,\"axl\",@progbits\nret\n",
        &[],
    );
    for args in [
        vec![],
        vec!["-z", "noseparate-code"],
        vec!["-Ttext=0x500000"],
    ] {
        let (exe, result) = t.link(&args);
        assert_success(&result);
        assert!(sym(&exe, "_end") >= sym(&exe, "__bss_start"));
    }
}

#[test]
fn empty_x86_backend_anchors_follow_statement_order() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("anchors.s", ".globl _start\n_start: ret\n.section .rodata,\"a\"\n.quad 1\n.data\n.quad 3\n.section my_hooks,\"aw\"\n.quad 9\n.bss\n.zero 8\n", &[]);
    for name in [".iplt", ".got.plt", ".igot.plt"] {
        let leading = link_ok(
            &t,
            "leading",
            &format!(
                "SECTIONS {{ . = SIZEOF_HEADERS; {name} : {{ *({name}) }} .text : {{ *(.text) }} .rodata : {{ *(.rodata) }} . = ALIGN(0x1000); }}"
            ),
            &["-static"],
        );
        assert!(
            section_table(&leading)
                .iter()
                .find(|s| s.0 == ".bss")
                .unwrap()
                .1
                > section_table(&leading)
                    .iter()
                    .find(|s| s.0 == ".text")
                    .unwrap()
                    .1
        );
        let trailing = link_ok(
            &t,
            "trailing",
            &format!(
                "SECTIONS {{ .text : {{ *(.text) }} .rodata : {{ *(.rodata) }} . = ALIGN(0x1000); {name} : {{ *({name}) }} }}"
            ),
            &["-static"],
        );
        assert_eq!(
            section_table(&trailing)
                .iter()
                .find(|s| s.0 == ".bss")
                .unwrap()
                .1,
            0x1000
        );
    }
}

#[test]
fn inserted_nobits_before_data_keeps_relro() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("relro.s", ".globl _start\n_start: ret\n.section .data.rel.ro,\"aw\"\n.quad _start\n.data\n.quad 1\n.section .mybs,\"aw\",@nobits\n.zero 8\n", &[]);
    for anchor in [".eh_frame", ".gcc_except_table"] {
        let exe = link_ok(
            &t,
            "relro",
            &format!("SECTIONS {{ .ins : {{ *(.mybs) }} }} INSERT AFTER {anchor};"),
            &["-pie"],
        );
        assert!(readelf_ok(&["-lW"], &exe).contains("GNU_RELRO"));
    }
}

#[test]
fn evaluated_header_size_arms_control_header_mapping() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("headers.s", OBJECT, &[]);
    for (expr, loaded) in [
        ("1 ? 1 : SIZEOF_HEADERS", false),
        ("0 ? SIZEOF_HEADERS : 1", false),
        ("DEFINED(load_headers) ? SIZEOF_HEADERS : 0", false),
        ("1 ? SIZEOF_HEADERS : 0", true),
    ] {
        let exe = link_ok(
            &t,
            "headers",
            &format!(
                "SECTIONS {{ . = 0x1000000; .text : {{ *(.text) }} .rodata : {{ *(.rodata) }} .data : {{ *(.data) }} .bss : {{ *(.bss) }} x = {expr}; }}"
            ),
            &[],
        );
        assert_eq!(
            readelf_ok(&["-lW"], &exe).contains("0x0000000000fff000"),
            loaded,
            "{expr}"
        );
    }
}

#[test]
fn unpaged_explicit_sections_keep_kernel_mappings_and_sparse_gaps() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("unpaged.s", ".globl _start\n_start: mov value(%rip),%edi\nmov $60,%eax\nsyscall\n.data\nvalue: .long 7\n.bss\n.zero 8\n", &[]);
    for magic in ["-n", "-N"] {
        for placement in [
            "-Tdata=0x401100",
            "-Tbss=0x401100",
            "-Tdata=0x800000",
            "-Tdata=0x400088",
        ] {
            let (exe, result) = t.link(&[magic, placement]);
            assert_success(&result);
            assert_eq!(
                std::process::Command::new(&exe).status().unwrap().code(),
                Some(7)
            );
            assert!(std::fs::metadata(exe).unwrap().len() < 0x10000);
        }
        let (_, result) = t.link(&[magic, "-Tdata=0x10"]);
        assert_success(&result);
    }
}

#[test]
fn gc_empty_x86_data_uses_the_default_script_cursor() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let object = t.compile("empty.s", ".globl _start\n_start: lea k(%rip),%rax\nret\n.section .rodata.z,\"a\"\nk: .quad 2\n.section .data.x,\"aw\"\n.quad 1\n.section .bss.y,\"aw\",@nobits\n.zero 64\n", &[]);
    for mode in [
        vec![],
        vec!["-n"],
        vec!["-N"],
        vec!["-z", "noseparate-code"],
        vec!["-z", "max-page-size=0x4000"],
        vec!["-z", "norelro", "-z", "noseparate-code"],
    ] {
        let mut args = vec!["--gc-sections"];
        args.extend(mode);
        let (exe, result) = t.link(&args);
        assert_success(&result);
        let reference = t.path("reference");
        assert_success(
            &std::process::Command::new(ld)
                .args(&args)
                .arg(&object)
                .arg("-o")
                .arg(&reference)
                .output()
                .unwrap(),
        );
        for name in ["_edata", "__bss_start", "_end"] {
            assert_eq!(sym(&exe, name), sym(&reference, name), "{args:?} {name}");
        }
    }
}

#[test]
fn gc_empty_cross_target_data_uses_its_emulation_cursor() {
    let clang = std::env::var("BALD_TEST_CLANG").unwrap_or_else(|_| "clang".into());
    if !std::process::Command::new(&clang)
        .arg("--version")
        .output()
        .is_ok_and(|r| r.status.success())
    {
        return;
    }
    for (target, emulation, instruction, nmagic, separate) in [
        (
            "aarch64-linux-gnu",
            "aarch64linux",
            "adrp x0,k",
            0x410088,
            0x430008,
        ),
        (
            "riscv64-linux-gnu",
            "elf64lriscv",
            "lui a0,%hi(k)",
            0x110c0,
            0x13008,
        ),
    ] {
        let mut t = TestDir::new();
        let option = if target.starts_with("riscv") { ".option norvc\n" } else { "" };
        let source = write_file(
            &t,
            "cross.s",
            format!(
                "{option}.globl _start\n_start: {instruction}\nret\n.section .rodata.z,\"a\"\nk: .quad 2\n.section .data.x,\"aw\"\n.quad 1\n.section .bss.y,\"aw\",@nobits\n.zero 64\n"
            ),
        );
        let object = t.path("cross.o");
        assert_success(
            &std::process::Command::new(&clang)
                .args(["-target", target, "-c"])
                .arg(source)
                .arg("-o")
                .arg(&object)
                .output()
                .unwrap(),
        );
        t.objects.push(object);
        for (mode, expected) in [
            (vec!["-n"], nmagic),
            (vec!["-z", "separate-code"], separate),
        ] {
            let mut args = vec!["-m", emulation, "--gc-sections"];
            args.extend(mode);
            let (exe, result) = t.link(&args);
            assert_success(&result);
            for name in ["_edata", "__bss_start", "_end"] {
                assert_eq!(sym(&exe, name), expected, "{target} {args:?} {name}");
            }
        }
        if target.starts_with("aarch64") {
            let (exe, result) = t.link(&["-m", emulation, "--gc-sections", "-pie"]);
            assert_success(&result);
            assert_eq!(sym(&exe, "_end"), 0x20000);
        }
    }
}

#[test]
fn byte_commands_only_load_headers_for_evaluated_size_operands() {
    if !x86_64_host() { return; }
    let mut t = TestDir::new();
    t.compile("header-data.s", OBJECT, &[]);
    for (expr, loaded) in [("0 ? SIZEOF_HEADERS : 1", false), ("1 ? SIZEOF_HEADERS : 0", true)] {
        let exe = link_ok(&t, "header-data", &format!("SECTIONS {{ . = 0x1000000; .text : {{ *(.text) }} .rodata : {{ *(.rodata) }} .data : {{ QUAD({expr}) *(.data) }} .bss : {{ *(.bss) }} }}"), &[]);
        assert_eq!(readelf_ok(&["-lW"], &exe).contains("0x0000000000fff000"), loaded);
    }
}

#[test]
fn real_plt_slots_remain_writable_for_lazy_binding() {
    if !x86_64_host() { return; }
    let mut t = TestDir::new();
    let obj = t.compile("lazy.c", "#include <stdio.h>\nint main(void) { puts(\"lazy\"); puts(\"lazy\"); return 0; }\n", &[]);
    let exe = t.path("lazy");
    assert_success(&driver(&t, "cc").arg(obj).arg("-Wl,-z,lazy").arg("-o").arg(&exe).output().unwrap());
    let result = std::process::Command::new(exe).output().unwrap();
    assert_success(&result);
    assert_eq!(result.stdout, b"lazy\nlazy\n");
}

#[test]
fn large_code_empty_bss_bounds_run_in_both_personalities() {
    if !x86_64_host() { return; }
    let mut t = TestDir::new();
    let object = t.compile("large-clear.s", ".globl _start\n_start: lea __bss_start(%rip),%rdi\nlea _end(%rip),%rcx\nsub %rdi,%rcx\nxor %eax,%eax\nrep stosb\nmov $60,%eax\nxor %edi,%edi\nsyscall\n.section .ltext,\"axl\",@progbits\nret\n", &[]);
    let (gnu, result) = t.link(&[]);
    assert_success(&result);
    assert!(std::process::Command::new(gnu).status().unwrap().success());
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).unwrap();
    let image = t.path("large-lld");
    assert_success(&std::process::Command::new(lld).arg(object).arg("-o").arg(&image).output().unwrap());
    assert!(std::process::Command::new(image).status().unwrap().success());
}

#[test]
fn gnu_provide_ordered_retries_follow_expression_activation() {
    if !x86_64_host() { return; }
    let mut t = TestDir::new();
    t.compile("a.s", ".text\n.globl _start\n_start: ret\n.data\n.quad p\n", &[]);
    for (index, body, expected) in [
        (0, "PROVIDE(p = 16); observed = DEFINED(p); PROVIDE(p = 32); x = p;", 16),
        (1, "PROVIDE(q = 5); PROVIDE(p = q + 1); x = p; PROVIDE(q = 7);", 8),
    ] {
        // The object is after -T; its reference becomes visible on final passes.
        let exe = link_ok(&t, &format!("retry{index}"),
            &format!("SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} .data : {{ *(.data) }} {body} }}"), &[]);
        assert_eq!(sym(&exe, "p"), expected);
        assert_eq!(sym(&exe, "x"), expected);
        if index == 0 { assert_eq!(sym(&exe, "observed"), 1); }
    }
    let exe = link_ok(&t, "forced_retry", "SECTIONS { .text : { *(.text) } .data : { *(.data) } PROVIDE(p = 16); x = p; p = 5; }", &["--undefined=p"]);
    assert_eq!(sym(&exe, "x"), 16);
    let exe = link_ok(&t, "section_retry", "SECTIONS { .text : { *(.text) } .data : { *(.data) } .tab : { tab_start = .; PROVIDE(p = 16); QUAD(p) PROVIDE(p = 32); } }", &[]);
    assert_eq!(sym(&exe, "p"), sym(&exe, "tab_start") + 16);
    assert_eq!(contents(&exe, ".tab"), sym(&exe, "p").to_le_bytes());
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(&t, "nested_retry", "SECTIONS { .text : { *(.text) } PROVIDE(p = 16); PROVIDE(x = p); PROVIDE(p = 32); y = x; }", &[]);
    assert_eq!((sym(&exe, "p"), sym(&exe, "x"), sym(&exe, "y")), (32, 32, 32));
    let exe = link_ok(&t, "phdr_retry", "PHDRS { load PT_LOAD AT(p); } SECTIONS { .text : { *(.text) } :load PROVIDE(p = 16); PROVIDE(p = 32); }", &[]);
    assert_eq!(sym(&exe, "p"), 16);
    let mut t = TestDir::new();
    t.compile("a.s", ".text\n.globl _start,__wrap_foo\n_start: call foo\nret\n__wrap_foo: ret\n", &[]);
    let exe = link_ok(&t, "wrapped_retry", "SECTIONS { .text : { *(.text) } PROVIDE(foo = 16); PROVIDE(x = __real_foo); PROVIDE(foo = 32); y = x; }", &["--wrap=foo"]);
    assert_eq!((sym(&exe, "foo"), sym(&exe, "x"), sym(&exe, "y")), (32, 32, 32));
    let mut library = TestDir::new();
    library.compile("u.s", ".data\n.quad p\n", &[]);
    let (dso, output) = library.link(&["-shared"]);
    assert_success(&output);
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let exe = link_ok(&t, "library_retry", "SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } PROVIDE(p = 16); PROVIDE(p = 32); }", &[dso.to_str().unwrap()]);
    assert_eq!(sym(&exe, "p"), 16);
}
