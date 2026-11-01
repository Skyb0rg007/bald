#![cfg(target_os = "linux")]

//! Differential checks for script reductions (CORRECTNESS-BACKLOG D2):
//! repeated options, sort composition and OVERLAY group effects must keep
//! each frontend's meaning until they are lowered. Every case links with the
//! reference (GNU ld 2.44 or the pinned LLD) and with Bald in the same
//! personality, then compares acceptance, entry, output format and the
//! allocated section table, including load addresses.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::Command;

const CODE: &str = ".text\n.globl _start, alt, alt2\n\
    _start: mov $60,%eax; mov $7,%edi; syscall\n\
    alt: mov $60,%eax; mov $8,%edi; syscall\n\
    alt2: mov $60,%eax; mov $9,%edi; syscall\n\
    .data\n.byte 1\n";

fn command(t: &TestDir, lld: bool, reference: bool) -> Option<Command> {
    Some(match (lld, reference) {
        (false, true) => Command::new(system_ld()?),
        (true, true) => reference_lld(Flavor::LdLld),
        (false, false) => {
            let mut command = Command::new(bald_executable());
            command.env("BALD_CACHE", "off").arg("--no-fork");
            command
        }
        (true, false) => {
            let alias = t.path("ld.lld");
            if !alias.exists() {
                std::os::unix::fs::symlink(bald_executable(), &alias).unwrap();
            }
            let mut command = Command::new(alias);
            command.env("BALD_CACHE", "off");
            command
        }
    })
}

/// Entry, format and the section table (name, VMA, LMA, size) of an image.
fn observe(image: &Path) -> String {
    let bytes = std::fs::read(image).unwrap();
    if !bytes.starts_with(b"\x7fELF") {
        return format!("raw {} bytes", bytes.len());
    }
    let header = Command::new("readelf")
        .arg("-hW")
        .arg(image)
        .output()
        .unwrap();
    let entry = String::from_utf8_lossy(&header.stdout)
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("Entry point address:")
                .map(str::trim)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let table = Command::new("objdump")
        .arg("-h")
        .arg(image)
        .output()
        .unwrap();
    let mut out = format!("entry {entry}\n");
    for line in String::from_utf8_lossy(&table.stdout).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6 && fields[0].parse::<u32>().is_ok() && fields[1] != ".comment" {
            // objdump derives an LMA from the segment holding the section,
            // which says nothing for an empty header outside every load.
            let empty = u64::from_str_radix(fields[2], 16) == Ok(0);
            let lma = if empty { "-" } else { fields[4] };
            out += &format!(
                "{} vma={} lma={lma} size={}\n",
                fields[1], fields[3], fields[2]
            );
        }
    }
    // The order of contributions inside `.out`, when a case has one.
    let dump = Command::new("objdump")
        .args(["-s", "-j", ".out"])
        .arg(image)
        .output()
        .unwrap();
    for line in String::from_utf8_lossy(&dump.stdout).lines() {
        if line.starts_with(' ') {
            out += line;
            out.push('\n');
        }
    }
    out
}

/// Link with `-T script` plus `args` in both tools; return what each saw,
/// or `None` when the reference is unavailable.
fn compare(t: &TestDir, lld: bool, script: &str, args: &[&str]) -> Option<(String, String)> {
    let path = t.path("case.ld");
    std::fs::write(&path, script).unwrap();
    let mut seen = Vec::new();
    for reference in [true, false] {
        let image: PathBuf = t.path(if reference { "reference" } else { "candidate" });
        let _ = std::fs::remove_file(&image);
        let output = command(t, lld, reference)?
            .current_dir(t.path(""))
            .arg("-o")
            .arg(&image)
            .arg("-T")
            .arg(&path)
            .args(args)
            .output()
            .unwrap();
        seen.push(if output.status.success() {
            observe(&image)
        } else {
            assert!(
                !image.exists(),
                "a failed link published {}",
                image.display()
            );
            "rejected".to_owned()
        });
    }
    let candidate = seen.pop().unwrap();
    Some((seen.pop().unwrap(), candidate))
}

fn assert_cases(t: &TestDir, cases: &[(&str, &str, &[&str])]) {
    for &(label, script, args) in cases {
        for lld in [false, true] {
            let Some((reference, candidate)) = compare(t, lld, script, args) else {
                return;
            };
            assert_eq!(candidate, reference, "lld={lld} {label}:\n{script}");
        }
    }
}

fn fixture() -> Option<TestDir> {
    if !elf_x86_64_host() || system_ld().is_none() {
        return None;
    }
    let mut t = TestDir::new();
    t.obj("a.s", CODE, &[]);
    std::fs::write(t.path("entry.ld"), "ENTRY(alt2)\n").unwrap();
    std::fs::write(t.path("binary.ld"), "OUTPUT_FORMAT(binary)\n").unwrap();
    Some(t)
}

#[test]
fn repeated_entries_keep_the_last_gnu_and_first_lld_occurrence() {
    let Some(t) = fixture() else { return };
    let text = "SECTIONS { .text 0x401000 : { *(.text) } .data : { *(.data) } }";
    let repeated = format!("ENTRY(alt) ENTRY(alt2) {text}");
    let included = format!("ENTRY(alt) INCLUDE entry.ld {text}");
    let in_sections = "ENTRY(alt) SECTIONS { ENTRY(alt2) .text 0x401000 : { *(.text) } }";
    let single = format!("ENTRY(alt) {text}");
    assert_cases(
        &t,
        &[
            ("repeated", &repeated, &["a.o"]),
            ("included", &included, &["a.o"]),
            ("inside SECTIONS", in_sections, &["a.o"]),
            ("earlier -T", &single, &["-T", "entry.ld", "a.o"]),
            ("positional script", &single, &["a.o", "entry.ld"]),
        ],
    );
}

#[test]
fn only_the_first_output_format_selects_raw_or_elf_output() {
    let Some(t) = fixture() else { return };
    let text = "SECTIONS { .text 0x401000 : { *(.text) } }";
    let elf_then_binary = format!("OUTPUT_FORMAT(elf64-x86-64) OUTPUT_FORMAT(binary) {text}");
    let binary_then_elf = format!("OUTPUT_FORMAT(binary) OUTPUT_FORMAT(elf64-x86-64) {text}");
    let included = format!("OUTPUT_FORMAT(elf64-x86-64) INCLUDE binary.ld {text}");
    let triple =
        format!("OUTPUT_FORMAT(elf64-x86-64, binary, elf64-x86-64) OUTPUT_FORMAT(binary) {text}");
    assert_cases(
        &t,
        &[
            ("elf then binary", &elf_then_binary, &["a.o"]),
            ("binary then elf", &binary_then_elf, &["a.o"]),
            ("included", &included, &["a.o"]),
            ("selected triple", &triple, &["-EL", "a.o"]),
            (
                "--oformat=elf beside a script binary",
                &binary_then_elf,
                &["--oformat=elf64-x86-64", "a.o"],
            ),
        ],
    );
}

#[test]
fn input_prefix_clauses_keep_their_frontend_cardinality() {
    let Some(t) = fixture() else { return };
    let case =
        |body: &str| format!("SECTIONS {{ .text 0x401000 : {{ *(.text) }} .out : {{ {body} }} }}");
    let flags = case("INPUT_SECTION_FLAGS(SHF_ALLOC) INPUT_SECTION_FLAGS(SHF_EXECINSTR) *(.data)");
    let kept =
        case("KEEP(INPUT_SECTION_FLAGS(SHF_ALLOC) INPUT_SECTION_FLAGS(SHF_EXECINSTR) *(.data))");
    let excludes = case("EXCLUDE_FILE(x.o) EXCLUDE_FILE(y.o) *(.data)");
    let misordered = case("EXCLUDE_FILE(x.o) INPUT_SECTION_FLAGS(SHF_ALLOC) *(.data)");
    let ordered = case("INPUT_SECTION_FLAGS(SHF_ALLOC) EXCLUDE_FILE(x.o) *(.data)");
    let text = "SECTIONS { .out 0x401000 : { INPUT_SECTION_FLAGS(SHF_ALLOC) \
                INPUT_SECTION_FLAGS(SHF_WRITE) *(.text) } .text : { *(.text) } }";
    assert_cases(
        &t,
        &[
            ("repeated flags", &flags, &["a.o"]),
            ("repeated flags in KEEP", &kept, &["a.o"]),
            ("repeated exclusions", &excludes, &["a.o"]),
            ("exclusion before flags", &misordered, &["a.o"]),
            ("flags before exclusion", &ordered, &["a.o"]),
            ("second filter before code", text, &["a.o"]),
        ],
    );
}

const SORTED: &str = ".text\n.globl _start\n_start: ret\n\
    .section .data.b,\"aw\"\n.byte 0x12\n\
    .section .data.a,\"aw\"\n.balign 4\n.byte 0x11\n\
    .section .data.c,\"aw\"\n.balign 16\n.byte 0x13\n\
    .section .data.a1,\"aw\"\n.balign 2\n.byte 0x14\n";
const SORTED2: &str = ".section .data.a,\"aw\"\n.balign 8\n.byte 0x31\n\
    .section .data.b,\"aw\"\n.balign 2\n.byte 0x32\n\
    .section .data.0,\"aw\"\n.byte 0x33\n";

#[test]
fn sort_none_patterns_stay_unsorted_under_sort_section() {
    if !elf_x86_64_host() || system_ld().is_none() {
        return;
    }
    let mut t = TestDir::new();
    t.obj("s1.s", SORTED, &[]);
    t.obj("s2.s", SORTED2, &[]);
    let case = |body: &str| {
        format!(
            "SECTIONS {{ .text 0x401000 : {{ *(.text) }} .out 0x500000 : {{ {body} }} \
             /DISCARD/ : {{ *(.data.*) }} }}"
        )
    };
    let leading = case("*(SORT_NONE(.data.a*) .data.c .data.0)");
    let middle = case("*(.data.c SORT_NONE(.data.a*) .data.b)");
    let sorted_first = case("*(SORT_BY_ALIGNMENT(.data.c) SORT_NONE(.data.a*) .data.b)");
    let all_none = case("*(SORT_NONE(.data.*))");
    for option in ["--sort-section=name", "--sort-section=alignment"] {
        assert_cases(
            &t,
            &[
                ("leading SORT_NONE", &leading, &[option, "s1.o", "s2.o"]),
                ("middle SORT_NONE", &middle, &[option, "s1.o", "s2.o"]),
                ("after a sort", &sorted_first, &[option, "s1.o", "s2.o"]),
                ("only SORT_NONE", &all_none, &[option, "s1.o", "s2.o"]),
            ],
        );
    }
}

const OVERLAID: &str = ".text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n\
    .section .one,\"ax\"\n.byte 1,1,1,1\n\
    .section .two,\"ax\"\n.byte 2,2,2,2,2,2,2,2,2,2\n\
    .data\n.quad 0\n";

#[test]
fn overlay_group_effects_do_not_depend_on_emitted_members() {
    if !elf_x86_64_host() || system_ld().is_none() {
        return;
    }
    let mut t = TestDir::new();
    t.obj("o.s", OVERLAID, &[]);
    let case = |overlay: &str| {
        format!(
            "SECTIONS {{ .text 0x400000 : {{ *(.text) }} {overlay} marker = .; \
             .after : {{ *(.data) }} }}"
        )
    };
    let group = |members: &str| format!("OVERLAY 0x500000 : AT(0x600000) {{ {members} }}");
    let first_empty = case(&group(".e1 { } .one { *(.one) } .two { *(.two) }"));
    let last_empty = case(&group(".one { *(.one) } .two { *(.two) } .e1 { }"));
    let all_empty = case(&format!(
        "/DISCARD/ : {{ *(.one) *(.two) }} {}",
        group(".e1 { } .e2 { }")
    ));
    let symbol_body = case(&group(".e1 { s = .; } .one { *(.one) } .two { *(.two) }"));
    let no_address = case("OVERLAY : AT(0x600000) { .e1 { } .one { *(.one) } .two { *(.two) } }")
        .replace("} OVERLAY", "} . = 0x500010; OVERLAY");
    assert_cases(
        &t,
        &[
            ("empty lead member", &first_empty, &["o.o"]),
            ("empty last member", &last_empty, &["o.o"]),
            ("only empty members", &all_empty, &["o.o"]),
            ("lead with only a symbol", &symbol_body, &["o.o"]),
            ("empty lead without address", &no_address, &["o.o"]),
        ],
    );
}

fn assert_insert_payload(t: &TestDir, name: &str, context: &str) {
    let mut bytes = Vec::new();
    let mut alignments = Vec::new();
    for image in ["reference", "candidate"] {
        let dump = t.path(&format!("{image}.bin"));
        let output = Command::new("objcopy")
            .arg("--dump-section")
            .arg(format!("{name}={}", dump.display()))
            .arg(t.path(image))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        bytes.push(std::fs::read(dump).unwrap());
        let table = Command::new("readelf")
            .arg("-SW")
            .arg(t.path(image))
            .output()
            .unwrap();
        let table = String::from_utf8(table.stdout).unwrap();
        let row = table
            .lines()
            .find(|l| l.split_whitespace().any(|v| v == name))
            .unwrap();
        alignments.push(row.split_whitespace().last().unwrap().to_owned());
    }
    assert_eq!(bytes[0], bytes[1], "{context}");
    assert_eq!(alignments[0], alignments[1], "{context}");
}

#[test]
fn insert_final_expression_environment() {
    let Some(mut t) = fixture() else {
        return;
    };
    t.obj(
        "extra.s",
        ".section .tag,\"aw\"\n.byte 0x42\n.balign 16\n.byte 0x43\n",
        &[],
    );
    t.obj("extra2.s", ".section .tag,\"aw\"\n.byte 0x44\n", &[]);
    for expression in [
        "SIZEOF(.data) * 32",
        "256 / SIZEOF(.data)",
        "SIZEOF(.data) > 0 ? 32 : 8",
        "DEFINED(_start) ? 32 : 4",
        "zz",
        "(ADDR(.data) & 0) + 32",
        "(_start & 0) + 32",
    ] {
        for replacing in [false, true] {
            let script = if replacing {
                format!(
                    "zz = 32; SECTIONS {{ .text 0x400000 : {{ *(.text) }} .data : {{ *(.data) }} .out : SUBALIGN({expression}) {{ *(.tag) }} }}"
                )
            } else {
                format!(
                    "zz = 32; SECTIONS {{ .out : SUBALIGN({expression}) {{ *(.tag) }} }} INSERT AFTER .data;"
                )
            };
            for lld in [false, true] {
                if lld && (expression.contains("SIZEOF") || expression == "(_start & 0) + 32") {
                    continue;
                }
                if let Some((reference, candidate)) =
                    compare(&t, lld, &script, &["a.o", "extra.o", "extra2.o"])
                {
                    assert_ne!(reference, "rejected", "{expression}");
                    assert_ne!(candidate, "rejected", "{expression}, lld={lld}");
                    assert_insert_payload(&t, ".out", &format!("{expression} lld={lld}"));
                }
            }
        }
    }
    for expression in ["zz", "SIZEOF(.data) * 2", "DEFINED(_start) ? 8 : 16"] {
        let script = format!(
            "zz = 16; SECTIONS {{ .out : {{ QUAD(0x1111) . = . + ({expression}); QUAD(0x3333) *(.tag) }} }} INSERT AFTER .data;"
        );
        for lld in [false, true] {
            if let Some((reference, candidate)) =
                compare(&t, lld, &script, &["a.o", "extra.o", "extra2.o"])
            {
                assert_ne!(reference, "rejected", "{expression}");
                assert_ne!(candidate, "rejected", "{expression}, lld={lld}");
                assert_insert_payload(&t, ".out", &format!("{expression} lld={lld}"));
            }
        }
    }
    t.obj("native.s", ".text\n.globl helper\nhelper: .cfi_startproc\nret\n.cfi_endproc\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"hello\"\n", &[]);
    for name in [".text", ".rodata", ".eh_frame"] {
        let script = format!("SECTIONS {{ {name} : {{ *(.tag) }} }} INSERT AFTER .bss;");
        if let Some((reference, candidate)) = compare(
            &t,
            false,
            &script,
            &["a.o", "extra.o", "extra2.o", "native.o"],
        ) {
            assert_ne!(reference, "rejected");
            assert_ne!(candidate, "rejected", "duplicate {name}");
            assert_eq!(
                Command::new(t.path("candidate")).status().unwrap().code(),
                Some(7)
            );
            for image in ["reference", "candidate"] {
                let table = Command::new("readelf")
                    .arg("-SW")
                    .arg(t.path(image))
                    .output()
                    .unwrap();
                assert_eq!(
                    String::from_utf8_lossy(&table.stdout)
                        .lines()
                        .filter(|l| l.split_whitespace().any(|v| v == name))
                        .count(),
                    2,
                    "{image} {name}"
                );
            }
        }
    }
}
