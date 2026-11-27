//! INCLUDE contexts, FILL patterns and INSERT groups in scripts, compared
//! with GNU ld 2.44 and LLD.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

const START: &str = ".text\n.global _start\n_start: mov $60,%eax; mov $23,%edi; syscall\n";

/// Per personality, the reference linker and bald as that personality.
struct Pair {
    lld: bool,
    reference: PathBuf,
    bald: PathBuf,
}

fn setup() -> Option<(AsmLinks, [Pair; 2])> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    let t = AsmLinks::new();
    t.obj("start", START);
    let pairs = [
        Pair { lld: false, reference: gnu_ld(), bald: t.bald("ld") },
        Pair { lld: true, reference: reference_lld_path(Flavor::LdLld), bald: t.bald("ld.lld") },
    ];
    Some((t, pairs))
}

/// Name, address, file offset and size of each section header of `out`.
fn sections(data: &[u8]) -> Vec<(String, u64, u64, u64)> {
    let big = data[5] == 2;
    let int = |at: usize, len: usize| {
        let bytes = &data[at..at + len];
        let fold = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
        if big { bytes.iter().fold(0, fold) } else { bytes.iter().rev().fold(0, fold) }
    };
    let (table, size, count, names) = (int(40, 8) as usize, int(58, 2) as usize, int(60, 2), int(62, 2) as usize);
    let rows: Vec<_> = (0..count as usize)
        .map(|i| {
            let row = table + i * size;
            (int(row, 4) as usize, int(row + 16, 8), int(row + 24, 8), int(row + 32, 8))
        })
        .collect();
    let strings = &data[rows[names].2 as usize..];
    rows.iter()
        .map(|&(name, address, offset, size)| {
            let text = strings[name..].split(|byte| *byte == 0).next().unwrap();
            (String::from_utf8_lossy(text).into_owned(), address, offset, size)
        })
        .collect()
}

fn image(t: &AsmLinks) -> Vec<u8> {
    std::fs::read(t.path("out")).unwrap()
}

fn bytes(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    let start = (offset as usize).min(data.len());
    data[start..((offset + size) as usize).min(data.len())].to_vec()
}

type Snapshot = Vec<(String, u64, u64, Vec<u8>)>;

/// Link `script` and record the probed sections (addresses as 0 in `-r`).
fn snapshot(t: &AsmLinks, linker: &Path, script: &str, partial: bool) -> Snapshot {
    t.write("script.ld", script);
    let flags: &[&str] = if partial { &["-r"] } else { &[] };
    t.link_ok(linker, &[&["-T", "script.ld"], flags, &["start.o"]].concat());
    let data = image(t);
    sections(&data)
        .into_iter()
        .filter(|(name, ..)| {
            [".text", ".probe", ".tail", ".first", ".second", ".third"].iter().any(|p| name.starts_with(p))
        })
        .map(|(name, address, offset, size)| {
            (name, if partial { 0 } else { address }, size, bytes(&data, offset, size))
        })
        .collect()
}

/// GNU rejects unassigned zero-size data/bss regions in -r.
#[test]
fn include_inside_each_script_context_matches_inline_text() {
    let Some((t, pairs)) = setup() else { return };
    let contexts = [
        ("top", "{} SECTIONS { .text 0x400000 : { *(.text) } }", "value = 42;"),
        ("sections", "SECTIONS { {} }", ".text 0x400000 : { *(.text) } .probe : { BYTE(42); }"),
        ("output", "SECTIONS { .text 0x400000 : { *(.text) } .probe : { {} } }", "BYTE(42); FILL(0x1234); . += 7;"),
        (
            "memory",
            "MEMORY { {} } SECTIONS { .text : { *(.text) } > ram }",
            "ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000",
        ),
    ];
    for (context, template, content) in contexts {
        t.write("leaf file.ld", &format!("/* before */\n{content}\n/* after */"));
        t.write("inner.ld", "INCLUDE \"leaf file.ld\"");
        let inline = template.replace("{}", content);
        let included = template.replace("{}", "INCLUDE inner.ld");
        for pair in &pairs {
            for partial in [false, true] {
                if context == "memory" && partial && !pair.lld {
                    continue;
                }
                let why = format!("{context} lld={} partial={partial}", pair.lld);
                let expected = snapshot(&t, &pair.reference, &inline, partial);
                assert_eq!(snapshot(&t, &pair.reference, &included, partial), expected, "{why} reference");
                assert_eq!(snapshot(&t, &pair.bald, &included, partial), expected, "{why}");
                if t.has_symbol("value") {
                    assert_eq!(t.symbol_value("value"), 42, "{why}");
                }
            }
        }
    }
}

#[test]
fn include_cycles_and_broken_included_files_are_diagnosed() {
    let Some((t, pairs)) = setup() else { return };
    t.write("a.ld", "INCLUDE b.ld");
    t.write("b.ld", "INCLUDE a.ld");
    t.write("broken.ld", "SECTIONS { .text : { BYTE( } }");
    for (body, wanted) in [("INCLUDE a.ld", "include"), ("INCLUDE broken.ld", "broken.ld")] {
        t.write("script.ld", body);
        for pair in &pairs {
            let output = t.link(&pair.bald, &["-T", "script.ld", "start.o"]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let why = format!("{body} lld={}: {stderr}", pair.lld);
            assert!(!output.status.success(), "{why}");
            assert!(stderr.to_lowercase().contains(wanted), "{why}");
            assert!(!stderr.contains("panicked"), "{why}");
        }
    }
}

/// An INCLUDE inside an included file searches the current directory first.
/// PHDRS is not one of the grammar contexts accepting INCLUDE; LLD rejects
/// INCLUDE in PHDRS, independently of content.
#[test]
fn nested_include_searches_the_current_directory_and_phdrs_rejects_include() {
    let Some((t, pairs)) = setup() else { return };
    std::fs::create_dir(t.path("sub")).unwrap();
    t.write("sub/outer.ld", "INCLUDE inner.ld");
    t.write("sub/inner.ld", "value = 99;");
    t.write("inner.ld", "value = 42;");
    t.write("script.ld", "INCLUDE sub/outer.ld SECTIONS { .text 0x400000 : { *(.text) } }");
    for pair in &pairs {
        for linker in [&pair.reference, &pair.bald] {
            t.link_ok(linker, &["-T", "script.ld", "start.o"]);
            assert_eq!(t.symbol_value("value"), 42, "{}", linker.display());
        }
    }
    t.write("script.ld", "PHDRS { INCLUDE inner.ld }");
    for pair in &pairs {
        for linker in [&pair.reference, &pair.bald] {
            let output = t.link(linker, &["-T", "script.ld", "start.o"]);
            assert!(!output.status.success(), "{}", linker.display());
        }
    }
}

#[test]
fn search_dirs_reach_later_includes_in_order_after_command_line_dirs() {
    let Some((t, pairs)) = setup() else { return };
    t.obj("ret", ".text\n.globl _start\n_start: ret\n");
    for (dir, value) in [("first", 17), ("second", 34), ("cli", 51)] {
        std::fs::create_dir(t.path(dir)).unwrap();
        t.write(&format!("{dir}/body.ld"), &format!("BYTE({value})"));
    }
    for pair in &pairs {
        for linker in [&pair.reference, &pair.bald] {
            t.write("order.ld", "SECTIONS { .text : { *(.text) INCLUDE body.ld } } SEARCH_DIR(first)");
            assert!(!t.link(linker, &["-T", "order.ld", "ret.o"]).status.success(), "{}", linker.display());
            t.write(
                "order.ld",
                "SEARCH_DIR(first) SEARCH_DIR(second) SECTIONS { .text : { *(.text) INCLUDE body.ld } }",
            );
            for (flags, value) in [(&[][..], 17), (&["-Lcli"], 51)] {
                t.link_ok(linker, &[flags, &["-T", "order.ld", "ret.o"]].concat());
                let image = Image::read(&t.path("out"));
                assert_eq!(image.contents(image.expect(".text")), [0xc3, value], "{} {flags:?}", linker.display());
            }
        }
    }
}

#[test]
fn search_dir_reaches_includes_of_implicit_and_explicit_scripts() {
    let Some((t, pairs)) = setup() else { return };
    t.obj("ret", ".text\n.globl _start\n_start: ret\n");
    std::fs::create_dir(t.path("inc")).unwrap();
    t.write("inc/body.ld", "BYTE(0x5a) SHORT(0x1234)");
    t.write("includes.ld", "SEARCH_DIR(inc) SECTIONS { . = 0x20000; .text : { *(.text) INCLUDE body.ld } }");
    for pair in &pairs {
        for linker in [&pair.reference, &pair.bald] {
            for script in [&["includes.ld"][..], &["-T", "includes.ld"]] {
                t.link_ok(linker, &[script, &["ret.o"]].concat());
                assert!(image(&t).windows(3).any(|bytes| bytes == b"\x5a\x34\x12"), "{} {script:?}", linker.display());
            }
        }
    }
}

/// LLD constrains integer fill values to 32 bits.
#[test]
fn fill_expression_spellings_match_the_references() {
    let Some((t, pairs)) = setup() else { return };
    let expressions = [
        "0x90",
        "0x0090",
        "0Xabc",
        "(0x1234)",
        "+(0x1234)",
        "/*leading*/0x12/*trailing*/",
        "0x123456789abcdef01234",
        "+((0x000123456789abcdef01234))",
        "0x90+0",
        "144",
        "-0x90",
        "0x10K",
    ];
    for pair in &pairs {
        for expression in expressions {
            if pair.lld && expression.chars().filter(|c| !"()+".contains(*c)).count() > 18 {
                continue;
            }
            let bodies = [
                (true, format!("BYTE(0xaa); . += 17; }} = {expression}")),
                (false, format!("BYTE(0xaa); FILL({expression}); . += 17; }}")),
            ];
            for (trailing, body) in bodies {
                let lld_skips = ["-0x90", "0x10K"].contains(&expression)
                    || (trailing && !["0x90", "0x0090", "0Xabc", "144"].contains(&expression));
                if pair.lld && lld_skips {
                    continue;
                }
                let script = format!(
                    "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .probe : {{ {body} .tail : {{ BYTE(0xbb); }} }}"
                );
                for partial in [false, true] {
                    let expected = snapshot(&t, &pair.reference, &script, partial);
                    let why = format!("lld={} {body} partial={partial}", pair.lld);
                    assert_eq!(snapshot(&t, &pair.bald, &script, partial), expected, "{why}");
                }
            }
        }
    }
}

#[test]
fn fill_patterns_keep_big_endian_byte_order() {
    let Some((t, pairs)) = setup() else { return };
    t.write("ppc.s", ".text\n.globl _start\n_start: blr\n");
    output_ok(
        Command::new("clang").current_dir(t.path("")).args([
            "--target=powerpc64-linux-gnu",
            "-c",
            "ppc.s",
            "-o",
            "ppc.o",
        ]),
        "clang",
    );
    t.write("script.ld", "SECTIONS { .text 0x10000 : { *(.text) } .probe : { BYTE(0xaa); FILL(0x1234); . += 17; } }");
    let probe = |linker: &Path, partial: bool| {
        let flags: &[&str] = if partial { &["-r"] } else { &[] };
        t.link_ok(linker, &[&["-T", "script.ld"], flags, &["ppc.o"]].concat());
        let data = image(&t);
        assert_eq!(data[5], 2, "{}", linker.display());
        let (.., offset, size) = sections(&data).into_iter().find(|(name, ..)| name == ".probe").unwrap();
        bytes(&data, offset, size)
    };
    let [gnu, lld] = &pairs;
    for partial in [false, true] {
        assert_eq!(probe(&lld.bald, partial), probe(&lld.reference, partial), "partial={partial}");
        let mut expected = vec![0xaa];
        expected.extend(b"\x12\x34".iter().cycle().take(17));
        assert_eq!(probe(&gnu.bald, partial), expected, "partial={partial}");
    }
}

#[test]
fn fill_resets_in_unaligned_sections_match_the_references() {
    let Some((t, pairs)) = setup() else { return };
    for pair in &pairs {
        for address in 0x500001..0x500005 {
            for prefix in [1, 3, 5] {
                for trailer in ["", "=0x90"] {
                    let body = format!(
                        "{} . += 3; FILL(0x1234); . += 7; BYTE(0xbb); FILL(0xaabbcc); . += 9;",
                        "BYTE(0xaa);".repeat(prefix)
                    );
                    let script = format!(
                        "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .probe {address:#x} : {{ {body} }} {trailer} }}"
                    );
                    let expected = snapshot(&t, &pair.reference, &script, false);
                    let why = format!("lld={} address={address:#x} prefix={prefix} trailer={trailer}", pair.lld);
                    assert_eq!(snapshot(&t, &pair.bald, &script, false), expected, "{why}");
                }
            }
        }
    }
}

/// What bald's GNU personality does with an INSERT case.
enum Gnu {
    AsReference,
    /// GNU rejects cycles without an independent anchor; LLD applies INSERT
    /// groups in document order, checked against it.
    Rejects,
    /// GNU drops `.second` here. Keep both explicit BYTE payloads and honor
    /// the transitive placement instead.
    Places(&'static [&'static str]),
}

#[test]
fn insert_group_anchors_match_the_references() {
    let Some((t, pairs)) = setup() else { return };
    let cases = [
        (".first : { BYTE(1); } } INSERT BEFORE .text;", Gnu::AsReference),
        (
            ".first : { BYTE(1); } } INSERT AFTER .text; SECTIONS { .second : { BYTE(2); } } INSERT AFTER .first;",
            Gnu::AsReference,
        ),
        (
            ".first : { BYTE(1); } } INSERT AFTER .text; SECTIONS { .second : { BYTE(2); } } INSERT BEFORE .first;",
            Gnu::AsReference,
        ),
        (
            ".second : { BYTE(2); } } INSERT BEFORE .first; SECTIONS { .first : { BYTE(1); } } INSERT BEFORE .text;",
            Gnu::Places(&[".second", ".first", ".text"]),
        ),
        (
            ".first : { BYTE(1); } } INSERT AFTER .second; SECTIONS { .second : { BYTE(2); } } INSERT AFTER .first;",
            Gnu::Rejects,
        ),
        (
            ".first : { BYTE(1); } } INSERT BEFORE .second; SECTIONS { .second : { BYTE(2); } } INSERT BEFORE .first;",
            Gnu::Rejects,
        ),
        (".first : { BYTE(1); } } INSERT BEFORE .missing;", Gnu::AsReference),
        (".first : { BYTE(1); } } INSERT BEFORE .first;", Gnu::AsReference),
        (
            ".empty : { } } INSERT BEFORE .text; SECTIONS { .first : { BYTE(1); } } INSERT AFTER .empty;",
            Gnu::AsReference,
        ),
        (
            ".empty : { *(.absent) } } INSERT BEFORE .text; SECTIONS { .first : { BYTE(1); } } INSERT AFTER .empty;",
            Gnu::AsReference,
        ),
        (".first : { BYTE(1); } } INSERT AFTER .init;", Gnu::AsReference),
        (".first : { BYTE(1); } .first : { BYTE(2); } } INSERT BEFORE .text;", Gnu::AsReference),
    ];
    let outcome = |linker: &Path| {
        let output = t.link(linker, &["-T", "script.ld", "start.o"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("panicked"), "{}: {stderr}", linker.display());
        let placed = if output.status.success() {
            let names = sections(&image(&t)).into_iter().map(|(name, ..)| name);
            names.filter(|name| [".first", ".second", ".text"].contains(&name.as_str())).collect()
        } else {
            Vec::new()
        };
        (output.status.success(), placed)
    };
    for pair in &pairs {
        for (case, gnu) in &cases {
            t.write("script.ld", &format!("SECTIONS {{ {case}"));
            let reference = outcome(&pair.reference);
            let bald = outcome(&pair.bald);
            let why = format!("lld={} {case}", pair.lld);
            match gnu {
                Gnu::Rejects if !pair.lld => assert!(!bald.0, "{why}"),
                Gnu::Places(order) if !pair.lld => {
                    assert_eq!(bald, (true, order.iter().map(|s| s.to_string()).collect()), "{why}")
                }
                Gnu::AsReference | Gnu::Rejects | Gnu::Places(_) => assert_eq!(bald, reference, "{why}"),
            }
        }
    }
}
