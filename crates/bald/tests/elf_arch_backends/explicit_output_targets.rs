//! Explicit output targets in both personalities, compared with LLD and GNU
//! ld: `OUTPUT_FORMAT` names and their endian alternates, `OUTPUT_ARCH`,
//! `-m` emulations, input-free links, and the PPC64 ABI version in e_flags.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::{gnu_ld, reference_ppc64_ld, works};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
use std::process::Output;

/// Name, triple, `OUTPUT_FORMAT`, a wrong class's format, e_machine, class
/// and data encoding.
const FORMATS: [(&str, &str, &str, &str, u16, u8, u8); 8] = [
    ("x86_64", "x86_64-linux-gnu", "elf64-x86-64", "elf32-x86-64", 62, 2, 1),
    ("i386", "i386-linux-gnu", "elf32-i386", "elf64-x86-64", 3, 1, 1),
    ("aarch64", "aarch64-linux-gnu", "elf64-littleaarch64", "elf32-littleaarch64", 183, 2, 1),
    ("aarch64_be", "aarch64_be-linux-gnu", "elf64-bigaarch64", "elf32-bigaarch64", 183, 2, 2),
    ("riscv64", "riscv64-linux-gnu", "elf64-littleriscv", "elf32-littleriscv", 243, 2, 1),
    ("riscv32", "riscv32-linux-gnu", "elf32-littleriscv", "elf64-littleriscv", 243, 1, 1),
    ("ppc64le", "powerpc64le-linux-gnu", "elf64-powerpcle", "elf32-powerpc", 21, 2, 1),
    ("ppc64", "powerpc64-linux-gnu", "elf64-powerpc", "elf32-powerpc", 21, 2, 2),
];

/// Triple, emulation, e_machine, class and data encoding.
const EMULATIONS: [(&str, &str, u16, u8, u8); 8] = [
    ("x86_64-linux-gnu", "elf_x86_64", 62, 2, 1),
    ("i386-linux-gnu", "elf_i386", 3, 1, 1),
    ("aarch64-linux-gnu", "aarch64linux", 183, 2, 1),
    ("aarch64_be-linux-gnu", "aarch64linuxb", 183, 2, 2),
    ("riscv64-linux-gnu", "elf64lriscv", 243, 2, 1),
    ("riscv32-linux-gnu", "elf32lriscv", 243, 1, 1),
    ("powerpc64le-linux-gnu", "elf64lppc", 21, 2, 1),
    ("powerpc64-linux-gnu", "elf64ppc", 21, 2, 2),
];

const PPC64: [(&str, &str, &str); 2] =
    [("powerpc64le-linux-gnu", "elf64lppc", "elf64-powerpcle"), ("powerpc64-linux-gnu", "elf64ppc", "elf64-powerpc")];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Driver {
    Gnu,
    Lld,
    BaldGnu,
    BaldLld,
}

use Driver::{BaldGnu, BaldLld, Gnu, Lld};

fn setup() -> Option<AsmLinks> {
    AsmLinks::ready(&["clang", "llvm-ar"], true)
}

fn linker(t: &AsmLinks, driver: Driver) -> PathBuf {
    match driver {
        Gnu => gnu_ld(),
        Lld => reference_lld_path(Flavor::LdLld),
        BaldGnu => t.bald("ld.bfd"),
        BaldLld => t.bald("ld.lld"),
    }
}

/// `args` linked into `out` by `driver`, and `out`'s header when it linked.
fn try_link(t: &AsmLinks, driver: Driver, args: &[&str]) -> (Output, Option<(u8, u8, u16, u32)>) {
    let output = t.link(&linker(t, driver), args);
    let linked = output.status.success().then(|| header(&std::fs::read(t.path("out")).unwrap()));
    (output, linked)
}

fn link(t: &AsmLinks, driver: Driver, args: &[&str]) -> (u8, u8, u16, u32) {
    let (output, header) = try_link(t, driver, args);
    header.unwrap_or_else(|| panic!("{driver:?} {args:?}: {}", String::from_utf8_lossy(&output.stderr)))
}

/// The stderr of a link that fails.
fn fails(t: &AsmLinks, driver: Driver, args: &[&str]) -> String {
    let (output, header) = try_link(t, driver, args);
    assert!(header.is_none(), "{driver:?} {args:?} linked");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// EI_CLASS, EI_DATA, e_machine and e_flags.
fn header(data: &[u8]) -> (u8, u8, u16, u32) {
    let word = |at: usize, size: usize| {
        let bytes = data[at..at + size].iter();
        let fold = |value: u32, byte: &u8| value << 8 | u32::from(*byte);
        if data[5] == 2 { bytes.fold(0, fold) } else { bytes.rev().fold(0, fold) }
    };
    (data[4], data[5], word(18, 2) as u16, word(if data[4] == 2 { 48 } else { 36 }, 4))
}

/// GNU ld for PPC64: `BALD_REFERENCE_PPC64_LD`, else the host's cross ld.
fn ppc64_ld() -> Option<PathBuf> {
    let host = || works("powerpc64le-linux-gnu-ld", &["--version"]).then(|| "powerpc64le-linux-gnu-ld".into());
    let found = reference_ppc64_ld().or_else(host);
    if found.is_none() {
        eprintln!("skipping: GNU PowerPC64 cross linker missing");
    }
    found
}

fn abi_object(t: &AsmLinks, name: &str, triple: &str, abi: u32, symbol: &str) -> [String; 2] {
    let object = t.obj_for(name, triple, &[], &format!(".abiversion {abi}\n.text\n.globl {symbol}\n{symbol}: nop\n"));
    let _ = std::fs::remove_file(t.path(&format!("{name}.a")));
    [object.clone(), t.archive(name, &[&object])]
}

#[test]
fn explicit_output_formats_fix_class_machine_and_flags() {
    let Some(t) = setup() else { return };
    for (name, triple, format, wrong, machine, class, data) in FORMATS {
        let object = t.obj_for(name, triple, &[], ".text\n.globl _start\n_start: nop\n");
        let archive = t.archive(name, &[&object]);
        for input in [&object, &archive] {
            for spec in [format.to_owned(), format!("\"{format}\", \"{format}\", \"{format}\"")] {
                t.write("format.ld", &format!("OUTPUT_FORMAT({spec})\n"));
                let mut expected = None;
                for driver in [Lld, BaldLld, BaldGnu] {
                    let (got_class, got_data, got_machine, flags) =
                        link(&t, driver, &["-u", "_start", "-T", "format.ld", input]);
                    let why = format!("{name} {input} {spec} {driver:?}");
                    assert_eq!((got_class, got_data, got_machine), (class, data, machine), "{why}");
                    let expected = *expected.get_or_insert(flags);
                    // BFD preserves unspecified ABI flags from neutral
                    // assembly; LLD instead supplies its ELFv2 default.
                    let flags_wanted = if name.starts_with("ppc64") && driver == BaldGnu { 0 } else { expected };
                    assert_eq!(flags, flags_wanted, "{why}");
                }
            }
        }
        let other = match name {
            "ppc64le" => "elf64-powerpc",
            _ if name.starts_with("riscv") => "elf64-bigriscv",
            _ => "elf64-littleriscv",
        };
        for spec in [wrong, other] {
            t.write("format.ld", &format!("OUTPUT_FORMAT({spec})\n"));
            for driver in [BaldGnu, BaldLld] {
                let stderr = fails(&t, driver, &["-T", "format.ld", &object]);
                // x32 and AArch64 ILP32 are outside the supported ABIs.
                let wanted = if ["elf32-x86-64", "elf32-littleaarch64", "elf32-bigaarch64"].contains(&spec) {
                    format!("unknown output format `{spec}`")
                } else {
                    "linker script is written for".to_owned()
                };
                assert!(stderr.contains(&wanted), "{name} {spec} {driver:?}: {stderr}");
            }
        }
    }
}

#[test]
fn ppc64_abi_flags_match_gnu_ld() {
    let Some(t) = setup() else { return };
    let Some(reference) = ppc64_ld() else { return };
    for (triple, emulation, format) in PPC64 {
        t.write("abi.ld", &format!("OUTPUT_FORMAT({format})\n"));
        for abi in 0..3 {
            for input in abi_object(&t, "abi", triple, abi, "_start") {
                let args = ["-m", emulation, "-u", "_start", "-T", "abi.ld", &input];
                t.tool(&reference, &[&args[..], &["-o", "gnu-abi"]].concat());
                let gnu = header(&std::fs::read(t.path("gnu-abi")).unwrap()).3;
                assert_eq!([gnu, link(&t, BaldGnu, &args).3], [abi; 2], "{triple} {input}");
            }
        }
    }
}

#[test]
fn ppc64_abi_flags_match_lld() {
    let Some(t) = setup() else { return };
    for (triple, emulation, format) in PPC64 {
        t.write("lld-abi.ld", &format!("OUTPUT_FORMAT({format})\n"));
        for abi in 0..3 {
            for input in abi_object(&t, "lld-abi", triple, abi, "_start") {
                for driver in [Lld, BaldLld] {
                    let args = ["-m", emulation, "-u", "_start", "-T", "lld-abi.ld", &input];
                    let why = format!("{triple} {abi} {input} {driver:?}");
                    if abi == 1 {
                        let stderr = fails(&t, driver, &args);
                        assert!(stderr.contains("ABI version 1") || stderr.contains("ELFv1"), "{why}: {stderr}");
                    } else {
                        assert_eq!(link(&t, driver, &args).3, 2, "{why}");
                    }
                }
            }
        }
    }
}

#[test]
fn ppc64_shared_library_abi_flags() {
    let Some(t) = setup() else { return };
    let Some(reference) = ppc64_ld() else { return };
    for (triple, emulation, _) in PPC64 {
        for abi in 0..3 {
            let [object, _] = abi_object(&t, "library-abi", triple, abi, "answer");
            t.tool(&reference, &["-m", emulation, "-shared", &object, "-o", "library-abi.so"]);
            let args = ["-m", emulation, "-shared", "--no-as-needed", "library-abi.so"];
            t.tool(&reference, &[&args[..], &["-o", "gnu-library-abi.so"]].concat());
            let gnu = header(&std::fs::read(t.path("gnu-library-abi.so")).unwrap()).3;
            assert_eq!(gnu, abi, "{triple}");
            for driver in [Lld, BaldGnu, BaldLld] {
                let expected = if driver == BaldGnu { abi } else { 2 };
                assert_eq!(link(&t, driver, &args).3, expected, "{triple} {abi} {driver:?}");
            }
        }
    }
}

#[test]
fn input_evidence_agrees_and_contradictions_are_refused() {
    let Some(t) = setup() else { return };
    for (triple, format, arch) in [
        ("x86_64-linux-gnu", "elf64-x86-64", "i386:x86-64"),
        ("i386-linux-gnu", "elf32-i386", "i386"),
        ("aarch64-linux-gnu", "elf64-littleaarch64", "aarch64"),
    ] {
        let object = t.obj_for("evidence", triple, &[], ".text\n.globl _start\n_start:nop\n");
        t.run_ok(&reference_lld_path(Flavor::LdLld), &["-shared", &object, "-o", "evidence.so"]);
        for declaration in [format!("OUTPUT_FORMAT({format})"), format!("OUTPUT_ARCH({arch})")] {
            t.write("evidence.ld", &format!("{declaration}\n"));
            for inputs in [&[&object[..]][..], &["-shared", "--no-as-needed", "evidence.so"]] {
                let args = [&["-T", "evidence.ld"][..], inputs].concat();
                let headers = [Lld, BaldLld, BaldGnu].map(|driver| link(&t, driver, &args));
                assert!(headers.windows(2).all(|pair| pair[0] == pair[1]), "{declaration} {inputs:?}: {headers:?}");
            }
        }
        let wrong = if format == "elf32-i386" { "elf64-x86-64" } else { "elf32-i386" };
        t.write("evidence.ld", &format!("OUTPUT_FORMAT({wrong})\nOUTPUT_FORMAT({format})\n"));
        for driver in [BaldGnu, BaldLld] {
            fails(&t, driver, &["-T", "evidence.ld", &object]);
        }
    }
    t.write("evidence.ld", "OUTPUT_FORMAT(elf64-x86-64)\nSECTIONS { .data : { QUAD(7); } }");
    t.tool("llvm-ar", &["crs", "empty.a"]);
    for driver in [Gnu, Lld, BaldGnu, BaldLld] {
        let (class, data, ..) = link(&t, driver, &["-T", "evidence.ld", "empty.a"]);
        assert_eq!((class, data), (2, 1), "{driver:?}");
    }
}

#[test]
fn three_name_formats_select_the_default_or_explicit_endian_name() {
    let Some(t) = setup() else { return };
    let object = t.obj("triple", ".text\n.globl _start\n_start:ret\n");
    for (formats, flag, accepted) in [
        (["elf64-x86-64", "elf32-i386", "elf32-i386"], &[][..], true),
        (["elf32-i386", "elf32-i386", "elf64-x86-64"], &["-EL"], true),
        (["elf64-x86-64", "elf32-i386", "elf32-i386"], &["-EL"], false),
        (["elf32-i386", "elf32-i386", "elf64-x86-64"], &[], false),
    ] {
        let names = formats.map(|format| format!("\"{format}\""));
        t.write("triple.ld", &format!("OUTPUT_FORMAT({})\n", names.join(", ")));
        let script = [&["-T", "triple.ld", &object][..], flag].concat();
        for driver in [Lld, BaldLld, BaldGnu] {
            let (output, header) = try_link(&t, driver, &script);
            let why = format!("{driver:?} {formats:?} {flag:?}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(header.is_some(), accepted, "{why}");
            if let Some((class, data, ..)) = header {
                assert_eq!((class, data), (2, 1), "{why}");
            }
        }
        // BFD also supports explicit class conversions, outside Bald's
        // supported ABIs; compare its selected class instead of acceptance.
        let early = link(&t, Gnu, &[flag, &["-T", "triple.ld", &object]].concat()).0;
        assert_eq!(early, if accepted { 2 } else { 1 }, "{formats:?} {flag:?}");
        if !flag.is_empty() {
            // BFD processes -T at its argv position.
            let late = link(&t, Gnu, &script).0;
            assert_eq!(late, if formats[0].starts_with("elf64") { 2 } else { 1 }, "{formats:?}");
        }
    }
}

#[test]
fn a_big_endian_alternate_needs_an_explicit_eb() {
    let Some(t) = setup() else { return };
    let object = t.obj_for("big", "aarch64_be-linux-gnu", &[], ".text\n.globl _start\n_start:nop\n");
    t.write("big.ld", "OUTPUT_FORMAT(\"elf64-littleaarch64\", \"elf64-bigaarch64\", \"elf64-littleaarch64\")");
    for (flags, accepted) in [(&[][..], false), (&["-EB"], true), (&["-EL"], false)] {
        for driver in [Lld, BaldLld, BaldGnu] {
            let (output, header) = try_link(&t, driver, &[flags, &["-T", "big.ld", &object]].concat());
            let why = format!("{driver:?} {flags:?}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(header.is_some(), accepted, "{why}");
            if let Some((class, data, ..)) = header {
                assert_eq!((class, data), (2, 2), "{why}");
            }
        }
    }
}

#[test]
fn emulations_fix_machine_and_class_even_without_inputs() {
    let Some(t) = setup() else { return };
    t.tool("llvm-ar", &["crs", "empty.a"]);
    t.write("data.ld", "SECTIONS { .data : { BYTE(7); } }");
    for (triple, emulation, machine, class, data) in EMULATIONS {
        let object = t.obj_for("emulation", triple, &[], ".text\n.globl _start\n_start:nop\n");
        let wrong = if emulation == "elf_i386" { "elf_x86_64" } else { "elf_i386" };
        for driver in [Lld, BaldLld, BaldGnu] {
            for inputs in [&[&object[..]][..], &["-r", "-T", "data.ld", "empty.a"]] {
                let (got_class, got_data, got_machine, _) =
                    link(&t, driver, &[&["-m", emulation][..], inputs].concat());
                assert_eq!(
                    (got_class, got_data, got_machine),
                    (class, data, machine),
                    "{triple} {driver:?} {inputs:?}"
                );
            }
            fails(&t, driver, &["-m", wrong, &object]);
            link(&t, driver, &["-m", wrong, "-m", emulation, &object]);
            fails(&t, driver, &["-m", emulation, "-m", wrong, &object]);
        }
    }
}
