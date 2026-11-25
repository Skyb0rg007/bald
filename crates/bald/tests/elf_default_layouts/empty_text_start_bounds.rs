//! GNU empty-text starts move real output while preserving logical bounds.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_lld::{Flavor, reference_lld};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const BSS: &str = ".bss\n.balign 32\n.globl buf\nbuf: .space 64\n.section .note.GNU-stack,\"\",@progbits\n";
const TEXT: &str = ".text\n.globl _start\n_start: ret\n";
const DATA: &str = ".data\n.globl data\ndata: .long 3\n";
fn symbols(path: &Path) -> BTreeMap<String, u64> {
    let output = output_ok(Command::new("nm").arg(path), "nm");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let value = u64::from_str_radix(fields.next()?, 16).ok()?;
            fields.next()?;
            Some((fields.next()?.to_owned(), value))
        })
        .collect()
}
fn geometry(path: &Path) -> (u64, Vec<u64>, Vec<Vec<u64>>) {
    let bytes = std::fs::read(path).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as u64;
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    assert_eq!(&bytes[..6], b"\x7fELF\x02\x01");
    let sections = u64_at(40) as usize;
    let section_size = u16_at(58);
    let strings = sections + section_size * u16_at(62);
    let string_offset = u64_at(strings + 24) as usize;
    let bss = (0..u16_at(60))
        .map(|i| sections + section_size * i)
        .find(|&at| {
            let name = string_offset + u32_at(at) as usize;
            bytes[name..].split(|&byte| byte == 0).next() == Some(b".bss")
        })
        .unwrap();
    let bss = vec![u32_at(bss + 4), u64_at(bss + 16), u64_at(bss + 24), u64_at(bss + 32)];
    let loads = (0..u16_at(56))
        .map(|i| u64_at(32) as usize + u16_at(54) * i)
        .filter(|&at| u32_at(at) == 1)
        .map(|at| {
            vec![u32_at(at + 4), u64_at(at + 8), u64_at(at + 16), u64_at(at + 32), u64_at(at + 40), u64_at(at + 48)]
        })
        .collect();
    (u16_at(56) as u64, bss, loads)
}
fn compare(source: &str, flags: &[&str], lld: bool, header_geometry: bool) {
    let t = TestDir::new();
    std::fs::write(t.path("input.s"), source).unwrap();
    output_ok(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "input.s", "-o", "input.o"]), "gcc");
    let mut reference = if lld { reference_lld(Flavor::LdLld) } else { Command::new("ld") };
    let mut common = vec!["-Ttext=0x8000000", "input.o", "-o"];
    if !lld {
        common.splice(
            0..0,
            ["--undefined=edata", "--undefined=end", "--undefined=_etext", "--undefined=etext", "--undefined=__etext"],
        );
    }
    output_ok(reference.current_dir(t.dir.path()).args(&common).arg("ref").args(flags), "reference");
    let linker = t.path(if lld { "ld.lld" } else { "ld" });
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    output_ok(
        Command::new(linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(&common).arg("out").args(flags),
        "bald",
    );
    let expected = symbols(&t.path("ref"));
    let actual = symbols(&t.path("out"));
    let expected_geometry = geometry(&t.path("ref"));
    let actual_geometry = geometry(&t.path("out"));
    let own_headers = 64 + 56 * actual_geometry.0;
    for name in ["_start", "data", "buf", "_etext", "etext", "__etext", "_edata", "edata", "__bss_start", "_end", "end"]
    {
        if let Some(value) = expected.get(name) {
            let normalized = if header_geometry && flags.contains(&"noseparate-code") {
                match name {
                    "_etext" | "etext" | "__etext" => 0x400000 + own_headers,
                    "_edata" | "edata" => 0x401000 + own_headers,
                    "__bss_start" => (0x401000 + own_headers + 31) & !31,
                    _ => *value,
                }
            } else {
                *value
            };
            assert_eq!(actual.get(name), Some(&normalized), "lld={lld}, flags={flags:?}, symbol={name}");
        }
    }
    if header_geometry {
        let geometry = expected_geometry;
        assert_eq!(expected["buf"], 0x8000000);
        assert_eq!(expected["_end"], 0x8000040);
        assert_eq!(geometry.0, 2, "matched nonexecutable-stack policy");
        assert_eq!(geometry.1, [8, 0x8000000, 0x1000, 64]);
        let headers = 64 + 56 * geometry.0;
        let logical_data = 0x401000 + if flags.contains(&"noseparate-code") { headers } else { 0 };
        assert_eq!(expected["_etext"], if flags.contains(&"noseparate-code") { 0x400000 + headers } else { 0x401000 });
        assert_eq!(expected["_edata"], logical_data);
        assert_eq!(expected["__bss_start"], (logical_data + 31) & !31);
        assert_eq!(geometry.2, [vec![6, 0, 0x7fff000, headers, 0x1040, 0x1000]]);
        assert_eq!(actual_geometry.1, geometry.1, "physical BSS geometry");
        assert!(actual_geometry.2.iter().all(|load| {
            let [_, offset, address, file_size, memory_size, alignment] = load[..] else {
                return false;
            };
            alignment.is_power_of_two() && offset % alignment == address % alignment && file_size <= memory_size
        }));
        assert!(actual_geometry.2.iter().any(|load| load[1] == 0 && load[3] >= own_headers));
        assert!(
            actual_geometry
                .2
                .iter()
                .any(|load| { load[0] & 6 == 6 && load[2] <= actual["buf"] && load[2] + load[4] >= actual["_end"] })
        );
    }
}
#[test]
fn gnu_nobits_only_text_start_keeps_full_bounds_and_header_geometry() {
    for mode in ["separate-code", "noseparate-code"] {
        compare(BSS, &["-z", mode], false, true);
    }
}
#[test]
fn empty_text_readonly_and_data_starts_follow_script_order() {
    for mode in ["separate-code", "noseparate-code"] {
        for flags in [
            vec!["-z", mode, "-Ttext=0x8000000", "--section-start=.rodata=0x10000000", "-Tdata=0x20000000"],
            vec!["-z", mode, "-Tdata=0x20000000", "-Ttext=0x8000000", "--section-start=.rodata=0x10000000"],
            vec!["-z", mode, "--section-start=.rodata=0x10000000", "-Tdata=0x20000000", "-Ttext=0x8000000"],
        ] {
            compare(BSS, &flags, false, false);
            compare(&format!("{DATA}{BSS}"), &flags, false, false);
        }
    }
}
#[test]
fn gnu_real_text_controls_keep_reference_semantics() {
    for mode in ["separate-code", "noseparate-code"] {
        compare(&format!("{TEXT}{BSS}"), &["-z", mode], false, false);
    }
}
#[test]
fn lld_empty_and_real_text_controls_keep_reference_semantics() {
    for mode in ["separate-code", "noseparate-code"] {
        compare(BSS, &["-z", mode], true, false);
        compare(&format!("{TEXT}{BSS}"), &["-z", mode], true, false);
    }
}

#[test]
fn gnu_empty_readonly_start_aligns_its_writable_successor() {
    for mode in ["separate-code", "noseparate-code"] {
        for address in ["0x20000000", "0x20000003"] {
            let flag = format!("--section-start=.rodata={address}");
            compare(&format!("{TEXT}{BSS}"), &["-z", mode, &flag], false, false);
            compare(&format!("{TEXT}{DATA}{BSS}"), &["-z", mode, &flag], false, false);
        }
    }
}
#[test]
fn empty_readonly_start_keeps_later_data_override() {
    for mode in ["separate-code", "noseparate-code"] {
        let ro = "--section-start=.rodata=0x20000003";
        for flags in [vec!["-z", mode, ro, "-Tdata=0x30000000"], vec!["-z", mode, "-Tdata=0x30000000", ro]] {
            compare(&format!("{TEXT}{BSS}"), &flags, false, false);
        }
    }
}

fn readonly_start_noop(section: &str) {
    let t = TestDir::new();
    std::fs::write(t.path("input.s"), format!("{TEXT}.section {section},\"a\"\n.long 0\n{BSS}")).unwrap();
    output_ok(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "input.s", "-o", "input.o"]), "gcc");
    let linker = t.path("ld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    for mode in ["separate-code", "noseparate-code", "separate-loadable-segments"] {
        for (name, driver) in [("GNU", Path::new("ld")), ("Bald", linker.as_path())] {
            if name == "GNU" && mode == "separate-loadable-segments" {
                continue;
            }
            let paths = [t.path(&format!("{name}-{mode}-plain")), t.path(&format!("{name}-{mode}-placed"))];
            for (index, path) in paths.iter().enumerate() {
                let mut command = Command::new(driver);
                command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(["-Ttext=0x8000000", "-z", mode]);
                command.args([
                    "--undefined=edata",
                    "--undefined=end",
                    "--undefined=_etext",
                    "--undefined=etext",
                    "--undefined=__etext",
                ]);
                if index == 1 {
                    command.arg("--section-start=.rodata=0x20000003");
                }
                output_ok(command.arg("input.o").arg("-o").arg(path), "readonly no-op link");
            }
            assert_eq!(symbols(&paths[0]), symbols(&paths[1]), "{name}/{mode}/{section}");
            assert_eq!(geometry(&paths[0]), geometry(&paths[1]), "{name}/{mode}/{section}");
            assert!(
                std::fs::read(&paths[0]).unwrap() == std::fs::read(&paths[1]).unwrap(),
                "{name}/{mode}/{section} empty .rodata flag changes output"
            );
            let values = symbols(&paths[1]);
            assert!(values["_etext"] <= values["_edata"] && values["_edata"] <= values["__bss_start"]);
            assert!(values["__bss_start"] <= values["buf"] && values["_end"] >= values["buf"] + 64);
        }
    }
}
#[test]
fn empty_readonly_start_does_not_move_a_real_readonly_eh_frame() {
    readonly_start_noop(".eh_frame");
}
#[test]
fn empty_readonly_start_does_not_move_a_real_readonly_exception_table() {
    readonly_start_noop(".gcc_except_table");
}
