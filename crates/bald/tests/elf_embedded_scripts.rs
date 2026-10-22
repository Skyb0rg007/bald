//! Bare-metal linker scripts as GNU ld 2.42 (and ld.lld) lay them out:
//! symbols of dropped sections, segments across `MEMORY` regions, region
//! counters, hand-written overlays, orphan placement and RISC-V padding.
//! Expected values are what GNU ld 2.42 and ld.lld 18 wrote for the same
//! scripts and objects.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::{Path, PathBuf};
use std::process::Command;

const OBJECT: &str = ".section .text,\"ax\"\n.globl _start\n_start: .long 0\n\
.section .myx,\"ax\"\n.long 0x11\n.section .myr,\"a\"\n.long 0x22\n\
.section .myw,\"aw\"\n.long 0x33\n.section .myb,\"aw\",@nobits\n.zero 16\n\
.section .data,\"aw\"\n.long 0x44\n.section .note.GNU-stack,\"\",@progbits\n";

fn object(t: &mut TestDir) -> PathBuf {
    t.obj("o.s", OBJECT, &[])
}

/// Link with `script`, as `ld.lld` when `lld`; the image's path.
fn link(t: &TestDir, object: &Path, script: &str, flags: &[&str], lld: bool) -> PathBuf {
    std::fs::write(t.path("script.ld"), script).unwrap();
    let program = if lld {
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
        }
        lld
    } else {
        bald_executable()
    };
    let image = t.path("image");
    let _ = std::fs::remove_file(&image);
    let out = Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-T"])
        .arg(t.path("script.ld"))
        .args(flags)
        .arg(object)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{script}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    image
}

/// (name, type, address, flags) per section header.
fn sections(image: &Path) -> Vec<(String, String, u64, String)> {
    readelf_stdout(&["-SW"], image)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let fields: Vec<_> = rest.split(']').nth(1)?.split_whitespace().collect();
            let address = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let flags = fields.get(6).filter(|f| f.chars().all(char::is_alphabetic));
            Some((
                fields[0].to_string(),
                fields[1].to_string(),
                address,
                flags.map_or(String::new(), |f| f.to_string()),
            ))
        })
        .collect()
}

fn address(image: &Path, name: &str) -> u64 {
    let rows = sections(image);
    rows.iter()
        .find(|row| row.0 == name)
        .unwrap_or_else(|| panic!("no {name}: {rows:?}"))
        .2
}

/// The section index column of `symbol` in the `-s` or `--dyn-syms` table.
fn symbol_ndx(image: &Path, table: &str, symbol: &str) -> String {
    let listing = readelf_stdout(&[table, "-W"], image);
    let row = listing
        .lines()
        .find(|line| line.split_whitespace().last() == Some(symbol))
        .unwrap_or_else(|| panic!("no {symbol} in {table}:\n{listing}"));
    row.split_whitespace().nth(6).unwrap().to_string()
}

/// The value of `symbol` in the `-s` or `--dyn-syms` table.
fn symbol_value(image: &Path, table: &str, symbol: &str) -> u64 {
    let listing = readelf_stdout(&[table, "-W"], image);
    let row = listing
        .lines()
        .find(|line| line.split_whitespace().last() == Some(symbol))
        .unwrap_or_else(|| panic!("no {symbol} in {table}:\n{listing}"));
    u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

/// (vaddr, memsz) of each PT_LOAD and the sections each segment holds.
fn loads(image: &Path) -> (Vec<(u64, u64)>, Vec<String>) {
    let listing = readelf_stdout(&["-lW"], image);
    let loads = listing
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let hex =
                |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap();
            (hex(fields[2]), hex(fields[5]))
        })
        .collect();
    let mapping = listing
        .lines()
        .skip_while(|line| !line.contains("Section to Segment"))
        .skip(2)
        .map(|line| {
            line.split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    (loads, mapping)
}

#[test]
fn symbols_of_removed_sections_move_to_a_neighbour_as_gnu_ld_moves_them() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = object(&mut t);
    // `.empty2` and `.empty4` hold only assignments and are removed; ld's
    // `_bfd_nearby_section` gives `e2s` the writable `.data` after it
    // rather than the read-only section before, and `e4` the loaded
    // section before it rather than the NOBITS `.bss` after (`.dynamic`
    // in a library). Absolute, a library's `dlsym` would not relocate them.
    let script = "SECTIONS { . = 0x1000; .text : { *(.text) } .rodata : { *(.myr) } \
        .empty2 ALIGN(0x100) : { e2s = .; *(.nothing) } .data : { *(.data) *(.myw) } \
        .empty4 0x5000 : { e4 = .; } .bss : { *(.myb) } }";
    // GNU ld: e2s (0x1100) in `.data`, e4 (0x5000) in `.data`, or in
    // `.dynamic` with `-shared`, in both symbol tables.
    for (shared, e4_section) in [(false, ".data"), (true, ".dynamic")] {
        let flags: &[&str] = if shared { &["-shared"] } else { &[] };
        let image = link(&t, &object, script, flags, false);
        // The null header is row 0, so a row's position is its index.
        let rows = sections(&image);
        assert_eq!(rows[0].0, "NULL");
        let section_of = |ndx: String| {
            let index: usize = ndx.parse().unwrap_or_else(|_| panic!("{ndx}: {rows:?}"));
            rows[index].0.clone()
        };
        for table in ["-s", "--dyn-syms"].iter().take(1 + usize::from(shared)) {
            let what = format!("{table} shared={shared}");
            assert_eq!(symbol_value(&image, table, "e2s"), 0x1100, "{what}");
            assert_eq!(symbol_value(&image, table, "e4"), 0x5000, "{what}");
            assert_eq!(
                section_of(symbol_ndx(&image, table, "e2s")),
                ".data",
                "{what}"
            );
            assert_eq!(
                section_of(symbol_ndx(&image, table, "e4")),
                e4_section,
                "{what}"
            );
        }
    }
}

#[test]
fn lld_inputless_sections_inherit_the_previous_sections_flags() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = object(&mut t);
    // ld.lld copies allocation and writability from the last section with
    // inputs: `.data2` after `.bss` is writable, `.ro2` after `.myr` not.
    let script = "SECTIONS { . = 0x10000; .text : { *(.text) } .myr : { *(.myr) } \
        .ro2 : { LONG(2) } .data : { *(.data) } .bss : { *(.myb) } .data2 : { LONG(1) } }";
    let image = link(&t, &object, script, &[], true);
    let row = |name: &str| {
        let row = sections(&image)
            .into_iter()
            .find(|row| row.0 == name)
            .unwrap();
        (row.2, row.3)
    };
    assert_eq!(row(".ro2"), (0x1000c, "A".to_string()));
    assert_eq!(row(".data2"), (0x10028, "WA".to_string()));
}

#[test]
fn a_change_of_memory_region_starts_a_new_load_segment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = object(&mut t);
    // On one 64 KiB page, `.bss` in RAM would join the ROM sections' LOAD,
    // which then covered `.data`'s RAM LOAD too: a loader zero-filling it
    // would wipe `.data`. ld gives each region its own segments.
    let script = "MEMORY { ROM (rx) : ORIGIN = 0x1000, LENGTH = 0x1000 \
        RAM (rw) : ORIGIN = 0x8000, LENGTH = 0x1000 } SECTIONS { \
        .text : { *(.text) } > ROM .data : { *(.data) } > RAM AT> ROM \
        .x : { *(.myx) } > ROM .bss : { *(.myb) } > RAM }";
    let image = link(&t, &object, script, &["-z", "max-page-size=0x10000"], false);
    let (loads, mapping) = loads(&image);
    assert_eq!(
        loads,
        [(0, 0x1004), (0x8000, 8), (0x100c, 8), (0x8008, 0x10)],
        "{mapping:?}"
    );
    assert_eq!(mapping[..4], [".text", ".data .myw", ".x .myr", ".bss"]);
}

#[test]
fn region_counter_follows_the_last_section_placed_in_the_region() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = object(&mut t);
    // `.vec` at the region's origin, below `.data`, leaves RAM's counter
    // at its end: the orphan `.text` and `.vec2` follow it, as in ld.
    let script = "MEMORY { RAM (rwx) : ORIGIN = 0x8000, LENGTH = 0x1000 } SECTIONS { \
        .data ORIGIN(RAM) + 0x100 : { *(.data) } > RAM \
        .vec ORIGIN(RAM) : { *(.myx) } > RAM .vec2 : { *(.myr) } > RAM }";
    let image = link(&t, &object, script, &[], false);
    assert_eq!(address(&image, ".text"), 0x8004);
    assert_eq!(address(&image, ".vec2"), 0x8008);
    // OVERLAY members share addresses: the counter stays past the largest.
    let script = "MEMORY { RAM (rwx) : ORIGIN = 0x8000, LENGTH = 0x1000 } SECTIONS { \
        .text : { *(.text) } > RAM OVERLAY : AT(0x9000) { .o1 { *(.myw) *(.data) } .o2 { *(.myx) } } > RAM \
        .after : { *(.myr) } > RAM }";
    let image = link(&t, &object, script, &[], false);
    assert_eq!(address(&image, ".after"), 0x800c);
}

#[test]
fn hand_written_overlays_at_one_address_link() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = object(&mut t);
    // The manual's overlay without `OVERLAY`: sections sharing an address
    // switch off ld's address-overlap check.
    let script = "SECTIONS { . = 0x1000; .text : { *(.text) } \
        .ov1 0x8000 : AT(0x2000) { *(.myx) } .ov2 0x8000 : AT(0x2004) { *(.myr) *(.myw) } }";
    let image = link(&t, &object, script, &[], false);
    assert_eq!(address(&image, ".ov1"), 0x8000);
    assert_eq!(address(&image, ".ov2"), 0x8000);
    assert_eq!(address(&image, ".data"), 0x8008);
    assert_eq!(address(&image, ".myb"), 0x800c);
}

#[test]
fn orphans_do_not_follow_sections_that_only_reserve_space() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = object(&mut t);
    // `.zz` only moves `.`: when ld places orphans it has no flags, so the
    // orphan `.myb` goes after `.data`, the last allocated section.
    let script = "SECTIONS { . = 0x1000; .text : { *(.text) *(.myx) *(.myr) } \
        .zz : { . += 0x40; } .data : { *(.data) *(.myw) } }";
    let image = link(&t, &object, script, &[], false);
    assert_eq!(address(&image, ".data"), 0x104c);
    assert_eq!(address(&image, ".myb"), 0x1054);
}

#[test]
fn riscv_code_padding_is_zeros() {
    if !elf_x86_64_host()
        || Command::new("riscv64-linux-gnu-as")
            .arg("--version")
            .output()
            .is_err()
    {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("rv.s"),
        ".section .text,\"ax\"\n.globl _start\n_start: .word 0x13\n\
         .section .text.b,\"ax\"\n.half 1\n",
    )
    .unwrap();
    let object = t.path("rv.o");
    let out = Command::new("riscv64-linux-gnu-as")
        .args(["-march=rv64i", "-mabi=lp64"])
        .arg(t.path("rv.s"))
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Gaps between inputs and `ALIGN` gaps in code: GNU ld and ld.lld both
    // write zeros, not `nop`/`c.nop`.
    let script = "SECTIONS { . = 0x10000; .text : { *(.text) . = ALIGN(16); *(.text.b) \
        . = ALIGN(8); BYTE(0xaa) } }";
    let image = link(&t, &object, script, &["-m", "elf64lriscv"], false);
    let bytes = std::fs::read(&image).unwrap();
    let offset = readelf_stdout(&["-SW"], &image)
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split(']').nth(1)?.split_whitespace().collect();
            (fields.first() == Some(&".text"))
                .then(|| usize::from_str_radix(fields[3], 16).unwrap())
        })
        .unwrap();
    let mut expected = vec![0u8; 25];
    expected[0] = 0x13;
    expected[16] = 1;
    expected[24] = 0xaa;
    assert_eq!(bytes[offset..offset + 25], expected);
}
