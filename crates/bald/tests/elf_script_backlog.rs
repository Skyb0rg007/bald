#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::{Command, Output};

fn link(t: &TestDir, object: &Path, script: &str, flags: &[&str]) -> Output {
    std::fs::write(t.path("script.ld"), script).unwrap();
    Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-T"])
        .arg(t.path("script.ld"))
        .args(flags)
        .arg(object)
        .arg("-o")
        .arg(t.path("image"))
        .output()
        .unwrap()
}

fn section_bytes(image: &Path, name: &str) -> Vec<u8> {
    let sections = readelf_stdout(&["-SW"], image);
    let fields: Vec<_> = sections
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == name))
        .unwrap()
        .split_whitespace()
        .collect();
    let at = fields.iter().position(|field| *field == name).unwrap();
    let hex = |index| usize::from_str_radix(fields[index], 16).unwrap();
    let bytes = std::fs::read(image).unwrap();
    bytes[hex(at + 3)..hex(at + 3) + hex(at + 4)].to_vec()
}

#[test]
fn long_hex_fill_patterns_repeat_without_machine_word_truncation() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("start.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for partial in [false, true] {
        for inside in [false, true] {
            let script = if inside {
                "SECTIONS { .text 0x400000 : { *(.text) } .pad : { BYTE(0xee); FILL(0x0102030405060708090a); . += 23; } }"
            } else {
                "SECTIONS { .text 0x400000 : { *(.text) } .pad : { BYTE(0xee); . += 23; } =0x0102030405060708090a }"
            };
            let result = link(&t, &object, script, if partial { &["-r"] } else { &[] });
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let bytes = section_bytes(&t.path("image"), ".pad");
            let mut expected = vec![0xee];
            expected.extend((0..23).map(|index| (index % 10 + 1) as u8));
            assert_eq!(bytes, expected, "partial={partial} inside={inside}");
        }
    }
}

#[test]
fn output_section_readonly_and_type_attributes_reach_elf_headers() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "attrs.s",
        ".text\n.globl _start\n_start: ret\n.section .payload,\"aw\",@progbits\n.byte 7\n",
        &[],
    );
    for attrs in ["(READONLY)", "(READONLY TYPE = SHT_NOTE)", "(TYPE = 7)"] {
        let script = format!(
            "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .payload {attrs} : {{ BYTE(1); *(.payload) }} }}"
        );
        let result = link(&t, &object, &script, &[]);
        assert!(
            result.status.success(),
            "{attrs}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let rows = readelf_stdout(&["-SW"], &t.path("image"));
        let row = rows.lines().find(|line| line.contains(".payload")).unwrap();
        let fields: Vec<_> = row.split_whitespace().collect();
        let at = fields
            .iter()
            .position(|field| *field == ".payload")
            .unwrap();
        assert_eq!(
            fields[at + 1],
            if attrs.contains("TYPE") {
                "NOTE"
            } else {
                "PROGBITS"
            },
            "{rows}"
        );
        if attrs.contains("READONLY") {
            assert!(!fields[at + 6].contains('W'), "{rows}");
        }
        assert_eq!(section_bytes(&t.path("image"), ".payload"), [1, 7]);
    }
}

fn loads(image: &Path) -> Vec<(u64, u64, u64, u64, u64, u64, bool)> {
    readelf_stdout(&["-lW"], image)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.first() != Some(&"LOAD") {
                return None;
            }
            let hex = |index: usize| {
                u64::from_str_radix(fields[index].trim_start_matches("0x"), 16).unwrap()
            };
            Some((
                hex(1),
                hex(2),
                hex(3),
                hex(4),
                hex(5),
                hex(fields.len() - 1),
                fields.contains(&"E"),
            ))
        })
        .collect()
}

#[test]
fn script_loads_honor_alignment_larger_than_the_page() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "aligned.s",
        ".text\n.p2align 16\n.globl _start\n_start: ret\n",
        &[],
    );
    for declared in [false, true] {
        let script = if declared {
            "PHDRS { code PT_LOAD FLAGS(5); } SECTIONS { .text 0x410000 : { *(.text) } :code }"
        } else {
            "SECTIONS { .text 0x410000 : { *(.text) } }"
        };
        let result = link(&t, &object, script, &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        for (offset, vaddr, _, _, _, align, executable) in loads(&t.path("image")) {
            assert_eq!(offset % align, vaddr % align);
            if executable {
                assert!(align >= 65536, "{align:#x}");
            }
        }
    }
}

#[test]
fn declared_load_reserves_file_space_for_nobits_before_data() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("data.s", ".bss\n.zero 16\n.data\n.long 0x12345678\n", &[]);
    let script = "MEMORY { rom : ORIGIN = 0x10000, LENGTH = 0x10000 ram : ORIGIN = 0x20000, LENGTH = 0x10000 } PHDRS { data PT_LOAD FLAGS(6); } SECTIONS { .bss (NOLOAD) : { *(.bss) } >ram AT>rom :data .data : { *(.data) } >ram AT>rom :data load_data = LOADADDR(.data); }";
    let result = link(&t, &object, script, &[]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let image = t.path("image");
    let (offset, _, paddr, filesz, memsz, _, _) = loads(&image)[0];
    assert!(filesz >= 20 && memsz >= 20, "filesz={filesz} memsz={memsz}");
    assert_eq!(section_bytes(&image, ".data"), 0x12345678u32.to_le_bytes());
    let bytes = std::fs::read(&image).unwrap();
    assert_eq!(&bytes[offset as usize..offset as usize + 16], &[0; 16]);
    assert_eq!(
        bald_test_support_base::elf_tools::sym_addr(&image, "load_data"),
        paddr
    );
}

#[test]
fn separate_code_places_headers_in_their_own_readonly_load() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "code.s",
        ".text\n.globl _start\n_start: mov $60,%eax\n xor %edi,%edi\n syscall\n",
        &[],
    );
    let image = t.path("image");
    let result = Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-z", "separate-code"])
        .arg(&object)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let loads = loads(&image);
    assert!(loads.len() >= 2);
    assert_eq!(loads[0].0, 0);
    assert!(!loads[0].6);
    assert!(loads.iter().skip(1).any(|load| load.6));
    assert!(Command::new(image).status().unwrap().success());
}

#[test]
fn ignored_empty_sections_keep_symbol_dot_separate_from_later_section_placement() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("empty.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for aligned in [false, true] {
        let script = if aligned {
            "SECTIONS { .text 0x400000 : { *(.text) } .empty ALIGN(0x1000)+8 : { *(.missing) } . = ALIGN(8); after = .; .data : { BYTE(7); } }"
        } else {
            "SECTIONS { .text 0x400000 : { *(.text) } .empty 0x500000 : { *(.missing) } after = .; .data : { BYTE(7); } }"
        };
        let result = link(&t, &object, script, &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            bald_test_support_base::elf_tools::sym_addr(&t.path("image"), "after"),
            if aligned { 0x400008 } else { 0x400001 }
        );
    }
}

#[test]
fn alignof_next_section_uses_the_next_live_output_section() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "next.s",
        ".data\n.byte 1\n.section .bss,\"aw\",@nobits\n.p2align 5\n.zero 64\n",
        &[],
    );
    let result = link(
        &t,
        &object,
        "SECTIONS { .data 0x400000 : { *(.data) } .empty : { *(.missing) } . = ALIGN(ALIGNOF(NEXT_SECTION)); __bss_start = .; .bss : { *(.bss) } }",
        &[],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        bald_test_support_base::elf_tools::sym_addr(&t.path("image"), "__bss_start"),
        0x400020
    );
}

#[test]
fn commands_after_the_last_insert_run_before_the_default_layout() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("insert.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let result = link(
        &t,
        &object,
        "SECTIONS { .extra : { BYTE(0x42); } inside = .; } INSERT AFTER .text; trailing = .;",
        &[],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let image = t.path("image");
    assert_eq!(
        bald_test_support_base::elf_tools::sym_addr(&image, "trailing"),
        0
    );
    assert!(bald_test_support_base::elf_tools::sym_addr(&image, "inside") > 0x400000);
}
