#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr_opt};
use std::process::Command;

fn geometry(image: &std::path::Path, name: &str) -> (u64, u64) {
    let text = readelf_stdout(&["-SW"], image);
    let row = text.lines().find(|row| row.split_whitespace().any(|word| word == name)).unwrap();
    let words: Vec<_> = row.split_whitespace().collect();
    let index = words.iter().position(|word| *word == name).unwrap();
    (u64::from_str_radix(words[index + 2], 16).unwrap(), u64::from_str_radix(words[index + 4], 16).unwrap())
}

fn load(image: &std::path::Path, address: u64) -> (u32, u64, u64) {
    let bytes = std::fs::read(image).unwrap();
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let start = u64_at(32) as usize;
    for index in 0..u16_at(56) as usize {
        let at = start + index * u16_at(54) as usize;
        let kind = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let (vaddr, size) = (u64_at(at + 16), u64_at(at + 40));
        if kind == 1 && (vaddr..vaddr + size).contains(&address) {
            return (u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()), vaddr, size);
        }
    }
    panic!("no LOAD contains {address:#x}");
}

#[test]
fn gnu_insert_cursor_and_bss_padding_follow_default_statement_positions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut cases = Vec::new();
    for anchor in [".data", ".rodata"] {
        for tail in [". = ALIGN(0x100);", ". = ALIGN(0x1000);", ". = . + 0x40;"] {
            cases.push((true, anchor, false, "", tail, "", vec![".data", ".bss"]));
        }
    }
    cases.push((true, ".data", true, "", ". = ALIGN(0x100);", "", vec![".data", ".bss"]));
    for anchor in [".rodata", ".eh_frame"] {
        cases.push((false, anchor, false, ". = ALIGN(16);", "", "", vec![".myins"]));
    }
    cases.push((false, ".data", true, ". = . + 0x40;", "", "", vec![".myins", ".data"]));
    for leading in ["__s = .;", ". = .;", ". = . + 1;", ". = . + 2;", ". = . + 8;", ". = . + 0x40;", ". = . + 0x41;"] {
        cases.push((true, ".data", true, leading, "", "", vec![".bss"]));
    }
    for leading in ["", "__s = .;", ". = ALIGN(16);"] {
        for mode in ["", "-pie", "-shared"] {
            cases.push((false, ".text", true, leading, "", mode, vec![".myins", ".text"]));
        }
    }
    for (rodata, anchor, before, leading, trailing, mode, names) in cases {
        let object = t.obj(
            "entry.s",
            &format!(
                ".globl _start\n.text\n_start: ret\n{}\n.section .foo,\"a\"\n.byte 1\n.data\n.byte 7\n.bss\n.zero 3\n",
                if rodata { ".section .rodata,\"a\"\n.byte 9" } else { "" }
            ),
            &[],
        );
        let script = format!(
            "SECTIONS {{ {leading} .myins : {{ *(.foo) }} __insert_body_end = .; \
             {trailing} __insert_tail_end = .; }} INSERT {} {anchor};",
            if before { "BEFORE" } else { "AFTER" }
        );
        std::fs::write(t.path("insert.ld"), &script).unwrap();
        for (program, output) in [(std::path::PathBuf::from("ld"), "reference"), (bald_executable(), "candidate")] {
            let mut command = Command::new(program);
            command
                .env("BALD_CACHE", "off")
                .arg("-T")
                .arg(t.path("insert.ld"))
                .arg(&object)
                .arg("-o")
                .arg(t.path(output));
            if !mode.is_empty() {
                command.arg(mode);
            }
            output_ok(&mut command, &format!("{script}; mode={mode}, rodata={rodata}"));
        }
        for image in [t.path("reference"), t.path("candidate")] {
            let (insert, size) = geometry(&image, ".myins");
            assert_eq!(size, 1, "{script}");
            assert_eq!(read_at_va(&image, insert, 1), [1], "{script}");
            let (data, _) = geometry(&image, ".data");
            assert_eq!(read_at_va(&image, data, 1), [7], "{script}");
            assert_ne!(load(&image, data).0 & 2, 0, "{script}: writable data");
            let body = sym_addr_opt(&image, "__insert_body_end").unwrap();
            let tail = sym_addr_opt(&image, "__insert_tail_end").unwrap();
            assert_eq!(body, insert + size, "{script}");
            let expected = match trailing {
                ". = ALIGN(0x100);" => body.next_multiple_of(0x100),
                ". = ALIGN(0x1000);" => body.next_multiple_of(0x1000),
                ". = . + 0x40;" => body + 0x40,
                "" => body,
                _ => unreachable!(),
            };
            assert_eq!(tail, expected, "{script}: evaluated INSERT cursor");
        }
        if !rodata && matches!(anchor, ".rodata" | ".eh_frame") {
            let address = geometry(&t.path("candidate"), ".myins").0;
            assert_eq!(load(&t.path("candidate"), address).0, 4, "{script}");
        }
        if rodata && anchor == ".data" && before && !leading.is_empty() {
            let address = geometry(&t.path("candidate"), ".bss").0;
            assert_eq!(load(&t.path("candidate"), address), load(&t.path("reference"), address), "{script}");
        }
        for name in names {
            // GNU retains the preceding read-only page's byte offset at
            // DATA_SEGMENT_ALIGN; Bald may start data on a fresh file page.
            // Check the script's cursor and storage instead of that default
            // page-packing choice (docs/output-order-policy.md).
            if rodata && anchor == ".data" && !before {
                for image in [t.path("reference"), t.path("candidate")] {
                    let (data, data_size) = geometry(&image, ".data");
                    let (insert, _) = geometry(&image, ".myins");
                    let (bss, bss_size) = geometry(&image, ".bss");
                    assert_eq!(data_size, 1, "{script}");
                    assert_eq!(insert, data + data_size, "{script}");
                    assert_eq!(bss, sym_addr_opt(&image, "__insert_tail_end").unwrap(), "{script}");
                    assert_eq!(bss_size, (bss + 3).next_multiple_of(8) - bss, "{script}");
                }
                continue;
            }
            assert_eq!(
                geometry(&t.path("candidate"), name),
                geometry(&t.path("reference"), name),
                "{script}; mode={mode}, rodata={rodata}, {name}"
            );
        }
        if mode.is_empty() && anchor != ".rodata" && anchor != ".eh_frame" {
            assert_eq!(
                sym_addr_opt(&t.path("candidate"), "_end"),
                sym_addr_opt(&t.path("reference"), "_end"),
                "{script}; mode={mode}"
            );
        }
    }
}
