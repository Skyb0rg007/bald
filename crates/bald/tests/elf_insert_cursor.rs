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

fn cursor_after(address: u64, statement: &str) -> u64 {
    let number = |text: &str| {
        text.trim()
            .strip_prefix("0x")
            .map_or_else(|| text.trim().parse().unwrap(), |hex| u64::from_str_radix(hex, 16).unwrap())
    };
    if let Some(alignment) = statement.strip_prefix(". = ALIGN(").and_then(|text| text.strip_suffix(");")) {
        let alignment = number(alignment);
        (address + alignment - 1) & !(alignment - 1)
    } else if let Some(delta) = statement.strip_prefix(". = . + ").and_then(|text| text.strip_suffix(';')) {
        address + number(delta)
    } else {
        address
    }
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
            cases.push((true, anchor, false, "", tail, ""));
        }
    }
    cases.push((true, ".data", true, "", ". = ALIGN(0x100);", ""));
    for anchor in [".rodata", ".eh_frame"] {
        cases.push((false, anchor, false, ". = ALIGN(16);", "", ""));
    }
    cases.push((false, ".data", true, ". = . + 0x40;", "", ""));
    for leading in ["__s = .;", ". = .;", ". = . + 1;", ". = . + 2;", ". = . + 8;", ". = . + 0x40;", ". = . + 0x41;"] {
        cases.push((true, ".data", true, leading, "", ""));
    }
    for leading in ["", "__s = .;", ". = ALIGN(16);"] {
        for mode in ["", "-pie", "-shared"] {
            cases.push((false, ".text", true, leading, "", mode));
        }
    }
    for (rodata, anchor, before, leading, trailing, mode) in cases {
        let rodata_source = if rodata {
            r#".section .rodata,"a"
.byte 9"#
        } else {
            ""
        };
        let object = t.obj(
            "entry.s",
            &format!(
                r#".globl _start
.hidden data_value, inserted_value, bss_value
.text
_start:
    cmpb $7, data_value(%rip)
    jne fail
    cmpb $1, inserted_value(%rip)
    jne fail
    cmpb $0, bss_value(%rip)
    jne fail
    movb $11, data_value(%rip)
    movb $13, bss_value(%rip)
    xor %edi, %edi
    jmp done
fail:
    mov $1, %edi
done:
    mov $60, %eax
    syscall
{rodata_source}
.section .foo,"a"
inserted_value: .byte 1
.data
data_value: .byte 7
.bss
bss_value: .zero 3
"#
            ),
            &[],
        );
        let script = format!(
            "SECTIONS {{ __cursor_before = .; {leading} __cursor_ready = .; \
             .myins : {{ __insert_start = .; *(.foo) __insert_end = .; }} \
             {trailing} __cursor_after = .; }} INSERT {} {anchor};",
            if before { "BEFORE" } else { "AFTER" }
        );
        std::fs::write(t.path("insert.ld"), &script).unwrap();
        for (program, output) in [(std::path::PathBuf::from("ld"), "reference"), (bald_executable(), "candidate")] {
            let image = t.path(output);
            let mut command = Command::new(program);
            command
                .env("BALD_CACHE", "off")
                .env("BALD_PERSONALITY", "gnu")
                .args(["--no-dynamic-linker", "-e", "_start", "-T"])
                .arg(t.path("insert.ld"))
                .arg(&object)
                .arg("-o")
                .arg(&image);
            if !mode.is_empty() {
                command.arg(mode);
            }
            output_ok(&mut command, &format!("{script}; mode={mode}, rodata={rodata}"));
            let symbol = |name| sym_addr_opt(&image, name).unwrap_or_else(|| panic!("missing {name}: {script}"));
            let (insert, size) = geometry(&image, ".myins");
            assert_eq!(size, 1, "{script}");
            assert_eq!(read_at_va(&image, insert, 1), [1], "{script}");
            let (data, data_size) = geometry(&image, ".data");
            assert_eq!(data_size, 1, "{script}");
            assert_eq!(read_at_va(&image, data, 1), [7], "{script}");
            assert_eq!(symbol("__insert_start"), insert, "{script}");
            assert_eq!(symbol("__insert_end"), insert + size, "{script}");
            assert_eq!(symbol("__cursor_ready"), cursor_after(symbol("__cursor_before"), leading), "{script}");
            assert_eq!(insert, symbol("__cursor_ready"), "{script}");
            assert_eq!(symbol("__cursor_after"), cursor_after(insert + size, trailing), "{script}");
            if leading == "__s = .;" {
                assert_eq!(symbol("__s"), symbol("__cursor_before"), "{script}");
            }
            // Default segment page offsets may differ. INSERT order and the
            // script's own cursor expressions must still describe this image.
            if anchor != ".eh_frame" && (anchor != ".rodata" || rodata) {
                let (address, length) = geometry(&image, anchor);
                assert!(if before { insert + size <= address } else { insert >= address + length }, "{script}");
            }
            for (name, permission) in [(".text", 1), (".data", 2), (".bss", 2), (".myins", 4)] {
                assert_ne!(load(&image, geometry(&image, name).0).0 & permission, 0, "{name}: {script}");
            }
            if !rodata && matches!(anchor, ".rodata" | ".eh_frame") {
                assert_eq!(load(&image, insert).0, 4, "{script}");
            }
            let (bss, size) = geometry(&image, ".bss");
            assert!(size >= 3, "{script}");
            if rodata && anchor == ".data" && !before {
                assert_eq!(insert, data + data_size, "{script}");
                assert_eq!(bss, symbol("__cursor_after"), "{script}");
                assert_eq!(size, (bss + 3).next_multiple_of(8) - bss, "{script}");
            }
            if let Some(end) = sym_addr_opt(&image, "_end") {
                assert!(end >= bss + size, "{script}: _end {end:#x}, bss {bss:#x}+{size:#x}");
            } else {
                assert_eq!(mode, "-shared", "{script}: missing _end");
            }
            let executed = Command::new(&image).output().unwrap();
            assert!(executed.status.success(), "{output}: {script}: {executed:?}");
        }
    }
}
