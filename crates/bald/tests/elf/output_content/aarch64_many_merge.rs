//! Raw ELF fixtures force the many-fragment loop without a cross compiler.
use bald_test_support_base::bald_executable;
use std::process::Command;

fn put16(bytes: &mut [u8], at: usize, value: u16, be: bool) {
    bytes[at..at + 2].copy_from_slice(&if be { value.to_be_bytes() } else { value.to_le_bytes() });
}
fn put32(bytes: &mut [u8], at: usize, value: u32, be: bool) {
    bytes[at..at + 4].copy_from_slice(&if be { value.to_be_bytes() } else { value.to_le_bytes() });
}
fn put64(bytes: &mut [u8], at: usize, value: u64, be: bool) {
    bytes[at..at + 8].copy_from_slice(&if be { value.to_be_bytes() } else { value.to_le_bytes() });
}
fn read16(bytes: &[u8], at: usize, be: bool) -> u16 {
    let value = bytes[at..at + 2].try_into().unwrap();
    if be { u16::from_be_bytes(value) } else { u16::from_le_bytes(value) }
}
fn read32(bytes: &[u8], at: usize, be: bool) -> u32 {
    let value = bytes[at..at + 4].try_into().unwrap();
    if be { u32::from_be_bytes(value) } else { u32::from_le_bytes(value) }
}
fn read64(bytes: &[u8], at: usize, be: bool) -> u64 {
    let value = bytes[at..at + 8].try_into().unwrap();
    if be { u64::from_be_bytes(value) } else { u64::from_le_bytes(value) }
}

fn object(be: bool, rtype: u32) -> Vec<u8> {
    let mut strings = Vec::with_capacity(65_536 * 10);
    for value in 0..65_536 {
        strings.extend_from_slice(format!("s{value:08x}\0").as_bytes());
    }
    let mut relas = vec![0; 48];
    for index in 0..2 {
        put64(&mut relas, index * 24, (index * 8) as u64, be);
        put64(&mut relas, index * 24 + 8, (1u64 << 32) | u64::from(rtype), be);
        put64(&mut relas, index * 24 + 16, 12_345 * 10, be);
    }
    let mut symbols = vec![0; 72];
    symbols[24 + 4] = 3; // local section symbol for .debug_str
    put16(&mut symbols, 24 + 6, 2, be);
    put32(&mut symbols, 48, 1, be); // _start in .strtab
    symbols[48 + 4] = 0x12; // global function
    put16(&mut symbols, 48 + 6, 1, be);
    put64(&mut symbols, 48 + 16, 4, be);
    let names: &[&[u8]] =
        &[b"", b".text", b".debug_str", b".debug_info", b".rela.debug_info", b".symtab", b".strtab", b".shstrtab"];
    let mut shnames = Vec::new();
    let mut name_offsets = Vec::new();
    for name in names {
        name_offsets.push(shnames.len() as u32);
        shnames.extend_from_slice(name);
        shnames.push(0);
    }
    // Instructions remain little endian for AArch64 BE targets too.
    let data =
        [0xd65f03c0u32.to_le_bytes().to_vec(), strings, vec![0; 16], relas, symbols, b"\0_start\0".to_vec(), shnames];
    let mut elf = vec![0; 64];
    let mut offsets = Vec::new();
    for section in &data {
        elf.resize(elf.len().next_multiple_of(8), 0);
        offsets.push(elf.len());
        elf.extend_from_slice(section);
    }
    elf.resize(elf.len().next_multiple_of(8), 0);
    let shoff = elf.len();
    elf.resize(shoff + 8 * 64, 0);
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = if be { 2 } else { 1 };
    elf[6] = 1;
    put16(&mut elf, 16, 1, be); // ET_REL
    put16(&mut elf, 18, 183, be); // EM_AARCH64
    put32(&mut elf, 20, 1, be);
    put64(&mut elf, 40, shoff as u64, be);
    put16(&mut elf, 52, 64, be);
    put16(&mut elf, 58, 64, be);
    put16(&mut elf, 60, 8, be);
    put16(&mut elf, 62, 7, be);
    let metadata = [
        (1u32, 6u64, 0u32, 0u32, 4u64, 0u64),
        (1, 0x30, 0, 0, 1, 1),
        (1, 0, 0, 0, 1, 0),
        (4, 0x40, 5, 3, 8, 24),
        (2, 0, 6, 2, 8, 24),
        (3, 0, 0, 0, 1, 0),
        (3, 0, 0, 0, 1, 0),
    ];
    for (index, &(kind, flags, link, info, align, entry_size)) in metadata.iter().enumerate() {
        let header = shoff + (index + 1) * 64;
        put32(&mut elf, header, name_offsets[index + 1], be);
        put32(&mut elf, header + 4, kind, be);
        put64(&mut elf, header + 8, flags, be);
        put64(&mut elf, header + 24, offsets[index] as u64, be);
        put64(&mut elf, header + 32, data[index].len() as u64, be);
        put32(&mut elf, header + 40, link, be);
        put32(&mut elf, header + 44, info, be);
        put64(&mut elf, header + 48, align, be);
        put64(&mut elf, header + 56, entry_size, be);
    }
    elf
}

fn section<'a>(elf: &'a [u8], name: &[u8], be: bool) -> &'a [u8] {
    assert_eq!((elf[4], elf[5]), (2, if be { 2 } else { 1 }));
    let shoff = read64(elf, 40, be) as usize;
    let shnum = usize::from(read16(elf, 60, be));
    let names = shoff + usize::from(read16(elf, 62, be)) * 64;
    let names = &elf[read64(elf, names + 24, be) as usize..][..read64(elf, names + 32, be) as usize];
    for index in 0..shnum {
        let header = shoff + index * 64;
        let at = read32(elf, header, be) as usize;
        let candidate = &names[at..];
        let candidate = &candidate[..candidate.iter().position(|&b| b == 0).unwrap()];
        if candidate == name {
            return &elf[read64(elf, header + 24, be) as usize..][..read64(elf, header + 32, be) as usize];
        }
    }
    panic!("output section missing: {}", String::from_utf8_lossy(name));
}

#[test]
fn many_fragment_aarch64_absolute_references_preserve_byte_order_and_memo_hits() {
    for be in [false, true] {
        for rtype in [257, 258] {
            // ABS64, ABS32
            let dir = tempfile::tempdir().unwrap();
            let input = dir.path().join("input.o");
            let output = dir.path().join("output");
            std::fs::write(&input, object(be, rtype)).unwrap();
            let result = Command::new(bald_executable())
                .env("BALD_CACHE", "off")
                .args(["--no-fork", "-static", "-e", "_start", "-o"])
                .arg(&output)
                .arg(&input)
                .output()
                .unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            let elf = std::fs::read(output).unwrap();
            let info = section(&elf, b".debug_info", be);
            let strings = section(&elf, b".debug_str", be);
            assert!(strings.iter().filter(|&&b| b == 0).count() >= 65_536);
            for at in [0, 8] {
                let offset = if rtype == 257 { read64(info, at, be) } else { u64::from(read32(info, at, be)) } as usize;
                assert_eq!(&strings[offset..][..10], b"s00003039\0");
            }
        }
    }
}

#[test]
fn many_fragment_aarch64_rejects_unknown_codes_that_alias_x86_absolute_relocations() {
    for be in [false, true] {
        for rtype in [1, 10] {
            let dir = tempfile::tempdir().unwrap();
            let input = dir.path().join("input.o");
            std::fs::write(&input, object(be, rtype)).unwrap();
            let result = Command::new(bald_executable())
                .env("BALD_CACHE", "off")
                .args(["--no-fork", "-static", "-e", "_start", "-o"])
                .arg(dir.path().join("output"))
                .arg(input)
                .output()
                .unwrap();
            assert!(!result.status.success(), "accepted unknown AArch64 type {rtype} (be={be})");
            assert!(String::from_utf8_lossy(&result.stderr).contains("relocation"));
        }
    }
}

fn absolute_input(be: bool, rtype: u32, addend: i64) -> Vec<u8> {
    let mut elf = object(be, rtype);
    let shoff = read64(&elf, 40, be) as usize;
    let symbols = read64(&elf, shoff + 5 * 64 + 24, be) as usize;
    // The target is a local absolute zero, rather than a merge-section symbol.
    elf[symbols + 24 + 4] = 0;
    put16(&mut elf, symbols + 24 + 6, 0xfff1, be); // SHN_ABS
    put64(&mut elf, symbols + 24 + 8, 0, be);
    let relas = read64(&elf, shoff + 4 * 64 + 24, be) as usize;
    for index in 0..2 {
        put64(&mut elf, relas + index * 24 + 16, addend as u64, be);
    }
    elf
}

#[test]
fn absolute_fields_follow_personality_ranges_and_byte_order() {
    // GNU ABS32 requires a zero-extended value; LLD also accepts signed i32.
    for personality in ["gnu", "lld"] {
        for be in [false, true] {
            for rtype in [257, 258] {
                for value in [i64::from(i32::MIN), -1, 0, i64::from(u32::MAX)] {
                    let dir = tempfile::tempdir().unwrap();
                    let input = dir.path().join("input.o");
                    let output = dir.path().join("output");
                    std::fs::write(&input, absolute_input(be, rtype, value)).unwrap();
                    let result = Command::new(bald_executable())
                        .env("BALD_CACHE", "off")
                        .arg(format!("--personality={personality}"))
                        .args(["--no-fork", "-static", "-e", "_start", "-o"])
                        .arg(&output)
                        .arg(input)
                        .output()
                        .unwrap();
                    let allowed = rtype == 257 || value >= 0 || personality == "lld";
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    assert_eq!(
                        result.status.success(),
                        allowed,
                        "{personality}: type={rtype}, value={value}: {stderr}"
                    );
                    if !allowed {
                        assert!(stderr.contains("out of range for ABS32"));
                        continue;
                    }
                    let elf = std::fs::read(output).unwrap();
                    let info = section(&elf, b".debug_info", be);
                    for at in [0, 8] {
                        if rtype == 257 {
                            assert_eq!(read64(info, at, be), value as u64);
                        } else {
                            assert_eq!(read32(info, at, be), value as u32);
                            assert_eq!(&info[at + 4..at + 8], &[0; 4]);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn absolute_fields_reject_values_beyond_both_32_bit_bounds() {
    for personality in ["gnu", "lld"] {
        for be in [false, true] {
            for value in [i64::from(i32::MIN) - 1, i64::from(u32::MAX) + 1] {
                let dir = tempfile::tempdir().unwrap();
                let input = dir.path().join("input.o");
                std::fs::write(&input, absolute_input(be, 258, value)).unwrap();
                let result = Command::new(bald_executable())
                    .env("BALD_CACHE", "off")
                    .arg(format!("--personality={personality}"))
                    .args(["--no-fork", "-static", "-e", "_start", "-o"])
                    .arg(dir.path().join("output"))
                    .arg(input)
                    .output()
                    .unwrap();
                assert!(!result.status.success(), "{personality} accepted ABS32 {value} (be={be})");
                assert!(String::from_utf8_lossy(&result.stderr).contains("out of range for ABS32"));
            }
        }
    }
}
