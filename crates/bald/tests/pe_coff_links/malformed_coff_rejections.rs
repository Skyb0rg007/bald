//! Malformed COFF objects are refused cleanly, leaving the previous output.

use crate::absolute_symbol_relocations::bald_fails;
use crate::absolute_symbol_relocations::bald_threads;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::u32_at;

#[test]
fn missing_symbol_sections_are_diagnosed_before_ordering() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let object = f.cc(
        "bad",
        ".text\n.globl entry\nentry:ret\n.globl __DELAY_IMPORT_DESCRIPTOR_x\n__DELAY_IMPORT_DESCRIPTOR_x:ret\n",
        Arch::X64,
    );
    let mut data = std::fs::read(&object).unwrap();
    let last = (u32_at(&data, 8) + (u32_at(&data, 12) - 1) * 18 + 12) as usize;
    data[last..last + 2].copy_from_slice(&100i16.to_le_bytes());
    std::fs::write(&object, data).unwrap();
    for flags in [&[][..], &["/opt:noref"]] {
        let output = f.path("bad.exe");
        std::fs::write(&output, b"previous output").unwrap();
        let error = bald_fails(&f, "bad", &[&object], flags, 1);
        assert!(error.contains("names section 100"), "{flags:?}: {error}");
        assert!(!error.contains("panicked"), "{flags:?}: {error}");
        assert_eq!(std::fs::read(&output).unwrap(), b"previous output", "{flags:?}");
    }
}

fn put16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn long_associative_comdat_chains_do_not_use_the_stack() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let count = 100_000usize;
    let code = 56 + 40 * count;
    let symbols = code + 1;
    let mut data = vec![0u8; symbols + 20 * (2 * count + 1) + 4];
    for (index, half) in [0u16, 0xffff, 2, 0x8664].into_iter().enumerate() {
        put16(&mut data, 2 * index, half);
    }
    data[12..28].copy_from_slice(&[
        0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
    ]);
    put32(&mut data, 44, count as u32);
    put32(&mut data, 48, symbols as u32);
    put32(&mut data, 52, 2 * count as u32 + 1);
    for index in 0..count {
        let at = 56 + 40 * index;
        data[at..at + 5].copy_from_slice(b".text");
        put32(&mut data, at + 36, 0x6010_1020);
        let at = symbols + 40 * index;
        data[at..at + 5].copy_from_slice(b".text");
        put32(&mut data, at + 12, index as u32 + 1);
        data[at + 18..at + 20].copy_from_slice(&[3, 1]);
        if index + 1 < count {
            let parent = index + 2;
            put16(&mut data, at + 32, (parent & 0xffff) as u16);
            put16(&mut data, at + 36, (parent >> 16) as u16);
            data[at + 34] = 5;
        } else {
            data[at + 34] = 2;
        }
    }
    let at = symbols + 40 * count;
    data[at..at + 5].copy_from_slice(b"entry");
    put32(&mut data, at + 12, count as u32);
    data[at + 18] = 2;
    // Give the entry's section an actual contribution to the image.
    put32(&mut data, 56 + 40 * (count - 1) + 16, 1);
    put32(&mut data, 56 + 40 * (count - 1) + 20, code as u32);
    data[code] = 0xc3;
    let end = data.len() - 4;
    put32(&mut data, end, 4);
    let object = f.path("deep.obj");
    std::fs::write(&object, &data).unwrap();
    bald_threads(&f, "deep", &[&object], &["/opt:noref"], 8);
    // A long back edge still diagnoses a cycle instead of hanging.
    let at = symbols + 40 * (count - 1);
    data[at + 34] = 5;
    put16(&mut data, at + 32, 1);
    std::fs::write(&object, &data).unwrap();
    let error = bald_fails(&f, "cycle", &[&object], &["/opt:noref"], 8);
    assert!(error.contains("COMDAT cycle"), "{error}");
}

#[test]
fn partial_exception_records_are_rejected() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in [Arch::X64, Arch::Arm64] {
        for size in [1, 7, 13] {
            let object = f.cc(
                &format!("pdata-{}", arch.name()),
                &format!(".text\n.globl entry\nentry:ret\n.section .pdata,\"dr\"\n.space {size}\n"),
                arch,
            );
            let output = f.path("pdata.exe");
            std::fs::write(&output, b"previous output").unwrap();
            let error = bald_fails(&f, "pdata", &[&object], &[], 1);
            assert!(error.contains("not a multiple"), "{arch:?} {size}: {error}");
            assert_eq!(std::fs::read(&output).unwrap(), b"previous output", "{arch:?} {size}");
        }
    }
}
