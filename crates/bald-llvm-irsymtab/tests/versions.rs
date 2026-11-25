use bald_llvm_irsymtab::{HEADER_SIZE, archive_producer_major, producer_major};
use bald_test_support_bitcode::{Writer, bitcode_with_symtab};

fn identified(version: &[u8]) -> Vec<u8> {
    let mut block = Writer::default();
    block.bits(3, 3);
    block.vbr(1, 6);
    block.vbr(version.len() as u64, 6);
    for &byte in version {
        block.vbr(u64::from(byte), 6);
    }
    block.end();
    let mut file = Writer::bitcode();
    file.block(13, &block.bytes);
    file.bytes
}
fn fallback(version: &[u8]) -> Vec<u8> {
    let mut table = vec![0; HEADER_SIZE];
    table[..4].copy_from_slice(&3u32.to_le_bytes());
    table[8..12].copy_from_slice(&(version.len() as u32).to_le_bytes());
    table[16..20].copy_from_slice(&1u32.to_le_bytes());
    bitcode_with_symtab(&table, version)
}
// Truncated and corrupted inputs must not panic, and an archive is not itself bitcode.
fn check(bytes: &[u8]) {
    let _ = producer_major(bytes);
    let _ = archive_producer_major(bytes);
}
fn member(archive: &mut Vec<u8>, name: &str, body: &[u8]) {
    archive.extend_from_slice(format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, 644, body.len()).as_bytes());
    archive.extend_from_slice(body);
    if body.len() % 2 == 1 {
        archive.push(b'\n');
    }
}

#[test]
fn producer_major_reads_identification_and_symtab_versions() {
    let cases: &[(&[u8], Option<u32>, Option<u32>)] = &[
        (b"", None, None),
        (b"LLVM", None, None),
        (b"LLVM0", Some(0), None),
        (b"LLVM23.1.4", Some(23), None),
        (b"LLVM4294967295.0", Some(u32::MAX), None),
        (b"LLVM4294967296.0", None, None),
        (b"LLVM23git", None, None),
        (b"LLVM23.\xff", Some(23), None),
        (b"APPLE_1_1700.4.4.1_0", None, None),
        (b"23.1.4", None, Some(23)),
        (b"22.1.0git", None, Some(22)),
        (b"\xff", None, None),
    ];
    for &(version, identified_major, fallback_major) in cases {
        for (bytes, expected) in [(identified(version), identified_major), (fallback(version), fallback_major)] {
            assert_eq!(producer_major(&bytes), expected, "{version:?}");
            assert_eq!(archive_producer_major(&bytes), None);
            for len in 0..bytes.len() {
                check(&bytes[..len]);
            }
            for at in 0..bytes.len() {
                let mut changed = bytes.clone();
                changed[at] ^= 0xff;
                check(&changed);
            }
            let mut wrapped = [0x0b17c0deu32, 7, 20, bytes.len() as u32, 0]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>();
            wrapped.extend_from_slice(&bytes);
            assert_eq!(producer_major(&wrapped), expected, "wrapped {version:?}");
        }
    }
    for bytes in [b"\x7fELF".as_slice(), b"!<thin>\n", b"not bitcode", b"\xde\xc0\x17\x0b", b"BC\xc0\xde"] {
        assert_eq!(producer_major(bytes), None);
        assert_eq!(archive_producer_major(bytes), None);
    }
}

#[test]
fn archive_walk_keeps_versions_through_native_bsd_and_malformed_members() {
    let mut archive = b"!<arch>\n".to_vec();
    member(&mut archive, "native.o/", b"\x7fELF\0native");
    member(&mut archive, "old.o/", &identified(b"LLVM18.1.3"));
    member(&mut archive, "#1/6", &[b"new.o\0".as_slice(), &identified(b"LLVM23.1.4")].concat());
    member(&mut archive, "apple.o/", &identified(b"APPLE_1_1500.3.9.4_0"));
    member(&mut archive, "legacy.o/", &fallback(b"22.1.0git"));
    assert_eq!(producer_major(&archive), None);
    assert_eq!(archive_producer_major(&archive), Some(23));
    check(&archive);
    for len in 0..archive.len() {
        check(&archive[..len]);
    }
    for at in (0..archive.len()).step_by(3) {
        let mut changed = archive.clone();
        changed[at] ^= 0xff;
        check(&changed);
    }
}
