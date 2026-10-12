use bald_input_parse::{parse_object, parse_object_prehashed};
use bald_input_scan::scan_elf_member;
use bald_input_storage::LinkStorage;

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn object(slim: bool) -> Vec<u8> {
    let names = b"\0.shstrtab\0.strtab\0.symtab\0.gnu.lto_.opts\0";
    let strings: &[u8] = if slim {
        b"\0__gnu_lto_slim\0"
    } else {
        b"\0entry\0"
    };
    let mut bytes = vec![0; 384];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut bytes, 16, 1);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 40, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 58, 64);
    put16(&mut bytes, 60, 5);
    put16(&mut bytes, 62, 1);
    bytes.extend_from_slice(names);
    let strings_at = bytes.len();
    bytes.extend_from_slice(strings);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let symbols_at = bytes.len();
    bytes.resize(symbols_at + 48, 0);
    put32(&mut bytes, symbols_at + 24, 1);
    bytes[symbols_at + 28] = 0x10;
    put16(&mut bytes, symbols_at + 30, 0xfff1);
    for (index, name, kind, offset, size) in [
        (1, 1, 3, 384, names.len()),
        (2, 11, 3, strings_at, strings.len()),
        (3, 19, 2, symbols_at, 48),
        (4, if slim { 27 } else { 0 }, 1, symbols_at + 48, 0),
    ] {
        let at = 64 + index * 64;
        put32(&mut bytes, at, name);
        put32(&mut bytes, at + 4, kind);
        put64(&mut bytes, at + 24, offset as u64);
        put64(&mut bytes, at + 32, size as u64);
        put64(&mut bytes, at + 48, 1);
    }
    put32(&mut bytes, 64 + 3 * 64 + 40, 2);
    put32(&mut bytes, 64 + 3 * 64 + 44, 1);
    put64(&mut bytes, 64 + 3 * 64 + 56, 24);
    bytes
}

#[test]
fn scanned_native_globals_are_reused() {
    let storage = LinkStorage::new();
    let bytes = object(false);
    let scan = scan_elf_member(&storage, "native.o", &bytes).unwrap();
    assert!(!scan.is_lto);
    assert_eq!(scan.metadata.len(), 1);
    let parsed = parse_object_prehashed(&storage, "native.o", &bytes, scan.metadata).unwrap();
    assert!(std::ptr::eq(parsed.gsym_meta, scan.metadata));
}

#[test]
fn prehashed_globals_do_not_hide_slim_lto() {
    let storage = LinkStorage::new();
    let bytes = object(true);
    let scan = scan_elf_member(&storage, "slim.o", &bytes).unwrap();
    assert!(scan.is_lto);
    for result in [
        parse_object(&storage, "slim.o", &bytes),
        parse_object_prehashed(&storage, "slim.o", &bytes, scan.metadata),
    ] {
        let error = result.err().expect("slim LTO must be rejected");
        assert!(format!("{error:#}").contains("slim LTO"), "{error:#}");
    }
}
