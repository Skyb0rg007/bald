use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
use bald_link_lto_generated::lazy_version_definitions;

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn object() -> Vec<u8> {
    let names = b"\0.shstrtab\0.strtab\0.symtab\0";
    let symbols: &[(&[u8], u8, u16)] = &[
        (b"plain", 0x10, 0xfff1),
        (b"strong@@V2", 0x10, 0xfff1),
        (b"weak@@V3", 0x20, 0xfff1),
        (b"compat@V1", 0x10, 0xfff1),
        (b"undefined@@V4", 0x10, 0),
    ];
    let mut strings = vec![0];
    let mut offsets = Vec::new();
    for (name, _, _) in symbols {
        offsets.push(strings.len() as u32);
        strings.extend_from_slice(name);
        strings.push(0);
    }
    let mut bytes = vec![0; 320];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut bytes, 16, 1);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 40, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 58, 64);
    put16(&mut bytes, 60, 4);
    put16(&mut bytes, 62, 1);
    bytes.extend_from_slice(names);
    let strings_at = bytes.len();
    bytes.extend_from_slice(&strings);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let symbols_at = bytes.len();
    let symbols_size = (symbols.len() + 1) * 24;
    bytes.resize(symbols_at + symbols_size, 0);
    for (index, ((_, info, section), offset)) in symbols.iter().zip(offsets).enumerate() {
        let at = symbols_at + (index + 1) * 24;
        put32(&mut bytes, at, offset);
        bytes[at + 4] = *info;
        put16(&mut bytes, at + 6, *section);
    }
    for (index, name, kind, offset, size) in
        [(1, 1, 3, 320, names.len()), (2, 11, 3, strings_at, strings.len()), (3, 19, 2, symbols_at, symbols_size)]
    {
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
fn native_default_spelling_survives_lto_suppression_without_retaining_its_body() {
    let storage = LinkStorage::new();
    let bytes = object();
    let native = parse_object(&storage, "native.o", &bytes).unwrap();
    let snapshot = lazy_version_definitions(&[RawInput::Object(native)], true);
    assert_eq!(snapshot, vec![b"strong@@V2".as_slice(), b"weak@@V3".as_slice()]);
    assert!(lazy_version_definitions(&[RawInput::Object(native)], false).is_empty());
    let suppressed = bald_lto_wrap::suppress_definitions(&bytes, |name, _| name == b"weak@@V3").unwrap();
    let replaced = parse_object(&storage, "native.o", &suppressed).unwrap();
    assert_eq!(lazy_version_definitions(&[RawInput::Object(replaced)], true), vec![b"strong@@V2".as_slice()]);
    assert_eq!(snapshot[1], b"weak@@V3");
}
