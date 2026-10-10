use bald_coff_archive::{Archive, Member, parse_short_import};

fn member(archive: &mut Vec<u8>, name: &str, body: &[u8]) {
    let header = format!(
        "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        0,
        0,
        0,
        0,
        body.len()
    );
    assert_eq!(header.len(), 60);
    archive.extend_from_slice(header.as_bytes());
    archive.extend_from_slice(body);
    if !body.len().is_multiple_of(2) {
        archive.push(b'\n');
    }
}

#[test]
fn short_imports_require_their_signature() {
    let mut bytes = vec![0u8; 20];
    bytes[6..8].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[12..16].copy_from_slice(&10u32.to_le_bytes());
    bytes[18..20].copy_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(b"foo\0a.dll\0");
    assert!(parse_short_import(&bytes).is_err());
    bytes[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
    assert_eq!(parse_short_import(&bytes).unwrap().name, "foo");
}

#[test]
fn long_name_offsets_must_resolve() {
    for name in ["/999", "/invalid"] {
        let mut bytes = b"!<arch>\n".to_vec();
        member(&mut bytes, "//", b"long.o/\n");
        member(&mut bytes, name, b"object");
        assert!(Archive::parse(&bytes).is_err(), "accepted {name}");
    }
}

#[test]
fn long_names_must_be_terminated() {
    let mut bytes = b"!<arch>\n".to_vec();
    member(&mut bytes, "//", b"unterminated.o");
    member(&mut bytes, "/0", b"object");
    assert!(Archive::parse(&bytes).is_err());
}

#[test]
fn symbol_indices_cannot_select_metadata_members() {
    let mut bytes = b"!<arch>\n".to_vec();
    let mut index = 1u32.to_be_bytes().to_vec();
    index.extend_from_slice(&8u32.to_be_bytes());
    index.extend_from_slice(b"foo\0");
    member(&mut bytes, "/", &index);
    assert!(Archive::parse(&bytes).is_err());
}

#[test]
fn gnu_64_bit_symbol_indices_are_metadata_and_resolve_members() {
    let mut bytes = b"!<arch>\n".to_vec();
    let mut index = 1u64.to_be_bytes().to_vec();
    index.extend_from_slice(&88u64.to_be_bytes());
    index.extend_from_slice(b"foo\0");
    member(&mut bytes, "/SYM64/", &index);
    member(&mut bytes, "foo.o/", b"object");
    let archive = Archive::parse(&bytes).unwrap();
    assert!(matches!(archive.members[0].1, Member::Meta));
    assert_eq!(archive.index, [(b"foo".as_slice(), 88)]);
}
