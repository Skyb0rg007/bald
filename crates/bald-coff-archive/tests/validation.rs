use bald_coff_archive::{Archive, Member, parse_short_import};

use bald_test_support_codecs::fixtures::archive_member as member;

#[test]
fn bsd_ranlib_indices_support_both_widths_and_byte_orders() {
    for wide in [false, true] {
        for big in [false, true] {
            let width = if wide { 8 } else { 4 };
            let word = |value: u64| -> Vec<u8> {
                match (wide, big) {
                    (true, true) => value.to_be_bytes().to_vec(),
                    (true, false) => value.to_le_bytes().to_vec(),
                    (false, true) => (value as u32).to_be_bytes().to_vec(),
                    (false, false) => (value as u32).to_le_bytes().to_vec(),
                }
            };
            let offset = 8 + 60 + width * 4 + 4;
            let mut table = word(2 * width);
            table.extend(word(0));
            table.extend(word(offset));
            table.extend(word(4));
            table.extend(b"foo\0");
            let mut bytes = b"!<arch>\n".to_vec();
            member(&mut bytes, if wide { "__.SYMDEF_64" } else { "__.SYMDEF" }, &table);
            member(&mut bytes, "foo.obj/", b"object");
            let archive = Archive::parse(&bytes).unwrap();
            assert!(matches!(archive.members[0].1, Member::Meta));
            assert_eq!(archive.index, [(b"foo".as_slice(), offset)]);
            assert_eq!(archive.names[1], "foo.obj");
            // A ranlib name cannot escape the declared string pool.
            bytes[68 + width as usize..68 + 2 * width as usize].copy_from_slice(&word(u64::MAX));
            assert!(Archive::parse(&bytes).is_err());
        }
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
    let mut import = parse_short_import(&bytes).unwrap();
    assert_eq!(import.name, "foo");
    assert_eq!(import.identity_name_type().to_le_bytes(), [1, 0]);
    import.direct_dll = true;
    assert_eq!(import.identity_name_type().to_le_bytes(), [1, 1]);
    assert_eq!(import.name_type, 1);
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

fn short_import(machine: u16) -> Vec<u8> {
    let names = b"FooFn\0k32.dll\0";
    let mut bytes = vec![0, 0, 0xff, 0xff, 0, 0];
    bytes.extend_from_slice(&machine.to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(&(names.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&[0, 0, 1 << 2, 0]);
    bytes.extend_from_slice(names);
    bytes
}

/// An ARM64X library, as the Windows SDK ships for ARM64, holds an ARM64EC
/// symbol index and ARM64EC import members beside the native ones; an ARM64
/// link reads the native ones.
#[test]
fn arm64x_libraries_keep_their_native_imports() {
    let mut bytes = b"!<arch>\n".to_vec();
    let mut index = 1u32.to_be_bytes().to_vec();
    index.extend_from_slice(&[0; 4]);
    index.extend_from_slice(b"__imp_FooFn\0");
    member(&mut bytes, "/", &index);
    member(&mut bytes, "/<ECSYMBOLS>/", &[1, 0, 0, 0, 1, 0, b'#', b'F', 0]);
    member(&mut bytes, "k32.dll/", &short_import(0xA641));
    let native = bytes.len() as u32;
    member(&mut bytes, "k32.dll/", &short_import(0xAA64));
    bytes[72..76].copy_from_slice(&native.to_be_bytes());
    let archive = Archive::parse(&bytes).unwrap();
    let machines: Vec<_> = archive
        .members
        .iter()
        .map(|(_, member)| match member {
            Member::Import(body) => parse_short_import(body).unwrap().machine,
            Member::Meta => 0,
            Member::Coff(_) | Member::Thin(_) => u16::MAX,
        })
        .collect();
    assert_eq!(machines, [0, 0, 0, 0xAA64]);
    assert_eq!(archive.index, [(b"__imp_FooFn".as_slice(), u64::from(native))]);
}

#[test]
fn mixed_long_name_terminators_preserve_names_and_member_order() {
    let expected = ["first.obj", "dir/new\nline.o", "last/part.obj", "final.o"];
    let mut names = Vec::new();
    let mut offsets = Vec::new();
    for (i, name) in expected.iter().enumerate() {
        offsets.push(names.len());
        names.extend_from_slice(name.as_bytes());
        names.extend_from_slice(if i % 2 == 0 { b"\0" } else { b"/\n" });
    }
    let mut bytes = b"!<arch>\n".to_vec();
    member(&mut bytes, "//", &names);
    for &offset in &offsets {
        member(&mut bytes, &format!("/{offset}"), b"object");
    }
    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(&archive.names[1..], expected);
    assert!(archive.members[1..].iter().all(|(_, body)| { matches!(body, Member::Coff(data) if *data == b"object") }));
}

#[test]
fn large_gnu_long_name_table_resolves_each_member() {
    let expected: Vec<_> = (0..2048).map(|i| format!("directory/subdirectory/object_{i:08}.obj")).collect();
    let mut names = Vec::new();
    let mut offsets = Vec::new();
    for name in &expected {
        offsets.push(names.len());
        names.extend_from_slice(name.as_bytes());
        names.extend_from_slice(b"/\n");
    }
    let mut bytes = b"!<arch>\n".to_vec();
    member(&mut bytes, "//", &names);
    for &offset in &offsets {
        member(&mut bytes, &format!("/{offset}"), b"object");
    }
    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(&archive.names[1..], expected);
    assert_eq!(archive.members.len(), expected.len() + 1);
}

#[test]
fn final_odd_member_may_end_without_an_alignment_byte() {
    let mut bytes = b"!<arch>\n".to_vec();
    member(&mut bytes, "last.obj/", b"object!");
    bytes.pop();
    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(archive.members.len(), 1);
    assert!(matches!(archive.members[0].1, Member::Coff(b"object!")));
    bytes.pop();
    assert!(Archive::parse(&bytes).is_err());
}

#[test]
fn selected_import_provenance_keeps_the_compact_record_size() {
    assert_eq!(std::mem::size_of::<bald_coff_archive::ShortImport>(), 120);
}
