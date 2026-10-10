use bald_macho_driver_archive::extract_archive_members;
use bald_macho_input::parse_bytes;
use bald_macho_load_types::ArchiveMember;

const ABSOLUTE_EXTERNAL: u8 = 0x03; // N_ABS | N_EXT
const UNDEFINED_EXTERNAL: u8 = 0x01; // N_UNDF | N_EXT

/// A 64-bit arm64 MH_OBJECT with one external symbol and LC_SYMTAB.
fn object(kind: u8, value: u64) -> Vec<u8> {
    let strings = b"\0_answer\0";
    let mut bytes = Vec::new();
    for word in [
        0xfeedfacfu32,
        0x0100000c,
        0,
        1,
        1,
        24,
        0,
        0, // mach_header_64
        2,
        24,
        56,
        1,
        72,
        strings.len() as u32, // symtab_command
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&[kind, 0, 0, 0]);
    bytes.extend_from_slice(&value.to_le_bytes());
    bytes.extend_from_slice(strings);
    bytes
}

fn member(bytes: &[u8], lazy: bool) -> ArchiveMember<'_> {
    if lazy {
        ArchiveMember::scan("absolute.o".into(), bytes).unwrap()
    } else {
        ArchiveMember::Parsed(parse_bytes("absolute.o".into(), bytes).unwrap())
    }
}

#[test]
fn absolute_archive_definitions_satisfy_object_references() {
    let input = object(UNDEFINED_EXTERNAL, 0);
    let archive = object(ABSOLUTE_EXTERNAL, 42);
    for lazy in [false, true] {
        let mut objects = vec![parse_bytes("main.o".into(), &input).unwrap()];
        let remaining = extract_archive_members(
            &mut objects,
            vec![member(&archive, lazy)],
            false,
            false,
            &[],
        )
        .unwrap();
        assert!(
            remaining.is_empty(),
            "absolute definition was not extracted (lazy={lazy})"
        );
        assert_eq!(objects.len(), 2);
        assert_eq!(objects[1].symbols[0].n_value, 42);
    }
}

#[test]
fn forced_roots_select_absolute_archive_definitions() {
    let archive = object(ABSOLUTE_EXTERNAL, 42);
    for lazy in [false, true] {
        let mut objects = Vec::new();
        let remaining = extract_archive_members(
            &mut objects,
            vec![member(&archive, lazy)],
            false,
            false,
            &[b"_answer"],
        )
        .unwrap();
        assert!(
            remaining.is_empty(),
            "forced root was not extracted (lazy={lazy})"
        );
        assert_eq!(objects.len(), 1);
    }
}

#[test]
fn existing_absolute_definition_prevents_unnecessary_extraction() {
    let input = object(ABSOLUTE_EXTERNAL, 7);
    let archive = object(ABSOLUTE_EXTERNAL, 42);
    for lazy in [false, true] {
        let mut objects = vec![parse_bytes("main.o".into(), &input).unwrap()];
        let remaining = extract_archive_members(
            &mut objects,
            vec![member(&archive, lazy)],
            false,
            false,
            &[b"_answer"],
        )
        .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(objects.len(), 1);
    }
}
