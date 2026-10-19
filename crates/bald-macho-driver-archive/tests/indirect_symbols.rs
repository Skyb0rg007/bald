use bald_macho_driver_archive::extract_archive_members;
use bald_macho_input::parse_bytes;
use bald_macho_load_types::ArchiveMember;

fn object(symbols: &[(u8, u64, u32)]) -> Vec<u8> {
    let strings = b"\0_alias\0_target\0";
    let mut bytes = Vec::new();
    for word in [
        0xfeedfacfu32,
        0x0100000c,
        0,
        1,
        1,
        24,
        0,
        0,
        2,
        24,
        56,
        symbols.len() as u32,
        56 + 16 * symbols.len() as u32,
        strings.len() as u32,
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for &(kind, value, name) in symbols {
        bytes.extend_from_slice(&name.to_le_bytes());
        bytes.extend_from_slice(&[kind, 0, 0, 0]);
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(strings);
    bytes
}

#[test]
fn parsed_and_lazy_alias_members_are_archive_providers() {
    let input = object(&[(1, 0, 1)]);
    // N_INDR | N_EXT: _alias names the string _target at offset 8.
    let alias = object(&[(0xb, 8, 1)]);
    let target = object(&[(3, 42, 8)]);
    for lazy in [false, true] {
        let mut objects = vec![parse_bytes("user.o".into(), &input).unwrap()];
        let members = [&alias, &target]
            .into_iter()
            .enumerate()
            .map(|(i, bytes)| {
                let name = format!("member{i}.o");
                if lazy {
                    ArchiveMember::scan(name, bytes).unwrap()
                } else {
                    ArchiveMember::Parsed(parse_bytes(name, bytes).unwrap())
                }
            })
            .collect();
        let remaining = extract_archive_members(&mut objects, members, false, false, &[]).unwrap();
        assert!(remaining.is_empty(), "lazy={lazy}");
        assert_eq!(objects.len(), 3);
    }
}
