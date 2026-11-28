use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;

/// An x86-64 object with one COMDAT group naming `member`, a symbol table
/// whose symbol 1 signs it, and a string table that also names sections.
fn object(member: u32) -> Vec<u8> {
    const SHOFF: usize = 64;
    const GROUP: usize = SHOFF + 4 * 64;
    const SYMTAB: usize = GROUP + 8;
    const STRTAB: usize = SYMTAB + 48;
    let mut bytes = vec![0; STRTAB + 3];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut bytes, 16, 1u16);
    Le::put_at(&mut bytes, 18, 62u16);
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, SHOFF as u64);
    Le::put_at(&mut bytes, 52, 64u16);
    Le::put_at(&mut bytes, 58, 64u16);
    Le::put_at(&mut bytes, 60, 4u16);
    Le::put_at(&mut bytes, 62, 3u16);
    let mut header = |index: usize, kind: u32, (offset, size): (usize, usize), link, info, entsize| {
        let at = SHOFF + index * 64;
        Le::put_at::<u32>(&mut bytes, at + 4, kind);
        Le::put_at(&mut bytes, at + 24, offset as u64);
        Le::put_at(&mut bytes, at + 32, size as u64);
        bytes[at + 40..at + 44].copy_from_slice(&u32::to_le_bytes(link));
        bytes[at + 44..at + 48].copy_from_slice(&u32::to_le_bytes(info));
        bytes[at + 56..at + 64].copy_from_slice(&u64::to_le_bytes(entsize));
    };
    header(1, 17, (GROUP, 8), 2, 1, 4);
    header(2, 2, (SYMTAB, 48), 3, 2, 24);
    header(3, 3, (STRTAB, 3), 0, 0, 0);
    Le::put_at(&mut bytes, GROUP, 1u32);
    Le::put_at::<u32>(&mut bytes, GROUP + 4, member);
    Le::put_at(&mut bytes, SYMTAB + 24, 1u32);
    bytes[STRTAB..].copy_from_slice(b"\0g\0");
    bytes
}

#[test]
fn group_members_must_name_sections_of_the_object() {
    let (valid, missing) = (object(3), object(4));
    let storage = LinkStorage::new();
    let parsed = parse_object(&storage, "valid.o", &valid).unwrap();
    assert_eq!(parsed.comdat_groups.len(), 1);
    assert_eq!(parsed.comdat_groups[0].members[0].index(), 3);
    // Later passes index per-section tables by member: reject it here.
    let error =
        parse_object(&storage, "missing.o", &missing).err().expect("a group naming a missing section was accepted");
    assert!(format!("{error:#}").contains("missing section"), "{error:#}");
}

#[test]
fn group_members_must_not_name_the_null_section() {
    for flags in [0u32, 1] {
        let mut bytes = object(0);
        Le::put_at::<u32>(&mut bytes, 320, flags);
        let storage = LinkStorage::new();
        let error = parse_object(&storage, "null-member.o", &bytes).err().expect("null section group member accepted");
        assert!(format!("{error:#}").contains("missing section"));
    }
}
