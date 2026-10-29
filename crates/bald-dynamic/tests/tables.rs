use bald_dynamic::SharedObject;
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{
    DT_NEEDED, DT_NULL, DT_SONAME, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_VERDEF, SHT_GNU_VERSYM,
    SHT_STRTAB,
};
use bald_input_storage::LinkStorage;
use bytemuck::Zeroable;

fn image(extra: Option<(u32, u64, &[u8])>, visibility: u8) -> Vec<u8> {
    let mut header = Ehdr::zeroed();
    header.e_ident[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    header.e_type = 3;
    header.e_machine = 62;
    header.e_version = 1;
    header.e_ehsize = 64;
    header.e_shoff = 64;
    header.e_shentsize = 64;
    header.e_shnum = 4;
    let mut sections = [Shdr::zeroed(); 4];
    sections[1].sh_type = SHT_STRTAB;
    sections[1].sh_offset = 320;
    sections[1].sh_size = 13;
    sections[2].sh_type = SHT_DYNSYM;
    sections[2].sh_offset = 336;
    sections[2].sh_size = 48;
    sections[2].sh_entsize = 24;
    sections[2].sh_info = 1;
    sections[2].sh_link = 1;
    if let Some((kind, width, data)) = extra {
        sections[3].sh_type = kind;
        sections[3].sh_offset = 384;
        sections[3].sh_size = data.len() as u64;
        sections[3].sh_entsize = width;
        sections[3].sh_link = if kind == SHT_GNU_VERSYM { 2 } else { 1 };
        sections[3].sh_info = 1;
    }
    let mut bytes = bytemuck::bytes_of(&header).to_vec();
    bytes.extend_from_slice(bytemuck::cast_slice(&sections));
    bytes.extend_from_slice(b"\0foo\0one\0two\0");
    bytes.resize(336, 0);
    bytes.extend_from_slice(bytemuck::bytes_of(&Sym::zeroed()));
    let mut symbol = Sym::zeroed();
    symbol.st_name = 1;
    symbol.st_info = 0x12;
    symbol.st_other = visibility;
    symbol.st_shndx = 0xfff1;
    bytes.extend_from_slice(bytemuck::bytes_of(&symbol));
    if let Some((_, _, data)) = extra {
        bytes.extend_from_slice(data);
    }
    bytes
}
fn valid_definition() -> Vec<u8> {
    let mut data = vec![0; 28];
    data[0..2].copy_from_slice(&1u16.to_le_bytes());
    data[4..6].copy_from_slice(&2u16.to_le_bytes());
    data[6..8].copy_from_slice(&1u16.to_le_bytes());
    data[12..16].copy_from_slice(&20u32.to_le_bytes());
    data[20..24].copy_from_slice(&5u32.to_le_bytes());
    data
}
fn rejected(bytes: &[u8]) {
    let storage = LinkStorage::new();
    assert!(SharedObject::parse(&storage, "test.so".into(), "test.so", bytes, false).is_err());
}

#[test]
fn partial_dynamic_symbols_are_rejected() {
    let mut bytes = image(None, 0);
    bytes[64 + 2 * 64 + 32..64 + 2 * 64 + 40].copy_from_slice(&49u64.to_le_bytes());
    bytes.push(0);
    rejected(&bytes);
}
#[test]
fn partial_dynamic_records_are_rejected() {
    rejected(&image(Some((SHT_DYNAMIC, 16, &[0; 17])), 0));
}
#[test]
fn dynamic_entry_sizes_are_checked() {
    rejected(&image(Some((SHT_DYNAMIC, 8, &[0; 16])), 0));
}
#[test]
fn partial_version_symbols_are_rejected() {
    rejected(&image(Some((SHT_GNU_VERSYM, 2, &[0; 5])), 0));
}
#[test]
fn version_symbol_counts_match_dynamic_symbols() {
    for data in [&[0u8; 2][..], &[0; 6]] {
        rejected(&image(Some((SHT_GNU_VERSYM, 2, data)), 0));
    }
}
#[test]
fn hidden_and_internal_definitions_are_not_exports() {
    for visibility in [1, 2] {
        let bytes = image(None, visibility);
        let storage = LinkStorage::new();
        let dso =
            SharedObject::parse(&storage, "hidden.so".into(), "hidden.so", &bytes, false).unwrap();
        assert!(!dso.defs.contains_key(b"foo".as_slice()));
    }
}
#[test]
fn local_version_definitions_follow_frontend_policy() {
    let bytes = image(Some((SHT_GNU_VERSYM, 2, &[0, 0, 0, 0])), 0);
    let storage = LinkStorage::new();
    let dso = SharedObject::parse(&storage, "local.so".into(), "local.so", &bytes, false).unwrap();
    assert!(dso.defs.contains_key(b"foo".as_slice()));
    assert!(
        SharedObject::parse_with_policy(
            &storage,
            "local.so".into(),
            b"local.so",
            &bytes,
            false,
            true
        )
        .is_err()
    );
}
#[test]
fn dynamic_null_terminates_metadata() {
    let mut records = Vec::new();
    for (tag, value) in [(DT_NULL, 0u64), (DT_SONAME, 5), (DT_NEEDED, 9)] {
        records.extend_from_slice(&tag.to_le_bytes());
        records.extend_from_slice(&value.to_le_bytes());
    }
    let bytes = image(Some((SHT_DYNAMIC, 16, &records)), 0);
    let storage = LinkStorage::new();
    let dso =
        SharedObject::parse(&storage, "actual.so".into(), "actual.so", &bytes, false).unwrap();
    assert_eq!(dso.soname, b"actual.so");
    assert!(dso.needed.is_empty());
}
#[test]
fn version_definition_versions_are_checked() {
    let mut data = valid_definition();
    data[0..2].fill(0);
    rejected(&image(Some((SHT_GNU_VERDEF, 0, &data)), 0));
}
#[test]
fn version_definitions_need_an_auxiliary_record() {
    let mut data = valid_definition();
    data[6..8].fill(0);
    rejected(&image(Some((SHT_GNU_VERDEF, 0, &data)), 0));
}
#[test]
fn version_auxiliaries_cannot_overlap_their_header() {
    let mut data = valid_definition();
    data[12..16].fill(0);
    rejected(&image(Some((SHT_GNU_VERDEF, 0, &data)), 0));
}
#[test]
fn truncated_version_definitions_are_rejected() {
    rejected(&image(Some((SHT_GNU_VERDEF, 0, &[0; 12])), 0));
}
#[test]
fn version_definition_links_need_string_tables() {
    let data = valid_definition();
    let mut bytes = image(Some((SHT_GNU_VERDEF, 0, &data)), 0);
    bytes[64 + 3 * 64 + 40..64 + 3 * 64 + 44].copy_from_slice(&2u32.to_le_bytes());
    rejected(&bytes);
}

#[test]
fn empty_dynamic_string_tables_allow_only_the_null_name() {
    for dynamic in [false, true] {
        let mut bytes = image(dynamic.then_some((SHT_DYNAMIC, 16, &[0; 16][..])), 0);
        bytes[64 + 64 + 32..64 + 64 + 40].fill(0);
        for offset in [0u32, 1, u32::MAX] {
            bytes[360..364].copy_from_slice(&offset.to_le_bytes());
            let storage = LinkStorage::new();
            let result =
                SharedObject::parse(&storage, "empty.so".into(), "empty.so", &bytes, false);
            if offset == 0 {
                let dso = result.unwrap();
                assert!(dso.defs.is_empty());
                assert!(dso.refs.is_empty());
                assert_eq!(dso.soname, b"empty.so");
            } else {
                assert!(result.is_err(), "accepted offset {offset}");
            }
        }
    }
}

#[test]
fn typed_zero_sized_nobits_definitions_displace_common_without_changing_weak_or_function_policy() {
    use bald_elf_types::{
        SHT_NOBITS, SHT_PROGBITS, STB_GLOBAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE,
        STT_OBJECT,
    };
    for (kind, binding, sym_type, size, displaces) in [
        (SHT_NOBITS, STB_GLOBAL, STT_OBJECT, 0, true),
        (SHT_NOBITS, STB_GLOBAL, STT_OBJECT, 8, false),
        (SHT_PROGBITS, STB_GLOBAL, STT_OBJECT, 8, true),
        (SHT_NOBITS, STB_GLOBAL, STT_NOTYPE, 0, false),
        (SHT_NOBITS, STB_GLOBAL, STT_NOTYPE, 8, false),
        (SHT_PROGBITS, STB_GLOBAL, STT_NOTYPE, 8, true),
        (SHT_NOBITS, STB_WEAK, STT_OBJECT, 0, false),
        (SHT_NOBITS, STB_GLOBAL, STT_FUNC, 0, false),
        (SHT_NOBITS, STB_GLOBAL, STT_GNU_IFUNC, 0, false),
    ] {
        let mut bytes = image(None, 0);
        let mut section = Shdr::zeroed();
        section.sh_type = kind;
        section.sh_offset = 384;
        section.sh_size = 8;
        section.sh_addralign = 8;
        bytes[256..320].copy_from_slice(bytemuck::bytes_of(&section));
        bytes.extend_from_slice(&[0; 8]);
        let mut symbol = bytemuck::pod_read_unaligned::<Sym>(&bytes[360..384]);
        symbol.st_shndx = 3;
        symbol.st_info = binding << 4 | sym_type;
        symbol.st_size = size;
        bytes[360..384].copy_from_slice(bytemuck::bytes_of(&symbol));
        let storage = LinkStorage::new();
        let dso =
            SharedObject::parse(&storage, "common.so".into(), "common.so", &bytes, false).unwrap();
        assert_eq!(
            dso.displaces_common(dso.defs[b"foo".as_slice()]),
            displaces,
            "kind={kind} binding={binding} type={sym_type} size={size}"
        );
    }
}
