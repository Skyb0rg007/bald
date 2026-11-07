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
    let strings: &[u8] = if slim { b"\0__gnu_lto_slim\0" } else { b"\0entry\0" };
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
    for result in
        [parse_object(&storage, "slim.o", &bytes), parse_object_prehashed(&storage, "slim.o", &bytes, scan.metadata)]
    {
        let error = result.err().expect("slim LTO must be rejected");
        assert!(format!("{error:#}").contains("slim LTO"), "{error:#}");
    }
}

#[test]
fn empty_symbol_string_tables_preserve_unnamed_symbols() {
    // ELF permits an empty string table: offset zero still names no string,
    // while every nonzero offset is invalid. Include a local section symbol
    // so a full parse must preserve the section identity used by relocations.
    for global in [false, true] {
        let mut bytes = object(false);
        put64(&mut bytes, 64 + 2 * 64 + 32, 0);
        let symbol_header = 64 + 3 * 64;
        let symbols_at = u64::from_le_bytes(bytes[symbol_header + 24..symbol_header + 32].try_into().unwrap()) as usize;
        put32(&mut bytes, symbols_at + 24, 0);
        if !global {
            bytes[symbols_at + 28] = 3; // STB_LOCAL, STT_SECTION.
            put16(&mut bytes, symbols_at + 30, 4);
            put32(&mut bytes, 64 + 3 * 64 + 44, 2);
        }
        for name_offset in [0, 1, u32::MAX] {
            put32(&mut bytes, symbols_at + 24, name_offset);
            let storage = LinkStorage::new();
            let parsed = parse_object(&storage, "empty.o", &bytes);
            let scan = scan_elf_member(&storage, "empty.o", &bytes);
            if name_offset == 0 {
                let parsed = parsed.unwrap();
                assert_eq!(parsed.symbols.len(), 2);
                let section = parsed.symbols[1].st_shndx;
                assert_eq!(section, if global { 0xfff1 } else { 4 });
                let scan = scan.unwrap();
                let prehashed = parse_object_prehashed(&storage, "empty.o", &bytes, scan.metadata).unwrap();
                assert_eq!(prehashed.symbols.len(), 2);
            } else {
                assert!(parsed.is_err(), "accepted offset {name_offset}");
                if global {
                    assert!(scan.is_err(), "archive scan accepted offset {name_offset}");
                }
            }
        }
    }
}

#[test]
fn identifier_prefix_summary_includes_lazy_metadata_names() {
    for (offset, prefix, absent) in [(1, b'a', b'z'), (11, b'm', b'a'), (19, b'z', b'm')] {
        let mut bytes = object(false);
        bytes[384 + offset] = prefix; // Rename a STRTAB or SYMTAB without changing its type.
        let storage = LinkStorage::new();
        let scanned = scan_elf_member(&storage, "prefix.o", &bytes).unwrap();
        for parsed in [
            parse_object(&storage, "prefix.o", &bytes).unwrap(),
            parse_object_prehashed(&storage, "prefix.o", &bytes, scanned.metadata).unwrap(),
        ] {
            assert!(parsed.section_features.may_have_identifier(&[prefix]));
            assert!(!parsed.section_features.may_have_identifier(&[absent]));
        }
    }
}

#[test]
fn relocatable_lto_permission_is_scoped_to_one_link() {
    let bytes = object(true);
    let partial = LinkStorage::new();
    assert!(parse_object(&partial, "slim.o", &bytes).is_err());
    partial.allow_relocatable_lto();
    let scan = scan_elf_member(&partial, "slim.o", &bytes).unwrap();
    assert!(parse_object(&partial, "slim.o", &bytes).is_ok());
    assert!(parse_object_prehashed(&partial, "slim.o", &bytes, scan.metadata).is_ok());
    let executable = LinkStorage::new();
    assert!(parse_object(&executable, "slim.o", &bytes).is_err());
}

#[test]
fn stateless_section_hints_receive_the_link_mode_without_changing_header_facts() {
    fn hint(shdr: &bald_elf_abi::Shdr, name: &[u8], machine: u16, object: &str, keep_text_prefix: bool) -> u32 {
        let sh_type = shdr.sh_type;
        assert_eq!(sh_type, bald_elf_types::SHT_PROGBITS);
        assert_eq!(name, b".text");
        assert_eq!(machine, bald_elf_types::EM_X86_64);
        assert_eq!(object, "hint.o");
        1 + u32::from(keep_text_prefix)
    }
    let mut bytes = object(false);
    bytes[411..417].copy_from_slice(b".text\0");
    put32(&mut bytes, 64 + 4 * 64, 27);
    put64(&mut bytes, 64 + 4 * 64 + 8, bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_EXECINSTR);
    let unhinted = LinkStorage::new();
    let full = parse_object(&unhinted, "hint.o", &bytes).unwrap();
    assert!(full.place_hints.is_empty());
    for keep_text_prefix in [false, true] {
        let storage = LinkStorage::new();
        storage.hint_sections(keep_text_prefix, hint);
        let parsed = parse_object(&storage, "hint.o", &bytes).unwrap();
        assert_eq!(parsed.place_hints.len(), parsed.sections.len());
        assert_eq!(parsed.place_hints[4], 1 + u32::from(keep_text_prefix));
        assert!(parsed.place_hints[..4].iter().all(|&hint| hint == 0));
        for (hinted, original) in parsed.sec_class.iter().zip(full.sec_class) {
            assert_eq!(hinted.alloc(), original.alloc());
            assert_eq!(hinted.named(), original.named());
            assert_eq!(hinted.copied(), original.copied());
        }
    }
}
