use bald_macho_input::parse_bytes;
use bald_macho_names::NameTable;
use bald_macho_types::{CPU_TYPE_ARM64, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT, N_EXT};
use bald_name_table::hash_bytes as name_hash;

#[test]
fn parsed_hashes_match_raw_names_and_the_interner() {
    // Offset zero always names the empty string, even with a nonzero first
    // byte. Include duplicate and non-UTF-8 names as well.
    let strings = b"X_alpha\0_\xff\0";
    let string_start = 56 + 4 * 16;
    let mut bytes = vec![0u8; string_start + strings.len()];
    for (offset, value) in [
        (0, MH_MAGIC_64),
        (4, CPU_TYPE_ARM64 as u32),
        (12, MH_OBJECT),
        (16, 1),
        (20, 24),
        (32, LC_SYMTAB),
        (36, 24),
        (40, 56),
        (44, 4),
        (48, string_start as u32),
        (52, strings.len() as u32),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (i, name) in [0u32, 1, 8, 1].into_iter().enumerate() {
        let offset = 56 + i * 16;
        bytes[offset..offset + 4].copy_from_slice(&name.to_le_bytes());
        bytes[offset + 4] = N_EXT;
    }
    bytes[string_start..].copy_from_slice(strings);
    let mut object = parse_bytes("names.o".into(), &bytes).unwrap();
    let mut names = NameTable::default();
    for symbol in &object.symbols {
        let (name, hash) = object.sym_name_hashed(symbol);
        assert_eq!(hash, name_hash(name));
        let id = names.intern_hashed_unchecked(name, hash);
        assert_eq!(id, names.intern_unchecked(name));
        let copied = *symbol;
        assert_eq!(object.sym_name_hashed(&copied), (name, hash));
    }
    assert_eq!(names.len(), 3);
    // Synthetic records have no parsed metadata slot.
    object.symbols.push(object.symbols[2]);
    assert_eq!(
        object.sym_name_hashed(object.symbols.last().unwrap()),
        (b"_\xff".as_slice(), name_hash(b"_\xff"))
    );
}
