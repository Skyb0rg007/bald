// Serialized LLVM storage::Symbol flags, independent of the decoder constants.
const FB_UNDEFINED: u32 = 1 << 3;
const FB_WEAK: u32 = 1 << 4;
const FB_GLOBAL: u32 = 1 << 10;
const FB_FORMAT_SPECIFIC: u32 = 1 << 11;
use bald_llvm_irsymtab::{SymbolKind, apple_producer, linker_symbols, producer_major, target_triple};
use bald_test_support_bitcode::{Writer, bitcode_with_symtab};

fn table(symbols: &[(&str, u32)]) -> (Vec<u8>, Vec<u8>) {
    let mut strings = Vec::new();
    let mut table = vec![0u8; 76];
    let put = |table: &mut Vec<u8>, at: usize, value: usize| {
        table[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
    };
    put(&mut table, 0, 3);
    put(&mut table, 16, 1);
    put(&mut table, 28, 76);
    put(&mut table, 32, symbols.len());
    for (name, flags) in symbols {
        let at = table.len();
        table.resize(at + 24, 0);
        put(&mut table, at, strings.len());
        put(&mut table, at + 4, name.len());
        put(&mut table, at + 20, *flags as usize);
        strings.extend_from_slice(name.as_bytes());
    }
    (table, strings)
}

#[test]
fn reads_global_symbols_and_skips_locals_and_intrinsics() {
    let (table, strings) = table(&[
        ("def", FB_GLOBAL),
        ("weak", FB_GLOBAL | FB_WEAK),
        ("common", FB_GLOBAL | (1 << 5)),
        ("undef", FB_GLOBAL | FB_UNDEFINED),
        ("weak_undef", FB_GLOBAL | FB_UNDEFINED | FB_WEAK),
        ("local", 0),
        ("llvm.memcpy", FB_GLOBAL | FB_UNDEFINED | FB_FORMAT_SPECIFIC),
    ]);
    let file = bitcode_with_symtab(&table, &strings);
    let symbols = linker_symbols(&file).unwrap();
    assert_eq!(
        symbols,
        [
            (b"def".as_slice(), SymbolKind::Defined),
            (b"weak", SymbolKind::WeakDefined),
            (b"common", SymbolKind::Common),
            (b"undef", SymbolKind::Undefined),
            (b"weak_undef", SymbolKind::WeakUndefined),
        ]
    );
}

#[test]
fn visibility_keeps_symbol_kind_and_order() {
    let (table, strings) = table(&[
        ("default", FB_GLOBAL),
        ("hidden_common", FB_GLOBAL | (1 << 5) | 1),
        ("protected_ref", FB_GLOBAL | FB_UNDEFINED | 2),
        ("local", 1),
    ]);
    let file = bitcode_with_symtab(&table, &strings);
    let (symbols, dependencies) = bald_llvm_irsymtab::linker_symbols_with_visibility(&file).unwrap();
    assert!(!dependencies);
    assert_eq!(symbols.iter().map(|(_, _, visibility)| *visibility).collect::<Vec<_>>(), [0, 1, 2]);
    assert_eq!(
        symbols.into_iter().map(|(name, kind, _)| (name, kind)).collect::<Vec<_>>(),
        linker_symbols(&file).unwrap()
    );
}

#[test]
fn uncommon_common_fields_do_not_change_visibility() {
    for visibility in [0, 1, 2] {
        // Independent serialized flag values: GLOBAL, COMMON, HAS_UNCOMMON,
        // plus the two-bit visibility. Real clang COMMONs carry size/alignment.
        let (mut table, strings) = table(&[("value", FB_GLOBAL | (1 << 5) | (1 << 2) | visibility)]);
        let uncommon = table.len();
        table[36..40].copy_from_slice(&(uncommon as u32).to_le_bytes());
        table[40..44].copy_from_slice(&1u32.to_le_bytes());
        table.resize(uncommon + 24, 0);
        table[uncommon..uncommon + 4].copy_from_slice(&8u32.to_le_bytes());
        table[uncommon + 4..uncommon + 8].copy_from_slice(&8u32.to_le_bytes());
        let file = bitcode_with_symtab(&table, &strings);
        let (symbols, _) = bald_llvm_irsymtab::linker_symbols_with_visibility(&file).unwrap();
        assert_eq!(symbols, [(b"value".as_slice(), SymbolKind::Common, visibility as u8)]);
    }
}

#[test]
fn reads_the_target_triple() {
    let (mut table, mut strings) = table(&[("def", FB_GLOBAL)]);
    let triple = b"aarch64-unknown-linux-gnu";
    table[44..48].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    table[48..52].copy_from_slice(&(triple.len() as u32).to_le_bytes());
    strings.extend_from_slice(triple);
    let file = bitcode_with_symtab(&table, &strings);
    assert_eq!(target_triple(&file), Some(&triple[..]));
    assert_eq!(target_triple(b"BC\xc0\xde"), None);
}

#[test]
fn unknown_layouts_and_missing_tables_are_opaque() {
    let (mut table, strings) = table(&[("def", FB_GLOBAL)]);
    table[0] = 99;
    assert!(linker_symbols(&bitcode_with_symtab(&table, &strings)).is_none());
    assert!(linker_symbols(b"BC\xc0\xde").is_none());
    assert!(linker_symbols(b"not bitcode").is_none());
    let (mut table, strings) = self::table(&[("def", FB_GLOBAL)]);
    table[16] = 2; // Another module count than the file's.
    assert!(linker_symbols(&bitcode_with_symtab(&table, &strings)).is_none());
}

/// Bitcode led by an IDENTIFICATION block naming `producer`, as LLVM
/// writes it: a Char6 array through a local abbreviation, or an
/// unabridged record when a character is not Char6.
fn identified(producer: &str) -> Vec<u8> {
    let mut block = Writer::default();
    if producer.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') {
        // DEFINE_ABBREV [literal 1, array, char6].
        block.bits(2, 3);
        block.vbr(3, 5);
        block.bits(1, 1);
        block.vbr(1, 8);
        block.bits(0, 1);
        block.bits(3, 3);
        block.bits(0, 1);
        block.bits(4, 3);
        block.bits(4, 3);
        block.vbr(producer.len() as u64, 6);
        for b in producer.bytes() {
            let value = match b {
                b'a'..=b'z' => b - b'a',
                b'A'..=b'Z' => b - b'A' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                _ => 62,
            };
            block.bits(u64::from(value), 6);
        }
    } else {
        block.bits(3, 3);
        block.vbr(1, 6);
        block.vbr(producer.len() as u64, 6);
        for b in producer.bytes() {
            block.vbr(u64::from(b), 6);
        }
    }
    block.end();
    let mut file = Writer::bitcode();
    file.block(13, &block.bytes);
    file.block(8, &[0; 4]);
    file.bytes
}

#[test]
fn reads_the_producer_major_version() {
    assert_eq!(producer_major(&identified("LLVM23.1.4")), Some(23));
    assert_eq!(producer_major(&identified("LLVM9.0.1")), Some(9));
    assert_eq!(producer_major(&identified("APPLE_1_1500.3.9.4_0")), None);
    assert_eq!(producer_major(&identified("LLVM")), None);
    // Without an IDENTIFICATION block, the symbol table names it.
    let (mut table, mut strings) = table(&[("def", FB_GLOBAL)]);
    let producer = b"21.1.0git";
    table[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    table[8..12].copy_from_slice(&(producer.len() as u32).to_le_bytes());
    strings.extend_from_slice(producer);
    assert_eq!(producer_major(&bitcode_with_symtab(&table, &strings)), Some(21));
    assert_eq!(producer_major(b"BC\xc0\xde"), None);
    assert_eq!(producer_major(b"not bitcode"), None);
}

#[test]
fn distinguishes_apple_extensions_from_numbered_llvm_releases() {
    assert!(apple_producer(&identified("APPLE_1_1700.4.4.1_0")));
    assert!(!apple_producer(&identified("LLVM23.1.4")));
    assert!(!apple_producer(b"BC\xc0\xde"));
    assert!(!apple_producer(b"not bitcode"));
}

#[test]
fn version_four_keeps_common_symbol_and_target_fields() {
    let (mut table, mut strings) = table(&[("def", FB_GLOBAL), ("ref", FB_GLOBAL | FB_UNDEFINED)]);
    table[0] = 4;
    let triple = b"wasm32-unknown-unknown";
    table[44..48].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    table[48..52].copy_from_slice(&(triple.len() as u32).to_le_bytes());
    strings.extend_from_slice(triple);
    let producer = b"23.1.4";
    table[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    table[8..12].copy_from_slice(&(producer.len() as u32).to_le_bytes());
    strings.extend_from_slice(producer);
    let file = bitcode_with_symtab(&table, &strings);
    assert_eq!(target_triple(&file), Some(triple.as_slice()));
    assert_eq!(producer_major(&file), Some(23));
    assert_eq!(
        linker_symbols(&file).unwrap(),
        [(b"def".as_slice(), SymbolKind::Defined), (b"ref", SymbolKind::Undefined)]
    );
    assert!(!bald_llvm_irsymtab::has_symbol_layout(&table[..75]));
}

#[test]
fn reads_the_newest_producer_among_archive_members() {
    let mut archive = b"!<arch>\n".to_vec();
    let mut member = |name: &str, body: &[u8]| {
        let header = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, 644, body.len());
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(body);
        if body.len() % 2 == 1 {
            archive.push(b'\n');
        }
    };
    member("native.o/", b"\x7fELF");
    member("old.o/", &identified("LLVM18.1.3"));
    member("#1/6", &[b"new.o\0".as_slice(), &identified("LLVM23.1.4")].concat());
    member("apple.o/", &identified("APPLE_1_1500.3.9.4_0"));
    assert_eq!(bald_llvm_irsymtab::archive_producer_major(&archive), Some(23));
    assert_eq!(bald_llvm_irsymtab::archive_producer_major(&identified("LLVM23.1.4")), None);
    assert_eq!(bald_llvm_irsymtab::archive_producer_major(b"!<thin>\n"), None);
}

#[test]
fn invalid_dependency_ranges_refuse_the_entire_fast_summary() {
    let (mut table, strings) = table(&[("def", FB_GLOBAL)]);
    assert!(linker_symbols(&bitcode_with_symtab(&table, &strings)).is_some());
    table[68..72].copy_from_slice(&u32::MAX.to_le_bytes());
    table[72..76].copy_from_slice(&1u32.to_le_bytes());
    assert!(linker_symbols(&bitcode_with_symtab(&table, &strings)).is_none());
    let offset = table.len() as u32;
    table[68..72].copy_from_slice(&offset.to_le_bytes());
    table.extend_from_slice(&u32::MAX.to_le_bytes());
    table.extend_from_slice(&1u32.to_le_bytes());
    assert!(linker_symbols(&bitcode_with_symtab(&table, &strings)).is_none());
}

#[test]
fn hiding_refused_tables_preserves_container_coordinates_and_is_idempotent() {
    use bald_llvm_irsymtab::bitstream::{extract, without_symbol_tables};
    let (table, strings) = table(&[("def", FB_GLOBAL)]);
    let raw = bitcode_with_symtab(&table, &strings);
    let mut wrapped = Vec::new();
    for word in [0x0b17_c0deu32, 0, 20, raw.len() as u32, 0x0100_0007] {
        wrapped.extend_from_slice(&word.to_le_bytes());
    }
    wrapped.extend_from_slice(&raw);
    for original in [raw, wrapped] {
        let modified = without_symbol_tables(&original).unwrap().unwrap();
        assert_eq!(modified.len(), original.len());
        assert_eq!(extract(&modified).unwrap().modules, 1);
        assert!(extract(&modified).unwrap().symbols.is_empty());
        assert!(without_symbol_tables(&modified).unwrap().is_none());
        assert!(linker_symbols(&modified).is_none());
        assert!(modified.iter().zip(&original).filter(|(a, b)| a != b).count() <= 2);
    }
    assert!(without_symbol_tables(b"BC\xc0\xde\xff\xff\xff\xff\xff\xff\xff\xff\xff").is_err());
}

#[test]
fn hiding_tables_preserves_nonminimal_vbr_block_ids() {
    use bald_llvm_irsymtab::bitstream::without_symbol_tables;
    let (table, strings) = table(&[("def", FB_GLOBAL)]);
    let body = bald_test_support_bitcode::blob(&table);
    let mut file = Writer::bitcode();
    file.block(8, &[0; 4]);
    file.bits(1, 2);
    file.bits(25 | 0x80, 8);
    file.bits(0, 8);
    file.vbr(3, 4);
    file.align();
    file.bits((body.len() / 4) as u64, 32);
    for byte in body {
        file.bits(u64::from(byte), 8);
    }
    file.block(23, &bald_test_support_bitcode::blob(&strings));
    assert!(linker_symbols(&file.bytes).is_some());
    let hidden = without_symbol_tables(&file.bytes).unwrap().unwrap();
    assert!(linker_symbols(&hidden).is_none());
    assert!(without_symbol_tables(&hidden).unwrap().is_none());
}
