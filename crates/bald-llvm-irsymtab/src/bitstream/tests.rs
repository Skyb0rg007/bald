use super::*;
use bald_test_support_bitcode::{Writer, blob};

fn file() -> Vec<u8> {
    let mut w = Writer::bitcode();
    w.block(13, &[0; 4]);
    w.block(8, &[0; 4]);
    w.block(25, &blob(b"symbols"));
    w.block(23, &blob(b"strings"));
    w.bytes
}

/// `raw` behind a bitcode wrapper header made of `words`.
fn wrapped(words: &[u32], raw: &[u8]) -> Vec<u8> {
    let mut wrapped: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    wrapped.extend(raw);
    wrapped
}

fn cursor(bytes: &[u8]) -> Cursor<'_> {
    Cursor { bytes, bit: 0 }
}

#[test]
fn extracts_borrowed_tables_and_wrapped_payloads() {
    let bytes = file();
    let tables = extract(&bytes).unwrap();
    assert_eq!(
        (tables.symbols, tables.strings, tables.modules),
        (b"symbols".as_slice(), b"strings".as_slice(), 1)
    );
    assert!(tables.symbols.as_ptr() >= bytes.as_ptr());
    assert!(tables.symbols.as_ptr() < bytes.as_ptr().wrapping_add(bytes.len()));
    let mut wrapped = wrapped(&[0x0b17c0de, 0, 20, bytes.len() as u32, 0], &bytes);
    wrapped.extend([0xff; 16]);
    assert_eq!(extract(&wrapped).unwrap().strings, b"strings");
}

#[test]
fn concatenation_keeps_first_tables_and_counts_every_module() {
    let mut bytes = file();
    bytes.extend_from_slice(&file()[4..]);
    let tables = extract(&bytes).unwrap();
    assert_eq!(tables.modules, 2);
    assert_eq!(tables.symbols, b"symbols");
    assert_eq!(tables.strings, b"strings");
    let mut w = Writer::bitcode();
    w.block(0, &[0; 4]);
    assert_eq!(extract(&w.bytes).unwrap().modules, 0);
}

#[test]
fn truncation_and_mutation_are_checked() {
    let bytes = file();
    for length in 0..bytes.len() {
        if let Ok(tables) = extract(&bytes[..length]) {
            assert!(tables.symbols.is_empty() || tables.strings.is_empty());
        }
    }
    for i in 0..bytes.len() {
        for value in [0, 0xff, 0x80] {
            let mut changed = bytes.clone();
            changed[i] = value;
            let _ = extract(&changed); // Must terminate without panicking.
        }
    }
    assert!(cursor(&[0xff; 20]).vbr(6).is_err());
    assert!(extract(b"not bitcode").is_err());
}

#[test]
fn scalar_encodings_and_top_level_abbreviations() {
    let mut cursor = cursor(&[0, 26, 52, 62, 63]);
    for expected in b"aA0._" {
        assert_eq!(
            scalar(&mut cursor, Op::Char6).unwrap(),
            u64::from(*expected)
        );
        cursor.bits(2).unwrap();
    }
}

#[test]
fn inherited_abbreviations_are_scoped_and_precede_local_definitions() {
    let mut info = Writer::default();
    info.set_bid(25);
    info.define_blob(3, 1);
    info.set_bid(23);
    info.define_blob(3, 99); // ID 4 differs by block.
    info.end();
    let mut symbols = Writer::default();
    symbols.define_blob(3, 99); // Local ID 5 follows inherited ID 4.
    symbols.blob_record(5, b"ignored");
    symbols.blob_record(4, b"symbols");
    symbols.end();
    let mut strings = Writer::default();
    strings.define_blob(3, 1);
    strings.blob_record(4, b"ignored");
    strings.blob_record(5, b"strings");
    strings.end();
    let mut file = Writer::bitcode();
    // Legal top-level definitions must not become local table abbreviations.
    file.define_blob(2, 77);
    file.block(0, &info.bytes);
    file.block(8, &[0; 4]);
    file.block(25, &symbols.bytes);
    file.block(23, &strings.bytes);
    let tables = extract(&file.bytes).unwrap();
    assert_eq!(tables.modules, 1);
    assert_eq!(tables.symbols, b"symbols");
    assert_eq!(tables.strings, b"strings");
    for i in 0..file.bytes.len() {
        let mut corrupt = file.bytes.clone();
        corrupt[i] ^= 0xff;
        let _ = extract(&corrupt);
    }
}

#[test]
fn blockinfo_requires_a_selected_block_and_valid_record() {
    let mut info = Writer::default();
    info.define_blob(3, 1);
    info.end();
    assert!(block_info(3, &info.bytes, &[]).is_err());
    let mut info = Writer::default();
    info.bits(3, 3);
    info.vbr(1, 6);
    info.vbr(0, 6);
    info.end();
    assert!(block_info(3, &info.bytes, &[]).is_err());
    assert!(blob_block(3, &blob(b"local"), &[]).is_ok());
    let mut unknown = Writer::default();
    unknown.blob_record(4, b"x");
    unknown.end();
    assert!(blob_block(3, &unknown.bytes, &[]).is_err());
}

#[test]
fn wrappers_use_explicit_offset_and_length_like_llvm() {
    let raw = file();
    let wrapped = wrapped(&[0x0b17c0de, 7, 16, raw.len() as u32], &raw);
    assert_eq!(extract(&wrapped).unwrap().symbols, b"symbols");
}

#[test]
fn zero_width_vbr_and_wide_fixed_operands() {
    let mut writer = Writer::default();
    writer.vbr(1, 5); // One operand: VBR(0), LLVM's literal-zero encoding.
    writer.bits(0, 1);
    writer.bits(2, 3);
    writer.vbr(0, 5);
    let ops = abbreviation(&mut cursor(&writer.bytes)).unwrap();
    assert!(matches!(ops.as_slice(), [Op::Literal(0)]));
    let bytes = u64::MAX.to_le_bytes();
    assert_eq!(
        scalar(&mut cursor(&bytes), Op::Fixed(64)).unwrap(),
        u64::MAX
    );
}

#[test]
fn inherited_abbreviations_are_not_copied_into_each_block() {
    // Many BLOCKINFO definitions times many table blocks once took
    // quadratic time: every block cloned the inherited list.
    const COUNT: usize = 20_000;
    let mut info = Writer::default();
    info.set_bid(25);
    for _ in 0..COUNT {
        info.define_blob(3, 1);
    }
    info.end();
    let mut empty = Writer::default();
    empty.end();
    let mut file = Writer::bitcode();
    file.block(0, &info.bytes);
    for _ in 0..COUNT {
        file.block(25, &empty.bytes);
    }
    let start = std::time::Instant::now();
    let tables = extract(&file.bytes).unwrap();
    assert!(tables.symbols.is_empty());
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs() < 5, "took {elapsed:?}");
}
