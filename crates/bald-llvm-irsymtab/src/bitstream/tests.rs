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

fn cursor(bytes: &[u8]) -> Cursor<'_> {
    Cursor { bytes, bit: 0 }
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

#[test]
fn byte_reads_match_bit_recurrence_and_error_positions() {
    let storage: Vec<u8> = (0..64).map(|i| (i * 73 + i / 11) as u8).collect();
    for align in 0..16 {
        for len in 0..17 {
            let bytes = &storage[align..align + len];
            for start in 0..=len * 8 + 1 {
                for width in 0..=66 {
                    let mut cursor = Cursor { bytes, bit: start };
                    let expected = if width > 64 {
                        Err("invalid bitstream field width")
                    } else if start + width > len * 8 {
                        Err("truncated bitstream")
                    } else {
                        Ok((0..width).fold(0u64, |value, bit| {
                            value
                                | (u64::from((bytes[(start + bit) / 8] >> ((start + bit) % 8)) & 1)
                                    << bit)
                        }))
                    };
                    assert_eq!(
                        cursor.bits(width).map_err(|e| e.to_string()),
                        expected.map_err(str::to_owned),
                        "{align} {len} {start} {width}"
                    );
                    assert_eq!(
                        cursor.bit,
                        if expected.is_ok() {
                            start + width
                        } else {
                            start
                        }
                    );
                }
            }
        }
    }
    let mut cursor = Cursor {
        bytes: &storage,
        bit: usize::MAX,
    };
    assert_eq!(
        cursor.bits(1).unwrap_err().to_string(),
        "bitstream offset overflow"
    );
    assert_eq!(cursor.bit, usize::MAX);
}

#[test]
fn identification_preserves_low_bytes_of_wide_operands() {
    let values = [0, 255, 256, 511, u64::MAX];
    for abbreviated in [false, true] {
        let mut records = Writer::default();
        // Ignore a non-string record before the producer string.
        records.bits(3, 3);
        records.vbr(2, 6);
        records.vbr(1, 6);
        records.vbr(u64::MAX, 6);
        if abbreviated {
            records.bits(2, 3); // [literal 1, array, fixed 64].
            records.vbr(3, 5);
            records.bits(1, 1);
            records.vbr(1, 8);
            records.bits(0, 1);
            records.bits(3, 3);
            records.bits(0, 1);
            records.bits(1, 3);
            records.vbr(64, 5);
            records.bits(4, 3);
        } else {
            records.bits(3, 3);
            records.vbr(1, 6);
        }
        records.vbr(values.len() as u64, 6);
        for value in values {
            if abbreviated {
                records.bits(value, 64);
            } else {
                records.vbr(value, 6);
            }
        }
        records.end();
        let mut file = Writer::bitcode();
        file.block(13, &records.bytes);
        assert_eq!(
            identification(&file.bytes).unwrap(),
            Some(vec![0, 255, 0, 255, 255])
        );
    }
}

#[test]
fn module_triple_without_a_serialized_symbol_table() {
    let expected = b"x86_64-unknown-linux-gnu";
    let mut module = Writer::default();
    module.bits(3, 3);
    module.vbr(2, 6);
    module.vbr(expected.len() as u64, 6);
    for &byte in expected {
        module.vbr(u64::from(byte), 6);
    }
    module.end();
    let mut file = Writer::bitcode();
    file.block(8, &module.bytes);
    assert_eq!(
        module_triple(&file.bytes).unwrap().as_deref(),
        Some(expected.as_slice())
    );
    for end in 0..file.bytes.len() {
        let _ = module_triple(&file.bytes[..end]);
    }
}
