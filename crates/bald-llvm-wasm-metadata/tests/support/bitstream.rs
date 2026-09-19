use super::*;
#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
    bit: usize,
}
impl Writer {
    fn bits(&mut self, value: u64, width: usize) {
        for i in 0..width {
            if self.bit / 8 == self.bytes.len() {
                self.bytes.push(0);
            }
            self.bytes[self.bit / 8] |= (((value >> i) & 1) as u8) << (self.bit % 8);
            self.bit += 1;
        }
    }
    fn vbr(&mut self, mut value: u64, width: usize) {
        loop {
            let mut chunk = value & ((1 << (width - 1)) - 1);
            value >>= width - 1;
            if value != 0 {
                chunk |= 1 << (width - 1);
            }
            self.bits(chunk, width);
            if value == 0 {
                break;
            }
        }
    }
    fn align(&mut self) {
        while !self.bit.is_multiple_of(32) {
            self.bits(0, 1);
        }
    }
    fn block(&mut self, id: u64, data: &[u8]) {
        self.bits(1, 2);
        self.vbr(id, 8);
        self.vbr(3, 4);
        self.align();
        self.bits((data.len() / 4) as u64, 32);
        for byte in data {
            self.bits(u64::from(*byte), 8);
        }
    }
}
fn blob(data: &[u8]) -> Vec<u8> {
    let mut w = Writer::default();
    w.bits(2, 3);
    w.vbr(2, 5); // Define [literal record code 1, blob].
    w.bits(1, 1);
    w.vbr(1, 8);
    w.bits(0, 1);
    w.bits(5, 3);
    w.bits(4, 3);
    w.vbr(data.len() as u64, 6);
    w.align();
    for byte in data {
        w.bits(u64::from(*byte), 8);
    }
    w.align();
    w.bits(0, 3);
    w.align();
    w.bytes
}
fn file() -> Vec<u8> {
    let mut w = Writer {
        bytes: b"BC\xc0\xde".to_vec(),
        bit: 32,
    };
    w.block(13, &[0; 4]);
    w.block(8, &[0; 4]);
    w.block(25, &blob(b"symbols"));
    w.block(23, &blob(b"strings"));
    w.bytes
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
    let mut wrapped = Vec::new();
    for word in [0x0b17c0deu32, 0, 20, bytes.len() as u32, 0] {
        wrapped.extend(word.to_le_bytes());
    }
    wrapped.extend(&bytes);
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
    let mut w = Writer {
        bytes: b"BC\xc0\xde".to_vec(),
        bit: 32,
    };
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
    let mut cursor = Cursor {
        bytes: &[0xff; 20],
        bit: 0,
    };
    assert!(cursor.vbr(6).is_err());
    assert!(extract(b"not bitcode").is_err());
}

#[test]
fn scalar_encodings_and_top_level_abbreviations() {
    let mut cursor = Cursor {
        bytes: &[0, 26, 52, 62, 63],
        bit: 0,
    };
    for expected in b"aA0._" {
        assert_eq!(
            scalar(&mut cursor, Op::Char6).unwrap(),
            u64::from(*expected)
        );
        cursor.bits(2).unwrap();
    }
}

impl Writer {
    fn define_blob(&mut self, width: usize, code: u64) {
        self.bits(2, width);
        self.vbr(2, 5);
        self.bits(1, 1);
        self.vbr(code, 8);
        self.bits(0, 1);
        self.bits(5, 3);
    }
    fn blob_record(&mut self, abbreviation: u64, data: &[u8]) {
        self.bits(abbreviation, 3);
        self.vbr(data.len() as u64, 6);
        self.align();
        for byte in data {
            self.bits(u64::from(*byte), 8);
        }
        self.align();
    }
    fn set_bid(&mut self, id: u64) {
        self.bits(3, 3);
        self.vbr(1, 6);
        self.vbr(1, 6);
        self.vbr(id, 6);
    }
    fn end(&mut self) {
        self.bits(0, 3);
        self.align();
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
    let mut file = Writer {
        bytes: b"BC\xc0\xde".to_vec(),
        bit: 32,
    };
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
    let mut info = Writer::default();
    info.set_bid(25);
    info.end();
    assert!(blob_block(3, &blob(b"local"), &[]).is_ok());
    let mut unknown = Writer::default();
    unknown.blob_record(4, b"x");
    unknown.end();
    assert!(blob_block(3, &unknown.bytes, &[]).is_err());
}
#[test]
fn wrappers_use_explicit_offset_and_length_like_llvm() {
    let raw = file();
    let mut wrapped = Vec::new();
    for word in [0x0b17c0deu32, 7, 16, raw.len() as u32] {
        wrapped.extend(word.to_le_bytes());
    }
    wrapped.extend(raw);
    assert_eq!(extract(&wrapped).unwrap().symbols, b"symbols");
}

#[test]
fn zero_width_vbr_and_wide_fixed_operands() {
    let mut writer = Writer::default();
    writer.vbr(1, 5); // One operand: VBR(0), LLVM's literal-zero encoding.
    writer.bits(0, 1);
    writer.bits(2, 3);
    writer.vbr(0, 5);
    let mut cursor = Cursor {
        bytes: &writer.bytes,
        bit: 0,
    };
    let ops = abbreviation(&mut cursor).unwrap();
    assert!(matches!(ops.as_slice(), [Op::Literal(0)]));
    let bytes = u64::MAX.to_le_bytes();
    let mut cursor = Cursor {
        bytes: &bytes,
        bit: 0,
    };
    assert_eq!(scalar(&mut cursor, Op::Fixed(64)).unwrap(), u64::MAX);
}

pub(crate) fn runtime_input(name: &[u8], producer: &[u8]) -> Vec<u8> {
    let mut strings = producer.to_vec();
    strings.extend_from_slice(name);
    let mut table = vec![0u8; 112];
    for (at, value) in [
        (0, 3),
        (8, producer.len() as u32),
        (12, 76),
        (16, 1),
        (28, 88),
        (32, 1),
        (80, 1),
        (88, producer.len() as u32),
        (92, name.len() as u32),
        // Intrinsics are format-specific: resolution metadata excludes them.
        (108, (1 << 10) | (1 << 11)),
    ] {
        table[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let mut file = Writer {
        bytes: b"BC\xc0\xde".to_vec(),
        bit: 32,
    };
    file.block(8, &[0; 4]);
    file.block(25, &blob(&table));
    file.block(23, &blob(&strings));
    file.bytes
}
