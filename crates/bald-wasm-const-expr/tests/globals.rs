use bald_test_support_wasm_const_expr::global as previous;
use bald_wasm_binary::binary::Reader;
use bald_wasm_const_expr::global;

#[test]
fn global_encodings_and_offsets_match_previous_scanner() {
    let mut cases = vec![
        vec![0x0b],
        vec![0xd2, 0x80, 0x80, 0x80, 0x80, 0, 0x0b],
        vec![0x23, 1, 0xd2, 2, 0xd0, 3, 0xfb, 0, 4, 0x0b],
        vec![0xfb, 0x88, 0, 3, 5, 0x0b],
        vec![0x41, 1, 0x41, 2, 0x6a, 0xfb, 28, 0x0b],
        vec![0xfd, 12, 0, 0, 0x0b], // Globals still reject SIMD constants.
    ];
    for opcode in [0x41, 0x42, 0xd0] {
        for value in [
            i64::MIN,
            -(1i64 << 32) - 1,
            -(1i64 << 32),
            i32::MIN as i64,
            -65,
            -64,
            -1,
            0,
            63,
            64,
            i32::MAX as i64,
            u32::MAX as i64,
            1i64 << 32,
            i64::MAX,
        ] {
            let mut bytes = vec![opcode];
            bald_binary_write::write_sleb128(&mut bytes, value);
            bytes.push(0x0b);
            cases.push(bytes);
        }
    }
    for op in [0, 1, 6, 7, 8, 26, 27, 28, 255] {
        cases.push(vec![0xfb, op, 0, 0, 0x0b]);
    }
    for byte in 0..=255 {
        cases.push(vec![0xd0, byte, 0x0b]);
        cases.push(vec![0x43, byte, byte, byte, byte, 0x0b]);
        cases.push([vec![0x44], vec![byte; 8], vec![0x0b]].concat());
    }
    for bytes in cases {
        for end in 0..=bytes.len() {
            previous::compare(&bytes[..end]);
        }
        for pos in 0..bytes.len() {
            for value in [0, 11, 63, 64, 127, 128, 255] {
                let mut changed = bytes.clone();
                changed[pos] = value;
                previous::compare(&changed);
            }
        }
    }
    for a in 0..=255 {
        for b in 0..=255 {
            previous::compare(&[a, b, 0x0b]);
        }
    }
}

#[test]
fn padded_reference_spans_remain_relative_to_the_initializer() {
    let bytes = [
        99, 99, 0xd2, 0x80, 0x80, 0x80, 0x80, 0, 0xfb, 8, 0x83, 0, 0x85, 0, 0x0b, 99,
    ];
    let mut reader = Reader {
        bytes: &bytes,
        pos: 2,
    };
    let refs = global::read(&mut reader).unwrap();
    assert_eq!(reader.pos, 15);
    assert_eq!(
        refs,
        vec![
            global::GlobalRef {
                start: 1,
                end: 6,
                kind: 0,
                index: 0
            },
            global::GlobalRef {
                start: 8,
                end: 10,
                kind: 6,
                index: 3
            }
        ]
    );
}

#[test]
fn signed33_boundaries_and_legacy_global_reference_classification() {
    for value in [-(1i64 << 32), -1, 0, i64::from(u32::MAX)] {
        let mut bytes = Vec::new();
        bald_binary_write::write_sleb128(&mut bytes, value);
        assert_eq!(Reader::new(&bytes).i33().unwrap(), value);
    }
    for value in [-(1i64 << 32) - 1, 1i64 << 32] {
        let mut bytes = Vec::new();
        bald_binary_write::write_sleb128(&mut bytes, value);
        assert!(Reader::new(&bytes).i33().is_err());
    }
    let bytes = [0xd0, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x0b];
    previous::compare(&bytes);
    assert_eq!(
        global::read(&mut Reader::new(&bytes)).unwrap(),
        vec![global::GlobalRef {
            start: 1,
            end: 6,
            kind: 6,
            index: u32::MAX,
        }]
    );
    // Six bytes exceed the s33 encoding width even when the number fits.
    assert!(
        Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0])
            .i33()
            .is_err()
    );
}
