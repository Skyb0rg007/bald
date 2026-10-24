use bald_codeview_types::numeric_end;

#[test]
fn utf8string_leaf_is_nul_terminated() {
    // LF_UTF8STRING "ab\0", then bytes that a length prefix would misread.
    let leaf = [0x1b, 0x80, b'a', b'b', 0, 0xff, 0xff];
    assert_eq!(numeric_end(&leaf, 0).unwrap(), 5);
}

#[test]
fn real16_leaf_is_two_bytes() {
    assert_eq!(numeric_end(&[0x1c, 0x80, 0x00, 0x3c], 0).unwrap(), 4);
}

#[test]
fn numeric_wire_inventory_and_every_truncated_prefix() {
    // LLVM CodeViewTypes.def / Microsoft's cvinfo.h: identifier, payload bytes.
    // Keep individual wire leaves here rather than reproducing the decoder's ranges.
    let fixed = [
        (0x8000u16, 1),
        (0x8001, 2),
        (0x8002, 2),
        (0x8003, 4),
        (0x8004, 4),
        (0x8005, 4),
        (0x8006, 8),
        (0x8007, 10),
        (0x8008, 16),
        (0x8009, 8),
        (0x800a, 8),
        (0x800b, 6),
        (0x800c, 8),
        (0x800d, 16),
        (0x800e, 20),
        (0x800f, 32),
        (0x8017, 16),
        (0x8018, 16),
        (0x8019, 16),
        (0x801a, 8),
        (0x801c, 2),
    ];
    for (identifier, width) in fixed {
        let mut data = vec![0x55; 3];
        data.extend(identifier.to_le_bytes());
        data.resize(5 + width, 0xa5);
        for end in 3..data.len() {
            assert!(
                numeric_end(&data[..end], 3).is_err(),
                "{identifier:#x}/{end}"
            );
        }
        let end = data.len();
        data.extend([0xff; 8]);
        assert_eq!(numeric_end(&data, 3).unwrap(), end, "{identifier:#x}");
    }
    for identifier in (0x8011u16..=0x8016).chain([0x801d, 0xffff]) {
        let mut data = identifier.to_le_bytes().to_vec();
        data.extend([0; 64]);
        assert!(numeric_end(&data, 0).is_err(), "reserved {identifier:#x}");
    }
    for value in [0u16, 1, 0x7fff] {
        assert_eq!(numeric_end(&value.to_le_bytes(), 0).unwrap(), 2);
    }
}

#[test]
fn variable_numeric_payloads_stop_at_their_own_boundary() {
    for payload in [b"".as_slice(), b"a\0b", b"longer payload"] {
        let mut data = 0x8010u16.to_le_bytes().to_vec();
        data.extend((payload.len() as u16).to_le_bytes());
        data.extend(payload);
        for end in 0..data.len() {
            assert!(numeric_end(&data[..end], 0).is_err());
        }
        let end = data.len();
        data.extend([0xff; 4]);
        assert_eq!(numeric_end(&data, 0).unwrap(), end);
    }
    assert!(numeric_end(&[0x1b, 0x80, b'x'], 0).is_err());
}
