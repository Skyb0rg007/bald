use bald_binary_read::endian::Endian;
use bald_dwarf_read::{Reader, Value, read_form};

fn integer(value: u64, size: usize, endian: Endian) -> Vec<u8> {
    match endian {
        Endian::Little => value.to_le_bytes()[..size].to_vec(),
        Endian::Big => value.to_be_bytes()[8 - size..].to_vec(),
    }
}

#[test]
fn supported_form_matrix_consumes_exactly_its_owned_bytes() {
    for endian in [Endian::Little, Endian::Big] {
        for version in 2..=5 {
            for address in [2u8, 4, 8] {
                for offset in [4u8, 8] {
                    let mut cases = Vec::new();
                    for (forms, width) in [
                        (&[0x0b, 0x0c, 0x11, 0x25][..], 1),
                        (&[0x05, 0x12, 0x26][..], 2),
                        (&[0x27][..], 3),
                        (&[0x06, 0x13, 0x1c, 0x28][..], 4),
                        (&[0x07, 0x14, 0x20, 0x24][..], 8),
                        (&[0x0e, 0x17, 0x1d, 0x1f][..], offset as usize),
                    ] {
                        for &form in forms {
                            cases.push((form, integer(37, width, endian), Value::Num(37)));
                        }
                    }
                    let reference_width = if version == 2 { address } else { offset };
                    cases.push((
                        0x10,
                        integer(37, reference_width as usize, endian),
                        Value::Num(37),
                    ));
                    cases.push((1, integer(37, address as usize, endian), Value::Addr(37)));
                    for (form, width) in [(0x29, 1), (0x2a, 2), (0x2b, 3), (0x2c, 4)] {
                        cases.push((form, integer(37, width, endian), Value::AddrIndex(37)));
                    }
                    for form in [0x0f, 0x15, 0x1a, 0x22] {
                        cases.push((form, vec![37], Value::Num(37)));
                    }
                    cases.push((0x0d, vec![0x7f], Value::Num(u64::MAX)));
                    cases.push((0x1b, vec![37], Value::AddrIndex(37)));
                    cases.push((0x23, vec![37], Value::RangeIndex(37)));
                    cases.push((0x08, b"utf8-\xc3\xa9\0".to_vec(), Value::Other));
                    cases.push((0x1e, vec![0x5a; 16], Value::Other));
                    for (form, width) in [(0x0a, 1), (0x03, 2), (0x04, 4), (0x09, 1), (0x18, 1)] {
                        let mut field = integer(3, width, endian);
                        field.extend([0xa5, 0x5a, 0x13]);
                        cases.push((form, field, Value::Other));
                    }
                    for (form, field, expected) in cases {
                        for depth in [0usize, 1, 64] {
                            let mut bytes = vec![0x16; depth.saturating_sub(1)];
                            if depth != 0 {
                                bytes.push(form as u8);
                            }
                            bytes.extend(&field);
                            let owned = bytes.len();
                            bytes.extend([0xa5, 0x5a]);
                            let selected = if depth == 0 { form } else { 0x16 };
                            let mut reader = Reader::new(&bytes).with_endian(endian);
                            assert!(
                                read_form(&mut reader, selected, 0, address, offset, version)
                                    .unwrap()
                                    == expected
                            );
                            assert_eq!(reader.left(), 2, "form {form:#x} v{version}");
                            for end in 0..owned {
                                let mut reader = Reader::new(&bytes[..end]).with_endian(endian);
                                assert!(
                                    read_form(&mut reader, selected, 0, address, offset, version)
                                        .is_err(),
                                    "form {form:#x} depth {depth} cut {end}/{owned}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unterminated_strings_and_overflowing_variable_lengths_are_bounded() {
    for form in [0x09, 0x18, 0x16] {
        for bytes in [vec![0xff; 10], vec![0x80; 4096]] {
            assert!(read_form(&mut Reader::new(&bytes), form, 0, 8, 4, 5).is_err());
        }
    }
    assert!(read_form(&mut Reader::new(b"unterminated"), 8, 0, 8, 4, 5).is_err());
    let mut reader = Reader::new(&[]);
    assert!(read_form(&mut reader, 0x19, 0, 8, 4, 5).unwrap() == Value::Num(1));
    assert!(read_form(&mut reader, 0x21, -1, 8, 4, 5).unwrap() == Value::Num(u64::MAX));
}
